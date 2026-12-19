-- 0006_rental_admin.sql  *** PLAN ONLY — DO NOT APPLY TO PRODUCTION ***
-- Phase 7 Rental Admin: tenant providers, staff invites, ticket internal
-- notes, customer status, service overlay extensions, gateway credential
-- flag, atomic wallet adjustment RPC + audit.
-- Additive + reversible (0006_rental_admin_rollback.sql). Apply on VPS
-- staging first, after snapshot. Requires 0001 + 0002 (tenant tables,
-- current_tenant_ids(), is_platform_admin()).
begin;

-- ============ Tenant providers (credentials encrypted, never selected) ============
create table if not exists public.tenant_providers (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references public.tenants(id) on delete cascade,
  name text not null,
  api_url text not null,
  api_key_encrypted text,            -- AES-GCM v1:... via rental-provider-config
  has_api_key boolean not null default false,
  is_active boolean not null default true,
  priority int not null default 1,
  balance numeric(14,4),
  balance_currency text,
  last_checked_at timestamptz,
  last_error text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create index if not exists tenant_providers_tenant_idx
  on public.tenant_providers(tenant_id, priority);

-- ============ Staff invites ============
create table if not exists public.tenant_staff_invites (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references public.tenants(id) on delete cascade,
  email text not null,
  role text not null check (role in ('owner','manager','support','order_manager','finance','viewer')),
  status text not null default 'pending' check (status in ('pending','accepted','revoked','expired')),
  token_hash text,                   -- set when email accept flow lands; never store raw token
  invited_by uuid,
  expires_at timestamptz not null default (now() + interval '7 days'),
  created_at timestamptz not null default now()
);
create index if not exists tenant_staff_invites_tenant_idx
  on public.tenant_staff_invites(tenant_id, status);

-- ============ Ticket enhancements ============
alter table public.support_tickets add column if not exists assigned_to uuid;
create table if not exists public.ticket_internal_notes (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references public.tenants(id) on delete cascade,
  ticket_id uuid not null references public.support_tickets(id) on delete cascade,
  author_id uuid not null,
  body text not null,
  created_at timestamptz not null default now()
);
create index if not exists ticket_internal_notes_ticket_idx
  on public.ticket_internal_notes(ticket_id);

-- ============ Customer status / activity ============
alter table public.profiles add column if not exists customer_status text
  not null default 'active' check (customer_status in ('active','suspended'));
alter table public.profiles add column if not exists last_login_at timestamptz;

-- ============ Service overlay extensions ============
alter table public.tenant_services add column if not exists hidden boolean not null default false;
alter table public.tenant_services add column if not exists description text;
alter table public.tenant_services add column if not exists category text;
-- Provider cost per 1000 for margin warnings (populated by provider sync).
alter table public.services add column if not exists provider_cost numeric(14,4);

-- ============ Gateway credential flag (config_encrypted already in 0001) ============
alter table public.tenant_payment_gateways
  add column if not exists has_credentials boolean not null default false;
alter table public.tenant_payment_gateways
  add column if not exists updated_at timestamptz not null default now();

-- ============ Wallet adjustment audit + atomic RPC ============
create table if not exists public.wallet_adjustments (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references public.tenants(id),
  user_id uuid not null,             -- customer whose wallet changed
  actor_id uuid not null,            -- staff/admin who did it
  amount numeric(14,2) not null check (amount <> 0),
  reason text not null check (length(trim(reason)) >= 3),
  balance_after numeric(14,2) not null,
  transaction_id uuid,
  created_at timestamptz not null default now()
);
create index if not exists wallet_adjustments_tenant_idx
  on public.wallet_adjustments(tenant_id, created_at desc);

-- Atomic: membership/role check + wallet row lock + balance update +
-- ledger transaction + adjustment audit, all in one transaction.
-- No untracked balance edits: this RPC is the only adjustment path.
create or replace function public.tenant_wallet_adjust(
  p_tenant_id uuid,
  p_user_id uuid,
  p_amount numeric,
  p_reason text
) returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_actor uuid := auth.uid();
  v_role text;
  v_balance numeric;
  v_new_balance numeric;
  v_tx_id uuid;
begin
  if v_actor is null then
    raise exception 'authentication required';
  end if;
  if p_amount is null or p_amount = 0 then
    raise exception 'adjustment amount must be non-zero';
  end if;
  if p_reason is null or length(trim(p_reason)) < 3 then
    raise exception 'a reason is required for every manual adjustment';
  end if;

  select role into v_role
    from public.tenant_memberships
   where tenant_id = p_tenant_id and user_id = v_actor;
  if not public.is_platform_admin() and (v_role is null or v_role not in ('owner','finance')) then
    raise exception 'access denied';
  end if;

  -- Customer must belong to this tenant.
  if not exists (
    select 1 from public.profiles
     where user_id = p_user_id and tenant_id = p_tenant_id
  ) then
    raise exception 'customer not found in this panel';
  end if;

  select balance into v_balance
    from public.wallets
   where user_id = p_user_id and tenant_id = p_tenant_id
   for update;
  if v_balance is null then
    raise exception 'wallet not found';
  end if;

  v_new_balance := v_balance + p_amount;
  if v_new_balance < 0 then
    raise exception 'insufficient balance for debit adjustment';
  end if;

  update public.wallets
     set balance = v_new_balance, updated_at = now()
   where user_id = p_user_id and tenant_id = p_tenant_id;

  insert into public.transactions
    (tenant_id, user_id, type, amount, balance_after, status, description)
  values
    (p_tenant_id, p_user_id, 'adjustment', p_amount, v_new_balance,
     'completed', 'Manual adjustment: ' || trim(p_reason))
  returning id into v_tx_id;

  insert into public.wallet_adjustments
    (tenant_id, user_id, actor_id, amount, reason, balance_after, transaction_id)
  values
    (p_tenant_id, p_user_id, v_actor, p_amount, trim(p_reason), v_new_balance, v_tx_id);

  insert into public.audit_logs (tenant_id, actor_id, action, entity, entity_id)
  values (p_tenant_id, v_actor, 'wallet.adjust', 'wallets', p_user_id::text);

  return jsonb_build_object('balance_after', v_new_balance, 'transaction_id', v_tx_id);
end;
$$;
revoke all on function public.tenant_wallet_adjust(uuid, uuid, numeric, text) from public;
grant execute on function public.tenant_wallet_adjust(uuid, uuid, numeric, text) to authenticated;

-- ============ RLS on new tables ============
alter table public.tenant_providers enable row level security;
alter table public.tenant_staff_invites enable row level security;
alter table public.ticket_internal_notes enable row level security;
alter table public.wallet_adjustments enable row level security;

-- Tenant members may read their panel's rows; platform admin global.
-- (Granular role enforcement lives in app RBAC + edge functions; writes to
-- provider/gateway secrets go through edge functions with service role.)
create policy tenant_providers_member_read on public.tenant_providers
  for select to authenticated
  using (tenant_id in (select public.current_tenant_ids()) or public.is_platform_admin());
create policy tenant_providers_member_write on public.tenant_providers
  for all to authenticated
  using (tenant_id in (select public.current_tenant_ids()) or public.is_platform_admin())
  with check (tenant_id in (select public.current_tenant_ids()) or public.is_platform_admin());

create policy tenant_staff_invites_member on public.tenant_staff_invites
  for all to authenticated
  using (tenant_id in (select public.current_tenant_ids()) or public.is_platform_admin())
  with check (tenant_id in (select public.current_tenant_ids()) or public.is_platform_admin());

create policy ticket_internal_notes_member on public.ticket_internal_notes
  for all to authenticated
  using (tenant_id in (select public.current_tenant_ids()) or public.is_platform_admin())
  with check (tenant_id in (select public.current_tenant_ids()) or public.is_platform_admin());

create policy wallet_adjustments_member_read on public.wallet_adjustments
  for select to authenticated
  using (tenant_id in (select public.current_tenant_ids()) or public.is_platform_admin());
-- No direct insert policy: rows are written only by tenant_wallet_adjust().

-- Column-level protection: encrypted secrets must never reach the browser,
-- even for tenant members. Edge functions use the service role.
revoke select (api_key_encrypted) on public.tenant_providers from authenticated, anon;
revoke select (config_encrypted) on public.tenant_payment_gateways from authenticated, anon;
revoke select (token_hash) on public.tenant_staff_invites from authenticated, anon;

commit;
