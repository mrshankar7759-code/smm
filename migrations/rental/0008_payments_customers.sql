-- 0008_payments_customers.sql  *** PLAN ONLY — DO NOT APPLY TO PRODUCTION ***
-- Phase 9 (tenant deposit payments/wallets/finance) + Phase 10
-- (customers/staff/support completion): tenant deposits + refunds with
-- idempotent atomic credit/reversal RPCs, deposit invoices, scheduled
-- financial reports, low-balance alerts, email outbox, unified invites
-- (staff + customer, hashed tokens), TOTP secrets + hashed recovery
-- codes, announcements/segments extensions, user sessions, ticket
-- attachments metadata (+ storage bucket plan).
-- Additive + reversible (0008_payments_customers_rollback.sql).
-- Requires 0001+0002 (tenants, current_tenant_ids(), is_platform_admin()),
-- 0006 (tenant_payment_gateways.has_credentials), 0007 (tenant_id on
-- wallets/transactions/profiles).
-- Money rules: platform subscription money (0004) and tenant customer
-- deposit money (this file) are fully separate tables/flows. A wallet is
-- credited ONLY by credit_tenant_deposit_atomic, called by the webhook
-- edge function after gateway signature/re-verification. Browser
-- redirects credit nothing. Refund reversal only after gateway refund.
begin;

-- ============ Tenant deposits (customer -> tenant wallet) ============
create table if not exists public.tenant_deposits (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references public.tenants(id),
  user_id uuid not null,               -- customer (auth.users)
  gateway text not null check (gateway in ('zapupi','razorpay','stripe')),
  amount numeric(14,2) not null check (amount > 0),
  currency text not null default 'INR' check (currency ~ '^[A-Z]{3}$'),
  status text not null default 'pending' check (status in
    ('pending','paid','credited','failed','expired','refund_pending',
     'partially_refunded','refunded')),
  gateway_ref text,                    -- gateway order/session id we look up by
  gateway_txn_id text,                 -- UTR / payment id / payment_intent
  reference text not null unique,      -- our idempotent reference (deposit:<gw>:<txn> once credited)
  refunded_amount numeric(14,2) not null default 0 check (refunded_amount >= 0),
  gateway_fee numeric(14,2),           -- only when gateway actually reports it
  invoice_number text unique,
  failure_reason text,
  credited_at timestamptz,
  failed_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  check (refunded_amount <= amount)
);
create index if not exists tenant_deposits_tenant_idx
  on public.tenant_deposits(tenant_id, created_at desc);
create index if not exists tenant_deposits_user_idx
  on public.tenant_deposits(tenant_id, user_id, created_at desc);
create index if not exists tenant_deposits_gateway_ref_idx
  on public.tenant_deposits(gateway, gateway_ref) where gateway_ref is not null;
create unique index if not exists tenant_deposits_gateway_txn_idx
  on public.tenant_deposits(tenant_id, gateway, gateway_txn_id)
  where gateway_txn_id is not null;

create table if not exists public.deposit_refunds (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references public.tenants(id),
  deposit_id uuid not null references public.tenant_deposits(id),
  amount numeric(14,2) not null check (amount > 0),
  gateway_refund_id text,
  reference text not null unique,      -- refund:<gw>:<gateway_refund_id> idempotent
  status text not null default 'pending' check (status in
    ('pending','gateway_refunded','wallet_reversed','failed','manual_confirmed')),
  reason text,
  created_by uuid,                     -- staff who initiated (null = webhook)
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create index if not exists deposit_refunds_deposit_idx
  on public.deposit_refunds(deposit_id, created_at desc);

-- Atomic deposit credit: deposit row lock + status/reference dedupe +
-- wallet credit + signed ledger entry + invoice number, one transaction.
-- Called ONLY by tenant-deposit-webhook (service role) after verified
-- gateway event with amount/currency/tenant already matched in code;
-- re-checked here against the stored deposit row (defence in depth).
create or replace function public.credit_tenant_deposit_atomic(
  p_deposit_id uuid,
  p_gateway_txn_id text,
  p_reference text,
  p_amount numeric default null,
  p_currency text default null
) returns jsonb
language plpgsql security definer set search_path = public as $$
declare
  v_dep public.tenant_deposits%rowtype;
  v_balance numeric;
  v_new numeric;
  v_invoice text;
begin
  if p_reference is null or btrim(p_reference) = '' then
    return jsonb_build_object('ok',false,'error','Deposit reference required');
  end if;
  select * into v_dep from public.tenant_deposits
   where id = p_deposit_id for update;
  if not found then
    return jsonb_build_object('ok',false,'error','Deposit not found');
  end if;
  -- Idempotent replay: already credited (same or any reference) = no-op.
  if v_dep.status in ('credited','partially_refunded','refunded','refund_pending') then
    return jsonb_build_object('ok',true,'credited',0,'replayed',true,
      'status',v_dep.status);
  end if;
  if v_dep.status in ('failed','expired') then
    return jsonb_build_object('ok',false,'error','Deposit is not payable',
      'status',v_dep.status);
  end if;
  if p_amount is not null and round(p_amount,2) <> round(v_dep.amount,2) then
    return jsonb_build_object('ok',false,'error','Amount mismatch');
  end if;
  if p_currency is not null and upper(p_currency) <> v_dep.currency then
    return jsonb_build_object('ok',false,'error','Currency mismatch');
  end if;
  if exists (select 1 from public.transactions
              where payment_reference = p_reference) then
    return jsonb_build_object('ok',true,'credited',0,'replayed',true);
  end if;

  insert into public.wallets (user_id, tenant_id, balance, total_deposited, total_spent)
  values (v_dep.user_id, v_dep.tenant_id, 0, 0, 0)
  on conflict do nothing;
  select balance into v_balance from public.wallets
   where user_id = v_dep.user_id and tenant_id = v_dep.tenant_id for update;
  if v_balance is null then
    return jsonb_build_object('ok',false,'error','Wallet not found');
  end if;
  v_new := round(v_balance + v_dep.amount, 2);
  update public.wallets
     set balance = v_new,
         total_deposited = coalesce(total_deposited,0) + v_dep.amount,
         updated_at = now()
   where user_id = v_dep.user_id and tenant_id = v_dep.tenant_id;

  v_invoice := coalesce(v_dep.invoice_number,
    'DEP-' || to_char(now(),'YYYYMM') || '-' ||
    upper(substr(replace(v_dep.id::text,'-',''),1,8)));
  update public.tenant_deposits
     set status = 'credited',
         gateway_txn_id = coalesce(p_gateway_txn_id, gateway_txn_id),
         reference = p_reference,
         invoice_number = v_invoice,
         credited_at = now(), updated_at = now()
   where id = v_dep.id;

  insert into public.transactions
    (tenant_id,user_id,type,amount,balance_after,status,
     payment_method,payment_reference,description)
  values (v_dep.tenant_id, v_dep.user_id, 'deposit', v_dep.amount, v_new,
          'completed', v_dep.gateway, p_reference,
          'Deposit via ' || v_dep.gateway || ' • ' || v_invoice);

  return jsonb_build_object('ok',true,'credited',v_dep.amount,
    'new_balance',v_new,'invoice_number',v_invoice);
end $$;
revoke all on function public.credit_tenant_deposit_atomic(uuid,text,text,numeric,text)
  from public, anon, authenticated;
grant execute on function public.credit_tenant_deposit_atomic(uuid,text,text,numeric,text)
  to service_role;

-- Atomic wallet reversal for a gateway refund that ALREADY succeeded
-- (or a verified refund webhook). Reference-deduped, cumulative-capped at
-- deposit amount, wallet may never go negative. Ledger type
-- 'deposit_refund' (negative) is distinct from order 'refund' so revenue
-- (charges - order refunds) is never distorted by deposit returns.
create or replace function public.reverse_tenant_deposit_atomic(
  p_deposit_id uuid,
  p_amount numeric,
  p_reference text,
  p_gateway_refund_id text default null,
  p_reason text default null,
  p_created_by uuid default null
) returns jsonb
language plpgsql security definer set search_path = public as $$
declare
  v_dep public.tenant_deposits%rowtype;
  v_amount numeric;
  v_balance numeric;
  v_new numeric;
  v_refunded numeric;
  v_status text;
begin
  if p_reference is null or btrim(p_reference) = '' then
    return jsonb_build_object('ok',false,'error','Refund reference required');
  end if;
  if exists (select 1 from public.deposit_refunds where reference = p_reference)
     or exists (select 1 from public.transactions where payment_reference = p_reference) then
    return jsonb_build_object('ok',true,'reversed',0,'replayed',true);
  end if;
  select * into v_dep from public.tenant_deposits
   where id = p_deposit_id for update;
  if not found then
    return jsonb_build_object('ok',false,'error','Deposit not found');
  end if;
  if v_dep.status not in ('credited','partially_refunded','refund_pending') then
    return jsonb_build_object('ok',false,'error','Deposit is not refundable',
      'status',v_dep.status);
  end if;
  v_amount := round(least(coalesce(p_amount,0),
    v_dep.amount - v_dep.refunded_amount), 2);
  if v_amount <= 0 then
    return jsonb_build_object('ok',true,'reversed',0);
  end if;
  select balance into v_balance from public.wallets
   where user_id = v_dep.user_id and tenant_id = v_dep.tenant_id for update;
  if v_balance is null then
    return jsonb_build_object('ok',false,'error','Wallet not found');
  end if;
  if v_balance < v_amount then
    return jsonb_build_object('ok',false,
      'error','Insufficient wallet balance for reversal',
      'balance',v_balance,'requested',v_amount);
  end if;
  v_new := round(v_balance - v_amount, 2);
  update public.wallets set balance = v_new, updated_at = now()
   where user_id = v_dep.user_id and tenant_id = v_dep.tenant_id;

  v_refunded := round(v_dep.refunded_amount + v_amount, 2);
  v_status := case when v_refunded >= v_dep.amount
                   then 'refunded' else 'partially_refunded' end;
  update public.tenant_deposits
     set refunded_amount = v_refunded, status = v_status, updated_at = now()
   where id = v_dep.id;

  insert into public.deposit_refunds
    (tenant_id,deposit_id,amount,gateway_refund_id,reference,status,reason,created_by)
  values (v_dep.tenant_id, v_dep.id, v_amount, p_gateway_refund_id,
          p_reference, 'wallet_reversed', p_reason, p_created_by)
  on conflict (reference) do nothing;

  insert into public.transactions
    (tenant_id,user_id,type,amount,balance_after,status,
     payment_method,payment_reference,description)
  values (v_dep.tenant_id, v_dep.user_id, 'deposit_refund', -v_amount, v_new,
          'completed', v_dep.gateway, p_reference,
          coalesce(p_reason,'Deposit refund') ||
          coalesce(' • ' || v_dep.invoice_number,''));

  return jsonb_build_object('ok',true,'reversed',v_amount,
    'new_balance',v_new,'status',v_status,'refunded_amount',v_refunded);
end $$;
revoke all on function public.reverse_tenant_deposit_atomic(uuid,numeric,text,text,text,uuid)
  from public, anon, authenticated;
grant execute on function public.reverse_tenant_deposit_atomic(uuid,numeric,text,text,text,uuid)
  to service_role;

-- ============ Scheduled financial reports + low-balance alerts ============
create table if not exists public.scheduled_reports (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references public.tenants(id) on delete cascade,
  name text not null,
  frequency text not null check (frequency in ('daily','weekly','monthly')),
  hour_utc int not null default 3 check (hour_utc between 0 and 23),
  recipients text[] not null default '{}',
  is_active boolean not null default true,
  last_run_at timestamptz,
  created_by uuid,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create table if not exists public.scheduled_report_runs (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references public.tenants(id) on delete cascade,
  scheduled_report_id uuid not null references public.scheduled_reports(id) on delete cascade,
  period_start timestamptz not null,
  period_end timestamptz not null,
  summary jsonb not null default '{}',   -- computed snapshot, never invented
  status text not null default 'generated'
    check (status in ('generated','emailed','email_pending','failed')),
  created_at timestamptz not null default now(),
  unique (scheduled_report_id, period_start, period_end)
);
create table if not exists public.tenant_wallet_alert_settings (
  tenant_id uuid primary key references public.tenants(id) on delete cascade,
  threshold numeric(14,2) check (threshold is null or threshold >= 0),
  cooldown_hours int not null default 24 check (cooldown_hours between 1 and 720),
  enabled boolean not null default false,
  updated_at timestamptz not null default now()
);
create table if not exists public.wallet_low_balance_alerts (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references public.tenants(id) on delete cascade,
  user_id uuid not null,
  balance numeric(14,2) not null,
  threshold numeric(14,2) not null,
  created_at timestamptz not null default now()
);
create index if not exists wallet_low_balance_alerts_idx
  on public.wallet_low_balance_alerts(tenant_id, user_id, created_at desc);

-- ============ Email outbox (provider interface; not-live until configured) ============
create table if not exists public.email_outbox (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid references public.tenants(id) on delete cascade,  -- null = platform
  user_id uuid,
  to_email text not null,
  template text not null,
  payload jsonb not null default '{}',
  dedupe_key text unique,
  status text not null default 'queued'
    check (status in ('queued','sending','sent','failed','dead')),
  attempts int not null default 0,
  last_error text,
  next_attempt_at timestamptz not null default now(),
  created_at timestamptz not null default now(),
  sent_at timestamptz
);
create index if not exists email_outbox_due_idx
  on public.email_outbox(status, next_attempt_at) where status in ('queued','failed');

-- ============ Unified invites: staff + customer (hashed token only) ============
create table if not exists public.tenant_invites (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references public.tenants(id) on delete cascade,
  kind text not null check (kind in ('staff','customer')),
  email text not null,
  role text check (role in ('owner','manager','support','order_manager','finance','viewer')),
  token_hash text not null unique,     -- sha256 hex; raw token shown once, never stored
  status text not null default 'pending'
    check (status in ('pending','accepted','revoked','expired')),
  invited_by uuid,
  expires_at timestamptz not null default (now() + interval '7 days'),
  accepted_by uuid,
  accepted_at timestamptz,
  created_at timestamptz not null default now(),
  check (kind = 'customer' or role is not null)
);
create index if not exists tenant_invites_tenant_idx
  on public.tenant_invites(tenant_id, status, created_at desc);

-- ============ 2FA: TOTP secret (encrypted) + hashed recovery codes ============
create table if not exists public.user_totp_secrets (
  user_id uuid primary key,
  secret_encrypted text not null,      -- AES-GCM v1:... ; never selected to browser
  enabled_at timestamptz,              -- null = enrollment pending confirmation
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create table if not exists public.user_recovery_codes (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null,
  salt text not null,
  code_hash text not null,             -- sha256(salt || normalized code)
  used_at timestamptz,
  created_at timestamptz not null default now()
);
create index if not exists user_recovery_codes_user_idx
  on public.user_recovery_codes(user_id) where used_at is null;

-- ============ Announcements / segments extensions (0001 tables) ============
alter table public.announcements add column if not exists audience text
  not null default 'all' check (audience in ('all','customer','staff'));
alter table public.announcements add column if not exists segment_id uuid
  references public.customer_segments(id) on delete set null;
alter table public.announcements add column if not exists starts_at timestamptz;
alter table public.announcements add column if not exists ends_at timestamptz;
alter table public.announcements add column if not exists created_by uuid;
alter table public.announcements add column if not exists updated_at timestamptz
  not null default now();
alter table public.customer_segments add column if not exists description text;
alter table public.customer_segments add column if not exists is_active boolean
  not null default true;
alter table public.customer_segments add column if not exists created_by uuid;
alter table public.customer_segments add column if not exists created_at timestamptz
  not null default now();
alter table public.customer_segments add column if not exists updated_at timestamptz
  not null default now();
-- Maintenance message lives in tenant_settings.settings jsonb
-- ('maintenance_message'); maintenance_mode boolean already in 0001.

-- ============ Sessions (login_history already in 0001) ============
create table if not exists public.user_sessions (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null,
  tenant_id uuid references public.tenants(id) on delete set null,
  device_label text,
  ip inet,
  user_agent text,
  created_at timestamptz not null default now(),
  last_seen_at timestamptz not null default now(),
  revoked_at timestamptz
);
create index if not exists user_sessions_user_idx
  on public.user_sessions(user_id, last_seen_at desc);

-- ============ Ticket attachments (metadata; storage bucket plan) ============
create table if not exists public.ticket_attachments (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references public.tenants(id) on delete cascade,
  ticket_id uuid not null references public.support_tickets(id) on delete cascade,
  uploader_id uuid not null,
  file_name text not null,
  mime_type text not null,
  size_bytes bigint not null check (size_bytes > 0 and size_bytes <= 10485760),
  storage_path text not null unique,   -- ticket-attachments/<tenant>/<ticket>/<file>
  status text not null default 'pending'
    check (status in ('pending','uploaded','rejected','deleted')),
  created_at timestamptz not null default now()
);
-- Existing app migration already created ticket_attachments with a legacy
-- shape (user_id/file_path/file_size, no tenant_id). Extend additively.
alter table public.ticket_attachments
  add column if not exists tenant_id uuid references public.tenants(id) on delete cascade,
  add column if not exists uploader_id uuid,
  add column if not exists size_bytes bigint
    check (size_bytes is null or (size_bytes > 0 and size_bytes <= 10485760)),
  add column if not exists storage_path text,
  add column if not exists status text not null default 'pending'
    check (status in ('pending','uploaded','rejected','deleted'));
create unique index if not exists ticket_attachments_storage_path_key
  on public.ticket_attachments(storage_path) where storage_path is not null;
create index if not exists ticket_attachments_ticket_idx
  on public.ticket_attachments(ticket_id, created_at);
-- Storage bucket: created only when the storage schema exists (VPS slim
-- stack may omit Storage; then attachments stay honestly setup-pending
-- and ticket-attachment function returns 503 — never fake success).
do $$
begin
  if exists (select 1 from information_schema.tables
              where table_schema = 'storage' and table_name = 'buckets') then
    insert into storage.buckets (id, name, public)
    values ('ticket-attachments', 'ticket-attachments', false)
    on conflict (id) do nothing;
  end if;
end $$;

-- ============ RLS ============
-- Member-read for tenant business rows; money writes service-role only
-- (edge functions/RPCs). Secrets tables: no authenticated access at all.
do $$
declare t text;
begin
  foreach t in array array[
    'tenant_deposits','deposit_refunds','scheduled_reports',
    'scheduled_report_runs','tenant_wallet_alert_settings',
    'wallet_low_balance_alerts','tenant_invites','ticket_attachments']
  loop
    execute format('alter table public.%I enable row level security', t);
    execute format(
      'create policy %I on public.%I for select to authenticated '
      'using (tenant_id in (select public.current_tenant_ids()) '
      'or public.is_platform_admin())', t || '_member_read', t);
  end loop;
end $$;
-- Customer reads own deposits even without staff membership.
create policy tenant_deposits_own_read on public.tenant_deposits
  for select to authenticated using (user_id = auth.uid());
-- Tenant staff manage scheduled reports / alert settings / segments /
-- announcements for their panel (granular role checks in app + edge fns).
create policy scheduled_reports_member_write on public.scheduled_reports
  for all to authenticated
  using (tenant_id in (select public.current_tenant_ids()) or public.is_platform_admin())
  with check (tenant_id in (select public.current_tenant_ids()) or public.is_platform_admin());
create policy tenant_wallet_alert_settings_member_write
  on public.tenant_wallet_alert_settings
  for all to authenticated
  using (tenant_id in (select public.current_tenant_ids()) or public.is_platform_admin())
  with check (tenant_id in (select public.current_tenant_ids()) or public.is_platform_admin());
alter table public.customer_segments enable row level security;
create policy customer_segments_member_all on public.customer_segments
  for all to authenticated
  using (tenant_id in (select public.current_tenant_ids()) or public.is_platform_admin())
  with check (tenant_id in (select public.current_tenant_ids()) or public.is_platform_admin());
alter table public.announcements enable row level security;
create policy announcements_read on public.announcements
  for select to authenticated
  using (tenant_id is null
         or tenant_id in (select public.current_tenant_ids())
         or public.is_platform_admin());
create policy announcements_tenant_write on public.announcements
  for all to authenticated
  using ((tenant_id is not null
          and tenant_id in (select public.current_tenant_ids()))
         or public.is_platform_admin())
  with check ((tenant_id is not null
               and tenant_id in (select public.current_tenant_ids()))
              or public.is_platform_admin());
-- Outbox / TOTP / recovery: service-role only (RLS on, no policies).
alter table public.email_outbox enable row level security;
alter table public.user_totp_secrets enable row level security;
alter table public.user_recovery_codes enable row level security;
revoke all on public.user_totp_secrets from anon, authenticated;
revoke all on public.user_recovery_codes from anon, authenticated;
revoke all on public.email_outbox from anon, authenticated;
-- Sessions + login history: own rows read; platform admin global.
alter table public.user_sessions enable row level security;
create policy user_sessions_own_read on public.user_sessions
  for select to authenticated
  using (user_id = auth.uid() or public.is_platform_admin());
create policy user_sessions_own_revoke on public.user_sessions
  for update to authenticated
  using (user_id = auth.uid() or public.is_platform_admin())
  with check (user_id = auth.uid() or public.is_platform_admin());
alter table public.login_history enable row level security;
create policy login_history_own_read on public.login_history
  for select to authenticated
  using (user_id = auth.uid()
         or tenant_id in (select public.current_tenant_ids())
         or public.is_platform_admin());

commit;
