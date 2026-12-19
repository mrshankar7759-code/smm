-- 0007_tenant_orders.sql  *** PLAN ONLY — DO NOT APPLY TO PRODUCTION ***
-- Phase 8: service/provider/order integration completion.
--   * tenant_id completion + default-tenant backfill for the engine
--     tables (orders, transactions, profiles, services, wallets,
--     api_keys, api_request_logs, notifications, drip_run_logs)
--   * order idempotency keys unique per tenant (completes 0001)
--   * tenant order/provider fields (order_kind, comments, usernames,
--     mass_items, tenant_provider_id, request_fingerprint)
--   * tenant_provider_services mapping (which tenant provider fulfils
--     which service, at what synced cost) — written by
--     tenant-provider-sync, read by tenant order placement
--   * provider_sync_logs + tenant_margin_settings (margin protection /
--     low-balance / sync interval) + tenant_job_runs (cron run claims)
--   * tenant API keys: existing api_keys already stores only
--     SHA-256(key) in key_hash; this adds tenant scoping completion,
--     scopes/rate-limit/expiry fields and tenant_api_usage rollups
-- Additive + reversible (0007_tenant_orders_rollback.sql). Apply on VPS
-- staging first, after snapshot. Requires 0001 + 0002 + 0006.
-- NOT applied by the run that wrote this file.
begin;

-- ============ Default tenant (idempotent; created by 0001) ============
insert into public.tenants (slug, name, status, is_default)
values ('default', 'RussianSMMPanel (existing panel)', 'active', true)
on conflict (slug) do nothing;

-- ============ tenant_id completion on engine tables ============
-- 0001 added nullable tenant_id to most of these; drip_run_logs was not
-- in that list. `if not exists` makes this safe to run after 0001.
do $$
declare t text;
begin
  foreach t in array array['profiles','wallets','transactions','services',
    'orders','api_keys','api_request_logs','notifications','drip_run_logs']
  loop
    execute format(
      'alter table public.%I add column if not exists tenant_id uuid references public.tenants(id)', t);
    execute format(
      'create index if not exists %I on public.%I(tenant_id)', t || '_tenant_idx', t);
  end loop;
end $$;

-- Backfill order matters: profiles first (source of truth for a
-- customer's tenant), then rows that can inherit from a parent row,
-- then everything still null belongs to the pre-rental default tenant.
do $$
declare d uuid;
begin
  select id into d from public.tenants where slug = 'default';

  update public.profiles set tenant_id = d where tenant_id is null;

  update public.wallets w set tenant_id = p.tenant_id
    from public.profiles p
   where w.tenant_id is null and p.user_id = w.user_id;
  update public.transactions tx set tenant_id = p.tenant_id
    from public.profiles p
   where tx.tenant_id is null and p.user_id = tx.user_id;
  update public.orders o set tenant_id = p.tenant_id
    from public.profiles p
   where o.tenant_id is null and p.user_id = o.user_id;
  update public.api_keys k set tenant_id = p.tenant_id
    from public.profiles p
   where k.tenant_id is null and p.user_id = k.user_id;
  update public.notifications n set tenant_id = p.tenant_id
    from public.profiles p
   where n.tenant_id is null and p.user_id = n.user_id;
  update public.api_request_logs l set tenant_id = k.tenant_id
    from public.api_keys k
   where l.tenant_id is null and k.id = l.api_key_id;
  update public.drip_run_logs r set tenant_id = o.tenant_id
    from public.orders o
   where r.tenant_id is null and o.id = r.order_id;

  -- Platform catalogue rows (no owning tenant yet) = default tenant.
  update public.services set tenant_id = d where tenant_id is null;

  -- Anything still null is pre-rental single-tenant data.
  update public.wallets set tenant_id = d where tenant_id is null;
  update public.transactions set tenant_id = d where tenant_id is null;
  update public.orders set tenant_id = d where tenant_id is null;
  update public.api_keys set tenant_id = d where tenant_id is null;
  update public.api_request_logs set tenant_id = d where tenant_id is null;
  update public.notifications set tenant_id = d where tenant_id is null;
  update public.drip_run_logs set tenant_id = d where tenant_id is null;
end $$;
-- NOTE: SET NOT NULL on these tenant_id columns is deliberately NOT done
-- here (same rule as 0001): the flag-OFF legacy app still inserts rows
-- without tenant_id. Flip to NOT NULL only after every write path
-- resolves tenant server-side and a staging backfill check shows 0 nulls
-- after a full order/payment cycle.

-- Tenant-scoped lookup indexes for the hot paths.
create index if not exists orders_tenant_status_idx
  on public.orders(tenant_id, status, created_at desc);
create index if not exists orders_tenant_user_idx
  on public.orders(tenant_id, user_id, created_at desc);
create index if not exists transactions_tenant_user_idx
  on public.transactions(tenant_id, user_id, created_at desc);
create index if not exists services_tenant_provider_service_idx
  on public.services(tenant_id, provider_service_id)
  where provider_service_id is not null;
create index if not exists profiles_tenant_user_idx
  on public.profiles(tenant_id, user_id);

-- ============ Order idempotency + tenant order/provider fields ============
alter table public.orders add column if not exists idempotency_key text;
alter table public.orders add column if not exists provider_cost numeric(14,4);
-- One idempotency key = one order, per tenant (same key in another
-- tenant is a different order). Partial: legacy rows without a key are
-- unaffected.
create unique index if not exists orders_tenant_idempotency_idx
  on public.orders(tenant_id, idempotency_key)
  where idempotency_key is not null;

alter table public.orders add column if not exists order_kind text
  not null default 'standard'
  check (order_kind in ('standard','drip','custom_comments','mentions','mass'));
alter table public.orders add column if not exists comments text[];
alter table public.orders add column if not exists usernames text[];
alter table public.orders add column if not exists mass_items jsonb;
-- Which tenant provider fulfilled this order (null = global provider).
alter table public.orders add column if not exists tenant_provider_id uuid
  references public.tenant_providers(id);
create index if not exists orders_tenant_provider_idx
  on public.orders(tenant_provider_id, status)
  where tenant_provider_id is not null;
-- Hash of the canonical order request: same idempotency key + different
-- fingerprint = client bug / replay with changed payload -> reject.
alter table public.orders add column if not exists request_fingerprint text;
-- Dispatch claim fields (atomic claim before provider call, mirroring
-- the drip-run claim): prevents double-dispatch on overlapping workers.
alter table public.orders add column if not exists dispatch_claimed_at timestamptz;
alter table public.orders add column if not exists dispatch_attempts int
  not null default 0;

-- ============ Tenant provider <-> service mapping ============
-- Written by tenant-provider-sync on every import/sync; read by tenant
-- order placement to pick the fulfilling provider + current cost.
-- Tenant selling price stays in tenant_services (overlay), never here.
create table if not exists public.tenant_provider_services (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references public.tenants(id) on delete cascade,
  tenant_provider_id uuid not null references public.tenant_providers(id) on delete cascade,
  service_id uuid not null references public.services(id) on delete cascade,
  provider_service_id text not null,
  provider_cost numeric(14,4),
  min_quantity int,
  max_quantity int,
  refill boolean not null default false,
  cancel_allowed boolean not null default false,
  drip_feed_enabled boolean not null default false,
  is_active boolean not null default true,
  last_synced_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique (tenant_id, tenant_provider_id, provider_service_id),
  unique (tenant_id, tenant_provider_id, service_id)
);
create index if not exists tenant_provider_services_service_idx
  on public.tenant_provider_services(tenant_id, service_id, is_active);

-- Provider sync bookkeeping on the provider row itself.
alter table public.tenant_providers add column if not exists last_synced_at timestamptz;
alter table public.tenant_providers add column if not exists low_balance_threshold numeric(14,4);
alter table public.tenant_providers add column if not exists last_balance_alert_at timestamptz;
alter table public.tenant_providers add column if not exists last_balance_alert_level text
  check (last_balance_alert_level in ('low','critical'));

-- ============ Margin / sync settings per tenant ============
-- Defaults mirror DEFAULT_MARGIN_SETTINGS in provider-sync-logic.ts:
-- warn below 10% margin, auto-disable below 0% (loss), suggest price at
-- 20% target margin. auto_disable_below_percent null = never auto-disable.
create table if not exists public.tenant_margin_settings (
  tenant_id uuid primary key references public.tenants(id) on delete cascade,
  warn_margin_percent numeric(6,2) not null default 10
    check (warn_margin_percent >= 0 and warn_margin_percent < 100),
  auto_disable_below_percent numeric(6,2) default 0
    check (auto_disable_below_percent is null
           or (auto_disable_below_percent >= -100 and auto_disable_below_percent < 100)),
  target_margin_percent numeric(6,2) not null default 20
    check (target_margin_percent >= 0 and target_margin_percent < 100),
  low_balance_threshold numeric(14,4)
    check (low_balance_threshold is null or low_balance_threshold >= 0),
  sync_interval_minutes int not null default 360
    check (sync_interval_minutes >= 15),
  updated_at timestamptz not null default now()
);

-- ============ Provider sync logs (tenant-scoped error/result trail) ============
create table if not exists public.provider_sync_logs (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references public.tenants(id) on delete cascade,
  tenant_provider_id uuid references public.tenant_providers(id) on delete set null,
  status text not null check (status in ('success','error')),
  added_count int not null default 0,
  changed_count int not null default 0,
  removed_count int not null default 0,
  unchanged_count int not null default 0,
  price_change_count int not null default 0,
  margin_warning_count int not null default 0,
  auto_disabled_count int not null default 0,
  balance numeric(14,4),
  error_message text,
  detail jsonb not null default '{}',
  started_at timestamptz not null default now(),
  finished_at timestamptz,
  created_at timestamptz not null default now()
);
create index if not exists provider_sync_logs_tenant_idx
  on public.provider_sync_logs(tenant_id, created_at desc);
create index if not exists provider_sync_logs_provider_idx
  on public.provider_sync_logs(tenant_provider_id, created_at desc);

-- ============ Cron job run claims (idempotent windows) ============
create table if not exists public.tenant_job_runs (
  id uuid primary key default gen_random_uuid(),
  job_name text not null,
  run_key text not null unique,  -- e.g. tenant-jobs:2026-12-14T10:20
  status text not null default 'running'
    check (status in ('running','completed','failed')),
  summary jsonb not null default '{}',
  started_at timestamptz not null default now(),
  finished_at timestamptz,
  created_at timestamptz not null default now()
);
create index if not exists tenant_job_runs_job_idx
  on public.tenant_job_runs(job_name, started_at desc);

-- ============ Tenant API keys (hashed) + usage records ============
-- api_keys.key_hash already stores SHA-256(key) only (never the raw
-- key); key_prefix is the non-secret display prefix. This completes
-- tenant scoping and adds scope/limit/expiry controls.
alter table public.api_keys add column if not exists scopes text[]
  not null default array['services','add','status','balance'];
alter table public.api_keys add column if not exists rate_limit_per_minute int
  check (rate_limit_per_minute is null or rate_limit_per_minute > 0);
alter table public.api_keys add column if not exists expires_at timestamptz;
alter table public.api_keys add column if not exists revoked_at timestamptz;
create index if not exists api_keys_tenant_active_idx
  on public.api_keys(tenant_id, is_active);
-- The hash must never reach the browser (frontend inserts it and reads
-- only key_prefix — verified in src/hooks/useApiKeys.ts).
revoke select (key_hash) on public.api_keys from authenticated, anon;

-- Daily usage rollup per tenant/key/action (api_request_logs keeps the
-- raw rows; usage_records from 0001 keeps plan-limit metrics).
create table if not exists public.tenant_api_usage (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references public.tenants(id) on delete cascade,
  api_key_id uuid references public.api_keys(id) on delete set null,
  day date not null default current_date,
  action text not null,
  request_count bigint not null default 0,
  error_count bigint not null default 0,
  updated_at timestamptz not null default now(),
  unique (tenant_id, api_key_id, day, action)
);
create index if not exists tenant_api_usage_tenant_day_idx
  on public.tenant_api_usage(tenant_id, day desc);

-- ============ RLS (consistent with 0002 patterns) ============
alter table public.tenant_provider_services enable row level security;
alter table public.tenant_margin_settings enable row level security;
alter table public.provider_sync_logs enable row level security;
alter table public.tenant_job_runs enable row level security;
alter table public.tenant_api_usage enable row level security;

-- Member-read tables: tenant members see their panel's rows, platform
-- admin global. Writes go through edge functions (service role) except
-- margin settings, which owner/manager may update directly.
drop policy if exists tenant_provider_services_member_read on public.tenant_provider_services;
create policy tenant_provider_services_member_read on public.tenant_provider_services
  for select to authenticated
  using (tenant_id in (select public.current_tenant_ids()) or public.is_platform_admin());

drop policy if exists provider_sync_logs_member_read on public.provider_sync_logs;
create policy provider_sync_logs_member_read on public.provider_sync_logs
  for select to authenticated
  using (tenant_id in (select public.current_tenant_ids()) or public.is_platform_admin());
-- No direct insert/update policy: rows are written by tenant-provider-sync.

drop policy if exists tenant_api_usage_member_read on public.tenant_api_usage;
create policy tenant_api_usage_member_read on public.tenant_api_usage
  for select to authenticated
  using (tenant_id in (select public.current_tenant_ids()) or public.is_platform_admin());

drop policy if exists tenant_margin_settings_member_read on public.tenant_margin_settings;
create policy tenant_margin_settings_member_read on public.tenant_margin_settings
  for select to authenticated
  using (tenant_id in (select public.current_tenant_ids()) or public.is_platform_admin());

drop policy if exists tenant_margin_settings_owner_write on public.tenant_margin_settings;
create policy tenant_margin_settings_owner_write on public.tenant_margin_settings
  for all to authenticated
  using (
    public.is_platform_admin()
    or exists (
      select 1 from public.tenant_memberships m
       where m.tenant_id = tenant_margin_settings.tenant_id
         and m.user_id = auth.uid()
         and m.role in ('owner','manager')
    )
  )
  with check (
    public.is_platform_admin()
    or exists (
      select 1 from public.tenant_memberships m
       where m.tenant_id = tenant_margin_settings.tenant_id
         and m.user_id = auth.uid()
         and m.role in ('owner','manager')
    )
  );

-- Job runs are platform plumbing: platform admin only.
drop policy if exists tenant_job_runs_platform_only on public.tenant_job_runs;
create policy tenant_job_runs_platform_only on public.tenant_job_runs
  for all to authenticated
  using (public.is_platform_admin())
  with check (public.is_platform_admin());

-- NOTE (sketch, deliberately not executed here): tenant-aware policies
-- on the engine tables themselves (orders/transactions/profiles/
-- services/api_keys/notifications/drip_run_logs) replace the current
-- single-tenant policies only in the phase where ALL app reads resolve
-- tenant server-side — rewriting them now would lock out flag-OFF
-- legacy users (same rule as 0001/0002). Target pattern:
--   using (tenant_id in (select public.current_tenant_ids())
--          or public.is_platform_admin()
--          or (tenant_id = <default tenant> and user_id = auth.uid()))
-- with the default-tenant arm removed once legacy traffic is gone.
-- ============ Tenant order RPCs (Phase 8, service_role only) ============
-- place_tenant_order_atomic: overlay pricing recomputed server-side,
-- wallet debit + order + ledger in one transaction, idempotency-key
-- replay/conflict, expected-charge guard (price_changed). Client price
-- is never an input. Non-default tenants require an enabled overlay row.
create or replace function public.place_tenant_order_atomic(
  p_tenant_id uuid, p_user_id uuid, p_service_id uuid, p_link text,
  p_quantity integer, p_chargeable_quantity integer default null,
  p_order_kind text default 'standard', p_comments text default null,
  p_usernames text default null, p_is_drip_feed boolean default false,
  p_drip_runs integer default null, p_drip_interval_minutes integer default null,
  p_drip_quantity_per_run integer default null,
  p_idempotency_key text default null, p_request_fingerprint text default null,
  p_expected_charge numeric default null,
  p_provider_cost_snapshot numeric default null
) returns jsonb language plpgsql security definer set search_path = public as $$
declare
  v_tenant public.tenants%rowtype; v_service public.services%rowtype;
  v_overlay public.tenant_services%rowtype; v_has_overlay boolean;
  v_price numeric; v_min int; v_max int; v_chargeable int;
  v_charge numeric; v_balance numeric; v_spent numeric; v_new numeric;
  v_order_id uuid; v_order_number bigint; v_existing public.orders%rowtype;
  v_rl jsonb;
begin
  if p_tenant_id is null or p_user_id is null then
    return jsonb_build_object('ok',false,'error','Not authenticated','code','auth');
  end if;
  if p_link is null or btrim(p_link)='' then
    return jsonb_build_object('ok',false,'error','Link is required','code','validation');
  end if;
  if p_quantity is null or p_quantity < 1 then
    return jsonb_build_object('ok',false,'error','Invalid quantity','code','validation');
  end if;
  select * into v_tenant from public.tenants where id=p_tenant_id;
  if not found or v_tenant.status not in ('trial','active','grace') then
    return jsonb_build_object('ok',false,'error','Panel is not operational','code','tenant_inactive');
  end if;
  -- Customer must belong to this tenant (profile is source of truth).
  if not exists (select 1 from public.profiles
                  where user_id=p_user_id and tenant_id=p_tenant_id) then
    return jsonb_build_object('ok',false,'error','Customer does not belong to this panel','code','tenant_mismatch');
  end if;
  -- Idempotent replay before any charge.
  if p_idempotency_key is not null then
    select * into v_existing from public.orders
     where tenant_id=p_tenant_id and idempotency_key=p_idempotency_key;
    if found then
      if p_request_fingerprint is not null
         and v_existing.request_fingerprint is distinct from p_request_fingerprint then
        return jsonb_build_object('ok',false,'error','Idempotency key reused with a different request','code','idempotency_conflict');
      end if;
      return jsonb_build_object('ok',true,'replayed',true,
        'order_id',v_existing.id,'order_number',v_existing.order_number,
        'price',v_existing.price);
    end if;
  end if;
  v_rl := public.check_rate_limit('tenant-order:'||p_tenant_id::text||':'||p_user_id::text,30,60);
  if not (v_rl->>'allowed')::boolean then
    return jsonb_build_object('ok',false,'error','Too many orders. Try again shortly.','code','rate_limited');
  end if;
  select * into v_service from public.services where id=p_service_id for share;
  if not found or not coalesce(v_service.is_active,false) then
    return jsonb_build_object('ok',false,'error','Service is not available','code','service_unavailable');
  end if;
  select * into v_overlay from public.tenant_services
   where tenant_id=p_tenant_id and service_id=p_service_id;
  v_has_overlay := found;
  if v_has_overlay and (not v_overlay.enabled or coalesce(v_overlay.hidden,false)) then
    return jsonb_build_object('ok',false,'error','Service is not available','code','service_unavailable');
  end if;
  if not v_has_overlay and not coalesce(v_tenant.is_default,false) then
    return jsonb_build_object('ok',false,'error','Service is not enabled on this panel','code','service_unavailable');
  end if;
  v_price := coalesce(v_overlay.price, v_service.price);
  if v_price is null or v_price < 0 then
    return jsonb_build_object('ok',false,'error','Service price is not configured','code','price_missing');
  end if;
  v_min := coalesce(v_overlay.min_quantity, v_service.min_quantity, 1);
  v_max := coalesce(v_overlay.max_quantity, v_service.max_quantity, 2147483647);
  v_chargeable := coalesce(p_chargeable_quantity, p_quantity);
  if v_chargeable < 1 then
    return jsonb_build_object('ok',false,'error','Invalid quantity','code','validation');
  end if;
  if not (coalesce(p_is_drip_feed,false) and coalesce(p_drip_runs,0) > 1)
     and (p_quantity < v_min or p_quantity > v_max) then
    return jsonb_build_object('ok',false,
      'error','Quantity must be between '||v_min||' and '||v_max,'code','validation');
  end if;
  if coalesce(p_is_drip_feed,false) and coalesce(p_drip_runs,0) > 1 then
    if not coalesce(v_service.drip_feed_enabled,false) then
      return jsonb_build_object('ok',false,'error','Drip feed is not enabled for this service','code','validation');
    end if;
    if coalesce(p_drip_quantity_per_run,0) < v_min
       or coalesce(p_drip_quantity_per_run,0) > v_max then
      return jsonb_build_object('ok',false,'error','Drip quantity per run out of range','code','validation');
    end if;
  end if;
  v_charge := round(v_price * v_chargeable / 1000, 4);
  if p_expected_charge is not null and abs(v_charge - p_expected_charge) > 0.0001 then
    return jsonb_build_object('ok',false,'error','Price changed, please review and retry','code','price_changed','price',v_charge);
  end if;
  select balance,total_spent into v_balance,v_spent from public.wallets
   where user_id=p_user_id and tenant_id=p_tenant_id for update;
  if not found then
    return jsonb_build_object('ok',false,'error','Wallet not found','code','wallet_missing');
  end if;
  if v_balance < v_charge then
    return jsonb_build_object('ok',false,'error','Insufficient balance','code','insufficient_balance');
  end if;
  v_new := v_balance - v_charge;
  update public.wallets set balance=v_new,
    total_spent=coalesce(v_spent,0)+v_charge, updated_at=now()
   where user_id=p_user_id and tenant_id=p_tenant_id;
  insert into public.orders (
    tenant_id,user_id,service_id,link,quantity,price,provider_cost,status,remains,
    is_drip_feed,drip_runs,drip_interval,drip_interval_unit,drip_quantity_per_run,
    idempotency_key,request_fingerprint,order_kind,comments,usernames)
  values (
    p_tenant_id,p_user_id,p_service_id,p_link,p_quantity,v_charge,
    p_provider_cost_snapshot,'pending',p_quantity,
    coalesce(p_is_drip_feed,false),p_drip_runs,p_drip_interval_minutes,
    case when p_drip_interval_minutes is null then null else 'minutes' end,
    p_drip_quantity_per_run,p_idempotency_key,p_request_fingerprint,
    coalesce(p_order_kind,'standard'),
    case when p_comments is null then null else string_to_array(p_comments,E'\n') end,
    case when p_usernames is null then null else string_to_array(p_usernames,E'\n') end)
  returning id,order_number into v_order_id,v_order_number;
  insert into public.transactions (
    tenant_id,user_id,type,amount,balance_after,order_id,description,status,payment_reference)
  values (p_tenant_id,p_user_id,'order',-v_charge,v_new,v_order_id,
    'Order #'||v_order_number,'completed','tenant:order:'||v_order_id::text);
  return jsonb_build_object('ok',true,'order_id',v_order_id,
    'order_number',v_order_number,'new_balance',v_new,'price',v_charge);
exception when unique_violation then
  -- Concurrent same idempotency key: return the winner as a replay.
  select * into v_existing from public.orders
   where tenant_id=p_tenant_id and idempotency_key=p_idempotency_key;
  if found then
    return jsonb_build_object('ok',true,'replayed',true,'order_id',v_existing.id,
      'order_number',v_existing.order_number,'price',v_existing.price);
  end if;
  raise;
end $$;
revoke all on function public.place_tenant_order_atomic(uuid,uuid,uuid,text,integer,integer,text,text,text,boolean,integer,integer,integer,text,text,numeric,numeric) from public,anon,authenticated;
grant execute on function public.place_tenant_order_atomic(uuid,uuid,uuid,text,integer,integer,text,text,text,boolean,integer,integer,integer,text,text,numeric,numeric) to service_role;

-- API-v2 wrapper (tenant-public-api contract): same atomic core.
create or replace function public.place_order_for_tenant(
  p_tenant_id uuid, p_user_id uuid, p_service_id uuid, p_link text,
  p_quantity integer, p_is_drip_feed boolean default false,
  p_drip_runs integer default null, p_drip_interval integer default null,
  p_drip_interval_unit text default null,
  p_drip_quantity_per_run integer default null
) returns jsonb language plpgsql security definer set search_path=public as $$
begin
  return public.place_tenant_order_atomic(
    p_tenant_id,p_user_id,p_service_id,p_link,p_quantity,p_quantity,
    case when coalesce(p_is_drip_feed,false) then 'drip' else 'standard' end,
    null,null,coalesce(p_is_drip_feed,false),p_drip_runs,
    case p_drip_interval_unit when 'hours' then p_drip_interval*60
      when 'days' then p_drip_interval*1440 else p_drip_interval end,
    p_drip_quantity_per_run,null,null,null,null);
end $$;
revoke all on function public.place_order_for_tenant(uuid,uuid,uuid,text,integer,boolean,integer,integer,text,integer) from public,anon,authenticated;
grant execute on function public.place_order_for_tenant(uuid,uuid,uuid,text,integer,boolean,integer,integer,text,integer) to service_role;

-- Atomic tenant dispatch claim / release (single winner, tenant-checked).
create or replace function public.claim_tenant_order_dispatch(
  p_order_id uuid, p_tenant_id uuid
) returns jsonb language plpgsql security definer set search_path=public as $$
declare v_id uuid;
begin
  update public.orders set status='processing',dispatch_claimed_at=now(),
    dispatch_attempts=coalesce(dispatch_attempts,0)+1
   where id=p_order_id and tenant_id=p_tenant_id and provider_order_id is null
     and (status='pending' or (status='processing' and dispatch_claimed_at is null))
  returning id into v_id;
  return jsonb_build_object('ok',true,'claimed',v_id is not null);
end $$;
revoke all on function public.claim_tenant_order_dispatch(uuid,uuid) from public,anon,authenticated;
grant execute on function public.claim_tenant_order_dispatch(uuid,uuid) to service_role;

create or replace function public.release_tenant_order_dispatch(
  p_order_id uuid, p_tenant_id uuid, p_error text default null
) returns jsonb language plpgsql security definer set search_path=public as $$
declare v_id uuid;
begin
  update public.orders set status='pending',dispatch_claimed_at=null,error_message=p_error
   where id=p_order_id and tenant_id=p_tenant_id and provider_order_id is null
  returning id into v_id;
  return jsonb_build_object('ok',v_id is not null,'released',v_id is not null);
end $$;
revoke all on function public.release_tenant_order_dispatch(uuid,uuid,text) from public,anon,authenticated;
grant execute on function public.release_tenant_order_dispatch(uuid,uuid,text) to service_role;

-- Idempotent tenant refund: reference-deduped, capped at price-refunded.
create or replace function public.refund_tenant_order_atomic(
  p_order_id uuid, p_tenant_id uuid, p_amount numeric, p_reason text,
  p_reference text, p_new_status text default null
) returns jsonb language plpgsql security definer set search_path=public as $$
declare v_order public.orders%rowtype; v_amount numeric;
  v_balance numeric; v_new numeric;
begin
  if p_reference is null or btrim(p_reference)='' then
    return jsonb_build_object('ok',false,'error','Refund reference required');
  end if;
  if exists (select 1 from public.transactions where payment_reference=p_reference) then
    return jsonb_build_object('ok',true,'refunded',0,'replayed',true);
  end if;
  select * into v_order from public.orders
   where id=p_order_id and tenant_id=p_tenant_id for update;
  if not found then
    return jsonb_build_object('ok',false,'error','Order not found');
  end if;
  v_amount := round(least(coalesce(p_amount,0),
    v_order.price-coalesce(v_order.refunded_amount,0)),4);
  if v_amount <= 0 then
    return jsonb_build_object('ok',true,'refunded',0);
  end if;
  select balance into v_balance from public.wallets
   where user_id=v_order.user_id and tenant_id=p_tenant_id for update;
  if not found then
    return jsonb_build_object('ok',false,'error','Wallet not found');
  end if;
  v_new := v_balance + v_amount;
  update public.wallets set balance=v_new,updated_at=now()
   where user_id=v_order.user_id and tenant_id=p_tenant_id;
  update public.orders set refunded_amount=coalesce(refunded_amount,0)+v_amount,
    status=coalesce(p_new_status,status),error_message=coalesce(p_reason,error_message)
   where id=p_order_id and tenant_id=p_tenant_id;
  insert into public.transactions (
    tenant_id,user_id,type,amount,balance_after,order_id,description,status,payment_reference)
  values (p_tenant_id,v_order.user_id,'refund',v_amount,v_new,p_order_id,
    coalesce(p_reason,'Refund'),'completed',p_reference);
  return jsonb_build_object('ok',true,'refunded',v_amount,'new_balance',v_new);
end $$;
revoke all on function public.refund_tenant_order_atomic(uuid,uuid,numeric,text,text,text) from public,anon,authenticated;
grant execute on function public.refund_tenant_order_atomic(uuid,uuid,numeric,text,text,text) to service_role;

commit;
