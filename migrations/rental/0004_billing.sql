-- 0004_billing.sql  *** PLAN ONLY — DO NOT APPLY TO PRODUCTION ***
-- Phase 5 billing: checkout sessions, payment attempts, platform
-- notifications, coupon/subscription dunning fields, billing RLS.
-- Additive + reversible (see 0004_billing_rollback.sql).
-- Apply order: 0001 -> 0002 -> 0003 -> 0004, on STAGING (self-hosted
-- Supabase on VPS) first, after DB snapshot + user approval.
-- Activation rule enforced by the edge functions, not this file:
-- a subscription becomes active ONLY on a verified webhook
-- (Razorpay/Stripe HMAC, ZapUPI server re-verification) or an explicit
-- trial / 100%-coupon comped path. Nothing here fakes a payment.
begin;

-- ============ Checkout sessions ============
-- One row per billing-checkout call. tenant_id is null for purpose='new'
-- until the verified webhook provisions the tenant. idempotency_key is
-- client-supplied or server-generated; a repeat with the same key returns
-- the existing session instead of creating a second charge.
create table if not exists public.billing_checkout_sessions (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null,               -- auth.users, the buyer
  tenant_id uuid references public.tenants(id),  -- null until provisioned (new)
  plan_id uuid not null references public.rental_plans(id),
  cycle text not null check (cycle in ('monthly','quarterly','half_yearly','yearly')),
  purpose text not null check (purpose in ('new','renew','upgrade','downgrade')),
  gateway text not null check (gateway in ('zapupi','razorpay','stripe')),
  gateway_ref text,                    -- ZapUPI order_id / Razorpay order id / Stripe session id
  amount numeric(12,2) not null,       -- total payable, computed server-side
  subtotal numeric(12,2) not null,
  discount numeric(12,2) not null default 0,
  coupon_id uuid references public.coupons(id),
  currency text not null default 'INR',
  status text not null default 'pending'
    check (status in ('pending','paid','failed','expired','trial','comped')),
  panel_name text,                     -- purpose='new': requested panel name
  panel_slug text,                     -- purpose='new': requested slug (unique-checked at provision)
  idempotency_key text not null unique,
  expires_at timestamptz not null default (now() + interval '1 hour'),
  metadata jsonb not null default '{}',
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create index if not exists billing_checkout_gateway_ref_idx
  on public.billing_checkout_sessions(gateway, gateway_ref);
create index if not exists billing_checkout_user_idx
  on public.billing_checkout_sessions(user_id, created_at desc);
create index if not exists billing_checkout_tenant_idx
  on public.billing_checkout_sessions(tenant_id, created_at desc);

-- ============ Payment attempts (gateway audit trail) ============
create table if not exists public.payment_attempts (
  id uuid primary key default gen_random_uuid(),
  checkout_session_id uuid references public.billing_checkout_sessions(id),
  subscription_payment_id uuid references public.subscription_payments(id),
  gateway text not null,
  gateway_ref text,
  status text not null default 'pending'
    check (status in ('pending','success','failed','refunded','error')),
  raw_status text,
  error text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create index if not exists payment_attempts_session_idx
  on public.payment_attempts(checkout_session_id, created_at desc);
create index if not exists payment_attempts_gateway_ref_idx
  on public.payment_attempts(gateway, gateway_ref);

-- ============ Platform notifications (in-app + email outbox) ============
-- dedupe_key makes cron/webhook notifications idempotent:
-- e.g. 'sub:<subscription_id>:reminder_3d:2026-12-20'.
-- channel='email' rows are the outbox: status stays 'pending' until an
-- email provider is configured and the cron sends them (never faked sent).
create table if not exists public.platform_notifications (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid references public.tenants(id),
  user_id uuid,                        -- recipient auth.users, when known
  kind text not null,                  -- subscription_activated, renewal_reminder, ...
  title text not null,
  body text not null,
  dedupe_key text not null unique,
  channel text not null default 'in_app' check (channel in ('in_app','email')),
  status text not null default 'pending'
    check (status in ('pending','sent','read','failed')),
  metadata jsonb not null default '{}',
  created_at timestamptz not null default now(),
  sent_at timestamptz,
  read_at timestamptz
);
create index if not exists platform_notifications_user_idx
  on public.platform_notifications(user_id, created_at desc);
create index if not exists platform_notifications_tenant_idx
  on public.platform_notifications(tenant_id, created_at desc);
create index if not exists platform_notifications_outbox_idx
  on public.platform_notifications(channel, status, created_at);

-- ============ Coupons: scheduling / caps ============
alter table public.coupons add column if not exists starts_at timestamptz;
alter table public.coupons add column if not exists per_user_limit int;
alter table public.coupons add column if not exists max_discount numeric(12,2);
alter table public.coupons add column if not exists currency text not null default 'INR';

-- Redemption amount + exactly-once guard: reference is the checkout
-- session id, so a replayed webhook can never redeem twice.
alter table public.coupon_redemptions add column if not exists amount numeric(12,2);
create unique index if not exists coupon_redemptions_coupon_reference_idx
  on public.coupon_redemptions(coupon_id, reference) where reference is not null;
create index if not exists coupon_redemptions_user_idx
  on public.coupon_redemptions(coupon_id, user_id);

-- ============ Payments / invoices: link back to checkout ============
alter table public.subscription_payments
  add column if not exists checkout_session_id uuid
    references public.billing_checkout_sessions(id);
alter table public.subscription_payments
  add column if not exists coupon_id uuid references public.coupons(id);
alter table public.subscription_payments
  add column if not exists discount_amount numeric(12,2) not null default 0;
-- gateway_ref = order/session ref used for webhook lookup;
-- gateway_txn_id (0001) = UTR / payment id / payment_intent.
alter table public.subscription_payments add column if not exists gateway_ref text;
create index if not exists subscription_payments_gateway_ref_idx
  on public.subscription_payments(gateway, gateway_ref);
create index if not exists subscription_payments_checkout_idx
  on public.subscription_payments(checkout_session_id);
create index if not exists subscription_payments_txn_idx
  on public.subscription_payments(gateway, gateway_txn_id);

alter table public.subscription_invoices
  add column if not exists subtotal numeric(12,2);
alter table public.subscription_invoices
  add column if not exists discount_amount numeric(12,2) not null default 0;
alter table public.subscription_invoices
  add column if not exists checkout_session_id uuid
    references public.billing_checkout_sessions(id);

-- purpose='new': invoice/payment rows are created at checkout, BEFORE the
-- tenant exists (provisioning happens on verified payment). tenant_id is
-- backfilled by billing-webhook; rows that never pay keep tenant_id null
-- and are identifiable via checkout_session_id.
alter table public.subscription_payments alter column tenant_id drop not null;
alter table public.subscription_invoices alter column tenant_id drop not null;

-- ============ Subscriptions: dunning / retry state ============
alter table public.subscriptions add column if not exists past_due_since timestamptz;
alter table public.subscriptions add column if not exists dunning_stage int not null default 0;
alter table public.subscriptions add column if not exists last_reminder_at timestamptz;
alter table public.subscriptions add column if not exists next_retry_at timestamptz;
create index if not exists subscriptions_period_end_idx
  on public.subscriptions(status, current_period_end);
create index if not exists subscriptions_trial_end_idx
  on public.subscriptions(status, trial_ends_at);
create index if not exists subscriptions_grace_end_idx
  on public.subscriptions(status, grace_ends_at);

-- ============ Atomic coupon redemption (service-role only) ============
-- Locks the coupon row, checks the exactly-once reference and the usage
-- limit, inserts the redemption and increments used_count in one
-- transaction. Returns true only when THIS call redeemed the coupon.
create or replace function public.redeem_coupon_atomic(
  p_coupon_id uuid,
  p_tenant_id uuid,
  p_user_id uuid,
  p_reference text,
  p_amount numeric
) returns boolean
language plpgsql
security definer
set search_path = public
as $$
declare
  v_coupon public.coupons%rowtype;
begin
  select * into v_coupon from public.coupons where id = p_coupon_id for update;
  if not found then return false; end if;
  if exists (
    select 1 from public.coupon_redemptions
    where coupon_id = p_coupon_id and reference = p_reference
  ) then
    return false;  -- already redeemed for this checkout (webhook replay)
  end if;
  if v_coupon.usage_limit is not null and v_coupon.used_count >= v_coupon.usage_limit then
    return false;  -- limit hit between checkout and payment; caller logs it
  end if;
  insert into public.coupon_redemptions (coupon_id, tenant_id, user_id, reference, amount)
  values (p_coupon_id, p_tenant_id, p_user_id, p_reference, p_amount);
  update public.coupons set used_count = used_count + 1 where id = p_coupon_id;
  return true;
end;
$$;
revoke all on function public.redeem_coupon_atomic(uuid, uuid, uuid, text, numeric) from public;
revoke all on function public.redeem_coupon_atomic(uuid, uuid, uuid, text, numeric) from anon;
revoke all on function public.redeem_coupon_atomic(uuid, uuid, uuid, text, numeric) from authenticated;
-- service_role (edge functions) bypasses RLS and may execute.

-- ============ RLS ============
-- Helpers current_tenant_ids() / is_platform_admin() come from 0002.
-- Writes to billing tables happen via edge functions (service role) or
-- platform admin; tenant members only READ their own billing records.
alter table public.billing_checkout_sessions enable row level security;
alter table public.payment_attempts enable row level security;
alter table public.platform_notifications enable row level security;
-- coupons / coupon_redemptions / subscription_* already RLS-enabled in 0001.

-- Checkout sessions: buyer reads own; platform admin full.
drop policy if exists billing_checkout_own_read on public.billing_checkout_sessions;
create policy billing_checkout_own_read on public.billing_checkout_sessions
  for select to authenticated
  using (user_id = auth.uid() or public.is_platform_admin());
drop policy if exists billing_checkout_platform_write on public.billing_checkout_sessions;
create policy billing_checkout_platform_write on public.billing_checkout_sessions
  for all to authenticated
  using (public.is_platform_admin()) with check (public.is_platform_admin());

-- Payment attempts: gateway internals, platform admin only.
drop policy if exists payment_attempts_platform_only on public.payment_attempts;
create policy payment_attempts_platform_only on public.payment_attempts
  for all to authenticated
  using (public.is_platform_admin()) with check (public.is_platform_admin());

-- Notifications: recipient / tenant members read; platform admin full.
drop policy if exists platform_notifications_read on public.platform_notifications;
create policy platform_notifications_read on public.platform_notifications
  for select to authenticated
  using (
    user_id = auth.uid()
    or tenant_id in (select public.current_tenant_ids())
    or public.is_platform_admin()
  );
drop policy if exists platform_notifications_platform_write on public.platform_notifications;
create policy platform_notifications_platform_write on public.platform_notifications
  for all to authenticated
  using (public.is_platform_admin()) with check (public.is_platform_admin());

-- Invoices/payments: replace 0002 platform-only with member-read
-- (Phase 5 billing UI) + platform write. Service-role writes unaffected.
drop policy if exists subscription_invoices_platform_only on public.subscription_invoices;
drop policy if exists subscription_invoices_member_read on public.subscription_invoices;
create policy subscription_invoices_member_read on public.subscription_invoices
  for select to authenticated
  using (tenant_id in (select public.current_tenant_ids()) or public.is_platform_admin());
drop policy if exists subscription_invoices_platform_write on public.subscription_invoices;
create policy subscription_invoices_platform_write on public.subscription_invoices
  for all to authenticated
  using (public.is_platform_admin()) with check (public.is_platform_admin());

drop policy if exists subscription_payments_platform_only on public.subscription_payments;
drop policy if exists subscription_payments_member_read on public.subscription_payments;
create policy subscription_payments_member_read on public.subscription_payments
  for select to authenticated
  using (tenant_id in (select public.current_tenant_ids()) or public.is_platform_admin());
drop policy if exists subscription_payments_platform_write on public.subscription_payments;
create policy subscription_payments_platform_write on public.subscription_payments
  for all to authenticated
  using (public.is_platform_admin()) with check (public.is_platform_admin());

-- Coupons: platform-scope ACTIVE coupons readable by authenticated users
-- (pricing/checkout UI), tenant-scope coupons only by that tenant's
-- members, platform admin full. NOTE: this exposes active platform coupon
-- codes to any logged-in user; if codes must stay secret, drop the
-- platform branch — validation is server-side either way.
drop policy if exists coupons_read on public.coupons;
create policy coupons_read on public.coupons
  for select to authenticated
  using (
    public.is_platform_admin()
    or (scope = 'platform' and is_active
        and (starts_at is null or starts_at <= now())
        and (expires_at is null or expires_at > now()))
    or (scope = 'tenant' and tenant_id in (select public.current_tenant_ids()))
  );
drop policy if exists coupons_platform_write on public.coupons;
create policy coupons_platform_write on public.coupons
  for all to authenticated
  using (public.is_platform_admin()) with check (public.is_platform_admin());

-- Coupon redemptions: own / tenant-member / platform read; writes are
-- service-role (redeem_coupon_atomic) or platform admin.
drop policy if exists coupon_redemptions_read on public.coupon_redemptions;
create policy coupon_redemptions_read on public.coupon_redemptions
  for select to authenticated
  using (
    user_id = auth.uid()
    or tenant_id in (select public.current_tenant_ids())
    or public.is_platform_admin()
  );
drop policy if exists coupon_redemptions_platform_write on public.coupon_redemptions;
create policy coupon_redemptions_platform_write on public.coupon_redemptions
  for all to authenticated
  using (public.is_platform_admin()) with check (public.is_platform_admin());

commit;
