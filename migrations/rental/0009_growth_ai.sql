-- 0009_growth_ai.sql  *** PLAN ONLY — DO NOT APPLY TO PRODUCTION ***
-- Phase 11 (analytics/marketing/affiliate) + Phase 12 groundwork
-- (automation/AI): platform + tenant affiliate programs (separate),
-- tenant coupons extension, loyalty config, notifications center +
-- preferences, marketing campaign recipients, automation job runs,
-- AI draft records. Additive + reversible (0009_growth_ai_rollback.sql).
-- Requires 0001+0002 (tenants, platform_affiliates, coupons, loyalty_*,
-- marketing_campaigns, current_tenant_ids(), is_platform_admin()).
-- Money rules: commission rows are created ONLY by service-role edge
-- functions after verified payment (subscription webhook for platform,
-- deposit/order credit for tenant); unique source reference makes
-- creation idempotent; refunds claw back, never delete.
begin;

-- ============ Platform affiliate extensions ============
alter table public.platform_affiliates
  add column if not exists is_active boolean not null default true,
  add column if not exists attribution_window_days int not null default 30,
  add column if not exists min_payout numeric(12,2) not null default 500,
  add column if not exists hold_days int not null default 14;

create table if not exists public.affiliate_clicks (
  id uuid primary key default gen_random_uuid(),
  scope text not null check (scope in ('platform','tenant')),
  tenant_id uuid references public.tenants(id),
  code text not null,
  visitor_hash text,               -- hashed, never raw IP/UA stored long-term
  clicked_at timestamptz not null default now(),
  check ((scope='tenant') = (tenant_id is not null))
);
create index if not exists affiliate_clicks_code_idx
  on public.affiliate_clicks(scope, code, clicked_at desc);

create table if not exists public.affiliate_referrals (
  id uuid primary key default gen_random_uuid(),
  scope text not null check (scope in ('platform','tenant')),
  tenant_id uuid references public.tenants(id),
  affiliate_user_id uuid not null,
  referred_user_id uuid not null,
  code text not null,
  clicked_at timestamptz not null,
  signed_up_at timestamptz,
  status text not null default 'clicked'
    check (status in ('clicked','signed_up','converted','rejected')),
  created_at timestamptz not null default now(),
  check (affiliate_user_id <> referred_user_id),  -- anti-self-referral
  check ((scope='tenant') = (tenant_id is not null)),
  unique (scope, tenant_id, referred_user_id)      -- first attribution wins
);

-- Payout requests shared shape; tenant_id null = platform program.
create table if not exists public.affiliate_payout_requests (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid references public.tenants(id),
  affiliate_user_id uuid not null,
  amount numeric(12,2) not null check (amount > 0),
  currency text not null default 'INR',
  method text not null default 'bank',
  destination_masked text,         -- masked only; full details server-side
  status text not null default 'pending'
    check (status in ('pending','approved','paid','rejected')),
  reviewed_by uuid, reviewed_at timestamptz, note text,
  created_at timestamptz not null default now()
);
create index if not exists affiliate_payouts_idx
  on public.affiliate_payout_requests(tenant_id, status, created_at desc);

-- ============ Tenant affiliate program (per panel, isolated) ============
create table if not exists public.tenant_affiliate_configs (
  tenant_id uuid primary key references public.tenants(id),
  enabled boolean not null default false,
  commission_rate numeric(5,2) not null default 0
    check (commission_rate >= 0 and commission_rate <= 100),
  commission_on text not null default 'deposits'
    check (commission_on in ('deposits','orders','both')),
  attribution_window_days int not null default 30,
  min_payout numeric(12,2) not null default 500,
  hold_days int not null default 14,
  updated_at timestamptz not null default now()
);

create table if not exists public.tenant_affiliates (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references public.tenants(id),
  user_id uuid not null,
  code text not null,
  is_active boolean not null default true,
  created_at timestamptz not null default now(),
  unique (tenant_id, user_id),
  unique (tenant_id, code)
);

create table if not exists public.tenant_affiliate_commissions (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references public.tenants(id),
  affiliate_id uuid not null references public.tenant_affiliates(id),
  source_kind text not null check (source_kind in ('deposit','order')),
  source_reference text not null,  -- deposit/order id: idempotency key
  amount numeric(12,2) not null check (amount >= 0),
  status text not null default 'pending'
    check (status in ('pending','approved','paid','rejected','clawed_back')),
  created_at timestamptz not null default now(),
  unique (tenant_id, source_kind, source_reference)
);

-- ============ Tenant coupons extension (deposits/orders/services) ============
alter table public.coupons
  add column if not exists service_id uuid,
  add column if not exists applies_to text not null default 'both'
    check (applies_to in ('deposits','orders','both'));
-- Atomic double-use prevention: one redemption per purchase reference.
create unique index if not exists coupon_redemptions_reference_idx
  on public.coupon_redemptions(reference) where reference is not null;

-- ============ Loyalty config ============
create table if not exists public.loyalty_configs (
  tenant_id uuid primary key references public.tenants(id),
  enabled boolean not null default false,
  points_per_100 numeric(8,2) not null default 1,
  point_value numeric(10,4) not null default 0.1,
  deposit_bonus_percent numeric(5,2) not null default 0
    check (deposit_bonus_percent between 0 and 100),
  cashback_percent numeric(5,2) not null default 0
    check (cashback_percent between 0 and 100),
  tiers jsonb not null default '[]',
  updated_at timestamptz not null default now()
);

-- ============ Notifications center + preferences ============
create table if not exists public.tenant_notifications (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid references public.tenants(id),  -- null = platform notice
  user_id uuid not null,
  category text not null check (category in
    ('order','deposit','payment','ticket','subscription_expiry','domain',
     'provider_error','marketing','security')),
  title text not null, body text not null,
  is_read boolean not null default false,
  dedupe_key text not null unique,  -- idempotent enqueue
  created_at timestamptz not null default now()
);
create index if not exists tenant_notifications_user_idx
  on public.tenant_notifications(user_id, is_read, created_at desc);

create table if not exists public.notification_preferences (
  user_id uuid not null,
  tenant_id uuid references public.tenants(id),
  category text not null,
  in_panel boolean not null default true,
  email boolean not null default true,
  marketing_opt_out boolean not null default false,
  primary key (user_id, tenant_id, category)
);

-- ============ Marketing campaign recipients + stats ============
alter table public.marketing_campaigns
  add column if not exists kind text not null default 'promotion',
  add column if not exists subject text,
  add column if not exists body text,
  add column if not exists updated_at timestamptz not null default now();

create table if not exists public.marketing_campaign_recipients (
  id uuid primary key default gen_random_uuid(),
  campaign_id uuid not null references public.marketing_campaigns(id) on delete cascade,
  tenant_id uuid references public.tenants(id),
  user_id uuid not null,
  email text,
  status text not null default 'queued'
    check (status in ('queued','sent','failed','skipped_opt_out','skipped_no_email')),
  outbox_id uuid,
  sent_at timestamptz,
  created_at timestamptz not null default now(),
  unique (campaign_id, user_id)  -- never send twice to same user per campaign
);

-- ============ Automation jobs dashboard ============
create table if not exists public.automation_job_runs (
  id uuid primary key default gen_random_uuid(),
  job_kind text not null,
  tenant_id uuid references public.tenants(id),
  status text not null check (status in ('running','success','failed')),
  detail jsonb not null default '{}',
  error text,
  started_at timestamptz not null default now(),
  finished_at timestamptz
);
create index if not exists automation_runs_idx
  on public.automation_job_runs(job_kind, started_at desc);

-- ============ AI drafts (human approval required) ============
create table if not exists public.ai_drafts (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid references public.tenants(id),  -- null = platform AI
  created_by uuid not null,
  kind text not null check (kind in ('ticket_reply','announcement','price_suggestion','summary')),
  prompt_summary text,
  draft_text text not null,
  provider text,                   -- null = deterministic template draft
  status text not null default 'draft'
    check (status in ('draft','approved','sent','discarded')),
  approved_by uuid, approved_at timestamptz,
  created_at timestamptz not null default now()
);

-- ============ RLS ============
alter table public.affiliate_clicks enable row level security;
alter table public.affiliate_referrals enable row level security;
alter table public.affiliate_payout_requests enable row level security;
alter table public.tenant_affiliate_configs enable row level security;
alter table public.tenant_affiliates enable row level security;
alter table public.tenant_affiliate_commissions enable row level security;
alter table public.loyalty_configs enable row level security;
alter table public.tenant_notifications enable row level security;
alter table public.notification_preferences enable row level security;
alter table public.marketing_campaign_recipients enable row level security;
alter table public.automation_job_runs enable row level security;
alter table public.ai_drafts enable row level security;

-- Tenant-member read / member write for tenant-owned growth config.
do $$
declare t text;
begin
  foreach t in array array[
    'tenant_affiliate_configs','tenant_affiliates','loyalty_configs']
  loop
    execute format('drop policy if exists %I_member_all on public.%I', t, t);
    execute format(
      'create policy %I_member_all on public.%I for all to authenticated '
      'using (tenant_id in (select public.current_tenant_ids()) or public.is_platform_admin()) '
      'with check (tenant_id in (select public.current_tenant_ids()) or public.is_platform_admin())',
      t, t);
  end loop;
end $$;

-- Commissions: members read own tenant; writes service-role only
-- (no insert/update policy for authenticated = denied by default).
drop policy if exists tenant_commissions_member_read on public.tenant_affiliate_commissions;
create policy tenant_commissions_member_read on public.tenant_affiliate_commissions
  for select to authenticated
  using (tenant_id in (select public.current_tenant_ids()) or public.is_platform_admin());

drop policy if exists payouts_read on public.affiliate_payout_requests;
create policy payouts_read on public.affiliate_payout_requests
  for select to authenticated
  using (affiliate_user_id = auth.uid()
    or (tenant_id is not null and tenant_id in (select public.current_tenant_ids()))
    or public.is_platform_admin());
drop policy if exists payouts_insert on public.affiliate_payout_requests;
create policy payouts_insert on public.affiliate_payout_requests
  for insert to authenticated
  with check (affiliate_user_id = auth.uid() and status = 'pending');

-- Notifications: own rows only; mark-read update on own rows.
drop policy if exists notifications_own_read on public.tenant_notifications;
create policy notifications_own_read on public.tenant_notifications
  for select to authenticated using (user_id = auth.uid());
drop policy if exists notifications_own_update on public.tenant_notifications;
create policy notifications_own_update on public.tenant_notifications
  for update to authenticated
  using (user_id = auth.uid()) with check (user_id = auth.uid());

drop policy if exists notif_prefs_own on public.notification_preferences;
create policy notif_prefs_own on public.notification_preferences
  for all to authenticated
  using (user_id = auth.uid()) with check (user_id = auth.uid());

-- Campaign recipients: tenant members read; dispatch is service-role.
drop policy if exists campaign_recipients_read on public.marketing_campaign_recipients;
create policy campaign_recipients_read on public.marketing_campaign_recipients
  for select to authenticated
  using ((tenant_id is not null and tenant_id in (select public.current_tenant_ids()))
    or public.is_platform_admin());

-- Referrals/clicks: platform admin or owning tenant members read;
-- writes service-role only (tracking endpoint).
drop policy if exists referrals_read on public.affiliate_referrals;
create policy referrals_read on public.affiliate_referrals
  for select to authenticated
  using (affiliate_user_id = auth.uid()
    or (tenant_id is not null and tenant_id in (select public.current_tenant_ids()))
    or public.is_platform_admin());
drop policy if exists clicks_read on public.affiliate_clicks;
create policy clicks_read on public.affiliate_clicks
  for select to authenticated
  using ((tenant_id is not null and tenant_id in (select public.current_tenant_ids()))
    or public.is_platform_admin());

-- Automation runs: platform admin global; tenant members own-tenant rows.
drop policy if exists automation_runs_read on public.automation_job_runs;
create policy automation_runs_read on public.automation_job_runs
  for select to authenticated
  using ((tenant_id is not null and tenant_id in (select public.current_tenant_ids()))
    or public.is_platform_admin());

-- AI drafts: creator + tenant members; platform drafts admin only.
drop policy if exists ai_drafts_read on public.ai_drafts;
create policy ai_drafts_read on public.ai_drafts
  for select to authenticated
  using ((tenant_id is not null and tenant_id in (select public.current_tenant_ids()))
    or public.is_platform_admin());
drop policy if exists ai_drafts_write on public.ai_drafts;
create policy ai_drafts_write on public.ai_drafts
  for insert to authenticated
  with check (created_by = auth.uid()
    and ((tenant_id is not null and tenant_id in (select public.current_tenant_ids()))
      or public.is_platform_admin()));

commit;
