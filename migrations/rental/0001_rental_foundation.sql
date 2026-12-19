-- 0001_rental_foundation.sql  *** PLAN ONLY — DO NOT APPLY TO PRODUCTION ***
-- Additive, reversible. Apply to STAGING first, after DB snapshot + user approval.
-- Existing single-tenant data is preserved via a default tenant backfill.
begin;

create extension if not exists pgcrypto;

-- ============ Tenancy core ============
create table if not exists public.tenants (
  id uuid primary key default gen_random_uuid(),
  slug text not null unique,
  name text not null,
  status text not null default 'trial' check (status in ('trial','active','grace','suspended','cancelled','expired')),
  parent_tenant_id uuid references public.tenants(id),  -- child panels
  theme_slug text,  -- one of existing 11 panel theme slugs; themes themselves untouched
  is_default boolean not null default false,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create table if not exists public.tenant_settings (
  tenant_id uuid primary key references public.tenants(id) on delete cascade,
  brand_name text, logo_url text, currency text default 'INR', language text default 'en',
  seo_title text, seo_description text, maintenance_mode boolean not null default false,
  signup_fields jsonb not null default '[]', settings jsonb not null default '{}',
  updated_at timestamptz not null default now()
);
create table if not exists public.tenant_memberships (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references public.tenants(id) on delete cascade,
  user_id uuid not null,  -- auth.users
  role text not null default 'owner' check (role in ('owner','manager','support','order_manager','finance','viewer')),
  created_at timestamptz not null default now(),
  unique (tenant_id, user_id)
);
create table if not exists public.tenant_roles (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid references public.tenants(id) on delete cascade, -- null = system role template
  name text not null, unique (tenant_id, name)
);
create table if not exists public.tenant_permissions (key text primary key, description text);
create table if not exists public.tenant_role_permissions (
  role_id uuid not null references public.tenant_roles(id) on delete cascade,
  permission_key text not null references public.tenant_permissions(key) on delete cascade,
  primary key (role_id, permission_key)
);

-- ============ Plans & subscriptions (platform billing, separate from tenant deposits) ============
create table if not exists public.rental_plans (
  id uuid primary key default gen_random_uuid(),
  name text not null, is_active boolean not null default true, is_featured boolean not null default false,
  price_monthly numeric(12,2), price_quarterly numeric(12,2),
  price_half_yearly numeric(12,2), price_yearly numeric(12,2),
  trial_days int not null default 0,
  max_orders int, max_customers int, max_staff int, max_domains int,
  storage_mb int, api_daily_limit int, support_level text,
  child_panels boolean not null default false, custom_domain boolean not null default false,
  allowed_themes text[], features jsonb not null default '{}',
  created_at timestamptz not null default now(), updated_at timestamptz not null default now()
);
create table if not exists public.subscriptions (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references public.tenants(id),
  plan_id uuid not null references public.rental_plans(id),
  status text not null default 'trial' check (status in ('trial','active','past_due','grace','suspended','cancelled','expired')),
  current_period_start timestamptz, current_period_end timestamptz,
  trial_ends_at timestamptz, grace_ends_at timestamptz, cancelled_at timestamptz,
  created_at timestamptz not null default now(), updated_at timestamptz not null default now()
);
create index if not exists subscriptions_tenant_idx on public.subscriptions(tenant_id, status);
create table if not exists public.subscription_invoices (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references public.tenants(id),
  subscription_id uuid references public.subscriptions(id),
  amount numeric(12,2) not null, currency text not null default 'INR',
  status text not null default 'open' check (status in ('open','paid','void','refunded')),
  due_at timestamptz, paid_at timestamptz, created_at timestamptz not null default now()
);
create table if not exists public.subscription_payments (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references public.tenants(id),
  invoice_id uuid references public.subscription_invoices(id),
  gateway text not null, gateway_txn_id text, amount numeric(12,2) not null,
  status text not null default 'pending' check (status in ('pending','success','failed','refunded')),
  idempotency_key text not null unique,
  raw_status text, created_at timestamptz not null default now(), verified_at timestamptz
);

-- ============ Domains ============
create table if not exists public.domains (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references public.tenants(id) on delete cascade,
  domain text not null unique,  -- one domain, one tenant, ever (hijack prevention)
  kind text not null check (kind in ('subdomain','custom')),
  verification_token text, verified_at timestamptz,
  dns_status text not null default 'pending', ssl_status text not null default 'pending',
  status text not null default 'pending' check (status in ('pending','active','error','disabled')),
  last_checked_at timestamptz, error_detail text,
  created_at timestamptz not null default now()
);
create index if not exists domains_tenant_idx on public.domains(tenant_id);

-- ============ Tenant commerce overlays ============
create table if not exists public.tenant_services (
  tenant_id uuid not null references public.tenants(id) on delete cascade,
  service_id uuid not null references public.services(id) on delete cascade,
  enabled boolean not null default true, price numeric(14,4),
  min_quantity int, max_quantity int, featured boolean not null default false, sort_order int,
  primary key (tenant_id, service_id)
);
create table if not exists public.tenant_payment_gateways (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references public.tenants(id) on delete cascade,
  gateway text not null,  -- zapupi / razorpay / stripe / usdt_bep20 ...
  enabled boolean not null default false,
  config_encrypted text,  -- encrypted at rest; NEVER returned to frontend
  min_deposit numeric(12,2), max_deposit numeric(12,2), currency text default 'INR',
  created_at timestamptz not null default now(), unique (tenant_id, gateway)
);

-- ============ Support (platform <-> rental, separate from tenant customer tickets) ============
create table if not exists public.platform_tickets (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references public.tenants(id),
  subject text not null, category text, priority text default 'normal',
  status text not null default 'open', assigned_to uuid,
  created_at timestamptz not null default now(), updated_at timestamptz not null default now()
);
create table if not exists public.platform_ticket_replies (
  id uuid primary key default gen_random_uuid(),
  ticket_id uuid not null references public.platform_tickets(id) on delete cascade,
  author_id uuid not null, body text not null, is_internal boolean not null default false,
  created_at timestamptz not null default now()
);

-- ============ Growth: platform affiliate, coupons, loyalty, marketing ============
create table if not exists public.platform_affiliates (
  id uuid primary key default gen_random_uuid(), user_id uuid not null unique,
  code text not null unique, commission_rate numeric(5,2) not null default 0,
  created_at timestamptz not null default now()
);
create table if not exists public.platform_affiliate_commissions (
  id uuid primary key default gen_random_uuid(),
  affiliate_id uuid not null references public.platform_affiliates(id),
  tenant_id uuid references public.tenants(id),
  subscription_payment_id uuid references public.subscription_payments(id),
  amount numeric(12,2) not null,
  status text not null default 'pending' check (status in ('pending','approved','paid','rejected','clawed_back')),
  created_at timestamptz not null default now(),
  unique (subscription_payment_id)  -- no duplicate commission per payment
);
create table if not exists public.coupons (
  id uuid primary key default gen_random_uuid(),
  scope text not null check (scope in ('platform','tenant')),
  tenant_id uuid references public.tenants(id),
  code text not null, discount_type text not null check (discount_type in ('percent','fixed')),
  discount_value numeric(12,2) not null, min_purchase numeric(12,2),
  plan_id uuid references public.rental_plans(id),
  first_purchase_only boolean not null default false,
  usage_limit int, used_count int not null default 0,
  expires_at timestamptz, is_active boolean not null default true,
  created_at timestamptz not null default now(),
  check ((scope='tenant') = (tenant_id is not null))
);
create unique index if not exists coupons_scope_code_idx
  on public.coupons(scope, coalesce(tenant_id,'00000000-0000-0000-0000-000000000000'::uuid), code);
create table if not exists public.coupon_redemptions (
  id uuid primary key default gen_random_uuid(),
  coupon_id uuid not null references public.coupons(id),
  tenant_id uuid references public.tenants(id), user_id uuid,
  reference text, created_at timestamptz not null default now()
);
create table if not exists public.loyalty_accounts (
  tenant_id uuid not null references public.tenants(id), user_id uuid not null,
  points int not null default 0, tier text, primary key (tenant_id, user_id)
);
create table if not exists public.loyalty_ledger (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null, user_id uuid not null, points int not null,
  reason text not null, reference text, created_at timestamptz not null default now(),
  unique (tenant_id, user_id, reference)  -- duplicate reward prevention
);
create table if not exists public.customer_segments (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references public.tenants(id), name text not null, rules jsonb not null default '{}'
);
create table if not exists public.marketing_campaigns (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid references public.tenants(id), name text not null, channel text not null default 'email',
  segment_id uuid references public.customer_segments(id), template text,
  scheduled_at timestamptz, status text not null default 'draft', created_at timestamptz not null default now()
);
create table if not exists public.announcements (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid references public.tenants(id), title text not null, body text not null,
  is_active boolean not null default true, created_at timestamptz not null default now()
);

-- ============ Platform plumbing: webhooks, usage, audit ============
create table if not exists public.webhook_events (
  id uuid primary key default gen_random_uuid(),
  source text not null, event_key text not null, tenant_id uuid references public.tenants(id),
  payload_hash text, status text not null default 'received', attempts int not null default 0,
  last_error text, created_at timestamptz not null default now(), processed_at timestamptz,
  unique (source, event_key)  -- duplicate webhook = no-op
);
create table if not exists public.usage_records (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references public.tenants(id),
  metric text not null, quantity bigint not null default 0, period_start date not null,
  unique (tenant_id, metric, period_start)
);
create table if not exists public.audit_logs (
  id uuid primary key default gen_random_uuid(),
  actor_id uuid, tenant_id uuid references public.tenants(id),
  action text not null, entity text, entity_id text,
  before jsonb, after jsonb, ip inet, created_at timestamptz not null default now()
);
create table if not exists public.login_history (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null, tenant_id uuid references public.tenants(id),
  ip inet, user_agent text, success boolean not null, created_at timestamptz not null default now()
);

-- ============ tenant_id on existing tables (nullable first) ============
do $$
declare t text;
begin
  foreach t in array array['profiles','wallets','transactions','providers','services','orders',
    'zapupi_deposits','support_tickets','referral_codes','referrals','referral_earnings',
    'referral_payouts','api_keys','api_request_logs','notifications','drip_presets',
    'order_templates','user_speed_templates']
  loop
    execute format('alter table public.%I add column if not exists tenant_id uuid references public.tenants(id)', t);
    execute format('create index if not exists %I on public.%I(tenant_id)', t||'_tenant_idx', t);
  end loop;
end $$;
alter table public.orders add column if not exists idempotency_key text;
alter table public.orders add column if not exists provider_cost numeric(14,4);
create unique index if not exists orders_tenant_idempotency_idx
  on public.orders(tenant_id, idempotency_key) where idempotency_key is not null;
alter table public.providers add column if not exists api_key_encrypted text; -- backfill+drop plaintext in later migration

-- ============ Default tenant + backfill existing data ============
insert into public.tenants (slug, name, status, is_default)
values ('default', 'RussianSMMPanel (existing panel)', 'active', true)
on conflict (slug) do nothing;
do $$
declare t text; d uuid;
begin
  select id into d from public.tenants where slug='default';
  foreach t in array array['profiles','wallets','transactions','providers','services','orders',
    'zapupi_deposits','support_tickets','referral_codes','referrals','referral_earnings',
    'referral_payouts','api_keys','api_request_logs','notifications','drip_presets',
    'order_templates','user_speed_templates']
  loop
    execute format('update public.%I set tenant_id=$1 where tenant_id is null', t) using d;
  end loop;
end $$;
-- NOTE: SET NOT NULL on tenant_id columns is a LATER migration, after code resolves
-- tenant server-side and backfill is verified. Doing it now would break current app writes.

-- ============ RLS (enable on new tables; tenant-aware policies) ============
-- Helpers (security definer, search_path pinned in real migration):
--   current_tenant_ids() -> setof uuid from tenant_memberships where user_id=auth.uid()
--   is_platform_admin()  -> exists in user_roles where role='admin' and platform scope
-- Policy pattern for tenant-owned tables:
--   using (tenant_id in (select public.current_tenant_ids()) or public.is_platform_admin())
--   with check (same)
-- Existing tables keep CURRENT policies until the phase where app code is tenant-aware;
-- rewriting them in this migration alone would lock out existing users.
do $$
declare t text;
begin
  foreach t in array array['tenants','tenant_settings','tenant_memberships','tenant_roles',
    'rental_plans','subscriptions','subscription_invoices','subscription_payments','domains',
    'tenant_services','tenant_payment_gateways','platform_tickets','platform_ticket_replies',
    'platform_affiliates','platform_affiliate_commissions','coupons','coupon_redemptions',
    'loyalty_accounts','loyalty_ledger','customer_segments','marketing_campaigns',
    'announcements','webhook_events','usage_records','audit_logs','login_history']
  loop
    execute format('alter table public.%I enable row level security', t);
  end loop;
end $$;
-- Default-deny: no permissive policies are created in this plan migration.
-- Policies are added together with the application code that uses each table,
-- with cross-tenant isolation tests as the release gate.

commit;
