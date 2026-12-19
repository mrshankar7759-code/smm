-- Phase 13: security / performance / monitoring + child panels.
-- Additive + reversible (see 0010_security_child_rollback.sql). NOT applied
-- by this run; apply on VPS staging first, verify, then production.
-- Existing Boostbetting.site / ORGSMM.com databases are separate and are
-- never touched by rental migrations.

begin;

-- ---------------------------------------------------------------------------
-- Child panels (master Part 10). A child panel is its own tenant row
-- (tenants.parent_tenant_id already exists from 0001) plus this link/config
-- row owned by the parent tenant. Hierarchical isolation: parent members
-- manage their children; child members never see parent rows (RLS below).
-- ---------------------------------------------------------------------------
create table if not exists public.child_panels (
  id uuid primary key default gen_random_uuid(),
  parent_tenant_id uuid not null references public.tenants(id) on delete cascade,
  child_tenant_id uuid references public.tenants(id) on delete set null,
  name text not null check (char_length(name) between 2 and 80),
  slug text not null unique check (slug ~ '^[a-z0-9][a-z0-9-]{1,48}[a-z0-9]$'),
  status text not null default 'active'
    check (status in ('active','suspended','archived')),
  business_name text,
  logo_url text check (logo_url is null or logo_url like 'https://%'),
  theme_slug text,
  domain text,
  markup_type text not null default 'percent' check (markup_type in ('percent','fixed')),
  markup_value numeric(14,4) not null default 0 check (markup_value >= 0),
  service_access_mode text not null default 'all'
    check (service_access_mode in ('all','selected')),
  selected_service_ids jsonb not null default '[]'::jsonb,
  max_orders int check (max_orders is null or max_orders > 0),
  max_customers int check (max_customers is null or max_customers > 0),
  suspended_reason text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  check (parent_tenant_id is distinct from child_tenant_id),
  check (markup_type <> 'percent' or markup_value <= 500)
);
create unique index if not exists child_panels_child_unique_idx
  on public.child_panels(child_tenant_id) where child_tenant_id is not null;
create index if not exists child_panels_parent_idx
  on public.child_panels(parent_tenant_id, status);
create index if not exists child_panels_child_idx
  on public.child_panels(child_tenant_id);

alter table public.child_panels enable row level security;

-- Parent tenant members read/manage their own children; platform admins
-- (is_platform_admin from 0002) global. Child tenant members get NO policy
-- here, so they cannot read parent linkage/config rows.
drop policy if exists child_panels_parent_all on public.child_panels;
create policy child_panels_parent_all on public.child_panels
  for all
  using (public.is_platform_admin() or parent_tenant_id in (select public.current_tenant_ids()))
  with check (public.is_platform_admin() or parent_tenant_id in (select public.current_tenant_ids()));

-- ---------------------------------------------------------------------------
-- Rate-limit events (server-side counters for auth/api/webhook/domain-verify/
-- affiliate-click surfaces). Service-role writes only; platform read.
-- ---------------------------------------------------------------------------
create table if not exists public.rate_limit_events (
  id bigint generated always as identity primary key,
  surface text not null check (surface in
    ('auth','api','webhook','domain_verify','affiliate_click','checkout','invite')),
  bucket_key text not null,           -- hashed IP / user / api-key id, never raw secret
  tenant_id uuid references public.tenants(id) on delete cascade,
  allowed boolean not null,
  created_at timestamptz not null default now()
);
create index if not exists rate_limit_events_lookup_idx
  on public.rate_limit_events(surface, bucket_key, created_at desc);
alter table public.rate_limit_events enable row level security;
drop policy if exists rate_limit_events_platform_read on public.rate_limit_events;
create policy rate_limit_events_platform_read on public.rate_limit_events
  for select using (public.is_platform_admin());
-- No insert/update/delete policies: only service role writes.

-- ---------------------------------------------------------------------------
-- System health snapshots (monitoring dashboard + backup monitoring).
-- Written by VPS health cron (service role); platform read only.
-- ---------------------------------------------------------------------------
create table if not exists public.system_health_snapshots (
  id uuid primary key default gen_random_uuid(),
  checked_at timestamptz not null default now(),
  overall text not null check (overall in ('ok','degraded','down','unknown')),
  checks jsonb not null default '{}'::jsonb,  -- db/functions/cron/queue/disk/ram/backup
  disk_used_percent numeric(5,2),
  ram_used_percent numeric(5,2),
  last_backup_at timestamptz,
  notes text
);
create index if not exists system_health_snapshots_time_idx
  on public.system_health_snapshots(checked_at desc);
alter table public.system_health_snapshots enable row level security;
drop policy if exists system_health_platform_read on public.system_health_snapshots;
create policy system_health_platform_read on public.system_health_snapshots
  for select using (public.is_platform_admin());

-- ---------------------------------------------------------------------------
-- Performance indexes (Phase 13 DB index review). All additive, IF NOT
-- EXISTS, on tenant-scoped hot paths. Column names follow 0001-0009.
-- ---------------------------------------------------------------------------
create index if not exists audit_logs_tenant_time_idx
  on public.audit_logs(tenant_id, created_at desc);
create index if not exists webhook_events_status_time_idx
  on public.webhook_events(status, created_at desc);
create index if not exists subscriptions_status_period_idx
  on public.subscriptions(status, current_period_end);
create index if not exists domains_status_idx
  on public.domains(status, dns_status, ssl_status);
create index if not exists tenant_notifications_unread_idx
  on public.tenant_notifications(tenant_id, is_read, created_at desc);
create index if not exists automation_job_runs_job_time_idx
  on public.automation_job_runs(job_kind, status, started_at desc);
create index if not exists email_outbox_status_time_idx
  on public.email_outbox(status, created_at);
create index if not exists affiliate_clicks_tenant_time_idx
  on public.affiliate_clicks(tenant_id, clicked_at desc);

commit;
