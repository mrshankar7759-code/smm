-- 0003_super_admin.sql  *** PLAN ONLY — DO NOT APPLY TO PRODUCTION ***
-- Phase 4 gaps found while building Super Admin modules. Additive +
-- reversible. Apply to STAGING (self-hosted Supabase on VPS) after
-- 0001 + 0002, DB snapshot, and user approval.
begin;

-- Soft-delete/archive + activity + per-panel overrides (Super Admin panel mgmt)
alter table public.tenants add column if not exists archived_at timestamptz;
alter table public.tenants add column if not exists last_activity_at timestamptz;
alter table public.tenants add column if not exists limit_overrides jsonb not null default '{}';
alter table public.tenants add column if not exists feature_overrides jsonb not null default '{}';
create index if not exists tenants_status_idx on public.tenants(status) where archived_at is null;

-- Archived plans remain for subscription history but cannot be sold
alter table public.rental_plans add column if not exists archived_at timestamptz;

-- Billing cycle drives MRR normalisation + proration; cancel-at-period-end
alter table public.subscriptions add column if not exists billing_cycle text
  not null default 'monthly'
  check (billing_cycle in ('monthly','quarterly','half_yearly','yearly'));
alter table public.subscriptions add column if not exists cancel_at_period_end boolean not null default false;

-- Human-readable invoice numbers + line items
alter table public.subscription_invoices add column if not exists invoice_number text unique;
alter table public.subscription_invoices add column if not exists line_items jsonb not null default '[]';
create sequence if not exists public.subscription_invoice_seq;

-- Impersonation: permission-controlled, time-limited, logged sessions.
-- Only the rental-impersonate edge function (service role) writes here;
-- platform admins may read. No tenant access ever.
create table if not exists public.impersonation_sessions (
  id uuid primary key default gen_random_uuid(),
  actor_id uuid not null,
  tenant_id uuid not null references public.tenants(id),
  reason text not null check (char_length(reason) >= 8),
  expires_at timestamptz not null,
  ended_at timestamptz,
  created_at timestamptz not null default now(),
  check (expires_at <= created_at + interval '31 minutes')
);
create index if not exists impersonation_sessions_tenant_idx
  on public.impersonation_sessions(tenant_id, created_at desc);
alter table public.impersonation_sessions enable row level security;
-- Policy (uses helpers from 0002): platform admin read-only; writes via
-- service role only (edge function), so no insert/update policy for users.
drop policy if exists impersonation_platform_read on public.impersonation_sessions;
create policy impersonation_platform_read on public.impersonation_sessions
  for select using (public.is_platform_admin());

-- Audit lookups by tenant/time (Super Admin activity feeds)
create index if not exists audit_logs_tenant_created_idx
  on public.audit_logs(tenant_id, created_at desc);
create index if not exists audit_logs_created_idx
  on public.audit_logs(created_at desc);

commit;
