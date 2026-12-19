-- 0005_domains.sql  *** PLAN ONLY — DO NOT APPLY TO PRODUCTION ***
-- Phase 6 domain management: verification/SSL lifecycle fields on the
-- existing domains table (0001), domain_checks history, primary-domain
-- uniqueness, status constraints, Caddy on-demand TLS ask support.
-- Additive + reversible (see 0005_domains_rollback.sql).
-- Apply order: 0001 -> 0002 -> 0003 -> 0004 -> 0005, on STAGING
-- (self-hosted Supabase on VPS) first, after DB snapshot + user approval.
-- Activation rule enforced by domain-verify/domain-status-cron, not this
-- file: a custom domain becomes active ONLY after TXT ownership +
-- routing DNS verification. Nothing here fakes DNS/SSL/registrar state.
begin;

-- ============ domains: lifecycle fields ============
alter table public.domains
  add column if not exists is_primary boolean not null default false,
  add column if not exists verification_expires_at timestamptz,
  add column if not exists dns_checked_at timestamptz,
  add column if not exists ssl_checked_at timestamptz,
  add column if not exists ssl_expires_at timestamptz,
  add column if not exists activated_at timestamptz,
  add column if not exists disabled_at timestamptz,
  add column if not exists disabled_reason text,
  add column if not exists registrar text,
  add column if not exists registration_expires_at timestamptz,
  add column if not exists updated_at timestamptz not null default now();

-- Canonical form guard: domains are stored lowercase, no scheme/port/
-- trailing dot (edge functions normalise; this stops direct-write drift).
alter table public.domains
  drop constraint if exists domains_canonical_check;
alter table public.domains
  add constraint domains_canonical_check
  check (domain = lower(domain) and domain !~ '[/:@]' and domain !~ '\.$');

-- Status vocabularies (0001 left dns/ssl as free text).
alter table public.domains
  drop constraint if exists domains_dns_status_check;
alter table public.domains
  add constraint domains_dns_status_check
  check (dns_status in ('pending','ownership_pending','ownership_verified',
                        'routing_pending','verified','error'));
alter table public.domains
  drop constraint if exists domains_ssl_status_check;
alter table public.domains
  add constraint domains_ssl_status_check
  check (ssl_status in ('pending','provisioning','active','failed',
                        'renewal_due','expired'));

-- A custom domain may only be active with ownership verified. (Routing
-- DNS truth lives in dns_status='verified', maintained by the verify
-- functions; resolution re-checks both.)
alter table public.domains
  drop constraint if exists domains_custom_active_verified_check;
alter table public.domains
  add constraint domains_custom_active_verified_check
  check (kind <> 'custom' or status <> 'active' or verified_at is not null);

-- Exactly one primary domain per tenant.
create unique index if not exists domains_one_primary_per_tenant_idx
  on public.domains(tenant_id) where is_primary;

-- Cron scan: stale, non-disabled domains oldest-first.
create index if not exists domains_status_checked_idx
  on public.domains(status, last_checked_at);
create index if not exists domains_tenant_status_idx
  on public.domains(tenant_id, status);

-- ============ domain_checks: verification history ============
create table if not exists public.domain_checks (
  id uuid primary key default gen_random_uuid(),
  domain_id uuid not null references public.domains(id) on delete cascade,
  tenant_id uuid not null references public.tenants(id) on delete cascade,
  check_type text not null check (check_type in ('ownership','dns','ssl','full')),
  result text not null check (result in ('pass','fail','error')),
  detail jsonb not null default '{}',   -- observed records, problems, fixes
  checked_by uuid,                      -- auth.users; null = cron/system
  created_at timestamptz not null default now()
);
create index if not exists domain_checks_domain_idx
  on public.domain_checks(domain_id, created_at desc);
create index if not exists domain_checks_tenant_idx
  on public.domain_checks(tenant_id, created_at desc);

alter table public.domain_checks enable row level security;

-- Members read their own tenant's check history; platform admin full.
-- Writes happen only via service-role edge functions (domain-verify /
-- domain-status-cron), so there is deliberately no tenant write policy:
-- check history and domain status can never be forged from the browser.
drop policy if exists domain_checks_member_read on public.domain_checks;
create policy domain_checks_member_read on public.domain_checks
  for select to authenticated
  using (tenant_id in (select public.current_tenant_ids())
         or public.is_platform_admin());
drop policy if exists domain_checks_platform_write on public.domain_checks;
create policy domain_checks_platform_write on public.domain_checks
  for all to authenticated
  using (public.is_platform_admin()) with check (public.is_platform_admin());

-- domains RLS already exists from 0002 (member read, platform write);
-- tenant mutations go through domain-verify (service role, tenant
-- resolved from memberships). No policy change needed here.

-- ============ Caddy on-demand TLS "ask" support ============
-- Caddy on the VPS asks before issuing a certificate for an unknown
-- hostname: GET /functions/v1/domain-tls-ask?domain=<host> (future thin
-- function) or direct PostgREST RPC below with the service role. Only
-- active domains (and active tenants) may obtain certificates — this is
-- the anti-abuse gate that stops strangers pointing DNS at the VPS and
-- burning Let's Encrypt rate limits.
create or replace function public.domain_tls_allowed(p_domain text)
returns boolean
language sql
stable
security definer
set search_path = public
as $$
  select exists (
    select 1
    from public.domains d
    join public.tenants t on t.id = d.tenant_id
    where lower(d.domain) = lower(p_domain)
      and d.status = 'active'
      and (d.kind = 'subdomain' or d.verified_at is not null)
      and t.status in ('trial','active','grace')
      and t.archived_at is null
  );
$$;
revoke all on function public.domain_tls_allowed(text) from public, anon, authenticated;
-- service_role (Caddy ask endpoint / edge function) only.

commit;
