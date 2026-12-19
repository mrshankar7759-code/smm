-- 0002_rental_rls_policies.sql  *** PLAN ONLY — DO NOT APPLY TO PRODUCTION ***
-- Companion to 0001_rental_foundation.sql. 0001 enables RLS default-deny on
-- the new rental tables; this file adds the helper functions + policies the
-- Phase 3 foundation code expects. Apply to STAGING first, run
-- tests/tenant_isolation.sql, then production after snapshot + approval.
-- Additive + reversible (see 0002_rental_rls_policies_rollback.sql).
begin;

-- ============ Helpers (security definer, pinned search_path) ============
create or replace function public.current_tenant_ids()
returns setof uuid
language sql
stable
security definer
set search_path = public
as $$
  select tenant_id from public.tenant_memberships where user_id = auth.uid()
$$;

-- Interim platform-admin mapping: existing user_roles 'admin' = platform
-- super admin (matches src/features/rental/hooks.ts). Replace with a
-- dedicated platform_roles table before onboarding external tenants if
-- panel admins and platform owners must differ.
create or replace function public.is_platform_admin()
returns boolean
language sql
stable
security definer
set search_path = public
as $$
  select exists (
    select 1 from public.user_roles
    where user_id = auth.uid() and role = 'admin'
  )
$$;

revoke all on function public.current_tenant_ids() from public;
revoke all on function public.is_platform_admin() from public;
grant execute on function public.current_tenant_ids() to authenticated;
grant execute on function public.is_platform_admin() to authenticated;

-- ============ Tenants: members read own, platform admin full ============
drop policy if exists tenants_member_read on public.tenants;
create policy tenants_member_read on public.tenants
  for select to authenticated
  using (id in (select public.current_tenant_ids()) or public.is_platform_admin());

drop policy if exists tenants_platform_write on public.tenants;
create policy tenants_platform_write on public.tenants
  for all to authenticated
  using (public.is_platform_admin())
  with check (public.is_platform_admin());

-- ============ Memberships: user reads own rows; platform manages ============
drop policy if exists memberships_self_read on public.tenant_memberships;
create policy memberships_self_read on public.tenant_memberships
  for select to authenticated
  using (
    user_id = auth.uid()
    or tenant_id in (select public.current_tenant_ids())
    or public.is_platform_admin()
  );

drop policy if exists memberships_platform_write on public.tenant_memberships;
create policy memberships_platform_write on public.tenant_memberships
  for all to authenticated
  using (public.is_platform_admin())
  with check (public.is_platform_admin());
-- NOTE: tenant-owner staff management (Phase 10) adds a scoped policy:
-- owner of tenant X may insert/update/delete memberships of tenant X only,
-- never platform roles. Not added until that UI + audit logging exist.

-- ============ Plans: authenticated read of active plans; platform writes ============
drop policy if exists plans_read on public.rental_plans;
create policy plans_read on public.rental_plans
  for select to authenticated
  using (is_active or public.is_platform_admin());

drop policy if exists plans_platform_write on public.rental_plans;
create policy plans_platform_write on public.rental_plans
  for all to authenticated
  using (public.is_platform_admin())
  with check (public.is_platform_admin());

-- ============ Tenant-owned read tables (member read, platform write) ============
-- subscriptions, domains, tenant_settings, tenant_services,
-- platform_tickets: same pattern. Billing/domain mutations go through
-- edge functions (service role, tenant resolved server-side) or platform
-- admin — never direct tenant writes to subscription/domain status.
do $$
declare t text;
begin
  foreach t in array array['subscriptions','domains','tenant_settings',
    'tenant_services','platform_tickets','usage_records']
  loop
    execute format('drop policy if exists %I on public.%I', t || '_member_read', t);
    execute format(
      'create policy %I on public.%I for select to authenticated '
      'using (tenant_id in (select public.current_tenant_ids()) or public.is_platform_admin())',
      t || '_member_read', t);
    execute format('drop policy if exists %I on public.%I', t || '_platform_write', t);
    execute format(
      'create policy %I on public.%I for all to authenticated '
      'using (public.is_platform_admin()) with check (public.is_platform_admin())',
      t || '_platform_write', t);
  end loop;
end $$;

-- ============ Secrets / money tables: platform-only direct access ============
-- tenant_payment_gateways.config_encrypted and subscription payments must
-- never be readable by tenant members directly; masked views/RPCs come with
-- Phase 5/9. Audit logs: platform read only.
do $$
declare t text;
begin
  foreach t in array array['tenant_payment_gateways','subscription_invoices',
    'subscription_payments','audit_logs','webhook_events','login_history']
  loop
    execute format('drop policy if exists %I on public.%I', t || '_platform_only', t);
    execute format(
      'create policy %I on public.%I for all to authenticated '
      'using (public.is_platform_admin()) with check (public.is_platform_admin())',
      t || '_platform_only', t);
  end loop;
end $$;
-- Tenants see their own invoices via a Phase 5 RPC/view that excludes
-- gateway internals; direct table access stays platform-only until then.

commit;
