-- Rollback for 0017_security_hardening.sql: restores the pre-0017
-- policies/functions exactly as migrations 0005/0006/0008/0009/0010/0013
-- and the legacy profile/order policies left them.
begin;

-- Orders: restore legacy direct insert.
create policy "Users can insert own orders"
  on public.orders for insert
  with check (auth.uid() = user_id);

-- api_keys guard.
drop trigger if exists trg_guard_api_key_writes on public.api_keys;
drop function if exists public.guard_api_key_writes();

-- profiles: restore role-only immutability.
drop policy if exists "Users can update own profile" on public.profiles;
create policy "Users can update own profile" on public.profiles
  for update to authenticated
  using (auth.uid() = user_id)
  with check (
    auth.uid() = user_id
    and role is not distinct from (select p.role from public.profiles p where p.user_id = auth.uid())
  );

-- child_panels: restore any-member parent policy.
drop policy if exists child_panels_parent_read on public.child_panels;
drop policy if exists child_panels_parent_manager_write on public.child_panels;
create policy child_panels_parent_all on public.child_panels
  for all
  using (public.is_platform_admin() or parent_tenant_id in (select public.current_tenant_ids()))
  with check (public.is_platform_admin() or parent_tenant_id in (select public.current_tenant_ids()));

-- Growth config: restore member-all.
do $$
declare t text;
begin
  foreach t in array array['tenant_affiliate_configs','tenant_affiliates','loyalty_configs']
  loop
    execute format('drop policy if exists %I on public.%I', t || '_member_read', t);
    execute format('drop policy if exists %I on public.%I', t || '_manager_write', t);
    execute format(
      'create policy %I on public.%I for all to authenticated '
      'using (tenant_id in (select public.current_tenant_ids()) or public.is_platform_admin()) '
      'with check (tenant_id in (select public.current_tenant_ids()) or public.is_platform_admin())',
      t || '_member_all', t);
  end loop;
end $$;

drop policy if exists tenant_wallet_alert_settings_finance_write
  on public.tenant_wallet_alert_settings;
create policy tenant_wallet_alert_settings_member_write
  on public.tenant_wallet_alert_settings
  for all to authenticated
  using (tenant_id in (select public.current_tenant_ids()) or public.is_platform_admin())
  with check (tenant_id in (select public.current_tenant_ids()) or public.is_platform_admin());

drop policy if exists announcements_manager_write on public.announcements;
create policy announcements_tenant_write on public.announcements
  for all to authenticated
  using ((tenant_id is not null
          and tenant_id in (select public.current_tenant_ids()))
         or public.is_platform_admin())
  with check ((tenant_id is not null
               and tenant_id in (select public.current_tenant_ids()))
              or public.is_platform_admin());

drop policy if exists customer_segments_member_read on public.customer_segments;
drop policy if exists customer_segments_manager_write on public.customer_segments;
create policy customer_segments_member_all on public.customer_segments
  for all to authenticated
  using (tenant_id in (select public.current_tenant_ids()) or public.is_platform_admin())
  with check (tenant_id in (select public.current_tenant_ids()) or public.is_platform_admin());

drop policy if exists scheduled_reports_manager_write on public.scheduled_reports;
create policy scheduled_reports_member_write on public.scheduled_reports
  for all to authenticated
  using (tenant_id in (select public.current_tenant_ids()) or public.is_platform_admin())
  with check (tenant_id in (select public.current_tenant_ids()) or public.is_platform_admin());

drop policy if exists ticket_internal_notes_member_read on public.ticket_internal_notes;
drop policy if exists ticket_internal_notes_member_insert on public.ticket_internal_notes;
drop policy if exists ticket_internal_notes_own_write on public.ticket_internal_notes;
drop policy if exists ticket_internal_notes_own_delete on public.ticket_internal_notes;
create policy ticket_internal_notes_member on public.ticket_internal_notes
  for all to authenticated
  using (tenant_id in (select public.current_tenant_ids()) or public.is_platform_admin())
  with check (tenant_id in (select public.current_tenant_ids()) or public.is_platform_admin());

drop policy if exists tenant_staff_invites_member_read on public.tenant_staff_invites;
drop policy if exists tenant_staff_invites_owner_write on public.tenant_staff_invites;
drop policy if exists tenant_staff_invites_manager_write on public.tenant_staff_invites;
create policy tenant_staff_invites_member on public.tenant_staff_invites
  for all to authenticated
  using (tenant_id in (select public.current_tenant_ids()) or public.is_platform_admin())
  with check (tenant_id in (select public.current_tenant_ids()) or public.is_platform_admin());

drop policy if exists tenant_providers_manager_write on public.tenant_providers;
create policy tenant_providers_member_write on public.tenant_providers
  for all to authenticated
  using (tenant_id in (select public.current_tenant_ids()) or public.is_platform_admin())
  with check (tenant_id in (select public.current_tenant_ids()) or public.is_platform_admin());

-- Host resolution + TLS: restore 0013 / 0005 versions.
create or replace function public.resolve_tenant_by_host(p_host text)
returns jsonb language sql stable security definer set search_path = public as $$
  select jsonb_build_object(
    'slug', t.slug, 'name', t.name, 'status', t.status,
    'theme_slug', t.theme_slug, 'brand_name', s.brand_name,
    'logo_url', s.logo_url,
    'tagline', s.settings->>'tagline',
    'favicon_url', s.settings->>'favicon_url',
    'primary_color', s.settings->>'primary_color',
    'accent_color', s.settings->>'accent_color',
    'maintenance_mode', coalesce(s.maintenance_mode, false), 'via', d.kind)
  from public.domains d
  join public.tenants t on t.id = d.tenant_id
  left join public.tenant_settings s on s.tenant_id = t.id
  where d.status = 'active' and t.archived_at is null
    and (lower(d.domain) = lower(p_host)
      or lower(d.domain) = 'www.' || lower(p_host)
      or 'www.' || lower(d.domain) = lower(p_host))
    and (d.kind = 'subdomain'
      or (d.kind = 'custom' and d.verified_at is not null and d.dns_status = 'verified'))
  limit 1;
$$;
revoke all on function public.resolve_tenant_by_host(text) from public;
grant execute on function public.resolve_tenant_by_host(text) to anon, authenticated;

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

drop function if exists public.has_tenant_role(uuid, text[]);

commit;
