-- 0017 security hardening (code/migration only — NOT applied by author;
-- coordinator applies on VPS after snapshot, then redeploys edge fns).
--
-- 1. Domain subscription gate in SQL: resolve_tenant_by_host and
--    domain_tls_allowed now follow the SUBSCRIPTION, not only
--    tenants.status (the two can drift). Existing domain serves on
--    trial/active/grace/past_due; suspended/expired/cancelled/no
--    subscription (non-default tenant) resolves as 'suspended' and gets
--    no TLS. New add/verify is gated in domain-verify (trial/active
--    only, free active counts) — see _shared/subscription-gate.ts.
-- 2. Intra-tenant privilege escalation: several write policies were
--    "any member" (viewer/support included). A viewer could REST-update
--    tenant_providers.api_url (redirect orders + provider key to an
--    attacker/internal server) or insert a tenant_staff_invites row
--    with role='owner' and a self-chosen token_hash. Writes now require
--    owner/manager (or the RBAC-matching role); reads stay member-wide.
-- 3. profiles self-update could change tenant_id (hop into another
--    panel as its customer) and customer_status (self-unsuspend).
--    Both are now immutable via the self-update policy.
-- 4. api_keys guard trigger: a customer could mint/update a key with
--    another tenant's tenant_id, widen scopes, clear revoked_at or
--    raise the rate cap via direct REST writes.
-- 5. Legacy direct order insert ("Users can insert own orders", missed
--    by the 20260628 drop which used a different policy name): orders
--    are created only via RPC/edge functions with server-side pricing.
begin;

-- ============ Helper: membership role check ============
create or replace function public.has_tenant_role(p_tenant_id uuid, p_roles text[])
returns boolean
language sql
stable
security definer
set search_path = public
as $$
  select public.is_platform_admin() or exists (
    select 1 from public.tenant_memberships m
    where m.tenant_id = p_tenant_id
      and m.user_id = auth.uid()
      and m.role = any (p_roles)
  )
$$;
revoke all on function public.has_tenant_role(uuid, text[]) from public, anon;
grant execute on function public.has_tenant_role(uuid, text[]) to authenticated;

-- ============ 1. Subscription-aware host resolution + TLS ============
create or replace function public.resolve_tenant_by_host(p_host text)
returns jsonb language sql stable security definer set search_path = public as $$
  select jsonb_build_object(
    'slug', t.slug, 'name', t.name,
    -- Effective status: subscription suspension wins over tenant drift.
    'status', case
      when t.is_default then t.status
      when s.status in ('trial','active','grace','past_due') then t.status
      else 'suspended'
    end,
    'theme_slug', t.theme_slug, 'brand_name', st.brand_name,
    'logo_url', st.logo_url,
    'tagline', st.settings->>'tagline',
    'favicon_url', st.settings->>'favicon_url',
    'primary_color', st.settings->>'primary_color',
    'accent_color', st.settings->>'accent_color',
    'maintenance_mode', coalesce(st.maintenance_mode, false), 'via', d.kind)
  from public.domains d
  join public.tenants t on t.id = d.tenant_id
  left join public.tenant_settings st on st.tenant_id = t.id
  left join lateral (
    select sub.status from public.subscriptions sub
    where sub.tenant_id = t.id
    order by sub.created_at desc limit 1
  ) s on true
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
    left join lateral (
      select sub.status from public.subscriptions sub
      where sub.tenant_id = t.id
      order by sub.created_at desc limit 1
    ) s on true
    where lower(d.domain) = lower(p_domain)
      and d.status = 'active'
      and (d.kind = 'subdomain' or d.verified_at is not null)
      and t.archived_at is null
      and (t.is_default
           or s.status in ('trial','active','grace','past_due'))
      and t.status not in ('suspended','cancelled','expired')
  );
$$;
revoke all on function public.domain_tls_allowed(text) from public, anon, authenticated;

-- ============ 2. Role-scoped write policies ============
-- tenant_providers: owner/manager write (matches rental-provider-config).
drop policy if exists tenant_providers_member_write on public.tenant_providers;
create policy tenant_providers_manager_write on public.tenant_providers
  for all to authenticated
  using (public.has_tenant_role(tenant_id, array['owner','manager']))
  with check (public.has_tenant_role(tenant_id, array['owner','manager']));

-- tenant_staff_invites: member read; owner writes any role, manager may
-- only invite below-manager roles (no peer/owner minting via REST).
drop policy if exists tenant_staff_invites_member on public.tenant_staff_invites;
create policy tenant_staff_invites_member_read on public.tenant_staff_invites
  for select to authenticated
  using (tenant_id in (select public.current_tenant_ids()) or public.is_platform_admin());
create policy tenant_staff_invites_owner_write on public.tenant_staff_invites
  for all to authenticated
  using (public.has_tenant_role(tenant_id, array['owner']))
  with check (public.has_tenant_role(tenant_id, array['owner']));
create policy tenant_staff_invites_manager_write on public.tenant_staff_invites
  for all to authenticated
  using (public.has_tenant_role(tenant_id, array['manager'])
         and role in ('support','order_manager','finance','viewer'))
  with check (public.has_tenant_role(tenant_id, array['manager'])
         and role in ('support','order_manager','finance','viewer'));

-- ticket_internal_notes: members read; author must be the caller;
-- edit/delete own notes or owner/manager.
drop policy if exists ticket_internal_notes_member on public.ticket_internal_notes;
create policy ticket_internal_notes_member_read on public.ticket_internal_notes
  for select to authenticated
  using (tenant_id in (select public.current_tenant_ids()) or public.is_platform_admin());
create policy ticket_internal_notes_member_insert on public.ticket_internal_notes
  for insert to authenticated
  with check (author_id = auth.uid()
    and (tenant_id in (select public.current_tenant_ids()) or public.is_platform_admin()));
create policy ticket_internal_notes_own_write on public.ticket_internal_notes
  for update to authenticated
  using (author_id = auth.uid() or public.has_tenant_role(tenant_id, array['owner','manager']))
  with check (author_id = auth.uid() or public.has_tenant_role(tenant_id, array['owner','manager']));
create policy ticket_internal_notes_own_delete on public.ticket_internal_notes
  for delete to authenticated
  using (author_id = auth.uid() or public.has_tenant_role(tenant_id, array['owner','manager']));

-- scheduled_reports / customer_segments / announcements: owner/manager write.
drop policy if exists scheduled_reports_member_write on public.scheduled_reports;
create policy scheduled_reports_manager_write on public.scheduled_reports
  for all to authenticated
  using (public.has_tenant_role(tenant_id, array['owner','manager']))
  with check (public.has_tenant_role(tenant_id, array['owner','manager']));

drop policy if exists customer_segments_member_all on public.customer_segments;
create policy customer_segments_member_read on public.customer_segments
  for select to authenticated
  using (tenant_id in (select public.current_tenant_ids()) or public.is_platform_admin());
create policy customer_segments_manager_write on public.customer_segments
  for all to authenticated
  using (public.has_tenant_role(tenant_id, array['owner','manager']))
  with check (public.has_tenant_role(tenant_id, array['owner','manager']));

drop policy if exists announcements_tenant_write on public.announcements;
create policy announcements_manager_write on public.announcements
  for all to authenticated
  using (tenant_id is not null
         and public.has_tenant_role(tenant_id, array['owner','manager']))
  with check (tenant_id is not null
         and public.has_tenant_role(tenant_id, array['owner','manager']));

-- Wallet alert settings: owner/manager/finance (wallet.manage RBAC).
drop policy if exists tenant_wallet_alert_settings_member_write
  on public.tenant_wallet_alert_settings;
create policy tenant_wallet_alert_settings_finance_write
  on public.tenant_wallet_alert_settings
  for all to authenticated
  using (public.has_tenant_role(tenant_id, array['owner','manager','finance']))
  with check (public.has_tenant_role(tenant_id, array['owner','manager','finance']));

-- Growth config: member read, owner/manager write (marketing/affiliate RBAC).
do $$
declare t text;
begin
  foreach t in array array['tenant_affiliate_configs','tenant_affiliates','loyalty_configs']
  loop
    execute format('drop policy if exists %I on public.%I', t || '_member_all', t);
    execute format(
      'create policy %I on public.%I for select to authenticated '
      'using (tenant_id in (select public.current_tenant_ids()) or public.is_platform_admin())',
      t || '_member_read', t);
    execute format(
      'create policy %I on public.%I for all to authenticated '
      'using (public.has_tenant_role(tenant_id, array[''owner'',''manager''])) '
      'with check (public.has_tenant_role(tenant_id, array[''owner'',''manager'']))',
      t || '_manager_write', t);
  end loop;
end $$;

-- child_panels: owner/manager of the parent only (was any member, and
-- the policy had no TO clause so it also applied to anon).
drop policy if exists child_panels_parent_all on public.child_panels;
create policy child_panels_parent_read on public.child_panels
  for select to authenticated
  using (public.is_platform_admin()
         or parent_tenant_id in (select public.current_tenant_ids()));
create policy child_panels_parent_manager_write on public.child_panels
  for all to authenticated
  using (public.has_tenant_role(parent_tenant_id, array['owner','manager']))
  with check (public.has_tenant_role(parent_tenant_id, array['owner','manager']));

-- ============ 3. profiles: tenant/status immutable on self-update ============
drop policy if exists "Users can update own profile" on public.profiles;
create policy "Users can update own profile" on public.profiles
  for update to authenticated
  using (auth.uid() = user_id)
  with check (
    auth.uid() = user_id
    and role is not distinct from (select p.role from public.profiles p where p.user_id = auth.uid())
    and tenant_id is not distinct from (select p.tenant_id from public.profiles p where p.user_id = auth.uid())
    and customer_status is not distinct from (select p.customer_status from public.profiles p where p.user_id = auth.uid())
  );

-- ============ 4. api_keys direct-write guard ============
create or replace function public.guard_api_key_writes()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
declare
  v_profile_tenant uuid;
begin
  -- Service role / platform admin paths are trusted (edge functions).
  if auth.role() is distinct from 'authenticated' or public.is_platform_admin() then
    return new;
  end if;
  if new.user_id is distinct from auth.uid() then
    raise exception 'api key owner mismatch';
  end if;
  select tenant_id into v_profile_tenant
    from public.profiles where user_id = auth.uid();
  -- A key may only belong to the caller's own panel (or no panel).
  if new.tenant_id is not null
     and new.tenant_id is distinct from v_profile_tenant then
    raise exception 'api key tenant mismatch';
  end if;
  if tg_op = 'UPDATE' then
    if new.tenant_id is distinct from old.tenant_id then
      raise exception 'api key tenant is immutable';
    end if;
    if old.revoked_at is not null and new.revoked_at is null then
      raise exception 'revoked api key cannot be un-revoked';
    end if;
    if new.rate_limit_per_minute is distinct from old.rate_limit_per_minute
       and coalesce(new.rate_limit_per_minute, 0) > coalesce(old.rate_limit_per_minute, 60) then
      raise exception 'api key rate limit cannot be raised';
    end if;
    -- Scopes may only narrow, never widen.
    if not (coalesce(new.scopes, array[]::text[])
            <@ coalesce(old.scopes, array['services','add','status','balance']::text[])) then
      raise exception 'api key scopes cannot be widened';
    end if;
  end if;
  return new;
end;
$$;
drop trigger if exists trg_guard_api_key_writes on public.api_keys;
create trigger trg_guard_api_key_writes
  before insert or update on public.api_keys
  for each row execute function public.guard_api_key_writes();

-- ============ 5. No direct order inserts ============
drop policy if exists "Users can insert own orders" on public.orders;

commit;
