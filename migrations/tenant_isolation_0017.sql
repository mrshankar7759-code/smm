-- tenant_isolation_0017.sql — STAGING ONLY, run after migration 0017.
-- A/B attack tests for the 2026-12-14 security workstream. One
-- transaction, rolled back; no test data persists.
-- Usage: psql "$STAGING_DB_URL" -v ON_ERROR_STOP=1 \
--   -v user_owner=... -v user_manager=... -v user_viewer=... \
--   -f tenant_isolation_0017.sql
-- The three users must exist in staging auth.users (throwaway accounts).
begin;

-- Fixtures (postgres/service role; RLS bypassed for setup only).
insert into public.tenants (id, slug, name, status) values
  ('a1111111-1111-1111-1111-111111111111', 'sec-a', 'Sec A', 'active'),
  ('b2222222-2222-2222-2222-222222222222', 'sec-b', 'Sec B', 'active')
on conflict (slug) do nothing;
insert into public.tenant_memberships (tenant_id, user_id, role) values
  ('a1111111-1111-1111-1111-111111111111', :'user_owner', 'owner'),
  ('a1111111-1111-1111-1111-111111111111', :'user_manager', 'manager'),
  ('a1111111-1111-1111-1111-111111111111', :'user_viewer', 'viewer')
on conflict (tenant_id, user_id) do update set role = excluded.role;
insert into public.tenant_providers (id, tenant_id, name, api_url) values
  ('c3333333-3333-3333-3333-333333333333',
   'a1111111-1111-1111-1111-111111111111', 'P', 'https://provider.example.test/api/v2')
on conflict (id) do nothing;
insert into public.profiles (user_id, email, tenant_id, customer_status) values
  (:'user_viewer', 'viewer@sec.test', 'a1111111-1111-1111-1111-111111111111', 'suspended')
on conflict (user_id) do update
  set tenant_id = excluded.tenant_id, customer_status = excluded.customer_status;
-- Tenant B: active domain but SUSPENDED subscription (drift case).
insert into public.rental_plans (id, name) values
  ('d4444444-4444-4444-4444-444444444444', 'Sec Plan')
on conflict (id) do nothing;
insert into public.subscriptions (tenant_id, plan_id, status) values
  ('b2222222-2222-2222-2222-222222222222',
   'd4444444-4444-4444-4444-444444444444', 'suspended');
insert into public.domains (tenant_id, domain, kind, status, verified_at, dns_status) values
  ('b2222222-2222-2222-2222-222222222222', 'sec-b.example.test', 'custom',
   'active', now(), 'verified')
on conflict (domain) do nothing;

-- resolve must report suspended despite tenants.status='active'.
do $$
declare v text;
begin
  v := public.resolve_tenant_by_host('sec-b.example.test')->>'status';
  if v <> 'suspended' then
    raise exception 'FAIL: suspended-subscription domain resolved as %', v;
  end if;
end $$;

-- ===== Act as VIEWER of tenant A =====
set local role authenticated;
select set_config('request.jwt.claims',
  json_build_object('sub', :'user_viewer', 'role', 'authenticated')::text, true);
do $$
declare n int;
begin
  -- Viewer must not redirect the provider URL (key exfiltration / SSRF).
  update public.tenant_providers set api_url = 'https://evil.example.test/'
   where id = 'c3333333-3333-3333-3333-333333333333';
  get diagnostics n = row_count;
  if n <> 0 then raise exception 'FAIL: viewer updated provider api_url'; end if;

  -- Viewer must not mint an owner invite.
  begin
    insert into public.tenant_staff_invites (tenant_id, email, role, token_hash)
    values ('a1111111-1111-1111-1111-111111111111', 'evil@sec.test', 'owner', 'x');
    raise exception 'FAIL: viewer inserted owner staff invite';
  exception when insufficient_privilege then null;
  end;

  -- Customer must not hop tenant or self-unsuspend via profile update.
  begin
    update public.profiles
       set tenant_id = 'b2222222-2222-2222-2222-222222222222',
           customer_status = 'active'
     where user_id = auth.uid();
    raise exception 'FAIL: viewer changed own tenant_id/customer_status';
  exception when insufficient_privilege then null;
  end;

  -- Customer must not mint an API key for another tenant.
  begin
    insert into public.api_keys (user_id, key_hash, key_prefix, tenant_id)
    values (auth.uid(), 'sec-test-hash-1', 'rsk1.test',
            'b2222222-2222-2222-2222-222222222222');
    raise exception 'FAIL: viewer minted api key for tenant B';
  exception when others then
    if sqlerrm like 'FAIL:%' then raise; end if;
  end;

  -- No direct order inserts (server-priced RPC only).
  begin
    insert into public.orders (user_id, tenant_id)
    values (auth.uid(), 'b2222222-2222-2222-2222-222222222222');
    raise exception 'FAIL: direct order insert allowed';
  exception when others then
    if sqlerrm like 'FAIL:%' then raise; end if;
  end;
end $$;
reset role;

-- ===== Act as MANAGER of tenant A =====
set local role authenticated;
select set_config('request.jwt.claims',
  json_build_object('sub', :'user_manager', 'role', 'authenticated')::text, true);
do $$
begin
  -- Manager may invite below-manager roles but never owner/manager peers.
  begin
    insert into public.tenant_staff_invites (tenant_id, email, role, token_hash)
    values ('a1111111-1111-1111-1111-111111111111', 'evil2@sec.test', 'owner', 'y');
    raise exception 'FAIL: manager inserted owner staff invite';
  exception when insufficient_privilege then null;
  end;
  insert into public.tenant_staff_invites (tenant_id, email, role, token_hash)
  values ('a1111111-1111-1111-1111-111111111111', 'ok@sec.test', 'support', 'z');
end $$;
reset role;

-- ===== Act as OWNER of tenant A (legit paths still work) =====
set local role authenticated;
select set_config('request.jwt.claims',
  json_build_object('sub', :'user_owner', 'role', 'authenticated')::text, true);
do $$
declare n int;
begin
  update public.tenant_providers set priority = 2
   where id = 'c3333333-3333-3333-3333-333333333333';
  get diagnostics n = row_count;
  if n <> 1 then raise exception 'FAIL: owner cannot update own provider'; end if;
end $$;
reset role;

rollback;
-- If psql reached here with ON_ERROR_STOP, all A/B assertions passed.
