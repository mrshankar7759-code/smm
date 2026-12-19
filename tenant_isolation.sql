-- tenant_isolation.sql — STAGING ONLY, run after 0001 + 0002 are applied.
-- Verifies cross-tenant isolation at the RLS layer. Everything runs inside
-- one transaction that is rolled back; no test data persists.
-- Usage (staging): psql "$STAGING_DB_URL" -v ON_ERROR_STOP=1 -f tenant_isolation.sql
-- Requires two throwaway auth users created in staging; set their UUIDs:
--   \set user_a '00000000-0000-0000-0000-00000000000a'
--   \set user_b '00000000-0000-0000-0000-00000000000b'
begin;

-- Fixtures (as service role / postgres; RLS bypassed for setup only)
insert into public.tenants (id, slug, name, status)
values ('11111111-1111-1111-1111-111111111111', 'iso-a', 'Isolation A', 'active'),
       ('22222222-2222-2222-2222-222222222222', 'iso-b', 'Isolation B', 'active')
on conflict (slug) do nothing;

insert into public.tenant_memberships (tenant_id, user_id, role)
values ('11111111-1111-1111-1111-111111111111', :'user_a', 'owner'),
       ('22222222-2222-2222-2222-222222222222', :'user_b', 'owner')
on conflict (tenant_id, user_id) do nothing;

insert into public.domains (tenant_id, domain, kind, status, verified_at)
values ('11111111-1111-1111-1111-111111111111', 'iso-a.example.test', 'custom', 'active', now()),
       ('22222222-2222-2222-2222-222222222222', 'iso-b.example.test', 'custom', 'active', now())
on conflict (domain) do nothing;

-- Act as user A (authenticated role + JWT claims, as PostgREST would)
set local role authenticated;
select set_config('request.jwt.claims',
  json_build_object('sub', :'user_a', 'role', 'authenticated')::text, true);

do $$
declare n int;
begin
  select count(*) into n from public.tenants
   where id = '22222222-2222-2222-2222-222222222222';
  if n <> 0 then raise exception 'FAIL: user A can see tenant B'; end if;

  select count(*) into n from public.tenants
   where id = '11111111-1111-1111-1111-111111111111';
  if n <> 1 then raise exception 'FAIL: user A cannot see own tenant'; end if;

  select count(*) into n from public.domains
   where tenant_id = '22222222-2222-2222-2222-222222222222';
  if n <> 0 then raise exception 'FAIL: user A can see tenant B domains'; end if;

  select count(*) into n from public.tenant_memberships
   where tenant_id = '22222222-2222-2222-2222-222222222222';
  if n <> 0 then raise exception 'FAIL: user A can see tenant B memberships'; end if;

  -- Write attempts against tenant B must affect zero rows / be rejected
  update public.tenants set name = 'hijacked'
   where id = '22222222-2222-2222-2222-222222222222';
  get diagnostics n = row_count;
  if n <> 0 then raise exception 'FAIL: user A updated tenant B'; end if;

  begin
    insert into public.domains (tenant_id, domain, kind)
    values ('22222222-2222-2222-2222-222222222222', 'evil.example.test', 'custom');
    raise exception 'FAIL: user A inserted domain for tenant B';
  exception when insufficient_privilege or check_violation then
    null; -- expected: RLS rejects
  end;

  -- Secrets table: tenant member gets nothing
  select count(*) into n from public.tenant_payment_gateways;
  if n <> 0 then raise exception 'FAIL: tenant member can read gateway configs'; end if;

  raise notice 'PASS: tenant A isolation holds';
end $$;

reset role;
rollback;
-- Repeat with user_b swapped in (mirror assertions) before release.
