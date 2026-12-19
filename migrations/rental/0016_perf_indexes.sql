-- 0016_perf_indexes.sql  *** NOT APPLIED — review + staging first ***
-- Workstream C perf audit (2026-12-14): additive indexes only, no schema
-- or data change. Each index maps to a real query pattern found in code;
-- already-existing indexes (0001-0014, supabase/migrations) are not
-- duplicated. Every statement is guarded on table+column existence so the
-- file is safe to run even if an earlier rental migration was skipped.
--
-- LOCKING: plain CREATE INDEX takes a SHARE lock (blocks writes) while
-- building. Fine on staging / small tables. On a production table with
-- >~1M rows (orders, rate_limit_events, api_request_logs) run the
-- CONCURRENTLY form instead, one statement at a time OUTSIDE a
-- transaction, e.g.:
--   create index concurrently if not exists <name> on public.<t>(...);
-- then skip that index here (IF NOT EXISTS makes re-running harmless).
--
-- Verify after applying (staging): EXPLAIN (ANALYZE, BUFFERS) the RPC
--   select public.resolve_tenant_by_host('example.com');
-- and confirm "Index Scan using domains_lower_active_idx", not Seq Scan.
begin;

do $$
declare
  spec record;
begin
  for spec in
    select * from (values
      -- resolve_tenant_by_host + domain_tls_allowed: lower(d.domain) = ...
      -- (0012/0013, 0005). The unique index on domains(domain) cannot be
      -- used through lower(); this expression index can, per OR arm.
      ('domains', 'domain',
       'create index if not exists domains_lower_active_idx
          on public.domains (lower(domain)) where status = ''active'''),
      -- current_tenant_ids() (0002) runs inside RLS policies:
      --   select tenant_id from tenant_memberships where user_id = auth.uid()
      -- Existing unique is (tenant_id, user_id) — wrong leading column.
      ('tenant_memberships', 'user_id',
       'create index if not exists tenant_memberships_user_tenant_idx
          on public.tenant_memberships (user_id, tenant_id)'),
      -- useServices catalogue: is_active + order by category, name.
      -- (tenant_id variant chosen below when the column exists.)
      ('services', 'category',
       'create index if not exists services_active_category_name_idx
          on public.services (category, name) where is_active'),
      -- Tenant catalogue overlay reads: tenant + enabled, sorted.
      -- PK is (tenant_id, service_id); it does not serve enabled/sort.
      ('tenant_services', 'sort_order',
       'create index if not exists tenant_services_tenant_enabled_sort_idx
          on public.tenant_services (tenant_id, enabled, sort_order)'),
      -- Balance/profile lookups by user_id on every order/wallet page
      -- (wallets ... where user_id = ? for update). id is the PK, and
      -- profiles_tenant_user_idx leads with tenant_id, so neither helps.
      ('wallets', 'user_id',
       'create index if not exists wallets_user_idx
          on public.wallets (user_id)'),
      ('profiles', 'user_id',
       'create index if not exists profiles_user_idx
          on public.profiles (user_id)'),
      -- Finance/deposit lists: tenant + newest first (existing index is
      -- tenant_id only, so Postgres must sort the tenant''s whole history).
      ('tenant_deposits', 'created_at',
       'create index if not exists tenant_deposits_tenant_created_idx
          on public.tenant_deposits (tenant_id, created_at desc)'),
      -- Retention purge of rate-limit events by age. The lookup index
      -- (surface, bucket_key, created_at) cannot serve a global
      -- "delete where created_at < now() - interval ''7 days''".
      ('rate_limit_events', 'created_at',
       'create index if not exists rate_limit_events_created_idx
          on public.rate_limit_events (created_at)'),
      -- Same retention purge for API logs (user/key indexes exist, but
      -- not a plain age index usable for batched deletes at scale).
      ('api_request_logs', 'created_at',
       'create index if not exists api_request_logs_created_brin_idx
          on public.api_request_logs using brin (created_at)')
    ) as s(tbl, col, ddl)
  loop
    if exists (
      select 1 from information_schema.columns
      where table_schema = 'public'
        and table_name = spec.tbl
        and column_name = spec.col
    ) then
      execute spec.ddl;
    else
      raise notice '0016: skipping % (%.% missing)', spec.ddl, spec.tbl, spec.col;
    end if;
  end loop;

  -- Tenant-scoped catalogue: preferred over the plain category index when
  -- services.tenant_id exists (0007). Both may exist; the planner picks.
  if exists (
    select 1 from information_schema.columns
    where table_schema = 'public' and table_name = 'services'
      and column_name = 'tenant_id'
  ) then
    execute 'create index if not exists services_tenant_active_category_idx
               on public.services (tenant_id, category, name)
               where is_active';
  end if;
end $$;

commit;

-- Retention jobs to schedule alongside (pg_cron, off-peak, batched so a
-- purge never takes a long lock). NOT created here — scheduling is a
-- deployment decision; see PERF-OPTIMIZATION-AUDIT.md:
--   delete from public.rate_limit_events
--    where id in (select id from public.rate_limit_events
--                  where created_at < now() - interval '7 days' limit 5000);
--   delete from public.rate_limits
--    where window_start < now() - interval '2 days';
--   -- api_request_logs: keep 90 days, same batched pattern.
