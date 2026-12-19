#!/bin/bash
# Apply app + rental migrations to the NEW rental-saas DB only. Idempotent.
set -u
cd /opt/rental-saas
set -a; . ./.env; set +a
export PGPASSWORD="$POSTGRES_PASSWORD"
psql_new() { docker exec -i -e PGPASSWORD rental-saas-db psql -U supabase_admin -d postgres -v ON_ERROR_STOP=1 -q "$@"; }
psql_q() { docker exec -e PGPASSWORD rental-saas-db psql -U supabase_admin -d postgres -tAc "$1"; }

psql_new -c "create table if not exists public.rental_migration_log(name text primary key, applied_at timestamptz default now())" </dev/null

apply_dir() {
  for f in "$1"/*.sql; do
    n="$(basename "$1")/$(basename "$f")"
    if [ "$(psql_q "select 1 from public.rental_migration_log where name='$n'")" = "1" ]; then
      echo "SKIP $n"; continue
    fi
    echo "APPLY $n"
    if ! psql_new < "$f" > /tmp/mig-out.log 2>&1; then
      echo "FAILED $n"; tail -25 /tmp/mig-out.log; exit 1
    fi
    psql_new -c "insert into public.rental_migration_log(name) values ('$n')" </dev/null >/dev/null
  done
}

apply_dir migrations/app
apply_dir migrations/rental
echo ALL_MIGRATIONS_OK
psql_q "select 'migrations applied: ' || count(*) from public.rental_migration_log"
psql_q "select 'public tables: ' || count(*) from information_schema.tables where table_schema='public'"
