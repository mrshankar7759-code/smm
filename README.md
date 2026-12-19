# organicsmm.site (Rental SaaS)

organicsmm.site aur uske tenant subdomains (*.organicsmm.site) ka code snapshot.
VPS se 2026-12-19 ko liya gaya.

## Structure
- `docker-compose.yml` — Supabase-based stack (postgres, gotrue auth, postgrest, edge functions, caddy gateway)
- `Caddyfile` — gateway routing (port 18080 par nginx se proxy)
- `functions/` — Supabase edge functions (orders, billing, deposits, domains, email, cron)
- `migrations/` — database migrations
- `db-init/`, `tenant_isolation.sql`, `apply-migrations.sh` — DB setup
- `dist/` — frontend ka built output (source code VPS par nahi tha, sirf build tha).
  Binary assets (fonts/images/favicon) is snapshot mein nahi hain.
- `nginx/` — organicsmm.site aur rental-tenant nginx vhost configs
- `ssl/` — tenant SSL provisioning script

## Setup
1. `.env.example` ko `.env` copy karke saari values bharo.
2. `docker compose up -d`
3. Migrations apply karo: `./apply-migrations.sh`
4. Nginx configs `nginx/` se sites-enabled mein rakho, gateway 18080 par proxy hai.

## Kya is repo mein NAHI hai (security)
- `.env` asal secrets (DB passwords, JWT secret, service role key, encryption key)
- Database data/dump — alag se VPS `/opt/backups/` mein backup rakha hai
- `backups/` folder (purane dist snapshots, ~148MB) aur dist.old/dist.prev builds
- Binary assets (woff/png/jpg/ico)

Restore karne ke liye .env values aur DB backup dono chahiye honge.
