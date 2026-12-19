-- Phase 14 fix: secret column exposure found in E2E testing.
-- `revoke select (col)` in 0006/0007 is INEFFECTIVE while a table-level
-- SELECT grant exists (Postgres: table grant covers all columns).
-- A tenant member could REST select=* and read api_key_encrypted.
-- Fix: revoke table-level SELECT from anon/authenticated, then grant
-- SELECT only on safe columns. RLS policies unchanged. Service role
-- (edge functions) unaffected. Reversible: see rollback file.
begin;

-- tenant_providers: hide api_key_encrypted
revoke select on public.tenant_providers from anon, authenticated;
grant select (id, tenant_id, name, api_url, has_api_key, is_active, priority,
  balance, balance_currency, last_checked_at, last_error, created_at,
  updated_at, last_synced_at, low_balance_threshold, last_balance_alert_at,
  last_balance_alert_level)
  on public.tenant_providers to authenticated;

-- tenant_payment_gateways: hide config_encrypted (RLS already platform-only;
-- defense in depth)
revoke select on public.tenant_payment_gateways from anon, authenticated;
grant select (id, tenant_id, gateway, enabled, min_deposit, max_deposit,
  currency, created_at, has_credentials, updated_at)
  on public.tenant_payment_gateways to authenticated;

-- tenant_staff_invites: hide token_hash
revoke select on public.tenant_staff_invites from anon, authenticated;
grant select (id, tenant_id, email, role, status, invited_by, expires_at,
  created_at)
  on public.tenant_staff_invites to authenticated;

-- tenant_invites: hide token_hash
revoke select on public.tenant_invites from anon, authenticated;
grant select (id, tenant_id, kind, email, role, status, invited_by,
  expires_at, accepted_by, accepted_at, created_at)
  on public.tenant_invites to authenticated;

-- api_keys: hide key_hash
revoke select on public.api_keys from anon, authenticated;
grant select (id, user_id, name, key_prefix, is_active, last_used_at,
  last_used_ip, request_count, created_at, updated_at, tenant_id, scopes,
  rate_limit_per_minute, expires_at, revoked_at)
  on public.api_keys to authenticated;

commit;
