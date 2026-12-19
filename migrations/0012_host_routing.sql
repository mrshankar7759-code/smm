-- 0012 host routing: public tenant resolution by hostname.
-- Returns ONLY minimal public branding fields for an active verified
-- domain row; unknown/unverified -> null. Suspended tenants return
-- status so the UI can show a suspended page (no private data).
begin;

create or replace function public.resolve_tenant_by_host(p_host text)
returns jsonb
language sql
stable
security definer
set search_path = public
as $$
  select jsonb_build_object(
    'slug', t.slug,
    'name', t.name,
    'status', t.status,
    'theme_slug', t.theme_slug,
    'brand_name', s.brand_name,
    'logo_url', s.logo_url,
    'maintenance_mode', coalesce(s.maintenance_mode, false),
    'via', d.kind
  )
  from public.domains d
  join public.tenants t on t.id = d.tenant_id
  left join public.tenant_settings s on s.tenant_id = t.id
  where d.status = 'active'
    and t.archived_at is null
    and (
      lower(d.domain) = lower(p_host)
      or lower(d.domain) = 'www.' || lower(p_host)
      or 'www.' || lower(d.domain) = lower(p_host)
    )
    and (
      d.kind = 'subdomain'
      or (d.kind = 'custom' and d.verified_at is not null and d.dns_status = 'verified')
    )
  limit 1;
$$;

revoke all on function public.resolve_tenant_by_host(text) from public;
grant execute on function public.resolve_tenant_by_host(text) to anon, authenticated;

commit;
