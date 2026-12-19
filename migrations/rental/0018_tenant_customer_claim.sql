-- 0018 tenant customer claim (auth fix 2026-12-14).
-- Problem: customers registering on a tenant domain got profiles.tenant_id
-- = NULL (signup trigger has no host context), so they were invisible in
-- Rental Admin > Customers and tenant order/deposit flows rejected them
-- (profile + wallet must belong to the tenant).
-- Fix: authenticated RPC the frontend calls right after sign-up/sign-in
-- on a tenant host. It resolves the tenant SERVER-SIDE from the host
-- (same rules as resolve_tenant_by_host: active domain, custom domains
-- verified) and assigns profile + wallet only when still unassigned.
-- First panel wins: an account already belonging to a panel is never
-- moved, so duplicate-email-across-panels keeps one home panel.
begin;

create or replace function public.claim_tenant_customer(p_host text)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_uid uuid := auth.uid();
  v_tenant_id uuid;
  v_slug text;
  v_current uuid;
begin
  if v_uid is null then
    return jsonb_build_object('claimed', false, 'reason', 'not_signed_in');
  end if;
  if p_host is null or length(trim(p_host)) = 0 then
    return jsonb_build_object('claimed', false, 'reason', 'no_host');
  end if;

  select d.tenant_id, t.slug into v_tenant_id, v_slug
  from public.domains d
  join public.tenants t on t.id = d.tenant_id
  where d.status = 'active'
    and t.archived_at is null
    and t.status in ('trial', 'active', 'grace')
    and (
      lower(d.domain) = lower(trim(p_host))
      or lower(d.domain) = 'www.' || lower(trim(p_host))
      or 'www.' || lower(d.domain) = lower(trim(p_host))
    )
    and (
      d.kind = 'subdomain'
      or (d.kind = 'custom' and d.verified_at is not null and d.dns_status = 'verified')
    )
  limit 1;

  if v_tenant_id is null then
    return jsonb_build_object('claimed', false, 'reason', 'unknown_host');
  end if;

  select tenant_id into v_current from public.profiles where user_id = v_uid;
  if v_current is not null then
    return jsonb_build_object(
      'claimed', v_current = v_tenant_id,
      'reason', case when v_current = v_tenant_id then 'already_member' else 'other_panel' end,
      'tenant_slug', v_slug
    );
  end if;

  update public.profiles
     set tenant_id = v_tenant_id,
         customer_status = coalesce(customer_status, 'active')
   where user_id = v_uid and tenant_id is null;

  update public.wallets
     set tenant_id = v_tenant_id
   where user_id = v_uid and tenant_id is null;

  return jsonb_build_object('claimed', true, 'reason', 'assigned', 'tenant_slug', v_slug);
end;
$$;

revoke all on function public.claim_tenant_customer(text) from public, anon;
grant execute on function public.claim_tenant_customer(text) to authenticated;

commit;
