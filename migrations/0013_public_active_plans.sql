-- Public pricing page: anon may read only active, non-archived rental plans.
grant select on public.rental_plans to anon;
drop policy if exists plans_public_read on public.rental_plans;
create policy plans_public_read on public.rental_plans
  for select to anon
  using (is_active and archived_at is null);
