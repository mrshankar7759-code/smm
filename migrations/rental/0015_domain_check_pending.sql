-- 0015: pending is not failed (domain DNS speed / noise fix).
--
-- domain_checks.result gains 'pending': a domain whose records are not
-- seen yet (normal 5-10 min propagation) is a waiting state, not a
-- failure. 'fail' is reserved for a previously-live domain that broke.
-- Also adds the (status, last_checked_at) index the every-minute
-- domain-status-cron bucket queries order by.
-- Idempotent; safe to re-run. Apply BEFORE deploying the updated
-- domain-verify / domain-status-cron edge functions.

alter table public.domain_checks
  drop constraint if exists domain_checks_result_check;
alter table public.domain_checks
  add constraint domain_checks_result_check
  check (result in ('pass','pending','fail','error'));

create index if not exists domains_status_last_checked_idx
  on public.domains(status, last_checked_at asc nulls first);

-- One-time cleanup of the old noise: pending domains must not carry a
-- red error_detail just because DNS had not propagated yet.
update public.domains
   set error_detail = null
 where status = 'pending' and error_detail is not null;
