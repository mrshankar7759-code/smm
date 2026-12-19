-- Fix overly permissive RLS policy - remove the "true" policy and add proper service-role based policies
DROP POLICY IF EXISTS "Service role can manage drip run logs" ON public.drip_run_logs;

-- Only allow inserts/updates via service role (edge functions use service_role key)
-- Since RLS doesn't apply to service_role by default, we just need user-facing policies
-- which we already have. The service role bypasses RLS automatically.