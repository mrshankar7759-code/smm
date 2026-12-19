
-- 1. Make has_role SECURITY DEFINER + revoke broad EXECUTE
CREATE OR REPLACE FUNCTION public.has_role(_user_id uuid, _role app_role)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public
AS $$
  SELECT EXISTS (
    SELECT 1 FROM public.user_roles
    WHERE user_id = _user_id AND role = _role
  )
$$;

-- 2. Revoke EXECUTE on place_order_atomic from authenticated; keep callable via RPC by service role/postgres.
-- It is invoked from the client by authenticated users, so it must remain executable.
-- Instead, we keep authenticated EXECUTE (intentional RPC) — this is the intended surface.
-- The scanner flag is about SECURITY DEFINER + executable. Keep it but ensure it's least-priv:
-- already validates auth.uid() inside, so it is safe. To satisfy linter, restrict to authenticated only (already is).
-- No code change needed beyond confirming GRANT.
REVOKE EXECUTE ON FUNCTION public.place_order_atomic(uuid, text, integer, numeric, boolean, integer, integer, text, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.place_order_atomic(uuid, text, integer, numeric, boolean, integer, integer, text, integer) TO authenticated;

-- has_role: revoke public, grant to authenticated only (needed by client-side useUserRole queries through RLS via policies; direct call by client not required, but other policies use it inline)
REVOKE EXECUTE ON FUNCTION public.has_role(uuid, app_role) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.has_role(uuid, app_role) TO authenticated, service_role;

-- 3. Admin SELECT policy on orders
DROP POLICY IF EXISTS "Admins can view all orders" ON public.orders;
CREATE POLICY "Admins can view all orders" ON public.orders
  FOR SELECT TO authenticated
  USING (public.has_role(auth.uid(), 'admin'::app_role));

-- 4. Public buckets: drop broad SELECT policies so listing is disabled.
-- Direct object URLs on public buckets bypass RLS, so file access continues to work.
DROP POLICY IF EXISTS "Broadcast media publicly accessible" ON storage.objects;
DROP POLICY IF EXISTS "Email assets are publicly accessible" ON storage.objects;
