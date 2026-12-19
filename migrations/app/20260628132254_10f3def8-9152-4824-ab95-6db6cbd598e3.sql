
-- 1) Revoke broad EXECUTE on SECURITY DEFINER functions, then re-grant minimally
REVOKE EXECUTE ON FUNCTION public.assign_admin_role_for_email() FROM PUBLIC, anon, authenticated;
REVOKE EXECUTE ON FUNCTION public.calculate_deposit_referral_commission() FROM PUBLIC, anon, authenticated;
REVOKE EXECUTE ON FUNCTION public.calculate_referral_commission() FROM PUBLIC, anon, authenticated;
REVOKE EXECUTE ON FUNCTION public.check_rate_limit(text, integer, integer) FROM PUBLIC, anon, authenticated;
REVOKE EXECUTE ON FUNCTION public.create_referral_code_for_user() FROM PUBLIC, anon, authenticated;
REVOKE EXECUTE ON FUNCTION public.create_referral_earning(uuid, uuid, numeric) FROM PUBLIC, anon, authenticated;
REVOKE EXECUTE ON FUNCTION public.credit_wallet_zapupi(text, text, text, jsonb) FROM PUBLIC, anon, authenticated;
REVOKE EXECUTE ON FUNCTION public.generate_referral_code() FROM PUBLIC, anon, authenticated;
REVOKE EXECUTE ON FUNCTION public.handle_new_user() FROM PUBLIC, anon, authenticated;
REVOKE EXECUTE ON FUNCTION public.handle_new_user_referral() FROM PUBLIC, anon, authenticated;
REVOKE EXECUTE ON FUNCTION public.has_role(uuid, public.app_role) FROM PUBLIC, anon, authenticated;
REVOKE EXECUTE ON FUNCTION public.place_order_atomic(uuid, text, integer, numeric, boolean, integer, integer, text, integer) FROM PUBLIC, anon, authenticated;

-- has_role is invoked inside RLS policies for signed-in users — grant minimal EXECUTE
GRANT EXECUTE ON FUNCTION public.has_role(uuid, public.app_role) TO authenticated, service_role;

-- place_order_atomic is the authenticated-user RPC for placing orders
GRANT EXECUTE ON FUNCTION public.place_order_atomic(uuid, text, integer, numeric, boolean, integer, integer, text, integer) TO authenticated, service_role;

-- Backend-only helpers — service_role only
GRANT EXECUTE ON FUNCTION public.check_rate_limit(text, integer, integer) TO service_role;
GRANT EXECUTE ON FUNCTION public.credit_wallet_zapupi(text, text, text, jsonb) TO service_role;
GRANT EXECUTE ON FUNCTION public.create_referral_earning(uuid, uuid, numeric) TO service_role;

-- Trigger-only functions — no API access at all (they run from triggers as table owner)
-- (intentionally no GRANTs)

-- 2) user_roles: harden against any accidental self-insert by non-admins
DROP POLICY IF EXISTS "Block non-admin writes to user_roles" ON public.user_roles;
CREATE POLICY "Block non-admin writes to user_roles"
  ON public.user_roles
  AS RESTRICTIVE
  FOR ALL
  TO authenticated, anon
  USING (public.has_role(auth.uid(), 'admin'::public.app_role))
  WITH CHECK (public.has_role(auth.uid(), 'admin'::public.app_role));

-- 3) Storage: email-assets bucket — admin-only write/update/delete
DROP POLICY IF EXISTS "email-assets public read" ON storage.objects;
CREATE POLICY "email-assets public read"
  ON storage.objects FOR SELECT
  USING (bucket_id = 'email-assets');

DROP POLICY IF EXISTS "email-assets admin insert" ON storage.objects;
CREATE POLICY "email-assets admin insert"
  ON storage.objects FOR INSERT
  TO authenticated
  WITH CHECK (bucket_id = 'email-assets' AND public.has_role(auth.uid(), 'admin'::public.app_role));

DROP POLICY IF EXISTS "email-assets admin update" ON storage.objects;
CREATE POLICY "email-assets admin update"
  ON storage.objects FOR UPDATE
  TO authenticated
  USING (bucket_id = 'email-assets' AND public.has_role(auth.uid(), 'admin'::public.app_role))
  WITH CHECK (bucket_id = 'email-assets' AND public.has_role(auth.uid(), 'admin'::public.app_role));

DROP POLICY IF EXISTS "email-assets admin delete" ON storage.objects;
CREATE POLICY "email-assets admin delete"
  ON storage.objects FOR DELETE
  TO authenticated
  USING (bucket_id = 'email-assets' AND public.has_role(auth.uid(), 'admin'::public.app_role));

-- 4) Storage: ticket-attachments — add missing UPDATE policy (owner or admin)
DROP POLICY IF EXISTS "Ticket attachment owners and admins can update" ON storage.objects;
CREATE POLICY "Ticket attachment owners and admins can update"
  ON storage.objects FOR UPDATE
  TO authenticated
  USING (
    bucket_id = 'ticket-attachments'
    AND ((auth.uid())::text = (storage.foldername(name))[1]
         OR public.has_role(auth.uid(), 'admin'::public.app_role))
  )
  WITH CHECK (
    bucket_id = 'ticket-attachments'
    AND ((auth.uid())::text = (storage.foldername(name))[1]
         OR public.has_role(auth.uid(), 'admin'::public.app_role))
  );
