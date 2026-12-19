
-- 1. Transactions: remove user-facing INSERT policy (prevents self-fabricated deposits)
DROP POLICY IF EXISTS "Users can insert own transactions" ON public.transactions;

-- 2. Notifications: enforce ownership on INSERT
DROP POLICY IF EXISTS "Service role can insert notifications" ON public.notifications;
CREATE POLICY "Users can insert own notifications"
  ON public.notifications FOR INSERT TO authenticated
  WITH CHECK (auth.uid() = user_id);

-- 3. Storage: ticket-attachments - restrict SELECT to owner (by folder) or admin
DROP POLICY IF EXISTS "Anyone can view ticket attachments" ON storage.objects;
CREATE POLICY "Ticket attachment owners and admins can view"
  ON storage.objects FOR SELECT TO authenticated
  USING (
    bucket_id = 'ticket-attachments'
    AND (
      (auth.uid())::text = (storage.foldername(name))[1]
      OR public.has_role(auth.uid(), 'admin'::public.app_role)
    )
  );

-- 4. Storage: ticket-attachments - enforce folder = uid on INSERT
DROP POLICY IF EXISTS "Authenticated users can upload ticket attachments" ON storage.objects;
CREATE POLICY "Users upload to their own ticket-attachments folder"
  ON storage.objects FOR INSERT TO authenticated
  WITH CHECK (
    bucket_id = 'ticket-attachments'
    AND (auth.uid())::text = (storage.foldername(name))[1]
  );

-- 5. SECURITY DEFINER functions: revoke EXECUTE from public/anon/authenticated
DO $$
DECLARE fn text;
BEGIN
  FOREACH fn IN ARRAY ARRAY[
    'public.update_updated_at_column()',
    'public.assign_admin_role_for_email()',
    'public.handle_new_user()',
    'public.calculate_deposit_referral_commission()',
    'public.create_referral_earning(uuid, uuid, numeric)',
    'public.generate_referral_code()',
    'public.handle_new_user_referral()',
    'public.create_referral_code_for_user()',
    'public.credit_wallet_zapupi(text, text, text, jsonb)',
    'public.calculate_referral_commission()'
  ] LOOP
    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC, anon, authenticated', fn);
  END LOOP;
END $$;

-- has_role is used inside RLS policies; restrict to authenticated only
REVOKE ALL ON FUNCTION public.has_role(uuid, public.app_role) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.has_role(uuid, public.app_role) TO authenticated;
