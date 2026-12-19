
-- Notifications: scope DELETE/UPDATE to authenticated only
DROP POLICY IF EXISTS "Users can delete own notifications" ON public.notifications;
DROP POLICY IF EXISTS "Users can update own notifications" ON public.notifications;
CREATE POLICY "Users can delete own notifications" ON public.notifications
  FOR DELETE TO authenticated USING (auth.uid() = user_id);
CREATE POLICY "Users can update own notifications" ON public.notifications
  FOR UPDATE TO authenticated USING (auth.uid() = user_id) WITH CHECK (auth.uid() = user_id);

-- Orders: remove self-update; mutations go via SECURITY DEFINER/edge functions
DROP POLICY IF EXISTS "Users can update own orders" ON public.orders;

-- Wallets: remove self-update; mutations only via SECURITY DEFINER functions
DROP POLICY IF EXISTS "Users can update own wallet" ON public.wallets;

-- Profiles: block role tampering via WITH CHECK on self-update
DROP POLICY IF EXISTS "Users can update own profile" ON public.profiles;
CREATE POLICY "Users can update own profile" ON public.profiles
  FOR UPDATE TO authenticated
  USING (auth.uid() = user_id)
  WITH CHECK (
    auth.uid() = user_id
    AND role IS NOT DISTINCT FROM (SELECT p.role FROM public.profiles p WHERE p.user_id = auth.uid())
  );

-- Referral codes: enforce visits = 0 on self-insert
DROP POLICY IF EXISTS "Users can insert own referral code" ON public.referral_codes;
CREATE POLICY "Users can insert own referral code" ON public.referral_codes
  FOR INSERT TO authenticated
  WITH CHECK (auth.uid() = user_id AND COALESCE(visits, 0) = 0);
