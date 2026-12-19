
-- 1. Orders: drop user insert policy (force use of place_order_atomic RPC)
DROP POLICY IF EXISTS "Users can create their own orders" ON public.orders;
DROP POLICY IF EXISTS "Users can insert their own orders" ON public.orders;

-- 2. Wallets: drop user self-insert and self-update policies
DROP POLICY IF EXISTS "Users can insert their own wallet" ON public.wallets;
DROP POLICY IF EXISTS "Users can create their own wallet" ON public.wallets;
DROP POLICY IF EXISTS "Users can update their own wallet" ON public.wallets;

-- 3. Profiles: drop legacy api_key column
ALTER TABLE public.profiles DROP COLUMN IF EXISTS api_key;

-- 4. Referral codes: block direct user UPDATEs (visits managed server-side only)
DROP POLICY IF EXISTS "Users can update their own referral code" ON public.referral_codes;
CREATE POLICY "Block client updates on referral codes"
  ON public.referral_codes FOR UPDATE
  TO authenticated
  USING (false)
  WITH CHECK (false);

-- 5. Revoke EXECUTE from authenticated on sensitive SECURITY DEFINER functions
REVOKE EXECUTE ON FUNCTION public.credit_wallet_zapupi(text, text, text, jsonb) FROM PUBLIC, authenticated;
REVOKE EXECUTE ON FUNCTION public.create_referral_earning(uuid, uuid, numeric) FROM PUBLIC, authenticated;
REVOKE EXECUTE ON FUNCTION public.check_rate_limit(text, integer, integer) FROM PUBLIC, authenticated;
