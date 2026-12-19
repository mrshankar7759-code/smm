-- Drop the overly permissive update policy
DROP POLICY IF EXISTS "Anyone can increment visits by code" ON public.referral_codes;

-- Create a more secure service-role only update (handled by edge function)
-- Users should not be able to update visit counts directly
-- The visit increment will be done via edge function with service role