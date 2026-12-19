CREATE POLICY "admins can view all zapupi deposits"
ON public.zapupi_deposits
FOR SELECT
TO authenticated
USING (public.has_role(auth.uid(), 'admin'::public.app_role));