CREATE TABLE IF NOT EXISTS public.zapupi_deposits (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
  order_id text UNIQUE NOT NULL,
  amount_inr numeric(12,2) NOT NULL CHECK (amount_inr >= 50 AND amount_inr <= 100000),
  status text NOT NULL DEFAULT 'pending',
  utr text,
  gateway_order_id text,
  payment_url text,
  gateway_response jsonb,
  credited_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

GRANT SELECT ON public.zapupi_deposits TO authenticated;
GRANT ALL ON public.zapupi_deposits TO service_role;

ALTER TABLE public.zapupi_deposits ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS "users see own deposits" ON public.zapupi_deposits;
CREATE POLICY "users see own deposits"
  ON public.zapupi_deposits FOR SELECT
  TO authenticated
  USING (user_id = auth.uid());

CREATE INDEX IF NOT EXISTS idx_zapupi_user ON public.zapupi_deposits(user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_zapupi_status ON public.zapupi_deposits(status);

DROP TRIGGER IF EXISTS update_zapupi_deposits_updated_at ON public.zapupi_deposits;
CREATE TRIGGER update_zapupi_deposits_updated_at
  BEFORE UPDATE ON public.zapupi_deposits
  FOR EACH ROW EXECUTE FUNCTION public.update_updated_at_column();

CREATE OR REPLACE FUNCTION public.credit_wallet_zapupi(
  p_order_id text,
  p_utr text,
  p_gateway_order_id text,
  p_gateway_response jsonb
) RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_deposit public.zapupi_deposits%ROWTYPE;
  v_new_balance numeric;
BEGIN
  PERFORM pg_advisory_xact_lock(hashtext('zapupi:' || p_order_id));

  SELECT * INTO v_deposit FROM public.zapupi_deposits
   WHERE order_id = p_order_id FOR UPDATE;

  IF NOT FOUND THEN
    RETURN jsonb_build_object('ok', false, 'reason', 'not_found');
  END IF;

  IF v_deposit.status = 'success' THEN
    RETURN jsonb_build_object('ok', true, 'already_credited', true, 'new_balance', (
      SELECT balance FROM public.wallets WHERE user_id = v_deposit.user_id
    ));
  END IF;

  INSERT INTO public.wallets (user_id, balance, total_deposited, total_spent)
  VALUES (v_deposit.user_id, 0, 0, 0)
  ON CONFLICT (user_id) DO NOTHING;

  UPDATE public.wallets
     SET balance = balance + v_deposit.amount_inr,
         total_deposited = total_deposited + v_deposit.amount_inr,
         updated_at = now()
   WHERE user_id = v_deposit.user_id
   RETURNING balance INTO v_new_balance;

  UPDATE public.zapupi_deposits
     SET status='success',
         utr = COALESCE(p_utr, utr),
         gateway_order_id = COALESCE(p_gateway_order_id, gateway_order_id),
         gateway_response = COALESCE(p_gateway_response, gateway_response),
         credited_at = now(),
         updated_at = now()
   WHERE order_id = p_order_id;

  INSERT INTO public.transactions(
    user_id, type, amount, balance_after, status,
    payment_method, payment_reference, description
  ) VALUES (
    v_deposit.user_id, 'deposit', v_deposit.amount_inr, v_new_balance, 'completed',
    'zapupi_upi', COALESCE(p_utr, p_order_id),
    'ZapUPI auto-credit • ' || p_order_id
  );

  RETURN jsonb_build_object('ok', true, 'new_balance', v_new_balance);
END;
$$;

REVOKE ALL ON FUNCTION public.credit_wallet_zapupi(text, text, text, jsonb) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.credit_wallet_zapupi(text, text, text, jsonb) FROM anon;
REVOKE ALL ON FUNCTION public.credit_wallet_zapupi(text, text, text, jsonb) FROM authenticated;
GRANT EXECUTE ON FUNCTION public.credit_wallet_zapupi(text, text, text, jsonb) TO service_role;