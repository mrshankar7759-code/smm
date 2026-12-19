
CREATE TABLE IF NOT EXISTS public.rate_limits (
  bucket_key text NOT NULL,
  window_start timestamptz NOT NULL,
  count integer NOT NULL DEFAULT 0,
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (bucket_key, window_start)
);

GRANT ALL ON public.rate_limits TO service_role;
ALTER TABLE public.rate_limits ENABLE ROW LEVEL SECURITY;
CREATE POLICY "service role manages rate limits"
  ON public.rate_limits FOR ALL TO service_role USING (true) WITH CHECK (true);

CREATE INDEX IF NOT EXISTS idx_rate_limits_window ON public.rate_limits (window_start);

-- Atomic sliding-window-ish (fixed bucket) rate limiter.
-- Returns { allowed, count, limit, retry_after_seconds }
CREATE OR REPLACE FUNCTION public.check_rate_limit(
  p_key text,
  p_max integer,
  p_window_seconds integer
) RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_bucket timestamptz;
  v_count integer;
  v_retry integer;
BEGIN
  IF p_key IS NULL OR p_max IS NULL OR p_window_seconds IS NULL OR p_max < 1 OR p_window_seconds < 1 THEN
    RETURN jsonb_build_object('allowed', true, 'count', 0, 'limit', p_max);
  END IF;

  v_bucket := to_timestamp(floor(extract(epoch FROM now()) / p_window_seconds) * p_window_seconds);

  INSERT INTO public.rate_limits(bucket_key, window_start, count, updated_at)
    VALUES (p_key, v_bucket, 1, now())
  ON CONFLICT (bucket_key, window_start)
    DO UPDATE SET count = public.rate_limits.count + 1, updated_at = now()
  RETURNING count INTO v_count;

  -- Opportunistic cleanup of old buckets (>1h) for this key
  DELETE FROM public.rate_limits
    WHERE bucket_key = p_key AND window_start < now() - interval '1 hour';

  IF v_count > p_max THEN
    v_retry := p_window_seconds - floor(extract(epoch FROM now() - v_bucket))::int;
    RETURN jsonb_build_object(
      'allowed', false, 'count', v_count, 'limit', p_max,
      'retry_after_seconds', GREATEST(v_retry, 1)
    );
  END IF;

  RETURN jsonb_build_object('allowed', true, 'count', v_count, 'limit', p_max);
END;
$$;

REVOKE ALL ON FUNCTION public.check_rate_limit(text,integer,integer) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.check_rate_limit(text,integer,integer) TO service_role;

-- Patch place_order_atomic to enforce per-user limit: 30 orders / 60s
CREATE OR REPLACE FUNCTION public.place_order_atomic(
  p_service_id uuid,
  p_link text,
  p_quantity integer,
  p_price numeric,
  p_is_drip_feed boolean DEFAULT false,
  p_drip_runs integer DEFAULT NULL,
  p_drip_interval integer DEFAULT NULL,
  p_drip_interval_unit text DEFAULT NULL,
  p_drip_quantity_per_run integer DEFAULT NULL
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_user uuid := auth.uid();
  v_balance numeric;
  v_total_spent numeric;
  v_new_balance numeric;
  v_order_id uuid;
  v_order_number bigint;
  v_dupe uuid;
  v_rl jsonb;
BEGIN
  IF v_user IS NULL THEN
    RETURN jsonb_build_object('ok', false, 'error', 'Not authenticated');
  END IF;

  -- Rate limit: 30 orders per 60s per user
  v_rl := public.check_rate_limit('order:' || v_user::text, 30, 60);
  IF NOT (v_rl->>'allowed')::boolean THEN
    RETURN jsonb_build_object(
      'ok', false,
      'error', 'Too many orders. Try again in ' || (v_rl->>'retry_after_seconds') || 's.',
      'rate_limited', true
    );
  END IF;

  IF p_quantity IS NULL OR p_quantity < 1 OR p_price IS NULL OR p_price < 0 THEN
    RETURN jsonb_build_object('ok', false, 'error', 'Invalid quantity or price');
  END IF;

  SELECT balance, total_spent INTO v_balance, v_total_spent
    FROM public.wallets WHERE user_id = v_user FOR UPDATE;

  IF NOT FOUND THEN
    RETURN jsonb_build_object('ok', false, 'error', 'Wallet not found');
  END IF;

  IF v_balance < p_price THEN
    RETURN jsonb_build_object('ok', false, 'error', 'Insufficient balance');
  END IF;

  SELECT id INTO v_dupe FROM public.orders
   WHERE user_id = v_user AND link = p_link AND service_id = p_service_id
     AND status IN ('pending','processing') LIMIT 1;
  IF v_dupe IS NOT NULL THEN
    RETURN jsonb_build_object('ok', false, 'error', 'You already have an active order for this service on this link.');
  END IF;

  v_new_balance := v_balance - p_price;

  UPDATE public.wallets
     SET balance = v_new_balance,
         total_spent = COALESCE(v_total_spent,0) + p_price,
         updated_at = now()
   WHERE user_id = v_user;

  INSERT INTO public.orders (
    user_id, service_id, link, quantity, price, status, remains,
    is_drip_feed, drip_runs, drip_interval, drip_interval_unit, drip_quantity_per_run
  ) VALUES (
    v_user, p_service_id, p_link, p_quantity, p_price, 'processing', p_quantity,
    COALESCE(p_is_drip_feed,false), p_drip_runs, p_drip_interval, p_drip_interval_unit, p_drip_quantity_per_run
  ) RETURNING id, order_number INTO v_order_id, v_order_number;

  INSERT INTO public.transactions (
    user_id, type, amount, balance_after, order_id, description, status
  ) VALUES (
    v_user, 'order', -p_price, v_new_balance, v_order_id,
    'Order #' || v_order_number, 'completed'
  );

  RETURN jsonb_build_object(
    'ok', true, 'order_id', v_order_id,
    'order_number', v_order_number, 'new_balance', v_new_balance
  );
END;
$$;

REVOKE ALL ON FUNCTION public.place_order_atomic(uuid,text,integer,numeric,boolean,integer,integer,text,integer) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.place_order_atomic(uuid,text,integer,numeric,boolean,integer,integer,text,integer) TO authenticated;
