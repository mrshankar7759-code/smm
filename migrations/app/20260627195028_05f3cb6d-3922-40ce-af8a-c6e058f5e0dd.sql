
-- Composite indexes for hot query paths
CREATE INDEX IF NOT EXISTS idx_orders_user_created ON public.orders (user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_orders_active_status ON public.orders (status, created_at DESC) WHERE status IN ('pending','processing');
CREATE INDEX IF NOT EXISTS idx_orders_user_link_service ON public.orders (user_id, service_id, link) WHERE status IN ('pending','processing');
CREATE INDEX IF NOT EXISTS idx_orders_provider_order_id ON public.orders (provider_order_id) WHERE provider_order_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_transactions_user_created ON public.transactions (user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_transactions_order_type ON public.transactions (order_id, type) WHERE order_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_api_logs_created ON public.api_request_logs (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_drip_run_logs_order ON public.drip_run_logs (order_id, run_number);
CREATE INDEX IF NOT EXISTS idx_notifications_user_created ON public.notifications (user_id, created_at DESC);

-- Atomic order placement: row-level lock on wallet prevents over-spend under concurrent load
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
BEGIN
  IF v_user IS NULL THEN
    RETURN jsonb_build_object('ok', false, 'error', 'Not authenticated');
  END IF;

  IF p_quantity IS NULL OR p_quantity < 1 OR p_price IS NULL OR p_price < 0 THEN
    RETURN jsonb_build_object('ok', false, 'error', 'Invalid quantity or price');
  END IF;

  -- Lock wallet row to serialize concurrent orders for same user
  SELECT balance, total_spent INTO v_balance, v_total_spent
    FROM public.wallets WHERE user_id = v_user FOR UPDATE;

  IF NOT FOUND THEN
    RETURN jsonb_build_object('ok', false, 'error', 'Wallet not found');
  END IF;

  IF v_balance < p_price THEN
    RETURN jsonb_build_object('ok', false, 'error', 'Insufficient balance');
  END IF;

  -- Per-service link block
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
    'ok', true,
    'order_id', v_order_id,
    'order_number', v_order_number,
    'new_balance', v_new_balance
  );
END;
$$;

REVOKE ALL ON FUNCTION public.place_order_atomic(uuid,text,integer,numeric,boolean,integer,integer,text,integer) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.place_order_atomic(uuid,text,integer,numeric,boolean,integer,integer,text,integer) TO authenticated;
