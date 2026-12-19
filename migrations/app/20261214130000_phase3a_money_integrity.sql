-- ============================================================================
-- Phase 3a — Money integrity (server-side pricing, dispatch claim, refunds)
-- Date: 2026-12-14
--
-- Purpose (AUDIT.md sections 8/9):
--   1. place_order_atomic trusted the client-supplied p_price (only checked
--      p_price >= 0), so a direct RPC call could order for 0. Price is now
--      ALWAYS computed server-side from services.price; p_price is kept in
--      the signature for compatibility and ignored completely.
--   2. No atomic dispatch claim -> double provider dispatch was possible.
--      claim_order_dispatch / release_order_dispatch fix that.
--   3. Refunds were read-modify-write with no idempotency or cap ->
--      double-refund possible. refund_order_atomic is idempotent on a
--      'phase3a:%' payment_reference and capped at price - refunded_amount.
--   4. update-drip-order changed quantity with no wallet adjustment.
--      adjust_order_charge_atomic reprices and settles the delta atomically.
--
-- Deploy order:
--   Apply this migration BEFORE deploying edge functions that call
--   place_order_for_user / claim_order_dispatch / release_order_dispatch /
--   refund_order_atomic / adjust_order_charge_atomic. The existing frontend
--   keeps working unchanged (same place_order_atomic signature; new orders
--   start as 'pending' instead of 'processing', so process-order must claim
--   via claim_order_dispatch — until that ships, pending orders simply wait
--   instead of being double-dispatched).
--
-- Rollback: ~/workspace/organicsmm/rental-saas/migrations/phase3a_rollback.sql
--   (intentionally NOT in supabase/migrations/, so the CLI never applies it
--   as a forward migration).
--
-- Additive / reversible: new nullable/defaulted columns, new partial unique
-- indexes, CREATE OR REPLACE of place_order_atomic (same signature), new
-- functions. No data is rewritten. No secrets in this file.
-- ============================================================================

-- ----------------------------------------------------------------------------
-- 1. Additive columns + indexes
-- ----------------------------------------------------------------------------

ALTER TABLE public.orders
  ADD COLUMN IF NOT EXISTS dispatch_claimed_at timestamptz,
  ADD COLUMN IF NOT EXISTS refunded_amount numeric NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS idempotency_key text;

-- Client idempotency keys (column reserved now; wrappers do not accept a key
-- yet, so existing rows are all NULL and unaffected by this index).
CREATE UNIQUE INDEX IF NOT EXISTS orders_user_idempotency_key_uidx
  ON public.orders (user_id, idempotency_key)
  WHERE idempotency_key IS NOT NULL;

-- Ledger idempotency for Phase 3a money movements. Every reference written
-- by the functions below uses the 'phase3a:' prefix, so this partial unique
-- index is the hard backstop against double-charge / double-refund even if
-- a caller retries concurrently. (If pre-existing rows somehow already use
-- this prefix with duplicates, index creation fails loudly — investigate,
-- do not drop the index.)
CREATE UNIQUE INDEX IF NOT EXISTS transactions_phase3a_reference_uidx
  ON public.transactions (payment_reference)
  WHERE payment_reference LIKE 'phase3a:%';

-- ----------------------------------------------------------------------------
-- 2. Provider keys: RLS is already admin-only, verified in migrations:
--      20260119110011: ALTER TABLE public.providers ENABLE ROW LEVEL SECURITY
--      20260119110236: "Admins can view/insert/update/delete providers"
--                      policies, all TO authenticated USING/WITH CHECK
--                      public.has_role(auth.uid(), 'admin')
--    No anon/public policy exists, so no new policy is added here (adding a
--    duplicate would only create drift). Re-asserting RLS enable is a no-op
--    safeguard in case it was ever disabled out-of-band.
--    TODO (needs a Vault/key-management decision, out of scope for 3a):
--    providers.api_key is stored plaintext and returned to the admin browser.
--    Encrypt at rest (Supabase Vault / pgsodium) and stop returning the raw
--    key to the client; edge functions should read it server-side only.
-- ----------------------------------------------------------------------------

ALTER TABLE public.providers ENABLE ROW LEVEL SECURITY;

-- ----------------------------------------------------------------------------
-- 3. Internal core: shared order placement with server-side pricing.
--    SECURITY DEFINER; NOT callable by anon/authenticated (see grants), so a
--    logged-in user cannot pass someone else's p_user_id. Only the two
--    wrappers below (and service_role) can reach it. When a SECURITY DEFINER
--    wrapper calls it, the execute-privilege check runs as the function
--    owner, so no grant to authenticated is needed or given.
--
--    p_price is accepted for signature compatibility and IGNORED completely:
--    never validated, never compared, never stored. The charged price is
--    round(services.price * p_quantity / 1000, 4).
--
--    Lock order: service row (FOR SHARE) -> wallet row (FOR UPDATE) ->
--    order insert. The wallet lock also serialises the duplicate-active-
--    order check per user.
-- ----------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION public.place_order_core(
  p_user_id uuid,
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
  v_service public.services%ROWTYPE;
  v_min integer;
  v_max integer;
  v_per_run integer;
  v_server_price numeric;
  v_balance numeric;
  v_total_spent numeric;
  v_new_balance numeric;
  v_order_id uuid;
  v_order_number bigint;
  v_dupe uuid;
  v_rl jsonb;
BEGIN
  -- p_price intentionally unused: client-supplied price is never trusted.
  IF p_user_id IS NULL THEN
    RETURN jsonb_build_object('ok', false, 'error', 'Not authenticated');
  END IF;

  IF p_link IS NULL OR btrim(p_link) = '' THEN
    RETURN jsonb_build_object('ok', false, 'error', 'Link is required');
  END IF;

  IF p_quantity IS NULL OR p_quantity < 1 THEN
    RETURN jsonb_build_object('ok', false, 'error', 'Invalid quantity');
  END IF;

  -- Rate limit: 30 orders per 60s per user (unchanged from previous version)
  v_rl := public.check_rate_limit('order:' || p_user_id::text, 30, 60);
  IF NOT (v_rl->>'allowed')::boolean THEN
    RETURN jsonb_build_object(
      'ok', false,
      'error', 'Too many orders. Try again in ' || (v_rl->>'retry_after_seconds') || 's.',
      'rate_limited', true
    );
  END IF;

  SELECT * INTO v_service
    FROM public.services
   WHERE id = p_service_id
   FOR SHARE;

  IF NOT FOUND THEN
    RETURN jsonb_build_object('ok', false, 'error', 'Service not found');
  END IF;

  IF NOT COALESCE(v_service.is_active, false) THEN
    RETURN jsonb_build_object('ok', false, 'error', 'Service is not active');
  END IF;

  IF v_service.price IS NULL OR v_service.price < 0 THEN
    RETURN jsonb_build_object('ok', false, 'error', 'Service price is not configured');
  END IF;

  v_min := COALESCE(v_service.min_quantity, 1);
  v_max := COALESCE(v_service.max_quantity, 2147483647);
  -- Quantity bounds: for a multi-run drip order p_quantity is the TOTAL
  -- across runs and the provider min/max apply PER RUN (validated below),
  -- so the total may exceed max_quantity. Non-drip orders are bounded
  -- directly. (The web UI additionally caps drip totals at max_quantity;
  -- the public API sends per-run quantity and relies on this.)
  IF COALESCE(p_is_drip_feed, false) AND COALESCE(p_drip_runs, 0) > 1 THEN
    IF p_quantity < v_min THEN
      RETURN jsonb_build_object(
        'ok', false,
        'error', 'Quantity must be at least ' || v_min
      );
    END IF;
  ELSIF p_quantity < v_min OR p_quantity > v_max THEN
    RETURN jsonb_build_object(
      'ok', false,
      'error', 'Quantity must be between ' || v_min || ' and ' || v_max
    );
  END IF;

  IF p_drip_interval_unit IS NOT NULL
     AND p_drip_interval_unit NOT IN ('minutes', 'hours', 'days') THEN
    RETURN jsonb_build_object('ok', false, 'error', 'Invalid drip interval unit');
  END IF;

  -- Drip-feed validation (only when it actually splits into multiple runs)
  IF COALESCE(p_is_drip_feed, false) AND COALESCE(p_drip_runs, 0) > 1 THEN
    IF NOT COALESCE(v_service.drip_feed_enabled, false) THEN
      RETURN jsonb_build_object('ok', false, 'error', 'Drip feed is not enabled for this service');
    END IF;
    IF p_drip_interval IS NULL OR p_drip_interval < 1 THEN
      RETURN jsonb_build_object('ok', false, 'error', 'Drip interval must be at least 1');
    END IF;
    v_per_run := COALESCE(p_drip_quantity_per_run, floor(p_quantity::numeric / p_drip_runs)::integer);
    IF v_per_run < 1 OR v_per_run < v_min OR v_per_run > v_max THEN
      RETURN jsonb_build_object(
        'ok', false,
        'error', 'Drip quantity per run must be between ' || GREATEST(v_min, 1) || ' and ' || v_max
      );
    END IF;
    -- p_quantity is the TOTAL across runs; per-run * runs must not exceed it
    IF v_per_run::bigint * p_drip_runs > p_quantity THEN
      RETURN jsonb_build_object('ok', false, 'error', 'Drip quantity per run exceeds total quantity');
    END IF;
  END IF;

  -- Server-side price: the only price that is ever charged or stored.
  v_server_price := round(v_service.price * p_quantity / 1000, 4);

  SELECT balance, total_spent INTO v_balance, v_total_spent
    FROM public.wallets
   WHERE user_id = p_user_id
   FOR UPDATE;

  IF NOT FOUND THEN
    RETURN jsonb_build_object('ok', false, 'error', 'Wallet not found');
  END IF;

  IF v_balance < v_server_price THEN
    RETURN jsonb_build_object('ok', false, 'error', 'Insufficient balance');
  END IF;

  SELECT id INTO v_dupe FROM public.orders
   WHERE user_id = p_user_id AND link = p_link AND service_id = p_service_id
     AND status IN ('pending','processing') LIMIT 1;
  IF v_dupe IS NOT NULL THEN
    RETURN jsonb_build_object('ok', false, 'error', 'You already have an active order for this service on this link.');
  END IF;

  v_new_balance := v_balance - v_server_price;

  UPDATE public.wallets
     SET balance = v_new_balance,
         total_spent = COALESCE(v_total_spent, 0) + v_server_price,
         updated_at = now()
   WHERE user_id = p_user_id;

  -- 'pending' (was 'processing'): dispatch must now go through
  -- claim_order_dispatch, which flips it to 'processing' exactly once.
  INSERT INTO public.orders (
    user_id, service_id, link, quantity, price, status, remains,
    is_drip_feed, drip_runs, drip_interval, drip_interval_unit, drip_quantity_per_run
  ) VALUES (
    p_user_id, p_service_id, p_link, p_quantity, v_server_price, 'pending', p_quantity,
    COALESCE(p_is_drip_feed, false), p_drip_runs, p_drip_interval, p_drip_interval_unit, p_drip_quantity_per_run
  ) RETURNING id, order_number INTO v_order_id, v_order_number;

  INSERT INTO public.transactions (
    user_id, type, amount, balance_after, order_id, description, status, payment_reference
  ) VALUES (
    p_user_id, 'order', -v_server_price, v_new_balance, v_order_id,
    'Order #' || v_order_number, 'completed', 'phase3a:order:' || v_order_id::text
  );

  RETURN jsonb_build_object(
    'ok', true,
    'order_id', v_order_id,
    'order_number', v_order_number,
    'new_balance', v_new_balance,
    'price', v_server_price
  );
END;
$$;

REVOKE ALL ON FUNCTION public.place_order_core(uuid,uuid,text,integer,numeric,boolean,integer,integer,text,integer)
  FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.place_order_core(uuid,uuid,text,integer,numeric,boolean,integer,integer,text,integer)
  TO service_role;

-- ----------------------------------------------------------------------------
-- 4. Public wrapper: same signature as before (frontend compatible).
--    User is auth.uid(); p_price ignored (see core).
-- ----------------------------------------------------------------------------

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
BEGIN
  IF auth.uid() IS NULL THEN
    RETURN jsonb_build_object('ok', false, 'error', 'Not authenticated');
  END IF;
  RETURN public.place_order_core(
    auth.uid(), p_service_id, p_link, p_quantity, p_price,
    p_is_drip_feed, p_drip_runs, p_drip_interval, p_drip_interval_unit,
    p_drip_quantity_per_run
  );
END;
$$;

REVOKE ALL ON FUNCTION public.place_order_atomic(uuid,text,integer,numeric,boolean,integer,integer,text,integer)
  FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.place_order_atomic(uuid,text,integer,numeric,boolean,integer,integer,text,integer)
  TO authenticated, service_role;

-- ----------------------------------------------------------------------------
-- 5. Service-role wrapper for public-api (API-key auth happens in the edge
--    function; the resolved user id is passed in). service_role ONLY:
--    authenticated must never be able to order as someone else.
-- ----------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION public.place_order_for_user(
  p_user_id uuid,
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
BEGIN
  RETURN public.place_order_core(
    p_user_id, p_service_id, p_link, p_quantity, p_price,
    p_is_drip_feed, p_drip_runs, p_drip_interval, p_drip_interval_unit,
    p_drip_quantity_per_run
  );
END;
$$;

REVOKE ALL ON FUNCTION public.place_order_for_user(uuid,uuid,text,integer,numeric,boolean,integer,integer,text,integer)
  FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.place_order_for_user(uuid,uuid,text,integer,numeric,boolean,integer,integer,text,integer)
  TO service_role;

-- ----------------------------------------------------------------------------
-- 6. Atomic dispatch claim. Exactly one concurrent caller wins: the UPDATE
--    is a single statement, so row locking serialises claimants and only
--    the first still matches the WHERE clause.
--    Claimable when: not yet dispatched to provider AND
--      (status='pending'    AND (never claimed OR claim stale > 15 min)) OR
--      (status='processing' AND never claimed)  -- legacy pre-3a orders
--    A 'processing' order WITH a claim is never reclaimable here: its
--    provider outcome is ambiguous until release_order_dispatch moves it
--    back to 'pending', after which the 15-minute stale rule applies.
-- ----------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION public.claim_order_dispatch(p_order_id uuid)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_claimed_id uuid;
  v_status text;
  v_provider_order_id text;
  v_claimed_at timestamptz;
BEGIN
  IF p_order_id IS NULL THEN
    RETURN jsonb_build_object('claimed', false, 'reason', 'missing_order_id');
  END IF;

  UPDATE public.orders
     SET dispatch_claimed_at = now(),
         status = 'processing',
         updated_at = now()
   WHERE id = p_order_id
     AND provider_order_id IS NULL
     AND (
       (status = 'pending'
         AND (dispatch_claimed_at IS NULL
              OR dispatch_claimed_at < now() - interval '15 minutes'))
       OR
       (status = 'processing' AND dispatch_claimed_at IS NULL)
     )
  RETURNING id INTO v_claimed_id;

  IF v_claimed_id IS NOT NULL THEN
    RETURN jsonb_build_object('claimed', true, 'order_id', v_claimed_id);
  END IF;

  SELECT status, provider_order_id, dispatch_claimed_at
    INTO v_status, v_provider_order_id, v_claimed_at
    FROM public.orders WHERE id = p_order_id;

  IF NOT FOUND THEN
    RETURN jsonb_build_object('claimed', false, 'reason', 'not_found');
  ELSIF v_provider_order_id IS NOT NULL THEN
    RETURN jsonb_build_object('claimed', false, 'reason', 'already_dispatched');
  ELSIF v_status NOT IN ('pending', 'processing') THEN
    RETURN jsonb_build_object('claimed', false, 'reason', 'status_not_claimable', 'status', v_status);
  ELSE
    RETURN jsonb_build_object('claimed', false, 'reason', 'already_claimed', 'dispatch_claimed_at', v_claimed_at);
  END IF;
END;
$$;

REVOKE ALL ON FUNCTION public.claim_order_dispatch(uuid) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.claim_order_dispatch(uuid) TO service_role;

-- ----------------------------------------------------------------------------
-- 7. Release a claim after a failed/ambiguous provider call.
--    dispatch_claimed_at is KEPT on purpose: the provider may actually have
--    accepted the order, so the order only becomes reclaimable via the
--    15-minute stale rule in claim_order_dispatch, giving status checks a
--    chance to reconcile first. Only applies while provider_order_id IS
--    NULL and the order is in the claimed ('processing') state; releasing
--    an already-'pending' order is an idempotent no-op.
-- ----------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION public.release_order_dispatch(p_order_id uuid, p_error text)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_released_id uuid;
  v_status text;
  v_provider_order_id text;
BEGIN
  IF p_order_id IS NULL THEN
    RETURN jsonb_build_object('ok', false, 'released', false, 'reason', 'missing_order_id');
  END IF;

  UPDATE public.orders
     SET status = 'pending',
         error_message = p_error,
         updated_at = now()
         -- dispatch_claimed_at intentionally unchanged (see header)
   WHERE id = p_order_id
     AND provider_order_id IS NULL
     AND status = 'processing'
  RETURNING id INTO v_released_id;

  IF v_released_id IS NOT NULL THEN
    RETURN jsonb_build_object('ok', true, 'released', true, 'order_id', v_released_id);
  END IF;

  SELECT status, provider_order_id INTO v_status, v_provider_order_id
    FROM public.orders WHERE id = p_order_id;

  IF NOT FOUND THEN
    RETURN jsonb_build_object('ok', false, 'released', false, 'reason', 'not_found');
  ELSIF v_provider_order_id IS NOT NULL THEN
    RETURN jsonb_build_object('ok', false, 'released', false, 'reason', 'already_dispatched');
  ELSIF v_status = 'pending' THEN
    RETURN jsonb_build_object('ok', true, 'released', true, 'reason', 'already_pending');
  ELSE
    RETURN jsonb_build_object('ok', false, 'released', false, 'reason', 'status_not_releasable', 'status', v_status);
  END IF;
END;
$$;

REVOKE ALL ON FUNCTION public.release_order_dispatch(uuid,text) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.release_order_dispatch(uuid,text) TO service_role;

-- ----------------------------------------------------------------------------
-- 8. Idempotent, capped refund.
--    Lock order: order row, then wallet row (same as adjust below).
--    Idempotency: p_reference must use the 'phase3a:' prefix so the partial
--    unique index covers it. The existence check runs after the order lock,
--    which serialises retries for the same order; reusing one reference for
--    a DIFFERENT order is a caller bug and the unique index will abort that
--    transaction with no money moved.
--    Cap: cumulative refunds never exceed orders.price.
-- ----------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION public.refund_order_atomic(
  p_order_id uuid,
  p_amount numeric,
  p_reason text,
  p_reference text,
  p_new_status text DEFAULT NULL
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_order public.orders%ROWTYPE;
  v_amount numeric;
  v_balance numeric;
  v_total_spent numeric;
  v_new_balance numeric;
BEGIN
  IF p_order_id IS NULL OR p_amount IS NULL OR p_amount <= 0 THEN
    RETURN jsonb_build_object('ok', false, 'error', 'Invalid refund amount');
  END IF;
  IF p_reference IS NULL OR p_reference NOT LIKE 'phase3a:%' THEN
    RETURN jsonb_build_object('ok', false, 'error', 'Refund reference must use the phase3a: prefix');
  END IF;
  IF p_new_status IS NOT NULL
     AND p_new_status NOT IN ('pending','processing','completed','partial','failed','sleeping','cancelled') THEN
    RETURN jsonb_build_object('ok', false, 'error', 'Invalid order status');
  END IF;

  SELECT * INTO v_order FROM public.orders WHERE id = p_order_id FOR UPDATE;
  IF NOT FOUND THEN
    RETURN jsonb_build_object('ok', false, 'error', 'Order not found');
  END IF;

  IF EXISTS (
    SELECT 1 FROM public.transactions
     WHERE payment_reference = p_reference
       AND payment_reference LIKE 'phase3a:%'
  ) THEN
    SELECT balance INTO v_balance FROM public.wallets WHERE user_id = v_order.user_id;
    RETURN jsonb_build_object(
      'ok', true, 'refunded', 0, 'already_refunded', true, 'new_balance', v_balance
    );
  END IF;

  v_amount := round(LEAST(p_amount, v_order.price - COALESCE(v_order.refunded_amount, 0)), 4);

  IF v_amount <= 0 THEN
    -- Fully refunded already: no money moves and no ledger row is written
    -- (so this reference is not consumed), but a requested status change
    -- still applies, e.g. marking a fully-refunded order 'cancelled'.
    IF p_new_status IS NOT NULL THEN
      UPDATE public.orders
         SET status = p_new_status,
             error_message = p_reason,
             updated_at = now()
       WHERE id = p_order_id;
    END IF;
    SELECT balance INTO v_balance FROM public.wallets WHERE user_id = v_order.user_id;
    RETURN jsonb_build_object(
      'ok', true, 'refunded', 0, 'already_refunded', false, 'new_balance', v_balance
    );
  END IF;

  SELECT balance, total_spent INTO v_balance, v_total_spent
    FROM public.wallets WHERE user_id = v_order.user_id FOR UPDATE;
  IF NOT FOUND THEN
    RETURN jsonb_build_object('ok', false, 'error', 'Wallet not found');
  END IF;

  v_new_balance := v_balance + v_amount;

  UPDATE public.wallets
     SET balance = v_new_balance,
         total_spent = GREATEST(0, COALESCE(v_total_spent, 0) - v_amount),
         updated_at = now()
   WHERE user_id = v_order.user_id;

  UPDATE public.orders
     SET refunded_amount = COALESCE(refunded_amount, 0) + v_amount,
         status = COALESCE(p_new_status, status),
         error_message = CASE WHEN p_new_status IS NOT NULL THEN p_reason ELSE error_message END,
         updated_at = now()
   WHERE id = p_order_id;

  INSERT INTO public.transactions (
    user_id, type, amount, balance_after, order_id, description, status, payment_reference
  ) VALUES (
    v_order.user_id, 'refund', v_amount, v_new_balance, p_order_id,
    p_reason, 'completed', p_reference
  );

  RETURN jsonb_build_object(
    'ok', true, 'refunded', v_amount, 'already_refunded', false,
    'new_balance', v_new_balance
  );
END;
$$;

REVOKE ALL ON FUNCTION public.refund_order_atomic(uuid,numeric,text,text,text) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.refund_order_atomic(uuid,numeric,text,text,text) TO service_role;

-- ----------------------------------------------------------------------------
-- 9. Reprice an order to a new quantity (update-drip-order) and settle the
--    delta against the wallet atomically.
--    Lock order: order row -> service row (FOR SHARE) -> wallet row.
--    Idempotent on p_reference ('phase3a:' prefix required), same rules as
--    refund_order_atomic.
--
--    Accounting note (deliberate): effective paid = price - refunded_amount.
--    delta = new_price - effective paid. After settling, orders.price is set
--    to new_price, so refunded_amount is reset to 0 to keep the invariant
--    price - refunded_amount = net amount actually paid. (Bumping
--    refunded_amount by the refunded delta while ALSO overwriting price
--    would double-count and shrink the future refund cap below what the
--    user actually paid.) Cumulative refund history remains in the
--    transactions ledger, which is the source of truth.
-- ----------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION public.adjust_order_charge_atomic(
  p_order_id uuid,
  p_new_quantity integer,
  p_reason text,
  p_reference text
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_order public.orders%ROWTYPE;
  v_service public.services%ROWTYPE;
  v_min integer;
  v_max integer;
  v_old_price numeric;
  v_new_price numeric;
  v_effective_paid numeric;
  v_delta numeric;
  v_balance numeric;
  v_total_spent numeric;
  v_new_balance numeric;
BEGIN
  IF p_order_id IS NULL OR p_new_quantity IS NULL OR p_new_quantity < 1 THEN
    RETURN jsonb_build_object('ok', false, 'error', 'Invalid quantity');
  END IF;
  IF p_reference IS NULL OR p_reference NOT LIKE 'phase3a:%' THEN
    RETURN jsonb_build_object('ok', false, 'error', 'Adjustment reference must use the phase3a: prefix');
  END IF;

  SELECT * INTO v_order FROM public.orders WHERE id = p_order_id FOR UPDATE;
  IF NOT FOUND THEN
    RETURN jsonb_build_object('ok', false, 'error', 'Order not found');
  END IF;

  IF EXISTS (
    SELECT 1 FROM public.transactions
     WHERE payment_reference = p_reference
       AND payment_reference LIKE 'phase3a:%'
  ) THEN
    SELECT balance INTO v_balance FROM public.wallets WHERE user_id = v_order.user_id;
    RETURN jsonb_build_object(
      'ok', true, 'already_applied', true,
      'old_price', v_order.price, 'new_price', v_order.price,
      'delta', 0, 'new_balance', v_balance
    );
  END IF;

  SELECT * INTO v_service FROM public.services WHERE id = v_order.service_id FOR SHARE;
  IF NOT FOUND THEN
    RETURN jsonb_build_object('ok', false, 'error', 'Service not found');
  END IF;
  -- Note: is_active is NOT required here; repricing an existing order must
  -- still work after a service is deactivated.
  IF v_service.price IS NULL OR v_service.price < 0 THEN
    RETURN jsonb_build_object('ok', false, 'error', 'Service price is not configured');
  END IF;

  v_min := COALESCE(v_service.min_quantity, 1);
  v_max := COALESCE(v_service.max_quantity, 2147483647);
  -- Same bounds rule as place_order_core: drip totals may exceed
  -- max_quantity; the per-run quantity is what min/max constrain.
  IF COALESCE(v_order.is_drip_feed, false) AND COALESCE(v_order.drip_runs, 0) > 1 THEN
    IF p_new_quantity < v_min
       OR floor(p_new_quantity::numeric / v_order.drip_runs) < v_min
       OR ceil(p_new_quantity::numeric / v_order.drip_runs) > v_max THEN
      RETURN jsonb_build_object(
        'ok', false,
        'error', 'Drip quantity per run must be between ' || v_min || ' and ' || v_max
      );
    END IF;
  ELSIF p_new_quantity < v_min OR p_new_quantity > v_max THEN
    RETURN jsonb_build_object(
      'ok', false,
      'error', 'Quantity must be between ' || v_min || ' and ' || v_max
    );
  END IF;

  v_old_price := v_order.price;
  v_new_price := round(v_service.price * p_new_quantity / 1000, 4);
  v_effective_paid := v_order.price - COALESCE(v_order.refunded_amount, 0);
  v_delta := v_new_price - v_effective_paid;

  SELECT balance, total_spent INTO v_balance, v_total_spent
    FROM public.wallets WHERE user_id = v_order.user_id FOR UPDATE;
  IF NOT FOUND THEN
    RETURN jsonb_build_object('ok', false, 'error', 'Wallet not found');
  END IF;

  IF v_delta > 0 AND v_balance < v_delta THEN
    RETURN jsonb_build_object('ok', false, 'error', 'Insufficient balance');
  END IF;

  v_new_balance := v_balance - v_delta;

  UPDATE public.wallets
     SET balance = v_new_balance,
         total_spent = GREATEST(0, COALESCE(v_total_spent, 0) + v_delta),
         updated_at = now()
   WHERE user_id = v_order.user_id;

  UPDATE public.orders
     SET quantity = p_new_quantity,
         price = v_new_price,
         remains = p_new_quantity,
         refunded_amount = 0,
         updated_at = now()
   WHERE id = p_order_id;

  -- Ledger row is written even when delta = 0 so the reference is consumed
  -- and a retry is a clean no-op. amount is signed: debit negative (like
  -- order charges), refund positive.
  INSERT INTO public.transactions (
    user_id, type, amount, balance_after, order_id, description, status, payment_reference
  ) VALUES (
    v_order.user_id,
    CASE WHEN v_delta > 0 THEN 'order' ELSE 'refund' END,
    -v_delta, v_new_balance, p_order_id,
    p_reason, 'completed', p_reference
  );

  RETURN jsonb_build_object(
    'ok', true,
    'old_price', v_old_price,
    'new_price', v_new_price,
    'delta', v_delta,
    'new_balance', v_new_balance
  );
END;
$$;

REVOKE ALL ON FUNCTION public.adjust_order_charge_atomic(uuid,integer,text,text) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.adjust_order_charge_atomic(uuid,integer,text,text) TO service_role;
