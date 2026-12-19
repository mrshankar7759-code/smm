// deno-lint-ignore-file no-explicit-any
// Phase 5: start a platform subscription checkout (rental SaaS billing).
//
// - Authenticated user JWT required (verify_jwt stays ON in config.toml).
// - Price, discount and total are computed SERVER-SIDE from rental_plans +
//   coupons. Any amount sent by the client is ignored.
// - Creates billing_checkout_sessions + subscription_invoices(open) +
//   subscription_payments(pending) + payment_attempts, then asks the
//   gateway adapter for a hosted checkout. This function NEVER activates a
//   paid subscription: activation happens in billing-webhook after
//   signature verification / ZapUPI re-verification.
// - Two non-payment paths, clearly distinct from paid activation:
//   trial  (plan.trial_days > 0, purpose 'new', first subscription)
//   comped (server total is exactly 0: free plan, 100% coupon, or
//           proration credit; no gateway charge exists)
// - Gateway not configured -> 503 naming the exact missing env vars, and
//   the session/payment are marked failed. Nothing is faked.
//
// NOT LIVE until deployed on the VPS self-hosted Supabase + migrations
// 0001-0004 applied + gateway env vars set (see BILLING-GATEWAYS.md).

import { createAdminClient, isAdmin, requireUser } from '../_shared/auth.ts'
import {
  BILLING_CYCLES,
  BillingError,
  GATEWAYS,
  createGatewayCheckout,
  missingEnvForGateway,
  priceForCycle,
  round2,
  slugify,
  validateCoupon,
  type BillingCycle,
  type BillingEnv,
  type CheckoutPurpose,
  type GatewayId,
} from '../_shared/billing.ts'
import { audit, notify, provisionOrActivate } from '../_shared/billing-provision.ts'
import { createLogger, newRequestId } from '../_shared/logger.ts'

const corsHeaders = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type',
  'Access-Control-Allow-Methods': 'POST, OPTIONS',
}

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...corsHeaders, 'Content-Type': 'application/json' },
  })
}

function billingEnv(): BillingEnv {
  const names = [
    'ZAPUPI_ZAP_KEY',
    'RAZORPAY_KEY_ID',
    'RAZORPAY_KEY_SECRET',
    'RAZORPAY_WEBHOOK_SECRET',
    'STRIPE_SECRET_KEY',
    'STRIPE_WEBHOOK_SECRET',
  ]
  const env: BillingEnv = {}
  for (const name of names) env[name] = Deno.env.get(name)
  return env
}

Deno.serve(async (req: Request) => {
  if (req.method === 'OPTIONS') return new Response('ok', { headers: corsHeaders })
  if (req.method !== 'POST') return json({ error: 'Method not allowed' }, 405)

  const log = createLogger('billing-checkout', { request_id: newRequestId() })
  const admin = createAdminClient()

  const caller = await requireUser(req, admin)
  if (!caller?.userId) return json({ error: 'Unauthorized' }, 401)
  const userId = caller.userId

  let body: any
  try {
    body = await req.json()
  } catch {
    return json({ error: 'Invalid JSON body' }, 400)
  }

  const planId = String(body.plan_id ?? '')
  const cycle = String(body.cycle ?? '') as BillingCycle
  const gateway = String(body.gateway ?? '') as GatewayId
  const purpose = String(body.purpose ?? 'new') as CheckoutPurpose
  const couponCode = body.coupon_code ? String(body.coupon_code).trim() : null
  const tenantId: string | null = body.tenant_id ? String(body.tenant_id) : null
  const panelName: string | null = body.panel_name ? String(body.panel_name).trim() : null
  const panelSlug: string | null = body.panel_slug ? slugify(String(body.panel_slug)) : null
  const skipTrial = body.skip_trial === true
  const allowAdditional = body.allow_additional === true
  const idempotencyKey = body.idempotency_key
    ? String(body.idempotency_key).slice(0, 128)
    : `checkout:${userId}:${crypto.randomUUID()}`

  if (!planId) return json({ error: 'plan_id is required' }, 400)
  if (!BILLING_CYCLES.includes(cycle)) return json({ error: 'Invalid cycle' }, 400)
  if (!GATEWAYS.includes(gateway)) {
    return json({ error: `gateway must be one of ${GATEWAYS.join(', ')}` }, 400)
  }
  if (!['new', 'renew', 'upgrade', 'downgrade'].includes(purpose)) {
    return json({ error: 'Invalid purpose' }, 400)
  }
  if (purpose === 'new' && tenantId) {
    return json({ error: 'tenant_id must be omitted for purpose=new; use renew/upgrade' }, 400)
  }
  if (purpose !== 'new' && !tenantId) {
    return json({ error: 'tenant_id is required for renew/upgrade/downgrade' }, 400)
  }
  if (body.panel_slug && !panelSlug) return json({ error: 'Invalid panel_slug' }, 400)

  try {
    // Idempotent replay: same key + same user returns the existing session.
    const { data: existing } = await admin
      .from('billing_checkout_sessions')
      .select('*')
      .eq('idempotency_key', idempotencyKey)
      .maybeSingle()
    if (existing) {
      if (existing.user_id !== userId) return json({ error: 'Idempotency key conflict' }, 409)
      return json({
        checkout_id: existing.id,
        status: existing.status,
        payment_url: existing.metadata?.payment_url ?? null,
        gateway_order_id: existing.gateway_ref,
        gateway_client_payload: existing.metadata?.gateway_client_payload ?? null,
        amount: Number(existing.amount),
        discount: Number(existing.discount),
        idempotent_replay: true,
      })
    }

    // ---- Plan (server-side price; client amount never trusted) ----
    const { data: plan, error: planErr } = await admin
      .from('rental_plans')
      .select('*')
      .eq('id', planId)
      .maybeSingle()
    if (planErr) throw new Error(planErr.message)
    if (!plan) return json({ error: 'Plan not found' }, 404)
    if (!plan.is_active || plan.archived_at) return json({ error: 'Plan is not available' }, 400)
    let subtotal = priceForCycle(plan, cycle)
    if (subtotal === null) {
      return json({ error: `Plan has no ${cycle} price` }, 400)
    }
    const currency = 'INR' // rental_plans has no currency column in Phase 5

    // ---- Ownership for existing-tenant purposes ----
    let targetSubscription: any = null
    if (tenantId) {
      const [{ data: membership }, platformAdmin] = await Promise.all([
        admin
          .from('tenant_memberships')
          .select('role')
          .eq('tenant_id', tenantId)
          .eq('user_id', userId)
          .maybeSingle(),
        isAdmin(userId, admin),
      ])
      const allowed =
        platformAdmin || membership?.role === 'owner' || membership?.role === 'finance'
      if (!allowed) return json({ error: 'You do not manage billing for this panel' }, 403)

      const { data: sub } = await admin
        .from('subscriptions')
        .select('*')
        .eq('tenant_id', tenantId)
        .order('created_at', { ascending: false })
        .limit(1)
        .maybeSingle()
      if (!sub) {
        return json(
          { error: 'This panel has no subscription yet; use purpose=new for a new panel' },
          409,
        )
      }
      targetSubscription = sub
    }

    // ---- Proration for mid-cycle plan change (server-side, mirrors UI preview) ----
    // Charge only the remaining-time difference; the original period end
    // is kept (metadata.keep_period_end). Negative difference = credit,
    // charged 0 now (credit recorded in metadata/audit, not paid out).
    let proration: Record<string, unknown> | null = null
    if (
      (purpose === 'upgrade' || purpose === 'downgrade') &&
      targetSubscription?.current_period_start &&
      targetSubscription?.current_period_end &&
      targetSubscription.plan_id !== planId
    ) {
      const { data: currentPlan } = await admin
        .from('rental_plans')
        .select('*')
        .eq('id', targetSubscription.plan_id)
        .maybeSingle()
      const oldPrice = currentPlan ? priceForCycle(currentPlan, cycle) : null
      const startMs = new Date(targetSubscription.current_period_start).getTime()
      const endMs = new Date(targetSubscription.current_period_end).getTime()
      const totalMs = endMs - startMs
      if (oldPrice !== null && subtotal !== null && totalMs > 0 && endMs > Date.now()) {
        const fraction = Math.min(1, (endMs - Date.now()) / totalMs)
        const unusedCredit = round2(oldPrice * fraction)
        const newPlanCharge = round2(subtotal * fraction)
        const amountDue = round2(newPlanCharge - unusedCredit)
        proration = {
          unused_credit: unusedCredit,
          new_plan_charge: newPlanCharge,
          amount_due: amountDue,
          credit_amount: amountDue < 0 ? round2(-amountDue) : 0,
          keep_period_end: targetSubscription.current_period_end,
          from_plan_id: targetSubscription.plan_id,
        }
        subtotal = Math.max(0, amountDue)
      }
    }

    // ---- Slug availability for a new panel (final check at provision) ----
    if (purpose === 'new' && panelSlug) {
      const { data: taken } = await admin
        .from('tenants')
        .select('id')
        .eq('slug', panelSlug)
        .maybeSingle()
      if (taken) return json({ error: 'panel_slug is already taken' }, 409)
    }

    // ---- Prior purchase / trial eligibility ----
    const { data: ownerMemberships } = await admin
      .from('tenant_memberships')
      .select('tenant_id')
      .eq('user_id', userId)
      .eq('role', 'owner')
    const ownedTenantIds = (ownerMemberships ?? []).map((m: any) => m.tenant_id)
    // Duplicate-panel guard: an owner of a live panel cannot create
    // another via default checkout. Explicit "Create another panel"
    // in Rental Admin sends allow_additional=true.
    if (purpose === 'new' && !allowAdditional && ownedTenantIds.length > 0) {
      const { data: ownedTenants } = await admin
        .from('tenants').select('id,slug,name,status,is_default,archived_at')
        .in('id', ownedTenantIds)
      const live = (ownedTenants ?? []).filter((t: any) =>
        !t.is_default && !t.archived_at &&
        ['trial', 'active', 'grace', 'suspended'].includes(t.status))
      if (live.length > 0) {
        return json({
          error: 'Your panel is already active. Open Rental Admin to manage it, or use Create another panel there.',
          code: 'existing_panel',
          tenant_slug: live[0].slug,
        }, 409)
      }
      const { data: liveSubs } = await admin
        .from('subscriptions').select('id,tenant_id,status')
        .in('tenant_id', ownedTenantIds)
        .in('status', ['trial', 'active', 'past_due', 'grace', 'suspended'])
        .limit(1)
      if ((liveSubs ?? []).length > 0) {
        return json({
          error: 'Your panel subscription is already active. Open Rental Admin to manage it.',
          code: 'existing_panel',
        }, 409)
      }
    }
    let hasPriorSubscription = false
    if (ownedTenantIds.length > 0) {
      const { count } = await admin
        .from('subscriptions')
        .select('id', { count: 'exact', head: true })
        .in('tenant_id', ownedTenantIds)
      hasPriorSubscription = (count ?? 0) > 0
    }
    const { count: priorSessionCount } = await admin
      .from('billing_checkout_sessions')
      .select('id', { count: 'exact', head: true })
      .eq('user_id', userId)
      .in('status', ['trial', 'paid', 'comped'])
    const hasPriorPurchase = hasPriorSubscription || (priorSessionCount ?? 0) > 0

    // ---- Coupon (validated server-side; redeemed only after payment) ----
    let coupon: any = null
    let discount = 0
    if (couponCode) {
      const escaped = couponCode.replace(/[%_\\]/g, '\\$&')
      const { data: found, error: couponErr } = await admin
        .from('coupons')
        .select('*')
        .eq('scope', 'platform')
        .ilike('code', escaped)
        .maybeSingle()
      if (couponErr) throw new Error(couponErr.message)
      if (!found) return json({ error: 'Coupon not found' }, 400)
      coupon = found
      const { count: userRedemptions } = await admin
        .from('coupon_redemptions')
        .select('id', { count: 'exact', head: true })
        .eq('coupon_id', coupon.id)
        .eq('user_id', userId)
      const decision = validateCoupon(coupon, {
        subtotal,
        planId,
        currency,
        now: new Date(),
        userRedemptions: userRedemptions ?? 0,
        hasPriorPurchase,
      })
      if (decision.ok === false) return json({ error: decision.reason }, 400)
      discount = decision.discount
    }
    const total = round2(subtotal - discount)

    const trialDays = Number(plan.trial_days ?? 0)
    const trialEligible =
      !skipTrial && purpose === 'new' && trialDays > 0 && !hasPriorPurchase

    // ---- Create session + invoice + payment + attempt rows ----
    const { data: session, error: sessionErr } = await admin
      .from('billing_checkout_sessions')
      .insert({
        user_id: userId,
        tenant_id: tenantId,
        plan_id: planId,
        cycle,
        purpose,
        gateway,
        amount: trialEligible ? 0 : total,
        subtotal,
        discount: trialEligible ? 0 : discount,
        coupon_id: trialEligible ? null : coupon?.id ?? null,
        currency,
        status: 'pending',
        panel_name: panelName,
        panel_slug: panelSlug,
        idempotency_key: idempotencyKey,
        metadata: {
          plan_name: plan.name,
          subscription_id: targetSubscription?.id ?? null,
          ...(proration ? { proration, keep_period_end: proration.keep_period_end } : {}),
          ...(trialEligible && couponCode
            ? { coupon_code_deferred: couponCode }
            : {}),
        },
      })
      .select('*')
      .single()
    if (sessionErr || !session) {
      if (sessionErr?.code === '23505') {
        return json({ error: 'Duplicate checkout (idempotency key already used)' }, 409)
      }
      throw new Error(sessionErr?.message ?? 'checkout session create failed')
    }

    const { data: invoice, error: invoiceErr } = await admin
      .from('subscription_invoices')
      .insert({
        tenant_id: tenantId,
        subscription_id: targetSubscription?.id ?? null,
        checkout_session_id: session.id,
        invoice_number: `INV-${session.id.replace(/-/g, '').slice(0, 12).toUpperCase()}`,
        amount: trialEligible ? 0 : total,
        subtotal,
        discount_amount: trialEligible ? 0 : discount,
        currency,
        status: 'open',
        due_at: new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString(),
        line_items: [
          {
            description: `${plan.name} (${cycle})${trialEligible ? ' — trial' : ''}`,
            amount: trialEligible ? 0 : total,
          },
        ],
      })
      .select('id')
      .single()
    if (invoiceErr || !invoice) throw new Error(invoiceErr?.message ?? 'invoice create failed')

    const { data: payment, error: paymentErr } = await admin
      .from('subscription_payments')
      .insert({
        tenant_id: tenantId,
        invoice_id: invoice.id,
        checkout_session_id: session.id,
        coupon_id: trialEligible ? null : coupon?.id ?? null,
        discount_amount: trialEligible ? 0 : discount,
        gateway,
        amount: trialEligible ? 0 : total,
        status: 'pending',
        idempotency_key: `checkout:${session.id}`,
      })
      .select('id')
      .single()
    if (paymentErr || !payment) throw new Error(paymentErr?.message ?? 'payment create failed')

    const { data: attempt } = await admin
      .from('payment_attempts')
      .insert({
        checkout_session_id: session.id,
        subscription_payment_id: payment.id,
        gateway,
        status: 'pending',
        raw_status: trialEligible ? 'trial' : total === 0 ? 'comped' : 'checkout_created',
      })
      .select('id')
      .single()

    const failCheckout = async (reason: string) => {
      await admin
        .from('billing_checkout_sessions')
        .update({ status: 'failed', updated_at: new Date().toISOString() })
        .eq('id', session.id)
      await admin
        .from('subscription_payments')
        .update({ status: 'failed', raw_status: reason.slice(0, 200) })
        .eq('id', payment.id)
      await admin
        .from('subscription_invoices')
        .update({ status: 'void' })
        .eq('id', invoice.id)
      if (attempt?.id) {
        await admin
          .from('payment_attempts')
          .update({ status: 'error', error: reason.slice(0, 500), updated_at: new Date().toISOString() })
          .eq('id', attempt.id)
      }
    }

    // ---- Trial path (no payment, clearly not a paid activation) ----
    if (trialEligible) {
      const result = await provisionOrActivate(admin, session, {
        mode: 'trial',
        trialDays,
      })
      await admin
        .from('billing_checkout_sessions')
        .update({ status: 'trial', tenant_id: result.tenantId, updated_at: new Date().toISOString() })
        .eq('id', session.id)
      await admin
        .from('subscription_invoices')
        .update({ tenant_id: result.tenantId, subscription_id: result.subscriptionId, status: 'paid', paid_at: new Date().toISOString() })
        .eq('id', invoice.id)
      // No money moved: payment row is voided via raw_status, NOT 'success'.
      await admin
        .from('subscription_payments')
        .update({
          tenant_id: result.tenantId,
          status: 'failed',
          raw_status: 'trial_no_payment',
        })
        .eq('id', payment.id)
      await audit(admin, {
        actorId: userId,
        tenantId: result.tenantId,
        action: 'subscription.trial_started',
        entity: 'subscription',
        entityId: result.subscriptionId,
        after: { plan_id: planId, cycle, trial_days: trialDays, checkout_id: session.id },
      })
      await notify(admin, {
        tenantId: result.tenantId,
        userId,
        kind: 'trial_started',
        title: 'Your panel trial has started',
        body: `${plan.name} trial is active until ${result.periodEnd}. No payment was taken.`,
        dedupeKey: `checkout:${session.id}:trial_started`,
      })
      log.info('trial_started', { checkout_id: session.id, tenant_id: result.tenantId })
      return json({
        checkout_id: session.id,
        status: 'trial',
        trial: true,
        tenant_id: result.tenantId,
        subscription_id: result.subscriptionId,
        trial_ends_at: result.periodEnd,
        amount: 0,
        discount: 0,
        payment_url: null,
      })
    }

    // ---- Free/comped path: server-computed total is 0 (free plan,
    // 100% coupon, or proration credit). No gateway is contacted and
    // no payment is fabricated; activation is server-verified by the
    // plan price itself. ----
    if (total === 0) {
      const result = await provisionOrActivate(admin, session, { mode: 'comped' })
      const { data: redeemed } = coupon ? await admin.rpc('redeem_coupon_atomic', {
        p_coupon_id: coupon.id,
        p_tenant_id: result.tenantId,
        p_user_id: userId,
        p_reference: session.id,
        p_amount: discount,
      }) : { data: null }
      await admin
        .from('billing_checkout_sessions')
        .update({ status: 'comped', tenant_id: result.tenantId, updated_at: new Date().toISOString() })
        .eq('id', session.id)
      await admin
        .from('subscription_invoices')
        .update({ tenant_id: result.tenantId, subscription_id: result.subscriptionId, status: 'paid', paid_at: new Date().toISOString() })
        .eq('id', invoice.id)
      await admin
        .from('subscription_payments')
        .update({
          tenant_id: result.tenantId,
          status: 'success',
          raw_status: subtotal === 0 ? 'free_plan_no_charge' : 'coupon_full_discount_no_charge',
          // verified_at stays null: no gateway payment exists to verify.
        })
        .eq('id', payment.id)
      if (attempt?.id) {
        await admin
          .from('payment_attempts')
          .update({ status: 'success', raw_status: 'comped', updated_at: new Date().toISOString() })
          .eq('id', attempt.id)
      }
      await audit(admin, {
        actorId: userId,
        tenantId: result.tenantId,
        action: 'subscription.comped',
        entity: 'subscription',
        entityId: result.subscriptionId,
        after: { plan_id: planId, cycle, coupon_id: coupon?.id ?? null, discount, proration, free_plan: subtotal === 0, redeemed: redeemed === true, checkout_id: session.id },
      })
      await notify(admin, {
        tenantId: result.tenantId,
        userId,
        kind: 'subscription_activated',
        title: 'Your panel subscription is active',
        body: subtotal === 0 ? `${plan.name} (${cycle}) is free and now active. No payment was taken.` : `${plan.name} (${cycle}) was activated with no amount due (coupon/proration credit covered it).`,
        dedupeKey: `checkout:${session.id}:activated`,
      })
      return json({
        checkout_id: session.id,
        status: 'comped',
        tenant_id: result.tenantId,
        subscription_id: result.subscriptionId,
        period_end: result.periodEnd,
        amount: 0,
        discount,
        payment_url: null,
      })
    }

    // ---- Paid path: gateway must be configured, else honest 503 ----
    const env = billingEnv()
    const missing = missingEnvForGateway(gateway, env, 'checkout')
    const successUrl = Deno.env.get('BILLING_SUCCESS_URL')
    const cancelUrl = Deno.env.get('BILLING_CANCEL_URL')
    if (gateway !== 'razorpay') {
      if (!successUrl) missing.push('BILLING_SUCCESS_URL')
      if (!cancelUrl) missing.push('BILLING_CANCEL_URL')
    }
    if (missing.length > 0) {
      await failCheckout(`not configured: missing ${missing.join(', ')}`)
      log.error('gateway_not_configured', { gateway, missing })
      return json(
        {
          error: `not configured: missing ${missing.join(', ')}`,
          missing_env: missing,
          checkout_id: session.id,
          status: 'failed',
        },
        503,
      )
    }

    const functionsBase = (
      Deno.env.get('BILLING_PUBLIC_FUNCTIONS_URL') || Deno.env.get('SUPABASE_URL')!
    ).replace(/\/$/, '')
    // ZapUPI order_id is alphanumeric; derive a unique one from the session.
    const reference =
      gateway === 'zapupi'
        ? `BILL${session.id.replace(/-/g, '').slice(0, 24)}`
        : session.id

    let checkout
    try {
      checkout = await createGatewayCheckout(
        gateway,
        {
          amount: total,
          currency,
          reference,
          description: `${plan.name} (${cycle}) panel subscription`,
          successUrl: successUrl || '',
          cancelUrl: cancelUrl || '',
          webhookUrl: `${functionsBase}/functions/v1/billing-webhook?gateway=${gateway}`,
          metadata: { purpose, cycle },
        },
        env,
      )
    } catch (e) {
      const err = e as BillingError
      await failCheckout(err.message)
      log.error('gateway_checkout_failed', { gateway, error: err.message })
      if (err.code === 'not_configured') {
        return json(
          { error: err.message, missing_env: err.missingEnv, checkout_id: session.id, status: 'failed' },
          503,
        )
      }
      return json({ error: err.message, checkout_id: session.id, status: 'failed' }, 502)
    }

    await admin
      .from('billing_checkout_sessions')
      .update({
        gateway_ref: checkout.gatewayRef,
        metadata: {
          ...(session.metadata ?? {}),
          payment_url: checkout.paymentUrl,
          gateway_client_payload: checkout.clientPayload,
        },
        updated_at: new Date().toISOString(),
      })
      .eq('id', session.id)
    await admin
      .from('subscription_payments')
      .update({ gateway_ref: checkout.gatewayRef })
      .eq('id', payment.id)
    if (attempt?.id) {
      await admin
        .from('payment_attempts')
        .update({ gateway_ref: checkout.gatewayRef, updated_at: new Date().toISOString() })
        .eq('id', attempt.id)
    }

    log.info('checkout_created', {
      checkout_id: session.id,
      gateway,
      purpose,
      amount: total,
      discount,
    })
    return json({
      checkout_id: session.id,
      status: 'pending',
      payment_url: checkout.paymentUrl,
      gateway_order_id: checkout.gatewayRef,
      // Razorpay only: {key_id, order_id, amount, currency} for Checkout.js.
      gateway_client_payload: checkout.clientPayload,
      amount: total,
      subtotal,
      discount,
      currency,
    })
  } catch (e) {
    log.error('unhandled_error', { error: e })
    return json({ error: (e as Error).message }, 500)
  }
})
