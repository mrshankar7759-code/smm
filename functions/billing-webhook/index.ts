// deno-lint-ignore-file no-explicit-any
// Phase 5: gateway webhooks for platform subscription billing.
// POST /functions/v1/billing-webhook?gateway=zapupi|razorpay|stripe
//
// verify_jwt=false (gateways send no Supabase JWT); authenticity is proven
// in code before ANY state change:
//   razorpay  HMAC-SHA256(raw body, RAZORPAY_WEBHOOK_SECRET)
//   stripe    t/v1 HMAC(raw body, STRIPE_WEBHOOK_SECRET) + 300s tolerance
//   zapupi    no signature exists -> server-to-server order-status
//             re-verification with ZAPUPI_ZAP_KEY (payload is only a hint)
// Invalid signature -> 400. ZapUPI payload with no order ref -> 200 ignored
// (existing zapupi-webhook pattern). Duplicate event -> 200 no-op via
// webhook_events unique(source, event_key).
//
// Activation happens ONLY here, only on a verified success whose amount
// matches the server-computed checkout session. Amount mismatch records an
// error and does NOT activate. Failure never suspends immediately:
// subscription goes past_due with a 7-day grace + dunning retry schedule.
// Refund: full refund of the current period suspends; partial refund is
// recorded only.
//
// NOT LIVE until deployed on the VPS + migrations 0001-0004 + gateway
// webhook URLs configured (see BILLING-GATEWAYS.md).

import { createAdminClient } from '../_shared/auth.ts'
import {
  BillingError,
  GATEWAYS,
  amountsMatch,
  verifyWebhook,
  type BillingEnv,
  type GatewayId,
  type VerifiedPaymentEvent,
} from '../_shared/billing.ts'
import { audit, notify, provisionOrActivate } from '../_shared/billing-provision.ts'
import { createLogger, newRequestId } from '../_shared/logger.ts'

const GRACE_DAYS = 7
const RETRY_DELAY_DAYS = [1, 3, 7] // dunning retry schedule by stage

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  })
}

async function sha256Hex(text: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text))
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('')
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

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i

Deno.serve(async (req: Request) => {
  if (req.method !== 'POST') return json({ error: 'Method not allowed' }, 405)
  const log = createLogger('billing-webhook', { request_id: newRequestId() })
  const gateway = new URL(req.url).searchParams.get('gateway') as GatewayId | null
  if (!gateway || !GATEWAYS.includes(gateway)) {
    return json({ error: 'gateway query param must be zapupi|razorpay|stripe' }, 400)
  }

  // Raw body first: HMAC verification breaks on any re-encoding.
  const rawBody = await req.text()
  const admin = createAdminClient()

  let event: VerifiedPaymentEvent
  try {
    event = await verifyWebhook(gateway, rawBody, req.headers, billingEnv())
  } catch (e) {
    const err = e as BillingError
    log.warn('verification_failed', { gateway, code: err.code, error: err.message })
    if (err.code === 'invalid_signature') return json({ error: 'Invalid signature' }, 400)
    if (err.code === 'not_configured') {
      return json({ error: err.message, missing_env: err.missingEnv }, 503)
    }
    // Gateway re-verification unreachable (ZapUPI): 502 so it retries.
    return json({ error: err.message }, 502)
  }

  // ZapUPI payload without an order ref: nothing to verify or act on.
  if (event.status === 'ignored' && !event.checkoutRef && gateway === 'zapupi') {
    log.info('ignored_no_order_ref', { gateway })
    return json({ ok: true, ignored: 'no order ref' })
  }

  // ---- Dedupe via webhook_events unique(source, event_key) ----
  const source = `billing:${gateway}`
  const payloadHash = await sha256Hex(rawBody)
  let webhookRowId: string | null = null
  const { data: inserted, error: insertErr } = await admin
    .from('webhook_events')
    .insert({
      source,
      event_key: event.eventKey,
      payload_hash: payloadHash,
      status: 'received',
      attempts: 1,
    })
    .select('id')
    .single()
  if (insertErr) {
    const { data: existing } = await admin
      .from('webhook_events')
      .select('*')
      .eq('source', source)
      .eq('event_key', event.eventKey)
      .maybeSingle()
    if (!existing) {
      log.error('webhook_event_insert_failed', { error: insertErr.message })
      return json({ error: 'Could not record webhook event' }, 500)
    }
    const staleReceived =
      existing.status === 'received' &&
      Date.now() - new Date(existing.created_at).getTime() > 10 * 60 * 1000
    if (existing.status === 'processed' || (existing.status === 'received' && !staleReceived)) {
      log.info('duplicate_webhook_noop', { gateway, event_key: event.eventKey })
      return json({ ok: true, duplicate: true })
    }
    // Previous attempt errored (or crashed >10m ago): reprocess. All
    // handlers below are idempotent, so replay cannot double-activate.
    webhookRowId = existing.id
    await admin
      .from('webhook_events')
      .update({ status: 'received', attempts: (existing.attempts ?? 0) + 1, last_error: null })
      .eq('id', existing.id)
  } else {
    webhookRowId = inserted.id
  }

  const finishWebhook = async (status: string, lastError?: string, tenantId?: string | null) => {
    if (!webhookRowId) return
    await admin
      .from('webhook_events')
      .update({
        status,
        last_error: lastError ?? null,
        tenant_id: tenantId ?? null,
        processed_at: status === 'processed' ? new Date().toISOString() : null,
      })
      .eq('id', webhookRowId)
  }

  try {
    if (event.status === 'ignored') {
      await finishWebhook('processed')
      return json({ ok: true, ignored: event.rawStatus })
    }

    // ---- Locate checkout session / payment ----
    let session: any = null
    if (event.checkoutRef) {
      const { data } = await admin
        .from('billing_checkout_sessions')
        .select('*')
        .eq('gateway', gateway)
        .eq('gateway_ref', event.checkoutRef)
        .maybeSingle()
      session = data
      if (!session && UUID_RE.test(event.checkoutRef)) {
        // Stripe charge.refunded carries our session id in metadata.
        const { data: byId } = await admin
          .from('billing_checkout_sessions')
          .select('*')
          .eq('id', event.checkoutRef)
          .maybeSingle()
        session = byId
      }
    }
    if (!session && event.gatewayTxnId) {
      // Razorpay refund entities carry payment_id, not order_id.
      const { data: paymentByTxn } = await admin
        .from('subscription_payments')
        .select('checkout_session_id')
        .eq('gateway', gateway)
        .eq('gateway_txn_id', event.gatewayTxnId)
        .maybeSingle()
      if (paymentByTxn?.checkout_session_id) {
        const { data } = await admin
          .from('billing_checkout_sessions')
          .select('*')
          .eq('id', paymentByTxn.checkout_session_id)
          .maybeSingle()
        session = data
      }
    }
    if (!session) {
      // Authentic event, but not one of our billing checkouts (e.g. a
      // wallet deposit order pointed at the wrong webhook URL).
      log.warn('unknown_checkout_ref', { gateway, checkout_ref: event.checkoutRef })
      await finishWebhook('processed', 'unknown checkout ref')
      return json({ ok: true, ignored: 'unknown checkout ref' })
    }

    const { data: payment } = await admin
      .from('subscription_payments')
      .select('*')
      .eq('checkout_session_id', session.id)
      .order('created_at', { ascending: false })
      .limit(1)
      .maybeSingle()
    const now = new Date()
    const nowIso = now.toISOString()

    const recordAttempt = async (status: string, error?: string) => {
      await admin.from('payment_attempts').insert({
        checkout_session_id: session.id,
        subscription_payment_id: payment?.id ?? null,
        gateway,
        gateway_ref: session.gateway_ref,
        status,
        raw_status: event.rawStatus,
        error: error ?? null,
      })
    }

    // ================= SUCCESS =================
    if (event.status === 'success') {
      if (session.status === 'paid') {
        await finishWebhook('processed', undefined, session.tenant_id)
        return json({ ok: true, already_processed: true })
      }
      // Amount/currency must match the server-computed session total.
      // (ZapUPI may omit amount in order-status; status was still
      // re-verified server-to-server, and the session amount is ours.)
      const currencyMismatch =
        event.currency && event.currency.toUpperCase() !== String(session.currency).toUpperCase()
      const amountMismatch =
        event.amount !== null && !amountsMatch(event.amount, Number(session.amount))
      if (currencyMismatch || amountMismatch) {
        const detail = `amount mismatch: gateway ${event.amount} ${event.currency} vs session ${session.amount} ${session.currency}`
        log.error('amount_mismatch', { checkout_id: session.id, detail })
        await recordAttempt('error', detail)
        await audit(admin, {
          tenantId: session.tenant_id,
          action: 'billing.amount_mismatch',
          entity: 'billing_checkout_session',
          entityId: session.id,
          after: { gateway, gateway_amount: event.amount, session_amount: session.amount },
        })
        await notify(admin, {
          tenantId: session.tenant_id,
          userId: session.user_id,
          kind: 'payment_amount_mismatch',
          title: 'Payment needs review',
          body: 'We received a payment whose amount does not match your checkout. Your subscription was not changed; support will review it.',
          dedupeKey: `checkout:${session.id}:amount_mismatch`,
        })
        // 200: retrying the same verified event cannot fix the amount.
        await finishWebhook('error', detail, session.tenant_id)
        return json({ ok: true, activated: false, error: 'amount_mismatch' })
      }

      if (payment && payment.status !== 'success') {
        await admin
          .from('subscription_payments')
          .update({
            status: 'success',
            gateway_txn_id: event.gatewayTxnId ?? payment.gateway_txn_id,
            raw_status: event.rawStatus,
            verified_at: nowIso,
          })
          .eq('id', payment.id)
      }

      const result = await provisionOrActivate(admin, session, { mode: 'paid', now })

      if (payment) {
        await admin
          .from('subscription_payments')
          .update({ tenant_id: result.tenantId })
          .eq('id', payment.id)
      }
      await admin
        .from('subscription_invoices')
        .update({
          tenant_id: result.tenantId,
          subscription_id: result.subscriptionId,
          status: 'paid',
          paid_at: nowIso,
        })
        .eq('checkout_session_id', session.id)
        .neq('status', 'refunded')

      // Coupon redeemed exactly once (atomic RPC + unique reference).
      let couponRedeemed: boolean | null = null
      if (session.coupon_id) {
        const { data: redeemed, error: redeemErr } = await admin.rpc('redeem_coupon_atomic', {
          p_coupon_id: session.coupon_id,
          p_tenant_id: result.tenantId,
          p_user_id: session.user_id,
          p_reference: session.id,
          p_amount: Number(session.discount),
        })
        couponRedeemed = redeemed === true
        if (redeemErr || !couponRedeemed) {
          // Payment is real and activation stands; an over-limit coupon is
          // an ops issue to review, not a reason to un-pay the customer.
          log.warn('coupon_redeem_not_applied', {
            checkout_id: session.id,
            error: redeemErr?.message ?? 'already redeemed or usage limit reached',
          })
        }
      }

      await admin
        .from('billing_checkout_sessions')
        .update({ status: 'paid', tenant_id: result.tenantId, updated_at: nowIso })
        .eq('id', session.id)
      await recordAttempt('success')
      await audit(admin, {
        tenantId: result.tenantId,
        action: `subscription.${session.purpose === 'new' ? 'activated' : session.purpose}`,
        entity: 'subscription',
        entityId: result.subscriptionId,
        after: {
          checkout_id: session.id,
          gateway,
          amount: Number(session.amount),
          discount: Number(session.discount),
          coupon_redeemed: couponRedeemed,
          period_end: result.periodEnd,
        },
      })
      await notify(admin, {
        tenantId: result.tenantId,
        userId: session.user_id,
        kind: 'subscription_activated',
        title: 'Your panel subscription is active',
        body: `Payment confirmed. Your subscription is active until ${result.periodEnd}.`,
        dedupeKey: `checkout:${session.id}:activated`,
      })
      await finishWebhook('processed', undefined, result.tenantId)
      log.info('activated', { checkout_id: session.id, tenant_id: result.tenantId })
      return json({ ok: true, activated: true, tenant_id: result.tenantId })
    }

    // ================= FAILED =================
    if (event.status === 'failed') {
      if (payment && payment.status === 'pending') {
        await admin
          .from('subscription_payments')
          .update({
            status: 'failed',
            gateway_txn_id: event.gatewayTxnId ?? payment.gateway_txn_id,
            raw_status: event.rawStatus,
          })
          .eq('id', payment.id)
      }
      if (session.status === 'pending') {
        await admin
          .from('billing_checkout_sessions')
          .update({ status: 'failed', updated_at: nowIso })
          .eq('id', session.id)
      }
      await recordAttempt('failed')

      // Existing subscription: past_due + grace, NEVER immediate suspend.
      if (session.tenant_id) {
        const { data: sub } = await admin
          .from('subscriptions')
          .select('*')
          .eq('tenant_id', session.tenant_id)
          .order('created_at', { ascending: false })
          .limit(1)
          .maybeSingle()
        if (sub && ['active', 'trial', 'past_due', 'grace'].includes(sub.status)) {
          const stage = Math.min((sub.dunning_stage ?? 0) + 1, RETRY_DELAY_DAYS.length)
          const graceEnd = new Date(now.getTime() + GRACE_DAYS * 24 * 60 * 60 * 1000)
          const existingGrace = sub.grace_ends_at ? new Date(sub.grace_ends_at) : null
          await admin
            .from('subscriptions')
            .update({
              status: 'past_due',
              past_due_since: sub.past_due_since ?? nowIso,
              grace_ends_at: (existingGrace && existingGrace > graceEnd
                ? existingGrace
                : graceEnd
              ).toISOString(),
              dunning_stage: stage,
              next_retry_at: new Date(
                now.getTime() + RETRY_DELAY_DAYS[stage - 1] * 24 * 60 * 60 * 1000,
              ).toISOString(),
              updated_at: nowIso,
            })
            .eq('id', sub.id)
          await admin
            .from('tenants')
            .update({ status: 'grace', updated_at: nowIso })
            .eq('id', session.tenant_id)
            .eq('status', 'active')
          await audit(admin, {
            tenantId: session.tenant_id,
            action: 'subscription.payment_failed',
            entity: 'subscription',
            entityId: sub.id,
            after: { checkout_id: session.id, gateway, dunning_stage: stage },
          })
        }
      }
      await notify(admin, {
        tenantId: session.tenant_id,
        userId: session.user_id,
        kind: 'payment_failed',
        title: 'Payment failed',
        body: 'Your subscription payment did not go through. Your panel stays active during the grace period — please retry payment soon.',
        dedupeKey: `checkout:${session.id}:payment_failed`,
      })
      await finishWebhook('processed', undefined, session.tenant_id)
      return json({ ok: true, failed: true })
    }

    // ================= REFUNDED =================
    if (event.status === 'refunded') {
      if (payment) {
        await admin
          .from('subscription_payments')
          .update({ status: 'refunded', raw_status: event.rawStatus })
          .eq('id', payment.id)
      }
      await admin
        .from('subscription_invoices')
        .update({ status: 'refunded' })
        .eq('checkout_session_id', session.id)
      await admin
        .from('billing_checkout_sessions')
        .update({
          metadata: { ...(session.metadata ?? {}), refunded_at: nowIso, refund_amount: event.amount },
          updated_at: nowIso,
        })
        .eq('id', session.id)
      await recordAttempt('refunded')

      // Suspend ONLY on a full refund of the current period. A partial
      // refund (goodwill/adjustment) is recorded and changes nothing.
      const fullRefund =
        event.amount === null || amountsMatch(event.amount, Number(session.amount)) ||
        event.amount >= Number(session.amount)
      let suspended = false
      if (fullRefund && session.tenant_id) {
        const { data: sub } = await admin
          .from('subscriptions')
          .select('*')
          .eq('tenant_id', session.tenant_id)
          .order('created_at', { ascending: false })
          .limit(1)
          .maybeSingle()
        const anchorEnd = session.metadata?.activated_period_end
        const isCurrentPeriod =
          sub &&
          sub.current_period_end &&
          new Date(sub.current_period_end) > now &&
          (!anchorEnd || anchorEnd === sub.current_period_end)
        if (sub && isCurrentPeriod && ['active', 'past_due', 'grace'].includes(sub.status)) {
          await admin
            .from('subscriptions')
            .update({ status: 'suspended', updated_at: nowIso })
            .eq('id', sub.id)
          await admin
            .from('tenants')
            .update({ status: 'suspended', updated_at: nowIso })
            .eq('id', session.tenant_id)
            .is('archived_at', null)
          suspended = true
        }
      }
      await audit(admin, {
        tenantId: session.tenant_id,
        action: 'subscription.refunded',
        entity: 'billing_checkout_session',
        entityId: session.id,
        after: { gateway, refund_amount: event.amount, full_refund: fullRefund, suspended },
      })
      await notify(admin, {
        tenantId: session.tenant_id,
        userId: session.user_id,
        kind: 'payment_refunded',
        title: 'Payment refunded',
        body: suspended
          ? 'Your subscription payment was refunded and the panel subscription is suspended.'
          : 'A refund was recorded for your subscription payment.',
        dedupeKey: `checkout:${session.id}:refunded`,
      })
      await finishWebhook('processed', undefined, session.tenant_id)
      return json({ ok: true, refunded: true, suspended })
    }

    // pending (e.g. Stripe async payment, ZapUPI still processing)
    await recordAttempt('pending')
    await finishWebhook('processed', undefined, session.tenant_id)
    return json({ ok: true, pending: true })
  } catch (e) {
    log.error('processing_failed', { gateway, error: e })
    await finishWebhook('error', (e as Error).message)
    // 500 -> gateway retries; handlers are idempotent + deduped.
    return json({ error: 'Webhook processing failed' }, 500)
  }
})
