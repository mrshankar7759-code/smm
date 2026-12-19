// deno-lint-ignore-file no-explicit-any
// Phase 5: platform billing gateway adapters (rental SaaS subscriptions).
//
// HARD RULES
// - NEVER fake a payment. A checkout is only "paid" after verifyWebhook()
//   succeeds: Razorpay/Stripe HMAC signature over the raw body, or (ZapUPI,
//   which sends no signature) a server-to-server order-status re-verification
//   with the secret zap_key — same pattern as zapupi-webhook.
// - Missing credentials throw BillingError('not_configured') naming the exact
//   missing env vars. Callers turn that into HTTP 503. No fallback, no mock.
// - Secrets are never logged and never returned to clients. The only key
//   handed to the browser is Razorpay's publishable key_id (required by
//   Razorpay Checkout.js; it is not a secret).
// - Amounts cross this module in INR major units (rupees, 2dp). Paise/cents
//   conversion happens only at the gateway boundary.
//
// This module takes `env` and `fetchFn` as parameters and uses only
// WebCrypto, so the pure parts are unit-testable outside Deno.

export type GatewayId = 'zapupi' | 'razorpay' | 'stripe'
export type BillingCycle = 'monthly' | 'quarterly' | 'half_yearly' | 'yearly'
export type CheckoutPurpose = 'new' | 'renew' | 'upgrade' | 'downgrade'

export const GATEWAYS: GatewayId[] = ['zapupi', 'razorpay', 'stripe']
export const BILLING_CYCLES: BillingCycle[] = [
  'monthly',
  'quarterly',
  'half_yearly',
  'yearly',
]

export type BillingEnv = Record<string, string | undefined>
export type FetchFn = typeof fetch

export class BillingError extends Error {
  code: 'not_configured' | 'invalid_signature' | 'gateway_error' | 'invalid_input'
  missingEnv: string[]
  constructor(
    code: BillingError['code'],
    message: string,
    missingEnv: string[] = [],
  ) {
    super(message)
    this.name = 'BillingError'
    this.code = code
    this.missingEnv = missingEnv
  }
}

// ---------------------------------------------------------------- money ---

/** Round to 2dp (rupees/paise precision for platform billing). */
export function round2(value: number): number {
  if (!Number.isFinite(value)) return 0
  return Math.round((value + Number.EPSILON) * 100) / 100
}

/** INR major -> paise/cents integer for Razorpay/Stripe. */
export function toPaise(amountInr: number): number {
  return Math.round(round2(amountInr) * 100)
}

/** Paise/cents integer -> INR major. */
export function fromPaise(paise: number): number {
  return round2(paise / 100)
}

/** Amounts match within 1 paisa (gateway rounding tolerance). */
export function amountsMatch(a: number, b: number): boolean {
  return Math.abs(round2(a) - round2(b)) <= 0.01
}

// ---------------------------------------------------------------- cycles --

export function cycleMonths(cycle: BillingCycle): number {
  switch (cycle) {
    case 'monthly':
      return 1
    case 'quarterly':
      return 3
    case 'half_yearly':
      return 6
    case 'yearly':
      return 12
  }
}

/** Add one billing cycle to a date (UTC, month-end clamped by Date). */
export function addCycle(from: Date, cycle: BillingCycle): Date {
  const d = new Date(from.getTime())
  d.setUTCMonth(d.getUTCMonth() + cycleMonths(cycle))
  return d
}

export interface PlanPrices {
  price_monthly: number | null
  price_quarterly: number | null
  price_half_yearly: number | null
  price_yearly: number | null
}

/** Server-side price for a cycle; null when the plan is not priced for it. */
export function priceForCycle(plan: PlanPrices, cycle: BillingCycle): number | null {
  const raw =
    cycle === 'monthly'
      ? plan.price_monthly
      : cycle === 'quarterly'
        ? plan.price_quarterly
        : cycle === 'half_yearly'
          ? plan.price_half_yearly
          : plan.price_yearly
  if (raw === null || raw === undefined) return null
  const price = Number(raw)
  // 0 is a valid price (Free plan) — only null/negative means "no price".
  return Number.isFinite(price) && price >= 0 ? round2(price) : null
}

// ---------------------------------------------------------------- coupon --

export interface CouponRow {
  id: string
  scope: string
  tenant_id: string | null
  code: string
  discount_type: 'percent' | 'fixed'
  discount_value: number
  min_purchase: number | null
  plan_id: string | null
  first_purchase_only: boolean
  usage_limit: number | null
  used_count: number
  starts_at: string | null
  expires_at: string | null
  per_user_limit: number | null
  max_discount: number | null
  currency: string | null
  is_active: boolean
}

export interface CouponContext {
  subtotal: number
  planId: string
  currency: string
  now: Date
  /** Redemptions already made by this user for this coupon. */
  userRedemptions: number
  /** True when the user/tenant already has a paid subscription payment. */
  hasPriorPurchase: boolean
}

export type CouponDecision =
  | { ok: true; discount: number }
  | { ok: false; reason: string }

/**
 * Pure coupon validation (DB reads happen in billing-checkout; redemption
 * happens exactly once in billing-webhook via redeem_coupon_atomic).
 * Only platform-scope coupons apply to platform subscription billing;
 * tenant-scope coupons are for a tenant's own customers, never here.
 */
export function validateCoupon(coupon: CouponRow, ctx: CouponContext): CouponDecision {
  if (coupon.scope !== 'platform') return { ok: false, reason: 'Coupon is not valid for panel plans' }
  if (!coupon.is_active) return { ok: false, reason: 'Coupon is not active' }
  if (coupon.starts_at && new Date(coupon.starts_at) > ctx.now) {
    return { ok: false, reason: 'Coupon is not active yet' }
  }
  if (coupon.expires_at && new Date(coupon.expires_at) <= ctx.now) {
    return { ok: false, reason: 'Coupon has expired' }
  }
  if (coupon.currency && coupon.currency.toUpperCase() !== ctx.currency.toUpperCase()) {
    return { ok: false, reason: 'Coupon currency does not match' }
  }
  if (coupon.plan_id && coupon.plan_id !== ctx.planId) {
    return { ok: false, reason: 'Coupon is not valid for this plan' }
  }
  if (coupon.min_purchase !== null && ctx.subtotal < Number(coupon.min_purchase)) {
    return { ok: false, reason: `Coupon needs a minimum purchase of ${coupon.min_purchase}` }
  }
  if (coupon.first_purchase_only && ctx.hasPriorPurchase) {
    return { ok: false, reason: 'Coupon is for first purchase only' }
  }
  if (coupon.usage_limit !== null && coupon.used_count >= coupon.usage_limit) {
    return { ok: false, reason: 'Coupon usage limit reached' }
  }
  if (coupon.per_user_limit !== null && ctx.userRedemptions >= coupon.per_user_limit) {
    return { ok: false, reason: 'You have already used this coupon the maximum number of times' }
  }
  const value = Number(coupon.discount_value)
  if (!Number.isFinite(value) || value <= 0) return { ok: false, reason: 'Coupon is invalid' }
  let discount = coupon.discount_type === 'percent' ? (ctx.subtotal * value) / 100 : value
  if (coupon.max_discount !== null) discount = Math.min(discount, Number(coupon.max_discount))
  discount = Math.min(round2(discount), ctx.subtotal)
  if (discount <= 0) return { ok: false, reason: 'Coupon gives no discount on this plan' }
  return { ok: true, discount }
}

// ------------------------------------------------------------------ slug --

export function slugify(input: string): string {
  return input
    .toLowerCase()
    .trim()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 48)
    .replace(/-+$/g, '')
}

// ------------------------------------------------------------- env config -

const CHECKOUT_ENV: Record<GatewayId, string[]> = {
  zapupi: ['ZAPUPI_ZAP_KEY'],
  razorpay: ['RAZORPAY_KEY_ID', 'RAZORPAY_KEY_SECRET'],
  stripe: ['STRIPE_SECRET_KEY'],
}

const WEBHOOK_ENV: Record<GatewayId, string[]> = {
  zapupi: ['ZAPUPI_ZAP_KEY'],
  razorpay: ['RAZORPAY_WEBHOOK_SECRET'],
  stripe: ['STRIPE_WEBHOOK_SECRET'],
}

/** Exact env var names still missing for this gateway (empty = configured). */
export function missingEnvForGateway(
  gateway: GatewayId,
  env: BillingEnv,
  purpose: 'checkout' | 'webhook',
): string[] {
  const required = purpose === 'checkout' ? CHECKOUT_ENV[gateway] : WEBHOOK_ENV[gateway]
  return required.filter((name) => !env[name]?.trim())
}

function requireConfigured(
  gateway: GatewayId,
  env: BillingEnv,
  purpose: 'checkout' | 'webhook',
): void {
  const missing = missingEnvForGateway(gateway, env, purpose)
  if (missing.length > 0) {
    throw new BillingError(
      'not_configured',
      `not configured: missing ${missing.join(', ')}`,
      missing,
    )
  }
}

// -------------------------------------------------------------- checkout --

export interface CheckoutInput {
  /** Total payable in INR major units, computed server-side. Must be > 0. */
  amount: number
  currency: string
  /** Our reference (checkout session id / idempotency ref). */
  reference: string
  description: string
  successUrl: string
  cancelUrl: string
  /** Absolute URL of billing-webhook?gateway=<id> (ZapUPI needs it inline). */
  webhookUrl: string
  customerEmail?: string | null
  metadata?: Record<string, string>
}

export interface CheckoutResult {
  gateway: GatewayId
  /** Gateway-side ref we look the session up by in the webhook. */
  gatewayRef: string
  /** Hosted payment page, when the gateway provides one. Razorpay Orders
   *  has none: the browser opens Checkout.js with clientPayload instead. */
  paymentUrl: string | null
  /** Non-secret data the browser needs (Razorpay key_id + order_id). */
  clientPayload: Record<string, unknown> | null
}

export async function createGatewayCheckout(
  gateway: GatewayId,
  input: CheckoutInput,
  env: BillingEnv,
  fetchFn: FetchFn = fetch,
): Promise<CheckoutResult> {
  requireConfigured(gateway, env, 'checkout')
  if (!Number.isFinite(input.amount) || input.amount <= 0) {
    throw new BillingError('invalid_input', 'Checkout amount must be > 0')
  }
  switch (gateway) {
    case 'zapupi':
      return zapupiCreateOrder(input, env, fetchFn)
    case 'razorpay':
      return razorpayCreateOrder(input, env, fetchFn)
    case 'stripe':
      return stripeCreateSession(input, env, fetchFn)
  }
}

async function zapupiCreateOrder(
  input: CheckoutInput,
  env: BillingEnv,
  fetchFn: FetchFn,
): Promise<CheckoutResult> {
  // ZapUPI order_id: alphanumeric only, unique (same rule as zapupi-create-order).
  const orderId = input.reference.replace(/[^A-Za-z0-9]/g, '').slice(0, 40)
  if (!orderId) throw new BillingError('invalid_input', 'Invalid checkout reference')
  const res = await fetchFn('https://pay.zapupi.com/api/create-order', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      zap_key: env.ZAPUPI_ZAP_KEY,
      order_id: orderId,
      amount: round2(input.amount).toFixed(2),
      remark: input.description.slice(0, 120),
      webhook_url: input.webhookUrl,
      // ZapUPI uses different field names across versions — send all variants
      // (mirrors zapupi-create-order). Redirects change NO state; activation
      // happens only in billing-webhook after order-status re-verification.
      success_url: input.successUrl,
      failed_url: input.cancelUrl,
      timeout_url: input.cancelUrl,
      redirect_url: input.successUrl,
      return_url: input.successUrl,
      callback_url: input.successUrl,
    }),
  })
  const data: any = await res.json().catch(() => ({}))
  const paymentUrl =
    data?.payment_url || data?.url || data?.data?.payment_url || data?.data?.url
  if (!res.ok || !paymentUrl) {
    throw new BillingError(
      'gateway_error',
      `ZapUPI create-order failed (${res.status}): ${data?.message || 'no payment_url returned'}`,
    )
  }
  return { gateway: 'zapupi', gatewayRef: orderId, paymentUrl, clientPayload: null }
}

async function razorpayCreateOrder(
  input: CheckoutInput,
  env: BillingEnv,
  fetchFn: FetchFn,
): Promise<CheckoutResult> {
  const auth = btoa(`${env.RAZORPAY_KEY_ID}:${env.RAZORPAY_KEY_SECRET}`)
  const res = await fetchFn('https://api.razorpay.com/v1/orders', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Basic ${auth}`,
    },
    body: JSON.stringify({
      amount: toPaise(input.amount),
      currency: input.currency.toUpperCase(),
      receipt: input.reference.slice(0, 40),
      notes: { checkout_ref: input.reference, ...(input.metadata ?? {}) },
    }),
  })
  const data: any = await res.json().catch(() => ({}))
  if (!res.ok || !data?.id) {
    throw new BillingError(
      'gateway_error',
      `Razorpay order creation failed (${res.status}): ${data?.error?.description || 'no order id returned'}`,
    )
  }
  return {
    gateway: 'razorpay',
    gatewayRef: String(data.id),
    paymentUrl: null, // browser opens Razorpay Checkout.js with clientPayload
    clientPayload: {
      key_id: env.RAZORPAY_KEY_ID, // publishable, not a secret
      order_id: String(data.id),
      amount: toPaise(input.amount),
      currency: input.currency.toUpperCase(),
    },
  }
}

async function stripeCreateSession(
  input: CheckoutInput,
  env: BillingEnv,
  fetchFn: FetchFn,
): Promise<CheckoutResult> {
  const form = new URLSearchParams()
  form.set('mode', 'payment')
  form.set('success_url', input.successUrl)
  form.set('cancel_url', input.cancelUrl)
  form.set('client_reference_id', input.reference)
  form.set('line_items[0][quantity]', '1')
  form.set('line_items[0][price_data][currency]', input.currency.toLowerCase())
  form.set('line_items[0][price_data][unit_amount]', String(toPaise(input.amount)))
  form.set('line_items[0][price_data][product_data][name]', input.description.slice(0, 120))
  form.set('metadata[checkout_ref]', input.reference)
  // Charge/refund events carry payment-intent metadata, not session metadata.
  form.set('payment_intent_data[metadata][checkout_ref]', input.reference)
  for (const [k, v] of Object.entries(input.metadata ?? {})) {
    form.set(`metadata[${k}]`, v)
  }
  if (input.customerEmail) form.set('customer_email', input.customerEmail)

  const res = await fetchFn('https://api.stripe.com/v1/checkout/sessions', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
      Authorization: `Bearer ${env.STRIPE_SECRET_KEY}`,
      // Stripe-side idempotency: a retried create for the same checkout
      // session returns the same Stripe session instead of a second charge page.
      'Idempotency-Key': `billing-checkout-${input.reference}`,
    },
    body: form.toString(),
  })
  const data: any = await res.json().catch(() => ({}))
  if (!res.ok || !data?.id || !data?.url) {
    throw new BillingError(
      'gateway_error',
      `Stripe checkout session failed (${res.status}): ${data?.error?.message || 'no session url returned'}`,
    )
  }
  return {
    gateway: 'stripe',
    gatewayRef: String(data.id),
    paymentUrl: String(data.url),
    clientPayload: null,
  }
}

// --------------------------------------------------------------- webhook --

export type VerifiedStatus = 'success' | 'failed' | 'refunded' | 'pending' | 'ignored'

export interface VerifiedPaymentEvent {
  gateway: GatewayId
  /** Dedupe key for webhook_events unique(source, event_key). */
  eventKey: string
  /** Gateway transaction id (UTR / payment id / payment_intent), if known. */
  gatewayTxnId: string | null
  status: VerifiedStatus
  /** Paid amount in INR major units, when the gateway reports it. ZapUPI's
   *  order-status response may omit it — then null, and the caller relies on
   *  the server-computed session amount (status itself is re-verified). */
  amount: number | null
  currency: string | null
  /** Ref matching billing_checkout_sessions.gateway_ref, when present. */
  checkoutRef: string | null
  rawStatus: string
}

async function hmacSha256Hex(secret: string, message: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  )
  const sig = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(message))
  return [...new Uint8Array(sig)].map((b) => b.toString(16).padStart(2, '0')).join('')
}

function constantTimeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false
  let diff = 0
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i)
  return diff === 0
}

/**
 * Verify a gateway webhook and normalize it. Throws BillingError
 * ('invalid_signature' | 'not_configured' | 'gateway_error') when the event
 * must NOT be trusted. Returns status 'ignored' for authentic events we do
 * not act on (incl. ZapUPI payloads with no order ref — caller answers 200).
 *
 * `rawBody` must be the exact request body text (HMACs break on re-encoding).
 */
export async function verifyWebhook(
  gateway: GatewayId,
  rawBody: string,
  headers: Headers,
  env: BillingEnv,
  fetchFn: FetchFn = fetch,
): Promise<VerifiedPaymentEvent> {
  requireConfigured(gateway, env, 'webhook')
  switch (gateway) {
    case 'zapupi':
      return zapupiVerify(rawBody, headers, env, fetchFn)
    case 'razorpay':
      return razorpayVerify(rawBody, headers, env)
    case 'stripe':
      return stripeVerify(rawBody, headers, env)
  }
}

async function zapupiVerify(
  rawBody: string,
  headers: Headers,
  env: BillingEnv,
  fetchFn: FetchFn,
): Promise<VerifiedPaymentEvent> {
  // ZapUPI sends no signature: the payload is only a hint. The order-status
  // re-verification below (secret zap_key, server-to-server) is the truth.
  let payload: any = {}
  try {
    payload = JSON.parse(rawBody)
  } catch {
    payload = Object.fromEntries(new URLSearchParams(rawBody).entries())
  }
  const orderId: string | undefined =
    payload?.order_id || payload?.client_order_id || payload?.data?.order_id
  if (!orderId) {
    return {
      gateway: 'zapupi',
      eventKey: `zapupi:ignored:${Date.now()}`,
      gatewayTxnId: null,
      status: 'ignored',
      amount: null,
      currency: null,
      checkoutRef: null,
      rawStatus: 'no_order_id',
    }
  }

  const res = await fetchFn('https://pay.zapupi.com/api/order-status', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ zap_key: env.ZAPUPI_ZAP_KEY, order_id: orderId }),
  })
  const verify: any = await res.json().catch(() => ({}))
  if (!res.ok) {
    throw new BillingError('gateway_error', `ZapUPI order-status failed (${res.status})`)
  }
  const rawStatus = (verify?.status || verify?.data?.status || '').toString().toLowerCase()
  const utr: string | undefined =
    verify?.utr || verify?.data?.utr || verify?.txn_id || verify?.data?.txn_id
  const amountRaw =
    verify?.amount ?? verify?.data?.amount ?? verify?.amount_inr ?? verify?.data?.amount_inr
  const amount = amountRaw !== undefined && amountRaw !== null && Number.isFinite(Number(amountRaw))
    ? round2(Number(amountRaw))
    : null

  let status: VerifiedStatus = 'pending'
  if (rawStatus === 'success' || rawStatus === 'completed' || rawStatus === 'paid') {
    status = 'success'
  } else if (['failed', 'timeout', 'expired', 'cancelled', 'canceled'].includes(rawStatus)) {
    status = 'failed'
  } else if (rawStatus === 'refunded' || rawStatus === 'refund') {
    status = 'refunded'
  }
  return {
    gateway: 'zapupi',
    // Same order + same verified status + same UTR = duplicate delivery.
    // A later status change (pending -> success) is a new event.
    eventKey: `zapupi:${orderId}:${rawStatus || 'unknown'}:${utr ?? ''}`,
    gatewayTxnId: utr ? String(utr) : null,
    status,
    amount,
    currency: 'INR',
    checkoutRef: String(orderId),
    rawStatus: rawStatus || 'unknown',
  }
}

async function razorpayVerify(
  rawBody: string,
  headers: Headers,
  env: BillingEnv,
): Promise<VerifiedPaymentEvent> {
  const signature = headers.get('x-razorpay-signature') || ''
  const expected = await hmacSha256Hex(env.RAZORPAY_WEBHOOK_SECRET!, rawBody)
  if (!signature || !constantTimeEqual(signature.toLowerCase(), expected)) {
    throw new BillingError('invalid_signature', 'Razorpay webhook signature mismatch')
  }
  let payload: any
  try {
    payload = JSON.parse(rawBody)
  } catch {
    throw new BillingError('invalid_signature', 'Razorpay webhook body is not JSON')
  }
  const event = String(payload?.event || '')
  const payment = payload?.payload?.payment?.entity
  const refund = payload?.payload?.refund?.entity
  const order = payload?.payload?.order?.entity
  const eventId = headers.get('x-razorpay-event-id')

  const base = {
    gateway: 'razorpay' as const,
    currency: (payment?.currency || order?.currency || refund?.currency || 'INR') as string,
  }
  if (event === 'payment.captured' || event === 'order.paid') {
    const entity = payment ?? {}
    return {
      ...base,
      eventKey: eventId || `razorpay:${event}:${entity.id || order?.id || ''}`,
      gatewayTxnId: entity.id ? String(entity.id) : null,
      status: 'success',
      amount: entity.amount != null ? fromPaise(Number(entity.amount)) : null,
      checkoutRef: entity.order_id ? String(entity.order_id) : order?.id ? String(order.id) : null,
      rawStatus: event,
    }
  }
  if (event === 'payment.failed') {
    return {
      ...base,
      eventKey: eventId || `razorpay:${event}:${payment?.id || ''}`,
      gatewayTxnId: payment?.id ? String(payment.id) : null,
      status: 'failed',
      amount: payment?.amount != null ? fromPaise(Number(payment.amount)) : null,
      checkoutRef: payment?.order_id ? String(payment.order_id) : null,
      rawStatus: event,
    }
  }
  if (event === 'refund.created' || event === 'refund.processed') {
    return {
      ...base,
      eventKey: eventId || `razorpay:${event}:${refund?.id || ''}`,
      gatewayTxnId: refund?.payment_id ? String(refund.payment_id) : null,
      status: 'refunded',
      amount: refund?.amount != null ? fromPaise(Number(refund.amount)) : null,
      // Refund entities carry no order_id; billing-webhook falls back to
      // looking the payment up by gatewayTxnId.
      checkoutRef: null,
      rawStatus: event,
    }
  }
  // payment.authorized (not yet captured), disputes, etc.: authentic but
  // not actionable — never activate on 'authorized' alone.
  return {
    ...base,
    eventKey: eventId || `razorpay:${event}:${payment?.id || refund?.id || order?.id || 'unknown'}`,
    gatewayTxnId: payment?.id ? String(payment.id) : null,
    status: 'ignored',
    amount: null,
    checkoutRef: payment?.order_id ? String(payment.order_id) : null,
    rawStatus: event || 'unknown',
  }
}

const STRIPE_TOLERANCE_SECONDS = 300

async function stripeVerify(
  rawBody: string,
  headers: Headers,
  env: BillingEnv,
): Promise<VerifiedPaymentEvent> {
  const header = headers.get('stripe-signature') || ''
  const parts = Object.fromEntries(
    header.split(',').map((p) => {
      const i = p.indexOf('=')
      return [p.slice(0, i).trim(), p.slice(i + 1).trim()]
    }),
  )
  const timestamp = Number(parts.t)
  const signature = parts.v1 || ''
  if (!Number.isFinite(timestamp) || !signature) {
    throw new BillingError('invalid_signature', 'Stripe signature header malformed')
  }
  if (Math.abs(Date.now() / 1000 - timestamp) > STRIPE_TOLERANCE_SECONDS) {
    throw new BillingError('invalid_signature', 'Stripe webhook timestamp outside tolerance')
  }
  const expected = await hmacSha256Hex(
    env.STRIPE_WEBHOOK_SECRET!,
    `${parts.t}.${rawBody}`,
  )
  if (!constantTimeEqual(signature.toLowerCase(), expected)) {
    throw new BillingError('invalid_signature', 'Stripe webhook signature mismatch')
  }
  let payload: any
  try {
    payload = JSON.parse(rawBody)
  } catch {
    throw new BillingError('invalid_signature', 'Stripe webhook body is not JSON')
  }
  const eventId = String(payload?.id || '')
  const type = String(payload?.type || '')
  const obj = payload?.data?.object ?? {}
  const base = {
    gateway: 'stripe' as const,
    eventKey: eventId || `stripe:${type}:${obj.id || 'unknown'}`,
    currency: obj.currency ? String(obj.currency).toUpperCase() : null,
    rawStatus: type,
  }
  if (type === 'checkout.session.completed' || type === 'checkout.session.async_payment_succeeded') {
    const paid = obj.payment_status === 'paid' || type.endsWith('async_payment_succeeded')
    return {
      ...base,
      gatewayTxnId: obj.payment_intent ? String(obj.payment_intent) : null,
      status: paid ? 'success' : 'pending',
      amount: obj.amount_total != null ? fromPaise(Number(obj.amount_total)) : null,
      checkoutRef: obj.id ? String(obj.id) : null,
    }
  }
  if (
    type === 'checkout.session.expired' ||
    type === 'checkout.session.async_payment_failed'
  ) {
    return {
      ...base,
      gatewayTxnId: obj.payment_intent ? String(obj.payment_intent) : null,
      status: 'failed',
      amount: obj.amount_total != null ? fromPaise(Number(obj.amount_total)) : null,
      checkoutRef: obj.id ? String(obj.id) : null,
    }
  }
  if (type === 'charge.refunded') {
    return {
      ...base,
      gatewayTxnId: obj.payment_intent ? String(obj.payment_intent) : null,
      status: 'refunded',
      amount: obj.amount_refunded != null ? fromPaise(Number(obj.amount_refunded)) : null,
      checkoutRef: obj.metadata?.checkout_ref ? String(obj.metadata.checkout_ref) : null,
    }
  }
  // payment_intent.* duplicates the checkout.session.* outcome; acting on
  // both would double-process. Session events are the source of truth here.
  return {
    ...base,
    gatewayTxnId: null,
    status: 'ignored',
    amount: null,
    checkoutRef: null,
  }
}
