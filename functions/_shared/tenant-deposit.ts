// Phase 9: tenant customer-deposit pure logic (rental SaaS finance).
//
// Canonical implementation shared by the tenant-deposit-* / finance-cron
// edge functions and the frontend (re-exported from
// src/features/rental/finance/deposit-logic.ts) so validation, refund math
// and scheduling rules can never drift between browser pre-validation and
// the server. PURE: no Deno APIs, no I/O, no imports.
//
// HARD RULES encoded here:
// - A deposit is wallet float (a liability), never revenue (see
//   financial-reports.ts). Nothing here credits a wallet: crediting is
//   server-side only, on a verified webhook, via the atomic RPC
//   credit_tenant_deposit_atomic (migration 0008).
// - Never fake a payment/refund: ZapUPI has no documented refund API, so
//   gatewayRefundSupport('zapupi') is honestly manual-only.
// - A late failure event NEVER fails a credited deposit.
// - Refunds are capped cumulatively at the deposit amount and the wallet
//   reversal must be covered by the customer's current balance (no
//   negative wallet from a refund).
// - Tenant credentials are mapped to the env-shaped map billing.ts
//   adapters already accept; secrets themselves are never logged/returned
//   by callers.

export type DepositGateway = 'zapupi' | 'razorpay' | 'stripe'

export const DEPOSIT_GATEWAYS: DepositGateway[] = ['zapupi', 'razorpay', 'stripe']

export function isDepositGateway(v: unknown): v is DepositGateway {
  return v === 'zapupi' || v === 'razorpay' || v === 'stripe'
}

/** Sane absolute cap for one deposit, major units, regardless of config. */
export const MAX_DEPOSIT_AMOUNT = 1_000_000

const round2 = (n: number) => Math.round((n + Number.EPSILON) * 100) / 100

/** Tenant statuses that may accept deposits (mirrors isTenantOrderable). */
export function isTenantOperational(status: string | null | undefined): boolean {
  return status === 'trial' || status === 'active' || status === 'grace'
}

/* ---------------- deposit request validation ---------------- */

export interface DepositGatewayConfig {
  enabled: boolean
  has_credentials: boolean
  min_deposit?: number | string | null
  max_deposit?: number | string | null
  currency?: string | null
}

export type DepositRequestRejection =
  | 'gateway_not_configured'
  | 'gateway_disabled'
  | 'credentials_missing'
  | 'invalid_amount'
  | 'below_min'
  | 'above_max'
  | 'currency_mismatch'
  | 'tenant_not_operational'

export type DepositRequestDecision =
  | { ok: true; amount: number; currency: string; gateway: DepositGateway }
  | { ok: false; reason: DepositRequestRejection; detail: string }

/** Parse an amount that must be > 0 with at most 2 decimal places. */
function parseAmount2dp(raw: number | string | null | undefined): number | null {
  if (raw == null || raw === '') return null
  const n = typeof raw === 'string' ? Number(raw.trim()) : raw
  if (!Number.isFinite(n) || n <= 0) return null
  // Reject >2dp instead of silently rounding money (float tolerance only).
  if (Math.abs(n * 100 - Math.round(n * 100)) > 1e-6) return null
  return round2(n)
}

/**
 * Validate a customer deposit request against the tenant's gateway config.
 * Fail-closed: unknown tenant status, missing config row, disabled gateway
 * or missing credentials all reject before any gateway call is made.
 * `currency` may be omitted by the client — the configured currency wins;
 * when supplied it must match the configured currency exactly.
 */
export function validateDepositRequest(input: {
  gateway: string
  amount: number | string
  currency?: string | null
  gatewayConfig: DepositGatewayConfig | null
  tenantStatus: string | null | undefined
}): DepositRequestDecision {
  const no = (reason: DepositRequestRejection, detail: string): DepositRequestDecision => ({
    ok: false,
    reason,
    detail,
  })

  if (!isTenantOperational(input.tenantStatus)) {
    return no(
      'tenant_not_operational',
      `Panel is not accepting deposits (status: ${input.tenantStatus ?? 'unknown'}).`,
    )
  }
  if (!isDepositGateway(input.gateway) || !input.gatewayConfig) {
    return no('gateway_not_configured', 'This payment gateway is not set up on this panel yet.')
  }
  const cfg = input.gatewayConfig
  if (!cfg.enabled) {
    return no('gateway_disabled', 'This payment gateway is currently disabled on this panel.')
  }
  if (!cfg.has_credentials) {
    return no('credentials_missing', 'Gateway credentials have not been saved for this panel yet.')
  }

  const amount = parseAmount2dp(input.amount)
  if (amount == null) {
    return no('invalid_amount', 'Deposit amount must be greater than 0 with at most 2 decimal places.')
  }

  const configCurrency = (cfg.currency ?? 'INR').trim().toUpperCase()
  if (!/^[A-Z]{3}$/.test(configCurrency)) {
    return no('currency_mismatch', 'Configured gateway currency is invalid.')
  }
  if (input.currency != null && String(input.currency).trim() !== '') {
    const requested = String(input.currency).trim().toUpperCase()
    if (requested !== configCurrency) {
      return no(
        'currency_mismatch',
        `Deposits via this gateway are in ${configCurrency}, not ${requested}.`,
      )
    }
  }

  const min = cfg.min_deposit == null ? null : Number(cfg.min_deposit)
  if (min != null && Number.isFinite(min) && min > 0 && amount < round2(min)) {
    return no('below_min', `Minimum deposit is ${round2(min).toFixed(2)} ${configCurrency}.`)
  }
  const max = cfg.max_deposit == null ? null : Number(cfg.max_deposit)
  const effectiveMax =
    max != null && Number.isFinite(max) && max > 0
      ? Math.min(round2(max), MAX_DEPOSIT_AMOUNT)
      : MAX_DEPOSIT_AMOUNT
  if (amount > effectiveMax) {
    return no('above_max', `Maximum deposit is ${effectiveMax.toFixed(2)} ${configCurrency}.`)
  }

  return { ok: true, amount, currency: configCurrency, gateway: input.gateway }
}

/* ---------------- tenant credentials -> billing.ts env ---------------- */

/**
 * Credential field names as saved by rental-gateway-config, per gateway,
 * mapped to the env var names billing.ts adapters read. The env-shaped map
 * is built per tenant inside the edge function from decrypted credentials;
 * platform env credentials are never used for tenant deposits.
 */
const CREDENTIAL_ENV_MAP: Record<DepositGateway, Record<string, string>> = {
  zapupi: { zap_key: 'ZAPUPI_ZAP_KEY' },
  razorpay: {
    key_id: 'RAZORPAY_KEY_ID',
    key_secret: 'RAZORPAY_KEY_SECRET',
    webhook_secret: 'RAZORPAY_WEBHOOK_SECRET',
  },
  stripe: {
    secret_key: 'STRIPE_SECRET_KEY',
    webhook_secret: 'STRIPE_WEBHOOK_SECRET',
    publishable_key: 'STRIPE_PUBLISHABLE_KEY',
  },
}

const REQUIRED_CREDENTIALS: Record<
  DepositGateway,
  Record<'checkout' | 'webhook' | 'refund', string[]>
> = {
  zapupi: { checkout: ['zap_key'], webhook: ['zap_key'], refund: [] },
  razorpay: {
    checkout: ['key_id', 'key_secret'],
    webhook: ['webhook_secret'],
    refund: ['key_id', 'key_secret'],
  },
  stripe: {
    checkout: ['secret_key'],
    webhook: ['webhook_secret'],
    refund: ['secret_key'],
  },
}

function credentialValue(
  gateway: DepositGateway,
  credentials: Record<string, string> | null | undefined,
  field: string,
): string {
  if (!credentials) return ''
  const direct = credentials[field]
  if (typeof direct === 'string' && direct.trim()) return direct.trim()
  // Tolerate credentials saved under the env-var name.
  const envName = CREDENTIAL_ENV_MAP[gateway][field]
  const byEnv = envName ? credentials[envName] : undefined
  return typeof byEnv === 'string' ? byEnv.trim() : ''
}

/** Env-shaped credential map for billing.ts createGatewayCheckout/verifyWebhook. */
export function tenantCredentialsToEnv(
  gateway: DepositGateway,
  credentials: Record<string, string> | null | undefined,
): Record<string, string | undefined> {
  const env: Record<string, string | undefined> = {}
  for (const [field, envName] of Object.entries(CREDENTIAL_ENV_MAP[gateway])) {
    const v = credentialValue(gateway, credentials, field)
    if (v) env[envName] = v
  }
  return env
}

/**
 * Credential FIELD names (as the tenant enters them) still missing for a
 * purpose. ZapUPI refund returns [] because no credential enables a refund
 * API — see gatewayRefundSupport; refunds there are manual.
 */
export function missingCredentialFields(
  gateway: DepositGateway,
  credentials: Record<string, string> | null | undefined,
  purpose: 'checkout' | 'webhook' | 'refund',
): string[] {
  return REQUIRED_CREDENTIALS[gateway][purpose].filter(
    (field) => !credentialValue(gateway, credentials, field),
  )
}

export function gatewayRefundSupport(gateway: DepositGateway): {
  supported: boolean
  note: string
} {
  switch (gateway) {
    case 'razorpay':
      return { supported: true, note: 'Refunds via Razorpay API (POST /v1/payments/:id/refund).' }
    case 'stripe':
      return { supported: true, note: 'Refunds via Stripe API (POST /v1/refunds).' }
    case 'zapupi':
      return {
        supported: false,
        note: 'ZapUPI has no documented refund API; refund manually in ZapUPI, then confirm it here.',
      }
  }
}

/* ---------------- deposit state machine ---------------- */

export type DepositStatus =
  | 'pending'
  | 'paid'
  | 'credited'
  | 'failed'
  | 'expired'
  | 'refund_pending'
  | 'partially_refunded'
  | 'refunded'

const DEPOSIT_TRANSITIONS: Record<DepositStatus, DepositStatus[]> = {
  pending: ['paid', 'credited', 'failed', 'expired'],
  // Paid is verified money awaiting credit; it must not flip to failed.
  paid: ['credited', 'refund_pending'],
  credited: ['refund_pending', 'partially_refunded', 'refunded'],
  failed: [],
  // A late verified payment may still land after local expiry.
  expired: ['paid', 'credited'],
  refund_pending: ['credited', 'partially_refunded', 'refunded'],
  // Further partial refunds keep the same status.
  partially_refunded: ['refund_pending', 'partially_refunded', 'refunded'],
  refunded: [],
}

export function canTransitionDeposit(from: string, to: string): boolean {
  const allowed = DEPOSIT_TRANSITIONS[from as DepositStatus]
  return !!allowed && allowed.includes(to as DepositStatus)
}

export type DepositFailureAction = 'mark_failed' | 'ignore' | 'keep_pending'

/**
 * Decide what a verified failure/expiry event does to a deposit.
 * A credited (or refunding/refunded) deposit is NEVER failed by a late
 * failure event — the money already landed; that event is a duplicate or
 * out-of-order delivery and is ignored. A 'paid' deposit stays pending
 * credit for manual reconciliation rather than being failed.
 */
export function decideDepositFailure(input: {
  status: string
  verifiedStatus: string // billing.ts VerifiedStatus: success|failed|refunded|pending|ignored
}): { action: DepositFailureAction; nextStatus: DepositStatus | null; reason: string } {
  const { status, verifiedStatus } = input
  if (verifiedStatus !== 'failed') {
    return {
      action: status === 'pending' || status === 'paid' ? 'keep_pending' : 'ignore',
      nextStatus: null,
      reason: `verified status ${verifiedStatus} is not a failure`,
    }
  }
  switch (status) {
    case 'pending':
      return { action: 'mark_failed', nextStatus: 'failed', reason: 'pending deposit failed at gateway' }
    case 'paid':
      return {
        action: 'keep_pending',
        nextStatus: null,
        reason: 'payment was already verified paid; late failure needs reconciliation, not auto-fail',
      }
    case 'credited':
    case 'refund_pending':
    case 'partially_refunded':
    case 'refunded':
      return {
        action: 'ignore',
        nextStatus: null,
        reason: 'deposit already credited; late failure event ignored',
      }
    default:
      return { action: 'ignore', nextStatus: null, reason: `deposit already ${status}` }
  }
}

/**
 * Webhook credit decision (edge-function equivalent of
 * financial-reports.ts decideDepositCredit, which the Deno functions
 * cannot import from src/). Caller must have ALREADY verified the webhook
 * (billing.ts verifyWebhook) — this only checks the verified event
 * against the server-created deposit row. Amount/currency may be null
 * when the gateway does not report them (ZapUPI order-status); then the
 * server-computed deposit amount stands, exactly as in billing-webhook.
 */
export function decideDepositCreditEvent(input: {
  depositStatus: string
  depositAmount: number
  depositCurrency: string
  depositTenantId: string
  eventTenantId: string
  verifiedAmount: number | null
  verifiedCurrency: string | null
  gatewayTxnId: string | null
  gateway: string
}):
  | { credit: true; amount: number; reference: string }
  | {
      credit: false
      reason:
        | 'tenant_mismatch'
        | 'amount_mismatch'
        | 'currency_mismatch'
        | 'deposit_not_payable'
        | 'already_credited'
        | 'missing_reference'
      idempotentReplay: boolean
    } {
  const no = (
    reason: 'tenant_mismatch' | 'amount_mismatch' | 'currency_mismatch' | 'deposit_not_payable' | 'already_credited' | 'missing_reference',
    idempotentReplay = false,
  ) => ({ credit: false as const, reason, idempotentReplay })

  if (input.eventTenantId !== input.depositTenantId) return no('tenant_mismatch')
  if (
    input.verifiedAmount != null &&
    Math.abs(round2(input.verifiedAmount) - round2(input.depositAmount)) > 0.01
  ) {
    return no('amount_mismatch')
  }
  if (
    input.verifiedCurrency &&
    input.verifiedCurrency.trim().toUpperCase() !== input.depositCurrency.trim().toUpperCase()
  ) {
    return no('currency_mismatch')
  }
  if (['credited', 'refund_pending', 'partially_refunded', 'refunded'].includes(input.depositStatus)) {
    return no('already_credited', true)
  }
  if (!['pending', 'paid', 'expired'].includes(input.depositStatus)) {
    return no('deposit_not_payable')
  }
  const txn = (input.gatewayTxnId ?? '').trim()
  if (!txn) return no('missing_reference')
  return {
    credit: true,
    amount: round2(input.depositAmount),
    reference: `deposit:${input.gateway.trim().toLowerCase()}:${txn}`,
  }
}

/**
 * Refund delta for a verified 'refunded' webhook event. Gateway amount
 * semantics differ: Stripe charge.refunded reports the CUMULATIVE
 * amount_refunded, Razorpay refund entities report the per-refund amount,
 * ZapUPI reports nothing reliable (null -> manual reconciliation, never
 * guess an amount to reverse).
 */
export function refundDeltaForWebhook(input: {
  gateway: DepositGateway
  eventAmount: number | null
  alreadyRefunded: number
  depositAmount: number
}): { delta: number; cumulativeRefunded: number } | null {
  if (input.eventAmount == null || !Number.isFinite(input.eventAmount)) return null
  const already = round2(Math.max(0, input.alreadyRefunded || 0))
  const deposit = round2(input.depositAmount)
  let delta: number
  if (input.gateway === 'stripe') {
    delta = round2(round2(input.eventAmount) - already)
  } else if (input.gateway === 'razorpay') {
    delta = round2(input.eventAmount)
  } else {
    return null
  }
  if (delta <= 0) return { delta: 0, cumulativeRefunded: already }
  delta = Math.min(delta, round2(deposit - already))
  if (delta <= 0) return { delta: 0, cumulativeRefunded: already }
  return { delta, cumulativeRefunded: round2(already + delta) }
}

/* ---------------- refund math ---------------- */

export type DepositRefundDecision =
  | {
      ok: true
      refundAmount: number
      /** Wallet debit that must accompany the gateway refund (= refund). */
      walletReversal: number
      remainingRefundable: number
      fullyRefunded: boolean
      /** Disclosed gateway fee, when known. Tenant cost; not deducted
       *  from the customer refund or the wallet reversal. */
      gatewayFee: number | null
    }
  | {
      ok: false
      reason: 'invalid_amount' | 'exceeds_refundable' | 'insufficient_wallet_balance' | 'nothing_to_refund'
      detail: string
    }

/**
 * Partial refunds accumulate against the deposit amount and can never
 * exceed it. The wallet reversal equals the refund amount and requires
 * the customer's current balance to cover it — a refund must never drive
 * a wallet negative (customer already spent the deposit -> reject and
 * let the tenant resolve it manually).
 */
export function decideDepositRefund(input: {
  depositAmount: number
  alreadyRefunded: number
  requestedAmount: number | string
  walletBalance: number
  gatewayFee?: number | null
}): DepositRefundDecision {
  const no = (
    reason: 'invalid_amount' | 'exceeds_refundable' | 'insufficient_wallet_balance' | 'nothing_to_refund',
    detail: string,
  ): DepositRefundDecision => ({ ok: false, reason, detail })

  const deposit = parseAmount2dp(input.depositAmount)
  const requested = parseAmount2dp(input.requestedAmount)
  if (deposit == null || requested == null) {
    return no('invalid_amount', 'Refund amount must be greater than 0 with at most 2 decimal places.')
  }
  if (!Number.isFinite(input.alreadyRefunded) || input.alreadyRefunded < 0) {
    return no('invalid_amount', 'Already-refunded amount is invalid.')
  }
  const already = round2(input.alreadyRefunded)
  if (already > deposit) {
    return no('invalid_amount', 'Already-refunded amount exceeds the deposit amount.')
  }
  const refundable = round2(deposit - already)
  if (refundable <= 0) {
    return no('nothing_to_refund', 'This deposit has already been fully refunded.')
  }
  if (requested > refundable) {
    return no(
      'exceeds_refundable',
      `Only ${refundable.toFixed(2)} remains refundable on this deposit.`,
    )
  }
  if (!Number.isFinite(input.walletBalance) || round2(input.walletBalance) < requested) {
    return no(
      'insufficient_wallet_balance',
      'Customer wallet balance does not cover the refund reversal; refunding would make the wallet negative.',
    )
  }
  const remainingRefundable = round2(refundable - requested)
  return {
    ok: true,
    refundAmount: requested,
    walletReversal: requested,
    remainingRefundable,
    fullyRefunded: remainingRefundable === 0,
    gatewayFee:
      input.gatewayFee != null && Number.isFinite(input.gatewayFee)
        ? round2(Math.max(0, input.gatewayFee))
        : null,
  }
}

/** Deterministic idempotent reference for a gateway refund (deposit_refunds.reference). */
export function refundReference(gateway: string, gatewayRefundId: string): string | null {
  const g = gateway.trim().toLowerCase().replace(/[^a-z0-9_-]/g, '')
  const id = gatewayRefundId.trim()
  if (!g || !id || id.length > 200) return null
  return `deposit-refund:${g}:${id}`
}

/* ---------------- deposit invoice data ---------------- */

export interface DepositInvoiceData {
  invoiceNumber: string
  issuedAt: string | null
  tenantName: string
  customerEmail: string | null
  depositId: string
  gateway: string
  status: string
  currency: string
  reference: string | null
  gatewayTxnId: string | null
  lines: { description: string; quantity: number; unitAmount: number; amount: number }[]
  subtotal: number
  refundedAmount: number
  total: number
  notes: string[]
}

/** Plain-text safe: strip markup/control chars so callers can interpolate. */
function plainText(v: unknown, max = 120): string {
  return [...String(v ?? '')]
    .map((ch) =>
      ch === '<' || ch === '>' || ch.charCodeAt(0) < 32 || ch.charCodeAt(0) === 127
        ? ' '
        : ch,
    )
    .join('')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, max)
}

/**
 * Invoice data for one deposit: DEP-<yyyymm>-<short id> (UTC month of the
 * deposit), one wallet-credit line, total = deposit amount. Refunded
 * amount is disclosed separately; it does not rewrite the original
 * invoice total. Returns plain data only — rendering/escaping is the
 * caller's job, and text fields are pre-stripped of markup.
 */
export function depositInvoiceData(input: {
  deposit: {
    id: string
    amount: number | string
    currency: string
    gateway: string
    status: string
    created_at?: string | null
    credited_at?: string | null
    refunded_amount?: number | string | null
    gateway_txn_id?: string | null
    reference?: string | null
    invoice_number?: string | null
  }
  tenantName?: string | null
  customerEmail?: string | null
}): DepositInvoiceData {
  const d = input.deposit
  const amount = round2(Number(d.amount) || 0)
  const refunded = round2(Math.max(0, Number(d.refunded_amount) || 0))
  const issuedAt = d.credited_at || d.created_at || null
  const issued = issuedAt ? new Date(issuedAt) : null
  const yyyymm =
    issued && Number.isFinite(issued.getTime())
      ? `${issued.getUTCFullYear()}${String(issued.getUTCMonth() + 1).padStart(2, '0')}`
      : '000000'
  const shortId =
    String(d.id ?? '').replace(/[^a-zA-Z0-9]/g, '').slice(0, 8).toUpperCase() || 'UNKNOWN'
  const email = plainText(input.customerEmail, 254).toLowerCase()
  return {
    invoiceNumber: plainText(d.invoice_number, 64) || `DEP-${yyyymm}-${shortId}`,
    issuedAt: issued && Number.isFinite(issued.getTime()) ? issued.toISOString() : null,
    tenantName: plainText(input.tenantName) || 'Panel',
    customerEmail: /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) ? email : null,
    depositId: String(d.id ?? ''),
    gateway: plainText(d.gateway, 32),
    status: plainText(d.status, 32),
    currency: plainText(d.currency, 3).toUpperCase() || 'INR',
    reference: plainText(d.reference, 200) || null,
    gatewayTxnId: plainText(d.gateway_txn_id, 200) || null,
    lines: [
      {
        description: `Wallet deposit via ${plainText(d.gateway, 32) || 'gateway'}`,
        quantity: 1,
        unitAmount: amount,
        amount,
      },
    ],
    subtotal: amount,
    refundedAmount: refunded,
    total: amount,
    notes: [
      'Wallet deposit credit. Deposits are customer wallet balance, not panel revenue.',
      ...(refunded > 0
        ? [`Refunded so far: ${refunded.toFixed(2)} (see refund records).`]
        : []),
    ],
  }
}

/* ---------------- low-balance alerts ---------------- */

export function lowBalanceDecision(input: {
  balance: number
  threshold: number | null | undefined
  lastAlertedAt?: string | number | Date | null
  now: string | number | Date
  cooldownHours?: number | null
}): { alert: boolean; reason: string; nextAlertAt: string | null } {
  const threshold = input.threshold
  if (threshold == null || !Number.isFinite(threshold) || threshold <= 0) {
    return { alert: false, reason: 'disabled', nextAlertAt: null }
  }
  if (!Number.isFinite(input.balance)) {
    return { alert: false, reason: 'invalid_balance', nextAlertAt: null }
  }
  if (round2(input.balance) >= round2(threshold)) {
    return { alert: false, reason: 'above_threshold', nextAlertAt: null }
  }
  const nowMs = new Date(input.now).getTime()
  if (!Number.isFinite(nowMs)) {
    return { alert: false, reason: 'invalid_now', nextAlertAt: null }
  }
  const cooldownHours =
    input.cooldownHours != null && Number.isFinite(input.cooldownHours) && input.cooldownHours >= 0
      ? input.cooldownHours
      : 24
  const lastMs =
    input.lastAlertedAt == null ? NaN : new Date(input.lastAlertedAt).getTime()
  if (Number.isFinite(lastMs) && cooldownHours > 0) {
    const nextMs = lastMs + cooldownHours * 3_600_000
    if (nowMs < nextMs) {
      return { alert: false, reason: 'cooldown', nextAlertAt: new Date(nextMs).toISOString() }
    }
  }
  return { alert: true, reason: 'below_threshold', nextAlertAt: null }
}

/* ---------------- scheduled reports ---------------- */

export type ScheduledReportFrequency = 'daily' | 'weekly' | 'monthly'

/**
 * Deterministic UTC schedule. The scheduled instant is hourUtc on:
 * daily = every day, weekly = Monday, monthly = the 1st. The report
 * period is the completed interval ending at the most recent scheduled
 * instant at or before `now` ([previous instant, that instant)).
 * Due when `now` has reached that instant and lastRunAt is before it
 * (null lastRunAt = first run, due). Re-running inside the same period
 * is never due twice.
 */
export function scheduledReportDue(input: {
  frequency: ScheduledReportFrequency
  lastRunAt?: string | number | Date | null
  now: string | number | Date
  hourUtc?: number | null
}): {
  due: boolean
  periodStart: string | null
  periodEnd: string | null
  scheduledFor: string | null
  reason: string
} {
  const now = new Date(input.now)
  if (!Number.isFinite(now.getTime())) {
    return { due: false, periodStart: null, periodEnd: null, scheduledFor: null, reason: 'invalid_now' }
  }
  const hour =
    input.hourUtc != null && Number.isInteger(input.hourUtc) && input.hourUtc >= 0 && input.hourUtc <= 23
      ? input.hourUtc
      : 0

  const atHour = (y: number, m: number, d: number) => new Date(Date.UTC(y, m, d, hour))
  let scheduledFor: Date
  let periodStart: Date

  if (input.frequency === 'daily') {
    scheduledFor = atHour(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate())
    if (now < scheduledFor) {
      scheduledFor = atHour(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() - 1)
    }
    periodStart = new Date(scheduledFor.getTime() - 24 * 3_600_000)
  } else if (input.frequency === 'weekly') {
    // Monday of the current UTC week (getUTCDay: 0=Sun..6=Sat).
    const mondayOffset = (now.getUTCDay() + 6) % 7
    scheduledFor = atHour(
      now.getUTCFullYear(),
      now.getUTCMonth(),
      now.getUTCDate() - mondayOffset,
    )
    if (now < scheduledFor) {
      scheduledFor = new Date(scheduledFor.getTime() - 7 * 24 * 3_600_000)
    }
    periodStart = new Date(scheduledFor.getTime() - 7 * 24 * 3_600_000)
  } else if (input.frequency === 'monthly') {
    scheduledFor = atHour(now.getUTCFullYear(), now.getUTCMonth(), 1)
    if (now < scheduledFor) {
      scheduledFor = atHour(now.getUTCFullYear(), now.getUTCMonth() - 1, 1)
    }
    periodStart = atHour(scheduledFor.getUTCFullYear(), scheduledFor.getUTCMonth() - 1, 1)
  } else {
    return { due: false, periodStart: null, periodEnd: null, scheduledFor: null, reason: 'invalid_frequency' }
  }

  const lastMs = input.lastRunAt == null ? NaN : new Date(input.lastRunAt).getTime()
  const due = !Number.isFinite(lastMs) || lastMs < scheduledFor.getTime()
  return {
    due,
    periodStart: periodStart.toISOString(),
    periodEnd: scheduledFor.toISOString(),
    scheduledFor: scheduledFor.toISOString(),
    reason: due ? 'due' : 'already_run_for_period',
  }
}
