// Phase 8 (child A): tenant order / provider core logic — PURE helpers.
//
// Canonical implementation shared by:
//   - supabase/functions/tenant-place-order (Deno edge function), and
//   - src/features/rental/orders/tenant-order-logic.ts (re-export for the
//     frontend + vitest).
// Therefore this module must stay free of Deno APIs, network calls and
// imports other than the equally pure ./money.ts.
//
// Money rules inherited from Phase 3a and NOT weakened here:
//   - Price is always computed server-side from the tenant overlay (or the
//     global service for the default tenant only); a client-sent price is
//     never an input to any function in this file.
//   - Ambiguous provider outcomes (network/parse failure: the provider may
//     have accepted) must never trigger a fallback dispatch or a refund —
//     either could pay out twice / deliver for free. Only a definite
//     provider rejection may fall back to the next provider.
//   - Refunds are capped cumulatively at price - refunded_amount and use
//     stable references so retries can never double-refund.
//   - A tenant_id supplied by the client is only a claim: it must equal
//     the server-resolved tenant (domain row + customer profile) or the
//     request is rejected.
//
// Schema status: tenant_services (0001 + 0006 hidden/description/category),
// tenant_providers (0006, encrypted keys), orders.tenant_id /
// orders.idempotency_key / orders.provider_cost (0001) exist in the plan
// and are applied on VPS staging. The Phase 8 pieces coded against here
// are PLANNED migration 0007 (not written/applied by this child):
//   - tenant_provider_services (tenant_id, tenant_provider_id, service_id,
//     provider_service_id, provider_cost, min_quantity, max_quantity,
//     is_active) — which tenant provider fulfils which service, at what
//     cost. Without it there is no honest way to pick a tenant provider
//     for a service, so the edge function fails setup-pending.
//   - orders.order_kind / orders.comments / orders.usernames /
//     orders.tenant_provider_id / orders.request_fingerprint columns.
//   - RPCs place_tenant_order_atomic / claim_tenant_order_dispatch /
//     release_tenant_order_dispatch / refund_tenant_order_atomic
//     (contracts documented in tenant-place-order/index.ts).

import { partialRefundAmount, roundMoney } from './money.ts'

export type TenantOrderKind =
  | 'standard'
  | 'drip'
  | 'custom_comments'
  | 'mentions'
  | 'mass'

export const TENANT_ORDER_KINDS: readonly TenantOrderKind[] = [
  'standard',
  'drip',
  'custom_comments',
  'mentions',
  'mass',
]

/** Tenant statuses that may take orders (mirrors tenant-resolution.ts). */
export function isTenantOrderable(status: string | null | undefined): boolean {
  return status === 'trial' || status === 'active' || status === 'grace'
}

/* ---------------- tenant resolution decision (pure) ---------------- */

export type TenantForOrderDecision =
  | { ok: true; tenantId: string; via: 'domain' | 'profile' }
  | {
      ok: false
      code:
        | 'tenant_unresolved'
        | 'tenant_mismatch'
        | 'client_tenant_mismatch'
        | 'tenant_not_orderable'
      error: string
    }

/**
 * Decide which tenant an order belongs to from server-truth signals only.
 *
 * - `domainTenantId`: tenant owning the request hostname, looked up by the
 *   caller in `domains` (active rows only; custom domains must also be
 *   ownership- + DNS-verified — same rule as tenant-resolution.ts).
 * - `profileTenantId`: profiles.tenant_id of the authenticated customer.
 * - `clientTenantId`: whatever the request body claimed. Never trusted;
 *   a mismatch with the resolved tenant rejects the request.
 *
 * Domain wins when present, but the customer must belong to that tenant:
 * a customer of tenant A ordering on tenant B's domain is rejected rather
 * than silently charged in B (their wallet lives in A). With no domain
 * signal (platform domain), the profile tenant is used. Neither signal
 * means unresolved — never fall back to another tenant.
 */
export function decideTenantForOrder(args: {
  domainTenantId: string | null
  profileTenantId: string | null
  clientTenantId?: string | null
  tenantStatus?: string | null
}): TenantForOrderDecision {
  const { domainTenantId, profileTenantId } = args
  let tenantId: string | null = null
  let via: 'domain' | 'profile' = 'profile'

  if (domainTenantId) {
    if (profileTenantId && profileTenantId !== domainTenantId) {
      return {
        ok: false,
        code: 'tenant_mismatch',
        error: 'Your account does not belong to this panel.',
      }
    }
    tenantId = domainTenantId
    via = 'domain'
  } else if (profileTenantId) {
    tenantId = profileTenantId
    via = 'profile'
  }

  if (!tenantId) {
    return {
      ok: false,
      code: 'tenant_unresolved',
      error: 'Panel could not be resolved for this order.',
    }
  }
  if (
    args.clientTenantId != null &&
    args.clientTenantId !== '' &&
    args.clientTenantId !== tenantId
  ) {
    return {
      ok: false,
      code: 'client_tenant_mismatch',
      error: 'Tenant mismatch.',
    }
  }
  if (args.tenantStatus != null && !isTenantOrderable(args.tenantStatus)) {
    return {
      ok: false,
      code: 'tenant_not_orderable',
      error: 'This panel is not currently accepting orders.',
    }
  }
  return { ok: true, tenantId, via }
}

/* ---------------- tenant pricing resolution ---------------- */

export interface GlobalServiceInput {
  id: string
  /** Owner tenant of the catalogue row, when known (0001 services.tenant_id). */
  tenant_id?: string | null
  price: number // global/default selling rate per 1000
  provider_cost?: number | null // per 1000, when known
  min_quantity?: number | null
  max_quantity?: number | null
  is_active?: boolean | null
  drip_feed_enabled?: boolean | null
  provider_service_id?: string | null
}

export interface TenantServiceOverlayInput {
  tenant_id: string
  service_id: string
  enabled: boolean
  hidden?: boolean | null
  price?: number | null // tenant selling rate per 1000
  min_quantity?: number | null
  max_quantity?: number | null
}

export type TenantPricing =
  | {
      ok: true
      tenantId: string
      serviceId: string
      /** Effective selling rate per 1000 (overlay wins over global). */
      ratePer1000: number
      priceSource: 'overlay' | 'global'
      minQuantity: number | null
      maxQuantity: number | null
      dripFeedEnabled: boolean
    }
  | {
      ok: false
      code:
        | 'service_inactive'
        | 'overlay_missing'
        | 'overlay_disabled'
        | 'overlay_hidden'
        | 'cross_tenant_overlay'
        | 'invalid_price'
        | 'invalid_bounds'
      error: string
    }

/**
 * Resolve the price a tenant's customer pays for a service.
 *
 * Overlay policy:
 * - 'required' (default for rental tenants): no overlay row = the tenant
 *   does not sell this service. Falling back to the global price would
 *   sell services the tenant never configured, at a price they never set.
 * - 'global_fallback': only for the default/platform tenant, whose
 *   catalogue IS the global services table (existing single-tenant panel).
 *
 * A disabled or hidden overlay always rejects, even under global_fallback:
 * the tenant explicitly turned this service off / hid it.
 */
export function resolveTenantPricing(args: {
  tenantId: string
  service: GlobalServiceInput
  overlay: TenantServiceOverlayInput | null
  overlayPolicy?: 'required' | 'global_fallback'
}): TenantPricing {
  const { tenantId, service, overlay } = args
  const policy = args.overlayPolicy ?? 'required'

  if (service.is_active === false) {
    return { ok: false, code: 'service_inactive', error: 'Service is not available.' }
  }
  if (overlay) {
    if (overlay.tenant_id !== tenantId || overlay.service_id !== service.id) {
      return {
        ok: false,
        code: 'cross_tenant_overlay',
        error: 'Service is not available on this panel.',
      }
    }
    if (!overlay.enabled) {
      return { ok: false, code: 'overlay_disabled', error: 'Service is disabled on this panel.' }
    }
    if (overlay.hidden) {
      return { ok: false, code: 'overlay_hidden', error: 'Service is not available on this panel.' }
    }
  } else if (policy === 'required') {
    return { ok: false, code: 'overlay_missing', error: 'Service is not available on this panel.' }
  }

  const ratePer1000 = overlay?.price ?? service.price
  if (!Number.isFinite(ratePer1000) || ratePer1000 < 0) {
    return { ok: false, code: 'invalid_price', error: 'Service pricing is not configured.' }
  }
  const minQuantity = overlay?.min_quantity ?? service.min_quantity ?? null
  const maxQuantity = overlay?.max_quantity ?? service.max_quantity ?? null
  if (
    (minQuantity != null && (!Number.isFinite(minQuantity) || minQuantity < 1)) ||
    (maxQuantity != null && (!Number.isFinite(maxQuantity) || maxQuantity < 1)) ||
    (minQuantity != null && maxQuantity != null && maxQuantity < minQuantity)
  ) {
    return { ok: false, code: 'invalid_bounds', error: 'Service quantity limits are not configured correctly.' }
  }
  return {
    ok: true,
    tenantId,
    serviceId: service.id,
    ratePer1000,
    priceSource: overlay?.price != null ? 'overlay' : 'global',
    minQuantity,
    maxQuantity,
    dripFeedEnabled: service.drip_feed_enabled === true,
  }
}

/* ---------------- quantity rules per order kind ---------------- */

export interface MassOrderItem {
  link: string
  quantity: number
}

export interface TenantOrderQuantityInput {
  kind: TenantOrderKind
  /** standard: units. custom_comments/mentions: optional, must match list length. */
  quantity?: number | null
  link?: string | null
  drip?: {
    quantityPerRun: number
    runs: number
    intervalMinutes: number
  } | null
  comments?: string[] | null
  usernames?: string[] | null
  massItems?: MassOrderItem[] | null
}

export type QuantityDecision =
  | {
      ok: true
      kind: TenantOrderKind
      /** Units the customer is charged for (drip: perRun * runs; mass: sum). */
      chargeableQuantity: number
      /** Quantity stored on the order row / sent as provider `quantity`. */
      orderQuantity: number
      quantityPerRun: number | null
      runs: number | null
      intervalMinutes: number | null
      comments: string[] | null
      usernames: string[] | null
      massItems: MassOrderItem[] | null
    }
  | { ok: false; code: string; error: string }

export const MAX_MASS_ITEMS = 100
export const MAX_COMMENT_LENGTH = 1000
export const MAX_DRIP_RUNS = 1000

function isPositiveInt(n: unknown): n is number {
  return typeof n === 'number' && Number.isInteger(n) && n >= 1
}

function checkBounds(
  quantity: number,
  min: number | null,
  max: number | null,
  label: string,
): { code: string; error: string } | null {
  if (min != null && quantity < min) {
    return { code: 'below_min', error: `${label} must be at least ${min}.` }
  }
  if (max != null && quantity > max) {
    return { code: 'above_max', error: `${label} must be at most ${max}.` }
  }
  return null
}

const USERNAME_RE = /^@?[A-Za-z0-9._]{1,30}$/

/**
 * Validate quantity semantics per order kind against the tenant's
 * effective min/max. Chargeable quantity is derived here, never trusted
 * from the client:
 * - standard: quantity within [min, max].
 * - drip: per-run quantity within [min, max] (Phase 3a rule), runs >= 2,
 *   interval >= 1 minute; total (perRun * runs) MAY exceed max and is
 *   what gets charged.
 * - custom_comments: one unit per comment; list length is the quantity
 *   and must be within [min, max]; a supplied quantity must agree.
 * - mentions: one unit per username, same rule; duplicates (case/@
 *   insensitive) reject instead of silently charging twice for one mention.
 * - mass: each item's quantity within [min, max]; chargeable = sum.
 *   Drip + mass cannot be combined.
 */
export function validateOrderQuantity(args: {
  input: TenantOrderQuantityInput
  minQuantity: number | null
  maxQuantity: number | null
  dripFeedEnabled: boolean
}): QuantityDecision {
  const { input, minQuantity: min, maxQuantity: max } = args
  const fail = (code: string, error: string): QuantityDecision => ({ ok: false, code, error })
  const base = {
    quantityPerRun: null,
    runs: null,
    intervalMinutes: null,
    comments: null,
    usernames: null,
    massItems: null,
  }

  if (!TENANT_ORDER_KINDS.includes(input.kind)) {
    return fail('unknown_kind', 'Unknown order type.')
  }

  switch (input.kind) {
    case 'standard': {
      if (!isPositiveInt(input.quantity)) {
        return fail('invalid_quantity', 'Quantity must be a positive whole number.')
      }
      const b = checkBounds(input.quantity, min, max, 'Quantity')
      if (b) return fail(b.code, b.error)
      return {
        ok: true, kind: input.kind, ...base,
        chargeableQuantity: input.quantity, orderQuantity: input.quantity,
      }
    }
    case 'drip': {
      if (!args.dripFeedEnabled) {
        return fail('drip_unsupported', 'This service does not support drip-feed delivery.')
      }
      const drip = input.drip
      if (!drip || !isPositiveInt(drip.quantityPerRun) || !isPositiveInt(drip.runs)) {
        return fail('invalid_drip', 'Drip-feed quantity per run and runs are required.')
      }
      if (drip.runs < 2) {
        return fail('invalid_drip', 'Drip-feed needs at least 2 runs; use a standard order for 1 run.')
      }
      if (drip.runs > MAX_DRIP_RUNS) {
        return fail('invalid_drip', `Drip-feed runs must be at most ${MAX_DRIP_RUNS}.`)
      }
      if (!Number.isFinite(drip.intervalMinutes) || drip.intervalMinutes < 1) {
        return fail('invalid_drip', 'Drip-feed interval must be at least 1 minute.')
      }
      const b = checkBounds(drip.quantityPerRun, min, max, 'Quantity per run')
      if (b) return fail(b.code, b.error)
      const total = drip.quantityPerRun * drip.runs
      return {
        ok: true, kind: input.kind, ...base,
        chargeableQuantity: total,
        orderQuantity: total,
        quantityPerRun: drip.quantityPerRun,
        runs: drip.runs,
        intervalMinutes: Math.floor(drip.intervalMinutes),
      }
    }
    case 'custom_comments': {
      const raw = input.comments ?? []
      const comments = raw.map((c) => (typeof c === 'string' ? c.trim() : ''))
      if (comments.length === 0 || comments.some((c) => c.length === 0)) {
        return fail('invalid_comments', 'Provide one non-empty comment per line.')
      }
      if (comments.some((c) => c.length > MAX_COMMENT_LENGTH)) {
        return fail('invalid_comments', `Each comment must be at most ${MAX_COMMENT_LENGTH} characters.`)
      }
      if (input.quantity != null && input.quantity !== comments.length) {
        return fail('quantity_mismatch', 'Quantity must equal the number of comments.')
      }
      const b = checkBounds(comments.length, min, max, 'Number of comments')
      if (b) return fail(b.code, b.error)
      return {
        ok: true, kind: input.kind, ...base,
        chargeableQuantity: comments.length,
        orderQuantity: comments.length,
        comments,
      }
    }
    case 'mentions': {
      const raw = input.usernames ?? []
      const usernames = raw.map((u) => (typeof u === 'string' ? u.trim() : ''))
      if (usernames.length === 0 || usernames.some((u) => !USERNAME_RE.test(u))) {
        return fail('invalid_usernames', 'Provide valid usernames, one per line.')
      }
      const seen = new Set<string>()
      for (const u of usernames) {
        const key = u.replace(/^@/, '').toLowerCase()
        if (seen.has(key)) {
          return fail('duplicate_username', `Duplicate username: ${u}.`)
        }
        seen.add(key)
      }
      if (input.quantity != null && input.quantity !== usernames.length) {
        return fail('quantity_mismatch', 'Quantity must equal the number of usernames.')
      }
      const b = checkBounds(usernames.length, min, max, 'Number of mentions')
      if (b) return fail(b.code, b.error)
      return {
        ok: true, kind: input.kind, ...base,
        chargeableQuantity: usernames.length,
        orderQuantity: usernames.length,
        usernames,
      }
    }
    case 'mass': {
      if (input.drip) {
        return fail('mass_drip_unsupported', 'Mass orders cannot be combined with drip-feed.')
      }
      const items = input.massItems ?? []
      if (items.length === 0) {
        return fail('invalid_mass', 'Provide at least one link with a quantity.')
      }
      if (items.length > MAX_MASS_ITEMS) {
        return fail('invalid_mass', `Mass orders are limited to ${MAX_MASS_ITEMS} links.`)
      }
      let total = 0
      const cleaned: MassOrderItem[] = []
      for (const item of items) {
        const link = typeof item?.link === 'string' ? item.link.trim() : ''
        if (!link) return fail('invalid_mass', 'Every mass-order line needs a link.')
        if (!isPositiveInt(item.quantity)) {
          return fail('invalid_mass', 'Every mass-order quantity must be a positive whole number.')
        }
        const b = checkBounds(item.quantity, min, max, 'Quantity per link')
        if (b) return fail(b.code, b.error)
        total += item.quantity
        cleaned.push({ link, quantity: item.quantity })
      }
      return {
        ok: true, kind: input.kind, ...base,
        chargeableQuantity: total,
        orderQuantity: total,
        massItems: cleaned,
      }
    }
  }
}

/** Charge for an order: round4(ratePer1000 * chargeableQuantity / 1000). */
export function computeTenantOrderCharge(
  ratePer1000: number,
  chargeableQuantity: number,
): number {
  if (!Number.isFinite(ratePer1000) || ratePer1000 < 0) return 0
  if (!Number.isFinite(chargeableQuantity) || chargeableQuantity <= 0) return 0
  return roundMoney((ratePer1000 * chargeableQuantity) / 1000)
}

/* ---------------- margin / loss protection ---------------- */

export type MarginPolicyMode = 'warn' | 'block' | 'auto_disable'

export interface MarginPolicy {
  /**
   * What happens when provider cost exceeds the selling rate:
   * - warn: order proceeds, warning surfaced (tenant admin / audit).
   * - block: order is rejected before any charge.
   * - auto_disable: order rejected AND the caller must disable the
   *   tenant_services overlay so the loss-making service stops selling.
   */
  mode: MarginPolicyMode
  /** Below this margin % (but still profitable) the order warns. Default 10,
   * matching Phase 7 LOW_MARGIN_PERCENT. */
  minMarginPercent?: number
  /** Unknown provider cost: allow with warning (default) or treat like a loss. */
  allowUnknownCost?: boolean
}

export interface MarginAssessment {
  status: 'ok' | 'low_margin' | 'loss' | 'unknown_cost'
  action: 'allow' | 'allow_with_warning' | 'block' | 'block_and_auto_disable'
  marginPer1000: number | null
  marginPercent: number | null
  /** Estimated profit for this order's chargeable quantity. */
  estimatedProfit: number | null
  estimatedProviderCost: number | null
  warning: string | null
}

export function assessMargin(args: {
  sellingRatePer1000: number
  providerCostPer1000: number | null | undefined
  chargeableQuantity: number
  policy: MarginPolicy
}): MarginAssessment {
  const { sellingRatePer1000: sell, chargeableQuantity: qty, policy } = args
  const cost = args.providerCostPer1000
  const minMargin = policy.minMarginPercent ?? 10

  const lossAction = (): MarginAssessment['action'] =>
    policy.mode === 'warn'
      ? 'allow_with_warning'
      : policy.mode === 'auto_disable'
        ? 'block_and_auto_disable'
        : 'block'

  if (cost == null || !Number.isFinite(cost) || cost < 0) {
    // Never invent a cost. Unknown cost is disclosed, not assumed profitable.
    const allow = policy.allowUnknownCost ?? true
    return {
      status: 'unknown_cost',
      action: allow ? 'allow_with_warning' : lossAction(),
      marginPer1000: null,
      marginPercent: null,
      estimatedProfit: null,
      estimatedProviderCost: null,
      warning: 'Provider cost is unknown for this service; margin cannot be verified.',
    }
  }

  const marginPer1000 = roundMoney(sell - cost)
  const marginPercent = sell > 0 ? roundMoney(((sell - cost) / sell) * 100) : null
  const estimatedProviderCost = computeTenantOrderCharge(cost, qty)
  const estimatedProfit = roundMoney(
    computeTenantOrderCharge(sell, qty) - estimatedProviderCost,
  )

  if (cost > sell) {
    return {
      status: 'loss',
      action: lossAction(),
      marginPer1000,
      marginPercent,
      estimatedProfit,
      estimatedProviderCost,
      warning: `Provider cost (${cost}/1000) exceeds selling price (${sell}/1000); this order would lose money.`,
    }
  }
  if (marginPercent != null && marginPercent < minMargin) {
    return {
      status: 'low_margin',
      action: 'allow_with_warning',
      marginPer1000,
      marginPercent,
      estimatedProfit,
      estimatedProviderCost,
      warning: `Margin is ${marginPercent}% (below ${minMargin}%).`,
    }
  }
  return {
    status: 'ok',
    action: 'allow',
    marginPer1000,
    marginPercent,
    estimatedProfit,
    estimatedProviderCost,
    warning: null,
  }
}

/* ---------------- tenant provider selection / fallback ---------------- */

export interface TenantProviderCandidate {
  id: string
  tenant_id: string
  is_active: boolean
  /** Lower = tried first (tenant_providers.priority, 0006). */
  priority: number
  balance?: number | null
  balance_currency?: string | null
  has_api_key?: boolean | null
  last_error?: string | null
  last_checked_at?: string | null
  /** Planned 0007 tenant_provider_services mapping for this service. */
  provider_service_id?: string | null
  provider_cost_per1000?: number | null
  mapping_active?: boolean | null
}

export interface ProviderSelection {
  /** Eligible providers in the order they should be tried. */
  eligible: TenantProviderCandidate[]
  rejected: { id: string; reason: string }[]
}

/**
 * Order tenant providers for dispatch with fallback.
 *
 * Rejected (never dispatched to): another tenant's provider, inactive,
 * no stored API key, no active service mapping, known balance below the
 * estimated provider cost, or a very recent error (cooldown, so a broken
 * provider is not hammered first on every order). Unknown balance stays
 * eligible — balance is only known after a test/sync — but is flagged by
 * the caller via balance == null. Ties break by higher known balance,
 * then id, so selection is deterministic.
 */
export function selectTenantProviders(args: {
  tenantId: string
  candidates: TenantProviderCandidate[]
  estimatedProviderCost?: number | null
  /** Providers already tried for this order (fallback progression). */
  excludeIds?: string[]
  errorCooldownMinutes?: number
  now?: Date
}): ProviderSelection {
  const now = args.now ?? new Date()
  const cooldownMs = (args.errorCooldownMinutes ?? 15) * 60_000
  const exclude = new Set(args.excludeIds ?? [])
  const eligible: TenantProviderCandidate[] = []
  const rejected: { id: string; reason: string }[] = []

  for (const c of args.candidates) {
    const reject = (reason: string) => rejected.push({ id: c.id, reason })
    if (c.tenant_id !== args.tenantId) { reject('cross_tenant'); continue }
    if (exclude.has(c.id)) { reject('already_tried'); continue }
    if (!c.is_active) { reject('inactive'); continue }
    if (!c.has_api_key) { reject('no_api_key'); continue }
    if (!c.provider_service_id || c.mapping_active === false) {
      reject('no_service_mapping'); continue
    }
    if (
      args.estimatedProviderCost != null &&
      c.balance != null &&
      Number.isFinite(c.balance) &&
      c.balance < args.estimatedProviderCost
    ) { reject('low_balance'); continue }
    if (c.last_error && c.last_checked_at) {
      const checkedAt = new Date(c.last_checked_at).getTime()
      if (Number.isFinite(checkedAt) && now.getTime() - checkedAt < cooldownMs) {
        reject('recent_error'); continue
      }
    }
    eligible.push(c)
  }

  eligible.sort((a, b) => {
    if (a.priority !== b.priority) return a.priority - b.priority
    const balA = a.balance != null && Number.isFinite(a.balance) ? a.balance : -Infinity
    const balB = b.balance != null && Number.isFinite(b.balance) ? b.balance : -Infinity
    if (balA !== balB) return balB - balA
    return a.id.localeCompare(b.id)
  })
  return { eligible, rejected }
}

export type ProviderFailureClass =
  | 'definite_rejection' // provider answered with an error: not accepted
  | 'insufficient_balance'
  | 'auth_error'
  | 'ambiguous' // network/parse failure: may have been accepted

/**
 * Classify a dispatch failure for the fallback decision. Only definite
 * outcomes may fall back to the next provider; an ambiguous outcome must
 * stop dispatch entirely (claim released, no refund, no second provider)
 * because the first provider may already be delivering.
 */
export function classifyProviderFailure(args: {
  /** Provider api/v2 `error` string, when the provider actually answered. */
  providerError?: string | null
  /** True when fetch threw / response was not parseable JSON. */
  transportFailed?: boolean
}): { failureClass: ProviderFailureClass; mayFallback: boolean; markProviderError: boolean } {
  if (args.transportFailed || !args.providerError) {
    return { failureClass: 'ambiguous', mayFallback: false, markProviderError: false }
  }
  const e = args.providerError.toLowerCase()
  if (/insufficient|not enough|low balance|balance/.test(e)) {
    return { failureClass: 'insufficient_balance', mayFallback: true, markProviderError: true }
  }
  if (/api key|apikey|unauthor|invalid key|authentication/.test(e)) {
    return { failureClass: 'auth_error', mayFallback: true, markProviderError: true }
  }
  return { failureClass: 'definite_rejection', mayFallback: true, markProviderError: false }
}

/* ---------------- idempotency ---------------- */

const IDEMPOTENCY_KEY_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{7,127}$/

/** 8–128 chars, URL/log-safe. Required for tenant order placement. */
export function validateIdempotencyKey(
  key: string | null | undefined,
): { ok: true; key: string } | { ok: false; error: string } {
  if (!key || typeof key !== 'string' || !IDEMPOTENCY_KEY_RE.test(key.trim())) {
    return {
      ok: false,
      error: 'A valid Idempotency-Key (8-128 chars: letters, digits, . _ : -) is required.',
    }
  }
  return { ok: true, key: key.trim() }
}

/** Deterministic stringify (sorted keys) for fingerprinting. */
export function stableStringify(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value) ?? 'null'
  if (Array.isArray(value)) return `[${value.map(stableStringify).join(',')}]`
  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, v]) => v !== undefined)
    .sort(([a], [b]) => a.localeCompare(b))
  return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${stableStringify(v)}`).join(',')}}`
}

/**
 * Request fingerprint for idempotency conflict detection (cyrb53 over the
 * stable stringify). Not a security hash — it only distinguishes "same
 * key, same order" (replay) from "same key, different order" (conflict).
 */
export function requestFingerprint(parts: Record<string, unknown>): string {
  const s = stableStringify(parts)
  let h1 = 0xdeadbeef
  let h2 = 0x41c6ce57
  for (let i = 0; i < s.length; i++) {
    const ch = s.charCodeAt(i)
    h1 = Math.imul(h1 ^ ch, 2654435761)
    h2 = Math.imul(h2 ^ ch, 1597334677)
  }
  h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507) ^ Math.imul(h2 ^ (h2 >>> 13), 3266489909)
  h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507) ^ Math.imul(h1 ^ (h1 >>> 13), 3266489909)
  return `fp1:${(h2 >>> 0).toString(16).padStart(8, '0')}${(h1 >>> 0).toString(16).padStart(8, '0')}`
}

export interface ExistingIdempotentOrder {
  id: string
  tenant_id: string
  user_id: string
  request_fingerprint?: string | null
  status?: string | null
}

export type IdempotencyDecision =
  | { action: 'proceed' }
  | { action: 'replay'; orderId: string }
  | { action: 'conflict'; error: string }

/**
 * Dedupe decision for (tenant_id, idempotency_key) — the unique index
 * from 0001. Same tenant + same user + same fingerprint replays the
 * existing order (no second charge/dispatch). Same key with a different
 * fingerprint or a different user in the same tenant is a conflict, not
 * a replay: returning the other order would leak it. A different tenant
 * using the same key is unrelated and proceeds.
 */
export function decideIdempotency(args: {
  tenantId: string
  userId: string
  fingerprint: string
  existing: ExistingIdempotentOrder | null
}): IdempotencyDecision {
  const { existing } = args
  if (!existing || existing.tenant_id !== args.tenantId) return { action: 'proceed' }
  if (existing.user_id !== args.userId) {
    return { action: 'conflict', error: 'Idempotency-Key already used for a different order.' }
  }
  if (
    existing.request_fingerprint != null &&
    existing.request_fingerprint !== args.fingerprint
  ) {
    return { action: 'conflict', error: 'Idempotency-Key already used with different order details.' }
  }
  return { action: 'replay', orderId: existing.id }
}

/* ---------------- tenant-scoped refund math ---------------- */

export type TenantRefundOutcome =
  | 'partial'
  | 'cancelled'
  | 'failed'
  | 'dispatch_failed'

export interface TenantRefundDecision {
  ok: boolean
  /** Amount to request from refund_tenant_order_atomic (0 = nothing owed). */
  amount: number
  /** Stable idempotency reference for the refund RPC. */
  reference: string
  newStatus: 'partial' | 'cancelled' | 'failed'
  error?: string
}

/**
 * Refund amount for a tenant order outcome, tenant-scoped: an order from
 * another tenant is refused outright (amount 0, ok false) so a caller bug
 * can never refund across tenants. Amounts follow Phase 3a order-status
 * semantics and are capped cumulatively at price - refunded_amount:
 * - partial: proportional to remains (unknown remains = 0, never guess).
 * - cancelled: proportional to remains, falling back to full quantity
 *   when the provider does not report remains.
 * - failed / dispatch_failed: full remaining charge.
 */
export function computeTenantRefund(args: {
  tenantId: string
  order: {
    id: string
    tenant_id?: string | null
    price: number
    quantity: number
    refunded_amount?: number | null
  }
  outcome: TenantRefundOutcome
  remains?: number | null
}): TenantRefundDecision {
  const { order, outcome } = args
  const newStatus =
    outcome === 'partial' ? 'partial' : outcome === 'cancelled' ? 'cancelled' : 'failed'
  const reference = `tenant:${outcome === 'dispatch_failed' ? 'dispatch-fail' : outcome}:${order.id}`

  if (!order.tenant_id || order.tenant_id !== args.tenantId) {
    return {
      ok: false, amount: 0, reference, newStatus,
      error: 'Order does not belong to this tenant.',
    }
  }
  const price = Number(order.price) || 0
  const alreadyRefunded = Number(order.refunded_amount) || 0
  let amount: number
  if (outcome === 'partial') {
    amount = partialRefundAmount(price, order.quantity, args.remains ?? 0, alreadyRefunded)
  } else if (outcome === 'cancelled') {
    amount = partialRefundAmount(
      price, order.quantity, args.remains ?? order.quantity, alreadyRefunded,
    )
  } else {
    amount = roundMoney(Math.max(0, price - Math.min(alreadyRefunded, price)))
  }
  return { ok: true, amount, reference, newStatus }
}

/* ---------------- provider payload (api/v2, key added by caller) ---------------- */

/**
 * Build the provider api/v2 `add` params for one dispatch. The provider
 * API key is deliberately NOT part of this object: the caller adds it at
 * fetch time so payloads can be logged/inspected without leaking secrets.
 * Mass orders dispatch once per item (see massItems), not through here.
 */
export function buildProviderAddParams(args: {
  providerServiceId: string
  link: string
  quantity: Extract<QuantityDecision, { ok: true }>
}): Record<string, string> {
  const q = args.quantity
  const params: Record<string, string> = {
    action: 'add',
    service: args.providerServiceId,
    link: args.link,
  }
  if (q.kind === 'drip') {
    // api/v2 drip semantics: quantity is PER RUN, provider multiplies.
    params.quantity = String(q.quantityPerRun)
    params.runs = String(q.runs)
    params.interval = String(q.intervalMinutes)
  } else if (q.kind === 'custom_comments') {
    params.quantity = String(q.orderQuantity)
    params.comments = (q.comments ?? []).join('\n')
  } else if (q.kind === 'mentions') {
    params.quantity = String(q.orderQuantity)
    params.usernames = (q.usernames ?? []).join('\n')
  } else {
    params.quantity = String(q.orderQuantity)
  }
  return params
}

/* ---------------- composed placement plan ---------------- */

export type TenantOrderPlan =
  | {
      ok: true
      pricing: Extract<TenantPricing, { ok: true }>
      quantity: Extract<QuantityDecision, { ok: true }>
      /** Server-computed charge. Advisory for display; the atomic RPC
       * recomputes from the overlay and is authoritative. */
      charge: number
      margin: MarginAssessment
      providers: ProviderSelection
    }
  | {
      ok: false
      stage: 'pricing' | 'quantity' | 'margin' | 'provider'
      code: string
      error: string
      margin?: MarginAssessment
    }

/**
 * Compose pricing -> quantity -> margin -> provider selection into one
 * placement decision. The edge function executes the plan (atomic RPC +
 * dispatch loop); this function decides whether an order may be placed
 * at all, and at what price, before any money moves.
 *
 * Provider cost for the margin check comes from the best eligible
 * provider's mapping when available, else the service-level provider_cost.
 */
export function planTenantOrder(args: {
  tenantId: string
  service: GlobalServiceInput
  overlay: TenantServiceOverlayInput | null
  overlayPolicy?: 'required' | 'global_fallback'
  input: TenantOrderQuantityInput
  providerCandidates: TenantProviderCandidate[]
  marginPolicy: MarginPolicy
  now?: Date
}): TenantOrderPlan {
  const pricing = resolveTenantPricing({
    tenantId: args.tenantId,
    service: args.service,
    overlay: args.overlay,
    overlayPolicy: args.overlayPolicy,
  })
  if ('code' in pricing) {
    return { ok: false, stage: 'pricing', code: pricing.code, error: pricing.error }
  }
  const quantity = validateOrderQuantity({
    input: args.input,
    minQuantity: pricing.minQuantity,
    maxQuantity: pricing.maxQuantity,
    dripFeedEnabled: pricing.dripFeedEnabled,
  })
  if ('code' in quantity) {
    return { ok: false, stage: 'quantity', code: quantity.code, error: quantity.error }
  }

  const charge = computeTenantOrderCharge(pricing.ratePer1000, quantity.chargeableQuantity)

  // First pass without a balance estimate to find the preferred provider,
  // then re-select with its estimated cost so low-balance providers drop
  // out of the fallback chain before dispatch starts.
  const firstPass = selectTenantProviders({
    tenantId: args.tenantId,
    candidates: args.providerCandidates,
    now: args.now,
  })
  const preferredCost =
    firstPass.eligible[0]?.provider_cost_per1000 ?? args.service.provider_cost ?? null
  const margin = assessMargin({
    sellingRatePer1000: pricing.ratePer1000,
    providerCostPer1000: preferredCost,
    chargeableQuantity: quantity.chargeableQuantity,
    policy: args.marginPolicy,
  })
  if (margin.action === 'block' || margin.action === 'block_and_auto_disable') {
    return {
      ok: false,
      stage: 'margin',
      code: margin.status === 'loss' ? 'loss_protection' : 'margin_blocked',
      error:
        margin.status === 'loss'
          ? 'This service is temporarily unavailable.'
          : (margin.warning ?? 'This service is temporarily unavailable.'),
      margin,
    }
  }

  const providers = selectTenantProviders({
    tenantId: args.tenantId,
    candidates: args.providerCandidates,
    estimatedProviderCost: margin.estimatedProviderCost,
    now: args.now,
  })
  if (providers.eligible.length === 0) {
    return {
      ok: false,
      stage: 'provider',
      code: 'no_provider_available',
      error: 'No provider is currently available for this service.',
      margin,
    }
  }
  return { ok: true, pricing, quantity, charge, margin, providers }
}
