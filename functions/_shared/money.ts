// Pure money / provider-status helpers for Phase 3a.
//
// IMPORTANT: this module must stay free of Deno APIs, network calls and
// imports so it can be imported directly by vitest (Node) unit tests as
// well as by the Deno edge functions. All amounts are in the panel
// currency (INR) and are rounded to 4 decimal places, matching the
// numeric precision used for order prices.

/** Round to 4 decimal places (half-up via Number.EPSILON nudge). */
export function roundMoney(value: number): number {
  if (!Number.isFinite(value)) return 0
  return Math.round((value + Number.EPSILON) * 10000) / 10000
}

function nonNegative(value: number): number {
  return Number.isFinite(value) && value > 0 ? value : 0
}

/**
 * Price for an order: services.price is the rate per 1000 units.
 * computeOrderPrice(ratePer1000, totalQty) -> round4(rate * qty / 1000)
 */
export function computeOrderPrice(ratePer1000: number, totalQty: number): number {
  return roundMoney((nonNegative(ratePer1000) * nonNegative(totalQty)) / 1000)
}

/**
 * Total price of a drip-feed order. The chargeable quantity is
 * perRunQty * runs (charging only one run was the public-api
 * undercharge bug fixed in Phase 3a).
 */
export function computeDripTotalPrice(
  ratePer1000: number,
  perRunQty: number,
  runs: number,
): number {
  return computeOrderPrice(ratePer1000, nonNegative(perRunQty) * nonNegative(runs))
}

/**
 * Proportional refund for the undelivered remainder of an order.
 *
 *   refund = price * (remains / quantity) - alreadyRefunded
 *
 * Capped to [0, price - alreadyRefunded] so repeated partial/cancel
 * syncs can never refund more than was charged. The DB-side
 * refund_order_atomic RPC enforces the same cap + idempotency on the
 * reference; this helper only computes the amount to request.
 */
export function partialRefundAmount(
  price: number,
  quantity: number,
  remains: number,
  alreadyRefunded = 0,
): number {
  const safePrice = nonNegative(price)
  const safeAlready = Math.min(nonNegative(alreadyRefunded), safePrice)
  const maxRefundable = roundMoney(safePrice - safeAlready)
  if (maxRefundable <= 0) return 0
  if (!Number.isFinite(quantity) || quantity <= 0) return 0

  const clampedRemains = Math.min(Math.max(nonNegative(remains), 0), quantity)
  const proportional = (safePrice * clampedRemains) / quantity
  const amount = roundMoney(proportional - safeAlready)
  if (amount <= 0) return 0
  return Math.min(amount, maxRefundable)
}

/**
 * Map a provider (SMM api/v2) status string to our orders.status value.
 * Returns null for unknown/missing statuses so callers can keep the
 * current local status instead of guessing.
 */
export function mapProviderStatus(status: string | null | undefined): string | null {
  if (!status || typeof status !== 'string') return null
  switch (status.trim().toLowerCase()) {
    case 'pending':
      return 'pending'
    case 'in progress':
    case 'inprogress':
    case 'processing':
    case 'active': // drip-feed orders report "Active"
      return 'processing'
    case 'completed':
    case 'complete':
      return 'completed'
    case 'partial':
      return 'partial'
    case 'canceled':
    case 'cancelled':
    case 'refunded':
      return 'cancelled'
    case 'failed':
    case 'fail':
      return 'failed'
    default:
      return null
  }
}
