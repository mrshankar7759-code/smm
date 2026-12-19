// deno-lint-ignore-file no-explicit-any
// Per-order provider status sync, shared by check-order-status (single /
// bulk, user-triggered) and sync-order-status (cron). Phase 3a adds the
// money side that was missing: provider Partial / Canceled / Refunded /
// Failed now refund the undelivered remainder through the atomic,
// idempotent refund_order_atomic RPC instead of silently keeping the
// customer's money.
//
// Refund references are stable per order + outcome, so re-running a
// sync (polling + cron racing each other) can never double-refund:
//   phase3a:provider-partial:<order_id>
//   phase3a:provider-cancelled:<order_id>
//   phase3a:provider-failed:<order_id>
// The RPC also caps the total refunded at price - refunded_amount.

import { mapProviderStatus, partialRefundAmount, roundMoney } from './money.ts'
import { safeProviderFetch } from './ssrf.ts'

export interface ProviderStatusResponse {
  status?: string
  start_count?: number
  remains?: number
  charge?: number
  error?: string
  runs?: string // Drip-feed completed runs count
  orders?: string[] // Individual run order IDs
}

export interface OrderSyncResult {
  order_id: string
  status?: string
  start_count?: number
  remains?: number
  /** Amount actually refunded by this sync (0 when none / already done). */
  refunded?: number
  skipped?: boolean
  reason?: string
  error?: string
}

/**
 * Sync one order (already fetched with services.providers embedded)
 * against its provider. Never throws: failures come back as
 * { order_id, error } and leave the local status untouched so a later
 * sync can retry — in particular a failed refund RPC does NOT advance
 * the order to partial/cancelled/failed, otherwise the bulk sync
 * (processing/pending only) would never revisit it and the refund
 * would be lost.
 */
export async function syncOrderStatus(
  supabase: any,
  order: any,
): Promise<OrderSyncResult> {
  const serviceRaw = order.services
  const service = Array.isArray(serviceRaw) ? serviceRaw[0] : serviceRaw
  const providerRaw = service?.providers
  const provider = Array.isArray(providerRaw) ? providerRaw[0] : providerRaw

  if (!provider || !provider.is_active || !order.provider_order_id) {
    return { order_id: order.id, skipped: true, reason: 'No provider or order ID' }
  }

  let providerData: ProviderStatusResponse
  try {
    const providerPayload = new URLSearchParams({
      key: provider.api_key,
      action: 'status',
      order: order.provider_order_id,
    })

    const providerResponse = await safeProviderFetch(provider.api_url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: providerPayload.toString(),
    })

    providerData = await providerResponse.json()
  } catch (err) {
    const errorMessage = err instanceof Error ? err.message : 'Unknown error'
    console.error(`Error checking order ${order.id}:`, err)
    return { order_id: order.id, error: errorMessage }
  }

  console.log(`Order ${order.id} provider status:`, providerData)

  if (providerData.error) {
    return { order_id: order.id, error: providerData.error }
  }

  const mappedStatus = mapProviderStatus(providerData.status)
  let newStatus: string = mappedStatus ?? order.status

  // Progress fields. Drip-feed orders report completed runs instead of
  // start_count/remains, so derive delivered/remaining from runs.
  const updateData: Record<string, unknown> = {}
  let effectiveRemains: number | undefined =
    providerData.remains !== undefined && providerData.remains !== null
      ? Number(providerData.remains)
      : undefined

  if (order.is_drip_feed && providerData.runs) {
    const completedRuns = parseInt(providerData.runs) || 0
    const deliveredQty = completedRuns * (order.drip_quantity_per_run || 0)

    updateData.start_count = deliveredQty
    updateData.remains = order.quantity - deliveredQty
    effectiveRemains = order.quantity - deliveredQty

    // If all runs completed, mark as completed (unless the provider
    // already told us a terminal refund-bearing status).
    if (
      completedRuns >= (order.drip_runs || 0) &&
      !['partial', 'cancelled', 'failed'].includes(newStatus)
    ) {
      newStatus = 'completed'
    }

    console.log(
      `Drip order ${order.id}: ${completedRuns}/${order.drip_runs} runs, delivered: ${deliveredQty}`,
    )
  } else {
    if (providerData.start_count !== undefined) {
      updateData.start_count = providerData.start_count
    }
    if (providerData.remains !== undefined) {
      updateData.remains = providerData.remains
    }
  }

  // ---- Refunds for terminal/partial provider outcomes ----
  const price = Number(order.price) || 0
  const alreadyRefunded = Number(order.refunded_amount) || 0
  let refunded = 0

  let refundRequest: { amount: number; reference: string; reason: string } | null = null
  if (newStatus === 'partial') {
    refundRequest = {
      amount: partialRefundAmount(price, order.quantity, effectiveRemains ?? 0, alreadyRefunded),
      reference: `phase3a:provider-partial:${order.id}`,
      reason: 'Provider reported partial delivery; refunding undelivered remainder',
    }
  } else if (newStatus === 'cancelled') {
    // Canceled / Cancelled / Refunded at the provider. remains falls
    // back to the full quantity when the provider does not report it.
    refundRequest = {
      amount: partialRefundAmount(
        price,
        order.quantity,
        effectiveRemains ?? order.quantity,
        alreadyRefunded,
      ),
      reference: `phase3a:provider-cancelled:${order.id}`,
      reason: 'Provider cancelled/refunded the order; refunding undelivered remainder',
    }
  } else if (newStatus === 'failed') {
    refundRequest = {
      // Full remaining charge (price minus anything already refunded).
      amount: roundMoney(Math.max(0, price - alreadyRefunded)),
      reference: `phase3a:provider-failed:${order.id}`,
      reason: 'Provider reported the order as failed; refunding remaining charge',
    }
  }

  if (refundRequest && refundRequest.amount > 0) {
    // Refund FIRST: the RPC atomically credits the wallet, ledgers the
    // transaction, bumps refunded_amount and sets the new status. If
    // it fails we leave the local status alone so the next sync
    // retries instead of stranding the refund.
    const { data: refundData, error: refundError } = await supabase.rpc(
      'refund_order_atomic',
      {
        p_order_id: order.id,
        p_amount: refundRequest.amount,
        p_reason: refundRequest.reason,
        p_reference: refundRequest.reference,
        p_new_status: newStatus,
      },
    )

    if (refundError || !refundData?.ok) {
      const message = refundError?.message || refundData?.error || 'Refund failed'
      console.error(`Refund failed for order ${order.id}:`, message)
      return { order_id: order.id, error: `Refund failed: ${message}` }
    }

    refunded = Number(refundData.refunded) || 0
    if (refundData.already_refunded) {
      console.log(`Order ${order.id} refund already applied (${refundRequest.reference})`)
    } else if (refunded > 0) {
      console.log(`Order ${order.id} refunded ${refunded} (${refundRequest.reference})`)
    }
  }

  updateData.status = newStatus

  const { error: updateError } = await supabase
    .from('orders')
    .update(updateData)
    .eq('id', order.id)

  if (updateError) {
    console.error(`Error updating order ${order.id}:`, updateError)
    return { order_id: order.id, error: 'Failed to update order', refunded }
  }

  return {
    order_id: order.id,
    status: newStatus,
    start_count: providerData.start_count,
    remains: providerData.remains,
    refunded,
  }
}

/** Column set syncOrderStatus needs; shared by both callers' queries. */
export const ORDER_WITH_PROVIDER_SELECT = `
  *,
  services (
    provider_id,
    providers (
      api_url,
      api_key,
      is_active
    )
  )
`
