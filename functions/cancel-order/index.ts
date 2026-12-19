// deno-lint-ignore-file no-explicit-any
// Cancel an order (owner JWT, or service-role on behalf of the owner
// via public-api). Phase 3a: refunds go through the atomic,
// idempotent refund_order_atomic RPC (reference
// phase3a:user-cancel:<order_id>) instead of wallet read-modify-write.
import { createAdminClient, getCaller } from '../_shared/auth.ts'
import { partialRefundAmount, roundMoney } from '../_shared/money.ts'
import { safeProviderFetch } from '../_shared/ssrf.ts'

const corsHeaders = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type, x-supabase-client-platform, x-supabase-client-platform-version, x-supabase-client-runtime, x-supabase-client-runtime-version',
}

// Helper to return business/provider errors as 200 OK with { success: false, error }
// This prevents the frontend from crashing on non-2xx responses
const okError = (error: string) =>
  new Response(
    JSON.stringify({ success: false, error }),
    { status: 200, headers: { ...corsHeaders, 'Content-Type': 'application/json' } }
  )

interface ProviderResponse {
  cancel?: boolean;
  error?: string;
}

Deno.serve(async (req) => {
  // Handle CORS preflight requests
  if (req.method === 'OPTIONS') {
    return new Response('ok', { headers: corsHeaders })
  }

  try {
    const body = await req.json().catch(() => ({}))
    const { order_id, user_id } = body ?? {}

    if (!order_id) {
      return okError('order_id is required')
    }

    const supabaseAdmin = createAdminClient()

    // Two authorized caller shapes:
    //  - owner JWT (frontend): owner is the token's user; any user_id
    //    in the body is ignored.
    //  - service-role (public-api invoke): body MUST carry user_id
    //    and the order must belong to that user.
    const caller = await getCaller(req, supabaseAdmin)
    let ownerId: string | null = null
    if (caller.kind === 'user' && caller.userId) {
      ownerId = caller.userId
    } else if (caller.kind === 'service') {
      if (!user_id || typeof user_id !== 'string') {
        return okError('user_id is required for service calls')
      }
      ownerId = user_id
    } else {
      return new Response(
        JSON.stringify({ error: 'Authorization required' }),
        { status: 401, headers: { ...corsHeaders, 'Content-Type': 'application/json' } }
      )
    }

    // Fetch order with service and provider details
    const { data: order, error: orderError } = await supabaseAdmin
      .from('orders')
      .select(`
        *,
        services (
          name,
          provider_id,
          provider_service_id,
          providers (
            id,
            api_url,
            api_key,
            is_active
          )
        )
      `)
      .eq('id', order_id)
      .eq('user_id', ownerId) // Ensure the order belongs to the authorized owner
      .maybeSingle()

    if (orderError) {
      console.error('Error fetching order:', orderError)
      return okError('Failed to fetch order')
    }

    if (!order) {
      return okError('Order not found or you do not have permission to cancel it')
    }

    // Check if order is eligible for cancellation
    if (!['pending', 'processing'].includes(order.status)) {
      return okError(`Cannot cancel order with status: ${order.status}. Only pending or processing orders can be cancelled.`)
    }

    // Atomic refund helper: credits wallet + ledgers + sets status in
    // one RPC, idempotent on the reference and capped at
    // price - refunded_amount. Returns the amount actually refunded,
    // or null when the RPC failed (caller decides how to surface it).
    const refundViaRpc = async (amount: number, reason: string): Promise<number | null> => {
      if (amount <= 0) {
        await supabaseAdmin
          .from('orders')
          .update({ status: 'cancelled', error_message: reason })
          .eq('id', order_id)
        return 0
      }
      const { data: refundData, error: refundError } = await supabaseAdmin.rpc(
        'refund_order_atomic',
        {
          p_order_id: order_id,
          p_amount: amount,
          p_reason: reason,
          p_reference: `phase3a:user-cancel:${order_id}`,
          p_new_status: 'cancelled',
        },
      )
      if (refundError || !refundData?.ok) {
        console.error(
          `Cancel refund failed for order ${order_id}:`,
          refundError?.message || refundData?.error,
        )
        return null
      }
      await supabaseAdmin
        .from('orders')
        .update({ error_message: reason })
        .eq('id', order_id)
      return Number(refundData.refunded) || 0
    }

    // If dispatch is claimed and in flight (no provider id yet), a
    // local cancel+refund could race the provider call and refund an
    // order that is about to deliver. Ask the caller to retry once
    // dispatch settles; a claim older than 15 minutes is stale and
    // reclaimable, so it no longer blocks cancellation.
    if (!order.provider_order_id && order.dispatch_claimed_at) {
      const claimAgeMs = Date.now() - new Date(order.dispatch_claimed_at).getTime()
      if (claimAgeMs >= 0 && claimAgeMs < 15 * 60 * 1000) {
        return okError('Order is being sent to the provider right now. Please try cancelling again in a few minutes.')
      }
    }

    // If order hasn't been sent to provider yet, cancel locally with
    // a full refund of the remaining charge.
    if (!order.provider_order_id) {
      const refundAmount = roundMoney(
        Math.max(0, Number(order.price) - (Number(order.refunded_amount) || 0)),
      )
      const refunded = await refundViaRpc(
        refundAmount,
        'Cancelled by user before processing',
      )
      if (refunded === null) {
        return okError('Cancellation refund failed. Please try again or contact support.')
      }

      console.log(`Order ${order_id} cancelled locally (not yet sent to provider). Refunded: ${refunded}`)

      return new Response(
        JSON.stringify({
          success: true,
          message: 'Order cancelled and fully refunded',
          refunded,
        }),
        { status: 200, headers: { ...corsHeaders, 'Content-Type': 'application/json' } }
      )
    }

    const provider = order.services?.providers
    if (!provider || !provider.is_active) {
      return okError('No active provider configured for this service')
    }

    console.log(`Requesting cancellation for order ${order_id} (provider order: ${order.provider_order_id}) with provider ${provider.id}`)

    // Call provider API for cancellation
    const providerPayload = new URLSearchParams({
      key: provider.api_key,
      action: 'cancel',
      order: order.provider_order_id,
    })

    let providerData: ProviderResponse
    try {
      const providerResponse = await safeProviderFetch(provider.api_url, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
        },
        body: providerPayload.toString(),
      })

      providerData = await providerResponse.json()
      console.log('Provider cancel response:', providerData)
    } catch (fetchError) {
      console.error('Provider API call failed:', fetchError)
      return okError('Failed to contact provider. Please try again later.')
    }

    if (providerData.error) {
      // Provider returned an error - show it to user gracefully
      // Common errors: "Cancel unavailable", "Order is already completed", etc.
      return okError(`Provider: ${providerData.error}`)
    }

    if (providerData.cancel) {
      // Proportional refund for the undelivered remainder. remains
      // falls back to the full quantity when not reported yet.
      const remains = order.remains ?? order.quantity
      const refundAmount = partialRefundAmount(
        Number(order.price),
        order.quantity,
        remains,
        Number(order.refunded_amount) || 0,
      )

      const refunded = await refundViaRpc(refundAmount, 'Cancelled by user')
      if (refunded === null) {
        // Provider already cancelled; leave local status untouched so
        // status sync sees the provider cancellation and refunds via
        // phase3a:provider-cancelled:<order_id> instead of stranding
        // a cancelled-but-unrefunded order.
        return okError('Provider cancelled the order but the refund failed. It will be retried automatically; contact support if it does not appear.')
      }

      const remainsRatio = order.quantity > 0 ? remains / order.quantity : 0
      console.log(`Order ${order_id} cancelled successfully. Refunded: ${refunded} (${Math.round(remainsRatio * 100)}% remaining)`)

      return new Response(
        JSON.stringify({
          success: true,
          message: refunded > 0
            ? `Order cancelled! ${refunded.toFixed(2)} refunded to wallet.`
            : 'Order cancelled successfully (no refund - order was fully delivered)',
          refunded,
        }),
        { status: 200, headers: { ...corsHeaders, 'Content-Type': 'application/json' } }
      )
    }

    return okError('Provider did not confirm cancellation. Please try again or contact support.')

  } catch (error) {
    const errorMessage = error instanceof Error ? error.message : 'Unknown error'
    console.error('Error cancelling order:', error)
    return okError(errorMessage)
  }
})
