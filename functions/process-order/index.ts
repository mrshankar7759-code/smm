// deno-lint-ignore-file no-explicit-any
// Dispatch one paid order to its provider. Phase 3a hardening:
//  - Auth: owner / admin / service-role only. The order is fetched
//    first and authorized before anything order-specific (incl. the
//    provider order id) is revealed to the caller.
//  - Atomic dispatch claim (claim_order_dispatch) BEFORE the provider
//    call, so concurrent invocations (frontend + public-api + cron)
//    can never double-dispatch. Losers get success:false
//    already-processing. A stale pending claim is reclaimable after
//    15 minutes (DB-side), which is the retry path for ambiguous
//    outcomes.
//  - Definite failures (no provider, drip unsupported/invalid,
//    missing provider_service_id, provider error response, unexpected
//    response) refund the full price via refund_order_atomic with the
//    idempotent reference phase3a:dispatch-fail:<order_id> and mark
//    the order failed. Previously several of these marked failed
//    WITHOUT refunding, and the one refund that existed was a
//    read-modify-write race.
//  - Ambiguous failure (network/parse exception on the provider call:
//    the provider may or may not have accepted the order) releases
//    the claim via release_order_dispatch (status back to pending,
//    claim timestamp kept) and does NOT refund. Refunding here could
//    pay the customer back for an order that is actually delivering;
//    the stale-claim reclaim + status sync resolve it instead.
//  - No manual transaction insert: place_order_atomic /
//    place_order_for_user already ledger the debit atomically.

import { authorizeOrderAccess, createAdminClient } from '../_shared/auth.ts'
import { isSsrfBlocked, safeProviderFetch } from '../_shared/ssrf.ts'

const corsHeaders = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers':
    'authorization, x-client-info, apikey, content-type, x-supabase-client-platform, x-supabase-client-platform-version, x-supabase-client-runtime, x-supabase-client-runtime-version',
}

// Helper to return business/provider errors as 200 OK with { success: false, error }
// This prevents the frontend from crashing on non-2xx responses
const okError = (error: string, extra: Record<string, unknown> = {}) =>
  new Response(
    JSON.stringify({ success: false, error, ...extra }),
    { status: 200, headers: { ...corsHeaders, 'Content-Type': 'application/json' } },
  )

const uuidRegex =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i

interface ProviderResponse {
  order?: string | number
  error?: string
  status?: string
  message?: string
}

Deno.serve(async (req) => {
  if (req.method === 'OPTIONS') {
    return new Response('ok', { headers: corsHeaders })
  }

  const supabase = createAdminClient()
  let orderId: string | null = null
  let claimed = false
  // settled = dispatch outcome is final (dispatched, refunded-failed,
  // or claim released). If we throw while claimed && !settled, the
  // outer catch releases the claim instead of stranding the order.
  let settled = false

  const releaseClaim = async (error: string) => {
    if (!orderId) return
    const { error: releaseError } = await supabase.rpc('release_order_dispatch', {
      p_order_id: orderId,
      p_error: error,
    })
    if (releaseError) {
      console.error(`Failed to release dispatch claim for order ${orderId}:`, releaseError.message)
    }
    settled = true
  }

  try {
    const body = await req.json().catch(() => ({}))
    const order_id = body?.order_id
    orderId = typeof order_id === 'string' ? order_id : null

    if (!order_id) {
      return okError('order_id is required')
    }

    if (typeof order_id !== 'string' || !uuidRegex.test(order_id)) {
      return okError('order_id must be a valid UUID')
    }

    // Fetch order with service and provider details
    const { data: order, error: orderError } = await supabase
      .from('orders')
      .select(`
        *,
        services (
          name,
          provider_id,
          provider_service_id,
          drip_feed_enabled,
          min_quantity,
          providers (
            id,
            api_url,
            api_key,
            is_active
          )
        )
      `)
      .eq('id', order_id)
      .maybeSingle()

    if (orderError) {
      console.error('Error fetching order:', orderError)
      return okError('Failed to fetch order')
    }

    if (!order) {
      return okError('Order not found')
    }

    // Auth BEFORE revealing anything about the order (provider_order_id
    // included): owner, admin, or service-role (public-api / cron
    // invoke with the service client) only.
    const { allowed } = await authorizeOrderAccess(req, supabase, order)
    if (!allowed) {
      return okError('Order not found or access denied')
    }

    if (order.provider_order_id) {
      return okError('Order already processed', { already_processing: true })
    }

    // Atomic single-dispatch claim. Only one caller wins; everyone
    // else is told it is already processing instead of dispatching a
    // duplicate paid order to the provider.
    const { data: claimData, error: claimError } = await supabase.rpc(
      'claim_order_dispatch',
      { p_order_id: order_id },
    )

    if (claimError) {
      console.error(`Dispatch claim failed for order ${order_id}:`, claimError.message)
      return okError('Failed to claim order for dispatch. Please try again.')
    }

    if (!claimData?.claimed) {
      return okError('Order is already being processed', {
        already_processing: true,
        reason: claimData?.reason ?? null,
      })
    }
    claimed = true

    const service = order.services
    const provider = service?.providers

    // Definite failure: refund the full remaining charge atomically
    // (idempotent on the reference, capped at price - refunded_amount
    // by the RPC) and mark failed. If the refund RPC itself fails,
    // release the claim back to pending so a later retry can resolve
    // it, rather than stranding a failed-but-unrefunded order.
    const failWithRefund = async (message: string): Promise<Response> => {
      if (!(Number(order.price) > 0)) {
        // Nothing was charged (zero-price order): the refund RPC
        // rejects non-positive amounts, so just mark failed.
        settled = true
        await supabase
          .from('orders')
          .update({ status: 'failed', error_message: message })
          .eq('id', order_id)
        return okError(message)
      }
      const { data: refundData, error: refundError } = await supabase.rpc(
        'refund_order_atomic',
        {
          p_order_id: order_id,
          p_amount: Number(order.price) || 0,
          p_reason: `Dispatch failed: ${message}`,
          p_reference: `phase3a:dispatch-fail:${order_id}`,
          p_new_status: 'failed',
        },
      )

      if (refundError || !refundData?.ok) {
        const refundMessage = refundError?.message || refundData?.error || 'unknown error'
        console.error(`Dispatch-fail refund failed for order ${order_id}:`, refundMessage)
        await supabase
          .from('orders')
          .update({ error_message: message })
          .eq('id', order_id)
        await releaseClaim(`Dispatch failed (${message}); refund failed: ${refundMessage}`)
        return okError(`${message}. Refund could not be applied yet and will be retried.`)
      }

      settled = true
      await supabase
        .from('orders')
        .update({ error_message: message })
        .eq('id', order_id)

      console.log(
        `Order ${order_id} dispatch failed (${message}); refunded ${refundData.refunded ?? 0}`,
      )
      return okError(message)
    }

    if (!provider || !provider.is_active) {
      return await failWithRefund('No active provider configured')
    }

    console.log(`Processing order ${order_id} with provider ${provider.id}`)
    console.log(
      `Order details: quantity=${order.quantity}, is_drip_feed=${order.is_drip_feed}, drip_runs=${order.drip_runs}, drip_interval=${order.drip_interval}, drip_interval_unit=${order.drip_interval_unit}`,
    )

    // Validate drip-feed order against service capability.
    // Only validate if order is actually drip-feed AND has multiple runs.
    const isActualDripFeed = order.is_drip_feed && order.drip_runs && order.drip_runs > 1

    if (isActualDripFeed && !service.drip_feed_enabled) {
      // Check if we can convert to direct order
      console.log(
        `Service ${service.provider_service_id} does not support drip-feed, checking if can convert to direct order...`,
      )

      const canConvertToDirect = order.quantity >= (service.min_quantity || 100)

      if (canConvertToDirect) {
        console.log(`Converting drip-feed order to direct order: quantity=${order.quantity}`)
        await supabase
          .from('orders')
          .update({
            is_drip_feed: false,
            drip_runs: 1,
            drip_interval: null,
            drip_interval_unit: null,
          })
          .eq('id', order_id)

        order.is_drip_feed = false
        order.drip_runs = 1
      } else {
        return await failWithRefund('This service does not support drip-feed delivery')
      }
    }

    // Provider APIs expect the drip interval in minutes.
    const convertIntervalToMinutes = (interval: number, unit: string | null): number => {
      switch (unit) {
        case 'hours':
          return interval * 60
        case 'days':
          return interval * 1440
        case 'minutes':
        default:
          return interval
      }
    }

    // Only use drip-feed if is_drip_feed=true AND runs > 1 AND a
    // usable interval is set.
    const isDripFeed =
      order.is_drip_feed === true &&
      order.drip_runs &&
      order.drip_runs > 1 &&
      order.drip_interval &&
      order.drip_interval >= 1

    let quantityToSend = order.quantity
    let quantityPerRun = 0

    if (isDripFeed) {
      quantityPerRun =
        typeof order.drip_quantity_per_run === 'number' && order.drip_quantity_per_run > 0
          ? order.drip_quantity_per_run
          : Math.floor(order.quantity / order.drip_runs)

      if (quantityPerRun < 1) {
        return await failWithRefund('Invalid drip-feed: quantity per run must be at least 1')
      }

      // Quantity per run must meet the service minimum; providers
      // reject runs below it.
      const serviceMinQuantity = service.min_quantity || 100
      if (quantityPerRun < serviceMinQuantity) {
        return await failWithRefund(
          `Drip-feed quantity per run (${quantityPerRun}) is less than service minimum (${serviceMinQuantity}). Please increase quantity per run.`,
        )
      }

      // Rounding policy: round down by using only full runs * quantityPerRun
      const effectiveTotal = quantityPerRun * order.drip_runs
      if (effectiveTotal < 1) {
        return await failWithRefund('Invalid drip-feed: effective total quantity must be at least 1')
      }
      quantityToSend = effectiveTotal
    }

    if (!service?.provider_service_id) {
      return await failWithRefund('Provider service mapping is missing for this service')
    }

    // Provider drip-feed mode: quantity = PER RUN quantity, provider
    // multiplies by runs and handles scheduling internally.
    const quantityForProvider = isDripFeed ? quantityPerRun : quantityToSend

    const providerPayload = new URLSearchParams({
      key: provider.api_key,
      action: 'add',
      service: service.provider_service_id,
      link: order.link,
      quantity: quantityForProvider.toString(),
    })

    let intervalInMinutes = 0

    if (isDripFeed) {
      intervalInMinutes = convertIntervalToMinutes(order.drip_interval!, order.drip_interval_unit)

      if (order.drip_runs! < 1) {
        return await failWithRefund('Invalid drip-feed: runs must be at least 1')
      }

      if (intervalInMinutes < 1) {
        return await failWithRefund('Invalid drip-feed: interval must be at least 1 minute')
      }

      providerPayload.append('runs', order.drip_runs!.toString())
      providerPayload.append('interval', intervalInMinutes.toString())

      console.log(
        `Drip-feed order (provider-scheduled): quantity_per_run=${quantityPerRun}, runs=${order.drip_runs}, interval=${intervalInMinutes} minutes, total_will_be=${quantityPerRun * order.drip_runs!}`,
      )
    }

    // Never log the payload itself: it contains the provider api_key.
    console.log(
      `Calling provider API for order ${order_id}: action=add, service=${service.provider_service_id}, quantity=${quantityForProvider}${isDripFeed ? `, runs=${order.drip_runs}, interval=${intervalInMinutes} (per-run mode)` : ''}`,
    )

    let providerData: ProviderResponse
    try {
      const providerResponse = await safeProviderFetch(provider.api_url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: providerPayload.toString(),
      })

      providerData = await providerResponse.json()
      console.log('Provider response:', providerData)
    } catch (fetchError) {
      if (isSsrfBlocked(fetchError)) {
        // SSRF guard: nothing was sent to the provider, definite failure.
        console.error('Provider URL blocked by SSRF guard:', fetchError)
        return await failWithRefund(
          'Provider URL blocked by security check (private/internal or redirecting address)',
        )
      }
      // AMBIGUOUS outcome: network/parse failure means the provider
      // may have accepted the order. Do NOT refund and do NOT mark
      // failed. Release the claim (status back to pending, claim
      // timestamp kept) so the stale-claim reclaim can retry after
      // 15 minutes; see header comment.
      console.error('Provider API call failed (ambiguous outcome):', fetchError)
      const message = 'Failed to contact provider. Please try again.'
      await supabase
        .from('orders')
        .update({ error_message: message })
        .eq('id', order_id)
      await releaseClaim(message)
      return okError(message)
    }

    // Definite provider rejection (providers use different formats).
    const errorMessage =
      providerData.error || (providerData.status === 'fail' ? providerData.message : null)

    if (errorMessage) {
      console.error(`Provider error for order ${order_id}: ${errorMessage}`)

      if (isDripFeed) {
        await supabase.from('drip_run_logs').insert({
          order_id: order_id,
          run_number: 1,
          quantity_sent: 0,
          status: 'failed',
          provider_response: providerData,
          error_message: errorMessage,
          started_at: new Date().toISOString(),
          completed_at: new Date().toISOString(),
        })
      }

      return await failWithRefund(`Provider: ${errorMessage}`)
    }

    if (providerData.order) {
      const { error: updateError } = await supabase
        .from('orders')
        .update({
          status: 'processing',
          provider_order_id: providerData.order.toString(),
          error_message: null,
        })
        .eq('id', order_id)

      settled = true

      if (updateError) {
        // The provider HAS the order but we failed to record its id.
        // Never refund here; surface the provider id (caller is
        // authorized) so it can be reconciled manually.
        console.error(
          `Order ${order_id} dispatched (provider order ${providerData.order}) but local update failed:`,
          updateError.message,
        )
        return new Response(
          JSON.stringify({
            success: true,
            provider_order_id: providerData.order,
            warning: 'Dispatched to provider but local record update failed',
          }),
          { status: 200, headers: { ...corsHeaders, 'Content-Type': 'application/json' } },
        )
      }

      // Log drip run as a single entry (provider handles all runs).
      if (isDripFeed && order.drip_runs) {
        const totalQuantity = quantityPerRun * order.drip_runs
        const { error: logError } = await supabase.from('drip_run_logs').insert({
          order_id: order_id,
          run_number: 1,
          quantity_sent: totalQuantity,
          status: 'completed',
          provider_response: providerData,
          started_at: new Date().toISOString(),
          completed_at: new Date().toISOString(),
        })

        if (logError) {
          console.error('Error inserting drip run log:', logError)
        } else {
          console.log(
            `Drip-feed order ${order_id} sent to provider: quantity_per_run=${quantityPerRun}, runs=${order.drip_runs}, interval=${intervalInMinutes}min. Provider will handle scheduling.`,
          )
        }
      }

      // Create referral earning automatically (10% commission to referrer)
      try {
        const { error: refError } = await supabase.rpc('create_referral_earning', {
          p_order_id: order_id,
          p_user_id: order.user_id,
          p_order_amount: order.price,
        })

        if (refError) {
          console.error('Error creating referral earning:', refError)
        }
      } catch (refErr) {
        console.error('Referral earning creation failed:', refErr)
      }

      console.log(
        `Order ${order_id} successfully sent to provider. Provider order ID: ${providerData.order}`,
      )

      return new Response(
        JSON.stringify({ success: true, provider_order_id: providerData.order }),
        { status: 200, headers: { ...corsHeaders, 'Content-Type': 'application/json' } },
      )
    }

    // Provider answered but with neither an order id nor an error:
    // definite non-acceptance per the api/v2 contract -> refund.
    return await failWithRefund('Unexpected provider response - no order ID returned')
  } catch (error) {
    const errorMessage = error instanceof Error ? error.message : 'Unknown error'
    console.error('Error processing order:', error)
    if (claimed && !settled && orderId) {
      // Unexpected throw after claiming: outcome unknown, release the
      // claim (no refund) so the order can be retried after the
      // stale-claim window instead of being stranded.
      await releaseClaim(errorMessage).catch(() => {})
    }
    return okError(errorMessage)
  }
})
