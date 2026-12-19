// deno-lint-ignore-file no-explicit-any
// Edit a drip-feed order: cancel at provider + resubmit with new
// runs/interval/quantity-per-run. Phase 3a money rules:
//  - The wallet charge is adjusted FIRST via
//    adjust_order_charge_atomic (server-priced on the new total
//    quantity). Insufficient balance errors out BEFORE the old
//    provider order is cancelled, so the customer never loses a
//    running order they cannot afford to replace. Previously the
//    quantity changed with no wallet adjustment at all.
//  - If cancelling the old provider order then fails, the charge
//    adjustment is rolled back (adjust back to the old quantity).
//  - If the provider resubmit ultimately fails, the remaining charge
//    is refunded via refund_order_atomic and the order marked
//    failed, instead of leaving a paid order with no provider order.
import { createAdminClient, getCaller } from '../_shared/auth.ts'
import { roundMoney } from '../_shared/money.ts'
import { safeProviderFetch } from '../_shared/ssrf.ts'

const corsHeaders = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers':
    'authorization, x-client-info, apikey, content-type, x-supabase-client-platform, x-supabase-client-platform-version, x-supabase-client-runtime, x-supabase-client-runtime-version',
}

const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms))

const isActiveLinkError = (msg?: string) => {
  if (!msg) return false
  const m = msg.toLowerCase()
  return (
    m.includes('active order with this link') ||
    m.includes('active order') && m.includes('this link')
  )
}

interface ProviderResponse {
  order?: string | number;
  cancel?: boolean;
  error?: string;
}

Deno.serve(async (req) => {
  if (req.method === 'OPTIONS') {
    return new Response('ok', { headers: corsHeaders })
  }

  const okError = (error: string) =>
    new Response(
      JSON.stringify({ success: false, error }),
      { status: 200, headers: { ...corsHeaders, 'Content-Type': 'application/json' } }
    )

  try {
    const { 
      order_id, 
      drip_runs, 
      drip_interval, 
      drip_interval_unit,
      drip_quantity_per_run 
    } = await req.json()

    if (!order_id) {
      return okError('order_id is required')
    }

    const supabaseAdmin = createAdminClient()

    // Owner JWT only (no service path for drip edits).
    const caller = await getCaller(req, supabaseAdmin)
    if (caller.kind !== 'user' || !caller.userId) {
      return new Response(
        JSON.stringify({ error: 'Authorization required' }),
        { status: 401, headers: { ...corsHeaders, 'Content-Type': 'application/json' } }
      )
    }
    const ownerId = caller.userId

    // Fetch order with service and provider details
    const { data: order, error: orderError } = await supabaseAdmin
      .from('orders')
      .select(`
        *,
        services (
          name,
          price,
          provider_id,
          provider_service_id,
          min_quantity,
          max_quantity,
          providers (
            id,
            api_url,
            api_key,
            is_active
          )
        )
      `)
      .eq('id', order_id)
      .eq('user_id', ownerId)
      .maybeSingle()

    if (orderError) {
      console.error('Error fetching order:', orderError)
      return okError('Failed to fetch order')
    }

    if (!order) {
      return okError('Order not found')
    }

    // Check if order can be edited
    const canEdit = order.status === 'pending' || 
      (order.status === 'processing' && (order.start_count === 0 || order.start_count === null))

    if (!canEdit) {
      return okError('Order has already started and cannot be edited')
    }

    const provider = order.services?.providers
    if (!provider || !provider.is_active) {
      return okError('No active provider configured')
    }

    const service = order.services
    if (!service?.provider_service_id) {
      return okError('Service not properly configured')
    }

    console.log(`[update-drip-order] Processing update for order ${order_id}`)
    console.log(`[update-drip-order] Old provider_order_id: ${order.provider_order_id}`)
    console.log(`[update-drip-order] New settings: runs=${drip_runs}, interval=${drip_interval} ${drip_interval_unit}, qty_per_run=${drip_quantity_per_run}`)

    // Step 1: Calculate + validate the new settings, then adjust the
    // wallet charge BEFORE touching the provider order.
    const newRuns = Number(drip_runs || order.drip_runs || 1)
    const newInterval = Number(drip_interval || order.drip_interval || 30)
    const newIntervalUnit = drip_interval_unit || order.drip_interval_unit || 'minutes'
    const newQtyPerRun = Number(
      drip_quantity_per_run || order.drip_quantity_per_run || Math.floor(order.quantity / newRuns)
    )

    if (
      !Number.isInteger(newRuns) || newRuns < 1 ||
      !Number.isInteger(newQtyPerRun) || newQtyPerRun < 1 ||
      !Number.isFinite(newInterval) || newInterval < 1
    ) {
      return okError('Invalid drip-feed settings: runs, quantity per run and interval must be positive')
    }
    if (service.min_quantity && newQtyPerRun < service.min_quantity) {
      return okError(`Quantity per run (${newQtyPerRun}) is less than service minimum (${service.min_quantity})`)
    }
    if (service.max_quantity && newQtyPerRun > service.max_quantity) {
      return okError(`Quantity per run (${newQtyPerRun}) exceeds service maximum (${service.max_quantity})`)
    }

    // Dispatch in flight (claimed, no provider id yet): editing now
    // could double-dispatch. Retry once dispatch settles; claims
    // older than 15 minutes are stale/reclaimable.
    if (!order.provider_order_id && order.dispatch_claimed_at) {
      const claimAgeMs = Date.now() - new Date(order.dispatch_claimed_at).getTime()
      if (claimAgeMs >= 0 && claimAgeMs < 15 * 60 * 1000) {
        return okError('Order is being sent to the provider right now. Please try editing again in a few minutes.')
      }
    }

    const newTotalQuantity = newQtyPerRun * newRuns

    // Server-priced quantity change with wallet delta. A fresh
    // reference per attempt: repeat edits are distinct adjustments,
    // while the RPC stays idempotent if this exact call is retried
    // with the same reference.
    const { data: adjustData, error: adjustError } = await supabaseAdmin.rpc(
      'adjust_order_charge_atomic',
      {
        p_order_id: order_id,
        p_new_quantity: newTotalQuantity,
        p_reason: `Drip-feed edit: ${order.quantity} -> ${newTotalQuantity} total quantity`,
        p_reference: `phase3a:drip-adjust:${order_id}:${crypto.randomUUID()}`,
      },
    )

    if (adjustError || !adjustData?.ok) {
      const message = adjustError?.message || adjustData?.error || 'Failed to adjust order charge'
      // Nothing at the provider has been touched yet: the old order
      // keeps running exactly as before.
      return okError(/insufficient/i.test(message) ? 'Insufficient balance for the updated quantity' : message)
    }

    const newPrice = Number(adjustData.new_price ?? order.price)
    console.log(
      `[update-drip-order] Charge adjusted: old_price=${adjustData.old_price}, new_price=${adjustData.new_price}, delta=${adjustData.delta}`
    )

    // Roll the charge back to the original quantity (used when the
    // old provider order cannot be cancelled, so the edit aborts
    // with the original order still running).
    const rollbackAdjust = async () => {
      if (!Number(adjustData.delta)) return
      const { data: rollbackData, error: rollbackError } = await supabaseAdmin.rpc(
        'adjust_order_charge_atomic',
        {
          p_order_id: order_id,
          p_new_quantity: order.quantity,
          p_reason: 'Drip-feed edit aborted; rolling charge back to original quantity',
          p_reference: `phase3a:drip-adjust:${order_id}:${crypto.randomUUID()}`,
        },
      )
      if (rollbackError || !rollbackData?.ok) {
        console.error(
          `[update-drip-order] Charge rollback failed for order ${order_id}:`,
          rollbackError?.message || rollbackData?.error,
        )
      }
    }

    // Resubmit ultimately failed after the old order was cancelled:
    // refund the remaining (adjusted) charge and mark failed rather
    // than leaving a paid order with nothing delivering.
    const failWithRefund = async (message: string): Promise<Response> => {
      // Net paid after the adjustment equals newPrice (the RPC
      // prices the delta off price - refunded_amount and resets
      // refunded_amount), so refund the full adjusted price; the
      // RPC caps it at price - refunded_amount regardless.
      const amount = roundMoney(Math.max(0, newPrice))
      if (amount <= 0) {
        await supabaseAdmin
          .from('orders')
          .update({ status: 'failed', error_message: message })
          .eq('id', order_id)
        return okError(message)
      }
      const { data: refundData, error: refundError } = await supabaseAdmin.rpc(
        'refund_order_atomic',
        {
          p_order_id: order_id,
          p_amount: amount,
          p_reason: `Drip-feed update failed: ${message}`,
          p_reference: `phase3a:drip-update-fail:${order_id}:${crypto.randomUUID()}`,
          p_new_status: 'failed',
        },
      )
      if (refundError || !refundData?.ok) {
        console.error(
          `[update-drip-order] Refund failed for order ${order_id}:`,
          refundError?.message || refundData?.error,
        )
        await supabaseAdmin
          .from('orders')
          .update({ error_message: message })
          .eq('id', order_id)
        return okError(`${message}. Refund could not be applied automatically; please contact support.`)
      }
      await supabaseAdmin
        .from('orders')
        .update({ error_message: message })
        .eq('id', order_id)
      return okError(message)
    }

    // Convert interval to minutes for provider
    let intervalInMinutes = newInterval
    if (newIntervalUnit === 'hours') {
      intervalInMinutes = newInterval * 60
    } else if (newIntervalUnit === 'days') {
      intervalInMinutes = newInterval * 1440
    }

    console.log(`[update-drip-order] New order: qty_per_run=${newQtyPerRun}, runs=${newRuns}, interval=${intervalInMinutes}min, total=${newTotalQuantity}`)

    // Step 2: Cancel old order at provider (if it exists)
    if (order.provider_order_id) {
      console.log(`[update-drip-order] Cancelling old order at provider...`)
      
      const cancelPayload = new URLSearchParams({
        key: provider.api_key,
        action: 'cancel',
        order: order.provider_order_id,
      })

      try {
        const cancelResponse = await safeProviderFetch(provider.api_url, {
          method: 'POST',
          headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
          body: cancelPayload.toString(),
        })

        const cancelData: ProviderResponse = await cancelResponse.json()
        console.log(`[update-drip-order] Cancel response:`, cancelData)
        
        // Check if cancel was successful
        const cancelSuccess = cancelData.cancel === true || 
          cancelData.error?.toLowerCase().includes('already cancelled') ||
          cancelData.error?.toLowerCase().includes('already completed')
        
        if (!cancelSuccess && cancelData.error) {
          // Provider did NOT allow cancellation - cannot proceed
          console.error(`[update-drip-order] Cancel failed: ${cancelData.error}`)
          await rollbackAdjust()
          return okError(
            `Cannot edit order: Provider says "${cancelData.error}". Please wait for the current order to complete or try again later.`
          )
        }
        
        console.log(`[update-drip-order] Old order cancelled or already finished`)
      } catch (cancelError) {
        console.error(`[update-drip-order] Cancel network error:`, cancelError)
        await rollbackAdjust()
        return okError('Failed to contact provider for cancellation. Please try again.')
      }
    }

    // Step 3: Submit new order to provider
    const providerPayload = new URLSearchParams({
      key: provider.api_key,
      action: 'add',
      service: service.provider_service_id,
      link: order.link,
      quantity: newQtyPerRun.toString(),
      runs: newRuns.toString(),
      interval: intervalInMinutes.toString(),
    })

    console.log(`[update-drip-order] Submitting new order to provider...`)
    console.log(`[update-drip-order] Payload: quantity=${newQtyPerRun}, runs=${newRuns}, interval=${intervalInMinutes}`)

    // Some providers keep the order "active" for a short time even after a successful cancel.
    // Retry a couple times to avoid a hard failure on immediate replacement.
    let providerData: ProviderResponse | null = null
    let lastProviderText = ''
    for (let attempt = 0; attempt < 3; attempt++) {
      let providerResponse: Response
      try {
        providerResponse = await safeProviderFetch(provider.api_url, {
          method: 'POST',
          headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
          body: providerPayload.toString(),
        })
        lastProviderText = await providerResponse.text()
      } catch (submitError) {
        // Old order is already cancelled and the charge adjusted:
        // refund the remaining charge and mark failed (see header).
        console.error(`[update-drip-order] Resubmit network error:`, submitError)
        return await failWithRefund('Failed to contact provider for the updated order. The remaining charge has been refunded.')
      }
      console.log(`[update-drip-order] Provider response: ${lastProviderText}`)

      try {
        providerData = JSON.parse(lastProviderText)
      } catch {
        console.error(`[update-drip-order] Failed to parse provider response`)
        return await failWithRefund('Invalid provider response. The remaining charge has been refunded.')
      }

      if (!providerData?.error) break

      // If the provider still sees the link as active, wait a bit and retry.
      if (isActiveLinkError(providerData.error) && attempt < 2) {
        const waitMs = attempt === 0 ? 1500 : 3500
        console.log(
          `[update-drip-order] Provider still reports active-link; retrying in ${waitMs}ms (attempt ${attempt + 2}/3)`
        )
        await sleep(waitMs)
        continue
      }

      console.error(`[update-drip-order] Provider error: ${providerData.error}`)
      return await failWithRefund(`Provider error: ${providerData.error}`)
    }

    if (providerData?.error) {
      // Final attempt still failing with active-link (most common cause: provider cancellation is delayed)
      if (isActiveLinkError(providerData.error)) {
        // The old order is cancelled and the replacement cannot be
        // placed: refund + fail so the customer can place a fresh
        // order, instead of holding their money on a dead order.
        return await failWithRefund(
          'Provider still considers this link active right now (even after cancel). The remaining charge has been refunded; please place a new order in a few minutes.'
        )
      }

      console.error(`[update-drip-order] Provider error: ${providerData.error}`)
      return await failWithRefund(`Provider error: ${providerData.error}`)
    }

    const newProviderOrderId = providerData?.order?.toString()
    if (!newProviderOrderId) {
      return await failWithRefund('Provider did not return order ID. The remaining charge has been refunded.')
    }

    console.log(`[update-drip-order] New provider order ID: ${newProviderOrderId}`)

    // Step 4: Update local order record (quantity/price were already
    // set by adjust_order_charge_atomic; this records the provider
    // linkage and drip settings).
    
    const { error: updateError } = await supabaseAdmin
      .from('orders')
      .update({
        provider_order_id: newProviderOrderId,
        is_drip_feed: true,
        drip_runs: newRuns,
        drip_interval: newInterval,
        drip_interval_unit: newIntervalUnit,
        drip_quantity_per_run: newQtyPerRun,
        quantity: newTotalQuantity,
        remains: newTotalQuantity,
        status: 'processing',
        start_count: 0,
        error_message: null,
      })
      .eq('id', order_id)

    if (updateError) {
      console.error(`[update-drip-order] Failed to update order:`, updateError)
      return okError('Failed to update order record')
    }

    // Step 5: Create new drip run log entry
    await supabaseAdmin
      .from('drip_run_logs')
      .insert({
        order_id: order_id,
        run_number: 1,
        quantity_sent: newQtyPerRun,
        status: 'completed',
        started_at: new Date().toISOString(),
        completed_at: new Date().toISOString(),
        provider_response: {
          action: 'add',
          provider_order_id: newProviderOrderId,
          quantity_per_run: newQtyPerRun,
          total_runs: newRuns,
          interval_minutes: intervalInMinutes,
          note: 'Updated drip-feed order - provider handles scheduling'
        }
      })

    console.log(`[update-drip-order] Order ${order_id} updated successfully!`)

    return new Response(
      JSON.stringify({ 
        success: true, 
        message: 'Drip-feed order updated successfully',
        provider_order_id: newProviderOrderId,
        old_cancelled: true,
        old_price: adjustData.old_price,
        new_price: adjustData.new_price,
        charge_delta: adjustData.delta,
        new_balance: adjustData.new_balance,
        new_settings: {
          quantity_per_run: newQtyPerRun,
          runs: newRuns,
          interval: newInterval,
          interval_unit: newIntervalUnit,
          total_quantity: newTotalQuantity
        }
      }),
      { status: 200, headers: { ...corsHeaders, 'Content-Type': 'application/json' } }
    )

  } catch (error) {
    const errorMessage = error instanceof Error ? error.message : 'Unknown error'
    console.error('[update-drip-order] Error:', error)
    return okError(errorMessage)
  }
})
