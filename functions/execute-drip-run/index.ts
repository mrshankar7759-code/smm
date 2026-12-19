// Service/admin only (cron via sync-order-status, or an admin).
// Phase 3a: previously any logged-in user could trigger drip
// execution; runs are now also claimed atomically before the
// provider call so overlapping invocations cannot double-send a run.
import { authorizeAdminAccess, createAdminClient } from '../_shared/auth.ts'
import { safeProviderFetch } from '../_shared/ssrf.ts'

const corsHeaders = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers':
    'authorization, x-client-info, apikey, content-type, x-supabase-client-platform, x-supabase-client-platform-version, x-supabase-client-runtime, x-supabase-client-runtime-version',
}

interface ProviderResponse {
  order?: string | number;
  error?: string;
  status?: string;
  message?: string;
}

/**
 * Execute a single drip run for a drip-feed order.
 * This function is called by a cron job or scheduler to process pending drip runs.
 */
Deno.serve(async (req) => {
  if (req.method === 'OPTIONS') {
    return new Response('ok', { headers: corsHeaders })
  }

  try {
    const supabase = createAdminClient()

    const { allowed, caller } = await authorizeAdminAccess(req, supabase)
    if (!allowed) {
      return new Response(
        JSON.stringify({ error: caller.kind === 'anon' ? 'Authorization required' : 'Admin access required' }),
        { status: caller.kind === 'anon' ? 401 : 403, headers: { ...corsHeaders, 'Content-Type': 'application/json' } }
      )
    }

    // Find pending drip runs that are due
    // We look for runs where:
    // 1. status is 'pending'
    // 2. The scheduled time has passed (based on order creation + interval * run_number)
    // NOTE: We intentionally fetch runs first, then fetch the related order/provider per run.
    // PostgREST join filters can return rows with null embedded objects, which previously caused
    // "No order found" / queue starvation issues.
    const { data: pendingRuns, error: fetchError } = await supabase
      .from('drip_run_logs')
      .select('*')
      .eq('status', 'pending')
      .order('created_at', { ascending: true })
      .limit(50)

    if (fetchError) {
      console.error('Error fetching pending drip runs:', fetchError)
      return new Response(
        JSON.stringify({ error: 'Failed to fetch pending drip runs' }),
        { status: 500, headers: { ...corsHeaders, 'Content-Type': 'application/json' } }
      )
    }

    if (!pendingRuns || pendingRuns.length === 0) {
      console.log('No pending drip runs found')
      return new Response(
        JSON.stringify({ success: true, message: 'No pending drip runs', processed: 0 }),
        { status: 200, headers: { ...corsHeaders, 'Content-Type': 'application/json' } }
      )
    }

    console.log(`Found ${pendingRuns.length} pending drip runs`)

    let processed = 0
    let errors = 0
    let skipped = 0

    for (const run of pendingRuns) {
      // Fetch latest order + provider details for this run
      const { data: order, error: orderFetchError } = await supabase
        .from('orders')
        .select(`
          id,
          link,
          user_id,
          quantity,
          drip_runs,
          drip_interval,
          drip_interval_unit,
          drip_quantity_per_run,
          status,
          created_at,
          services (
            provider_service_id,
            drip_feed_enabled,
            providers (
              id,
              api_url,
              api_key,
              is_active
            )
          )
        `)
        .eq('id', run.order_id)
        .maybeSingle()

      if (orderFetchError || !order) {
        console.error(`No order found for drip run ${run.id} (order_id=${run.order_id})`, orderFetchError)
        await supabase
          .from('drip_run_logs')
          .update({ status: 'failed', error_message: 'Order not found', completed_at: new Date().toISOString() })
          .eq('id', run.id)
        errors++
        continue
      }

      // Skip if order is not processing anymore
      if (order.status !== 'processing') {
        console.log(`Order ${order.id} is not processing (status: ${order.status}), skipping run`)
        await supabase
          .from('drip_run_logs')
          .update({ status: 'skipped', completed_at: new Date().toISOString() })
          .eq('id', run.id)
        continue
      }

      // PostgREST can return nested relations as objects or arrays depending on relationship shape.
      // Normalize to a single service/provider for safe access.
      const serviceRaw: any = (order as any).services
      const service = Array.isArray(serviceRaw) ? serviceRaw[0] : serviceRaw

      const providerRaw: any = service?.providers
      const provider = Array.isArray(providerRaw) ? providerRaw[0] : providerRaw

      if (!provider || !provider.is_active) {
        console.error(`No active provider for order ${order.id}`)
        await supabase
          .from('drip_run_logs')
          .update({ 
            status: 'failed', 
            error_message: 'No active provider',
            completed_at: new Date().toISOString()
          })
          .eq('id', run.id)
        errors++
        continue
      }

      // Calculate if this run is due based on timing
      const orderCreatedAt = new Date(order.created_at)
      const intervalMinutes = convertIntervalToMinutes(order.drip_interval, order.drip_interval_unit)
      const scheduledTime = new Date(orderCreatedAt.getTime() + (run.run_number - 1) * intervalMinutes * 60000)
      const now = new Date()

      if (now < scheduledTime) {
        console.log(`Run ${run.run_number} for order ${order.id} not yet due (scheduled: ${scheduledTime.toISOString()})`)
        continue
      }

      // Execute the run
      console.log(`Executing run ${run.run_number} for order ${order.id}`)

      const quantityPerRun = run.quantity_sent || order.drip_quantity_per_run || Math.floor(order.quantity / order.drip_runs)

      console.log(`Drip run ${run.run_number}: Using provider ${provider.id} (${provider.api_url})`)

      // Atomic claim: only the invocation that flips this run from
      // 'pending' to 'started' may send it to the provider. If no
      // row comes back, another worker already claimed/finished it.
      const { data: claimedRun, error: claimError } = await supabase
        .from('drip_run_logs')
        .update({ status: 'started', started_at: new Date().toISOString() })
        .eq('id', run.id)
        .eq('status', 'pending')
        .select('id')
        .maybeSingle()

      if (claimError || !claimedRun) {
        console.log(`Drip run ${run.id} already claimed by another worker, skipping`)
        skipped++
        continue
      }

      // Build provider API payload - send as individual order (no runs/interval params)
      const providerPayload = new URLSearchParams({
        key: provider.api_key,
        action: 'add',
        service: service?.provider_service_id,
        link: order.link,
        quantity: quantityPerRun.toString(),
      })

      console.log(`Calling provider API for drip run ${run.run_number}: quantity=${quantityPerRun}`)

      try {
        const providerResponse = await safeProviderFetch(provider.api_url, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/x-www-form-urlencoded',
          },
          body: providerPayload.toString(),
        })

        const providerData: ProviderResponse = await providerResponse.json()
        console.log(`Provider response for run ${run.run_number}:`, providerData)

        const errorMessage = providerData.error || 
          (providerData.status === 'fail' ? providerData.message : null)

        if (errorMessage) {
          await supabase
            .from('drip_run_logs')
            .update({ 
              status: 'failed', 
              error_message: errorMessage,
              provider_response: providerData,
              completed_at: new Date().toISOString()
            })
            .eq('id', run.id)
          errors++
        } else if (providerData.order) {
          await supabase
            .from('drip_run_logs')
            .update({ 
              status: 'completed',
              provider_response: providerData,
              completed_at: new Date().toISOString()
            })
            .eq('id', run.id)
          processed++

          // Check if all runs are completed
          const { data: remainingRuns } = await supabase
            .from('drip_run_logs')
            .select('id')
            .eq('order_id', order.id)
            .in('status', ['pending', 'started'])

          if (!remainingRuns || remainingRuns.length === 0) {
            console.log(`All drip runs completed for order ${order.id}`)
            await supabase
              .from('orders')
              .update({ status: 'completed' })
              .eq('id', order.id)
          }
        } else {
          await supabase
            .from('drip_run_logs')
            .update({
              status: 'failed',
              error_message: 'Unexpected provider response - no order ID returned',
              provider_response: providerData,
              completed_at: new Date().toISOString()
            })
            .eq('id', run.id)
          errors++
        }
      } catch (apiError) {
        const errMsg = apiError instanceof Error ? apiError.message : 'API call failed'
        await supabase
          .from('drip_run_logs')
          .update({ 
            status: 'failed', 
            error_message: errMsg,
            completed_at: new Date().toISOString()
          })
          .eq('id', run.id)
        errors++
      }
    }

    console.log(`Drip run execution complete. Processed: ${processed}, Errors: ${errors}`)

    return new Response(
      JSON.stringify({ success: true, processed, errors, skipped }),
      { status: 200, headers: { ...corsHeaders, 'Content-Type': 'application/json' } }
    )

  } catch (error) {
    const errorMessage = error instanceof Error ? error.message : 'Unknown error'
    console.error('Error in execute-drip-run:', error)
    return new Response(
      JSON.stringify({ error: errorMessage }),
      { status: 500, headers: { ...corsHeaders, 'Content-Type': 'application/json' } }
    )
  }
})

function convertIntervalToMinutes(interval: number, unit: string | null): number {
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
