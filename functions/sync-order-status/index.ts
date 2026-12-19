// deno-lint-ignore-file no-explicit-any
// Cron target that keeps orders moving without a browser tab open.
// Phase 3a code only: actually scheduling it (pg_cron + pg_net with a
// Vault-stored secret, or an external scheduler) is a dashboard /
// deployment step documented elsewhere — nothing here pretends the
// cron is already running.
//
// Auth (verify_jwt=false in config.toml, enforced here): either the
// service-role bearer, or an x-cron-secret header matching the
// CRON_SECRET env secret. If CRON_SECRET is unset, only the
// service-role bearer is accepted. User JWTs (even admin) are not.
//
// Each run does three independent batches; a failure in one does not
// stop the others, and the response summarizes counts:
//   (a) dispatch: pending orders older than 1 minute with no
//       provider_order_id (limit 20) via process-order, invoked with
//       the service-role client. The 1-minute grace lets the normal
//       frontend/public-api dispatch win first; process-order's
//       atomic claim makes overlaps safe either way.
//   (b) status sync: processing/pending orders with a
//       provider_order_id (limit 100) via the shared syncOrderStatus
//       helper, which refunds partial/cancelled/failed remainders
//       through refund_order_atomic.
//   (c) drip runs: invoke execute-drip-run (service caller).

import {
  constantTimeEqual,
  createAdminClient,
  extractBearerToken,
  isServiceBearer,
} from '../_shared/auth.ts'
import { ORDER_WITH_PROVIDER_SELECT, syncOrderStatus } from '../_shared/order-status.ts'

const corsHeaders = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type, x-cron-secret',
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
}

const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { ...corsHeaders, 'Content-Type': 'application/json' },
  })

function isAuthorized(req: Request): boolean {
  const token = extractBearerToken(req.headers.get('authorization'))
  if (isServiceBearer(token, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY'))) {
    return true
  }
  const cronSecret = Deno.env.get('CRON_SECRET')
  const presented = req.headers.get('x-cron-secret')
  if (!cronSecret || !presented) return false
  return constantTimeEqual(presented, cronSecret)
}

Deno.serve(async (req) => {
  if (req.method === 'OPTIONS') {
    return new Response('ok', { headers: corsHeaders })
  }

  if (!isAuthorized(req)) {
    return json(401, { success: false, error: 'Authorization required' })
  }

  const supabase = createAdminClient()
  const summary: Record<string, unknown> = { success: true }

  // (a) Dispatch stuck pending orders.
  try {
    const cutoff = new Date(Date.now() - 60 * 1000).toISOString()
    const { data: pendingOrders, error } = await supabase
      .from('orders')
      .select('id')
      .eq('status', 'pending')
      .is('provider_order_id', null)
      .lt('created_at', cutoff)
      .order('created_at', { ascending: true })
      .limit(20)

    if (error) throw new Error(error.message)

    let dispatched = 0
    let skipped = 0
    let failed = 0
    for (const pending of pendingOrders || []) {
      const { data, error: invokeError } = await supabase.functions.invoke(
        'process-order',
        { body: { order_id: pending.id } },
      )
      if (invokeError) {
        console.error(`sync dispatch invoke failed for order ${pending.id}:`, invokeError.message)
        failed++
      } else if (data?.success) {
        dispatched++
      } else if (data?.already_processing) {
        skipped++
      } else {
        failed++
      }
    }

    summary.dispatch = {
      attempted: (pendingOrders || []).length,
      dispatched,
      skipped,
      failed,
    }
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Unknown error'
    console.error('sync-order-status dispatch batch failed:', err)
    summary.dispatch = { attempted: 0, dispatched: 0, skipped: 0, failed: 0, error: message }
  }

  // (b) Status-sync orders already at a provider (includes refunds).
  try {
    const { data: activeOrders, error } = await supabase
      .from('orders')
      .select(ORDER_WITH_PROVIDER_SELECT)
      .in('status', ['processing', 'pending'])
      .not('provider_order_id', 'is', null)
      .order('created_at', { ascending: true })
      .limit(100)

    if (error) throw new Error(error.message)

    let synced = 0
    let refundedOrders = 0
    let refundedTotal = 0
    let errors = 0
    for (const order of activeOrders || []) {
      const result = await syncOrderStatus(supabase, order)
      if (result.error) {
        errors++
      } else if (!result.skipped) {
        synced++
      }
      if (result.refunded && result.refunded > 0) {
        refundedOrders++
        refundedTotal += result.refunded
      }
    }

    summary.status_sync = {
      attempted: (activeOrders || []).length,
      synced,
      refunded_orders: refundedOrders,
      refunded_total: Math.round(refundedTotal * 10000) / 10000,
      errors,
    }
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Unknown error'
    console.error('sync-order-status status batch failed:', err)
    summary.status_sync = { attempted: 0, synced: 0, refunded_orders: 0, refunded_total: 0, errors: 0, error: message }
  }

  // (c) Execute due drip runs.
  try {
    const { data, error } = await supabase.functions.invoke('execute-drip-run', {
      body: {},
    })
    if (error) throw new Error(error.message)
    summary.drip_run = data ?? { success: true }
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Unknown error'
    console.error('sync-order-status drip batch failed:', err)
    summary.drip_run = { success: false, error: message }
  }

  console.log('sync-order-status summary:', summary)
  return json(200, summary)
})
