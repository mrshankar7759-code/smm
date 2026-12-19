// deno-lint-ignore-file no-explicit-any
// Provider status sync for one order or (admin/service only) a bulk
// batch. Phase 3a: in-code auth (previously any logged-in user could
// trigger bulk syncs) and refund-on-partial/cancel/fail, implemented
// in _shared/order-status.ts so the cron sync reuses exactly the same
// logic and refund references.

import { authorizeAdminAccess, authorizeOrderAccess, createAdminClient } from '../_shared/auth.ts'
import { ORDER_WITH_PROVIDER_SELECT, syncOrderStatus } from '../_shared/order-status.ts'

const corsHeaders = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type, x-supabase-client-platform, x-supabase-client-platform-version, x-supabase-client-runtime, x-supabase-client-runtime-version',
}

// Helper to return business/provider errors as 200 OK with { success: false, error }
// This prevents the frontend from crashing on non-2xx responses
const okError = (error: string) =>
  new Response(
    JSON.stringify({ success: false, error }),
    { status: 200, headers: { ...corsHeaders, 'Content-Type': 'application/json' } },
  )

Deno.serve(async (req) => {
  if (req.method === 'OPTIONS') {
    return new Response(null, { headers: corsHeaders })
  }

  try {
    const body = await req.json().catch(() => ({}))
    const order_id = body?.order_id

    const supabase = createAdminClient()

    let ordersToCheck: any[] = []

    if (order_id) {
      // Single order: owner / admin / service only.
      const { data: order, error } = await supabase
        .from('orders')
        .select(ORDER_WITH_PROVIDER_SELECT)
        .eq('id', order_id)
        .maybeSingle()

      if (error) {
        console.error('Error fetching order:', error)
        return okError('Failed to fetch order')
      }

      if (!order) {
        return okError('Order not found')
      }

      const { allowed } = await authorizeOrderAccess(req, supabase, order)
      if (!allowed) {
        return okError('Order not found or access denied')
      }

      ordersToCheck = [order]
    } else {
      // Bulk sync touches every customer's orders (and can refund):
      // admin / service only.
      const { allowed } = await authorizeAdminAccess(req, supabase)
      if (!allowed) {
        return okError('Admin access required for bulk status check')
      }

      const { data: orders, error } = await supabase
        .from('orders')
        .select(ORDER_WITH_PROVIDER_SELECT)
        .in('status', ['processing', 'pending'])
        .not('provider_order_id', 'is', null)
        .limit(100)

      if (error) {
        console.error('Error fetching orders:', error)
        return okError('Failed to fetch orders')
      }
      ordersToCheck = orders || []
    }

    console.log(`Checking status for ${ordersToCheck.length} orders`)

    const results = []
    for (const order of ordersToCheck) {
      results.push(await syncOrderStatus(supabase, order))
    }

    return new Response(
      JSON.stringify({ success: true, checked: results.length, results }),
      { status: 200, headers: { ...corsHeaders, 'Content-Type': 'application/json' } },
    )
  } catch (error) {
    const errorMessage = error instanceof Error ? error.message : 'Unknown error'
    console.error('Error checking order status:', error)
    return okError(errorMessage)
  }
})
