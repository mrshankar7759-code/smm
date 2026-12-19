// Refill an order (owner JWT, or service-role on behalf of the owner
// via public-api). Phase 3a adds the service path; previously the
// public-api invoke carried the service-role key, which auth.getUser
// rejected, so API refills always failed.
import { createAdminClient, getCaller } from '../_shared/auth.ts'
import { safeProviderFetch } from '../_shared/ssrf.ts'

const corsHeaders = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers':
    'authorization, x-client-info, apikey, content-type, x-supabase-client-platform, x-supabase-client-platform-version, x-supabase-client-runtime, x-supabase-client-runtime-version',
}

interface ProviderResponse {
  refill?: string | number;
  error?: string;
}

Deno.serve(async (req) => {
  // Handle CORS preflight requests
  if (req.method === 'OPTIONS') {
    return new Response('ok', { headers: corsHeaders })
  }

  // Helper to return business/provider errors as 200 OK with { success: false, error }
  // This prevents the frontend from crashing on non-2xx responses
  const okError = (error: string) =>
    new Response(
      JSON.stringify({ success: false, error }),
      { status: 200, headers: { ...corsHeaders, 'Content-Type': 'application/json' } }
    )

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
      return okError('Order not found or you do not have permission to refill it')
    }

    // Check if order is eligible for refill (completed or partial)
    if (!['completed', 'partial'].includes(order.status)) {
      return okError(`Cannot refill order with status: ${order.status}. Only completed or partial orders can be refilled.`)
    }

    if (!order.provider_order_id) {
      return okError('Order has no provider reference - cannot request refill')
    }

    const provider = order.services?.providers
    if (!provider || !provider.is_active) {
      return okError('No active provider configured for this service')
    }

    console.log(`Requesting refill for order ${order_id} with provider ${provider.id}`)

    // Call provider API for refill
    const providerPayload = new URLSearchParams({
      key: provider.api_key,
      action: 'refill',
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
      console.log('Provider refill response:', providerData)
    } catch (fetchError) {
      console.error('Provider API call failed:', fetchError)
      return okError('Failed to contact provider. Please try again later.')
    }

    if (providerData.error) {
      // Provider returned an error - show it to user gracefully
      return okError(`Provider: ${providerData.error}`)
    }

    if (providerData.refill) {
      // Update order status to processing for refill
      await supabaseAdmin
        .from('orders')
        .update({ 
          status: 'processing',
          error_message: null
        })
        .eq('id', order_id)

      console.log(`Refill requested for order ${order_id}. Refill ID: ${providerData.refill}`)

      return new Response(
        JSON.stringify({ 
          success: true, 
          refill_id: providerData.refill,
          message: 'Refill request submitted successfully'
        }),
        { status: 200, headers: { ...corsHeaders, 'Content-Type': 'application/json' } }
      )
    }

    return okError('Unexpected provider response - no refill ID returned')

  } catch (error) {
    const errorMessage = error instanceof Error ? error.message : 'Unknown error'
    console.error('Error refilling order:', error)
    return okError(errorMessage)
  }
})