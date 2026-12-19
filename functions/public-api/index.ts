// Standard SMM Panel Public API
// Compatible with PHP/Python/Node clients that use the common SMM API spec.
// Endpoint: POST/GET  <project>.functions.supabase.co/public-api
// All params (key, action, ...) accepted as JSON body, form-urlencoded, or query string.

import { createClient } from 'https://esm.sh/@supabase/supabase-js@2'
import { computeDripTotalPrice, computeOrderPrice } from '../_shared/money.ts'

const corsHeaders = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type',
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
}

const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { ...corsHeaders, 'Content-Type': 'application/json' },
  })

async function sha256Hex(input: string): Promise<string> {
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(input))
  return Array.from(new Uint8Array(buf))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('')
}

function getIp(req: Request): string {
  return (
    req.headers.get('x-forwarded-for')?.split(',')[0]?.trim() ||
    req.headers.get('cf-connecting-ip') ||
    'unknown'
  )
}

async function parseParams(req: Request): Promise<Record<string, string>> {
  const url = new URL(req.url)
  const out: Record<string, string> = {}
  url.searchParams.forEach((v, k) => (out[k] = v))

  if (req.method === 'POST' || req.method === 'PUT') {
    const ct = req.headers.get('content-type') || ''
    try {
      if (ct.includes('application/json')) {
        const body = await req.json().catch(() => ({}))
        if (body && typeof body === 'object') {
          for (const [k, v] of Object.entries(body)) {
            if (v != null) out[k] = String(v)
          }
        }
      } else if (ct.includes('multipart/form-data')) {
        const body = await req.formData()
        body.forEach((v, k) => {
          if (typeof v === 'string') out[k] = v
        })
      } else {
        const text = await req.text()
        if (text) {
          const fd = new URLSearchParams(text)
          fd.forEach((v, k) => (out[k] = v))
        }
      }
    } catch (_) {
      // ignore body parse errors, query-string params still apply
    }
  }
  return out
}

Deno.serve(async (req) => {
  if (req.method === 'OPTIONS') return new Response('ok', { headers: corsHeaders })

  const startedAt = Date.now()
  const ip = getIp(req)
  const supabase = createClient(
    Deno.env.get('SUPABASE_URL')!,
    Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!,
  )

  let apiKeyId: string | null = null
  let userId: string | null = null
  let action = 'unknown'
  let params: Record<string, string> = {}

  const log = async (status: number, response: unknown, error?: string) => {
    try {
      await supabase.from('api_request_logs').insert({
        api_key_id: apiKeyId,
        user_id: userId,
        action,
        ip_address: ip,
        status_code: status,
        response_ms: Date.now() - startedAt,
        request_params: { ...params, key: params.key ? '***' : undefined },
        response_body: response as Record<string, unknown>,
        error_message: error ?? null,
      })
    } catch (_) {
      // best-effort logging
    }
  }

  try {
    params = await parseParams(req)
    action = (params.action || '').toLowerCase().trim() || 'unknown'
    const key = (params.key || '').trim()

    if (!key) {
      const body = { error: 'Missing API key' }
      await log(401, body, 'no_key')
      return json(200, body)
    }

    // Verify API key
    const keyHash = await sha256Hex(key)
    const { data: keyRow } = await supabase
      .from('api_keys')
      .select('id, user_id, is_active')
      .eq('key_hash', keyHash)
      .maybeSingle()

    if (!keyRow || !keyRow.is_active) {
      const body = { error: 'Invalid API key' }
      await log(401, body, 'invalid_key')
      return json(200, body)
    }
    apiKeyId = keyRow.id
    userId = keyRow.user_id

    // ---- Rate limiting (per-key) ----
    // 60 requests/min overall, plus 20 'add' orders/min, plus per-IP 120/min
    const checkLimit = async (bucket: string, max: number, windowSec: number) => {
      const { data } = await supabase.rpc('check_rate_limit', {
        p_key: bucket, p_max: max, p_window_seconds: windowSec,
      })
      return data as { allowed: boolean; count: number; limit: number; retry_after_seconds?: number } | null
    }

    const overall = await checkLimit(`api:${apiKeyId}`, 60, 60)
    if (overall && !overall.allowed) {
      const body = { error: `Rate limit exceeded. Retry in ${overall.retry_after_seconds}s.` }
      await log(429, body, 'rate_limited_key')
      return new Response(JSON.stringify(body), {
        status: 429,
        headers: { ...corsHeaders, 'Content-Type': 'application/json', 'Retry-After': String(overall.retry_after_seconds ?? 60) },
      })
    }

    const ipLimit = await checkLimit(`api-ip:${ip}`, 120, 60)
    if (ipLimit && !ipLimit.allowed) {
      const body = { error: `Too many requests from your IP. Retry in ${ipLimit.retry_after_seconds}s.` }
      await log(429, body, 'rate_limited_ip')
      return new Response(JSON.stringify(body), {
        status: 429,
        headers: { ...corsHeaders, 'Content-Type': 'application/json', 'Retry-After': String(ipLimit.retry_after_seconds ?? 60) },
      })
    }

    if (action === 'add') {
      const addLimit = await checkLimit(`api-add:${apiKeyId}`, 20, 60)
      if (addLimit && !addLimit.allowed) {
        const body = { error: `Order rate limit exceeded (20/min). Retry in ${addLimit.retry_after_seconds}s.` }
        await log(429, body, 'rate_limited_add')
        return new Response(JSON.stringify(body), {
          status: 429,
          headers: { ...corsHeaders, 'Content-Type': 'application/json', 'Retry-After': String(addLimit.retry_after_seconds ?? 60) },
        })
      }
    }

    // Update key usage (fire-and-forget)
    const { data: cur } = await supabase
      .from('api_keys')
      .select('request_count')
      .eq('id', keyRow.id)
      .maybeSingle()
    supabase
      .from('api_keys')
      .update({
        last_used_at: new Date().toISOString(),
        last_used_ip: ip,
        request_count: (cur?.request_count ?? 0) + 1,
      })
      .eq('id', keyRow.id)
      .then(() => {})

    // -------- ACTION ROUTER --------
    if (action === 'services') {
      const { data: services } = await supabase
        .from('services')
        .select('id, public_code, name, category, price, min_quantity, max_quantity, is_active, drip_feed_enabled')
        .eq('is_active', true)
        .order('public_code')

      const out = (services || []).map((s) => ({
        service: s.public_code,
        name: s.name,
        category: s.category,
        rate: Number(s.price).toFixed(4),
        min: s.min_quantity,
        max: s.max_quantity,
        dripfeed: !!s.drip_feed_enabled,
        type: 'Default',
      }))
      await log(200, { count: out.length })
      return json(200, out)
    }



    if (action === 'balance') {
      const { data: wallet } = await supabase
        .from('wallets')
        .select('balance')
        .eq('user_id', userId)
        .maybeSingle()
      const body = {
        balance: Number(wallet?.balance ?? 0).toFixed(2),
        currency: 'INR',
      }
      await log(200, body)
      return json(200, body)
    }

    if (action === 'add') {
      const serviceParam = params.service?.trim()
      const link = params.link?.trim()
      const quantity = parseInt(params.quantity || '0', 10)

      if (!serviceParam || !link || !quantity || quantity < 1) {
        const body = { error: 'Missing required params: service, link, quantity' }
        await log(400, body, 'invalid_params')
        return json(200, body)
      }

      // Accept either numeric public_code (e.g. 1000) or our internal UUID
      const isUuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(serviceParam)
      const lookup = supabase
        .from('services')
        .select('id, price, min_quantity, max_quantity, is_active, drip_feed_enabled')
      const { data: service } = isUuid
        ? await lookup.eq('id', serviceParam).maybeSingle()
        : await lookup.eq('public_code', parseInt(serviceParam, 10)).maybeSingle()

      if (!service || !service.is_active) {
        const body = { error: `Service ${serviceParam} not found or inactive` }
        await log(404, body, 'service_not_found')
        return json(200, body)
      }
      const serviceId = service.id
      if (quantity < service.min_quantity || quantity > service.max_quantity) {
        const body = {
          error: `Quantity must be between ${service.min_quantity} and ${service.max_quantity}`,
        }
        await log(400, body, 'qty_out_of_range')
        return json(200, body)
      }

      // Drip-feed params (optional). SMM api/v2 semantics: `quantity`
      // is PER RUN, total delivered = quantity * runs, interval is in
      // minutes. The per-run quantity was already validated against
      // min/max above; now sanity-check the totals too.
      const runs = parseInt(params.runs || '0', 10) || 0
      const interval = parseInt(params.interval || '0', 10) || 0
      const isDrip = service.drip_feed_enabled && runs > 1 && interval > 0
      const totalQuantity = isDrip ? quantity * runs : quantity

      if (
        isDrip &&
        (runs > 10000 || interval > 525600 || !Number.isSafeInteger(totalQuantity) || totalQuantity > 100000000)
      ) {
        const body = { error: 'Drip-feed runs/interval/quantity out of range' }
        await log(400, body, 'drip_out_of_range')
        return json(200, body)
      }

      // Price is computed on the TOTAL quantity (previously drip
      // orders were charged for a single run). This value is only
      // advisory: place_order_for_user recomputes the price
      // server-side from services.price and ignores p_price.
      const price = isDrip
        ? computeDripTotalPrice(Number(service.price), quantity, runs)
        : computeOrderPrice(Number(service.price), quantity)

      // Atomic placement: wallet debit + order + ledger transaction +
      // order_number allocation happen inside the RPC under lock.
      // (Replaces the old read-modify-write debit, manual insert and
      // racy max(order_number)+1, which allowed double-spend.)
      const { data: placed, error: placeError } = await supabase.rpc(
        'place_order_for_user',
        {
          p_user_id: userId,
          p_service_id: serviceId,
          p_link: link,
          p_quantity: totalQuantity,
          p_price: price,
          p_is_drip_feed: isDrip,
          p_drip_runs: isDrip ? runs : null,
          p_drip_interval: isDrip ? interval : null,
          p_drip_interval_unit: isDrip ? 'minutes' : null,
          p_drip_quantity_per_run: isDrip ? quantity : null,
        },
      )

      if (placeError || !placed?.ok) {
        const rpcError = placeError?.message || placed?.error || 'Failed to create order'
        const body = {
          error: /insufficient/i.test(rpcError) ? 'Insufficient balance' : rpcError,
        }
        await log(placeError ? 500 : 400, body, rpcError)
        return json(200, body)
      }

      // Send to provider via process-order (async, don't block the API
      // response). Invoked with the service-role client, so
      // process-order authorizes it as a service caller. If this
      // invocation is lost, the sync-order-status cron dispatches
      // pending orders older than 1 minute as a backstop.
      const dispatch = supabase.functions
        .invoke('process-order', { body: { order_id: placed.order_id } })
        .catch((e) => console.error('process-order failed:', e))
      // deno-lint-ignore no-explicit-any
      ;(globalThis as any).EdgeRuntime?.waitUntil?.(dispatch)

      const body = { order: placed.order_number }
      await log(200, body)
      return json(200, body)
    }

    if (action === 'status') {
      const orderParam = params.order?.trim()
      if (!orderParam) {
        const body = { error: 'Missing order id' }
        await log(400, body, 'no_order')
        return json(200, body)
      }
      const orderNum = parseInt(orderParam, 10)
      if (!orderNum) {
        const body = { error: 'Invalid order id' }
        await log(400, body, 'bad_order')
        return json(200, body)
      }
      const { data: order } = await supabase
        .from('orders')
        .select('order_number, status, quantity, start_count, remains, price')
        .eq('user_id', userId)
        .eq('order_number', orderNum)
        .maybeSingle()
      if (!order) {
        const body = { error: 'Order not found' }
        await log(404, body, 'order_not_found')
        return json(200, body)
      }
      const body = {
        order: order.order_number,
        status: order.status,
        charge: Number(order.price).toFixed(4),
        start_count: order.start_count ?? 0,
        remains: order.remains ?? order.quantity,
        currency: 'INR',
      }
      await log(200, body)
      return json(200, body)
    }

    if (action === 'refill') {
      const orderParam = params.order?.trim()
      const orderNum = parseInt(orderParam || '0', 10)
      if (!orderNum) {
        const body = { error: 'Missing order id' }
        await log(400, body, 'no_order')
        return json(200, body)
      }
      const { data: order } = await supabase
        .from('orders')
        .select('id')
        .eq('user_id', userId)
        .eq('order_number', orderNum)
        .maybeSingle()
      if (!order) {
        const body = { error: 'Order not found' }
        await log(404, body, 'order_not_found')
        return json(200, body)
      }
      // Service-role invoke: pass user_id so refill-order can verify
      // the order belongs to this API key's owner.
      const { data: refillRes, error: refillErr } = await supabase.functions.invoke(
        'refill-order',
        { body: { order_id: order.id, user_id: userId } },
      )
      if (refillErr) {
        const body = { error: refillErr.message }
        await log(500, body, refillErr.message)
        return json(200, body)
      }
      if (refillRes?.success === false) {
        const body = { error: refillRes.error || 'Refill failed' }
        await log(400, body, body.error)
        return json(200, body)
      }
      const body = { refill: orderNum, result: refillRes }
      await log(200, body)
      return json(200, body)
    }

    if (action === 'cancel') {
      const orderParam = params.order?.trim()
      const orderNum = parseInt(orderParam || '0', 10)
      if (!orderNum) {
        const body = { error: 'Missing order id' }
        await log(400, body, 'no_order')
        return json(200, body)
      }
      const { data: order } = await supabase
        .from('orders')
        .select('id')
        .eq('user_id', userId)
        .eq('order_number', orderNum)
        .maybeSingle()
      if (!order) {
        const body = { error: 'Order not found' }
        await log(404, body, 'order_not_found')
        return json(200, body)
      }
      // Service-role invoke: pass user_id so cancel-order can verify
      // the order belongs to this API key's owner.
      const { data: cancelRes, error: cancelErr } = await supabase.functions.invoke(
        'cancel-order',
        { body: { order_id: order.id, user_id: userId } },
      )
      if (cancelErr) {
        const body = { error: cancelErr.message }
        await log(500, body, cancelErr.message)
        return json(200, body)
      }
      if (cancelRes?.success === false) {
        const body = { error: cancelRes.error || 'Cancel failed' }
        await log(400, body, body.error)
        return json(200, body)
      }
      const body = { cancel: orderNum, result: cancelRes }
      await log(200, body)
      return json(200, body)
    }

    const body = { error: `Unknown action: ${action}` }
    await log(400, body, 'unknown_action')
    return json(200, body)
  } catch (e) {
    const msg = e instanceof Error ? e.message : 'Server error'
    const body = { error: msg }
    await log(500, body, msg)
    return json(200, body)
  }
})
