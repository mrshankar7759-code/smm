// Phase 8B — tenant-aware customer API v2 (SMM api/v2 compatible).
//
// Endpoint: POST/GET <functions-host>/tenant-public-api
// Params (key, action, ...) as JSON body, form-urlencoded, or query string.
// Actions: services | balance | add | status | refill | cancel.
//
// Tenant + customer identity are resolved SERVER-SIDE from the API key:
// SHA-256(key) -> api_keys row -> (tenant_id, user_id). The key string's
// embedded tenant hint (rsk1.<hint>.<secret>) is never trusted; a hint,
// requested-tenant (x-tenant-id header, set by the panel proxy), customer
// profile tenant, or order tenant that disagrees with the key row is
// rejected with a generic "Invalid API key" / "Order not found".
// Legacy keys with tenant_id = null are rejected here (old public-api
// remains their endpoint).
//
// Money path: `add` goes ONLY through the tenant-aware RPC
//   place_order_for_tenant(p_tenant_id, p_user_id, p_service_id, p_link,
//     p_quantity, p_is_drip_feed, p_drip_runs, p_drip_interval,
//     p_drip_interval_unit, p_drip_quantity_per_run)
//     -> { ok, order_id, order_number, price, error }
// which must compute the price from the TENANT overlay server-side, debit
// the (tenant_id, user_id) wallet atomically, and stamp tenant_id on the
// order + ledger row with an idempotent reference. The existing
// place_order_for_user charges the GLOBAL price and stamps no tenant, so
// it is deliberately NOT used as a fallback: until the tenant RPC exists,
// `add` returns an honest setup-pending error instead of mis-charging.
//
// Setup-pending: if the rental schema (api_keys.tenant_id, tenants,
// tenant_services, orders/wallets tenant_id, check_rate_limit, or the
// tenant RPC) is missing on this database, the function returns
// 503 { error, setup_pending: true } and performs no writes.
//
// Parent wiring required (not done here): supabase/config.toml
//   [functions.tenant-public-api] verify_jwt = false
// (auth is the API key, verified in code, same as public-api).
// Flag: this function is inert until deployed + keys are issued with a
// tenant_id; the frontend flag VITE_RENTAL_SAAS_ENABLED stays OFF.

import { createClient } from 'https://esm.sh/@supabase/supabase-js@2'
import { computeDripTotalPrice, computeOrderPrice } from '../_shared/money.ts'
import { decideApiKeyAccess } from '../_shared/api-key-policy.ts'

const corsHeaders = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type, x-tenant-id',
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
}

const json = (status: number, body: unknown, extraHeaders: Record<string, string> = {}) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { ...corsHeaders, 'Content-Type': 'application/json', ...extraHeaders },
  })

const setupPending = (what: string) =>
  json(503, { error: `API setup pending: ${what}`, setup_pending: true })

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

/** Missing table/column/function on this DB => rental schema not applied. */
function isMissingSchema(error: { code?: string; message?: string } | null): boolean {
  if (!error) return false
  const msg = (error.message ?? '').toLowerCase()
  return (
    error.code === '42P01' || // undefined_table
    error.code === '42703' || // undefined_column
    error.code === '42883' || // undefined_function
    error.code === 'PGRST202' || // function not in schema cache
    error.code === 'PGRST204' || // column not in schema cache
    error.code === 'PGRST205' || // table not in schema cache
    msg.includes('does not exist') ||
    msg.includes('could not find')
  )
}

/** Parse rsk1.<8hex hint>.<48hex secret> or legacy ksk_<48hex>. */
function parseApiKey(raw: string): { kind: 'tenant' | 'legacy'; tenantHint: string | null } | null {
  const key = raw.trim()
  if (/^ksk_[0-9a-f]{48}$/i.test(key)) return { kind: 'legacy', tenantHint: null }
  const m = /^rsk1\.([0-9a-f]{8})\.([0-9a-f]{48})$/i.exec(key)
  if (m) return { kind: 'tenant', tenantHint: m[1].toLowerCase() }
  return null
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
        if (text) new URLSearchParams(text).forEach((v, k) => (out[k] = v))
      }
    } catch (_) {
      // ignore body parse errors; query-string params still apply
    }
  }
  return out
}

const OPERATIONAL_TENANT_STATUSES = ['trial', 'active', 'grace']
const ACTIONS = ['services', 'balance', 'add', 'status', 'refill', 'cancel']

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
  let tenantId: string | null = null
  let action = 'unknown'
  let params: Record<string, string> = {}

  // Usage record (api_request_logs + tenant_id from migration 0001).
  // Best-effort: a logging failure never changes the API response, and the
  // key is always redacted.
  const log = async (status: number, response: unknown, error?: string) => {
    try {
      await supabase.from('api_request_logs').insert({
        tenant_id: tenantId,
        api_key_id: apiKeyId,
        user_id: userId,
        action,
        ip_address: ip,
        status_code: status,
        response_ms: Date.now() - startedAt,
        request_params: { ...params, key: params.key ? '***' : undefined },
        response_body: Array.isArray(response)
          ? { count: response.length }
          : (response as Record<string, unknown>),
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
    const parsed = key ? parseApiKey(key) : null
    if (!key || !parsed) {
      const body = { error: 'Invalid API key' }
      await log(401, body, 'bad_key_format')
      return json(200, body)
    }
    if (!ACTIONS.includes(action)) {
      const body = { error: `Unknown action: ${action}` }
      await log(400, body, 'unknown_action')
      return json(200, body)
    }

    // ---- Resolve key -> tenant + customer (hashed lookup, server-side) ----
    const keyHash = await sha256Hex(key)
    const { data: keyRow, error: keyError } = await supabase
      .from('api_keys')
      .select('id, user_id, tenant_id, is_active, expires_at, revoked_at, scopes, rate_limit_per_minute')
      .eq('key_hash', keyHash)
      .maybeSingle()
    if (keyError) {
      if (isMissingSchema(keyError)) return setupPending('rental schema (api_keys.tenant_id) not applied')
      throw new Error(keyError.message)
    }
    const invalidKey = async (reason: string) => {
      const body = { error: 'Invalid API key' }
      await log(401, body, reason)
      return json(200, body)
    }
    // Expiry / revocation / scopes enforced, not just is_active
    // (_shared/api-key-policy.ts). Client sees the same generic error.
    const keyDecision = decideApiKeyAccess(keyRow, action)
    if (!keyDecision.allowed) return invalidKey(keyDecision.reason)
    if (!keyRow.tenant_id) return invalidKey('key_not_tenant_assigned')
    apiKeyId = keyRow.id
    userId = keyRow.user_id
    tenantId = keyRow.tenant_id

    // Embedded hint must agree with the DB row (row is authoritative).
    if (parsed.kind === 'tenant') {
      const rowHint = String(tenantId).replace(/-/g, '').slice(0, 8).toLowerCase()
      if (rowHint !== parsed.tenantHint) return invalidKey('tenant_hint_mismatch')
    }
    // Tenant requested by the panel host/proxy must match the key's tenant.
    const requestedTenantId = req.headers.get('x-tenant-id')?.trim() || params.tenant_id?.trim()
    if (requestedTenantId && requestedTenantId !== tenantId)
      return invalidKey('requested_tenant_mismatch')

    // Tenant must be operational; customer must belong to this tenant.
    const { data: tenant, error: tenantError } = await supabase
      .from('tenants')
      .select('id, status')
      .eq('id', tenantId)
      .maybeSingle()
    if (tenantError) {
      if (isMissingSchema(tenantError)) return setupPending('tenants table not applied')
      throw new Error(tenantError.message)
    }
    if (!tenant || !OPERATIONAL_TENANT_STATUSES.includes(tenant.status)) {
      const body = { error: 'Panel unavailable. Contact panel support.' }
      await log(403, body, 'tenant_not_operational')
      return json(200, body)
    }
    const { data: profile, error: profileError } = await supabase
      .from('profiles')
      .select('tenant_id, customer_status')
      .eq('user_id', userId)
      .maybeSingle()
    if (profileError) {
      if (isMissingSchema(profileError)) return setupPending('profiles tenant columns not applied')
      throw new Error(profileError.message)
    }
    if (profile && profile.tenant_id !== tenantId) return invalidKey('customer_tenant_mismatch')
    if (profile?.customer_status === 'suspended') {
      const body = { error: 'Account suspended. Contact panel support.' }
      await log(403, body, 'customer_suspended')
      return json(200, body)
    }

    // Panel currency (tenant_settings; INR default like the existing panel).
    let currency = 'INR'
    const { data: settings } = await supabase
      .from('tenant_settings')
      .select('currency')
      .eq('tenant_id', tenantId)
      .maybeSingle()
    if (settings?.currency) currency = settings.currency

    // ---- Rate limiting (per key / per add / per IP; fail closed) ----
    const checkLimit = async (bucket: string, max: number) => {
      const { data, error } = await supabase.rpc('check_rate_limit', {
        p_key: bucket, p_max: max, p_window_seconds: 60,
      })
      if (error) return { error }
      return { data: data as { allowed: boolean; retry_after_seconds?: number } | null }
    }
    const limits: [string, number][] = [
      [`tenant-api:${apiKeyId}`, keyDecision.rateLimitPerMinute],
      [`tenant-api-ip:${ip}`, 120],
      ...(action === 'add' ? [[`tenant-api-add:${apiKeyId}`, 20] as [string, number]] : []),
    ]
    for (const [bucket, max] of limits) {
      const { data, error } = await checkLimit(bucket, max)
      if (error) {
        if (isMissingSchema(error)) return setupPending('rate-limit function not applied')
        throw new Error(error.message)
      }
      if (data && !data.allowed) {
        const retry = data.retry_after_seconds ?? 60
        const body = { error: `Rate limit exceeded. Retry in ${retry}s.` }
        await log(429, body, `rate_limited:${bucket.split(':')[0]}`)
        return json(429, body, { 'Retry-After': String(retry) })
      }
    }

    // Key usage counters (fire-and-forget, tenant-scoped row).
    supabase
      .from('api_keys')
      .select('request_count')
      .eq('id', apiKeyId)
      .eq('tenant_id', tenantId)
      .maybeSingle()
      .then(({ data: cur }) =>
        supabase
          .from('api_keys')
          .update({
            last_used_at: new Date().toISOString(),
            last_used_ip: ip,
            request_count: (cur?.request_count ?? 0) + 1,
          })
          .eq('id', apiKeyId)
          .eq('tenant_id', tenantId),
      )
      .then(() => {})

    // Tenant overlay lookup shared by services/add.
    const loadOverlays = async (serviceId?: string) => {
      let q = supabase
        .from('tenant_services')
        .select('tenant_id, service_id, enabled, price, min_quantity, max_quantity, hidden, category')
        .eq('tenant_id', tenantId)
      if (serviceId) q = q.eq('service_id', serviceId)
      return q
    }

    // -------- ACTION ROUTER (all queries tenant + customer scoped) --------
    if (action === 'services') {
      const { data: services, error: svcError } = await supabase
        .from('services')
        .select('id, public_code, name, category, price, min_quantity, max_quantity, is_active, drip_feed_enabled')
        .eq('is_active', true)
        .order('public_code')
      if (svcError) throw new Error(svcError.message)
      const { data: overlays, error: ovError } = await loadOverlays()
      if (ovError) {
        if (isMissingSchema(ovError)) return setupPending('tenant_services not applied')
        throw new Error(ovError.message)
      }
      const mine = new Map((overlays || []).map((o) => [o.service_id, o]))
      const out = (services || [])
        .filter((s) => {
          const o = mine.get(s.id)
          return !o || (o.enabled && !o.hidden)
        })
        .map((s) => {
          const o = mine.get(s.id)
          return {
            service: s.public_code ?? s.id,
            name: s.name,
            category: o?.category ?? s.category ?? '',
            rate: Number(o?.price ?? s.price).toFixed(4),
            min: o?.min_quantity ?? s.min_quantity,
            max: o?.max_quantity ?? s.max_quantity,
            dripfeed: !!s.drip_feed_enabled,
            type: 'Default',
          }
        })
      await log(200, out)
      return json(200, out)
    }

    if (action === 'balance') {
      const { data: wallet, error: walletError } = await supabase
        .from('wallets')
        .select('balance')
        .eq('user_id', userId)
        .eq('tenant_id', tenantId)
        .maybeSingle()
      if (walletError) {
        if (isMissingSchema(walletError)) return setupPending('wallets.tenant_id not applied')
        throw new Error(walletError.message)
      }
      const body = { balance: Number(wallet?.balance ?? 0).toFixed(2), currency }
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
      const { data: overlays, error: ovError } = await loadOverlays(service.id)
      if (ovError) {
        if (isMissingSchema(ovError)) return setupPending('tenant_services not applied')
        throw new Error(ovError.message)
      }
      const overlay = (overlays || [])[0] ?? null
      if (overlay && (!overlay.enabled || overlay.hidden)) {
        const body = { error: `Service ${serviceParam} not found or inactive` }
        await log(404, body, 'service_disabled_for_tenant')
        return json(200, body)
      }
      const minQ = overlay?.min_quantity ?? service.min_quantity
      const maxQ = overlay?.max_quantity ?? service.max_quantity
      if (quantity < minQ || quantity > maxQ) {
        const body = { error: `Quantity must be between ${minQ} and ${maxQ}` }
        await log(400, body, 'qty_out_of_range')
        return json(200, body)
      }
      // Drip: quantity is PER RUN; total = quantity × runs (Phase 3a rule).
      const runs = parseInt(params.runs || '0', 10) || 0
      const interval = parseInt(params.interval || '0', 10) || 0
      const wantsDrip = runs > 1 && interval > 0
      if (wantsDrip && !service.drip_feed_enabled) {
        const body = { error: 'Drip-feed is not available for this service' }
        await log(400, body, 'drip_not_available')
        return json(200, body)
      }
      const isDrip = wantsDrip && service.drip_feed_enabled
      const totalQuantity = isDrip ? quantity * runs : quantity
      if (
        isDrip &&
        (runs > 10000 || interval > 525600 ||
          !Number.isSafeInteger(totalQuantity) || totalQuantity > 100000000)
      ) {
        const body = { error: 'Drip-feed runs/interval/quantity out of range' }
        await log(400, body, 'drip_out_of_range')
        return json(200, body)
      }
      // Advisory only (for logs): the tenant RPC recomputes from the
      // overlay price server-side; no client price is accepted.
      const advisoryPrice = isDrip
        ? computeDripTotalPrice(Number(overlay?.price ?? service.price), quantity, runs)
        : computeOrderPrice(Number(overlay?.price ?? service.price), quantity)
      void advisoryPrice

      const { data: placed, error: placeError } = await supabase.rpc('place_order_for_tenant', {
        p_tenant_id: tenantId,
        p_user_id: userId,
        p_service_id: service.id,
        p_link: link,
        p_quantity: totalQuantity,
        p_is_drip_feed: isDrip,
        p_drip_runs: isDrip ? runs : null,
        p_drip_interval: isDrip ? interval : null,
        p_drip_interval_unit: isDrip ? 'minutes' : null,
        p_drip_quantity_per_run: isDrip ? quantity : null,
      })
      if (placeError) {
        if (isMissingSchema(placeError)) {
          await log(503, { setup_pending: true }, 'place_order_for_tenant_missing')
          return setupPending('tenant order placement (place_order_for_tenant) not applied')
        }
        const body = { error: 'Failed to create order' }
        await log(500, body, placeError.message)
        return json(200, body)
      }
      if (!placed?.ok) {
        const rpcError = placed?.error || 'Failed to create order'
        const body = {
          error: /insufficient/i.test(rpcError) ? 'Insufficient balance' : rpcError,
        }
        await log(400, body, rpcError)
        return json(200, body)
      }

      // Dispatch via process-order (service caller); sync cron is backstop.
      const dispatch = supabase.functions
        .invoke('process-order', { body: { order_id: placed.order_id } })
        .catch((e) => console.error('process-order failed:', e))
      // deno-lint-ignore no-explicit-any
      ;(globalThis as any).EdgeRuntime?.waitUntil?.(dispatch)

      const body = { order: placed.order_number }
      await log(200, body)
      return json(200, body)
    }

    // status | refill | cancel share the tenant+customer order lookup.
    const orderNum = parseInt(params.order?.trim() || '0', 10)
    if (!orderNum) {
      const body = { error: 'Missing order id' }
      await log(400, body, 'no_order')
      return json(200, body)
    }
    const { data: order, error: orderError } = await supabase
      .from('orders')
      .select('id, order_number, status, quantity, start_count, remains, price')
      .eq('tenant_id', tenantId)
      .eq('user_id', userId)
      .eq('order_number', orderNum)
      .maybeSingle()
    if (orderError) {
      if (isMissingSchema(orderError)) return setupPending('orders.tenant_id not applied')
      throw new Error(orderError.message)
    }
    if (!order) {
      // Same response for foreign-tenant and nonexistent orders.
      const body = { error: 'Order not found' }
      await log(404, body, 'order_not_found')
      return json(200, body)
    }

    if (action === 'status') {
      const body = {
        order: order.order_number,
        status: order.status,
        charge: Number(order.price).toFixed(4),
        start_count: order.start_count ?? 0,
        remains: order.remains ?? order.quantity,
        currency,
      }
      await log(200, body)
      return json(200, body)
    }

    // refill | cancel: existing engine functions verify ownership via
    // user_id (Phase 3a); tenant scope was verified on the order row above.
    const fn = action === 'refill' ? 'refill-order' : 'cancel-order'
    const { data: res, error: fnError } = await supabase.functions.invoke(fn, {
      body: { order_id: order.id, user_id: userId },
    })
    if (fnError) {
      const body = { error: fnError.message }
      await log(500, body, fnError.message)
      return json(200, body)
    }
    if (res?.success === false) {
      const body = { error: res.error || `${action} failed` }
      await log(400, body, body.error)
      return json(200, body)
    }
    const body = action === 'refill'
      ? { refill: orderNum, result: res }
      : { cancel: orderNum, result: res }
    await log(200, body)
    return json(200, body)
  } catch (e) {
    const msg = e instanceof Error ? e.message : 'Server error'
    const body = { error: 'Server error' }
    await log(500, body, msg)
    return json(200, body)
  }
})
