// deno-lint-ignore-file no-explicit-any
// Phase 8 (child A): tenant order placement + provider dispatch.
//
// Flag: RENTAL_TENANT_ORDERS_ENABLED must be exactly "true" in the
// function env, otherwise every request fails 503 setup_pending.
// Default OFF; enabling is a deploy-time decision after migration 0007.
//
// Security / money rules:
// - Auth required: a verified user JWT only. Anon and service-role
//   callers are rejected (tenant public-api placement is a later phase).
// - Tenant is resolved SERVER-SIDE: request hostname (x-tenant-host or
//   Host) matched against `domains` (active rows; custom domains also
//   ownership- + DNS-verified), cross-checked against the customer's
//   profiles.tenant_id. A client-supplied tenant_id is only a claim and
//   must equal the resolved tenant (decideTenantForOrder).
// - Price comes from the tenant_services overlay server-side (global
//   service price only for the default tenant). Client price is ignored;
//   it is not even read. The atomic RPC recomputes the price from the
//   overlay and rejects on mismatch with p_expected_charge, so a price
//   change between plan and charge can never silently over/under-charge.
// - Idempotency-Key is required (header or body). Replay returns the
//   existing order without a second charge or dispatch; same key with
//   different details is a 409 conflict.
// - Provider selection: tenant_providers by priority with fallback only
//   on DEFINITE provider rejection (incl. balance/auth errors). An
//   ambiguous outcome (network/parse failure) stops dispatch, releases
//   the claim and does NOT refund or try another provider — the first
//   provider may already be delivering (Phase 3a rule).
// - Provider keys are AES-GCM encrypted at rest (Phase 7 tenant-secrets
//   pattern), decrypted only here, never returned or logged.
// - Definite dispatch failure on every provider refunds the full
//   remaining charge through the tenant-scoped refund RPC with a stable
//   reference. Partial/cancel refunds use the same RPC + the pure
//   computeTenantRefund math (status-sync integration is a later child).
//
// ---- Planned migration 0007 contract (NOT applied by this child) ----
// Until these exist this function fails honestly with setup_pending and
// never falls back to manual wallet/order writes:
//   Table tenant_provider_services(
//     tenant_id uuid, tenant_provider_id uuid -> tenant_providers,
//     service_id uuid, provider_service_id text,
//     provider_cost numeric(14,4),        -- per 1000, when known
//     min_quantity int, max_quantity int, is_active boolean,
//     primary key (tenant_id, tenant_provider_id, service_id))
//   Columns orders.order_kind text, orders.comments text,
//     orders.usernames text, orders.tenant_provider_id uuid,
//     orders.request_fingerprint text
//     (orders.tenant_id / idempotency_key / provider_cost already in 0001;
//      unique index orders(tenant_id, idempotency_key) already in 0001.)
//   RPC place_tenant_order_atomic(
//     p_tenant_id uuid, p_user_id uuid, p_service_id uuid, p_link text,
//     p_quantity int, p_chargeable_quantity int, p_order_kind text,
//     p_comments text, p_usernames text,
//     p_is_drip_feed boolean, p_drip_runs int,
//     p_drip_interval_minutes int, p_drip_quantity_per_run int,
//     p_idempotency_key text, p_request_fingerprint text,
//     p_expected_charge numeric, p_provider_cost_snapshot numeric)
//     returns jsonb {ok, order_id, order_number, price, replayed}
//     or {ok:false, code, error}. MUST, in one transaction: verify the
//     customer profile + wallet belong to p_tenant_id; recompute price
//     from tenant_services overlay (global price only when the tenant
//     is_default) and reject code='price_changed' if it differs from
//     p_expected_charge; dedupe on (tenant_id, idempotency_key) — same
//     fingerprint returns the existing order with replayed=true,
//     different fingerprint code='idempotency_conflict'; lock the wallet
//     row FOR UPDATE, reject code='insufficient_balance' without
//     debiting; debit, insert the order (status 'pending', tenant_id,
//     idempotency_key, request_fingerprint, provider_cost snapshot) and
//     the ledger transaction row. Service-role execute only.
//   RPC claim_tenant_order_dispatch(p_order_id uuid, p_tenant_id uuid)
//     returns jsonb {claimed, reason}. Atomic single-winner claim like
//     Phase 3a claim_order_dispatch, plus tenant match; stale pending
//     claim (>15m) reclaimable. Service-role only.
//   RPC release_tenant_order_dispatch(p_order_id uuid, p_tenant_id uuid,
//     p_error text) returns jsonb {ok}. Back to pending, claim time kept.
//   RPC refund_tenant_order_atomic(p_order_id uuid, p_tenant_id uuid,
//     p_amount numeric, p_reason text, p_reference text,
//     p_new_status text) returns jsonb {ok, refunded, already_refunded}.
//     Like Phase 3a refund_order_atomic (idempotent on reference,
//     cumulative cap price - refunded_amount, order->wallet lock order)
//     plus tenant match on order AND wallet. Service-role only.
// Deploy order: 0007 (all of the above, one migration) -> deploy this
// function -> set RENTAL_TENANT_ORDERS_ENABLED=true. If the claim RPC is
// missing after an order was charged, the order stays 'pending' and the
// response says dispatch setup_pending; it is never refunded for that
// reason alone, because the order itself is valid and dispatch is
// retryable once 0007 lands.

import { createAdminClient, getCaller } from '../_shared/auth.ts'
import { audit, decryptSecret } from '../_shared/tenant-secrets.ts'
import { isSsrfBlocked, safeProviderFetch } from '../_shared/ssrf.ts'
import {
  buildProviderAddParams,
  classifyProviderFailure,
  computeTenantOrderCharge,
  computeTenantRefund,
  decideIdempotency,
  decideTenantForOrder,
  planTenantOrder,
  requestFingerprint,
  validateIdempotencyKey,
  validateOrderQuantity,
  type MarginPolicy,
  type TenantOrderKind,
  type TenantOrderQuantityInput,
  type TenantProviderCandidate,
} from '../_shared/tenant-order.ts'

const corsHeaders = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers':
    'authorization, x-client-info, apikey, content-type, idempotency-key, x-tenant-host',
}

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...corsHeaders, 'Content-Type': 'application/json' },
  })
}

function setupPending(what: string): Response {
  return json(
    {
      success: false,
      setup_pending: true,
      error: `Setup pending: ${what} is not available yet. No charge was made.`,
    },
    503,
  )
}

/** Missing table/column/RPC (pre-0007) vs a real query failure. */
function isMissingSchema(error: any): boolean {
  if (!error) return false
  const code = String(error.code ?? '')
  if (['42P01', '42703', '42883', 'PGRST202', 'PGRST205'].includes(code)) return true
  const msg = String(error.message ?? '').toLowerCase()
  return (
    msg.includes('does not exist') ||
    msg.includes('could not find the function') ||
    msg.includes('could not find the table') ||
    msg.includes('schema cache')
  )
}

function normalizeHost(host: string | null): string | null {
  if (!host) return null
  const h = host.trim().toLowerCase().replace(/\.$/, '').split(':')[0]
  return h || null
}

interface Ctx {
  admin: any
  userId: string
  tenantId: string
  tenantIsDefault: boolean
  marginPolicy: MarginPolicy
}

async function providerCall(
  apiUrl: string,
  apiKey: string,
  params: Record<string, string>,
): Promise<any> {
  const res = await safeProviderFetch(apiUrl, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ key: apiKey, ...params }).toString(),
    signal: AbortSignal.timeout(20_000),
  })
  // Throws on non-JSON -> caller treats as ambiguous (provider may have
  // accepted; a garbled response proves nothing either way).
  return await res.json()
}

/**
 * Place + dispatch ONE order (mass orders call this per link).
 * Returns an HTTP status + JSON body; never throws for business errors.
 */
async function placeOne(
  ctx: Ctx,
  args: {
    serviceId: string
    link: string
    input: TenantOrderQuantityInput
    idempotencyKey: string
  },
): Promise<{ status: number; body: Record<string, unknown> }> {
  const { admin, tenantId, userId } = ctx
  const fail = (status: number, error: string, extra: Record<string, unknown> = {}) => ({
    status,
    body: { success: false, error, ...extra },
  })

  const fingerprint = requestFingerprint({
    tenant_id: tenantId,
    user_id: userId,
    service_id: args.serviceId,
    kind: args.input.kind,
    link: args.link,
    quantity: args.input.quantity ?? null,
    drip: args.input.drip ?? null,
    comments: args.input.comments ?? null,
    usernames: args.input.usernames ?? null,
  })

  // Idempotency pre-check (the RPC re-checks atomically; this gives a
  // clean replay/conflict response and avoids re-planning a replay).
  const { data: existing, error: existingError } = await admin
    .from('orders')
    .select('id,tenant_id,user_id,request_fingerprint,status,price,quantity,provider_order_id')
    .eq('tenant_id', tenantId)
    .eq('idempotency_key', args.idempotencyKey)
    .maybeSingle()
  if (existingError) {
    if (isMissingSchema(existingError)) {
      return { status: 503, body: { success: false, setup_pending: true, error: 'Setup pending: tenant order schema (0007) is not applied. No charge was made.' } }
    }
    console.error('idempotency lookup failed:', existingError.message)
    return fail(500, 'Order could not be placed. Please try again.')
  }
  const idem = decideIdempotency({ tenantId, userId, fingerprint, existing })
  if (idem.action === 'conflict') return fail(409, idem.error, { code: 'idempotency_conflict' })
  if (idem.action === 'replay' && existing) {
    // No second charge, no second dispatch. If the original is still
    // pending, the dispatch retry path owns it.
    return {
      status: 200,
      body: {
        success: true,
        replayed: true,
        order_id: existing.id,
        status: existing.status,
        price: Number(existing.price) || 0,
        quantity: existing.quantity,
        provider_order_id: existing.provider_order_id ?? null,
      },
    }
  }

  // Service + tenant overlay + provider candidates (all tenant-scoped).
  const { data: service, error: serviceError } = await admin
    .from('services')
    .select('id,price,provider_cost,min_quantity,max_quantity,is_active,drip_feed_enabled,provider_service_id')
    .eq('id', args.serviceId)
    .maybeSingle()
  if (serviceError || !service) return fail(404, 'Service not found.')

  const { data: overlay, error: overlayError } = await admin
    .from('tenant_services')
    .select('tenant_id,service_id,enabled,hidden,price,min_quantity,max_quantity')
    .eq('tenant_id', tenantId)
    .eq('service_id', args.serviceId)
    .maybeSingle()
  if (overlayError) {
    if (isMissingSchema(overlayError)) {
      return { status: 503, body: { success: false, setup_pending: true, error: 'Setup pending: tenant_services is not available. No charge was made.' } }
    }
    return fail(500, 'Order could not be placed. Please try again.')
  }

  const { data: providers, error: providersError } = await admin
    .from('tenant_providers')
    .select('id,tenant_id,is_active,priority,balance,has_api_key,last_error,last_checked_at')
    .eq('tenant_id', tenantId)
  if (providersError) {
    if (isMissingSchema(providersError)) {
      return { status: 503, body: { success: false, setup_pending: true, error: 'Setup pending: tenant_providers is not available. No charge was made.' } }
    }
    return fail(500, 'Order could not be placed. Please try again.')
  }
  const { data: mappings, error: mappingsError } = await admin
    .from('tenant_provider_services')
    .select('tenant_provider_id,provider_service_id,provider_cost,is_active')
    .eq('tenant_id', tenantId)
    .eq('service_id', args.serviceId)
  if (mappingsError) {
    if (isMissingSchema(mappingsError)) {
      return { status: 503, body: { success: false, setup_pending: true, error: 'Setup pending: tenant provider service mapping (0007) is not applied. No charge was made.' } }
    }
    return fail(500, 'Order could not be placed. Please try again.')
  }
  const mappingByProvider = new Map((mappings ?? []).map((m: any) => [m.tenant_provider_id, m]))
  const candidates: TenantProviderCandidate[] = (providers ?? []).map((p: any) => {
    const m = mappingByProvider.get(p.id)
    return {
      ...p,
      provider_service_id: m?.provider_service_id ?? null,
      provider_cost_per1000: m?.provider_cost != null ? Number(m.provider_cost) : null,
      mapping_active: m ? m.is_active !== false : null,
    }
  })

  const plan = planTenantOrder({
    tenantId,
    service: {
      ...service,
      price: Number(service.price),
      provider_cost: service.provider_cost != null ? Number(service.provider_cost) : null,
    },
    overlay: overlay
      ? { ...overlay, price: overlay.price != null ? Number(overlay.price) : null }
      : null,
    overlayPolicy: ctx.tenantIsDefault ? 'global_fallback' : 'required',
    input: args.input,
    providerCandidates: candidates,
    marginPolicy: ctx.marginPolicy,
  })
  if (!plan.ok) {
    if (plan.margin?.action === 'block_and_auto_disable' && overlay) {
      // Loss protection: stop selling this service on this tenant until
      // the tenant admin reprices it. Best-effort + audited; the order
      // is rejected either way and nothing was charged.
      const { error: disableError } = await admin
        .from('tenant_services')
        .update({ enabled: false })
        .eq('tenant_id', tenantId)
        .eq('service_id', args.serviceId)
      if (disableError) console.error('auto-disable overlay failed:', disableError.message)
      await audit(admin, tenantId, userId, 'order.loss_auto_disable', 'tenant_services', args.serviceId)
    }
    const status = plan.stage === 'provider' ? 503 : plan.stage === 'margin' ? 409 : 400
    return fail(status, plan.error, { code: plan.code })
  }
  if (plan.margin.action === 'allow_with_warning' && plan.margin.warning) {
    // Server-side only: provider cost/margin never reaches the customer.
    console.warn(`tenant order margin warning tenant=${tenantId} service=${args.serviceId}: ${plan.margin.warning}`)
    await audit(admin, tenantId, userId, 'order.margin_warning', 'services', args.serviceId)
  }

  // Atomic charge + insert. No manual fallback: if the RPC is missing,
  // no money moves.
  const q = plan.quantity
  const { data: placed, error: placeError } = await admin.rpc('place_tenant_order_atomic', {
    p_tenant_id: tenantId,
    p_user_id: userId,
    p_service_id: args.serviceId,
    p_link: args.link,
    p_quantity: q.orderQuantity,
    p_chargeable_quantity: q.chargeableQuantity,
    p_order_kind: q.kind,
    p_comments: q.comments ? q.comments.join('\n') : null,
    p_usernames: q.usernames ? q.usernames.join('\n') : null,
    p_is_drip_feed: q.kind === 'drip',
    p_drip_runs: q.runs,
    p_drip_interval_minutes: q.intervalMinutes,
    p_drip_quantity_per_run: q.quantityPerRun,
    p_idempotency_key: args.idempotencyKey,
    p_request_fingerprint: fingerprint,
    p_expected_charge: plan.charge,
    p_provider_cost_snapshot: plan.margin.estimatedProviderCost,
  })
  if (placeError) {
    if (isMissingSchema(placeError)) {
      return { status: 503, body: { success: false, setup_pending: true, error: 'Setup pending: place_tenant_order_atomic (0007) is not applied. No charge was made.' } }
    }
    console.error('place_tenant_order_atomic failed:', placeError.message)
    return fail(500, 'Order could not be placed. Please try again.')
  }
  if (!placed?.ok) {
    const code = String(placed?.code ?? 'place_failed')
    const status = code === 'idempotency_conflict' || code === 'price_changed' ? 409 : 400
    return fail(status, String(placed?.error ?? 'Order could not be placed.'), { code })
  }
  const orderId: string = placed.order_id
  const chargedPrice = Number(placed.price) || plan.charge
  if (placed.replayed) {
    return {
      status: 200,
      body: { success: true, replayed: true, order_id: orderId, price: chargedPrice },
    }
  }

  // Dispatch claim (single winner). Missing claim RPC: order stays
  // pending, dispatch is setup-pending — not a refund reason.
  const { data: claim, error: claimError } = await admin.rpc('claim_tenant_order_dispatch', {
    p_order_id: orderId,
    p_tenant_id: tenantId,
  })
  if (claimError) {
    if (isMissingSchema(claimError)) {
      return {
        status: 202,
        body: {
          success: true, order_id: orderId, price: chargedPrice,
          status: 'pending', dispatch: 'setup_pending',
          warning: 'Order placed; provider dispatch is pending setup and will be retried.',
        },
      }
    }
    console.error('claim_tenant_order_dispatch failed:', claimError.message)
    return {
      status: 202,
      body: {
        success: true, order_id: orderId, price: chargedPrice,
        status: 'pending', dispatch: 'retry_pending',
        warning: 'Order placed; dispatch will be retried automatically.',
      },
    }
  }
  if (!claim?.claimed) {
    return {
      status: 200,
      body: {
        success: true, order_id: orderId, price: chargedPrice,
        status: 'pending', already_processing: true,
      },
    }
  }

  const releaseClaim = async (error: string) => {
    const { error: releaseError } = await admin.rpc('release_tenant_order_dispatch', {
      p_order_id: orderId,
      p_tenant_id: tenantId,
      p_error: error,
    })
    if (releaseError) console.error('release claim failed:', releaseError.message)
  }

  // Provider fallback loop: definite rejections only.
  let lastDefiniteError = 'No provider accepted the order.'
  for (const candidate of plan.providers.eligible) {
    const { data: providerRow, error: providerError } = await admin
      .from('tenant_providers')
      .select('id,api_url,api_key_encrypted')
      .eq('tenant_id', tenantId)
      .eq('id', candidate.id)
      .maybeSingle()
    if (providerError || !providerRow?.api_key_encrypted) {
      lastDefiniteError = 'Provider credentials are not available.'
      continue
    }
    const apiKey = await decryptSecret(providerRow.api_key_encrypted)
    if (!apiKey) {
      // Encryption key missing/rotated: definite local failure, nothing
      // was sent to this provider, so fallback is safe.
      lastDefiniteError = 'Provider credentials cannot be decrypted on the server.'
      continue
    }

    let providerData: any
    try {
      providerData = await providerCall(
        providerRow.api_url,
        apiKey,
        buildProviderAddParams({
          providerServiceId: candidate.provider_service_id!,
          link: args.link,
          quantity: q,
        }),
      )
    } catch (err) {
      if (isSsrfBlocked(err)) {
        // SSRF guard stopped the call before anything was sent (or the
        // provider URL redirected): definite non-acceptance, so fallback
        // to the next provider / refund-all path is safe.
        lastDefiniteError =
          'Provider URL blocked by security check (private/internal or redirecting address).'
        await admin
          .from('tenant_providers')
          .update({
            last_error: lastDefiniteError,
            last_checked_at: new Date().toISOString(),
          })
          .eq('tenant_id', tenantId)
          .eq('id', candidate.id)
        continue
      }
      // AMBIGUOUS: provider may have accepted. No fallback, no refund.
      const message = err instanceof Error ? err.message : 'provider call failed'
      console.error(`tenant order ${orderId} ambiguous provider outcome:`, message)
      await admin
        .from('orders')
        .update({ error_message: 'Provider response unclear; dispatch will be reconciled.' })
        .eq('id', orderId)
        .eq('tenant_id', tenantId)
      await releaseClaim(`Ambiguous provider outcome: ${message}`)
      return {
        status: 202,
        body: {
          success: true, order_id: orderId, price: chargedPrice,
          status: 'pending', dispatch: 'ambiguous',
          warning: 'Order placed; provider confirmation is pending reconciliation.',
        },
      }
    }

    const providerErrorMessage =
      providerData?.error ||
      (providerData?.status === 'fail' ? providerData?.message : null)
    if (providerErrorMessage) {
      const failure = classifyProviderFailure({
        providerError: String(providerErrorMessage),
      })
      lastDefiniteError = `Provider: ${providerErrorMessage}`
      if (failure.markProviderError) {
        await admin
          .from('tenant_providers')
          .update({
            last_error: String(providerErrorMessage).slice(0, 500),
            last_checked_at: new Date().toISOString(),
          })
          .eq('tenant_id', tenantId)
          .eq('id', candidate.id)
      }
      continue // definite rejection: next provider may accept
    }

    if (providerData?.order) {
      const providerCost =
        candidate.provider_cost_per1000 != null
          ? computeTenantOrderCharge(candidate.provider_cost_per1000, q.chargeableQuantity)
          : plan.margin.estimatedProviderCost
      const { error: updateError } = await admin
        .from('orders')
        .update({
          status: 'processing',
          provider_order_id: String(providerData.order),
          tenant_provider_id: candidate.id,
          provider_cost: providerCost,
          error_message: null,
        })
        .eq('id', orderId)
        .eq('tenant_id', tenantId)
      if (updateError) {
        // Provider HAS the order; never refund. Surface for reconcile.
        console.error(`tenant order ${orderId} dispatched but update failed:`, updateError.message)
        return {
          status: 200,
          body: {
            success: true, order_id: orderId, price: chargedPrice,
            status: 'processing', provider_order_id: String(providerData.order),
            warning: 'Dispatched to provider but local record update failed; support will reconcile.',
          },
        }
      }
      return {
        status: 200,
        body: {
          success: true, order_id: orderId, price: chargedPrice,
          status: 'processing', provider_order_id: String(providerData.order),
        },
      }
    }

    // Answered with neither order id nor error: definite non-acceptance.
    lastDefiniteError = 'Unexpected provider response - no order ID returned.'
  }

  // Every eligible provider definitely rejected: refund full remaining.
  const refund = computeTenantRefund({
    tenantId,
    order: {
      id: orderId, tenant_id: tenantId, price: chargedPrice,
      quantity: q.orderQuantity, refunded_amount: 0,
    },
    outcome: 'dispatch_failed',
  })
  if (refund.amount > 0) {
    const { data: refundData, error: refundError } = await admin.rpc(
      'refund_tenant_order_atomic',
      {
        p_order_id: orderId,
        p_tenant_id: tenantId,
        p_amount: refund.amount,
        p_reason: `Dispatch failed: ${lastDefiniteError}`,
        p_reference: refund.reference,
        p_new_status: refund.newStatus,
      },
    )
    if (refundError || !refundData?.ok) {
      const message = refundError?.message || refundData?.error || 'refund failed'
      console.error(`tenant order ${orderId} dispatch-fail refund failed:`, message)
      await admin
        .from('orders')
        .update({ error_message: lastDefiniteError })
        .eq('id', orderId)
        .eq('tenant_id', tenantId)
      await releaseClaim(`Dispatch failed (${lastDefiniteError}); refund failed: ${message}`)
      return {
        status: 202,
        body: {
          success: false, order_id: orderId, price: chargedPrice,
          status: 'pending', refund: 'pending',
          error: `${lastDefiniteError} Refund could not be applied yet and will be retried.`,
        },
      }
    }
    await admin
      .from('orders')
      .update({ error_message: lastDefiniteError })
      .eq('id', orderId)
      .eq('tenant_id', tenantId)
    return fail(200, lastDefiniteError, {
      order_id: orderId, status: 'failed',
      refunded: Number(refundData.refunded) || refund.amount,
    })
  }

  // Zero-price order: nothing to refund, just mark failed.
  await admin
    .from('orders')
    .update({ status: 'failed', error_message: lastDefiniteError })
    .eq('id', orderId)
    .eq('tenant_id', tenantId)
  return fail(200, lastDefiniteError, { order_id: orderId, status: 'failed', refunded: 0 })
}

Deno.serve(async (req) => {
  if (req.method === 'OPTIONS') return new Response('ok', { headers: corsHeaders })
  if (req.method !== 'POST') return json({ success: false, error: 'Method not allowed' }, 405)

  if (Deno.env.get('RENTAL_TENANT_ORDERS_ENABLED') !== 'true') {
    return setupPending('tenant order placement (feature flag off)')
  }

  try {
    const admin = createAdminClient()
    const caller = await getCaller(req, admin)
    if (caller.kind !== 'user' || !caller.userId) {
      return json({ success: false, error: 'Authorization required' }, 401)
    }
    const userId = caller.userId
    const body = await req.json().catch(() => ({}))

    const keyCheck = validateIdempotencyKey(
      req.headers.get('idempotency-key') ?? body?.idempotency_key,
    )
    if (!keyCheck.ok) return json({ success: false, error: keyCheck.error }, 400)

    const serviceId = typeof body?.service_id === 'string' ? body.service_id : ''
    if (!serviceId) return json({ success: false, error: 'service_id is required' }, 400)
    const kind = (typeof body?.kind === 'string' ? body.kind : 'standard') as TenantOrderKind

    // ---- server-side tenant resolution ----
    const host = normalizeHost(req.headers.get('x-tenant-host') ?? req.headers.get('host'))
    let domainTenantId: string | null = null
    if (host) {
      const companion = host.startsWith('www.') ? host.slice(4) : `www.${host}`
      const { data: domainRows, error: domainError } = await admin
        .from('domains')
        .select('tenant_id,domain,kind,status,verified_at,dns_status')
        .in('domain', [host, companion])
      if (domainError) {
        if (isMissingSchema(domainError)) return setupPending('domains table')
        return json({ success: false, error: 'Panel could not be resolved.' }, 500)
      }
      const row = (domainRows ?? []).find(
        (d: any) => normalizeHost(d.domain) === host,
      ) ?? (domainRows ?? [])[0]
      if (row) {
        const usable =
          row.status === 'active' &&
          (row.kind !== 'custom' || (row.verified_at && row.dns_status === 'verified'))
        if (!usable) {
          // A known-but-disabled/unverified tenant domain must not fall
          // through to some other tenant via the profile.
          return json({ success: false, error: 'This panel is not currently accepting orders.' }, 403)
        }
        domainTenantId = row.tenant_id
      }
    }

    const { data: profile, error: profileError } = await admin
      .from('profiles')
      .select('tenant_id,customer_status')
      .eq('user_id', userId)
      .maybeSingle()
    if (profileError && isMissingSchema(profileError)) {
      return setupPending('tenant profile schema')
    }
    if (profile?.customer_status === 'suspended') {
      return json({ success: false, error: 'Your account is suspended on this panel.' }, 403)
    }

    // Tenant status/default are needed for the decision; fetch the
    // candidate tenant (domain first, else profile) before deciding.
    const candidateTenantId = domainTenantId ?? profile?.tenant_id ?? null
    let tenant: any = null
    if (candidateTenantId) {
      const { data, error } = await admin
        .from('tenants')
        .select('id,status,is_default')
        .eq('id', candidateTenantId)
        .maybeSingle()
      if (error && isMissingSchema(error)) return setupPending('tenants table')
      tenant = data
    }
    const decision = decideTenantForOrder({
      domainTenantId,
      profileTenantId: profile?.tenant_id ?? null,
      clientTenantId: typeof body?.tenant_id === 'string' ? body.tenant_id : null,
      tenantStatus: tenant?.status ?? null,
    })
    if (!decision.ok) {
      const status = decision.code === 'tenant_unresolved' ? 404 : 403
      return json({ success: false, error: decision.error, code: decision.code }, status)
    }
    if (!tenant) return json({ success: false, error: 'Panel not found.' }, 404)

    // Margin policy: tenant_settings.settings.order_margin_policy
    // ({mode, min_margin_percent, allow_unknown_cost}); default warn so
    // loss protection never silently blocks a tenant who never opted in.
    let marginPolicy: MarginPolicy = { mode: 'warn' }
    const { data: settingsRow } = await admin
      .from('tenant_settings')
      .select('settings')
      .eq('tenant_id', decision.tenantId)
      .maybeSingle()
    const rawPolicy = settingsRow?.settings?.order_margin_policy
    if (rawPolicy && ['warn', 'block', 'auto_disable'].includes(rawPolicy.mode)) {
      marginPolicy = {
        mode: rawPolicy.mode,
        minMarginPercent:
          typeof rawPolicy.min_margin_percent === 'number'
            ? rawPolicy.min_margin_percent
            : undefined,
        allowUnknownCost:
          typeof rawPolicy.allow_unknown_cost === 'boolean'
            ? rawPolicy.allow_unknown_cost
            : undefined,
      }
    }

    const ctx: Ctx = {
      admin,
      userId,
      tenantId: decision.tenantId,
      tenantIsDefault: tenant.is_default === true,
      marginPolicy,
    }

    if (kind === 'mass') {
      const items = Array.isArray(body?.mass_items) ? body.mass_items : []
      if (items.length === 0) {
        return json({ success: false, error: 'mass_items is required for mass orders' }, 400)
      }
      // Validate the whole mass request shape up front via the pure
      // rules so a bad line cannot half-charge the batch on validation
      // grounds (provider/balance failures can still partial-succeed,
      // and are reported per item).
      const { data: svc } = await admin
        .from('services')
        .select('min_quantity,max_quantity,drip_feed_enabled')
        .eq('id', serviceId)
        .maybeSingle()
      const { data: ovl } = await admin
        .from('tenant_services')
        .select('min_quantity,max_quantity')
        .eq('tenant_id', decision.tenantId)
        .eq('service_id', serviceId)
        .maybeSingle()
      const shape = validateOrderQuantity({
        input: { kind: 'mass', massItems: items },
        minQuantity: ovl?.min_quantity ?? svc?.min_quantity ?? null,
        maxQuantity: ovl?.max_quantity ?? svc?.max_quantity ?? null,
        dripFeedEnabled: svc?.drip_feed_enabled === true,
      })
      if (!shape.ok) return json({ success: false, error: shape.error, code: shape.code }, 400)

      const results: Record<string, unknown>[] = []
      for (let i = 0; i < (shape.massItems ?? []).length; i++) {
        const item = shape.massItems![i]
        const result = await placeOne(ctx, {
          serviceId,
          link: item.link,
          input: { kind: 'standard', quantity: item.quantity, link: item.link },
          // Deterministic per-item key: retrying the batch replays
          // already-placed items instead of double-charging them.
          idempotencyKey: `${keyCheck.key.slice(0, 110)}:${i}`,
        })
        results.push({ link: item.link, quantity: item.quantity, ...result.body })
      }
      const placedCount = results.filter((r) => r.success === true).length
      return json({
        success: placedCount === results.length,
        kind: 'mass',
        placed: placedCount,
        total: results.length,
        results,
      })
    }

    const link = typeof body?.link === 'string' ? body.link.trim() : ''
    if (!link) return json({ success: false, error: 'link is required' }, 400)
    const input: TenantOrderQuantityInput = {
      kind,
      link,
      quantity: typeof body?.quantity === 'number' ? body.quantity : null,
      drip:
        kind === 'drip'
          ? {
              quantityPerRun: Number(body?.drip?.quantity_per_run ?? body?.quantity),
              runs: Number(body?.drip?.runs),
              intervalMinutes: Number(body?.drip?.interval_minutes),
            }
          : null,
      comments: Array.isArray(body?.comments) ? body.comments : null,
      usernames: Array.isArray(body?.usernames) ? body.usernames : null,
    }
    const result = await placeOne(ctx, {
      serviceId,
      link,
      input,
      idempotencyKey: keyCheck.key,
    })
    return json(result.body, result.status)
  } catch (error) {
    const message = error instanceof Error ? error.message : 'Unknown error'
    console.error('tenant-place-order failed:', message)
    return json({ success: false, error: 'Order could not be placed. Please try again.' }, 500)
  }
})
