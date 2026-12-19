// deno-lint-ignore-file no-explicit-any
// Phase 5: subscription provisioning/activation shared by billing-checkout
// (trial + 100%-coupon comped paths ONLY) and billing-webhook (verified
// paid path). Callers decide WHETHER activation is allowed; this module
// only performs it idempotently. It must never be called on an unverified
// payment, a browser redirect, or a client-supplied "success" flag.
//
// All writes use the service-role client passed in.

import { addCycle, slugify, type BillingCycle } from './billing.ts'
import { ensureSubdomainDomain } from './domains.ts'

export interface CheckoutSessionRow {
  id: string
  user_id: string
  tenant_id: string | null
  plan_id: string
  cycle: BillingCycle
  purpose: 'new' | 'renew' | 'upgrade' | 'downgrade'
  gateway: string
  amount: number
  discount: number
  coupon_id: string | null
  panel_name: string | null
  panel_slug: string | null
  metadata: Record<string, any> | null
}

export type ActivationMode = 'paid' | 'trial' | 'comped'

export async function audit(
  admin: any,
  entry: {
    actorId?: string | null
    tenantId?: string | null
    action: string
    entity?: string
    entityId?: string
    after?: Record<string, unknown>
  },
): Promise<void> {
  const { error } = await admin.from('audit_logs').insert({
    actor_id: entry.actorId ?? null,
    tenant_id: entry.tenantId ?? null,
    action: entry.action,
    entity: entry.entity ?? null,
    entity_id: entry.entityId ?? null,
    after: entry.after ?? null,
  })
  if (error) console.error('audit_logs insert failed:', error.message)
}

/**
 * Insert in-app + email-outbox notifications, deduped by dedupe_key.
 * Email rows stay 'pending' until subscription-cron sends them with a
 * configured provider — they are never marked sent without sending.
 */
export async function notify(
  admin: any,
  n: {
    tenantId?: string | null
    userId?: string | null
    kind: string
    title: string
    body: string
    dedupeKey: string
  },
): Promise<void> {
  const rows = [
    {
      tenant_id: n.tenantId ?? null,
      user_id: n.userId ?? null,
      kind: n.kind,
      title: n.title,
      body: n.body,
      dedupe_key: n.dedupeKey,
      channel: 'in_app',
      status: 'pending',
    },
    {
      tenant_id: n.tenantId ?? null,
      user_id: n.userId ?? null,
      kind: n.kind,
      title: n.title,
      body: n.body,
      dedupe_key: `${n.dedupeKey}:email`,
      channel: 'email',
      status: 'pending',
    },
  ]
  const { error } = await admin
    .from('platform_notifications')
    .upsert(rows, { onConflict: 'dedupe_key', ignoreDuplicates: true })
  if (error) console.error('platform_notifications insert failed:', error.message)
}

async function ensureTenant(
  admin: any,
  session: CheckoutSessionRow,
  mode: ActivationMode,
): Promise<string> {
  if (session.tenant_id) return session.tenant_id

  const baseSlug =
    slugify(session.panel_slug || session.panel_name || '') ||
    `panel-${session.id.replace(/-/g, '').slice(0, 8)}`
  const name = session.panel_name?.trim() || baseSlug
  const status = mode === 'trial' ? 'trial' : 'active'

  // Idempotent by checkout session: if a previous (partial) run already
  // created the tenant and recorded it on the session, reuse it. The
  // session row is re-read because `session` may be stale.
  const { data: fresh } = await admin
    .from('billing_checkout_sessions')
    .select('tenant_id')
    .eq('id', session.id)
    .maybeSingle()
  if (fresh?.tenant_id) return fresh.tenant_id

  let slug = baseSlug
  for (let attempt = 0; attempt < 3; attempt++) {
    const { data: tenant, error } = await admin
      .from('tenants')
      .insert({ slug, name, status })
      .select('id')
      .single()
    if (!error && tenant) {
      await admin.from('tenant_settings').upsert(
        { tenant_id: tenant.id, brand_name: name },
        { onConflict: 'tenant_id', ignoreDuplicates: true },
      )
      await admin.from('tenant_memberships').upsert(
        { tenant_id: tenant.id, user_id: session.user_id, role: 'owner' },
        { onConflict: 'tenant_id,user_id', ignoreDuplicates: true },
      )
      await admin
        .from('billing_checkout_sessions')
        .update({ tenant_id: tenant.id, updated_at: new Date().toISOString() })
        .eq('id', session.id)
      return tenant.id
    }
    // Slug taken by another tenant: suffix with part of the session id.
    // (Checkout pre-checks the slug, so this is a race guard, not the norm.)
    if (error && (error.code === '23505' || /duplicate|unique/i.test(error.message))) {
      slug = `${baseSlug}-${session.id.replace(/-/g, '').slice(0, 6)}`
      continue
    }
    throw new Error(`tenant provisioning failed: ${error?.message ?? 'unknown'}`)
  }
  throw new Error('tenant provisioning failed: could not allocate a unique slug')
}

/**
 * Activate/extend the subscription for a checkout session.
 * - new: provision tenant (+settings +owner membership) and subscription.
 * - renew: extend from current_period_end when still in the future,
 *   otherwise from now. Plan/cycle become the purchased ones.
 * - upgrade/downgrade: plan/cycle change immediately; when checkout
 *   computed proration, metadata.keep_period_end preserves the original
 *   period end (only the remaining-time difference was charged).
 * - trial: status 'trial' until trial_ends_at; distinct from paid.
 * Idempotent: re-running for the same session reuses tenant/subscription
 * and recomputes the same period from the stored session metadata anchor
 * when present (metadata.activated_period_end), so webhook replays do not
 * extend the period twice. Callers must still dedupe via webhook_events.
 */
export async function provisionOrActivate(
  admin: any,
  session: CheckoutSessionRow,
  opts: { mode: ActivationMode; trialDays?: number; now?: Date },
): Promise<{ tenantId: string; subscriptionId: string; periodEnd: string }> {
  const now = opts.now ?? new Date()
  const tenantId = await ensureTenant(admin, session, opts.mode)

  // Target subscription: explicit id from checkout metadata, else latest
  // subscription of the tenant, else create.
  let subscription: any = null
  const targetId = session.metadata?.subscription_id
  if (targetId) {
    const { data } = await admin
      .from('subscriptions')
      .select('*')
      .eq('id', targetId)
      .eq('tenant_id', tenantId)
      .maybeSingle()
    subscription = data
  }
  if (!subscription) {
    const { data } = await admin
      .from('subscriptions')
      .select('*')
      .eq('tenant_id', tenantId)
      .order('created_at', { ascending: false })
      .limit(1)
      .maybeSingle()
    subscription = data
  }

  const anchorEnd: string | undefined = session.metadata?.activated_period_end
  let periodStart: Date
  let periodEnd: Date
  let trialEndsAt: string | null = null

  if (opts.mode === 'trial') {
    const days = Math.max(1, opts.trialDays ?? 0)
    periodStart = now
    periodEnd = new Date(now.getTime() + days * 24 * 60 * 60 * 1000)
    trialEndsAt = periodEnd.toISOString()
  } else if (anchorEnd) {
    // Replay of an already-activated session: keep the original period.
    periodEnd = new Date(anchorEnd)
    periodStart = subscription?.current_period_start
      ? new Date(subscription.current_period_start)
      : now
  } else if (
    (session.purpose === 'upgrade' || session.purpose === 'downgrade') &&
    session.metadata?.keep_period_end &&
    subscription?.current_period_start
  ) {
    // Prorated plan change: keep the original period, swap the plan.
    periodStart = new Date(subscription.current_period_start)
    periodEnd = new Date(session.metadata.keep_period_end)
  } else if (
    session.purpose === 'renew' &&
    subscription?.current_period_end &&
    new Date(subscription.current_period_end) > now &&
    ['active', 'trial', 'grace'].includes(subscription.status)
  ) {
    periodStart = new Date(subscription.current_period_end)
    periodEnd = addCycle(periodStart, session.cycle)
  } else {
    periodStart = now
    periodEnd = addCycle(now, session.cycle)
  }

  const fields: Record<string, unknown> = {
    tenant_id: tenantId,
    plan_id: session.plan_id,
    billing_cycle: session.cycle,
    status: opts.mode === 'trial' ? 'trial' : 'active',
    current_period_start: periodStart.toISOString(),
    current_period_end: periodEnd.toISOString(),
    trial_ends_at: trialEndsAt,
    grace_ends_at: null,
    cancelled_at: null,
    cancel_at_period_end: false,
    past_due_since: null,
    dunning_stage: 0,
    next_retry_at: null,
    updated_at: now.toISOString(),
  }

  let subscriptionId: string
  if (subscription) {
    const { error } = await admin
      .from('subscriptions')
      .update(fields)
      .eq('id', subscription.id)
    if (error) throw new Error(`subscription update failed: ${error.message}`)
    subscriptionId = subscription.id
  } else {
    const { data, error } = await admin
      .from('subscriptions')
      .insert(fields)
      .select('id')
      .single()
    if (error || !data) {
      throw new Error(`subscription create failed: ${error?.message ?? 'unknown'}`)
    }
    subscriptionId = data.id
  }

  // Phase 6: idempotent platform-subdomain provisioning on activation.
  // Best-effort by design: if the platform domain is not configured yet
  // (RENTAL_PLATFORM_DOMAIN unset) this is a no-op and the owner claims
  // the subdomain later from Rental Admin — activation never fails or
  // fakes a domain because of it.
  try {
    const { data: tenantRow } = await admin
      .from('tenants').select('id,slug').eq('id', tenantId).maybeSingle()
    if (tenantRow) {
      const domainRow = await ensureSubdomainDomain(admin, tenantRow)
      if (domainRow) {
        await audit(admin, {
          tenantId, action: 'domain.subdomain_provisioned',
          entity: 'domain', entityId: domainRow.id,
          after: { domain: domainRow.domain },
        })
      }
    }
  } catch (e) {
    console.error('subdomain provisioning failed:', (e as Error).message)
  }

  // Tenant status mirrors subscription (trial/active); never un-archive.
  await admin
    .from('tenants')
    .update({
      status: opts.mode === 'trial' ? 'trial' : 'active',
      updated_at: now.toISOString(),
    })
    .eq('id', tenantId)
    .is('archived_at', null)

  // Record the activation anchor so replays are no-ops for the period.
  if (opts.mode !== 'trial' && !anchorEnd) {
    await admin
      .from('billing_checkout_sessions')
      .update({
        tenant_id: tenantId,
        metadata: {
          ...(session.metadata ?? {}),
          subscription_id: subscriptionId,
          activated_period_end: periodEnd.toISOString(),
          activation_mode: opts.mode,
        },
        updated_at: now.toISOString(),
      })
      .eq('id', session.id)
  }

  return { tenantId, subscriptionId, periodEnd: periodEnd.toISOString() }
}
