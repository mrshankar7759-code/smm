// deno-lint-ignore-file no-explicit-any
// Phase 5: subscription lifecycle cron (rental SaaS billing).
//
// Auth (verify_jwt=false in config.toml, enforced here — same pattern as
// sync-order-status): service-role bearer, or x-cron-secret header matching
// CRON_SECRET. If CRON_SECRET is unset, only the service-role bearer works.
// User JWTs (even admin) are not accepted.
//
// Batches (each isolated; summary counts returned):
//   1. reminders    7/3/1 days before period/trial end -> notifications
//   2. period ended -> 7-day grace, or cancelled if cancel_at_period_end
//   3. grace ended  -> suspend subscription + tenant
//   4. suspended >30 days past grace end -> expire subscription + tenant
//   5. dunning      next_retry_at reached -> advance retry schedule +
//                   reminder (Phase 5 has no saved payment method/mandate,
//                   so there is NO auto-charge; the owner pays manually)
//   6. email outbox pending platform_notifications(channel=email) are sent
//                   ONLY if RESEND_API_KEY + BILLING_EMAIL_FROM are set;
//                   otherwise they stay 'pending' — never faked as sent
//   7. checkout     pending sessions past expires_at -> expired
//
// Idempotent: notification dedupe keys are per subscription+kind+period,
// and every transition is guarded by the current status, so re-running
// (or overlapping runs) cannot double-notify or double-transition.
//
// NOT ENABLED anywhere: scheduling (pg_cron on the VPS) is a deployment
// step in BILLING-GATEWAYS.md. Nothing here pretends the cron is running.

import {
  constantTimeEqual,
  createAdminClient,
  extractBearerToken,
  isServiceBearer,
} from '../_shared/auth.ts'
import { audit, notify } from '../_shared/billing-provision.ts'
import { createLogger, newRequestId } from '../_shared/logger.ts'

const GRACE_DAYS = 7
const EXPIRE_AFTER_SUSPENDED_DAYS = 30
const RETRY_DELAY_DAYS = [1, 3, 7]
const DAY_MS = 24 * 60 * 60 * 1000

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  })
}

function isAuthorized(req: Request): boolean {
  const token = extractBearerToken(req.headers.get('authorization'))
  if (isServiceBearer(token, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY'))) return true
  const cronSecret = Deno.env.get('CRON_SECRET')
  const presented = req.headers.get('x-cron-secret')
  if (!cronSecret || !presented) return false
  return constantTimeEqual(presented, cronSecret)
}

Deno.serve(async (req: Request) => {
  if (!isAuthorized(req)) return json({ success: false, error: 'Authorization required' }, 401)

  const log = createLogger('subscription-cron', { request_id: newRequestId() })
  const admin = createAdminClient()
  const now = new Date()
  const nowIso = now.toISOString()
  const summary: Record<string, unknown> = { success: true, ran_at: nowIso }

  const ownerCache = new Map<string, string | null>()
  async function ownerOf(tenantId: string): Promise<string | null> {
    if (ownerCache.has(tenantId)) return ownerCache.get(tenantId)!
    const { data } = await admin
      .from('tenant_memberships')
      .select('user_id')
      .eq('tenant_id', tenantId)
      .eq('role', 'owner')
      .order('created_at', { ascending: true })
      .limit(1)
      .maybeSingle()
    const owner = data?.user_id ?? null
    ownerCache.set(tenantId, owner)
    return owner
  }

  const batch = async (name: string, run: () => Promise<Record<string, unknown>>) => {
    try {
      summary[name] = await run()
    } catch (e) {
      log.error('batch_failed', { batch: name, error: e })
      summary[name] = { error: (e as Error).message }
    }
  }

  // ---- 1. Renewal / trial-end reminders (7/3/1 days) ----
  await batch('reminders', async () => {
    const horizon = new Date(now.getTime() + 7 * DAY_MS).toISOString()
    const { data: subs, error } = await admin
      .from('subscriptions')
      .select('*')
      .in('status', ['active', 'trial'])
      .not('current_period_end', 'is', null)
      .gt('current_period_end', nowIso)
      .lte('current_period_end', horizon)
      .limit(200)
    if (error) throw new Error(error.message)
    let sent = 0
    for (const sub of subs ?? []) {
      const end = new Date(sub.trial_ends_at || sub.current_period_end)
      const daysLeft = Math.ceil((end.getTime() - now.getTime()) / DAY_MS)
      const bucket = daysLeft <= 1 ? 1 : daysLeft <= 3 ? 3 : 7
      const isTrial = sub.status === 'trial'
      await notify(admin, {
        tenantId: sub.tenant_id,
        userId: await ownerOf(sub.tenant_id),
        kind: isTrial ? 'trial_ending' : 'renewal_reminder',
        title: isTrial ? 'Your trial is ending soon' : 'Subscription renewal coming up',
        body: isTrial
          ? `Your panel trial ends on ${end.toISOString()}. Subscribe to keep your panel running.`
          : `Your panel subscription renews/ends on ${end.toISOString()}. Please renew to avoid interruption.`,
        // One notification per bucket per period, however often cron runs.
        dedupeKey: `sub:${sub.id}:reminder_${bucket}d:${end.toISOString().slice(0, 10)}`,
      })
      await admin
        .from('subscriptions')
        .update({ last_reminder_at: nowIso })
        .eq('id', sub.id)
      sent++
    }
    return { checked: (subs ?? []).length, notified: sent }
  })

  // ---- 2. Period/trial ended -> grace (7d) or cancelled ----
  await batch('period_ended', async () => {
    const { data: subs, error } = await admin
      .from('subscriptions')
      .select('*')
      .in('status', ['active', 'trial'])
      .not('current_period_end', 'is', null)
      .lte('current_period_end', nowIso)
      .limit(200)
    if (error) throw new Error(error.message)
    let graced = 0
    let cancelled = 0
    for (const sub of subs ?? []) {
      const periodEnd = new Date(sub.current_period_end)
      if (sub.cancel_at_period_end) {
        await admin
          .from('subscriptions')
          .update({ status: 'cancelled', cancelled_at: nowIso, updated_at: nowIso })
          .eq('id', sub.id)
          .in('status', ['active', 'trial'])
        await admin
          .from('tenants')
          .update({ status: 'cancelled', updated_at: nowIso })
          .eq('id', sub.tenant_id)
          .is('archived_at', null)
        await audit(admin, {
          tenantId: sub.tenant_id,
          action: 'subscription.cancelled_at_period_end',
          entity: 'subscription',
          entityId: sub.id,
        })
        await notify(admin, {
          tenantId: sub.tenant_id,
          userId: await ownerOf(sub.tenant_id),
          kind: 'subscription_cancelled',
          title: 'Subscription cancelled',
          body: 'Your panel subscription has ended as scheduled.',
          dedupeKey: `sub:${sub.id}:cancelled:${periodEnd.toISOString().slice(0, 10)}`,
        })
        cancelled++
      } else {
        const graceEnd = new Date(periodEnd.getTime() + GRACE_DAYS * DAY_MS)
        await admin
          .from('subscriptions')
          .update({
            status: 'grace',
            past_due_since: sub.past_due_since ?? periodEnd.toISOString(),
            grace_ends_at: graceEnd.toISOString(),
            next_retry_at: sub.next_retry_at ?? nowIso,
            updated_at: nowIso,
          })
          .eq('id', sub.id)
          .in('status', ['active', 'trial'])
        await admin
          .from('tenants')
          .update({ status: 'grace', updated_at: nowIso })
          .eq('id', sub.tenant_id)
          .in('status', ['active', 'trial'])
        await audit(admin, {
          tenantId: sub.tenant_id,
          action: 'subscription.grace_started',
          entity: 'subscription',
          entityId: sub.id,
          after: { grace_ends_at: graceEnd.toISOString() },
        })
        await notify(admin, {
          tenantId: sub.tenant_id,
          userId: await ownerOf(sub.tenant_id),
          kind: 'grace_started',
          title: 'Subscription payment due',
          body: `Your subscription period has ended. Your panel stays up during a ${GRACE_DAYS}-day grace period (until ${graceEnd.toISOString()}) — please renew to avoid suspension.`,
          dedupeKey: `sub:${sub.id}:grace:${periodEnd.toISOString().slice(0, 10)}`,
        })
        graced++
      }
    }
    return { checked: (subs ?? []).length, graced, cancelled }
  })

  // ---- 3. Grace ended -> suspend ----
  await batch('grace_ended', async () => {
    const { data: subs, error } = await admin
      .from('subscriptions')
      .select('*')
      .in('status', ['grace', 'past_due'])
      .not('grace_ends_at', 'is', null)
      .lte('grace_ends_at', nowIso)
      .limit(200)
    if (error) throw new Error(error.message)
    let suspended = 0
    for (const sub of subs ?? []) {
      const { data: updated } = await admin
        .from('subscriptions')
        .update({ status: 'suspended', updated_at: nowIso })
        .eq('id', sub.id)
        .in('status', ['grace', 'past_due'])
        .select('id')
      if (!updated?.length) continue // another run transitioned it first
      await admin
        .from('tenants')
        .update({ status: 'suspended', updated_at: nowIso })
        .eq('id', sub.tenant_id)
        .is('archived_at', null)
      await audit(admin, {
        tenantId: sub.tenant_id,
        action: 'subscription.suspended',
        entity: 'subscription',
        entityId: sub.id,
        after: { grace_ends_at: sub.grace_ends_at },
      })
      await notify(admin, {
        tenantId: sub.tenant_id,
        userId: await ownerOf(sub.tenant_id),
        kind: 'subscription_suspended',
        title: 'Panel suspended',
        body: 'Your panel is suspended because the subscription was not renewed within the grace period. Renew to reactivate.',
        dedupeKey: `sub:${sub.id}:suspended:${String(sub.grace_ends_at).slice(0, 10)}`,
      })
      suspended++
    }
    return { checked: (subs ?? []).length, suspended }
  })

  // ---- 4. Suspended >30d past grace -> expire ----
  await batch('expire', async () => {
    const cutoff = new Date(now.getTime() - EXPIRE_AFTER_SUSPENDED_DAYS * DAY_MS).toISOString()
    const { data: subs, error } = await admin
      .from('subscriptions')
      .select('*')
      .eq('status', 'suspended')
      .limit(200)
    if (error) throw new Error(error.message)
    let expired = 0
    for (const sub of subs ?? []) {
      // Anchor: grace end when known (suspension happens at grace end),
      // else last update. No suspended_at column exists in Phase 5.
      const anchor = sub.grace_ends_at || sub.updated_at
      if (!anchor || new Date(anchor).toISOString() > cutoff) continue
      const { data: updated } = await admin
        .from('subscriptions')
        .update({ status: 'expired', updated_at: nowIso })
        .eq('id', sub.id)
        .eq('status', 'suspended')
        .select('id')
      if (!updated?.length) continue
      await admin
        .from('tenants')
        .update({ status: 'expired', updated_at: nowIso })
        .eq('id', sub.tenant_id)
        .is('archived_at', null)
      await audit(admin, {
        tenantId: sub.tenant_id,
        action: 'subscription.expired',
        entity: 'subscription',
        entityId: sub.id,
      })
      await notify(admin, {
        tenantId: sub.tenant_id,
        userId: await ownerOf(sub.tenant_id),
        kind: 'subscription_expired',
        title: 'Subscription expired',
        body: 'Your panel subscription has expired. Contact support or subscribe again to restart.',
        dedupeKey: `sub:${sub.id}:expired`,
      })
      expired++
    }
    return { checked: (subs ?? []).length, expired }
  })

  // ---- 5. Dunning retry schedule (reminder only, no auto-charge) ----
  await batch('dunning', async () => {
    const { data: subs, error } = await admin
      .from('subscriptions')
      .select('*')
      .in('status', ['past_due', 'grace'])
      .not('next_retry_at', 'is', null)
      .lte('next_retry_at', nowIso)
      .limit(200)
    if (error) throw new Error(error.message)
    let reminded = 0
    for (const sub of subs ?? []) {
      const stage = Math.min((sub.dunning_stage ?? 0) + 1, RETRY_DELAY_DAYS.length)
      await admin
        .from('subscriptions')
        .update({
          dunning_stage: stage,
          next_retry_at: new Date(
            now.getTime() + RETRY_DELAY_DAYS[stage - 1] * DAY_MS,
          ).toISOString(),
          last_reminder_at: nowIso,
          updated_at: nowIso,
        })
        .eq('id', sub.id)
      await notify(admin, {
        tenantId: sub.tenant_id,
        userId: await ownerOf(sub.tenant_id),
        kind: 'payment_retry_due',
        title: 'Please complete your subscription payment',
        body: 'Your subscription payment is still pending. Please renew now to keep your panel active.',
        dedupeKey: `sub:${sub.id}:retry:${nowIso.slice(0, 10)}`,
      })
      reminded++
    }
    return { checked: (subs ?? []).length, reminded }
  })

  // ---- 6. Email outbox (send only when a provider is configured) ----
  await batch('email_outbox', async () => {
    const resendKey = Deno.env.get('RESEND_API_KEY')
    const emailFrom = Deno.env.get('BILLING_EMAIL_FROM')
    const { data: pending, error } = await admin
      .from('platform_notifications')
      .select('*')
      .eq('channel', 'email')
      .eq('status', 'pending')
      .order('created_at', { ascending: true })
      .limit(50)
    if (error) throw new Error(error.message)
    if (!resendKey || !emailFrom) {
      // Honest pending: recorded, not sent, not marked sent.
      return {
        pending: (pending ?? []).length,
        sent: 0,
        not_configured: [
          ...(!resendKey ? ['RESEND_API_KEY'] : []),
          ...(!emailFrom ? ['BILLING_EMAIL_FROM'] : []),
        ],
      }
    }
    let sent = 0
    let failed = 0
    for (const note of pending ?? []) {
      let email: string | null = null
      if (note.user_id) {
        const { data } = await admin.auth.admin.getUserById(note.user_id)
        email = data?.user?.email ?? null
      }
      if (!email) {
        await admin
          .from('platform_notifications')
          .update({ status: 'failed' })
          .eq('id', note.id)
        failed++
        continue
      }
      const res = await fetch('https://api.resend.com/emails', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${resendKey}`,
        },
        body: JSON.stringify({
          from: emailFrom,
          to: [email],
          subject: note.title,
          text: note.body,
        }),
      })
      if (res.ok) {
        await admin
          .from('platform_notifications')
          .update({ status: 'sent', sent_at: nowIso })
          .eq('id', note.id)
        sent++
      } else {
        log.warn('email_send_failed', { notification_id: note.id, http_status: res.status })
        failed++ // stays pending for the next run
      }
    }
    return { pending: (pending ?? []).length, sent, failed }
  })

  // ---- 7. Expire stale pending checkout sessions ----
  await batch('checkout_expiry', async () => {
    const { data: expired, error } = await admin
      .from('billing_checkout_sessions')
      .update({ status: 'expired', updated_at: nowIso })
      .eq('status', 'pending')
      .lte('expires_at', nowIso)
      .select('id')
    if (error) throw new Error(error.message)
    return { expired: (expired ?? []).length }
  })

  log.info('done', { summary })
  return json(summary)
})
