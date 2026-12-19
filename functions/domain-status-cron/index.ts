// deno-lint-ignore-file no-explicit-any
// Domain/SSL re-check cron (rental SaaS) — ticks EVERY MINUTE.
//
// Auth (verify_jwt=false in config.toml, enforced here — same pattern as
// subscription-cron): service-role bearer, or x-cron-secret matching
// CRON_SECRET. User JWTs are not accepted.
//
// Cadence (isDomainCheckDue in _shared/domains.ts): the cron fires every
// minute (pg_cron 'rental-domain-status-cron' = '* * * * *', see
// DOMAIN-SETUP.md / rental-saas/vps/cron/), but each domain is only
// actually checked when due —
//   pending <2h old : every 1 min  (fresh domain activates ~1 min after
//                                   DNS appears; expected total 5-10 min
//                                   including propagation + SSL)
//   pending 2-24h   : every 5 min  (backoff, resolver-rate-safe)
//   pending >24h    : every 15 min
//   error (was live): every 2 min  (fast recovery when DNS is fixed)
//   active, SSL not yet active: every 1 min (SSL timeline stays fresh)
//   active + SSL ok : every 6h     (drift check only)
// Pending is a waiting state, never a failure: checks record 'pending',
// error_detail stays null, no audit 'failed' noise, no owner alerts.
// Only transitions notify: pending->active (activation), active->error
// (DNS broken), SSL renewal_due/expired/failed (deduped per day).
// Resolver outage (outcome 'unknown') keeps the previous status.
// Domains are never deleted; verified ownership is never revoked by a
// transient TXT lookup failure.

import {
  constantTimeEqual,
  createAdminClient,
  extractBearerToken,
  isServiceBearer,
} from '../_shared/auth.ts'
import { audit, notify } from '../_shared/billing-provision.ts'
import {
  domainConfigFromEnv,
  evaluateDomainDns,
  isDomainCheckDue,
  probeTls,
  recordDomainCheck,
} from '../_shared/domains.ts'
import { createLogger, newRequestId } from '../_shared/logger.ts'
import {
  decideDomainDnsAccess,
  decideExistingDomainServing,
  SUBSCRIPTION_SUSPENDED_REASON,
} from '../_shared/subscription-gate.ts'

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

const MAX_PER_RUN = 50
const CONCURRENCY = 5

Deno.serve(async (req: Request) => {
  if (!isAuthorized(req)) return json({ success: false, error: 'Authorization required' }, 401)
  const log = createLogger('domain-status-cron', { request_id: newRequestId() })
  const admin = createAdminClient()
  const cfg = domainConfigFromEnv()
  const now = new Date()
  const nowIso = now.toISOString()
  const today = nowIso.slice(0, 10)

  // Priority buckets so a backlog of healthy active domains can never
  // starve fresh pending ones (the old single limit-100 query did).
  const buckets = await Promise.all([
    admin.from('domains').select('*')
      .in('status', ['pending', 'error'])
      .order('last_checked_at', { ascending: true, nullsFirst: true }).limit(100),
    admin.from('domains').select('*')
      .eq('status', 'active').neq('ssl_status', 'active')
      .order('last_checked_at', { ascending: true, nullsFirst: true }).limit(50),
    admin.from('domains').select('*')
      .eq('status', 'active').eq('ssl_status', 'active')
      .order('last_checked_at', { ascending: true, nullsFirst: true }).limit(50),
    // Subscription-suspended domains: re-checked every tick so a renewal
    // restores the domain automatically (admin-disabled domains excluded).
    admin.from('domains').select('*')
      .eq('status', 'disabled').eq('disabled_reason', SUBSCRIPTION_SUSPENDED_REASON)
      .order('last_checked_at', { ascending: true, nullsFirst: true }).limit(50),
  ])
  const queryError = buckets.find((b) => b.error)?.error
  if (queryError) {
    // Pre-migration database: honest no-op, not a fake success report.
    log.error('domains query failed', { error: queryError.message })
    return json({ success: false, error: `domains query failed: ${queryError.message}` }, 503)
  }
  const seen = new Set<string>()
  const candidates = buckets.flatMap((b) => b.data ?? []).filter((d: any) => {
    if (seen.has(d.id)) return false
    seen.add(d.id)
    return true
  })
  const due = candidates.filter((d: any) =>
    isDomainCheckDue(d, now.getTime()) ||
    (d.status === 'disabled' && d.disabled_reason === SUBSCRIPTION_SUSPENDED_REASON))
  const batch = due.slice(0, MAX_PER_RUN)

  const ownerCache = new Map<string, string | null>()
  async function ownerOf(tenantId: string): Promise<string | null> {
    if (ownerCache.has(tenantId)) return ownerCache.get(tenantId)!
    const { data } = await admin.from('tenant_memberships')
      .select('user_id').eq('tenant_id', tenantId).eq('role', 'owner')
      .order('created_at', { ascending: true }).limit(1).maybeSingle()
    const owner = data?.user_id ?? null
    ownerCache.set(tenantId, owner)
    return owner
  }

  let checked = 0
  let activated = 0
  let broken = 0
  let sslAlerts = 0
  let subscriptionSuspended = 0
  const failures: string[] = []

  // Subscription gate cache (one tenant+subscription lookup per tenant).
  const gateCache = new Map<string, any>()
  async function gateInput(tenantId: string) {
    if (gateCache.has(tenantId)) return gateCache.get(tenantId)
    const [{ data: tenant }, { data: sub }] = await Promise.all([
      admin.from('tenants').select('status,is_default').eq('id', tenantId).maybeSingle(),
      admin.from('subscriptions')
        .select('status,current_period_end,trial_ends_at,grace_ends_at')
        .eq('tenant_id', tenantId)
        .order('created_at', { ascending: false }).limit(1).maybeSingle(),
    ])
    const input = {
      isDefaultTenant: !!tenant?.is_default,
      tenantStatus: tenant?.status ?? null,
      subscription: sub ?? null,
    }
    gateCache.set(tenantId, input)
    return input
  }

  async function checkOne(domain: any): Promise<void> {
    checked++
    const input = await gateInput(domain.tenant_id)
    const serving = decideExistingDomainServing(input)
    const dnsAccess = decideDomainDnsAccess(input)
    if (!serving.allowed) {
      // Suspended/expired/cancelled/no subscription: existing domain is
      // suspended too (never deleted; renewal restores it below).
      if (domain.status !== 'disabled') {
        await admin.from('domains').update({
          status: 'disabled', disabled_at: nowIso,
          disabled_reason: SUBSCRIPTION_SUSPENDED_REASON,
          last_checked_at: nowIso, updated_at: nowIso,
        }).eq('id', domain.id)
        subscriptionSuspended++
        await audit(admin, {
          tenantId: domain.tenant_id, action: 'domain.subscription_suspended',
          entity: 'domain', entityId: domain.id,
          after: { domain: domain.domain, reason: serving.reason, via: 'cron' },
        })
        await notify(admin, {
          tenantId: domain.tenant_id, userId: await ownerOf(domain.tenant_id),
          kind: 'domain_subscription_suspended',
          title: 'Domain suspended — subscription renew karo',
          body: `${domain.domain} subscription suspended hone ki wajah se band hai. Subscription renew karte hi domain apne aap wapas live ho jayega, DNS dobara nahi dalna padega.`,
          dedupeKey: `domain:${domain.id}:sub_suspended:${today}`,
        })
      }
      return
    }
    if (domain.status === 'disabled') {
      // Only subscription-suspended rows reach here (bucket filter).
      // Restore only on a trial/active subscription, then verify below.
      if (!dnsAccess.allowed) return
      const { data: reopened } = await admin.from('domains').update({
        status: 'pending', disabled_at: null, disabled_reason: null,
        updated_at: nowIso,
      }).eq('id', domain.id).select('*').single()
      if (!reopened) return
      domain = reopened
      await audit(admin, {
        tenantId: domain.tenant_id, action: 'domain.subscription_restored',
        entity: 'domain', entityId: domain.id,
        after: { domain: domain.domain, via: 'cron' },
      })
    }
    if (domain.kind === 'subdomain') {
      // Wildcard DNS is platform-operated; only SSL state can drift.
      const tls = await probeTls(domain.domain, domain.status === 'active')
      await admin.from('domains').update({
        dns_status: 'verified',
        ssl_status: tls.sslStatus,
        ssl_expires_at: tls.expiresAt ?? domain.ssl_expires_at ?? null,
        last_checked_at: nowIso,
        dns_checked_at: nowIso,
        ssl_checked_at: nowIso,
        updated_at: nowIso,
      }).eq('id', domain.id)
      await recordDomainCheck(admin, {
        domainId: domain.id, tenantId: domain.tenant_id, checkType: 'ssl',
        result: tls.reachable ? 'pass' : 'pending',
        detail: { summary: `subdomain ssl=${tls.sslStatus}`, error: tls.error },
      })
      return
    }

    const evaluation = await evaluateDomainDns({
      domain: domain.domain,
      token: domain.verification_token,
      cfg,
      previouslyVerified: !!domain.verified_at,
    })
    const wasActive = domain.status === 'active'
    // Grace: an already-live domain keeps serving, but a pending domain
    // does not newly activate until the subscription is renewed.
    const canActivate = evaluation.ownershipVerified && evaluation.routingVerified &&
      (wasActive ? serving.allowed : dnsAccess.allowed)
    // Resolver outage: keep previous status, just stamp the check so
    // backoff applies; next tick retries.
    const status = canActivate ? 'active'
      : evaluation.outcome === 'unknown' ? domain.status
      : wasActive ? 'error' : 'pending'

    let sslStatus = domain.ssl_status ?? 'pending'
    let sslExpiresAt = domain.ssl_expires_at ?? null
    if (status === 'active') {
      const tls = await probeTls(domain.domain, wasActive)
      sslStatus = !wasActive && tls.sslStatus === 'failed' ? 'provisioning' : tls.sslStatus
      sslExpiresAt = tls.expiresAt ?? sslExpiresAt
    } else if (status === 'pending') {
      sslStatus = 'pending'
    }

    const patch: any = {
      status,
      dns_status: evaluation.outcome === 'unknown' ? domain.dns_status : evaluation.dnsStatus,
      ssl_status: sslStatus,
      ssl_expires_at: sslExpiresAt,
      last_checked_at: nowIso,
      dns_checked_at: nowIso,
      ssl_checked_at: status === 'active' ? nowIso : domain.ssl_checked_at ?? null,
      // Pending != failed: error_detail only for a domain that WAS live
      // and broke. (Old cron set it for every pending domain, which read
      // as a red failure in Super Admin for normal propagation waits.)
      error_detail: status === 'error' ? evaluation.problems.join(' ') || null : null,
      updated_at: nowIso,
    }
    if (evaluation.ownershipVerified && !domain.verified_at) patch.verified_at = nowIso
    if (status === 'active' && !domain.activated_at) patch.activated_at = nowIso
    const { error: upErr } = await admin.from('domains')
      .update(patch).eq('id', domain.id)
    if (upErr) throw new Error(upErr.message)

    await recordDomainCheck(admin, {
      domainId: domain.id, tenantId: domain.tenant_id, checkType: 'full',
      result: canActivate ? 'pass'
        : evaluation.outcome === 'unknown' ? 'error'
        : status === 'error' ? 'fail' : 'pending',
      detail: {
        summary: canActivate
          ? 'Ownership + routing verified'
          : evaluation.outcome === 'unknown'
            ? 'DNS resolvers did not answer — will retry automatically'
            : `Waiting for DNS (${evaluation.outcome}): ${evaluation.problems.join(' ')}`,
        outcome: evaluation.outcome,
        dns_status: evaluation.dnsStatus, ssl_status: sslStatus,
        records: evaluation.records,
        observed: evaluation.observed,
        resolvers_ok: evaluation.resolversOk,
      },
    })

    if (status === 'active' && !wasActive) {
      activated++
      await audit(admin, {
        tenantId: domain.tenant_id, action: 'domain.activated',
        entity: 'domain', entityId: domain.id,
        after: { domain: domain.domain, via: 'cron' },
      })
      await notify(admin, {
        tenantId: domain.tenant_id, userId: await ownerOf(domain.tenant_id),
        kind: 'domain_activated',
        title: 'Your domain is active 🎉',
        body: `${domain.domain} verified ho gaya aur aapka panel wahan live hai. HTTPS (SSL) certificate automatic lag raha hai — kuch minutes mein https://${domain.domain} secure khulega.`,
        dedupeKey: `domain:${domain.id}:activated:${today}`,
      })
    }
    if (status === 'error' && wasActive) {
      broken++
      await audit(admin, {
        tenantId: domain.tenant_id, action: 'domain.dns_broken',
        entity: 'domain', entityId: domain.id,
        after: { domain: domain.domain, problems: evaluation.problems },
      })
      await notify(admin, {
        tenantId: domain.tenant_id, userId: await ownerOf(domain.tenant_id),
        kind: 'domain_problem',
        title: 'Domain DNS problem',
        body: `${domain.domain} stopped verifying: ${evaluation.problems.join(' ')} Fix: ${evaluation.fixes.join(' ')}`,
        dedupeKey: `domain:${domain.id}:problem:${today}`,
      })
    }
    if (status === 'active' && ['renewal_due', 'expired', 'failed'].includes(sslStatus)) {
      sslAlerts++
      await notify(admin, {
        tenantId: domain.tenant_id, userId: await ownerOf(domain.tenant_id),
        kind: 'domain_ssl_problem',
        title: 'SSL certificate needs attention',
        body: `SSL status for ${domain.domain} is ${sslStatus}${sslExpiresAt ? ` (expires ${sslExpiresAt})` : ''}. Certificates renew automatically on the platform; if this persists, contact support.`,
        dedupeKey: `domain:${domain.id}:ssl_${sslStatus}:${today}`,
      })
    }
  }

  // Bounded concurrency: 50 domains x ~9 parallel DoH lookups must not
  // become a resolver hammer or a 50x8s sequential timeout chain.
  const queue = [...batch]
  await Promise.all(
    Array.from({ length: Math.min(CONCURRENCY, queue.length) }, async () => {
      while (queue.length > 0) {
        const domain = queue.shift()!
        try {
          await checkOne(domain)
        } catch (e) {
          failures.push(`${domain.domain}: ${(e as Error).message}`)
          log.error('domain check failed', { domain: domain.domain, error: e })
        }
      }
    }),
  )

  return json({
    success: failures.length === 0,
    ran_at: nowIso,
    candidates: candidates.length,
    due: due.length,
    skipped_not_due: candidates.length - due.length,
    deferred_over_cap: Math.max(0, due.length - batch.length),
    checked,
    activated,
    broken,
    subscription_suspended: subscriptionSuspended,
    ssl_alerts: sslAlerts,
    failures,
  })
})
