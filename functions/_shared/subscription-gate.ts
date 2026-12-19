// Subscription gate for domain DNS access (owner directive 2026-12-14):
// domain add/verify (DNS access) ONLY while the tenant subscription is
// enabled/active — a free plan in 'active' counts. Trial counts while it
// is running. Grace/past_due: the EXISTING live domain keeps serving
// (panel stays up during grace), but no new domain add/verify/rotate/
// primary change until renewal. Suspended/expired/cancelled/no
// subscription: DNS access blocked and existing domains are suspended
// (domain-status-cron disables them with SUBSCRIPTION_SUSPENDED_REASON;
// renewal + cron/verify restores them — never deleted).
//
// Pure decision helpers, no I/O: unit-tested in
// src/features/rental/security/tenant-isolation.test.ts and mirrored in
// SQL by migration 0017 (resolve_tenant_by_host / domain_tls_allowed).
// The legacy default tenant (pre-rental panel, is_default) has no rental
// subscription and is exempt so its existing address never breaks.

export const SUBSCRIPTION_SUSPENDED_REASON = 'subscription_suspended'

export interface SubscriptionSnapshot {
  status: string
  current_period_end?: string | null
  trial_ends_at?: string | null
  grace_ends_at?: string | null
}

export interface DomainGateInput {
  isDefaultTenant?: boolean | null
  tenantStatus?: string | null
  subscription?: SubscriptionSnapshot | null
  nowMs?: number
}

export interface DomainGateDecision {
  allowed: boolean
  /** Machine-readable reason; 'ok' when allowed. */
  reason: string
  /** User-facing Hinglish message when blocked. */
  message: string | null
}

const BLOCKED_TENANT_STATUSES = ['suspended', 'cancelled', 'expired']

function past(iso: string | null | undefined, nowMs: number): boolean {
  if (!iso) return false
  const t = Date.parse(iso)
  return Number.isFinite(t) && t <= nowMs
}

const RENEW_HINT =
  'Subscription renew/active karo, phir domain add/verify turant chalega.'

/**
 * May this tenant use DNS access right now (add_custom, claim_subdomain,
 * verify, rotate_token, make_primary)? Server-side enforcement lives in
 * domain-verify; the Domains page mirrors this for its banner/buttons.
 */
export function decideDomainDnsAccess(
  input: DomainGateInput,
): DomainGateDecision {
  const nowMs = input.nowMs ?? Date.now()
  if (input.isDefaultTenant) return { allowed: true, reason: 'ok', message: null }

  const sub = input.subscription ?? null
  if (!sub) {
    return {
      allowed: false,
      reason: 'no_subscription',
      message:
        'Domain connect karne ke liye pehle subscription active karo (free plan bhi chalega). Bina active subscription ke DNS access band hai.',
    }
  }
  if (input.tenantStatus && BLOCKED_TENANT_STATUSES.includes(input.tenantStatus)) {
    return {
      allowed: false,
      reason: `tenant_${input.tenantStatus}`,
      message: `Aapka panel ${input.tenantStatus} hai, isliye domain add/verify band hai. ${RENEW_HINT}`,
    }
  }
  switch (sub.status) {
    case 'trial':
      if (past(sub.trial_ends_at, nowMs) || past(sub.current_period_end, nowMs)) {
        return {
          allowed: false,
          reason: 'trial_ended',
          message: `Trial khatam ho gaya hai, isliye domain add/verify band hai. ${RENEW_HINT}`,
        }
      }
      return { allowed: true, reason: 'ok', message: null }
    case 'active':
      // Free plan sits in 'active' with a future period end: allowed.
      // Period end already past but cron has not moved it to grace yet:
      // do not hand out fresh DNS access on an ended period.
      if (past(sub.current_period_end, nowMs)) {
        return {
          allowed: false,
          reason: 'period_ended',
          message: `Subscription period khatam ho gaya hai, isliye naya domain add/verify band hai. ${RENEW_HINT}`,
        }
      }
      return { allowed: true, reason: 'ok', message: null }
    case 'grace':
    case 'past_due':
      return {
        allowed: false,
        reason: 'grace',
        message:
          'Aap grace period mein ho: jo domain pehle se live hai wo chalta rahega, lekin naya domain add/verify subscription renew hone ke baad hi hoga. ' +
          RENEW_HINT,
      }
    case 'suspended':
      return {
        allowed: false,
        reason: 'suspended',
        message: `Subscription suspended hai, isliye domain bhi suspended hai aur DNS access band hai. ${RENEW_HINT}`,
      }
    case 'expired':
    case 'cancelled':
      return {
        allowed: false,
        reason: sub.status,
        message: `Subscription ${sub.status} hai, isliye domain add/verify band hai. ${RENEW_HINT}`,
      }
    default:
      return {
        allowed: false,
        reason: 'unknown_status',
        message: `Subscription status "${sub.status}" par DNS access band hai. ${RENEW_HINT}`,
      }
  }
}

/**
 * May an EXISTING active domain keep serving / (re)activate via cron?
 * Grace/past_due keep serving; suspended/expired/cancelled/no-subscription
 * suspend the domain. Status-based only (no period-end check) so a cron
 * lag never knocks a live panel offline — subscription-cron moves the
 * status, then this gate follows it.
 */
export function decideExistingDomainServing(
  input: DomainGateInput,
): DomainGateDecision {
  if (input.isDefaultTenant) return { allowed: true, reason: 'ok', message: null }
  const sub = input.subscription ?? null
  if (!sub) {
    return { allowed: false, reason: 'no_subscription', message: null }
  }
  if (input.tenantStatus && BLOCKED_TENANT_STATUSES.includes(input.tenantStatus)) {
    return { allowed: false, reason: `tenant_${input.tenantStatus}`, message: null }
  }
  if (['trial', 'active', 'grace', 'past_due'].includes(sub.status)) {
    return { allowed: true, reason: 'ok', message: null }
  }
  return { allowed: false, reason: sub.status, message: null }
}
