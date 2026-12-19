// deno-lint-ignore-file no-explicit-any
// Phase 6: domain management actions (rental SaaS).
//
// Auth: Supabase user JWT (verify_jwt stays ON in config.toml). Tenant is
// resolved server-side from the caller's tenant_memberships — a
// client-supplied tenant_id is only accepted when it matches a real
// membership with a managing role (owner/manager). Platform admin
// (user_roles 'admin', interim mapping) may run admin_* actions on any
// domain. Service-role callers are rejected here; cron has its own
// function (domain-status-cron).
//
// Actions: claim_subdomain, add_custom, verify, rotate_token,
// make_primary, remove, update_branding, admin_recheck, admin_suspend,
// admin_enable. DNS access (add/claim/verify/rotate/primary) requires a
// trial/active subscription (free active counts; grace blocks new
// add/verify, suspended suspends existing domains — see
// _shared/subscription-gate.ts). Every mutation is audit-logged; verify attempts are
// rate-limited via domain_checks history (manual clicks only;
// cron checks never eat the user's budget). A pending domain is a
// waiting state, not a failure: checks record 'pending', audit records
// domain.verify_pending, and the response carries per-record status. Activation of a custom domain
// requires TXT ownership + routing DNS verified in the same check
// (previously-verified ownership is honoured). Nothing here fakes DNS,
// SSL or registrar success.
//
// Env: RENTAL_PLATFORM_DOMAIN, RENTAL_DOMAIN_CNAME_TARGET,
// RENTAL_DOMAIN_APEX_IPS, RENTAL_DOMAIN_TXT_PREFIX,
// DOMAIN_SSL_STATUS_URL/SECRET (optional Caddy status sync).
// NOT deployed yet — VPS deployment step, see DOMAIN-SETUP.md.

import { createAdminClient, getCaller, isAdmin } from '../_shared/auth.ts'
import { audit, notify } from '../_shared/billing-provision.ts'
import {
  decideDomainDnsAccess,
  decideExistingDomainServing,
  SUBSCRIPTION_SUSPENDED_REASON,
} from '../_shared/subscription-gate.ts'
import {
  domainConfigFromEnv,
  ensureSubdomainDomain,
  evaluateDomainDns,
  newVerificationToken,
  normalizeDomain,
  PANEL_THEME_SLUGS,
  probeTls,
  recordDomainCheck,
  requiredRecords,
  validateSlug,
} from '../_shared/domains.ts'

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  })
}

const SETUP_PENDING =
  'Setup pending: rental domain migrations (0001–0005) are not applied to this database yet. Nothing was changed.'

function isMissingTable(error: any): boolean {
  const msg = (error?.message ?? '').toLowerCase()
  return error?.code === '42P01' || error?.code === 'PGRST205' ||
    msg.includes('does not exist') || msg.includes('could not find the table')
}

Deno.serve(async (req: Request) => {
  const admin = createAdminClient()
  const caller = await getCaller(req, admin)
  if (caller.kind !== 'user' || !caller.userId) {
    return json({ ok: false, error: 'Sign in required.' }, 401)
  }
  const userId = caller.userId
  const platformAdmin = await isAdmin(userId, admin)
  const cfg = domainConfigFromEnv()
  const nowIso = () => new Date().toISOString()

  let body: any
  try {
    body = await req.json()
  } catch {
    return json({ ok: false, error: 'Invalid JSON body.' }, 400)
  }
  const action = String(body.action ?? '')

  // Resolve caller's managing membership (owner/manager). A supplied
  // tenant_id must match one of these memberships — never trusted alone.
  async function resolveTenant(): Promise<
    { tenantId: string; role: string } | { error: string; status: number }
  > {
    const { data, error } = await admin
      .from('tenant_memberships')
      .select('tenant_id,role,created_at')
      .eq('user_id', userId)
      .in('role', ['owner', 'manager'])
      .order('created_at', { ascending: true })
    if (error) {
      if (isMissingTable(error)) return { error: SETUP_PENDING, status: 503 }
      return { error: 'Could not resolve your rental panel.', status: 500 }
    }
    const rows = data ?? []
    if (rows.length === 0) {
      return { error: 'Your account does not manage any rental panel.', status: 403 }
    }
    if (body.tenant_id) {
      const match = rows.find((r: any) => r.tenant_id === body.tenant_id)
      if (!match) return { error: 'You do not manage that rental panel.', status: 403 }
      return { tenantId: match.tenant_id, role: match.role }
    }
    return { tenantId: rows[0].tenant_id, role: rows[0].role }
  }

  /**
   * Subscription gate (owner directive): DNS access — add_custom,
   * claim_subdomain, verify, rotate_token, make_primary — only while the
   * subscription is trial/active (free active counts). Grace keeps the
   * existing live domain serving but blocks new add/verify; suspended/
   * expired/cancelled/no-subscription blocks everything DNS. `remove`
   * stays allowed (cleanup) and branding is not DNS access.
   */
  async function loadGateInput(tenantId: string) {
    const { data: tenant } = await admin
      .from('tenants').select('id,slug,status,is_default').eq('id', tenantId).maybeSingle()
    const { data: sub } = await admin
      .from('subscriptions')
      .select('status,current_period_end,trial_ends_at,grace_ends_at')
      .eq('tenant_id', tenantId)
      .order('created_at', { ascending: false }).limit(1).maybeSingle()
    return {
      tenant,
      input: {
        isDefaultTenant: !!tenant?.is_default,
        tenantStatus: tenant?.status ?? null,
        subscription: sub ?? null,
      },
    }
  }

  async function dnsGate(tenantId: string) {
    const { tenant, input } = await loadGateInput(tenantId)
    if (!tenant) return { error: 'Rental panel not found.', status: 404 }
    const decision = decideDomainDnsAccess(input)
    if (!decision.allowed) {
      return {
        error: decision.message ?? 'Subscription active nahi hai — DNS access band hai.',
        status: 403,
        reason: decision.reason,
      }
    }
    return { tenant }
  }

  async function planGate(tenantId: string, kind: 'subdomain' | 'custom') {
    const { data: tenant } = await admin
      .from('tenants').select('id,slug,status,feature_overrides').eq('id', tenantId).maybeSingle()
    if (!tenant) return { error: 'Rental panel not found.', status: 404 }
    const { data: sub } = await admin
      .from('subscriptions').select('plan_id,status').eq('tenant_id', tenantId)
      .order('created_at', { ascending: false }).limit(1).maybeSingle()
    let plan: any = null
    if (sub?.plan_id) {
      const { data } = await admin
        .from('rental_plans').select('max_domains,custom_domain,allowed_themes')
        .eq('id', sub.plan_id).maybeSingle()
      plan = data
    }
    const { data: domains } = await admin
      .from('domains').select('id').eq('tenant_id', tenantId)
    const count = (domains ?? []).length
    const customAllowed =
      tenant.feature_overrides?.custom_domain ?? plan?.custom_domain ?? false
    if (kind === 'custom' && !customAllowed) {
      return {
        error: 'Your plan does not include custom domains. Upgrade to connect your own domain; your platform subdomain keeps working.',
        status: 403, tenant, plan,
      }
    }
    if (plan?.max_domains != null && count >= plan.max_domains) {
      return {
        error: `Your plan allows ${plan.max_domains} domain(s). Remove a domain or upgrade your plan.`,
        status: 403, tenant, plan,
      }
    }
    return { tenant, plan }
  }

  async function loadDomain(domainId: string, tenantId?: string) {
    let q = admin.from('domains').select('*').eq('id', domainId)
    if (tenantId) q = q.eq('tenant_id', tenantId)
    const { data, error } = await q.maybeSingle()
    if (error && isMissingTable(error)) return { setupPending: true as const }
    return { domain: data ?? null }
  }

  /** Run DNS (+TLS when activating) verification and persist the state. */
  async function runVerification(domain: any, checkedBy: string) {
    // Existing-domain serving gate: a suspended/expired/cancelled (or
    // missing) subscription suspends the domain itself, whichever path
    // re-checks it (manual verify, admin recheck, cron). Grace keeps
    // serving. Renewal clears a subscription_suspended disable below.
    const { input: gateInput } = await loadGateInput(domain.tenant_id)
    const serving = decideExistingDomainServing(gateInput)
    if (!serving.allowed && domain.status !== 'disabled') {
      const { data: suspended } = await admin.from('domains').update({
        status: 'disabled',
        disabled_at: nowIso(),
        disabled_reason: SUBSCRIPTION_SUSPENDED_REASON,
        updated_at: nowIso(),
      }).eq('id', domain.id).select('*').single()
      await audit(admin, {
        actorId: checkedBy, tenantId: domain.tenant_id,
        action: 'domain.subscription_suspended',
        entity: 'domain', entityId: domain.id,
        after: { domain: domain.domain, reason: serving.reason },
      })
      return {
        domain: suspended ?? domain, outcome: 'wrong',
        problems: ['Subscription suspended hai — domain bhi suspended hai. Renew karte hi domain wapas live ho jayega.'],
        fixes: [], guidance: undefined, recordStatuses: undefined,
        records: undefined,
      }
    }
    if (
      serving.allowed && domain.status === 'disabled' &&
      domain.disabled_reason === SUBSCRIPTION_SUSPENDED_REASON &&
      decideDomainDnsAccess(gateInput).allowed
    ) {
      // Renewed after a subscription suspension: un-disable and fall
      // through to normal verification so the domain reactivates.
      const { data: reopened } = await admin.from('domains').update({
        status: 'pending', disabled_at: null, disabled_reason: null,
        updated_at: nowIso(),
      }).eq('id', domain.id).select('*').single()
      if (reopened) domain = reopened
    }
    if (domain.kind === 'subdomain') {
      const updated = await admin.from('domains').update({
        status: domain.status === 'disabled' ? 'disabled' : 'active',
        dns_status: 'verified',
        last_checked_at: nowIso(),
        dns_checked_at: nowIso(),
        error_detail: null,
        updated_at: nowIso(),
      }).eq('id', domain.id).select('*').single()
      await recordDomainCheck(admin, {
        domainId: domain.id, tenantId: domain.tenant_id, checkType: 'full',
        result: 'pass', detail: { summary: 'Platform subdomain (wildcard DNS)' },
        checkedBy,
      })
      return { domain: updated.data ?? domain, problems: [], fixes: [] }
    }

    // Rate limit MANUAL clicks only: 30 / 15 min / domain. Cron checks
    // (checked_by null) and the old 30s page auto-poll used to burn this
    // budget, so a real click after ~5 minutes got a scary 429 even
    // though nothing was wrong. Backend cron now re-checks every minute,
    // so the page no longer auto-clicks verify at all.
    const since = new Date(Date.now() - 15 * 60 * 1000).toISOString()
    const { data: recent } = await admin
      .from('domain_checks').select('id').eq('domain_id', domain.id)
      .not('checked_by', 'is', null)
      .gte('created_at', since)
    if ((recent ?? []).length >= 30) {
      return {
        rateLimited: true,
        error: 'Bahut zyada Verify clicks ho gaye. Fikr mat karo — hum har minute khud check kar rahe hain, records dikhte hi domain apne aap live ho jayega. 15 minute baad dobara try kar sakte ho.',
      }
    }

    const evaluation = await evaluateDomainDns({
      domain: domain.domain,
      token: domain.verification_token,
      cfg,
      previouslyVerified: !!domain.verified_at,
    })
    const canActivate =
      serving.allowed &&
      domain.status !== 'disabled' &&
      evaluation.ownershipVerified &&
      evaluation.routingVerified
    const wasActive = domain.status === 'active'
    // Resolver outage ('unknown') must not knock a live domain to error
    // or mark a pending one failed — keep the previous status, retry in
    // a minute via cron.
    const status = canActivate ? 'active'
      : evaluation.outcome === 'unknown' ? domain.status
      : wasActive ? 'error'
      : domain.status === 'disabled' ? 'disabled' : 'pending'

    let sslStatus = domain.ssl_status ?? 'pending'
    let sslExpiresAt = domain.ssl_expires_at ?? null
    if (status === 'active') {
      const tls = await probeTls(domain.domain, wasActive)
      // Just activated + cert not issued yet = provisioning, never failed.
      sslStatus = !wasActive && tls.sslStatus === 'failed' ? 'provisioning' : tls.sslStatus
      sslExpiresAt = tls.expiresAt ?? sslExpiresAt
    } else if (status === 'pending') {
      sslStatus = 'pending'
    }
    // status 'error' keeps the previous ssl_status (cert may still exist).

    const patch: any = {
      status,
      dns_status: evaluation.outcome === 'unknown' ? domain.dns_status : evaluation.dnsStatus,
      ssl_status: sslStatus,
      ssl_expires_at: sslExpiresAt,
      last_checked_at: nowIso(),
      dns_checked_at: nowIso(),
      ssl_checked_at: status === 'active' ? nowIso() : domain.ssl_checked_at ?? null,
      // Pending (records not added / still propagating) is a normal
      // waiting state, not an error — keep error_detail empty so the UI
      // stays friendly/neutral. Only a previously-live domain that broke
      // carries error_detail.
      error_detail: status === 'error' ? evaluation.problems.join(' ') || null : null,
      updated_at: nowIso(),
    }
    if (evaluation.ownershipVerified && !domain.verified_at) {
      patch.verified_at = nowIso()
    }
    if (status === 'active' && !domain.activated_at) patch.activated_at = nowIso()

    const { data: updated, error } = await admin
      .from('domains').update(patch).eq('id', domain.id).select('*').single()
    if (error) throw new Error(error.message)
    await recordDomainCheck(admin, {
      domainId: domain.id, tenantId: domain.tenant_id, checkType: 'full',
      // Pending is recorded as 'pending', never 'fail' (migration 0015).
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
        dns_status: evaluation.dnsStatus,
        ssl_status: sslStatus,
        records: evaluation.records,
        observed: evaluation.observed,
        resolvers_ok: evaluation.resolversOk,
      },
      checkedBy,
    })
    await audit(admin, {
      actorId: checkedBy, tenantId: domain.tenant_id,
      action: canActivate ? 'domain.activated'
        : status === 'error' ? 'domain.dns_broken'
        : 'domain.verify_pending',
      entity: 'domain', entityId: domain.id,
      after: {
        domain: domain.domain, status, outcome: evaluation.outcome,
        dns_status: evaluation.dnsStatus, ssl_status: sslStatus,
        records: evaluation.records.map((r) => `${r.type} ${r.host}: ${r.status}`),
      },
    })
    if (status === 'active' && !wasActive) {
      // Activation notification also on the click path (previously only
      // cron notified, so click-activated users heard nothing). Same
      // dedupe key as cron so the two paths never double-notify.
      const { data: owner } = await admin.from('tenant_memberships')
        .select('user_id').eq('tenant_id', domain.tenant_id).eq('role', 'owner')
        .order('created_at', { ascending: true }).limit(1).maybeSingle()
      await notify(admin, {
        tenantId: domain.tenant_id, userId: owner?.user_id ?? checkedBy,
        kind: 'domain_activated',
        title: 'Your domain is active 🎉',
        body: `${domain.domain} verified ho gaya aur aapka panel wahan live hai. HTTPS (SSL) certificate automatic lag raha hai — kuch minutes mein https://${domain.domain} secure khulega.`,
        dedupeKey: `domain:${domain.id}:activated:${nowIso().slice(0, 10)}`,
      })
    }
    return {
      domain: updated,
      outcome: evaluation.outcome,
      problems: evaluation.problems,
      fixes: evaluation.fixes,
      guidance: evaluation.guidance,
      recordStatuses: evaluation.records,
      records: requiredRecords(domain.domain, domain.verification_token, cfg),
    }
  }

  try {
    /* ---------------- tenant actions ---------------- */
    if (action === 'claim_subdomain') {
      const resolved = await resolveTenant()
      if ('error' in resolved) return json({ ok: false, error: resolved.error, setupPending: resolved.status === 503 }, resolved.status)
      // New claim = DNS access: subscription must be trial/active. An
      // already-claimed subdomain is returned idempotently even in grace.
      const claimGate = await dnsGate(resolved.tenantId)
      if (claimGate.error) {
        const { data: existingSub } = await admin.from('domains').select('*')
          .eq('tenant_id', resolved.tenantId).eq('kind', 'subdomain').maybeSingle()
        if (existingSub) return json({ ok: true, domain: existingSub, alreadyExists: true })
        return json({ ok: false, error: claimGate.error, reason: claimGate.reason }, claimGate.status)
      }
      if (!cfg.platformDomain) {
        return json({ ok: false, setupPending: true, error: 'Platform domain is not configured yet (RENTAL_PLATFORM_DOMAIN). Subdomains cannot be claimed until the platform owner publishes it.' }, 503)
      }
      const gate = await planGate(resolved.tenantId, 'subdomain')
      if (gate.error && gate.status !== 403) return json({ ok: false, error: gate.error }, gate.status)
      // Existing subdomain row: idempotent, plan limit does not block re-claim.
      const slug = gate.tenant.slug
      if (!validateSlug(slug).ok) {
        return json({ ok: false, error: `Panel slug "${slug}" cannot be used as a subdomain (reserved/invalid). Contact support to rename the panel slug.` }, 400)
      }
      const row = await ensureSubdomainDomain(admin, gate.tenant, cfg)
      if (!row) {
        return json({ ok: false, error: 'That subdomain is already connected to another panel, or provisioning failed. Contact support.' }, 409)
      }
      await audit(admin, {
        actorId: userId, tenantId: resolved.tenantId, action: 'domain.subdomain_claimed',
        entity: 'domain', entityId: row.id, after: { domain: row.domain },
      })
      return json({ ok: true, domain: row })
    }

    if (action === 'add_custom') {
      const resolved = await resolveTenant()
      if ('error' in resolved) return json({ ok: false, error: resolved.error, setupPending: resolved.status === 503 }, resolved.status)
      // Subscription gate BEFORE the already-exists path, so a blocked
      // tenant does not get fresh DNS records/token handed back.
      const addGate = await dnsGate(resolved.tenantId)
      if (addGate.error) return json({ ok: false, error: addGate.error, reason: addGate.reason }, addGate.status)
      const n = normalizeDomain(String(body.domain ?? ''))
      if (!n.ok) return json({ ok: false, error: n.error }, 400)
      if (cfg.platformDomain && (n.domain === cfg.platformDomain || n.domain.endsWith(`.${cfg.platformDomain}`))) {
        return json({ ok: false, error: 'That is a platform subdomain — claim it with the subdomain option instead.' }, 400)
      }
      const { data: existing, error: exErr } = await admin
        .from('domains').select('*').eq('domain', n.domain).maybeSingle()
      if (exErr && isMissingTable(exErr)) return json({ ok: false, setupPending: true, error: SETUP_PENDING }, 503)
      if (existing) {
        if (existing.tenant_id === resolved.tenantId) {
          return json({
            ok: true, alreadyExists: true, domain: existing,
            message: 'Ye domain pehle se added hai — records neeche hain, duplicate nahi banega.',
            records: requiredRecords(existing.domain, existing.verification_token, cfg),
          })
        }
        // Generic conflict: never reveal the owning tenant.
        return json({ ok: false, error: 'This domain is already connected to a panel. If it is yours, remove it from the other panel first or contact support.' }, 409)
      }
      const gate = await planGate(resolved.tenantId, 'custom')
      if (gate.error) return json({ ok: false, error: gate.error }, gate.status)
      const token = newVerificationToken()
      const { data: created, error } = await admin.from('domains').insert({
        tenant_id: resolved.tenantId,
        domain: n.domain,
        kind: 'custom',
        verification_token: token,
        verification_expires_at: new Date(Date.now() + 30 * 24 * 3600 * 1000).toISOString(),
        dns_status: 'pending',
        ssl_status: 'pending',
        status: 'pending',
        is_primary: false,
      }).select('*').single()
      if (error) {
        if (error.code === '23505') {
          return json({ ok: false, error: 'This domain is already connected to a panel.' }, 409)
        }
        if (isMissingTable(error)) return json({ ok: false, setupPending: true, error: SETUP_PENDING }, 503)
        throw new Error(error.message)
      }
      await audit(admin, {
        actorId: userId, tenantId: resolved.tenantId, action: 'domain.added',
        entity: 'domain', entityId: created.id, after: { domain: created.domain, kind: 'custom' },
      })
      return json({
        ok: true, domain: created,
        records: requiredRecords(created.domain, token, cfg),
      })
    }

    if (action === 'update_branding') {
      const resolved = await resolveTenant()
      if ('error' in resolved) return json({ ok: false, error: resolved.error, setupPending: resolved.status === 503 }, resolved.status)
      const gate = await planGate(resolved.tenantId, 'subdomain')
      const settingsPatch: any = { tenant_id: resolved.tenantId, updated_at: nowIso() }
      if (typeof body.brand_name === 'string') {
        const name = body.brand_name.trim().slice(0, 80)
        if (!name) return json({ ok: false, error: 'Business name cannot be empty.' }, 400)
        settingsPatch.brand_name = name
      }
      const validImage = (v: string) =>
        /^https:\/\/\S{1,500}$/i.test(v) ||
        (/^data:image\/(png|jpeg|webp|svg\+xml|x-icon|vnd\.microsoft\.icon);base64,[a-z0-9+/=]+$/i.test(v) && v.length <= 210000)
      if (body.logo_url !== undefined) {
        const logo = body.logo_url === null ? null : String(body.logo_url).trim()
        if (logo && !validImage(logo)) {
          return json({ ok: false, error: 'Logo must be an https URL or a small uploaded image (max ~150KB).' }, 400)
        }
        settingsPatch.logo_url = logo || null
      }
      // Branding extras live in settings jsonb (tagline/favicon/colours).
      const brandingKeys = ['tagline', 'favicon_url', 'primary_color', 'accent_color'] as const
      if (brandingKeys.some((k) => body[k] !== undefined)) {
        const { data: existing } = await admin.from('tenant_settings')
          .select('settings').eq('tenant_id', resolved.tenantId).maybeSingle()
        const merged: Record<string, unknown> = { ...((existing?.settings as Record<string, unknown>) ?? {}) }
        if (body.tagline !== undefined) merged.tagline = String(body.tagline ?? '').trim().slice(0, 120) || null
        if (body.favicon_url !== undefined) {
          const fav = body.favicon_url === null ? null : String(body.favicon_url).trim()
          if (fav && !validImage(fav)) return json({ ok: false, error: 'Favicon must be an https URL or a small uploaded image (max ~150KB).' }, 400)
          merged.favicon_url = fav || null
        }
        for (const k of ['primary_color', 'accent_color'] as const) {
          if (body[k] !== undefined) {
            const c = body[k] === null ? null : String(body[k]).trim()
            if (c && !/^#[0-9a-f]{6}$/i.test(c)) return json({ ok: false, error: 'Colour must be a hex value like #2563eb.' }, 400)
            merged[k] = c || null
          }
        }
        settingsPatch.settings = merged
      }
      if (Object.keys(settingsPatch).length > 2) {
        const { error } = await admin.from('tenant_settings')
          .upsert(settingsPatch, { onConflict: 'tenant_id' })
        if (error) {
          if (isMissingTable(error)) return json({ ok: false, setupPending: true, error: SETUP_PENDING }, 503)
          throw new Error(error.message)
        }
      }
      if (typeof body.theme_slug === 'string' && body.theme_slug) {
        const slug = body.theme_slug.trim().toLowerCase()
        if (!PANEL_THEME_SLUGS.includes(slug)) {
          return json({ ok: false, error: 'Unknown theme. Choose one of the existing panel themes.' }, 400)
        }
        const allowed = gate.plan?.allowed_themes
        if (Array.isArray(allowed) && allowed.length > 0 && !allowed.includes(slug)) {
          return json({ ok: false, error: `Your plan does not include the ${slug} theme.` }, 403)
        }
        const { error } = await admin.from('tenants')
          .update({ theme_slug: slug, updated_at: nowIso() })
          .eq('id', resolved.tenantId)
        if (error) throw new Error(error.message)
      }
      await audit(admin, {
        actorId: userId, tenantId: resolved.tenantId, action: 'tenant.branding_updated',
        entity: 'tenant', entityId: resolved.tenantId,
        after: {
          brand_name: settingsPatch.brand_name ?? undefined,
          theme_slug: body.theme_slug ?? undefined,
        },
      })
      return json({ ok: true })
    }

    /* -------- domain-scoped tenant actions -------- */
    const tenantDomainActions = ['verify', 'rotate_token', 'make_primary', 'remove']
    if (tenantDomainActions.includes(action)) {
      const resolved = await resolveTenant()
      if ('error' in resolved) return json({ ok: false, error: resolved.error, setupPending: resolved.status === 503 }, resolved.status)
      const loaded = await loadDomain(String(body.domain_id ?? ''), resolved.tenantId)
      if ('setupPending' in loaded) return json({ ok: false, setupPending: true, error: SETUP_PENDING }, 503)
      const domain = loaded.domain
      if (!domain) return json({ ok: false, error: 'Domain not found in your panel.' }, 404)

      // verify/rotate_token/make_primary are DNS access: subscription
      // must be trial/active. `remove` is cleanup and stays allowed.
      if (action !== 'remove') {
        const gate = await dnsGate(resolved.tenantId)
        if (gate.error) return json({ ok: false, error: gate.error, reason: gate.reason }, gate.status)
      }

      if (action === 'verify') {
        const result: any = await runVerification(domain, userId)
        if (result.rateLimited) return json({ ok: false, error: result.error }, 429)
        const isActive = result.domain?.status === 'active'
        return json({
          ok: true,
          pending: !isActive,
          outcome: result.outcome,
          domain: result.domain,
          records: result.records,
          record_statuses: result.recordStatuses,
          problems: result.problems,
          fixes: result.fixes,
          guidance: result.guidance,
          message: isActive
            ? 'Domain verify ho gaya — panel live hai 🎉 HTTPS (SSL) automatic lag raha hai, kuch minutes mein secure ho jayega.'
            : result.outcome === 'wrong'
              ? 'Ek record galat jagah point kar raha hai — neeche per-record status mein dekho kaunsa, use theek karo. Hum har minute khud bhi check kar rahe hain.'
              : result.outcome === 'unknown'
                ? 'DNS check abhi answer nahi de raha — ye aapki galti nahi hai. Hum ek minute mein dobara check karenge.'
                : 'Records abhi propagate ho rahe hain — ye normal hai, fail nahi hua. Aam taur par 5–10 minute lagte hain. Hum har minute khud check karte hain; records dikhte hi panel apne aap live ho jayega, page band karke ja sakte ho.',
        })
      }
      if (action === 'rotate_token') {
        if (domain.kind !== 'custom') return json({ ok: false, error: 'Only custom domains have verification tokens.' }, 400)
        if (domain.verified_at) return json({ ok: false, error: 'Ownership is already verified; token rotation is not needed.' }, 400)
        const token = newVerificationToken()
        const { data: updated, error } = await admin.from('domains').update({
          verification_token: token,
          verification_expires_at: new Date(Date.now() + 30 * 24 * 3600 * 1000).toISOString(),
          updated_at: nowIso(),
        }).eq('id', domain.id).select('*').single()
        if (error) throw new Error(error.message)
        await audit(admin, {
          actorId: userId, tenantId: resolved.tenantId, action: 'domain.token_rotated',
          entity: 'domain', entityId: domain.id, after: { domain: domain.domain },
        })
        return json({ ok: true, domain: updated, records: requiredRecords(domain.domain, token, cfg) })
      }
      if (action === 'make_primary') {
        if (domain.status !== 'active') {
          return json({ ok: false, error: 'Only an active domain can be primary. Verify it first.' }, 400)
        }
        await admin.from('domains').update({ is_primary: false, updated_at: nowIso() })
          .eq('tenant_id', resolved.tenantId).eq('is_primary', true)
        const { data: updated, error } = await admin.from('domains')
          .update({ is_primary: true, updated_at: nowIso() })
          .eq('id', domain.id).select('*').single()
        if (error) throw new Error(error.message)
        await audit(admin, {
          actorId: userId, tenantId: resolved.tenantId, action: 'domain.primary_changed',
          entity: 'domain', entityId: domain.id, after: { domain: domain.domain },
        })
        return json({ ok: true, domain: updated })
      }
      if (action === 'remove') {
        const { data: all } = await admin.from('domains')
          .select('id,status,is_primary,kind').eq('tenant_id', resolved.tenantId)
        const otherActive = (all ?? []).some((d: any) => d.id !== domain.id && d.status === 'active')
        if ((domain.is_primary || domain.kind === 'subdomain') && !otherActive) {
          return json({
            ok: false,
            error: 'This is your only active panel address. Activate another domain first so your panel stays reachable.',
          }, 400)
        }
        const { error } = await admin.from('domains').delete().eq('id', domain.id)
        if (error) throw new Error(error.message)
        await audit(admin, {
          actorId: userId, tenantId: resolved.tenantId, action: 'domain.removed',
          entity: 'domain', entityId: domain.id, after: { domain: domain.domain },
        })
        return json({ ok: true })
      }
    }

    /* ---------------- platform admin actions ---------------- */
    if (action.startsWith('admin_')) {
      if (!platformAdmin) return json({ ok: false, error: 'Platform admin only.' }, 403)
      const loaded = await loadDomain(String(body.domain_id ?? ''))
      if ('setupPending' in loaded) return json({ ok: false, setupPending: true, error: SETUP_PENDING }, 503)
      const domain = loaded.domain
      if (!domain) return json({ ok: false, error: 'Domain not found.' }, 404)

      if (action === 'admin_recheck') {
        const result: any = await runVerification(domain, userId)
        if (result.rateLimited) return json({ ok: false, error: result.error }, 429)
        return json({ ok: true, domain: result.domain, outcome: result.outcome, record_statuses: result.recordStatuses, problems: result.problems, fixes: result.fixes, guidance: result.guidance })
      }
      if (action === 'admin_suspend') {
        const reason = String(body.reason ?? '').trim().slice(0, 300)
        if (!reason) return json({ ok: false, error: 'A suspension reason is required (audit-logged).' }, 400)
        const { data: updated, error } = await admin.from('domains').update({
          status: 'disabled', disabled_at: nowIso(), disabled_reason: reason,
          updated_at: nowIso(),
        }).eq('id', domain.id).select('*').single()
        if (error) throw new Error(error.message)
        await audit(admin, {
          actorId: userId, tenantId: domain.tenant_id, action: 'domain.suspended',
          entity: 'domain', entityId: domain.id, after: { domain: domain.domain, reason },
        })
        return json({ ok: true, domain: updated })
      }
      if (action === 'admin_enable') {
        const { data: updated, error } = await admin.from('domains').update({
          status: 'pending', disabled_at: null, disabled_reason: null,
          updated_at: nowIso(),
        }).eq('id', domain.id).select('*').single()
        if (error) throw new Error(error.message)
        await audit(admin, {
          actorId: userId, tenantId: domain.tenant_id, action: 'domain.enabled',
          entity: 'domain', entityId: domain.id, after: { domain: domain.domain },
        })
        // Re-verify immediately; activation still requires DNS truth.
        const result: any = await runVerification(updated, userId)
        return json({ ok: true, domain: result.domain ?? updated, problems: result.problems, fixes: result.fixes })
      }
    }

    return json({ ok: false, error: `Unknown action: ${action}` }, 400)
  } catch (e) {
    console.error('domain-verify failed:', e)
    return json({ ok: false, error: 'Domain action failed. Nothing was changed.' }, 500)
  }
})
