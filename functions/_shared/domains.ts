// deno-lint-ignore-file no-explicit-any
// Phase 6: shared domain logic for edge functions (domain-verify,
// domain-status-cron, billing provisioning). Server-side mirror of the
// pure rules in src/features/rental/domains/domain-logic.ts — kept
// self-contained because edge functions deploy without the Vite src tree.
// Keep the two in sync: activation requires TXT ownership + routing DNS.

export interface DomainConfig {
  platformDomain: string | null
  cnameTarget: string | null
  apexIps: string[]
  txtHostPrefix: string
}

export function domainConfigFromEnv(): DomainConfig {
  const clean = (v: string | undefined) => {
    const s = v?.trim().toLowerCase().replace(/\.$/, '')
    return s ? s : null
  }
  return {
    platformDomain: clean(Deno.env.get('RENTAL_PLATFORM_DOMAIN')),
    cnameTarget: clean(Deno.env.get('RENTAL_DOMAIN_CNAME_TARGET')),
    apexIps: (Deno.env.get('RENTAL_DOMAIN_APEX_IPS') ?? '')
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean),
    txtHostPrefix: Deno.env.get('RENTAL_DOMAIN_TXT_PREFIX')?.trim() || '_rental-verify',
  }
}

const LABEL_RE = /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/
const TWO_LEVEL = new Set([
  'co.in', 'net.in', 'org.in', 'ac.in', 'gov.in', 'co.uk', 'org.uk',
  'com.au', 'net.au', 'co.nz', 'com.br', 'co.jp', 'co.kr', 'com.sg',
])

export const RESERVED_SLUGS = new Set([
  'www', 'api', 'admin', 'app', 'mail', 'support', 'blog', 'static', 'cdn',
  'panel', 'panels', 'platform', 'super-admin', 'superadmin', 'rental',
  'billing', 'checkout', 'login', 'register', 'auth', 'account', 'accounts',
  'dashboard', 'help', 'docs', 'status', 'health', 'internal', 'system',
  'root', 'official', 'organicsmm', 'russiansmmpanel', 'localhost',
  'staging', 'dev', 'test', 'demo', 'themes', 'connect', 'verify',
  'domains', 'ssl', 'ns1', 'ns2', 'mx', 'ftp', 'webmail', 'cpanel',
])

export function normalizeDomain(input: string):
  | { ok: true; domain: string; apex: string; isApex: boolean }
  | { ok: false; error: string } {
  let raw = (input ?? '').trim().toLowerCase()
  raw = raw.replace(/^[a-z][a-z0-9+.-]*:\/\//, '').split(/[/?#]/)[0] ?? ''
  raw = raw.replace(/:\d+$/, '').replace(/\.$/, '')
  if (!raw || raw.includes('@') || /^\d{1,3}(\.\d{1,3}){3}$/.test(raw)) {
    return { ok: false, error: 'Enter a valid domain, e.g. yourbrand.com' }
  }
  try {
    raw = new URL(`https://${raw}`).hostname.replace(/\.$/, '')
  } catch {
    return { ok: false, error: 'That does not look like a valid domain.' }
  }
  const labels = raw.split('.')
  if (labels.length < 2 || raw.length > 253) {
    return { ok: false, error: 'Enter a full domain with an extension.' }
  }
  for (const label of labels) {
    if (!label || label.length > 63 || !LABEL_RE.test(label)) {
      return { ok: false, error: 'Domain parts may use letters, numbers and hyphens only.' }
    }
  }
  const apexLabels = TWO_LEVEL.has(labels.slice(-2).join('.')) ? 3 : 2
  if (labels.length < apexLabels) return { ok: false, error: 'Enter a registrable domain.' }
  const apex = labels.slice(-apexLabels).join('.')
  return { ok: true, domain: raw, apex, isApex: raw === apex }
}

export function validateSlug(slug: string): { ok: boolean; error?: string } {
  const s = (slug ?? '').trim().toLowerCase()
  if (s.length < 3 || s.length > 40 || !LABEL_RE.test(s) || /^\d+$/.test(s)) {
    return { ok: false, error: 'Invalid subdomain slug.' }
  }
  if (RESERVED_SLUGS.has(s)) return { ok: false, error: `"${s}" is reserved by the platform.` }
  return { ok: true }
}

export function newVerificationToken(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(32))
  let bin = ''
  for (const b of bytes) bin += String.fromCharCode(b)
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

export const txtHost = (apex: string, cfg: DomainConfig) => `${cfg.txtHostPrefix}.${apex}`
export const txtValue = (token: string) => `rental-verify=${token}`

export function requiredRecords(domain: string, token: string | null, cfg: DomainConfig) {
  const n = normalizeDomain(domain)
  if (!n.ok) return []
  const records: any[] = []
  const hostField = (fqdn: string) =>
    fqdn === n.apex ? '@' : fqdn.endsWith(`.${n.apex}`) ? fqdn.slice(0, -(n.apex.length + 1)) : fqdn
  if (token) {
    records.push({
      type: 'TXT', host: hostField(txtHost(n.apex, cfg)), fqdn: txtHost(n.apex, cfg),
      value: txtValue(token), ttl: 300, purpose: 'ownership', required: true,
      note: 'Proves you own this domain.',
    })
  }
  const routing = (host: string, required: boolean) => {
    if (host === n.apex) {
      return cfg.apexIps.map((ip) => ({
        type: 'A', host: '@', fqdn: n.apex, value: ip, ttl: 300,
        purpose: 'routing', required, note: 'Points your main domain at the panel server.',
      }))
    }
    return cfg.cnameTarget
      ? [{
          type: 'CNAME', host: hostField(host), fqdn: host, value: cfg.cnameTarget,
          ttl: 300, purpose: 'routing', required,
          note: 'Points this hostname at the panel platform.',
        }]
      : []
  }
  records.push(...routing(n.domain, true))
  const companion = n.isApex ? `www.${n.apex}` : n.domain === `www.${n.apex}` ? n.apex : null
  if (companion) records.push(...routing(companion, false))
  return records
}

/* ---------------- DNS over HTTPS lookup ----------------
 *
 * Multi-resolver: Cloudflare + Google + dns.sb are queried IN PARALLEL
 * and answers merged (union). A single resolver's negative cache is the
 * classic "records added but verify keeps failing for 20 minutes" bug —
 * with the union, the domain verifies as soon as ANY major resolver
 * sees the records. If every resolver errors the outcome is 'unknown'
 * (retry next minute), never 'missing'/'failed': a resolver outage must
 * not look like the customer did something wrong.
 */

export const PROPAGATION_GUIDANCE =
  'DNS records usually appear in 5–10 minutes (sometimes up to 30). ' +
  'We re-check automatically every minute and activate the domain + SSL ' +
  'as soon as the records are seen — you do not need to keep clicking ' +
  'Verify. If a record still shows "not seen yet" after 30 minutes, ' +
  're-check the Type/Name/Value copy-paste, remove conflicting old ' +
  'A/AAAA/CNAME records for the same name, and on Cloudflare keep ' +
  'Proxy status = DNS only (grey cloud).'

const DOH_ENDPOINTS = [
  { name: 'cloudflare', url: 'https://cloudflare-dns.com/dns-query' },
  { name: 'google', url: 'https://dns.google/resolve' },
  { name: 'dns.sb', url: 'https://doh.dns.sb/dns-query' },
]
const TYPE_CODES: Record<string, number> = { A: 1, CNAME: 5, TXT: 16 }

export interface DohResult {
  values: string[]
  /** Resolvers that answered (including NXDOMAIN / empty answers). */
  resolversOk: string[]
  resolversFailed: string[]
}

export async function dohLookupMulti(
  name: string,
  type: 'A' | 'CNAME' | 'TXT',
  fetchFn: typeof fetch = fetch,
): Promise<DohResult> {
  const settled = await Promise.allSettled(
    DOH_ENDPOINTS.map(async (ep) => {
      const url = `${ep.url}?name=${encodeURIComponent(name)}&type=${type}`
      const res = await fetchFn(url, {
        headers: { accept: 'application/dns-json' },
        signal: AbortSignal.timeout(4000),
      })
      if (!res.ok) throw new Error(`DoH ${ep.name} ${res.status}`)
      const body = await res.json()
      // DNS Status 2 = SERVFAIL: that resolver could not answer.
      if (body.Status === 2) throw new Error(`DoH ${ep.name} SERVFAIL`)
      const answers = Array.isArray(body.Answer) ? body.Answer : []
      return {
        resolver: ep.name,
        values: answers
          .filter((a: any) => a.type === TYPE_CODES[type])
          .map((a: any) => String(a.data).replace(/^"|"$/g, '').replace(/"\s*"/g, '')),
      }
    }),
  )
  const values = new Set<string>()
  const resolversOk: string[] = []
  const resolversFailed: string[] = []
  settled.forEach((r, i) => {
    if (r.status === 'fulfilled') {
      resolversOk.push(r.value.resolver)
      for (const v of r.value.values) values.add(v)
    } else {
      resolversFailed.push(DOH_ENDPOINTS[i].name)
    }
  })
  return { values: [...values], resolversOk, resolversFailed }
}

/** Back-compat single-result helper (union across resolvers). */
export async function dohLookup(
  name: string,
  type: 'A' | 'CNAME' | 'TXT',
  fetchFn: typeof fetch = fetch,
): Promise<string[]> {
  const r = await dohLookupMulti(name, type, fetchFn)
  if (r.resolversOk.length === 0) throw new Error('All DNS resolvers failed')
  return r.values
}

export type RecordCheckStatus = 'found' | 'missing' | 'wrong' | 'unknown'

export interface DomainRecordStatus {
  type: 'TXT' | 'A' | 'CNAME'
  host: string
  fqdn: string
  expected: string
  required: boolean
  purpose: 'ownership' | 'routing'
  status: RecordCheckStatus
  observed: string[]
  detail: string
}

export interface DnsEvaluation {
  ownershipVerified: boolean
  routingVerified: boolean
  dnsStatus: string
  /** pending/wrong are waiting states, NOT failures. unknown = resolver
   * outage, retry shortly. Only a previously-active domain that stops
   * verifying is a real failure (handled by callers). */
  outcome: 'verified' | 'pending' | 'wrong' | 'unknown'
  problems: string[]
  fixes: string[]
  guidance: string
  records: DomainRecordStatus[]
  observed: { txt: string[]; cname: string[]; a: string[]; companion: string[] }
  resolversOk: string[]
}

export async function evaluateDomainDns(args: {
  domain: string
  token: string | null
  cfg: DomainConfig
  previouslyVerified?: boolean
  fetchFn?: typeof fetch
}): Promise<DnsEvaluation> {
  const n = normalizeDomain(args.domain)
  if (!n.ok) {
    return {
      ownershipVerified: false, routingVerified: false, dnsStatus: 'error',
      outcome: 'wrong',
      problems: [n.error], fixes: ['Remove the domain and add a valid one.'],
      guidance: PROPAGATION_GUIDANCE, records: [],
      observed: { txt: [], cname: [], a: [], companion: [] }, resolversOk: [],
    }
  }
  const companion = n.isApex ? `www.${n.apex}` : n.domain === `www.${n.apex}` ? n.apex : null
  const empty: DohResult = { values: [], resolversOk: ['skipped'], resolversFailed: [] }
  const [txtR, cnameR, aR, companionR] = await Promise.all([
    dohLookupMulti(txtHost(n.apex, args.cfg), 'TXT', args.fetchFn),
    n.isApex ? Promise.resolve(empty) : dohLookupMulti(n.domain, 'CNAME', args.fetchFn),
    n.isApex ? dohLookupMulti(n.domain, 'A', args.fetchFn) : Promise.resolve(empty),
    companion === null
      ? Promise.resolve(empty)
      : companion === n.apex
        ? dohLookupMulti(companion, 'A', args.fetchFn)
        : dohLookupMulti(companion, 'CNAME', args.fetchFn),
  ])
  const txt = txtR.values, cname = cnameR.values, a = aR.values
  const resolversOk = [...new Set([...txtR.resolversOk, ...cnameR.resolversOk, ...aR.resolversOk])]
    .filter((r) => r !== 'skipped')
  const hostField = (fqdn: string) =>
    fqdn === n.apex ? '@' : fqdn.endsWith(`.${n.apex}`) ? fqdn.slice(0, -(n.apex.length + 1)) : fqdn
  const clean = (v: string) => v.trim().toLowerCase().replace(/\.$/, '')

  const records: DomainRecordStatus[] = []
  const problems: string[] = []
  const fixes: string[] = []

  // --- ownership TXT ---
  const expectedTxt = args.token ? txtValue(args.token) : null
  const txtFound = !!expectedTxt &&
    txt.some((r) => r.trim() === expectedTxt || r.split(/\s+/).includes(expectedTxt))
  const ownershipVerified = txtFound || !!args.previouslyVerified
  records.push({
    type: 'TXT', host: hostField(txtHost(n.apex, args.cfg)), fqdn: txtHost(n.apex, args.cfg),
    expected: expectedTxt ?? '(token missing — rotate token)', required: true,
    purpose: 'ownership',
    status: ownershipVerified ? 'found'
      : txtR.resolversOk.length === 0 ? 'unknown'
      : txt.length > 0 ? 'wrong' : 'missing',
    observed: txt,
    detail: txtFound ? 'Ownership record seen.'
      : args.previouslyVerified ? 'Ownership was verified earlier (kept).'
      : txtR.resolversOk.length === 0 ? 'DNS resolvers did not answer — retrying automatically in a minute.'
      : txt.length > 0 ? 'A TXT record exists here but with a different value — paste the exact value shown.'
      : 'Not seen yet — add the record, then wait 5–10 minutes for propagation.',
  })
  if (!ownershipVerified) {
    problems.push(`Ownership TXT record not seen yet at ${txtHost(n.apex, args.cfg)}.`)
    fixes.push('Add the TXT record exactly as shown. It usually appears in 5–10 minutes; we re-check every minute automatically.')
  }

  // --- routing (required host + optional companion) ---
  const routingStatus = (
    fqdn: string, required: boolean, result: DohResult,
  ): { rec: DomainRecordStatus; verified: boolean } => {
    if (fqdn === n.apex) {
      const verified = result.values.some((ip) => args.cfg.apexIps.includes(ip.trim()))
      const status: RecordCheckStatus =
        args.cfg.apexIps.length === 0 ? 'unknown'
        : verified ? 'found'
        : result.resolversOk.length === 0 ? 'unknown'
        : result.values.length > 0 ? 'wrong' : 'missing'
      return {
        verified,
        rec: {
          type: 'A', host: '@', fqdn, expected: args.cfg.apexIps.join(' or ') || '(platform IP pending)',
          required, purpose: 'routing', status, observed: result.values,
          detail: status === 'found' ? 'Points at the panel server.'
            : status === 'wrong' ? `Currently points to ${result.values.join(', ')} — change it to ${args.cfg.apexIps.join(' or ')} and delete conflicting A/AAAA records.`
            : status === 'unknown' && args.cfg.apexIps.length === 0 ? 'Platform setup pending (RENTAL_DOMAIN_APEX_IPS).'
            : status === 'unknown' ? 'DNS resolvers did not answer — retrying automatically in a minute.'
            : 'Not seen yet — add the record, then wait 5–10 minutes for propagation.',
        },
      }
    }
    const verified = !!args.cfg.cnameTarget &&
      result.values.some((c) => clean(c) === args.cfg.cnameTarget)
    const status: RecordCheckStatus =
      !args.cfg.cnameTarget ? 'unknown'
      : verified ? 'found'
      : result.resolversOk.length === 0 ? 'unknown'
      : result.values.length > 0 ? 'wrong' : 'missing'
    return {
      verified,
      rec: {
        type: 'CNAME', host: hostField(fqdn), fqdn,
        expected: args.cfg.cnameTarget ?? '(platform target pending)',
        required, purpose: 'routing', status, observed: result.values,
        detail: status === 'found' ? 'Points at the panel platform.'
          : status === 'wrong' ? `Currently points to ${result.values.map(clean).join(', ')} — change it to ${args.cfg.cnameTarget}. On Cloudflare use DNS only (grey cloud).`
          : status === 'unknown' && !args.cfg.cnameTarget ? 'Platform setup pending (RENTAL_DOMAIN_CNAME_TARGET).'
          : status === 'unknown' ? 'DNS resolvers did not answer — retrying automatically in a minute.'
          : 'Not seen yet — add the record, then wait 5–10 minutes for propagation.',
      },
    }
  }

  const main = routingStatus(n.domain, true, n.isApex ? aR : cnameR)
  records.push(main.rec)
  const routingVerified = main.verified
  if (!routingVerified) {
    problems.push(main.rec.status === 'wrong'
      ? `${main.rec.type} record for ${n.domain} points somewhere else (${main.rec.observed.join(', ')}).`
      : `${main.rec.type} record for ${n.domain} not seen yet.`)
    fixes.push(main.rec.detail)
  }
  if (companion) {
    // Optional companion (www <-> apex): reported per-record so users see
    // why www may lag, but it never blocks activation of the main host.
    records.push(routingStatus(companion, false, companionR).rec)
  }

  const required = records.filter((r) => r.required)
  const outcome: DnsEvaluation['outcome'] =
    ownershipVerified && routingVerified ? 'verified'
    : required.some((r) => r.status === 'wrong') ? 'wrong'
    : required.some((r) => r.status === 'unknown') ? 'unknown'
    : 'pending'
  const dnsStatus =
    ownershipVerified && routingVerified ? 'verified'
    : ownershipVerified ? 'routing_pending'
    : routingVerified ? 'ownership_pending'
    : 'pending'
  return {
    ownershipVerified, routingVerified, dnsStatus, outcome,
    problems, fixes, guidance: PROPAGATION_GUIDANCE, records,
    observed: { txt, cname, a, companion: companionR.values }, resolversOk,
  }
}

/* ---------------- check cadence / backoff ----------------
 * The backend cron ticks every minute; this decides whether a given
 * domain is DUE, so fresh domains activate within ~1 minute of DNS
 * appearing while old/abandoned pendings back off (resolver- and
 * rate-limit-safe) and healthy active domains are only drift-checked.
 */
export function domainCheckIntervalMs(
  domain: { status: string; ssl_status?: string | null; created_at?: string | null },
  nowMs: number = Date.now(),
): number {
  if (domain.status === 'pending') {
    const ageMs = domain.created_at ? nowMs - Date.parse(domain.created_at) : 0
    if (ageMs < 2 * 3600_000) return 60_000
    if (ageMs < 24 * 3600_000) return 5 * 60_000
    return 15 * 60_000
  }
  if (domain.status === 'error') return 2 * 60_000
  if (domain.status === 'active') {
    return domain.ssl_status === 'active' ? 6 * 3600_000 : 60_000
  }
  return 15 * 60_000
}

export function isDomainCheckDue(
  domain: {
    status: string; ssl_status?: string | null
    created_at?: string | null; last_checked_at?: string | null
  },
  nowMs: number = Date.now(),
): boolean {
  if (domain.status === 'disabled') return false
  if (!domain.last_checked_at) return true
  const last = Date.parse(domain.last_checked_at)
  if (Number.isNaN(last)) return true
  // 5s tolerance so a 60s cron tick is not skipped by jitter.
  return nowMs - last >= domainCheckIntervalMs(domain, nowMs) - 5000
}

/* ---------------- TLS / SSL status sync ---------------- */

export interface TlsProbe {
  reachable: boolean
  sslStatus: 'provisioning' | 'active' | 'failed' | 'renewal_due' | 'expired'
  expiresAt: string | null
  error: string | null
}

/**
 * SSL truth source on the VPS is Caddy (on-demand TLS). If
 * DOMAIN_SSL_STATUS_URL is configured (internal endpoint next to Caddy
 * reporting certificate state, guarded by DOMAIN_SSL_STATUS_SECRET),
 * use it — it can report expiry. Otherwise fall back to an HTTPS probe:
 * a completed TLS handshake = active (expiry unknown), failure right
 * after activation = provisioning (first-hit issuance), failure on a
 * long-active domain = failed.
 */
export async function probeTls(domain: string, wasActive: boolean): Promise<TlsProbe> {
  const statusUrl = Deno.env.get('DOMAIN_SSL_STATUS_URL')
  if (statusUrl) {
    try {
      const res = await fetch(`${statusUrl}?domain=${encodeURIComponent(domain)}`, {
        headers: { 'x-domain-ssl-secret': Deno.env.get('DOMAIN_SSL_STATUS_SECRET') ?? '' },
        signal: AbortSignal.timeout(8000),
      })
      if (res.ok) {
        const body = await res.json()
        const ssl = ['provisioning', 'active', 'failed', 'renewal_due', 'expired'].includes(body.ssl_status)
          ? body.ssl_status
          : 'provisioning'
        return {
          reachable: ssl === 'active' || ssl === 'renewal_due',
          sslStatus: ssl,
          expiresAt: body.expires_at ?? null,
          error: body.error ?? null,
        }
      }
    } catch {
      /* fall through to probe */
    }
  }
  try {
    const res = await fetch(`https://${domain}/`, {
      method: 'HEAD',
      redirect: 'manual',
      signal: AbortSignal.timeout(8000),
    })
    // Any HTTP response means TLS handshake + certificate validation passed.
    void res.body?.cancel()
    return { reachable: true, sslStatus: 'active', expiresAt: null, error: null }
  } catch (e) {
    return {
      reachable: false,
      sslStatus: wasActive ? 'failed' : 'provisioning',
      expiresAt: null,
      error: (e as Error).message,
    }
  }
}

/* ---------------- persistence helpers ---------------- */

export async function recordDomainCheck(
  admin: any,
  entry: {
    domainId: string
    tenantId: string
    checkType: string
    result: 'pass' | 'pending' | 'fail' | 'error'
    detail: Record<string, unknown>
    checkedBy?: string | null
  },
): Promise<void> {
  const { error } = await admin.from('domain_checks').insert({
    domain_id: entry.domainId,
    tenant_id: entry.tenantId,
    check_type: entry.checkType,
    result: entry.result,
    detail: entry.detail,
    checked_by: entry.checkedBy ?? null,
  })
  // Pre-0005 databases have no domain_checks; checks history is
  // best-effort until the migration lands, state still updates.
  if (error) console.error('domain_checks insert failed:', error.message)
}

/**
 * Idempotent platform-subdomain provisioning (subscription activation /
 * manual claim). Returns the row, or null when the platform domain is
 * not configured yet (activation must not fail because of that — the
 * owner can claim later from Rental Admin).
 */
export async function ensureSubdomainDomain(
  admin: any,
  tenant: { id: string; slug: string },
  cfg: DomainConfig = domainConfigFromEnv(),
): Promise<any | null> {
  if (!cfg.platformDomain) return null
  if (!validateSlug(tenant.slug).ok) return null
  const domain = `${tenant.slug}.${cfg.platformDomain}`
  const { data: existing } = await admin
    .from('domains').select('*').eq('domain', domain).maybeSingle()
  if (existing) {
    // Another tenant holding our slug subdomain is a conflict to surface
    // in audit, never silently steal.
    return existing.tenant_id === tenant.id ? existing : null
  }
  const { data: others } = await admin
    .from('domains').select('id,status,is_primary').eq('tenant_id', tenant.id)
  const hasPrimary = (others ?? []).some((d: any) => d.is_primary)
  const now = new Date().toISOString()
  const { data, error } = await admin
    .from('domains')
    .insert({
      tenant_id: tenant.id,
      domain,
      kind: 'subdomain',
      dns_status: 'verified',
      ssl_status: 'provisioning',
      status: 'active',
      verified_at: now,
      activated_at: now,
      is_primary: !hasPrimary,
      last_checked_at: now,
    })
    .select('*')
    .single()
  if (error) {
    console.error('subdomain provisioning failed:', error.message)
    return null
  }
  return data
}

/** Existing frozen panel theme slugs (selection only, never modified). */
export const PANEL_THEME_SLUGS = [
  'buzz-builder', 'pulse-neon', 'orbit-clean', 'hype-brutal',
  'reelz-sunset', 'midnight-signal', 'ink-minimal', 'gazette-press',
  'coral-pop', 'violet-aurora', 'ember-eclipse',
]
