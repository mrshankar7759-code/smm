// SSRF guard for server-side fetches of tenant-supplied URLs (provider
// api_url). A tenant owner must never be able to point the edge function
// at loopback/private/link-local/metadata addresses or internal services
// on the VPS (database, cache, Docker, Supabase internals): the stored
// provider key is POSTed to that URL, so an internal target would also
// leak the key and probe the private network.
//
// Pure string/IP checks (validateOutboundUrl) + a best-effort DNS
// resolution check (assertPublicHost, Deno.resolveDns when available)
// against rebinding: a public hostname resolving to a private IP is
// rejected. Residual risk: TOCTOU between resolution and fetch, and
// runtimes without resolveDns — noted in the security report; the
// literal/hostname/port checks always apply.

const BLOCKED_PORTS = new Set([
  22, 2375, 2376, 5432, 6379, 9200, 11211, 27017,
])

function isPrivateIpv4(host: string): boolean | null {
  const m = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/)
  if (!m) return null
  const [a, b] = [Number(m[1]), Number(m[2])]
  if ([m[1], m[2], m[3], m[4]].some((p) => Number(p) > 255)) return true
  return (
    a === 0 || // "this host"
    a === 10 || // private
    a === 127 || // loopback
    (a === 169 && b === 254) || // link-local incl. cloud metadata
    (a === 172 && b >= 16 && b <= 31) || // private
    (a === 192 && b === 168) || // private
    (a === 100 && b >= 64 && b <= 127) || // CGNAT shared space
    (a === 192 && b === 0) || // IETF special registry / TEST-NET-1-ish
    (a === 198 && (b === 18 || b === 19)) || // benchmarking
    a >= 224 // multicast + reserved
  )
}

function isPrivateIpv6(hostRaw: string): boolean | null {
  const host = hostRaw.replace(/^\[|\]$/g, '').toLowerCase()
  if (!host.includes(':')) return null
  if (host === '::1' || host === '::') return true
  if (/^fe[89ab]/.test(host)) return true // link-local fe80::/10
  if (/^f[cd]/.test(host)) return true // unique-local fc00::/7
  if (host.startsWith('ff')) return true // multicast
  // IPv4-mapped ::ffff:a.b.c.d
  const mapped = host.match(/::ffff:(\d+\.\d+\.\d+\.\d+)$/)
  if (mapped) return isPrivateIpv4(mapped[1]) ?? true
  return false
}

export function isPrivateHost(hostname: string): boolean {
  const host = hostname.trim().toLowerCase().replace(/\.$/, '')
  if (!host) return true
  if (
    host === 'localhost' ||
    host.endsWith('.localhost') ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    host.endsWith('.intranet') ||
    host.endsWith('.home') ||
    host.endsWith('.corp') ||
    !host.includes('.') // bare intranet/container name, never a public provider
  ) {
    return true
  }
  const v4 = isPrivateIpv4(host)
  if (v4 !== null) return v4
  const v6 = isPrivateIpv6(host)
  if (v6 !== null) return v6
  // Numeric forms URL parsers may leave behind (0x7f000001, 2130706433).
  if (/^(0x[0-9a-f]+|\d+)$/.test(host)) return true
  return false
}

export interface OutboundUrlDecision {
  ok: boolean
  error?: string
  url?: URL
}

/** Validate a tenant-supplied outbound URL before any server-side fetch. */
export function validateOutboundUrl(raw: string): OutboundUrlDecision {
  let url: URL
  try {
    url = new URL(String(raw ?? '').trim())
  } catch {
    return { ok: false, error: 'api_url must be a valid http/https provider API URL' }
  }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') {
    return { ok: false, error: 'api_url must use http or https' }
  }
  if (url.username || url.password) {
    return { ok: false, error: 'api_url must not contain credentials' }
  }
  if (isPrivateHost(url.hostname)) {
    return {
      ok: false,
      error: 'api_url must be a public provider API address (private/internal addresses are blocked)',
    }
  }
  const port = url.port ? Number(url.port) : url.protocol === 'https:' ? 443 : 80
  if ((port < 1024 && port !== 80 && port !== 443) || BLOCKED_PORTS.has(port)) {
    return { ok: false, error: 'api_url port is not allowed for provider APIs' }
  }
  return { ok: true, url }
}

/**
 * DNS-rebinding check: resolve A/AAAA and reject if ANY answer is
 * private. No-ops (literal checks already applied) when the runtime has
 * no resolver API or the host is already an IP literal. Throws on a
 * private answer; resolver errors propagate as a fetch failure upstream.
 */
export async function assertPublicHost(hostname: string): Promise<void> {
  const host = hostname.toLowerCase()
  if (isPrivateIpv4(host) !== null || isPrivateIpv6(host) !== null) return
  // deno-lint-ignore no-explicit-any
  const deno = (globalThis as any).Deno
  if (!deno?.resolveDns) return
  const answers: string[] = []
  for (const type of ['A', 'AAAA'] as const) {
    try {
      const rows = await deno.resolveDns(host, type)
      if (Array.isArray(rows)) answers.push(...rows)
    } catch {
      // No record of this type (or resolver hiccup): the fetch itself
      // will fail honestly if the name truly does not resolve.
    }
  }
  for (const ip of answers) {
    if (isPrivateHost(ip)) {
      throw new Error('api_url resolves to a private/internal address and is blocked')
    }
  }
}

/** Definite local rejection: nothing was sent to the provider, so callers
 * may safely treat this as a definite failure (fallback / refund), unlike
 * a network error where the provider may have accepted the order. */
export class SsrfBlockedError extends Error {
  readonly ssrfBlocked = true
  constructor(message: string) {
    super(message)
    this.name = 'SsrfBlockedError'
  }
}

export function isSsrfBlocked(err: unknown): boolean {
  return (
    err instanceof SsrfBlockedError ||
    (typeof err === 'object' && err !== null &&
      (err as { ssrfBlocked?: unknown }).ssrfBlocked === true)
  )
}

/**
 * The ONLY way provider api_url values may be fetched server-side:
 * validates the stored URL, checks DNS answers, refuses redirects (a
 * public URL must not bounce the request + provider key to an internal
 * target). Throws SsrfBlockedError before/without sending anything when
 * blocked or redirected.
 */
export async function safeProviderFetch(
  rawUrl: string,
  init: RequestInit = {},
): Promise<Response> {
  const check = validateOutboundUrl(rawUrl)
  if (!check.ok || !check.url) {
    throw new SsrfBlockedError(check.error ?? 'Invalid provider URL')
  }
  try {
    await assertPublicHost(check.url.hostname)
  } catch (err) {
    throw new SsrfBlockedError(
      err instanceof Error ? err.message : 'api_url resolves to a blocked address',
    )
  }
  const res = await fetch(check.url, { ...init, redirect: 'manual' })
  if (res.status >= 300 && res.status < 400) {
    throw new SsrfBlockedError(
      'Provider URL redirected — use the final provider API URL (https) directly',
    )
  }
  return res
}
