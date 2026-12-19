// API-key policy enforcement (tenant-public-api). Keys are stored only
// as SHA-256 hashes (api_keys.key_hash, never selectable by browsers —
// migration 0011); this module enforces the rest of the key contract
// that migration 0007 added columns for: expiry, revocation, scopes and
// a per-key rate cap. Previously only is_active was checked, so an
// expired/revoked key with is_active=true kept working and scopes were
// decorative.
//
// Scope semantics (backwards compatible with the 0007 default
// array['services','add','status','balance']): 'add' is the write
// family and also covers refill/cancel, so existing keys keep working
// while a key created without 'add' is genuinely read-only.

export interface ApiKeySnapshot {
  is_active?: boolean | null
  expires_at?: string | null
  revoked_at?: string | null
  scopes?: string[] | null
  rate_limit_per_minute?: number | null
}

export interface ApiKeyDecision {
  allowed: boolean
  /** Internal log reason; the client always sees a generic error. */
  reason: string
  /** Effective per-minute cap for this key (never above the platform cap). */
  rateLimitPerMinute: number
}

const WRITE_FAMILY = ['add', 'refill', 'cancel']
export const PLATFORM_API_RATE_CAP = 60

export function decideApiKeyAccess(
  key: ApiKeySnapshot | null | undefined,
  action: string,
  nowMs: number = Date.now(),
): ApiKeyDecision {
  const cap = Math.min(
    PLATFORM_API_RATE_CAP,
    key?.rate_limit_per_minute && key.rate_limit_per_minute > 0
      ? Math.floor(key.rate_limit_per_minute)
      : PLATFORM_API_RATE_CAP,
  )
  if (!key || !key.is_active) {
    return { allowed: false, reason: 'invalid_key', rateLimitPerMinute: cap }
  }
  if (key.revoked_at) {
    return { allowed: false, reason: 'key_revoked', rateLimitPerMinute: cap }
  }
  if (key.expires_at) {
    const exp = Date.parse(key.expires_at)
    if (Number.isFinite(exp) && exp <= nowMs) {
      return { allowed: false, reason: 'key_expired', rateLimitPerMinute: cap }
    }
  }
  const scopes = Array.isArray(key.scopes) ? key.scopes : null
  if (scopes !== null) {
    const needed = WRITE_FAMILY.includes(action) ? 'add' : action
    if (!scopes.includes(needed) && !scopes.includes(action)) {
      return { allowed: false, reason: 'scope_denied', rateLimitPerMinute: cap }
    }
  }
  return { allowed: true, reason: 'ok', rateLimitPerMinute: cap }
}
