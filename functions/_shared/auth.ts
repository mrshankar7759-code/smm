// deno-lint-ignore-file no-explicit-any
// Shared caller authentication / authorization for Phase 3a edge functions.
//
// Caller kinds:
//   'service' - Authorization bearer is exactly SUPABASE_SERVICE_ROLE_KEY.
//               Only our own server-side code (other edge functions invoked
//               with the service-role client, cron) can present this.
//   'user'    - Authorization bearer is a valid Supabase user JWT
//               (verified via auth.getUser, never decoded-and-trusted).
//   'anon'    - no bearer, the anon/publishable key, or an invalid/expired
//               token. Anon callers get nothing from money-moving functions.
//
// The pure decision helpers (extractBearerToken, isServiceBearer,
// constantTimeEqual, decideOrderAccess, decideAdminAccess) take plain
// values and perform no I/O, so they can be unit-tested in isolation.
// The async helpers wire them to Supabase.

import { createClient } from 'https://esm.sh/@supabase/supabase-js@2'

export type CallerKind = 'service' | 'user' | 'anon'

export interface Caller {
  kind: CallerKind
  /** Present only when kind === 'user'. */
  userId?: string
}

/** Service-role client (bypasses RLS). Never expose its key to clients. */
export function createAdminClient(): any {
  return createClient(
    Deno.env.get('SUPABASE_URL')!,
    Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!,
  )
}

/** Pure: pull the bearer token out of an Authorization header value. */
export function extractBearerToken(authorizationHeader: string | null): string | null {
  if (!authorizationHeader) return null
  const match = authorizationHeader.match(/^Bearer\s+(.+)$/i)
  if (match) {
    const token = match[1].trim()
    return token.length > 0 ? token : null
  }
  // "Bearer" with no token is not a token.
  if (/^Bearer\s*$/i.test(authorizationHeader)) return null
  const token = authorizationHeader.trim()
  return token.length > 0 ? token : null
}

/** Pure: constant-time string comparison (lengths may leak, contents don't). */
export function constantTimeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false
  let diff = 0
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i)
  }
  return diff === 0
}

/** Pure: is this bearer token the service-role key? */
export function isServiceBearer(
  token: string | null,
  serviceRoleKey: string | undefined,
): boolean {
  if (!token || !serviceRoleKey) return false
  return constantTimeEqual(token, serviceRoleKey)
}

/**
 * Pure decision: may this caller act on an order owned by orderUserId?
 * Owner, admin, or service. `admin` is precomputed by the caller of
 * this helper (see isAdmin) to keep the decision itself I/O-free.
 */
export function decideOrderAccess(
  caller: Caller,
  orderUserId: string | null | undefined,
  admin: boolean,
): boolean {
  if (caller.kind === 'service') return true
  if (caller.kind !== 'user' || !caller.userId) return false
  if (admin) return true
  return !!orderUserId && caller.userId === orderUserId
}

/** Pure decision: admin-only surface (provider balance/services, bulk sync). */
export function decideAdminAccess(caller: Caller, admin: boolean): boolean {
  if (caller.kind === 'service') return true
  return caller.kind === 'user' && !!caller.userId && admin
}

/**
 * Resolve who is calling. The service-role check is an exact bearer
 * match against the env key; anything else is verified as a user JWT
 * through Supabase Auth (an anon key or garbage token resolves 'anon').
 */
export async function getCaller(req: Request, supabaseAdmin?: any): Promise<Caller> {
  const token = extractBearerToken(req.headers.get('authorization'))
  if (!token) return { kind: 'anon' }

  if (isServiceBearer(token, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY'))) {
    return { kind: 'service' }
  }

  const admin = supabaseAdmin ?? createAdminClient()
  const { data, error } = await admin.auth.getUser(token)
  if (error || !data?.user) return { kind: 'anon' }
  return { kind: 'user', userId: data.user.id }
}

/**
 * Require an authenticated end user. Returns the caller when
 * kind === 'user', otherwise null (service callers are NOT users;
 * functions that accept service calls check getCaller themselves).
 */
export async function requireUser(
  req: Request,
  supabaseAdmin?: any,
): Promise<Caller | null> {
  const caller = await getCaller(req, supabaseAdmin)
  return caller.kind === 'user' ? caller : null
}

/**
 * Single Super Admin policy (owner directive, migration 0014): platform
 * admin is ONLY this account. Mirrors DB is_platform_admin() and the
 * frontend SUPER_ADMIN_EMAIL (src/features/rental/rbac.ts).
 */
export const PLATFORM_ADMIN_EMAIL = 'emmacollins34556@gmail.com'

/** Pure: does this email belong to the single platform admin account? */
export function isPlatformAdminEmail(email: string | null | undefined): boolean {
  return !!email && email.trim().toLowerCase() === PLATFORM_ADMIN_EMAIL
}

/**
 * Platform-admin check: allowlisted email AND 'admin' role, exactly like
 * DB is_platform_admin() (0014). Role alone is NOT enough — a stray or
 * wrongly-granted admin row must never mint a Super Admin in edge
 * functions (domain admin actions, impersonation, tenant-secret bypass).
 * Fails closed on any lookup error.
 */
export async function isAdmin(userId: string, supabaseAdmin?: any): Promise<boolean> {
  if (!userId) return false
  const admin = supabaseAdmin ?? createAdminClient()
  const { data, error } = await admin
    .from('user_roles')
    .select('role')
    .eq('user_id', userId)
    .eq('role', 'admin')
    .maybeSingle()
  if (error) {
    console.error('isAdmin check failed:', error.message)
    return false
  }
  if (!data) return false
  const { data: userData, error: userError } =
    await admin.auth.admin.getUserById(userId)
  if (userError || !userData?.user) {
    console.error('isAdmin email check failed:', userError?.message)
    return false
  }
  return isPlatformAdminEmail(userData.user.email)
}

/**
 * Authorize access to one order: owner OR admin OR service.
 * Fetch the order first (with the service client), then call this
 * BEFORE returning anything order-specific to the caller.
 */
export async function authorizeOrderAccess(
  req: Request,
  supabaseAdmin: any,
  order: { user_id?: string | null },
): Promise<{ allowed: boolean; caller: Caller; admin: boolean }> {
  const caller = await getCaller(req, supabaseAdmin)
  // Fast paths avoid a user_roles query for service/owner callers.
  if (caller.kind === 'service') return { allowed: true, caller, admin: false }
  if (caller.kind === 'user' && caller.userId && caller.userId === order.user_id) {
    return { allowed: true, caller, admin: false }
  }
  const admin =
    caller.kind === 'user' && caller.userId
      ? await isAdmin(caller.userId, supabaseAdmin)
      : false
  return { allowed: decideOrderAccess(caller, order.user_id, admin), caller, admin }
}

/** Authorize an admin-only surface: admin user OR service. */
export async function authorizeAdminAccess(
  req: Request,
  supabaseAdmin: any,
): Promise<{ allowed: boolean; caller: Caller; admin: boolean }> {
  const caller = await getCaller(req, supabaseAdmin)
  if (caller.kind === 'service') return { allowed: true, caller, admin: false }
  const admin =
    caller.kind === 'user' && caller.userId
      ? await isAdmin(caller.userId, supabaseAdmin)
      : false
  return { allowed: decideAdminAccess(caller, admin), caller, admin }
}
