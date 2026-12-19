// deno-lint-ignore-file no-explicit-any
// Phase 4: platform-admin impersonation sessions for rental panels.
//
// Security model — impersonation is NEVER silent:
// - Caller must be an authenticated platform admin (user_roles 'admin').
// - A support reason is mandatory and stored.
// - Session is time-limited (max 30 minutes) in impersonation_sessions.
// - Start AND end write audit_logs entries.
// - The client shows a persistent banner for the whole session.
//
// Scope note: this mints an audited impersonation *session record* that
// authorizes the Super Admin UI to open the tenant's Rental Admin in
// support mode. It deliberately does NOT mint an auth token as the tenant
// owner; full auth-level impersonation (service-role generateLink) needs a
// separate explicit decision because it grants the owner's full identity.
//
// NOT LIVE until deployed (self-hosted Supabase on VPS) + migration 0003.
import {
  authorizeAdminAccess,
  createAdminClient,
} from '../_shared/auth.ts'

const MAX_MINUTES = 30

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  })
}

Deno.serve(async (req: Request) => {
  if (req.method !== 'POST') return json({ error: 'Method not allowed' }, 405)

  const admin = createAdminClient()
  const { allowed, caller } = await authorizeAdminAccess(req, admin)
  // Service callers are not humans — impersonation requires a real admin user.
  if (!allowed || caller.kind !== 'user' || !caller.userId) {
    return json({ error: 'Access denied' }, 403)
  }

  let body: any
  try {
    body = await req.json()
  } catch {
    return json({ error: 'Invalid JSON body' }, 400)
  }

  if (body.action === 'start') {
    const tenantId = String(body.tenantId ?? '')
    const reason = String(body.reason ?? '').trim()
    const minutes = Number(body.minutes)
    if (!tenantId) return json({ error: 'tenantId is required' }, 400)
    if (reason.length < 8) {
      return json({ error: 'A support reason (min 8 chars) is required and logged' }, 400)
    }
    if (!Number.isFinite(minutes) || minutes < 1 || minutes > MAX_MINUTES) {
      return json({ error: `minutes must be 1-${MAX_MINUTES}` }, 400)
    }

    const { data: tenant, error: tenantError } = await admin
      .from('tenants')
      .select('id, is_default, archived_at')
      .eq('id', tenantId)
      .maybeSingle()
    if (tenantError || !tenant) return json({ error: 'Panel not found' }, 404)
    if (tenant.is_default) {
      return json({ error: 'Default panel needs no impersonation' }, 400)
    }
    if (tenant.archived_at) {
      return json({ error: 'Archived panels cannot be impersonated' }, 400)
    }

    const expiresAt = new Date(Date.now() + minutes * 60_000).toISOString()
    const { data: session, error } = await admin
      .from('impersonation_sessions')
      .insert({
        actor_id: caller.userId,
        tenant_id: tenantId,
        reason,
        expires_at: expiresAt,
      })
      .select('*')
      .single()
    if (error) return json({ error: 'Could not create session' }, 500)

    await admin.from('audit_logs').insert({
      actor_id: caller.userId,
      tenant_id: tenantId,
      action: 'impersonation.started',
      entity: 'impersonation_session',
      entity_id: session.id,
      after: { reason, minutes, expires_at: expiresAt },
    })

    return json({ session })
  }

  if (body.action === 'end') {
    const sessionId = String(body.sessionId ?? '')
    if (!sessionId) return json({ error: 'sessionId is required' }, 400)
    const { data: session, error } = await admin
      .from('impersonation_sessions')
      .update({ ended_at: new Date().toISOString() })
      .eq('id', sessionId)
      .eq('actor_id', caller.userId)
      .is('ended_at', null)
      .select('*')
      .maybeSingle()
    if (error) return json({ error: 'Could not end session' }, 500)
    if (!session) return json({ error: 'Session not found or already ended' }, 404)

    await admin.from('audit_logs').insert({
      actor_id: caller.userId,
      tenant_id: session.tenant_id,
      action: 'impersonation.ended',
      entity: 'impersonation_session',
      entity_id: session.id,
    })
    return json({ session })
  }

  return json({ error: 'Unknown action' }, 400)
})
