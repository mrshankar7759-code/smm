/* eslint-disable @typescript-eslint/no-explicit-any -- Deno edge function, untyped Supabase client (same as _shared/auth.ts) */
// deno-lint-ignore-file no-explicit-any
// Phase 10: tenant invite management (staff + customer invites).
//
// Actions: create | revoke | list. Caller must be tenant owner/manager
// (or platform admin), verified server-side via authorizeTenantRole;
// canInviteRole additionally blocks privilege escalation (only owner
// invites owner; manager cannot mint manager/owner peers).
//
// Token hygiene: 32 random bytes, base64url (43 chars). Only
// SHA-256(token) is stored in tenant_invites.token_hash; the raw token
// is returned to the inviter exactly once in the create response. The
// invite email is queued in email_outbox with the accept link in its
// payload — the outbox cron purges payload after a successful send so
// the raw link does not linger in the DB (see email-outbox-cron).
//
// NOT deployed/enabled yet (flag OFF phase): code only, takes effect
// when deployed on the VPS after migration 0008.
import { createAdminClient, isAdmin } from "../_shared/auth.ts";
import {
  audit,
  authorizeTenantRole,
  corsHeaders,
  json,
} from "../_shared/tenant-secrets.ts";
import {
  canInviteRole,
  hashInviteToken,
  inviteExpiry,
  type InviteKind,
} from "../_shared/invites.ts";

const SAFE_COLUMNS =
  "id,tenant_id,kind,email,role,status,invited_by,expires_at,accepted_by,accepted_at,created_at";

function base64Url(bytes: Uint8Array): string {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function setupPending(error: any): boolean {
  const msg = (error?.message ?? "").toLowerCase();
  return msg.includes("does not exist") || error?.code === "42P01";
}

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") return new Response(null, { headers: corsHeaders });
  try {
    const admin = createAdminClient();
    const body = await req.json().catch(() => ({}));
    const { action, tenant_id } = body;
    if (!tenant_id) return json({ error: "tenant_id is required" }, 400);

    const auth = await authorizeTenantRole(req, admin, tenant_id, [
      "owner",
      "manager",
    ]);
    if (!auth.allowed || !auth.userId) {
      return json({ error: auth.error ?? "Access denied" }, auth.status);
    }

    if (action === "list") {
      const { data, error } = await admin
        .from("tenant_invites")
        .select(SAFE_COLUMNS) // never token_hash
        .eq("tenant_id", tenant_id)
        .order("created_at", { ascending: false })
        .limit(200);
      if (error) {
        return setupPending(error)
          ? json({ error: "setup_pending", detail: "Migration 0008 not applied" }, 503)
          : json({ error: error.message }, 500);
      }
      return json({ invites: data ?? [] });
    }

    if (action === "revoke") {
      if (!body.invite_id) return json({ error: "invite_id is required" }, 400);
      const { data, error } = await admin
        .from("tenant_invites")
        .update({ status: "revoked" })
        .eq("id", body.invite_id)
        .eq("tenant_id", tenant_id)
        .eq("status", "pending")
        .select(SAFE_COLUMNS)
        .maybeSingle();
      if (error) {
        return setupPending(error)
          ? json({ error: "setup_pending" }, 503)
          : json({ error: error.message }, 500);
      }
      if (!data) return json({ error: "Invite not found or not pending" }, 404);
      await audit(admin, tenant_id, auth.userId, "invite.revoke", "tenant_invite", data.id);
      return json({ invite: data });
    }

    if (action === "create") {
      const kind: InviteKind = body.kind === "customer" ? "customer" : "staff";
      const email = String(body.email ?? "").trim().toLowerCase();
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
        return json({ error: "Enter a valid email address." }, 400);
      }
      const role = kind === "staff" ? String(body.role ?? "") : null;

      // Escalation guard needs the inviter's real role; a platform admin
      // (no membership row) may invite any role.
      const { data: membership } = await admin
        .from("tenant_memberships")
        .select("role")
        .eq("tenant_id", tenant_id)
        .eq("user_id", auth.userId)
        .maybeSingle();
      const inviterRole = membership?.role ?? null;
      const platformAdmin = !inviterRole && (await isAdmin(auth.userId, admin));
      if (!platformAdmin && !canInviteRole(inviterRole, role, kind)) {
        return json(
          { error: "Your role cannot invite that role." },
          403,
        );
      }

      const token = base64Url(crypto.getRandomValues(new Uint8Array(32)));
      const expiresAt = inviteExpiry(Number(body.expires_in_days ?? 7));
      const { data: invite, error } = await admin
        .from("tenant_invites")
        .insert({
          tenant_id,
          kind,
          email,
          role,
          token_hash: hashInviteToken(token),
          status: "pending",
          invited_by: auth.userId,
          expires_at: expiresAt,
        })
        .select(SAFE_COLUMNS)
        .single();
      if (error) {
        return setupPending(error)
          ? json({ error: "setup_pending", detail: "Migration 0008 not applied" }, 503)
          : json({ error: error.message }, 500);
      }

      const acceptPath = `/invite/accept?token=${token}`;
      // Queue the invite email. Best-effort: if the outbox table is not
      // there yet the invite still exists and the inviter can share the
      // link manually — reported honestly via email_queued=false.
      const { data: tenant } = await admin
        .from("tenants")
        .select("name")
        .eq("id", tenant_id)
        .maybeSingle();
      const { error: outboxError } = await admin.from("email_outbox").insert({
        tenant_id,
        user_id: null,
        to_email: email,
        template: "invite",
        payload: {
          panelName: tenant?.name ?? "your panel",
          role: role ?? undefined,
          expiresAt,
          inviteUrl: acceptPath,
        },
        dedupe_key: `invite:${invite.id}:${email}`,
        status: "queued",
        attempts: 0,
      });
      if (outboxError) {
        console.error("email_outbox insert failed:", outboxError.message);
      }
      await audit(admin, tenant_id, auth.userId, "invite.create", "tenant_invite", invite.id);

      return json({
        invite,
        // Raw token shown exactly once — only its hash is stored.
        token,
        accept_path: acceptPath,
        email_queued: !outboxError,
      });
    }

    return json({ error: "Unknown action" }, 400);
  } catch (err) {
    console.error("invite-manage failed:", err);
    return json({ error: "Internal error" }, 500);
  }
});
