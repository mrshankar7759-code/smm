// deno-lint-ignore-file no-explicit-any
// Phase 10: accept a tenant invite (staff or customer).
//
// The caller must be signed in (user JWT) and the invite is bound to
// the invitee email: a forwarded link cannot be redeemed by a different
// account (evaluateInvite email_mismatch). Only SHA-256(token) is ever
// looked up; the raw token arrives in the request body and is not
// stored or logged.
//
// Idempotent: re-accepting the same invite as the same user returns ok
// (idempotent_replay) ONLY while the membership/profile link it created
// still exists. It never re-applies the link: a staff member who was
// removed must not resurrect their old role by replaying the invite.
//
// Customer invites never steal a customer from another tenant: if the
// profile already belongs to a different tenant, reject tenant_conflict.
//
// NOT deployed/enabled yet (flag OFF phase): code only, migration 0008.
import {
  createAdminClient,
  extractBearerToken,
  requireUser,
} from "../_shared/auth.ts";
import { audit, corsHeaders, json } from "../_shared/tenant-secrets.ts";
import {
  evaluateInvite,
  hashInviteToken,
  inviteTokenFormatOk,
} from "../_shared/invites.ts";

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") return new Response(null, { headers: corsHeaders });
  try {
    const admin = createAdminClient();
    const caller = await requireUser(req, admin);
    if (!caller?.userId) return json({ error: "Authorization required" }, 401);

    // Token-guessing throttle per signed-in user (fail closed).
    const { data: rl, error: rlError } = await admin.rpc("check_rate_limit", {
      p_key: `invite-accept:${caller.userId}`, p_max: 20, p_window_seconds: 300,
    });
    if (rlError) {
      return json({ error: "setup_pending", detail: "Rate-limit function not applied" }, 503);
    }
    if (rl && !rl.allowed) {
      return json({ error: "too_many_attempts", retry_after_seconds: rl.retry_after_seconds ?? 300 }, 429);
    }

    const body = await req.json().catch(() => ({}));
    const token = String(body.token ?? "");
    if (!inviteTokenFormatOk(token)) {
      return json({ error: "invalid_token" }, 400);
    }

    // Verified email of the signed-in user (never trust body claims).
    const bearer = extractBearerToken(req.headers.get("authorization"));
    const { data: userData, error: userError } = await admin.auth.getUser(bearer);
    if (userError || !userData?.user?.email) {
      return json({ error: "Authorization required" }, 401);
    }
    const userEmail = userData.user.email;

    const { data: invite, error } = await admin
      .from("tenant_invites")
      .select("id,tenant_id,kind,email,role,status,expires_at,accepted_at")
      .eq("token_hash", hashInviteToken(token))
      .maybeSingle();
    if (error) {
      const missing = (error.message ?? "").toLowerCase().includes("does not exist");
      return missing
        ? json({ error: "setup_pending", detail: "Migration 0008 not applied" }, 503)
        : json({ error: error.message }, 500);
    }
    if (!invite) return json({ error: "invalid_token" }, 404);

    const decision = evaluateInvite(
      {
        status: invite.status,
        expiresAt: invite.expires_at,
        acceptedAt: invite.accepted_at,
        inviteEmail: invite.email,
        userEmail,
        kind: invite.kind,
        role: invite.role,
      },
      Date.now(),
    );
    if (!decision.accept) {
      return json({ error: decision.reason }, 403);
    }

    if (decision.idempotentReplay) {
      // Replay is benign only if the link this invite created is still
      // there. Removed staff / unlinked customer replaying an old invite
      // gets rejected — the invite is single-use, not a backdoor.
      if (invite.kind === "staff") {
        const { data: membership } = await admin
          .from("tenant_memberships")
          .select("role")
          .eq("tenant_id", invite.tenant_id)
          .eq("user_id", caller.userId)
          .maybeSingle();
        if (!membership) return json({ error: "already_accepted" }, 403);
        return json({
          ok: true, tenant_id: invite.tenant_id, kind: invite.kind,
          role: membership.role, idempotent_replay: true,
        });
      }
      const { data: profile } = await admin
        .from("profiles").select("tenant_id")
        .eq("user_id", caller.userId).maybeSingle();
      if (!profile || profile.tenant_id !== invite.tenant_id) {
        return json({ error: "already_accepted" }, 403);
      }
      return json({
        ok: true, tenant_id: invite.tenant_id, kind: invite.kind,
        role: invite.role, idempotent_replay: true,
      });
    }

    if (invite.kind === "staff") {
      const { error: memberError } = await admin
        .from("tenant_memberships")
        .insert({
          tenant_id: invite.tenant_id,
          user_id: caller.userId,
          role: invite.role,
        });
      // 23505 = already a member (replay / pre-existing) — fine.
      if (memberError && memberError.code !== "23505") {
        return json({ error: memberError.message }, 500);
      }
    } else {
      const { data: profile, error: profileError } = await admin
        .from("profiles")
        .select("id,tenant_id")
        .eq("user_id", caller.userId)
        .maybeSingle();
      if (profileError) return json({ error: profileError.message }, 500);
      if (!profile) return json({ error: "profile_not_found" }, 409);
      if (profile.tenant_id && profile.tenant_id !== invite.tenant_id) {
        return json({ error: "tenant_conflict" }, 409);
      }
      if (!profile.tenant_id) {
        const { error: updateError } = await admin
          .from("profiles")
          .update({ tenant_id: invite.tenant_id })
          .eq("id", profile.id)
          .is("tenant_id", null);
        if (updateError) return json({ error: updateError.message }, 500);
      }
    }

    if (!decision.idempotentReplay) {
      const { error: markError } = await admin
        .from("tenant_invites")
        .update({
          status: "accepted",
          accepted_by: caller.userId,
          accepted_at: new Date().toISOString(),
        })
        .eq("id", invite.id)
        .eq("status", "pending");
      if (markError) return json({ error: markError.message }, 500);
      await audit(
        admin, invite.tenant_id, caller.userId,
        "invite.accept", "tenant_invite", invite.id,
      );
      // Best-effort login history (columns per migration 0001 contract);
      // failure here must not undo a successful accept.
      const { error: historyError } = await admin.from("login_history").insert({
        user_id: caller.userId,
        tenant_id: invite.tenant_id,
        success: true,
        ip: req.headers.get("x-forwarded-for")?.split(",")[0]?.trim() ?? null,
        user_agent: req.headers.get("user-agent"),
      });
      if (historyError) {
        console.error("login_history insert failed:", historyError.message);
      }
    }

    return json({
      ok: true,
      tenant_id: invite.tenant_id,
      kind: invite.kind,
      role: invite.role,
      idempotent_replay: decision.idempotentReplay,
    });
  } catch (err) {
    console.error("invite-accept failed:", err);
    return json({ error: "Internal error" }, 500);
  }
});
