/* eslint-disable @typescript-eslint/no-explicit-any -- Deno edge function, untyped Supabase client (same as _shared/auth.ts) */
// deno-lint-ignore-file no-explicit-any
// Phase 10: per-user TOTP two-factor management.
//
// Actions: status | enroll | confirm | verify | disable. Caller is the
// signed-in user acting on their OWN secret only (user_id comes from
// the verified JWT, never the body).
//
// Secret hygiene:
// - enroll generates a 160-bit secret, stores it AES-GCM encrypted
//   (encryptSecret / TENANT_SECRET_ENCRYPTION_KEY) as PENDING
//   (enabled_at null) and returns secret + otpauth URI exactly once.
//   Without the encryption key it fails honestly: 503 setup_pending —
//   plaintext is never stored.
// - confirm verifies a code, sets enabled_at, and issues 8 recovery
//   codes shown exactly once; only per-user-salted SHA-256 hashes are
//   stored (user_recovery_codes).
// - verify is the step-up check: TOTP code (±1 step window) or a
//   single-use recovery code (consumed atomically via used_at guard).
// - disable requires a valid code/recovery code, then deletes the
//   secret and all recovery codes.
// The secret is never returned after enroll.
//
// Brute-force throttle: confirm/verify/disable share a per-user
// check_rate_limit bucket (10 attempts / 5 min, fail closed) so a stolen
// session cannot online-guess the 6-digit code or recovery codes.
//
// NOT deployed/enabled yet (flag OFF phase): code only, migration 0008.
import {
  createAdminClient,
  extractBearerToken,
  requireUser,
} from "../_shared/auth.ts";
import {
  corsHeaders,
  decryptSecret,
  encryptSecret,
  json,
} from "../_shared/tenant-secrets.ts";
import { hexEncode } from "../_shared/crypto-pure.ts";
import {
  formatRecoveryCode,
  generateTotpSecretBase32,
  hashRecoveryCode,
  normalizeRecoveryCode,
  otpauthUri,
  verifyRecoveryCode,
  verifyTotp,
} from "../_shared/totp.ts";

function setupPending(error: any): boolean {
  const msg = (error?.message ?? "").toLowerCase();
  return msg.includes("does not exist") || error?.code === "42P01";
}

/** Verify TOTP or recovery code; consumes a recovery code on match. */
async function verifyAnyCode(
  admin: any,
  userId: string,
  secretBase32: string,
  code: string,
): Promise<{ valid: boolean; method: "totp" | "recovery" | null }> {
  const presented = String(code ?? "").trim();
  if (/^\d{6}$/.test(presented.replace(/\s/g, ""))) {
    const r = verifyTotp(secretBase32, presented, Date.now(), { window: 1 });
    return { valid: r.valid, method: r.valid ? "totp" : null };
  }
  if (normalizeRecoveryCode(presented).length === 12) {
    const { data: rows } = await admin
      .from("user_recovery_codes")
      .select("id,salt,code_hash")
      .eq("user_id", userId)
      .is("used_at", null);
    for (const row of rows ?? []) {
      if (!verifyRecoveryCode(presented, row.salt, row.code_hash)) continue;
      // Single-use: claim atomically; if a parallel request consumed it
      // first, this update matches no row and the code is rejected.
      const { data: claimed } = await admin
        .from("user_recovery_codes")
        .update({ used_at: new Date().toISOString() })
        .eq("id", row.id)
        .is("used_at", null)
        .select("id")
        .maybeSingle();
      return { valid: !!claimed, method: claimed ? "recovery" : null };
    }
  }
  return { valid: false, method: null };
}

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") return new Response(null, { headers: corsHeaders });
  try {
    const admin = createAdminClient();
    const caller = await requireUser(req, admin);
    if (!caller?.userId) return json({ error: "Authorization required" }, 401);
    const userId = caller.userId;
    const body = await req.json().catch(() => ({}));
    const action = body.action;

    const { data: row, error: rowError } = await admin
      .from("user_totp_secrets")
      .select("user_id,secret_encrypted,enabled_at,created_at")
      .eq("user_id", userId)
      .maybeSingle();
    if (rowError) {
      return setupPending(rowError)
        ? json({ error: "setup_pending", detail: "Migration 0008 not applied" }, 503)
        : json({ error: rowError.message }, 500);
    }

    if (action === "status") {
      const { count } = await admin
        .from("user_recovery_codes")
        .select("id", { count: "exact", head: true })
        .eq("user_id", userId)
        .is("used_at", null);
      return json({
        enrolled: !!row,
        enabled: !!row?.enabled_at,
        enabled_at: row?.enabled_at ?? null,
        recovery_codes_remaining: count ?? 0,
      });
    }

    if (action === "enroll") {
      if (row?.enabled_at) {
        return json({ error: "already_enabled", detail: "Disable TOTP before re-enrolling." }, 409);
      }
      const secret = generateTotpSecretBase32(
        crypto.getRandomValues(new Uint8Array(20)),
      );
      const encrypted = await encryptSecret(secret);
      if (!encrypted) {
        return json(
          { error: "setup_pending", detail: "TENANT_SECRET_ENCRYPTION_KEY not configured" },
          503,
        );
      }
      const { error } = await admin.from("user_totp_secrets").upsert({
        user_id: userId,
        secret_encrypted: encrypted,
        enabled_at: null,
        updated_at: new Date().toISOString(),
      });
      if (error) return json({ error: error.message }, 500);

      const bearer = extractBearerToken(req.headers.get("authorization"));
      const { data: userData } = await admin.auth.getUser(bearer);
      const account = userData?.user?.email ?? userId;
      const issuer = Deno.env.get("TOTP_ISSUER") ?? "OrganicSMM";
      // Secret + URI returned exactly once, here at enrollment.
      return json({
        secret,
        otpauth_uri: otpauthUri({ secret, account, issuer }),
      });
    }

    if (action === "confirm" || action === "verify" || action === "disable") {
      const { data: rl, error: rlError } = await admin.rpc("check_rate_limit", {
        p_key: `totp:${userId}`, p_max: 10, p_window_seconds: 300,
      });
      if (rlError) {
        return json({ error: "setup_pending", detail: "Rate-limit function not applied" }, 503);
      }
      if (rl && !rl.allowed) {
        return json(
          { error: "too_many_attempts", retry_after_seconds: rl.retry_after_seconds ?? 300 },
          429,
        );
      }
      if (!row) return json({ error: "not_enrolled" }, 409);
      if (action !== "confirm" && !row.enabled_at) {
        return json({ error: "not_enabled" }, 409);
      }
      const secret = await decryptSecret(row.secret_encrypted);
      if (!secret) {
        return json(
          { error: "setup_pending", detail: "Encryption key unavailable" },
          503,
        );
      }

      if (action === "confirm") {
        if (row.enabled_at) return json({ error: "already_enabled" }, 409);
        const r = verifyTotp(secret, String(body.code ?? ""), Date.now(), { window: 1 });
        if (!r.valid) return json({ error: "invalid_code" }, 400);

        const salt = hexEncode(crypto.getRandomValues(new Uint8Array(16)));
        const codes = Array.from({ length: 8 }, () =>
          formatRecoveryCode(crypto.getRandomValues(new Uint8Array(24))));
        await admin.from("user_recovery_codes").delete().eq("user_id", userId);
        const { error: codesError } = await admin
          .from("user_recovery_codes")
          .insert(codes.map((code) => ({
            user_id: userId,
            salt,
            code_hash: hashRecoveryCode(code, salt),
          })));
        if (codesError) return json({ error: codesError.message }, 500);
        const { error: enableError } = await admin
          .from("user_totp_secrets")
          .update({
            enabled_at: new Date().toISOString(),
            updated_at: new Date().toISOString(),
          })
          .eq("user_id", userId);
        if (enableError) return json({ error: enableError.message }, 500);
        // Recovery codes shown exactly once; only hashes are stored.
        return json({ ok: true, recovery_codes: codes });
      }

      const result = await verifyAnyCode(admin, userId, secret, body.code);
      if (action === "verify") {
        return json({ valid: result.valid, method: result.method });
      }
      // disable
      if (!result.valid) return json({ error: "invalid_code" }, 400);
      await admin.from("user_recovery_codes").delete().eq("user_id", userId);
      const { error } = await admin
        .from("user_totp_secrets")
        .delete()
        .eq("user_id", userId);
      if (error) return json({ error: error.message }, 500);
      return json({ ok: true, disabled: true });
    }

    return json({ error: "Unknown action" }, 400);
  } catch (err) {
    console.error("totp-manage failed:", err);
    return json({ error: "Internal error" }, 500);
  }
});
