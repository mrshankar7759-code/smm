// deno-lint-ignore-file no-explicit-any
// Phase 7: tenant secret handling for provider/gateway credentials.
// - Caller must be a member of the tenant with an allowed role, or the
//   platform admin. Tenant ID in the body is only a claim: membership is
//   verified server-side against tenant_memberships.
// - Secrets are AES-GCM encrypted with TENANT_SECRET_ENCRYPTION_KEY
//   (base64-encoded 32-byte key, set in the VPS function env). If the key
//   is not configured, saving secrets fails honestly with setup_pending —
//   plaintext is never stored as a fallback.
// - Decrypted secrets are used only inside edge functions and are never
//   returned to the browser.
import { getCaller, isAdmin } from "./auth.ts";

export const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers":
    "authorization, x-client-info, apikey, content-type",
};

export function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...corsHeaders, "Content-Type": "application/json" },
  });
}

export async function authorizeTenantRole(
  req: Request,
  admin: any,
  tenantId: string,
  allowedRoles: string[],
): Promise<{ allowed: boolean; userId: string | null; status: number; error?: string }> {
  const caller = await getCaller(req, admin);
  if (caller.kind !== "user" || !caller.userId) {
    return { allowed: false, userId: null, status: 401, error: "Authorization required" };
  }
  if (await isAdmin(caller.userId, admin)) {
    return { allowed: true, userId: caller.userId, status: 200 };
  }
  const { data, error } = await admin
    .from("tenant_memberships")
    .select("role")
    .eq("tenant_id", tenantId)
    .eq("user_id", caller.userId)
    .maybeSingle();
  if (error) {
    const missing = (error.message ?? "").toLowerCase().includes("does not exist");
    return {
      allowed: false, userId: caller.userId, status: missing ? 503 : 403,
      error: missing ? "Setup pending: rental migration not applied" : "Access denied",
    };
  }
  if (!data || !allowedRoles.includes(data.role)) {
    return { allowed: false, userId: caller.userId, status: 403, error: "Access denied" };
  }
  return { allowed: true, userId: caller.userId, status: 200 };
}

async function encryptionKey(): Promise<CryptoKey | null> {
  const raw = Deno.env.get("TENANT_SECRET_ENCRYPTION_KEY");
  if (!raw) return null;
  try {
    const bytes = Uint8Array.from(atob(raw), (c) => c.charCodeAt(0));
    if (bytes.length !== 32) return null;
    return await crypto.subtle.importKey("raw", bytes, "AES-GCM", false, [
      "encrypt",
      "decrypt",
    ]);
  } catch {
    return null;
  }
}

const b64 = (buf: ArrayBuffer | Uint8Array) =>
  btoa(String.fromCharCode(...new Uint8Array(buf as ArrayBuffer)));
const unb64 = (s: string) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

/** Returns "v1:<iv_b64>:<ciphertext_b64>" or null when no key is configured. */
export async function encryptSecret(plaintext: string): Promise<string | null> {
  const key = await encryptionKey();
  if (!key) return null;
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    key,
    new TextEncoder().encode(plaintext),
  );
  return `v1:${b64(iv)}:${b64(ct)}`;
}

export async function decryptSecret(stored: string): Promise<string | null> {
  const key = await encryptionKey();
  if (!key || !stored.startsWith("v1:")) return null;
  const [, ivB64, ctB64] = stored.split(":");
  try {
    const pt = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: unb64(ivB64) },
      key,
      unb64(ctB64),
    );
    return new TextDecoder().decode(pt);
  } catch {
    return null;
  }
}

export async function audit(
  admin: any,
  tenantId: string,
  actorId: string | null,
  action: string,
  entity: string,
  entityId: string,
) {
  // Best-effort: audit failure must not break the operation, but is logged.
  const { error } = await admin.from("audit_logs").insert({
    tenant_id: tenantId, actor_id: actorId, action, entity, entity_id: entityId,
  });
  if (error) console.error("audit insert failed:", error.message);
}
