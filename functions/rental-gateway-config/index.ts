// deno-lint-ignore-file no-explicit-any
// Phase 7: per-tenant payment gateway configuration.
// - Membership + role (owner/finance) verified server-side; platform admin ok.
// - Credentials are write-only, AES-GCM encrypted with
//   TENANT_SECRET_ENCRYPTION_KEY, never returned to the browser.
// - Saving settings never marks a gateway "live": deposits credit wallets
//   only after server-side webhook verification (billing-webhook /
//   zapupi-webhook), separate from platform subscription billing.
import { createAdminClient } from "../_shared/auth.ts";
import {
  audit, authorizeTenantRole, corsHeaders, encryptSecret, json,
} from "../_shared/tenant-secrets.ts";

const SUPPORTED = ["zapupi", "razorpay", "stripe"];
const SAFE_COLUMNS =
  "id,tenant_id,gateway,enabled,min_deposit,max_deposit,currency,has_credentials,created_at";

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response(null, { headers: corsHeaders });
  try {
    const admin = createAdminClient();
    const body = await req.json().catch(() => ({}));
    const { action, tenant_id, gateway } = body;
    if (!tenant_id) return json({ error: "tenant_id is required" }, 400);
    if (action !== "save") return json({ error: "Unknown action" }, 400);
    if (!SUPPORTED.includes(gateway)) return json({ error: "Unsupported gateway" }, 400);

    const auth = await authorizeTenantRole(req, admin, tenant_id, ["owner", "finance"]);
    if (!auth.allowed) return json({ error: auth.error }, auth.status);

    const min = body.min_deposit ?? null;
    const max = body.max_deposit ?? null;
    if (min != null && Number(min) < 0) return json({ error: "Minimum deposit cannot be negative" }, 400);
    if (min != null && max != null && Number(max) < Number(min)) {
      return json({ error: "Maximum deposit must be at least the minimum" }, 400);
    }
    const currency = body.currency ?? "INR";
    if (!/^[A-Z]{3}$/.test(currency)) return json({ error: "Currency must be a 3-letter code" }, 400);

    const row: Record<string, unknown> = {
      tenant_id, gateway,
      enabled: !!body.enabled,
      min_deposit: min, max_deposit: max, currency,
      updated_at: new Date().toISOString(),
    };

    const credentials = body.credentials ?? {};
    const hasNewCredentials = Object.values(credentials).some(
      (v) => typeof v === "string" && v.trim() !== "",
    );
    if (hasNewCredentials) {
      const encrypted = await encryptSecret(JSON.stringify(credentials));
      if (!encrypted) {
        return json({
          error: "Setup pending: TENANT_SECRET_ENCRYPTION_KEY is not configured on the server, so gateway credentials cannot be stored yet.",
          setup_pending: true,
        }, 503);
      }
      row.config_encrypted = encrypted;
      row.has_credentials = true;
    }
    if (row.enabled) {
      // Refuse to enable a gateway with no credentials on file.
      const { data: existing } = await admin
        .from("tenant_payment_gateways")
        .select("has_credentials")
        .eq("tenant_id", tenant_id)
        .eq("gateway", gateway)
        .maybeSingle();
      if (!hasNewCredentials && !existing?.has_credentials) {
        return json({ error: "Save gateway credentials before enabling this gateway." }, 400);
      }
    }

    const { data, error } = await admin
      .from("tenant_payment_gateways")
      .upsert(row, { onConflict: "tenant_id,gateway" })
      .select(SAFE_COLUMNS)
      .single();
    if (error) return json({ error: error.message }, 400);
    await audit(admin, tenant_id, auth.userId, "gateway.update", "tenant_payment_gateways", data.id);
    return json({ gateway: data });
  } catch (e) {
    console.error("rental-gateway-config failed:", e);
    return json({ error: "Gateway config failed" }, 500);
  }
});
