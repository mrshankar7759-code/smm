// deno-lint-ignore-file no-explicit-any
// Phase 9: start a tenant customer wallet deposit checkout.
//
// - User JWT required (verify_jwt=true in config.toml). Tenant is resolved
//   SERVER-SIDE from profiles.tenant_id; a body tenant_id is never trusted
//   (body carries gateway + amount + optional currency only).
// - Flag: RENTAL_TENANT_DEPOSITS_ENABLED must be exactly "true"
//   (default OFF -> 503 setup_pending, no writes).
// - Uses the TENANT's own gateway credentials (tenant_payment_gateways,
//   AES-GCM decrypted in-function) mapped to the env-shaped map billing.ts
//   adapters accept. Platform gateway env credentials are never used here.
// - This function NEVER credits a wallet. It inserts a pending
//   tenant_deposits row, asks the gateway for a hosted checkout, stores
//   gateway_ref, and returns the payment URL / client payload. Crediting
//   happens only in tenant-deposit-webhook after verification, via the
//   atomic credit RPC (migration 0008).
// - Gateway not configured / credentials missing / return URLs unset ->
//   honest 503 setup_pending. Suspended/maintenance tenant -> rejected.
// - Return URLs come from TENANT_DEPOSIT_SUCCESS_URL /
//   TENANT_DEPOSIT_CANCEL_URL (required for ZapUPI/Stripe hosted pages;
//   Razorpay Checkout.js needs none). Redirects credit nothing.
import { createAdminClient, requireUser } from "../_shared/auth.ts";
import {
  BillingError,
  createGatewayCheckout,
  type GatewayId,
} from "../_shared/billing.ts";
import {
  corsHeaders,
  decryptSecret,
  json,
} from "../_shared/tenant-secrets.ts";
import {
  depositInvoiceData,
  isDepositGateway,
  missingCredentialFields,
  tenantCredentialsToEnv,
  validateDepositRequest,
} from "../_shared/tenant-deposit.ts";

function setupPending(what: string): Response {
  return json(
    {
      success: false,
      setup_pending: true,
      error: `Setup pending: ${what} is not available yet. No deposit was started.`,
    },
    503,
  );
}

function isMissingSchema(error: { code?: unknown; message?: unknown } | null | undefined): boolean {
  if (!error) return false;
  const code = String(error.code ?? "");
  if (["42P01", "42703", "42883", "PGRST202", "PGRST205"].includes(code)) return true;
  const msg = String(error.message ?? "").toLowerCase();
  return (
    msg.includes("does not exist") ||
    msg.includes("could not find the function") ||
    msg.includes("could not find the table") ||
    msg.includes("schema cache")
  );
}

const REASON_STATUS: Record<string, number> = {
  gateway_not_configured: 503,
  credentials_missing: 503,
  gateway_disabled: 409,
  tenant_not_operational: 403,
  invalid_amount: 400,
  below_min: 400,
  above_max: 400,
  currency_mismatch: 400,
};

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") return new Response(null, { headers: corsHeaders });
  if (req.method !== "POST") return json({ error: "Method not allowed" }, 405);
  if (Deno.env.get("RENTAL_TENANT_DEPOSITS_ENABLED") !== "true") {
    return setupPending("tenant deposits (feature flag off)");
  }

  try {
    const admin = createAdminClient();
    const caller = await requireUser(req, admin);
    if (!caller?.userId) return json({ error: "Authorization required" }, 401);
    const userId = caller.userId;

    const body = await req.json().catch(() => ({}));
    const gateway = body?.gateway;
    if (!isDepositGateway(gateway)) {
      return json({ error: "gateway must be zapupi, razorpay or stripe" }, 400);
    }

    // Tenant from the profile, never from the body.
    const { data: profile, error: profileError } = await admin
      .from("profiles")
      .select("tenant_id,customer_status,email")
      .eq("user_id", userId)
      .maybeSingle();
    if (profileError) {
      if (isMissingSchema(profileError)) return setupPending("tenant profile schema");
      return json({ error: "Could not resolve your panel." }, 500);
    }
    if (!profile?.tenant_id) {
      return json({ error: "Your account is not attached to a panel." }, 403);
    }
    if (profile.customer_status === "suspended") {
      return json({ error: "Your account is suspended on this panel." }, 403);
    }
    const tenantId = profile.tenant_id as string;

    const { data: tenant, error: tenantError } = await admin
      .from("tenants")
      .select("id,status,name")
      .eq("id", tenantId)
      .maybeSingle();
    if (tenantError) {
      if (isMissingSchema(tenantError)) return setupPending("tenants table");
      return json({ error: "Could not resolve your panel." }, 500);
    }
    if (!tenant) return json({ error: "Panel not found." }, 404);

    // Maintenance mode lives on tenant_settings; treat as not operational.
    let tenantStatus: string | null = tenant.status ?? null;
    const { data: settings, error: settingsError } = await admin
      .from("tenant_settings")
      .select("maintenance_mode")
      .eq("tenant_id", tenantId)
      .maybeSingle();
    if (settingsError && isMissingSchema(settingsError)) {
      return setupPending("tenant settings schema");
    }
    if (settings?.maintenance_mode) tenantStatus = "maintenance";

    const { data: gatewayRow, error: gatewayError } = await admin
      .from("tenant_payment_gateways")
      .select("enabled,has_credentials,min_deposit,max_deposit,currency,config_encrypted")
      .eq("tenant_id", tenantId)
      .eq("gateway", gateway)
      .maybeSingle();
    if (gatewayError) {
      if (isMissingSchema(gatewayError)) return setupPending("tenant payment gateways schema");
      return json({ error: "Could not load gateway configuration." }, 500);
    }

    const decision = validateDepositRequest({
      gateway,
      amount: body?.amount,
      currency: body?.currency ?? null,
      gatewayConfig: gatewayRow ?? null,
      tenantStatus,
    });
    if (!decision.ok) {
      const status = REASON_STATUS[decision.reason] ?? 400;
      return json(
        {
          success: false,
          error: decision.detail,
          code: decision.reason,
          ...(status === 503 ? { setup_pending: true } : {}),
        },
        status,
      );
    }

    // Decrypt tenant credentials; never fall back to platform env.
    if (!gatewayRow?.config_encrypted) return setupPending("gateway credentials");
    const decrypted = await decryptSecret(gatewayRow.config_encrypted);
    if (!decrypted) return setupPending("gateway credential decryption key");
    let credentials: Record<string, string>;
    try {
      credentials = JSON.parse(decrypted);
    } catch {
      return setupPending("stored gateway credentials (unreadable)");
    }
    const missing = missingCredentialFields(gateway, credentials, "checkout");
    if (missing.length > 0) {
      return json(
        {
          success: false,
          setup_pending: true,
          error: `Setup pending: gateway credential field(s) missing: ${missing.join(", ")}.`,
          missing_fields: missing,
        },
        503,
      );
    }

    const successUrl = Deno.env.get("TENANT_DEPOSIT_SUCCESS_URL") ?? "";
    const cancelUrl = Deno.env.get("TENANT_DEPOSIT_CANCEL_URL") ?? "";
    if (gateway !== "razorpay" && (!successUrl || !cancelUrl)) {
      return setupPending("deposit return URLs (TENANT_DEPOSIT_SUCCESS_URL/CANCEL_URL)");
    }

    const depositId = crypto.randomUUID();
    const reference = crypto.randomUUID();
    const invoice = depositInvoiceData({
      deposit: {
        id: depositId,
        amount: decision.amount,
        currency: decision.currency,
        gateway,
        status: "pending",
        created_at: new Date().toISOString(),
        reference,
      },
      tenantName: tenant.name ?? null,
      customerEmail: profile.email ?? null,
    });

    const { error: insertError } = await admin.from("tenant_deposits").insert({
      id: depositId,
      tenant_id: tenantId,
      user_id: userId,
      gateway,
      amount: decision.amount,
      currency: decision.currency,
      status: "pending",
      reference,
      invoice_number: invoice.invoiceNumber,
    });
    if (insertError) {
      if (isMissingSchema(insertError)) return setupPending("tenant deposits schema (migration 0008)");
      console.error("tenant_deposits insert failed:", insertError.message);
      return json({ error: "Could not start the deposit." }, 500);
    }

    const functionsBase = (
      Deno.env.get("BILLING_PUBLIC_FUNCTIONS_URL") || Deno.env.get("SUPABASE_URL")!
    ).replace(/\/$/, "");

    let checkout;
    try {
      checkout = await createGatewayCheckout(
        gateway as GatewayId,
        {
          amount: decision.amount,
          currency: decision.currency,
          reference,
          description: `Wallet deposit (${tenant.name ?? "panel"})`,
          successUrl,
          cancelUrl,
          webhookUrl:
            `${functionsBase}/functions/v1/tenant-deposit-webhook` +
            `?gateway=${gateway}&tenant=${tenantId}`,
          customerEmail: profile.email ?? null,
          metadata: { tenant_id: tenantId, deposit_id: depositId, user_id: userId },
        },
        tenantCredentialsToEnv(gateway, credentials),
      );
    } catch (e) {
      const err = e as BillingError;
      await admin
        .from("tenant_deposits")
        .update({
          status: "failed",
          failed_at: new Date().toISOString(),
          failure_reason: `checkout_creation_failed: ${err.message}`.slice(0, 500),
          updated_at: new Date().toISOString(),
        })
        .eq("id", depositId)
        .eq("status", "pending");
      if (err.code === "not_configured") {
        return json(
          { success: false, setup_pending: true, error: err.message, deposit_id: depositId },
          503,
        );
      }
      console.error("tenant deposit checkout failed:", err.message);
      return json(
        { success: false, error: "Gateway could not start the payment. Please retry.", deposit_id: depositId },
        502,
      );
    }

    const { error: refError } = await admin
      .from("tenant_deposits")
      .update({ gateway_ref: checkout.gatewayRef, updated_at: new Date().toISOString() })
      .eq("id", depositId);
    if (refError) {
      // Payment page exists; webhook also falls back to reference lookup.
      console.error("gateway_ref store failed:", refError.message);
    }

    return json({
      success: true,
      deposit_id: depositId,
      gateway,
      amount: decision.amount,
      currency: decision.currency,
      status: "pending",
      payment_url: checkout.paymentUrl,
      client_payload: checkout.clientPayload,
    });
  } catch (e) {
    console.error("tenant-deposit-checkout failed:", e);
    return json({ error: "Deposit checkout failed" }, 500);
  }
});
