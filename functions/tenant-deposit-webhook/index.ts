// deno-lint-ignore-file no-explicit-any
// Phase 9: gateway webhooks for tenant customer deposits.
// POST /functions/v1/tenant-deposit-webhook?gateway=zapupi|razorpay|stripe&tenant=<uuid>
//
// verify_jwt=false (gateways send no Supabase JWT); authenticity is proven
// in code before ANY state change, with the TENANT's own credentials:
//   razorpay  HMAC-SHA256(raw body, tenant webhook_secret)
//   stripe    t/v1 HMAC(raw body, tenant webhook_secret) + 300s tolerance
//   zapupi    no signature exists -> server-to-server order-status
//             re-verification with the tenant zap_key (payload is a hint)
// (all via billing.ts verifyWebhook with the tenant env-shaped map).
//
// Crediting: ONLY here, ONLY on a verified success matching the
// server-created tenant_deposits row (amount/currency/tenant), and ONLY
// via RPC credit_tenant_deposit_atomic(p_deposit_id, p_gateway_txn_id,
// p_reference) (migration 0008, idempotent, service-role only). If the
// RPC/schema is missing -> 503 setup_pending so the gateway retries; the
// wallet is NEVER credited manually as a fallback. Browser redirects
// credit nothing. Duplicate delivery -> 200 no-op (webhook_events dedupe
// + already-credited check + idempotent RPC reference).
//
// Failure: a pending deposit is marked failed; a late failure NEVER fails
// a credited deposit. Refund: wallet reversal only via RPC
// reverse_tenant_deposit_atomic with a deterministic refund reference;
// ZapUPI refund amounts are not reported reliably, so those are recorded
// for manual reconciliation instead of guessing an amount.
//
// Note: this function intentionally does NOT check the
// RENTAL_TENANT_DEPOSITS_ENABLED flag — a verified payment for an
// already-created deposit must still credit even if new checkouts were
// switched off in the meantime.
import { createAdminClient } from "../_shared/auth.ts";
import {
  BillingError,
  verifyWebhook,
  type GatewayId,
  type VerifiedPaymentEvent,
} from "../_shared/billing.ts";
import { audit, decryptSecret, json } from "../_shared/tenant-secrets.ts";
import {
  decideDepositCreditEvent,
  decideDepositFailure,
  decideDepositRefund,
  isDepositGateway,
  missingCredentialFields,
  refundDeltaForWebhook,
  refundReference,
  tenantCredentialsToEnv,
  type DepositGateway,
} from "../_shared/tenant-deposit.ts";

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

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

async function sha256Hex(text: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

/** Best-effort gateway refund id from an ALREADY VERIFIED raw body. */
function extractGatewayRefundId(gateway: DepositGateway, rawBody: string): string | null {
  try {
    const payload = JSON.parse(rawBody);
    if (gateway === "razorpay") {
      const id = payload?.payload?.refund?.entity?.id;
      return id ? String(id) : null;
    }
    if (gateway === "stripe") {
      const obj = payload?.data?.object ?? {};
      const id = obj?.refunds?.data?.[0]?.id ?? obj?.latest_charge;
      return id ? String(id) : null;
    }
  } catch {
    // non-JSON (ZapUPI form posts): no refund id to extract
  }
  return null;
}

Deno.serve(async (req: Request) => {
  if (req.method !== "POST") return json({ error: "Method not allowed" }, 405);
  const url = new URL(req.url);
  const gateway = url.searchParams.get("gateway");
  const tenantId = url.searchParams.get("tenant") ?? "";
  if (!isDepositGateway(gateway)) {
    return json({ error: "gateway query param must be zapupi|razorpay|stripe" }, 400);
  }
  if (!UUID_RE.test(tenantId)) return json({ error: "tenant query param must be a uuid" }, 400);

  const rawBody = await req.text(); // exact bytes: HMACs break on re-encoding
  const admin = createAdminClient();

  // Tenant gateway config + credentials (never platform env).
  const { data: gatewayRow, error: gatewayError } = await admin
    .from("tenant_payment_gateways")
    .select("enabled,has_credentials,config_encrypted")
    .eq("tenant_id", tenantId)
    .eq("gateway", gateway)
    .maybeSingle();
  if (gatewayError) {
    if (isMissingSchema(gatewayError)) {
      return json({ error: "Setup pending: tenant gateway schema not applied", setup_pending: true }, 503);
    }
    return json({ error: "Could not load gateway configuration" }, 500);
  }
  if (!gatewayRow?.config_encrypted) {
    return json({ error: "Setup pending: gateway not configured for this tenant", setup_pending: true }, 503);
  }
  const decrypted = await decryptSecret(gatewayRow.config_encrypted);
  if (!decrypted) {
    return json({ error: "Setup pending: credential decryption unavailable", setup_pending: true }, 503);
  }
  let credentials: Record<string, string>;
  try {
    credentials = JSON.parse(decrypted);
  } catch {
    return json({ error: "Setup pending: stored credentials unreadable", setup_pending: true }, 503);
  }
  const missing = missingCredentialFields(gateway, credentials, "webhook");
  if (missing.length > 0) {
    return json(
      { error: `Setup pending: webhook credential field(s) missing: ${missing.join(", ")}`, setup_pending: true },
      503,
    );
  }

  let event: VerifiedPaymentEvent;
  try {
    event = await verifyWebhook(
      gateway as GatewayId,
      rawBody,
      req.headers,
      tenantCredentialsToEnv(gateway, credentials),
    );
  } catch (e) {
    const err = e as BillingError;
    if (err.code === "invalid_signature") return json({ error: "Invalid signature" }, 400);
    if (err.code === "not_configured") {
      return json({ error: err.message, setup_pending: true }, 503);
    }
    return json({ error: err.message }, 502); // gateway retries
  }

  if (event.status === "ignored" && !event.checkoutRef && gateway === "zapupi") {
    return json({ ok: true, ignored: "no order ref" });
  }

  // Dedupe via webhook_events unique(source, event_key). Tenant is part of
  // the event key: the same gateway txn id on two tenants is two events.
  const source = `tenant-deposit:${gateway}`;
  const eventKey = `${tenantId}:${event.eventKey}`;
  let webhookRowId: string | null = null;
  const { data: inserted, error: insertErr } = await admin
    .from("webhook_events")
    .insert({
      source,
      event_key: eventKey,
      payload_hash: await sha256Hex(rawBody),
      status: "received",
      attempts: 1,
      tenant_id: tenantId,
    })
    .select("id")
    .single();
  if (insertErr) {
    if (isMissingSchema(insertErr)) {
      return json({ error: "Setup pending: webhook_events schema not applied", setup_pending: true }, 503);
    }
    const { data: existing } = await admin
      .from("webhook_events")
      .select("*")
      .eq("source", source)
      .eq("event_key", eventKey)
      .maybeSingle();
    if (!existing) return json({ error: "Could not record webhook event" }, 500);
    const staleReceived =
      existing.status === "received" &&
      Date.now() - new Date(existing.created_at).getTime() > 10 * 60 * 1000;
    if (existing.status === "processed" || (existing.status === "received" && !staleReceived)) {
      return json({ ok: true, duplicate: true });
    }
    // Errored / crashed attempt: reprocess (handlers below are idempotent).
    webhookRowId = existing.id;
    await admin
      .from("webhook_events")
      .update({ status: "received", attempts: (existing.attempts ?? 0) + 1, last_error: null })
      .eq("id", existing.id);
  } else {
    webhookRowId = inserted.id;
  }

  const finish = async (status: string, lastError?: string) => {
    if (!webhookRowId) return;
    await admin
      .from("webhook_events")
      .update({
        status,
        last_error: lastError ?? null,
        processed_at: status === "processed" ? new Date().toISOString() : null,
      })
      .eq("id", webhookRowId);
  };

  try {
    if (event.status === "ignored") {
      await finish("processed");
      return json({ ok: true, ignored: event.rawStatus });
    }
    if (event.status === "pending") {
      await finish("processed");
      return json({ ok: true, pending: true });
    }

    // Locate the deposit: gateway_ref first, then our reference (Stripe
    // refund metadata carries it), then gateway txn id (Razorpay refunds
    // carry payment_id only). Always tenant + gateway scoped.
    let deposit: Record<string, unknown> & { id: string } | null = null;
    const lookups: [string, string | null][] = [
      ["gateway_ref", event.checkoutRef],
      ["reference", event.checkoutRef],
      ["gateway_txn_id", event.gatewayTxnId],
    ];
    for (const [column, value] of lookups) {
      if (!value || deposit) continue;
      const { data, error } = await admin
        .from("tenant_deposits")
        .select("*")
        .eq("tenant_id", tenantId)
        .eq("gateway", gateway)
        .eq(column, value)
        .maybeSingle();
      if (error && isMissingSchema(error)) {
        await finish("error", "tenant_deposits schema missing");
        return json({ error: "Setup pending: tenant deposits schema (migration 0008)", setup_pending: true }, 503);
      }
      deposit = data ?? null;
    }
    if (!deposit) {
      await finish("processed", "unknown deposit ref");
      return json({ ok: true, ignored: "unknown deposit ref" });
    }

    /* ---------------- verified success -> atomic credit ---------------- */
    if (event.status === "success") {
      const decision = decideDepositCreditEvent({
        depositStatus: String(deposit.status),
        depositAmount: Number(deposit.amount),
        depositCurrency: String(deposit.currency),
        depositTenantId: String(deposit.tenant_id),
        eventTenantId: tenantId,
        verifiedAmount: event.amount,
        verifiedCurrency: event.currency,
        // ZapUPI may omit the UTR; gateway_ref is a stable fallback id.
        gatewayTxnId: event.gatewayTxnId ?? (deposit.gateway_ref as string | null) ?? (deposit.reference as string | null),
        gateway,
      });
      if (!decision.credit) {
        await finish("processed", decision.reason);
        return json({
          ok: decision.idempotentReplay,
          duplicate: decision.idempotentReplay,
          reason: decision.reason,
          deposit_id: deposit.id,
        });
      }
      const gatewayTxnId = event.gatewayTxnId ?? (deposit.gateway_ref as string | null) ?? (deposit.reference as string | null);
      const { data: rpc, error: rpcError } = await admin.rpc("credit_tenant_deposit_atomic", {
        p_deposit_id: deposit.id,
        p_gateway_txn_id: gatewayTxnId,
        p_reference: decision.reference,
      });
      if (rpcError) {
        await finish("error", rpcError.message);
        if (isMissingSchema(rpcError)) {
          return json(
            { error: "Setup pending: credit_tenant_deposit_atomic (migration 0008) not applied; no manual credit made", setup_pending: true },
            503,
          );
        }
        return json({ error: "Credit failed; gateway should retry" }, 502);
      }
      if (rpc && rpc.ok === false && !rpc.already_credited) {
        await finish("error", String(rpc.error ?? "credit rejected"));
        return json({ ok: false, reason: rpc.error ?? "credit_rejected", deposit_id: deposit.id });
      }
      await audit(admin, tenantId, null, "deposit.credited", "tenant_deposits", deposit.id);
      await finish("processed");
      return json({ ok: true, credited: true, deposit_id: deposit.id, amount: decision.amount });
    }

    /* ---------------- verified failure ---------------- */
    if (event.status === "failed") {
      const decision = decideDepositFailure({
        status: deposit.status,
        verifiedStatus: event.status,
      });
      if (decision.action === "mark_failed") {
        // Guarded by current status: a racing credit wins, never overwritten.
        await admin
          .from("tenant_deposits")
          .update({
            status: "failed",
            failed_at: new Date().toISOString(),
            failure_reason: `gateway_${event.rawStatus}`.slice(0, 500),
            updated_at: new Date().toISOString(),
          })
          .eq("id", deposit.id)
          .eq("status", "pending");
      }
      await finish("processed", decision.action === "mark_failed" ? undefined : decision.reason);
      return json({ ok: true, action: decision.action, deposit_id: deposit.id });
    }

    /* ---------------- verified refund -> atomic reversal ---------------- */
    if (event.status === "refunded") {
      if (deposit.status === "pending" || deposit.status === "paid") {
        // Refunded before any credit landed: block a later credit of
        // refunded money; no wallet reversal (nothing was credited).
        await admin
          .from("tenant_deposits")
          .update({
            status: "failed",
            failed_at: new Date().toISOString(),
            failure_reason: "refunded_before_credit",
            updated_at: new Date().toISOString(),
          })
          .eq("id", deposit.id)
          .in("status", ["pending", "paid"]);
        await audit(admin, tenantId, null, "deposit.refunded_before_credit", "tenant_deposits", deposit.id);
        await finish("processed", "refunded_before_credit");
        return json({ ok: true, action: "refunded_before_credit", deposit_id: deposit.id });
      }
      if (deposit.status === "refunded") {
        await finish("processed");
        return json({ ok: true, duplicate: true, deposit_id: deposit.id });
      }

      const alreadyRefunded = Number(deposit.refunded_amount ?? 0);
      const delta = refundDeltaForWebhook({
        gateway,
        eventAmount: event.amount,
        alreadyRefunded,
        depositAmount: Number(deposit.amount),
      });
      if (!delta || delta.delta <= 0) {
        // ZapUPI / unknown amount: record for manual reconciliation,
        // never guess a reversal amount.
        await audit(admin, tenantId, null, "deposit.refund_manual_reconciliation", "tenant_deposits", deposit.id);
        await finish("processed", "refund amount unknown; manual reconciliation required");
        return json({ ok: true, manual_reconciliation: true, deposit_id: deposit.id });
      }

      const { data: wallet } = await admin
        .from("wallets")
        .select("balance")
        .eq("tenant_id", tenantId)
        .eq("user_id", deposit.user_id as string)
        .maybeSingle();
      const refund = decideDepositRefund({
        depositAmount: Number(deposit.amount),
        alreadyRefunded,
        requestedAmount: delta.delta,
        walletBalance: Number(wallet?.balance ?? 0),
      });
      if (!refund.ok) {
        // Gateway already returned the money but the wallet cannot cover
        // the reversal: surface for manual handling, do not force negative.
        await audit(admin, tenantId, null, "deposit.refund_reversal_blocked", "tenant_deposits", deposit.id);
        await finish("processed", `refund reversal blocked: ${refund.reason}`);
        return json({ ok: false, reason: refund.reason, manual_reconciliation: true, deposit_id: deposit.id });
      }

      const gatewayRefundId =
        extractGatewayRefundId(gateway, rawBody) ??
        `${event.gatewayTxnId ?? (deposit.gateway_ref as string | null) ?? deposit.id}:${delta.cumulativeRefunded.toFixed(2)}`;
      const reference = refundReference(gateway, gatewayRefundId);
      if (!reference) {
        await finish("processed", "missing refund reference");
        return json({ ok: false, reason: "missing_reference", deposit_id: deposit.id });
      }
      const { data: rpc, error: rpcError } = await admin.rpc("reverse_tenant_deposit_atomic", {
        p_deposit_id: deposit.id,
        p_amount: refund.refundAmount,
        p_gateway_refund_id: gatewayRefundId,
        p_reference: reference,
      });
      if (rpcError) {
        await finish("error", rpcError.message);
        if (isMissingSchema(rpcError)) {
          return json(
            { error: "Setup pending: reverse_tenant_deposit_atomic (migration 0008) not applied; no manual reversal made", setup_pending: true },
            503,
          );
        }
        return json({ error: "Reversal failed; gateway should retry" }, 502);
      }
      if (rpc && rpc.ok === false && !rpc.already_reversed) {
        await finish("error", String(rpc.error ?? "reversal rejected"));
        return json({ ok: false, reason: rpc.error ?? "reversal_rejected", deposit_id: deposit.id });
      }
      await audit(admin, tenantId, null, "deposit.refund_reversed", "tenant_deposits", deposit.id);
      await finish("processed");
      return json({
        ok: true,
        reversed: refund.refundAmount,
        fully_refunded: refund.fullyRefunded,
        deposit_id: deposit.id,
      });
    }

    await finish("processed");
    return json({ ok: true, ignored: event.rawStatus });
  } catch (e) {
    console.error("tenant-deposit-webhook failed:", e);
    await finish("error", (e as Error).message);
    return json({ error: "Webhook processing failed" }, 500);
  }
});
