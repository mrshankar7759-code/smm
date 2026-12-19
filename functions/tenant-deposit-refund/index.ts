// deno-lint-ignore-file no-explicit-any
// Phase 9: refund a tenant customer deposit (owner/finance only).
//
// Order of operations is money-critical:
//   1. authorize (tenant membership owner/finance, or platform admin)
//   2. validate refund math (cumulative cap + wallet must cover reversal)
//   3. refund at the GATEWAY (Razorpay/Stripe API with tenant credentials)
//   4. ONLY after gateway success, reverse the wallet via RPC
//      reverse_tenant_deposit_atomic (migration 0008, idempotent)
// The wallet is never reversed before the gateway refund succeeds, and a
// gateway failure changes no local state.
//
// ZapUPI has no documented refund API: returns 422 manual-refund-required
// unless the caller passes manual_gateway_refund_confirmed=true with a
// reason (asserting they refunded in ZapUPI themselves), in which case
// step 3 is that attestation and the reversal reference is derived from
// manual_refund_reference (or deterministically from deposit+cumulative).
//
// Flag: RENTAL_TENANT_DEPOSITS_ENABLED must be exactly "true" (default OFF).
// If the reverse RPC is missing AFTER a gateway refund succeeded, this
// returns 503 setup_pending with the gateway refund id and audits the
// pending reversal — it never pretends the wallet was reversed, and it
// does not insert a deposit_refunds row that could poison the RPC's
// idempotency reference. Retrying is safe: Stripe/Razorpay idempotency
// keys are deterministic per deposit+cumulative amount.
import { createAdminClient } from "../_shared/auth.ts";
import {
  audit,
  authorizeTenantRole,
  corsHeaders,
  decryptSecret,
  json,
} from "../_shared/tenant-secrets.ts";
import {
  decideDepositRefund,
  gatewayRefundSupport,
  isDepositGateway,
  missingCredentialFields,
  refundReference,
  type DepositGateway,
} from "../_shared/tenant-deposit.ts";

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

const toMinor = (amount: number) => Math.round(amount * 100);

async function razorpayRefund(args: {
  paymentId: string;
  amount: number;
  credentials: Record<string, string>;
  depositId: string;
  idempotencyKey: string;
}): Promise<{ refundId: string } | { error: string; status: number }> {
  const auth = btoa(`${args.credentials.key_id}:${args.credentials.key_secret}`);
  const res = await fetch(
    `https://api.razorpay.com/v1/payments/${encodeURIComponent(args.paymentId)}/refund`,
    {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Basic ${auth}`,
        "X-Razorpay-Idempotency-Key": args.idempotencyKey,
      },
      body: JSON.stringify({
        amount: toMinor(args.amount),
        notes: { deposit_id: args.depositId },
        receipt: args.idempotencyKey.slice(0, 40),
      }),
      signal: AbortSignal.timeout(20_000),
    },
  );
  const data = (await res.json().catch(() => ({}))) as { id?: unknown; error?: { description?: string; message?: string } };
  if (!res.ok || !data?.id) {
    return {
      error: `Razorpay refund failed (${res.status}): ${data?.error?.description || "no refund id returned"}`,
      status: 502,
    };
  }
  return { refundId: String(data.id) };
}

async function stripeRefund(args: {
  gatewayTxnId: string;
  amount: number;
  credentials: Record<string, string>;
  depositId: string;
  idempotencyKey: string;
}): Promise<{ refundId: string } | { error: string; status: number }> {
  const form = new URLSearchParams();
  if (args.gatewayTxnId.startsWith("ch_")) form.set("charge", args.gatewayTxnId);
  else form.set("payment_intent", args.gatewayTxnId);
  form.set("amount", String(toMinor(args.amount)));
  form.set("metadata[deposit_id]", args.depositId);
  const res = await fetch("https://api.stripe.com/v1/refunds", {
    method: "POST",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded",
      Authorization: `Bearer ${args.credentials.secret_key}`,
      "Idempotency-Key": args.idempotencyKey,
    },
    body: form.toString(),
    signal: AbortSignal.timeout(20_000),
  });
  const data = (await res.json().catch(() => ({}))) as { id?: unknown; error?: { description?: string; message?: string } };
  if (!res.ok || !data?.id) {
    return {
      error: `Stripe refund failed (${res.status}): ${data?.error?.message || "no refund id returned"}`,
      status: 502,
    };
  }
  return { refundId: String(data.id) };
}

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") return new Response(null, { headers: corsHeaders });
  if (req.method !== "POST") return json({ error: "Method not allowed" }, 405);
  if (Deno.env.get("RENTAL_TENANT_DEPOSITS_ENABLED") !== "true") {
    return json(
      { success: false, setup_pending: true, error: "Setup pending: tenant deposits (feature flag off)." },
      503,
    );
  }

  try {
    const admin = createAdminClient();
    const body = await req.json().catch(() => ({}));
    const tenantId = body?.tenant_id;
    const depositId = body?.deposit_id;
    if (!tenantId || !depositId) {
      return json({ error: "tenant_id and deposit_id are required" }, 400);
    }

    const auth = await authorizeTenantRole(req, admin, tenantId, ["owner", "finance"]);
    if (!auth.allowed) return json({ error: auth.error }, auth.status);

    const { data: deposit, error: depositError } = await admin
      .from("tenant_deposits")
      .select("*")
      .eq("id", depositId)
      .eq("tenant_id", tenantId)
      .maybeSingle();
    if (depositError) {
      if (isMissingSchema(depositError)) {
        return json(
          { success: false, setup_pending: true, error: "Setup pending: tenant deposits schema (migration 0008)." },
          503,
        );
      }
      return json({ error: "Could not load the deposit." }, 500);
    }
    if (!deposit) return json({ error: "Deposit not found on this panel." }, 404);
    if (!isDepositGateway(deposit.gateway)) {
      return json({ error: `Unsupported gateway: ${deposit.gateway}` }, 422);
    }
    const gateway = deposit.gateway as DepositGateway;
    if (deposit.status === "refund_pending") {
      return json({ error: "A refund is already in progress for this deposit." }, 409);
    }
    if (!["credited", "partially_refunded"].includes(deposit.status)) {
      return json(
        { error: `Only credited deposits can be refunded (status: ${deposit.status}).` },
        409,
      );
    }

    const { data: wallet } = await admin
      .from("wallets")
      .select("balance")
      .eq("tenant_id", tenantId)
      .eq("user_id", deposit.user_id)
      .maybeSingle();

    const alreadyRefunded = Number(deposit.refunded_amount ?? 0);
    const decision = decideDepositRefund({
      depositAmount: Number(deposit.amount),
      alreadyRefunded,
      requestedAmount: body?.amount,
      walletBalance: Number(wallet?.balance ?? 0),
    });
    if (!decision.ok) {
      const status = decision.reason === "invalid_amount" ? 400 : 409;
      return json({ success: false, error: decision.detail, code: decision.reason }, status);
    }

    const cumulativeAfter = Math.round((alreadyRefunded + decision.refundAmount) * 100) / 100;
    const idempotencyKey = `deposit-refund-${deposit.id}-${cumulativeAfter.toFixed(2)}`;
    const reason = typeof body?.reason === "string" ? body.reason.trim().slice(0, 500) : "";

    /* ---- gateway refund first; wallet reversal only after success ---- */
    let gatewayRefundId: string;
    const support = gatewayRefundSupport(gateway);
    if (!support.supported) {
      // ZapUPI: manual refund attestation required, honestly labelled.
      if (body?.manual_gateway_refund_confirmed !== true || !reason) {
        return json(
          {
            success: false,
            code: "manual_refund_required",
            error:
              `${support.note} Refund in ZapUPI first, then retry with ` +
              "manual_gateway_refund_confirmed=true and a reason.",
          },
          422,
        );
      }
      gatewayRefundId =
        (typeof body?.manual_refund_reference === "string" &&
          body.manual_refund_reference.trim()) ||
        `manual:${deposit.id}:${cumulativeAfter.toFixed(2)}`;
    } else {
      if (!deposit.gateway_txn_id) {
        return json(
          { error: "Deposit has no gateway transaction id; refund via the gateway dashboard, then reconcile manually." },
          422,
        );
      }
      const { data: gatewayRow, error: gatewayError } = await admin
        .from("tenant_payment_gateways")
        .select("config_encrypted")
        .eq("tenant_id", tenantId)
        .eq("gateway", gateway)
        .maybeSingle();
      if (gatewayError && isMissingSchema(gatewayError)) {
        return json(
          { success: false, setup_pending: true, error: "Setup pending: tenant gateway schema." },
          503,
        );
      }
      if (!gatewayRow?.config_encrypted) {
        return json(
          { success: false, setup_pending: true, error: "Setup pending: gateway credentials not saved." },
          503,
        );
      }
      const decrypted = await decryptSecret(gatewayRow.config_encrypted);
      if (!decrypted) {
        return json(
          { success: false, setup_pending: true, error: "Setup pending: credential decryption unavailable." },
          503,
        );
      }
      let credentials: Record<string, string>;
      try {
        credentials = JSON.parse(decrypted);
      } catch {
        return json(
          { success: false, setup_pending: true, error: "Setup pending: stored credentials unreadable." },
          503,
        );
      }
      const missing = missingCredentialFields(gateway, credentials, "refund");
      if (missing.length > 0) {
        return json(
          {
            success: false,
            setup_pending: true,
            error: `Setup pending: refund credential field(s) missing: ${missing.join(", ")}.`,
            missing_fields: missing,
          },
          503,
        );
      }

      const result =
        gateway === "razorpay"
          ? await razorpayRefund({
              paymentId: deposit.gateway_txn_id,
              amount: decision.refundAmount,
              credentials,
              depositId: deposit.id,
              idempotencyKey,
            })
          : await stripeRefund({
              gatewayTxnId: deposit.gateway_txn_id,
              amount: decision.refundAmount,
              credentials,
              depositId: deposit.id,
              idempotencyKey,
            });
      if ("error" in result) {
        await audit(admin, tenantId, auth.userId, "deposit.refund_gateway_failed", "tenant_deposits", deposit.id);
        return json({ success: false, error: result.error }, result.status);
      }
      gatewayRefundId = result.refundId;
    }

    /* ---- gateway refund done: now reverse the wallet atomically ---- */
    const reference = refundReference(gateway, gatewayRefundId);
    if (!reference) return json({ error: "Could not derive refund reference." }, 500);

    const { data: rpc, error: rpcError } = await admin.rpc("reverse_tenant_deposit_atomic", {
      p_deposit_id: deposit.id,
      p_amount: decision.refundAmount,
      p_gateway_refund_id: gatewayRefundId,
      p_reference: reference,
    });
    if (rpcError || (rpc && rpc.ok === false && !rpc.already_reversed)) {
      await audit(admin, tenantId, auth.userId, "deposit.refund_reversal_pending", "tenant_deposits", deposit.id);
      if (rpcError && isMissingSchema(rpcError)) {
        return json(
          {
            success: false,
            setup_pending: true,
            error:
              "Gateway refund succeeded but reverse_tenant_deposit_atomic (migration 0008) " +
              "is not applied, so the wallet has NOT been reversed yet. Retry this refund " +
              "after the migration; the gateway idempotency key prevents a second refund.",
            gateway_refund_id: gatewayRefundId,
            reference,
            refund_amount: decision.refundAmount,
          },
          503,
        );
      }
      return json(
        {
          success: false,
          error:
            "Gateway refund succeeded but wallet reversal failed; retry this refund " +
            "(gateway idempotency prevents a second refund).",
          gateway_refund_id: gatewayRefundId,
          reference,
          refund_amount: decision.refundAmount,
        },
        502,
      );
    }

    await audit(admin, tenantId, auth.userId, "deposit.refunded", "tenant_deposits", deposit.id);
    return json({
      success: true,
      deposit_id: deposit.id,
      gateway,
      refund_amount: decision.refundAmount,
      wallet_reversal: decision.walletReversal,
      gateway_refund_id: gatewayRefundId,
      reference,
      remaining_refundable: decision.remainingRefundable,
      fully_refunded: decision.fullyRefunded,
      reason: reason || null,
    });
  } catch (e) {
    console.error("tenant-deposit-refund failed:", e);
    return json({ error: "Deposit refund failed" }, 500);
  }
});
