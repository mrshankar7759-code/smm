// deno-lint-ignore-file no-explicit-any
// Phase 8: tenant-aware background jobs cron.
//
// Auth (verify_jwt=false must be declared in config.toml at deploy time;
// enforced here — same pattern as sync-order-status/subscription-cron):
// service-role bearer, or x-cron-secret matching CRON_SECRET. If
// CRON_SECRET is unset only the service-role bearer <redacted> accepted;
// user JWTs (even admin) are not.
//
// Batches (each isolated; a failure in one never stops the others, and
// the response summarises counts per batch):
//   1. order_status_sync — processing/pending orders with a provider
//      order id (limit 100, oldest first). Global-provider orders go
//      through the shared syncOrderStatus (Phase 3a refunds). Orders
//      fulfilled by a TENANT provider (orders.tenant_provider_id, 0007)
//      are polled with that tenant's decrypted provider key and refunded
//      through the same atomic, stable-reference refund RPC, so a
//      re-run can never double-refund. Counts are broken down by tenant.
//   2. drip_runs — invoke execute-drip-run (atomic per-run claim there
//      makes overlaps safe).
//   3. provider_sync — invoke tenant-provider-sync {action:"sync_due"}
//      (per-tenant interval from tenant_margin_settings; diff-based, so
//      re-runs are idempotent).
//   4. failed_order_notifications — recently failed/cancelled orders
//      notify their customer once ever per order+outcome
//      (dedupe_key order-failed:<order_id>:<status>).
//
// Idempotency/retry: a run-window claim row in tenant_job_runs (0007,
// unique run_key) makes overlapping invocations in the same 10-minute
// window skip instead of double-working; if that table is missing the
// batches still run (each is individually idempotent) and the summary
// honestly reports setup_pending. NOT scheduled anywhere by this code —
// pg_cron/external scheduler wiring is a deployment step.
import {
  constantTimeEqual,
  createAdminClient,
  extractBearerToken,
  isServiceBearer,
} from "../_shared/auth.ts";
import { notify } from "../_shared/billing-provision.ts";
import { mapProviderStatus, partialRefundAmount, roundMoney } from "../_shared/money.ts";
import { ORDER_WITH_PROVIDER_SELECT, syncOrderStatus } from "../_shared/order-status.ts";
import { decryptSecret } from "../_shared/tenant-secrets.ts";
import { safeProviderFetch } from "../_shared/ssrf.ts";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers":
    "authorization, x-client-info, apikey, content-type, x-cron-secret",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
};

const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { ...corsHeaders, "Content-Type": "application/json" },
  });

function isAuthorized(req: Request): boolean {
  const token = extractBearerToken(req.headers.get("authorization"));
  if (isServiceBearer(token, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY"))) return true;
  const cronSecret = Deno.env.get("CRON_SECRET");
  const presented = req.headers.get("x-cron-secret");
  if (!cronSecret || !presented) return false;
  return constantTimeEqual(presented, cronSecret);
}

function isMissingTable(error: any): boolean {
  const msg = String(error?.message ?? "").toLowerCase();
  return (
    msg.includes("does not exist") ||
    msg.includes("could not find the table") ||
    msg.includes("could not find the") ||
    error?.code === "42P01" ||
    error?.code === "PGRST205" ||
    error?.code === "42703"
  );
}

/** 10-minute run window key, e.g. tenant-jobs:2026-12-14T10:20. */
function runWindowKey(now = new Date()): string {
  const floored = new Date(now);
  floored.setUTCMinutes(Math.floor(floored.getUTCMinutes() / 10) * 10, 0, 0);
  return `tenant-jobs:${floored.toISOString().slice(0, 16)}`;
}

/**
 * Claim this run window. Returns "claimed" | "already_running_or_done" |
 * "setup_pending" (table missing — proceed, batches are idempotent).
 * A stale 'running' claim (>30 min) or a 'failed' claim may be retaken.
 */
async function claimRunWindow(
  admin: any,
  runKey: string,
): Promise<{ state: string; runId: string | null }> {
  const { data, error } = await admin
    .from("tenant_job_runs")
    .insert({ job_name: "tenant-jobs-cron", run_key: runKey, status: "running" })
    .select("id")
    .single();
  if (!error) return { state: "claimed", runId: data.id };
  if (isMissingTable(error)) return { state: "setup_pending", runId: null };

  const { data: existing } = await admin
    .from("tenant_job_runs")
    .select("id,status,started_at")
    .eq("run_key", runKey)
    .maybeSingle();
  if (!existing) return { state: "setup_pending", runId: null };
  const started = existing.started_at ? new Date(existing.started_at).getTime() : NaN;
  const stale = !Number.isFinite(started) || Date.now() - started >= 30 * 60_000;
  if (existing.status === "failed" || (existing.status === "running" && stale)) {
    const { data: retaken } = await admin
      .from("tenant_job_runs")
      .update({ status: "running", started_at: new Date().toISOString(), finished_at: null })
      .eq("id", existing.id)
      .eq("status", existing.status)
      .select("id")
      .maybeSingle();
    if (retaken) return { state: "claimed", runId: retaken.id };
  }
  return { state: "already_running_or_done", runId: existing.id };
}

async function finishRun(
  admin: any,
  runId: string | null,
  status: "completed" | "failed",
  summary: Record<string, unknown>,
) {
  if (!runId) return;
  const { error } = await admin.from("tenant_job_runs").update({
    status,
    finished_at: new Date().toISOString(),
    summary,
  }).eq("id", runId);
  if (error) console.error("tenant_job_runs finish failed:", error.message);
}

/* ---- tenant-provider order status (mirror of order-status.ts money rules) ---- */

async function syncTenantProviderOrder(
  admin: any,
  order: any,
  providerCache: Map<string, any>,
): Promise<{ status?: string; refunded?: number; skipped?: boolean; error?: string }> {
  let provider = providerCache.get(order.tenant_provider_id);
  if (provider === undefined) {
    const { data } = await admin
      .from("tenant_providers")
      .select("id,tenant_id,api_url,api_key_encrypted,is_active")
      .eq("id", order.tenant_provider_id)
      .maybeSingle();
    // Tenant isolation: a provider row from another tenant never serves
    // this order, even if the FK was somehow crossed.
    provider =
      data && order.tenant_id && data.tenant_id !== order.tenant_id ? null : data;
    providerCache.set(order.tenant_provider_id, provider);
  }
  if (!provider || !provider.is_active || !order.provider_order_id) {
    return { skipped: true };
  }
  const apiKey = provider.api_key_encrypted
    ? await decryptSecret(provider.api_key_encrypted)
    : null;
  if (!apiKey) return { error: "Provider key cannot be decrypted (setup pending)" };

  let providerData: any;
  try {
    const res = await safeProviderFetch(provider.api_url, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        key: apiKey, action: "status", order: String(order.provider_order_id),
      }),
      signal: AbortSignal.timeout(20_000),
    });
    providerData = await res.json();
  } catch (err) {
    return { error: err instanceof Error ? err.message : "Provider status call failed" };
  }
  if (providerData?.error) return { error: String(providerData.error) };

  const newStatus = mapProviderStatus(providerData.status) ?? order.status;
  const remains =
    providerData.remains !== undefined && providerData.remains !== null
      ? Number(providerData.remains)
      : undefined;
  const price = Number(order.price) || 0;
  const alreadyRefunded = Number(order.refunded_amount) || 0;

  let refundRequest: { amount: number; reference: string; reason: string } | null = null;
  if (newStatus === "partial") {
    refundRequest = {
      amount: partialRefundAmount(price, order.quantity, remains ?? 0, alreadyRefunded),
      reference: `phase3a:provider-partial:${order.id}`,
      reason: "Provider reported partial delivery; refunding undelivered remainder",
    };
  } else if (newStatus === "cancelled") {
    refundRequest = {
      amount: partialRefundAmount(price, order.quantity, remains ?? order.quantity, alreadyRefunded),
      reference: `phase3a:provider-cancelled:${order.id}`,
      reason: "Provider cancelled/refunded the order; refunding undelivered remainder",
    };
  } else if (newStatus === "failed") {
    refundRequest = {
      amount: roundMoney(Math.max(0, price - alreadyRefunded)),
      reference: `phase3a:provider-failed:${order.id}`,
      reason: "Provider reported the order as failed; refunding remaining charge",
    };
  }

  let refunded = 0;
  if (refundRequest && refundRequest.amount > 0) {
    // Refund FIRST (atomic + stable reference): on failure leave the
    // status untouched so the next run retries instead of losing it.
    const { data: refundData, error: refundError } = await admin.rpc(
      "refund_order_atomic",
      {
        p_order_id: order.id,
        p_amount: refundRequest.amount,
        p_reason: refundRequest.reason,
        p_reference: refundRequest.reference,
        p_new_status: newStatus,
      },
    );
    if (refundError || !refundData?.ok) {
      return { error: `Refund failed: ${refundError?.message || refundData?.error || "unknown"}` };
    }
    refunded = Number(refundData.refunded) || 0;
  }

  const update: Record<string, unknown> = { status: newStatus };
  if (providerData.start_count !== undefined && providerData.start_count !== null) {
    update.start_count = Number(providerData.start_count);
  }
  if (remains !== undefined) update.remains = remains;
  const { error: updateError } = await admin.from("orders").update(update).eq("id", order.id);
  if (updateError) return { error: "Failed to update order", refunded };
  return { status: newStatus, refunded };
}

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: corsHeaders });
  if (!isAuthorized(req)) {
    return json(401, { success: false, error: "Authorization required" });
  }

  const admin = createAdminClient();
  const summary: Record<string, unknown> = { success: true, setup_pending: false };
  const runKey = runWindowKey();
  summary.run_key = runKey;

  const claim = await claimRunWindow(admin, runKey);
  if (claim.state === "already_running_or_done") {
    return json(200, { success: true, skipped: true, reason: "Run window already claimed", run_key: runKey });
  }
  if (claim.state === "setup_pending") summary.setup_pending = true;

  let anyBatchFailed = false;

  /* 1. Order status sync (tenant-aware) */
  try {
    // ORDER_WITH_PROVIDER_SELECT starts with `*`, so tenant_id /
    // tenant_provider_id (0007) are included automatically when present
    // and simply absent before the migration — no select-list fork.
    const { data: orders, error } = await admin
      .from("orders")
      .select(ORDER_WITH_PROVIDER_SELECT)
      .in("status", ["processing", "pending"])
      .not("provider_order_id", "is", null)
      .order("created_at", { ascending: true })
      .limit(100);
    if (error) throw new Error(error.message);
    const tenantColumns =
      (orders ?? []).length === 0 || "tenant_provider_id" in (orders as any[])[0];
    if (!tenantColumns) summary.setup_pending = true;

    let synced = 0, errors = 0, refundedOrders = 0, refundedTotal = 0;
    const byTenant: Record<string, number> = {};
    const providerCache = new Map<string, any>();
    for (const order of orders ?? []) {
      const tenantKey = order.tenant_id ?? "default";
      byTenant[tenantKey] = (byTenant[tenantKey] ?? 0) + 1;
      const result = order.tenant_provider_id
        ? await syncTenantProviderOrder(admin, order, providerCache)
        : await syncOrderStatus(admin, order);
      if ((result as any).error) errors += 1;
      else if (!(result as any).skipped) synced += 1;
      const refunded = Number((result as any).refunded) || 0;
      if (refunded > 0) {
        refundedOrders += 1;
        refundedTotal += refunded;
      }
    }
    summary.order_status_sync = {
      attempted: (orders ?? []).length,
      synced, errors,
      refunded_orders: refundedOrders,
      refunded_total: Math.round(refundedTotal * 10000) / 10000,
      by_tenant: byTenant,
      tenant_columns: tenantColumns,
    };
  } catch (err) {
    anyBatchFailed = true;
    summary.order_status_sync = {
      attempted: 0, synced: 0, errors: 0,
      error: err instanceof Error ? err.message : "Unknown error",
    };
  }

  /* 2. Drip runs */
  try {
    const { data, error } = await admin.functions.invoke("execute-drip-run", { body: {} });
    if (error) throw new Error(error.message);
    summary.drip_runs = data ?? { success: true };
  } catch (err) {
    anyBatchFailed = true;
    summary.drip_runs = {
      success: false,
      error: err instanceof Error ? err.message : "Unknown error",
    };
  }

  /* 3. Provider sync schedule */
  try {
    const { data, error } = await admin.functions.invoke("tenant-provider-sync", {
      body: { action: "sync_due" },
    });
    if (error) throw new Error(error.message);
    summary.provider_sync = data ?? { success: true };
    if ((data as any)?.setup_pending) summary.setup_pending = true;
  } catch (err) {
    anyBatchFailed = true;
    summary.provider_sync = {
      success: false,
      error: err instanceof Error ? err.message : "Unknown error",
    };
  }

  /* 4. Failed/cancelled order notifications (once per order+outcome) */
  try {
    const since = new Date(Date.now() - 48 * 3_600_000).toISOString();
    let rows: any[] | null = null;
    const withTenant = await admin
      .from("orders")
      .select("id,user_id,status,tenant_id,order_number")
      .in("status", ["failed", "cancelled"])
      .gte("updated_at", since)
      .order("updated_at", { ascending: true })
      .limit(100);
    if (withTenant.error) {
      if (!isMissingTable(withTenant.error)) throw new Error(withTenant.error.message);
      summary.setup_pending = true;
      const fallback = await admin
        .from("orders")
        .select("id,user_id,status,order_number")
        .in("status", ["failed", "cancelled"])
        .gte("updated_at", since)
        .order("updated_at", { ascending: true })
        .limit(100);
      if (fallback.error) throw new Error(fallback.error.message);
      rows = fallback.data;
    } else {
      rows = withTenant.data;
    }

    let notified = 0;
    for (const order of rows ?? []) {
      if (!order.user_id) continue;
      await notify(admin, {
        tenantId: order.tenant_id ?? null,
        userId: order.user_id,
        kind: "order_failed",
        title: order.status === "cancelled" ? "Order cancelled" : "Order failed",
        body:
          `Order ${order.order_number ?? order.id} was ${order.status}. ` +
          "Any undelivered amount is refunded to your wallet automatically.",
        dedupeKey: `order-failed:${order.id}:${order.status}`,
      });
      notified += 1;
    }
    summary.failed_order_notifications = { attempted: (rows ?? []).length, notified };
  } catch (err) {
    anyBatchFailed = true;
    summary.failed_order_notifications = {
      attempted: 0, notified: 0,
      error: err instanceof Error ? err.message : "Unknown error",
    };
  }

  summary.success = !anyBatchFailed;
  await finishRun(admin, claim.runId, anyBatchFailed ? "failed" : "completed", summary);
  console.log("tenant-jobs-cron summary:", summary);
  return json(200, summary);
});
