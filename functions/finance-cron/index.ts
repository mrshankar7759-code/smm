// deno-lint-ignore-file no-explicit-any
// Phase 9: finance cron (rental SaaS) — low-balance alerts + scheduled
// financial reports.
//
// Auth (verify_jwt=false in config.toml, enforced here — same pattern as
// subscription-cron): service-role bearer, or x-cron-secret header matching
// CRON_SECRET. User JWTs are not accepted.
// Flag: RENTAL_TENANT_DEPOSITS_ENABLED must be exactly "true"; otherwise
// the run is an honest no-op summary (default OFF, nothing scheduled yet).
//
// Batches (bounded, isolated; summary counts returned):
//   1. low_balance  customer wallets below the tenant threshold
//      (tenant_wallet_alert_settings) -> platform_notifications (in-app)
//      + email_outbox entry, deduped by lowBalanceDecision cooldown.
//   2. scheduled_reports  due reports (scheduledReportDue, UTC) ->
//      scheduled_report_runs snapshot + email_outbox per recipient.
//      Summary aggregation mirrors financial-reports.ts rules inline
//      (deposits are float, never revenue; unknown costs disclosed) —
//      the Deno function cannot import from src/. Rows are capped and
//      truncation is disclosed in the snapshot, never silently partial.
// Email is only QUEUED in email_outbox; sending is a separate worker.
// Nothing here is faked as sent. Missing schema (migration 0008 not
// applied) is reported as setup_pending per batch, not a crash.
import {
  constantTimeEqual,
  createAdminClient,
  extractBearerToken,
  isServiceBearer,
} from "../_shared/auth.ts";
import { json } from "../_shared/tenant-secrets.ts";
import {
  lowBalanceDecision,
  scheduledReportDue,
  type ScheduledReportFrequency,
} from "../_shared/tenant-deposit.ts";

const LIMIT = 200;
const REPORT_ROW_CAP = 5000;
const round2 = (n: number) => Math.round((n + Number.EPSILON) * 100) / 100;

function isAuthorized(req: Request): boolean {
  const token = extractBearerToken(req.headers.get("authorization"));
  if (isServiceBearer(token, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY"))) return true;
  const cronSecret = Deno.env.get("CRON_SECRET");
  const presented = req.headers.get("x-cron-secret");
  if (!cronSecret || !presented) return false;
  return constantTimeEqual(presented, cronSecret);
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

Deno.serve(async (req: Request) => {
  if (!isAuthorized(req)) return json({ success: false, error: "Authorization required" }, 401);

  const now = new Date();
  const summary: Record<string, unknown> = { success: true, ran_at: now.toISOString() };
  if (Deno.env.get("RENTAL_TENANT_DEPOSITS_ENABLED") !== "true") {
    return json({ ...summary, skipped: "feature_flag_off" });
  }

  const admin = createAdminClient();
  const batch = async (name: string, run: () => Promise<Record<string, unknown>>) => {
    try {
      summary[name] = await run();
    } catch (e) {
      console.error(`finance-cron batch ${name} failed:`, e);
      summary[name] = { error: (e as Error).message };
    }
  };

  /* ---------------- 1. low-balance alerts ---------------- */
  await batch("low_balance", async () => {
    const { data: settings, error } = await admin
      .from("tenant_wallet_alert_settings")
      .select("tenant_id,threshold,cooldown_hours,enabled")
      .eq("enabled", true)
      .not("threshold", "is", null)
      .limit(LIMIT);
    if (error) {
      if (isMissingSchema(error)) return { setup_pending: true, checked: 0, alerted: 0 };
      throw new Error(error.message);
    }

    let checked = 0;
    let alerted = 0;
    for (const setting of settings ?? []) {
      const threshold = Number(setting.threshold);
      if (!Number.isFinite(threshold) || threshold <= 0) continue;
      const cooldownHours = Number(setting.cooldown_hours ?? 24);
      const { data: wallets, error: walletError } = await admin
        .from("wallets")
        .select("user_id,balance")
        .eq("tenant_id", setting.tenant_id)
        .lt("balance", threshold)
        .limit(LIMIT);
      if (walletError) {
        if (isMissingSchema(walletError)) return { setup_pending: true, checked, alerted };
        throw new Error(walletError.message);
      }
      for (const wallet of wallets ?? []) {
        checked++;
        const { data: lastAlert } = await admin
          .from("platform_notifications")
          .select("created_at")
          .eq("tenant_id", setting.tenant_id)
          .eq("user_id", wallet.user_id)
          .eq("kind", "low_balance")
          .order("created_at", { ascending: false })
          .limit(1)
          .maybeSingle();
        const decision = lowBalanceDecision({
          balance: Number(wallet.balance),
          threshold,
          lastAlertedAt: lastAlert?.created_at ?? null,
          now,
          cooldownHours,
        });
        if (!decision.alert) continue;

        const bucket =
          cooldownHours > 0
            ? Math.floor(now.getTime() / (cooldownHours * 3_600_000))
            : now.toISOString();
        const dedupeKey = `low_balance:${setting.tenant_id}:${wallet.user_id}:${bucket}`;
        const { error: notifyError } = await admin
          .from("platform_notifications")
          .upsert(
            {
              tenant_id: setting.tenant_id,
              user_id: wallet.user_id,
              kind: "low_balance",
              title: "Wallet balance is low",
              body:
                `Your wallet balance (${round2(Number(wallet.balance)).toFixed(2)}) is below ` +
                `${round2(threshold).toFixed(2)}. Add funds to keep ordering.`,
              dedupe_key: dedupeKey,
              channel: "in_app",
              status: "pending",
            },
            { onConflict: "dedupe_key", ignoreDuplicates: true },
          );
        if (notifyError) {
          if (isMissingSchema(notifyError)) return { setup_pending: true, checked, alerted };
          console.error("low_balance notification failed:", notifyError.message);
          continue;
        }

        const { data: profile } = await admin
          .from("profiles")
          .select("email")
          .eq("user_id", wallet.user_id)
          .maybeSingle();
        if (profile?.email) {
          const { error: outboxError } = await admin
            .from("email_outbox")
            .upsert(
              {
                tenant_id: setting.tenant_id,
                user_id: wallet.user_id,
                to_email: profile.email,
                template: "low_balance",
                payload: {
                  balance: round2(Number(wallet.balance)),
                  threshold: round2(threshold),
                },
                dedupe_key: `${dedupeKey}:email`,
                status: "pending",
              },
              { onConflict: "dedupe_key", ignoreDuplicates: true },
            );
          if (outboxError && !isMissingSchema(outboxError)) {
            console.error("low_balance email_outbox failed:", outboxError.message);
          }
        }
        alerted++;
      }
    }
    return { checked, alerted };
  });

  /* ---------------- 2. scheduled reports ---------------- */
  await batch("scheduled_reports", async () => {
    const { data: reports, error } = await admin
      .from("scheduled_reports")
      .select("id,tenant_id,name,frequency,hour_utc,recipients,is_active,last_run_at")
      .eq("is_active", true)
      .limit(LIMIT);
    if (error) {
      if (isMissingSchema(error)) return { setup_pending: true, checked: 0, generated: 0 };
      throw new Error(error.message);
    }

    let generated = 0;
    let skipped = 0;
    for (const report of reports ?? []) {
      const due = scheduledReportDue({
        frequency: report.frequency as ScheduledReportFrequency,
        lastRunAt: report.last_run_at ?? null,
        now,
        hourUtc: report.hour_utc ?? 0,
      });
      if (!due.due || !due.periodStart || !due.periodEnd) {
        skipped++;
        continue;
      }

      // Idempotent per report+period even if last_run_at update was lost.
      const { data: existingRun } = await admin
        .from("scheduled_report_runs")
        .select("id")
        .eq("scheduled_report_id", report.id)
        .eq("period_start", due.periodStart)
        .eq("period_end", due.periodEnd)
        .maybeSingle();
      if (existingRun) {
        skipped++;
        continue;
      }

      const { data: txs, error: txError } = await admin
        .from("transactions")
        .select("type,amount,status")
        .eq("tenant_id", report.tenant_id)
        .gte("created_at", due.periodStart)
        .lt("created_at", due.periodEnd)
        .limit(REPORT_ROW_CAP + 1);
      if (txError) {
        if (isMissingSchema(txError)) return { setup_pending: true, checked: (reports ?? []).length, generated };
        throw new Error(txError.message);
      }
      const { data: orders, error: orderError } = await admin
        .from("orders")
        .select("price,provider_cost,status")
        .eq("tenant_id", report.tenant_id)
        .gte("created_at", due.periodStart)
        .lt("created_at", due.periodEnd)
        .limit(REPORT_ROW_CAP + 1);
      if (orderError) {
        if (isMissingSchema(orderError)) return { setup_pending: true, checked: (reports ?? []).length, generated };
        throw new Error(orderError.message);
      }

      const truncated =
        (txs ?? []).length > REPORT_ROW_CAP || (orders ?? []).length > REPORT_ROW_CAP;
      let charges = 0, refunds = 0, deposits = 0, withdrawals = 0;
      let adjustmentsNet = 0, gatewayFees = 0, gatewayFeeRows = 0, discounts = 0;
      for (const t of (txs ?? []).slice(0, REPORT_ROW_CAP)) {
        if (t.status != null && t.status !== "completed") continue;
        const amt = Number(t.amount) || 0;
        switch (String(t.type ?? "").trim().toLowerCase()) {
          case "deposit": deposits += Math.abs(amt); break;
          case "order":
          case "order_charge": charges += Math.abs(amt); break;
          case "refund": refunds += Math.abs(amt); break;
          case "withdrawal": withdrawals += Math.abs(amt); break;
          case "adjustment": adjustmentsNet += amt; break;
          case "gateway_fee":
          case "fee": gatewayFees += Math.abs(amt); gatewayFeeRows++; break;
          case "discount":
          case "coupon_discount":
          case "coupon": discounts += Math.abs(amt); break;
          default: break;
        }
      }
      let providerCosts = 0, ordersWithUnknownCost = 0, ordersTotal = 0;
      for (const o of (orders ?? []).slice(0, REPORT_ROW_CAP)) {
        ordersTotal++;
        const dead = ["cancelled", "canceled", "failed"].includes(o.status);
        if (o.provider_cost == null) {
          if (!dead) ordersWithUnknownCost++;
        } else if (!dead) {
          providerCosts += Number(o.provider_cost) || 0;
        }
      }
      const revenue = round2(charges - refunds);
      const reportSummary = {
        tenant_id: report.tenant_id,
        frequency: report.frequency,
        period_start: due.periodStart,
        period_end: due.periodEnd,
        revenue,
        charges: round2(charges),
        refunds: round2(refunds),
        deposits_excluded_from_revenue: round2(deposits),
        withdrawals: round2(withdrawals),
        adjustments_net: round2(adjustmentsNet),
        discounts: round2(discounts),
        gateway_fees: round2(gatewayFees),
        gateway_fees_known: gatewayFeeRows > 0,
        provider_costs: round2(providerCosts),
        provider_costs_known: ordersWithUnknownCost === 0,
        orders_with_unknown_cost: ordersWithUnknownCost,
        profit: round2(revenue - providerCosts - gatewayFees),
        profit_known: ordersWithUnknownCost === 0,
        orders_total: ordersTotal,
        truncated,
        ...(truncated
          ? { note: `Row cap ${REPORT_ROW_CAP} reached; totals are partial. Use the finance UI export for the full period.` }
          : {}),
      };

      const { error: runError } = await admin.from("scheduled_report_runs").insert({
        tenant_id: report.tenant_id,
        scheduled_report_id: report.id,
        period_start: due.periodStart,
        period_end: due.periodEnd,
        summary: reportSummary,
        status: "generated",
      });
      if (runError) {
        if (isMissingSchema(runError)) return { setup_pending: true, checked: (reports ?? []).length, generated };
        console.error("scheduled_report_runs insert failed:", runError.message);
        skipped++;
        continue;
      }

      const recipients: string[] = Array.isArray(report.recipients)
        ? report.recipients.filter((r: unknown) => typeof r === "string" && r.includes("@"))
        : [];
      for (const toEmail of recipients.slice(0, 20)) {
        const { error: outboxError } = await admin
          .from("email_outbox")
          .upsert(
            {
              tenant_id: report.tenant_id,
              user_id: null,
              to_email: toEmail,
              template: "scheduled_report",
              payload: { report_name: report.name, ...reportSummary },
              dedupe_key: `scheduled_report:${report.id}:${due.periodStart}:${toEmail}`,
              status: "pending",
            },
            { onConflict: "dedupe_key", ignoreDuplicates: true },
          );
        if (outboxError && !isMissingSchema(outboxError)) {
          console.error("scheduled_report email_outbox failed:", outboxError.message);
        }
      }

      await admin
        .from("scheduled_reports")
        .update({ last_run_at: now.toISOString() })
        .eq("id", report.id);
      generated++;
    }
    return { checked: (reports ?? []).length, generated, skipped };
  });

  return json(summary);
});
