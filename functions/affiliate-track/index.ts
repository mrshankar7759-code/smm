// deno-lint-ignore-file no-explicit-any
// Phase 11: affiliate click / attribution / commission (rental SaaS).
// INTERNAL ONLY: service-role bearer or x-cron-secret. Browser/anon calls
// are rejected; a public click endpoint needs rate-limiting + bot checks
// before exposure (documented pending). Commission is created ONLY after
// the source payment row is verified paid/credited in DB — caller-supplied
// amounts are never trusted. Unique source references make it idempotent.
import { constantTimeEqual, createAdminClient, extractBearerToken, isServiceBearer } from "../_shared/auth.ts";
import { json } from "../_shared/tenant-secrets.ts";

const round2 = (n: number) => Math.round((n + Number.EPSILON) * 100) / 100;
function authorized(req: Request): boolean {
  const token = extractBearerToken(req.headers.get("authorization"));
  if (isServiceBearer(token, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY"))) return true;
  const secret = Deno.env.get("CRON_SECRET");
  const presented = req.headers.get("x-cron-secret");
  return !!secret && !!presented && constantTimeEqual(presented, secret);
}
const missing = (e: any) => e && ["42P01", "42703", "PGRST205"].includes(String(e.code ?? ""));

Deno.serve(async (req: Request) => {
  if (!authorized(req)) return json({ success: false, error: "Authorization required" }, 401);
  let body: any;
  try { body = await req.json(); } catch { return json({ success: false, error: "Invalid JSON" }, 400); }
  const admin = createAdminClient();
  const action = String(body?.action ?? "");
  const scope = body?.scope === "tenant" ? "tenant" : "platform";
  const tenantId = scope === "tenant" ? String(body?.tenant_id ?? "") : null;
  if (scope === "tenant" && !tenantId) return json({ success: false, error: "tenant_id required" }, 400);

  try {
    if (action === "click" || action === "attribute") {
      const code = String(body?.code ?? "").trim();
      if (!code) return json({ success: false, error: "code required" }, 400);
      const table = scope === "tenant" ? "tenant_affiliates" : "platform_affiliates";
      let q = admin.from(table).select("*").eq("code", code).eq("is_active", true);
      if (scope === "tenant") q = q.eq("tenant_id", tenantId);
      const { data: affiliate, error } = await q.maybeSingle();
      if (error) return missing(error)
        ? json({ success: true, setup_pending: true, recorded: false })
        : json({ success: false, error: error.message }, 500);
      if (!affiliate) return json({ success: true, recorded: false, reason: "unknown_or_inactive_code" });

      if (action === "click") {
        const { error: e2 } = await admin.from("affiliate_clicks").insert({
          scope, tenant_id: tenantId, code,
          visitor_hash: body?.visitor_hash ? String(body.visitor_hash).slice(0, 128) : null,
        });
        if (e2) return missing(e2)
          ? json({ success: true, setup_pending: true, recorded: false })
          : json({ success: false, error: e2.message }, 500);
        return json({ success: true, recorded: true });
      }
      const referred = String(body?.referred_user_id ?? "");
      if (!referred) return json({ success: false, error: "referred_user_id required" }, 400);
      if (referred === affiliate.user_id) return json({ success: true, recorded: false, reason: "self_referral" });
      const { error: e2 } = await admin.from("affiliate_referrals").insert({
        scope, tenant_id: tenantId, affiliate_user_id: affiliate.user_id,
        referred_user_id: referred, code,
        clicked_at: body?.clicked_at ?? new Date().toISOString(),
        signed_up_at: new Date().toISOString(), status: "signed_up",
      });
      if (e2 && String(e2.code) !== "23505") return missing(e2)
        ? json({ success: true, setup_pending: true, recorded: false })
        : json({ success: false, error: e2.message }, 500);
      return json({ success: true, recorded: !e2, reason: e2 ? "first_attribution_exists" : undefined });
    }

    if (action === "commission") {
      const referred = String(body?.referred_user_id ?? "");
      if (!referred) return json({ success: false, error: "referred_user_id required" }, 400);
      let rq = admin.from("affiliate_referrals").select("*")
        .eq("scope", scope).eq("referred_user_id", referred)
        .in("status", ["signed_up", "converted"]);
      rq = scope === "tenant" ? rq.eq("tenant_id", tenantId) : rq.is("tenant_id", null);
      const { data: referral, error: rErr } = await rq.maybeSingle();
      if (rErr) return missing(rErr)
        ? json({ success: true, setup_pending: true, created: false })
        : json({ success: false, error: rErr.message }, 500);
      if (!referral) return json({ success: true, created: false, reason: "no_attribution" });

      if (scope === "platform") {
        const paymentId = String(body?.subscription_payment_id ?? "");
        if (!paymentId) return json({ success: false, error: "subscription_payment_id required" }, 400);
        const { data: payment } = await admin.from("subscription_payments")
          .select("id,tenant_id,amount,status").eq("id", paymentId).maybeSingle();
        if (!payment || payment.status !== "success")
          return json({ success: true, created: false, reason: "payment_not_verified_success" });
        const { data: affiliate } = await admin.from("platform_affiliates")
          .select("*").eq("user_id", referral.affiliate_user_id).eq("is_active", true).maybeSingle();
        const rate = Number(affiliate?.commission_rate ?? 0);
        if (!affiliate || !(rate > 0)) return json({ success: true, created: false, reason: "affiliate_inactive_or_zero_rate" });
        const { error } = await admin.from("platform_affiliate_commissions").insert({
          affiliate_id: affiliate.id, tenant_id: payment.tenant_id,
          subscription_payment_id: payment.id,
          amount: round2(Number(payment.amount) * rate / 100), status: "pending",
        });
        if (error && String(error.code) !== "23505") throw new Error(error.message);
        await admin.from("affiliate_referrals").update({ status: "converted" }).eq("id", referral.id);
        return json({ success: true, created: !error, duplicate: !!error });
      }

      // Tenant scope: deposit sources only (order commission needs completed
      // order verification wiring; refused honestly rather than guessed).
      const sourceKind = String(body?.source_kind ?? "deposit");
      if (sourceKind !== "deposit")
        return json({ success: true, created: false, reason: "order_commission_not_wired" });
      const depositId = String(body?.source_reference ?? "");
      if (!depositId) return json({ success: false, error: "source_reference (deposit id) required" }, 400);
      const { data: config } = await admin.from("tenant_affiliate_configs")
        .select("*").eq("tenant_id", tenantId).maybeSingle();
      if (!config?.enabled || !["deposits", "both"].includes(config.commission_on))
        return json({ success: true, created: false, reason: "tenant_affiliate_disabled" });
      const { data: deposit } = await admin.from("tenant_deposits")
        .select("id,tenant_id,user_id,amount,status").eq("id", depositId).maybeSingle();
      if (!deposit || deposit.tenant_id !== tenantId || deposit.user_id !== referred ||
          !["paid", "credited"].includes(deposit.status))
        return json({ success: true, created: false, reason: "deposit_not_verified_credited" });
      const { data: affiliate } = await admin.from("tenant_affiliates").select("*")
        .eq("tenant_id", tenantId).eq("user_id", referral.affiliate_user_id)
        .eq("is_active", true).maybeSingle();
      if (!affiliate) return json({ success: true, created: false, reason: "affiliate_inactive" });
      const { error } = await admin.from("tenant_affiliate_commissions").insert({
        tenant_id: tenantId, affiliate_id: affiliate.id, source_kind: "deposit",
        source_reference: deposit.id,
        amount: round2(Number(deposit.amount) * Number(config.commission_rate) / 100),
        status: "pending",
      });
      if (error && String(error.code) !== "23505") throw new Error(error.message);
      await admin.from("affiliate_referrals").update({ status: "converted" }).eq("id", referral.id);
      return json({ success: true, created: !error, duplicate: !!error });
    }

    if (action === "clawback") {
      // Full clawback only; partial adjustments stay a reviewed admin action.
      const table = scope === "tenant" ? "tenant_affiliate_commissions" : "platform_affiliate_commissions";
      const refCol = scope === "tenant" ? "source_reference" : "subscription_payment_id";
      const ref = String(body?.source_reference ?? body?.subscription_payment_id ?? "");
      if (!ref) return json({ success: false, error: "source reference required" }, 400);
      let q = admin.from(table).update({ status: "clawed_back" }).eq(refCol, ref)
        .in("status", ["pending", "approved"]);
      if (scope === "tenant") q = q.eq("tenant_id", tenantId);
      const { data, error } = await q.select("id");
      if (error) throw new Error(error.message);
      return json({ success: true, clawed_back: data?.length ?? 0 });
    }

    return json({ success: false, error: "Unknown action" }, 400);
  } catch (e) {
    console.error("affiliate-track failed:", e);
    return json({ success: false, error: (e as Error).message }, 500);
  }
});
