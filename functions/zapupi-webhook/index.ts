// deno-lint-ignore-file no-explicit-any
import { createClient } from "https://esm.sh/@supabase/supabase-js@2.45.0";
import { createLogger, newRequestId } from "../_shared/logger.ts";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "*",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: corsHeaders });

  const request_id = newRequestId();
  const log = createLogger("zapupi-webhook", {
    request_id,
    ip: req.headers.get("cf-connecting-ip") || req.headers.get("x-forwarded-for") || null,
    ua: req.headers.get("user-agent"),
  });
  const t0 = performance.now();
  log.info("received", { method: req.method, content_type: req.headers.get("content-type") });

  try {
    const ZAP_KEY = Deno.env.get("ZAPUPI_ZAP_KEY");
    const SUPABASE_URL = Deno.env.get("SUPABASE_URL")!;
    const SERVICE_KEY = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!;
    if (!ZAP_KEY) {
      log.error("config_missing", { missing: "ZAPUPI_ZAP_KEY" });
      throw new Error("ZAPUPI_ZAP_KEY missing");
    }

    let payload: any = {};
    try {
      const ct = req.headers.get("content-type") || "";
      if (ct.includes("application/json")) payload = await req.json();
      else {
        const form = await req.formData();
        payload = Object.fromEntries(form.entries());
      }
    } catch (e) {
      log.warn("payload_parse_failed", { error: e });
      payload = {};
    }
    log.info("payload_received", { payload });

    const order_id: string | undefined =
      payload?.order_id || payload?.client_order_id || payload?.data?.order_id;

    if (!order_id) {
      log.warn("ignored_no_order_id", { keys: Object.keys(payload || {}) });
      return new Response(JSON.stringify({ ok: true, ignored: "no order_id" }), {
        headers: { ...corsHeaders, "Content-Type": "application/json" },
      });
    }

    const olog = log.child({ order_id });

    // MANDATORY re-verification against ZapUPI
    const verify = await olog.time("verify_with_gateway", async () => {
      const res = await fetch("https://pay.zapupi.com/api/order-status", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ zap_key: ZAP_KEY, order_id }),
      });
      const json = await res.json().catch(() => ({}));
      olog.info("gateway_response", { http_status: res.status, response: json });
      return json;
    });

    const status: string =
      (verify?.status || verify?.data?.status || "").toString().toLowerCase();
    const utr: string | undefined =
      verify?.utr || verify?.data?.utr || verify?.txn_id || verify?.data?.txn_id;
    const gw_order_id: string | undefined =
      verify?.gateway_order_id || verify?.data?.gateway_order_id;
    olog.info("status_resolved", { status, has_utr: !!utr, has_gw_order_id: !!gw_order_id });

    const admin = createClient(SUPABASE_URL, SERVICE_KEY);

    if (status === "success" || status === "completed" || status === "paid") {
      const { data, error } = await olog.time("credit_wallet_rpc", () =>
        admin.rpc("credit_wallet_zapupi", {
          p_order_id: order_id,
          p_utr: utr ?? null,
          p_gateway_order_id: gw_order_id ?? null,
          p_gateway_response: verify ?? {},
        }),
      );
      if (error) {
        olog.error("credit_rpc_error", { error, pg_code: (error as any)?.code });
      } else {
        olog.info("credited", { rpc_result: data });
      }
    } else if (status === "failed" || status === "timeout" || status === "expired") {
      const upd = await olog.time("mark_failure", () =>
        admin.from("zapupi_deposits").update({
          status: status === "timeout" ? "timeout" : "failed",
          gateway_response: verify,
          updated_at: new Date().toISOString(),
        }).eq("order_id", order_id).neq("status", "success"),
      );
      if (upd.error) olog.error("mark_failure_error", { error: upd.error });
    } else {
      olog.warn("status_unhandled", { status });
    }

    log.info("done", { ms: Math.round(performance.now() - t0) });
    return new Response(JSON.stringify({ ok: true }), {
      headers: { ...corsHeaders, "Content-Type": "application/json" },
    });
  } catch (e) {
    log.error("unhandled_error", { error: e, ms: Math.round(performance.now() - t0) });
    // Always return 200 so ZapUPI does not retry-spam — error is logged for debugging.
    return new Response(JSON.stringify({ ok: true }), {
      headers: { ...corsHeaders, "Content-Type": "application/json" },
    });
  }
});
