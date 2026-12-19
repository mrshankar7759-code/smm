// deno-lint-ignore-file no-explicit-any
import { createClient } from "https://esm.sh/@supabase/supabase-js@2.45.0";
import { createLogger, newRequestId } from "../_shared/logger.ts";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers":
    "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: corsHeaders });

  const request_id = newRequestId();
  const log = createLogger("zapupi-sync-deposit", { request_id });
  const t0 = performance.now();

  try {
    const SUPABASE_URL = Deno.env.get("SUPABASE_URL")!;
    const SERVICE_KEY = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!;
    const ANON_KEY = Deno.env.get("SUPABASE_ANON_KEY")!;
    const ZAP_KEY = Deno.env.get("ZAPUPI_ZAP_KEY");
    if (!ZAP_KEY) {
      log.error("config_missing", { missing: "ZAPUPI_ZAP_KEY" });
      throw new Error("ZAPUPI_ZAP_KEY missing");
    }

    const authHeader = req.headers.get("Authorization") || "";
    const token = authHeader.replace("Bearer ", "");
    const authed = createClient(SUPABASE_URL, ANON_KEY, {
      global: { headers: { Authorization: `Bearer ${token}` } },
    });
    const { data: userData, error: userErr } = await authed.auth.getUser(token);
    if (userErr || !userData?.user) {
      log.warn("unauthorized", { error: userErr });
      return new Response(JSON.stringify({ error: "Unauthorized" }), {
        status: 401, headers: { ...corsHeaders, "Content-Type": "application/json" },
      });
    }
    const user = userData.user;
    const ulog = log.child({ user_id: user.id });

    const body = await req.json().catch(() => ({}));
    const order_id: string | undefined = body?.order_id;
    if (!order_id) {
      ulog.warn("missing_order_id");
      return new Response(JSON.stringify({ error: "order_id required" }), {
        status: 400, headers: { ...corsHeaders, "Content-Type": "application/json" },
      });
    }
    const olog = ulog.child({ order_id });
    olog.info("sync_requested");

    const admin = createClient(SUPABASE_URL, SERVICE_KEY);

    const { data: deposit, error: depErr } = await admin
      .from("zapupi_deposits")
      .select("*")
      .eq("order_id", order_id)
      .maybeSingle();

    if (depErr) {
      olog.error("deposit_lookup_error", { error: depErr });
      throw depErr;
    }
    if (!deposit) {
      olog.warn("deposit_not_found");
      return new Response(JSON.stringify({ error: "Not found" }), {
        status: 404, headers: { ...corsHeaders, "Content-Type": "application/json" },
      });
    }
    if (deposit.user_id !== user.id) {
      olog.warn("forbidden_user_mismatch", { deposit_user_id: deposit.user_id });
      return new Response(JSON.stringify({ error: "Forbidden" }), {
        status: 403, headers: { ...corsHeaders, "Content-Type": "application/json" },
      });
    }

    if (deposit.status === "success") {
      const { data: w } = await admin.from("wallets").select("balance").eq("user_id", user.id).maybeSingle();
      olog.info("already_success", { balance: w?.balance ?? null });
      return new Response(JSON.stringify({ status: "success", balance: w?.balance ?? null, new_balance: w?.balance ?? null }), {
        headers: { ...corsHeaders, "Content-Type": "application/json" },
      });
    }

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
    olog.info("status_resolved", { status });

    if (status === "success" || status === "completed" || status === "paid") {
      const { data: rpcData, error: rpcErr } = await olog.time("credit_wallet_rpc", () =>
        admin.rpc("credit_wallet_zapupi", {
          p_order_id: order_id,
          p_utr: utr ?? null,
          p_gateway_order_id: gw_order_id ?? null,
          p_gateway_response: verify ?? {},
        }),
      );
      if (rpcErr) {
        olog.error("credit_rpc_error", { error: rpcErr });
        throw rpcErr;
      }
      olog.info("credited", { rpc_result: rpcData, ms: Math.round(performance.now() - t0) });
      return new Response(JSON.stringify({ status: "success", ...rpcData }), {
        headers: { ...corsHeaders, "Content-Type": "application/json" },
      });
    }

    olog.info("still_pending", { resolved_status: status || "pending" });
    return new Response(JSON.stringify({ status: status || "pending" }), {
      headers: { ...corsHeaders, "Content-Type": "application/json" },
    });
  } catch (e) {
    log.error("unhandled_error", { error: e, ms: Math.round(performance.now() - t0) });
    return new Response(JSON.stringify({ error: (e as Error).message }), {
      status: 500, headers: { ...corsHeaders, "Content-Type": "application/json" },
    });
  }
});
