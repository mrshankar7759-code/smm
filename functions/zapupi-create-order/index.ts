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
  const log = createLogger("zapupi-create-order", { request_id });
  const t0 = performance.now();

  try {
    const SUPABASE_URL = Deno.env.get("SUPABASE_URL")!;
    const SERVICE_KEY = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!;
    const ZAP_KEY = Deno.env.get("ZAPUPI_ZAP_KEY");
    if (!ZAP_KEY) {
      log.error("config_missing", { missing: "ZAPUPI_ZAP_KEY" });
      throw new Error("ZAPUPI_ZAP_KEY not configured");
    }


    const authHeader = req.headers.get("Authorization") || "";
    const token = authHeader.replace("Bearer ", "");
    const authed = createClient(SUPABASE_URL, Deno.env.get("SUPABASE_ANON_KEY")!, {
      global: { headers: { Authorization: `Bearer ${token}` } },
    });
    const { data: userData, error: userErr } = await authed.auth.getUser(token);
    if (userErr || !userData?.user) {
      return new Response(JSON.stringify({ error: "Unauthorized" }), {
        status: 401, headers: { ...corsHeaders, "Content-Type": "application/json" },
      });
    }
    const user = userData.user;

    const body = await req.json().catch(() => ({}));
    const amount = Number(body?.amount);
    const returnUrl: string = String(body?.return_url || "");

    if (!Number.isFinite(amount) || amount < 50 || amount > 100000) {
      return new Response(JSON.stringify({ error: "Amount must be between ₹50 and ₹1,00,000" }), {
        status: 400, headers: { ...corsHeaders, "Content-Type": "application/json" },
      });
    }

    // ZapUPI order_id: alphanumeric only, unique. Follow their example "ORD"+timestamp.
    const order_id = "ZAP" + Date.now().toString() + Math.floor(Math.random() * 1e6).toString();
    const amountStr = amount.toFixed(2);

    const admin = createClient(SUPABASE_URL, SERVICE_KEY);

    const { error: insertErr } = await admin.from("zapupi_deposits").insert({
      user_id: user.id,
      order_id,
      amount_inr: amount,
      status: "pending",
    });
    if (insertErr) throw insertErr;

    // Build absolute return URLs on the user's site.
    // ZapUPI appends `?order_id=XXX&utr=YYY` to whichever URL it redirects to,
    // so keep these clean. We disambiguate success vs failed by URL path.
    let siteOrigin = "https://koreansmm.com";
    try {
      if (returnUrl) siteOrigin = new URL(returnUrl).origin;
    } catch { /* keep default */ }
    const success_url = `${siteOrigin}/wallet?zapupi_status=success`;
    const failed_url  = `${siteOrigin}/wallet?zapupi_status=failed`;
    const timeout_url = `${siteOrigin}/wallet?zapupi_status=timeout`;

    const gwPayload = {
      zap_key: ZAP_KEY,
      order_id,
      amount: amountStr,
      remark: `Wallet topup | ${user.id}`,
      webhook_url: `${SUPABASE_URL}/functions/v1/zapupi-webhook`,
      // ZapUPI uses different field names across versions — send all variants
      success_url,
      failed_url,
      timeout_url,
      redirect_url: success_url,
      return_url: success_url,
      callback_url: success_url,
    };
    const safePayload = { ...gwPayload, zap_key: `***${String(ZAP_KEY).slice(-4)}` };
    console.log("[zapupi-create-order] →", JSON.stringify({
      user_id: user.id,
      order_id,
      order_id_len: order_id.length,
      amount: amountStr,
      payload: safePayload,
    }));

    const gwRes = await fetch("https://pay.zapupi.com/api/create-order", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(gwPayload),
    });
    const rawText = await gwRes.text();
    let gwData: any = {};
    try { gwData = JSON.parse(rawText); } catch { gwData = { raw: rawText }; }
    console.log("[zapupi-create-order] ←", JSON.stringify({
      order_id,
      http_status: gwRes.status,
      ok: gwRes.ok,
      response: gwData,
    }));

    const payment_url =
      gwData?.payment_url || gwData?.url || gwData?.data?.payment_url || gwData?.data?.url;
    const gateway_order_id =
      gwData?.gateway_order_id || gwData?.data?.order_id || gwData?.order_id;

    if (!gwRes.ok || !payment_url) {
      await admin.from("zapupi_deposits").update({
        status: "failed",
        gateway_response: gwData,
      }).eq("order_id", order_id);
      return new Response(JSON.stringify({
        error: gwData?.message || "Failed to create payment order",
        details: gwData,
      }), { status: 502, headers: { ...corsHeaders, "Content-Type": "application/json" } });
    }

    await admin.from("zapupi_deposits").update({
      payment_url,
      gateway_order_id,
      gateway_response: gwData,
    }).eq("order_id", order_id);

    return new Response(JSON.stringify({ order_id, payment_url }), {
      headers: { ...corsHeaders, "Content-Type": "application/json" },
    });
  } catch (e) {
    log.error("unhandled_error", { error: e, ms: Math.round(performance.now() - t0) });
    return new Response(JSON.stringify({ error: (e as Error).message, request_id }), {
      status: 500, headers: { ...corsHeaders, "Content-Type": "application/json" },
    });
  }
});

