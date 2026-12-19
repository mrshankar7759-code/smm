// Public redirect endpoint — bounces user back to the SPA with status params.
const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
};

function buildRedirect(returnUrl: string, status: string, orderId: string) {
  try {
    const u = new URL(returnUrl);
    u.searchParams.set("status", status);
    u.searchParams.set("zapupi_order_id", orderId);
    return u.toString();
  } catch {
    return `/wallet?status=${encodeURIComponent(status)}&zapupi_order_id=${encodeURIComponent(orderId)}`;
  }
}

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: corsHeaders });

  const url = new URL(req.url);
  let status = url.searchParams.get("status") || "pending";
  let orderId = url.searchParams.get("deposit_order_id") || "";
  let returnUrl = url.searchParams.get("return_url") || "";

  if (req.method === "POST") {
    try {
      const ct = req.headers.get("content-type") || "";
      const body: Record<string, string> = ct.includes("application/json")
        ? await req.json()
        : Object.fromEntries((await req.formData()).entries()) as any;
      status = (body.status as string) || status;
      orderId = (body.order_id as string) || (body.client_order_id as string) || orderId;
    } catch { /* ignore */ }
  }

  const target = buildRedirect(returnUrl || "/wallet", status, orderId);
  return new Response(null, {
    status: 302,
    headers: { ...corsHeaders, Location: target },
  });
});
