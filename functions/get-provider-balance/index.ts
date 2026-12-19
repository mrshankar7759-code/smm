// Admin-only: the provider balance is operator information and the call
// spends the provider api_key server-side. Phase 3a adds the missing
// in-code check (previously any logged-in user could call this).
// The api_key itself is never returned to the caller.
import { authorizeAdminAccess, createAdminClient } from "../_shared/auth.ts";
import { safeProviderFetch } from "../_shared/ssrf.ts";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
};

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") {
    return new Response(null, { headers: corsHeaders });
  }

  try {
    const supabase = createAdminClient();
    const { allowed, caller } = await authorizeAdminAccess(req, supabase);
    if (!allowed) {
      return new Response(
        JSON.stringify({ error: caller.kind === "anon" ? "Authorization required" : "Admin access required" }),
        { status: caller.kind === "anon" ? 401 : 403, headers: { ...corsHeaders, "Content-Type": "application/json" } }
      );
    }

    const { provider_id } = await req.json();

    if (!provider_id) {
      return new Response(
        JSON.stringify({ error: "Provider ID is required" }),
        { status: 400, headers: { ...corsHeaders, "Content-Type": "application/json" } }
      );
    }

    // Fetch provider details
    const { data: provider, error: providerError } = await supabase
      .from("providers")
      .select("id, name, api_url, api_key, is_active")
      .eq("id", provider_id)
      .single();

    if (providerError || !provider) {
      return new Response(
        JSON.stringify({ error: "Provider not found" }),
        { status: 404, headers: { ...corsHeaders, "Content-Type": "application/json" } }
      );
    }

    console.log(`Fetching balance from: ${provider.name}`);

    // Call provider API for balance
    const payload = new URLSearchParams({
      key: provider.api_key,
      action: "balance",
    });

    const response = await safeProviderFetch(provider.api_url, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: payload.toString(),
    });

    const data = await response.json();

    if (data.error) {
      return new Response(
        JSON.stringify({ error: data.error }),
        { status: 400, headers: { ...corsHeaders, "Content-Type": "application/json" } }
      );
    }

    return new Response(
      JSON.stringify({ 
        success: true,
        provider_id,
        balance: data.balance,
        currency: data.currency || "USD"
      }),
      { headers: { ...corsHeaders, "Content-Type": "application/json" } }
    );

  } catch (error) {
    console.error("Error fetching balance:", error);
    const errorMessage = error instanceof Error ? error.message : "Unknown error";
    return new Response(
      JSON.stringify({ error: errorMessage }),
      { status: 500, headers: { ...corsHeaders, "Content-Type": "application/json" } }
    );
  }
});
