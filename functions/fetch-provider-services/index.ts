// Admin-only: the provider service catalogue is operator information and the call
// spends the provider api_key server-side. Phase 3a adds the missing
// in-code check (previously any logged-in user could call this).
// The api_key itself is never returned to the caller.
import { authorizeAdminAccess, createAdminClient } from "../_shared/auth.ts";
import { safeProviderFetch } from "../_shared/ssrf.ts";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type, x-supabase-client-platform, x-supabase-client-platform-version, x-supabase-client-runtime, x-supabase-client-runtime-version",
};

interface ProviderService {
  service: string;
  name: string;
  type: string;
  rate: string;
  min: string;
  max: string;
  dripfeed?: boolean;
  refill?: boolean;
  cancel?: boolean;
  category: string;
}

Deno.serve(async (req) => {
  // Handle CORS preflight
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
      console.error("Provider not found:", providerError);
      return new Response(
        JSON.stringify({ error: "Provider not found" }),
        { status: 404, headers: { ...corsHeaders, "Content-Type": "application/json" } }
      );
    }

    console.log(`Fetching services from provider: ${provider.name} (${provider.api_url})`);

    // Call provider API to get services
    const payload = new URLSearchParams({
      key: provider.api_key,
      action: "services",
    });

    const response = await safeProviderFetch(provider.api_url, {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
      },
      body: payload.toString(),
    });

    const servicesData = await response.json();

    if (servicesData.error) {
      console.error("Provider API error:", servicesData.error);
      return new Response(
        JSON.stringify({ error: servicesData.error }),
        { status: 400, headers: { ...corsHeaders, "Content-Type": "application/json" } }
      );
    }

    // Check if it's an array (services list)
    if (!Array.isArray(servicesData)) {
      console.error("Unexpected response format:", servicesData);
      return new Response(
        JSON.stringify({ error: "Invalid response from provider" }),
        { status: 400, headers: { ...corsHeaders, "Content-Type": "application/json" } }
      );
    }

    console.log(`Received ${servicesData.length} services from provider`);

    // Format services for response
    const formattedServices = servicesData.map((service: ProviderService) => ({
      provider_service_id: service.service,
      name: service.name,
      category: service.category || "Other",
      rate: parseFloat(service.rate),
      min_quantity: parseInt(service.min),
      max_quantity: parseInt(service.max),
      drip_feed_enabled: service.dripfeed === true,
      refill: service.refill === true,
      cancel: service.cancel === true,
      type: service.type,
    }));

    return new Response(
      JSON.stringify({ 
        success: true, 
        provider_name: provider.name,
        services: formattedServices,
        count: formattedServices.length
      }),
      { headers: { ...corsHeaders, "Content-Type": "application/json" } }
    );

  } catch (error) {
    console.error("Error fetching provider services:", error);
    const errorMessage = error instanceof Error ? error.message : "Unknown error";
    return new Response(
      JSON.stringify({ error: errorMessage }),
      { status: 500, headers: { ...corsHeaders, "Content-Type": "application/json" } }
    );
  }
});
