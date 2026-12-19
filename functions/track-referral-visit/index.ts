import { serve } from "https://deno.land/std@0.168.0/http/server.ts";
import { createClient } from "https://esm.sh/@supabase/supabase-js@2";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type, x-supabase-client-platform, x-supabase-client-platform-version, x-supabase-client-runtime, x-supabase-client-runtime-version",
};

serve(async (req) => {
  // Handle CORS preflight requests
  if (req.method === "OPTIONS") {
    return new Response("ok", { headers: corsHeaders });
  }

  try {
    const supabaseUrl = Deno.env.get("SUPABASE_URL")!;
    const supabaseServiceKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!;
    
    const supabase = createClient(supabaseUrl, supabaseServiceKey);

    const { code } = await req.json();

    if (!code) {
      return new Response(
        JSON.stringify({ error: "Referral code is required" }),
        { status: 400, headers: { ...corsHeaders, "Content-Type": "application/json" } }
      );
    }

    console.log("Tracking visit for referral code:", code);

    // Find the referral code and increment visits
    const { data: referralCode, error: findError } = await supabase
      .from("referral_codes")
      .select("id, visits")
      .eq("code", code.toUpperCase())
      .maybeSingle();

    if (findError) {
      console.error("Error finding referral code:", findError);
      return new Response(
        JSON.stringify({ error: "Error finding referral code" }),
        { status: 500, headers: { ...corsHeaders, "Content-Type": "application/json" } }
      );
    }

    if (!referralCode) {
      console.log("Referral code not found:", code);
      return new Response(
        JSON.stringify({ valid: false, error: "Invalid referral code" }),
        { status: 200, headers: { ...corsHeaders, "Content-Type": "application/json" } }
      );
    }

    // Increment visit count
    const { error: updateError } = await supabase
      .from("referral_codes")
      .update({ visits: (referralCode.visits || 0) + 1 })
      .eq("id", referralCode.id);

    if (updateError) {
      console.error("Error updating visits:", updateError);
      // Don't fail the request, just log the error
    }

    console.log("Visit tracked successfully for code:", code);

    return new Response(
      JSON.stringify({ valid: true, success: true }),
      { status: 200, headers: { ...corsHeaders, "Content-Type": "application/json" } }
    );
  } catch (error) {
    console.error("Error in track-referral-visit:", error);
    const errorMessage = error instanceof Error ? error.message : "Unknown error";
    return new Response(
      JSON.stringify({ error: errorMessage }),
      { status: 500, headers: { ...corsHeaders, "Content-Type": "application/json" } }
    );
  }
});
