import { serve } from "https://deno.land/std@0.190.0/http/server.ts";
import { createClient } from "https://esm.sh/@supabase/supabase-js@2";
import React from "npm:react@18.3.1";
import { renderAsync } from "npm:@react-email/components@0.0.22";
import { BroadcastEmail } from "./_templates/broadcast.tsx";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers":
    "authorization, x-client-info, apikey, content-type, x-supabase-client-platform, x-supabase-client-platform-version, x-supabase-client-runtime, x-supabase-client-runtime-version",
};

interface MediaItem {
  url: string;
  type: "image" | "video";
  name: string;
}

interface QuickLink {
  text: string;
  url: string;
}

interface BroadcastRequest {
  subject: string;
  heading: string;
  content: string;
  emailType: "announcement" | "maintenance" | "service_launch" | "general";
  ctaText?: string;
  ctaUrl?: string;
  media?: MediaItem[];
  quickLinks?: QuickLink[];
}

// Background task for sending emails in batches
async function sendBroadcastInBackground(
  request: BroadcastRequest,
  adminUserId: string
) {
  const startTime = Date.now();
  console.log("Starting broadcast email job...");

  try {
    const resendApiKey = Deno.env.get("RESEND_API_KEY");
    if (!resendApiKey) {
      console.error("RESEND_API_KEY not configured");
      return;
    }

    const supabaseUrl = Deno.env.get("SUPABASE_URL")!;
    const supabaseServiceKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!;
    const supabase = createClient(supabaseUrl, supabaseServiceKey, {
      auth: {
        autoRefreshToken: false,
        persistSession: false,
      },
    });

    // Fetch ALL user emails using pagination (Supabase has 1000 row limit)
    const emails: string[] = [];
    const BATCH_SIZE = 1000;
    let offset = 0;
    let hasMore = true;

    while (hasMore) {
      const { data: profiles, error: profilesError } = await supabase
        .from("profiles")
        .select("email")
        .not("email", "is", null)
        .range(offset, offset + BATCH_SIZE - 1);

      if (profilesError) {
        console.error("Error fetching profiles:", profilesError);
        return;
      }

      if (profiles && profiles.length > 0) {
        const batchEmails = profiles
          .map((p) => p.email)
          .filter((email): email is string => !!email);
        emails.push(...batchEmails);
        offset += BATCH_SIZE;
        hasMore = profiles.length === BATCH_SIZE;
        console.log(`Fetched ${emails.length} emails so far...`);
      } else {
        hasMore = false;
      }
    }

    if (emails.length === 0) {
      console.log("No users to send emails to");
      return;
    }

    console.log(`Preparing to send broadcast to ${emails.length} users`);

    // Render the React Email template
    const html = await renderAsync(
      React.createElement(BroadcastEmail, {
        heading: request.heading,
        content: request.content,
        emailType: request.emailType,
        ctaText: request.ctaText,
        ctaUrl: request.ctaUrl,
        media: request.media,
        quickLinks: request.quickLinks,
      })
    );

    // Send emails one by one with delay to respect Resend rate limit (2/sec)
    let successCount = 0;
    let failCount = 0;

    for (let i = 0; i < emails.length; i++) {
      const email = emails[i];
      
      try {
        const response = await fetch("https://api.resend.com/emails", {
          method: "POST",
          headers: {
            Authorization: `Bearer ${resendApiKey}`,
            "Content-Type": "application/json",
          },
          body: JSON.stringify({
            from: "KoreanSMM <hello@koreansmm.com>",
            to: [email],
            subject: request.subject,
            html,
          }),
        });

        if (response.ok) {
          successCount++;
          console.log(`✓ Sent to ${email} (${i + 1}/${emails.length})`);
        } else {
          const error = await response.json();
          console.error(`Failed to send to ${email}:`, error);
          failCount++;
        }
      } catch (error) {
        console.error(`Error sending to ${email}:`, error);
        failCount++;
      }

      // Wait 600ms between each email to stay under 2/sec rate limit
      if (i < emails.length - 1) {
        await new Promise((resolve) => setTimeout(resolve, 600));
      }
    }

    // Save broadcast record
    await supabase.from("broadcast_emails").insert({
      subject: request.subject,
      heading: request.heading,
      content: request.content,
      email_type: request.emailType,
      cta_text: request.ctaText || null,
      cta_url: request.ctaUrl || null,
      total_sent: successCount,
      sent_by: adminUserId,
    });

    const duration = Date.now() - startTime;
    console.log(
      `Broadcast complete: ${successCount} sent, ${failCount} failed in ${duration}ms`
    );
  } catch (error) {
    console.error("Background broadcast error:", error);
  }
}

const handler = async (req: Request): Promise<Response> => {
  // Handle CORS preflight requests
  if (req.method === "OPTIONS") {
    return new Response(null, { headers: corsHeaders });
  }

  try {
    // Verify admin authentication
    const authHeader = req.headers.get("Authorization");
    if (!authHeader?.startsWith("Bearer ")) {
      return new Response(
        JSON.stringify({ success: false, error: "Unauthorized" }),
        { status: 401, headers: { "Content-Type": "application/json", ...corsHeaders } }
      );
    }

    const supabaseUrl = Deno.env.get("SUPABASE_URL")!;
    const supabaseAnonKey = Deno.env.get("SUPABASE_ANON_KEY")!;
    const supabase = createClient(supabaseUrl, supabaseAnonKey, {
      global: { headers: { Authorization: authHeader } },
    });

    // Get user from token
    const { data: { user }, error: userError } = await supabase.auth.getUser();

    if (userError || !user) {
      return new Response(
        JSON.stringify({ success: false, error: "Invalid token" }),
        { status: 401, headers: { "Content-Type": "application/json", ...corsHeaders } }
      );
    }

    const userId = user.id;

    // Verify admin role using service role
    const supabaseServiceKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!;
    const adminSupabase = createClient(supabaseUrl, supabaseServiceKey, {
      auth: { autoRefreshToken: false, persistSession: false },
    });

    const { data: roleData, error: roleError } = await adminSupabase
      .from("user_roles")
      .select("role")
      .eq("user_id", userId)
      .eq("role", "admin")
      .single();

    // Super Admin = allowlisted email AND admin role (0014 / _shared/auth.ts
    // isAdmin). Role alone must never grant broadcast-to-everyone.
    const PLATFORM_ADMIN_EMAIL = "emmacollins34556@gmail.com";
    if (
      roleError || !roleData ||
      (user.email ?? "").toLowerCase() !== PLATFORM_ADMIN_EMAIL
    ) {
      return new Response(
        JSON.stringify({ success: false, error: "Admin access required" }),
        { status: 403, headers: { "Content-Type": "application/json", ...corsHeaders } }
      );
    }

    // Parse request body
    const body: BroadcastRequest = await req.json();

    if (!body.subject || !body.heading || !body.content || !body.emailType) {
      return new Response(
        JSON.stringify({ success: false, error: "Missing required fields" }),
        { status: 400, headers: { "Content-Type": "application/json", ...corsHeaders } }
      );
    }

    // Get user count for immediate response
    const { count } = await adminSupabase
      .from("profiles")
      .select("*", { count: "exact", head: true })
      .not("email", "is", null);

    // Start background task
    // @ts-ignore - EdgeRuntime is available in Supabase Edge Functions
    EdgeRuntime.waitUntil(sendBroadcastInBackground(body, userId));

    // Return immediately with estimated count
    return new Response(
      JSON.stringify({
        success: true,
        message: `Broadcasting to ${count || 0} users`,
        totalUsers: count || 0,
      }),
      {
        status: 200,
        headers: { "Content-Type": "application/json", ...corsHeaders },
      }
    );
  } catch (error: any) {
    console.error("Error in send-broadcast-email function:", error);
    return new Response(
      JSON.stringify({ success: false, error: error.message }),
      {
        status: 500,
        headers: { "Content-Type": "application/json", ...corsHeaders },
      }
    );
  }
};

serve(handler);
