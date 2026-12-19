// deno-lint-ignore-file no-explicit-any
// Phase 10: email outbox sender (cron target).
//
// Auth (verify_jwt=false in config.toml, enforced here — same pattern as
// subscription-cron): service-role bearer, or x-cron-secret header
// matching CRON_SECRET. User JWTs are not accepted.
//
// Honesty rules:
// - No provider configured (emailProviderDecision null) => returns
//   {status:"not_configured", missing:[...]} and leaves every row
//   queued. Nothing is ever marked sent that was not sent.
// - SMTP configured => {status:"not_implemented_smtp_requires_relay"}:
//   no SMTP client library is bundled in this Deno runtime, so SMTP
//   needs an HTTP relay or the Resend path; rows stay queued.
// - Resend configured => real sends via the Resend API, claim-then-send
//   per row, exponential backoff (outboxNextAttemptAt), dead after 5
//   attempts. Payload is purged on success so invite links/tokens in
//   payload do not linger in the DB after delivery.
//
// Templates/provider/retry logic is imported from the frontend module
// (_shared/email.ts) — pure, no browser APIs —
// so rendering can never drift between preview and send. NOTE for
// deployment: the function bundler must include that relative import.
//
// NOT scheduled anywhere yet (flag OFF phase): code only, migration 0008.
import {
  constantTimeEqual,
  createAdminClient,
  extractBearerToken,
  isServiceBearer,
} from "../_shared/auth.ts";
import {
  emailProviderDecision,
  outboxNextAttemptAt,
  outboxRetryDecision,
  renderEmailTemplate,
} from "../_shared/email.ts";

const BATCH = 50;

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

function isAuthorized(req: Request): boolean {
  const token = extractBearerToken(req.headers.get("authorization"));
  if (isServiceBearer(token, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY"))) return true;
  const cronSecret = Deno.env.get("CRON_SECRET");
  const presented = req.headers.get("x-cron-secret");
  if (!cronSecret || !presented) return false;
  return constantTimeEqual(presented, cronSecret);
}

async function sendViaResend(
  apiKey: string,
  from: string,
  to: string,
  subject: string,
  html: string,
  text: string,
): Promise<{ ok: boolean; error?: string }> {
  try {
    const res = await fetch("https://api.resend.com/emails", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${apiKey}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ from, to: [to], subject, html, text }),
      signal: AbortSignal.timeout(20_000),
    });
    if (res.ok) return { ok: true };
    const detail = (await res.text()).slice(0, 300);
    return { ok: false, error: `Resend HTTP ${res.status}: ${detail}` };
  } catch (err) {
    return { ok: false, error: `Resend request failed: ${(err as Error).message}` };
  }
}

Deno.serve(async (req: Request) => {
  if (!isAuthorized(req)) return json({ success: false, error: "Authorization required" }, 401);
  try {
    const admin = createAdminClient();
    const env = {
      SMTP_HOST: Deno.env.get("SMTP_HOST"),
      SMTP_USER: Deno.env.get("SMTP_USER"),
      RESEND_API_KEY: Deno.env.get("RESEND_API_KEY"),
      EMAIL_FROM: Deno.env.get("EMAIL_FROM"),
    };
    const decision = emailProviderDecision(env);

    const { count: queuedCount } = await admin
      .from("email_outbox")
      .select("id", { count: "exact", head: true })
      .in("status", ["queued", "failed"]);

    if (decision.provider === null) {
      return json({
        status: "not_configured",
        missing: decision.missing,
        queued: queuedCount ?? 0,
        detail: "No email provider configured; outbox left queued, nothing sent.",
      });
    }
    if (decision.provider === "smtp") {
      return json({
        status: "not_implemented_smtp_requires_relay",
        queued: queuedCount ?? 0,
        detail:
          "SMTP is configured but no SMTP client is bundled in this runtime; " +
          "use Resend or an HTTP SMTP relay. Outbox left queued, nothing sent.",
      });
    }

    const now = Date.now();
    const { data: rows, error } = await admin
      .from("email_outbox")
      .select("id,to_email,template,payload,status,attempts,next_attempt_at")
      .in("status", ["queued", "failed"])
      .or(`next_attempt_at.is.null,next_attempt_at.lte.${new Date(now).toISOString()}`)
      .order("created_at", { ascending: true })
      .limit(BATCH);
    if (error) {
      const missing = (error.message ?? "").toLowerCase().includes("does not exist");
      return missing
        ? json({ status: "setup_pending", detail: "Migration 0008 not applied" }, 503)
        : json({ error: error.message }, 500);
    }

    let sent = 0, failed = 0, dead = 0, skipped = 0;
    for (const row of rows ?? []) {
      const retry = outboxRetryDecision({
        attempts: row.attempts ?? 0,
        status: row.status,
        nextAttemptAt: row.next_attempt_at,
        now,
      });
      if (retry.action === "dead") {
        await admin.from("email_outbox")
          .update({ status: "dead", next_attempt_at: null, payload: {} })
          .eq("id", row.id);
        dead++;
        continue;
      }
      if (retry.action !== "send_now") {
        skipped++;
        continue;
      }

      // Claim the row so overlapping cron runs cannot double-send.
      const { data: claimed, error: claimError } = await admin
        .from("email_outbox")
        .update({ status: "sending" })
        .eq("id", row.id)
        .in("status", ["queued", "failed"])
        .select("id")
        .maybeSingle();
      if (claimError || !claimed) {
        if (claimError) console.error("outbox claim failed:", claimError.message);
        skipped++;
        continue;
      }

      let rendered;
      try {
        rendered = renderEmailTemplate(row.template, row.payload ?? {});
      } catch (err) {
        // Unknown template will never succeed: dead-letter immediately.
        await admin.from("email_outbox").update({
          status: "dead",
          payload: {},
          last_error: (err as Error).message.slice(0, 300),
          next_attempt_at: null,
        }).eq("id", row.id);
        dead++;
        continue;
      }

      const result = await sendViaResend(
        env.RESEND_API_KEY!,
        env.EMAIL_FROM!,
        row.to_email,
        rendered.subject,
        rendered.html,
        rendered.text,
      );
      if (result.ok) {
        await admin.from("email_outbox").update({
          status: "sent",
          sent_at: new Date().toISOString(),
          last_error: null,
          next_attempt_at: null,
          payload: {}, // purge invite links/tokens after delivery
        }).eq("id", row.id);
        sent++;
      } else {
        const attempts = (row.attempts ?? 0) + 1;
        const nextAttemptAt = outboxNextAttemptAt(attempts, Date.now());
        await admin.from("email_outbox").update({
          status: nextAttemptAt ? "failed" : "dead",
          ...(nextAttemptAt ? {} : { payload: {} }),
          attempts,
          last_error: (result.error ?? "send failed").slice(0, 300),
          next_attempt_at: nextAttemptAt,
        }).eq("id", row.id);
        if (nextAttemptAt) failed++;
        else dead++;
      }
    }

    return json({
      status: "ok",
      provider: "resend",
      processed: (rows ?? []).length,
      sent,
      failed,
      dead,
      skipped,
    });
  } catch (err) {
    console.error("email-outbox-cron failed:", err);
    return json({ error: "Internal error" }, 500);
  }
});
