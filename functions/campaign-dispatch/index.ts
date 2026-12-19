// deno-lint-ignore-file no-explicit-any
// Phase 11: marketing campaign dispatch cron (rental SaaS).
// Auth: service-role bearer or x-cron-secret only. Due scheduled campaigns
// have their queued recipients copied into email_outbox (dedupe-keyed, so
// re-runs never double-queue). This function NEVER sends email itself and
// never marks recipients 'sent' — email-outbox-cron owns sending, and only
// when a provider is configured. Opt-out/no-email recipients were already
// marked skipped at planning time and are not touched here.
import { constantTimeEqual, createAdminClient, extractBearerToken, isServiceBearer } from "../_shared/auth.ts";
import { json } from "../_shared/tenant-secrets.ts";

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
  const admin = createAdminClient();
  const now = new Date();
  const summary: any = { success: true, ran_at: now.toISOString(), campaigns: 0, queued_to_outbox: 0, already_queued: 0 };

  const { data: run } = await admin.from("automation_job_runs")
    .insert({ job_kind: "campaign_dispatch", status: "running" }).select("id").maybeSingle();

  try {
    const { data: campaigns, error } = await admin.from("marketing_campaigns")
      .select("id,tenant_id,name,kind,subject,body,template,scheduled_at,status")
      .eq("status", "scheduled")
      .or(`scheduled_at.is.null,scheduled_at.lte.${now.toISOString()}`)
      .limit(20);
    if (error) {
      if (missing(error)) return json({ ...summary, setup_pending: true });
      throw new Error(error.message);
    }

    for (const campaign of campaigns ?? []) {
      const { data: recipients, error: rErr } = await admin
        .from("marketing_campaign_recipients")
        .select("id,user_id,email,status,outbox_id")
        .eq("campaign_id", campaign.id).eq("status", "queued").limit(500);
      if (rErr) throw new Error(rErr.message);
      if (!recipients?.length) continue; // stays scheduled; nothing planned yet
      summary.campaigns++;

      for (const r of recipients) {
        if (r.outbox_id) { summary.already_queued++; continue; }
        if (!r.email) {
          await admin.from("marketing_campaign_recipients")
            .update({ status: "skipped_no_email" }).eq("id", r.id);
          continue;
        }
        const { data: outbox, error: oErr } = await admin.from("email_outbox").upsert({
          tenant_id: campaign.tenant_id, user_id: r.user_id, to_email: r.email,
          template: "marketing_campaign",
          payload: {
            campaign_id: campaign.id, kind: campaign.kind ?? "promotion",
            subject: campaign.subject ?? campaign.name,
            body: campaign.body ?? campaign.template ?? "",
          },
          dedupe_key: `campaign:${campaign.id}:${r.user_id}`,
          status: "queued",
        }, { onConflict: "dedupe_key", ignoreDuplicates: true }).select("id").maybeSingle();
        if (oErr) throw new Error(oErr.message);
        if (outbox?.id) {
          await admin.from("marketing_campaign_recipients")
            .update({ outbox_id: outbox.id }).eq("id", r.id);
          summary.queued_to_outbox++;
        } else summary.already_queued++;
      }
      // Queued to outbox != sent. Campaign moves to 'sending'; final state
      // is reconciled from recipient/outbox rows, never faked here.
      await admin.from("marketing_campaigns")
        .update({ status: "sending", updated_at: now.toISOString() }).eq("id", campaign.id);
    }

    if (run?.id) await admin.from("automation_job_runs").update({
      status: "success", finished_at: new Date().toISOString(),
      detail: { campaigns: summary.campaigns, queued_to_outbox: summary.queued_to_outbox },
    }).eq("id", run.id);
    return json(summary);
  } catch (e) {
    console.error("campaign-dispatch failed:", e);
    if (run?.id) await admin.from("automation_job_runs").update({
      status: "failed", finished_at: new Date().toISOString(), error: (e as Error).message,
    }).eq("id", run.id);
    return json({ success: false, error: (e as Error).message }, 500);
  }
});
