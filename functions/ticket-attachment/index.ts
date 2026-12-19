/* eslint-disable @typescript-eslint/no-explicit-any -- Deno edge function, untyped Supabase client (same as _shared/auth.ts) */
// deno-lint-ignore-file no-explicit-any
// Phase 10: support-ticket attachments via Supabase Storage.
//
// Actions: prepare_upload | confirm. Caller must be signed in and be
// either the ticket owner or tenant staff (owner/manager/support) /
// platform admin — checked server-side against support_tickets and
// tenant_memberships, never from body claims.
//
// Honesty rules:
// - If the 'ticket-attachments' storage bucket does not exist, returns
//   503 setup_pending. It never fabricates a signed URL or a success.
// - prepare_upload only issues a signed upload URL and records pending
//   metadata; the file itself goes browser -> storage directly.
// - confirm verifies the object actually exists in storage before
//   marking the attachment 'uploaded'; a missing object is a 409.
//
// NOT deployed/enabled yet (flag OFF phase): code only, migration 0008
// + a private 'ticket-attachments' bucket are deployment prerequisites.
import { createAdminClient, isAdmin, requireUser } from "../_shared/auth.ts";
import { audit, corsHeaders, json } from "../_shared/tenant-secrets.ts";

const BUCKET = "ticket-attachments";
const MAX_BYTES = 10 * 1024 * 1024; // 10 MB
const ALLOWED_MIME = new Set([
  "image/png",
  "image/jpeg",
  "image/webp",
  "image/gif",
  "application/pdf",
  "text/plain",
]);

function sanitizeFileName(name: string): string {
  const base = name.split(/[\\/]/).pop() ?? "file";
  const clean = base.replace(/[^A-Za-z0-9._-]/g, "_").slice(0, 120);
  return clean || "file";
}

async function canAccessTicket(
  admin: any,
  userId: string,
  ticket: { tenant_id: string | null; user_id: string },
): Promise<boolean> {
  if (ticket.user_id === userId) return true;
  if (await isAdmin(userId, admin)) return true;
  if (!ticket.tenant_id) return false;
  const { data } = await admin
    .from("tenant_memberships")
    .select("role")
    .eq("tenant_id", ticket.tenant_id)
    .eq("user_id", userId)
    .maybeSingle();
  return ["owner", "manager", "support"].includes(data?.role ?? "");
}

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") return new Response(null, { headers: corsHeaders });
  try {
    const admin = createAdminClient();
    const caller = await requireUser(req, admin);
    if (!caller?.userId) return json({ error: "Authorization required" }, 401);
    const body = await req.json().catch(() => ({}));

    if (body.action === "prepare_upload") {
      const { ticket_id, file_name, mime_type, size_bytes } = body;
      if (!ticket_id || !file_name) {
        return json({ error: "ticket_id and file_name are required" }, 400);
      }
      if (!ALLOWED_MIME.has(String(mime_type ?? ""))) {
        return json(
          { error: "unsupported_file_type", detail: "Images, PDF or plain text only." },
          400,
        );
      }
      const size = Number(size_bytes);
      if (!Number.isFinite(size) || size <= 0 || size > MAX_BYTES) {
        return json(
          { error: "invalid_size", detail: "File must be between 1 byte and 10 MB." },
          400,
        );
      }

      const { data: ticket, error: ticketError } = await admin
        .from("support_tickets")
        .select("id,tenant_id,user_id")
        .eq("id", ticket_id)
        .maybeSingle();
      if (ticketError) return json({ error: ticketError.message }, 500);
      if (!ticket) return json({ error: "ticket_not_found" }, 404);
      if (!(await canAccessTicket(admin, caller.userId, ticket))) {
        return json({ error: "Access denied" }, 403);
      }

      // Bucket must really exist — honest setup_pending otherwise.
      const { data: bucket, error: bucketError } =
        await admin.storage.getBucket(BUCKET);
      if (bucketError || !bucket) {
        return json(
          {
            error: "setup_pending",
            detail: `Storage bucket '${BUCKET}' is not created yet; attachments are disabled.`,
          },
          503,
        );
      }

      const safeName = sanitizeFileName(String(file_name));
      const storagePath =
        `${ticket.tenant_id ?? "platform"}/${ticket.id}/${crypto.randomUUID()}-${safeName}`;
      const { data: signed, error: signError } = await admin.storage
        .from(BUCKET)
        .createSignedUploadUrl(storagePath);
      if (signError || !signed) {
        return json(
          { error: "sign_failed", detail: signError?.message ?? "Could not sign upload URL" },
          502,
        );
      }

      const { data: attachment, error: insertError } = await admin
        .from("ticket_attachments")
        .insert({
          tenant_id: ticket.tenant_id,
          ticket_id: ticket.id,
          uploader_id: caller.userId,
          file_name: safeName,
          mime_type,
          size_bytes: size,
          storage_path: storagePath,
          status: "pending",
        })
        .select("id,storage_path,status")
        .single();
      if (insertError) {
        const missing = (insertError.message ?? "").toLowerCase().includes("does not exist");
        return missing
          ? json({ error: "setup_pending", detail: "Migration 0008 not applied" }, 503)
          : json({ error: insertError.message }, 500);
      }

      return json({
        attachment_id: attachment.id,
        storage_path: storagePath,
        signed_url: signed.signedUrl,
        upload_token: signed.token,
        bucket: BUCKET,
      });
    }

    if (body.action === "confirm") {
      if (!body.attachment_id) {
        return json({ error: "attachment_id is required" }, 400);
      }
      const { data: attachment, error } = await admin
        .from("ticket_attachments")
        .select("id,tenant_id,ticket_id,uploader_id,storage_path,status")
        .eq("id", body.attachment_id)
        .maybeSingle();
      if (error) {
        const missing = (error.message ?? "").toLowerCase().includes("does not exist");
        return missing
          ? json({ error: "setup_pending", detail: "Migration 0008 not applied" }, 503)
          : json({ error: error.message }, 500);
      }
      if (!attachment) return json({ error: "attachment_not_found" }, 404);
      if (attachment.status === "uploaded") {
        return json({ ok: true, status: "uploaded", idempotent_replay: true });
      }

      const { data: ticket } = await admin
        .from("support_tickets")
        .select("id,tenant_id,user_id")
        .eq("id", attachment.ticket_id)
        .maybeSingle();
      const allowed = attachment.uploader_id === caller.userId ||
        (ticket && (await canAccessTicket(admin, caller.userId, ticket)));
      if (!allowed) return json({ error: "Access denied" }, 403);

      // Verify the object really landed in storage — never fake success.
      const folder = attachment.storage_path.split("/").slice(0, -1).join("/");
      const objectName = attachment.storage_path.split("/").pop();
      const { data: objects, error: listError } = await admin.storage
        .from(BUCKET)
        .list(folder, { search: objectName });
      if (listError) {
        return json(
          { error: "setup_pending", detail: `Storage bucket '${BUCKET}' unavailable.` },
          503,
        );
      }
      const found = (objects ?? []).some((o: any) => o.name === objectName);
      if (!found) {
        return json(
          { error: "upload_not_found", detail: "File not present in storage yet." },
          409,
        );
      }

      const { error: updateError } = await admin
        .from("ticket_attachments")
        .update({ status: "uploaded" })
        .eq("id", attachment.id)
        .eq("status", "pending");
      if (updateError) return json({ error: updateError.message }, 500);
      if (attachment.tenant_id) {
        await audit(
          admin, attachment.tenant_id, caller.userId,
          "ticket.attachment_upload", "ticket_attachment", attachment.id,
        );
      }
      return json({ ok: true, status: "uploaded", idempotent_replay: false });
    }

    return json({ error: "Unknown action" }, 400);
  } catch (err) {
    console.error("ticket-attachment failed:", err);
    return json({ error: "Internal error" }, 500);
  }
});
