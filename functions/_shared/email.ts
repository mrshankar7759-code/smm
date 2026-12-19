/**
 * Phase 10: transactional email logic — templates, provider decision,
 * outbox retry policy, dedupe keys. Pure functions only.
 *
 * Honesty rules baked in:
 * - No provider configured => provider null and the outbox cron leaves
 *   rows queued (never marks anything sent that was not sent).
 * - Templates contain no external assets (no remote images/fonts), only
 *   inline styles, so mail renders identically everywhere and leaks no
 *   tracking pixels.
 * - Every interpolated var is HTML-escaped in the HTML part; the text
 *   part carries the raw value.
 */

export const EMAIL_TEMPLATES = [
  "welcome",
  "deposit_credited",
  "order_completed",
  "ticket_reply",
  "subscription_expiry",
  "invite",
  "low_balance",
] as const;
export type EmailTemplate = (typeof EMAIL_TEMPLATES)[number];

export type EmailVars = Record<string, string | number | null | undefined>;

export function escapeHtml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

interface TemplateDef {
  subject: (v: EmailVars) => string;
  lines: (v: EmailVars) => string[];
  cta?: (v: EmailVars) => { label: string; url: string } | null;
}

const s = (v: EmailVars, key: string, fallback = ""): string => {
  const val = v[key];
  return val === null || val === undefined || val === "" ? fallback : String(val);
};
const panel = (v: EmailVars) => s(v, "panelName", "your panel");
const money = (v: EmailVars, key: string) =>
  `${s(v, "currency", "₹")}${s(v, key, "0")}`;

const TEMPLATES: Record<EmailTemplate, TemplateDef> = {
  welcome: {
    subject: (v) => `Welcome to ${panel(v)}`,
    lines: (v) => [
      `Hi ${s(v, "userName", "there")},`,
      `Your account on ${panel(v)} is ready. Add funds to your wallet and place your first order whenever you like.`,
      "If you did not create this account, you can ignore this email.",
    ],
    cta: (v) => (v.panelUrl ? { label: "Open panel", url: s(v, "panelUrl") } : null),
  },
  deposit_credited: {
    subject: (v) => `Deposit credited: ${money(v, "amount")}`,
    lines: (v) => [
      `Hi ${s(v, "userName", "there")},`,
      `Your deposit of ${money(v, "amount")} has been credited to your ${panel(v)} wallet.`,
      v.balance !== undefined
        ? `New wallet balance: ${money(v, "balance")}.`
        : "Your updated balance is visible in your wallet.",
    ],
    cta: (v) => (v.panelUrl ? { label: "View wallet", url: s(v, "panelUrl") } : null),
  },
  order_completed: {
    subject: (v) => `Order #${s(v, "orderId", "—")} completed`,
    lines: (v) => [
      `Hi ${s(v, "userName", "there")},`,
      `Your order #${s(v, "orderId", "—")}${v.serviceName ? ` (${s(v, "serviceName")})` : ""} on ${panel(v)} is completed.`,
      v.quantity !== undefined ? `Delivered quantity: ${s(v, "quantity")}.` : "",
    ],
    cta: (v) => (v.panelUrl ? { label: "View orders", url: s(v, "panelUrl") } : null),
  },
  ticket_reply: {
    subject: (v) => `New reply on ticket #${s(v, "ticketId", "—")}`,
    lines: (v) => [
      `Hi ${s(v, "userName", "there")},`,
      `Support replied to your ticket #${s(v, "ticketId", "—")} on ${panel(v)}.`,
      v.replyPreview ? `“${s(v, "replyPreview")}”` : "",
    ],
    cta: (v) => (v.panelUrl ? { label: "Read reply", url: s(v, "panelUrl") } : null),
  },
  subscription_expiry: {
    subject: (v) => `Your ${panel(v)} subscription expires soon`,
    lines: (v) => [
      `Hi ${s(v, "userName", "there")},`,
      `Your panel subscription${v.planName ? ` (${s(v, "planName")})` : ""} expires on ${s(v, "expiryDate", "the end of the current period")}.`,
      "Renew before then to keep your panel online without interruption.",
    ],
    cta: (v) => (v.panelUrl ? { label: "Renew subscription", url: s(v, "panelUrl") } : null),
  },
  invite: {
    subject: (v) => `You are invited to ${panel(v)}`,
    lines: (v) => [
      `Hi ${s(v, "userName", "there")},`,
      v.role
        ? `You have been invited to join ${panel(v)} as ${s(v, "role")}.`
        : `You have been invited to join ${panel(v)}.`,
      v.expiresAt
        ? `This invite link expires on ${s(v, "expiresAt")}.`
        : "This invite link expires soon.",
      "If you were not expecting this invite, you can ignore this email.",
    ],
    cta: (v) => (v.inviteUrl ? { label: "Accept invite", url: s(v, "inviteUrl") } : null),
  },
  low_balance: {
    subject: (v) => `Low wallet balance on ${panel(v)}`,
    lines: (v) => [
      `Hi ${s(v, "userName", "there")},`,
      `Your ${panel(v)} wallet balance is ${money(v, "balance")}, below your alert level of ${money(v, "threshold")}.`,
      "Add funds to keep placing orders without interruption.",
    ],
    cta: (v) => (v.panelUrl ? { label: "Add funds", url: s(v, "panelUrl") } : null),
  },
};

export interface RenderedEmail {
  subject: string;
  html: string;
  text: string;
}

export function renderEmailTemplate(
  template: EmailTemplate | string,
  vars: EmailVars = {},
): RenderedEmail {
  const def = TEMPLATES[template as EmailTemplate];
  if (!def) throw new Error(`Unknown email template: ${template}`);
  const subject = def.subject(vars).replace(/[\r\n]+/g, " ").trim();
  const lines = def.lines(vars).filter((l) => l !== "");
  const cta = def.cta?.(vars) ?? null;

  const textParts = [...lines];
  if (cta) textParts.push(`${cta.label}: ${cta.url}`);
  textParts.push(`— ${panel(vars)}`);
  const text = textParts.join("\n\n");

  const paragraphs = lines
    .map((l) => `<p style="margin:0 0 16px;line-height:1.6">${escapeHtml(l)}</p>`)
    .join("");
  const button = cta
    ? `<p style="margin:24px 0"><a href="${escapeHtml(cta.url)}" style="display:inline-block;padding:12px 24px;background:#111827;color:#ffffff;text-decoration:none;border-radius:8px;font-weight:600">${escapeHtml(cta.label)}</a></p>`
    : "";
  const html =
    `<!doctype html><html><body style="margin:0;padding:24px;background:#f3f4f6;font-family:Arial,Helvetica,sans-serif;color:#111827">` +
    `<div style="max-width:560px;margin:0 auto;background:#ffffff;border-radius:12px;padding:32px">` +
    `<h1 style="margin:0 0 20px;font-size:20px">${escapeHtml(subject)}</h1>` +
    paragraphs +
    button +
    `<p style="margin:24px 0 0;color:#6b7280;font-size:13px">— ${escapeHtml(panel(vars))}</p>` +
    `</div></body></html>`;

  return { subject, html, text };
}

/* --------------------------- provider choice ------------------------ */

export interface EmailProviderEnv {
  SMTP_HOST?: string | null;
  SMTP_USER?: string | null;
  RESEND_API_KEY?: string | null;
  EMAIL_FROM?: string | null;
}

export interface EmailProviderDecision {
  provider: "resend" | "smtp" | null;
  /** Env vars still needed for the closest configured provider. */
  missing: string[];
}

/**
 * Resend wins when fully configured (API key + from address); otherwise
 * SMTP when host+user+from are set. Nothing usable => provider null and
 * `missing` names what the operator must set — the cron then honestly
 * leaves the outbox queued instead of pretending to send.
 */
export function emailProviderDecision(
  env: EmailProviderEnv,
): EmailProviderDecision {
  const has = (v?: string | null) => !!v && v.trim() !== "";
  if (has(env.RESEND_API_KEY) && has(env.EMAIL_FROM)) {
    return { provider: "resend", missing: [] };
  }
  if (has(env.SMTP_HOST) && has(env.SMTP_USER) && has(env.EMAIL_FROM)) {
    return { provider: "smtp", missing: [] };
  }
  // Report the shorter path to a working provider.
  const resendMissing = [
    ...(has(env.RESEND_API_KEY) ? [] : ["RESEND_API_KEY"]),
    ...(has(env.EMAIL_FROM) ? [] : ["EMAIL_FROM"]),
  ];
  const smtpMissing = [
    ...(has(env.SMTP_HOST) ? [] : ["SMTP_HOST"]),
    ...(has(env.SMTP_USER) ? [] : ["SMTP_USER"]),
    ...(has(env.EMAIL_FROM) ? [] : ["EMAIL_FROM"]),
  ];
  return {
    provider: null,
    missing: resendMissing.length <= smtpMissing.length
      ? resendMissing
      : smtpMissing,
  };
}

/* ----------------------------- outbox retry ------------------------- */

export const OUTBOX_MAX_ATTEMPTS = 5;
/** Backoff after attempt n (1-based failure count), minutes, capped. */
export const OUTBOX_BACKOFF_MINUTES = [1, 5, 15, 60, 240] as const;

export interface OutboxRetryDecision {
  action: "send_now" | "wait" | "dead" | "skip";
  /** When action=wait/dead after a failure: next attempt time (ISO). */
  nextAttemptAt: string | null;
  attemptsAfterFailure: number;
}

/**
 * Two uses:
 * - before sending: pass the row as-is; send_now when due, wait when the
 *   backoff has not elapsed, dead when attempts are exhausted, skip for
 *   terminal rows (sent/dead).
 * - after a failed send: pass attempts already incremented; the decision
 *   gives the nextAttemptAt to store, or dead at the cap.
 */
export function outboxRetryDecision(input: {
  attempts: number;
  status: string;
  nextAttemptAt?: string | null;
  now?: number;
}): OutboxRetryDecision {
  const now = input.now ?? Date.now();
  const attempts = Math.max(0, Math.floor(input.attempts) || 0);
  if (input.status === "sent" || input.status === "dead") {
    return { action: "skip", nextAttemptAt: null, attemptsAfterFailure: attempts };
  }
  if (attempts >= OUTBOX_MAX_ATTEMPTS) {
    return { action: "dead", nextAttemptAt: null, attemptsAfterFailure: attempts };
  }
  if (input.nextAttemptAt) {
    const due = new Date(input.nextAttemptAt).getTime();
    if (Number.isFinite(due) && due > now) {
      return {
        action: "wait",
        nextAttemptAt: new Date(due).toISOString(),
        attemptsAfterFailure: attempts,
      };
    }
  }
  return { action: "send_now", nextAttemptAt: null, attemptsAfterFailure: attempts };
}

/** next_attempt_at to store after a failure (attempts already counted). */
export function outboxNextAttemptAt(
  attemptsAfterFailure: number,
  now: number = Date.now(),
): string | null {
  if (attemptsAfterFailure >= OUTBOX_MAX_ATTEMPTS) return null; // dead
  const idx = Math.min(
    Math.max(attemptsAfterFailure, 1) - 1,
    OUTBOX_BACKOFF_MINUTES.length - 1,
  );
  return new Date(now + OUTBOX_BACKOFF_MINUTES[idx] * 60_000).toISOString();
}

/* ------------------------------- dedupe ----------------------------- */

/**
 * Stable dedupe key for email_outbox.dedupe_key (unique). Same template +
 * entity + recipient always maps to the same key, so enqueueing twice
 * (double webhook, retried cron) inserts once. Recipient is lowercased.
 */
export function dedupeKey(
  template: string,
  entityId: string,
  recipient: string,
): string {
  const clean = (v: string) => v.trim().toLowerCase().replace(/\s+/g, "-");
  return `${clean(template)}:${clean(entityId)}:${clean(recipient)}`;
}
