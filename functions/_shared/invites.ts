// Phase 10: tenant invite decisions, pure (no I/O, no randomness).
//
// Shared by invite-manage / invite-accept edge functions and the frontend
// so expiry, email-binding, replay and role-escalation rules cannot drift.
//
// Storage contract: only SHA-256(token) is stored
// (tenant_invites.token_hash, unique). The raw token is returned to the
// inviter exactly once at creation and travels in the accept link; a DB
// leak therefore does not leak usable invite links.
import { hexEncode, sha256, utf8Bytes } from "./crypto-pure.ts";

export type InviteKind = "staff" | "customer";
export type InviteStatus = "pending" | "accepted" | "revoked" | "expired";

export const TENANT_INVITE_ROLES = [
  "owner",
  "manager",
  "support",
  "order_manager",
  "finance",
  "viewer",
] as const;
export type TenantInviteRole = (typeof TENANT_INVITE_ROLES)[number];

export type InviteRejectReason =
  | "expired"
  | "revoked"
  | "already_accepted"
  | "email_mismatch"
  | "invalid_role"
  | "not_pending";

export interface InviteEvaluation {
  accept: boolean;
  reason?: InviteRejectReason;
  /**
   * True when this exact invite was already accepted by the same email —
   * a double-click / retried request. Callers return success without
   * re-applying side effects (idempotent replay).
   */
  idempotentReplay: boolean;
}

function normalizeEmail(email: string | null | undefined): string {
  return (email ?? "").trim().toLowerCase();
}

/**
 * Decide whether an invite may be accepted NOW by this user.
 * Order matters: an already-accepted invite replayed by its own invitee
 * is a benign replay even if it has since passed its expiry; acceptance
 * by anyone else, or any other terminal state, is rejected.
 */
export function evaluateInvite(
  invite: {
    status: string;
    expiresAt: string | number | Date;
    acceptedAt?: string | number | Date | null;
    inviteEmail: string;
    userEmail: string | null | undefined;
    kind: InviteKind;
    role?: string | null;
  },
  now: number = Date.now(),
): InviteEvaluation {
  const sameEmail =
    normalizeEmail(invite.inviteEmail) !== "" &&
    normalizeEmail(invite.inviteEmail) === normalizeEmail(invite.userEmail);

  if (invite.status === "accepted" || invite.acceptedAt) {
    return sameEmail
      ? { accept: true, idempotentReplay: true }
      : { accept: false, reason: "already_accepted", idempotentReplay: false };
  }
  if (invite.status === "revoked") {
    return { accept: false, reason: "revoked", idempotentReplay: false };
  }
  if (invite.status !== "pending") {
    return { accept: false, reason: "not_pending", idempotentReplay: false };
  }
  if (
    invite.kind === "staff" &&
    !TENANT_INVITE_ROLES.includes(invite.role as TenantInviteRole)
  ) {
    return { accept: false, reason: "invalid_role", idempotentReplay: false };
  }
  const expiresMs = new Date(invite.expiresAt).getTime();
  if (!Number.isFinite(expiresMs) || expiresMs <= now) {
    return { accept: false, reason: "expired", idempotentReplay: false };
  }
  if (!sameEmail) {
    return { accept: false, reason: "email_mismatch", idempotentReplay: false };
  }
  return { accept: true, idempotentReplay: false };
}

/**
 * Invite tokens are 32 random bytes, base64url-encoded without padding:
 * exactly 43 chars from [A-Za-z0-9_-]. Format-check before hashing so
 * garbage input never reaches the DB lookup.
 */
export function inviteTokenFormatOk(token: string): boolean {
  return /^[A-Za-z0-9_-]{43}$/.test(token ?? "");
}

/** SHA-256 hex of the raw token — the only form ever stored. */
export function hashInviteToken(token: string): string {
  return hexEncode(sha256(utf8Bytes(token)));
}

/** ISO expiry `days` from now (clamped to 1..30 days). */
export function inviteExpiry(days: number, now: number = Date.now()): string {
  const requested = Number.isFinite(days) ? Math.floor(days) : 7;
  const clamped = Math.min(30, Math.max(1, requested));
  return new Date(now + clamped * 24 * 60 * 60 * 1000).toISOString();
}

/**
 * Role-escalation guard for creating invites. Mirrors
 * validateStaffInvite (rental-admin/logic.ts) and tightens it:
 * - only an owner may invite another owner;
 * - a manager may invite support/order_manager/finance/viewer (not
 *   manager, not owner — managers cannot mint peers or superiors);
 * - other staff roles cannot invite staff at all;
 * - customer invites (targetRole null) need tenant.customers.manage,
 *   which per rbac.ts is owner+manager.
 * Platform admins are authorized separately by the caller and do not
 * pass through this guard.
 */
export function canInviteRole(
  inviterRole: string | null | undefined,
  targetRole: string | null | undefined,
  kind: InviteKind = "staff",
): boolean {
  if (kind === "customer") {
    return inviterRole === "owner" || inviterRole === "manager";
  }
  if (!TENANT_INVITE_ROLES.includes(targetRole as TenantInviteRole)) {
    return false;
  }
  if (inviterRole === "owner") return true;
  if (inviterRole === "manager") {
    return ["support", "order_manager", "finance", "viewer"].includes(
      targetRole as string,
    );
  }
  return false;
}
