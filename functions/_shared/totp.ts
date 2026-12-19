// Phase 10: TOTP (RFC 6238) / HOTP (RFC 4226) + recovery codes, pure.
//
// Built on crypto-pure.ts so the totp-manage edge function and the
// frontend/tests compute identical codes. Randomness is NEVER generated
// here — callers supply bytes from crypto.getRandomValues (edge) so this
// module stays pure and testable.
//
// Storage contract (enforced by totp-manage, documented here so it cannot
// drift): the base32 secret is stored AES-GCM encrypted
// (user_totp_secrets.secret_encrypted) and returned to the user exactly
// once at enrollment; recovery codes are stored only as per-user-salted
// SHA-256 hashes (user_recovery_codes) and shown exactly once.
import {
  base32Decode,
  base32Encode,
  constantTimeEqualStr,
  hexEncode,
  hmacSha1,
  sha256,
  utf8Bytes,
} from "./crypto-pure.ts";

/** 160-bit secret (RFC 4226 §4 R6 recommended length) as unpadded base32. */
export function generateTotpSecretBase32(randomBytes: Uint8Array): string {
  if (randomBytes.length < 16) {
    throw new Error("TOTP secret needs at least 16 random bytes");
  }
  return base32Encode(randomBytes).replace(/=+$/, "");
}

/** HOTP for one counter value (RFC 4226 dynamic truncation). */
export function hotpCode(
  secretBase32: string,
  counter: number,
  digits = 6,
): string {
  const key = base32Decode(secretBase32);
  const msg = new Uint8Array(8);
  // 64-bit big-endian counter; counters here fit safely in a JS number.
  let c = counter;
  for (let i = 7; i >= 0; i--) {
    msg[i] = c % 256;
    c = Math.floor(c / 256);
  }
  const mac = hmacSha1(key, msg);
  const offset = mac[mac.length - 1] & 0x0f;
  const binary =
    ((mac[offset] & 0x7f) << 24) |
    (mac[offset + 1] << 16) |
    (mac[offset + 2] << 8) |
    mac[offset + 3];
  const mod = 10 ** digits;
  return String(binary % mod).padStart(digits, "0");
}

export interface TotpOptions {
  digits?: number;
  period?: number; // seconds, default 30
}

export function totpCode(
  secretBase32: string,
  timeMs: number,
  opts: TotpOptions = {},
): string {
  const period = opts.period ?? 30;
  const counter = Math.floor(timeMs / 1000 / period);
  return hotpCode(secretBase32, counter, opts.digits ?? 6);
}

export interface TotpVerifyResult {
  valid: boolean;
  /** The counter step that matched (for replay tracking), else null. */
  matchedStep: number | null;
}

/**
 * Verify a user-entered code allowing ±window steps of clock drift
 * (default ±1 step = ±30s). Every candidate in the window is compared in
 * constant time and all candidates are checked even after a match, so
 * timing does not reveal which step matched. Callers should persist
 * matchedStep and reject codes at or below the last accepted step to
 * prevent replay within the validity window.
 */
export function verifyTotp(
  secretBase32: string,
  code: string,
  timeMs: number,
  opts: TotpOptions & { window?: number } = {},
): TotpVerifyResult {
  const digits = opts.digits ?? 6;
  const period = opts.period ?? 30;
  const window = opts.window ?? 1;
  const presented = code.replace(/\s/g, "");
  if (!new RegExp(`^\\d{${digits}}$`).test(presented)) {
    return { valid: false, matchedStep: null };
  }
  const current = Math.floor(timeMs / 1000 / period);
  let matchedStep: number | null = null;
  for (let step = current - window; step <= current + window; step++) {
    if (step < 0) continue;
    const candidate = hotpCode(secretBase32, step, digits);
    if (constantTimeEqualStr(candidate, presented)) matchedStep = step;
  }
  return { valid: matchedStep !== null, matchedStep };
}

/** otpauth:// URI for authenticator apps (Google Authenticator format). */
export function otpauthUri(input: {
  secret: string;
  account: string;
  issuer: string;
  digits?: number;
  period?: number;
}): string {
  const label = `${encodeURIComponent(input.issuer)}:${encodeURIComponent(input.account)}`;
  const params = new URLSearchParams({
    secret: input.secret.replace(/=+$/, ""),
    issuer: input.issuer,
    algorithm: "SHA1",
    digits: String(input.digits ?? 6),
    period: String(input.period ?? 30),
  });
  return `otpauth://totp/${label}?${params.toString()}`;
}

/* --------------------------- recovery codes -------------------------- */

// Unambiguous alphabet: no 0/O, 1/I/L confusion when read off paper.
const RECOVERY_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789";

/**
 * Format 12 symbols as XXXX-XXXX-XXXX from caller-supplied random bytes.
 * Each byte maps via modulo; the alphabet has 31 symbols so modulo bias
 * is negligible for a single-use recovery code, and bytes >= 248 are
 * skipped (rejection sampling) when enough bytes are supplied.
 */
export function formatRecoveryCode(randomBytes: Uint8Array): string {
  const chars: string[] = [];
  for (const b of randomBytes) {
    if (chars.length >= 12) break;
    if (b >= 248) continue; // 248 = 31*8, keeps distribution uniform
    chars.push(RECOVERY_ALPHABET[b % RECOVERY_ALPHABET.length]);
  }
  if (chars.length < 12) {
    throw new Error("Not enough random bytes for a recovery code");
  }
  const raw = chars.join("");
  return `${raw.slice(0, 4)}-${raw.slice(4, 8)}-${raw.slice(8, 12)}`;
}

/** Canonical form for hashing/comparison: uppercase, separators removed. */
export function normalizeRecoveryCode(code: string): string {
  return code.toUpperCase().replace(/[^A-Z0-9]/g, "");
}

/**
 * Salted SHA-256 hex of a recovery code. Salt is per user (stored beside
 * the hash in user_recovery_codes.salt); the plaintext code is never
 * stored. Recovery codes are high-entropy (31^12), so a fast hash with a
 * per-user salt is appropriate here — this is not a password.
 */
export function hashRecoveryCode(code: string, salt: string): string {
  return hexEncode(sha256(utf8Bytes(`${salt}:${normalizeRecoveryCode(code)}`)));
}

export function verifyRecoveryCode(
  code: string,
  salt: string,
  expectedHash: string,
): boolean {
  if (normalizeRecoveryCode(code).length !== 12) return false;
  return constantTimeEqualStr(hashRecoveryCode(code, salt), expectedHash);
}
