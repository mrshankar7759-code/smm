export const MAX_ERROR_LENGTH = 12000;

export function validateEmailError(value: unknown): string | null {
  if (typeof value !== "string" || !value.trim()) return "Enter an email delivery error.";
  if (value.length > MAX_ERROR_LENGTH) return "Email error must be 12,000 characters or fewer.";
  return null;
}

export function canDiagnose(userId: string | undefined, isAdmin: unknown): boolean {
  return Boolean(userId) && isAdmin === true;
}

export function redactEmailError(text: string): string {
  return text
    .replace(/Bearer\s+[A-Za-z0-9._~+\/-]+/gi, "Bearer [REDACTED]")
    .replace(/\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b/g, "[REDACTED TOKEN]")
    .replace(/((?:api[_ -]?key|password|secret|authorization|access[_ -]?token)\s*[:=]\s*)[^\s,;]+/gi, "$1[REDACTED]")
    .replace(/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/gi, "[REDACTED EMAIL]");
}