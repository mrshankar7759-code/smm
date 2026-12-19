// Shared structured logger for edge functions.
// Emits single-line JSON so logs are filterable in the dashboard.
// Usage:
//   const log = createLogger("zapupi-webhook", { request_id });
//   log.info("step", { foo: "bar" });
//   log.error("rpc_failed", { error: e });

// deno-lint-ignore-file no-explicit-any
export type LogLevel = "debug" | "info" | "warn" | "error";

export interface Logger {
  child: (extra: Record<string, unknown>) => Logger;
  debug: (event: string, data?: Record<string, unknown>) => void;
  info: (event: string, data?: Record<string, unknown>) => void;
  warn: (event: string, data?: Record<string, unknown>) => void;
  error: (event: string, data?: Record<string, unknown>) => void;
  time: <T>(event: string, fn: () => Promise<T>, data?: Record<string, unknown>) => Promise<T>;
}

function safe(value: unknown): unknown {
  if (value instanceof Error) {
    return { name: value.name, message: value.message, stack: value.stack };
  }
  return value;
}

function redact<T extends Record<string, unknown>>(obj: T): T {
  const SENSITIVE = /(key|token|secret|password|authorization|apikey|zap_key)/i;
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(obj)) {
    if (SENSITIVE.test(k) && typeof v === "string") {
      out[k] = v.length > 4 ? `***${v.slice(-4)}` : "***";
    } else if (v && typeof v === "object" && !Array.isArray(v)) {
      out[k] = redact(v as Record<string, unknown>);
    } else {
      out[k] = safe(v);
    }
  }
  return out as T;
}

export function createLogger(
  fn: string,
  base: Record<string, unknown> = {},
): Logger {
  const ctx = { ...base };

  function emit(level: LogLevel, event: string, data?: Record<string, unknown>) {
    const line = {
      ts: new Date().toISOString(),
      level,
      fn,
      event,
      ...ctx,
      ...(data ? redact(data) : {}),
    };
    const msg = JSON.stringify(line);
    if (level === "error") console.error(msg);
    else if (level === "warn") console.warn(msg);
    else console.log(msg);
  }

  return {
    child(extra) {
      return createLogger(fn, { ...ctx, ...extra });
    },
    debug: (e, d) => emit("debug", e, d),
    info: (e, d) => emit("info", e, d),
    warn: (e, d) => emit("warn", e, d),
    error: (e, d) => emit("error", e, d),
    async time(event, run, data) {
      const t0 = performance.now();
      try {
        const result = await run();
        emit("info", event, { ...data, ms: Math.round(performance.now() - t0), ok: true });
        return result;
      } catch (err) {
        emit("error", event, {
          ...data,
          ms: Math.round(performance.now() - t0),
          ok: false,
          error: err,
        });
        throw err;
      }
    },
  };
}

export function newRequestId(): string {
  return (globalThis.crypto?.randomUUID?.() ?? `r_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`);
}
