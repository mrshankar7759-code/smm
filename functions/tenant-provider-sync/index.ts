// deno-lint-ignore-file no-explicit-any
// Phase 8: tenant provider service import/sync + balance monitoring.
//
// Auth (verify_jwt=false must be declared in config.toml at deploy time;
// enforced here): either
//   - cron: service-role bearer or x-cron-secret matching CRON_SECRET
//     (same pattern as sync-order-status / subscription-cron), or
//   - manual: a tenant owner/manager JWT for THAT tenant (membership
//     verified server-side; body tenant_id is only a claim).
// User JWTs without tenant membership are never accepted for other tenants.
//
// Actions:
//   { action: "sync_provider", tenant_id, provider_id }  one provider
//   { action: "sync_due" }                               cron: all due
//   { action: "check_balances", tenant_id? }             balance-only pass
//
// Per provider: decrypt key server-side (never returned), fetch api/v2
// services + balance, diff against existing tenant service rows
// (added / changed / removed / unchanged — mirrors
// src/features/rental/sync/provider-sync-logic.ts), upsert cost fields
// WITHOUT touching tenant overlay pricing, detect price changes, apply
// margin protection (warn / auto-disable overlay) from
// tenant_margin_settings (0007; defaults warn<10%, auto-disable<0%),
// monitor balance with low-balance alerts (deduped per provider+level+
// day via platform_notifications), and log every run tenant-scoped in
// provider_sync_logs (0007) + audit_logs. Removed provider services are
// deactivated, never deleted. Re-running is idempotent: the diff of an
// unchanged catalogue is empty and notifications dedupe by key.
//
// Honest setup-pending: if 0006/0007 tables or the encryption key are
// missing, the response says so (setup_pending: true) instead of faking
// a sync. NOT deployed / not scheduled by this code.
import {
  constantTimeEqual,
  createAdminClient,
  extractBearerToken,
  isServiceBearer,
} from "../_shared/auth.ts";
import { notify } from "../_shared/billing-provision.ts";
import { safeProviderFetch } from "../_shared/ssrf.ts";
import {
  audit,
  authorizeTenantRole,
  corsHeaders,
  decryptSecret,
  json,
} from "../_shared/tenant-secrets.ts";

const MAX_SERVICES_PER_SYNC = 2000;
const MAX_PROVIDERS_PER_RUN = 20;

function isCronAuthorized(req: Request): boolean {
  const token = extractBearerToken(req.headers.get("authorization"));
  if (isServiceBearer(token, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY"))) return true;
  const cronSecret = Deno.env.get("CRON_SECRET");
  const presented = req.headers.get("x-cron-secret");
  if (!cronSecret || !presented) return false;
  return constantTimeEqual(presented, cronSecret);
}

function isMissingTable(error: any): boolean {
  const msg = String(error?.message ?? "").toLowerCase();
  return (
    msg.includes("does not exist") ||
    msg.includes("could not find the table") ||
    error?.code === "42P01" ||
    error?.code === "PGRST205"
  );
}

async function providerCall(apiUrl: string, apiKey: string, params: Record<string, string>) {
  const res = await safeProviderFetch(apiUrl, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ key: apiKey, ...params }),
    signal: AbortSignal.timeout(20_000),
  });
  const text = await res.text();
  try {
    return JSON.parse(text);
  } catch {
    throw new Error(`Provider returned non-JSON (HTTP ${res.status})`);
  }
}

/* ---- pure-rule mirrors (keep in step with provider-sync-logic.ts) ---- */

interface Snapshot {
  providerServiceId: string;
  name: string;
  category: string | null;
  rate: number;
  minQuantity: number | null;
  maxQuantity: number | null;
  refill: boolean;
  cancel: boolean;
  dripFeed: boolean;
}

function normalize(raw: any): Snapshot | null {
  const id = raw?.service == null ? "" : String(raw.service).trim();
  const rate = Number(raw?.rate);
  if (!id || !Number.isFinite(rate) || rate < 0) return null;
  const intOrNull = (v: unknown) => {
    const n = Number(v);
    return Number.isFinite(n) && n > 0 ? Math.trunc(n) : null;
  };
  return {
    providerServiceId: id,
    name: String(raw.name ?? `Service ${id}`),
    category: raw.category ? String(raw.category) : null,
    rate,
    minQuantity: intOrNull(raw.min),
    maxQuantity: intOrNull(raw.max),
    refill: raw.refill === true,
    cancel: raw.cancel === true,
    dripFeed: raw.dripfeed === true,
  };
}

interface MarginSettings {
  warnMarginPercent: number;
  autoDisableBelowPercent: number | null;
  targetMarginPercent: number;
  lowBalanceThreshold: number | null;
  syncIntervalMinutes: number;
}

const DEFAULT_SETTINGS: MarginSettings = {
  warnMarginPercent: 10,
  autoDisableBelowPercent: 0,
  targetMarginPercent: 20,
  lowBalanceThreshold: null,
  syncIntervalMinutes: 360,
};

function marginAction(
  sellingPrice: number,
  cost: number,
  s: MarginSettings,
): { action: "ok" | "warn" | "auto_disable"; marginPercent: number | null; suggestedPrice: number | null } {
  const marginPercent =
    sellingPrice > 0 ? Math.round(((sellingPrice - cost) / sellingPrice) * 10000) / 100 : null;
  const suggestedPrice =
    s.targetMarginPercent < 100
      ? Math.round((cost / (1 - s.targetMarginPercent / 100)) * 10000) / 10000
      : null;
  if (
    s.autoDisableBelowPercent != null &&
    (marginPercent == null || marginPercent < s.autoDisableBelowPercent)
  ) {
    return { action: "auto_disable", marginPercent, suggestedPrice };
  }
  if (marginPercent != null && marginPercent < s.warnMarginPercent) {
    return { action: "warn", marginPercent, suggestedPrice };
  }
  return { action: "ok", marginPercent, suggestedPrice: null };
}

function balanceLevel(balance: number | null, threshold: number | null): "ok" | "low" | "critical" | "unknown" {
  if (balance == null || !Number.isFinite(balance)) return "unknown";
  const t = threshold ?? 0;
  if (balance <= 0 || (t > 0 && balance <= t / 4)) return "critical";
  if (balance <= t) return "low";
  return "ok";
}

/* ---- tenant-scoped helpers ---- */

async function loadSettings(admin: any, tenantId: string): Promise<{ settings: MarginSettings; setupPending: boolean }> {
  const { data, error } = await admin
    .from("tenant_margin_settings")
    .select("*")
    .eq("tenant_id", tenantId)
    .maybeSingle();
  if (error) return { settings: DEFAULT_SETTINGS, setupPending: isMissingTable(error) };
  if (!data) return { settings: DEFAULT_SETTINGS, setupPending: false };
  return {
    setupPending: false,
    settings: {
      warnMarginPercent: Number(data.warn_margin_percent ?? DEFAULT_SETTINGS.warnMarginPercent),
      autoDisableBelowPercent:
        data.auto_disable_below_percent == null ? null : Number(data.auto_disable_below_percent),
      targetMarginPercent: Number(data.target_margin_percent ?? DEFAULT_SETTINGS.targetMarginPercent),
      lowBalanceThreshold:
        data.low_balance_threshold == null ? null : Number(data.low_balance_threshold),
      syncIntervalMinutes: Number(data.sync_interval_minutes ?? DEFAULT_SETTINGS.syncIntervalMinutes),
    },
  };
}

async function notifyTenantStaff(
  admin: any,
  tenantId: string,
  kind: string,
  title: string,
  body: string,
  dedupeKey: string,
) {
  const { data: members } = await admin
    .from("tenant_memberships")
    .select("user_id, role")
    .eq("tenant_id", tenantId)
    .in("role", ["owner", "manager"]);
  const recipients = (members ?? []).map((m: any) => m.user_id);
  if (recipients.length === 0) {
    await notify(admin, { tenantId, userId: null, kind, title, body, dedupeKey });
    return;
  }
  for (const userId of recipients) {
    await notify(admin, {
      tenantId, userId, kind, title, body,
      dedupeKey: `${dedupeKey}:${userId}`,
    });
  }
}

async function writeSyncLog(admin: any, row: Record<string, unknown>): Promise<boolean> {
  const { error } = await admin.from("provider_sync_logs").insert(row);
  if (error) {
    // 0007 not applied yet: sync result still returned, flagged honestly.
    console.error("provider_sync_logs insert failed:", error.message);
    return false;
  }
  return true;
}

/* ---- one provider sync ---- */

async function syncProvider(
  admin: any,
  provider: any,
  actorId: string | null,
  opts: { balanceOnly?: boolean } = {},
): Promise<Record<string, unknown>> {
  const tenantId = provider.tenant_id;
  const startedAt = new Date().toISOString();
  const summary: Record<string, unknown> = {
    provider_id: provider.id,
    tenant_id: tenantId,
    added: 0, changed: 0, removed: 0, unchanged: 0,
    price_changes: 0, margin_warnings: 0, auto_disabled: 0,
    balance: null, balance_level: "unknown",
    setup_pending: false, error: null,
  };

  const fail = async (message: string, setupPending = false) => {
    summary.error = message;
    summary.setup_pending = setupPending;
    await admin.from("tenant_providers").update({
      last_checked_at: new Date().toISOString(), last_error: message,
    }).eq("tenant_id", tenantId).eq("id", provider.id);
    const logged = await writeSyncLog(admin, {
      tenant_id: tenantId, tenant_provider_id: provider.id,
      status: "error", error_message: message,
      started_at: startedAt, finished_at: new Date().toISOString(),
    });
    if (!logged) summary.setup_pending = true;
    return summary;
  };

  if (!provider.has_api_key || !provider.api_key_encrypted) {
    return fail("Provider has no stored API key.", true);
  }
  const apiKey = await decryptSecret(provider.api_key_encrypted);
  if (!apiKey) {
    return fail(
      "Setup pending: stored provider key cannot be decrypted (TENANT_SECRET_ENCRYPTION_KEY missing/rotated).",
      true,
    );
  }

  const { settings, setupPending: settingsPending } = await loadSettings(admin, tenantId);
  if (settingsPending) summary.setup_pending = true;

  try {
    /* balance monitoring (also on balance-only passes) */
    const balanceResult = await providerCall(provider.api_url, apiKey, { action: "balance" });
    if (balanceResult?.error) throw new Error(String(balanceResult.error));
    const balance = Number(balanceResult?.balance);
    summary.balance = Number.isFinite(balance) ? balance : null;
    const level = balanceLevel(summary.balance as number | null, settings.lowBalanceThreshold);
    summary.balance_level = level;
    await admin.from("tenant_providers").update({
      balance: summary.balance,
      balance_currency: balanceResult?.currency ?? provider.balance_currency ?? null,
      last_checked_at: new Date().toISOString(),
      last_error: null,
    }).eq("tenant_id", tenantId).eq("id", provider.id);

    if (level === "low" || level === "critical") {
      const day = new Date().toISOString().slice(0, 10);
      await notifyTenantStaff(
        admin, tenantId, "provider_low_balance",
        level === "critical" ? "Provider balance critically low" : "Provider balance low",
        `${provider.name} balance is ${summary.balance} ${balanceResult?.currency ?? ""}. ` +
          "Top up the provider account so orders do not fail.",
        `provider-low-balance:${provider.id}:${level}:${day}`,
      );
      summary.low_balance_alert = level;
    }

    if (opts.balanceOnly) {
      const logged = await writeSyncLog(admin, {
        tenant_id: tenantId, tenant_provider_id: provider.id, status: "success",
        balance: summary.balance, started_at: startedAt,
        finished_at: new Date().toISOString(),
        detail: { balance_only: true, balance_level: level },
      });
      if (!logged) summary.setup_pending = true;
      return summary;
    }

    /* catalogue fetch + diff */
    const rawServices = await providerCall(provider.api_url, apiKey, { action: "services" });
    if (!Array.isArray(rawServices)) {
      throw new Error(rawServices?.error ? String(rawServices.error) : "Provider returned no services");
    }
    const incoming = new Map<string, Snapshot>();
    for (const raw of rawServices.slice(0, MAX_SERVICES_PER_SYNC)) {
      const snap = normalize(raw);
      if (snap && !incoming.has(snap.providerServiceId)) {
        incoming.set(snap.providerServiceId, snap);
      }
    }

    // Multi-provider: only services mapped to THIS provider are its
    // catalogue. Another provider may reuse the same provider service IDs;
    // those rows must never be read/updated/deactivated by this sync.
    const { data: ownMappings } = await admin
      .from("tenant_provider_services")
      .select("service_id,provider_service_id")
      .eq("tenant_id", tenantId)
      .eq("tenant_provider_id", provider.id)
      .limit(MAX_SERVICES_PER_SYNC);
    const ownServiceIds = (ownMappings ?? []).map((m: any) => m.service_id);
    const { data: existingRows, error: existingError } = ownServiceIds.length
      ? await admin
        .from("services")
        .select("id,name,category,price,provider_cost,provider_service_id,min_quantity,max_quantity,refill,cancel_allowed,drip_feed_enabled,is_active")
        .eq("tenant_id", tenantId)
        .in("id", ownServiceIds)
        .limit(MAX_SERVICES_PER_SYNC)
      : { data: [], error: null };
    if (existingError) throw new Error(existingError.message);
    const existingById = new Map<string, any>(
      (existingRows ?? []).map((r: any) => [String(r.provider_service_id), r]),
    );

    const { data: overlays } = await admin
      .from("tenant_services")
      .select("service_id,enabled,price")
      .eq("tenant_id", tenantId);
    const overlayByService = new Map<string, any>(
      (overlays ?? []).map((o: any) => [o.service_id, o]),
    );

    const priceChangeNotes: string[] = [];

    for (const snap of incoming.values()) {
      const existing = existingById.get(snap.providerServiceId);
      const row = {
        tenant_id: tenantId,
        name: snap.name,
        category: snap.category,
        provider_cost: snap.rate,
        provider_service_id: snap.providerServiceId,
        min_quantity: snap.minQuantity,
        max_quantity: snap.maxQuantity,
        refill: snap.refill,
        cancel_allowed: snap.cancel,
        drip_feed_enabled: snap.dripFeed,
        is_active: true,
      };

      let serviceId: string;
      if (!existing) {
        // New service: selling price starts at cost; tenant sets overlay
        // pricing in Rental Admin. Margin check below may auto-disable.
        const { data: inserted, error } = await admin
          .from("services").insert({ ...row, price: snap.rate }).select("id").single();
        if (error) throw new Error(error.message);
        serviceId = inserted.id;
        summary.added = (summary.added as number) + 1;
      } else {
        serviceId = existing.id;
        const changed =
          existing.name !== snap.name ||
          (existing.category ?? null) !== snap.category ||
          existing.provider_cost == null ||
          Math.abs(Number(existing.provider_cost) - snap.rate) > 0.00005 ||
          (existing.min_quantity ?? null) !== snap.minQuantity ||
          (existing.max_quantity ?? null) !== snap.maxQuantity ||
          !!existing.refill !== snap.refill ||
          !!existing.cancel_allowed !== snap.cancel ||
          !!existing.drip_feed_enabled !== snap.dripFeed ||
          existing.is_active === false;
        if (!changed) {
          summary.unchanged = (summary.unchanged as number) + 1;
        } else {
          // Overlay pricing (tenant_services.price) is never touched here.
          const { error } = await admin.from("services").update(row).eq("id", existing.id);
          if (error) throw new Error(error.message);
          summary.changed = (summary.changed as number) + 1;
          if (
            existing.provider_cost != null &&
            Math.abs(Number(existing.provider_cost) - snap.rate) > 0.00005
          ) {
            summary.price_changes = (summary.price_changes as number) + 1;
            priceChangeNotes.push(
              `${snap.name}: ${existing.provider_cost} -> ${snap.rate} per 1000`,
            );
          }
        }
      }

      /* provider mapping (0007) — best-effort until migration lands */
      const { error: mapError } = await admin.from("tenant_provider_services").upsert(
        {
          tenant_id: tenantId,
          tenant_provider_id: provider.id,
          service_id: serviceId,
          provider_service_id: snap.providerServiceId,
          provider_cost: snap.rate,
          min_quantity: snap.minQuantity,
          max_quantity: snap.maxQuantity,
          is_active: true,
          last_synced_at: new Date().toISOString(),
        },
        { onConflict: "tenant_id,tenant_provider_id,provider_service_id" },
      );
      if (mapError && isMissingTable(mapError)) summary.setup_pending = true;

      /* margin protection against the tenant's effective selling price */
      const overlay = overlayByService.get(serviceId);
      const sellingPrice = overlay?.price ?? existing?.price ?? snap.rate;
      const decision = marginAction(Number(sellingPrice), snap.rate, settings);
      if (decision.action === "auto_disable") {
        const { error } = await admin.from("tenant_services").upsert(
          { tenant_id: tenantId, service_id: serviceId, enabled: false },
          { onConflict: "tenant_id,service_id" },
        );
        if (!error) summary.auto_disabled = (summary.auto_disabled as number) + 1;
        await notifyTenantStaff(
          admin, tenantId, "provider_margin_auto_disabled",
          "Service auto-disabled: margin too low",
          `${snap.name} now costs ${snap.rate}/1000 vs selling price ${sellingPrice}/1000 ` +
            `(margin ${decision.marginPercent ?? "n/a"}%). It was disabled to prevent loss orders. ` +
            (decision.suggestedPrice ? `Suggested price: ${decision.suggestedPrice}/1000.` : ""),
          `provider-margin-disable:${tenantId}:${serviceId}:${snap.rate}`,
        );
      } else if (decision.action === "warn") {
        summary.margin_warnings = (summary.margin_warnings as number) + 1;
        await notifyTenantStaff(
          admin, tenantId, "provider_margin_warning",
          "Low margin warning",
          `${snap.name} margin is ${decision.marginPercent}% ` +
            `(cost ${snap.rate}/1000, price ${sellingPrice}/1000). ` +
            (decision.suggestedPrice ? `Suggested price: ${decision.suggestedPrice}/1000.` : ""),
          `provider-margin-warn:${tenantId}:${serviceId}:${snap.rate}`,
        );
      }
    }

    /* removed at THIS provider: deactivate mapping; deactivate the service
       only if no other active provider mapping can still fulfil it. */
    for (const [providerServiceId, existing] of existingById) {
      if (incoming.has(providerServiceId)) continue;
      await admin.from("tenant_provider_services")
        .update({ is_active: false })
        .eq("tenant_id", tenantId)
        .eq("tenant_provider_id", provider.id)
        .eq("provider_service_id", providerServiceId);
      const { data: otherMappings } = await admin.from("tenant_provider_services")
        .select("id").eq("tenant_id", tenantId).eq("service_id", existing.id)
        .eq("is_active", true).limit(1);
      if (!otherMappings?.length && existing.is_active !== false) {
        const { error } = await admin.from("services")
          .update({ is_active: false }).eq("id", existing.id);
        if (!error) summary.removed = (summary.removed as number) + 1;
      }
    }

    if (priceChangeNotes.length > 0) {
      await notifyTenantStaff(
        admin, tenantId, "provider_price_change",
        "Provider price changes detected",
        priceChangeNotes.slice(0, 20).join("\n"),
        `provider-price-change:${provider.id}:${new Date().toISOString().slice(0, 10)}:${summary.price_changes}`,
      );
    }

    const logged = await writeSyncLog(admin, {
      tenant_id: tenantId, tenant_provider_id: provider.id, status: "success",
      added_count: summary.added, changed_count: summary.changed,
      removed_count: summary.removed, unchanged_count: summary.unchanged,
      price_change_count: summary.price_changes,
      margin_warning_count: summary.margin_warnings,
      auto_disabled_count: summary.auto_disabled,
      balance: summary.balance,
      detail: { price_changes: priceChangeNotes.slice(0, 50), balance_level: level },
      started_at: startedAt, finished_at: new Date().toISOString(),
    });
    if (!logged) summary.setup_pending = true;
    await audit(admin, tenantId, actorId, "provider.sync", "tenant_providers", provider.id);
    return summary;
  } catch (e) {
    return fail(e instanceof Error ? e.message : "Provider sync failed");
  }
}

async function loadProvider(admin: any, tenantId: string, providerId: string) {
  const { data, error } = await admin
    .from("tenant_providers")
    .select("id,tenant_id,name,api_url,api_key_encrypted,has_api_key,is_active,balance,balance_currency,last_checked_at")
    .eq("tenant_id", tenantId)
    .eq("id", providerId)
    .maybeSingle();
  if (error) return { provider: null, setupPending: isMissingTable(error), error: error.message };
  return { provider: data, setupPending: false, error: data ? null : "Provider not found" };
}

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response(null, { headers: corsHeaders });
  try {
    const admin = createAdminClient();
    const body = await req.json().catch(() => ({}));
    const action = String(body.action ?? "sync_provider");
    const cron = isCronAuthorized(req);

    if (action === "sync_provider" || action === "check_balances") {
      const tenantId = body.tenant_id;
      if (!tenantId) return json({ error: "tenant_id is required" }, 400);
      let actorId: string | null = null;
      if (!cron) {
        const auth = await authorizeTenantRole(req, admin, tenantId, ["owner", "manager"]);
        if (!auth.allowed) return json({ error: auth.error }, auth.status);
        actorId = auth.userId;
      }
      if (action === "check_balances" && !body.provider_id) {
        const { data: providers, error } = await admin
          .from("tenant_providers")
          .select("id,tenant_id,name,api_url,api_key_encrypted,has_api_key,is_active,balance,balance_currency,last_checked_at")
          .eq("tenant_id", tenantId).eq("is_active", true)
          .limit(MAX_PROVIDERS_PER_RUN);
        if (error) {
          return json(
            { error: error.message, setup_pending: isMissingTable(error) },
            isMissingTable(error) ? 503 : 400,
          );
        }
        const results = [];
        for (const p of providers ?? []) {
          results.push(await syncProvider(admin, p, actorId, { balanceOnly: true }));
        }
        return json({ success: true, results });
      }
      if (!body.provider_id) return json({ error: "provider_id is required" }, 400);
      const { provider, setupPending, error } = await loadProvider(admin, tenantId, body.provider_id);
      if (!provider) {
        return json({ error, setup_pending: setupPending }, setupPending ? 503 : 404);
      }
      const result = await syncProvider(admin, provider, actorId, {
        balanceOnly: action === "check_balances",
      });
      return json({ success: !result.error, result });
    }

    if (action === "sync_due") {
      if (!cron) return json({ error: "Authorization required" }, 401);
      const { data: providers, error } = await admin
        .from("tenant_providers")
        .select("id,tenant_id,name,api_url,api_key_encrypted,has_api_key,is_active,balance,balance_currency,last_checked_at")
        .eq("is_active", true)
        .order("last_checked_at", { ascending: true, nullsFirst: true })
        .limit(100);
      if (error) {
        return json(
          { error: error.message, setup_pending: isMissingTable(error) },
          isMissingTable(error) ? 503 : 400,
        );
      }
      const results: Record<string, unknown>[] = [];
      let skippedNotDue = 0;
      for (const provider of providers ?? []) {
        if (results.length >= MAX_PROVIDERS_PER_RUN) break;
        const { settings } = await loadSettings(admin, provider.tenant_id);
        const last = provider.last_checked_at
          ? new Date(provider.last_checked_at).getTime()
          : NaN;
        const due =
          !Number.isFinite(last) ||
          Date.now() - last >= Math.max(1, settings.syncIntervalMinutes) * 60_000;
        if (!due) {
          skippedNotDue += 1;
          continue;
        }
        results.push(await syncProvider(admin, provider, null));
      }
      return json({
        success: true,
        attempted: results.length,
        skipped_not_due: skippedNotDue,
        results,
      });
    }

    return json({ error: "Unknown action" }, 400);
  } catch (e) {
    console.error("tenant-provider-sync failed:", e);
    return json({ error: "Provider sync failed" }, 500);
  }
});
