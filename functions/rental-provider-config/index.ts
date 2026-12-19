// deno-lint-ignore-file no-explicit-any
// Phase 7: per-tenant provider configuration.
// Actions: save | test | import_services.
// - Membership + role (owner/manager) verified server-side; platform admin ok.
// - API key is write-only: encrypted with TENANT_SECRET_ENCRYPTION_KEY,
//   never returned. Without the encryption key, saving a key fails with
//   setup_pending instead of storing plaintext.
// - test/import call the provider api/v2 server-side with the stored key.
import { createAdminClient } from "../_shared/auth.ts";
import {
  audit, authorizeTenantRole, corsHeaders, decryptSecret, encryptSecret, json,
} from "../_shared/tenant-secrets.ts";
import { safeProviderFetch, validateOutboundUrl } from "../_shared/ssrf.ts";

const SAFE_COLUMNS =
  "id,tenant_id,name,api_url,is_active,priority,balance,balance_currency,last_checked_at,last_error,has_api_key,created_at";

async function providerCall(apiUrl: string, apiKey: string, params: Record<string, string>) {
  // SSRF guard: tenant-supplied URL must be a public provider address —
  // never loopback/private/metadata/internal (the provider key is POSTed
  // here). Redirects are refused so a public URL cannot bounce the
  // request (and key) to an internal target.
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

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response(null, { headers: corsHeaders });
  try {
    const admin = createAdminClient();
    const body = await req.json().catch(() => ({}));
    const { action, tenant_id } = body;
    if (!tenant_id) return json({ error: "tenant_id is required" }, 400);

    const auth = await authorizeTenantRole(req, admin, tenant_id, ["owner", "manager"]);
    if (!auth.allowed) return json({ error: auth.error }, auth.status);

    if (action === "save") {
      const { id, name, api_url, api_key, is_active, priority } = body;
      if (!name || !api_url) return json({ error: "name and api_url are required" }, 400);
      const urlCheck = validateOutboundUrl(String(api_url));
      if (!urlCheck.ok) return json({ error: urlCheck.error }, 400);
      const row: Record<string, unknown> = {
        tenant_id, name, api_url,
        is_active: is_active ?? true,
        priority: Number(priority) || 1,
        updated_at: new Date().toISOString(),
      };
      if (api_key) {
        const encrypted = await encryptSecret(String(api_key));
        if (!encrypted) {
          return json({
            error: "Setup pending: TENANT_SECRET_ENCRYPTION_KEY is not configured on the server, so provider keys cannot be stored yet.",
            setup_pending: true,
          }, 503);
        }
        row.api_key_encrypted = encrypted;
        row.has_api_key = true;
      }
      const query = id
        ? admin.from("tenant_providers").update(row).eq("tenant_id", tenant_id).eq("id", id)
        : admin.from("tenant_providers").insert(row);
      const { data, error } = await query.select(SAFE_COLUMNS).single();
      if (error) return json({ error: error.message }, 400);
      await audit(admin, tenant_id, auth.userId, id ? "provider.update" : "provider.create", "tenant_providers", data.id);
      return json({ provider: data });
    }

    if (action === "test" || action === "import_services") {
      let apiUrl: string | undefined = body.api_url;
      let apiKey: string | undefined = body.api_key;
      let providerId: string | undefined = body.id ?? body.provider_id;
      if (providerId) {
        const { data: provider, error } = await admin
          .from("tenant_providers")
          .select("id,api_url,api_key_encrypted")
          .eq("tenant_id", tenant_id)
          .eq("id", providerId)
          .maybeSingle();
        if (error || !provider) return json({ error: "Provider not found" }, 404);
        apiUrl = provider.api_url;
        apiKey = provider.api_key_encrypted
          ? (await decryptSecret(provider.api_key_encrypted)) ?? undefined
          : undefined;
        if (!apiKey) {
          return json({
            error: "Setup pending: stored provider key cannot be decrypted (encryption key missing/rotated).",
            setup_pending: true,
          }, 503);
        }
      }
      if (!apiUrl || !apiKey) return json({ error: "api_url and api_key are required to test" }, 400);

      if (action === "test") {
        try {
          const result = await providerCall(apiUrl, apiKey, { action: "balance" });
          if (result?.error) throw new Error(String(result.error));
          const balance = Number(result?.balance);
          if (providerId) {
            await admin.from("tenant_providers").update({
              balance: Number.isFinite(balance) ? balance : null,
              balance_currency: result?.currency ?? null,
              last_checked_at: new Date().toISOString(),
              last_error: null,
            }).eq("tenant_id", tenant_id).eq("id", providerId);
          }
          return json({ balance: Number.isFinite(balance) ? balance : null, currency: result?.currency ?? null });
        } catch (e) {
          const message = e instanceof Error ? e.message : "Provider test failed";
          if (providerId) {
            await admin.from("tenant_providers").update({
              last_checked_at: new Date().toISOString(), last_error: message,
            }).eq("tenant_id", tenant_id).eq("id", providerId);
          }
          return json({ error: message }, 502);
        }
      }

      // import_services: fetch catalogue and upsert into global services
      // mapped to this tenant provider; tenant overlay pricing is separate
      // and never overwritten here.
      if (!providerId) return json({ error: "provider_id is required" }, 400);
      const services = await providerCall(apiUrl, apiKey, { action: "services" });
      if (!Array.isArray(services)) {
        return json({ error: services?.error ? String(services.error) : "Provider returned no services" }, 502);
      }
      // Manual upsert keyed by (tenant_id, provider_service_id): no unique
      // index is assumed on the existing services table, and tenant overlay
      // pricing (tenant_services) is never touched here.
      let imported = 0;
      for (const s of services.slice(0, 2000)) {
        const row = {
          tenant_id,
          name: String(s.name ?? `Service ${s.service}`),
          category: s.category ? String(s.category) : null,
          provider_cost: Number(s.rate) || null,
          provider_service_id: String(s.service),
          min_quantity: Number(s.min) || null,
          max_quantity: Number(s.max) || null,
          refill: !!s.refill,
          cancel_allowed: !!s.cancel,
          is_active: true,
        };
        // Per-provider identity: same provider_service_id on another
        // provider is a different service row.
        const { data: mapping } = await admin
          .from("tenant_provider_services")
          .select("service_id")
          .eq("tenant_id", tenant_id)
          .eq("tenant_provider_id", providerId)
          .eq("provider_service_id", row.provider_service_id)
          .maybeSingle();
        let serviceId = mapping?.service_id as string | undefined;
        if (serviceId) {
          const { error } = await admin.from("services").update(row).eq("id", serviceId);
          if (error) continue;
        } else {
          const { data: inserted, error } = await admin
            .from("services").insert({ ...row, price: Number(s.rate) || 0 })
            .select("id").single();
          if (error || !inserted) continue;
          serviceId = inserted.id;
        }
        const { error: mapError } = await admin.from("tenant_provider_services").upsert(
          {
            tenant_id, tenant_provider_id: providerId, service_id: serviceId,
            provider_service_id: row.provider_service_id,
            provider_cost: row.provider_cost, min_quantity: row.min_quantity,
            max_quantity: row.max_quantity, refill: row.refill,
            cancel_allowed: row.cancel_allowed, is_active: true,
            last_synced_at: new Date().toISOString(),
          },
          { onConflict: "tenant_id,tenant_provider_id,provider_service_id" },
        );
        if (!mapError) imported += 1;
      }
      await audit(admin, tenant_id, auth.userId, "provider.import_services", "tenant_providers", providerId);
      return json({ imported, total: services.length });
    }

    return json({ error: "Unknown action" }, 400);
  } catch (e) {
    console.error("rental-provider-config failed:", e);
    return json({ error: "Provider config failed" }, 500);
  }
});
