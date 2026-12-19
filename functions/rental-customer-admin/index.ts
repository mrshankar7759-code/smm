// deno-lint-ignore-file no-explicit-any
// Tenant admin customer actions. set_password: owner/manager sets a new
// password for a customer OF THEIR OWN tenant only. Password is never
// returned/logged; audit records actor + target only.
import { createAdminClient } from "../_shared/auth.ts";
import { audit, authorizeTenantRole, corsHeaders, json } from "../_shared/tenant-secrets.ts";

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response(null, { headers: corsHeaders });
  try {
    const admin = createAdminClient();
    const body = await req.json().catch(() => ({}));
    const { action, tenant_id, user_id } = body;
    if (!tenant_id || !user_id) return json({ error: "tenant_id and user_id are required" }, 400);
    const auth = await authorizeTenantRole(req, admin, tenant_id, ["owner", "manager"]);
    if (!auth.allowed) return json({ error: auth.error }, auth.status);
    // Customer must belong to this tenant (profile row), never another panel.
    const { data: profile } = await admin.from("profiles")
      .select("id,user_id,tenant_id").eq("tenant_id", tenant_id).eq("user_id", user_id).maybeSingle();
    if (!profile) return json({ error: "Customer is panel ka nahi hai." }, 404);
    if (action === "set_password") {
      const password = String(body.new_password ?? "");
      if (password.length < 8) return json({ error: "Password kam se kam 8 characters ka rakho." }, 400);
      const { error } = await admin.auth.admin.updateUserById(user_id, { password });
      if (error) return json({ error: error.message }, 400);
      await audit(admin, tenant_id, auth.userId, "customer.password_reset", "profiles", profile.id);
      return json({ success: true });
    }
    return json({ error: "Unknown action" }, 400);
  } catch (e) {
    console.error("rental-customer-admin failed");
    return json({ error: "Customer action failed" }, 500);
  }
});
