// Main router for self-hosted edge-runtime (slim rental-saas stack).
// Dispatches /<function-name>/... to /home/deno/functions/<function-name>.
// Platform JWT verification is off here; each function enforces its own
// auth in code (Phase 3a/5 pattern). Do not expose this stack publicly
// until per-function verify_jwt parity is reviewed.

Deno.serve(async (req: Request) => {
  const url = new URL(req.url);
  const parts = url.pathname.split("/").filter(Boolean);
  const serviceName = parts[0];

  if (!serviceName || serviceName === "main" || serviceName.includes(".")) {
    return new Response(JSON.stringify({ error: "function not found" }), {
      status: 404,
      headers: { "Content-Type": "application/json" },
    });
  }

  const servicePath = `/home/deno/functions/${serviceName}`;
  try {
    // @ts-ignore EdgeRuntime is provided by supabase/edge-runtime
    const worker = await EdgeRuntime.userWorkers.create({
      servicePath,
      memoryLimitMb: 128,
      workerTimeoutMs: 5 * 60 * 1000,
      noModuleCache: false,
      importMapPath: null,
      envVars: Object.entries(Deno.env.toObject()),
    });
    return await worker.fetch(req);
  } catch (e) {
    console.error("main router error", serviceName, e);
    return new Response(JSON.stringify({ error: "function error" }), {
      status: 500,
      headers: { "Content-Type": "application/json" },
    });
  }
});
