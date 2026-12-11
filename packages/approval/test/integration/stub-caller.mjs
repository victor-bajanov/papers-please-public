// SPDX-License-Identifier: BUSL-1.1
// Test-only stub caller Worker (Q6). Dependency-free. The integration and POC
// pools run several copies of it, each bound to the approvals Worker's
// ProviderApi entrypoint with different `props`, so tests reach ProviderApi
// over a real service binding exactly as a provider Worker would.
//
//   POST /call  { "method": "<ProviderApi method>", "args": <argument> }
//     → 200 { "ok": true, "value": <result> } | { "ok": false, "error": "<message>" }
//
// `args` is passed through untouched (including keys a test adds to try to
// smuggle tenant, provider or deployment in); the stub adds nothing.

const METHODS = new Set([
  "hello",
  "requestApproval",
  "getApproval",
  "cancelApproval",
  "redeemGrant",
  "checkGrant",
  "releaseGrants",
  "reportOutcome",
]);

function json(body, status = 200) {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (request.method !== "POST" || url.pathname !== "/call") return json({ ok: false, error: "not found" }, 404);
    let body;
    try {
      body = await request.json();
    } catch {
      return json({ ok: false, error: "bad json" }, 400);
    }
    const method = body && typeof body.method === "string" ? body.method : "";
    if (!METHODS.has(method)) return json({ ok: false, error: "unknown method" }, 400);
    try {
      const value = method === "hello" ? await env.APPROVALS.hello() : await env.APPROVALS[method](body.args);
      return json({ ok: true, value: value === undefined ? null : value });
    } catch (err) {
      return json({ ok: false, error: err instanceof Error ? err.message : String(err) });
    }
  },
};
