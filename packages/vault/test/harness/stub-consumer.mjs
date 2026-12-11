// SPDX-License-Identifier: BUSL-1.1
// Test-only stub consumer Worker (Q41, the P1 Q6 pattern). Dependency-free.
// The integration and POC pools run several copies of it, each bound to the
// vault Worker's ConsumerApi entrypoint with different `props`, so tests reach
// ConsumerApi over a real service binding exactly as a consumer Worker would.
//
//   POST /call  { "method": "<ConsumerApi method>", "args": <argument> }
//     → 200 { "ok": true, "value": <result> } | { "ok": false, "error": "<message>" }
//
// `args` is passed through untouched (including keys a test adds to try to
// smuggle tenant, provider or deployment in); the stub adds nothing. Any
// method name is forwarded, so a test can show that an unserved one fails.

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
    if (method === "") return json({ ok: false, error: "no method" }, 400);
    try {
      const value = method === "hello" ? await env.VAULT.hello() : await env.VAULT[method](body.args);
      return json({ ok: true, value: value === undefined ? null : value });
    } catch (err) {
      return json({ ok: false, error: err instanceof Error ? err.message : String(err) });
    }
  },
};
