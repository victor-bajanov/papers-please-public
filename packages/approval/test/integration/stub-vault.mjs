// SPDX-License-Identifier: BUSL-1.1
// Test-only stub vault Worker (Q41 item 3). Dependency-free. The integration
// and POC pools run several copies of it, each bound to the approvals
// Worker's GrantVerifierApi entrypoint with different `props`, so tests reach
// GrantVerifierApi over a real service binding exactly as the vault Worker
// would.
//
//   POST /verify { "args": <VerifyForReleaseArgs> }
//     → 200 { "ok": true, "value": <result> } | { "ok": false, "error": "<message>" }
//   POST /verify-device { "args": <VerifyDeviceReleaseArgs> }
//     → the same envelope, from verifyDeviceRelease (phase 4b P4B-11)
//   POST /verify-sign { "args": <VerifyDeviceReleaseArgs> }
//     → the same envelope, from verifyDeviceSign (pp ssh-agent SB21)
//   POST /call { "method": "<any name>", "args": <argument> }
//     → the same envelope; for probing that no other method is reachable
//
// `args` is passed through untouched (including keys a test adds to try to
// smuggle a verifier, tenant or deployment in); the stub adds nothing.

function json(body, status = 200) {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
}

async function settle(fn) {
  try {
    const value = await fn();
    return json({ ok: true, value: value === undefined ? null : value });
  } catch (err) {
    return json({ ok: false, error: err instanceof Error ? err.message : String(err) });
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (request.method !== "POST") return json({ ok: false, error: "not found" }, 404);
    let body;
    try {
      body = await request.json();
    } catch {
      return json({ ok: false, error: "bad json" }, 400);
    }
    if (url.pathname === "/verify") return settle(() => env.VERIFIER.verifyForRelease(body ? body.args : undefined));
    if (url.pathname === "/verify-device") return settle(() => env.VERIFIER.verifyDeviceRelease(body ? body.args : undefined));
    if (url.pathname === "/verify-sign") return settle(() => env.VERIFIER.verifyDeviceSign(body ? body.args : undefined));
    if (url.pathname === "/call") {
      const method = body && typeof body.method === "string" ? body.method : "";
      if (method === "fetch") return settle(async () => (await env.VERIFIER.fetch("https://approvals/")).status);
      return settle(() => env.VERIFIER[method](body.args));
    }
    return json({ ok: false, error: "not found" }, 404);
  },
};
