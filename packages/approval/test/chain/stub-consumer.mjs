// SPDX-License-Identifier: BUSL-1.1
// The chain suite's stub consumer Worker (P3-11, Q41 item 4). Dependency-free
// (plain .mjs: aux Workers are not bundled), modelled on apps/stub-consumer
// (Q43) but driven by the tests rather than by fixed values, so one script
// serves every topology the config builds.
//
// Its two bindings are real service bindings carrying `props`:
//   APPROVALS → the approvals Worker's ProviderApi
//   VAULT     → the vault Worker's ConsumerApi
// Tenant, provider and deployment therefore come from the bindings; nothing
// in a request body can change them, and the stub adds nothing to `args`
// (including keys a test puts there to try to smuggle an identity in).
//
//   POST /call        { method, args } → ProviderApi[method](args)
//   POST /vault       { method, args } → ConsumerApi[method](args)
//     → 200 { ok: true, value, ms } | { ok: false, error, ms }
//   POST /log-canary    { canary }     → 204, having logged `canary`
//   POST /reject-canary { canary }     → 204, having left a promise rejected with `canary` unhandled
//
// `ms` is Date.now() around the RPC, measured inside this Worker (Workers
// time advances across I/O), as Q37's measurement does.
//
// Nothing else is logged: a released value never leaves this Worker except
// in the body of the `/vault` answer it was asked for. `/log-canary` and
// `/reject-canary` are the only routes that log or reject, and only with the
// string the test passes, so the suite can show that its capture works.
//
// The consumer obligation of §5.10 that this stub keeps: `release` is sent
// only once the approvals Worker has announced the `RELEASE_FEATURE`
// ("release") in `hello().features`. The answer is remembered per isolate.

const RELEASE_FEATURE = "release";

function json(body, status = 200) {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
}

/** `fn()` with the elapsed milliseconds, as the envelope the tests read. */
async function timed(fn) {
  const at = Date.now();
  try {
    const value = await fn();
    return json({ ok: true, value: value === undefined ? null : value, ms: Date.now() - at });
  } catch (err) {
    return json({ ok: false, error: err instanceof Error ? err.message : String(err), ms: Date.now() - at });
  }
}

let announced;

/** Whether the approvals Worker announces the release feature (asked once per isolate). */
async function releaseAnnounced(env) {
  if (announced === undefined) {
    const hello = await env.APPROVALS.hello();
    announced = Array.isArray(hello?.features) && hello.features.includes(RELEASE_FEATURE);
  }
  return announced;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (request.method !== "POST") return json({ ok: false, error: "not found", ms: 0 }, 404);

    let body;
    try {
      body = await request.json();
    } catch {
      return json({ ok: false, error: "bad json", ms: 0 }, 400);
    }

    if (url.pathname === "/log-canary") {
      if (typeof body?.canary !== "string") return json({ ok: false, error: "no canary", ms: 0 }, 400);
      console.log(body.canary);
      return new Response(null, { status: 204 });
    }
    if (url.pathname === "/reject-canary") {
      if (typeof body?.canary !== "string") return json({ ok: false, error: "no canary", ms: 0 }, 400);
      void Promise.reject(new Error(body.canary));
      return new Response(null, { status: 204 });
    }

    const binding = url.pathname === "/call" ? env.APPROVALS : url.pathname === "/vault" ? env.VAULT : undefined;
    if (binding === undefined) return json({ ok: false, error: "not found", ms: 0 }, 404);
    const method = typeof body?.method === "string" ? body.method : "";
    if (method === "") return json({ ok: false, error: "no method", ms: 0 }, 400);

    if (binding === env.VAULT && method === "release" && !(await releaseAnnounced(env))) {
      return json({ ok: false, error: "release not announced", ms: 0 });
    }
    // `args` is passed through untouched; `hello` takes none.
    return timed(() => (method === "hello" ? binding.hello() : binding[method](body.args)));
  },
};
