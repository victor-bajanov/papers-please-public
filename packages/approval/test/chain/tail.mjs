// SPDX-License-Identifier: BUSL-1.1
// Test-only tail Worker of the chain suite (P3-11). Dependency-free. The
// config runs one instance of this script per group of chain Workers, and
// each group's Workers name their instance in `tails`, so the runtime hands
// it, per invocation of those Workers, the console lines and uncaught
// exceptions of that invocation. (Miniflare leaves `scriptName` unset on a
// tail event, so which instance received an event is what attributes it.)
//
// It keeps them in module state for the tests to read:
//
//   GET  /events → 200 [{ entrypoint, rpcMethod, outcome, logs: [{ level, message }], exceptions: [{ name, message }] }]
//   POST /reset  → 204
//
// An invocation that logged nothing is still an event, so a test can show
// that a Worker was reached and logged nothing at all.
//
// It logs nothing itself and has no tail of its own.

let events = [];

/** A JSON-safe copy of one log message part (strings stay strings; anything else is stringified). */
function part(x) {
  if (typeof x === "string") return x;
  try {
    return JSON.stringify(x);
  } catch {
    return String(x);
  }
}

export default {
  async tail(items) {
    for (const item of items) {
      events.push({
        entrypoint: item.entrypoint ?? null,
        rpcMethod: item.event?.rpcMethod ?? null,
        outcome: item.outcome ?? null,
        logs: (item.logs ?? []).map((l) => ({ level: l.level, message: (Array.isArray(l.message) ? l.message : [l.message]).map(part) })),
        exceptions: (item.exceptions ?? []).map((e) => ({ name: String(e.name), message: String(e.message) })),
      });
    }
  },
  async fetch(request) {
    const path = new URL(request.url).pathname;
    if (request.method === "GET" && path === "/events") return Response.json(events);
    if (request.method === "POST" && path === "/reset") {
      events = [];
      return new Response(null, { status: 204 });
    }
    return new Response(null, { status: 404 });
  },
};
