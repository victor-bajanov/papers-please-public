// SPDX-License-Identifier: BUSL-1.1
// Test-only recording tap between the vault Worker's CONNECT binding and the
// fake Connect Worker (P3-11). Dependency-free. It forwards every request to
// FAKE unchanged and returns the response unchanged, recording only the
// method, the path and the status: never a header, a body or a value. The
// tests reach its record on a host the vault never uses:
//
//   GET  https://tap.control/log        → 200 [{ method, path, status }]
//   POST https://tap.control/reset      → 204
//   POST https://tap.control/log-canary    → 204, having logged the string in the body
//   POST https://tap.control/reject-canary → 204, having left a promise rejected with it unhandled
//   POST https://tap.control/throw-canary  → the fetch handler throws an Error carrying it
//
// It logs nothing of its own: the three canary routes are the positive
// controls for the tap's tail Worker (a console line, an unhandled rejection
// and an uncaught exception must each be captured).

const CONTROL_HOST = "tap.control";
let seen = [];

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.hostname === CONTROL_HOST) {
      if (request.method === "GET" && url.pathname === "/log") return Response.json(seen);
      if (request.method === "POST" && url.pathname === "/reset") {
        seen = [];
        return new Response(null, { status: 204 });
      }
      if (request.method === "POST" && url.pathname === "/log-canary") {
        const body = await request.json();
        if (typeof body?.canary !== "string") return new Response(null, { status: 400 });
        console.log(body.canary);
        return new Response(null, { status: 204 });
      }
      if (request.method === "POST" && url.pathname === "/reject-canary") {
        const body = await request.json();
        if (typeof body?.canary !== "string") return new Response(null, { status: 400 });
        void Promise.reject(new Error(body.canary));
        return new Response(null, { status: 204 });
      }
      if (request.method === "POST" && url.pathname === "/throw-canary") {
        const body = await request.json();
        if (typeof body?.canary !== "string") return new Response(null, { status: 400 });
        throw new Error(body.canary);
      }
      return new Response(null, { status: 404 });
    }
    const response = await env.FAKE.fetch(request);
    seen.push({ method: request.method, path: url.pathname, status: response.status });
    return response;
  },
};
