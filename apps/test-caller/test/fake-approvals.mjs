// SPDX-License-Identifier: BUSL-1.1
// Test-only stand-in for the approvals Worker's ProviderApi entrypoint, bound
// as APPROVALS (with the Q7 props) in the test caller's pool. Every RPC is
// recorded with its argument and the binding's ctx.props; the answer is the
// one queued for that method, else a fixed default. Dependency-free.
//
// Control (default entrypoint, bound to the tests as FAKE):
//   GET  /calls                → [{ method, arg, props }]
//   POST /reset                → clears calls and queued answers
//   POST /answer { method, value } | { method, error }  → queues one answer

import { WorkerEntrypoint } from "cloudflare:workers";

let calls = [];
let queued = {};

const DEFAULTS = {
  hello: { contract: 1, minContract: 1, features: [] },
  requestApproval: {
    status: "pending",
    approvalId: "AAAAAAAAAAAAAAAAAAAAAA",
    action: "Approve a Papers Please phone check",
    expiresAt: "2026-11-23T00:02:00.000Z",
    tier: 2,
    url: "https://approve.example.test/r/AAAAAAAAAAAAAAAAAAAAAA",
    notified: 1,
  },
  getApproval: { status: "pending", expiresAt: "2026-11-23T00:02:00.000Z" },
  cancelApproval: { status: "cancelled" },
  redeemGrant: { ok: false },
};

function answer(method, arg, props) {
  calls.push({ method, arg: arg === undefined ? null : arg, props: props ?? null });
  const q = queued[method];
  if (q && q.length) {
    const next = q.shift();
    if ("error" in next) throw new Error(next.error);
    return next.value;
  }
  return DEFAULTS[method];
}

export class ProviderApi extends WorkerEntrypoint {
  async hello() {
    return answer("hello", undefined, this.ctx.props);
  }
  async requestApproval(a) {
    return answer("requestApproval", a, this.ctx.props);
  }
  async getApproval(a) {
    return answer("getApproval", a, this.ctx.props);
  }
  async cancelApproval(a) {
    return answer("cancelApproval", a, this.ctx.props);
  }
  async redeemGrant(a) {
    return answer("redeemGrant", a, this.ctx.props);
  }
  async checkGrant(a) {
    return answer("checkGrant", a, this.ctx.props);
  }
  async releaseGrants(a) {
    return answer("releaseGrants", a, this.ctx.props);
  }
  async reportOutcome(a) {
    return answer("reportOutcome", a, this.ctx.props);
  }
}

export default {
  async fetch(request) {
    const url = new URL(request.url);
    if (request.method === "GET" && url.pathname === "/calls") return Response.json(calls);
    if (request.method === "POST" && url.pathname === "/reset") {
      calls = [];
      queued = {};
      return Response.json({ ok: true });
    }
    if (request.method === "POST" && url.pathname === "/answer") {
      const body = await request.json();
      (queued[body.method] ??= []).push("error" in body ? { error: body.error } : { value: body.value });
      return Response.json({ ok: true });
    }
    return new Response("not found", { status: 404 });
  },
};
