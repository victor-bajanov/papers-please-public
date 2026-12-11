// SPDX-License-Identifier: BUSL-1.1
// Test-only stand-ins for the approvals Worker's ProviderApi and the vault
// Worker's ConsumerApi, bound as APPROVALS and VAULT (each with the Q43
// props) in the stub consumer's pool. Every RPC is recorded with its argument
// and the binding's ctx.props; the answer is the one queued for that method,
// else a fixed default. Dependency-free. All values are public test data.
//
// Control (default entrypoint, bound to the tests as FAKE):
//   GET  /calls                → [{ api, method, arg, props }]
//   POST /reset                → clears calls and queued answers
//   POST /answer { api, method, value } | { api, method, error }  → queues one answer

import { WorkerEntrypoint } from "cloudflare:workers";

let calls = [];
let queued = {};

export const DEV_ENTRY = {
  ref: "ppdevitem00000000000000001",
  version: "1",
  label: "Release check (test credential)",
  locators: [{ host: "release-check.example.com", match: "exact" }],
};

const DEFAULTS = {
  "approvals.hello": { contract: 1, minContract: 1, features: ["release"] },
  "approvals.requestApproval": {
    status: "pending",
    approvalId: "AAAAAAAAAAAAAAAAAAAAAA",
    action: "Release a test credential for release-check.example.com",
    expiresAt: "2026-11-23T00:02:00.000Z",
    tier: 2,
    url: "https://approve.example.test/r/AAAAAAAAAAAAAAAAAAAAAA",
    notified: 1,
  },
  "approvals.getApproval": { status: "pending", expiresAt: "2026-11-23T00:02:00.000Z" },
  "approvals.redeemGrant": { ok: false },
  "approvals.checkGrant": { ok: false },
  "vault.hello": { contract: 2, minContract: 1, features: [] },
  "vault.listEntries": { entries: [DEV_ENTRY] },
  "vault.release": { ok: false, code: "no_grant" },
};

function answer(api, method, arg, props) {
  calls.push({ api, method, arg: arg === undefined ? null : arg, props: props ?? null });
  const key = `${api}.${method}`;
  const q = queued[key];
  if (q && q.length) {
    const next = q.shift();
    if ("error" in next) throw new Error(next.error);
    return next.value;
  }
  return DEFAULTS[key];
}

export class ProviderApi extends WorkerEntrypoint {
  async hello() {
    return answer("approvals", "hello", undefined, this.ctx.props);
  }
  async requestApproval(a) {
    return answer("approvals", "requestApproval", a, this.ctx.props);
  }
  async getApproval(a) {
    return answer("approvals", "getApproval", a, this.ctx.props);
  }
  async cancelApproval(a) {
    return answer("approvals", "cancelApproval", a, this.ctx.props);
  }
  async redeemGrant(a) {
    return answer("approvals", "redeemGrant", a, this.ctx.props);
  }
  async checkGrant(a) {
    return answer("approvals", "checkGrant", a, this.ctx.props);
  }
  async releaseGrants(a) {
    return answer("approvals", "releaseGrants", a, this.ctx.props);
  }
  async reportOutcome(a) {
    return answer("approvals", "reportOutcome", a, this.ctx.props);
  }
}

export class ConsumerApi extends WorkerEntrypoint {
  async hello() {
    return answer("vault", "hello", undefined, this.ctx.props);
  }
  async listEntries(a) {
    return answer("vault", "listEntries", a, this.ctx.props);
  }
  async release(a) {
    return answer("vault", "release", a, this.ctx.props);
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
      const key = `${body.api}.${body.method}`;
      (queued[key] ??= []).push("error" in body ? { error: body.error } : { value: body.value });
      return Response.json({ ok: true });
    }
    return new Response("not found", { status: 404 });
  },
};
