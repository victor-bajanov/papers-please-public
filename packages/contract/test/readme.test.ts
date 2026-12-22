// SPDX-License-Identifier: Apache-2.0
/**
 * The README is what npm shows for the package, so it is held to the code:
 * the usage example is the type-checked `readme-example.ts` and works, every
 * source module is represented, and the contract versions are the real ones.
 */
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import {
  APPROVAL_CONTRACT,
  DEVICE_CONTRACT,
  MIN_DEVICE_CONTRACT,
  VAULT_CONTRACT,
  type ApprovalRequest,
  type Caller,
  type ProviderApi,
  type RedeemGrantArgs,
} from "../src/index.js";
import { deleteProject } from "./readme-example.js";

const root = join(import.meta.dirname, "..");
const readme = readFileSync(join(root, "README.md"), "utf8");

/** Names in inline code, outside fenced blocks. */
const named = new Set(
  [...readme.replace(/^```[\s\S]*?^```$/gm, "").matchAll(/`([^`\n]+)`/g)].flatMap((m) => m[1]!.match(/[A-Za-z_][A-Za-z0-9_]*/g) ?? []),
);

const modules = (readdirSync(join(root, "src"), { recursive: true }) as string[])
  .filter((f) => f.endsWith(".ts") && !f.endsWith("index.ts"))
  .sort();

describe("README areas", () => {
  it.each(modules)("names an export of src/%s", (file) => {
    const source = readFileSync(join(root, "src", file), "utf8");
    const names = [...source.matchAll(/^export (?:async )?(?:const|function|class|interface|type) ([A-Za-z0-9_]+)/gm)].map((m) => m[1]!);
    expect(names.length).toBeGreaterThan(0);
    expect(names.filter((n) => named.has(n))).not.toEqual([]);
  });

  it("states each contract's current version and the oldest device contract served", () => {
    expect(readme).toContain(`| \`APPROVAL_CONTRACT\` | ${APPROVAL_CONTRACT} |`);
    expect(readme).toContain(`| \`VAULT_CONTRACT\` | ${VAULT_CONTRACT} |`);
    expect(readme).toContain(`| \`DEVICE_CONTRACT\` | ${DEVICE_CONTRACT} |`);
    expect(readme).toContain(`\`MIN_DEVICE_CONTRACT\` (${MIN_DEVICE_CONTRACT})`);
  });
});

const CALLER: Caller = { principal: "user-1", sessionRef: "0123456789abcdef" };

/** An approvals Worker that grants once, for exactly the request it approved. */
function fakeApprovals(contract: number = APPROVAL_CONTRACT, minContract: number = contract) {
  const requests: ApprovalRequest[] = [];
  const outcomes: string[] = [];
  let approved: ApprovalRequest | undefined;
  const api = {
    hello: async () => ({ contract, minContract, features: [] }),
    requestApproval: async (r: ApprovalRequest) => {
      requests.push(r);
      return { status: "pending", approvalId: "a1", action: r.action, expiresAt: "", tier: r.tier, url: "https://approve.example", notified: 1 };
    },
    redeemGrant: async (a: RedeemGrantArgs) => {
      if (approved?.requestDigest !== a.requestDigest || approved.displayDigest !== a.displayDigest) return { ok: false };
      approved = undefined;
      return { ok: true, grantId: "g1", mode: "once", expiresAt: "", leaseSeconds: 15 };
    },
    reportOutcome: async (a: { outcome: string }) => void outcomes.push(a.outcome),
  } as unknown as ProviderApi;
  return { api, requests, outcomes, approve: () => (approved = requests.at(-1)) };
}

describe("README example", () => {
  it("is test/readme-example.ts, which tsc checks", () => {
    const example = readFileSync(join(root, "test", "readme-example.ts"), "utf8").replace(/^\/\/ SPDX.*\n/, "");
    const blocks = [...readme.matchAll(/^```ts\n([\s\S]*?)^```$/gm)].map((m) => m[1]);
    expect(blocks).toContain(example);
  });

  it("asks first, runs once when approved, then asks again", async () => {
    const f = fakeApprovals();
    const ran: string[] = [];
    const run = (id: string) => deleteProject(f.api, CALLER, id, async () => void ran.push(id));

    expect(await run("p1")).toMatchObject({ done: false, approval: { status: "pending", approvalId: "a1" } });
    expect(ran).toEqual([]);
    const r = f.requests[0]!;
    expect(r.idempotencyKey).toBe(r.requestDigest + r.displayDigest + CALLER.sessionRef);

    f.approve();
    expect(await run("p2")).toMatchObject({ done: false });
    expect(await run("p1")).toEqual({ done: true });
    expect(ran).toEqual(["p1"]);
    expect(f.outcomes).toEqual(["executed"]);
    expect(await run("p1")).toMatchObject({ done: false });
    expect(ran).toEqual(["p1"]);
  });

  it("reports a failed action and passes the error on", async () => {
    const f = fakeApprovals();
    const run = () => deleteProject(f.api, CALLER, "p1", async () => { throw new Error("upstream"); });
    await run();
    f.approve();
    await expect(run()).rejects.toThrow("upstream");
    expect(f.outcomes).toEqual(["failed"]);
  });

  it.each([[APPROVAL_CONTRACT + 1, APPROVAL_CONTRACT + 1], [APPROVAL_CONTRACT - 1, APPROVAL_CONTRACT - 1]])(
    "refuses a Worker serving contract %i, oldest %i",
    async (contract, oldest) => {
      const f = fakeApprovals(contract, oldest);
      await expect(deleteProject(f.api, CALLER, "p1", async () => {})).rejects.toThrow("contract");
      expect(f.requests).toEqual([]);
    },
  );
});
