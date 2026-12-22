// SPDX-License-Identifier: BUSL-1.1
/**
 * The chain suite (plan P3-11, §11 exit, §5.10 flow, §9.1 workerd
 * integration, §10 A29; V4–V7): the phase-3 exit proven locally.
 *
 * Every hop is a real service binding with `props` between real Workers:
 * the stub consumer → the approvals Worker (this runner, ProviderApi) and →
 * the vault Worker bundled from apps/vault (ConsumerApi); the vault Worker →
 * the approvals Worker (GrantVerifierApi) and → the dev fake Connect bundled
 * from apps/fake-connect (CONNECT, through a recording tap). Approvals go
 * through the real site with a soft passkey, as the phase-1 tests drive
 * them. Nothing reaches a network, a real Connect, 1Password or Cloudflare.
 *
 * The released value may appear only in the RPC return. Every console line
 * and exception the runtime reports for the aux Workers is captured by their
 * tail Workers (unhandled rejections too, through the test-only fault shim,
 * test/chain/fault-shim.ts), and the runner's (the approvals Worker's)
 * console is recorded. After every test, all of it is scanned for the value
 * (review L-1); the "logs" test holds the positive controls.
 */
import { RELEASE_FEATURE, RELEASE_SET_FEATURE, VAULT_CONTRACT } from "@papers-please/contract";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { adminAction } from "../support/pefo-support";
import { approveOnSite, declineOnSite, enrol, tenantOf, useFakeNet, userRows, type User } from "../support/world";
import { DEFAULT_POLICY } from "../../src/tenant/policy";
import { approverRefOf } from "../../src/user/approver-ref";
import {
  allTailEvents,
  allTailLines,
  approvalsCall,
  auditFrom,
  approvalsOk,
  CAPABILITY,
  itemFetches,
  itemLists,
  linkedThroughChain,
  logCanary,
  recordRunnerConsole,
  rejectCanary,
  releaseArgs,
  releaseRequest,
  REUSE_CAPABILITY,
  settledTails,
  tailLines,
  tailReset,
  tapLog,
  tapFaultCanaries,
  tapLogCanary,
  tapReset,
  UNKNOWN_GRANT,
  valueForms,
  vaultCall,
  vaultOk,
  waitForTails,
  type Envelope,
  type RunnerConsole,
} from "./support";
import { ALICE, APPROVER_REFS, BOB, RELINK, SEED, USER_IDS, VAULT_DEPLOYMENTS, WORKERS } from "./topology";

const SESSION = "0123456789abcdef";
const BOB_SESSION = "fedcba9876543210";
const NO_GRANT = { ok: true, value: { ok: false, code: "no_grant" } };
const UNAVAILABLE = { ok: true, value: { ok: false, code: "unavailable" } };

type Released = { ok: true; fields: Array<{ name: string; value: string; kind?: string }>; locators: unknown[]; leaseSeconds: number; notAfter?: number };

/** The envelope without the consumer's timing, for exact comparisons. */
function bare(e: Envelope): Omit<Envelope, "ms"> {
  const { ms: _ms, ...rest } = e;
  return rest;
}

/** Fails unless the tap saw no item read since the last reset. */
async function expectNoItemFetch(why: string): Promise<void> {
  expect(itemFetches(await tapLog()), why).toEqual([]);
}

interface Approved {
  approvalId: string;
  grantId: string;
  /** Per-hop timings measured inside the consumer (ms). */
  ms: Record<string, number>;
}

/**
 * The consumer side of the exit, steps 1–6: list → request (release) →
 * long-poll → the approver approves with a passkey on the site → the poll
 * resolves approved → redeem. Returns the grant.
 */
async function listRequestApproveRedeem(
  u: User,
  o: { principal: string; sessionRef: string; reuse?: boolean; beforeRedeem?: (grantId: string) => Promise<void> },
): Promise<Approved> {
  const ms: Record<string, number> = {};
  const caller = { principal: o.principal, sessionRef: o.sessionRef };

  const listed = await vaultCall("CHAIN_CONSUMER", "listEntries", { caller, host: SEED.host });
  ms.list = listed.ms;
  expect(bare(listed)).toEqual({
    ok: true,
    value: { entries: [{ ref: SEED.itemId, version: SEED.version, label: SEED.label, locators: [{ host: SEED.host, match: "exact" }] }] },
  });

  const req = await releaseRequest({ ...o, capability: o.reuse === true ? REUSE_CAPABILITY : CAPABILITY });
  const asked = await approvalsCall("CHAIN_CONSUMER", "requestApproval", req);
  ms.request = asked.ms;
  expect(asked).toMatchObject({ ok: true, value: { status: "pending" } });
  const approvalId = (asked as { value: { approvalId: string } }).value.approvalId;

  const poll = approvalsOk<{ status: string }>("CHAIN_CONSUMER", "getApproval", { caller, approvalId, waitMs: 20_000 });
  expect((await approveOnSite(u, approvalId)).status).toBe(200);
  expect(await poll).toMatchObject({ status: "approved" });
  const [row] = await userRows<{ grantId: string }>(u, "grant", "approvalId = ?", approvalId);
  expect(row).toBeDefined();
  if (o.beforeRedeem !== undefined) await o.beforeRedeem(row!.grantId);

  const redeem = await approvalsCall("CHAIN_CONSUMER", "redeemGrant", {
    caller,
    capability: req.capability,
    target: req.target,
    requestDigest: req.requestDigest,
    displayDigest: req.displayDigest,
  });
  ms.redeem = redeem.ms;
  expect(redeem).toMatchObject({ ok: true, value: { ok: true, grantId: row!.grantId, mode: o.reuse === true ? "reusable" : "once" } });
  return { approvalId, grantId: (redeem as { value: { grantId: string } }).value.grantId, ms };
}

function expectSeeded(e: Envelope): Released {
  expect(e.ok).toBe(true);
  const r = (e as { value: Released }).value;
  expect(r).toMatchObject({ ok: true, locators: [{ host: SEED.host, match: "exact" }] });
  expect(r.fields.map((f) => [f.name, f.value])).toEqual([[SEED.fieldName, SEED.value]]);
  return r;
}

describe("chain: stub consumer → vault Worker → approvals Worker, vault Worker → fake Connect", () => {
  useFakeNet();

  let runner: RunnerConsole;
  beforeEach(async () => {
    await tapReset();
    await tailReset();
    runner = recordRunnerConsole();
  });

  // L-1: every test's window is scanned, not only the "logs" test's: whatever any
  // Worker in the chain (or the runner) logged, rejected or threw holds no form of the value.
  afterEach(async () => {
    runner.restore();
    const all = [...allTailLines(await settledTails()), ...runner.lines];
    for (const form of valueForms()) expect(all.filter((l) => l.includes(form)), `value form ${form} in a log line`).toEqual([]);
  });

  it("props arrive on every hop: consumer→vault hello, vault→approvals verify (ok:false for an unknown grant, not a registry error), vault→fake Connect list", async () => {
    const caller = { principal: ALICE, sessionRef: SESSION };

    // consumer → vault: the vault answers only because CHAIN_CONSUMER's props match its CONSUMERS
    expect(bare(await vaultCall("CHAIN_CONSUMER", "hello"))).toEqual({ ok: true, value: { contract: VAULT_CONTRACT, minContract: 1, features: [RELEASE_SET_FEATURE] } });
    // … and the same stub script with an unregistered deployment in its props is refused (props, not arguments)
    expect(bare(await vaultCall("CHAIN_CONSUMER_GHOST", "hello"))).toEqual({ ok: false, error: "papers-please vault: registry_mismatch" });
    // consumer → approvals: the same props, against PROVIDERS
    expect((await approvalsOk<{ features: string[] }>("CHAIN_CONSUMER", "hello")).features).toContain(RELEASE_FEATURE);

    // vault → approvals: an unknown grant is refused by the verifier (verifier.refused for vault-test), not by the registry
    const mark = runner.lines.length;
    expect(bare(await vaultCall("CHAIN_CONSUMER", "release", releaseArgs(UNKNOWN_GRANT, caller)))).toEqual(NO_GRANT);
    // a vault Worker whose VERIFIER props name an unknown verifier is refused by the registry: no value, unavailable
    expect(bare(await vaultCall("CHAIN_CONSUMER_VIA_GHOST", "release", releaseArgs(UNKNOWN_GRANT, caller)))).toEqual(UNAVAILABLE);
    expect(auditFrom(runner.lines, mark).filter((l) => String(l.event).startsWith("verifier."))).toEqual([
      expect.objectContaining({ event: "verifier.refused", verifier: "vault-test", consumer: "browser-test" }),
      expect.objectContaining({ event: "verifier.registry-mismatch", verifier: "vault-ghost", code: "registry_mismatch" }),
    ]);

    // vault → fake Connect: the list reaches the fake (metadata only) and returns the seeded entry
    expect(await vaultOk("CHAIN_CONSUMER", "listEntries", { caller, host: SEED.host })).toEqual({
      entries: [{ ref: SEED.itemId, version: SEED.version, label: SEED.label, locators: [{ host: SEED.host, match: "exact" }] }],
    });
    const log = await tapLog();
    expect(itemLists(log)).toEqual([{ method: "GET", path: `/v1/vaults/${SEED.vaultId}/items`, status: 200 }]);
    expect(itemFetches(log)).toEqual([]);

    // the vault Worker's own audit saw the props-derived consumer on each call
    const byGroup = await waitForTails((g) => tailLines(g.VAULTS).some((l) => l.includes('"event":"vault.list"')));
    const vaultLines = tailLines(byGroup.VAULTS).filter((l) => l.startsWith("AUDIT "));
    const ofVault = (l: string): boolean => l.includes(`"deployment":"${VAULT_DEPLOYMENTS[WORKERS.vault]}"`);
    expect(vaultLines.some((l) => ofVault(l) && l.includes('"event":"vault.hello"') && l.includes('"consumer":"browser-test"'))).toBe(true);
    expect(vaultLines.some((l) => ofVault(l) && l.includes('"event":"consumer.registry-mismatch"') && l.includes('"consumer":"ghost-consumer"'))).toBe(true);
  });

  it("exit: list → request with release → link → approve with a passkey → await → redeem → release returns the seeded value; a second release is no_grant", async () => {
    const alice = await linkedThroughChain("chain-exit-alice", ALICE, SESSION, USER_IDS.alice);
    await tapReset();
    const { grantId } = await listRequestApproveRedeem(alice, { principal: ALICE, sessionRef: SESSION });

    const released = expectSeeded(await vaultCall("CHAIN_CONSUMER", "release", releaseArgs(grantId, { principal: ALICE, sessionRef: SESSION })));
    expect(released.leaseSeconds).toBeGreaterThanOrEqual(0);
    expect(itemFetches(await tapLog())).toEqual([{ method: "GET", path: `/v1/vaults/${SEED.vaultId}/items/${SEED.itemId}`, status: 200 }]);

    // once means once (V6): the second release is refused before any fetch (V5)
    await tapReset();
    expect(bare(await vaultCall("CHAIN_CONSUMER", "release", releaseArgs(grantId, { principal: ALICE, sessionRef: SESSION })))).toEqual(NO_GRANT);
    await expectNoItemFetch("after a once release");
  });

  it("refusals: before approval, by ref, version, host, session, another principal and with the verifier down, each gives no value and no item fetch; the grant then still releases once", async () => {
    const alice = await linkedThroughChain("chain-ref-alice", ALICE, SESSION, USER_IDS.alice);
    await linkedThroughChain("chain-ref-bob", BOB, BOB_SESSION, USER_IDS.bob);
    const as = { principal: ALICE, sessionRef: SESSION };

    // before approval: the request is pending and no grant exists for any id
    const req = await releaseRequest(as);
    const pending = await approvalsOk<{ status: string; approvalId: string }>("CHAIN_CONSUMER", "requestApproval", req);
    expect(pending.status).toBe("pending");
    await tapReset();
    expect(bare(await vaultCall("CHAIN_CONSUMER", "release", releaseArgs(UNKNOWN_GRANT, as)))).toEqual(NO_GRANT);
    // L-4: the id the consumer actually holds before approval, the pending approvalId, is no grant either
    expect(bare(await vaultCall("CHAIN_CONSUMER", "release", releaseArgs(pending.approvalId, as)))).toEqual(NO_GRANT);
    await expectNoItemFetch("before approval");
    expect(await userRows(alice, "grant")).toEqual([]);
    await approvalsOk("CHAIN_CONSUMER", "cancelApproval", { caller: as, approvalId: pending.approvalId });

    const live = { principal: ALICE, sessionRef: "1111111111111111" };
    // L-4: approved but not yet redeemed, a once grant releases nothing even with its exact id and arguments
    const { grantId } = await listRequestApproveRedeem(alice, {
      ...live,
      beforeRedeem: async (unredeemed) => {
        await tapReset();
        const at = runner.lines.length;
        expect(bare(await vaultCall("CHAIN_CONSUMER", "release", releaseArgs(unredeemed, live))), "approved, not redeemed").toEqual(NO_GRANT);
        await expectNoItemFetch("approved, not redeemed");
        expect(auditFrom(runner.lines, at).filter((l) => l.event === "verifier.refused").map((l) => l.code)).toEqual(["grant"]);
      },
    });
    await tapReset();
    const mark = runner.lines.length;
    {
      const cases: Array<[string, Record<string, unknown>]> = [
        ["another ref", releaseArgs(grantId, { ...live, ref: "ppdevitem00000000000000002" })],
        ["another version", releaseArgs(grantId, { ...live, version: "2" })],
        ["another host", releaseArgs(grantId, { ...live, host: "other.example.com" })],
        ["another session", releaseArgs(grantId, { ...live, sessionRef: "2222222222222222" })],
        ["another capability", releaseArgs(grantId, { ...live, capability: REUSE_CAPABILITY })],
        ["another principal (bob, linked to another user)", releaseArgs(grantId, { principal: BOB, sessionRef: BOB_SESSION })],
      ];
      for (const [why, args] of cases) expect(bare(await vaultCall("CHAIN_CONSUMER", "release", args)), why).toEqual(NO_GRANT);
      // the verifier is down: no value, unavailable (V4)
      expect(bare(await vaultCall("CHAIN_CONSUMER_VIA_DOWN", "release", releaseArgs(grantId, live)))).toEqual(UNAVAILABLE);
    }
    await expectNoItemFetch("on every refusal");
    // every mismatch reached the verifier and was refused there, as one answer
    const audit = auditFrom(runner.lines, mark);
    expect(audit.filter((l) => l.event === "verifier.refused").map((l) => l.code)).toEqual(["grant", "grant", "grant", "grant", "grant", "grant"]);
    expect(audit.filter((l) => l.event === "grant.verified-for-release")).toEqual([]);

    // none of the refusals consumed the grant: the exact release still gets the value, once
    expectSeeded(await vaultCall("CHAIN_CONSUMER", "release", releaseArgs(grantId, live)));
    expect(bare(await vaultCall("CHAIN_CONSUMER", "release", releaseArgs(grantId, live)))).toEqual(NO_GRANT);
    expect(itemFetches(await tapLog())).toHaveLength(1);
  });

  it("the topology's pins are the approvals Worker's approverRefs of the chain's fixed user ids (P3-14)", async () => {
    for (const k of Object.keys(USER_IDS) as Array<keyof typeof USER_IDS>) {
      expect(await approverRefOf("acme", USER_IDS[k]), k).toBe(APPROVER_REFS[k]);
    }
  });

  it("relink (P3-14): a principal provisioned for alice and relinked to another user releases nothing for the new user's approval, burns nothing, and releases once SCOPES pins the new user", async () => {
    // RELINK is provisioned for alice (vault-chain's SCOPES pins her) and linked to her
    const alice = await linkedThroughChain("chain-relink-alice", RELINK, SESSION, USER_IDS.alice);
    expect(alice.userId).toBe(USER_IDS.alice);
    // the principal is relinked to another user (unlink, then that user's own user_code link)
    expect(await tenantOf("acme").unlinkPrincipal("browser-test", RELINK)).toBe(true);
    const next = await linkedThroughChain("chain-relink-next", RELINK, SESSION, USER_IDS.relinked);
    const as = { principal: RELINK, sessionRef: SESSION };

    // the new user approves a release with their own passkey, and the consumer redeems the grant
    const { grantId } = await listRequestApproveRedeem(next, as);
    await tapReset();
    const mark = runner.lines.length;
    // vault-chain still pins alice: refused at the verifier, no value, no item fetch
    expect(bare(await vaultCall("CHAIN_CONSUMER", "release", releaseArgs(grantId, as)))).toEqual(NO_GRANT);
    await expectNoItemFetch("pinned to the previous user");
    const audit = auditFrom(runner.lines, mark);
    expect(audit.filter((l) => l.event === "verifier.refused").map((l) => l.code)).toEqual(["approver"]);
    expect(audit.filter((l) => l.event === "grant.verified-for-release")).toEqual([]);
    // nothing was marked: the once grant is unreleased
    const [row] = await userRows<{ releasedAt: number | null }>(next, "grant", "grantId = ?", grantId);
    expect(row?.releasedAt).toBeNull();
    // and alice's user object holds no grant at all
    expect(await userRows(alice, "grant")).toEqual([]);

    // the operator's handover: SCOPES now pins the new user (vault-chain-repinned); the same grant releases, once
    expectSeeded(await vaultCall("CHAIN_CONSUMER_VIA_REPINNED", "release", releaseArgs(grantId, as)));
    expect(bare(await vaultCall("CHAIN_CONSUMER_VIA_REPINNED", "release", releaseArgs(grantId, as)))).toEqual(NO_GRANT);
    expect(itemFetches(await tapLog())).toHaveLength(1);
  });

  it("tier floor (P3-16): a tier-1 release capability is invalid_request through the real Worker; no approval, no grant, nothing released", async () => {
    const alice = await linkedThroughChain("chain-floor-alice", ALICE, SESSION, USER_IDS.alice);
    const as = { principal: ALICE, sessionRef: "0f0f0f0f0f0f0f0f" };
    const req = { ...(await releaseRequest(as)), tier: 1, minTier: 1 } as const;
    await tapReset();
    expect(bare(await approvalsCall("CHAIN_CONSUMER", "requestApproval", req))).toEqual({ ok: false, error: "papers-please: invalid_request" });
    expect(await userRows(alice, "approval", "sessionRef = ?", as.sessionRef)).toEqual([]);
    expect(await userRows(alice, "grant", "sessionRef = ?", as.sessionRef)).toEqual([]);
    expect(await approvalsOk("CHAIN_CONSUMER", "redeemGrant", { caller: as, capability: req.capability, target: req.target, requestDigest: req.requestDigest, displayDigest: req.displayDigest })).toEqual({ ok: false });
    expect(bare(await vaultCall("CHAIN_CONSUMER", "release", releaseArgs(UNKNOWN_GRANT, as)))).toEqual(NO_GRANT);
    await expectNoItemFetch("after a tier-1 release request");
    // the same request at tier 2 is served (control)
    expect(await approvalsOk("CHAIN_CONSUMER", "requestApproval", await releaseRequest(as))).toMatchObject({ status: "pending", tier: 2 });
  });

  it("decline: no grant, release is no_grant, Connect saw no item fetch", async () => {
    const alice = await linkedThroughChain("chain-decline-alice", ALICE, SESSION, USER_IDS.alice);
    const as = { principal: ALICE, sessionRef: SESSION };
    const req = await releaseRequest(as);
    const { approvalId } = await approvalsOk<{ approvalId: string }>("CHAIN_CONSUMER", "requestApproval", req);
    await tapReset();

    const poll = approvalsOk<{ status: string }>("CHAIN_CONSUMER", "getApproval", { caller: as, approvalId, waitMs: 20_000 });
    expect((await declineOnSite(alice, approvalId)).status).toBe(200);
    expect(await poll).toMatchObject({ status: "denied" });
    expect(await userRows(alice, "grant")).toEqual([]);
    expect(await approvalsOk("CHAIN_CONSUMER", "redeemGrant", { caller: as, capability: req.capability, target: req.target, requestDigest: req.requestDigest, displayDigest: req.displayDigest })).toEqual({ ok: false });

    expect(bare(await vaultCall("CHAIN_CONSUMER", "release", releaseArgs(UNKNOWN_GRANT, as)))).toEqual(NO_GRANT);
    await expectNoItemFetch("after a decline");
  });

  it("O3 through the chain: a reusable release grant releases, then after deprovision the next release is no_grant and Connect saw no further item fetch", async () => {
    const alice = await linkedThroughChain("chain-o3-alice", ALICE, SESSION, USER_IDS.alice);
    const admin = await enrol("acme", { subject: "chain-o3-admin", email: "chain-o3-admin@example.test" }, "tenant_admin");
    await tenantOf("acme").setPolicy({ ...DEFAULT_POLICY, rules: [{ match: { capability: REUSE_CAPABILITY }, grant: { reuseSeconds: 300 } }] }, "test");

    const { grantId } = await listRequestApproveRedeem(alice, { principal: ALICE, sessionRef: SESSION, reuse: true });
    const args = releaseArgs(grantId, { principal: ALICE, sessionRef: SESSION, capability: REUSE_CAPABILITY });
    await tapReset();
    expectSeeded(await vaultCall("CHAIN_CONSUMER", "release", args));
    expectSeeded(await vaultCall("CHAIN_CONSUMER", "release", args));
    expect(itemFetches(await tapLog())).toHaveLength(2);

    const run = await adminAction(admin, "deprovision", { userId: alice.userId });
    expect(run.finish?.status).toBe(200);
    expect(await run.finish!.json()).toMatchObject({ ok: true, changed: true, revoked: 1 });

    await tapReset();
    expect(bare(await vaultCall("CHAIN_CONSUMER", "release", args))).toEqual(NO_GRANT);
    expect(bare(await vaultCall("CHAIN_CONSUMER", "release", args))).toEqual(NO_GRANT);
    await expectNoItemFetch("after deprovision");
  });

  it("S19 through the chain: two concurrent releases on one once grant give exactly one value", async () => {
    const alice = await linkedThroughChain("chain-s19-alice", ALICE, SESSION, USER_IDS.alice);
    const { grantId } = await listRequestApproveRedeem(alice, { principal: ALICE, sessionRef: SESSION });
    await tapReset();
    const args = releaseArgs(grantId, { principal: ALICE, sessionRef: SESSION });
    const both = await Promise.all([vaultCall("CHAIN_CONSUMER", "release", args), vaultCall("CHAIN_CONSUMER", "release", args)]);
    const values = both.filter((e) => e.ok && (e.value as { ok: boolean }).ok);
    expect(values).toHaveLength(1);
    expectSeeded(values[0]!);
    expect(both.map(bare).filter((e) => JSON.stringify(e) === JSON.stringify(NO_GRANT))).toHaveLength(1);
    expect(itemFetches(await tapLog())).toHaveLength(1);
  });

  it("the tails capture unhandled rejections and uncaught exceptions, not only console lines (review M-2)", async () => {
    const consumerRejected = `consumer-rejected-${crypto.randomUUID()}`;
    const tapRejected = `tap-rejected-${crypto.randomUUID()}`;
    const tapThrown = `tap-thrown-${crypto.randomUUID()}`;
    await rejectCanary(consumerRejected);
    await tapFaultCanaries(tapRejected, tapThrown);
    const byGroup = await waitForTails(
      (g) =>
        tailLines(g.CONSUMERS).some((l) => l.includes(consumerRejected)) &&
        tailLines(g.TAP).some((l) => l.includes(tapRejected)) &&
        tailLines(g.TAP).some((l) => l.includes(tapThrown)),
      5_000,
    );
    expect(tailLines(byGroup.CONSUMERS).find((l) => l.includes(consumerRejected))).toMatch(/^UNHANDLED /);
    expect(tailLines(byGroup.TAP).find((l) => l.includes(tapRejected))).toMatch(/^UNHANDLED /);
  });

  describe("logs", () => {
    it("nothing from the value appears in any captured console line of any Worker in the chain", async () => {
      const alice = await linkedThroughChain("chain-log-alice", ALICE, SESSION, USER_IDS.alice);
      const { grantId } = await listRequestApproveRedeem(alice, { principal: ALICE, sessionRef: SESSION });
      const args = releaseArgs(grantId, { principal: ALICE, sessionRef: SESSION });
      const released = await vaultCall("CHAIN_CONSUMER", "release", args);
      // the value is in the RPC return …
      expectSeeded(released);
      expect(bare(await vaultCall("CHAIN_CONSUMER", "release", args))).toEqual(NO_GRANT);
      expect(bare(await vaultCall("CHAIN_CONSUMER_VIA_DOWN", "release", args))).toEqual(UNAVAILABLE);

      // positive controls: each tail is wired, and captures what its Workers do log
      const canary = `chain-canary-${crypto.randomUUID()}`;
      await logCanary(canary);
      const tapCanary = `tap-canary-${crypto.randomUUID()}`;
      await tapLogCanary(tapCanary);
      const releaseLine = (code: string): ((l: string) => boolean) => (l) => l.includes('"event":"vault.release"') && l.includes(`"code":"${code}"`);
      const byGroup = await waitForTails(
        (g) =>
          tailLines(g.CONSUMERS).some((l) => l.includes(canary)) &&
          tailLines(g.TAP).some((l) => l.includes(tapCanary)) &&
          tailLines(g.VAULTS).some(releaseLine("ok")) &&
          tailLines(g.VAULTS).some(releaseLine("no_grant")) &&
          tailLines(g.VAULTS).some(releaseLine("unavailable")) &&
          g.FAKE_CONNECT.length > 0 &&
          g.VERIFIER.length > 0,
      );
      // the fake Connect and the down verifier were reached (the vault released and was refused through them),
      // and neither logged anything at all: the fake Connect by design, the verifier because it only throws
      expect(byGroup.FAKE_CONNECT.length).toBeGreaterThan(0);
      expect(tailLines(byGroup.FAKE_CONNECT)).toEqual([]);
      expect(byGroup.VERIFIER.map((e) => [e.entrypoint, e.rpcMethod])).toContainEqual(["GrantVerifierApi", "verifyForRelease"]);
      expect(tailLines(byGroup.VERIFIER)).toEqual([]);

      // L-2: the runner's recording sees the approvals Worker's own lines for this release
      expect(auditFrom(runner.lines).some((l) => l.event === "grant.verified-for-release")).toBe(true);

      // … and the value is in no console line or exception of any Worker in the chain, nor in the runner's
      // (the afterEach scan repeats this for every test; here it runs against the positive controls above)
      const all = [...allTailLines(byGroup), ...runner.lines];
      expect(all.length).toBeGreaterThan(0);
      for (const form of valueForms()) {
        expect(all.filter((l) => l.includes(form)), form).toEqual([]);
      }
      // a final read after everything settled: still nothing
      const late = allTailLines(await allTailEvents());
      expect(late.length).toBeGreaterThanOrEqual(all.length - runner.lines.length);
      for (const form of valueForms()) expect(late.filter((l) => l.includes(form)), form).toEqual([]);
    });
  });

  it("records per-hop timings in the test output (informational, not A29)", async () => {
    const alice = await linkedThroughChain("chain-time-alice", ALICE, SESSION, USER_IDS.alice);
    const caller = { principal: ALICE, sessionRef: SESSION };
    const vaultHello = await vaultCall("CHAIN_CONSUMER", "hello");
    const approvalsHello = await approvalsCall("CHAIN_CONSUMER", "hello");
    const refused = await vaultCall("CHAIN_CONSUMER", "release", releaseArgs(UNKNOWN_GRANT, caller));
    const { grantId, ms } = await listRequestApproveRedeem(alice, { principal: ALICE, sessionRef: SESSION });
    const released = await vaultCall("CHAIN_CONSUMER", "release", releaseArgs(grantId, caller));
    expectSeeded(released);

    const legs: Array<[string, number]> = [
      ["consumer→vault hello", vaultHello.ms],
      ["consumer→approvals hello", approvalsHello.ms],
      ["consumer→vault→fake Connect list", ms.list!],
      ["consumer→approvals requestApproval", ms.request!],
      ["consumer→approvals redeemGrant", ms.redeem!],
      ["consumer→vault→approvals release (refused, unknown grant)", refused.ms],
      ["consumer→vault→approvals→fake Connect release (approved)", released.ms],
    ];
    for (const [, t] of legs) expect(Number.isFinite(t) && t >= 0).toBe(true);
    console.info(`chain timings (local workerd, ms; informational, not A29):\n${legs.map(([n, t]) => `  ${n.padEnd(60)} ${t}`).join("\n")}`);
  });
});
