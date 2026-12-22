// SPDX-License-Identifier: BUSL-1.1
/**
 * The signing chain (pp ssh-agent build P9; SB7, SB21-SB23; card D13, D14,
 * D17, D19): a `pp` device signs an SSH login through both real Workers.
 *
 * The device is the chain's TypeScript client (`support/device-client.ts`).
 * It asks the approvals Worker (`SELF`) with `approvals/sign`, the owner
 * approves on the real approval page with the soft passkey while the device
 * long-polls, and the device sends `POST /device/v1/sign` to the vault
 * Worker bundled from apps/vault (`CHAIN_VAULT`). The vault runs
 * `checkDeviceRequest` and `verifyDeviceSign` over the real `VERIFIER`
 * binding (props contract 3), then reads the key from the chain's fake
 * Connect (an SSH Key item and a D9 item in alice's vault, `CHAIN_SSH`)
 * through the recording tap.
 *
 * Known limit (SB1a): the chain's vault runs on the approvals stack's
 * workerd, which has no `webcrypto_modern_algorithms` (D20) and so no
 * `crypto.subtle.getPublicKey`, which the vault's key reader uses for
 * Ed25519 too. Both keys therefore fail closed at the signing step, after
 * the grant is spent and the item read, with no signature. Since P17 a
 * failure after a one-off grant is spent is answered as the final
 * `no_grant` (a retry could only meet `no_grant`), while the vault's
 * `vault.device-sign` audit line keeps the real cause, `unavailable`. The
 * signatures themselves are proven in the vault's own suites, on the new
 * workerd with the flag. A release naming either item is refused by the
 * vault (`unavailable`) and never returns key material (D14, D19).
 *
 * As the other chain specs, every console line of every Worker is scanned
 * after each test: no key text, user name or signature.
 */
import { b64urlEncode } from "@papers-please/contract";
import { env } from "cloudflare:test";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { DEFAULT_POLICY, type TenantPolicy } from "../../src/tenant/policy";
import { approveOnSite, attr, enrol, HOSTS, originOf, site, subscribe, tenantOf, useFakeNet, userRows, type User } from "../support/world";
import { cat, edKey, loginWire, SIGNING_SEED, str, type Wire } from "../support/ssh-sign";
import { allTailLines, itemFetches, recordRunnerConsole, settledTails, tailLines, tailReset, tapLog, tapReset, waitForTails, type RunnerConsole } from "./support";
import { chainDevice, TEST_SERVER_KEY, type DeviceClient, type MappingEntry } from "./support/device-client";
import { CHAIN_SSH, SEED, USER_IDS } from "./topology";

const ACME = HOSTS.acme;
const ED_REF = CHAIN_SSH.ed25519.itemId;
const HYBRID_REF = CHAIN_SSH.hybrid.itemId;
/** The user name every login fixture carries; no line may contain it. */
const USER_MARKER = "git-user-marker";

/** The hybrid test key's public blob, from the `.pub` line the config passes to the runner. */
function hybridBlob(): Uint8Array {
  const line = (env as unknown as { CHAIN_SSH_HYBRID_PUB: string }).CHAIN_SSH_HYBRID_PUB;
  const b64 = line.split(" ")[1]!;
  return Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
}

/** A direct hostbound login whose userauth request names `algorithm` and `blob` (the bind is signed by host key 41). */
async function loginFor(algorithm: string, blob: Uint8Array, entryRef: string): Promise<Wire> {
  const host = await edKey(41);
  const sessionId = new Uint8Array(32).fill(1);
  const method = "publickey-hostbound-v00@openssh.com";
  const data = cat(str(sessionId), Uint8Array.of(50), str(USER_MARKER), str("ssh-connection"), str(method), Uint8Array.of(1), str(algorithm), str(blob), str(host.blob));
  return {
    entryRef,
    publicKey: b64urlEncode(blob),
    algorithm,
    purpose: "login",
    data: b64urlEncode(data),
    login: { binds: [{ hostKey: b64urlEncode(host.blob), sessionId: b64urlEncode(sessionId), signature: b64urlEncode(await host.sign(sessionId)), forwarding: false }] },
  };
}

/** An acme user under alice's pinned id (the vault's DEVICE_SCOPES entry), with a passkey and a push subscription. */
async function owner(subject: string): Promise<User> {
  const u = await enrol("acme", { subject, email: `${subject}@example.test` }, "user", undefined, USER_IDS.alice);
  await subscribe(u);
  return u;
}

/** acme's policy with signing on for `tpm` devices (the chain device's assurance). */
async function enableSigning(): Promise<void> {
  const p = structuredClone(DEFAULT_POLICY) as TenantPolicy;
  await tenantOf("acme").setPolicy({ ...p, sign: { ...p.sign, enabled: true, minAssurance: "tpm" } } as TenantPolicy, "chain-test");
}

async function ppRoute(u: User, path: string, body: Record<string, unknown>): Promise<{ status: number; body: Record<string, unknown> }> {
  const page = await site("/devices", { token: u.tok, host: ACME });
  const csrf = attr(await page.text(), "csrf");
  const res = await site(`/devices/pp/${path}`, { method: "POST", host: ACME, token: u.tok, json: { csrf, ...body } });
  return { status: res.status, body: (await res.json()) as Record<string, unknown> };
}

/** `pp enrol` with the owner's /devices confirmation; the device may name the seeded entry and both SSH items. */
async function enrolDevice(u: User, dev: DeviceClient): Promise<void> {
  const started = await dev.enrol({ name: "pp-sign-chain-box", assurance: "tpm", platform: "linux" });
  expect(started).toMatchObject({ status: 200, body: { status: "pending" } });
  const code = started.body.userCode as string;
  const begun = await ppRoute(u, "begin", { code, allowList: `${SEED.itemId} ${ED_REF} ${HYBRID_REF}`, expiry: "none" });
  expect(begun.status).toBe(200);
  const b = begun.body as { nonce: string; options: { challenge: string }; binding: Record<string, unknown> };
  const assertion = await u.auth.assert({ challenge: b.options.challenge, origin: originOf("acme"), uv: true });
  expect(await ppRoute(u, "finish", { code, nonce: b.nonce, assertion, ...b.binding })).toEqual({ status: 200, body: { ok: true } });
  expect(await dev.enrolStatus()).toMatchObject({ status: 200, body: { status: "enrolled", serverKeyId: TEST_SERVER_KEY.serverKeyId } });
}

/** `approvals/sign` for `sign`, then the owner approves on the page while the device long-polls. */
async function askAndApprove(u: User, dev: DeviceClient, sign: Wire): Promise<{ approvalId: string; requestDigest: string }> {
  const { answer, requestDigest } = await dev.approvalsSign(sign);
  expect(answer).toMatchObject({ status: 200, body: { status: "pending", tier: 2 } });
  const approvalId = answer.body.approvalId as string;
  const poll = dev.get(approvalId, 20_000);
  expect((await approveOnSite(u, approvalId)).status).toBe(200);
  expect(await poll).toMatchObject({ status: 200, body: { status: "approved" } });
  return { approvalId, requestDigest };
}

/** The codes of the vault's `vault.device-sign` audit lines, oldest first, once `n` of them have reached the vaults' tail. */
async function signAuditCodes(n: number): Promise<unknown[]> {
  const lines = (events: Parameters<typeof tailLines>[0]) =>
    tailLines(events)
      .filter((l) => l.startsWith("AUDIT "))
      .map((l) => JSON.parse(l.slice(6)) as Record<string, unknown>)
      .filter((l) => l.event === "vault.device-sign");
  const byGroup = await waitForTails((g) => lines(g.VAULTS).length >= n);
  return lines(byGroup.VAULTS).map((l) => l.code);
}

/** Whether the one grant of `approvalId` is consumed. */
async function consumed(u: User, approvalId: string): Promise<boolean> {
  const rows = await userRows<{ consumedAt: number | null }>(u, "grant", "approvalId = ?", approvalId);
  expect(rows).toHaveLength(1);
  return rows[0]!.consumedAt !== null;
}

describe("chain: a pp device signs through the approvals Worker and the vault Worker (pp ssh-agent P9)", () => {
  useFakeNet();

  let runner: RunnerConsole;
  let forbidden: string[] = [];
  beforeEach(async () => {
    await tapReset();
    await tailReset();
    runner = recordRunnerConsole();
    // the user name, the private key texts (PEM armour, the D9 item's base64 of the OpenSSH armour) and the login data's user
    forbidden = [USER_MARKER, "PRIVATE KEY", "LS0tLS1CRUdJTiBPUEVOU1NI", b64urlEncode(new TextEncoder().encode(USER_MARKER))];
  });

  // no Worker in the chain (nor the runner) logged a user name, a signature or key text
  afterEach(async () => {
    runner.restore();
    const all = [...allTailLines(await settledTails()), ...runner.lines];
    for (const s of forbidden) expect(all.filter((l) => l.includes(s)), `${s.slice(0, 24)} in a log line`).toEqual([]);
  });

  it("a device asks for a login signature through both real Workers (fake Connect holding an SSH Key item and a D9 item); the page approves with the soft passkey; verifyDeviceSign spends the grant; this vault, without D20, fails closed with no signature (the final no_grant, audited as unavailable); a release naming the same items is refused", async () => {
    await enableSigning();
    const alice = await owner("pp-sign-alice");
    const dev = await chainDevice();
    await enrolDevice(alice, dev);

    // the Ed25519 SSH Key item: the key of every loginWire (seed byte 7)
    expect(CHAIN_SSH.edSeedByte).toBe(SIGNING_SEED);
    const { wire } = await loginWire({ entryRef: ED_REF, entryVersion: String(CHAIN_SSH.ed25519.version) });
    const asked = await askAndApprove(alice, dev, wire);
    const hybrid = await loginFor("ssh-mldsa44-ed25519", hybridBlob(), HYBRID_REF);
    const askedHybrid = await askAndApprove(alice, dev, hybrid);

    // Both pass the approvals Worker (checkDeviceRequest, verifyDeviceSign: the once grant is spent) and the vault reads
    // the item once. The approvals stack's workerd has no webcrypto_modern_algorithms (D20, SB1a): the vault's key reader
    // needs crypto.subtle.getPublicKey even for Ed25519, so the signing step fails closed. The grant is already spent,
    // so the answer is the final no_grant with no retry hint (P17); the audit line keeps the cause, unavailable. The
    // signature itself is proven in the vault's own suites, on the new workerd with the flag.
    for (const [name, a, sign, ref] of [
      ["ed25519", asked, wire, ED_REF],
      ["hybrid", askedHybrid, hybrid, HYBRID_REF],
    ] as const) {
      await tapReset();
      const r = await dev.signRequest(a.approvalId, a.requestDigest, sign);
      expect(r, name).toEqual({ status: 200, body: { ok: false, code: "no_grant" } });
      expect(r.headers.get("cache-control"), name).toBe("no-store");
      expect(r.text, name).not.toContain("signature");
      expect(itemFetches(await tapLog()), name).toEqual([{ method: "GET", path: `/v1/vaults/${SEED.vaultId}/items/${ref}`, status: 200 }]);
      expect(await consumed(alice, a.approvalId), name).toBe(true);
      // once means once: the same request again is no_grant, before any Connect read
      await tapReset();
      expect(await dev.signRequest(a.approvalId, a.requestDigest, sign), name).toEqual({ status: 200, body: { ok: false, code: "no_grant" } });
      expect(itemFetches(await tapLog()), name).toEqual([]);
    }
    // the vault's audit: each signing failure as unavailable (the real cause), each replay as no_grant
    expect(await signAuditCodes(4)).toEqual(["unavailable", "no_grant", "unavailable", "no_grant"]);

    // a release naming the same items: approved as any release, refused by the vault with no value (D14, D19)
    for (const mapping of [
      [{ name: "SSH_KEY", ref: ED_REF, field: "private key" }],
      [{ name: "SSH_KEY", ref: HYBRID_REF, field: "ssh-private-key" }],
    ] satisfies MappingEntry[][]) {
      const run = dev.mainScenario(mapping);
      const created = await dev.approvals(run);
      expect(created).toMatchObject({ status: 200, body: { status: "pending" } });
      const id = created.body.approvalId as string;
      const poll = dev.get(id, 20_000);
      expect((await approveOnSite(alice, id)).status).toBe(200);
      expect(await poll).toMatchObject({ status: 200, body: { status: "approved" } });
      await tapReset();
      const released = await dev.release(id, run.requestDigest);
      expect(released, mapping[0]!.ref).toEqual({ status: 200, body: { ok: false, code: "unavailable", retryAfterSeconds: 30 } });
      // the refusal came after the verify and one read of that very item (the release mapper refusing its SSH field),
      // not from a config fault, a timeout or the verifier (sec-p9 L4)
      expect(itemFetches(await tapLog()), mapping[0]!.ref).toEqual([{ method: "GET", path: `/v1/vaults/${SEED.vaultId}/items/${mapping[0]!.ref}`, status: 200 }]);
      expect(await userRows<{ releasedAt: number | null }>(alice, "grant", "approvalId = ?", id), mapping[0]!.ref).toEqual([expect.objectContaining({ releasedAt: expect.any(Number) })]);
      for (const s of ["PRIVATE KEY", "values", "b3BlbnNzaC1rZXktdjE"]) expect(released.text, s).not.toContain(s);
    }
  });

  it("a sign request whose bytes are not the approval's spends no grant and reads no key", async () => {
    await enableSigning();
    const alice = await owner("pp-sign-digest-alice");
    const dev = await chainDevice();
    await enrolDevice(alice, dev);
    const { wire } = await loginWire({ entryRef: ED_REF });
    const { approvalId, requestDigest } = await askAndApprove(alice, dev, wire);
    await tapReset();
    const { wire: other } = await loginWire({ entryRef: ED_REF, user: "another-user" });
    // the approval's digest with other bytes (refused by verifyDeviceSign before the owner), and other bytes with their own digest
    expect(await dev.signRequest(approvalId, requestDigest, other)).toEqual({ status: 200, body: { ok: false, code: "no_grant" } });
    expect(await dev.signRequest(approvalId, await dev.signDigest(other), other)).toEqual({ status: 200, body: { ok: false, code: "no_grant" } });
    expect(itemFetches(await tapLog())).toEqual([]);
    expect(await consumed(alice, approvalId)).toBe(false);
    // the approved request still reaches the vault's key read and spends the grant there; this vault cannot sign
    // (no D20), and with the grant spent the answer is the final no_grant (P17), audited as unavailable
    expect(await dev.signRequest(approvalId, requestDigest, wire)).toEqual({ status: 200, body: { ok: false, code: "no_grant" } });
    expect(itemFetches(await tapLog())).toEqual([{ method: "GET", path: `/v1/vaults/${SEED.vaultId}/items/${ED_REF}`, status: 200 }]);
    expect(await consumed(alice, approvalId)).toBe(true);
    expect(await signAuditCodes(3)).toEqual(["no_grant", "no_grant", "unavailable"]);
  });
});
