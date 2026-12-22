// SPDX-License-Identifier: BUSL-1.1
/**
 * Plan P6: the UserDO's signing half, `createSignApproval` (`approvals/sign`)
 * and `deviceSign` (for `verifyDeviceSign`, P9), in workerd over real
 * Durable Object SQLite storage (SB7, SB16, SB16a, SB17, SB17a, SB18, SB20,
 * SB22; D8, D10-D16, D18).
 */
import { b64urlEncode, deviceIdOf, LIMITS, PP_DEPLOYMENT, PP_SIGN_CAPABILITY, q, SSH_SIGN_TARGET_KIND, type DirectoryUser } from "@papers-please/contract";
import { afterEach, describe, expect, it, vi } from "vitest";
import { nextDeadline, rowById, SIGN_MESSAGE_RETENTION_MS, signDeviceOf, tidy, writeSignMessage } from "../../src/user/approvals";
import { applyDecision } from "../../src/user/decide-service";
import { approvalsRpc } from "../../src/user/create-service";
import { createDeviceApproval, deviceCancelApproval, deviceGetApproval, deviceRelease, revokeOwnDevice, type DeviceServiceDeps, type DeviceTenantPort, type VerifiedDeviceCall } from "../../src/user/device-service";
import { createSignApproval, deviceSign, noteSignKeyLabel, signCeilingsOf, signServiceRpc, type CreateSignApprovalArgs, type DeviceSignArgs } from "../../src/user/sign-service";
import { signKeyLabelOf, storeEntryLabels, storeSignKeyLabel } from "../../src/user/entry-labels";
import { ensureUserSchema } from "../../src/storage/migrate";
import { insertDevice, revokeDevice, type NewDevice } from "../../src/user/devices";
import { listHistory } from "../../src/user/history";
import type { UserState } from "../../src/user/state";
import { DEFAULT_POLICY, type TenantPolicy } from "../../src/tenant/policy";
import { listStanding, standingOffer } from "../../src/user/standing";
import { ref12Sync } from "../../src/util/lp";
import { APPROVER, enrolled, fakePush, HOST, recordingPort, T0 } from "./approval-fixtures";
import { inUserDo, testClock, testEnv, type TestClock } from "./support";
import { runUserAlarm } from "../../src/user/alarm";
import { configuredRaw, deviceMatcher, makeRow } from "./standing-fixtures";
import { COMMIT, digestOf, edKey, hashOnlyWire, loginWire, signBody, SIGNING_SEED, sshsigWire, type Wire } from "../support/ssh-sign";

// ---------------------------------------------------------------------------
// Fixtures

const clock = (): TestClock => testClock(T0);
const CREATOR = ref12Sync("Y3JlZC0x");

interface Key {
  deviceId: string;
  publicKey: string;
}

async function newKey(): Promise<Key> {
  const kp = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])) as CryptoKeyPair;
  const point = new Uint8Array((await crypto.subtle.exportKey("raw", kp.publicKey)) as ArrayBuffer);
  return { deviceId: await deviceIdOf(point), publicKey: b64urlEncode(point) };
}

const newNonce = (): string => b64urlEncode(crypto.getRandomValues(new Uint8Array(16)));

function seedDevice(s: UserState, key: Key, o: Partial<NewDevice> = {}): void {
  const r = insertDevice(s, {
    deviceId: key.deviceId,
    publicKey: key.publicKey,
    name: "laptop-name-marker",
    assurance: "enclave-app-bound",
    platform: "macos",
    assertionRef: "Y3JlZC0x",
    expiryDays: null,
    allowedRefs: ["*"],
    ...o,
  });
  if (!r.ok) throw new Error(r.code);
}

function verified(s: UserState, key: Key): VerifiedDeviceCall {
  return { keyid: key.deviceId, nonce: newNonce(), created: Math.floor(s.now() / 1000) };
}

type SignSection = TenantPolicy["sign"];
type StandingSection = TenantPolicy["standing"];

/** The default policy with signing on (and `sign`/`standing` overrides). */
function policyWith(sign: Partial<SignSection> = {}, standing: Partial<StandingSection> | null = null): TenantPolicy {
  const p = structuredClone(DEFAULT_POLICY) as TenantPolicy;
  return {
    ...p,
    version: 1,
    sign: { ...p.sign, enabled: true, ...sign },
    ...(standing !== null ? { standing: { ...p.standing, enabled: true, minAssurance: "tpm", ...standing } } : {}),
  } as TenantPolicy;
}

function createArgs(s: UserState, key: Key, body: unknown, o: Partial<CreateSignApprovalArgs> = {}): CreateSignApprovalArgs {
  return {
    verified: verified(s, key),
    body,
    tenant: { slug: "acme", host: HOST },
    policy: policyWith(),
    approver: APPROVER as DirectoryUser,
    approverStale: false,
    ...o,
  };
}

function deps(): DeviceServiceDeps {
  return { fetch: fakePush().fetch, auditPort: recordingPort() };
}

function captureLog(): string[] {
  const lines: string[] = [];
  vi.spyOn(console, "log").mockImplementation((...a: unknown[]) => {
    lines.push(a.map(String).join(" "));
  });
  return lines;
}

afterEach(() => {
  vi.restoreAllMocks();
});

const ACTOR = { issuer: "https://idp.example.test", subject: "owner" };

/** The owner approves (or denies) `approvalId` with a fresh passkey assertion. */
function decide(s: UserState, approvalId: string, outcome: "approved" | "denied" = "approved") {
  return applyDecision(
    s,
    {
      approvalId,
      actorUserId: s.who.userId,
      decision: { outcome, actor: ACTOR, assurance: { method: "passkey", userVerified: true, authTime: Math.floor(s.now() / 1000) }, evidence: { credentialRef: "abcdefabcdef" } },
    },
    deps(),
  );
}

/** A sign standing row for `key`'s device: a login to `destination` (direct), or git in `root`. */
function signMatcher(deviceId: string, fingerprint: string, o: { destination?: string; user?: string; hops?: string[]; repo?: { root: string; origin?: string } } = {}) {
  if (o.repo !== undefined) return { callerKind: "sign", deviceId, entryRef: "ssh-key-ref", keyFingerprint: fingerprint, purpose: "sshsig", sshsig: { namespace: "git", repo: o.repo } };
  return { callerKind: "sign", deviceId, entryRef: "ssh-key-ref", keyFingerprint: fingerprint, purpose: "login", login: { user: o.user ?? "git-user-marker", destinations: [o.destination!], hops: o.hops ?? [] } };
}

const SIGN_CEIL = { maxDays: 90, minNotify: "history", usesPerHour: 3600 } as const;

async function signRow(s: UserState, matcher: Record<string, unknown>, limits: Record<string, unknown> = {}, ceilings = SIGN_CEIL) {
  return makeRow(s, configuredRaw(matcher, { usesPerHour: 10, notify: "history", ...limits }), { credentialRef: CREATOR, ceilings });
}

const usesOf = (s: UserState, standingId: string): number => s.storage.sql.exec<{ uses: number }>("SELECT uses FROM standing WHERE standingId = ?", standingId).one().uses;
const created = (s: UserState): number =>
  s.storage.sql.exec("SELECT name FROM sqlite_master WHERE name = 'counter'").toArray().length === 0
    ? 0
    : s.storage.sql.exec<{ n: number | null }>(`SELECT SUM(count) AS n FROM counter WHERE scope = '["created"]'`).one().n ?? 0;
const approvalCount = (s: UserState): number =>
  s.storage.sql.exec("SELECT name FROM sqlite_master WHERE name = 'approval'").toArray().length === 0 ? 0 : s.storage.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM approval").one().n;
const refusedLines = (lines: string[]) => lines.filter((l) => l.includes(`"event":"device.refused"`)).map((l) => JSON.parse(l.slice(l.indexOf("{"))) as Record<string, unknown>);

/** Every value of every column of every table, as text. */
function dumpAll(s: UserState): string {
  const tables = s.storage.sql.exec<{ name: string }>("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '_cf_%'").toArray();
  return JSON.stringify(tables.map((t) => s.storage.sql.exec(`SELECT * FROM "${t.name}"`).toArray()));
}

/** Every `table.column` with a cell whose text contains `marker`. */
function cellsContaining(s: UserState, marker: string): string[] {
  const tables = s.storage.sql.exec<{ name: string }>("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '_cf_%'").toArray();
  const out = new Set<string>();
  for (const t of tables) {
    for (const row of s.storage.sql.exec(`SELECT * FROM "${t.name}"`).toArray()) {
      for (const [col, v] of Object.entries(row)) if (v !== null && String(v).includes(marker)) out.add(`${t.name}.${col}`);
    }
  }
  return [...out].sort();
}

const signMessageOf = (s: UserState, approvalId: string): unknown =>
  s.storage.sql.exec<{ signMessage: string | null }>("SELECT signMessage FROM approval WHERE approvalId = ?", approvalId).one().signMessage;
/** The three message columns of a row, as stored. */
const messageColumnsOf = (s: UserState, approvalId: string) =>
  s.storage.sql.exec("SELECT signMessage, signMessageLength, signMessageEncoding FROM approval WHERE approvalId = ?", approvalId).one();

async function setup(s: UserState, o: Partial<NewDevice> = {}): Promise<Key> {
  await enrolled(s);
  const key = await newKey();
  seedDevice(s, key, o);
  return key;
}

/** A pending (or, with `approve`, approved) login approval; returns its id and the request. */
async function pendingLogin(s: UserState, key: Key, o: Parameters<typeof loginWire>[0] = {}, approve = false): Promise<{ approvalId: string; wire: Wire; requestDigest: string }> {
  const { wire } = await loginWire(o);
  const body = await signBody(key.deviceId, wire);
  const r = await createSignApproval(s, createArgs(s, key, body), deps());
  if ((r as { status?: string }).status !== "pending") throw new Error(JSON.stringify(r));
  const approvalId = (r as { approvalId: string }).approvalId;
  if (approve) expect(decide(s, approvalId)).toMatchObject({ ok: true, state: "approved" });
  return { approvalId, wire, requestDigest: body.requestDigest };
}

/** `deviceSign`'s body: the exact bytes as canonical base64url. */
function signCallBody(approvalId: string, requestDigest: string, wire: Wire): string {
  return b64urlEncode(new TextEncoder().encode(JSON.stringify({ approvalId, requestDigest, sign: wire })));
}

function signArgs(s: UserState, key: Key, body: string, o: Partial<DeviceSignArgs> = {}): DeviceSignArgs {
  return { verified: verified(s, key), body, policy: policyWith(), verifier: "vault-test", ...o };
}

// ---------------------------------------------------------------------------
// createSignApproval

describe("createSignApproval: a valid request (SB7, SB16, SB16a)", () => {
  it("a direct login creates a pending ssh-sign approval with the SB16 mapping and stored facts", async () => {
    await inUserDo(
      async (s) => {
        const key = await setup(s);
        const { wire, hosts } = await loginWire({ entryVersion: "v2" });
        const body = await signBody(key.deviceId, wire);
        const r = await createSignApproval(s, createArgs(s, key, body), deps());
        expect(r).toMatchObject({ status: "pending", tier: 2, notified: 1 });
        const id = (r as { approvalId: string }).approvalId;
        const signer = await edKey(SIGNING_SEED);
        expect((r as { action: string }).action).toBe(`Sign an SSH login to ${hosts[0]!.fingerprint} on laptop-name-marker`);
        const rec = rowById(s.storage.sql, id)!;
        expect(rec).toMatchObject({
          deployment: PP_DEPLOYMENT,
          provider: "pp",
          capability: PP_SIGN_CAPABILITY,
          targetKind: SSH_SIGN_TARGET_KIND,
          targetValue: signer.fingerprint,
          principal: key.deviceId,
          requestDigest: body.requestDigest,
          tier: 2,
          minTier: 2,
          grantSpec: { mode: "once" },
          state: "pending",
        });
        expect(rec.release).toBeUndefined();
        expect(rec.signRequest).toEqual({
          entryRef: "ssh-key-ref",
          entryVersion: "v2",
          publicKey: wire.publicKey,
          key: { fingerprint: signer.fingerprint, type: "ssh-ed25519" },
          algorithm: "ssh-ed25519",
          purpose: "login",
          login: { user: "git-user-marker", method: "publickey-hostbound-v00@openssh.com", destination: { fingerprint: hosts[0]!.fingerprint, type: "ssh-ed25519" }, hops: [], forwarded: false },
        });
        expect(signDeviceOf(s.storage.sql, id)).toBe(key.deviceId);
        // the owner's view carries the sign part for the page
        const view = await approvalsRpc(s).viewApproval(id);
        expect(view?.sign).toEqual(rec.signRequest);
      },
      { clock: clock() },
    );
  });

  it("no data, message or bind signature is in any column of any table, and no user name reaches history, the outbox or a log line", async () => {
    await inUserDo(
      async (s, t) => {
        const lines = captureLog();
        const key = await setup(s);
        const { wire } = await loginWire({ binds: 2 });
        await createSignApproval(s, createArgs(s, key, await signBody(key.deviceId, wire)), deps());
        const { wire: git } = await sshsigWire({ repo: { root: "/home/u/repo-marker", origin: "git@example.invalid:o/r.git" } });
        await createSignApproval(s, createArgs(s, key, await signBody(key.deviceId, git)), deps());
        const all = dumpAll(s);
        expect(all).not.toContain(wire.data);
        for (const b of wire.login.binds) expect(all).not.toContain(b.signature);
        expect(all).not.toContain(git.data);
        expect(all).not.toContain(git.sshsig.message);
        await t.settle();
        // the message body is kept in one cell only: approval.signMessage, for the page (SR-D24); never in signRequest
        expect(cellsContaining(s, "body-marker")).toEqual(["approval.signMessage"]);
        // history, the outbox and the AUDIT lines carry no content of a signing request
        const history = JSON.stringify(s.storage.sql.exec("SELECT * FROM history").toArray()) + JSON.stringify(s.storage.sql.exec("SELECT * FROM audit_outbox").toArray());
        for (const marker of ["git-user-marker", "repo-marker", "message-line-marker", "author-marker", "laptop-name-marker"]) {
          expect(history, marker).not.toContain(marker);
          expect(lines.join("\n"), marker).not.toContain(marker);
        }
      },
      { clock: clock() },
    );
  });

  it("an sshsig request stores its namespace, hash, message digest, git kind and the repo (origin only when sent)", async () => {
    await inUserDo(
      async (s) => {
        const key = await setup(s);
        const digest = Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", COMMIT)), (b) => b.toString(16).padStart(2, "0")).join("");
        const { wire: a } = await sshsigWire({ repo: { root: "/home/u/repo-marker" } });
        const r1 = await createSignApproval(s, createArgs(s, key, await signBody(key.deviceId, a)), deps());
        const rec1 = rowById(s.storage.sql, (r1 as { approvalId: string }).approvalId)!;
        expect(rec1.signRequest?.sshsig).toEqual({
          namespace: "git",
          hashAlgorithm: "sha512",
          messageDigest: digest,
          repo: { root: "/home/u/repo-marker" },
          git: { kind: "commit", author: "Author Marker <author-marker@example.invalid>", firstLine: "message-line-marker", parents: ["a".repeat(40)] },
        });
        expect(Object.hasOwn((rec1.signRequest!.sshsig as { repo?: object }).repo!, "origin")).toBe(false);
        const { wire: b } = await sshsigWire({ repo: { root: "/home/u/repo-marker", origin: "git@example.invalid:o/r.git" } });
        const r2 = await createSignApproval(s, createArgs(s, key, await signBody(key.deviceId, b)), deps());
        expect((rowById(s.storage.sql, (r2 as { approvalId: string }).approvalId)!.signRequest?.sshsig as { repo?: object } | undefined)?.repo).toEqual({ root: "/home/u/repo-marker", origin: "git@example.invalid:o/r.git" });
        // another namespace, no repo: still a one-off approval
        const { wire: c } = await sshsigWire({ namespace: "file", message: new TextEncoder().encode("hello\n") });
        const r3 = await createSignApproval(s, createArgs(s, key, await signBody(key.deviceId, c)), deps());
        expect(rowById(s.storage.sql, (r3 as { approvalId: string }).approvalId)!.signRequest?.sshsig).toMatchObject({ namespace: "file", git: null });
      },
      { clock: clock() },
    );
  });

  it("an idempotent retry of the same request returns the open approval", async () => {
    await inUserDo(
      async (s) => {
        const key = await setup(s);
        const { wire } = await loginWire();
        const body = await signBody(key.deviceId, wire);
        const r1 = await createSignApproval(s, createArgs(s, key, body), deps());
        const r2 = await createSignApproval(s, createArgs(s, key, body), deps());
        expect((r2 as { approvalId: string }).approvalId).toBe((r1 as { approvalId: string }).approvalId);
        expect(approvalCount(s)).toBe(1);
      },
      { clock: clock() },
    );
  });
});

describe("createSignApproval: the commit or tag message (SR-D24)", () => {
  const enc = (x: string) => new TextEncoder().encode(x);
  const TAG = enc(`object ${"b".repeat(40)}\ntype commit\ntag v1.2.3\ntagger T <t@example.invalid> 1765900000 +1100\n\nRelease <b>1.2.3</b>\n\nnotes-marker\n`);

  it("a git commit stores its full message in signMessage inside the insert transaction (present when the push goes); the facts are unchanged", async () => {
    await inUserDo(
      async (s) => {
        const key = await setup(s);
        const { wire } = await sshsigWire({ repo: { root: "/home/u/repo-marker" } });
        const body = await signBody(key.deviceId, wire);
        // the push is the first thing after the commit that could let the page load: the message is already there
        const push = fakePush();
        const atPush: unknown[] = [];
        const fetch = async (r: Request) => {
          atPush.push(s.storage.sql.exec<{ signMessage: string | null }>("SELECT signMessage FROM approval").toArray().map((x) => x.signMessage));
          return push.fetch(r);
        };
        const r = await createSignApproval(s, createArgs(s, key, body), { fetch, auditPort: recordingPort() });
        expect(r).toMatchObject({ status: "pending", notified: 1 });
        const id = (r as { approvalId: string }).approvalId;
        expect(atPush).toEqual([["message-line-marker\n\nbody-marker"]]);
        expect(signMessageOf(s, id)).toBe("message-line-marker\n\nbody-marker");
        const rec = rowById(s.storage.sql, id)!;
        expect(rec.signMessage).toEqual({ text: "message-line-marker\n\nbody-marker", length: 32, utf8: true });
        expect(messageColumnsOf(s, id)).toEqual({ signMessage: "message-line-marker\n\nbody-marker", signMessageLength: 32, signMessageEncoding: null });
        // the stored facts are exactly as before (no message in them)
        expect(JSON.stringify(rec.signRequest)).not.toContain("body-marker");
        expect(rec.signRequest?.sshsig).toMatchObject({ git: { kind: "commit", firstLine: "message-line-marker" } });
        // the owner's view carries it for the page
        const view = await approvalsRpc(s).viewApproval(id);
        expect(view?.signMessage).toEqual({ text: "message-line-marker\n\nbody-marker", length: 32, utf8: true });
        // an idempotent retry returns the open approval, the message unchanged
        const again = await createSignApproval(s, createArgs(s, key, body), deps());
        expect((again as { approvalId: string }).approvalId).toBe(id);
        expect(signMessageOf(s, id)).toBe("message-line-marker\n\nbody-marker");
      },
      { clock: clock() },
    );
  });

  it("a git tag stores its message; an empty commit message stores the empty string; git data that is neither stores NULL", async () => {
    await inUserDo(
      async (s) => {
        const key = await setup(s);
        const { wire: tag } = await sshsigWire({ message: TAG });
        const t = (await createSignApproval(s, createArgs(s, key, await signBody(key.deviceId, tag)), deps())) as { approvalId: string };
        expect(signMessageOf(s, t.approvalId)).toBe("Release <b>1.2.3</b>\n\nnotes-marker");
        const empty = enc(`tree ${"4b825dc642cb6eb9a060e54bf8d69288fbee4904"}\nauthor A <a@example.invalid> 1 +0000\ncommitter A <a@example.invalid> 1 +0000\n\n`);
        const { wire: e } = await sshsigWire({ message: empty });
        const c = (await createSignApproval(s, createArgs(s, key, await signBody(key.deviceId, e)), deps())) as { approvalId: string };
        expect(signMessageOf(s, c.approvalId)).toBe("");
        expect(rowById(s.storage.sql, c.approvalId)!.signMessage).toEqual({ text: "", length: 0, utf8: true });

        // git data that is no commit or tag: no git details, so no message
        const { wire: b } = await sshsigWire({ message: enc("hello\n\nworld\n") });
        const blob = (await createSignApproval(s, createArgs(s, key, await signBody(key.deviceId, b)), deps())) as { approvalId: string };
        expect(rowById(s.storage.sql, blob.approvalId)!.signRequest?.sshsig).toMatchObject({ namespace: "git", git: null });
        expect(signMessageOf(s, blob.approvalId)).toBeNull();
      },
      { clock: clock() },
    );
  });

  it("a long message is stored cut, with its full length; a non-UTF-8 encoding header is stored as 'other'; signature armor is kept (SR-D35)", async () => {
    await inUserDo(
      async (s) => {
        const key = await setup(s);
        // a long message is stored cut, with its full length; a non-UTF-8 encoding header is stored as 'other'
        const long = enc(`tree ${"4b825dc642cb6eb9a060e54bf8d69288fbee4904"}\nauthor A <a@example.invalid> 1 +0000\ncommitter A <a@example.invalid> 1 +0000\nencoding UTF-7\n\n${"y".repeat(4500)}\nRelease-As: 99.0.0\n`);
        const { wire: l } = await sshsigWire({ message: long });
        const lg = (await createSignApproval(s, createArgs(s, key, await signBody(key.deviceId, l)), deps())) as { approvalId: string };
        expect(messageColumnsOf(s, lg.approvalId)).toEqual({ signMessage: "y".repeat(3999) + "…", signMessageLength: 4519, signMessageEncoding: "other" });
        expect(rowById(s.storage.sql, lg.approvalId)!.signMessage).toEqual({ text: "y".repeat(3999) + "…", length: 4519, utf8: false });
        const armored = enc(`tree ${"4b825dc642cb6eb9a060e54bf8d69288fbee4904"}\nauthor A <a@example.invalid> 1 +0000\ncommitter A <a@example.invalid> 1 +0000\n\nFix typo\n\n-----BEGIN SSH SIGNATURE-----\narmor-marker\n-----END SSH SIGNATURE-----\n`);
        const { wire: a } = await sshsigWire({ message: armored });
        const ar = (await createSignApproval(s, createArgs(s, key, await signBody(key.deviceId, a)), deps())) as { approvalId: string };
        expect(signMessageOf(s, ar.approvalId)).toBe("Fix typo\n\n-----BEGIN SSH SIGNATURE-----\narmor-marker\n-----END SSH SIGNATURE-----");
      },
      { clock: clock() },
    );
  });

  it("a login, a hash-only SSHSIG and another namespace (even over a commit) store NULL", async () => {
    await inUserDo(
      async (s) => {
        const key = await setup(s);
        const { approvalId: login } = await pendingLogin(s, key);
        const { wire: h } = await hashOnlyWire();
        const hashOnly = (await createSignApproval(s, createArgs(s, key, await signBody(key.deviceId, h)), deps())) as { approvalId: string };
        const { wire: f } = await sshsigWire({ namespace: "file", message: COMMIT });
        const file = (await createSignApproval(s, createArgs(s, key, await signBody(key.deviceId, f)), deps())) as { approvalId: string };
        for (const id of [login, hashOnly.approvalId, file.approvalId]) {
          expect(signMessageOf(s, id), id).toBeNull();
          expect(rowById(s.storage.sql, id)!.signMessage, id).toBeUndefined();
          expect(Object.hasOwn((await approvalsRpc(s).viewApproval(id))!, "signMessage"), id).toBe(false);
        }
      },
      { clock: clock() },
    );
  });

  it("a git standing row's auto-approval stores the message too", async () => {
    await inUserDo(
      async (s) => {
        const key = await setup(s);
        const signer = await edKey(SIGNING_SEED);
        await signRow(s, signMatcher(key.deviceId, signer.fingerprint, { repo: { root: "/home/u/repo-marker" } }));
        const { wire } = await sshsigWire({ repo: { root: "/home/u/repo-marker" } });
        const r = (await createSignApproval(s, createArgs(s, key, await signBody(key.deviceId, wire), { policy: policyWith({}, {}) }), deps())) as { approvalId: string };
        expect(rowById(s.storage.sql, r.approvalId)!.state).toBe("approved");
        expect(signMessageOf(s, r.approvalId)).toBe("message-line-marker\n\nbody-marker");
      },
      { clock: clock() },
    );
  });

  it("a stored message reads only on a git signing row, as text within 4000 units: anything else is damage (unavailable)", async () => {
    await inUserDo(
      async (s) => {
        const key = await setup(s);
        const { approvalId: login } = await pendingLogin(s, key);
        const { wire } = await sshsigWire();
        const git = (await createSignApproval(s, createArgs(s, key, await signBody(key.deviceId, wire)), deps())) as { approvalId: string };
        const sql = s.storage.sql;
        sql.exec("UPDATE approval SET signMessage = 'x', signMessageLength = 1 WHERE approvalId = ?", login);
        expect(() => rowById(sql, login)).toThrow(/unavailable/);
        const set = (m: unknown, n: unknown, e: unknown = null) => sql.exec("UPDATE approval SET signMessage = ?, signMessageLength = ?, signMessageEncoding = ? WHERE approvalId = ?", m as SqlStorageValue, n as SqlStorageValue, e as SqlStorageValue, git.approvalId);
        const bad: Array<[string, unknown, unknown, unknown?]> = [
          ["over 4000 units", "y".repeat(4001), 4001],
          ["a BLOB", Uint8Array.of(0x79).buffer, 1],
          ["no length", "y", null],
          ["a length that is not the text's", "y", 2],
          ["a cut length with a longer text", "y".repeat(4000), 3999],
          ["a negative length", "", -1],
          ["a length without a message", null, 3],
          ["an encoding without a message", null, null, "other"],
        ];
        for (const [name, m, n, e] of bad) {
          set(m, n, e ?? null);
          expect(() => rowById(sql, git.approvalId), name).toThrow(/unavailable/);
        }
        expect(() => sql.exec("UPDATE approval SET signMessageEncoding = 'utf-7' WHERE approvalId = ?", git.approvalId)).toThrow(/CHECK constraint failed/);
        set("y".repeat(3999) + "…", 9000, "other");
        expect(rowById(sql, git.approvalId)!.signMessage).toEqual({ text: "y".repeat(3999) + "…", length: 9000, utf8: false });
        set("y".repeat(4000), 4000);
        expect(rowById(sql, git.approvalId)!.signMessage).toEqual({ text: "y".repeat(4000), length: 4000, utf8: true });
      },
      { clock: clock() },
    );
  });

  it("the message, its length and its encoding flag are nulled 30 days after the approval ends; the row and its facts stay (SR-D35)", async () => {
    await inUserDo(
      async (s, t) => {
        const key = await setup(s);
        const { wire } = await sshsigWire();
        const pending = (await createSignApproval(s, createArgs(s, key, await signBody(key.deviceId, wire)), deps())) as { approvalId: string };
        const { wire: tag } = await sshsigWire({ message: new TextEncoder().encode(`object ${"b".repeat(40)}\ntype commit\ntag v1\ntagger T <t@example.invalid> 1 +0000\n\nnotes\n`) });
        const decided = (await createSignApproval(s, createArgs(s, key, await signBody(key.deviceId, tag)), deps())) as { approvalId: string };
        expect(decide(s, decided.approvalId)).toMatchObject({ ok: true, state: "approved" });
        const sql = s.storage.sql;
        const decidedAt = rowById(sql, decided.approvalId)!.decidedAt!;
        const facts = JSON.stringify(rowById(sql, decided.approvalId)!.signRequest);
        const YEAR = 365 * 86_400_000;
        expect(SIGN_MESSAGE_RETENTION_MS).toBe(30 * 86_400_000);
        // the alarm wakes for it, even with the row retention unknown
        expect(nextDeadline(sql, null)).toBeLessThanOrEqual(decidedAt + SIGN_MESSAGE_RETENTION_MS);
        tidy(sql, decidedAt + SIGN_MESSAGE_RETENTION_MS - 1, YEAR);
        expect(signMessageOf(s, decided.approvalId)).toBe("notes");
        tidy(sql, decidedAt + SIGN_MESSAGE_RETENTION_MS, YEAR);
        expect(messageColumnsOf(s, decided.approvalId)).toEqual({ signMessage: null, signMessageLength: null, signMessageEncoding: null });
        const after = rowById(sql, decided.approvalId)!;
        expect(after.state).toBe("approved");
        expect(JSON.stringify(after.signRequest)).toBe(facts);
        expect(after.signMessage).toBeUndefined();
        // a pending approval keeps its message however old (it ends first, then 30 days run)
        expect(signMessageOf(s, pending.approvalId)).toBe("message-line-marker\n\nbody-marker");
        // even a retention that does not validate (tidy refuses to delete) still purges the message
        sql.exec("UPDATE approval SET signMessage = 'x', signMessageLength = 1 WHERE approvalId = ?", decided.approvalId);
        expect(() => tidy(sql, decidedAt + SIGN_MESSAGE_RETENTION_MS, 0)).toThrow();
        expect(signMessageOf(s, decided.approvalId)).toBeNull();
        void t;
      },
      { clock: clock() },
    );
  });

  it("the alarm purges the message at 30 days even when the deployment's approval retention does not validate (SR-D35)", async () => {
    const c = clock();
    await inUserDo(
      async (s) => {
        const key = await setup(s);
        const { wire } = await sshsigWire();
        const r = (await createSignApproval(s, createArgs(s, key, await signBody(key.deviceId, wire)), deps())) as { approvalId: string };
        expect(decide(s, r.approvalId)).toMatchObject({ ok: true, state: "approved" });
        const decidedAt = rowById(s.storage.sql, r.approvalId)!.decidedAt!;
        c.advance(decidedAt + SIGN_MESSAGE_RETENTION_MS - s.now() - 1);
        await runUserAlarm(s, deps());
        expect(signMessageOf(s, r.approvalId)).not.toBeNull();
        c.advance(1);
        await runUserAlarm(s, deps());
        expect(messageColumnsOf(s, r.approvalId)).toEqual({ signMessage: null, signMessageLength: null, signMessageEncoding: null });
        // the row stays: a retention config failure deletes nothing
        expect(rowById(s.storage.sql, r.approvalId)!.state).toBe("approved");
      },
      { clock: c, env: testEnv({ APPROVAL_RETENTION_DAYS: "not-a-number" } as never) },
    );
  });

  it("writeSignMessage writes only once, only on a git signing row, only a message gitMessageText can return", async () => {
    await inUserDo(
      async (s) => {
        const key = await setup(s);
        const { approvalId: login } = await pendingLogin(s, key);
        const { wire } = await sshsigWire();
        const git = (await createSignApproval(s, createArgs(s, key, await signBody(key.deviceId, wire)), deps())) as { approvalId: string };
        const sql = s.storage.sql;
        const m = (text: unknown, length: unknown = typeof text === "string" ? text.length : 0, utf8: unknown = true, cut: unknown = (length as number) > 4000) => ({ text, length, utf8, cut }) as never;
        expect(() => writeSignMessage(sql, login, m("x"))).toThrow(/invalid_request/);
        expect(() => writeSignMessage(sql, git.approvalId, m("again"))).toThrow(/invalid_request/);
        sql.exec("UPDATE approval SET signMessage = NULL, signMessageLength = NULL WHERE approvalId = ?", git.approvalId);
        for (const [name, v] of [
          ["over 4000", m("y".repeat(4001))],
          ["not text", m(7, 1)],
          ["a length not the text's", m("y", 2)],
          ["a cut flag that disagrees", m("y", 1, true, true)],
          ["utf8 not a boolean", m("y", 1, "yes")],
          ["not an object", "y"],
        ] as const) {
          expect(() => writeSignMessage(sql, git.approvalId, v as never), name).toThrow(/invalid_request/);
        }
        expect(() => writeSignMessage(sql, "no-such-approval", m("x"))).toThrow(/invalid_request/);
        writeSignMessage(sql, git.approvalId, m("ok", 2, false));
        expect(messageColumnsOf(s, git.approvalId)).toEqual({ signMessage: "ok", signMessageLength: 2, signMessageEncoding: "other" });
      },
      { clock: clock() },
    );
  });
});

describe("a stored signing row reads only whole (SB16, fail closed)", () => {
  it("facts without the signing mapping, the mapping without facts, damaged facts or another key's fingerprint: unavailable", async () => {
    await inUserDo(
      async (s) => {
        const key = await setup(s);
        const sql = s.storage.sql;
        const damages: [string, (id: string) => void][] = [
          ["no facts", (id) => sql.exec("UPDATE approval SET signRequest = NULL WHERE approvalId = ?", id)],
          ["facts not JSON", (id) => sql.exec("UPDATE approval SET signRequest = '{' WHERE approvalId = ?", id)],
          ["facts with a member too many", (id) => sql.exec("UPDATE approval SET signRequest = json_set(signRequest, '$.extra', 1) WHERE approvalId = ?", id)],
          ["another fingerprint", (id) => sql.exec("UPDATE approval SET targetValue = ? WHERE approvalId = ?", "SHA256:" + "A".repeat(43), id)],
          ["another capability", (id) => sql.exec("UPDATE approval SET capability = 'pp:run' WHERE approvalId = ?", id)],
          ["another target kind", (id) => sql.exec("UPDATE approval SET targetKind = 'device' WHERE approvalId = ?", id)],
          ["another deployment", (id) => sql.exec("UPDATE approval SET deployment = 'gmail-test' WHERE approvalId = ?", id)],
        ];
        const { approvalId } = await pendingLogin(s, key);
        const COLS = "deployment, capability, targetKind, targetValue, signRequest";
        const intact = sql.exec<Record<string, string>>(`SELECT ${COLS} FROM approval WHERE approvalId = ?`, approvalId).one();
        for (const [name, damage] of damages) {
          expect(() => rowById(sql, approvalId), `intact before ${name}`).not.toThrow();
          damage(approvalId);
          expect(() => rowById(sql, approvalId), name).toThrow(/unavailable/);
          sql.exec(
            "UPDATE approval SET deployment = ?, capability = ?, targetKind = ?, targetValue = ?, signRequest = ? WHERE approvalId = ?",
            intact.deployment!,
            intact.capability!,
            intact.targetKind!,
            intact.targetValue!,
            intact.signRequest!,
            approvalId,
          );
        }
      },
      { clock: clock() },
    );
  });
});

describe("denying a signing approval (D64, D10)", () => {
  const stateOf = (s: UserState, id: string) => rowById(s.storage.sql, id)!.state;
  const ask = async (s: UserState, key: Key, entryRef: string, user = "git-user-marker") => {
    const r = await createSignApproval(s, createArgs(s, key, await signBody(key.deviceId, (await loginWire({ entryRef, user })).wire)), deps());
    return r as { status: string; approvalId: string };
  };

  it("cools down the device's entry: the next request for that entry (another digest) is held back, and its pending asks of that entry are cancelled", async () => {
    await inUserDo(
      async (s) => {
        const key = await setup(s);
        const a = await ask(s, key, "ssh-key-a");
        const sameEntry = await ask(s, key, "ssh-key-a", "another-user");
        const otherEntry = await ask(s, key, "ssh-key-b");
        expect([a.status, sameEntry.status, otherEntry.status]).toEqual(["pending", "pending", "pending"]);
        expect(decide(s, a.approvalId, "denied")).toMatchObject({ ok: true, state: "denied" });
        expect(stateOf(s, sameEntry.approvalId)).toBe("cancelled");
        expect(stateOf(s, otherEntry.approvalId)).toBe("pending");
        // a fresh request for the denied entry, with a digest of its own (its own sessionRef), is cooling down
        expect(await ask(s, key, "ssh-key-a", "third-user")).toMatchObject({ status: "cooling_down" });
      },
      { clock: clock() },
    );
  });

  it("sessionLockAfterDenials denials of distinct requests lock the device: every later ask is held back and a pending one is cancelled", async () => {
    await inUserDo(
      async (s) => {
        const key = await setup(s);
        const n = DEFAULT_POLICY.limits.sessionLockAfterDenials;
        expect(n).toBe(3);
        const first = await ask(s, key, "ssh-key-1");
        decide(s, first.approvalId, "denied");
        const second = await ask(s, key, "ssh-key-2");
        decide(s, second.approvalId, "denied");
        const waiting = await ask(s, key, "ssh-key-waiting");
        const third = await ask(s, key, "ssh-key-3");
        expect([waiting.status, third.status]).toEqual(["pending", "pending"]);
        decide(s, third.approvalId, "denied");
        // the locking decline cancels every pending ask of the device
        expect(stateOf(s, waiting.approvalId)).toBe("cancelled");
        expect(await ask(s, key, "ssh-key-4")).toMatchObject({ status: "session_locked" });
      },
      { clock: clock() },
    );
  });
});

describe("createSignApproval: refusals (D8, D18, SB7, PROTOCOL §13.10)", () => {
  it("signing disabled: refused policy, one device.refused line sign_disabled, nothing stored", async () => {
    await inUserDo(
      async (s, t) => {
        const lines = captureLog();
        const key = await setup(s);
        const { wire } = await loginWire();
        const r = await createSignApproval(s, createArgs(s, key, await signBody(key.deviceId, wire), { policy: policyWith({ enabled: false }) }), deps());
        expect(r).toEqual({ status: "refused", code: "policy" });
        expect(approvalCount(s)).toBe(0);
        await t.settle();
        expect(refusedLines(lines).map((l) => [l.refusal, l.code])).toEqual([["sign_disabled", "policy"]]);
      },
      { clock: clock() },
    );
  });

  it("an entry outside the device's allow-list: refused policy (allow_list), nothing stored; an allowed entry passes", async () => {
    await inUserDo(
      async (s, t) => {
        const lines = captureLog();
        const key = await setup(s, { allowedRefs: ["ssh-key-allowed"] });
        const { wire } = await loginWire();
        const r = await createSignApproval(s, createArgs(s, key, await signBody(key.deviceId, wire)), deps());
        expect(r).toEqual({ status: "refused", code: "policy" });
        expect(approvalCount(s)).toBe(0);
        await t.settle();
        expect(refusedLines(lines).map((l) => [l.refusal, l.code])).toEqual([["allow_list", "policy"]]);
        expect(lines.join("\n")).not.toContain("ssh-key-ref");
        const allowed = (await loginWire({ entryRef: "ssh-key-allowed" })).wire;
        expect(await createSignApproval(s, createArgs(s, key, await signBody(key.deviceId, allowed)), deps())).toMatchObject({ status: "pending" });
      },
      { clock: clock() },
    );
  });

  it("the device's assurance below sign.minAssurance: refused policy (assurance)", async () => {
    await inUserDo(
      async (s, t) => {
        const lines = captureLog();
        const key = await setup(s, { assurance: "tpm" });
        const { wire } = await loginWire();
        const r = await createSignApproval(s, createArgs(s, key, await signBody(key.deviceId, wire)), deps());
        expect(r).toEqual({ status: "refused", code: "policy" });
        await t.settle();
        expect(refusedLines(lines).map((l) => [l.refusal, l.code])).toEqual([["assurance", "policy"]]);
        // sign.minAssurance tpm lets it through
        const ok = await createSignApproval(s, createArgs(s, key, await signBody(key.deviceId, wire), { policy: policyWith({ minAssurance: "tpm" }) }), deps());
        expect(ok).toMatchObject({ status: "pending" });
      },
      { clock: clock() },
    );
  });

  it("an algorithm outside the tenant's list: algorithm_not_allowed (sign_algorithm)", async () => {
    await inUserDo(
      async (s, t) => {
        const lines = captureLog();
        const key = await setup(s);
        const { wire } = await loginWire();
        const r = await createSignApproval(s, createArgs(s, key, await signBody(key.deviceId, wire), { policy: policyWith({ algorithms: ["ssh-mldsa44-ed25519"] }) }), deps());
        expect(r).toEqual({ status: "refused", code: "algorithm_not_allowed" });
        await t.settle();
        expect(refusedLines(lines).map((l) => [l.refusal, l.code])).toEqual([["sign_algorithm", "algorithm_not_allowed"]]);
        expect(approvalCount(s)).toBe(0);
      },
      { clock: clock() },
    );
  });

  it("a forwarded login when the tenant does not allow forwarding: policy (sign_forwarded); a direct one passes", async () => {
    await inUserDo(
      async (s, t) => {
        const lines = captureLog();
        const key = await setup(s);
        const { wire } = await loginWire({ binds: 2 });
        const r = await createSignApproval(s, createArgs(s, key, await signBody(key.deviceId, wire), { policy: policyWith({ allowForwarded: false }) }), deps());
        expect(r).toEqual({ status: "refused", code: "policy" });
        await t.settle();
        expect(refusedLines(lines).map((l) => [l.refusal, l.code])).toEqual([["sign_forwarded", "policy"]]);
        const { wire: direct } = await loginWire();
        expect(await createSignApproval(s, createArgs(s, key, await signBody(key.deviceId, direct), { policy: policyWith({ allowForwarded: false }) }), deps())).toMatchObject({ status: "pending" });
      },
      { clock: clock() },
    );
  });

  it("a requestDigest that is not the request's: digest_mismatch (another device's digest included)", async () => {
    await inUserDo(
      async (s) => {
        const key = await setup(s);
        const other = await newKey();
        const { wire } = await loginWire();
        expect(await createSignApproval(s, createArgs(s, key, { sign: wire, requestDigest: "0".repeat(64) }), deps())).toEqual({ status: "refused", code: "digest_mismatch" });
        expect(await createSignApproval(s, createArgs(s, key, await signBody(other.deviceId, wire)), deps())).toEqual({ status: "refused", code: "digest_mismatch" });
        expect(approvalCount(s)).toBe(0);
      },
      { clock: clock() },
    );
  });

  it("bad_data: no bind, nine binds, a bind whose host signature does not verify, plain publickey through a hop, a URL origin with userinfo", async () => {
    await inUserDo(
      async (s) => {
        const key = await setup(s);
        const { wire } = await loginWire();
        const noBinds = { ...wire, login: { binds: [] } };
        const nine = { ...wire, login: { binds: Array.from({ length: 9 }, () => wire.login.binds[0]) } };
        const badSig = { ...wire, login: { binds: [{ ...wire.login.binds[0], signature: (await loginWire({ hostSeeds: [99] })).wire.login.binds[0].signature }] } };
        const { wire: plainForwarded } = await loginWire({ binds: 2, method: "publickey" });
        const { wire: userinfo } = await sshsigWire({ repo: { root: "/r", origin: "https://user:token-marker@example.invalid/r.git" } });
        for (const [name, w] of [
          ["no bind", noBinds],
          ["nine binds", nine],
          ["bad host signature", badSig],
          ["publickey through a hop", plainForwarded],
          ["userinfo origin", userinfo],
        ] as const) {
          const body = { sign: w, requestDigest: name === "no bind" || name === "nine binds" ? "0".repeat(64) : await digestOf(key.deviceId, w) };
          expect(await createSignApproval(s, createArgs(s, key, body), deps()), name).toEqual({ status: "refused", code: "bad_data" });
        }
        expect(approvalCount(s)).toBe(0);
      },
      { clock: clock() },
    );
  });

  it("invalid_request: a body member too many or missing, a sign that does not read, a digest of the wrong grammar", async () => {
    await inUserDo(
      async (s) => {
        const key = await setup(s);
        const { wire } = await loginWire();
        const body = await signBody(key.deviceId, wire);
        for (const b of [
          { ...body, extra: 1 },
          { sign: wire },
          { sign: { ...wire, extra: 1 }, requestDigest: body.requestDigest },
          { sign: "x", requestDigest: body.requestDigest },
          { sign: wire, requestDigest: body.requestDigest.toUpperCase() },
          null,
        ]) {
          expect(await createSignApproval(s, createArgs(s, key, b), deps())).toEqual({ status: "refused", code: "invalid_request" });
        }
      },
      { clock: clock() },
    );
  });

  it("the nonce and device steps come first: a replayed nonce is 401, a revoked device 403, before the body is read", async () => {
    await inUserDo(
      async (s) => {
        const key = await setup(s);
        const v = verified(s, key);
        expect(await createSignApproval(s, createArgs(s, key, null, { verified: v }), deps())).toEqual({ status: "refused", code: "invalid_request" });
        expect(await createSignApproval(s, createArgs(s, key, null, { verified: v }), deps())).toEqual({ http: 401, reason: "invalid_signature" });
        revokeDevice(s, key.deviceId);
        expect(await createSignApproval(s, createArgs(s, key, null), deps())).toEqual({ http: 403 });
      },
      { clock: clock() },
    );
  });

  it("a tenant policy whose sign section does not validate is unavailable (fail closed)", async () => {
    await inUserDo(
      async (s) => {
        const key = await setup(s);
        const { wire } = await loginWire();
        const p = policyWith({ usesPerHour: 0 });
        await expect(createSignApproval(s, createArgs(s, key, await signBody(key.deviceId, wire), { policy: p }), deps())).rejects.toThrow("papers-please: unavailable");
        expect(approvalCount(s)).toBe(0);
      },
      { clock: clock() },
    );
  });
});

// ---------------------------------------------------------------------------
// Standing approvals for signing

describe("createSignApproval: signing standing approvals (D10, D16, SB17, SB20)", () => {
  it("a matching login row auto-approves (pending, notified 0; approved), counts one use, and nothing toward the human limits", async () => {
    await inUserDo(
      async (s) => {
        const key = await setup(s);
        const { hosts } = await loginWire();
        const signer = await edKey(SIGNING_SEED);
        const row = await signRow(s, signMatcher(key.deviceId, signer.fingerprint, { destination: hosts[0]!.fingerprint }));
        const { wire } = await loginWire();
        const r = await createSignApproval(s, createArgs(s, key, await signBody(key.deviceId, wire), { policy: policyWith({}, {}) }), deps());
        expect(r).toMatchObject({ status: "pending", notified: 0 });
        const id = (r as { approvalId: string }).approvalId;
        const rec = rowById(s.storage.sql, id)!;
        expect(rec.state).toBe("approved");
        expect(rec.decidedBy?.subject).toBe(row.standingId);
        expect(usesOf(s, row.standingId)).toBe(1);
        expect(created(s)).toBe(0);
        const got = await deviceGetApproval(s, { verified: verified(s, key), approvalId: id, waitMs: 0 }, deps());
        expect(got).toMatchObject({ status: "approved" });
      },
      { clock: clock() },
    );
  });

  it("a git row decides a commit in its repo only: another root, another origin or no repo asks", async () => {
    await inUserDo(
      async (s) => {
        const key = await setup(s);
        const signer = await edKey(SIGNING_SEED);
        const row = await signRow(s, signMatcher(key.deviceId, signer.fingerprint, { repo: { root: "/home/u/repo-marker", origin: "git@example.invalid:o/r.git" } }));
        // room for the four that ask (three open approvals is the default)
        const p = policyWith({}, {});
        p.limits = { ...p.limits, openPerUser: 10 };
        const ask = async (o: Parameters<typeof sshsigWire>[0]) => {
          const { wire } = await sshsigWire(o);
          const r = await createSignApproval(s, createArgs(s, key, await signBody(key.deviceId, wire), { policy: p }), deps());
          if ((r as { approvalId?: string }).approvalId === undefined) throw new Error(JSON.stringify(r));
          return rowById(s.storage.sql, (r as { approvalId: string }).approvalId)!.state;
        };
        expect(await ask({ repo: { root: "/home/u/repo-marker", origin: "git@example.invalid:o/r.git" } })).toBe("approved");
        expect(await ask({ repo: { root: "/home/u/other" , origin: "git@example.invalid:o/r.git" } })).toBe("pending");
        expect(await ask({ repo: { root: "/home/u/repo-marker" } })).toBe("pending");
        expect(await ask({})).toBe("pending");
        expect(await ask({ repo: { root: "/home/u/repo-marker", origin: "git@example.invalid:o/r.git" }, message: new TextEncoder().encode("not a commit\n") })).toBe("pending");
        expect(usesOf(s, row.standingId)).toBe(1);
      },
      { clock: clock() },
    );
  });

  it("a plain publickey login never matches a login row (SB17a)", async () => {
    await inUserDo(
      async (s) => {
        const key = await setup(s);
        const { hosts } = await loginWire();
        const signer = await edKey(SIGNING_SEED);
        const row = await signRow(s, signMatcher(key.deviceId, signer.fingerprint, { destination: hosts[0]!.fingerprint }));
        const { wire } = await loginWire({ method: "publickey" });
        const r = await createSignApproval(s, createArgs(s, key, await signBody(key.deviceId, wire), { policy: policyWith({}, {}) }), deps());
        expect(r).toMatchObject({ status: "pending", notified: 1 });
        expect(usesOf(s, row.standingId)).toBe(0);
      },
      { clock: clock() },
    );
  });

  it("sign disabled / algorithm narrowed / forwarded disallowed / low sign.minAssurance: a matching sign row does not decide (SB16a)", async () => {
    await inUserDo(
      async (s) => {
        const key = await setup(s);
        const { hosts } = await loginWire({ binds: 2 });
        const signer = await edKey(SIGNING_SEED);
        const row = await signRow(s, signMatcher(key.deviceId, signer.fingerprint, { destination: hosts[1]!.fingerprint, hops: [hosts[0]!.fingerprint] }));
        const { wire } = await loginWire({ binds: 2 });
        const body = await signBody(key.deviceId, wire);
        for (const [sign, code] of [
          [{ enabled: false }, "policy"],
          [{ algorithms: ["ssh-mldsa44-ed25519"] }, "algorithm_not_allowed"],
          [{ allowForwarded: false }, "policy"],
        ] as const) {
          const r = await createSignApproval(s, createArgs(s, key, body, { policy: policyWith(sign as Partial<SignSection>, {}) }), deps());
          expect(r, JSON.stringify(sign)).toEqual({ status: "refused", code });
        }
        // a tpm device under sign.minAssurance enclave-app-bound, with standing.minAssurance tpm: refused before the standing step
        const low = await newKey();
        seedDevice(s, low, { assurance: "tpm" });
        const lowRow = await signRow(s, signMatcher(low.deviceId, signer.fingerprint, { destination: hosts[1]!.fingerprint, hops: [hosts[0]!.fingerprint] }));
        const r = await createSignApproval(s, createArgs(s, low, await signBody(low.deviceId, wire), { policy: policyWith({ minAssurance: "enclave-app-bound" }, { minAssurance: "tpm" }) }), deps());
        expect(r).toEqual({ status: "refused", code: "policy" });
        expect(usesOf(s, row.standingId)).toBe(0);
        expect(usesOf(s, lowRow.standingId)).toBe(0);
        // the same request with everything allowed is decided by the row
        const ok = await createSignApproval(s, createArgs(s, key, body, { policy: policyWith({}, {}) }), deps());
        expect(rowById(s.storage.sql, (ok as { approvalId: string }).approvalId)!.state).toBe("approved");
        expect(usesOf(s, row.standingId)).toBe(1);
      },
      { clock: clock() },
    );
  });

  it("the rate ceiling is sign.usesPerHour: standing.usesPerHour 3600 does not lift a sign ceiling of 60, and standing.usesPerHour 1 does not lower a sign ceiling of 3600", async () => {
    await inUserDo(
      async (s) => {
        const key = await setup(s);
        const { hosts, wire } = await loginWire();
        const signer = await edKey(SIGNING_SEED);
        // a row allowed 3600 an hour when it was made
        const row = await signRow(s, signMatcher(key.deviceId, signer.fingerprint, { destination: hosts[0]!.fingerprint }), { usesPerHour: 3600 });
        const body = await signBody(key.deviceId, wire);
        // 60 uses in the last hour
        for (let i = 0; i < 60; i++) s.storage.sql.exec("INSERT INTO standing_use (standingId, ts, approvalId) VALUES (?, ?, ?)", row.standingId, s.now() - 1000 - i, `seed${String(i).padStart(18, "0")}`);
        s.storage.sql.exec("UPDATE standing SET uses = 60, lastUsedAt = ? WHERE standingId = ?", s.now() - 1000, row.standingId);
        const capped = await createSignApproval(s, createArgs(s, key, body, { policy: policyWith({ usesPerHour: 60 }, { usesPerHour: 3600 }) }), deps());
        expect(rowById(s.storage.sql, (capped as { approvalId: string }).approvalId)!.state).toBe("pending");
        const limited = listHistory(s, 200).filter((h) => h.event === "standing.limited");
        expect(limited.map((h) => [h.entry.state, (h.entry.displaySnapshot as { value?: number } | undefined)?.value])).toEqual([["usesPerHour", 60]]);
        expect(usesOf(s, row.standingId)).toBe(60);
        // another request (an idempotent retry of the first would find its open approval)
        const { wire: again } = await loginWire({ entryVersion: "v9" });
        const lifted = await createSignApproval(s, createArgs(s, key, await signBody(key.deviceId, again), { policy: policyWith({ usesPerHour: 3600 }, { usesPerHour: 1 }) }), deps());
        expect(rowById(s.storage.sql, (lifted as { approvalId: string }).approvalId)!.state).toBe("approved");
        expect(usesOf(s, row.standingId)).toBe(61);
      },
      { clock: clock() },
    );
  });

  it("signCeilingsOf is standing's maxDays and minNotify with sign's usesPerHour; a section that does not validate gives null", () => {
    expect(signCeilingsOf(policyWith({ usesPerHour: 60 }, { usesPerHour: 3600, maxDays: 30, minNotify: "digest" }))).toEqual({ maxDays: 30, minNotify: "digest", usesPerHour: 60 });
    expect(signCeilingsOf(policyWith({ usesPerHour: 0 }, {}))).toBeNull();
  });

  it("a sign row never decides a pp:run approval, and a device row never decides an ssh-sign approval", async () => {
    await inUserDo(
      async (s) => {
        const key = await setup(s);
        const { hosts } = await loginWire();
        const signer = await edKey(SIGNING_SEED);
        const sign = await signRow(s, signMatcher(key.deviceId, signer.fingerprint, { destination: hosts[0]!.fingerprint }));
        const device = await makeRow(s, configuredRaw(deviceMatcher(key.deviceId, { cwd: { re: ".*" }, program: { re: ".*" }, requestLine: { re: ".*" }, env: [{ name: "TOKEN", ref: "r", field: "f" }], passEnv: [], conditions: [] })), { credentialRef: CREATOR });
        const p = policyWith({}, {});
        // a pp:run request the device row matches is decided by it, never by the sign row
        const binding = { deviceId: key.deviceId, recipientKey: (await newKey()).publicKey, cwd: "/w", program: "/usr/bin/env", argv: ["env"], env: [{ name: "TOKEN", ref: "r", field: "f" }], passEnv: [], context: [] };
        const { requestDigestHex, validateBinding } = await import("@papers-please/contract");
        const v = validateBinding(structuredClone(binding), { allowCodeLoadingPassEnv: false });
        if (!v.ok) throw new Error("binding");
        const run = await createDeviceApproval(s, { verified: verified(s, key), body: { binding, requestDigest: await requestDigestHex(v.binding) }, tenant: { slug: "acme", host: HOST }, policy: p, approver: APPROVER as DirectoryUser, approverStale: false }, deps());
        expect(rowById(s.storage.sql, (run as { approvalId: string }).approvalId)!.decidedBy?.subject).toBe(device.standingId);
        expect(usesOf(s, sign.standingId)).toBe(0);
        // with the sign row revoked, a sign request is not decided by the device row
        s.storage.sql.exec("UPDATE standing SET revokedAt = ?, revokedBy = 'user' WHERE standingId = ?", s.now(), sign.standingId);
        const { wire } = await loginWire();
        const r = await createSignApproval(s, createArgs(s, key, await signBody(key.deviceId, wire), { policy: p }), deps());
        expect(rowById(s.storage.sql, (r as { approvalId: string }).approvalId)!.state).toBe("pending");
        expect(usesOf(s, device.standingId)).toBe(1);
      },
      { clock: clock() },
    );
  });

  it("revoking the device ends its sign rows and cancels its pending signing approvals", async () => {
    await inUserDo(
      async (s) => {
        const key = await setup(s);
        const { hosts } = await loginWire();
        const signer = await edKey(SIGNING_SEED);
        const row = await signRow(s, signMatcher(key.deviceId, signer.fingerprint, { destination: hosts[0]!.fingerprint }));
        const { approvalId } = await pendingLogin(s, key, { binds: 2 });
        const tenant: DeviceTenantPort = {
          lookupEnrolment: async () => null,
          claimEnrolment: async () => ({ ok: false }) as never,
          activateDevice: async () => ({ ok: true }) as never,
          revokeDevice: async () => ({ revoked: true }) as never,
          revokeUserDevices: async () => ({ ok: true }) as never,
        } as unknown as DeviceTenantPort;
        const out = await revokeOwnDevice(s, key.deviceId, { ...deps(), deviceTenant: tenant });
        expect(out).toMatchObject({ ok: true });
        expect(rowById(s.storage.sql, approvalId)!.state).toBe("cancelled");
        const listed = listStanding(s, { maxDays: 90, minNotify: "history", usesPerHour: 60 }).find((x) => x.standingId === row.standingId)!;
        expect(listed).toMatchObject({ state: "revoked", revokedBy: "device", callerKind: "sign" });
      },
      { clock: clock() },
    );
  });

  it("standingOffer names a pending signing approval as callerKind sign, with its entry and the device's assurance", async () => {
    await inUserDo(
      async (s) => {
        const key = await setup(s);
        const { approvalId } = await pendingLogin(s, key);
        expect(standingOffer(s, approvalId)).toMatchObject({ callerKind: "sign", assurance: "enclave-app-bound", entryRefs: ["ssh-key-ref"], releaseRef: null, releaseSet: false, gitCollected: false, fieldsFit: true });
      },
      { clock: clock() },
    );
  });

  it("signMatchable gates a timed offer (SB17a, SB18): hostbound login and git commit or tag with a repo only", async () => {
    await inUserDo(
      async (s) => {
        const key = await setup(s);
        const p = policyWith();
        const policy = { ...p, limits: { ...p.limits, openPerUser: 50, createdPer10Min: 50, createdPerDay: 50, createdPerDeploymentPer10Min: 50 } } as TenantPolicy;
        const enc = new TextEncoder();
        const TAG = enc.encode("object " + "a".repeat(40) + "\ntype commit\ntag v1.0\ntagger T <t@example.invalid> 1765900000 +1100\n\nrelease\n");
        const repo = { root: "/home/u/repo" };
        const cases: [string, Promise<{ wire: Wire }>, boolean][] = [
          ["hostbound login", loginWire({ user: "u1" }), true],
          ["plain publickey login", loginWire({ user: "u2", method: "publickey" }), false],
          ["git commit with repo", sshsigWire({ repo }), true],
          ["git tag with repo", sshsigWire({ repo, message: TAG }), true],
          ["git commit without repo", sshsigWire(), false],
          ["namespace file", sshsigWire({ namespace: "file" }), false],
          ["a git message that is neither commit nor tag", sshsigWire({ repo, message: enc.encode("not a git object") }), false],
        ];
        for (const [name, made, matchable] of cases) {
          const { wire } = await made;
          const r = (await createSignApproval(s, createArgs(s, key, await signBody(key.deviceId, wire), { policy }), deps())) as { status: string; approvalId: string };
          expect(r.status, name).toBe("pending");
          expect(standingOffer(s, r.approvalId), name).toMatchObject({ callerKind: "sign", signMatchable: matchable });
        }
      },
      { clock: clock() },
    );
  });
});

// ---------------------------------------------------------------------------
// approvals/get and approvals/cancel serve signing approvals unchanged

describe("approvals/get and approvals/cancel on a signing approval", () => {
  it("the owning device reads and cancels it; another device gets not_found", async () => {
    await inUserDo(
      async (s) => {
        const key = await setup(s);
        const other = await newKey();
        seedDevice(s, other);
        const { approvalId } = await pendingLogin(s, key);
        expect(await deviceGetApproval(s, { verified: verified(s, other), approvalId, waitMs: 0 }, deps())).toEqual({ status: "not_found" });
        expect(await deviceGetApproval(s, { verified: verified(s, key), approvalId, waitMs: 0 }, deps())).toMatchObject({ status: "pending" });
        expect(deviceCancelApproval(s, { verified: verified(s, other), approvalId }, deps())).toEqual({ status: "not_found" });
        expect(deviceCancelApproval(s, { verified: verified(s, key), approvalId }, deps())).toEqual({ status: "cancelled" });
      },
      { clock: clock() },
    );
  });
});

// ---------------------------------------------------------------------------
// deviceSign (SB22, for verifyDeviceSign)

describe("deviceSign (SB22, D14)", () => {
  it("an approved signing approval answers its stored facts and consumes the grant; a second call is no_grant", async () => {
    await inUserDo(
      async (s) => {
        const key = await setup(s);
        const { approvalId, wire, requestDigest } = await pendingLogin(s, key, { entryVersion: "v2" }, true);
        const body = signCallBody(approvalId, requestDigest, wire);
        const r = await deviceSign(s, signArgs(s, key, body), deps());
        expect(r).toMatchObject({
          ok: true,
          deviceId: key.deviceId,
          approvalId,
          requestDigest,
          entryRef: "ssh-key-ref",
          entryVersion: "v2",
          publicKey: wire.publicKey,
          algorithm: "ssh-ed25519",
          purpose: "login",
        });
        expect((r as { approverRef: string }).approverRef).toMatch(/^[0-9a-f]{12,}$/);
        const g = s.storage.sql.exec<{ consumedAt: number | null }>(`SELECT consumedAt FROM "grant" WHERE approvalId = ?`, approvalId).one();
        expect(g.consumedAt).toBe(s.now());
        expect(await deviceSign(s, signArgs(s, key, body), deps())).toEqual({ ok: false, code: "no_grant" });
      },
      { clock: clock() },
    );
  });

  it("a pending, denied or another device's approval, a digest or sign other than the approval's: no grant consumed", async () => {
    await inUserDo(
      async (s) => {
        const key = await setup(s);
        const other = await newKey();
        seedDevice(s, other);
        const pending = await pendingLogin(s, key);
        expect(await deviceSign(s, signArgs(s, key, signCallBody(pending.approvalId, pending.requestDigest, pending.wire)), deps())).toEqual({ ok: false, code: "no_grant" });
        const denied = await pendingLogin(s, key, { binds: 2 });
        decide(s, denied.approvalId, "denied");
        expect(await deviceSign(s, signArgs(s, key, signCallBody(denied.approvalId, denied.requestDigest, denied.wire)), deps())).toEqual({ ok: false, code: "no_grant" });
        // another entry: the denial above cooled its own entry down on this device (D64)
        const ok = await pendingLogin(s, key, { user: "another-user", entryRef: "ssh-key-other" }, true);
        expect(await deviceSign(s, signArgs(s, other, signCallBody(ok.approvalId, ok.requestDigest, ok.wire)), deps())).toEqual({ ok: false, code: "not_found" });
        // another request's bytes under this approval's id (with that request's own digest)
        const { wire: otherWire } = await loginWire({ user: "third-user", entryRef: "ssh-key-other" });
        expect(await deviceSign(s, signArgs(s, key, signCallBody(ok.approvalId, await digestOf(key.deviceId, otherWire), otherWire)), deps())).toEqual({ ok: false, code: "no_grant" });
        // this request's bytes with a digest that is not theirs
        expect(await deviceSign(s, signArgs(s, key, signCallBody(ok.approvalId, "0".repeat(64), ok.wire)), deps())).toEqual({ ok: false, code: "no_grant" });
        expect(s.storage.sql.exec<{ n: number }>(`SELECT COUNT(*) AS n FROM "grant" WHERE consumedAt IS NOT NULL`).one().n).toBe(0);
        // and the right call still works
        expect(await deviceSign(s, signArgs(s, key, signCallBody(ok.approvalId, ok.requestDigest, ok.wire)), deps())).toMatchObject({ ok: true });
      },
      { clock: clock() },
    );
  });

  it("deviceSign refuses a pp:run approval (no_grant), and deviceRelease refuses an ssh-sign approval (no_grant)", async () => {
    await inUserDo(
      async (s) => {
        const key = await setup(s);
        const binding = { deviceId: key.deviceId, recipientKey: (await newKey()).publicKey, cwd: "/w", program: "/usr/bin/env", argv: ["env"], env: [{ name: "TOKEN", ref: "r", field: "f" }], passEnv: [], context: [] };
        const { requestDigestHex, validateBinding } = await import("@papers-please/contract");
        const v = validateBinding(structuredClone(binding), { allowCodeLoadingPassEnv: false });
        if (!v.ok) throw new Error("binding");
        const requestDigest = await requestDigestHex(v.binding);
        const run = await createDeviceApproval(s, { verified: verified(s, key), body: { binding, requestDigest }, tenant: { slug: "acme", host: HOST }, policy: policyWith(), approver: APPROVER as DirectoryUser, approverStale: false }, deps());
        const runId = (run as { approvalId: string }).approvalId;
        decide(s, runId);
        const { wire } = await loginWire();
        expect(await deviceSign(s, signArgs(s, key, signCallBody(runId, requestDigest, wire)), deps())).toEqual({ ok: false, code: "no_grant" });
        const sign = await pendingLogin(s, key, {}, true);
        const releaseBody = b64urlEncode(new TextEncoder().encode(JSON.stringify({ approvalId: sign.approvalId, requestDigest: sign.requestDigest, recipientKey: (await newKey()).publicKey })));
        expect(await deviceRelease(s, { verified: verified(s, key), body: releaseBody, policy: policyWith(), verifier: "vault-test" }, deps())).toEqual({ ok: false, code: "no_grant" });
        expect(s.storage.sql.exec<{ n: number }>(`SELECT COUNT(*) AS n FROM "grant" WHERE consumedAt IS NOT NULL`).one().n).toBe(0);
      },
      { clock: clock() },
    );
  });

  it("policy tightened after approval: deviceSign refuses (disabled, algorithm, forwarding, assurance, allow-list) and the grant stays unconsumed", async () => {
    await inUserDo(
      async (s, t) => {
        const lines = captureLog();
        const key = await setup(s);
        const { approvalId, wire, requestDigest } = await pendingLogin(s, key, { binds: 2 }, true);
        const body = signCallBody(approvalId, requestDigest, wire);
        for (const [sign, code, refusal] of [
          [{ enabled: false }, "policy", "sign_disabled"],
          [{ algorithms: ["ssh-mldsa44-ed25519"] }, "algorithm_not_allowed", "sign_algorithm"],
          [{ allowForwarded: false }, "policy", "sign_forwarded"],
        ] as const) {
          lines.length = 0;
          expect(await deviceSign(s, signArgs(s, key, body, { policy: policyWith(sign as Partial<SignSection>) }), deps()), refusal).toEqual({ ok: false, code });
          await t.settle();
          expect(refusedLines(lines).map((l) => l.refusal)).toEqual([refusal]);
        }
        s.storage.sql.exec("UPDATE device SET assurance = 'tpm' WHERE deviceId = ?", key.deviceId);
        expect(await deviceSign(s, signArgs(s, key, body), deps())).toEqual({ ok: false, code: "policy" });
        expect(s.storage.sql.exec<{ consumedAt: number | null }>(`SELECT consumedAt FROM "grant" WHERE approvalId = ?`, approvalId).one().consumedAt).toBeNull();
        // the device's allow-list narrowed after approval: policy (allow_list), still unconsumed
        s.storage.sql.exec("UPDATE device SET allowedRefs = ? WHERE deviceId = ?", JSON.stringify(["another-ref"]), key.deviceId);
        await t.settle();
        lines.length = 0;
        expect(await deviceSign(s, signArgs(s, key, body, { policy: policyWith({ minAssurance: "tpm" }) }), deps())).toEqual({ ok: false, code: "policy" });
        await t.settle();
        expect(refusedLines(lines).map((l) => l.refusal)).toEqual(["allow_list"]);
        expect(s.storage.sql.exec<{ consumedAt: number | null }>(`SELECT consumedAt FROM "grant" WHERE approvalId = ?`, approvalId).one().consumedAt).toBeNull();
        // loosened again: it signs
        s.storage.sql.exec("UPDATE device SET allowedRefs = ? WHERE deviceId = ?", JSON.stringify(["*"]), key.deviceId);
        expect(await deviceSign(s, signArgs(s, key, body, { policy: policyWith({ minAssurance: "tpm" }) }), deps())).toMatchObject({ ok: true });
      },
      { clock: clock() },
    );
  });

  it("the body: not exactly approvalId, requestDigest and sign, or not base64url JSON, is 400 and marks nothing; a nonce replay is 401", async () => {
    await inUserDo(
      async (s) => {
        const key = await setup(s);
        const { approvalId, wire, requestDigest } = await pendingLogin(s, key, {}, true);
        const enc = (o: unknown) => b64urlEncode(new TextEncoder().encode(JSON.stringify(o)));
        for (const body of [enc({ approvalId, requestDigest }), enc({ approvalId, requestDigest, sign: wire, extra: 1 }), "not base64url!", enc({ approvalId, requestDigest, sign: { ...wire, extra: 1 } })]) {
          expect(await deviceSign(s, signArgs(s, key, body), deps())).toEqual({ ok: false, http: 400 });
        }
        const v = verified(s, key);
        const body = signCallBody(approvalId, requestDigest, wire);
        expect(await deviceSign(s, signArgs(s, key, body, { verified: v }), deps())).toMatchObject({ ok: true });
        expect(await deviceSign(s, signArgs(s, key, body, { verified: v }), deps())).toEqual({ ok: false, http: 401, reason: "invalid_signature" });
      },
      { clock: clock() },
    );
  });

  it("a standing auto-approval's grant is consumed by deviceSign as a human one's", async () => {
    await inUserDo(
      async (s) => {
        const key = await setup(s);
        const { hosts, wire } = await loginWire();
        const signer = await edKey(SIGNING_SEED);
        await signRow(s, signMatcher(key.deviceId, signer.fingerprint, { destination: hosts[0]!.fingerprint }));
        const body = await signBody(key.deviceId, wire);
        const r = await createSignApproval(s, createArgs(s, key, body, { policy: policyWith({}, {}) }), deps());
        const approvalId = (r as { approvalId: string }).approvalId;
        expect(await deviceSign(s, signArgs(s, key, signCallBody(approvalId, body.requestDigest, wire)), deps())).toMatchObject({ ok: true, approvalId });
      },
      { clock: clock() },
    );
  });
});

describe("signServiceRpc", () => {
  it("binds the object first and exposes exactly the three methods", async () => {
    await inUserDo(async (s) => {
      const rpc = signServiceRpc(s);
      expect(Object.keys(rpc).sort()).toEqual(["createSignApproval", "deviceSign", "noteSignKeyLabel"]);
    });
  });
});

// ---------------------------------------------------------------------------
// Hash-only SSHSIG over the agent socket (SB28a)

describe("hash-only sshsig (SB28a)", () => {
  /** A pending hash-only approval (or the refusal) for `wire`. */
  async function askHashOnly(s: UserState, key: Key, wire: Wire, policy = policyWith()) {
    return createSignApproval(s, createArgs(s, key, await signBody(key.deviceId, wire), { policy }), deps());
  }

  it("stores the namespace, hash algorithm, the full hash, hops and forwarded; no message digest, repo or git; the Display is the contract's, with the warning", async () => {
    await inUserDo(
      async (s) => {
        const key = await setup(s);
        const { wire, hash, hosts } = await hashOnlyWire({ hops: 2 });
        const r = (await askHashOnly(s, key, wire)) as { status: string; approvalId: string; action: string };
        expect(r.status).toBe("pending");
        const rec = rowById(s.storage.sql, r.approvalId)!;
        expect(rec.signRequest?.purpose).toBe("sshsig");
        expect(rec.signRequest?.sshsig).toEqual({
          hashOnly: true,
          namespace: "git",
          hashAlgorithm: "sha512",
          hash,
          hops: hosts.map((h) => ({ fingerprint: h.fingerprint, type: "ssh-ed25519" })),
          forwarded: true,
        });
        expect(rec.action).toBe("Sign forwarded git data, known only by its hash, on laptop-name-marker");
        const { SSHSIG_HASH_ONLY_WARNING } = await import("@papers-please/contract");
        expect((rec.display as { facts: Record<string, string> }).facts.warning).toBe(SSHSIG_HASH_ONLY_WARNING);
        // a direct one: no hops, not forwarded
        const { wire: direct } = await hashOnlyWire({ namespace: "file", message: new TextEncoder().encode("hello\n") });
        const d = (await askHashOnly(s, key, direct)) as { approvalId: string };
        expect(rowById(s.storage.sql, d.approvalId)!.signRequest?.sshsig).toMatchObject({ hashOnly: true, namespace: "file", hops: [], forwarded: false });
        // no data or bind signature in any column of any table
        const all = dumpAll(s);
        expect(all).not.toContain(wire.data);
        for (const b of wire.sshsig.binds as Wire[]) expect(all).not.toContain(b.signature);
      },
      { clock: clock() },
    );
  });

  it("is never offered a standing approval (signMatchable false), direct or forwarded", async () => {
    await inUserDo(
      async (s) => {
        const key = await setup(s);
        for (const hops of [0, 1]) {
          const { wire } = await hashOnlyWire({ hops });
          const r = (await askHashOnly(s, key, wire)) as { status: string; approvalId: string };
          expect(r.status).toBe("pending");
          expect(standingOffer(s, r.approvalId), `hops ${hops}`).toMatchObject({ callerKind: "sign", signMatchable: false });
        }
      },
      { clock: clock() },
    );
  });

  it("a git standing row never decides a hash-only request, even of a commit the row would decide with its message", async () => {
    await inUserDo(
      async (s) => {
        const key = await setup(s);
        const signer = await edKey(SIGNING_SEED);
        const row = await signRow(s, signMatcher(key.deviceId, signer.fingerprint, { repo: { root: "/home/u/repo-marker" } }));
        const p = policyWith({}, {});
        p.limits = { ...p.limits, openPerUser: 10 };
        const { wire } = await hashOnlyWire();
        const r = (await askHashOnly(s, key, wire, p)) as { approvalId: string };
        expect(rowById(s.storage.sql, r.approvalId)!.state).toBe("pending");
        expect(usesOf(s, row.standingId)).toBe(0);
        // the same commit with its message and the repo is decided by the row
        const { wire: full } = await sshsigWire({ repo: { root: "/home/u/repo-marker" } });
        const f = (await askHashOnly(s, key, full, p)) as { approvalId: string };
        expect(rowById(s.storage.sql, f.approvalId)!.state).toBe("approved");
      },
      { clock: clock() },
    );
  });

  it("a forwarded hash-only request needs sign.allowForwarded (policy, sign_forwarded); a direct one does not", async () => {
    await inUserDo(
      async (s, t) => {
        const lines = captureLog();
        const key = await setup(s);
        const { wire } = await hashOnlyWire({ hops: 1 });
        expect(await askHashOnly(s, key, wire, policyWith({ allowForwarded: false }))).toEqual({ status: "refused", code: "policy" });
        await t.settle();
        expect(refusedLines(lines).map((l) => [l.refusal, l.code])).toEqual([["sign_forwarded", "policy"]]);
        const { wire: direct } = await hashOnlyWire();
        expect(await askHashOnly(s, key, direct, policyWith({ allowForwarded: false }))).toMatchObject({ status: "pending" });
      },
      { clock: clock() },
    );
  });

  it("a repo on a hash-only request, or binds with a message, is invalid_request; a non-forwarding bind is bad_data", async () => {
    await inUserDo(
      async (s) => {
        const key = await setup(s);
        const { wire } = await hashOnlyWire({ hops: 1 });
        const withRepo = { ...wire, sshsig: { ...wire.sshsig, repo: { root: "/r" } } };
        expect(await createSignApproval(s, createArgs(s, key, { sign: withRepo, requestDigest: "0".repeat(64) }), deps())).toEqual({ status: "refused", code: "invalid_request" });
        const { wire: full } = await sshsigWire();
        const withBinds = { ...full, sshsig: { ...full.sshsig, binds: wire.sshsig.binds } };
        expect(await createSignApproval(s, createArgs(s, key, { sign: withBinds, requestDigest: "0".repeat(64) }), deps())).toEqual({ status: "refused", code: "invalid_request" });
        const notFwd = structuredClone(wire);
        notFwd.sshsig.binds[0].forwarding = false;
        expect(await askHashOnly(s, key, notFwd)).toEqual({ status: "refused", code: "bad_data" });
        expect(approvalCount(s)).toBe(0);
      },
      { clock: clock() },
    );
  });

  it("deviceSign spends an approved hash-only approval once, and refuses it when forwarding was disallowed since", async () => {
    await inUserDo(
      async (s) => {
        const key = await setup(s);
        const { wire } = await hashOnlyWire({ hops: 1 });
        const body = await signBody(key.deviceId, wire);
        const r = (await createSignApproval(s, createArgs(s, key, body), deps())) as { approvalId: string };
        expect(decide(s, r.approvalId)).toMatchObject({ ok: true, state: "approved" });
        const call = signCallBody(r.approvalId, body.requestDigest, wire);
        expect(await deviceSign(s, signArgs(s, key, call, { policy: policyWith({ allowForwarded: false }) }), deps())).toEqual({ ok: false, code: "policy" });
        expect(await deviceSign(s, signArgs(s, key, call), deps())).toMatchObject({ ok: true, approvalId: r.approvalId, purpose: "sshsig", publicKey: wire.publicKey });
        expect(await deviceSign(s, signArgs(s, key, call), deps())).toEqual({ ok: false, code: "no_grant" });
      },
      { clock: clock() },
    );
  });

  it("a stored hash-only record reads only whole: a message digest, git, a repo, a short hash or forwarded without hops is damage", async () => {
    await inUserDo(
      async (s) => {
        const key = await setup(s);
        const sql = s.storage.sql;
        const { wire } = await hashOnlyWire({ hops: 1 });
        const r = (await askHashOnly(s, key, wire)) as { approvalId: string };
        const id = r.approvalId;
        const intact = sql.exec<{ signRequest: string }>("SELECT signRequest FROM approval WHERE approvalId = ?", id).one().signRequest;
        const damages: [string, string][] = [
          ["a message digest", `json_set(signRequest, '$.sshsig.messageDigest', '${"0".repeat(64)}')`],
          ["git", `json_set(signRequest, '$.sshsig.git', json('null'))`],
          ["a repo", `json_set(signRequest, '$.sshsig.repo', json('{"root":"/r"}'))`],
          ["a short hash", `json_set(signRequest, '$.sshsig.hash', '${"0".repeat(64)}')`],
          ["hashOnly false", `json_set(signRequest, '$.sshsig.hashOnly', json('false'))`],
          ["forwarded without hops", `json_set(signRequest, '$.sshsig.hops', json('[]'))`],
          ["not forwarded with hops", `json_set(signRequest, '$.sshsig.forwarded', json('false'))`],
        ];
        for (const [name, expr] of damages) {
          expect(() => rowById(sql, id), `intact before ${name}`).not.toThrow();
          sql.exec(`UPDATE approval SET signRequest = ${expr} WHERE approvalId = ?`, id);
          expect(() => rowById(sql, id), name).toThrow(/unavailable/);
          sql.exec("UPDATE approval SET signRequest = ? WHERE approvalId = ?", intact, id);
        }
      },
      { clock: clock() },
    );
  });
});

// ---------------------------------------------------------------------------
// The vault key title (plan 2026-12-18 ssh key title, §2.1, §2.2)

const TITLE = "SSH Proxymoxy root key pair title-marker";
const OTHER_FP = "SHA256:Zz9yXw8vU7tS6rQ5pO4nM3lK2jI1hG0fE9dC8bA7zYx";

const signLabelRows = (s: UserState): { ref: string; fingerprint: string; label: string }[] => {
  if (s.storage.sql.exec("SELECT name FROM sqlite_master WHERE name = 'sign_key_label'").toArray().length === 0) return [];
  return s.storage.sql.exec<{ ref: string; fingerprint: string; label: string }>("SELECT ref, fingerprint, label FROM sign_key_label ORDER BY ref, fingerprint").toArray();
};
const historyCount = (s: UserState): number => s.storage.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM history").one().n;
const keyFactOf = (s: UserState, approvalId: string): string => (rowById(s.storage.sql, approvalId)!.display as { facts: Record<string, string> }).facts.key!;

/** An approved login approval whose grant `verifier` consumed through deviceSign. */
async function signedLogin(s: UserState, key: Key, verifier = "vault-test", o: Parameters<typeof loginWire>[0] = {}): Promise<string> {
  const { approvalId, wire, requestDigest } = await pendingLogin(s, key, o, true);
  expect(await deviceSign(s, signArgs(s, key, signCallBody(approvalId, requestDigest, wire), { verifier }), deps())).toMatchObject({ ok: true });
  return approvalId;
}

describe("noteSignKeyLabel (user half; plan 2026-12-18 ssh key title)", () => {
  it("stores the title for the approval's own entry ref and key fingerprint after this verifier consumed its grant", async () => {
    await inUserDo(
      async (s, t) => {
        const lines = captureLog();
        const key = await setup(s);
        const signer = await edKey(SIGNING_SEED);
        const approvalId = await signedLogin(s, key, "vault-test", { entryVersion: "v2" });
        const before = historyCount(s);
        const r = await noteSignKeyLabel(s, { approvalId, deviceId: key.deviceId, verifier: "vault-test", label: TITLE });
        expect(r).toStrictEqual({ ok: true });
        expect(Object.getPrototypeOf(r)).toBe(Object.prototype);
        // ref and fingerprint from the approval record (no version in the key)
        expect(signLabelRows(s)).toStrictEqual([{ ref: "ssh-key-ref", fingerprint: signer.fingerprint, label: TITLE }]);
        // a later note replaces it; the RPC surface answers the same
        expect(await signServiceRpc(s, deps()).noteSignKeyLabel({ approvalId, deviceId: key.deviceId, verifier: "vault-test", label: "Renamed" })).toStrictEqual({ ok: true });
        expect(signLabelRows(s)).toStrictEqual([{ ref: "ssh-key-ref", fingerprint: signer.fingerprint, label: "Renamed" }]);
        // no history row, no line carries it
        expect(historyCount(s)).toBe(before);
        await t.settle();
        expect(lines.join("\n")).not.toContain("title-marker");
        expect(lines.join("\n")).not.toContain("Renamed");
        expect(JSON.stringify(s.storage.sql.exec("SELECT * FROM history").toArray())).not.toContain("title-marker");
      },
      { clock: clock() },
    );
  });

  it("refuses, storing nothing: unknown members, another device's approval, a release approval, a pending or denied approval, an approved one whose grant is unspent, one spent by another verifier deployment, an unusable label", async () => {
    await inUserDo(
      async (s, t) => {
        const lines = captureLog();
        const key = await setup(s);
        const other = await newKey();
        seedDevice(s, other);
        // a pp:run release approval, approved and released by vault-test
        const recipientKey = (await newKey()).publicKey;
        const binding = { deviceId: key.deviceId, recipientKey, cwd: "/w", program: "/usr/bin/env", argv: ["env"], env: [{ name: "TOKEN", ref: "ssh-key-ref", field: "f" }], passEnv: [], context: [] };
        const { requestDigestHex, validateBinding } = await import("@papers-please/contract");
        const v = validateBinding(structuredClone(binding), { allowCodeLoadingPassEnv: false });
        if (!v.ok) throw new Error("binding");
        const runDigest = await requestDigestHex(v.binding);
        const run = await createDeviceApproval(s, { verified: verified(s, key), body: { binding, requestDigest: runDigest }, tenant: { slug: "acme", host: HOST }, policy: policyWith(), approver: APPROVER as DirectoryUser, approverStale: false }, deps());
        expect(run).toMatchObject({ status: "pending" });
        const runId = (run as { approvalId: string }).approvalId;
        decide(s, runId);
        const releaseBody = b64urlEncode(new TextEncoder().encode(JSON.stringify({ approvalId: runId, requestDigest: runDigest, recipientKey })));
        expect(await deviceRelease(s, { verified: verified(s, key), body: releaseBody, policy: policyWith(), verifier: "vault-test" }, deps())).toMatchObject({ ok: true });

        const signed = await signedLogin(s, key);
        const foreign = await signedLogin(s, other, "vault-test", { entryRef: "ssh-key-foreign" });
        const byOther = await signedLogin(s, key, "vault-other", { user: "other-verifier-user" });
        // past the per-deployment creation window (createdPerDeploymentPer10Min)
        t.clock.advance(11 * 60_000);
        const pending = await pendingLogin(s, key, { user: "pending-user" });
        const unspent = await pendingLogin(s, key, { user: "unspent-user" }, true);
        const denied = await pendingLogin(s, key, { user: "denied-user", entryRef: "ssh-key-denied" });
        decide(s, denied.approvalId, "denied");
        const good = { approvalId: signed, deviceId: key.deviceId, verifier: "vault-test", label: TITLE };
        const getter = { approvalId: signed, deviceId: key.deviceId, verifier: "vault-test" } as Record<string, unknown>;
        Object.defineProperty(getter, "label", { enumerable: true, get: () => TITLE });
        const bad: unknown[] = [
          null,
          "x",
          [],
          { ...good, extra: 1 },
          { approvalId: signed, deviceId: key.deviceId, verifier: "vault-test" },
          { approvalId: signed, deviceId: key.deviceId, label: TITLE },
          getter,
          Object.assign(Object.create({ inherited: 1 }), good),
          { ...good, approvalId: "not-an-id" },
          { ...good, approvalId: "QUFBQUFBQUFBQUFBQUFBQQ" },
          { ...good, deviceId: "not-a-device" },
          { ...good, verifier: 7 },
          { ...good, verifier: "Not A Deployment!" },
          // another device's approval: named by this device, or this approval named by the other device
          { ...good, approvalId: foreign },
          { ...good, deviceId: other.deviceId },
          // a release approval, released by this very verifier
          { ...good, approvalId: runId },
          { ...good, approvalId: pending.approvalId },
          { ...good, approvalId: denied.approvalId },
          { ...good, approvalId: unspent.approvalId },
          // spent by vault-other: vault-test may not name it, and vault-other may not name vault-test's
          { ...good, approvalId: byOther },
          { ...good, verifier: "vault-other" },
          // unusable labels
          { ...good, label: "" },
          { ...good, label: " " },
          { ...good, label: "\u034F" },
          { ...good, label: "x".repeat(201) },
          { ...good, label: "bidi \u202e override title-marker" },
          { ...good, label: "zero\u200bwidth title-marker" },
          { ...good, label: "line\nbreak title-marker" },
          { ...good, label: "lone \ud800 surrogate" },
          { ...good, label: 7 },
          { ...good, label: null },
        ];
        await t.settle();
        lines.length = 0;
        const before = historyCount(s);
        const outbox = s.storage.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM audit_outbox").one().n;
        for (const b of bad) {
          expect(await noteSignKeyLabel(s, b as never), JSON.stringify(b)).toStrictEqual({ ok: false });
        }
        expect(signLabelRows(s)).toStrictEqual([]);
        expect(historyCount(s)).toBe(before);
        expect(s.storage.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM audit_outbox").one().n).toBe(outbox);
        await t.settle();
        expect(refusedLines(lines)).toEqual([]);
        expect(lines.join("\n")).not.toContain("title-marker");
        // the refusals changed nothing: both good notes are still accepted, each by its own verifier
        expect(await noteSignKeyLabel(s, good)).toStrictEqual({ ok: true });
        expect(await noteSignKeyLabel(s, { ...good, approvalId: byOther, verifier: "vault-other" })).toStrictEqual({ ok: true });
      },
      { clock: clock() },
    );
  });

  it("an older signature's note landing after a newer one's never replaces it (SEC L2: out of order or replayed)", async () => {
    await inUserDo(
      async (s, t) => {
        const key = await setup(s);
        const a1 = await signedLogin(s, key, "vault-test", { user: "first-user" });
        t.clock.advance(60_000);
        const a2 = await signedLogin(s, key, "vault-test", { user: "second-user" });
        expect(await noteSignKeyLabel(s, { approvalId: a2, deviceId: key.deviceId, verifier: "vault-test", label: "new" })).toStrictEqual({ ok: true });
        // A1's note arrives late (or is replayed): accepted as a valid note, but it does not overwrite A2's title
        expect(await noteSignKeyLabel(s, { approvalId: a1, deviceId: key.deviceId, verifier: "vault-test", label: "old" })).toStrictEqual({ ok: true });
        const signer = await edKey(SIGNING_SEED);
        expect(signKeyLabelOf(s.storage.sql, "ssh-key-ref", signer.fingerprint)).toBe("new");
        // the row records A2's grant consumption, not the clock of the late note
        const g2 = s.storage.sql.exec<{ consumedAt: number }>('SELECT consumedAt FROM "grant" WHERE approvalId = ?', a2).one().consumedAt;
        expect(s.storage.sql.exec("SELECT consumedAt FROM sign_key_label").one()).toEqual({ consumedAt: g2 });
        // A2's own note again with a newer title still replaces it
        expect(await noteSignKeyLabel(s, { approvalId: a2, deviceId: key.deviceId, verifier: "vault-test", label: "newer" })).toStrictEqual({ ok: true });
        expect(signKeyLabelOf(s.storage.sql, "ssh-key-ref", signer.fingerprint)).toBe("newer");
      },
      { clock: clock() },
    );
  });

  it("a signing approval whose stored facts are damaged is refused, not thrown, and nothing is written", async () => {
    await inUserDo(
      async (s) => {
        const key = await setup(s);
        const approvalId = await signedLogin(s, key);
        s.storage.sql.exec("UPDATE approval SET signRequest = 'not json' WHERE approvalId = ?", approvalId);
        expect(await noteSignKeyLabel(s, { approvalId, deviceId: key.deviceId, verifier: "vault-test", label: TITLE })).toStrictEqual({ ok: false });
        expect(signLabelRows(s)).toStrictEqual([]);
      },
      { clock: clock() },
    );
  });
});

describe("createSignApproval: the vault key title (plan 2026-12-18 ssh key title)", () => {
  it("a stored title for (entryRef, fingerprint) is in the Display's key fact and in signRequest.keyLabel", async () => {
    await inUserDo(
      async (s, t) => {
        const lines = captureLog();
        const key = await setup(s);
        const signer = await edKey(SIGNING_SEED);
        const untitled = await pendingLogin(s, key, { user: "first-user" });
        const plainKey = keyFactOf(s, untitled.approvalId);
        expect(plainKey).toBe(`${signer.fingerprint} (Ed25519)`);
        expect(Object.hasOwn(rowById(s.storage.sql, untitled.approvalId)!.signRequest!, "keyLabel")).toBe(false);
        ensureUserSchema(s.storage.sql);
        storeSignKeyLabel(s.storage.sql, "ssh-key-ref", signer.fingerprint, TITLE, s.now(), s.now());
        const { wire } = await loginWire({ user: "second-user" });
        const r = (await createSignApproval(s, createArgs(s, key, await signBody(key.deviceId, wire)), deps())) as { status: string; approvalId: string; action: string };
        expect(r.status).toBe("pending");
        expect(keyFactOf(s, r.approvalId)).toBe(`${signer.fingerprint} (Ed25519), vault title '${TITLE}'`);
        const rec = rowById(s.storage.sql, r.approvalId)!;
        expect(rec.signRequest!.keyLabel).toBe(TITLE);
        // never in the action or the headline
        expect(r.action).not.toContain("title-marker");
        expect(rec.action).not.toContain("title-marker");
        expect(JSON.stringify((rec.display as { headline?: unknown }).headline ?? "")).not.toContain("title-marker");
        // the owner's view carries it in its sign part
        const view = await approvalsRpc(s).viewApproval(r.approvalId);
        expect(view?.sign?.keyLabel).toBe(TITLE);
        // in no log line
        await t.settle();
        expect(lines.join("\n")).not.toContain("title-marker");
      },
      { clock: clock() },
    );
  });

  it("a title stored for the same ref with another fingerprint, or another ref with the same fingerprint, is not shown", async () => {
    await inUserDo(
      async (s) => {
        const key = await setup(s);
        const signer = await edKey(SIGNING_SEED);
        ensureUserSchema(s.storage.sql);
        storeSignKeyLabel(s.storage.sql, "ssh-key-ref", OTHER_FP, TITLE, s.now(), s.now());
        storeSignKeyLabel(s.storage.sql, "ssh-key-elsewhere", signer.fingerprint, TITLE, s.now(), s.now());
        const { approvalId } = await pendingLogin(s, key);
        expect(keyFactOf(s, approvalId)).toBe(`${signer.fingerprint} (Ed25519)`);
        expect(Object.hasOwn(rowById(s.storage.sql, approvalId)!.signRequest!, "keyLabel")).toBe(false);
        expect(JSON.stringify(rowById(s.storage.sql, approvalId))).not.toContain("title-marker");
      },
      { clock: clock() },
    );
  });

  it("a title in the release entry_label store for the ref is never shown", async () => {
    await inUserDo(
      async (s) => {
        const key = await setup(s);
        const signer = await edKey(SIGNING_SEED);
        ensureUserSchema(s.storage.sql);
        storeEntryLabels(s.storage.sql, [{ ref: "ssh-key-ref", label: TITLE }], s.now());
        const { approvalId } = await pendingLogin(s, key);
        expect(keyFactOf(s, approvalId)).toBe(`${signer.fingerprint} (Ed25519)`);
        expect(JSON.stringify(rowById(s.storage.sql, approvalId))).not.toContain("title-marker");
        expect(JSON.stringify(await approvalsRpc(s).viewApproval(approvalId))).not.toContain("title-marker");
      },
      { clock: clock() },
    );
  });

  /** The contract's quoting of a title in the key fact: `q`, always delimited. */
  const quotedOf = (t: string): string => {
    const v = q(t);
    return v.startsWith("'") || v.startsWith("$'") ? v : `'${v}'`;
  };

  for (const [name, title] of [
    ["a 150-character ASCII title", `Long key title-marker ${"abcdefghij".repeat(13)}`.slice(0, 150)],
    ["a 30-character Cyrillic title", "Ключ сервера продакшн-маркер я".padEnd(30, "я")],
  ] as const) {
    it(`${name} the key fact would cut is shortened by code point to what the fact carries uncut; keyLabel is that text; an identical retry after a later note returns the open approval`, async () => {
      await inUserDo(
        async (s) => {
          expect(title.length).toBe(name.includes("150") ? 150 : 30);
          const key = await setup(s);
          const signer = await edKey(SIGNING_SEED);
          ensureUserSchema(s.storage.sql);
          storeSignKeyLabel(s.storage.sql, "ssh-key-ref", signer.fingerprint, title, s.now(), s.now());
          const { wire } = await loginWire({ user: "long-title-user" });
          const body = await signBody(key.deviceId, wire);
          const r = (await createSignApproval(s, createArgs(s, key, body), deps())) as { status: string; approvalId: string };
          expect(r.status).toBe("pending");
          const rec = rowById(s.storage.sql, r.approvalId)!;
          const keyLabel = rec.signRequest!.keyLabel!;
          // the stored title is a code-point prefix of the vault's, ended with an ellipsis, and the fact carries it whole
          expect(keyLabel).not.toBe(title);
          expect(keyLabel.endsWith("…")).toBe(true);
          expect(title.startsWith(keyLabel.slice(0, -1))).toBe(true);
          expect(keyFactOf(s, r.approvalId)).toBe(`${signer.fingerprint} (Ed25519), vault title ${quotedOf(keyLabel)}`);
          expect(keyFactOf(s, r.approvalId).length).toBeLessThanOrEqual(LIMITS.display.factValue);
          // the longest such prefix: one more code point would not fit
          const cps = [...title];
          const n = [...keyLabel].length - 1;
          const longer = cps.slice(0, n + 1).join("") + "…";
          expect(`${signer.fingerprint} (Ed25519), vault title ${quotedOf(longer)}`.length).toBeGreaterThan(LIMITS.display.factValue);
          // a later note whose title differs only past the cut: the identical retry gets the open approval, not invalid_request
          storeSignKeyLabel(s.storage.sql, "ssh-key-ref", signer.fingerprint, title.slice(0, -1) + "Z", s.now(), s.now());
          const again = (await createSignApproval(s, createArgs(s, key, body), deps())) as { status: string; approvalId: string };
          expect(again).toMatchObject({ status: "pending", approvalId: r.approvalId });
          expect(approvalCount(s)).toBe(1);
        },
        { clock: clock() },
      );
    });
  }

  it("a damaged sign_key_label row gives today's Display, and the approval is created", async () => {
    await inUserDo(
      async (s) => {
        const key = await setup(s);
        const signer = await edKey(SIGNING_SEED);
        ensureUserSchema(s.storage.sql);
        s.storage.sql.exec("INSERT INTO sign_key_label (ref, fingerprint, label, consumedAt, updatedAt) VALUES (?, ?, ?, 1, 1)", "ssh-key-ref", signer.fingerprint, "bidi \u202e title-marker");
        const { approvalId } = await pendingLogin(s, key);
        expect(keyFactOf(s, approvalId)).toBe(`${signer.fingerprint} (Ed25519)`);
        expect(Object.hasOwn(rowById(s.storage.sql, approvalId)!.signRequest!, "keyLabel")).toBe(false);
        // a row over 200 units: likewise
        s.storage.sql.exec("UPDATE sign_key_label SET label = ?", "x".repeat(201));
        const second = await pendingLogin(s, key, { user: "second-user" });
        expect(keyFactOf(s, second.approvalId)).toBe(`${signer.fingerprint} (Ed25519)`);
      },
      { clock: clock() },
    );
  });
});
