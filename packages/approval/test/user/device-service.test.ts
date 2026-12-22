// SPDX-License-Identifier: BUSL-1.1
/**
 * P4B-09: the UserDO's device service (plan D7–D10, D16, D18, D23, D26, D32,
 * D33, D44, D47; B3, B5, B7, B8), in workerd over real Durable Object
 * SQLite storage. The TenantDO half is the real device directory in a
 * second harness object, reached through the `deviceTenant` port.
 */
import {
  b64urlEncode,
  deviceIdOf,
  PP_CAPABILITY,
  PP_DEPLOYMENT,
  PP_PROVIDER,
  requestDigestHex,
  sessionRefOf,
  validateBinding,
  type DirectoryUser,
} from "@papers-please/contract";
import { afterEach, describe, expect, it, vi } from "vitest";
import v3Json from "../../../../clients/pp/testdata/wire/approvals-v3.json";
import { deviceColumnsOf, displaySnapshotDigestOf, rowById } from "../../src/user/approvals";
import { revoke as revokeGrant } from "../../src/user/grants";
import {
  createDeviceApproval,
  deviceCancelApproval,
  deviceGetApproval,
  deviceRelease,
  deviceServiceRpc,
  noteEntryLabels,
  revokeOwnDevice,
  revokeEveryDevice,
  enrolDeviceBegin,
  enrolDeviceFinish,
  allowDeviceBegin,
  allowDeviceFinish,
  type DeviceTenantPort,
  type CreateDeviceApprovalArgs,
  type DeviceReleaseArgs,
  type DeviceServiceDeps,
  type VerifiedDeviceCall,
} from "../../src/user/device-service";
import { applyDecision } from "../../src/user/decide-service";
import { approvalsRpc, createApprovalFor, type CreateApprovalInput } from "../../src/user/create-service";
import { approverRefOf } from "../../src/user/approver-ref";
import { getDevice, insertDevice, revokeDevice, type NewDevice } from "../../src/user/devices";
import { listHistory } from "../../src/user/history";
import type { UserState } from "../../src/user/state";
import { DEFAULT_POLICY, type TenantPolicy } from "../../src/tenant/policy";
import { recordNonce, USER_NONCE_PER_KEY } from "../../src/device/nonce-store";
import { APPROVER, enrolled, fakePush, HOST, newPending, recordingPort, T0 } from "./approval-fixtures";
import { inUserDo, testClock, type TestClock } from "./support";
import { tenantState } from "../../src/tenant/state";
import { migrate, schemaVersion, USER_SCHEMA } from "../../src/storage/migrate";
import { PHASE1_USER_DDL } from "./phase1-schema.fixture";
import { standingRpc } from "../../src/user/standing";
import { configuredRaw, deviceMatcher, makeRow, providerMatcher, timedRaw } from "./standing-fixtures";
import { deviceDirectoryRpc, type DeviceDirectoryRpc } from "../../src/tenant/device-directory";
import { SoftAuthenticator } from "../support/softauth";
import { registrationOptions, userHandleBytes, verifyRegistration } from "../../src/passkeys/webauthn";
import { add as addCredential, newCredentialFrom } from "../../src/user/credentials";

// ---------------------------------------------------------------------------
// Fixtures

const clock = (): TestClock => testClock(T0);

interface Key {
  deviceId: string;
  publicKey: string;
}

async function newKey(): Promise<Key> {
  const kp = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])) as CryptoKeyPair;
  const point = new Uint8Array((await crypto.subtle.exportKey("raw", kp.publicKey)) as ArrayBuffer);
  return { deviceId: await deviceIdOf(point), publicKey: b64urlEncode(point) };
}

function newNonce(): string {
  return b64urlEncode(crypto.getRandomValues(new Uint8Array(16)));
}

/** Stores an enrolled device row for `key` (tpm, every ref allowed unless told otherwise). */
function seedDevice(s: UserState, key: Key, o: Partial<NewDevice> = {}): void {
  const r = insertDevice(s, {
    deviceId: key.deviceId,
    publicKey: key.publicKey,
    name: "laptop-name-marker",
    assurance: "tpm",
    platform: "macos",
    assertionRef: "Y3JlZC0x",
    expiryDays: null,
    allowedRefs: ["*"],
    ...o,
  });
  if (!r.ok) throw new Error(r.code);
}

function verified(s: UserState, key: Key, o: Partial<VerifiedDeviceCall> = {}): VerifiedDeviceCall {
  return { keyid: key.deviceId, nonce: newNonce(), created: Math.floor(s.now() / 1000), ...o };
}

interface BindingOpts {
  recipientKey?: string;
  program?: string;
  argv?: string[];
  env?: { name: string; ref: string; field: string; version?: string }[];
  passEnv?: string[];
  context?: unknown[];
  deviceId?: string;
  /** `pp run --no-masking`: the binding carries `masking: "off"` as its last member (#77 NM1). */
  unmasked?: boolean;
}

/** A collected `script` entry (PROTOCOL §10.3) whose one fact is `script files` = `value`. */
function scriptEntry(value: string): Record<string, unknown> {
  return { name: "script", status: "collected", digestInput: b64urlEncode(new Uint8Array(32).fill(9)), facts: [["script files", value]] };
}

/** A raw `approvals` binding (as parsed from the body) and its correct requestDigest. */
async function bodyFor(key: Key, o: BindingOpts = {}): Promise<{ binding: Record<string, unknown>; requestDigest: string }> {
  const binding = {
    deviceId: o.deviceId ?? key.deviceId,
    recipientKey: o.recipientKey ?? (await newKey()).publicKey,
    cwd: "/home/u/secret-project",
    program: o.program ?? "/usr/bin/wrangler",
    argv: o.argv ?? ["wrangler", "deploy", "--env", "prod-argv-marker"],
    env: o.env ?? [
      { name: "TOKEN", ref: "cf-prod-ref-marker", field: "credential" },
      { name: "ACCOUNT", ref: "cf-acct", field: "account id" },
    ],
    passEnv: o.passEnv ?? [],
    context: o.context ?? [],
    ...(o.unmasked === true ? { masking: "off" } : {}),
  };
  const v = validateBinding(structuredClone(binding), { allowCodeLoadingPassEnv: true });
  const requestDigest = v.ok ? await requestDigestHex(v.binding) : "0".repeat(64);
  return { binding, requestDigest };
}

function policyWith(device: Partial<TenantPolicy["device"]> = {}): TenantPolicy {
  const p = structuredClone(DEFAULT_POLICY) as TenantPolicy;
  return { ...p, version: 1, device: { ...p.device, ...device } };
}

function createArgs(s: UserState, key: Key, body: unknown, o: Partial<CreateDeviceApprovalArgs> = {}): CreateDeviceApprovalArgs {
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

/** Captures `console.log` (the only log stream) while a test runs. */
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

const approvalCount = (s: UserState): number => {
  if (s.storage.sql.exec("SELECT name FROM sqlite_master WHERE name = 'approval'").toArray().length === 0) return 0;
  return s.storage.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM approval").one().n;
};

const deviceLines = (lines: string[], event: string) => lines.filter((l) => l.includes(`"event":"${event}"`));

// ---------------------------------------------------------------------------
// createDeviceApproval

describe("createDeviceApproval (P4B-09, D9, D10, D16, D23, D31, D32)", () => {
  it("a valid binding creates a pending tier-2 once approval with the D9 fields and the server-built action", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const key = await newKey();
        seedDevice(s, key);
        const body = await bodyFor(key);
        const r = await createDeviceApproval(s, createArgs(s, key, body), deps());
        expect(r).toMatchObject({ status: "pending", tier: 2, notified: 1, action: "Run `wrangler deploy` in `secret-project` on laptop-name-marker with ACCOUNT, TOKEN" });
        const id = (r as { approvalId: string }).approvalId;
        const rec = rowById(s.storage.sql, id)!;
        const sessionRef = await sessionRefOf(key.deviceId, body.binding.recipientKey as string);
        expect(rec).toMatchObject({
          deployment: PP_DEPLOYMENT,
          provider: PP_PROVIDER,
          principal: key.deviceId,
          sessionRef,
          capability: PP_CAPABILITY,
          targetKind: "device",
          targetValue: key.deviceId,
          tier: 2,
          minTier: 2,
          grantSpec: { mode: "once" },
          requestDigest: body.requestDigest,
          reason: null,
          clientLabel: null,
          category: null,
        });
        expect(rec.display.headline).toBe("Run a command with 2 vault secrets on laptop-name-marker, tpm key");
        expect(deviceColumnsOf(s.storage.sql, id)).toMatchObject({ deviceId: key.deviceId, contextState: "none", scriptState: "none", recipientKey: body.binding.recipientKey });
        expect(Object.getPrototypeOf(r)).toBe(Object.prototype);
      },
      { clock: clock() },
    );
  });

  it("binding.deviceId ≠ keyid is invalid_request and stores nothing", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const key = await newKey();
        const other = await newKey();
        seedDevice(s, key);
        seedDevice(s, other);
        const body = await bodyFor(key, { deviceId: other.deviceId });
        expect(await createDeviceApproval(s, createArgs(s, key, body), deps())).toStrictEqual({ status: "refused", code: "invalid_request" });
        expect(approvalCount(s)).toBe(0);
      },
      { clock: clock() },
    );
  });

  it("a body whose requestDigest differs is digest_mismatch", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const key = await newKey();
        seedDevice(s, key);
        const body = { ...(await bodyFor(key)), requestDigest: "a".repeat(64) };
        expect(await createDeviceApproval(s, createArgs(s, key, body), deps())).toStrictEqual({ status: "refused", code: "digest_mismatch" });
        expect(approvalCount(s)).toBe(0);
      },
      { clock: clock() },
    );
  });

  it("a malformed body, an unknown member, a binding that fails validation or a Display that does not fit is invalid_request", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const key = await newKey();
        seedDevice(s, key);
        const good = await bodyFor(key);
        const bodies: unknown[] = [
          null,
          [],
          "x",
          { binding: good.binding },
          { ...good, extra: 1 },
          { ...good, requestDigest: "A".repeat(64) },
          { ...good, binding: { ...good.binding, argv: [] } },
          { ...good, binding: { ...good.binding, env: [{ name: "PATH", ref: "r", field: "f" }] } },
          await bodyFor(key, { argv: Array.from({ length: 200 }, () => "a-long-argument") }),
        ];
        for (const body of bodies) {
          expect(await createDeviceApproval(s, createArgs(s, key, body), deps()), JSON.stringify(body)?.slice(0, 80)).toStrictEqual({ status: "refused", code: "invalid_request" });
        }
        expect(approvalCount(s)).toBe(0);
      },
      { clock: clock() },
    );
  });

  it("each policy refusal gives refused/policy and one device.refused line naming the rule only", async () => {
    const cases: { name: string; device?: Partial<NewDevice>; policy?: Partial<TenantPolicy["device"]>; body?: BindingOpts; refusal: string }[] = [
      { name: "interpreter", body: { program: "/bin/sh", argv: ["sh", "-c", "echo prod-argv-marker"] }, refusal: "interpreter" },
      { name: "allow-list", device: { allowedRefs: ["cf-acct"] }, refusal: "allow_list" },
      { name: "assurance", device: { assurance: "software" }, refusal: "assurance" },
      { name: "entry assurance", policy: { minAssurance: "software", entryMinAssurance: { "cf-prod-ref-marker": "enclave-app-bound" } }, refusal: "assurance" },
      { name: "pass_env (E6)", body: { passEnv: ["NODE_OPTIONS"] }, refusal: "pass_env" },
      {
        name: "unbound context",
        policy: { refuseUnboundContext: true },
        body: { context: [{ name: "git", status: "collected", digestInput: b64urlEncode(new Uint8Array(32)), facts: [["git untracked", "3 files (contents not bound: over 32 MiB)"]] }] },
        refusal: "context_unbound",
      },
      {
        name: "script files bound by size only (D65)",
        policy: { refuseUnboundContext: true },
        body: { context: [scriptEntry("3 files, program 0123456789ab (1 not bound: over 256 MiB)")] },
        refusal: "context_unbound",
      },
    ];
    for (const c of cases) {
      await inUserDo(
        async (s, t) => {
          await enrolled(s);
          const key = await newKey();
          seedDevice(s, key, c.device);
          const lines = captureLog();
          const r = await createDeviceApproval(s, createArgs(s, key, await bodyFor(key, c.body), { policy: policyWith(c.policy) }), deps());
          await t.settle();
          expect(r, c.name).toStrictEqual({ status: "refused", code: "policy" });
          expect(approvalCount(s), c.name).toBe(0);
          const refused = deviceLines(lines, "device.refused");
          expect(refused, c.name).toHaveLength(1);
          const line = JSON.parse(refused[0]!.slice("AUDIT ".length)) as Record<string, unknown>;
          expect(line, c.name).toMatchObject({ event: "device.refused", tenant: "acme", refusal: c.refusal, code: "policy" });
          expect(Object.keys(line).sort(), c.name).toStrictEqual(["code", "deployment", "deviceRef", "event", "refusal", "tenant", "ts", "userRef"]);
          vi.restoreAllMocks();
        },
        { clock: clock() },
      );
    }
  });

  it("the script entry's state is stored: none without one (an older client), bound, or unbound-<k> (D65)", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const key = await newKey();
        seedDevice(s, key);
        for (const [context, state] of [
          [[], "none"],
          [[scriptEntry("2 files, program 0123456789ab")], "bound"],
          [[scriptEntry("4 files, program 0123456789ab (2 not bound: over 256 MiB, unreadable)")], "unbound-2"],
        ] as const) {
          const r = await createDeviceApproval(s, createArgs(s, key, await bodyFor(key, { context: [...context] })), deps());
          expect((r as { status: string }).status, state).toBe("pending");
          expect(deviceColumnsOf(s.storage.sql, (r as { approvalId: string }).approvalId)!.scriptState, state).toBe(state);
        }
      },
      { clock: clock() },
    );
  });

  it("an unavailable script entry, or one off the §10.3 grammar, is invalid_request and stores nothing, whatever the policy (D65)", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const key = await newKey();
        seedDevice(s, key);
        const contexts: unknown[][] = [
          [{ name: "script", status: "unavailable", reason: "program cannot be read" }],
          [{ name: "script", status: "unavailable", reason: "timed out after 2 s" }],
          [scriptEntry("2 files, program 0123456789ab (1 not bound: too big)")],
          [scriptEntry("1 file, program 0123456789ab (1 not bound: unreadable)")],
          [{ ...scriptEntry("2 files, program 0123456789ab"), facts: [] }],
        ];
        for (const context of contexts) {
          for (const policy of [policyWith(), policyWith({ refuseUnboundContext: true })]) {
            const body = await bodyFor(key, { context });
            expect(await createDeviceApproval(s, createArgs(s, key, body, { policy }), deps()), JSON.stringify(context)).toStrictEqual({ status: "refused", code: "invalid_request" });
          }
        }
        expect(approvalCount(s)).toBe(0);
      },
      { clock: clock() },
    );
  });

  it("a revoked or expired device is refused 403 before anything is stored", async () => {
    await inUserDo(
      async (s, t) => {
        await enrolled(s);
        const revoked = await newKey();
        seedDevice(s, revoked);
        revokeDevice(s, revoked.deviceId);
        expect(await createDeviceApproval(s, createArgs(s, revoked, await bodyFor(revoked)), deps())).toStrictEqual({ http: 403 });
        const expiring = await newKey();
        seedDevice(s, expiring, { expiryDays: 30 });
        t.clock.advance(31 * 86_400_000);
        expect(await createDeviceApproval(s, createArgs(s, expiring, await bodyFor(expiring)), deps())).toStrictEqual({ http: 403 });
        const unknown = await newKey();
        expect(await createDeviceApproval(s, createArgs(s, unknown, await bodyFor(unknown)), deps())).toStrictEqual({ http: 403 });
        expect(approvalCount(s)).toBe(0);
      },
      { clock: clock() },
    );
  });

  it("an idempotent retry from the same process returns the open approval; a new recipientKey asks again", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const key = await newKey();
        seedDevice(s, key);
        const body = await bodyFor(key);
        const first = (await createDeviceApproval(s, createArgs(s, key, body), deps())) as { approvalId: string };
        const again = (await createDeviceApproval(s, createArgs(s, key, body), deps())) as { approvalId: string };
        expect(again.approvalId).toBe(first.approvalId);
        const fresh = (await createDeviceApproval(s, createArgs(s, key, await bodyFor(key)), deps())) as { approvalId: string; status: string };
        expect(fresh.status).toBe("pending");
        expect(fresh.approvalId).not.toBe(first.approvalId);
        expect(approvalCount(s)).toBe(2);
      },
      { clock: clock() },
    );
  });

  it("the nonce is recorded first: a replay is 401 invalid_signature, a stale created is 401 stale, a full key is 401 invalid_signature", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const key = await newKey();
        seedDevice(s, key);
        const body = await bodyFor(key);
        const args = createArgs(s, key, body);
        expect((await createDeviceApproval(s, args, deps())) as { status: string }).toMatchObject({ status: "pending" });
        expect(await createDeviceApproval(s, args, deps())).toStrictEqual({ http: 401, reason: "invalid_signature" });
        expect(await createDeviceApproval(s, createArgs(s, key, body, { verified: verified(s, key, { created: Math.floor(s.now() / 1000) - 61 }) }), deps())).toStrictEqual({
          http: 401,
          reason: "stale",
        });
        // a refusal still spends its nonce (a refused request replayed gains nothing)
        const refusedArgs = createArgs(s, key, { ...body, requestDigest: "b".repeat(64) });
        expect(await createDeviceApproval(s, refusedArgs, deps())).toStrictEqual({ status: "refused", code: "digest_mismatch" });
        expect(await createDeviceApproval(s, refusedArgs, deps())).toStrictEqual({ http: 401, reason: "invalid_signature" });
        expect(USER_NONCE_PER_KEY).toBe(256);
        expect(approvalCount(s)).toBe(1);
        // fill the key to its 256 live nonces: the next call is 401 invalid_signature and creates nothing
        const live = s.storage.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM device_nonce WHERE keyid = ?", key.deviceId).one().n;
        s.storage.transactionSync(() => {
          for (let i = live; i < USER_NONCE_PER_KEY; i += 1) expect(recordNonce(s.storage.sql, key.deviceId, newNonce(), Math.floor(s.now() / 1000), s.now(), USER_NONCE_PER_KEY)).toBe("recorded");
        });
        expect(await createDeviceApproval(s, createArgs(s, key, await bodyFor(key)), deps())).toStrictEqual({ http: 401, reason: "invalid_signature" });
        expect(approvalCount(s)).toBe(1);
      },
      { clock: clock() },
    );
  });

  it("a tenant rule lowering pp:run's tier or offering reuse is clamped: the approval is tier 2 with a once grant (D52, fix round 1, item 3)", async () => {
    const rules: TenantPolicy["rules"][] = [
      [{ match: { capability: "pp:run" }, tier: 1 }],
      [{ match: { deployment: "pp-device" }, grant: { reuseSeconds: 3600 } }],
      [{ match: { capability: "pp:*" }, tier: 1, grant: { reuseSeconds: 3600 } }],
    ];
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const key = await newKey();
        seedDevice(s, key);
        for (const r of rules) {
          const policy = { ...policyWith(), rules: r };
          const created = (await createDeviceApproval(s, createArgs(s, key, await bodyFor(key), { policy }), deps())) as { status: string; approvalId: string; tier: number };
          expect(created, JSON.stringify(r)).toMatchObject({ status: "pending", tier: 2 });
          const row = rowById(s.storage.sql, created.approvalId)!;
          expect({ tier: row.tier, minTier: row.minTier, grantSpec: row.grantSpec }).toStrictEqual({ tier: 2, minTier: 2, grantSpec: { mode: "once" } });
          approve(s, created.approvalId);
          expect(s.storage.sql.exec<{ mode: string }>('SELECT mode FROM "grant" WHERE approvalId = ?', created.approvalId).one().mode).toBe("once");
        }
      },
      { clock: clock() },
    );
  });

  it("the owner without a passkey is not_enrolled; a refused create logs no request text (B7)", async () => {
    await inUserDo(
      async (s, t) => {
        const key = await newKey();
        seedDevice(s, key);
        const lines = captureLog();
        const r = await createDeviceApproval(s, createArgs(s, key, await bodyFor(key)), deps());
        expect(r).toStrictEqual({ status: "not_enrolled", enrolUrl: `https://${HOST}/enrol` });
        await createDeviceApproval(s, createArgs(s, key, await bodyFor(key, { program: "/bin/sh", argv: ["sh", "-c", "prod-argv-marker"] })), deps());
        await t.settle();
        const dump = JSON.stringify([lines, listHistory(s, 50)]);
        for (const marker of ["prod-argv-marker", "secret-project", "laptop-name-marker", "cf-prod-ref-marker", key.publicKey, key.deviceId]) expect(dump).not.toContain(marker);
      },
      { clock: clock() },
    );
  });
});

// ---------------------------------------------------------------------------
// Shared helpers for the approval-id operations

const ACTOR = { issuer: "https://idp.example", subject: "alice-subject" };

/** Approves `approvalId` as the owner with a fresh passkey decision (the decide path, unchanged). */
function approve(s: UserState, approvalId: string): void {
  const r = applyDecision(
    s,
    {
    approvalId,
    actorUserId: s.who.userId,
    decision: { outcome: "approved", actor: ACTOR, assurance: { method: "passkey", userVerified: true, authTime: Math.floor(s.now() / 1000) }, evidence: { credentialRef: "abcdefabcdef" } },
    },
    { auditPort: recordingPort() },
  );
  if (!r.ok) throw new Error(JSON.stringify(r));
}

/** A pending device approval of `key` (seeding the device and the owner's enrolment when needed). */
async function devicePending(s: UserState, key: Key, o: BindingOpts = {}): Promise<{ approvalId: string; body: { binding: Record<string, unknown>; requestDigest: string } }> {
  if (getDevice(s, key.deviceId) === null) seedDevice(s, key);
  if (s.storage.sql.exec("SELECT name FROM sqlite_master WHERE name = 'credential'").toArray().length === 0) await enrolled(s);
  const body = await bodyFor(key, o);
  const r = await createDeviceApproval(s, createArgs(s, key, body), deps());
  if (!("status" in r) || r.status !== "pending") throw new Error(JSON.stringify(r));
  return { approvalId: r.approvalId, body };
}

// ---------------------------------------------------------------------------
// approvals/get and approvals/cancel

describe("deviceGetApproval and deviceCancelApproval (P4B-09, B8, D16)", () => {
  it("get and cancel on another device's approval answer not_found exactly as for a missing id", async () => {
    await inUserDo(
      async (s) => {
        const a = await newKey();
        const b = await newKey();
        const mine = await devicePending(s, a);
        seedDevice(s, b);
        const plain = await newPending(s, { sessionRef: "fedcba9876543210" });
        const missing = "QUFBQUFBQUFBQUFBQUFBQQ";
        for (const id of [mine.approvalId, plain, missing, "not-an-id", ""]) {
          expect(await deviceGetApproval(s, { verified: verified(s, b), approvalId: id, waitMs: 0 }, deps()), id).toStrictEqual({ status: "not_found" });
          expect(await deviceCancelApproval(s, { verified: verified(s, b), approvalId: id }, deps()), id).toStrictEqual({ status: "not_found" });
        }
        // the owner's device still sees its approval pending; nothing moved
        expect(rowById(s.storage.sql, mine.approvalId)!.state).toBe("pending");
        expect(await deviceGetApproval(s, { verified: verified(s, a), approvalId: mine.approvalId, waitMs: 0 }, deps())).toMatchObject({ status: "pending" });
      },
      { clock: clock() },
    );
  });

  it("get long-polls and wakes on the owner's decision with the new state", async () => {
    await inUserDo(
      async (s) => {
        const key = await newKey();
        const { approvalId } = await devicePending(s, key);
        const pending = deviceGetApproval(s, { verified: verified(s, key), approvalId, waitMs: 25_000 }, deps());
        await new Promise((r) => setTimeout(r, 10));
        approve(s, approvalId);
        const r = await pending;
        expect(r).toStrictEqual({ status: "approved", expiresAt: new Date(rowById(s.storage.sql, approvalId)!.expiresAt).toISOString() });
      },
      { clock: clock() },
    );
  });

  it("get records the nonce before it waits: a replay is 401 invalid_signature, and waitMs must be an integer 0..25000", async () => {
    await inUserDo(
      async (s) => {
        const key = await newKey();
        const { approvalId } = await devicePending(s, key);
        const args = { verified: verified(s, key), approvalId, waitMs: 0 };
        expect(await deviceGetApproval(s, args, deps())).toMatchObject({ status: "pending" });
        expect(await deviceGetApproval(s, args, deps())).toStrictEqual({ http: 401, reason: "invalid_signature" });
        for (const waitMs of [-1, 25_001, 1.5, Number.NaN, "10" as unknown as number]) {
          await expect(deviceGetApproval(s, { verified: verified(s, key), approvalId, waitMs }, deps())).rejects.toThrow("papers-please: invalid_request");
        }
      },
      { clock: clock() },
    );
  });

  it("cancel moves a pending device approval to cancelled and answers the state after the call; a decided one answers its state", async () => {
    await inUserDo(
      async (s) => {
        const key = await newKey();
        const first = await devicePending(s, key);
        expect(await deviceCancelApproval(s, { verified: verified(s, key), approvalId: first.approvalId }, deps())).toStrictEqual({ status: "cancelled" });
        expect(rowById(s.storage.sql, first.approvalId)!.state).toBe("cancelled");
        expect(await deviceCancelApproval(s, { verified: verified(s, key), approvalId: first.approvalId }, deps())).toStrictEqual({ status: "cancelled" });
        const second = await devicePending(s, key);
        approve(s, second.approvalId);
        expect(await deviceCancelApproval(s, { verified: verified(s, key), approvalId: second.approvalId }, deps())).toStrictEqual({ status: "approved" });
      },
      { clock: clock() },
    );
  });

  it("get and cancel from a revoked device are 403 and read nothing", async () => {
    await inUserDo(
      async (s) => {
        const key = await newKey();
        const { approvalId } = await devicePending(s, key);
        revokeDevice(s, key.deviceId);
        expect(await deviceGetApproval(s, { verified: verified(s, key), approvalId, waitMs: 0 }, deps())).toStrictEqual({ http: 403 });
        expect(await deviceCancelApproval(s, { verified: verified(s, key), approvalId }, deps())).toStrictEqual({ http: 403 });
        expect(rowById(s.storage.sql, approvalId)!.state).toBe("pending");
      },
      { clock: clock() },
    );
  });
});

// ---------------------------------------------------------------------------
// release (D26, D23, B8)

const VERIFIER = "vault-test";

function releaseBodyText(o: Record<string, unknown>): string {
  return JSON.stringify(o);
}

function b64(text: string | Uint8Array): string {
  return b64urlEncode(typeof text === "string" ? new TextEncoder().encode(text) : text);
}

/** An approved device approval of `key`, ready to release. */
async function approvedFor(s: UserState, key: Key, o: BindingOpts = {}) {
  const p = await devicePending(s, key, o);
  approve(s, p.approvalId);
  const recipientKey = p.body.binding.recipientKey as string;
  const text = releaseBodyText({ approvalId: p.approvalId, requestDigest: p.body.requestDigest, recipientKey });
  return { ...p, recipientKey, text };
}

function releaseArgs(s: UserState, key: Key, text: string, o: Partial<DeviceReleaseArgs> = {}): DeviceReleaseArgs {
  return { verified: verified(s, key), body: b64(text), policy: policyWith(), verifier: VERIFIER, ...o };
}

type GrantMarks = { consumedAt: number | null; releasedAt: number | null };
const grantOf = (s: UserState, approvalId: string): GrantMarks =>
  s.storage.sql.exec<GrantMarks>('SELECT consumedAt, releasedAt FROM "grant" WHERE approvalId = ?', approvalId).one();

describe("deviceRelease (P4B-09, D26, D23, B8)", () => {
  it("release returns the stored entries once, from the stored row; two concurrent releases give exactly one", async () => {
    await inUserDo(
      async (s) => {
        const key = await newKey();
        const a = await approvedFor(s, key, { env: [{ name: "TOKEN", ref: "cf-prod-ref-marker", field: "cred ential", version: "4" }, { name: "ACCOUNT", ref: "cf-acct", field: "account id" }] });
        const r = await deviceRelease(s, releaseArgs(s, key, a.text), deps());
        expect(r).toStrictEqual({
          ok: true,
          deviceId: key.deviceId,
          approvalId: a.approvalId,
          requestDigest: a.body.requestDigest,
          recipientKey: a.recipientKey,
          approverRef: await approverRefOf(s.who.tenant, s.who.userId),
          entries: [
            { name: "ACCOUNT", ref: "cf-acct", field: "account id" },
            { name: "TOKEN", ref: "cf-prod-ref-marker", version: "4", field: "cred ential" },
          ],
        });
        expect(Object.getPrototypeOf(r)).toBe(Object.prototype);
        expect(grantOf(s, a.approvalId)).toStrictEqual({ consumedAt: s.now(), releasedAt: s.now() });
        const events = listHistory(s, 50).map((h) => h.event);
        expect(events).toContain("grant.redeemed");
        expect(events).toContain("grant.verified-for-release");
        // the second is no_grant, and nothing is marked again
        expect(await deviceRelease(s, releaseArgs(s, key, a.text), deps())).toStrictEqual({ ok: false, code: "no_grant" });

        const b = await approvedFor(s, key);
        const both = await Promise.all([deviceRelease(s, releaseArgs(s, key, b.text), deps()), deviceRelease(s, releaseArgs(s, key, b.text), deps())]);
        expect(both.filter((x) => x.ok)).toHaveLength(1);
        expect(both.filter((x) => !x.ok)).toStrictEqual([{ ok: false, code: "no_grant" }]);
      },
      { clock: clock() },
    );
  });

  it("release before approval, after a second release, with another requestDigest or another recipientKey is no_grant and marks nothing", async () => {
    await inUserDo(
      async (s) => {
        const key = await newKey();
        const p = await devicePending(s, key);
        const recipientKey = p.body.binding.recipientKey as string;
        const before = releaseBodyText({ approvalId: p.approvalId, requestDigest: p.body.requestDigest, recipientKey });
        expect(await deviceRelease(s, releaseArgs(s, key, before), deps())).toStrictEqual({ ok: false, code: "no_grant" });
        approve(s, p.approvalId);
        const otherDigest = releaseBodyText({ approvalId: p.approvalId, requestDigest: "c".repeat(64), recipientKey });
        const otherKey = releaseBodyText({ approvalId: p.approvalId, requestDigest: p.body.requestDigest, recipientKey: (await newKey()).publicKey });
        for (const t of [otherDigest, otherKey]) expect(await deviceRelease(s, releaseArgs(s, key, t), deps())).toStrictEqual({ ok: false, code: "no_grant" });
        expect(grantOf(s, p.approvalId)).toStrictEqual({ consumedAt: null, releasedAt: null });
        // still releasable with the right body: nothing was marked
        expect((await deviceRelease(s, releaseArgs(s, key, before), deps())).ok).toBe(true);
      },
      { clock: clock() },
    );
  });

  it("another device's approval, a plain approval and a missing id are not_found, checked first and marking nothing", async () => {
    await inUserDo(
      async (s) => {
        const a = await newKey();
        const b = await newKey();
        const mine = await approvedFor(s, a);
        seedDevice(s, b);
        expect(await deviceRelease(s, releaseArgs(s, b, mine.text), deps())).toStrictEqual({ ok: false, code: "not_found" });
        const plain = await newPending(s, { sessionRef: "fedcba9876543210" });
        approve(s, plain);
        for (const id of [plain, "QUFBQUFBQUFBQUFBQUFBQQ"]) {
          const t = releaseBodyText({ approvalId: id, requestDigest: mine.body.requestDigest, recipientKey: mine.recipientKey });
          expect(await deviceRelease(s, releaseArgs(s, b, t), deps())).toStrictEqual({ ok: false, code: "not_found" });
        }
        expect(grantOf(s, mine.approvalId)).toStrictEqual({ consumedAt: null, releasedAt: null });
      },
      { clock: clock() },
    );
  });

  it("an approval whose device columns name another key, or whose device columns are damaged, is not_found and marks nothing (S2-a, B8)", async () => {
    await inUserDo(
      async (s) => {
        const a = await newKey();
        const b = await newKey();
        seedDevice(s, b);
        const foreign = await approvedFor(s, a);
        s.storage.sql.exec("UPDATE approval SET deviceId = ? WHERE approvalId = ?", b.deviceId, foreign.approvalId);
        expect(await deviceRelease(s, releaseArgs(s, a, foreign.text), deps())).toStrictEqual({ ok: false, code: "not_found" });
        expect(grantOf(s, foreign.approvalId)).toStrictEqual({ consumedAt: null, releasedAt: null });

        const damaged = await approvedFor(s, a);
        s.storage.sql.exec("UPDATE approval SET deviceEntries = ? WHERE approvalId = ?", "[]", damaged.approvalId);
        expect(await deviceRelease(s, releaseArgs(s, a, damaged.text), deps())).toStrictEqual({ ok: false, code: "not_found" });
        expect(grantOf(s, damaged.approvalId)).toStrictEqual({ consumedAt: null, releasedAt: null });
      },
      { clock: clock() },
    );
  });

  it("an approval whose principal names another key, its device columns still this key's, is not_found to get, cancel and release and marks nothing (B8, M1-approval N3)", async () => {
    await inUserDo(
      async (s) => {
        const a = await newKey();
        const b = await newKey();
        seedDevice(s, b);
        const foreign = await approvedFor(s, a);
        s.storage.sql.exec("UPDATE approval SET principal = ? WHERE approvalId = ?", b.deviceId, foreign.approvalId);
        expect(await deviceGetApproval(s, { verified: verified(s, a), approvalId: foreign.approvalId, waitMs: 0 }, deps())).toStrictEqual({ status: "not_found" });
        expect(await deviceCancelApproval(s, { verified: verified(s, a), approvalId: foreign.approvalId }, deps())).toStrictEqual({ status: "not_found" });
        expect(await deviceRelease(s, releaseArgs(s, a, foreign.text), deps())).toStrictEqual({ ok: false, code: "not_found" });
        expect(grantOf(s, foreign.approvalId)).toStrictEqual({ consumedAt: null, releasedAt: null });
      },
      { clock: clock() },
    );
  });

  it("a tenant policy tightened after approval makes release policy, unmarked; loosened again it releases", async () => {
    await inUserDo(
      async (s, t) => {
        const key = await newKey();
        const a = await approvedFor(s, key);
        const lines = captureLog();
        expect(await deviceRelease(s, releaseArgs(s, key, a.text, { policy: policyWith({ minAssurance: "enclave-app-bound" }) }), deps())).toStrictEqual({ ok: false, code: "policy" });
        expect(grantOf(s, a.approvalId)).toStrictEqual({ consumedAt: null, releasedAt: null });
        // the device's own allow-list narrowed after approval is policy too
        s.storage.sql.exec("UPDATE device SET allowedRefs = ? WHERE deviceId = ?", JSON.stringify(["cf-acct"]), key.deviceId);
        expect(await deviceRelease(s, releaseArgs(s, key, a.text), deps())).toStrictEqual({ ok: false, code: "policy" });
        s.storage.sql.exec("UPDATE device SET allowedRefs = ? WHERE deviceId = ?", JSON.stringify(["*"]), key.deviceId);
        await t.settle();
        expect(deviceLines(lines, "device.refused").map((l) => (JSON.parse(l.slice(6)) as { refusal: string }).refusal)).toStrictEqual(["assurance", "allow_list"]);
        expect((await deviceRelease(s, releaseArgs(s, key, a.text), deps())).ok).toBe(true);
      },
      { clock: clock() },
    );
  });

  it("script files bound by size only: released while refuseUnboundContext is off, policy (unmarked) once it is on (D65)", async () => {
    await inUserDo(
      async (s, t) => {
        const key = await newKey();
        const a = await approvedFor(s, key, { context: [scriptEntry("3 files, program 0123456789ab (1 not bound: unreadable)")] });
        const lines = captureLog();
        expect(await deviceRelease(s, releaseArgs(s, key, a.text, { policy: policyWith({ refuseUnboundContext: true }) }), deps())).toStrictEqual({ ok: false, code: "policy" });
        expect(grantOf(s, a.approvalId)).toStrictEqual({ consumedAt: null, releasedAt: null });
        await t.settle();
        expect(deviceLines(lines, "device.refused").map((l) => (JSON.parse(l.slice(6)) as { refusal: string }).refusal)).toStrictEqual(["context_unbound"]);
        expect((await deviceRelease(s, releaseArgs(s, key, a.text), deps())).ok).toBe(true);
      },
      { clock: clock() },
    );
  });

  it("an inline interpreter allowed at create is refused at release once the tenant disallows it (the stored binding is validated again)", async () => {
    await inUserDo(
      async (s) => {
        const key = await newKey();
        seedDevice(s, key);
        await enrolled(s);
        const body = await bodyFor(key, { program: "/bin/sh", argv: ["sh", "-c", "echo hi"] });
        const created = (await createDeviceApproval(s, createArgs(s, key, body, { policy: policyWith({ allowInlineInterpreters: true }) }), deps())) as { approvalId: string };
        approve(s, created.approvalId);
        const text = releaseBodyText({ approvalId: created.approvalId, requestDigest: body.requestDigest, recipientKey: body.binding.recipientKey });
        expect(await deviceRelease(s, releaseArgs(s, key, text), deps())).toStrictEqual({ ok: false, code: "policy" });
        expect((await deviceRelease(s, releaseArgs(s, key, text, { policy: policyWith({ allowInlineInterpreters: true }) }), deps())).ok).toBe(true);
      },
      { clock: clock() },
    );
  });

  it("a body the vault would refuse is 400 before anything is marked: BOM, extra or missing member, duplicate member, invalid UTF-8, non-canonical base64url", async () => {
    await inUserDo(
      async (s) => {
        const key = await newKey();
        const a = await approvedFor(s, key);
        const good = { approvalId: a.approvalId, requestDigest: a.body.requestDigest, recipientKey: a.recipientKey };
        const bodies: string[] = [
          b64("﻿" + a.text),
          b64(JSON.stringify({ ...good, extra: 1 })),
          b64(JSON.stringify({ approvalId: good.approvalId, requestDigest: good.requestDigest })),
          b64(a.text.slice(0, -1) + `,"approvalId":"${a.approvalId}"}`),
          b64(new Uint8Array([...new TextEncoder().encode(a.text.slice(0, -1)), 0x2c, 0x22, 0xff, 0x22, 0x3a, 0x31, 0x7d])),
          b64(JSON.stringify({ ...good, requestDigest: good.requestDigest.toUpperCase() })),
          b64(JSON.stringify({ ...good, approvalId: 7 })),
          b64(a.text) + "=",
          "!!!",
        ];
        for (const body of bodies) expect(await deviceRelease(s, releaseArgs(s, key, "", { body }), deps()), body.slice(0, 40)).toStrictEqual({ ok: false, http: 400 });
        expect(grantOf(s, a.approvalId)).toStrictEqual({ consumedAt: null, releasedAt: null });
        // whitespace and member order are fine (the vault accepts them too)
        const spaced = ` { "recipientKey" : "${good.recipientKey}", "requestDigest": "${good.requestDigest}", "approvalId": "${good.approvalId}" } `;
        expect((await deviceRelease(s, releaseArgs(s, key, spaced), deps())).ok).toBe(true);
      },
      { clock: clock() },
    );
  });

  it("release after the owner denied, after a device cancel and after the approval expired is no_grant and marks nothing (fix round 1, item 3)", async () => {
    await inUserDo(
      async (s, t) => {
        const key = await newKey();
        const textOf = (p: { approvalId: string; body: { binding: Record<string, unknown>; requestDigest: string } }) =>
          releaseBodyText({ approvalId: p.approvalId, requestDigest: p.body.requestDigest, recipientKey: p.body.binding.recipientKey });
        const denied = await devicePending(s, key);
        const r = applyDecision(
          s,
          { approvalId: denied.approvalId, actorUserId: s.who.userId, decision: { outcome: "denied", actor: ACTOR, assurance: { method: "passkey", userVerified: true, authTime: Math.floor(s.now() / 1000) }, evidence: { credentialRef: "abcdefabcdef" } } },
          { auditPort: recordingPort() },
        );
        expect(r).toMatchObject({ ok: true, state: "denied" });
        // other refs than the denied one, which the device's cool-down now holds back (D64)
        const cancelled = await devicePending(s, key, { env: [{ name: "TOKEN", ref: "ref-cancelled", field: "credential" }] });
        expect(await deviceCancelApproval(s, { verified: verified(s, key), approvalId: cancelled.approvalId }, deps())).toStrictEqual({ status: "cancelled" });
        const expired = await devicePending(s, key, { env: [{ name: "TOKEN", ref: "ref-expired", field: "credential" }] });
        t.clock.advance(121_000);
        for (const p of [denied, cancelled, expired]) {
          expect(await deviceRelease(s, releaseArgs(s, key, textOf(p)), deps()), rowById(s.storage.sql, p.approvalId)!.state).toStrictEqual({ ok: false, code: "no_grant" });
        }
        expect(await deviceGetApproval(s, { verified: verified(s, key), approvalId: expired.approvalId, waitMs: 0 }, deps())).toMatchObject({ status: "expired" });
        expect(s.storage.sql.exec<{ n: number }>('SELECT COUNT(*) AS n FROM "grant" WHERE consumedAt IS NOT NULL OR releasedAt IS NOT NULL').one().n).toBe(0);
      },
      { clock: clock() },
    );
  });

  it("release of an owner-revoked grant, or past releaseNotAfter, is no_grant and marks nothing (fix round 1, item 3)", async () => {
    await inUserDo(
      async (s, t) => {
        const key = await newKey();
        const revoked = await approvedFor(s, key);
        const grantId = s.storage.sql.exec<{ grantId: string }>('SELECT grantId FROM "grant" WHERE approvalId = ?', revoked.approvalId).one().grantId;
        expect(revokeGrant(s.storage, grantId, "owner", s.now())).toBe(true);
        expect(await deviceRelease(s, releaseArgs(s, key, revoked.text), deps())).toStrictEqual({ ok: false, code: "no_grant" });
        expect(grantOf(s, revoked.approvalId)).toStrictEqual({ consumedAt: null, releasedAt: null });
        // the once life lifted far out, so only releaseNotAfter (decision + 600 s) stops it
        const late = await approvedFor(s, key);
        s.storage.sql.exec('UPDATE "grant" SET expiresAt = ? WHERE approvalId = ?', s.now() + 86_400_000, late.approvalId);
        t.clock.advance(600_001);
        expect(await deviceRelease(s, releaseArgs(s, key, late.text), deps())).toStrictEqual({ ok: false, code: "no_grant" });
        expect(grantOf(s, late.approvalId)).toStrictEqual({ consumedAt: null, releasedAt: null });
      },
      { clock: clock() },
    );
  });

  it("a device that expires between admission and the policy check is 403, never policy, and marks nothing (fix round 1, item 7)", async () => {
    // a clock that moves 1 ms per read once armed: some offset puts the expiry between the two reads
    let t = T0;
    let armed = false;
    const stepping: TestClock = {
      now: () => {
        const v = t;
        if (armed) t += 1;
        return v;
      },
      set: (ms) => {
        t = ms;
      },
      advance: (ms) => {
        t += ms;
      },
    };
    await inUserDo(
      async (s, tools) => {
        const key = await newKey();
        seedDevice(s, key, { expiryDays: 30 });
        await enrolled(s);
        const expiresAt = getDevice(s, key.deviceId)!.expiresAt!;
        const seen = new Set<string>();
        for (let c = 1; c <= 5; c += 1) {
          armed = false;
          tools.clock.set(expiresAt - 60_000);
          const a = await approvedFor(s, key);
          const args = releaseArgs(s, key, a.text);
          tools.clock.set(expiresAt - c);
          armed = true;
          const r = await deviceRelease(s, args, deps());
          armed = false;
          expect(r, `offset ${c}`).not.toStrictEqual({ ok: false, code: "policy" });
          seen.add(JSON.stringify(r.ok ? { ok: true } : r));
          if (!r.ok) expect(grantOf(s, a.approvalId)).toStrictEqual({ consumedAt: null, releasedAt: null });
        }
        expect([...seen].sort()).toStrictEqual([JSON.stringify({ ok: false, http: 403 }), JSON.stringify({ ok: true })].sort());
      },
      { clock: stepping },
    );
  });

  it("a replayed nonce is 401, a revoked device 403, and neither marks the grant", async () => {
    await inUserDo(
      async (s) => {
        const key = await newKey();
        const a = await approvedFor(s, key);
        const args = releaseArgs(s, key, a.text, { policy: policyWith({ minAssurance: "enclave-app-bound" }) });
        expect(await deviceRelease(s, args, deps())).toStrictEqual({ ok: false, code: "policy" });
        expect(await deviceRelease(s, { ...args, policy: policyWith() }, deps())).toStrictEqual({ ok: false, http: 401, reason: "invalid_signature" });
        revokeDevice(s, key.deviceId);
        expect(await deviceRelease(s, releaseArgs(s, key, a.text), deps())).toStrictEqual({ ok: false, http: 403 });
        expect(grantOf(s, a.approvalId)).toStrictEqual({ consumedAt: null, releasedAt: null });
      },
      { clock: clock() },
    );
  });

  it("past the grant's once life the release is no_grant; nothing in a line, history row or answer but refs (B7)", async () => {
    await inUserDo(
      async (s, t) => {
        const key = await newKey();
        const lines = captureLog();
        const a = await approvedFor(s, key);
        const r = await deviceRelease(s, releaseArgs(s, key, a.text), deps());
        expect(r.ok).toBe(true);
        const b = await approvedFor(s, key);
        t.clock.advance(301_000);
        expect(await deviceRelease(s, releaseArgs(s, key, b.text), deps())).toStrictEqual({ ok: false, code: "no_grant" });
        await t.settle();
        const dump = JSON.stringify([lines, listHistory(s, 50), s.storage.sql.exec("SELECT * FROM audit_outbox").toArray()]);
        for (const marker of ["prod-argv-marker", "secret-project", "laptop-name-marker", "cf-prod-ref-marker", key.publicKey, a.recipientKey]) expect(dump).not.toContain(marker);
      },
      { clock: clock() },
    );
  });
});

// ---------------------------------------------------------------------------
// noteEntryLabels (approval redesign card C, §2.1 #2): display-only, strict, all or nothing

const labelRows = (s: UserState): { ref: string; label: string }[] => {
  if (s.storage.sql.exec("SELECT name FROM sqlite_master WHERE name = 'entry_label'").toArray().length === 0) return [];
  return s.storage.sql.exec<{ ref: string; label: string }>("SELECT ref, label FROM entry_label ORDER BY ref").toArray();
};

const LABEL_MARKER = "Cloudflare prod token label-marker";

describe("noteEntryLabels (approval redesign card C)", () => {
  it("an approved device approval's own refs are stored, and a later approval for the same ref shows the label; other refs show null", async () => {
    await inUserDo(
      async (s) => {
        const key = await newKey();
        const a = await approvedFor(s, key);
        expect((await deviceRelease(s, releaseArgs(s, key, a.text), deps())).ok).toBe(true);
        const r = await noteEntryLabels(s, { approvalId: a.approvalId, deviceId: key.deviceId, verifier: VERIFIER, labels: [{ ref: "cf-prod-ref-marker", label: LABEL_MARKER }] });
        expect(r).toStrictEqual({ ok: true });
        expect(Object.getPrototypeOf(r)).toBe(Object.prototype);
        expect(labelRows(s)).toStrictEqual([{ ref: "cf-prod-ref-marker", label: LABEL_MARKER }]);
        const later = await devicePending(s, key, { env: [{ name: "TOKEN", ref: "cf-prod-ref-marker", field: "credential" }, { name: "OTHER", ref: "never-labelled", field: "credential" }] });
        const view = await approvalsRpc(s, deps()).viewApproval(later.approvalId);
        expect(view!.device!.entries).toStrictEqual([
          { name: "OTHER", ref: "never-labelled", field: "credential", label: null },
          { name: "TOKEN", ref: "cf-prod-ref-marker", field: "credential", label: LABEL_MARKER },
        ]);
        // the released approval's own view shows it too
        const own = await approvalsRpc(s, deps()).viewApproval(a.approvalId);
        expect(own!.device!.entries.find((e) => e.ref === "cf-prod-ref-marker")!.label).toBe(LABEL_MARKER);
        // a later report for the same ref replaces the label
        expect(await noteEntryLabels(s, { approvalId: a.approvalId, deviceId: key.deviceId, verifier: VERIFIER, labels: [{ ref: "cf-prod-ref-marker", label: "Renamed" }, { ref: "cf-acct", label: "Account" }] })).toStrictEqual({ ok: true });
        expect(labelRows(s)).toStrictEqual([{ ref: "cf-acct", label: "Account" }, { ref: "cf-prod-ref-marker", label: "Renamed" }]);
        // the RPC surface answers the same
        expect(await deviceServiceRpc(s, deps()).noteEntryLabels({ approvalId: a.approvalId, deviceId: key.deviceId, verifier: VERIFIER, labels: [{ ref: "cf-acct", label: "Acct" }] })).toStrictEqual({ ok: true });
      },
      { clock: clock() },
    );
  });

  it("refuses a pending, denied or missing approval, another device's approval, a plain approval, a ref not in the entries, 17 labels, an unclean or 201-unit label and any malformed argument; nothing is written", async () => {
    await inUserDo(
      async (s) => {
        const key = await newKey();
        const other = await newKey();
        const approved = await approvedFor(s, key);
        expect((await deviceRelease(s, releaseArgs(s, key, approved.text), deps())).ok).toBe(true);
        const pending = await devicePending(s, key, { env: [{ name: "TOKEN", ref: "ref-pending", field: "credential" }] });
        const denied = await devicePending(s, key, { env: [{ name: "TOKEN", ref: "ref-denied", field: "credential" }] });
        const d = applyDecision(
          s,
          { approvalId: denied.approvalId, actorUserId: s.who.userId, decision: { outcome: "denied", actor: ACTOR, assurance: { method: "passkey", userVerified: true, authTime: Math.floor(s.now() / 1000) }, evidence: { credentialRef: "abcdefabcdef" } } },
          { auditPort: recordingPort() },
        );
        expect(d).toMatchObject({ ok: true, state: "denied" });
        const foreign = await approvedFor(s, other, { env: [{ name: "TOKEN", ref: "ref-foreign", field: "credential" }] });
        expect((await deviceRelease(s, releaseArgs(s, other, foreign.text), deps())).ok).toBe(true);
        const plain = await newPending(s, { sessionRef: "fedcba9876543210" });
        approve(s, plain);
        const good = { ref: "cf-acct", label: "Account" };
        const seventeen = Array.from({ length: 17 }, (_, i) => ({ ref: i === 0 ? "cf-acct" : `r${i}`, label: "L" }));
        const bad: unknown[] = [
          { approvalId: pending.approvalId, deviceId: key.deviceId, verifier: VERIFIER, labels: [{ ref: "ref-pending", label: "x" }] },
          { approvalId: denied.approvalId, deviceId: key.deviceId, verifier: VERIFIER, labels: [{ ref: "ref-denied", label: "x" }] },
          { approvalId: "QUFBQUFBQUFBQUFBQUFBQQ", deviceId: key.deviceId, verifier: VERIFIER, labels: [good] },
          // another device's approval, named by this device or by the other with this approval's refs
          { approvalId: foreign.approvalId, deviceId: key.deviceId, verifier: VERIFIER, labels: [{ ref: "ref-foreign", label: "x" }] },
          { approvalId: approved.approvalId, deviceId: other.deviceId, verifier: VERIFIER, labels: [good] },
          { approvalId: plain, deviceId: key.deviceId, verifier: VERIFIER, labels: [good] },
          // a ref not in the approval's entries (another approval's), alone or next to a good one: all or nothing
          { approvalId: approved.approvalId, deviceId: key.deviceId, verifier: VERIFIER, labels: [{ ref: "ref-foreign", label: "x" }] },
          { approvalId: approved.approvalId, deviceId: key.deviceId, verifier: VERIFIER, labels: [good, { ref: "ref-pending", label: "x" }] },
          { approvalId: approved.approvalId, deviceId: key.deviceId, verifier: VERIFIER, labels: seventeen },
          { approvalId: approved.approvalId, deviceId: key.deviceId, verifier: VERIFIER, labels: [] },
          { approvalId: approved.approvalId, deviceId: key.deviceId, verifier: VERIFIER, labels: [good, { ref: "cf-prod-ref-marker", label: "bad‮label" }] },
          { approvalId: approved.approvalId, deviceId: key.deviceId, verifier: VERIFIER, labels: [{ ref: "cf-acct", label: "x".repeat(201) }] },
          { approvalId: approved.approvalId, deviceId: key.deviceId, verifier: VERIFIER, labels: [{ ref: "cf-acct", label: "" }] },
          { approvalId: approved.approvalId, deviceId: key.deviceId, verifier: VERIFIER, labels: [good, good] },
          { approvalId: approved.approvalId, deviceId: key.deviceId, verifier: VERIFIER, labels: [good], extra: 1 },
          // the verifier is missing, malformed, or a deployment other than the one that verified the release
          { approvalId: approved.approvalId, deviceId: key.deviceId, labels: [good] },
          { approvalId: approved.approvalId, deviceId: key.deviceId, verifier: 7, labels: [good] },
          { approvalId: approved.approvalId, deviceId: key.deviceId, verifier: "vault-other", labels: [good] },
          { approvalId: approved.approvalId, verifier: VERIFIER, labels: [good] },
          { approvalId: "not-an-id", deviceId: key.deviceId, verifier: VERIFIER, labels: [good] },
          { approvalId: approved.approvalId, deviceId: "not-a-device", verifier: VERIFIER, labels: [good] },
          null,
          "x",
        ];
        for (const b of bad) {
          expect(await noteEntryLabels(s, b as never), JSON.stringify(b)).toStrictEqual({ ok: false });
        }
        expect(labelRows(s)).toStrictEqual([]);
        // the same approval with good labels is still accepted: the refusals changed nothing
        expect(await noteEntryLabels(s, { approvalId: approved.approvalId, deviceId: key.deviceId, verifier: VERIFIER, labels: [good] })).toStrictEqual({ ok: true });
      },
      { clock: clock() },
    );
  });

  it("an approval whose device columns are damaged is refused, not thrown, and nothing is written", async () => {
    await inUserDo(
      async (s) => {
        const key = await newKey();
        const a = await approvedFor(s, key);
        s.storage.sql.exec("UPDATE approval SET deviceEntries = 'not json' WHERE approvalId = ?", a.approvalId);
        expect(await noteEntryLabels(s, { approvalId: a.approvalId, deviceId: key.deviceId, verifier: VERIFIER, labels: [{ ref: "cf-acct", label: "Account" }] })).toStrictEqual({ ok: false });
        expect(labelRows(s)).toStrictEqual([]);
      },
      { clock: clock() },
    );
  });

  it("only after the release, and only from the deployment that verified it (review finding 1): an approved but unreleased approval or another vault deployment is refused and nothing is stored", async () => {
    await inUserDo(
      async (s) => {
        const key = await newKey();
        const a = await approvedFor(s, key);
        const args = { approvalId: a.approvalId, deviceId: key.deviceId, verifier: VERIFIER, labels: [{ ref: "cf-acct", label: "Account" }] };
        // approved, not yet released
        expect(await noteEntryLabels(s, args)).toStrictEqual({ ok: false });
        expect(labelRows(s)).toStrictEqual([]);
        expect((await deviceRelease(s, releaseArgs(s, key, a.text), deps())).ok).toBe(true);
        // released by VERIFIER: another deployment's report is refused
        expect(await noteEntryLabels(s, { ...args, verifier: "vault-other" })).toStrictEqual({ ok: false });
        expect(await deviceServiceRpc(s, deps()).noteEntryLabels({ ...args, verifier: "vault-other" })).toStrictEqual({ ok: false });
        expect(labelRows(s)).toStrictEqual([]);
        // the releasing deployment's report is stored
        expect(await noteEntryLabels(s, args)).toStrictEqual({ ok: true });
        expect(labelRows(s)).toStrictEqual([{ ref: "cf-acct", label: "Account" }]);
      },
      { clock: clock() },
    );
  });

  it("no log line, history row or outbox row carries a label (C13)", async () => {
    await inUserDo(
      async (s, t) => {
        const key = await newKey();
        const lines = captureLog();
        const a = await approvedFor(s, key);
        expect((await deviceRelease(s, releaseArgs(s, key, a.text), deps())).ok).toBe(true);
        expect(await noteEntryLabels(s, { approvalId: a.approvalId, deviceId: key.deviceId, verifier: VERIFIER, labels: [{ ref: "cf-acct", label: LABEL_MARKER }] })).toStrictEqual({ ok: true });
        expect(await noteEntryLabels(s, { approvalId: a.approvalId, deviceId: key.deviceId, verifier: VERIFIER, labels: [{ ref: "ref-not-there", label: LABEL_MARKER }] })).toStrictEqual({ ok: false });
        await t.settle();
        const dump = JSON.stringify([lines, listHistory(s, 50), s.storage.sql.exec("SELECT * FROM audit_outbox").toArray()]);
        expect(dump).not.toContain("label-marker");
      },
      { clock: clock() },
    );
  });
});

// ---------------------------------------------------------------------------
// Enrolment on /devices (D18) and the allow-list

const IDENTITY_REF = "7".repeat(64);
const RP = { rpID: HOST, origin: `https://${HOST}` };

/** Registers a soft passkey for the test user (a real credential). */
async function softEnrol(state: UserState): Promise<SoftAuthenticator> {
  const auth = await SoftAuthenticator.create(HOST);
  const ro = await registrationOptions({ rpID: HOST, rpName: "Papers Please", userId: state.who.userId, userName: "u", challenge: crypto.getRandomValues(new Uint8Array(32)), excludeCredentialIds: [] });
  const reg = await verifyRegistration({
    response: await auth.register({ challenge: ro.challenge, origin: `https://${HOST}`, userId: userHandleBytes(state.who.userId), uv: true, fmt: "none" }),
    expectedChallenge: ro.challenge,
    origin: `https://${HOST}`,
    rpID: HOST,
  });
  if (!reg.ok) throw new Error(reg.reason);
  addCredential(state, newCredentialFrom(reg.credential, { label: "Soft key", enrolledVia: "enrol" }));
  return auth;
}

/**
 * The real device directory as the UserDO's tenant port. The pool cannot
 * reach a second object from inside one, so the directory runs over this
 * object's own storage (its tables, `device_enrolment`, `device_index` and
 * the miss table, do not collide with the user's; these tests record no
 * user-side device nonce).
 */
function tenantWorld(s: UserState) {
  const t = tenantState({ ctx: { storage: s.storage, waitUntil: (p: Promise<unknown>) => s.waitUntil(p) } as never, env: s.env, tenant: s.who.tenant, now: () => s.now() });
  const d = deviceDirectoryRpc(t);
  const run = <R>(fn: (x: DeviceDirectoryRpc) => Promise<R>): Promise<R> => fn(d);
  const port: DeviceTenantPort = {
    lookupEnrolment: (a) => d.lookupEnrolment(a),
    claimEnrolment: (a) => d.claimEnrolment(a),
    activateDevice: (a) => d.activateDevice(a),
    revokeDevice: (a) => d.revokeDevice(a),
    revokeUserDevices: (u) => d.revokeUserDevices(u),
  };
  /** `pp enrol` for a fresh key: the pending enrolment and its code. */
  const startEnrol = async (key: Key): Promise<string> => {
    const r = await d.startEnrolment({ deviceId: key.deviceId, publicKey: key.publicKey, name: "laptop-name-marker", assurance: "tpm", platform: "macos", keyid: key.deviceId, nonce: newNonce(), created: Math.floor(s.now() / 1000), source: `test:${crypto.randomUUID()}` });
    if (r.status !== "pending") throw new Error(r.status);
    return r.userCode;
  };
  return { port, run, startEnrol };
}

function withTenant(port: DeviceTenantPort): DeviceServiceDeps {
  return { ...deps(), deviceTenant: port };
}

describe("enrolDeviceBegin and enrolDeviceFinish (D18)", () => {
  it("begin and finish enrol the device: the UserDO row, then the tenant index active; device.enrolled in history and one line, refs only", async () => {
    const c = clock();
    const key = await newKey();
    await inUserDo(
      async (s, t) => {
        const w = tenantWorld(s);
        const code = await w.startEnrol(key);
        const auth = await softEnrol(s);
        const lines = captureLog();
        const d = withTenant(w.port);
        const begun = await enrolDeviceBegin(s, { identityRef: IDENTITY_REF, rpID: HOST, code, allowedRefs: ["cf-prod"], expiryDays: 90 }, d);
        expect(begun.ok).toBe(true);
        const b = begun as { ok: true; nonce: string; options: { challenge: string } };
        const assertion = await auth.assert({ challenge: b.options.challenge, origin: RP.origin, uv: true });
        const r = await enrolDeviceFinish(s, { identityRef: IDENTITY_REF, ...RP, nonce: b.nonce, code, allowedRefs: ["cf-prod"], expiryDays: 90, assertion }, d);
        expect(r).toStrictEqual({ ok: true, deviceId: key.deviceId });
        const row = getDevice(s, key.deviceId)!;
        expect(row).toMatchObject({ deviceId: key.deviceId, publicKey: key.publicKey, name: "laptop-name-marker", assurance: "tpm", platform: "macos", assertionRef: auth.id, allowedRefs: ["cf-prod"], expiresAt: s.now() + 90 * 86_400_000, revokedAt: null });
        expect(await w.run((x) => x.lookupDevice(key.deviceId))).toMatchObject({ status: "active", userId: s.who.userId });
        await t.settle();
        const hist = listHistory(s, 50).filter((h) => h.event === "device.enrolled");
        expect(hist).toHaveLength(1);
        expect(deviceLines(lines, "device.enrolled")).toHaveLength(1);
        const dump = JSON.stringify([lines, listHistory(s, 50), s.storage.sql.exec("SELECT * FROM audit_outbox").toArray()]);
        for (const marker of ["laptop-name-marker", key.publicKey, key.deviceId, code, "cf-prod"]) expect(dump).not.toContain(marker);
        // listOwnDevices: public fields only, plain objects
        const list = await deviceServiceRpc(s, d).listOwnDevices();
        expect(list).toHaveLength(1);
        expect(list[0]).not.toHaveProperty("publicKey");
        expect(list[0]).toMatchObject({ deviceId: key.deviceId, active: true });
        expect(Object.getPrototypeOf(list[0])).toBe(Object.prototype);
      },
      { clock: c },
    );
  });

  it("finish without a valid assertion stores nothing, and the spent claim cannot be finished later", async () => {
    const c = clock();
    const key = await newKey();
    await inUserDo(
      async (s) => {
        const w = tenantWorld(s);
        const code = await w.startEnrol(key);
        const auth = await softEnrol(s);
        const d = withTenant(w.port);
        const b = (await enrolDeviceBegin(s, { identityRef: IDENTITY_REF, rpID: HOST, code, allowedRefs: [], expiryDays: null }, d)) as { ok: true; nonce: string; options: { challenge: string } };
        // signed over another challenge
        const wrong = await auth.assert({ challenge: b64urlEncode(new Uint8Array(32).fill(1)), origin: RP.origin, uv: true });
        const r = await enrolDeviceFinish(s, { identityRef: IDENTITY_REF, ...RP, nonce: b.nonce, code, allowedRefs: [], expiryDays: null, assertion: wrong }, d);
        expect(r.ok).toBe(false);
        expect(getDevice(s, key.deviceId)).toBeNull();
        expect((await w.run((x) => x.lookupDevice(key.deviceId)))?.status).toBe("pending-claim");
        const again = await auth.assert({ challenge: b.options.challenge, origin: RP.origin, uv: true });
        expect(await enrolDeviceFinish(s, { identityRef: IDENTITY_REF, ...RP, nonce: b.nonce, code, allowedRefs: [], expiryDays: null, assertion: again }, d)).toStrictEqual({ ok: false, reason: "invalid_code" });
        expect(getDevice(s, key.deviceId)).toBeNull();
      },
      { clock: c },
    );
  });

  it("the assertion binds the allow-list and the expiry: a finish with another list or expiry fails and stores nothing", async () => {
    const c = clock();
    for (const changed of [{ allowedRefs: ["*"], expiryDays: 30 as const }, { allowedRefs: ["cf-prod"], expiryDays: 365 as const }]) {
      const key = await newKey();
      await inUserDo(
        async (s) => {
          const w = tenantWorld(s);
          const code = await w.startEnrol(key);
          const auth = await softEnrol(s);
          const d = withTenant(w.port);
          const b = (await enrolDeviceBegin(s, { identityRef: IDENTITY_REF, rpID: HOST, code, allowedRefs: ["cf-prod"], expiryDays: 30 }, d)) as { ok: true; nonce: string; options: { challenge: string } };
          const assertion = await auth.assert({ challenge: b.options.challenge, origin: RP.origin, uv: true });
          const r = await enrolDeviceFinish(s, { identityRef: IDENTITY_REF, ...RP, nonce: b.nonce, code, ...changed, assertion }, d);
          expect(r.ok).toBe(false);
          expect(getDevice(s, key.deviceId)).toBeNull();
        },
        { clock: c },
      );
    }
  });

  it("a wrong code is invalid_code and nothing is minted; a user without a passkey gets no_passkey", async () => {
    const c = clock();
    await inUserDo(
      async (s) => {
        const w = tenantWorld(s);
        const d = withTenant(w.port);
        expect(await enrolDeviceBegin(s, { identityRef: IDENTITY_REF, rpID: HOST, code: "ABCDEFGH", allowedRefs: [], expiryDays: null }, d)).toStrictEqual({ ok: false, reason: "no_passkey" });
        await softEnrol(s);
        expect(await enrolDeviceBegin(s, { identityRef: IDENTITY_REF, rpID: HOST, code: "ABCDEFGH", allowedRefs: [], expiryDays: null }, d)).toStrictEqual({ ok: false, reason: "invalid_code" });
        await expect(enrolDeviceBegin(s, { identityRef: IDENTITY_REF, rpID: HOST, code: "ABCDEFGH", allowedRefs: ["a", "a"], expiryDays: null }, d)).rejects.toThrow("papers-please: invalid_request");
        await expect(enrolDeviceBegin(s, { identityRef: IDENTITY_REF, rpID: HOST, code: "ABCDEFGH", allowedRefs: [], expiryDays: 7 as never }, d)).rejects.toThrow("papers-please: invalid_request");
      },
      { clock: c },
    );
  });

  /** Begin and finish one enrolment of `k` through `d` (a fresh code from the tenant). */
  async function enrolOnce(s: UserState, w: ReturnType<typeof tenantWorld>, auth: SoftAuthenticator, k: Key, d: DeviceServiceDeps) {
    const kc = await w.startEnrol(k);
    const b = (await enrolDeviceBegin(s, { identityRef: IDENTITY_REF, rpID: HOST, code: kc, allowedRefs: [], expiryDays: null }, d)) as { ok: true; nonce: string; options: { challenge: string } };
    const assertion = await auth.assert({ challenge: b.options.challenge, origin: RP.origin, uv: true });
    return enrolDeviceFinish(s, { identityRef: IDENTITY_REF, ...RP, nonce: b.nonce, code: kc, allowedRefs: [], expiryDays: null, assertion }, d);
  }

  it("when activation fails after the row is written, the row is deleted, the tenant drops the claim, and the same key can enrol again (fix round 1, item 5)", async () => {
    const c = clock();
    for (const activate of [async () => ({ ok: false as const, reason: "not_claimed" as const }), async (): Promise<never> => Promise.reject(new Error("tenant down"))]) {
      const k = await newKey();
      await inUserDo(
        async (s) => {
          const w = tenantWorld(s);
          const auth = await softEnrol(s);
          const r = await enrolOnce(s, w, auth, k, withTenant({ ...w.port, activateDevice: activate }));
          expect(r.ok).toBe(false);
          expect(getDevice(s, k.deviceId)).toBeNull();
          expect(await w.run((x) => x.lookupDevice(k.deviceId))).toBeNull();
          expect(listHistory(s, 50).filter((h) => h.event === "device.enrolled")).toHaveLength(0);
          // the owner runs pp enrol again with the same key: it enrols
          expect(await enrolOnce(s, w, auth, k, withTenant(w.port))).toStrictEqual({ ok: true, deviceId: k.deviceId });
          expect(await w.run((x) => x.lookupDevice(k.deviceId))).toMatchObject({ status: "active" });
          expect(getDevice(s, k.deviceId)!.revokedAt).toBeNull();
        },
        { clock: c },
      );
    }
  });

  it("an activation whose answer is lost after the tenant activated: the tenant index is revoked best effort and the device is unusable (fix round 1, item 5a)", async () => {
    await inUserDo(
      async (s) => {
        const w = tenantWorld(s);
        const auth = await softEnrol(s);
        const k = await newKey();
        const lost = { ...w.port, activateDevice: async (a: Parameters<DeviceTenantPort["activateDevice"]>[0]): Promise<never> => {
          await w.port.activateDevice(a);
          throw new Error("answer lost");
        } };
        expect(await enrolOnce(s, w, auth, k, withTenant(lost))).toStrictEqual({ ok: false, reason: "unavailable" });
        expect(await w.run((x) => x.lookupDevice(k.deviceId))).toMatchObject({ status: "revoked" });
        expect(getDevice(s, k.deviceId)).toBeNull();
        expect(await createDeviceApproval(s, createArgs(s, k, await bodyFor(k)), deps())).toStrictEqual({ http: 403 });
        // and a tenant that also fails the revoke: swallowed, the answer is the same, the row is still gone
        const k2 = await newKey();
        const worse = { ...lost, revokeDevice: async (): Promise<never> => Promise.reject(new Error("tenant down")) };
        expect(await enrolOnce(s, w, auth, k2, withTenant(worse))).toStrictEqual({ ok: false, reason: "unavailable" });
        expect(getDevice(s, k2.deviceId)).toBeNull();
        expect(await createDeviceApproval(s, createArgs(s, k2, await bodyFor(k2)), deps())).toStrictEqual({ http: 403 });
      },
      { clock: clock() },
    );
  });
});

describe("allowDeviceBegin and allowDeviceFinish (D18)", () => {
  it("editing the allow-list needs a passkey assertion bound to the exact list", async () => {
    await inUserDo(
      async (s) => {
        const auth = await softEnrol(s);
        const key = await newKey();
        seedDevice(s, key, { allowedRefs: [] });
        const d = deps();
        const b = (await allowDeviceBegin(s, { identityRef: IDENTITY_REF, rpID: HOST, deviceId: key.deviceId, allowedRefs: ["cf-prod"] }, d)) as { ok: true; nonce: string; options: { challenge: string } };
        expect(b.ok).toBe(true);
        const assertion = await auth.assert({ challenge: b.options.challenge, origin: RP.origin, uv: true });
        // another list under the same assertion is refused and changes nothing
        const wrong = await allowDeviceFinish(s, { identityRef: IDENTITY_REF, ...RP, nonce: b.nonce, deviceId: key.deviceId, allowedRefs: ["*"], assertion }, d);
        expect(wrong.ok).toBe(false);
        expect(getDevice(s, key.deviceId)!.allowedRefs).toStrictEqual([]);
        const ok = await allowDeviceFinish(s, { identityRef: IDENTITY_REF, ...RP, nonce: b.nonce, deviceId: key.deviceId, allowedRefs: ["cf-prod"], assertion }, d);
        expect(ok).toStrictEqual({ ok: true });
        expect(getDevice(s, key.deviceId)!.allowedRefs).toStrictEqual(["cf-prod"]);
        // a revoked device cannot be edited
        revokeDevice(s, key.deviceId);
        expect(await allowDeviceBegin(s, { identityRef: IDENTITY_REF, rpID: HOST, deviceId: key.deviceId, allowedRefs: ["*"] }, d)).toStrictEqual({ ok: false, reason: "not_found" });
      },
      { clock: clock() },
    );
  });

  it("an assertion minted for another device, another identity or another purpose is refused, and a finish replayed is refused; nothing changes (fix round 1, item 3)", async () => {
    await inUserDo(
      async (s) => {
        const auth = await softEnrol(s);
        const a = await newKey();
        const b = await newKey();
        seedDevice(s, a, { allowedRefs: [] });
        seedDevice(s, b, { allowedRefs: [] });
        const d = deps();
        type Ceremony = { ok: true; nonce: string; options: { challenge: string } };
        const mint = async (deviceId: string): Promise<{ nonce: string; assertion: Awaited<ReturnType<SoftAuthenticator["assert"]>> }> => {
          const c = (await allowDeviceBegin(s, { identityRef: IDENTITY_REF, rpID: HOST, deviceId, allowedRefs: ["cf-prod"] }, d)) as Ceremony;
          return { nonce: c.nonce, assertion: await auth.assert({ challenge: c.options.challenge, origin: RP.origin, uv: true }) };
        };
        const finish = (deviceId: string, m: { nonce: string; assertion: unknown }, identityRef = IDENTITY_REF) =>
          allowDeviceFinish(s, { identityRef, ...RP, nonce: m.nonce, deviceId, allowedRefs: ["cf-prod"], assertion: m.assertion as never }, d);
        // minted for device a, used on device b
        expect(await finish(b.deviceId, await mint(a.deviceId))).toMatchObject({ ok: false });
        // minted for this identity, presented under another
        expect(await finish(a.deviceId, await mint(a.deviceId), "8".repeat(64))).toMatchObject({ ok: false });
        // minted for an enrolment (purpose enrol-device), used for an allow-list edit
        const w = tenantWorld(s);
        const k = await newKey();
        const kc = await w.startEnrol(k);
        const e = (await enrolDeviceBegin(s, { identityRef: IDENTITY_REF, rpID: HOST, code: kc, allowedRefs: [], expiryDays: null }, withTenant(w.port))) as Ceremony;
        const enrolAssertion = await auth.assert({ challenge: e.options.challenge, origin: RP.origin, uv: true });
        expect(await finish(a.deviceId, { nonce: e.nonce, assertion: enrolAssertion })).toMatchObject({ ok: false });
        expect(getDevice(s, a.deviceId)!.allowedRefs).toStrictEqual([]);
        expect(getDevice(s, b.deviceId)!.allowedRefs).toStrictEqual([]);
        // minted for an allow-list edit, used to finish an enrolment: refused, no row
        const m = await mint(a.deviceId);
        const k2 = await newKey();
        const kc2 = await w.startEnrol(k2);
        expect(await enrolDeviceFinish(s, { identityRef: IDENTITY_REF, ...RP, nonce: m.nonce, code: kc2, allowedRefs: [], expiryDays: null, assertion: m.assertion }, withTenant(w.port))).toMatchObject({ ok: false });
        expect(getDevice(s, k2.deviceId)).toBeNull();
        // the right finish, then the same finish replayed
        const good = await mint(a.deviceId);
        expect(await finish(a.deviceId, good)).toStrictEqual({ ok: true });
        expect(await finish(a.deviceId, good)).toMatchObject({ ok: false, reason: "replay" });
        // a successful enrolment finish replayed
        const k3 = await newKey();
        const kc3 = await w.startEnrol(k3);
        const e3 = (await enrolDeviceBegin(s, { identityRef: IDENTITY_REF, rpID: HOST, code: kc3, allowedRefs: [], expiryDays: null }, withTenant(w.port))) as Ceremony;
        const as3 = await auth.assert({ challenge: e3.options.challenge, origin: RP.origin, uv: true });
        const fin3 = { identityRef: IDENTITY_REF, ...RP, nonce: e3.nonce, code: kc3, allowedRefs: [] as string[], expiryDays: null, assertion: as3 };
        expect(await enrolDeviceFinish(s, fin3, withTenant(w.port))).toStrictEqual({ ok: true, deviceId: k3.deviceId });
        expect(await enrolDeviceFinish(s, fin3, withTenant(w.port))).toMatchObject({ ok: false });
        expect(listDevicesCount(s)).toBe(3);
      },
      { clock: clock() },
    );
  });
});

const listDevicesCount = (s: UserState): number => s.storage.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM device").one().n;

// ---------------------------------------------------------------------------
// Revocation (D33)

describe("revokeOwnDevice (D33 cascade)", () => {
  /** An active device: pending enrolment, claim, row, activation (the D18 order without the passkey). */
  async function activeDevice(s: UserState, w: ReturnType<typeof tenantWorld>): Promise<Key> {
    const key = await newKey();
    const code = await w.startEnrol(key);
    const claim = await w.port.claimEnrolment({ code, userId: s.who.userId });
    if (!claim.ok) throw new Error(claim.reason);
    seedDevice(s, key);
    const a = await w.port.activateDevice({ deviceId: key.deviceId, userId: s.who.userId, publicKey: key.publicKey, expiresAt: null });
    if (!a.ok) throw new Error(a.reason);
    return key;
  }

  const grantRevoked = (s: UserState, approvalId: string) =>
    s.storage.sql.exec<{ revokedAt: number | null; revokedBy: string | null }>('SELECT revokedAt, revokedBy FROM "grant" WHERE approvalId = ?', approvalId).one();

  it("on a phase-1-shaped object the first cascade migrates and then creates the approval.deviceId index, without throwing (S2-e)", async () => {
    await inUserDo(
      async (s) => {
        const sql = s.storage.sql;
        for (const ddl of PHASE1_USER_DDL) sql.exec(ddl);
        const w = tenantWorld(s);
        const a = await activeDevice(s, w);
        expect(await revokeOwnDevice(s, a.deviceId, withTenant(w.port))).toStrictEqual({ ok: true, changed: true });
        expect(schemaVersion(sql)).toBe(USER_SCHEMA.length);
        const idx = sql.exec<{ name: string }>("SELECT name FROM sqlite_master WHERE type = 'index' AND name = 'approval_by_device'").toArray();
        expect(idx).toHaveLength(1);
      },
      { clock: clock() },
    );
  });

  it("revoking a device marks its row, then the index, cancels its pending approvals and revokes its grants; other devices and plain approvals are untouched", async () => {
    await inUserDo(
      async (s, t) => {
        const w = tenantWorld(s);
        const a = await activeDevice(s, w);
        const b = await activeDevice(s, w);
        const pendingA = await devicePending(s, a);
        const approvedA = await approvedFor(s, a);
        const pendingB = await devicePending(s, b);
        const plain = await newPending(s, { sessionRef: "fedcba9876543210" });
        const lines = captureLog();
        const r = await revokeOwnDevice(s, a.deviceId, withTenant(w.port));
        expect(r).toStrictEqual({ ok: true, changed: true });
        expect(getDevice(s, a.deviceId)!.revokedAt).toBe(s.now());
        expect(await w.run((x) => x.lookupDevice(a.deviceId))).toMatchObject({ status: "revoked" });
        expect(rowById(s.storage.sql, pendingA.approvalId)!.state).toBe("cancelled");
        expect(grantRevoked(s, approvedA.approvalId)).toStrictEqual({ revokedAt: s.now(), revokedBy: "device-revoked" });
        // the next request from the revoked device is 403, release included
        expect(await deviceRelease(s, releaseArgs(s, a, approvedA.text), deps())).toStrictEqual({ ok: false, http: 403 });
        // the other device and the plain approval are untouched
        expect(getDevice(s, b.deviceId)!.revokedAt).toBeNull();
        expect(await w.run((x) => x.lookupDevice(b.deviceId))).toMatchObject({ status: "active" });
        expect(rowById(s.storage.sql, pendingB.approvalId)!.state).toBe("pending");
        expect(rowById(s.storage.sql, plain)!.state).toBe("pending");
        await t.settle();
        expect(listHistory(s, 50).filter((h) => h.event === "device.revoked")).toHaveLength(1);
        expect(deviceLines(lines, "device.revoked")).toHaveLength(1);
        // again: nothing left to change
        expect(await revokeOwnDevice(s, a.deviceId, withTenant(w.port))).toStrictEqual({ ok: true, changed: false });
        expect(listHistory(s, 50).filter((h) => h.event === "device.revoked")).toHaveLength(1);
      },
      { clock: clock() },
    );
  });

  it("a create racing a revoke inserts nothing and sends no push: the device ends revoked with no pending approval (fix round 1, item 1)", async () => {
    await inUserDo(
      async (s) => {
        const w = tenantWorld(s);
        const a = await activeDevice(s, w);
        await enrolled(s);
        const push = fakePush();
        const body = await bodyFor(a);
        // the create is admitted first (its row is active), then awaits its digests while the revoke runs
        const [created, revoked] = await Promise.all([
          createDeviceApproval(s, createArgs(s, a, body), { fetch: push.fetch, auditPort: recordingPort() }),
          revokeOwnDevice(s, a.deviceId, withTenant(w.port)),
        ]);
        expect(revoked).toStrictEqual({ ok: true, changed: true });
        expect(created).toStrictEqual({ http: 403 });
        expect(approvalCount(s)).toBe(0);
        expect(push.requests).toHaveLength(0);
        const store = s.storage.sql.exec("SELECT name FROM sqlite_master WHERE name = 'device_binding'").toArray();
        if (store.length > 0) expect(s.storage.sql.exec("SELECT approvalId FROM device_binding").toArray()).toHaveLength(0);
      },
      { clock: clock() },
    );
  });

  it("device.revoked is written with the row: a cascade that throws after the row is revoked, then a retry, leave exactly one device.revoked row (fix round 1, item 2)", async () => {
    await inUserDo(
      async (s, t) => {
        const w = tenantWorld(s);
        const a = await activeDevice(s, w);
        const pending = await devicePending(s, a);
        // the second transaction of the call (the cascade) throws once
        let calls = 0;
        const storage = new Proxy(s.storage, {
          get(target, k) {
            if (k === "transactionSync") {
              return <R>(fn: () => R): R => {
                calls += 1;
                if (calls === 2) throw new Error("evicted");
                return target.transactionSync(fn);
              };
            }
            const v: unknown = Reflect.get(target, k, target);
            return typeof v === "function" ? (v as (...x: unknown[]) => unknown).bind(target) : v;
          },
        });
        const flaky: UserState = { ...s, storage };
        expect(await revokeOwnDevice(flaky, a.deviceId, withTenant(w.port))).toStrictEqual({ ok: false, reason: "unavailable" });
        expect(getDevice(s, a.deviceId)!.revokedAt).not.toBeNull();
        expect(rowById(s.storage.sql, pending.approvalId)!.state).toBe("pending");
        // the retry completes the cascade
        expect(await revokeOwnDevice(s, a.deviceId, withTenant(w.port))).toMatchObject({ ok: true });
        expect(rowById(s.storage.sql, pending.approvalId)!.state).toBe("cancelled");
        await t.settle();
        expect(listHistory(s, 50).filter((h) => h.event === "device.revoked")).toHaveLength(1);
      },
      { clock: clock() },
    );
  });

  it("a device this user does not hold, or a malformed id, is not_found and the tenant is not asked", async () => {
    await inUserDo(
      async (s) => {
        const calls: string[] = [];
        const port = new Proxy({} as DeviceTenantPort, { get: (_t, m: string) => async () => calls.push(m) });
        expect(await revokeOwnDevice(s, (await newKey()).deviceId, withTenant(port))).toStrictEqual({ ok: false, reason: "not_found" });
        expect(await revokeOwnDevice(s, "nope", withTenant(port))).toStrictEqual({ ok: false, reason: "not_found" });
        expect(calls).toStrictEqual([]);
      },
      { clock: clock() },
    );
  });

  it("a throw from the row's revoke fails the operation before the index, approvals or grants are touched (P4B-07 note 12)", async () => {
    await inUserDo(
      async (s) => {
        const w = tenantWorld(s);
        const a = await activeDevice(s, w);
        const pending = await devicePending(s, a);
        const broken: UserState = { ...s, now: () => Number.NaN };
        expect(await revokeOwnDevice(broken, a.deviceId, withTenant(w.port))).toStrictEqual({ ok: false, reason: "unavailable" });
        expect(getDevice(s, a.deviceId)!.revokedAt).toBeNull();
        expect(await w.run((x) => x.lookupDevice(a.deviceId))).toMatchObject({ status: "active" });
        expect(rowById(s.storage.sql, pending.approvalId)!.state).toBe("pending");
      },
      { clock: clock() },
    );
  });

  it("a tenant failure after the row is revoked still cancels approvals and revokes grants, leaves the device unusable (403) and answers unavailable", async () => {
    await inUserDo(
      async (s) => {
        const w = tenantWorld(s);
        const a = await activeDevice(s, w);
        const pending = await devicePending(s, a);
        const approved = await approvedFor(s, a);
        const down = { ...w.port, revokeDevice: async (): Promise<never> => Promise.reject(new Error("tenant down")) };
        expect(await revokeOwnDevice(s, a.deviceId, withTenant(down))).toStrictEqual({ ok: false, reason: "unavailable" });
        expect(getDevice(s, a.deviceId)!.revokedAt).not.toBeNull();
        expect(rowById(s.storage.sql, pending.approvalId)!.state).toBe("cancelled");
        expect(grantRevoked(s, approved.approvalId).revokedAt).not.toBeNull();
        expect(await deviceGetApproval(s, { verified: verified(s, a), approvalId: pending.approvalId, waitMs: 0 }, deps())).toStrictEqual({ http: 403 });
        // a retry completes the index half
        expect(await revokeOwnDevice(s, a.deviceId, withTenant(w.port))).toStrictEqual({ ok: true, changed: true });
        expect(await w.run((x) => x.lookupDevice(a.deviceId))).toMatchObject({ status: "revoked" });
      },
      { clock: clock() },
    );
  });

  const standingOf = (s: UserState, id: string) =>
    s.storage.sql.exec<{ revokedAt: number | null; revokedBy: string | null }>("SELECT revokedAt, revokedBy FROM standing WHERE standingId = ?", id).one();
  const standingRevokedLines = (s: UserState) => listHistory(s, 500).filter((h) => h.event === "standing.revoked");

  it("device-revoke cascade: revoking a device revokes its rows in the same transaction, one line each", async () => {
    await inUserDo(
      async (s) => {
        const w = tenantWorld(s);
        const a = await activeDevice(s, w);
        const b = await activeDevice(s, w);
        const a1 = await makeRow(s, configuredRaw(deviceMatcher(a.deviceId)));
        const a2 = await makeRow(s, timedRaw({}, 60, a.deviceId));
        const b1 = await makeRow(s, configuredRaw(deviceMatcher(b.deviceId)));
        const p1 = await makeRow(s, configuredRaw(providerMatcher()));
        expect(await revokeOwnDevice(s, a.deviceId, withTenant(w.port))).toStrictEqual({ ok: true, changed: true });
        const at = getDevice(s, a.deviceId)!.revokedAt;
        for (const r of [a1, a2]) expect(standingOf(s, r.standingId)).toStrictEqual({ revokedAt: at, revokedBy: "device" });
        for (const r of [b1, p1]) expect(standingOf(s, r.standingId)).toStrictEqual({ revokedAt: null, revokedBy: null });
        const lines = standingRevokedLines(s);
        expect(lines.map((h) => h.entry.actor?.subject).sort()).toStrictEqual([a1.standingId, a2.standingId].sort());
        for (const h of lines) expect(h.entry.state).toBe("device");
        // again: nothing more
        await revokeOwnDevice(s, a.deviceId, withTenant(w.port));
        expect(standingRevokedLines(s)).toHaveLength(2);
      },
      { clock: clock() },
    );
  });

  it("the standing cascade is in the device's own transaction: when it fails, the device row is not revoked either", async () => {
    await inUserDo(
      async (s) => {
        const w = tenantWorld(s);
        const a = await activeDevice(s, w);
        await makeRow(s, configuredRaw(deviceMatcher(a.deviceId)));
        // a storage fault in the standing store (its table is gone)
        s.storage.sql.exec("ALTER TABLE standing RENAME TO standing_broken");
        expect(await revokeOwnDevice(s, a.deviceId, withTenant(w.port))).toStrictEqual({ ok: false, reason: "unavailable" });
        expect(getDevice(s, a.deviceId)!.revokedAt).toBeNull();
        expect(listHistory(s, 50).filter((h) => h.event === "device.revoked")).toHaveLength(0);
        s.storage.sql.exec("ALTER TABLE standing_broken RENAME TO standing");
        expect(await revokeOwnDevice(s, a.deviceId, withTenant(w.port))).toStrictEqual({ ok: true, changed: true });
        expect(standingRevokedLines(s)).toHaveLength(1);
      },
      { clock: clock() },
    );
  });

  it("revokeEveryDevice revokes every device's rows with its device row (revokedBy device), one line each", async () => {
    await inUserDo(
      async (s) => {
        const w = tenantWorld(s);
        const a = await activeDevice(s, w);
        const b = await activeDevice(s, w);
        const a1 = await makeRow(s, configuredRaw(deviceMatcher(a.deviceId)));
        const b1 = await makeRow(s, configuredRaw(deviceMatcher(b.deviceId)));
        const p1 = await makeRow(s, configuredRaw(providerMatcher()));
        expect(await revokeEveryDevice(s, withTenant(w.port))).toBe(2);
        for (const r of [a1, b1]) expect(standingOf(s, r.standingId).revokedBy).toBe("device");
        expect(standingOf(s, p1.standingId).revokedBy).toBeNull();
        expect(standingRevokedLines(s)).toHaveLength(2);
      },
      { clock: clock() },
    );
  });

  it("standingOffer of a pending device approval: caller kind, the device's assurance, entry refs, git collected, fields fit", async () => {
    await inUserDo(
      async (s) => {
        const w = tenantWorld(s);
        const a = await activeDevice(s, w);
        const git = { name: "git", status: "collected", digestInput: b64urlEncode(new Uint8Array(32)), facts: [["git untracked", "0 files"], ["git tree", "clean"]] };
        const withGit = await devicePending(s, a, { context: [git] });
        const rpc = standingRpc(s, { auditPort: recordingPort() });
        expect(await rpc.standingOffer(withGit.approvalId)).toStrictEqual({
          callerKind: "device",
          assurance: "tpm",
          entryRefs: ["cf-acct", "cf-prod-ref-marker"],
          releaseRef: null,
          releaseSet: false,
          gitCollected: true,
          fieldsFit: true,
        });
        const plain = await devicePending(s, a, { argv: ["wrangler", "whoami"] });
        expect(await rpc.standingOffer(plain.approvalId)).toMatchObject({ callerKind: "device", gitCollected: false, fieldsFit: true });
        // the stored binding gone (swept): fields cannot be checked, so they do not fit (fail closed)
        s.storage.sql.exec("DELETE FROM device_binding WHERE approvalId = ?", plain.approvalId);
        expect(await rpc.standingOffer(plain.approvalId)).toMatchObject({ gitCollected: false, fieldsFit: false });
        // a revoked device: its pending approvals were cancelled, so no offer
        await revokeOwnDevice(s, a.deviceId, withTenant(w.port));
        expect(await rpc.standingOffer(withGit.approvalId)).toBeNull();
      },
      { clock: clock() },
    );
  });
});

// ---------------------------------------------------------------------------
// D35: an object at USER_SCHEMA step 1 (phase 3) migrates and serves a device approval end to end

describe("schema step 2 in place (D35, B11)", () => {
  it("an object at USER_SCHEMA step 1 migrates and serves a device approval end to end", async () => {
    await inUserDo(
      async (s) => {
        const sql = s.storage.sql;
        // the object as phase 3 left it: steps 0 and 1 only, and a plain approval in it
        expect(migrate(sql, USER_SCHEMA.slice(0, 2))).toBe(2);
        expect(sql.exec<{ name: string }>('PRAGMA table_info("approval")').toArray().some((c) => c.name === "deviceId")).toBe(false);
        await enrolled(s);
        const plain = await newPending(s, { sessionRef: "fedcba9876543210" });
        expect(sql.exec<{ version: number }>("SELECT version FROM schema_meta").one().version).toBe(USER_SCHEMA.length);
        expect(deviceColumnsOf(sql, plain)).toBeNull();
        // a device approval: create, approve, release once
        const key = await newKey();
        const a = await approvedFor(s, key);
        const r = await deviceRelease(s, releaseArgs(s, key, a.text), deps());
        expect(r.ok).toBe(true);
        expect(await deviceRelease(s, releaseArgs(s, key, a.text), deps())).toStrictEqual({ ok: false, code: "no_grant" });
        expect(rowById(sql, plain)!.state).toBe("pending");
      },
      { clock: clock() },
    );
  });
});

// ---------------------------------------------------------------------------
// Denial cool-down and lock, keyed on the device (P4B-22, D64)

describe("a declined device is held back whatever recipientKey it picks (P4B-22, D64)", () => {
  /** Declines `approvalId` as the owner (the decide path, unchanged). */
  function decline(s: UserState, approvalId: string): void {
    const r = applyDecision(
      s,
      { approvalId, actorUserId: s.who.userId, decision: { outcome: "denied", actor: ACTOR, assurance: { method: "passkey", userVerified: true, authTime: Math.floor(s.now() / 1000) }, evidence: { credentialRef: "abcdefabcdef" } } },
      { auditPort: recordingPort() },
    );
    if (!r.ok) throw new Error(JSON.stringify(r));
  }
  const entry = (ref: string) => [{ name: "TOKEN", ref, field: "credential" }];
  const askWith = async (s: UserState, key: Key, o: BindingOpts) => createDeviceApproval(s, createArgs(s, key, await bodyFor(key, o)), deps());

  it("after a decline, the same refs under a new recipientKey (and other argv and names) are cooling_down with no new approval; other refs go through", async () => {
    await inUserDo(
      async (s, t) => {
        const key = await newKey();
        const first = await devicePending(s, key, { env: entry("ref-denied") });
        decline(s, first.approvalId);
        const before = approvalCount(s);
        // a new run: a fresh recipientKey (so a new sessionRef), other argv, the variable renamed
        const again = await askWith(s, key, { argv: ["wrangler", "deploy", "--env", "other"], env: [{ name: "RENAMED", ref: "ref-denied", field: "other field" }] });
        expect(again).toStrictEqual({ status: "cooling_down", retryAfterSeconds: 600 });
        expect(approvalCount(s)).toBe(before);
        expect(await askWith(s, key, { env: entry("ref-other") })).toMatchObject({ status: "pending" });
        // another device of the owner is not held back for the same ref
        const other = await newKey();
        seedDevice(s, other);
        expect(await askWith(s, other, { env: entry("ref-denied") })).toMatchObject({ status: "pending" });
        // and the cool-down ends after denyCoolDownSeconds
        t.clock.advance(600_000);
        expect(await askWith(s, key, { env: entry("ref-denied") })).toMatchObject({ status: "pending" });
      },
      { clock: clock() },
    );
  });

  /** The owner tries to approve `approvalId` with a fresh passkey decision; the raw result. */
  const tryApprove = (s: UserState, approvalId: string) =>
    applyDecision(
      s,
      { approvalId, actorUserId: s.who.userId, decision: { outcome: "approved", actor: ACTOR, assurance: { method: "passkey", userVerified: true, authTime: Math.floor(s.now() / 1000) }, evidence: { credentialRef: "abcdefabcdef" } } },
      { auditPort: recordingPort() },
    );
  const stateOf = (s: UserState, id: string) => rowById(s.storage.sql, id)!.state;
  /** The stored history entries (with `detail`) of `id`'s cancel. */
  const cancelEvents = (s: UserState, id: string) =>
    s.storage.sql
      .exec<{ entry: string }>("SELECT entry FROM history WHERE approvalId = ? AND event = 'approval.cancelled'", id)
      .toArray()
      .map((r) => JSON.parse(r.entry) as Record<string, unknown>);

  it("a decline cancels the device's other pending asks that name a declined ref (fix round 1, S1): they cannot be approved or released", async () => {
    await inUserDo(
      async (s) => {
        const key = await newKey();
        // staged before the decline, each under its own recipientKey
        const declined = await devicePending(s, key, { env: entry("ref-x") });
        const sibling = await devicePending(s, key, { env: [{ name: "A", ref: "ref-y", field: "f" }, { name: "B", ref: "ref-x", field: "f" }] });
        // (the open cap is 3: another device's ask is checked in the lock test below)
        const unrelated = await devicePending(s, key, { env: entry("ref-z") });
        decline(s, declined.approvalId);
        expect(stateOf(s, sibling.approvalId)).toBe("cancelled");
        expect(cancelEvents(s, sibling.approvalId)).toHaveLength(1);
        expect(cancelEvents(s, sibling.approvalId)[0]).toMatchObject({ detail: "device-declined" });
        expect(tryApprove(s, sibling.approvalId)).toMatchObject({ ok: false, conflict: { state: "cancelled" } });
        const text = releaseBodyText({ approvalId: sibling.approvalId, requestDigest: sibling.body.requestDigest, recipientKey: sibling.body.binding.recipientKey });
        expect(await deviceRelease(s, releaseArgs(s, key, text), deps())).toStrictEqual({ ok: false, code: "no_grant" });
        // an ask of the same device for other refs stays pending
        expect(stateOf(s, unrelated.approvalId)).toBe("pending");
      },
      { clock: clock() },
    );
  });

  it("the decline that locks the device cancels all of its pending asks, for any ref (fix round 1, S1); another device's are kept", async () => {
    await inUserDo(
      async (s) => {
        const key = await newKey();
        for (const ref of ["ref-1", "ref-2"]) decline(s, (await devicePending(s, key, { env: entry(ref) })).approvalId);
        const third = await devicePending(s, key, { env: entry("ref-3") });
        const staged = await devicePending(s, key, { env: entry("ref-other") });
        const other = await newKey();
        seedDevice(s, other);
        const othersAsk = await devicePending(s, other, { env: entry("ref-other") });
        decline(s, third.approvalId);
        expect(stateOf(s, staged.approvalId)).toBe("cancelled");
        expect(cancelEvents(s, staged.approvalId)[0]).toMatchObject({ detail: "device-locked" });
        expect(tryApprove(s, staged.approvalId)).toMatchObject({ ok: false, conflict: { state: "cancelled" } });
        expect(stateOf(s, othersAsk.approvalId)).toBe("pending");
      },
      { clock: clock() },
    );
  });

  it("a stored entries array with an entry that is not an object with a string ref reads as damaged (unavailable), and its decline rolls back (review N2)", async () => {
    await inUserDo(
      async (s) => {
        const key = await newKey();
        const p = await devicePending(s, key, { env: entry("ref-x") });
        for (const bad of ["[null]", "[{}]", '[{"ref":7}]', '["x"]']) {
          s.storage.sql.exec("UPDATE approval SET deviceEntries = ? WHERE approvalId = ?", bad, p.approvalId);
          expect(() => deviceColumnsOf(s.storage.sql, p.approvalId), bad).toThrow("papers-please: unavailable");
          expect(() => decline(s, p.approvalId), bad).toThrow("papers-please: unavailable");
          expect(stateOf(s, p.approvalId)).toBe("pending");
        }
      },
      { clock: clock() },
    );
  });

  it("a decline of a non-device approval cancels nothing else (fix round 1, S1 regression)", async () => {
    await inUserDo(
      async (s) => {
        const key = await newKey();
        const deviceAsk = await devicePending(s, key, { env: entry("ref-x") });
        const a = await newPending(s);
        const b = await newPending(s, { targetValue: "other-target" });
        const r = applyDecision(
          s,
          { approvalId: a, actorUserId: s.who.userId, decision: { outcome: "denied", actor: ACTOR, assurance: { method: "passkey", userVerified: true, authTime: Math.floor(s.now() / 1000) }, evidence: { credentialRef: "abcdefabcdef" } } },
          { auditPort: recordingPort() },
        );
        expect(r).toMatchObject({ ok: true, state: "denied" });
        expect(stateOf(s, b)).toBe("pending");
        expect(stateOf(s, deviceAsk.approvalId)).toBe("pending");
      },
      { clock: clock() },
    );
  });

  it("after sessionLockAfterDenials declines the whole device is session_locked, for fresh recipientKeys and refs never asked; another device is not", async () => {
    await inUserDo(
      async (s) => {
        const key = await newKey();
        for (const ref of ["ref-1", "ref-2", "ref-3"]) decline(s, (await devicePending(s, key, { env: entry(ref) })).approvalId);
        const before = approvalCount(s);
        for (const ref of ["ref-never-asked", "ref-1"]) {
          expect(await askWith(s, key, { env: entry(ref) })).toStrictEqual({ status: "session_locked", retryAfterSeconds: 3600 });
        }
        expect(approvalCount(s)).toBe(before);
        const other = await newKey();
        seedDevice(s, other);
        expect(await askWith(s, other, { env: entry("ref-never-asked") })).toMatchObject({ status: "pending" });
      },
      { clock: clock() },
    );
  });
});

// Standing approvals Card E (SA-R3, S10, SA-R21, SA-R27): createDeviceApproval feeds createApprovalFor's one hook with
// the current standing section, the terms' alwaysAsk and the device row's assurance.
describe("createDeviceApproval: the standing input (standing approvals Card E)", () => {
  const ENV = [
    { name: "TOKEN", ref: "cf-prod-ref-marker", field: "credential" },
    { name: "ACCOUNT", ref: "cf-acct", field: "account id" },
  ];
  const standingOn = (o: Record<string, unknown> = {}, p: TenantPolicy = policyWith()): TenantPolicy =>
    ({ ...p, standing: { ...DEFAULT_POLICY.standing, enabled: true, minAssurance: "tpm", ...o } }) as TenantPolicy;
  const standingLines = (s: UserState) => listHistory(s, 200).filter((h) => h.event.startsWith("standing.") && h.event !== "standing.created");
  async function setup(s: UserState) {
    await enrolled(s);
    const key = await newKey();
    seedDevice(s, key);
    const row = await makeRow(
      s,
      configuredRaw(deviceMatcher(key.deviceId, { cwd: { eq: "/home/u/secret-project" }, program: { eq: "/usr/bin/wrangler" }, requestLine: { re: "wrangler deploy .*" }, env: ENV, passEnv: [], conditions: [] })),
      // the seeded passkey created it (SA-R29: a row decides only while its creator is usable)
      { credentialRef: (await import("../../src/util/lp")).ref12Sync("Y3JlZC0x") },
    );
    return { key, row };
  }

  it("a matching request is auto-approved: pending with notified 0, stored approved by the standing actor", async () => {
    await inUserDo(
      async (s) => {
        const { key, row } = await setup(s);
        const r = await createDeviceApproval(s, createArgs(s, key, await bodyFor(key), { policy: standingOn() }), deps());
        expect(r).toMatchObject({ status: "pending", notified: 0 });
        const rec = rowById(s.storage.sql, (r as { approvalId: string }).approvalId)!;
        expect(rec.state).toBe("approved");
        expect(rec.decidedBy?.subject).toBe(row.standingId);
      },
      { clock: clock() },
    );
  });

  it("the device row's assurance is what minAssurance is checked against", async () => {
    await inUserDo(
      async (s) => {
        const { key, row } = await setup(s);
        const r = await createDeviceApproval(s, createArgs(s, key, await bodyFor(key), { policy: standingOn({ minAssurance: "enclave-app-bound" }) }), deps());
        expect(r).toMatchObject({ status: "pending", notified: 1 });
        expect(standingLines(s).map((l) => [l.event, l.entry.state, l.entry.actor?.subject])).toEqual([["standing.excluded", "minAssurance", row.standingId]]);
      },
      { clock: clock() },
    );
  });

  it("an alwaysAsk rule for pp is passed through and excludes (SA-R21)", async () => {
    await inUserDo(
      async (s) => {
        const { key } = await setup(s);
        const p = standingOn();
        p.rules = [{ match: { deployment: PP_DEPLOYMENT }, alwaysAsk: true }];
        const r = await createDeviceApproval(s, createArgs(s, key, await bodyFor(key), { policy: p }), deps());
        expect(r).toMatchObject({ status: "pending", notified: 1 });
        expect(standingLines(s).map((l) => l.entry.state)).toEqual(["alwaysAsk"]);
      },
      { clock: clock() },
    );
  });

  it("a policy whose standing section does not validate is refused unavailable before any standing code, as validatePolicy does today", async () => {
    await inUserDo(
      async (s) => {
        const { key, row } = await setup(s);
        const p = standingOn({ maxDays: 0 });
        await expect(createDeviceApproval(s, createArgs(s, key, await bodyFor(key), { policy: p }), deps())).rejects.toThrow("papers-please: unavailable");
        expect(approvalCount(s)).toBe(0);
        expect(standingLines(s)).toEqual([]);
        expect(s.storage.sql.exec<{ uses: number }>("SELECT uses FROM standing WHERE standingId = ?", row.standingId).one().uses).toBe(0);
      },
      { clock: clock() },
    );
  });
});

// #77 NM5, NM6: device.noMasking, checked at create before createApprovalFor (and so before standing matching), and
// again at release.
describe("createDeviceApproval and deviceRelease: device.noMasking (#77 NM5, NM6)", () => {
  const REFS = ["cf-prod-ref-marker", "cf-acct"];
  const allowing = (o: Partial<TenantPolicy["device"]> = {}): TenantPolicy => policyWith({ noMasking: { entries: REFS, minAssurance: "tpm" }, ...o });
  const standingOn = (p: TenantPolicy): TenantPolicy =>
    // minAssurance above the tpm device: a request that reached standing matching writes a standing.excluded line
    ({ ...p, standing: { ...DEFAULT_POLICY.standing, enabled: true, minAssurance: "enclave-app-bound" } }) as TenantPolicy;
  const standingLines = (s: UserState) => listHistory(s, 200).filter((h) => h.event.startsWith("standing.") && h.event !== "standing.created");
  const refusals = (lines: string[]) => deviceLines(lines, "device.refused").map((l) => JSON.parse(l.slice("AUDIT ".length)) as Record<string, unknown>);

  it("createDeviceApproval of an unmasked request under the default policy answers refused/policy, inserts no approval, writes one device.refused line with refusal masking, and calls no standing matcher", async () => {
    await inUserDo(
      async (s, t) => {
        await enrolled(s);
        const key = await newKey();
        seedDevice(s, key);
        const row = await makeRow(
          s,
          configuredRaw(deviceMatcher(key.deviceId, { cwd: { eq: "/home/u/secret-project" }, program: { eq: "/usr/bin/wrangler" }, requestLine: { re: "wrangler deploy .*" }, env: [{ name: "TOKEN", ref: "cf-prod-ref-marker", field: "credential" }, { name: "ACCOUNT", ref: "cf-acct", field: "account id" }], passEnv: [], conditions: [] })),
          { credentialRef: (await import("../../src/util/lp")).ref12Sync("Y3JlZC0x") },
        );
        const lines = captureLog();
        const r = await createDeviceApproval(s, createArgs(s, key, await bodyFor(key, { unmasked: true }), { policy: standingOn(policyWith()) }), deps());
        await t.settle();
        expect(r).toStrictEqual({ status: "refused", code: "policy" });
        expect(approvalCount(s)).toBe(0);
        const refused = refusals(lines);
        expect(refused).toHaveLength(1);
        expect(refused[0]).toMatchObject({ event: "device.refused", tenant: "acme", refusal: "masking", code: "policy" });
        expect(Object.keys(refused[0]!).sort()).toStrictEqual(["code", "deployment", "deviceRef", "event", "refusal", "tenant", "ts", "userRef"]);
        // no request content in any line
        for (const l of lines) for (const marker of ["prod-argv-marker", "cf-prod-ref-marker", "secret-project", "laptop-name-marker"]) expect(l).not.toContain(marker);
        // standing matching never ran: no standing line, the row unused
        expect(standingLines(s)).toEqual([]);
        expect(s.storage.sql.exec<{ uses: number }>("SELECT uses FROM standing WHERE standingId = ?", row.standingId).one().uses).toBe(0);
        // the refusal came before createApprovalFor (which inserts the approval and runs standing matching); the same
        // request masked gets past the policy check
        const masked = await createDeviceApproval(s, createArgs(s, key, await bodyFor(key), { policy: standingOn(policyWith()) }), deps());
        expect(masked).toMatchObject({ status: "pending" });
        // control for the "no standing line" check above: the masked twin reached standing matching and left a line
        await t.settle();
        expect(standingLines(s).map((h) => h.event)).toContain("standing.excluded");
      },
      { clock: clock() },
    );
  });

  it("allowed by policy, it is created pending", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const key = await newKey();
        seedDevice(s, key);
        for (const policy of [allowing(), policyWith({ noMasking: { entries: ["*"], minAssurance: "tpm" } })]) {
          const r = await createDeviceApproval(s, createArgs(s, key, await bodyFor(key, { unmasked: true }), { policy }), deps());
          expect(r).toMatchObject({ status: "pending", notified: 1 });
          expect(rowById(s.storage.sql, (r as { approvalId: string }).approvalId)!.state).toBe("pending");
        }
        // one entry missing from the list, or the device below the floor: refused
        for (const policy of [policyWith({ noMasking: { entries: ["cf-acct"], minAssurance: "tpm" } }), policyWith({ noMasking: { entries: ["*"], minAssurance: "enclave-app-bound" } })]) {
          expect(await createDeviceApproval(s, createArgs(s, key, await bodyFor(key, { unmasked: true }), { policy }), deps())).toStrictEqual({ status: "refused", code: "policy" });
        }
        expect(approvalCount(s)).toBe(2);
      },
      { clock: clock() },
    );
  });

  it("release re-check: policy tightened between approve and release (entry removed from noMasking.entries, or minAssurance raised above the device) answers policy, leaves the grant unredeemed, writes one masking line; restoring the policy then releases", async () => {
    for (const tightened of [policyWith({ noMasking: { entries: ["cf-acct"], minAssurance: "tpm" } }), policyWith({ noMasking: { entries: REFS, minAssurance: "enclave-app-bound" } }), policyWith()]) {
      await inUserDo(
        async (s, t) => {
          await enrolled(s);
          const key = await newKey();
          seedDevice(s, key);
          const body = await bodyFor(key, { unmasked: true });
          const c = await createDeviceApproval(s, createArgs(s, key, body, { policy: allowing() }), deps());
          if (!("status" in c) || c.status !== "pending") throw new Error(JSON.stringify(c));
          approve(s, c.approvalId);
          const text = releaseBodyText({ approvalId: c.approvalId, requestDigest: body.requestDigest, recipientKey: body.binding.recipientKey as string });
          const lines = captureLog();
          expect(await deviceRelease(s, releaseArgs(s, key, text, { policy: tightened }), deps())).toStrictEqual({ ok: false, code: "policy" });
          expect(grantOf(s, c.approvalId)).toStrictEqual({ consumedAt: null, releasedAt: null });
          await t.settle();
          expect(refusals(lines).map((l) => l.refusal)).toStrictEqual(["masking"]);
          for (const l of lines) for (const marker of ["prod-argv-marker", "cf-prod-ref-marker", "secret-project", "laptop-name-marker"]) expect(l).not.toContain(marker);
          expect((await deviceRelease(s, releaseArgs(s, key, text, { policy: allowing() }), deps())).ok).toBe(true);
          vi.restoreAllMocks();
        },
        { clock: clock() },
      );
    }
  });

  // H1: the stored binding and the stored masking column (what the page showed) must agree at release, as S4 checks
  // for timed standing; a disagreement is a damaged stored row: unavailable, nothing marked, no line
  it("release refuses a stored binding whose masking disagrees with the stored masking column (unmasked with the column cleared, masked with it set to off) as unavailable, leaving the grant unredeemed; restoring the column then releases", async () => {
    for (const c of [
      { unmasked: true, tampered: null, restored: "off" },
      { unmasked: false, tampered: "off", restored: null },
    ]) {
      await inUserDo(
        async (s, t) => {
          await enrolled(s);
          const key = await newKey();
          seedDevice(s, key);
          const body = await bodyFor(key, c.unmasked ? { unmasked: true } : {});
          const created = await createDeviceApproval(s, createArgs(s, key, body, { policy: allowing() }), deps());
          if (!("status" in created) || created.status !== "pending") throw new Error(JSON.stringify(created));
          approve(s, created.approvalId);
          s.storage.sql.exec("UPDATE approval SET masking = ? WHERE approvalId = ?", c.tampered, created.approvalId);
          const text = releaseBodyText({ approvalId: created.approvalId, requestDigest: body.requestDigest, recipientKey: body.binding.recipientKey as string });
          const lines = captureLog();
          expect(await deviceRelease(s, releaseArgs(s, key, text, { policy: allowing() }), deps()), JSON.stringify(c)).toStrictEqual({ ok: false, code: "unavailable" });
          expect(grantOf(s, created.approvalId)).toStrictEqual({ consumedAt: null, releasedAt: null });
          await t.settle();
          expect(refusals(lines)).toStrictEqual([]);
          for (const l of lines) for (const marker of ["prod-argv-marker", "cf-prod-ref-marker", "secret-project", "laptop-name-marker"]) expect(l).not.toContain(marker);
          // control: with the column as the binding says, the same release goes through
          s.storage.sql.exec("UPDATE approval SET masking = ? WHERE approvalId = ?", c.restored, created.approvalId);
          expect((await deviceRelease(s, releaseArgs(s, key, text, { policy: allowing() }), deps())).ok).toBe(true);
          vi.restoreAllMocks();
        },
        { clock: clock() },
      );
    }
  });

  // H1: the column changed after prepareRelease read it (deviceRelease runs synchronously up to prepareRelease's
  // digest await, so a write right after the call lands between the two reads) is caught by the transaction's own check
  it("release refuses unavailable when the masking column changes between prepareRelease and the transaction, leaving the grant unredeemed", async () => {
    for (const c of [
      { unmasked: true, tampered: null },
      { unmasked: false, tampered: "off" },
    ]) {
      await inUserDo(
        async (s) => {
          await enrolled(s);
          const key = await newKey();
          seedDevice(s, key);
          const body = await bodyFor(key, c.unmasked ? { unmasked: true } : {});
          const created = await createDeviceApproval(s, createArgs(s, key, body, { policy: allowing() }), deps());
          if (!("status" in created) || created.status !== "pending") throw new Error(JSON.stringify(created));
          approve(s, created.approvalId);
          const text = releaseBodyText({ approvalId: created.approvalId, requestDigest: body.requestDigest, recipientKey: body.binding.recipientKey as string });
          const pending = deviceRelease(s, releaseArgs(s, key, text, { policy: allowing() }), deps());
          s.storage.sql.exec("UPDATE approval SET masking = ? WHERE approvalId = ?", c.tampered, created.approvalId);
          expect(await pending, JSON.stringify(c)).toStrictEqual({ ok: false, code: "unavailable" });
          expect(grantOf(s, created.approvalId)).toStrictEqual({ consumedAt: null, releasedAt: null });
        },
        { clock: clock() },
      );
    }
  });
});

// ---------------------------------------------------------------------------
// S1: revision 3 bodies (script-review plan SR-D2, SR-D3, SR-D8, SR-D9, SR-D10)

describe("createDeviceApproval with a revision 3 body (S1)", () => {
  type Raw = Record<string, unknown>;
  const V3 = v3Json.request.body as unknown as { binding: Raw; review: Raw };
  const INTENT = V3.binding.intent as string;

  /** wire/approvals-v3.json's body for `key`, edited, with its request digest recomputed. */
  async function v3Body(key: Key, edit: (b: { binding: Raw; review?: Raw }) => void = () => undefined): Promise<Raw> {
    const b = structuredClone({ binding: V3.binding, review: V3.review }) as { binding: Raw; review?: Raw };
    b.binding.deviceId = key.deviceId;
    edit(b);
    const v = validateBinding(structuredClone(b.binding), { allowCodeLoadingPassEnv: true });
    const requestDigest = v.ok ? await requestDigestHex(v.binding) : "0".repeat(64);
    return { binding: b.binding, requestDigest, ...(b.review !== undefined ? { review: b.review } : {}) };
  }

  /** Deps that record what reaches `createApprovalFor`. */
  function capturing(): { deps: DeviceServiceDeps; inputs: CreateApprovalInput[] } {
    const inputs: CreateApprovalInput[] = [];
    const base = deps();
    return {
      inputs,
      deps: {
        ...base,
        createApprovalFor: (s, input, d) => {
          inputs.push(input);
          return createApprovalFor(s, input, d);
        },
      },
    };
  }

  // the vector's binding: git dirty with untracked files; this test is about the review, not D32
  const policy = () => policyWith({ minAssurance: "software" });

  it("the intent becomes the record's reason and so changes displaySnapshotDigest, not displayDigest", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const key = await newKey();
        seedDevice(s, key);
        const recipientKey = (await newKey()).publicKey;
        const withIntent = await v3Body(key, (b) => void (b.binding.recipientKey = recipientKey));
        const without = await v3Body(key, (b) => {
          b.binding.recipientKey = recipientKey;
          delete b.binding.intent;
          delete b.review;
        });
        const r1 = await createDeviceApproval(s, createArgs(s, key, withIntent, { policy: policy() }), deps());
        const r2 = await createDeviceApproval(s, createArgs(s, key, without, { policy: policy() }), deps());
        expect(r1).toMatchObject({ status: "pending" });
        expect(r2).toMatchObject({ status: "pending" });
        const a = rowById(s.storage.sql, (r1 as { approvalId: string }).approvalId)!;
        const b = rowById(s.storage.sql, (r2 as { approvalId: string }).approvalId)!;
        expect(a.reason).toBe(INTENT);
        expect(b.reason).toBeNull();
        expect(a.displayDigest).toBe(b.displayDigest);
        expect(a.action).toBe(b.action);
        expect(a.requestDigest).not.toBe(b.requestDigest);
        expect(a.displaySnapshotDigest).not.toBe(b.displaySnapshotDigest);
        // the snapshot digest is the stored record's, reason included
        expect(await displaySnapshotDigestOf({ ...a, tenant: "acme" })).toBe(a.displaySnapshotDigest);
        expect(await displaySnapshotDigestOf({ ...a, tenant: "acme", reason: null })).not.toBe(a.displaySnapshotDigest);
        // the device history row carries no content: no intent (B7, invariant 5); the owner's read-time review join (S3, SR-D20) may show it
        expect(JSON.stringify(listHistory(s, 50).map((h) => h.entry))).not.toContain(INTENT);
      },
      { clock: clock() },
    );
  });

  it("the review material reaches createApprovalFor as input.review with the trigger verdict, over the device row's own assurance", async () => {
    for (const assurance of ["enclave-app-bound", "tpm", "software"] as const) {
      await inUserDo(
        async (s) => {
          await enrolled(s);
          const key = await newKey();
          seedDevice(s, key, { assurance });
          const c = capturing();
          const r = await createDeviceApproval(s, createArgs(s, key, await v3Body(key), { policy: policy() }), c.deps);
          expect(r, assurance).toMatchObject({ status: "pending" });
          expect(c.inputs, assurance).toHaveLength(1);
          const input = c.inputs[0]!;
          expect(input.request.reason).toBe(INTENT);
          const review = input.review!;
          expect(review.kind).toBe("device");
          if (review.revision !== 3) throw new Error("expected revision 3");
          expect(review.material.files.map((f) => [f.role, f.kind])).toEqual([
            ["program", "binary"],
            ["argument", "text"],
            ["import", "text"],
          ]);
          expect(review.material.contents.map((x) => x.idx)).toEqual([1, 2]);
          // an honest `bash deploy.sh` from /usr/bin: the interpreter's binary record is not unverified at any level
          expect(review.verdict, assurance).toEqual({ review: true, reasons: ["text-file", "unresolved"], unverified: false, unverifiedFiles: [] });
          // the device row's assurance decides a withheld import: trusted at enclave-app-bound, unverified below it
          const withheld = await v3Body(key, (b) => void delete ((b.review!.files as Raw[])[2]!).content);
          const r2 = await createDeviceApproval(s, createArgs(s, key, withheld, { policy: policy() }), c.deps);
          expect(r2, assurance).toMatchObject({ status: "pending" });
          const v2 = c.inputs[1]!.review!;
          if (v2.revision !== 3) throw new Error("expected revision 3");
          if (assurance === "enclave-app-bound") expect(v2.verdict).toEqual({ review: true, reasons: ["text-file", "unresolved"], unverified: false, unverifiedFiles: [] });
          else expect(v2.verdict, assurance).toEqual({ review: true, reasons: ["text-file", "unverified-file", "unresolved"], unverified: true, unverifiedFiles: [0, 2] });
        },
        { clock: clock() },
      );
    }
  });

  it("a revision 1/2 body reaches createApprovalFor with a verdict only and no reason", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const key = await newKey();
        seedDevice(s, key);
        const c = capturing();
        const body = await v3Body(key, (b) => {
          delete b.binding.intent;
          delete b.review;
        });
        expect(await createDeviceApproval(s, createArgs(s, key, body, { policy: policy() }), c.deps)).toMatchObject({ status: "pending" });
        const input = c.inputs[0]!;
        expect(input.request.reason).toBeUndefined();
        // the vector's script fact counts 3 files: in scope, later reviewMissing under the gate
        expect(input.review).toEqual({ kind: "device", revision: 2, verdict: { review: true, reasons: ["script-files", "legacy-assurance"], unverified: false, unverifiedFiles: [] } });
      },
      { clock: clock() },
    );
  });

  it("the UserDO checks again: a mismatched review or an unpaired intent is refused invalid_request, nothing inserted, one device.refused line without a path", async () => {
    await inUserDo(
      async (s, t) => {
        await enrolled(s);
        const key = await newKey();
        seedDevice(s, key);
        const lines = captureLog();
        const bad = [
          await v3Body(key, (b) => void ((b.review!.files as Raw[])[1]!.sha256 = "0".repeat(64))),
          await v3Body(key, (b) => void ((b.review!.unresolved as Raw[])[0]!.why = "outside")),
          await v3Body(key, (b) => void delete b.review),
          await v3Body(key, (b) => void delete b.binding.intent),
          await v3Body(key, (b) => void (b.review!.extra = true)),
        ];
        for (const body of bad) {
          expect(await createDeviceApproval(s, createArgs(s, key, body, { policy: policy() }), deps())).toEqual({ status: "refused", code: "invalid_request" });
        }
        expect(approvalCount(s)).toBe(0);
        await t.settle();
        const refused = deviceLines(lines, "device.refused");
        expect(refused).toHaveLength(bad.length);
        for (const l of refused) expect(l).toContain('"code":"invalid_request"');
        const all = lines.join("\n");
        for (const m of ["/home/dev", "deploy.sh", "L2hvbWUvZGV2", "get.example.invalid", INTENT]) expect(all).not.toContain(m);
      },
      { clock: clock() },
    );
  });

  it("a request carrying a reason that is not its binding's intent is refused by createApprovalFor (checkDevice)", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const key = await newKey();
        seedDevice(s, key);
        for (const [edit, reason] of [
          [(b: { binding: Raw; review?: Raw }) => void b, "Something else entirely"],
          [(b: { binding: Raw; review?: Raw }) => void b, undefined],
          [
            (b: { binding: Raw; review?: Raw }) => {
              delete b.binding.intent;
              delete b.review;
            },
            INTENT,
          ],
        ] as const) {
          const c: DeviceServiceDeps = {
            ...deps(),
            createApprovalFor: (st, input, d) => {
              const request = { ...input.request };
              if (reason === undefined) delete request.reason;
              else request.reason = reason;
              return createApprovalFor(st, { ...input, request }, d);
            },
          };
          const body = await v3Body(key, edit);
          expect(await createDeviceApproval(s, createArgs(s, key, body, { policy: policy() }), c)).toEqual({ status: "refused", code: "invalid_request" });
        }
        expect(approvalCount(s)).toBe(0);
      },
      { clock: clock() },
    );
  });
});
