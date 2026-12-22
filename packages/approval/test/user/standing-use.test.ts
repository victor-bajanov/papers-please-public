// SPDX-License-Identifier: BUSL-1.1
/**
 * Standing approvals Card E: the use path (plan 2026-12-08 §3.6, §4.1, §4.6;
 * S1, S2, S6, S7, S10, S12, S14; rulings SA-R2, SA-R3, SA-R4, SA-R12, SA-R15,
 * SA-R21, SA-R23, SA-R27, SA-R28). One hook inside `createApprovalFor`'s
 * transaction, fed by the optional `standing` input, decides a matching
 * request with B2's `chooseRow`: the approval is inserted approved with the
 * standing actor and its grant written through the existing `writeGrant`, so
 * redeem and release are unchanged; skips are audited; any fault is the
 * ordinary path (SA1).
 */
import {
  b64urlEncode,
  buildDeviceDisplay,
  deviceIdOf,
  PP_CAPABILITY,
  requestDigestHex,
  validateBinding,
  type DirectoryUser,
} from "@papers-please/contract";
import { afterEach, describe, expect, it, vi } from "vitest";
import * as matcher from "../../src/standing/matcher";
import { DEFAULT_POLICY, type StandingPolicy, type TenantPolicy } from "../../src/tenant/policy";
import { getApproval, rowById } from "../../src/user/approvals";
import { createApproval, createApprovalDecided, createApprovalFor, STANDING_FAULT_LOG, type CreateApprovalInput, type StandingInput } from "../../src/user/create-service";
import { deleteAll as deleteAllCredentials } from "../../src/user/credentials";
import { createDeviceApproval, deviceGetApproval, deviceRelease, type CreateDeviceApprovalArgs, type DeviceServiceDeps, type VerifiedDeviceCall } from "../../src/user/device-service";
import { insertDevice } from "../../src/user/devices";
import { redeem } from "../../src/user/grants";
import { listHistory } from "../../src/user/history";
import { recordCreate, recordDenied, recordExpired } from "../../src/user/limits";
import type { UserState } from "../../src/user/state";
import { STANDING_ISSUER } from "../../src/user/standing";
import { deleteAllSubscriptions } from "../../src/user/subscriptions";
import { isRefusal } from "../../src/util/errors";
import { APPROVER, clock, enrolled, fakePush, HOST, makeInput, PRINCIPAL, recordingPort, seedSubscriptions, SESSION, type InputOverrides, type RecordingPort } from "./approval-fixtures";
import { configuredRaw, makeRow } from "./standing-fixtures";
import { ref12Sync } from "../../src/util/lp";
import { displaySnapshotDigestOf } from "../../src/user/approvals";
import { remove as removeCredential } from "../../src/user/credentials";
import { revokeDevice } from "../../src/user/devices";
import { PP_DEPLOYMENT, PP_PROVIDER, PP_TARGET_KIND, sessionRefOf } from "@papers-please/contract";
import { contextStateOf, scriptStateOf } from "../../src/device/binding-state";
import { seedCredential } from "./approval-fixtures";
import { inUserDo } from "./support";

vi.mock("../../src/standing/matcher", async (importOriginal) => {
  const real = await importOriginal<typeof import("../../src/standing/matcher")>();
  return { ...real, chooseRow: vi.fn(real.chooseRow) };
});
const chooseSpy = vi.mocked(matcher.chooseRow);


const MIN = 60_000;
const HOUR = 60 * MIN;
const DAY = 24 * HOUR;

afterEach(() => {
  vi.restoreAllMocks();
  chooseSpy.mockClear();
});

// ---------------------------------------------------------------------------
// Fixtures

/** The `standing` section with standing approvals on (devices from `tpm`). */
const ON: StandingPolicy = Object.freeze({ enabled: true, maxDays: 90, minNotify: "history", minAssurance: "tpm", usesPerHour: 30, neverEntries: Object.freeze([]) as readonly string[] });
const pol = (o: Partial<StandingPolicy> = {}): StandingPolicy => ({ ...ON, ...o });

/** A provider matcher for `makeInput()`'s request. */
const PM = (o: Record<string, unknown> = {}): Record<string, unknown> => ({
  callerKind: "provider",
  deployment: "gmail-test",
  principal: PRINCIPAL,
  capability: { eq: "gmail.messages.delete" },
  targetKind: "message",
  targetValue: { eq: "msg-1" },
  ...o,
});

/** A configured provider row (7 days, 10 per hour, notify push unless told otherwise). */
/** The default seeded passkey (`seedCredential`), and the ref a row it created stores (SA-R29: `ref12` of its id). */
const CRED_ID = "Y3JlZC0x";
const CRED_REF = ref12Sync(CRED_ID);

const pRow = (s: UserState, limits: Record<string, unknown> = {}, matcher: Record<string, unknown> = PM(), life: Record<string, unknown> = { days: 7 }, credentialRef = CRED_REF) =>
  makeRow(s, configuredRaw(matcher, limits, life), { credentialRef });

let seq = 0;
/** A fresh request digest, so a request is never an idempotent retry of an open one. */
const dig = (): string => (++seq).toString(16).padStart(64, "0");

const deps = (port: RecordingPort = recordingPort(), push = fakePush()) => ({ fetch: push.fetch, auditPort: port });

/** Room for the requests that go to push in one test; a test that checks the limits passes its own. */
const ROOMY = { openPerUser: 50, createdPer10Min: 50, createdPerDay: 500, createdPerDeploymentPer10Min: 50 };

async function input(st: Partial<StandingInput> | null = {}, o: InputOverrides = {}): Promise<CreateApprovalInput> {
  const i = await makeInput({ requestDigest: dig(), ...o, limits: { ...ROOMY, ...(o.limits ?? {}) } });
  if (st !== null) i.standing = { policy: ON, alwaysAsk: false, ...st };
  return i;
}

/** A provider request with the standing input (`null`: without it). */
async function ask(s: UserState, st: Partial<StandingInput> | null = {}, o: InputOverrides = {}, d = deps()) {
  const r = await createApproval(s, await input(st, o), d);
  if (r.status !== "pending") throw new Error(`expected pending, got ${r.status}`);
  return r;
}

const stateOf = (s: UserState, id: string): string => rowById(s.storage.sql, id)!.state;
type SRow = { uses: number; lastUsedAt: number | null };
const standingRow = (s: UserState, id: string): SRow => s.storage.sql.exec<SRow>("SELECT uses, lastUsedAt FROM standing WHERE standingId = ?", id).one();
const events = (s: UserState, ev: string) => listHistory(s, 500).filter((h) => h.event === ev);
const standingLines = (s: UserState) => listHistory(s, 500).filter((h) => h.event.startsWith("standing.") && h.event !== "standing.created");
const grants = (s: UserState): number => s.storage.sql.exec<{ n: number }>('SELECT COUNT(*) AS n FROM "grant"').one().n;
const useRows = (s: UserState): number => s.storage.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM standing_use").one().n;

/** Captures `console.log` (the AUDIT and fault lines). */
function captureLog(): string[] {
  const lines: string[] = [];
  vi.spyOn(console, "log").mockImplementation((...a: unknown[]) => void lines.push(a.map(String).join(" ")));
  return lines;
}

/** An auto-approved provider request: pending with notified 0, stored approved. */
async function auto(s: UserState, st: Partial<StandingInput> = {}, o: InputOverrides = {}, d = deps()) {
  const r = await ask(s, st, o, d);
  expect(r.notified, "auto-approved: no push").toBe(0);
  expect(stateOf(s, r.approvalId)).toBe("approved");
  return r;
}

/** A request that went to push: pending with notified 1, stored pending. */
async function pushed(s: UserState, st: Partial<StandingInput> | null = {}, o: InputOverrides = {}, d = deps()) {
  const r = await ask(s, st, o, d);
  expect(r.notified, "went to push").toBe(1);
  expect(stateOf(s, r.approvalId)).toBe("pending");
  return r;
}

// --- device fixtures (as test/user/device-service.test.ts)

interface Key {
  deviceId: string;
  publicKey: string;
}

async function newKey(): Promise<Key> {
  const kp = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])) as CryptoKeyPair;
  const point = new Uint8Array((await crypto.subtle.exportKey("raw", kp.publicKey)) as ArrayBuffer);
  return { deviceId: await deviceIdOf(point), publicKey: b64urlEncode(point) };
}

function seedDevice(s: UserState, key: Key, assurance: "software" | "tpm" | "enclave-app-bound" = "tpm"): void {
  const r = insertDevice(s, { deviceId: key.deviceId, publicKey: key.publicKey, name: "build-box", assurance, platform: "linux", assertionRef: "Y3JlZC0x", expiryDays: null, allowedRefs: ["*"] });
  if (!r.ok) throw new Error(r.code);
}

const verified = (s: UserState, key: Key): VerifiedDeviceCall => ({ keyid: key.deviceId, nonce: b64urlEncode(crypto.getRandomValues(new Uint8Array(16))), created: Math.floor(s.now() / 1000) });

const ENV = [{ name: "TOKEN", ref: "cf-prod", field: "credential" }];

async function bodyFor(key: Key, masking?: "off"): Promise<{ binding: Record<string, unknown>; requestDigest: string }> {
  const binding = {
    deviceId: key.deviceId,
    recipientKey: (await newKey()).publicKey,
    cwd: "/home/u/proj",
    program: "/usr/bin/wrangler",
    argv: ["wrangler", "deploy"],
    env: ENV,
    passEnv: [],
    context: [],
    ...(masking !== undefined ? { masking } : {}),
  };
  const v = validateBinding(structuredClone(binding));
  if (!v.ok) throw new Error(v.code);
  return { binding, requestDigest: await requestDigestHex(v.binding) };
}

/** The Display's `requestLine` for `bodyFor`'s binding (PROTOCOL §8.1), as the server builds it. */
async function requestLineOf(key: Key): Promise<string> {
  const b = await bodyFor(key);
  const v = validateBinding(structuredClone(b.binding));
  if (!v.ok) throw new Error(v.code);
  const shown = await buildDeviceDisplay(v.binding, { name: "build-box", assurance: "tpm" });
  if (!shown.ok) throw new Error("display");
  return shown.display.requestLine as string;
}

function devicePolicy(standing: Partial<StandingPolicy> | unknown = {}): TenantPolicy {
  const p = structuredClone(DEFAULT_POLICY) as TenantPolicy;
  const section = standing !== null && typeof standing === "object" && !Array.isArray(standing) ? { ...ON, ...(standing as object) } : standing;
  return { ...p, version: 1, limits: { ...p.limits, ...ROOMY }, standing: section as StandingPolicy };
}

function createArgs(s: UserState, key: Key, body: unknown, policy: TenantPolicy = devicePolicy()): CreateDeviceApprovalArgs {
  return { verified: verified(s, key), body, tenant: { slug: "acme", host: HOST }, policy, approver: APPROVER as DirectoryUser, approverStale: false };
}

const ddeps = (port: RecordingPort = recordingPort()): DeviceServiceDeps => ({ fetch: fakePush().fetch, auditPort: port });

/** A configured device row matching `bodyFor(key)` exactly. */
async function deviceRow(s: UserState, key: Key, limits: Record<string, unknown> = {}, masking?: "off") {
  const requestLine = await requestLineOf(key);
  return makeRow(
    s,
    configuredRaw(
      {
        callerKind: "device",
        deviceId: key.deviceId,
        cwd: { eq: "/home/u/proj" },
        program: { eq: "/usr/bin/wrangler" },
        requestLine: { eq: requestLine },
        env: ENV,
        passEnv: [],
        conditions: [],
        ...(masking !== undefined ? { masking } : {}),
      },
      limits,
    ),
    { credentialRef: CRED_REF },
  );
}

async function deviceSetup(s: UserState, assurance: "software" | "tpm" | "enclave-app-bound" = "tpm") {
  await enrolled(s);
  const key = await newKey();
  seedDevice(s, key, assurance);
  const row = await deviceRow(s, key);
  return { key, row };
}

// ---------------------------------------------------------------------------
// The decision (S1, S2)

describe("standing use: a matching request is decided (S1, S2)", () => {
  it("matching device request is approved with the standing actor and redeems/releases through the unchanged path", async () => {
    await inUserDo(
      async (s, t) => {
        const { key, row } = await deviceSetup(s);
        const port = recordingPort();
        const body = await bodyFor(key);
        const r = await createDeviceApproval(s, createArgs(s, key, body), ddeps(port));
        // S2: today's pending shape, no push
        expect(r).toMatchObject({ status: "pending", tier: 2, notified: 0 });
        const id = (r as { approvalId: string }).approvalId;
        const rec = rowById(s.storage.sql, id)!;
        expect(rec).toMatchObject({ state: "approved", decidedAt: s.now(), decidedBy: { issuer: STANDING_ISSUER, subject: row.standingId, credentialRef: CRED_REF } });
        // the first approvals/get answers approved
        expect(await deviceGetApproval(s, { verified: verified(s, key), approvalId: id, waitMs: 0 }, ddeps())).toMatchObject({ status: "approved" });
        // the grant is today's once grant with the device release binding; release goes through the unchanged path
        const text = JSON.stringify({ approvalId: id, requestDigest: body.requestDigest, recipientKey: body.binding.recipientKey });
        const rel = await deviceRelease(s, { verified: verified(s, key), body: b64urlEncode(new TextEncoder().encode(text)), policy: devicePolicy(), verifier: "vault-test" }, ddeps());
        expect(rel).toMatchObject({ ok: true, deviceId: key.deviceId, approvalId: id, entries: ENV });
        // once: a second release finds no grant
        expect(await deviceRelease(s, { verified: verified(s, key), body: b64urlEncode(new TextEncoder().encode(text)), policy: devicePolicy(), verifier: "vault-test" }, ddeps())).toStrictEqual({ ok: false, code: "no_grant" });
        const evs = listHistory(s, 100).map((h) => h.event);
        for (const e of ["approval.created", "approval.approved", "grant.redeemed", "grant.verified-for-release"]) expect(evs).toContain(e);
        expect(standingRow(s, row.standingId)).toEqual({ uses: 1, lastUsedAt: rec.decidedAt });
        // the approved line: the standing actor, the use number and the uses in the last hour (S14), no request text
        const approved = events(s, "approval.approved")[0]!.entry;
        expect(approved.actor).toEqual({ issuer: STANDING_ISSUER, subject: row.standingId, credentialRef: CRED_REF });
        expect(approved.displaySnapshot).toEqual({ standingId: row.standingId, useNumber: 1, usesInLastHour: 1, notify: "push" });
        await t.settle();
        const tenant = port.rows.find((x) => x.event === "approval.approved")!;
        expect(tenant.actor).toMatchObject({ issuer: STANDING_ISSUER, subject: row.standingId });
        const all = JSON.stringify(port.rows);
        for (const text of ["/home/u/proj", "/usr/bin/wrangler", "cf-prod", "wrangler deploy", "build-box"]) expect(all).not.toContain(text);
      },
      { clock: clock() },
    );
  });

  it("a matching provider request is approved, the first getApproval answers approved, and redeem is unchanged", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const row = await pRow(s);
        const i = await input();
        const r = await createApproval(s, i, deps());
        expect(r).toMatchObject({ status: "pending", notified: 0, tier: 2, url: `https://${HOST}/r/${(r as { approvalId: string }).approvalId}` });
        const id = (r as { approvalId: string }).approvalId;
        const rec = rowById(s.storage.sql, id)!;
        expect(rec.decidedBy).toEqual({ issuer: STANDING_ISSUER, subject: row.standingId, credentialRef: CRED_REF });
        expect(rec.notified).toBe(0);
        expect(await getApproval(s, { deployment: "gmail-test", principal: PRINCIPAL, sessionRef: SESSION, approvalId: id })).toMatchObject({ status: "approved" });
        const red = redeem(
          s.storage,
          { deployment: "gmail-test", principal: PRINCIPAL, sessionRef: SESSION, capability: rec.capability, targetKey: rec.targetKey, requestDigest: rec.requestDigest, displayDigest: rec.displayDigest },
          s.now(),
        );
        expect(red).toMatchObject({ ok: true, mode: "once" });
        expect(redeem(s.storage, { deployment: "gmail-test", principal: PRINCIPAL, sessionRef: SESSION, capability: rec.capability, targetKey: rec.targetKey, requestDigest: rec.requestDigest, displayDigest: rec.displayDigest }, s.now())).toEqual({ ok: false });
      },
      { clock: clock() },
    );
  });

  it("the approval.approved line matches a human approval's, plus the standing summary; the AUDIT line carries no request text (SA8)", async () => {
    await inUserDo(
      async (s, t) => {
        await enrolled(s);
        const row = await pRow(s, { maxUses: 3 });
        const port = recordingPort();
        const log = captureLog();
        const r = await auto(s, {}, {}, deps(port));
        await t.settle();
        const created = events(s, "approval.created")[0]!.entry;
        const approved = events(s, "approval.approved")[0]!.entry;
        expect(approved).toMatchObject({
          event: "approval.approved",
          approvalId: r.approvalId,
          approvalRef: created.approvalRef,
          deployment: "gmail-test",
          capability: "gmail.messages.delete",
          targetKey: created.targetKey,
          sessionRef: SESSION,
          tier: 2,
          policyVersion: 1,
          state: "approved",
        });
        expect(Object.keys(approved).sort()).toEqual(
          ["event", "ts", "approvalId", "approvalRef", "deployment", "capability", "targetKey", "sessionRef", "tier", "policyVersion", "state", "actor", "displaySnapshot"].sort(),
        );
        const tenant = port.rows.find((x) => x.event === "approval.approved")!;
        expect(tenant.displaySnapshot).toEqual({ standingId: row.standingId, useNumber: 1, usesInLastHour: 1, notify: "push" });
        const audit = log.filter((l) => l.includes('"event":"approval.approved"'));
        expect(audit).toHaveLength(1);
        expect(audit[0]).toContain('"outcome":"approved"');
        expect(audit[0]).toContain('"count":1');
        // SA-R44: an auto-approval does not read as a human push approval in the log sink, and names its row by ref
        expect(audit[0]).toContain('"channel":"standing"');
        expect(audit[0]).not.toContain('"channel":"push"');
        expect(audit[0]).toContain(`"standingRef":"${ref12Sync(row.standingId)}"`);
        for (const text of [PRINCIPAL, "msg-1", "alice@example.com", row.standingId]) expect(audit[0]).not.toContain(text);
      },
      { clock: clock() },
    );
  });

  it("the seam for Card H carries what was auto-approved, by which row, and the effective notify level; no push is sent", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const row = await pRow(s, { notify: "digest" });
        const push = fakePush();
        const out = await createApprovalDecided(s, await input(), deps(recordingPort(), push));
        expect(out.result).toMatchObject({ status: "pending", notified: 0 });
        expect(out.autoApproved).toEqual({ approvalId: (out.result as { approvalId: string }).approvalId, standingId: row.standingId, notify: "digest", useNumber: 1, usesInLastHour: 1, exhausted: false });
        expect(push.requests).toHaveLength(0);
        // a request that went to push has no seam value
        const other = await createApprovalDecided(s, await input(null), deps());
        expect(other.autoApproved).toBeNull();
      },
      { clock: clock() },
    );
  });

  it("chooseRow is fed the request facts, the server clock and the terms' alwaysAsk verbatim, never a client time", async () => {
    await inUserDo(
      async (s) => {
        const { key } = await deviceSetup(s);
        await pRow(s);
        await auto(s);
        const p = chooseSpy.mock.calls.at(-1)![0];
        expect(p.now).toBe(s.now());
        expect(p.alwaysAsk).toBe(false);
        expect(p.policy).toEqual(ON);
        expect(p.request).toEqual({ callerKind: "provider", deployment: "gmail-test", principal: PRINCIPAL, capability: "gmail.messages.delete", category: "destructive", targetKind: "message", targetValue: "msg-1" });
        expect(Object.hasOwn(p.request, "release")).toBe(false);
        expect(p.rows.every((r) => r.lastUsedAt === null)).toBe(true);
        // a release request carries it; a request without a category omits the key
        const i = await input({}, { release: { ref: "vault-ref-1", version: "3" } });
        delete (i.request as { category?: string }).category;
        await createApproval(s, i, deps());
        const q = chooseSpy.mock.calls.at(-1)![0];
        expect(q.request).toMatchObject({ release: { ref: "vault-ref-1", version: "3" } });
        expect(Object.hasOwn(q.request, "category")).toBe(false);

        // a device request: the binding's facts, the Display's requestLine and the device row's assurance
        const body = await bodyFor(key);
        await createDeviceApproval(s, createArgs(s, key, body), ddeps());
        const d = chooseSpy.mock.calls.at(-1)![0];
        expect(d.request).toEqual({
          callerKind: "device",
          deviceId: key.deviceId,
          cwd: "/home/u/proj",
          program: "/usr/bin/wrangler",
          requestLine: await requestLineOf(key),
          env: ENV,
          passEnv: [],
          context: [],
          // NM8: from the binding, which asked for no change
          masking: "on",
        });
        expect(d.assurance).toBe("tpm");
        expect(d.now).toBe(s.now());
      },
      { clock: clock() },
    );
  });
});

// ---------------------------------------------------------------------------
// Exclusions and policy at use (S6, S10, SA-R2, SA-R4, SA-R21, SA-R27)

describe("standing use: policy at use", () => {
  it("S10 exclusions each fall through to push", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const row = await pRow(s);
        const relRow = await pRow(s, {}, PM({ release: { ref: { eq: "vault-ref-1" } } }));
        const cases: [Partial<StandingInput>, InputOverrides, string, string][] = [
          [{ policy: pol({ enabled: false }) }, {}, "disabled", row.standingId],
          [{ alwaysAsk: true }, {}, "alwaysAsk", row.standingId],
          [{ policy: pol({ neverEntries: ["vault-ref-1"] }) }, { release: { ref: "vault-ref-1" } }, "neverEntries", relRow.standingId],
        ];
        for (const [st, o, reason, id] of cases) {
          const before = standingLines(s).length;
          await pushed(s, st, o);
          const lines = standingLines(s).slice(0, standingLines(s).length - before);
          expect(lines.map((l) => [l.event, l.entry.state, l.entry.actor?.subject]), reason).toEqual([["standing.excluded", reason, id]]);
        }
        expect(standingRow(s, row.standingId).uses).toBe(0);
        expect(standingRow(s, relRow.standingId).uses).toBe(0);
        // minAssurance: a device below standing.minAssurance
        const key = await newKey();
        seedDevice(s, key, "tpm");
        const dRow = await deviceRow(s, key);
        const r = await createDeviceApproval(s, createArgs(s, key, await bodyFor(key), devicePolicy({ minAssurance: "enclave-app-bound" })), ddeps());
        expect(r).toMatchObject({ status: "pending", notified: 1 });
        expect(standingLines(s)[0]).toMatchObject({ event: "standing.excluded", entry: { state: "minAssurance", actor: { subject: dRow.standingId } } });
        expect(standingRow(s, dRow.standingId).uses).toBe(0);
      },
      { clock: clock() },
    );
  });

  it("alwaysAsk excludes unless exactly false: absent, undefined, \"false\" and 0 each write standing.excluded alwaysAsk (SA-R21)", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const row = await pRow(s);
        for (const v of ["absent", undefined, "false", 0] as const) {
          const i = await input();
          if (v === "absent") delete (i.standing as { alwaysAsk?: unknown }).alwaysAsk;
          else (i.standing as { alwaysAsk: unknown }).alwaysAsk = v;
          const r = await createApproval(s, i, deps());
          expect(r, String(v)).toMatchObject({ status: "pending", notified: 1 });
          expect(standingLines(s)[0], String(v)).toMatchObject({ event: "standing.excluded", entry: { state: "alwaysAsk" } });
        }
        expect(standingLines(s)).toHaveLength(4);
        expect(standingRow(s, row.standingId).uses).toBe(0);
      },
      { clock: clock() },
    );
  });

  it("policy disabled after creation makes the row inert, re-enabled works again", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const row = await pRow(s);
        await auto(s);
        await pushed(s, { policy: pol({ enabled: false }) });
        expect(standingRow(s, row.standingId).uses).toBe(1);
        await auto(s, { policy: pol() });
        expect(standingRow(s, row.standingId).uses).toBe(2);
      },
      { clock: clock() },
    );
  });

  it("maxDays lowered below a row's life makes it inert", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const row = await pRow(s, {}, PM(), { days: 7 });
        await pushed(s, { policy: pol({ maxDays: 6 }) });
        expect(standingLines(s)[0]).toMatchObject({ event: "standing.excluded", entry: { state: "maxDays", actor: { subject: row.standingId } } });
        expect(standingRow(s, row.standingId).uses).toBe(0);
        await auto(s, { policy: pol({ maxDays: 7 }) });
      },
      { clock: clock() },
    );
  });

  it("a section that cannot be read decides nothing and writes standing.excluded unavailable against the matching row (SA-R27, S6)", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const row = await pRow(s);
        const bad: unknown[] = [null, undefined, "on", { ...ON, enabled: "true" }, { ...ON, neverEntries: ["bad ref!"] }, { ...ON, maxDays: 91 }, { ...ON, extra: 1 }];
        for (const policy of bad) {
          await pushed(s, { policy: policy as StandingPolicy });
          expect(standingLines(s)[0], JSON.stringify(policy)).toMatchObject({ event: "standing.excluded", entry: { state: "unavailable", actor: { subject: row.standingId } } });
        }
        expect(standingRow(s, row.standingId).uses).toBe(0);
      },
      { clock: clock() },
    );
  });

  it("a tier-3 request is refused as today with no standing line", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const row = await pRow(s);
        const i = await input();
        (i.request as { tier: number }).tier = 3;
        const e = await createApproval(s, i, deps()).catch((x: unknown) => x);
        expect(isRefusal(e, "unsupported_tier")).toBe(true);
        const j = await input();
        (j.terms as { tier: number }).tier = 3;
        expect(isRefusal(await createApproval(s, j, deps()).catch((x: unknown) => x), "unsupported_tier")).toBe(true);
        expect(standingLines(s)).toEqual([]);
        expect(events(s, "approval.refused")).toHaveLength(1);
        expect(standingRow(s, row.standingId).uses).toBe(0);
        expect(chooseSpy).not.toHaveBeenCalled();
      },
      { clock: clock() },
    );
  });

  it("an input without standing never auto-approves", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const row = await pRow(s);
        await pushed(s, null);
        const r = await createApprovalFor(s, await input(null), deps());
        expect(r).toMatchObject({ status: "pending", notified: 1 });
        expect(standingRow(s, row.standingId).uses).toBe(0);
        expect(standingLines(s)).toEqual([]);
        expect(chooseSpy).not.toHaveBeenCalled();
      },
      { clock: clock() },
    );
  });
});

// ---------------------------------------------------------------------------
// Order against the existing checks (SA-R15) and the human-facing limits (S12)

describe("standing use: order and the human-facing limits", () => {
  it("a device in session_locked gets session_locked, not an auto-approval", async () => {
    await inUserDo(
      async (s) => {
        const { key, row } = await deviceSetup(s);
        const lim = DEFAULT_POLICY.limits;
        for (let i = 0; i < lim.sessionLockAfterDenials; i++) {
          recordDenied(s.storage, { capability: PP_CAPABILITY, targetKey: "d".repeat(64), sessionRef: `${i}`.repeat(16), device: { deviceId: key.deviceId, refs: ["cf-prod"] } }, lim, s.now());
        }
        const r = await createDeviceApproval(s, createArgs(s, key, await bodyFor(key)), ddeps());
        expect(r).toMatchObject({ status: "session_locked" });
        expect(standingRow(s, row.standingId).uses).toBe(0);
        expect(standingLines(s)).toEqual([]);
        expect(chooseSpy).not.toHaveBeenCalled();
      },
      { clock: clock() },
    );
  });

  it("a provider session under a cool-down gets cooling_down, not an auto-approval", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const row = await pRow(s);
        const first = await pushed(s, null);
        const rec = rowById(s.storage.sql, first.approvalId)!;
        recordDenied(s.storage, { capability: rec.capability, targetKey: rec.targetKey, sessionRef: SESSION }, DEFAULT_POLICY.limits, s.now());
        const r = await createApproval(s, await input(), deps());
        expect(r).toMatchObject({ status: "cooling_down" });
        expect(standingRow(s, row.standingId).uses).toBe(0);
        expect(chooseSpy).not.toHaveBeenCalled();
      },
      { clock: clock() },
    );
  });

  it("no usable passkey or no push subscription: never an auto-approval, including a deprovisioned user whose row survived (SA-R15, D1 R2)", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const row = await pRow(s);
        // no subscription: not_enrolled
        deleteAllSubscriptions(s);
        expect(await createApproval(s, await input(), deps())).toMatchObject({ status: "not_enrolled" });
        // no credential at T1 (no not_enrolled at T1 today): push path, no decision
        await seedSubscriptions(s);
        deleteAllCredentials(s);
        const t1 = await createApproval(s, await input({}, { tier: 1 }), deps());
        expect(t1).toMatchObject({ status: "pending" });
        expect(stateOf(s, (t1 as { approvalId: string }).approvalId)).toBe("pending");
        // deprovisioned (credentials and subscriptions gone, the standing row left behind): not_enrolled
        deleteAllSubscriptions(s);
        expect(await createApproval(s, await input(), deps())).toMatchObject({ status: "not_enrolled" });
        expect(await createApproval(s, await input({}, { tier: 1 }), deps())).toMatchObject({ status: "not_enrolled" });
        expect(standingRow(s, row.standingId).uses).toBe(0);
        expect(standingLines(s)).toEqual([]);
        expect(grants(s)).toBe(0);
      },
      { clock: clock() },
    );
  });

  it("an idempotent retry of an open approval is answered as today, never decided by a standing approval", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const first = await pushed(s, null, { requestDigest: "a".repeat(64) });
        const row = await pRow(s);
        const again = await createApproval(s, await input({}, { requestDigest: "a".repeat(64) }), deps());
        expect(again).toMatchObject({ status: "pending", approvalId: first.approvalId });
        expect(stateOf(s, first.approvalId)).toBe("pending");
        expect(standingRow(s, row.standingId).uses).toBe(0);
      },
      { clock: clock() },
    );
  });

  it("auto approvals do not count toward created/open limits", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        await pRow(s);
        const limits = { openPerUser: 1, createdPer10Min: 1, createdPerDay: 1, createdPerDeploymentPer10Min: 1 };
        // the expired streak: two expiries, then auto-approvals do not reset it (S12)
        recordExpired(s.storage, DEFAULT_POLICY.limits, s.now());
        recordExpired(s.storage, DEFAULT_POLICY.limits, s.now());
        for (let i = 0; i < 4; i++) await auto(s, {}, { limits });
        const streak = s.storage.sql.exec<{ count: number }>(`SELECT count FROM counter WHERE scope = '["expired-streak"]'`).toArray()[0];
        expect(streak?.count).toBe(2);
        const created = s.storage.sql.exec<{ n: number }>(`SELECT COUNT(*) AS n FROM counter WHERE scope = '["created"]'`).one().n;
        expect(created).toBe(0);
        // a non-matching request is the first to count; the next is limited as today
        await pushed(s, {}, { limits, targetValue: "msg-2" });
        expect(await createApproval(s, await input({}, { limits, targetValue: "msg-3" }), deps())).toMatchObject({ status: "rate_limited" });
        // and a matching one is still decided with one open approval and the rates full
        await auto(s, {}, { limits });
        recordCreate(s.storage, { deployment: "gmail-test" }, s.now());
        await auto(s, {}, { limits });
      },
      { clock: clock() },
    );
  });
});

// ---------------------------------------------------------------------------
// The row's own limits (S12, S13, §3.5, §3.6) and their audit (S14)

describe("standing use: the row's limits", () => {
  it("a row with `usesPerHour: 5` auto-approves 5 in a rolling hour and the 6th falls through to push", async () => {
    await inUserDo(
      async (s, { clock: c }) => {
        await enrolled(s);
        const row = await pRow(s, { usesPerHour: 5 });
        const t0 = s.now();
        for (let i = 0; i < 5; i++) {
          c.set(t0 + i * MIN);
          await auto(s);
        }
        c.set(t0 + 10 * MIN);
        await pushed(s);
        expect(standingLines(s)[0]).toMatchObject({ event: "standing.limited", entry: { state: "usesPerHour", actor: { subject: row.standingId } } });
        // rolling: an hour after the first use one slot is free again
        c.set(t0 + HOUR + 1);
        await auto(s);
        c.set(t0 + HOUR + 2);
        await pushed(s);
        expect(standingRow(s, row.standingId).uses).toBe(6);
      },
      { clock: clock() },
    );
  });

  it("a row with `maxUses: 5` auto-approves 5 in its life whatever its rate", async () => {
    await inUserDo(
      async (s, { clock: c }) => {
        await enrolled(s);
        const row = await pRow(s, { maxUses: 5, usesPerHour: 10 });
        for (let i = 0; i < 5; i++) {
          c.advance(2 * HOUR);
          await auto(s);
        }
        c.advance(2 * HOUR);
        await pushed(s);
        expect(standingLines(s)[0]).toMatchObject({ event: "standing.limited", entry: { state: "maxUses" } });
        expect(standingRow(s, row.standingId).uses).toBe(5);
      },
      { clock: clock() },
    );
  });

  it("the tenant ceiling lowered below a row's rate applies at the next use", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const row = await pRow(s, { usesPerHour: 10 });
        await auto(s);
        await auto(s);
        await pushed(s, { policy: pol({ usesPerHour: 2 }) });
        const line = standingLines(s)[0]!;
        expect(line).toMatchObject({ event: "standing.limited", entry: { state: "usesPerHour", displaySnapshot: { limit: "usesPerHour", value: 2 } } });
        await auto(s, { policy: pol({ usesPerHour: 3 }) });
        expect(standingRow(s, row.standingId).uses).toBe(3);
      },
      { clock: clock() },
    );
  });

  it("`maxUses` reached makes the row inert", async () => {
    await inUserDo(
      async (s, { clock: c }) => {
        await enrolled(s);
        const row = await pRow(s, { maxUses: 2 });
        await auto(s);
        await auto(s);
        for (let i = 0; i < 3; i++) {
          c.advance(DAY);
          await pushed(s);
        }
        expect(standingRow(s, row.standingId).uses).toBe(2);
        expect(standingLines(s).filter((l) => l.event === "standing.limited").map((l) => l.entry.state)).toEqual(["maxUses", "maxUses", "maxUses"]);
      },
      { clock: clock() },
    );
  });

  it("the use that reaches `maxUses` writes `standing.exhausted`", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const row = await pRow(s, { maxUses: 2 });
        await auto(s);
        expect(events(s, "standing.exhausted")).toEqual([]);
        const second = await createApprovalDecided(s, await input(), deps());
        expect(second.autoApproved).toMatchObject({ standingId: row.standingId, useNumber: 2, exhausted: true });
        const ex = events(s, "standing.exhausted");
        expect(ex).toHaveLength(1);
        expect(ex[0]!.entry).toMatchObject({ actor: { subject: row.standingId }, state: "maxUses", displaySnapshot: { maxUses: 2, uses: 2 } });
      },
      { clock: clock() },
    );
  });

  it("the row's `notify` louder than the tenant minimum is kept", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const loud = await pRow(s, { notify: "push" });
        const a = await createApprovalDecided(s, await input({ policy: pol({ minNotify: "history" }) }), deps());
        expect(a.autoApproved).toMatchObject({ standingId: loud.standingId, notify: "push" });
        expect(events(s, "approval.approved")[0]!.entry.displaySnapshot).toMatchObject({ notify: "push" });
        // the louder of the two: a quiet row under a louder tenant minimum gets the minimum (S7)
        const b = await createApprovalDecided(s, await input({ policy: pol({ minNotify: "digest" }) }, { targetValue: "msg-9" }), deps());
        expect(b.autoApproved).toBeNull();
        s.storage.sql.exec("UPDATE standing SET revokedAt = ?, revokedBy = 'user' WHERE standingId = ?", s.now(), loud.standingId);
        const quiet = await pRow(s, { notify: "history" });
        const c = await createApprovalDecided(s, await input({ policy: pol({ minNotify: "digest" }) }), deps());
        expect(c.autoApproved).toMatchObject({ standingId: quiet.standingId, notify: "digest" });
      },
      { clock: clock() },
    );
  });

  it("each skip writes `standing.limited` or `standing.excluded` with its reason, then the request goes to push", async () => {
    await inUserDo(
      async (s, { clock: c }) => {
        await enrolled(s);
        const a = await pRow(s, { maxUses: 1 });
        c.advance(1);
        const b = await pRow(s, { maxUses: 1 });
        await auto(s);
        await auto(s);
        // both rows matched and were skipped: one line each, in row order, then push
        const n0 = standingLines(s).length;
        const r = await pushed(s);
        const lines = standingLines(s).slice(0, standingLines(s).length - n0);
        expect(lines.map((l) => [l.entry.actor?.subject, l.entry.state]).reverse()).toEqual([
          [a.standingId, "maxUses"],
          [b.standingId, "maxUses"],
        ]);
        expect(events(s, "approval.created").some((e) => e.approvalId === r.approvalId)).toBe(true);
        // a request-level exclusion: one line against the earliest matching row only
        const before = standingLines(s).length;
        await pushed(s, { policy: pol({ enabled: false }) });
        const fresh = standingLines(s).slice(0, standingLines(s).length - before);
        expect(fresh.map((l) => [l.event, l.entry.state, l.entry.actor?.subject])).toEqual([["standing.excluded", "disabled", a.standingId]]);
        // no matching row: no line
        const n = standingLines(s).length;
        await pushed(s, { policy: pol({ enabled: false }) }, { targetValue: "msg-other" });
        expect(standingLines(s)).toHaveLength(n);
      },
      { clock: clock() },
    );
  });

  it("before `notBefore`, outside `window`, or inside `minIntervalSeconds` each skip with `standing.limited` and the right reason", async () => {
    await inUserDo(
      async (s, { clock: c }) => {
        await enrolled(s);
        const t0 = s.now(); // 2099-01-01 12:00 UTC
        const nb = await pRow(s, { notBefore: t0 + HOUR }, PM({ targetValue: { eq: "nb" } }));
        await pushed(s, {}, { targetValue: "nb" });
        expect(standingLines(s)[0]).toMatchObject({ event: "standing.limited", entry: { state: "notBefore", actor: { subject: nb.standingId }, displaySnapshot: { limit: "notBefore", value: t0 + HOUR } } });

        const w = await pRow(s, { window: { start: "01:00", end: "02:00", tz: "Europe/London" } }, PM({ targetValue: { eq: "win" } }));
        await pushed(s, {}, { targetValue: "win" });
        expect(standingLines(s)[0]).toMatchObject({ event: "standing.limited", entry: { state: "window", actor: { subject: w.standingId }, displaySnapshot: { limit: "window", localTime: "12:00", tz: "Europe/London" } } });

        const iv = await pRow(s, { minIntervalSeconds: 600 }, PM({ targetValue: { eq: "iv" } }));
        await auto(s, {}, { targetValue: "iv" });
        c.advance(5 * MIN);
        await pushed(s, {}, { targetValue: "iv" });
        expect(standingLines(s)[0]).toMatchObject({
          event: "standing.limited",
          entry: { state: "minIntervalSeconds", actor: { subject: iv.standingId }, displaySnapshot: { limit: "minIntervalSeconds", value: 600, nextAllowedAt: t0 + 10 * MIN } },
        });
      },
      { clock: clock() },
    );
  });

  it("a skipped request does not reset the interval", async () => {
    await inUserDo(
      async (s, { clock: c }) => {
        await enrolled(s);
        const row = await pRow(s, { minIntervalSeconds: 600 });
        const t0 = s.now();
        await auto(s);
        c.set(t0 + 5 * MIN);
        await pushed(s);
        c.set(t0 + 9 * MIN);
        await pushed(s);
        // measured from the last auto-approved use, not the skips
        c.set(t0 + 10 * MIN);
        await auto(s);
        expect(standingRow(s, row.standingId)).toEqual({ uses: 2, lastUsedAt: t0 + 10 * MIN });
      },
      { clock: clock() },
    );
  });

  it("the earliest-created matching row decides; a later row is not used (§3.6)", async () => {
    await inUserDo(
      async (s, { clock: c }) => {
        await enrolled(s);
        const first = await pRow(s);
        c.advance(1);
        const second = await pRow(s);
        const a = await createApprovalDecided(s, await input(), deps());
        expect(a.autoApproved?.standingId).toBe(first.standingId);
        expect(standingRow(s, second.standingId).uses).toBe(0);
      },
      { clock: clock() },
    );
  });

  it("a damaged row decides nothing and writes standing.excluded (§15 Q12)", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const row = await pRow(s);
        s.storage.sql.exec("UPDATE standing SET spec = ? WHERE standingId = ?", "{}", row.standingId);
        await pushed(s);
        expect(standingLines(s).map((l) => [l.event, l.entry.state, l.entry.actor?.subject])).toEqual([["standing.excluded", "unavailable", row.standingId]]);
        expect(standingRow(s, row.standingId).uses).toBe(0);
        expect(grants(s)).toBe(0);
      },
      { clock: clock() },
    );
  });
});

// ---------------------------------------------------------------------------
// Faults (SA1): any error is the ordinary path, with nothing half-written

describe("standing use: faults are the ordinary path (SA1)", () => {
  const FAULTS: [string, string][] = [
    ["the approval's transition to approved", "CREATE TRIGGER f BEFORE UPDATE ON approval WHEN NEW.state = 'approved' BEGIN SELECT RAISE(ABORT, 'forced'); END"],
    ["the grant", `CREATE TRIGGER f BEFORE INSERT ON "grant" BEGIN SELECT RAISE(ABORT, 'forced'); END`],
    ["the use row", "CREATE TRIGGER f BEFORE INSERT ON standing_use BEGIN SELECT RAISE(ABORT, 'forced'); END"],
    ["the row's counters", "CREATE TRIGGER f BEFORE UPDATE ON standing BEGIN SELECT RAISE(ABORT, 'forced'); END"],
    ["the exhausted line", "CREATE TRIGGER f BEFORE INSERT ON history WHEN NEW.event = 'standing.exhausted' BEGIN SELECT RAISE(ABORT, 'forced'); END"],
    ["the approved line", "CREATE TRIGGER f BEFORE INSERT ON history WHEN NEW.event = 'approval.approved' BEGIN SELECT RAISE(ABORT, 'forced'); END"],
    ["the approved outbox row", "CREATE TRIGGER f BEFORE INSERT ON audit_outbox WHEN NEW.entry LIKE '%approval.approved%' BEGIN SELECT RAISE(ABORT, 'forced'); END"],
  ];

  it("a failing write at each step of the decision leaves no standing state, and the request goes to push", async () => {
    for (const [step, ddl] of FAULTS) {
      await inUserDo(
        async (s) => {
          await enrolled(s);
          const row = await pRow(s, { maxUses: 1 });
          s.storage.sql.exec(ddl);
          const log = captureLog();
          const r = await createApproval(s, await input(), deps());
          expect(r, step).toMatchObject({ status: "pending", notified: 1 });
          const id = (r as { approvalId: string }).approvalId;
          expect(stateOf(s, id), step).toBe("pending");
          expect(rowById(s.storage.sql, id)!.decidedBy, step).toBeNull();
          expect(grants(s), step).toBe(0);
          expect(useRows(s), step).toBe(0);
          expect(standingRow(s, row.standingId), step).toEqual({ uses: 0, lastUsedAt: null });
          expect(events(s, "approval.approved"), step).toEqual([]);
          expect(events(s, "standing.exhausted"), step).toEqual([]);
          // one approval row, created once
          expect(s.storage.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM approval").one().n, step).toBe(1);
          expect(events(s, "approval.created"), step).toHaveLength(1);
          // the fault is one fixed-text log line, with no request text
          const faults = log.filter((l) => l === STANDING_FAULT_LOG);
          expect(faults, step).toHaveLength(1);
          for (const l of log) for (const text of [PRINCIPAL, "msg-1", "forced"]) expect(l, step).not.toContain(text);
          s.storage.sql.exec("DROP TRIGGER f");
          // once the store works again the row decides
          await auto(s);
        },
        { clock: clock() },
      );
    }
  });

  it("a throw while writing a skip line never fails the request nor stops a later row deciding", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const a = await pRow(s, { maxUses: 1 });
        await auto(s);
        const b = await pRow(s);
        s.storage.sql.exec("CREATE TRIGGER f BEFORE INSERT ON history WHEN NEW.event = 'standing.limited' BEGIN SELECT RAISE(ABORT, 'forced'); END");
        const out = await createApprovalDecided(s, await input(), deps());
        expect(out.autoApproved?.standingId).toBe(b.standingId);
        expect(events(s, "standing.limited")).toEqual([]);
        // a request-level exclusion line that cannot be written: the request still goes to push
        s.storage.sql.exec("CREATE TRIGGER g BEFORE INSERT ON history WHEN NEW.event = 'standing.excluded' BEGIN SELECT RAISE(ABORT, 'forced'); END");
        await pushed(s, { policy: pol({ enabled: false }) });
        expect(events(s, "standing.excluded")).toEqual([]);
        expect(standingRow(s, a.standingId).uses).toBe(1);
      },
      { clock: clock() },
    );
  });

  it("a chooseRow fault decides nothing, writes no chain line and one fixed-text log line", async () => {
    await inUserDo(
      async (s, t) => {
        await enrolled(s);
        const row = await pRow(s);
        const port = recordingPort();
        chooseSpy.mockImplementationOnce(() => ({ chosen: null, excluded: null, limited: [], rowExcluded: [], fault: true }));
        const log = captureLog();
        await pushed(s, {}, {}, deps(port));
        await t.settle();
        expect(log.filter((l) => l === STANDING_FAULT_LOG)).toHaveLength(1);
        expect(standingLines(s)).toEqual([]);
        expect(port.rows.filter((r) => r.event.startsWith("standing."))).toEqual([]);
        expect(standingRow(s, row.standingId).uses).toBe(0);
        // a throw out of chooseRow too
        chooseSpy.mockImplementationOnce(() => {
          throw new Error("MARK request text");
        });
        await pushed(s);
        expect(log.filter((l) => l === STANDING_FAULT_LOG)).toHaveLength(2);
        expect(log.join("\n")).not.toContain("MARK");
      },
      { clock: clock() },
    );
  });

  it("a standing store that cannot be read sends the request to push", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        await pRow(s);
        s.storage.sql.exec("ALTER TABLE standing RENAME TO standing_gone");
        const log = captureLog();
        await pushed(s);
        expect(log.filter((l) => l === STANDING_FAULT_LOG)).toHaveLength(1);
      },
      { clock: clock() },
    );
  });

  it("a malformed standing input decides nothing and the request goes to push", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const row = await pRow(s);
        for (const st of [null, "on", 1, [], { policy: ON }]) {
          const i = await input(null);
          (i as unknown as { standing: unknown }).standing = st;
          const r = await createApproval(s, i, deps());
          expect(r, JSON.stringify(st)).toMatchObject({ status: "pending", notified: 1 });
        }
        expect(standingRow(s, row.standingId).uses).toBe(0);
        // a device part on a provider request is ignored: providers have no assurance
        await auto(s, { device: { assurance: "enclave-app-bound" } });
      },
      { clock: clock() },
    );
  });
});

// ---------------------------------------------------------------------------
// Card E fix round 1 (rev-e findings 1-9; SA-R29, SA-R30, SA-R31, SA-R32)

/** A device create input built as `createDeviceApproval` builds it, for `key`'s `bodyFor` binding. */
async function deviceInput(s: UserState, key: Key, device: { assurance: string }, policy: StandingPolicy = ON, masking?: "off"): Promise<CreateApprovalInput> {
  const body = await bodyFor(key, masking);
  const v = validateBinding(structuredClone(body.binding));
  if (!v.ok) throw new Error(v.code);
  const shown = await buildDeviceDisplay(v.binding, { name: "build-box", assurance: "tpm" });
  if (!shown.ok) throw new Error("display");
  const sessionRef = await sessionRefOf(key.deviceId, v.binding.recipientKey);
  return {
    request: {
      caller: { principal: key.deviceId, sessionRef },
      capability: PP_CAPABILITY,
      target: { kind: PP_TARGET_KIND, value: key.deviceId },
      display: shown.display,
      requestDigest: body.requestDigest,
      displayDigest: shown.displayDigest,
      tier: 2,
      minTier: 2,
      grant: "once",
      channel: "push",
      action: shown.action,
      idempotencyKey: body.requestDigest + shown.displayDigest + sessionRef,
    },
    deployment: PP_DEPLOYMENT,
    provider: PP_PROVIDER,
    terms: { tier: 2, approvalTtlSeconds: 120, grant: "once", policyVersion: 1, releaseWindowSeconds: 600, onceGrantSeconds: 300, alwaysAsk: false },
    limits: { ...DEFAULT_POLICY.limits, ...ROOMY },
    approver: APPROVER,
    approverStale: false,
    tenant: { slug: "acme", host: HOST },
    deviceRelease: { binding: v.binding, contextState: contextStateOf(v.binding), scriptState: scriptStateOf(v.binding) },
    standing: { policy, alwaysAsk: false, device },
  };
}

describe("standing use: fix round 1", () => {
  it("a row whose creating passkey is suspended decides nothing while a second passkey is usable; a row of the second decides (SA-R29)", async () => {
    await inUserDo(
      async (s, { clock: c }) => {
        await enrolled(s);
        seedCredential(s, "Y3JlZC0y");
        const old = await pRow(s);
        c.advance(1);
        const fresh = await pRow(s, {}, PM(), { days: 7 }, ref12Sync("Y3JlZC0y"));
        s.storage.sql.exec("UPDATE credential SET suspendedAt = ? WHERE credentialId = ?", s.now(), CRED_ID);
        const out = await createApprovalDecided(s, await input(), deps());
        expect(out.autoApproved?.standingId).toBe(fresh.standingId);
        expect(standingLines(s).map((l) => [l.event, l.entry.state, l.entry.actor?.subject])).toEqual([["standing.excluded", "unavailable", old.standingId]]);
        expect(standingRow(s, old.standingId).uses).toBe(0);
      },
      { clock: clock() },
    );
  });

  it("a row whose creating passkey was deleted, or replaced as a recovery does, never decides (SA-R29)", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        seedCredential(s, "Y3JlZC0y");
        const row = await pRow(s);
        removeCredential(s, CRED_ID);
        await pushed(s);
        expect(standingLines(s)[0]).toMatchObject({ event: "standing.excluded", entry: { state: "unavailable", actor: { subject: row.standingId } } });
        // recovery: every old passkey gone, one new one; the row (were it not revoked) still decides nothing
        deleteAllCredentials(s);
        seedCredential(s, "bmV3LWtleQ");
        await pushed(s);
        expect(standingRow(s, row.standingId).uses).toBe(0);
        expect(grants(s)).toBe(0);
      },
      { clock: clock() },
    );
  });

  it("a stale approver is never auto-approved: excluded approverStale, then today's path (pending, no push) (SA-R30)", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const row = await pRow(s);
        const r = await createApproval(s, await input({}, { stale: true }), deps());
        expect(r).toMatchObject({ status: "pending", notified: 0 });
        expect(stateOf(s, (r as { approvalId: string }).approvalId)).toBe("pending");
        expect(standingLines(s).map((l) => [l.event, l.entry.state, l.entry.actor?.subject])).toEqual([["standing.excluded", "approverStale", row.standingId]]);
        expect(standingRow(s, row.standingId).uses).toBe(0);
      },
      { clock: clock() },
    );
  });

  it("a credential_change request is never decided by a standing approval; a stale approver is named first (SA-R32)", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const row = await pRow(s);
        const i = await input();
        (i.request as { category?: string }).category = "credential_change";
        await (async () => {
          const r = await createApproval(s, i, deps());
          expect(r).toMatchObject({ status: "pending", notified: 1 });
        })();
        expect(standingLines(s)[0]).toMatchObject({ event: "standing.excluded", entry: { state: "credentialChange", actor: { subject: row.standingId } } });
        const j = await input({}, { stale: true });
        (j.request as { category?: string }).category = "credential_change";
        await createApproval(s, j, deps());
        expect(standingLines(s)[0]).toMatchObject({ entry: { state: "approverStale" } });
        expect(standingRow(s, row.standingId).uses).toBe(0);
      },
      { clock: clock() },
    );
  });

  it("a standing decision mints a once grant and stores the record as once, whatever the terms (SA-R31)", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const row = await pRow(s, { maxUses: 1 });
        const r = await auto(s, {}, { grant: { reuseSeconds: 3600 } });
        const rec = rowById(s.storage.sql, r.approvalId)!;
        expect(rec.grantSpec).toEqual({ mode: "once" });
        const g = s.storage.sql.exec<{ mode: string }>('SELECT mode FROM "grant" WHERE approvalId = ?', r.approvalId).one();
        expect(g.mode).toBe("once");
        // the record's snapshot digest is the one of what it stores
        expect(rec.displaySnapshotDigest).toBe(
          await displaySnapshotDigestOf({
            displayDigest: rec.displayDigest,
            tenant: s.who.tenant,
            deployment: rec.deployment,
            provider: rec.provider,
            capability: rec.capability,
            targetKind: rec.targetKind,
            targetValue: rec.targetValue,
            sessionRef: rec.sessionRef,
            clientLabel: rec.clientLabel,
            reason: rec.reason,
            tier: rec.tier,
            grantSpec: rec.grantSpec,
            createdAt: rec.createdAt,
            expiresAt: rec.expiresAt,
          }),
        );
        // the next operation is a new request, counted: the row is exhausted, so it goes to push with the reusable terms
        const next = await pushed(s, {}, { grant: { reuseSeconds: 3600 } });
        expect(rowById(s.storage.sql, next.approvalId)!.grantSpec).toEqual({ mode: "reusable", reuseSeconds: 3600 });
        expect(standingRow(s, row.standingId).uses).toBe(1);
      },
      { clock: clock() },
    );
  });

  it("a request the rate limits refuse writes no standing line (rev-e finding 5)", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        await pRow(s, { maxUses: 1 });
        await auto(s);
        const limits = { openPerUser: 1 };
        await pushed(s, {}, { limits });
        const n = standingLines(s).length;
        expect(await createApproval(s, await input({}, { limits }), deps())).toMatchObject({ status: "rate_limited" });
        expect(await createApproval(s, await input({ policy: pol({ enabled: false }) }, { limits }), deps())).toMatchObject({ status: "rate_limited" });
        expect(standingLines(s)).toHaveLength(n);
      },
      { clock: clock() },
    );
  });

  it("malformed limits are refused invalid_request before the hook, as the ordinary path refuses them (rev-e finding 7)", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const row = await pRow(s);
        const e = await createApproval(s, await input({}, { limits: { openPerUser: -1 } }), deps()).catch((x: unknown) => x);
        expect(isRefusal(e, "invalid_request")).toBe(true);
        expect(s.storage.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM approval").one().n).toBe(0);
        expect(standingRow(s, row.standingId).uses).toBe(0);
      },
      { clock: clock() },
    );
  });

  it("the device assurance is the device row's, read in the transaction, never the input's (rev-e finding 8)", async () => {
    await inUserDo(
      async (s) => {
        const { key, row } = await deviceSetup(s, "tpm");
        const forged = await createApprovalDecided(s, await deviceInput(s, key, { assurance: "enclave-app-bound" }, pol({ minAssurance: "enclave-app-bound" })), deps());
        expect(forged.autoApproved).toBeNull();
        expect(standingLines(s)[0]).toMatchObject({ event: "standing.excluded", entry: { state: "minAssurance", actor: { subject: row.standingId } } });
        // and a lower input value does not lose the row's own assurance
        const low = await createApprovalDecided(s, await deviceInput(s, key, { assurance: "software" }), deps());
        expect(low.autoApproved?.standingId).toBe(row.standingId);
      },
      { clock: clock() },
    );
  });

  it("a device inactive inside the transaction with a live row: device_inactive, no auto-approval (rev-e nit 10)", async () => {
    await inUserDo(
      async (s) => {
        const { key, row } = await deviceSetup(s, "tpm");
        const i = await deviceInput(s, key, { assurance: "tpm" });
        expect(revokeDevice(s, key.deviceId)).toBe(true);
        expect(await createApprovalFor(s, i, deps())).toEqual({ status: "device_inactive" });
        expect(standingRow(s, row.standingId).uses).toBe(0);
        expect(chooseSpy).not.toHaveBeenCalled();
      },
      { clock: clock() },
    );
  });

  it("a retry of an auto-approved request is a second counted use (behaviour pinned; backlog B-SA5)", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const row = await pRow(s);
        const a = await auto(s, {}, { requestDigest: "b".repeat(64) });
        const b = await auto(s, {}, { requestDigest: "b".repeat(64) });
        expect(b.approvalId).not.toBe(a.approvalId);
        expect(standingRow(s, row.standingId).uses).toBe(2);
        expect(grants(s)).toBe(2);
      },
      { clock: clock() },
    );
  });
});


// ---------------------------------------------------------------------------
// Final pass finding 1 (SA-R45): the owner's view of an auto-approved approval names the row

describe("standing use: the owner's view says which standing approval decided it (SA-R45)", () => {
  it("carries the row's label and the use number; without the row, the use number only; a human decision carries nothing", async () => {
    const { ownerViewOf } = await import("../../src/user/create-service");
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const row = await makeRow(s, configuredRaw(PM({ targetValue: { re: "msg-[0-9]+" } }), {}, { days: 7 }), { credentialRef: CRED_REF, label: "nightly deploy" });
        const first = await auto(s);
        const second = await auto(s, {}, { targetValue: "msg-2" });
        const view = (id: string) => ownerViewOf(s.storage.sql, rowById(s.storage.sql, id)!);
        expect(view(first.approvalId).standingDecision).toEqual({ label: "nightly deploy", useNumber: 1 });
        expect(view(second.approvalId).standingDecision).toEqual({ label: "nightly deploy", useNumber: 2 });
        // the row is gone: the use number still comes from the owner's history, the label is null
        s.storage.sql.exec("DELETE FROM standing WHERE standingId = ?", row.standingId);
        expect(view(second.approvalId).standingDecision).toEqual({ label: null, useNumber: 2 });
        // the history line gone too: both null, never a throw
        s.storage.sql.exec("DELETE FROM history WHERE approvalId = ?", second.approvalId);
        expect(view(second.approvalId).standingDecision).toEqual({ label: null, useNumber: null });
        // a request that went to push (pending, then a human decision) carries none
        const human = await pushed(s, null, { targetValue: "msg-3" });
        expect(Object.hasOwn(view(human.approvalId), "standingDecision")).toBe(false);
      },
      { clock: clock() },
    );
  });
});

// ---------------------------------------------------------------------------
// S16 (owner decision, 2026-12-09): no auto-approval without a live push subscription. At use this is the
// existing `not_enrolled` refusal (create-service: no stored subscription), which runs before the
// standing step; these tests pin it for every notify level, so moving the standing step above that
// check fails here.

describe("standing use: no stored subscription is never an auto-approval, at every notify level (S16)", () => {
  const approvals = (s: UserState): number => s.storage.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM approval").one().n;

  for (const notify of ["history", "digest", "push"] as const) {
    it(`a live provider row with notify ${notify} and no subscription: not_enrolled, no approval, no grant, no use, no standing line`, async () => {
      await inUserDo(
        async (s) => {
          await enrolled(s);
          const row = await pRow(s, { notify });
          deleteAllSubscriptions(s);
          const port = recordingPort();
          const r = await createApproval(s, await input({ policy: pol({ minNotify: "history" }) }), deps(port));
          expect(r).toMatchObject({ status: "not_enrolled" });
          expect(approvals(s)).toBe(0);
          expect(grants(s)).toBe(0);
          expect(useRows(s)).toBe(0);
          expect(standingRow(s, row.standingId).uses).toBe(0);
          expect(standingLines(s)).toEqual([]);
          expect(port.rows.filter((e) => String((e as { event?: unknown }).event).startsWith("standing."))).toEqual([]);
        },
        { clock: clock() },
      );
    });

    it(`a live device row with notify ${notify} and no subscription: not_enrolled, no approval, no grant, no use, no standing line`, async () => {
      await inUserDo(
        async (s) => {
          await enrolled(s);
          const key = await newKey();
          seedDevice(s, key);
          const row = await deviceRow(s, key, { notify });
          deleteAllSubscriptions(s);
          const r = await createDeviceApproval(s, createArgs(s, key, await bodyFor(key)), ddeps());
          expect(r).toMatchObject({ status: "not_enrolled" });
          expect(approvals(s)).toBe(0);
          expect(grants(s)).toBe(0);
          expect(useRows(s)).toBe(0);
          expect(standingRow(s, row.standingId).uses).toBe(0);
          expect(standingLines(s)).toEqual([]);
        },
        { clock: clock() },
      );
    });
  }
});

// NM10: the fixed masking flag on every use of an unmasked row
describe("standing use: pp run --no-masking (NM8, NM10)", () => {
  it("every standing use of an off row records masking off", async () => {
    await inUserDo(
      async (s, t) => {
        await enrolled(s);
        const key = await newKey();
        seedDevice(s, key);
        // the headline differs for an unmasked run, but the requestLine (all the row pins) does not
        const row = await deviceRow(s, key, {}, "off");
        const port = recordingPort();
        const ids: string[] = [];
        for (let i = 0; i < 3; i++) {
          const r = await createApproval(s, await deviceInput(s, key, { assurance: "tpm" }, ON, "off"), deps(port));
          if (r.status !== "pending") throw new Error(r.status);
          expect(stateOf(s, r.approvalId)).toBe("approved");
          ids.push(r.approvalId);
        }
        // a masked request of the same command is not decided by the off row
        const masked = await createApproval(s, await deviceInput(s, key, { assurance: "tpm" }), deps(port));
        if (masked.status !== "pending") throw new Error(masked.status);
        expect(stateOf(s, masked.approvalId)).toBe("pending");
        await t.settle();
        ids.forEach((id, i) => {
          const approved = events(s, "approval.approved").find((h) => h.entry.approvalId === id)!.entry;
          expect(approved.displaySnapshot).toStrictEqual({ standingId: row.standingId, useNumber: i + 1, usesInLastHour: i + 1, notify: "push", masking: "off" });
          const created = events(s, "approval.created").find((h) => h.entry.approvalId === id)!.entry;
          expect(created.displaySnapshot).toStrictEqual({ masking: "off" });
          const chain = port.rows.find((x) => x.event === "approval.approved" && x.approvalRef === ref12Sync(id))!;
          expect(chain.displaySnapshot).toStrictEqual({ standingId: row.standingId, useNumber: i + 1, usesInLastHour: i + 1, notify: "push", masking: "off" });
        });
        expect(standingRow(s, row.standingId).uses).toBe(3);
        const all = JSON.stringify(port.rows);
        for (const text of ["/home/u/proj", "/usr/bin/wrangler", "cf-prod", "wrangler deploy", "build-box"]) expect(all).not.toContain(text);
      },
      { clock: clock() },
    );
  });
});
