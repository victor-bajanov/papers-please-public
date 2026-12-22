// SPDX-License-Identifier: BUSL-1.1
/**
 * Test helpers for the P1-10 approval site and approve-service tests: a
 * software passkey registered straight into a user object, a forged
 * approval row (for rendering tests), and a world of real harness objects
 * (one TenantDO, one UserDO per userId) reached one call per
 * `runInDurableObject` the way a stub is.
 */
import {
  b64urlEncode,
  buildDeviceDisplay,
  deviceIdOf,
  PP_CAPABILITY,
  PP_DEPLOYMENT,
  PP_PROVIDER,
  PP_TARGET_KIND,
  requestDigestHex,
  sessionRefOf,
  validateBinding,
  type Assurance,
  type TenantConfig,
  type VerifiedIdentity,
} from "@papers-please/contract";
import { contextStateOf, scriptStateOf } from "../../../src/device/binding-state";
import { DEFAULT_POLICY, type StandingPolicy, type TenantPolicy } from "../../../src/tenant/policy";
import { createApproval, type CreateApprovalInput } from "../../../src/user/create-service";
import { insertDevice } from "../../../src/user/devices";
import { standingRpc } from "../../../src/user/standing";
import type { Env } from "../../../src/env";
import { registrationOptions, userHandleBytes, verifyRegistration } from "../../../src/passkeys/webauthn";
import type { SiteContext } from "../../../src/site/context";
import { issueCsrf } from "../../../src/site/csrf";
import { auditChainRpc } from "../../../src/tenant/audit-chain";
import { directoryRpc } from "../../../src/tenant/directory";
import { policyRpc } from "../../../src/tenant/policy";
import { approveServiceRpc } from "../../../src/user/approve-service";
import { approvalsRpc } from "../../../src/user/create-service";
import { add, credentialsRpc, newCredentialFrom } from "../../../src/user/credentials";
import { grantsRpc } from "../../../src/user/grants";
import { insertApproval, type StoredApproval } from "../../../src/user/approvals";
import { DEFAULT_LIMITS } from "../../../src/user/limits";
import type { UserState } from "../../../src/user/state";
import { subscriptionsRpc } from "../../../src/user/subscriptions";
import { hexOf } from "../../../src/util/bytes";
import { newApprovalId } from "../../../src/util/ids";
import { inTenantDo } from "../../tenant/support";
import { SoftAuthenticator } from "../../support/softauth";
import { APPROVER, fakePush, makeInput, recordingPort, type FakePush, type RecordingPort } from "../../user/approval-fixtures";
import { inUserDo, newHarnessStub, testClock, testEnv, type TestClock } from "../../user/support";

export const ACME: TenantConfig = { tenant: "acme", host: "approve-acme.example.test", identity: { kind: "access" } };
export const ISSUER = "https://idp-acme.example.test";

export function identity(subject: string, o: { sessionRef?: string; authTime?: number } = {}): VerifiedIdentity {
  return { issuer: ISSUER, subject, email: `${subject}@example.test`, authTime: o.authTime ?? 0, sessionRef: o.sessionRef ?? "s".repeat(32) };
}

/** Registers a software passkey for `state`'s user directly in its object (no ticket flow). */
export async function enrolSoftPasskey(state: UserState, host: string, o: { backupEligible?: boolean } = {}): Promise<SoftAuthenticator> {
  const origin = `https://${host}`;
  const auth = await SoftAuthenticator.create(host);
  const ro = await registrationOptions({
    rpID: host,
    rpName: "Papers Please",
    userId: state.who.userId,
    userName: "u",
    challenge: crypto.getRandomValues(new Uint8Array(32)),
    excludeCredentialIds: [],
  });
  const response = await auth.register({
    challenge: ro.challenge,
    origin,
    userId: userHandleBytes(state.who.userId),
    uv: true,
    fmt: "none",
    ...(o.backupEligible ? { backupEligible: true, backupState: true } : {}),
  });
  const reg = await verifyRegistration({ response, expectedChallenge: ro.challenge, origin, rpID: host });
  if (!reg.ok) throw new Error(reg.reason);
  add(state, newCredentialFrom(reg.credential, { label: "Soft key", enrolledVia: "enrol" }));
  return auth;
}

const hex = (n: number) => hexOf(crypto.getRandomValues(new Uint8Array(n)));

/** A pending row inserted directly (bypassing create's validation), for rendering tests. */
export function seedRow(state: UserState, o: Partial<StoredApproval> = {}): StoredApproval {
  const now = state.now();
  const approvalId = o.approvalId ?? newApprovalId();
  const rec: StoredApproval = {
    approvalId,
    approvalRef: hex(6),
    approverUserId: state.who.userId,
    idempotencyKey: hex(32),
    deployment: "gmail-test",
    provider: "gmail",
    capability: "gmail.messages.delete",
    category: "destructive",
    targetKind: "message",
    targetValue: "msg-1",
    targetKey: hex(32),
    sessionRef: "0123456789abcdef",
    principal: "gmail:alice@example.com",
    clientLabel: "Claude",
    display: { headline: "Delete one message", facts: { From: "alice@example.com" } },
    action: "Delete the message from alice@example.com",
    reason: "The user asked me to.",
    requestDigest: hex(32),
    displayDigest: hex(32),
    tier: 2,
    minTier: 1,
    policyVersion: 1,
    grantSpec: { mode: "once" },
    channel: "push",
    state: "pending",
    createdAt: now,
    expiresAt: now + 120_000,
    decidedAt: null,
    decidedBy: null,
    displaySnapshotDigest: hex(32),
    notified: 0,
    policy: { limits: { ...DEFAULT_LIMITS } },
    ...o,
  };
  state.storage.transactionSync(() => insertApproval(state.storage.sql, rec));
  return rec;
}

type AnyFns = Record<string, (...a: unknown[]) => unknown>;

/** Every method of `factory(state)`, each call in its own `runInDurableObject`. */
function proxy<S>(run: (fn: (s: S) => unknown) => Promise<unknown>, factory: (s: S) => object, names: string[]): AnyFns {
  return Object.fromEntries(names.map((n) => [n, (...args: unknown[]) => run((s) => (factory(s) as AnyFns)[n]!(...args))]));
}

export interface WorldDeps {
  push: FakePush;
  port: RecordingPort;
  /** Every push request body, read inside the object that sent it (a body cannot cross objects). */
  sent: { url: string; body: Uint8Array }[];
}

/** A fake push service (201) that keeps each request's bytes. */
function recordingPush(sent: WorldDeps["sent"]): FakePush {
  const inner = fakePush();
  return {
    ...inner,
    fetch: async (r) => {
      sent.push({ url: r.url, body: new Uint8Array(await r.clone().arrayBuffer()) });
      return inner.fetch(r);
    },
  };
}

function userFactory(deps: WorldDeps) {
  return (s: UserState) => {
    const d = { fetch: deps.push.fetch, auditPort: deps.port };
    return { ...approvalsRpc(s, d), ...approveServiceRpc(s, d), ...credentialsRpc(s), ...subscriptionsRpc(s), ...grantsRpc(s), ...standingRpc(s, d) };
  };
}

function tenantFactory(s: Parameters<typeof directoryRpc>[0]) {
  return { ...directoryRpc(s), ...policyRpc(s), ...auditChainRpc(s) };
}

export type UserAll = ReturnType<ReturnType<typeof userFactory>>;
export type TenantAll = ReturnType<typeof tenantFactory>;
export type WorldUser = UserAll & { forUser(userId: string): UserAll };

/** One tenant: its TenantDO, one UserDO per userId, a shared clock, a fake push service. */
export class World {
  readonly clock: TestClock;
  readonly env: Env;
  readonly deps: WorldDeps;
  readonly tenantStub = newHarnessStub();
  private readonly stubs = new Map<string, DurableObjectStub>();
  readonly tenantDo: TenantAll;

  constructor(readonly config: TenantConfig = ACME, opts: { clock?: TestClock } = {}) {
    this.clock = opts.clock ?? testClock(Date.UTC(2099, 0, 1, 12, 0, 0));
    this.env = testEnv();
    const sent: WorldDeps["sent"] = [];
    this.deps = { push: recordingPush(sent), port: recordingPort(), sent };
    const run = (fn: (s: Parameters<typeof directoryRpc>[0]) => unknown) =>
      inTenantDo(fn, { stub: this.tenantStub, clock: this.clock, tenant: config.tenant, env: this.env });
    this.tenantDo = proxy(run, tenantFactory, Object.keys(tenantFactory({} as never))) as unknown as TenantAll;
  }

  stub(userId: string): DurableObjectStub {
    let s = this.stubs.get(userId);
    if (!s) {
      s = newHarnessStub();
      this.stubs.set(userId, s);
    }
    return s;
  }

  /** Runs `fn` directly in `userId`'s object. */
  inUser<R>(userId: string, fn: (s: UserState) => R | Promise<R>): Promise<R> {
    return inUserDo(fn, { stub: this.stub(userId), clock: this.clock, who: { tenant: this.config.tenant, userId }, env: this.env });
  }

  user(userId: string): UserAll {
    const factory = userFactory(this.deps);
    const run = (fn: (s: UserState) => unknown) => this.inUser(userId, fn);
    return proxy(run, factory, Object.keys(factory({} as never))) as unknown as UserAll;
  }

  /** A directory user with an identity link; returns its userId. */
  async addUser(id: VerifiedIdentity, role: "user" | "tenant_admin" = "user"): Promise<string> {
    const { userId } = await this.tenantDo.createUser({ email: id.email ?? `${id.subject}@example.test`, role });
    const r = await this.tenantDo.addIdentityLink(userId, { issuer: id.issuer, subject: id.subject, ...(id.email ? { email: id.email } : {}) }, "admin");
    if (!r.ok) throw new Error(`link refused: ${JSON.stringify(r)}`);
    return userId;
  }

  /** What the router does: resolve the identity, then build the context. */
  async ctx(id: VerifiedIdentity, path = "/"): Promise<SiteContext<WorldUser, TenantAll>> {
    const resolved = await this.tenantDo.resolveIdentity(id.issuer, id.subject);
    const userId = resolved?.userId ?? null;
    const forUser = (u: string) => this.user(u);
    const user = (userId === null ? { forUser } : { ...this.user(userId), forUser }) as WorldUser;
    return {
      env: this.env,
      tenant: this.config,
      url: new URL(`https://${this.config.host}${path}`),
      now: this.clock.now,
      identity: id,
      userId,
      user,
      tenantDo: this.tenantDo,
    };
  }

  async csrf(id: VerifiedIdentity, purpose: string, approvalId: string | null): Promise<string> {
    return issueCsrf(this.env, this.config.tenant, id, approvalId, purpose, this.clock.now());
  }

  /** A same-origin JSON POST; `csrf` is added unless the body already has one or `csrf: null`. */
  post(path: string, body: Record<string, unknown>, headers: Record<string, string | null> = {}, method = "POST"): Request {
    const h = new Headers({ "Content-Type": "application/json", Origin: this.origin, "Sec-Fetch-Site": "same-origin" });
    for (const [k, v] of Object.entries(headers)) {
      if (v === null) h.delete(k);
      else h.set(k, v);
    }
    return new Request(`https://${this.config.host}${path}`, { method, headers: h, ...(method === "GET" ? {} : { body: JSON.stringify(body) }) });
  }

  get(path: string): Request {
    return new Request(`https://${this.config.host}${path}`);
  }

  /** The `i`th push sent so far, rebuilt as a request (for `decryptJson`). */
  pushRequest(i: number): Request {
    const s = this.deps.sent[i]!;
    return new Request(s.url, { method: "POST", body: s.body });
  }

  get origin(): string {
    return `https://${this.config.host}`;
  }
}

export { testClock };

// ---------------------------------------------------------------------------
// Standing approvals (Card F1)

/** A full policy document with the `standing` section changed (DEFAULT_POLICY otherwise). */
export function policyWith(standing: Partial<StandingPolicy> = {}, o: Partial<TenantPolicy> = {}): TenantPolicy {
  const p = structuredClone(DEFAULT_POLICY) as TenantPolicy;
  return { ...p, ...o, standing: { ...p.standing, enabled: true, minNotify: "history", minAssurance: "software", ...standing } };
}

/** The policy document for `setPolicy` (no version). */
export function policyDoc(p: TenantPolicy): Record<string, unknown> {
  const { version: _v, ...doc } = p;
  return doc;
}

export interface DevicePendingOptions {
  tenant: string;
  host: string;
  deps: { fetch: (r: Request) => Promise<Response>; auditPort: RecordingPort };
  assurance?: Assurance;
  cwd?: string;
  program?: string;
  argv?: string[];
  env?: { name: string; ref: string; field: string; version?: string }[];
  passEnv?: string[];
  /** Binding context entries (wire form). */
  context?: unknown[];
  /** `pp run --no-masking` (#77): the binding's last member. */
  masking?: "off";
}

/** A collected `git` context entry with a clean tree (wire form). */
export const GIT_CLEAN_CONTEXT = Object.freeze({
  name: "git",
  status: "collected",
  digestInput: b64urlEncode(new Uint8Array(32).fill(3)),
  facts: [
    ["git commit", "0123456789abcdef0123456789abcdef01234567"],
    ["git tree", "clean"],
    ["git untracked", "0 files"],
  ],
});

/** A device approval as createDeviceApproval stores it (D9, D35), for a fresh active device of `s`'s user. */
export async function devicePending(s: UserState, o: DevicePendingOptions): Promise<{ approvalId: string; deviceId: string }> {
  const point = async () => {
    const kp = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])) as CryptoKeyPair;
    return new Uint8Array((await crypto.subtle.exportKey("raw", kp.publicKey)) as ArrayBuffer);
  };
  const devicePoint = await point();
  const deviceId = await deviceIdOf(devicePoint);
  const recipientKey = b64urlEncode(await point());
  const assurance = o.assurance ?? "enclave-app-bound";
  const d = insertDevice(s, { deviceId, publicKey: b64urlEncode(devicePoint), name: "laptop", assurance, platform: "macos", assertionRef: "Y3JlZC0x", expiryDays: null, allowedRefs: ["*"] });
  if (!d.ok) throw new Error(d.code);
  const v = validateBinding({
    deviceId,
    recipientKey,
    cwd: o.cwd ?? "/home/u/project",
    program: o.program ?? "/usr/bin/wrangler",
    argv: o.argv ?? ["wrangler", "deploy"],
    env: o.env ?? [{ name: "TOKEN", ref: "cf-prod", field: "credential" }],
    passEnv: o.passEnv ?? [],
    context: o.context ?? [],
    ...(o.masking !== undefined ? { masking: o.masking } : {}),
  });
  if (!v.ok) throw new Error(v.code);
  const shown = await buildDeviceDisplay(v.binding, { name: "laptop", assurance });
  if (!shown.ok) throw new Error(shown.code);
  const requestDigest = await requestDigestHex(v.binding);
  const sessionRef = await sessionRefOf(deviceId, recipientKey);
  // generous limits: a test may hold several open approvals at once
  const base = await makeInput({ approver: { ...APPROVER, userId: s.who.userId }, limits: { openPerUser: 20, createdPer10Min: 50, createdPerDay: 200, createdPerDeploymentPer10Min: 50 } });
  const input: CreateApprovalInput = {
    ...base,
    request: {
      caller: { principal: deviceId, sessionRef },
      capability: PP_CAPABILITY,
      target: { kind: PP_TARGET_KIND, value: deviceId },
      display: shown.display,
      requestDigest,
      displayDigest: shown.displayDigest,
      tier: 2,
      minTier: 2,
      grant: "once",
      channel: "push",
      action: shown.action,
      idempotencyKey: requestDigest + shown.displayDigest + sessionRef,
    },
    deployment: PP_DEPLOYMENT,
    provider: PP_PROVIDER,
    terms: { ...base.terms, tier: 2, grant: "once" },
    tenant: { slug: o.tenant, host: o.host },
    deviceRelease: { binding: v.binding, contextState: contextStateOf(v.binding), scriptState: scriptStateOf(v.binding) },
  };
  const r = await createApproval(s, input, o.deps);
  if (r.status !== "pending") throw new Error(r.status);
  return { approvalId: r.approvalId, deviceId };
}
