// SPDX-License-Identifier: BUSL-1.1
/**
 * Shared fixtures for the approval tests (P1-08): a valid create input, a
 * credential and push subscriptions for the test user, a fake push service,
 * and an audit port that records what the outbox forwards.
 */
import { displayDigestHex, type DirectoryUser, type Display } from "@papers-please/contract";
import type { AuditRowInput } from "../../src/tenant/audit-chain";
import { DEFAULT_POLICY } from "../../src/tenant/policy";
import { add as addCredential, countUsable } from "../../src/user/credentials";
import { createApproval, type CreateApprovalInput } from "../../src/user/create-service";
import type { AuditPort } from "../../src/user/history";
import type { UserState } from "../../src/user/state";
import { addSubscription } from "../../src/user/subscriptions";
import { UA } from "../support/push-receiver";
import { utf8 } from "../../src/util/bytes";
import { sha256Hex } from "../../src/util/lp";
import { TEST_WHO, testClock, type TestClock } from "./support";

export const HOST = "approve-acme.example.test";
/** Far in the future, so no harness alarm fires while a test runs. */
export const T0 = Date.UTC(2099, 0, 1, 12, 0, 0);
export const clock = (): TestClock => testClock(T0);

export const DISPLAY: Display = { headline: "Delete one message", facts: { From: "alice@example.com", Count: 1 } };
export const ACTION = "Delete the message from alice@example.com";
export const REQUEST_DIGEST = "1".repeat(64);
export const SESSION = "0123456789abcdef";
export const PRINCIPAL = "gmail:alice@example.com";

export const APPROVER: DirectoryUser = {
  userId: TEST_WHO.userId,
  email: "alice@example.com",
  role: "user",
  status: "active",
  createdAt: T0 - 86_400_000,
  lastSeenAt: T0 - 3_600_000,
};

export interface InputOverrides {
  tier?: 1 | 2;
  sessionRef?: string;
  capability?: string;
  targetValue?: string;
  deployment?: string;
  principal?: string;
  requestDigest?: string;
  ttlSeconds?: number;
  grant?: "once" | { reuseSeconds: number };
  stale?: boolean;
  approver?: DirectoryUser;
  limits?: Partial<typeof DEFAULT_POLICY.limits>;
  reason?: string;
  /** A vault release request (P3-02); absent means none. */
  release?: { ref: string; version?: string };
  /** The resolved tenant release window (default 600, Q29). */
  releaseWindowSeconds?: number;
  /** The resolved tenant once-grant life (default 300, item 107). */
  onceGrantSeconds?: number;
}

/** A create input as P1-09 would build it (validated request + resolved terms). */
export async function makeInput(o: InputOverrides = {}): Promise<CreateApprovalInput> {
  const sessionRef = o.sessionRef ?? SESSION;
  // a different target, capability or deployment is a different request (the caller's requestDigest covers them)
  const varies = o.targetValue !== undefined || o.capability !== undefined || o.deployment !== undefined;
  const requestDigest =
    o.requestDigest ?? (varies ? await sha256Hex(utf8(JSON.stringify([o.targetValue, o.capability, o.deployment]))) : REQUEST_DIGEST);
  const displayDigest = await displayDigestHex(DISPLAY, ACTION);
  const tier = o.tier ?? 2;
  return {
    request: {
      caller: { principal: o.principal ?? PRINCIPAL, sessionRef, clientLabel: "Claude" },
      capability: o.capability ?? "gmail.messages.delete",
      category: "destructive",
      target: { kind: "message", value: o.targetValue ?? "msg-1" },
      display: DISPLAY,
      ...(o.reason !== undefined ? { reason: o.reason } : { reason: "The user asked me to." }),
      requestDigest,
      displayDigest,
      tier,
      minTier: 1,
      grant: "once",
      channel: "push",
      action: ACTION,
      idempotencyKey: requestDigest + displayDigest + sessionRef,
      ...(o.release !== undefined ? { release: o.release } : {}),
    },
    deployment: o.deployment ?? "gmail-test",
    provider: "gmail",
    terms: { tier, approvalTtlSeconds: o.ttlSeconds ?? 120, grant: o.grant ?? "once", policyVersion: 1, releaseWindowSeconds: o.releaseWindowSeconds ?? 600, onceGrantSeconds: "onceGrantSeconds" in o ? o.onceGrantSeconds! : 300, alwaysAsk: false },
    limits: { ...DEFAULT_POLICY.limits, ...(o.limits ?? {}) },
    approver: o.approver ?? APPROVER,
    approverStale: o.stale ?? false,
    tenant: { slug: TEST_WHO.tenant, host: HOST },
  };
}

/** Stores a (key-material-free) credential so the user counts as enrolled for T2. */
export function seedCredential(state: UserState, id = "Y3JlZC0x"): void {
  addCredential(state, {
    credentialId: id,
    publicKey: new Uint8Array([1, 2, 3]),
    signCount: 0,
    transports: ["internal"],
    aaguid: "00000000-0000-0000-0000-000000000000",
    backupEligible: false,
    backupState: false,
    label: "Phone",
    enrolledVia: "enrol",
  });
}

export const FCM = (n: number) => `https://fcm.googleapis.com/fcm/send/device-${n}`;

/** Adds `n` push subscriptions (FCM endpoints device-1…device-n). */
export async function seedSubscriptions(state: UserState, n = 1): Promise<void> {
  for (let i = 1; i <= n; i++) {
    await addSubscription(state, { endpoint: FCM(i), keys: { p256dh: UA.publicKey, auth: UA.auth } }, { vapidKeyId: "0123456789abcdef", userAgentLabel: `Device ${i}` });
  }
}

/** Credential plus one subscription: a fully enrolled user. */
export async function enrolled(state: UserState, subs = 1): Promise<void> {
  seedCredential(state);
  await seedSubscriptions(state, subs);
}

export interface FakePush {
  fetch: (r: Request) => Promise<Response>;
  requests: Request[];
  /** Status per endpoint (default 201). */
  status: Map<string, number>;
}

/** A push service that answers by endpoint; records every request. */
export function fakePush(statuses: Record<string, number> = {}): FakePush {
  const requests: Request[] = [];
  const status = new Map(Object.entries(statuses));
  return {
    requests,
    status,
    fetch: async (r) => {
      requests.push(r);
      return new Response(null, { status: status.get(r.url) ?? 201 });
    },
  };
}

export interface RecordingPort extends AuditPort {
  rows: AuditRowInput[];
  fail: boolean;
}

/** An audit port that records rows, or throws while `fail` is set. */
export function recordingPort(): RecordingPort {
  const port: RecordingPort = {
    rows: [],
    fail: false,
    async appendAudit(row) {
      if (port.fail) throw new Error("tenant unreachable");
      port.rows.push(structuredClone(row));
      return { seq: port.rows.length, duplicate: false };
    },
  };
  return port;
}

/** Creates a pending approval for an enrolled user (enrolling on first use) and returns its id. */
export async function newPending(
  state: UserState,
  o: InputOverrides = {},
  deps: { fetch?: (r: Request) => Promise<Response>; auditPort?: AuditPort } = {},
): Promise<string> {
  if (countUsable(state) === 0) await enrolled(state);
  const r = await createApproval(state, await makeInput(o), { fetch: deps.fetch ?? fakePush().fetch, auditPort: deps.auditPort ?? recordingPort() });
  if (r.status !== "pending") throw new Error(`expected pending, got ${r.status}`);
  return r.approvalId;
}
