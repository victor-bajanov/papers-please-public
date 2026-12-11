// SPDX-License-Identifier: BUSL-1.1
/**
 * Test fixtures for the standing approval store (Card D1): raw specs full of
 * marker strings (so a test can assert that none of them reaches the tenant
 * chain or a log line, SA8), and a helper that creates a row the way the
 * creation paths will (validate, digest, create in one transaction, publish).
 */
import { b64urlEncode, deviceIdOf } from "@papers-please/contract";
import { specDigest, validateSpec, type StandingCeilings, type StandingSpec } from "../../src/standing/spec";
import { effects, publish, type ServiceDeps } from "../../src/user/approvals";
import { createStandingInTx, type CreateStandingInput } from "../../src/user/standing";
import type { UserState } from "../../src/user/state";
import { recordingPort } from "./approval-fixtures";
import { getDevice, insertDevice } from "../../src/user/devices";

export const CEIL: StandingCeilings = Object.freeze({ maxDays: 90, minNotify: "history", usesPerHour: 30 });
/** A fresh P-256 device key: its `deviceId` and public key, as a device row needs them. */
export async function newDeviceKey(): Promise<{ deviceId: string; publicKey: string }> {
  const kp = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])) as CryptoKeyPair;
  const point = new Uint8Array((await crypto.subtle.exportKey("raw", kp.publicKey)) as ArrayBuffer);
  return { deviceId: await deviceIdOf(point), publicKey: b64urlEncode(point) };
}

/** The device of the default device specs; `makeRow` stores its row (active, no expiry) on first use. */
export const TEST_DEVICE = await newDeviceKey();
export const FAKE_DEVICE_ID = TEST_DEVICE.deviceId;

/** Stores `key`'s device row (active, tpm) in this user's object. */
export function insertDeviceRow(s: UserState, key: { deviceId: string; publicKey: string }, expiryDays: 30 | 90 | 365 | null = null): void {
  const r = insertDevice(s, { deviceId: key.deviceId, publicKey: key.publicKey, name: "laptop", assurance: "tpm", platform: "linux", assertionRef: "Y3JlZC0x", expiryDays, allowedRefs: [] });
  if (!r.ok) throw new Error(r.code);
}

/** Stores `TEST_DEVICE`'s row in this user's object unless it is there already. */
export function ensureTestDevice(s: UserState): void {
  if (getDevice(s, TEST_DEVICE.deviceId) !== null) return;
  const r = insertDevice(s, { deviceId: TEST_DEVICE.deviceId, publicKey: TEST_DEVICE.publicKey, name: "laptop", assurance: "tpm", platform: "linux", assertionRef: "Y3JlZC0x", expiryDays: null, allowedRefs: [] });
  if (!r.ok) throw new Error(r.code);
}
export const CRED_REF = "abcdef012345";

/** Strings that must never reach the tenant chain or an AUDIT line (SA8). */
export const MARKERS = [
  "MARKCWD",
  "MARKPROG",
  "MARKREQLINE",
  "markenvref",
  "markenvfield",
  "MARKPASSENV",
  "MARKPATTERN",
  "MARKCONDRE",
  "MARKLABEL",
  "MARKPRINCIPAL",
  "MARKCAPABILITY",
  "MARKTARGET",
  "MARKRELREF",
] as const;

type Raw = Record<string, unknown>;

export function deviceMatcher(deviceId = FAKE_DEVICE_ID, o: Raw = {}): Raw {
  return {
    callerKind: "device",
    deviceId,
    cwd: { eq: "/home/v/MARKCWD" },
    program: { eq: "/usr/local/bin/MARKPROG" },
    requestLine: { re: "MARKREQLINE deploy (MARKPATTERN)?" },
    env: [{ name: "CF_TOKEN", ref: "markenvref", field: "markenvfield" }],
    passEnv: ["MARKPASSENV"],
    conditions: [{ label: "git tree", re: "MARKCONDRE|clean" }],
    ...o,
  };
}

export function providerMatcher(o: Raw = {}): Raw {
  return {
    callerKind: "provider",
    deployment: "codemode",
    principal: "MARKPRINCIPAL",
    capability: { eq: "MARKCAPABILITY" },
    targetKind: "mailbox",
    targetValue: { re: "MARKTARGET.*" },
    release: { ref: { eq: "MARKRELREF" } },
    ...o,
  };
}

/** A configured raw spec (7 days, 10 per hour by default). */
export function configuredRaw(matcher: Raw = deviceMatcher(), limits: Raw = {}, life: Raw = { days: 7 }): Raw {
  return { kind: "configured", matcher, life, limits: { usesPerHour: 10, notify: "push", ...limits } };
}

/** A timed raw spec (1 h by default); only `eq` matchers. */
export function timedRaw(limits: Raw = {}, minutes = 60, deviceId = FAKE_DEVICE_ID): Raw {
  return {
    kind: "timed",
    matcher: {
      callerKind: "device",
      deviceId,
      cwd: { eq: "/home/v/MARKCWD" },
      program: { eq: "/usr/local/bin/MARKPROG" },
      requestLine: { eq: "MARKREQLINE deploy" },
      env: [{ name: "CF_TOKEN", ref: "markenvref", field: "markenvfield" }],
      passEnv: [],
      conditions: [],
    },
    life: { minutes },
    limits: { usesPerHour: 30, notify: "push", ...limits },
  };
}

export interface MadeRow {
  standingId: string;
  spec: StandingSpec;
  digest: string;
  notAfter: number;
}

/** Validates `raw` at `s.now()`, digests it, and creates the row in one transaction; publishes the effects. */
export async function makeRow(
  s: UserState,
  raw: Raw = configuredRaw(),
  o: Partial<Omit<CreateStandingInput, "spec" | "specDigest">> = {},
  deps: ServiceDeps = { auditPort: recordingPort() },
): Promise<MadeRow> {
  const now = o.now ?? s.now();
  const m = raw.matcher as Raw | undefined;
  if (m?.callerKind === "device" && m.deviceId === TEST_DEVICE.deviceId) ensureTestDevice(s);
  const spec = validateSpec(raw, o.ceilings ?? CEIL, now);
  const digest = await specDigest(spec);
  const fx = effects();
  const r = s.storage.transactionSync(() =>
    createStandingInTx(s, fx, {
      spec,
      specDigest: digest,
      ceilings: CEIL,
      now,
      credentialRef: CRED_REF,
      policyVersion: 3,
      ...(raw.kind === "configured" ? { label: "MARKLABEL nightly" } : {}),
      ...o,
    }),
  );
  publish(s, fx, deps);
  if (!r.ok) throw new Error(r.reason);
  return { standingId: r.standingId, spec, digest, notAfter: r.notAfter };
}
