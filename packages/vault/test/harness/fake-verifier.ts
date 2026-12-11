// SPDX-License-Identifier: BUSL-1.1
/**
 * Test-only `GrantVerifierApi` for the integration and POC pools (Q41). The
 * runner's `VERIFIER` binding points here with `VERIFIER_PROPS`, so the vault
 * Worker reaches it exactly as it reaches the approvals Worker. Tests set its
 * answer through module state (the pool runs one isolate, `singleWorker`)
 * and read every argument and props object it received. Never deployed.
 *
 * Modes: `ok` (a live grant), `refuse` (`{ ok: false }`), `throw`, `hang`
 * (never answers), `malformed` (an answer that is not the contract's), or
 * `{ slow: ms }` (ok after `ms`).
 *
 * Phase 4b (P4B-08): `verifyDeviceRelease` answers whatever a test set with
 * `setDeviceAnswer` (any value, so malformed answers can be sent over the
 * real RPC), or throws (`"throw"`), or never answers (`"hang"`); the default
 * is `{ ok: false, code: "no_grant" }`. It records every argument and props
 * object it received (`deviceCalls()`). It checks nothing: the vault must not
 * rely on it to.
 *
 * VB-05 (plan C6 middle order): `checkDeviceRequest`, the read-only
 * pre-check, answers what `setCheckAnswer` set (default `{ ok: true }`, so a
 * test that scripts only the verify passes the pre-check, as a signed request
 * from an enrolled device would), or throws, or hangs; it records into its
 * own `checkCalls()` list and never touches `deviceCalls()`.
 *
 * Approval redesign card B: `noteEntryLabels` records every argument and
 * props object (`noteCalls()`) and answers `{ ok: true }`, or throws, hangs,
 * or is absent (`setNoteMode("missing")` takes the method off the class, so
 * the real binding sees an approvals build without it).
 */
import type { NoteEntryLabelsArgs, NoteEntryLabelsResult, VerifyDeviceReleaseArgs, VerifyDeviceReleaseResult, VerifyForReleaseArgs, VerifyForReleaseResult } from "@papers-please/contract";
import { WorkerEntrypoint } from "cloudflare:workers";

/** What `noteEntryLabels` does. */
export type FakeNoteMode = "ok" | "throw" | "hang" | "missing";

export type FakeVerifierMode = "ok" | "refuse" | "throw" | "hang" | "malformed" | { slow: number };

export interface FakeVerifierCall {
  args: unknown;
  props: unknown;
}

/** What `verifyDeviceRelease` does: answer with this value, throw, or hang. */
export type FakeDeviceAnswer = { answer: unknown } | "throw" | "hang";

const NO_GRANT: FakeDeviceAnswer = { answer: { ok: false, code: "no_grant" } };
const CHECK_PASS: FakeDeviceAnswer = { answer: { ok: true } };

const state: {
  mode: FakeVerifierMode;
  calls: FakeVerifierCall[];
  leaseSeconds: number;
  expiresInMs: number;
  device: FakeDeviceAnswer;
  deviceCalls: FakeVerifierCall[];
  check: FakeDeviceAnswer;
  checkCalls: FakeVerifierCall[];
  note: FakeNoteMode;
  noteCalls: FakeVerifierCall[];
} = {
  mode: "ok",
  calls: [],
  leaseSeconds: 15,
  expiresInMs: 10 * 60_000,
  device: NO_GRANT,
  deviceCalls: [],
  check: CHECK_PASS,
  checkCalls: [],
  note: "ok",
  noteCalls: [],
};

/** The class's own `noteEntryLabels`, kept so `"missing"` can take it off and `reset` put it back. */
let noteMethod: PropertyDescriptor | undefined;

function setNoteOnClass(present: boolean): void {
  const proto = FakeVerifier.prototype as unknown as Record<string, unknown>;
  if (noteMethod === undefined) noteMethod = Object.getOwnPropertyDescriptor(proto, "noteEntryLabels");
  if (present && noteMethod !== undefined && !Object.hasOwn(proto, "noteEntryLabels")) Object.defineProperty(proto, "noteEntryLabels", noteMethod);
  if (!present) delete proto.noteEntryLabels;
}

export const fakeVerifier = {
  setMode(mode: FakeVerifierMode): void {
    state.mode = mode;
  },
  /** How long an ok answer's grant lives from now. */
  setExpiresInMs(ms: number): void {
    state.expiresInMs = ms;
  },
  calls(): FakeVerifierCall[] {
    return state.calls.map((c) => structuredClone(c));
  },
  /** What the next `verifyDeviceRelease` calls do. */
  setDeviceAnswer(device: FakeDeviceAnswer): void {
    state.device = typeof device === "string" ? device : { answer: structuredClone(device.answer) };
  },
  deviceCalls(): FakeVerifierCall[] {
    return state.deviceCalls.map((c) => structuredClone(c));
  },
  /** What the next `checkDeviceRequest` calls do (default `{ ok: true }`). */
  setCheckAnswer(check: FakeDeviceAnswer): void {
    state.check = typeof check === "string" ? check : { answer: structuredClone(check.answer) };
  },
  checkCalls(): FakeVerifierCall[] {
    return state.checkCalls.map((c) => structuredClone(c));
  },
  /** What the next `noteEntryLabels` calls do (default `"ok"`). */
  setNoteMode(mode: FakeNoteMode): void {
    state.note = mode;
    setNoteOnClass(mode !== "missing");
  },
  noteCalls(): FakeVerifierCall[] {
    return state.noteCalls.map((c) => structuredClone(c));
  },
  reset(): void {
    state.mode = "ok";
    state.calls = [];
    state.leaseSeconds = 15;
    state.expiresInMs = 10 * 60_000;
    state.device = NO_GRANT;
    state.deviceCalls = [];
    state.check = CHECK_PASS;
    state.checkCalls = [];
    state.note = "ok";
    state.noteCalls = [];
    setNoteOnClass(true);
  },
};

export class FakeVerifier extends WorkerEntrypoint {
  async verifyForRelease(a: VerifyForReleaseArgs): Promise<VerifyForReleaseResult> {
    state.calls.push({ args: structuredClone(a), props: structuredClone(this.ctx.props) });
    const mode = state.mode;
    const ok = (): VerifyForReleaseResult => ({ ok: true, leaseSeconds: state.leaseSeconds, expiresAt: new Date(Date.now() + state.expiresInMs).toISOString() });
    if (mode === "ok") return ok();
    if (mode === "refuse") return { ok: false };
    if (mode === "throw") throw new Error("fake verifier failure");
    if (mode === "hang") return new Promise<never>(() => undefined);
    if (mode === "malformed") return { ok: "true", leaseSeconds: "15" } as unknown as VerifyForReleaseResult;
    await new Promise((r) => setTimeout(r, mode.slow));
    return ok();
  }

  async checkDeviceRequest(a: VerifyDeviceReleaseArgs): Promise<unknown> {
    state.checkCalls.push({ args: structuredClone(a), props: structuredClone(this.ctx.props) });
    const check = state.check;
    if (check === "throw") throw new Error("fake verifier failure");
    if (check === "hang") return new Promise<never>(() => undefined);
    return structuredClone(check.answer);
  }

  async verifyDeviceRelease(a: VerifyDeviceReleaseArgs): Promise<VerifyDeviceReleaseResult> {
    state.deviceCalls.push({ args: structuredClone(a), props: structuredClone(this.ctx.props) });
    const device = state.device;
    if (device === "throw") throw new Error("fake verifier failure");
    if (device === "hang") return new Promise<never>(() => undefined);
    return structuredClone(device.answer) as VerifyDeviceReleaseResult;
  }

  async noteEntryLabels(a: NoteEntryLabelsArgs): Promise<NoteEntryLabelsResult> {
    state.noteCalls.push({ args: structuredClone(a), props: structuredClone(this.ctx.props) });
    if (state.note === "throw") throw new Error("fake verifier failure");
    if (state.note === "hang") return new Promise<never>(() => undefined);
    return { ok: true };
  }
}
