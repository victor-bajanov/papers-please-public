// SPDX-License-Identifier: Apache-2.0
/**
 * The core binding of a `pp` request (clients/pp/PROTOCOL.md §6.1, §10.1;
 * plan D31): what the owner approves and what `requestDigest` covers.
 *
 * `validateBinding(raw)` reads the `binding` member of an `approvals` body
 * (already parsed by `parseStrictJson`) and returns a fresh, deeply frozen
 * `Binding`, or a refusal code. It is the port of pp-core's `WireBinding`
 * (unknown members refused at every level, `passEnv` required, a present
 * `version` must be a string, canonical base64url) and `CoreBinding::new`
 * (every §6.1 and §10.1 rule), plus the server's own rules:
 *
 * - D31: an `env` name equal to `PATH` or on the §14.1 refused list is
 *   `invalid_request` (the client's `.pp.env` check is not the only gate);
 * - E6: a `passEnv` name on the §14.1 refused list is `policy` unless the
 *   caller passes `allowCodeLoadingPassEnv: true`. Every `invalid_request`
 *   check runs first.
 *
 * Revision 2 (plan NM1): one optional member, `masking`. Present, it must be
 * exactly the string `"off"`; absent means the output is masked, and any
 * other value (`null` included) is `invalid_request`. A validated binding
 * carries `masking` as an own member only when off, as its last member, so
 * `JSON.stringify` of it re-validates unchanged.
 *
 * Revision 3 (script-review plan SR-D1, SR-D2): one optional member, `intent`,
 * the stated intent of the run. Present, it must pass `checkIntent` (else
 * `invalid_request`); absent, the binding is a revision 1/2 binding and keeps
 * its bytes. A validated binding carries it as an own member after `context`
 * and before `masking` (the wire order), so `JSON.stringify` of it is the
 * wire text. Whether a body with an intent must also carry `review` is the
 * handler's rule, not the binding's.
 *
 * Stricter than serde on purpose: a provider entry with an optional member
 * present as `null` (`"reason": null` on a collected entry, `"facts": null`
 * on an unavailable one) is refused, where serde's `Option` would read it as
 * absent. pp never sends one. Do not relax this.
 *
 * Only a value `validateBinding` returned is accepted by `requestDigestHex`
 * and `buildDeviceDisplay`; a binding read back from storage is validated
 * again.
 */
import { b64urlDecode, compareUtf8, isWellFormed } from "./bytes.js";
import { isDeviceId } from "./device-id.js";
import { isAllowListedEnvName, isEnvName, isRefusedEnvName } from "./names.js";
import { checkIntent } from "./intent.js";
import { isP256Point } from "./point.js";

/** Self-reported key assurance, lowest last (PROTOCOL.md §5). */
export const ASSURANCES = Object.freeze(["enclave-app-bound", "tpm", "software"] as const);
export type Assurance = (typeof ASSURANCES)[number];

/** `enrol`'s `platform` (PROTOCOL.md §13.3). */
export const PLATFORMS = Object.freeze(["macos", "linux", "other"] as const);
export type Platform = (typeof PLATFORMS)[number];

/** Bounds of PROTOCOL.md §3 and §10.1 that the binding enforces. */
export const BINDING_LIMITS = Object.freeze({
  variables: 25,
  passEnv: 16,
  ref: 128,
  fieldBytes: 128,
  version: 64,
  providerName: 32,
  factLabel: 40,
  factValue: 200,
  /** `unavailable: <reason>` fits a fact value. */
  reason: 187,
  deviceName: 64,
} as const);

/** Provider names that could imitate a core fact label (PROTOCOL.md §10.1). */
export const RESERVED_PROVIDER_NAMES = Object.freeze(["directory", "program", "device", "passed", "context"] as const);

/** One variable: `name ← vault://<ref>/<field>`, plus the optional `version` (decoded field). */
export interface BindingEntry {
  readonly name: string;
  readonly ref: string;
  readonly field: string;
  readonly version?: string;
}

export type BindingContext =
  | {
      readonly name: string;
      readonly status: "collected";
      /** Canonical base64url of exactly 32 bytes. */
      readonly digestInput: string;
      readonly facts: ReadonlyArray<readonly [string, string]>;
    }
  | { readonly name: string; readonly status: "unavailable"; readonly reason: string };

/** A validated binding, in its wire form (base64url strings), deeply frozen. */
export interface Binding {
  readonly deviceId: string;
  /** Canonical base64url of the 65-byte uncompressed P-256 point. */
  readonly recipientKey: string;
  readonly cwd: string;
  readonly program: string;
  readonly argv: readonly string[];
  /** In the order given; the digest and the Display sort by name. */
  readonly env: readonly BindingEntry[];
  /** Sorted by byte order, unique. */
  readonly passEnv: readonly string[];
  readonly context: readonly BindingContext[];
  /** Revision 3: the stated intent (`checkIntent`), present only when pp sent one. Read it with `intentOf`. */
  readonly intent?: string;
  /** Revision 2: present only for `pp run --no-masking`; absent means masked. Read it with `isUnmasked`. */
  readonly masking?: "off";
}

export type BindingRefusal = "invalid_request" | "policy";
export type BindingResult = { ok: true; binding: Binding } | { ok: false; code: BindingRefusal };

export interface ValidateBindingOptions {
  /** E6: accept a `passEnv` name on the §14.1 refused list. Default false. */
  allowCodeLoadingPassEnv?: boolean;
}

/** An entry's own `version`, never an inherited one (a polluted `Object.prototype.version` must not count). */
export function ownVersion(e: { readonly version?: string }): string | undefined {
  return Object.hasOwn(e, "version") ? e.version : undefined;
}

/**
 * Whether the binding's output is unmasked: its own `masking` member is
 * `"off"`. An inherited `masking` (a polluted `Object.prototype`) never
 * counts; anything else, a non-object included, is masked.
 */
export function isUnmasked(b: Binding): boolean {
  return typeof b === "object" && b !== null && Object.hasOwn(b, "masking") && b.masking === "off";
}

/**
 * The binding's own `intent`, or `undefined`. An inherited `intent` (a
 * polluted `Object.prototype`) never counts; nor does anything on a non-object.
 */
export function intentOf(b: Binding): string | undefined {
  if (typeof b !== "object" || b === null || !Object.hasOwn(b, "intent")) return undefined;
  const intent: unknown = b.intent;
  return typeof intent === "string" ? intent : undefined;
}

const VALIDATED = new WeakSet<object>();

/** Whether `b` is a binding `validateBinding` returned (not a copy of one). */
export function isValidatedBinding(b: unknown): b is Binding {
  return typeof b === "object" && b !== null && VALIDATED.has(b);
}

const REF = /^[A-Za-z0-9._~-]{1,128}$/;
const VERSION = /^[A-Za-z0-9._-]{1,64}$/;
const PROVIDER_NAME = /^[a-z][a-z0-9-]{0,31}$/;
const CLEAN_ASCII = /^[\x21-\x7e]+(?: [\x21-\x7e]+)*$/;
/** C0 except HTAB, DEL, C1 (PROTOCOL.md §4.2). */
const CONTROL = /[\u0000-\u0008\u000a-\u001f\u007f-\u009f]/;
const DEVICE_NAME = /^[A-Za-z0-9._-]+(?: [A-Za-z0-9._-]+)*$/;

const encoder = new TextEncoder();

/** `^[A-Za-z0-9._-]+( [A-Za-z0-9._-]+)*$`, 1 to 64, and no word equal to `with` in any case (PROTOCOL.md §5). */
export function isDeviceName(s: string): boolean {
  return (
    typeof s === "string" &&
    s.length <= BINDING_LIMITS.deviceName &&
    DEVICE_NAME.test(s) &&
    !s.split(" ").some((w) => w.toLowerCase() === "with")
  );
}

/** Printable ASCII words separated by single spaces (PROTOCOL.md §10.1). */
function isCleanAscii(s: unknown): s is string {
  return typeof s === "string" && CLEAN_ASCII.test(s);
}

function isPlainObject(x: unknown): x is Record<string, unknown> {
  if (typeof x !== "object" || x === null || Array.isArray(x)) return false;
  const proto: unknown = Object.getPrototypeOf(x);
  return proto === Object.prototype || proto === null;
}

/** Every own key of `o` is in `allowed`, and every key of `required` is present. */
function hasMembers(o: Record<string, unknown>, allowed: readonly string[], required: readonly string[]): boolean {
  for (const k of Object.keys(o)) if (!allowed.includes(k)) return false;
  for (const k of required) if (!Object.hasOwn(o, k)) return false;
  return true;
}

/** A well-formed string without NUL (PROTOCOL.md §6.1). */
function isText(s: unknown): s is string {
  return isWellFormed(s) && !s.includes("\u0000");
}

/** A fresh copy of an array (each element read once), or `null`. Checks run on the copy, never the original. */
function copyArray(a: unknown): unknown[] | null {
  return Array.isArray(a) ? Array.from(a as unknown[]) : null;
}

/** A fresh copy of an array of strings, or `null`. */
function copyStrings(a: unknown): string[] | null {
  const list = copyArray(a);
  return list !== null && list.every((x) => typeof x === "string") ? (list as string[]) : null;
}

function isRef(s: unknown): s is string {
  return typeof s === "string" && REF.test(s) && s !== "." && s !== "..";
}

/** A decoded field: 1 to 128 UTF-8 bytes, no control (HTAB included), no `/`, not `.` or `..` (PROTOCOL.md §4.2). */
function isDecodedField(s: unknown): s is string {
  if (!isWellFormed(s) || s === "." || s === ".." || CONTROL.test(s) || s.includes("\t") || s.includes("/")) return false;
  const n = encoder.encode(s).length;
  return n >= 1 && n <= BINDING_LIMITS.fieldBytes;
}

const REQUIRED_BINDING_KEYS = ["deviceId", "recipientKey", "cwd", "program", "argv", "env", "passEnv", "context"] as const;
const BINDING_KEYS = [...REQUIRED_BINDING_KEYS, "intent", "masking"] as const;
const ENTRY_KEYS = ["name", "ref", "field", "version"] as const;
const COLLECTED_KEYS = ["name", "status", "digestInput", "facts"] as const;
const UNAVAILABLE_KEYS = ["name", "status", "reason"] as const;

/**
 * The checks; `null` when the binding is refused as `invalid_request`. Every
 * member is read once into a local (arrays copied) and only the locals are
 * checked and kept, so an accessor or a proxy in a caller's object cannot
 * change a value after its check.
 */
function check(raw: unknown): Binding | null {
  if (!isPlainObject(raw) || !hasMembers(raw, BINDING_KEYS, REQUIRED_BINDING_KEYS)) return null;
  const { deviceId, recipientKey, cwd, program } = raw;
  // own member only, read once: an inherited (polluted) `masking` must never unmask a request
  const hasMasking = Object.hasOwn(raw, "masking");
  const masking: unknown = hasMasking ? raw.masking : undefined;
  if (hasMasking && masking !== "off") return null;
  // own member only, read once: an inherited (polluted) `intent` must never enter the binding
  const hasIntent = Object.hasOwn(raw, "intent");
  const intent: unknown = hasIntent ? raw.intent : undefined;
  if (hasIntent && !checkIntent(intent)) return null;
  const argv = copyStrings(raw.argv);
  const env = copyArray(raw.env);
  const passEnv = copyStrings(raw.passEnv);
  const context = copyArray(raw.context);

  if (typeof deviceId !== "string" || !isDeviceId(deviceId)) return null;
  if (typeof recipientKey !== "string") return null;
  const key = b64urlDecode(recipientKey);
  if (key === null || !isP256Point(key)) return null;
  if (!isText(cwd) || !cwd.startsWith("/")) return null;
  if (!isText(program) || !program.startsWith("/")) return null;
  if (argv === null || argv.length === 0 || !argv.every(isText)) return null;

  if (env === null || env.length === 0 || env.length > BINDING_LIMITS.variables) return null;
  const entries: BindingEntry[] = [];
  const names = new Set<string>();
  for (const m of env) {
    if (!isPlainObject(m) || !hasMembers(m, ENTRY_KEYS, ["name", "ref", "field"])) return null;
    const { name, ref, field } = m;
    // own member only, read once: an inherited (polluted) `version` must never enter the binding
    const hasVersion = Object.hasOwn(m, "version");
    const version: unknown = hasVersion ? m.version : undefined;
    if (typeof name !== "string" || !isEnvName(name)) return null;
    if (names.has(name)) return null;
    names.add(name);
    // D31: never a name that changes what the child loads or where it connects, nor PATH
    if (name === "PATH" || isRefusedEnvName(name)) return null;
    if (!isRef(ref)) return null;
    if (!isDecodedField(field)) return null;
    if (hasVersion && (typeof version !== "string" || !VERSION.test(version))) return null;
    const entry: BindingEntry = hasVersion ? { name, ref, field, version: version as string } : { name, ref, field };
    entries.push(Object.freeze(entry));
  }

  if (passEnv === null || passEnv.length > BINDING_LIMITS.passEnv) return null;
  for (let i = 0; i < passEnv.length; i++) {
    const n = passEnv[i]!;
    if (!isEnvName(n)) return null;
    if (i > 0 && compareUtf8(passEnv[i - 1]!, n) >= 0) return null;
    if (n === "PATH" || isAllowListedEnvName(n)) return null;
    if (names.has(n)) return null;
  }

  if (context === null) return null;
  const providers = new Set<string>();
  const ctx: BindingContext[] = [];
  for (const c of context) {
    if (!isPlainObject(c)) return null;
    const { name, status, digestInput, reason } = c;
    const rawFacts = copyArray(c.facts);
    if (typeof name !== "string" || !PROVIDER_NAME.test(name)) return null;
    if ((RESERVED_PROVIDER_NAMES as readonly string[]).includes(name)) return null;
    if (providers.has(name)) return null;
    providers.add(name);
    if (status === "collected") {
      if (!hasMembers(c, COLLECTED_KEYS, COLLECTED_KEYS)) return null;
      if (typeof digestInput !== "string") return null;
      const digest = b64urlDecode(digestInput);
      if (digest === null || digest.length !== 32) return null;
      if (rawFacts === null) return null;
      const labels = new Set<string>();
      const facts: Array<readonly [string, string]> = [];
      for (const f of rawFacts) {
        const pair = copyArray(f);
        if (pair === null || pair.length !== 2) return null;
        const [label, value] = pair;
        if (!isCleanAscii(label) || !label.startsWith(`${name} `) || label.length > BINDING_LIMITS.factLabel) return null;
        if (labels.has(label)) return null;
        labels.add(label);
        if (!isCleanAscii(value) || value.length > BINDING_LIMITS.factValue) return null;
        facts.push(Object.freeze([label, value] as const));
      }
      ctx.push(Object.freeze({ name, status: "collected", digestInput, facts: Object.freeze(facts) }));
    } else if (status === "unavailable") {
      if (!hasMembers(c, UNAVAILABLE_KEYS, UNAVAILABLE_KEYS)) return null;
      if (!isCleanAscii(reason) || reason.length > BINDING_LIMITS.reason) return null;
      ctx.push(Object.freeze({ name, status: "unavailable", reason }));
    } else {
      return null;
    }
  }

  return Object.freeze({
    deviceId,
    recipientKey,
    cwd,
    program,
    argv: Object.freeze([...argv]),
    env: Object.freeze(entries),
    passEnv: Object.freeze([...passEnv]),
    context: Object.freeze(ctx),
    ...(hasIntent ? { intent: intent as string } : {}),
    ...(hasMasking ? { masking: "off" as const } : {}),
  });
}

/**
 * Validates the `binding` member of an `approvals` body. Never throws.
 * `invalid_request` for any §6.1, §10.1 or D31 fault; then `policy` for a
 * `passEnv` name on the §14.1 refused list unless
 * `options.allowCodeLoadingPassEnv` (E6).
 */
export function validateBinding(raw: unknown, options: ValidateBindingOptions = {}): BindingResult {
  let binding: Binding | null;
  try {
    binding = check(raw);
  } catch {
    binding = null;
  }
  if (binding === null) return { ok: false, code: "invalid_request" };
  if (options?.allowCodeLoadingPassEnv !== true &&binding.passEnv.some(isRefusedEnvName)) return { ok: false, code: "policy" };
  VALIDATED.add(binding);
  return { ok: true, binding };
}
