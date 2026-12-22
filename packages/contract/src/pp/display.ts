// SPDX-License-Identifier: Apache-2.0
/**
 * The Display and action sentence of a device request (clients/pp/PROTOCOL.md
 * §8; plan D10, D11), built by the server from a validated binding and its own
 * device row (`name`, `assurance`); the client never sends a Display.
 * `displayDigest` is the contract's `displayDigestHex` (../display.ts,
 * frozen, imported unchanged). Vectors: display.json.
 *
 * Nothing is truncated: anything that does not fit is a §8.4 refusal code,
 * which the server answers as `refused`/`invalid_request`.
 */
import { displayDigestHex } from "../display.js";
import { LIMITS } from "../limits.js";
import type { Display } from "../provider.js";
import { ASSURANCES, isDeviceName, isUnmasked, isValidatedBinding, ownVersion, type Binding } from "./binding.js";
import { compareUtf8, invalid, utf8 } from "./bytes.js";
import { q } from "./quote.js";

/** PROTOCOL.md §8.4, plus `internal` for an action over 160 (impossible with valid inputs; never truncated). */
export const DISPLAY_REFUSAL_CODES = Object.freeze([
  "request_line_too_long",
  "item_too_long",
  "fact_too_long",
  "too_many_facts",
  "headline_too_long",
  "bad_device_name",
  "bad_assurance",
  "internal",
] as const);
export type DisplayRefusalCode = (typeof DISPLAY_REFUSAL_CODES)[number];

/**
 * Revision 2 (PROTOCOL.md §8.2, plan NM3): appended to an unmasked request's
 * headline, so `displayDigest` covers the flag. No fact and no action change.
 */
export const UNMASKED_HEADLINE_SUFFIX = ", output not masked";

export type DeviceDisplayResult =
  | { ok: true; display: Display; action: string; displayDigest: string }
  | { ok: false; code: DisplayRefusalCode };

/** The device row's label: shown verbatim, so checked again here. */
export interface DeviceLabel {
  name: string;
  assurance: string;
}

/**
 * Limits of the contract's `LIMITS`, in UTF-16 code units (PROTOCOL.md §3).
 * Read once at module load: `LIMITS` is not frozen at run time, so these stay fixed after load.
 */
const MAX_ACTION = LIMITS.action;
const MAX_HEADLINE = LIMITS.display.headline;
const MAX_ITEM = LIMITS.display.item;
const MAX_REQUEST_LINE = LIMITS.display.requestLine;
const MAX_FACTS = LIMITS.display.facts;
const MAX_FACT_VALUE = LIMITS.display.factValue;
/** Longest `q(argv[0])` and `q(dir)` in the action (PROTOCOL.md §8.1). */
const PART_MAX = 24;
const SUBCOMMAND = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,14}$/;
const UNRESERVED = /^[A-Za-z0-9._~-]$/;

/** The canonical URL spelling of a decoded field: unreserved bytes bare, every other byte `%HH` upper case. */
export function encodeField(field: string): string {
  let out = "";
  for (const byte of utf8(field)) {
    const c = String.fromCharCode(byte);
    out += UNRESERVED.test(c) ? c : "%" + byte.toString(16).toUpperCase().padStart(2, "0");
  }
  return out;
}

function lastComponent(cwd: string): string {
  if (cwd === "/") return "/";
  return cwd.slice(cwd.lastIndexOf("/") + 1);
}

/**
 * `{ display, action, displayDigest }` for a binding `validateBinding`
 * returned and the device row's label, or a §8.4 refusal code. Checks the
 * device name, then the assurance, then the action, headline, request line,
 * items, fact count and fact lengths, in pp's order. Rejects (throws) for a
 * binding that `validateBinding` did not return.
 */
export async function buildDeviceDisplay(binding: Binding, device: DeviceLabel): Promise<DeviceDisplayResult> {
  if (!isValidatedBinding(binding)) throw invalid();
  const b = binding;
  if (typeof device !== "object" || device === null) return { ok: false, code: "bad_device_name" };
  // read once into locals; only the locals are checked and used (an accessor cannot swap them after the check)
  const name: unknown = device.name;
  const assurance: unknown = device.assurance;
  if (typeof name !== "string" || !isDeviceName(name)) return { ok: false, code: "bad_device_name" };
  if (typeof assurance !== "string" || !(ASSURANCES as readonly string[]).includes(assurance)) return { ok: false, code: "bad_assurance" };
  const env = [...b.env].sort((x, y) => compareUtf8(x.name, y.name));
  const n = env.length;

  // Action (§8.1): every variable part bounded or replaced by fixed text, never truncated.
  const argv0 = b.argv[0]!;
  let cmd0: string | null = null;
  const q0 = q(argv0);
  if (q0.length <= PART_MAX) cmd0 = q0;
  else if (argv0.includes("/")) {
    const base = argv0.slice(argv0.lastIndexOf("/") + 1);
    if (base !== "") {
      const short = "…/" + q(base);
      if (short.length <= PART_MAX) cmd0 = short;
    }
  }
  let cmd = "a command";
  if (cmd0 !== null) {
    const argv1 = b.argv[1];
    cmd = "`" + cmd0 + (argv1 !== undefined && SUBCOMMAND.test(argv1) ? " " + argv1 : "") + "`";
  }
  let dir = "a directory";
  if (b.cwd === "/") dir = "`/`";
  else {
    const qd = q(lastComponent(b.cwd));
    if (qd.length <= PART_MAX) dir = "`" + qd + "`";
  }
  const head = `Run ${cmd} in ${dir} on ${name} with `;
  let action = head + env.map((m) => m.name).join(", ");
  if (action.length > MAX_ACTION) action = head + (n === 1 ? "1 secret" : `${n} secrets`);
  if (action.length > MAX_ACTION) return { ok: false, code: "internal" };

  const headline =
    `Run a command with ${n} vault ${n === 1 ? "secret" : "secrets"} on ${name}, ${assurance} key` + (isUnmasked(b) ? UNMASKED_HEADLINE_SUFFIX : "");
  if (headline.length > MAX_HEADLINE) return { ok: false, code: "headline_too_long" };

  const requestLine = b.argv.map(q).join(" ");
  if (requestLine.length > MAX_REQUEST_LINE) return { ok: false, code: "request_line_too_long" };

  const items = env.map((m) => `${m.name} ← vault://${m.ref}/${encodeField(m.field)}` + (ownVersion(m) === undefined ? "" : ` @${ownVersion(m)}`));
  if (items.some((it) => it.length > MAX_ITEM)) return { ok: false, code: "item_too_long" };

  const facts: Array<[string, string]> = [
    ["directory", q(b.cwd)],
    ["program", q(b.program)],
    ["device", `${name} (${assurance})`],
    ["passed variables", b.passEnv.length === 0 ? "(none)" : b.passEnv.join(", ")],
  ];
  if (b.context.length === 0) facts.push(["context", "No repository context"]);
  for (const c of b.context) {
    if (c.status === "collected") for (const [label, value] of c.facts) facts.push([label, value]);
    else facts.push([c.name, `unavailable: ${c.reason}`]);
  }
  if (facts.length > MAX_FACTS) return { ok: false, code: "too_many_facts" };
  if (facts.some(([, v]) => v.length > MAX_FACT_VALUE)) return { ok: false, code: "fact_too_long" };

  // Labels are never integer-like (§8.2), so Object.entries order is this order; a repeated label would
  // collapse silently, so it is refused (the binding's provider rules already make it impossible).
  const factObject: Record<string, string> = {};
  for (const [label, value] of facts) {
    if (Object.hasOwn(factObject, label)) return { ok: false, code: "internal" };
    Object.defineProperty(factObject, label, { value, enumerable: true, writable: true, configurable: true });
  }
  if (Object.keys(factObject).join("\n") !== facts.map(([l]) => l).join("\n")) return { ok: false, code: "internal" };

  const display: Display = { headline, items, requestLine, facts: factObject };
  return { ok: true, display, action, displayDigest: await displayDigestHex(display, action) };
}
