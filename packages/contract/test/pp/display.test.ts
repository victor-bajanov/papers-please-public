// SPDX-License-Identifier: Apache-2.0
/**
 * Display quoting and the server-built Display and action
 * (clients/pp/PROTOCOL.md §7, §8; plan D10, D11). display-quoting.json and
 * display.json are read in place (D4) and consumed in full.
 */
import { readFileSync, realpathSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import {
  BINDING_LIMITS,
  DISPLAY_REFUSAL_CODES,
  LIMITS,
  UNMASKED_HEADLINE_SUFFIX,
  buildDeviceDisplay,
  canonicalDisplayBytes,
  displayDigestHex,
  encodeField,
  hex,
  q,
  validateBinding,
  type Binding,
  type Display,
} from "../../src/index";

const contractRoot = fileURLToPath(new URL("../..", import.meta.url));
/** clients/pp/testdata through node_modules' real path (see encodings.test.ts). */
const TESTDATA = resolve(realpathSync(join(contractRoot, "node_modules")), "../../../clients/pp/testdata");
// eslint-disable-next-line @typescript-eslint/no-explicit-any
function vector(name: string): any {
  const v = JSON.parse(readFileSync(join(TESTDATA, name), "utf8"));
  expect(v.spdx, name).toBe("Apache-2.0");
  expect(v.version, name).toBe(1);
  return v;
}

function valid(raw: unknown): Binding {
  const r = validateBinding(raw);
  if (!r.ok) throw new Error(`refused: ${r.code}`);
  return r.binding;
}

/** Printable ASCII, no two consecutive spaces, no backtick: what cleanDialogText leaves unchanged and backticks cannot be forged with. */
const SAFE_SHOWN = /^(?:[\x21-\x5f\x61-\x7e]| (?! ))*$/;

describe("display quoting q(s) (PROTOCOL.md §7)", () => {
  it("every display-quoting vector renders identically", () => {
    const v = vector("display-quoting.json");
    let ran = 0;
    for (const c of v.cases) {
      const input = String.fromCodePoint(...c.inputCodePoints);
      expect(input, c.name).toBe(c.input);
      const out = q(input);
      expect(out, c.name).toBe(c.output);
      expect(SAFE_SHOWN.test(out), c.name).toBe(true);
      ran++;
    }
    expect(ran).toBe(v.cases.length);
    expect(ran).toBe(38);
  });

  it("q refuses a lone surrogate and never emits a backtick or a double space", () => {
    expect(() => q("a\ud800")).toThrow("papers-please: invalid_request");
    expect(() => q("\udc00")).toThrow("papers-please: invalid_request");
    for (const s of ["`", "``", "a ` b", "  `  ", " `\u0000", "x".repeat(300) + "`"]) expect(SAFE_SHOWN.test(q(s)), JSON.stringify(s)).toBe(true);
  });

  it("encodeField keeps unreserved bytes bare and writes every other byte %HH upper case", () => {
    expect(encodeField("credential")).toBe("credential");
    expect(encodeField("account id")).toBe("account%20id");
    expect(encodeField("a.b_c~d-e")).toBe("a.b_c~d-e");
    expect(encodeField("API token é")).toBe("API%20token%20%C3%A9");
    expect(encodeField("%")).toBe("%25");
    expect(() => encodeField("\ud800")).toThrow("papers-please: invalid_request");
  });
});

describe("the device Display and action (PROTOCOL.md §8)", () => {
  it("every display vector gives the same action, Display, canonical bytes and displayDigest, including e879d84a…", async () => {
    const v = vector("display.json");
    let built = 0;
    let anchors = 0;
    for (const c of v.cases.filter((x: { expect: { ok: boolean } }) => x.expect.ok === true)) {
      if (c.contractAnchor === true) {
        // the contract's own vector, through the frozen encoder (n and b tags included)
        expect(Object.entries(c.display.facts), c.name).toEqual(c.factList);
        expect(hex(canonicalDisplayBytes(c.display as Display, c.action)), c.name).toBe(c.expect.canonicalHex);
        expect(await displayDigestHex(c.display as Display, c.action), c.name).toBe(c.expect.displayDigest);
        expect(c.expect.displayDigest).toBe("e879d84a3beb0d2db9b3ccc77f5f2588fcf0cced11d66b327c622f86ea27b5c9");
        anchors++;
        continue;
      }
      const r = await buildDeviceDisplay(valid(c.binding), c.device);
      if (!r.ok) throw new Error(`${c.name}: refused ${r.code}`);
      expect(r.action, c.name).toBe(c.expect.action);
      expect(r.action.length, c.name).toBeLessThanOrEqual(160);
      expect(r.display, c.name).toEqual(c.expect.display);
      expect(Object.entries(r.display.facts), c.name).toEqual(c.expect.factList);
      expect(hex(canonicalDisplayBytes(r.display, r.action)), c.name).toBe(c.expect.canonicalHex);
      expect(r.displayDigest, c.name).toBe(c.expect.displayDigest);
      expect(await displayDigestHex(r.display, r.action), c.name).toBe(c.expect.displayDigest);
      // backticks only as the delimiters of CMD and DIR (§8.1)
      expect([0, 2, 4], c.name).toContain([...r.action].filter((ch) => ch === "`").length);
      built++;
    }
    expect([built, anchors]).toEqual([25, 1]);
  });

  it("every display refusal gives its code", async () => {
    const v = vector("display.json");
    let ran = 0;
    for (const c of v.cases.filter((x: { expect: { ok: boolean } }) => x.expect.ok === false)) {
      expect(DISPLAY_REFUSAL_CODES, c.name).toContain(c.expect.code);
      expect(await buildDeviceDisplay(valid(c.binding), c.device), c.name).toEqual({ ok: false, code: c.expect.code });
      ran++;
    }
    expect(ran).toBe(10);
    expect(ran + 26).toBe(v.cases.length);
  });

  it("reads the device label once, so a getter cannot swap the name or assurance after its check (review 4)", async () => {
    const v = vector("display.json");
    const b = valid(v.cases[0].binding);
    for (let n = 1; n <= 3; n++) {
      for (const [key, good, bad] of [
        ["name", "MacBook", "MacBook with NPM_TOKEN`x`"],
        ["assurance", "tpm", "hsm"],
      ] as const) {
        const label: Record<string, string> = { name: "MacBook", assurance: "tpm" };
        let reads = 0;
        Object.defineProperty(label, key, { enumerable: true, get: () => (reads++ < n ? good : bad) });
        const r = await buildDeviceDisplay(b, label as unknown as { name: string; assurance: string });
        expect(r.ok, `${key} after ${n}`).toBe(true);
        if (r.ok) {
          expect(r.action.includes(bad), `${key} after ${n}`).toBe(false);
          expect(r.display.facts.device, `${key} after ${n}`).toBe("MacBook (tpm)");
        }
      }
    }
  });

  it("the device name is checked before the assurance, and an unvalidated binding is refused", async () => {
    const v = vector("display.json");
    const b = valid(v.cases[0].binding);
    expect(await buildDeviceDisplay(b, { name: "a  b", assurance: "hsm" })).toEqual({ ok: false, code: "bad_device_name" });
    expect(await buildDeviceDisplay(b, { name: "ok", assurance: "hsm" })).toEqual({ ok: false, code: "bad_assurance" });
    expect(await buildDeviceDisplay(b, { name: 1 as unknown as string, assurance: "tpm" })).toEqual({ ok: false, code: "bad_device_name" });
    await expect(buildDeviceDisplay({ ...b } as Binding, { name: "MacBook", assurance: "tpm" })).rejects.toThrow("papers-please: invalid_request");
    await expect(buildDeviceDisplay(v.cases[0].binding as Binding, { name: "MacBook", assurance: "tpm" })).rejects.toThrow("papers-please: invalid_request");
    expect([...DISPLAY_REFUSAL_CODES]).toEqual([
      "request_line_too_long",
      "item_too_long",
      "fact_too_long",
      "too_many_facts",
      "headline_too_long",
      "bad_device_name",
      "bad_assurance",
      "internal",
    ]);
    expect(Object.isFrozen(DISPLAY_REFUSAL_CODES)).toBe(true);
  });
});

/**
 * Each §8 bound at exactly its `LIMITS` value and one over (S7 alt-1). The
 * bounds come from the contract's `LIMITS`, never from literals, so a wrong
 * mapping in pp/display.ts fails here.
 *
 * Not covered, on purpose: `headline_too_long` and the action's `internal`
 * refusal cannot be reached with a binding and device label that pass their
 * own checks (a device name is at most 64 characters and the counts at most
 * 25, so the longest headline is far below `LIMITS.display.headline`; the
 * `N secrets` fallback always fits `LIMITS.action`). The last case below pins
 * that, instead of loosening an input check to build an unreachable input.
 */
describe("the device Display bounds come from LIMITS (S7 alt-1)", () => {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const base = (): any => structuredClone(vector("display.json").cases[0].binding);
  const DEVICE = { name: "MacBook", assurance: "enclave-app-bound" };
  /** The action's text before the variable names, for case 0's argv and cwd. */
  const HEAD = "Run `wrangler deploy` in `papers-please` on MacBook with ";
  const build = (raw: unknown, device = DEVICE) => buildDeviceDisplay(valid(raw), device);

  it("the action keeps the names at exactly LIMITS.action and falls back to `1 secret` one over", async () => {
    for (const [len, names] of [
      [LIMITS.action, true],
      [LIMITS.action + 1, false],
    ] as const) {
      const b = base();
      const name = "A".repeat(len - HEAD.length);
      b.env[0].name = name;
      const r = await build(b);
      if (!r.ok) throw new Error(`refused ${r.code}`);
      expect(r.action, `${len}`).toBe(names ? HEAD + name : HEAD + "1 secret");
      expect(r.action.length, `${len}`).toBeLessThanOrEqual(LIMITS.action);
    }
  });

  it("the request line is accepted at exactly LIMITS.display.requestLine and refused one over", async () => {
    for (const [len, ok] of [
      [LIMITS.display.requestLine, true],
      [LIMITS.display.requestLine + 1, false],
    ] as const) {
      const b = base();
      b.argv = ["wrangler", "x".repeat(len - "wrangler ".length)];
      const r = await build(b);
      if (ok) {
        if (!r.ok) throw new Error(`refused ${r.code}`);
        expect(r.display.requestLine!.length).toBe(len);
      } else expect(r).toEqual({ ok: false, code: "request_line_too_long" });
    }
  });

  it("an item is accepted at exactly LIMITS.display.item and refused one over", async () => {
    for (const [len, ok] of [
      [LIMITS.display.item, true],
      [LIMITS.display.item + 1, false],
    ] as const) {
      const b = base();
      const prefix = `${b.env[0].name} ← vault://${"r".repeat(128)}/`;
      b.env[0].ref = "r".repeat(128);
      b.env[0].field = "f".repeat(len - prefix.length);
      const r = await build(b);
      if (ok) {
        if (!r.ok) throw new Error(`refused ${r.code}`);
        expect(r.display.items![0]!.length).toBe(len);
      } else expect(r).toEqual({ ok: false, code: "item_too_long" });
    }
  });

  it("the facts are accepted at exactly LIMITS.display.facts and refused one over", async () => {
    // four core facts, then the provider's own
    for (const [count, ok] of [
      [LIMITS.display.facts, true],
      [LIMITS.display.facts + 1, false],
    ] as const) {
      const b = base();
      const facts = Array.from({ length: count - 4 }, (_, i) => [`git f${i}`, "v"]);
      b.context = [{ name: "git", status: "collected", digestInput: "A".repeat(43), facts }];
      const r = await build(b);
      if (ok) {
        if (!r.ok) throw new Error(`refused ${r.code}`);
        expect(Object.keys(r.display.facts).length).toBe(count);
      } else expect(r).toEqual({ ok: false, code: "too_many_facts" });
    }
  });

  it("a fact value is accepted at exactly LIMITS.display.factValue and refused one over", async () => {
    for (const [len, ok] of [
      [LIMITS.display.factValue, true],
      [LIMITS.display.factValue + 1, false],
    ] as const) {
      const b = base();
      b.cwd = "/" + "d".repeat(len - 1);
      const r = await build(b);
      if (ok) {
        if (!r.ok) throw new Error(`refused ${r.code}`);
        expect(r.display.facts!.directory).toBe("/" + "d".repeat(len - 1));
      } else expect(r).toEqual({ ok: false, code: "fact_too_long" });
    }
  });

  it("headline_too_long and the action's internal refusal are unreachable: the worst valid case fits", async () => {
    const b = base();
    // 25 variables (the most a binding allows) with the longest names, a 64-character device name, the longest assurance
    b.env = Array.from({ length: BINDING_LIMITS.variables }, (_, i) => ({ name: `V${i}`.padEnd(128, "X"), ref: "r", field: "f" }));
    const device = { name: "N".repeat(BINDING_LIMITS.deviceName), assurance: "enclave-app-bound" };
    const r = await build(b, device);
    if (!r.ok) throw new Error(`refused ${r.code}`);
    expect(r.display.headline.length).toBeLessThan(LIMITS.display.headline);
    expect(r.action.endsWith(`with ${BINDING_LIMITS.variables} secrets`)).toBe(true);
    expect(r.action.length).toBeLessThanOrEqual(LIMITS.action);
  });
});

describe("the unmasked headline (PROTOCOL.md §8.2 revision 2; plan NM3)", () => {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const byName = (name: string): any => vector("display.json").cases.find((c: { name: string }) => c.name === name);

  it("the unmasked headline has the suffix, the action and facts are unchanged, displayDigest differs from the masked twin", async () => {
    expect(UNMASKED_HEADLINE_SUFFIX).toBe(", output not masked");
    const masked = byName("git provider, two variables (main scenario)");
    const off = byName("git provider, two variables (main scenario), masking off");
    expect(off.binding.masking).toBe("off");
    const { masking: _, ...stripped } = off.binding;
    expect(stripped).toEqual(masked.binding);
    const m = await buildDeviceDisplay(valid(structuredClone(masked.binding)), masked.device);
    const o = await buildDeviceDisplay(valid(structuredClone(off.binding)), off.device);
    if (!m.ok || !o.ok) throw new Error("refused");
    expect(o.display.headline).toBe(m.display.headline + UNMASKED_HEADLINE_SUFFIX);
    expect(o.action).toBe(m.action);
    expect(o.display.items).toEqual(m.display.items);
    expect(o.display.requestLine).toBe(m.display.requestLine);
    expect(Object.entries(o.display.facts)).toEqual(Object.entries(m.display.facts));
    expect(o.displayDigest).not.toBe(m.displayDigest);
    expect(m.displayDigest).toBe(masked.expect.displayDigest);
    expect(o.displayDigest).toBe(off.expect.displayDigest);
  });

  it("the worst-case unmasked headline is 145 and passes the LIMITS bound", async () => {
    const c = byName("worst case headline: 64-character device name, 25 variables, enclave-app-bound, masking off");
    const r = await buildDeviceDisplay(valid(structuredClone(c.binding)), c.device);
    if (!r.ok) throw new Error(`refused ${r.code}`);
    expect(r.display.headline.length).toBe(145);
    expect(r.display.headline.endsWith(UNMASKED_HEADLINE_SUFFIX)).toBe(true);
    expect(r.display.headline.length).toBeLessThanOrEqual(LIMITS.display.headline);
  });
});
