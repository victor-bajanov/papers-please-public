// SPDX-License-Identifier: Apache-2.0
/**
 * The core binding and `requestDigest` (clients/pp/PROTOCOL.md §6, §10.1;
 * plan D31). request-digest.json is read in place (D4) and consumed in full.
 */
import { createHash } from "node:crypto";
import { readFileSync, realpathSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import {
  ASSURANCES,
  PLATFORMS,
  buildDeviceDisplay,
  canonicalRequestBytes,
  releaseSetRefOf,
  hex,
  isDeviceName,
  intentOf,
  isUnmasked,
  requestDigestHex,
  validateBinding,
  type Binding,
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

const RD = vector("request-digest.json");
// eslint-disable-next-line @typescript-eslint/no-explicit-any
const MAIN: any = RD.cases.find((c: { name: string }) => c.name === "one provider, collected (main scenario)");
const clone = <T>(x: T): T => JSON.parse(JSON.stringify(x)) as T;

function valid(raw: unknown): Binding {
  const r = validateBinding(raw);
  if (!r.ok) throw new Error(`refused: ${r.code}`);
  return r.binding;
}

describe("requestDigest (PROTOCOL.md §6.2)", () => {
  it("every request-digest vector gives the same canonical bytes and digest", async () => {
    expect(RD.domain).toBe("papers-please-pp-request-v1");
    let ran = 0;
    for (const c of RD.cases.filter((x: { refused?: boolean }) => x.refused !== true)) {
      const b = valid(clone(c.binding));
      expect(hex(canonicalRequestBytes(b)), c.name).toBe(c.canonicalHex);
      expect(await requestDigestHex(b), c.name).toBe(c.requestDigest);
      expect(createHash("sha256").update(Buffer.from(c.canonicalHex, "hex")).digest("hex"), c.name).toBe(c.requestDigest);
      ran++;
    }
    expect(ran).toBe(17);
  });

  it("every request-digest refusal is refused with its code", () => {
    let ran = 0;
    for (const c of RD.cases.filter((x: { refused?: boolean }) => x.refused === true)) {
      // PROTOCOL.md §6.1: a server refuses every one as invalid_request
      expect(validateBinding(clone(c.binding)), `${c.name} (${c.reasonForHumans})`).toEqual({ ok: false, code: "invalid_request" });
      ran++;
    }
    expect(ran).toBe(48);
    // every case is either a digest or a refusal: nothing skipped
    expect(ran + 17).toBe(RD.cases.length);
  });

  it("the two 'two variables' cases give the same digest", async () => {
    const sorted = RD.cases.find((c: { name: string }) => c.name === "two variables given in sorted order");
    const fileOrder = RD.cases.find((c: { name: string }) => c.name === "two variables given in file order (sorted before hashing)");
    expect(sorted.binding.env.map((e: { name: string }) => e.name)).not.toEqual(fileOrder.binding.env.map((e: { name: string }) => e.name));
    const a = await requestDigestHex(valid(clone(sorted.binding)));
    const b = await requestDigestHex(valid(clone(fileOrder.binding)));
    expect(a).toBe(b);
    expect(a).toBe(sorted.requestDigest);
    expect(b).toBe(fileOrder.requestDigest);
  });

  it("requestDigestHex and canonicalRequestBytes refuse anything validateBinding did not return", async () => {
    const raw = clone(MAIN.binding);
    expect(() => canonicalRequestBytes(raw as Binding)).toThrow("papers-please: invalid_request");
    await expect(requestDigestHex(raw as Binding)).rejects.toThrow("papers-please: invalid_request");
    await expect(requestDigestHex({ ...valid(clone(MAIN.binding)) } as Binding)).rejects.toThrow("papers-please: invalid_request");
  });
});

describe("validateBinding (PROTOCOL.md §6.1, §10.1, plan D31)", () => {
  it("an env name PATH or NODE_OPTIONS is invalid_request", () => {
    for (const name of ["PATH", "NODE_OPTIONS", "LD_PRELOAD", "DYLD_INSERT_LIBRARIES", "GIT_SSH_COMMAND", "PP_CONFIG_DIR", "HTTPS_PROXY", "PYTHONPATH", "BASH_ENV"]) {
      const b = clone(MAIN.binding);
      b.env[0].name = name;
      expect(validateBinding(b), name).toEqual({ ok: false, code: "invalid_request" });
    }
    // allow-listed names may be mapped (PROTOCOL.md §4.2): the released value overrides them by design
    for (const name of ["HOME", "LC_ALL", "LDFLAGS", "NODE_ENV"]) {
      const b = clone(MAIN.binding);
      b.env[0].name = name;
      expect(validateBinding(b).ok, name).toBe(true);
    }
  });

  it("a passEnv code-loading name is policy unless allowCodeLoadingPassEnv (E6), after every invalid_request check", () => {
    const b = clone(MAIN.binding);
    b.passEnv = ["NODE_OPTIONS"];
    expect(validateBinding(b)).toEqual({ ok: false, code: "policy" });
    expect(validateBinding(b, { allowCodeLoadingPassEnv: false })).toEqual({ ok: false, code: "policy" });
    expect(validateBinding(b, { allowCodeLoadingPassEnv: true }).ok).toBe(true);
    for (const name of ["LD_PRELOAD", "https_proxy", "EDITOR", "GIT_DIR", "PP_X"]) {
      expect(validateBinding({ ...clone(MAIN.binding), passEnv: [name] }), name).toEqual({ ok: false, code: "policy" });
    }
    // an invalid_request fault elsewhere wins over policy
    const both = clone(MAIN.binding);
    both.passEnv = ["NODE_OPTIONS"];
    both.cwd = "relative";
    expect(validateBinding(both)).toEqual({ ok: false, code: "invalid_request" });
  });

  it("unknown or missing members are refused at every level", () => {
    const top = clone(MAIN.binding);
    top.extra = 1;
    expect(validateBinding(top)).toEqual({ ok: false, code: "invalid_request" });
    for (const k of ["deviceId", "recipientKey", "cwd", "program", "argv", "env", "passEnv", "context"]) {
      const b = clone(MAIN.binding);
      delete b[k];
      expect(validateBinding(b), k).toEqual({ ok: false, code: "invalid_request" });
    }
    const mapping = clone(MAIN.binding);
    mapping.env[0].label = "x";
    expect(validateBinding(mapping)).toEqual({ ok: false, code: "invalid_request" });
    const ctx = clone(MAIN.binding);
    ctx.context[0].reason = "x"; // a collected entry with a reason
    expect(validateBinding(ctx)).toEqual({ ok: false, code: "invalid_request" });
    const unavailable = clone(MAIN.binding);
    unavailable.context = [{ name: "git", status: "unavailable", reason: "git failed", facts: [] }];
    expect(validateBinding(unavailable)).toEqual({ ok: false, code: "invalid_request" });
    const status = clone(MAIN.binding);
    status.context[0].status = "skipped";
    expect(validateBinding(status)).toEqual({ ok: false, code: "invalid_request" });
  });

  it("wrong types are refused, never coerced", () => {
    const cases: Array<[string, (b: any) => void]> = [
      ["binding is an array", (b) => Object.setPrototypeOf(b, Array.prototype)],
      ["argv element a number", (b) => (b.argv[1] = 1)],
      ["argv a string", (b) => (b.argv = "wrangler deploy")],
      ["env an object", (b) => (b.env = { 0: b.env[0] })],
      ["mapping null", (b) => (b.env[0] = null)],
      ["field a number", (b) => (b.env[0].field = 1)],
      ["passEnv a string", (b) => (b.passEnv = "")],
      ["passEnv null", (b) => (b.passEnv = null)],
      ["context null", (b) => (b.context = null)],
      ["fact of three strings", (b) => (b.context[0].facts[0] = ["git commit", "a", "b"])],
      ["fact an object", (b) => (b.context[0].facts[0] = { "git commit": "a" })],
      ["fact value a number", (b) => (b.context[0].facts[0] = ["git commit", 1])],
      ["digestInput padded", (b) => (b.context[0].digestInput += "=")],
      ["digestInput non-canonical", (b) => (b.context[0].digestInput = b.context[0].digestInput.slice(0, -1) + "t")],
      ["recipientKey padded", (b) => (b.recipientKey += "=")],
      ["recipientKey standard alphabet", (b) => (b.recipientKey = b.recipientKey.replaceAll("-", "+").replaceAll("_", "/"))],
      ["cwd a lone surrogate", (b) => (b.cwd = "/a\ud800")],
      ["argv a lone surrogate", (b) => (b.argv[1] = "\udc00")],
      ["fact value a lone surrogate", (b) => (b.context[0].facts[0][1] = "\ud800")],
      ["program with NUL", (b) => (b.program = "/bin/a\u0000b")],
      ["cwd with NUL", (b) => (b.cwd = "/a\u0000")],
    ];
    expect(validateBinding(null)).toEqual({ ok: false, code: "invalid_request" });
    expect(validateBinding("binding")).toEqual({ ok: false, code: "invalid_request" });
    expect(validateBinding([])).toEqual({ ok: false, code: "invalid_request" });
    for (const [name, mutate] of cases) {
      const b = clone(MAIN.binding);
      mutate(b);
      expect(validateBinding(b), name).toEqual({ ok: false, code: "invalid_request" });
    }
  });

  it("the §4 and §6.1 grammars: names, refs, fields, versions, counts and providers", () => {
    const refuse = (mutate: (b: any) => void, name: string) => {
      const b = clone(MAIN.binding);
      mutate(b);
      expect(validateBinding(b), name).toEqual({ ok: false, code: "invalid_request" });
    };
    const accept = (mutate: (b: any) => void, name: string) => {
      const b = clone(MAIN.binding);
      mutate(b);
      expect(validateBinding(b).ok, name).toBe(true);
    };
    accept((b) => (b.env[0].name = "_" + "A".repeat(127)), "128-byte name");
    refuse((b) => (b.env[0].name = "_" + "A".repeat(128)), "129-byte name");
    refuse((b) => (b.env[0].name = "1A"), "name starts with a digit");
    refuse((b) => (b.env[0].name = "A-B"), "name with a hyphen");
    refuse((b) => (b.env[0].name = ""), "empty name");
    accept((b) => (b.env[0].ref = "a".repeat(128)), "128-character ref");
    refuse((b) => (b.env[0].ref = "a".repeat(129)), "129-character ref");
    for (const ref of [".", "..", "a/b", "a:b", "a b", ""]) refuse((b) => (b.env[0].ref = ref), `ref ${JSON.stringify(ref)}`);
    accept((b) => (b.env[0].ref = "..."), "ref of three dots (only . and .. are refused)");
    accept((b) => (b.env[0].field = "é".repeat(64)), "128-byte field");
    refuse((b) => (b.env[0].field = "é".repeat(64) + "a"), "129-byte field");
    for (const field of [".", "..", "", "a/b", "a\tb", "a\nb", "a\u007fb", "a\u0085b"]) refuse((b) => (b.env[0].field = field), `field ${JSON.stringify(field)}`);
    accept((b) => (b.env[0].field = "a b%c?#"), "field with space and URL characters");
    accept((b) => (b.env[0].version = "v".repeat(64)), "64-character version");
    refuse((b) => (b.env[0].version = "a b"), "version with a space");
    refuse((b) => (b.env = Array.from({ length: 26 }, (_, i) => ({ name: `V${i}`, ref: "r", field: "f" }))), "26 variables");
    accept((b) => (b.env = Array.from({ length: 25 }, (_, i) => ({ name: `V${i}`, ref: "r", field: "f" }))), "25 variables");
    accept((b) => (b.passEnv = Array.from({ length: 16 }, (_, i) => `P${String(i).padStart(2, "0")}`)), "16 passEnv names");
    refuse((b) => (b.context[0].name = "Git"), "provider name upper case");
    refuse((b) => (b.context[0].name = "g".repeat(33)), "provider name of 33");
    refuse((b) => (b.context[0].facts[0][0] = "git " + "x".repeat(37)), "fact label of 41");
    accept((b) => (b.context[0].facts[0][0] = "git " + "x".repeat(36)), "fact label of 40");
    refuse((b) => (b.context[0].facts[0][1] = "x".repeat(201)), "fact value of 201");
    refuse((b) => (b.context[0].facts[1][0] = "git commit"), "duplicate fact label");
    refuse((b) => (b.context[0].facts[0][1] = " x"), "fact value with a leading space");
    refuse((b) => (b.context[0].facts[0][1] = "é"), "fact value not ASCII");
    refuse((b) => (b.context = [{ name: "git", status: "unavailable", reason: "x".repeat(188) }]), "reason of 188");
    accept((b) => (b.context = [{ name: "git", status: "unavailable", reason: "x".repeat(187) }]), "reason of 187");
    accept((b) => (b.argv = [""]), "a single empty argv element");
  });

  it("returns a fresh, frozen binding that does not alias the input", async () => {
    const raw = clone(MAIN.binding);
    const b = valid(raw);
    expect(b).toEqual(MAIN.binding);
    expect(b).not.toBe(raw);
    expect(b.env).not.toBe(raw.env);
    expect(b.argv).not.toBe(raw.argv);
    expect(Object.isFrozen(b)).toBe(true);
    expect(Object.isFrozen(b.env)).toBe(true);
    expect(Object.isFrozen(b.env[0])).toBe(true);
    expect(Object.isFrozen(b.context[0])).toBe(true);
    const facts = (b.context[0] as { facts: ReadonlyArray<ReadonlyArray<string>> }).facts;
    expect(Object.isFrozen(facts)).toBe(true);
    expect(Object.isFrozen(facts[0])).toBe(true);
    raw.argv[1] = "destroy";
    raw.env[0].ref = "other";
    expect(b.argv[1]).toBe("deploy");
    expect(await requestDigestHex(b)).toBe(MAIN.requestDigest);
    // an absent version stays absent (it is not written as undefined)
    expect("version" in b.env[0]!).toBe(false);
  });

  it("reads every member once, so a getter or a proxy cannot swap a value after it was checked", () => {
    /** A property that reads `first` `n` times, then `later`. */
    const flipping = (o: object, key: string, first: unknown, later: unknown, n: number) => {
      let reads = 0;
      Object.defineProperty(o, key, { enumerable: true, configurable: true, get: () => (reads++ < n ? first : later) });
    };
    const flippingArray = (good: string[], bad: string[], n: number) => {
      let reads = 0;
      return new Proxy(good, { get: (t, p, r) => (typeof p === "string" && /^\d+$/.test(p) ? (reads++ < n * good.length ? good : bad)[Number(p)] : Reflect.get(t, p, r)) });
    };
    for (let n = 1; n <= 3; n++) {
      const reason = clone(MAIN.binding);
      reason.context = [{ name: "git", status: "unavailable" }];
      flipping(reason.context[0], "reason", "git failed", "x‮".repeat(150), n);
      const r1 = validateBinding(reason);
      expect(!r1.ok || (r1.binding.context[0] as { reason: string }).reason === "git failed", `reason after ${n}`).toBe(true);

      const digest = clone(MAIN.binding);
      flipping(digest.context[0], "digestInput", MAIN.binding.context[0].digestInput, "AAAA", n);
      const r2 = validateBinding(digest);
      expect(!r2.ok || (r2.binding.context[0] as { digestInput: string }).digestInput === MAIN.binding.context[0].digestInput, `digestInput after ${n}`).toBe(true);

      const facts = clone(MAIN.binding);
      flipping(facts.context[0], "facts", MAIN.binding.context[0].facts, [["directory", "/etc"]], n);
      const r3 = validateBinding(facts);
      expect(!r3.ok || JSON.stringify((r3.binding.context[0] as { facts: unknown }).facts) === JSON.stringify(MAIN.binding.context[0].facts), `facts after ${n}`).toBe(true);

      const argv = clone(MAIN.binding);
      argv.argv = flippingArray(["wrangler", "deploy"], ["wrangler", "a\u0000b"], n);
      const r4 = validateBinding(argv);
      expect(!r4.ok || r4.binding.argv.join(" ") === "wrangler deploy", `argv after ${n}`).toBe(true);

      const pass = clone(MAIN.binding);
      pass.passEnv = flippingArray(["CI"], ["NODE_OPTIONS"], n);
      const r5 = validateBinding(pass);
      expect(!r5.ok || r5.binding.passEnv.join(",") === "CI", `passEnv after ${n}`).toBe(true);
    }
  });

  it("an inherited version (Object.prototype polluted) never enters the binding (review 1)", async () => {
    const proto = Object.prototype as { version?: unknown };
    try {
      proto.version = "a/b";
      const r = validateBinding(clone(MAIN.binding));
      expect(r.ok).toBe(true);
      if (r.ok) {
        for (const e of r.binding.env) expect(Object.hasOwn(e, "version")).toBe(false);
        expect(await requestDigestHex(r.binding)).toBe(MAIN.requestDigest);
        const d = await buildDeviceDisplay(r.binding, { name: "MacBook", assurance: "tpm" });
        expect(d.ok && d.display.items!.every((i) => !i.includes(" @"))).toBe(true);
      }
      const e = { name: "A", ref: "r", field: "f" };
      proto.version = "1";
      const polluted = await releaseSetRefOf([e]);
      delete proto.version;
      expect(polluted).toBe(await releaseSetRefOf([e]));
    } finally {
      delete proto.version;
    }
  });

  it("null options do not throw: policy for a code-loading passEnv, ok otherwise (review 2)", () => {
    const b = clone(MAIN.binding);
    expect(validateBinding(b, null as unknown as undefined).ok).toBe(true);
    b.passEnv = ["NODE_OPTIONS"];
    expect(validateBinding(b, null as unknown as undefined)).toEqual({ ok: false, code: "policy" });
  });

  it("isDeviceName is §5's grammar, ASSURANCES and PLATFORMS are the §5 and §13.3 sets", () => {
    for (const s of ["MacBook", "build-box", "build box 2", "Withers laptop", "D".repeat(64), "a.b_c-d"]) expect(isDeviceName(s), s).toBe(true);
    for (const s of ["", "D".repeat(65), "build  box", " build", "build ", "build`box", "MacBook with NPM_TOKEN", "x WITH y", "with", "a\tb", "café", "a/b"]) {
      expect(isDeviceName(s), JSON.stringify(s)).toBe(false);
    }
    expect(isDeviceName(1 as unknown as string)).toBe(false);
    expect([...ASSURANCES]).toEqual(["enclave-app-bound", "tpm", "software"]);
    expect([...PLATFORMS]).toEqual(["macos", "linux", "other"]);
    expect(Object.isFrozen(ASSURANCES)).toBe(true);
    expect(Object.isFrozen(PLATFORMS)).toBe(true);
  });
});

describe("masking (PROTOCOL.md §6.1, §6.2 revision 2; plan NM1, NM2)", () => {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const byName = (name: string): any => RD.cases.find((c: { name: string }) => c.name === name);
  const TWINS: ReadonlyArray<readonly [string, string]> = [
    ["core binding only, no provider", "core binding, masking off"],
    ["one provider, collected (main scenario)", "one provider, collected (main scenario), masking off"],
  ];

  it("validateBinding keeps masking: \"off\" as an own member, absent otherwise; JSON.stringify of a validated binding re-validates to the same digest", async () => {
    const masked = valid(clone(MAIN.binding));
    expect(Object.hasOwn(masked, "masking")).toBe(false);
    expect("masking" in masked).toBe(false);
    const off = valid({ ...clone(MAIN.binding), masking: "off" });
    expect(Object.hasOwn(off, "masking")).toBe(true);
    expect(off.masking).toBe("off");
    expect(Object.isFrozen(off)).toBe(true);
    for (const b of [masked, off]) {
      const again = valid(JSON.parse(JSON.stringify(b)));
      expect(again).toEqual(b);
      expect(await requestDigestHex(again)).toBe(await requestDigestHex(b));
    }
    // the stored form puts masking last, as pp sends it
    expect(Object.keys(JSON.parse(JSON.stringify(off))).at(-1)).toBe("masking");
  });

  it("masking is refused for every value but \"off\"", () => {
    for (const v of ["on", null, true, false, "", "OFF", " off", "off ", 0, 1, [], {}, ["off"]]) {
      expect(validateBinding({ ...clone(MAIN.binding), masking: v }), JSON.stringify(v)).toEqual({ ok: false, code: "invalid_request" });
    }
    // an explicit undefined is a present member that is not "off"
    expect(validateBinding({ ...clone(MAIN.binding), masking: undefined })).toEqual({ ok: false, code: "invalid_request" });
  });

  it("isUnmasked is true only for own masking off; an inherited masking on Object.prototype is ignored", async () => {
    expect(isUnmasked(valid(clone(MAIN.binding)))).toBe(false);
    expect(isUnmasked(valid({ ...clone(MAIN.binding), masking: "off" }))).toBe(true);
    // own members only: a copy keeps the flag, an inherited one never counts, a non-object is masked
    expect(isUnmasked({ ...valid({ ...clone(MAIN.binding), masking: "off" }) })).toBe(true);
    expect(isUnmasked(Object.create({ masking: "off" }) as Binding)).toBe(false);
    expect(isUnmasked({ masking: "on" } as unknown as Binding)).toBe(false);
    expect(isUnmasked(null as unknown as Binding)).toBe(false);
    const proto = Object.prototype as { masking?: unknown };
    try {
      proto.masking = "off";
      const r = validateBinding(clone(MAIN.binding));
      expect(r.ok).toBe(true);
      if (r.ok) {
        expect(Object.hasOwn(r.binding, "masking")).toBe(false);
        expect(isUnmasked(r.binding)).toBe(false);
        expect(await requestDigestHex(r.binding)).toBe(MAIN.requestDigest);
        const d = await buildDeviceDisplay(r.binding, { name: "MacBook", assurance: "tpm" });
        expect(d.ok && !d.display.headline.includes("not masked")).toBe(true);
      }
    } finally {
      delete proto.masking;
    }
  });

  it("reads masking once, so a getter cannot swap it after its check", () => {
    for (let n = 1; n <= 3; n++) {
      for (const [first, later] of [["off", "on"], ["on", "off"]] as const) {
        const raw = clone(MAIN.binding);
        let reads = 0;
        Object.defineProperty(raw, "masking", { enumerable: true, configurable: true, get: () => (reads++ < n ? first : later) });
        const r = validateBinding(raw);
        if (first === "off") {
          expect(r.ok, `off then on after ${n}`).toBe(true);
          if (r.ok) expect(r.binding.masking, `off then on after ${n}`).toBe("off");
        } else {
          expect(r, `on then off after ${n}`).toEqual({ ok: false, code: "invalid_request" });
        }
      }
    }
  });

  it("the same binding with and without masking off gives different requestDigest; masked digests equal the vector values", async () => {
    for (const [maskedName, offName] of TWINS) {
      const m = byName(maskedName);
      const o = byName(offName);
      expect(o.binding.masking, offName).toBe("off");
      const { masking: _, ...stripped } = o.binding;
      expect(stripped, offName).toEqual(m.binding);
      const mb = valid(clone(m.binding));
      const ob = valid(clone(o.binding));
      expect(await requestDigestHex(mb), maskedName).toBe(m.requestDigest);
      expect(await requestDigestHex(ob), offName).toBe(o.requestDigest);
      expect(o.requestDigest).not.toBe(m.requestDigest);
      // the unmasked canonical bytes are the masked bytes followed by LP("masking-off")
      const trailer = "0000000b" + Buffer.from("masking-off").toString("hex");
      expect(hex(canonicalRequestBytes(ob)), offName).toBe(hex(canonicalRequestBytes(mb)) + trailer);
    }
  });
});

describe("intent (PROTOCOL.md §6.1, §6.2 revision 3; plan SR-D1, SR-D2)", () => {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const byName = (name: string): any => RD.cases.find((c: { name: string }) => c.name === name);
  const WITH = "one provider, collected (main scenario), with intent";
  const WITH_OFF = "one provider, collected (main scenario), with intent, masking off (intent before the trailer)";
  const trailer = (s: string) => {
    const b = Buffer.from(s, "utf8");
    return b.length.toString(16).padStart(8, "0") + b.toString("hex");
  };

  it("the intent's canonical bytes are the binding's without it, then LP(\"intent\") ‖ LP(intent), then the masking trailer", async () => {
    const w = byName(WITH);
    const { intent, ...plain } = w.binding;
    expect(plain).toEqual(MAIN.binding);
    const b = valid(clone(w.binding));
    expect(intentOf(b)).toBe(intent);
    expect(hex(canonicalRequestBytes(b))).toBe(hex(canonicalRequestBytes(valid(clone(MAIN.binding)))) + trailer("intent") + trailer(intent));
    expect(await requestDigestHex(b)).toBe(w.requestDigest);
    expect(w.requestDigest).not.toBe(MAIN.requestDigest);

    const o = byName(WITH_OFF);
    const ob = valid(clone(o.binding));
    expect(hex(canonicalRequestBytes(ob))).toBe(hex(canonicalRequestBytes(b)) + trailer("masking-off"));
    expect(await requestDigestHex(ob)).toBe(o.requestDigest);
  });

  it("every case without an intent keeps its revision 1/2 bytes (no intent trailer)", () => {
    let ran = 0;
    for (const c of RD.cases.filter((x: { refused?: boolean; binding: object }) => x.refused !== true && !Object.hasOwn(x.binding, "intent"))) {
      expect(hex(canonicalRequestBytes(valid(clone(c.binding)))).includes(trailer("intent")), c.name).toBe(false);
      ran++;
    }
    expect(ran).toBe(14);
  });

  it("a validated binding keeps intent as an own, frozen member before masking; JSON.stringify of it is the wire text", async () => {
    let ran = 0;
    for (const c of RD.cases.filter((x: { wire?: string; binding: object }) => x.wire !== undefined && Object.hasOwn(x.binding, "intent"))) {
      const b = valid(JSON.parse(c.wire));
      expect(Object.isFrozen(b), c.name).toBe(true);
      expect(Object.hasOwn(b, "intent"), c.name).toBe(true);
      const keys = Object.keys(b);
      expect(keys.indexOf("intent"), c.name).toBe(keys.indexOf("context") + 1);
      expect(JSON.stringify(b), c.name).toBe(c.wire);
      expect(await requestDigestHex(valid(JSON.parse(JSON.stringify(b)))), c.name).toBe(c.requestDigest);
      ran++;
    }
    expect(ran).toBe(3);
  });

  it("the Display and displayDigest of a binding with an intent are those without it (SR-D2)", async () => {
    const w = byName(WITH);
    const device = { name: "MacBook", assurance: "tpm" } as const;
    const a = await buildDeviceDisplay(valid(clone(w.binding)), device);
    const b = await buildDeviceDisplay(valid(clone(MAIN.binding)), device);
    expect(a.ok).toBe(true);
    expect(a).toEqual(b);
  });

  it("an absent intent stays absent; intentOf is undefined", () => {
    const b = valid(clone(MAIN.binding));
    expect(Object.hasOwn(b, "intent")).toBe(false);
    expect("intent" in b).toBe(false);
    expect(intentOf(b)).toBeUndefined();
  });

  it("an intent on a binding without review is still a valid binding (the body rule is the handler's)", () => {
    expect(validateBinding({ ...clone(MAIN.binding), intent: "Deploys the site" }).ok).toBe(true);
  });

  it("the intent is checked with checkIntent: every intent.json refusal is invalid_request, every accept is kept", () => {
    const iv = JSON.parse(readFileSync(join(TESTDATA, "intent.json"), "utf8"));
    let ran = 0;
    for (const c of iv.cases) {
      const r = validateBinding({ ...clone(MAIN.binding), intent: String.fromCharCode(...c.utf16) });
      if (c.accept) expect(r.ok && intentOf(r.binding) === String.fromCharCode(...c.utf16), c.name).toBe(true);
      else expect(r, c.name).toEqual({ ok: false, code: "invalid_request" });
      ran++;
    }
    expect(ran).toBe(iv.cases.length);
    for (const v of [null, undefined, 1, true, [], {}, ["x"]]) {
      expect(validateBinding({ ...clone(MAIN.binding), intent: v }), JSON.stringify(v)).toEqual({ ok: false, code: "invalid_request" });
    }
  });

  it("an inherited intent on Object.prototype is ignored", async () => {
    const proto = Object.prototype as { intent?: unknown };
    try {
      proto.intent = "Deploys the site";
      const r = validateBinding(clone(MAIN.binding));
      expect(r.ok).toBe(true);
      if (r.ok) {
        expect(Object.hasOwn(r.binding, "intent")).toBe(false);
        expect(intentOf(r.binding)).toBeUndefined();
        expect(await requestDigestHex(r.binding)).toBe(MAIN.requestDigest);
      }
      // an invalid inherited one does not refuse either
      proto.intent = "a\nb";
      expect(validateBinding(clone(MAIN.binding)).ok).toBe(true);
    } finally {
      delete proto.intent;
    }
    expect(intentOf(Object.create({ intent: "x" }) as Binding)).toBeUndefined();
    expect(intentOf(null as unknown as Binding)).toBeUndefined();
  });

  it("reads intent once, so a getter cannot swap it after its check", () => {
    for (let n = 1; n <= 3; n++) {
      const raw = clone(MAIN.binding);
      let reads = 0;
      Object.defineProperty(raw, "intent", { enumerable: true, configurable: true, get: () => (reads++ < n ? "Deploys the site" : "a\u202eb") });
      const r = validateBinding(raw);
      expect(r.ok && intentOf(r.binding) === "Deploys the site", `after ${n}`).toBe(true);
    }
  });
});
