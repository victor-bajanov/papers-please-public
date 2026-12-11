// SPDX-License-Identifier: BUSL-1.1
/**
 * P4B-09 (plan D32, D44; PROTOCOL §10.2): the untracked-content state of a
 * device request, read from the `git` entry's `git untracked` fact by the
 * exact grammar, never by substring; and the stored binding of a device
 * approval (the raw binding kept so `release` can validate it again).
 */
import { b64urlEncode, deviceIdOf, validateBinding, type Binding } from "@papers-please/contract";
import { describe, expect, it } from "vitest";
import scriptDigestJson from "../../../../clients/pp/testdata/script-digest.json";
import {
  contextStateOf,
  scriptStateOf,
  deleteDeviceBinding,
  readDeviceBinding,
  storeDeviceBinding,
  sweepDeviceBindings,
} from "../../src/device/binding-state";
import { CONTEXT_STATES, isScriptState, scriptUnboundCount } from "../../src/device/states";
import { isRefusal } from "../../src/util/errors";
import { inUserDo } from "../user/support";

async function point(): Promise<Uint8Array> {
  const kp = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])) as CryptoKeyPair;
  return new Uint8Array((await crypto.subtle.exportKey("raw", kp.publicKey)) as ArrayBuffer);
}

const DIGEST_INPUT = b64urlEncode(new Uint8Array(32).fill(7));

async function rawBinding(context: unknown[]): Promise<Record<string, unknown>> {
  const p = await point();
  return {
    deviceId: await deviceIdOf(p),
    recipientKey: b64urlEncode(await point()),
    cwd: "/home/u/app",
    program: "/usr/bin/wrangler",
    argv: ["wrangler", "deploy"],
    env: [{ name: "TOKEN", ref: "cf-prod", field: "credential" }],
    passEnv: [],
    context,
  };
}

async function bindingWith(context: unknown[]): Promise<Binding> {
  const r = validateBinding(await rawBinding(context));
  if (!r.ok) throw new Error(r.code);
  return r.binding;
}

const git = (untracked: string | null, extra: [string, string][] = []) => ({
  name: "git",
  status: "collected",
  digestInput: DIGEST_INPUT,
  facts: [["git commit", "none"], ["git tree", "clean"], ...(untracked === null ? [] : [["git untracked", untracked]]), ...extra],
});

describe("contextStateOf (D32, PROTOCOL §10.2)", () => {
  it("returns only the five states checkDevicePolicy knows", () => {
    expect(CONTEXT_STATES).toStrictEqual(["none", "bound", "unbound-size", "unbound-special", "unavailable"]);
  });

  it("no git entry is none, whatever other providers say", async () => {
    expect(contextStateOf(await bindingWith([]))).toBe("none");
    const other = { name: "gitx", status: "collected", digestInput: DIGEST_INPUT, facts: [["gitx untracked", "1 file (contents not bound: over 32 MiB)"]] };
    expect(contextStateOf(await bindingWith([other]))).toBe("none");
  });

  it("an unavailable git entry is unavailable", async () => {
    expect(contextStateOf(await bindingWith([{ name: "git", status: "unavailable", reason: "git failed" }]))).toBe("unavailable");
  });

  it("the exact grammar: bound, unbound-size and unbound-special", async () => {
    for (const v of ["0 files", "1 file", "2 files", "1234 files"]) expect(contextStateOf(await bindingWith([git(v)])), v).toBe("bound");
    expect(contextStateOf(await bindingWith([git("3 files (contents not bound: over 32 MiB)")]))).toBe("unbound-size");
    expect(contextStateOf(await bindingWith([git("1 file (contents not bound: over 32 MiB)")]))).toBe("unbound-size");
    expect(contextStateOf(await bindingWith([git("7 files (contents not bound: special or unreadable file)")]))).toBe("unbound-special");
  });

  it("a fact that does not match the grammar exactly is never bound: it is unbound-special (fail closed)", async () => {
    for (const v of [
      "01 files",
      "2 file",
      "-1 files",
      "1 file (contents not bound: over 32 MiB).",
      "1 file (contents not bound: over 64 MiB)",
      "1 file (contents not bound: special)",
      "1 file (contents not bound: over 32 MiB) (contents not bound: over 32 MiB)",
      "1 file bound",
      "x 1 file",
      "many files",
    ]) {
      expect(contextStateOf(await bindingWith([git(v)])), v).toBe("unbound-special");
    }
  });

  it("never matches by substring: the suffix inside another fact or label does not count", async () => {
    const b = await bindingWith([git("1 file", [["git note", "1 file (contents not bound: over 32 MiB)"]])]);
    expect(contextStateOf(b)).toBe("bound");
  });

  it("a collected git entry without a git untracked fact is unbound-special (fail closed)", async () => {
    expect(contextStateOf(await bindingWith([git(null)]))).toBe("unbound-special");
  });

  it("throws invalid_request for a binding validateBinding did not return in this isolate (D44)", async () => {
    const copy = structuredClone(await bindingWith([git("1 file")])) as Binding;
    let thrown: unknown;
    try {
      contextStateOf(copy);
    } catch (e) {
      thrown = e;
    }
    expect(isRefusal(thrown, "invalid_request")).toBe(true);
  });
});

const script = (value: string | null, extra: [string, string][] = []) => ({
  name: "script",
  status: "collected",
  digestInput: DIGEST_INPUT,
  facts: [...(value === null ? [] : [["script files", value]]), ...extra],
});

function refusedInvalid(f: () => unknown): boolean {
  try {
    f();
  } catch (e) {
    return isRefusal(e, "invalid_request");
  }
  return false;
}

describe("scriptStateOf (D65, PROTOCOL §10.3, §16)", () => {
  it("no script entry (a client older than §10.3) is none, whatever other providers say", async () => {
    expect(scriptStateOf(await bindingWith([]))).toBe("none");
    expect(scriptStateOf(await bindingWith([git("1 file")]))).toBe("none");
    const other = { name: "scripts", status: "collected", digestInput: DIGEST_INPUT, facts: [["scripts files", "2 files, program 0123456789ab (1 not bound: unreadable)"]] };
    expect(scriptStateOf(await bindingWith([other]))).toBe("none");
  });

  it("an unavailable script entry is invalid_request (pp never sends one, §10.3)", async () => {
    for (const reason of ["program cannot be read", "program over 256 MiB", "timed out after 2 s", "provider failed"]) {
      const b = await bindingWith([{ name: "script", status: "unavailable", reason }]);
      expect(refusedInvalid(() => scriptStateOf(b)), reason).toBe(true);
    }
  });

  it("the exact grammar: bound, or unbound-<k> with k the files bound by size only", async () => {
    for (const v of ["1 file, program 0123456789ab", "2 files, program b7d6c938d28f", "1234 files, program ffffffffffff"]) {
      expect(scriptStateOf(await bindingWith([script(v)])), v).toBe("bound");
    }
    expect(scriptStateOf(await bindingWith([script("3 files, program b7d6c938d28f (1 not bound: over 256 MiB)")]))).toBe("unbound-1");
    expect(scriptStateOf(await bindingWith([script("3 files, program b7d6c938d28f (1 not bound: unreadable)")]))).toBe("unbound-1");
    expect(scriptStateOf(await bindingWith([script("4 files, program b7d6c938d28f (2 not bound: over 256 MiB, unreadable)")]))).toBe("unbound-2");
    expect(scriptStateOf(await bindingWith([script("40 files, program b7d6c938d28f (39 not bound: unreadable)")]))).toBe("unbound-39");
  });

  it("reads every collected fact of script-digest.json, with k counted from its files' bindings", async () => {
    let ran = 0;
    for (const c of scriptDigestJson.cases) {
      const facts = c.expect.facts as [string, string][];
      expect(facts.length, c.name).toBe(1);
      const k = c.expect.files.filter((f) => f.binding !== "content").length;
      const b = await bindingWith([{ name: "script", status: "collected", digestInput: DIGEST_INPUT, facts }]);
      expect(scriptStateOf(b), c.name).toBe(k === 0 ? "bound" : `unbound-${k}`);
      ran++;
    }
    expect(ran).toBe(10);
    // the refusals are pp's own (exit 65): their unavailable entry never reaches a server, and is refused if it does
    for (const r of scriptDigestJson.refusals) {
      const b = await bindingWith([{ name: "script", status: "unavailable", reason: r.reason }]);
      expect(refusedInvalid(() => scriptStateOf(b)), r.name).toBe(true);
      ran++;
    }
    expect(ran).toBe(scriptDigestJson.cases.length + scriptDigestJson.refusals.length);
  });

  it("a collected entry whose fact does not match the grammar exactly is invalid_request, never bound", async () => {
    for (const v of [
      "0 files, program 0123456789ab",
      "01 files, program 0123456789ab",
      "2 file, program 0123456789ab",
      "2 files, program 0123456789AB",
      "2 files, program 0123456789a",
      "2 files, program 0123456789abc",
      "2 files program 0123456789ab",
      "2 files, program 0123456789ab (1 not bound: unreadable).",
      "2 files, program 0123456789ab (0 not bound: unreadable)",
      "2 files, program 0123456789ab (01 not bound: unreadable)",
      "2 files, program 0123456789ab (1 not bound: over 32 MiB)",
      "2 files, program 0123456789ab (1 not bound: unreadable, over 256 MiB)",
      "2 files, program 0123456789ab (1 not bound: unreadable) (1 not bound: unreadable)",
      "2 files, program 0123456789ab (1 not bound)",
      "x 2 files, program 0123456789ab",
      "2 files",
    ]) {
      const b = await bindingWith([script(v)]);
      expect(refusedInvalid(() => scriptStateOf(b)), v).toBe(true);
    }
  });

  it("a fact that cannot be true is invalid_request: the program is always bound, both reasons need two files", async () => {
    for (const v of [
      "1 file, program 0123456789ab (1 not bound: unreadable)",
      "2 files, program 0123456789ab (2 not bound: unreadable)",
      "3 files, program 0123456789ab (1 not bound: over 256 MiB, unreadable)",
      "99999999999999999999 files, program 0123456789ab (1 not bound: unreadable)",
    ]) {
      const b = await bindingWith([script(v)]);
      expect(refusedInvalid(() => scriptStateOf(b)), v).toBe(true);
    }
  });

  it("a collected script entry without exactly the one script files fact is invalid_request", async () => {
    for (const ctx of [
      script(null),
      script("2 files, program 0123456789ab", [["script note", "x"]]),
      script(null, [["script file", "2 files, program 0123456789ab"]]),
    ]) {
      const b = await bindingWith([ctx]);
      expect(refusedInvalid(() => scriptStateOf(b)), JSON.stringify(ctx.facts)).toBe(true);
    }
  });

  it("never matches by substring: the suffix in another provider's fact does not count", async () => {
    const b = await bindingWith([git("1 file", [["git note", "2 files, program 0123456789ab (1 not bound: unreadable)"]]), script("2 files, program 0123456789ab")]);
    expect(scriptStateOf(b)).toBe("bound");
  });

  it("throws invalid_request for a binding validateBinding did not return in this isolate (D44)", async () => {
    const copy = structuredClone(await bindingWith([script("1 file, program 0123456789ab")])) as Binding;
    expect(refusedInvalid(() => scriptStateOf(copy))).toBe(true);
  });

  it("isScriptState and scriptUnboundCount: none, bound and unbound-<k>, k a positive decimal", () => {
    for (const s of ["none", "bound", "unbound-1", "unbound-12", "unbound-123456789"]) expect(isScriptState(s), s).toBe(true);
    for (const s of ["", "unbound", "unbound-0", "unbound-01", "unbound-1x", "unbound--1", "unbound-1234567890", "unbound-size", "Bound", 1, null, undefined]) {
      expect(isScriptState(s), String(s)).toBe(false);
    }
    expect(scriptUnboundCount("none")).toBe(0);
    expect(scriptUnboundCount("bound")).toBe(0);
    expect(scriptUnboundCount("unbound-1")).toBe(1);
    expect(scriptUnboundCount("unbound-37")).toBe(37);
  });
});

describe("the stored binding of a device approval", () => {
  const ID = "AAAAAAAAAAAAAAAAAAAAAA";
  const ID2 = "BBBBBBBBBBBBBBBBBBBBBA";

  it("stores the validated binding as JSON and reads back a raw value that validates to the same binding", async () => {
    const b = await bindingWith([git("1 file")]);
    await inUserDo((s) => {
      storeDeviceBinding(s.storage.sql, ID, b);
      const raw = readDeviceBinding(s.storage.sql, ID);
      expect(raw).toStrictEqual(JSON.parse(JSON.stringify(b)));
      const again = validateBinding(raw);
      expect(again.ok).toBe(true);
      expect(readDeviceBinding(s.storage.sql, ID2)).toBeNull();
    });
  });

  it("refuses a binding not validated in this isolate and a malformed id", async () => {
    const b = await bindingWith([]);
    await inUserDo((s) => {
      for (const f of [() => storeDeviceBinding(s.storage.sql, ID, structuredClone(b) as Binding), () => storeDeviceBinding(s.storage.sql, "short", b)]) {
        let thrown: unknown;
        try {
          f();
        } catch (e) {
          thrown = e;
        }
        expect(isRefusal(thrown, "invalid_request")).toBe(true);
      }
      expect(readDeviceBinding(s.storage.sql, ID)).toBeNull();
    });
  });

  it("delete removes one row; the sweep removes rows whose approval is gone or ended without approval", async () => {
    const b = await bindingWith([]);
    await inUserDo((s) => {
      const sql = s.storage.sql;
      storeDeviceBinding(sql, ID, b);
      storeDeviceBinding(sql, ID2, b);
      deleteDeviceBinding(sql, ID);
      expect(readDeviceBinding(sql, ID)).toBeNull();
      // no approval row for ID2 at all: the sweep drops it
      expect(sweepDeviceBindings(sql)).toBe(1);
      expect(readDeviceBinding(sql, ID2)).toBeNull();
    });
  });
});
