// SPDX-License-Identifier: BUSL-1.1
import { env } from "cloudflare:test";
import { describe, expect, expectTypeOf, it } from "vitest";
import type { GrantVerifierApi } from "@papers-please/contract";
import { ADAPTER_KINDS, adapterFor as registryEntry } from "../src/adapters/registry";
import { secretNameFor } from "../src/adapters/onepassword-connect/auth";
import type { Transport } from "../src/adapters/onepassword-connect/transport";
import { SLOT } from "../src/config/shared";
import { adapterPort, slotSecretPort } from "../src/consumer/adapter-port";
import { parseDeviceRelease } from "../src/device/config";
import { credentialSecret, RELEASE_KEY_SECRET, releaseKeySecret, type ConnectBinding, type ConnectTransport, type Env } from "../src/env";

describe("env", () => {
  it("Env carries VERIFIER, an optional CONNECT and the four vars", () => {
    expectTypeOf<Env["VERIFIER"]>().toMatchTypeOf<GrantVerifierApi>();
    expectTypeOf<Env["CONNECT"]>().toEqualTypeOf<ConnectBinding | undefined>();
    expectTypeOf<Env["DEPLOYMENT_NAME"]>().toEqualTypeOf<string>();
    expectTypeOf<Env["CONSUMERS"]>().toEqualTypeOf<string>();
    expectTypeOf<Env["SCOPES"]>().toEqualTypeOf<string>();
    expectTypeOf<Env["ISOLATION_POLICY"]>().toEqualTypeOf<string>();
  });

  it("CONNECT is a transport or a namespace of ready-able stubs, structurally (C2): a Fetcher and the adapter's Transport fit", () => {
    expectTypeOf<ConnectTransport>().toEqualTypeOf<Transport>();
    expectTypeOf<Fetcher>().toMatchTypeOf<ConnectBinding>();
    expectTypeOf<{ getByName(name: string): Transport & { ready(): Promise<"warm" | "cold"> } }>().toMatchTypeOf<ConnectBinding>();
    expectTypeOf<{ getByName(name: string): Transport }>().not.toMatchTypeOf<ConnectBinding>();
  });

  it("Env carries the optional DEVICE_RELEASE and DEVICE_SCOPES vars (P4B-05, D45: absent is \"{}\")", () => {
    expectTypeOf<Env["DEVICE_RELEASE"]>().toEqualTypeOf<string | undefined>();
    expectTypeOf<Env["DEVICE_SCOPES"]>().toEqualTypeOf<string | undefined>();
  });

  it("credentialSecret refuses DEVICE_RELEASE and DEVICE_SCOPES as secret names", () => {
    for (const name of ["DEVICE_RELEASE", "DEVICE_SCOPES"]) {
      expect(credentialSecret({ [name]: "x-value-long-enough" }, name), name).toBeUndefined();
    }
  });

  it("credentialSecret never answers for a release-signing key (PP_RELEASE_KEY_*), so it can never be fetched as an upstream credential", () => {
    for (const name of ["PP_RELEASE_KEY_DEV", "PP_RELEASE_KEY_ACME", "PP_RELEASE_KEY_", "PP_RELEASE_KEY_X_Y_1"]) {
      expect(credentialSecret({ [name]: '{"kty":"EC","d":"secret"}' }, name), name).toBeUndefined();
    }
    // a near miss is still an ordinary secret name
    expect(credentialSecret({ PP_RELEASE_KEYS: "v" }, "PP_RELEASE_KEYS")).toBe("v");
  });

  it("releaseKeySecret reads only PP_RELEASE_KEY_[A-Z0-9_]{1,32}: no exported reader returns both an upstream credential and a release key", () => {
    expect(releaseKeySecret({ PP_RELEASE_KEY_DEV: "k" }, "PP_RELEASE_KEY_DEV")).toBe("k");
    expect(releaseKeySecret({ OP_TOKEN_A: "t" }, "OP_TOKEN_A")).toBeUndefined();
    for (const name of ["PP_RELEASE_KEY_", "PP_RELEASE_KEY_" + "A".repeat(33), "PP_RELEASE_KEY_a", "PP_RELEASE_KEYS", "DEVICE_RELEASE", "SCOPES", "TOKEN_X"]) {
      expect(releaseKeySecret({ [name]: "v" }, name), name).toBeUndefined();
    }
    for (const name of ["OP_TOKEN_A", "PP_RELEASE_KEY_DEV"]) {
      const e = { [name]: "v" };
      expect(credentialSecret(e, name) !== undefined && releaseKeySecret(e, name) !== undefined, name).toBe(false);
    }
    // the same own-data-property rules as credentialSecret
    let reads = 0;
    const accessor = {};
    Object.defineProperty(accessor, "PP_RELEASE_KEY_DEV", { get: () => (reads++, "k"), enumerable: true });
    expect(releaseKeySecret(accessor, "PP_RELEASE_KEY_DEV")).toBeUndefined();
    expect(reads).toBe(0);
    expect(releaseKeySecret(Object.create({ PP_RELEASE_KEY_DEV: "k" }) as object, "PP_RELEASE_KEY_DEV")).toBeUndefined();
    expect(releaseKeySecret({ PP_RELEASE_KEY_DEV: "" }, "PP_RELEASE_KEY_DEV")).toBeUndefined();
    expect(releaseKeySecret(null as unknown as object, "PP_RELEASE_KEY_DEV")).toBeUndefined();
  });

  it("env.ts exports exactly two secret readers", async () => {
    const mod = await import("../src/env");
    expect(Object.keys(mod).filter((k) => typeof (mod as Record<string, unknown>)[k] === "function").sort()).toEqual(["credentialSecret", "releaseKeySecret"]);
  });

  it("credentialSecret reads an own string binding of the Worker env by name", () => {
    expect(credentialSecret(env, "OP_TOKEN_A")).toBe(env.OP_TOKEN_A);
    expect(credentialSecret(env, "OP_TOKEN_B")).toBe(env.OP_TOKEN_B);
    expect(credentialSecret(env, "OP_TOKEN_ZZ")).toBeUndefined();
  });

  it("credentialSecret never answers for a non-secret binding, an inherited name or an accessor", () => {
    for (const name of ["DEPLOYMENT_NAME", "CONSUMERS", "SCOPES", "ISOLATION_POLICY", "VERIFIER", "CONNECT", "CONNECT_SLEEP_MS"]) {
      expect(credentialSecret({ [name]: "x-value-long-enough" }, name), name).toBeUndefined();
    }
    for (const name of ["toString", "constructor", "__proto__", "hasOwnProperty"]) {
      expect(credentialSecret({}, name), name).toBeUndefined();
    }
    const inherited = Object.create({ TOKEN_X: "inherited" }) as object;
    expect(credentialSecret(inherited, "TOKEN_X")).toBeUndefined();
    let reads = 0;
    const accessor = {};
    Object.defineProperty(accessor, "TOKEN_X", { get: () => (reads++, "from-getter"), enumerable: true });
    expect(credentialSecret(accessor, "TOKEN_X")).toBeUndefined();
    expect(reads).toBe(0);
  });

  it("credentialSecret refuses a malformed name, a non-string or empty value", () => {
    const e = { TOKEN_X: "value", EMPTY: "", NUM: 1, OBJ: { a: 1 } };
    expect(credentialSecret(e, "TOKEN_X")).toBe("value");
    for (const name of ["", "token_x", "TOKEN X", "1TOKEN", "TOKEN-X", `T${"X".repeat(64)}`, 1 as unknown as string]) {
      expect(credentialSecret({ [String(name)]: "v" }, name), String(name)).toBeUndefined();
    }
    expect(credentialSecret(e, "EMPTY")).toBeUndefined();
    expect(credentialSecret(e, "NUM")).toBeUndefined();
    expect(credentialSecret(e, "OBJ")).toBeUndefined();
    expect(credentialSecret(null as unknown as object, "TOKEN_X")).toBeUndefined();
  });

  describe("no slot name and no release key name can read OP_SESSION through credentialSecret or releaseKeySecret (C11, N6)", () => {
    const SESSION = "container-session-value-not-a-token";
    const ENV = { OP_SESSION: SESSION, CONSUMERS: "{}" };
    const ALNUM = "abcdefghijklmnopqrstuvwxyz0123456789";
    const ADVERSARIAL_SLOTS = [
      "session", "SESSION", "op_session", "OP_SESSION", "_session", "s", "", " ", "session ", "session\n", "a".repeat(17),
      "../session", "a/../../OP_SESSION", "ſession", "sessıon", "\u0000session", "session​", "__proto__", "constructor", "toString",
      "u1", "a", "z9", "0".repeat(16), "zzzzzzzzzzzzzzzz",
    ];

    /** Every slot of length 1 and 2, then a fixed pseudo-random walk over lengths 3..16. */
    function* slotsOfTheGrammar(): Generator<string> {
      for (const a of ALNUM) {
        yield a;
        for (const b of ALNUM) yield a + b;
      }
      let x = 0x9e3779b9;
      for (let i = 0; i < 2000; i++) {
        x = (Math.imul(x ^ (x >>> 15), 0x2c1b3c6d) + i) >>> 0;
        const len = 3 + (x % 14);
        let s = "";
        for (let j = 0; j < len; j++) {
          x = (Math.imul(x ^ (x >>> 13), 0x297a2d39) + j) >>> 0;
          s += ALNUM[x % ALNUM.length];
        }
        yield s;
      }
    }

    it("the slot grammar and the release key grammar are the ones this property walks", () => {
      expect(SLOT.source).toBe("^[a-z0-9]{1,16}$");
      expect(RELEASE_KEY_SECRET.source).toBe("^PP_RELEASE_KEY_[A-Z0-9_]{1,32}$");
    });

    it("the walk covers every registered adapter kind", () => {
      expect(ADAPTER_KINDS.length).toBeGreaterThan(0);
      for (const kind of ADAPTER_KINDS) expect(registryEntry(kind), kind).toBeDefined();
    });

    /** The name `kind`'s entry derives for `slot`, or undefined when it refuses the slot. */
    const derived = (kind: string, slot: string): string | undefined => {
      try {
        return registryEntry(kind)!.secretNameFor(slot);
      } catch {
        return undefined;
      }
    };

    it("every slot of the grammar, for every adapter kind, derives a name that is not OP_SESSION, and its port never answers with the session value", () => {
      for (const kind of ADAPTER_KINDS) {
        const entry = registryEntry(kind)!;
        let n = 0;
        for (const slot of slotsOfTheGrammar()) {
          expect(SLOT.test(slot), slot).toBe(true);
          const name = derived(kind, slot);
          expect(name, `${kind} ${slot}`).not.toBe("OP_SESSION");
          // the Connect adapter's grammar, exactly
          if (kind === "onepassword-connect") {
            expect(name, slot).toBe(secretNameFor(slot));
            expect(name, slot).toBe("OP_TOKEN_" + slot.toUpperCase());
            expect(name, slot).toMatch(/^OP_TOKEN_[A-Z0-9]{1,16}$/);
          }
          const port = slotSecretPort(ENV, entry, slot);
          if (name !== undefined) expect(port(name), `${kind} ${slot}`).toBeUndefined();
          expect(port("OP_SESSION"), `${kind} ${slot}`).toBeUndefined();
          n++;
        }
        expect(n, kind).toBe(36 + 36 * 36 + 2000);
      }
    });

    it("an adversarial slot name, for every adapter kind, either is refused or derives a name that is not OP_SESSION, and no port or adapter reaches the session value", async () => {
      const seen: string[] = [];
      const CONNECT = { fetch: async (r: Request) => (seen.push(r.headers.get("authorization") ?? ""), new Response("[]", { headers: { "content-type": "application/json" } })) };
      for (const kind of ADAPTER_KINDS) {
        const entry = registryEntry(kind)!;
        for (const slot of ADVERSARIAL_SLOTS) {
          const name = derived(kind, slot);
          expect(name, `${kind} ${JSON.stringify(slot)}`).not.toBe("OP_SESSION");
          if (kind === "onepassword-connect" && name !== undefined) expect(name, JSON.stringify(slot)).toMatch(/^OP_TOKEN_[A-Z0-9]{1,16}$/);
          const port = slotSecretPort(ENV, entry, slot);
          for (const asked of ["OP_SESSION", name ?? "", "OP_TOKEN_SESSION", slot, slot.toUpperCase()]) expect(port(asked), `${kind} ${JSON.stringify(slot)} asks ${asked}`).toBeUndefined();
          const scope = { tenant: "acme", userId: "alice", credentialSlot: slot, container: { endpoint: "https://connect.internal", namespace: "pptestvaultalice0000000000" } };
          expect(adapterPort({ ...ENV, CONNECT })(kind, scope), `${kind} ${JSON.stringify(slot)}`).toBeUndefined();
        }
      }
      expect(seen).toEqual([]);
    });

    it("no release key name, whatever DEVICE_RELEASE.keySecret says, reads the session value", () => {
      const KEY_SECRETS = [
        "OP_SESSION", "op_session", "PP_RELEASE_KEY_", "PP_RELEASE_KEY_OP_SESSION", "PP_RELEASE_KEY_/../OP_SESSION", "PP_RELEASE_KEY_ OP_SESSION",
        "PP_RELEASE_KEY_DEV\nOP_SESSION", "PP_RELEASE_KEY_" + "S".repeat(33), "pp_release_key_dev", "PP_RELEASE_KEY_ſESSION", " OP_SESSION", "OP_SESSION ",
        "PP_RELEASE_KEY_DEV", "PP_RELEASE_KEY_SESSION",
      ];
      for (const keySecret of KEY_SECRETS) {
        expect(releaseKeySecret(ENV, keySecret), JSON.stringify(keySecret)).toBeUndefined();
        if (RELEASE_KEY_SECRET.test(keySecret)) expect(keySecret.startsWith("PP_RELEASE_KEY_"), keySecret).toBe(true);
        // credentialSecret never answers for a release key name either
        if (keySecret.startsWith("PP_RELEASE_KEY_")) expect(credentialSecret(ENV, keySecret), keySecret).toBeUndefined();
        // a DEVICE_RELEASE that names it as its key is refused or names a PP_RELEASE_KEY_ secret
        const parsed = parseDeviceRelease(JSON.stringify({ acme: { host: "pp.example.com", keySecret, serverKeyId: "pps_PxDiCqUOOjoNgfsTI7ypO6QhPDWUk5Pt2EiOhWUUOmY" } }));
        if (keySecret === "PP_RELEASE_KEY_DEV") expect(parsed).not.toBeNull();
        const names = parsed === null ? [] : [...parsed.values()].map((e) => e.keySecret);
        for (const k of names) expect(k.startsWith("PP_RELEASE_KEY_"), k).toBe(true);
      }
    });
  });
});
