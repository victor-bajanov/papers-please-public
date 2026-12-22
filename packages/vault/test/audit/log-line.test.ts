// SPDX-License-Identifier: BUSL-1.1
import { afterEach, describe, expect, it, vi } from "vitest";
import { AUDIT_EVENTS, AUDIT_KEYS, auditLine, formatAuditLine, type AuditCode, type AuditEntry } from "../../src/audit/log-line";
import { approvalRef as ref12, concat, DEVICE_HTTP_ERRORS, hex, lp, opt, sha256 } from "@papers-please/contract";

const ENV = { DEPLOYMENT_NAME: "vault-test" };
const FP_KEY = "SHA256:0TP2/QsQzEva/tSUSIz/taPt9WxbuYovIXiS3Zg75e0";
const FP_HOST = "SHA256:seNqvwws93SKSwooKglhN6y+ftqxnsAhffyl5KQcu48";

/** SB25: the first 16 hex of SHA-256 over `LP(root) ‖ OPT(origin)`. */
async function repoRefOf(root: string, origin?: string): Promise<string> {
  return hex(await sha256(concat(lp(root), opt(origin)))).slice(0, 16);
}

function parse(line: string): Record<string, unknown> {
  expect(line.startsWith("AUDIT {")).toBe(true);
  return JSON.parse(line.slice("AUDIT ".length)) as Record<string, unknown>;
}

describe("audit/log-line (V2, plan section 5 vault audit)", () => {
  afterEach(() => vi.restoreAllMocks());

  it("the events are the five of plan section 5 plus vault.device-release (phase 4b P4B-08), vault.release-set (RS-11) and vault.device-sign (ssh-agent SB25)", () => {
    expect([...AUDIT_EVENTS]).toEqual(["vault.hello", "vault.list", "vault.release", "config.invalid", "consumer.registry-mismatch", "vault.device-release", "vault.release-set", "vault.device-sign"]);
  });

  it("only the allowed keys appear; a value-shaped extra key is a type error (ts-expect-error) and dropped at run time", async () => {
    const entry: AuditEntry = {
      event: "vault.release",
      consumer: "browser-test",
      principal: "alice@example.com",
      sessionRef: "0123456789abcdef",
      grantId: "AAAAAAAAAAAAAAAAAAAAAA",
      ref: "item-1",
      host: "example.com",
      tenant: "acme",
      deviceId: "ppd_76qBQ2XleSQ6hSoFpM8SJjTFUgWt4_zeO0BEtaT1r0w",
      approvalId: "s4sjL-9Cycp7mqG-tLJbtQ",
      setRef: "a".repeat(64),
      site: "example.com",
      code: "ok",
      count: 2,
      ms: 37,
      connect: "cold",
      readyMs: 4210,
      keyFingerprint: FP_KEY,
      algorithm: "ssh-ed25519",
      purpose: "sshsig",
      hostKeyRef: FP_HOST,
      hops: 1,
      namespace: "git",
      repo: { root: "/home/ada/src/repo" },
    };
    const out = parse(await formatAuditLine(ENV, entry));
    expect(Object.keys(out).sort()).toEqual([...AUDIT_KEYS].sort());
    expect(out).toEqual({
      deployment: "vault-test",
      event: "vault.release",
      consumer: "browser-test",
      principalRef: await ref12("alice@example.com"),
      sessionRef: await ref12("0123456789abcdef"),
      grantRef: await ref12("AAAAAAAAAAAAAAAAAAAAAA"),
      entryRef: await ref12("item-1"),
      hostRef: await ref12("example.com"),
      tenant: "acme",
      deviceRef: await ref12("ppd_76qBQ2XleSQ6hSoFpM8SJjTFUgWt4_zeO0BEtaT1r0w"),
      approvalRef: await ref12("s4sjL-9Cycp7mqG-tLJbtQ"),
      setRef: await ref12("a".repeat(64)),
      siteRef: await ref12("example.com"),
      code: "ok",
      count: 2,
      ms: 37,
      connect: "cold",
      readyMs: 4210,
      keyFingerprint: FP_KEY,
      algorithm: "ssh-ed25519",
      purpose: "sshsig",
      hostKeyRef: FP_HOST,
      hops: 1,
      namespace: "git",
      repoRef: await repoRefOf("/home/ada/src/repo"),
    });

    const leaky = {
      event: "vault.release",
      // @ts-expect-error a value is not an audit field
      value: "hunter2-super-secret",
    } satisfies AuditEntry;
    const line = await formatAuditLine(ENV, leaky);
    expect(line).not.toContain("hunter2");
    expect(Object.keys(parse(line)).sort()).toEqual(["deployment", "event"]);

    // Other value-shaped keys a caller might try: none reaches the line.
    const smuggled = { event: "vault.list", fields: [{ name: "password", value: "pw-12345678" }], label: "Bank", token: "tok-abcdef", locators: [{ host: "bank.example" }] };
    const line2 = await formatAuditLine(ENV, smuggled as unknown as AuditEntry);
    for (const s of ["pw-12345678", "password", "Bank", "tok-abcdef", "bank.example"]) expect(line2).not.toContain(s);
  });

  it("principal, session, grant, entry and host are written only as 12-hex refs, never in clear", async () => {
    const out = parse(
      await formatAuditLine(ENV, { event: "vault.list", principal: "alice@example.com", ref: "item-1", host: "bank.example.com", sessionRef: "fedcba9876543210", grantId: "g".repeat(22) }),
    );
    for (const k of ["principalRef", "sessionRef", "grantRef", "entryRef", "hostRef"]) expect(out[k], k).toMatch(/^[0-9a-f]{12}$/);
    const raw = JSON.stringify(out);
    for (const s of ["alice", "item-1", "bank.example", "fedcba9876543210", "ggggg"]) expect(raw).not.toContain(s);
  });

  it("refs are 12 hex", async () => {
    expect(await ref12("x")).toMatch(/^[0-9a-f]{12}$/);
    const out = parse(await formatAuditLine(ENV, { event: "vault.hello", principal: " \u0000" }));
    expect(out.principalRef).toMatch(/^[0-9a-f]{12}$/);
  });

  it("U+2028, U+2029 and controls are escaped", async () => {
    const line = await formatAuditLine({ DEPLOYMENT_NAME: "vault x y\u0000z\u0085‮\n" }, { event: "vault.hello" });
    for (const c of [" ", " ", "\u0000", "\u0085", "‮", "\n"]) expect(line.includes(c), JSON.stringify(c)).toBe(false);
    expect(line).toContain("\\u2028");
    expect(line).toContain("\\u2029");
    expect(line).toContain("\\u0000");
    expect(line).toContain("\\u0085");
    expect(line).toContain("\\u202e");
    expect(parse(line).deployment).toBe("vault x y\u0000z\u0085‮\n");
  });

  it("code is a closed set: an unknown code is dropped", async () => {
    for (const code of ["ok", "no_grant", "not_found", "locator_mismatch", "entry_inactive", "too_short", "unavailable", "too_many_live_hosts", "invalid_request", "registry_mismatch", "contract_mismatch"]) {
      expect(parse(await formatAuditLine(ENV, { event: "vault.release", code: code as AuditCode })).code).toBe(code);
    }
    const out = parse(await formatAuditLine(ENV, { event: "vault.release", code: "hunter2" as unknown as AuditCode }));
    expect(out).not.toHaveProperty("code");
  });

  it("an unknown event becomes 'unknown'; a malformed consumer, count or ms is dropped", async () => {
    const out = parse(
      await formatAuditLine(ENV, {
        event: "vault.leak" as unknown as AuditEntry["event"],
        consumer: "Not A Name: secret" as string,
        count: Number.NaN,
        ms: "12" as unknown as number,
      }),
    );
    expect(out).toEqual({ deployment: "vault-test", event: "unknown" });
    expect(parse(await formatAuditLine(ENV, { event: "vault.list", count: -1, ms: 1.6 }))).toEqual({ deployment: "vault-test", event: "vault.list", ms: 2 });
  });

  it("formatting never throws on garbage", async () => {
    for (const bad of [null, undefined, 1, "x", [], { event: 1 }]) {
      const out = parse(await formatAuditLine(ENV, bad as unknown as AuditEntry));
      expect(out.event).toBe("unknown");
    }
    expect(parse(await formatAuditLine({} as typeof ENV, { event: "vault.hello" })).deployment).toBe("unknown");
  });

  it("vault.device-release carries tenant, deviceRef, approvalRef, code, count and ms only, the ids as 12-hex refs", async () => {
    const deviceId = "ppd_76qBQ2XleSQ6hSoFpM8SJjTFUgWt4_zeO0BEtaT1r0w";
    const approvalId = "s4sjL-9Cycp7mqG-tLJbtQ";
    const out = parse(await formatAuditLine(ENV, { event: "vault.device-release", tenant: "acme", deviceId, approvalId, code: "ok", count: 2, ms: 12 }));
    expect(out).toEqual({
      deployment: "vault-test",
      event: "vault.device-release",
      tenant: "acme",
      deviceRef: await ref12(deviceId),
      approvalRef: await ref12(approvalId),
      code: "ok",
      count: 2,
      ms: 12,
    });
    const raw = JSON.stringify(out);
    for (const s of [deviceId, approvalId, "76qBQ2Xle", "s4sjL"]) expect(raw).not.toContain(s);
  });

  it("a tenant that is not a tenant slug is dropped", async () => {
    for (const tenant of ["ACME", "acme corp", "a".repeat(80), "x\u0000", 1, null]) {
      const out = parse(await formatAuditLine(ENV, { event: "vault.device-release", tenant: tenant as string }));
      expect(out, String(tenant)).not.toHaveProperty("tenant");
    }
  });

  it("the device release codes and HTTP refusal names are accepted codes; anything else is dropped", async () => {
    for (const code of ["policy", "unauthorized", "revoked", "method_not_allowed", "too_large", "rate_limited", "invalid_request", "no_grant", "not_found", "entry_inactive", "too_short", "unavailable"]) {
      expect(parse(await formatAuditLine(ENV, { event: "vault.device-release", code: code as AuditCode })).code, code).toBe(code);
    }
    expect(parse(await formatAuditLine(ENV, { event: "vault.device-release", code: "stale" as AuditCode }))).not.toHaveProperty("code");
  });

  it("the PROTOCOL.md 13.9 HTTP error names are pinned here, not only through the contract: a contract addition turns this red (S13-d)", async () => {
    const names = Object.keys(DEVICE_HTTP_ERRORS);
    expect(names).toEqual(["invalid_request", "unauthorized", "revoked", "not_found", "method_not_allowed", "too_large", "rate_limited", "unavailable"]);
    for (const code of names) {
      expect(code, code).toMatch(/^[a-z_]+$/);
      expect(parse(await formatAuditLine(ENV, { event: "vault.device-release", code: code as AuditCode })).code, code).toBe(code);
    }
    for (const code of ["stale", "teapot", "Unavailable", "__proto__", "constructor", "toString"]) {
      expect(parse(await formatAuditLine(ENV, { event: "vault.device-release", code: code as AuditCode })), code).not.toHaveProperty("code");
    }
  });

  it("vault.release-set carries the set ref and the site only as 12-hex refs, with the host count and the code (RS27)", async () => {
    const setRef = "0123456789abcdef".repeat(4);
    const out = parse(await formatAuditLine(ENV, { event: "vault.release-set", consumer: "browser-test", setRef, site: "bank.example.com", count: 3, code: "too_many_live_hosts" }));
    expect(out).toEqual({
      deployment: "vault-test",
      event: "vault.release-set",
      consumer: "browser-test",
      setRef: await ref12(setRef),
      siteRef: await ref12("bank.example.com"),
      code: "too_many_live_hosts",
      count: 3,
    });
    expect(out.setRef).not.toBe(setRef.slice(0, 12));
    const raw = JSON.stringify(out);
    for (const s of ["bank.example", "0123456789abcdef0123"]) expect(raw).not.toContain(s);
  });

  it("auditLine writes the formatted line once with console.log", async () => {
    const log = vi.spyOn(console, "log").mockImplementation(() => {});
    await auditLine(ENV, { event: "config.invalid" });
    expect(log).toHaveBeenCalledTimes(1);
    expect(log.mock.calls[0]).toEqual(['AUDIT {"deployment":"vault-test","event":"config.invalid"}']);
  });

  it("connect and readyMs are written only with their allowed values", async () => {
    for (const event of ["vault.list", "vault.release", "vault.device-release"] as const) {
      for (const connect of ["warm", "cold", "timeout"] as const) {
        for (const readyMs of [0, 1, 4210, 6500, 59_999]) {
          expect(parse(await formatAuditLine(ENV, { event, connect, readyMs })), `${event} ${connect} ${readyMs}`).toEqual({ deployment: "vault-test", event, connect, readyMs });
        }
      }
    }
    const badConnect: unknown[] = ["WARM", "Warm", "hot", "", " warm", "warm ", "timeout\n", "cold\u0000", 1, true, null, ["warm"], { warm: 1 }, "hunter2-super-secret"];
    for (const connect of badConnect) {
      const line = await formatAuditLine(ENV, { event: "vault.list", connect } as unknown as AuditEntry);
      expect(parse(line), JSON.stringify(connect)).toEqual({ deployment: "vault-test", event: "vault.list" });
      expect(line).not.toContain("hunter2");
    }
    const badReadyMs: unknown[] = [-1, -0.5, 1.5, 60_000, 60_001, 1e9, Number.NaN, Number.POSITIVE_INFINITY, "12", null, true, [1], { ms: 1 }, 2 ** 53];
    for (const readyMs of badReadyMs) {
      expect(parse(await formatAuditLine(ENV, { event: "vault.release", readyMs } as unknown as AuditEntry)), String(readyMs)).toEqual({ deployment: "vault-test", event: "vault.release" });
    }
    // -0 is a non-negative integer and is written as 0
    expect(parse(await formatAuditLine(ENV, { event: "vault.release", readyMs: -0 })).readyMs).toBe(0);
  });

  it("no other new key is accepted", async () => {
    expect([...AUDIT_KEYS]).toEqual([
      "deployment",
      "event",
      "consumer",
      "principalRef",
      "sessionRef",
      "grantRef",
      "entryRef",
      "hostRef",
      "tenant",
      "deviceRef",
      "approvalRef",
      "setRef",
      "siteRef",
      "code",
      "count",
      "ms",
      "connect",
      "readyMs",
      "keyFingerprint",
      "algorithm",
      "purpose",
      "hostKeyRef",
      "hops",
      "namespace",
      "repoRef",
    ]);
    const extra = { event: "vault.release", connect: "warm", readyMs: 5, connectMs: 9, ready: "warm", readiness: "cold", container: "connect-secret", retry: 1, retried: true, instance: "connect", status: "starting", error: "boom-text" };
    const line = await formatAuditLine(ENV, extra as unknown as AuditEntry);
    expect(parse(line)).toEqual({ deployment: "vault-test", event: "vault.release", connect: "warm", readyMs: 5 });
    for (const s of ["connect-secret", "boom-text", "starting"]) expect(line).not.toContain(s);
  });

  it("vault.device-sign (SB25) for a login: tenant, refs, the key's fingerprint, algorithm, purpose, the destination's fingerprint and the hop count, code, ms and readiness", async () => {
    const deviceId = "ppd_76qBQ2XleSQ6hSoFpM8SJjTFUgWt4_zeO0BEtaT1r0w";
    const approvalId = "s4sjL-9Cycp7mqG-tLJbtQ";
    const entry: AuditEntry = { event: "vault.device-sign", tenant: "acme", deviceId, approvalId, ref: "ssh-key", keyFingerprint: FP_KEY, algorithm: "ssh-mldsa44-ed25519", purpose: "login", hostKeyRef: FP_HOST, hops: 2, code: "ok", ms: 41, connect: "warm", readyMs: 3 };
    const out = parse(await formatAuditLine(ENV, entry));
    expect(out).toEqual({
      deployment: "vault-test",
      event: "vault.device-sign",
      tenant: "acme",
      deviceRef: await ref12(deviceId),
      approvalRef: await ref12(approvalId),
      entryRef: await ref12("ssh-key"),
      keyFingerprint: FP_KEY,
      algorithm: "ssh-mldsa44-ed25519",
      purpose: "login",
      hostKeyRef: FP_HOST,
      hops: 2,
      code: "ok",
      ms: 41,
      connect: "warm",
      readyMs: 3,
    });
  });

  it("vault.device-sign for an sshsig: the namespace and the repo only as repoRef (16 hex of SHA-256 over LP(root) ‖ OPT(origin)), never the path or the origin", async () => {
    const root = "/home/ada-private-name/src/secret-project";
    const origin = "git@example.invalid:ada-private-name/secret-project.git";
    const line = await formatAuditLine(ENV, { event: "vault.device-sign", purpose: "sshsig", namespace: "git", repo: { root, origin }, code: "ok" });
    const out = parse(line);
    expect(out).toEqual({ deployment: "vault-test", event: "vault.device-sign", purpose: "sshsig", namespace: "git", repoRef: await repoRefOf(root, origin), code: "ok" });
    expect(out.repoRef).toMatch(/^[0-9a-f]{16}$/);
    expect(out.repoRef).not.toBe(await repoRefOf(root));
    for (const s of ["ada-private-name", "secret-project", "example.invalid"]) expect(line).not.toContain(s);
    // without an origin: OPT(absent)
    expect(parse(await formatAuditLine(ENV, { event: "vault.device-sign", repo: { root } })).repoRef).toBe(await repoRefOf(root));
  });

  it("the sign fields are written only in their grammars: anything else is dropped, never echoed", async () => {
    const bad: Array<[keyof AuditEntry, unknown]> = [
      ["keyFingerprint", "SHA256:short"],
      ["keyFingerprint", "MD5:" + "a".repeat(43)],
      ["keyFingerprint", FP_KEY + "x"],
      ["keyFingerprint", "hunter2-super-secret"],
      ["keyFingerprint", 1],
      ["hostKeyRef", "SHA256:" + "!".repeat(43)],
      ["hostKeyRef", "example.com"],
      ["algorithm", "ssh-rsa"],
      ["algorithm", "hunter2-super-secret"],
      ["algorithm", ["ssh-ed25519"]],
      ["purpose", "release"],
      ["purpose", "LOGIN"],
      ["hops", -1],
      ["hops", 8],
      ["hops", 1.5],
      ["hops", "2"],
      ["namespace", ""],
      ["namespace", "has space"],
      ["namespace", "a".repeat(65)],
      ["namespace", "git\u0000"],
      ["namespace", "gi\u00e9t"],
      ["repo", "/home/ada"],
      ["repo", { root: 1 }],
      ["repo", { root: "/x", origin: 2 }],
      ["repo", { root: "/x", extra: "hunter2-super-secret" }],
      ["repo", null],
    ];
    for (const [k, v] of bad) {
      const line = await formatAuditLine(ENV, { event: "vault.device-sign", [k]: v } as unknown as AuditEntry);
      expect(parse(line), `${k} ${JSON.stringify(v)}`).toEqual({ deployment: "vault-test", event: "vault.device-sign" });
      expect(line).not.toContain("hunter2");
    }
    // an accessor repo is never invoked
    let reads = 0;
    const repo = Object.defineProperty({}, "root", { get: () => (reads++, "/x"), enumerable: true });
    expect(parse(await formatAuditLine(ENV, { event: "vault.device-sign", repo } as unknown as AuditEntry))).toEqual({ deployment: "vault-test", event: "vault.device-sign" });
    expect(reads).toBe(0);
    for (const hops of [0, 7]) expect(parse(await formatAuditLine(ENV, { event: "vault.device-sign", hops })).hops).toBe(hops);
  });

  it("namespace is written as given only for git and file; any other valid namespace is written as other (L1)", async () => {
    for (const ns of ["git", "file"]) expect(parse(await formatAuditLine(ENV, { event: "vault.device-sign", namespace: ns })).namespace).toBe(ns);
    for (const ns of ["ns-marker-QX7Z", "Git", "git@example.invalid", "x"]) {
      const line = await formatAuditLine(ENV, { event: "vault.device-sign", namespace: ns });
      expect(parse(line).namespace, ns).toBe("other");
      expect(line).not.toContain("QX7Z");
    }
  });

  it("the four sign codes (PROTOCOL.md 13.11) are accepted codes", async () => {
    for (const code of ["algorithm_not_allowed", "key_mismatch", "bad_data", "not_signing_key"]) {
      expect(parse(await formatAuditLine(ENV, { event: "vault.device-sign", code: code as AuditCode })).code, code).toBe(code);
    }
  });
});
