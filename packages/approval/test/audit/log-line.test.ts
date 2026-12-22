// SPDX-License-Identifier: BUSL-1.1
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  AUDIT_EVENTS,
  AUDIT_STRING_MAX,
  auditLine,
  DEVICE_AUDIT_EVENTS,
  DEVICE_REFUSALS,
  formatAuditLine,
  RELEASE_REFUSALS,
  REVIEW_AUDIT_EVENTS,
  REVIEW_INGEST_REFUSALS,
  REVIEW_LINE_RESULTS,
  REVIEW_WHY,
  STANDING_AUDIT_EVENTS,
  STANDING_LINE_STATES,
  VERIFIER_REFUSAL_CODES,
  type AuditEntry,
  type DeviceAuditEntry,
  type ReviewAuditEntry,
  type StandingAuditEntry,
  type VerifierRefusalCode,
} from "../../src/audit/log-line";
import { ref12 } from "../../src/util/lp";
import { utf8 } from "../../src/util/bytes";

const ENV = { DEPLOYMENT_NAME: "approvals-test", ALLOW_PII_IN_LOGS: "false" };
const LONE_SURROGATE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;
const NOW = Date.UTC(2026, 10, 23, 12, 0, 0);

function parse(line: string): Record<string, unknown> {
  expect(line.startsWith("AUDIT ")).toBe(true);
  return JSON.parse(line.slice("AUDIT ".length)) as Record<string, unknown>;
}

describe("audit log line", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("line starts 'AUDIT ' and escapes U+2028/U+2029", async () => {
    const line = await formatAuditLine(ENV, { event: "approval.created", capability: "a\u2028b\u2029c" }, NOW);
    expect(line.startsWith("AUDIT {")).toBe(true);
    expect(line).not.toContain("\u2028");
    expect(line).not.toContain("\u2029");
    expect(line).toContain("\\u2028");
    expect(line).toContain("\\u2029");
    expect(line).not.toContain("\n");
    const o = parse(line);
    expect(o.capability).toBe("a\u2028b\u2029c");
  });

  it("every control, format and separator character is escaped (NEL, RLO, LRM, LRI)", async () => {
    const value = "a\u0085b\u202Ec\u200Ed\u2066e\u001bf\u00ADg\u{E0041}h";
    const line = await formatAuditLine(ENV, { event: "approval.created", capability: value }, NOW);
    expect(line).not.toMatch(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u);
    for (const esc of ["\\u0085", "\\u202e", "\\u200e", "\\u2066", "\\u001b", "\\u00ad", "\\udb40\\udc41"]) {
      expect(line.toLowerCase()).toContain(esc);
    }
    expect(parse(line).capability).toBe(value);
  });

  it("state, channel and outcome take only the contract's values (type level)", () => {
    const ok: AuditEntry[] = [
      { event: "approval.approved", state: "approved", channel: "push", outcome: "approved" },
      { event: "grant.redeemed", outcome: "executed" },
    ];
    expect(ok).toHaveLength(2);
    // @ts-expect-error free text is not a state
    const s: AuditEntry = { event: "approval.created", state: "anything the caller sent" };
    // @ts-expect-error free text is not a channel
    const c: AuditEntry = { event: "approval.created", channel: "sms" };
    // @ts-expect-error free text is not an outcome
    const o: AuditEntry = { event: "approval.created", outcome: "maybe" };
    expect([s, c, o]).toHaveLength(3);
  });

  it("bootstrap.refused is a known event (P1-11 N2: a failed bootstrap-key attempt)", async () => {
    expect(parse(await formatAuditLine(ENV, { event: "bootstrap.refused", tenant: "acme" }, NOW)).event).toBe("bootstrap.refused");
  });

  it("carries deployment from DEPLOYMENT_NAME, the event and an ISO timestamp from the injected clock", async () => {
    const o = parse(await formatAuditLine(ENV, { event: "grant.redeemed", tenant: "acme" }, NOW));
    expect(o.deployment).toBe("approvals-test");
    expect(o.event).toBe("grant.redeemed");
    expect(o.tenant).toBe("acme");
    expect(o.ts).toBe("2026-11-23T12:00:00.000Z");
    expect(Object.keys(o)[0]).toBe("deployment");
    expect(Object.keys(o)[1]).toBe("event");
  });

  it("ids are logged only as 12-hex digests under *Ref keys", async () => {
    const ids = {
      userId: "uuuuuuuuuuuuuuuuuuuuuu",
      approvalId: "aaaaaaaaaaaaaaaaaaaaaa",
      grantId: "gggggggggggggggggggggg",
      credentialId: "credential-id-bytes",
      subscriptionId: "sub-1",
      ticketId: "ticket-hash",
      linkId: "link-1",
      sessionRef: "0123456789abcdef",
      targetKey: "f".repeat(64),
    } satisfies Partial<AuditEntry>;
    const line = await formatAuditLine(ENV, { event: "approval.approved", ...ids }, NOW);
    const o = parse(line);
    const expected: Record<string, string> = {
      userRef: await ref12(ids.userId),
      approvalRef: await ref12(ids.approvalId),
      grantRef: await ref12(ids.grantId),
      credentialRef: await ref12(ids.credentialId),
      subscriptionRef: await ref12(ids.subscriptionId),
      ticketRef: await ref12(ids.ticketId),
      linkRef: await ref12(ids.linkId),
      sessionRef: await ref12(ids.sessionRef),
      targetRef: await ref12(ids.targetKey),
    };
    for (const [k, v] of Object.entries(expected)) {
      expect(o[k], k).toBe(v);
      expect(v).toMatch(/^[0-9a-f]{12}$/);
    }
    for (const raw of Object.values(ids)) expect(line).not.toContain(raw);
    for (const k of Object.keys(ids)) if (!(k in expected)) expect(o).not.toHaveProperty(k);
    expect(o).not.toHaveProperty("userId");
    expect(o).not.toHaveProperty("targetKey");
  });

  it("chainHash is logged only as a 12-hex chainRef, never raw", async () => {
    const chainHash = "c".repeat(64);
    const line = await formatAuditLine(ENV, { event: "link.created", chainHash }, NOW);
    const o = parse(line);
    expect(o.chainRef).toBe(await ref12(chainHash));
    expect(o.chainRef).toMatch(/^[0-9a-f]{12}$/);
    expect(o).not.toHaveProperty("chainHash");
    expect(line).not.toContain(chainHash);
  });

  it("email absent unless ALLOW_PII_IN_LOGS is 'true'", async () => {
    const entry: AuditEntry = { event: "credential.added", email: "person@example.test" };
    for (const v of [undefined, "false", "TRUE", "1", "yes", " true"]) {
      const env = v === undefined ? { DEPLOYMENT_NAME: "approvals-test" } : { DEPLOYMENT_NAME: "approvals-test", ALLOW_PII_IN_LOGS: v };
      const line = await formatAuditLine(env, entry, NOW);
      expect(line, String(v)).not.toContain("person@example.test");
      expect(parse(line)).not.toHaveProperty("email");
    }
    const on = parse(await formatAuditLine({ DEPLOYMENT_NAME: "approvals-test", ALLOW_PII_IN_LOGS: "true" }, entry, NOW));
    expect(on.email).toBe("person@example.test");
  });

  it("a long string field is capped", async () => {
    const o = parse(await formatAuditLine(ENV, { event: "approval.created", capability: "x".repeat(5000) }, NOW));
    const cap = o.capability as string;
    expect(cap.length).toBeLessThanOrEqual(AUDIT_STRING_MAX + 1);
    expect(cap.startsWith("x".repeat(AUDIT_STRING_MAX))).toBe(true);
    expect(cap.endsWith("…")).toBe(true);
  });

  it("capping never leaves a lone surrogate", async () => {
    const s = "x".repeat(AUDIT_STRING_MAX - 1) + "😀".repeat(10);
    const o = parse(await formatAuditLine(ENV, { event: "approval.created", capability: s }, NOW));
    expect(o.capability as string).not.toMatch(LONE_SURROGATE);
  });

  it("lone surrogates in a field become U+FFFD", async () => {
    const o = parse(await formatAuditLine(ENV, { event: "approval.created", capability: "a\uD800b\uDC00c" }, NOW));
    expect(o.capability).toBe("a\uFFFDb\uFFFDc");
  });

  it("fields outside the allow-list (display, reason, principal, ticket, target value) never reach the line", async () => {
    const leaky = {
      event: "approval.created",
      tenant: "acme",
      display: { headline: "SECRET-HEADLINE" },
      reason: "SECRET-REASON",
      principal: "SECRET-PRINCIPAL",
      ticket: "SECRET-TICKET",
      target: { kind: "email", value: "SECRET-TARGET" },
      targetValue: "SECRET-TARGET",
      action: "SECRET-ACTION",
      ip: "203.0.113.9",
    } as unknown as AuditEntry;
    const line = await formatAuditLine(ENV, leaky, NOW);
    expect(line).not.toMatch(/SECRET|203\.0\.113/);
    expect(Object.keys(parse(line)).sort()).toEqual(["deployment", "event", "tenant", "ts"]);
  });

  it("push.config-fault (Q20) and audit.forward-refused (Q17) are known events and are written as themselves", async () => {
    for (const event of ["push.config-fault", "audit.forward-refused"] as const) {
      const o = parse(await formatAuditLine(ENV, { event, tenant: "acme" }, NOW));
      expect(o.event).toBe(event);
    }
  });

  it("user.role-changed is a known event and is written as itself", async () => {
    expect(AUDIT_EVENTS).toContain("user.role-changed");
    const o = parse(await formatAuditLine(ENV, { event: "user.role-changed", userId: "uuuuuuuuuuuuuuuuuuuuuu" }, NOW));
    expect(o.event).toBe("user.role-changed");
    expect(o.userRef).toBe(await ref12("uuuuuuuuuuuuuuuuuuuuuu"));
  });

  it("refusal carries only a fixed release refusal reason; any other value is dropped (P3-16, Mythos P316 L1)", async () => {
    expect(RELEASE_REFUSALS).toEqual(["release_tier_floor", "release_not_served", "release_set_over_cap"]);
    for (const refusal of RELEASE_REFUSALS) {
      const o = parse(await formatAuditLine(ENV, { event: "approval.refused", code: "invalid_request", refusal }, NOW));
      expect(o.refusal).toBe(refusal);
    }
    for (const bad of ["SECRET-REASON", "release_tier_floor ", 1, null]) {
      const o = parse(await formatAuditLine(ENV, { event: "approval.refused", refusal: bad } as unknown as AuditEntry, NOW));
      expect(o).not.toHaveProperty("refusal");
    }
  });

  it("an event outside the known set is written as 'unknown'", async () => {
    const o = parse(
      await formatAuditLine(ENV, { event: "approval.created SECRET" } as unknown as AuditEntry, NOW),
    );
    expect(o.event).toBe("unknown");
  });

  it("non-finite numbers and wrongly typed fields are dropped, and a bad clock gives ts null", async () => {
    const o = parse(
      await formatAuditLine(
        ENV,
        { event: "limit.hit", tier: Number.NaN, count: Infinity, policyVersion: "7", userId: 42 } as unknown as AuditEntry,
        Number.NaN,
      ),
    );
    expect(Object.keys(o).sort()).toEqual(["deployment", "event", "ts"]);
    expect(o.ts).toBeNull();
  });

  it("auditLine writes exactly the formatted line once", async () => {
    const spy = vi.spyOn(console, "log").mockImplementation(() => {});
    const entry: AuditEntry = { event: "approval.denied", tenant: "beta", tier: 2, state: "denied", code: "wrong_object" };
    await auditLine(ENV, entry, NOW);
    expect(spy).toHaveBeenCalledTimes(1);
    expect(spy.mock.calls[0]).toEqual([await formatAuditLine(ENV, entry, NOW)]);
  });
});

describe("audit log line: verifier (P3-02 review L2)", () => {
  it("verifier (the vault deployment) is written as a plain capped string; a wrong type is dropped", async () => {
    const o = parse(await formatAuditLine(ENV, { event: "grant.verified-for-release", verifier: "vault-test", caller: "consumer-test" }, NOW));
    expect(o.verifier).toBe("vault-test");
    expect(o.caller).toBe("consumer-test");
    const long = parse(await formatAuditLine(ENV, { event: "grant.verified-for-release", verifier: "v".repeat(5000) }, NOW));
    expect((long.verifier as string).length).toBeLessThanOrEqual(AUDIT_STRING_MAX + 1);
    const wrong = parse(await formatAuditLine(ENV, { event: "grant.verified-for-release", verifier: 42 } as unknown as AuditEntry, NOW));
    expect("verifier" in wrong).toBe(false);
  });
});

describe("audit log line: GrantVerifierApi events (P3-03, Q28)", () => {
  it("verifier.refused and verifier.registry-mismatch are known events with verifier, consumer, code and grantRef", async () => {
    const grantId = "AAAAAAAAAAAAAAAAAAAAAA";
    const o = parse(
      await formatAuditLine(ENV, { event: "verifier.refused", verifier: "vault-test", consumer: "browser-test", code: "tenant", grantId }, NOW),
    );
    expect(o).toMatchObject({ event: "verifier.refused", verifier: "vault-test", consumer: "browser-test", code: "tenant" });
    expect(o.grantRef).toMatch(/^[0-9a-f]{12}$/);
    expect(JSON.stringify(o)).not.toContain(grantId);
    for (const code of VERIFIER_REFUSAL_CODES) {
      expect(parse(await formatAuditLine(ENV, { event: "verifier.refused", code }, NOW)).code).toBe(code);
    }
    // P3-14: "approver" — the principal is linked to another user than the one SCOPES pins
    // RS28: "live_hosts" — the release would take the session over its live-hosts cap
    expect(VERIFIER_REFUSAL_CODES).toEqual(["tenant", "invalid", "consumer", "principal", "approver", "grant", "live_hosts"]);
    const m = parse(await formatAuditLine(ENV, { event: "verifier.registry-mismatch", verifier: "vault-ghost", code: "registry_mismatch" }, NOW));
    expect(m).toMatchObject({ event: "verifier.registry-mismatch", verifier: "vault-ghost", code: "registry_mismatch" });
  });

  it("a verifier.refused line with code live_hosts validates; an unknown code is still refused", async () => {
    // RS28: the live-hosts cap refusal of the release verify
    expect(VERIFIER_REFUSAL_CODES).toContain("live_hosts");
    const o = parse(await formatAuditLine(ENV, { event: "verifier.refused", verifier: "vault-test", consumer: "browser-test", code: "live_hosts", grantId: "AAAAAAAAAAAAAAAAAAAAAA" }, NOW));
    expect(o).toMatchObject({ event: "verifier.refused", code: "live_hosts" });
    const known: VerifierRefusalCode = "live_hosts";
    expect(known).toBe("live_hosts");
    // @ts-expect-error an unknown code is not a VerifierRefusalCode
    const unknown: VerifierRefusalCode = "too_many_live_hosts";
    expect(VERIFIER_REFUSAL_CODES as readonly string[]).not.toContain(unknown);
  });

  it("consumer is written as a plain capped string; a wrong type is dropped", async () => {
    const long = parse(await formatAuditLine(ENV, { event: "verifier.refused", consumer: "c".repeat(5000) }, NOW));
    expect((long.consumer as string).length).toBeLessThanOrEqual(AUDIT_STRING_MAX + 1);
    const wrong = parse(await formatAuditLine(ENV, { event: "verifier.refused", consumer: 42 } as unknown as AuditEntry, NOW));
    expect("consumer" in wrong).toBe(false);
  });
});

describe("audit log line: review ingest refusals (S1, SR-D8)", () => {
  it("a device.request-refused line carries one fixed review refusal word; anything else is dropped", async () => {
    expect([...REVIEW_INGEST_REFUSALS]).toEqual([
      "review-pairing",
      "review-member",
      "review-not-validated",
      "review-content-hash",
      "review-inline-index",
      "review-program-record",
      "review-argument-record",
      "review-no-script-entry",
      "review-digest-mismatch",
      "review-internal",
    ]);
    for (const reviewRefusal of REVIEW_INGEST_REFUSALS) {
      const o = parse(await formatAuditLine(ENV, { event: "device.request-refused", code: "invalid_request", http: 200, step: 10, reviewRefusal }, NOW));
      expect(o).toMatchObject({ event: "device.request-refused", code: "invalid_request", http: 200, step: 10, reviewRefusal });
    }
    for (const bad of ["review content does not match the bound files", "/home/u/deploy.sh", "toString", "digest-mismatch", 7]) {
      const o = parse(await formatAuditLine(ENV, { event: "device.request-refused", code: "invalid_request", reviewRefusal: bad } as unknown as DeviceAuditEntry, NOW));
      expect(o, String(bad)).not.toHaveProperty("reviewRefusal");
    }
    // only on the handler's refusal line
    const other = parse(await formatAuditLine(ENV, { event: "device.refused", code: "invalid_request", reviewRefusal: "review-pairing" }, NOW));
    expect(other).not.toHaveProperty("reviewRefusal");
  });
});

describe("audit log line: device events (P4B-03, D34)", () => {
  const DEVICE_ID = "ppd_76qBQ2XleSQ6hSoFpM8SJjTFUgWt4_zeO0BEtaT1r0w";
  const USER_ID = "uuuuuuuuuuuuuuuuuuuuuu";

  it("device events accept refs only; any other key is a type error", async () => {
    expect(DEVICE_AUDIT_EVENTS).toEqual(["device.enrolment-started", "device.enrolled", "device.revoked", "device.refused", "device.request-refused"]);
    for (const e of DEVICE_AUDIT_EVENTS) expect(AUDIT_EVENTS).toContain(e);
    expect(DEVICE_REFUSALS).toEqual(["interpreter", "allow_list", "assurance", "pass_env", "context_unbound", "device_inactive", "sign_disabled", "sign_algorithm", "sign_forwarded", "masking"]);

    // the allowed fields: deviceRef = ref12(deviceId), userRef, the tenant, a fixed refusal, a fixed code, the HTTP status
    const ok: DeviceAuditEntry = { event: "device.refused", tenant: "acme", deviceId: DEVICE_ID, userId: USER_ID, refusal: "interpreter", code: "policy", http: 200 };
    const o = parse(await formatAuditLine(ENV, ok, NOW));
    expect(o).toEqual({
      deployment: "approvals-test",
      event: "device.refused",
      tenant: "acme",
      deviceRef: await ref12(DEVICE_ID),
      userRef: await ref12(USER_ID),
      refusal: "interpreter",
      code: "policy",
      http: 200,
      ts: new Date(NOW).toISOString(),
    });
    expect(JSON.stringify(o)).not.toContain(DEVICE_ID);
    for (const event of DEVICE_AUDIT_EVENTS) expect(parse(await formatAuditLine(ENV, { event, deviceId: DEVICE_ID }, NOW)).event).toBe(event);
    for (const refusal of DEVICE_REFUSALS) expect(parse(await formatAuditLine(ENV, { event: "device.refused", refusal }, NOW)).refusal).toBe(refusal);
    for (const code of ["invalid_signature", "stale", "unknown_device", "rate_limited", "revoked", "no_grant", "digest_mismatch", "unavailable"] as const) {
      expect(parse(await formatAuditLine(ENV, { event: "device.request-refused", code, http: 401 }, NOW)).code).toBe(code);
    }

    // the signing codes (PROTOCOL §13.10, §13.11) and refusals (plan P6)
    for (const code of ["bad_data", "algorithm_not_allowed", "key_mismatch", "not_signing_key"] as const) {
      expect(parse(await formatAuditLine(ENV, { event: "device.refused", code, http: 200 }, NOW)).code).toBe(code);
    }
    for (const refusal of ["sign_disabled", "sign_algorithm", "sign_forwarded"] as const) {
      expect(parse(await formatAuditLine(ENV, { event: "device.refused", refusal, code: "policy" }, NOW))).toMatchObject({ refusal, code: "policy" });
    }

    // type level: a field that could carry a public key, a name, argv, cwd, a ref or a value is not a field
    const typeOnly = (_e: DeviceAuditEntry): void => undefined;
    // @ts-expect-error a public key is not a device audit field
    typeOnly({ event: "device.enrolled", publicKey: "BLNJ" });
    // @ts-expect-error a device name is not a device audit field
    typeOnly({ event: "device.enrolled", name: "laptop" });
    // @ts-expect-error argv is not a device audit field
    typeOnly({ event: "device.refused", argv: ["sh", "-c", "x"] });
    // @ts-expect-error cwd is not a device audit field
    typeOnly({ event: "device.refused", cwd: "/home" });
    // @ts-expect-error an entry ref is not a device audit field
    typeOnly({ event: "device.refused", ref: "op://vault/item" });
    // @ts-expect-error a value is not a device audit field
    typeOnly({ event: "device.refused", value: "s3cret" });
    // @ts-expect-error a general field (capability) is not a device audit field
    typeOnly({ event: "device.refused", capability: "pp:run" });
    // @ts-expect-error the raw deviceRef is written by the formatter, never passed in
    typeOnly({ event: "device.revoked", deviceRef: "abcdefabcdef" });
    // @ts-expect-error a refusal outside the device set
    typeOnly({ event: "device.refused", refusal: "release_tier_floor" });
    // @ts-expect-error a free-text code
    typeOnly({ event: "device.refused", code: "SECRET" });
  });

  it("at run time a device line carries only its own fields, whatever the entry holds", async () => {
    const leaky = {
      event: "device.request-refused",
      tenant: "acme",
      deviceId: DEVICE_ID,
      publicKey: "SECRET-PUBLIC-KEY",
      name: "SECRET-NAME",
      argv: ["SECRET-ARGV"],
      cwd: "SECRET-CWD",
      ref: "SECRET-REF",
      value: "SECRET-VALUE",
      capability: "SECRET-CAPABILITY",
      approvalId: "aaaaaaaaaaaaaaaaaaaaaa",
      sessionRef: "SECRET-SESSION",
      caller: "SECRET-CALLER",
      email: "secret@example.test",
      tier: 2,
      count: 3,
      deviceRef: "SECRET-DEVICE-REF",
    } as unknown as DeviceAuditEntry;
    const line = await formatAuditLine({ ...ENV, ALLOW_PII_IN_LOGS: "true" }, leaky, NOW);
    expect(line).not.toMatch(/SECRET/);
    expect(Object.keys(parse(line)).sort()).toEqual(["deployment", "deviceRef", "event", "tenant", "ts"]);
    // a refusal or code outside the fixed sets, and an HTTP status that is not one, are dropped
    for (const bad of [{ refusal: "release_tier_floor" }, { refusal: "SECRET" }, { code: "SECRET" }, { code: "registry_mismatch " }, { http: 99 }, { http: 600 }, { http: 401.5 }, { http: "401" }]) {
      const o = parse(await formatAuditLine(ENV, { event: "device.refused", ...bad } as unknown as DeviceAuditEntry, NOW));
      expect(Object.keys(o).sort(), JSON.stringify(bad)).toEqual(["deployment", "event", "ts"]);
    }
    // a general-shaped entry for a device event (the tenant chain's forward) is cut to the device fields too
    const chained: AuditEntry = { event: "device.enrolled", tenant: "acme", userId: USER_ID, capability: "SECRET-CAPABILITY", sessionRef: "SECRET-SESSION" };
    const c = parse(await formatAuditLine(ENV, chained, NOW));
    expect(c).toEqual({ deployment: "approvals-test", event: "device.enrolled", tenant: "acme", userRef: await ref12(USER_ID), ts: new Date(NOW).toISOString() });
    // tenant is written only when it is a tenant slug (review finding 4)
    for (const tenant of ["SECRET tenant", "Acme", "acme ", "", "a".repeat(300), "acme\u202e"]) {
      const o = parse(await formatAuditLine(ENV, { event: "device.refused", tenant }, NOW));
      expect(o, tenant).not.toHaveProperty("tenant");
    }
    expect(parse(await formatAuditLine(ENV, { event: "device.refused", tenant: "beta" }, NOW)).tenant).toBe("beta");
    // and a device refusal or http never rides on a general event
    const g = parse(await formatAuditLine(ENV, { event: "approval.refused", refusal: "interpreter", http: 401, deviceId: DEVICE_ID } as unknown as AuditEntry, NOW));
    expect(Object.keys(g).sort()).toEqual(["deployment", "event", "ts"]);
  });

  it("a device line with refusal masking writes it; an unknown refusal is still dropped (#77 NM6)", async () => {
    const o = parse(await formatAuditLine(ENV, { event: "device.refused", tenant: "acme", refusal: "masking", code: "policy", http: 200 }, NOW));
    expect(o).toEqual({ deployment: "approvals-test", event: "device.refused", tenant: "acme", refusal: "masking", code: "policy", http: 200, ts: new Date(NOW).toISOString() });
    for (const refusal of ["MASKING", "masking ", "no_masking", "masking-off", "unmasked"]) {
      const d = parse(await formatAuditLine(ENV, { event: "device.refused", refusal } as unknown as DeviceAuditEntry, NOW));
      expect(Object.keys(d).sort(), refusal).toEqual(["deployment", "event", "ts"]);
    }
  });

  it("a device line carries step only as an integer 0..11 (the D15 step); anything else is dropped, never thrown (P4B-10)", async () => {
    for (const step of [0, 3, 9, 11]) {
      const o = parse(await formatAuditLine(ENV, { event: "device.request-refused", code: "invalid_signature", http: 401, step }, NOW));
      expect(o.step, String(step)).toBe(step);
    }
    for (const bad of [-1, 12, 3.5, Number.NaN, "3", null, {}, 1e9]) {
      const o = parse(await formatAuditLine(ENV, { event: "device.request-refused", step: bad } as unknown as DeviceAuditEntry, NOW));
      expect(o, JSON.stringify(bad)).not.toHaveProperty("step");
    }
    // a general event never carries a step
    const g = parse(await formatAuditLine(ENV, { event: "site.error", step: 3 } as unknown as AuditEntry, NOW));
    expect(g).not.toHaveProperty("step");
  });
});

describe("audit log line: standing events (standing approvals Card D1, SA8)", () => {
  const STANDING_ID = "SSSSSSSSSSSSSSSSSSSSSS";
  const USER_ID = "uuuuuuuuuuuuuuuuuuuuuu";

  it("an auto-approval's approval.approved line says channel standing and names its row only as standingRef (SA-R44)", async () => {
    const e: AuditEntry = { event: "approval.approved", tenant: "acme", state: "approved", channel: "standing", outcome: "approved", count: 2, standingId: STANDING_ID };
    const o = parse(await formatAuditLine(ENV, e, NOW));
    expect(o).toMatchObject({ event: "approval.approved", channel: "standing", standingRef: await ref12(STANDING_ID), count: 2 });
    expect(JSON.stringify(o)).not.toContain(STANDING_ID);
  });

  it("standing events accept refs only", async () => {
    expect(STANDING_AUDIT_EVENTS).toEqual(["standing.created", "standing.limited", "standing.excluded", "standing.exhausted", "standing.expired", "standing.revoked", "standing.notice-undelivered"]);
    // SA-R41: the undelivered notice's kind is a fixed state
    expect(STANDING_LINE_STATES).toEqual(expect.arrayContaining(["use", "digest"]));
    for (const e of STANDING_AUDIT_EVENTS) expect(AUDIT_EVENTS).toContain(e);
    const ok: StandingAuditEntry = { event: "standing.limited", tenant: "acme", userId: USER_ID, standingId: STANDING_ID, state: "usesPerHour", count: 4, policyVersion: 7 };
    const o = parse(await formatAuditLine(ENV, ok, NOW));
    expect(o).toEqual({
      deployment: "approvals-test",
      event: "standing.limited",
      tenant: "acme",
      userRef: await ref12(USER_ID),
      standingRef: await ref12(STANDING_ID),
      state: "usesPerHour",
      count: 4,
      policyVersion: 7,
      ts: new Date(NOW).toISOString(),
    });
    for (const state of STANDING_LINE_STATES) expect(parse(await formatAuditLine(ENV, { event: "standing.revoked", state }, NOW)).state).toBe(state);
    // historical: the release-set exclusion state written before #72 still formats and reads
    expect(STANDING_LINE_STATES).toContain("releaseSet");
    expect(parse(await formatAuditLine(ENV, { event: "standing.excluded", state: "releaseSet" }, NOW)).state).toBe("releaseSet");

    // at run time: whatever the entry holds, only those fields, each checked
    const leaky = {
      event: "standing.created",
      tenant: "acme",
      standingId: STANDING_ID,
      cwd: "SECRET-CWD",
      requestLine: "SECRET-LINE",
      pattern: "SECRET-PATTERN",
      ref: "SECRET-REF",
      label: "SECRET-LABEL",
      spec: { matcher: "SECRET-SPEC" },
      capability: "SECRET-CAPABILITY",
      caller: "SECRET-CALLER",
      provider: "SECRET-PROVIDER",
      approvalId: "aaaaaaaaaaaaaaaaaaaaaa",
      sessionRef: "SECRET-SESSION",
      targetKey: "SECRET-TARGET",
      email: "secret@example.test",
      standingRef: "SECRET-STANDING-REF",
    } as unknown as StandingAuditEntry;
    const line = await formatAuditLine({ ...ENV, ALLOW_PII_IN_LOGS: "true" }, leaky, NOW);
    expect(line).not.toMatch(/SECRET/);
    expect(line).not.toContain(STANDING_ID);
    expect(Object.keys(parse(line)).sort()).toEqual(["deployment", "event", "standingRef", "tenant", "ts"]);
    for (const bad of [{ state: "SECRET" }, { state: "approved" }, { count: -1 }, { count: 1.5 }, { policyVersion: "3" }, { tenant: "SECRET tenant" }]) {
      const b = parse(await formatAuditLine(ENV, { event: "standing.excluded", ...bad } as unknown as StandingAuditEntry, NOW));
      expect(Object.keys(b).sort(), JSON.stringify(bad)).toEqual(["deployment", "event", "ts"]);
    }

    // type level: no field can carry a matcher, a label or a spec
    const typeOnly = (_e: StandingAuditEntry): void => undefined;
    // @ts-expect-error a label is not a standing audit field
    typeOnly({ event: "standing.created", label: "nightly" });
    // @ts-expect-error a cwd is not a standing audit field
    typeOnly({ event: "standing.created", cwd: "/home" });
    // @ts-expect-error free text is not a standing state
    typeOnly({ event: "standing.limited", state: "anything" });
    // @ts-expect-error a general event is not a standing event
    typeOnly({ event: "approval.created" });
  });
});

describe("S5-c: refs of ids with lone surrogates, and the event list", () => {
  const REPLACE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/g;
  const CORPUS = ["\uD800", "\uDC00", "\uDC00\uD800", "\uD83D\uDE00", "ab\uD800", "\uDC00ab", "plain ASCII", "a\uD800b\uDFFFc", ""];

  it("utf8 (TextEncoder) already writes each lone surrogate as U+FFFD", () => {
    for (const s of CORPUS) expect(utf8(s), JSON.stringify(s)).toEqual(utf8(s.replace(REPLACE, "\uFFFD")));
  });

  it("formatAuditLine and the device line give refs equal to ref12(id) and to ref12 of the U+FFFD form, pinned by literals", async () => {
    // literals: hex(SHA-256(UTF-8 "ab\uFFFDcd"))[0..12] and hex(SHA-256(UTF-8 "\uFFFDx"))[0..12]
    const pinned: [string, string][] = [
      ["ab\uD800cd", "507e70829669"],
      ["\uDC00x", "a87ce46793cc"],
    ];
    for (const [id, want] of pinned) {
      expect(await ref12(id)).toBe(want);
      const line = parse(await formatAuditLine(ENV, { event: "approval.created", userId: id, approvalId: id, subscriptionId: id } as AuditEntry, NOW));
      expect([line.userRef, line.approvalRef, line.subscriptionRef]).toEqual([want, want, want]);
      const dev = parse(await formatAuditLine(ENV, { event: "device.enrolled", deviceId: id, userId: id } as DeviceAuditEntry, NOW));
      expect([dev.deviceRef, dev.userRef]).toEqual([want, want]);
    }
    for (const id of CORPUS) {
      const ref = await ref12(id);
      expect(ref).toBe(await ref12(id.replace(REPLACE, "\uFFFD")));
      const line = parse(await formatAuditLine(ENV, { event: "approval.created", userId: id, approvalId: id } as AuditEntry, NOW));
      expect([line.userRef, line.approvalRef], JSON.stringify(id)).toEqual([ref, ref]);
      const dev = parse(await formatAuditLine(ENV, { event: "device.revoked", deviceId: id, userId: id } as DeviceAuditEntry, NOW));
      expect([dev.deviceRef, dev.userRef], JSON.stringify(id)).toEqual([ref, ref]);
    }
  });

  it("AUDIT_EVENTS ends with DEVICE_AUDIT_EVENTS and holds exactly 51 events (40, identity.refused, the seven standing events with SA-R41's notice-undelivered, G1's standing.revoked-all, and the two review events of SR-D21)", () => {
    expect(AUDIT_EVENTS.slice(-DEVICE_AUDIT_EVENTS.length)).toEqual([...DEVICE_AUDIT_EVENTS]);
    expect(AUDIT_EVENTS).toHaveLength(51);
    expect(new Set(AUDIT_EVENTS).size).toBe(51);
  });
});

describe("audit log line: script review (SR-D14, SR-D21)", () => {
  const STANDING_ID = "SSSSSSSSSSSSSSSSSSSSSS";
  const USER_ID = "uuuuuuuuuuuuuuuuuuuuuu";
  const APPROVAL_ID = "aaaaaaaaaaaaaaaaaaaaaa";
  const EXCLUDED_STATES = ["reviewMismatch", "reviewDangerous", "reviewUnavailable", "reviewMissing"] as const;

  it("the four standing.excluded review states are standing line states and are written as themselves", async () => {
    expect(STANDING_LINE_STATES).toEqual(expect.arrayContaining([...EXCLUDED_STATES]));
    for (const state of EXCLUDED_STATES) {
      const o = parse(await formatAuditLine(ENV, { event: "standing.excluded", tenant: "acme", userId: USER_ID, standingId: STANDING_ID, state }, NOW));
      expect(o).toEqual({
        deployment: "approvals-test",
        event: "standing.excluded",
        tenant: "acme",
        userRef: await ref12(USER_ID),
        standingRef: await ref12(STANDING_ID),
        state,
        ts: new Date(NOW).toISOString(),
      });
    }
  });

  it("why is the fixed list of spec §5.1 plus unverified and no-intent", () => {
    expect(REVIEW_WHY).toEqual(["unavailable", "timeout", "refused", "malformed", "too-large", "budget", "disabled", "unverified", "no-intent"]);
  });

  it("a reviewUnavailable line carries its why; every value of the list is written, any other value is dropped", async () => {
    for (const why of REVIEW_WHY) {
      const o = parse(await formatAuditLine(ENV, { event: "standing.excluded", standingId: STANDING_ID, state: "reviewUnavailable", why }, NOW));
      expect(o.state).toBe("reviewUnavailable");
      expect(o.why, why).toBe(why);
    }
    for (const why of ["SECRET", "", "Timeout", "timeout ", "not-reviewed", "matches", 1, true, null, { why: "timeout" }, ["timeout"]]) {
      const o = parse(await formatAuditLine(ENV, { event: "standing.excluded", standingId: STANDING_ID, state: "reviewUnavailable", why } as unknown as StandingAuditEntry, NOW));
      expect(Object.hasOwn(o, "why"), JSON.stringify(why)).toBe(false);
      expect(JSON.stringify(o)).not.toContain("SECRET");
    }
  });

  it("why is written only on a standing.excluded line whose state is reviewUnavailable", async () => {
    for (const state of ["reviewMismatch", "reviewDangerous", "reviewMissing", "alwaysAsk", "unavailable"] as const) {
      const o = parse(await formatAuditLine(ENV, { event: "standing.excluded", state, why: "timeout" }, NOW));
      expect(o.state).toBe(state);
      expect(Object.hasOwn(o, "why"), state).toBe(false);
    }
    for (const event of STANDING_AUDIT_EVENTS.filter((e) => e !== "standing.excluded")) {
      const o = parse(await formatAuditLine(ENV, { event, state: "reviewUnavailable", why: "timeout" }, NOW));
      expect(Object.hasOwn(o, "why"), event).toBe(false);
    }
    // a general line has no why either
    const g = parse(await formatAuditLine(ENV, { event: "approval.approved", state: "approved", why: "timeout" } as unknown as AuditEntry, NOW));
    expect(Object.hasOwn(g, "why")).toBe(false);
  });

  it("review.completed and review.admin-read are audit events, before the device events", () => {
    expect(REVIEW_AUDIT_EVENTS).toEqual(["review.completed", "review.admin-read"]);
    for (const e of REVIEW_AUDIT_EVENTS) expect(AUDIT_EVENTS).toContain(e);
    expect(REVIEW_LINE_RESULTS).toEqual(["matches", "incomplete", "contradicts", "not-reviewed", "out-of-scope"]);
  });

  it("a review line carries only its fixed fields: tenant, userRef, approvalRef, result, dangerous, why, policyVersion, chainRef", async () => {
    for (const event of REVIEW_AUDIT_EVENTS) {
      const ok: ReviewAuditEntry = { event, tenant: "acme", userId: USER_ID, approvalId: APPROVAL_ID, result: "contradicts", dangerous: true, policyVersion: 4, chainHash: "c".repeat(64) };
      const o = parse(await formatAuditLine(ENV, ok, NOW));
      expect(o).toEqual({
        deployment: "approvals-test",
        event,
        tenant: "acme",
        userRef: await ref12(USER_ID),
        approvalRef: await ref12(APPROVAL_ID),
        result: "contradicts",
        dangerous: true,
        policyVersion: 4,
        chainRef: await ref12("c".repeat(64)),
        ts: new Date(NOW).toISOString(),
      });
    }
    for (const result of REVIEW_LINE_RESULTS) expect(parse(await formatAuditLine(ENV, { event: "review.completed", result }, NOW)).result).toBe(result);
    for (const why of REVIEW_WHY) {
      const o = parse(await formatAuditLine(ENV, { event: "review.completed", result: "not-reviewed", why }, NOW));
      expect(o.why).toBe(why);
    }
    expect(parse(await formatAuditLine(ENV, { event: "review.completed", result: "matches", dangerous: false }, NOW)).dangerous).toBe(false);
    // ST1 J1: why only beside a not-reviewed result; with any other result, or none, it is dropped
    for (const result of ["matches", "incomplete", "contradicts", "out-of-scope", undefined]) {
      expect(parse(await formatAuditLine(ENV, { event: "review.completed", ...(result !== undefined ? { result } : {}), why: "timeout" } as never, NOW)), String(result)).not.toHaveProperty("why");
    }

    // at run time: whatever the entry holds, only those fields, each checked
    const leaky = {
      event: "review.completed",
      tenant: "acme",
      approvalId: APPROVAL_ID,
      intent: "SECRET-INTENT",
      description: "SECRET-DESCRIPTION",
      reasons: [{ code: "x", text: "SECRET-REASON" }],
      reason: "SECRET-REASON-TEXT",
      path: "SECRET-PATH",
      files: ["SECRET-FILE"],
      model: "SECRET-MODEL",
      promptVersion: "SECRET-PROMPT",
      intentDigest: "SECRET-DIGEST",
      capability: "SECRET-CAPABILITY",
      caller: "SECRET-CALLER",
      provider: "SECRET-PROVIDER",
      sessionRef: "SECRET-SESSION",
      targetKey: "SECRET-TARGET",
      state: "SECRET-STATE",
      code: "SECRET-CODE",
      standingId: "SECRET-STANDING",
      email: "secret@example.test",
      approvalRef: "SECRET-APPROVAL-REF",
    } as unknown as ReviewAuditEntry;
    const line = await formatAuditLine({ ...ENV, ALLOW_PII_IN_LOGS: "true" }, leaky, NOW);
    expect(line).not.toMatch(/SECRET/i);
    expect(line).not.toContain(APPROVAL_ID);
    expect(Object.keys(parse(line)).sort()).toEqual(["approvalRef", "deployment", "event", "tenant", "ts"]);
    const bads: Record<string, unknown>[] = [
      { result: "SECRET" },
      { result: "Matches" },
      { result: "reviewed" },
      { dangerous: "true" },
      { dangerous: 1 },
      { why: "SECRET" },
      { why: "not-reviewed" },
      { policyVersion: -1 },
      { policyVersion: "3" },
      { tenant: "SECRET tenant" },
      { userId: 7 },
      { chainHash: null },
    ];
    for (const bad of bads) {
      const b = parse(await formatAuditLine(ENV, { event: "review.admin-read", ...bad } as unknown as ReviewAuditEntry, NOW));
      expect(Object.keys(b).sort(), JSON.stringify(bad)).toEqual(["deployment", "event", "ts"]);
    }

    // type level: no field can carry text
    const typeOnly = (_e: ReviewAuditEntry): void => undefined;
    // @ts-expect-error an intent is not a review audit field
    typeOnly({ event: "review.completed", intent: "deploy" });
    // @ts-expect-error a description is not a review audit field
    typeOnly({ event: "review.completed", description: "it deploys" });
    // @ts-expect-error free text is not a review result
    typeOnly({ event: "review.completed", result: "anything" });
    // @ts-expect-error free text is not a why
    typeOnly({ event: "review.completed", why: "anything" });
    // @ts-expect-error a general event is not a review event
    typeOnly({ event: "approval.created" });
    const standingOnly = (_e: StandingAuditEntry): void => undefined;
    // @ts-expect-error free text is not a why on a standing line
    standingOnly({ event: "standing.excluded", state: "reviewUnavailable", why: "anything" });
  });
});

describe("audit log line: identity.refused (fixed fields only, G9)", () => {
  it("carries the tenant slug and a fixed reason code, nothing else", async () => {
    expect(AUDIT_EVENTS).toContain("identity.refused");
    for (const code of ["config", "no_token", "malformed", "no_key", "certs_unavailable", "bad_signature", "bad_claims", "expired", "adapter_error", "unspecified"] as const) {
      const o = parse(await formatAuditLine(ENV, { event: "identity.refused", tenant: "acme", code }, NOW));
      expect(o, code).toEqual({ deployment: "approvals-test", event: "identity.refused", tenant: "acme", code, ts: new Date(NOW).toISOString() });
    }
  });

  it("any other code, a non-slug tenant and every other field are dropped", async () => {
    const entry = {
      event: "identity.refused",
      tenant: "Not A Slug",
      code: "eyJhbGciOiJSUzI1NiJ9.secret",
      route: "/r/x",
      email: "alice@example.test",
      userId: "uuuuuuuuuuuuuuuuuuuuuu",
      sessionRef: "0123456789abcdef",
      refusal: "release_tier_floor",
      state: "expired",
      count: 3,
    } as unknown as AuditEntry;
    const o = parse(await formatAuditLine({ ...ENV, ALLOW_PII_IN_LOGS: "true" }, entry, NOW));
    expect(Object.keys(o).sort()).toEqual(["deployment", "event", "ts"]);
    for (const code of ["unavailable", "invalid_request", "NO_TOKEN", "no_token ", 7, null]) {
      const c = parse(await formatAuditLine(ENV, { event: "identity.refused", code } as unknown as AuditEntry, NOW));
      expect(c, String(code)).not.toHaveProperty("code");
    }
  });
});
