// SPDX-License-Identifier: Apache-2.0
// Type-level tests of the vault release contract (§5.10, Q26). The
// `expectTypeOf` assertions and the `@ts-expect-error` lines are checked by
// `tsc --noEmit` (the package's `typecheck` script); at run time vitest only
// executes the value-level parts.
import { describe, expect, expectTypeOf, it } from "vitest";
import {
  RELEASE_FEATURE,
  RELEASE_REFUSAL_CODES,
  VAULT_CONTRACT,
  VAULT_LIMITS,
  VERIFY_DEVICE_RELEASE_CODES,
  VERIFY_DEVICE_RELEASE_HTTP,
  VERIFY_DEVICE_RELEASE_REASONS,
  VERIFY_DEVICE_SIGN_CODES,
  UNAUTHORIZED_REASONS,
  isApproverRef,
  isReleaseRef,
  isReleaseVersion,
  type BindingProps,
  type CheckDeviceRequestResult,
  type ConsumerApi,
  type ConsumerEntry,
  type GrantVerifierApi,
  type GrantVerifierSignApi,
  type HelloResult,
  type NoteEntryLabelsArgs,
  type NoteEntryLabelsResult,
  type NoteSignKeyLabelArgs,
  type NoteSignKeyLabelResult,
  type ListEntriesArgs,
  type ListEntriesResult,
  type Locator,
  type ReleaseArgs,
  type ReleaseResult,
  type ReleaseRefusalCode,
  type ReleasedField,
  type ReleaseSetArgs,
  type ReleaseSetResult,
  type SiteReleaseEntry,
  type VerifySiteReleaseArgs,
  type DeviceReleaseEntry,
  type VerifierProps,
  type VerifyDeviceReleaseArgs,
  type VerifyDeviceReleaseResult,
  type VerifyDeviceSignResult,
  type VerifyForReleaseArgs,
  type VerifyForReleaseResult,
} from "../src/index";

const sessionRef = "0123456789abcdef";
const caller = { principal: "user@example.com", sessionRef };
const grantId = "AAAAAAAAAAAAAAAAAAAAAA";

type PropsKeys = keyof BindingProps;
type Overlap<T> = Extract<keyof T, PropsKeys>;
type ConsumerArg<K extends keyof ConsumerApi> =
  NonNullable<ConsumerApi[K]> extends (...args: infer A) => unknown ? A : never;
type ConsumerArgOverlap<K extends keyof ConsumerApi> =
  ConsumerArg<K> extends [infer A] ? Overlap<A> : ConsumerArg<K> extends [] ? never : "unexpected arity";

describe("vault release contract types", () => {
  it("ConsumerApi and GrantVerifierApi compile under strict and exactOptionalPropertyTypes", async () => {
    const locators: Locator[] = [{ host: "example.com", match: "exact" }];
    const consumer: ConsumerApi = {
      async hello() {
        return { contract: 1, minContract: 1, features: [] };
      },
      async listEntries(a) {
        const entry: ConsumerEntry = { ref: "entry-1", label: a.host, locators };
        const withVersion: ConsumerEntry = { ...entry, version: "3" };
        return a.cursor === undefined ? { entries: [entry, withVersion] } : { entries: [], cursor: "next" };
      },
      async release(a) {
        if (a.ref === "missing") return { ok: false, code: "not_found" };
        if (a.ref === "slow") return { ok: false, code: "unavailable", retryAfterSeconds: 30 };
        return {
          ok: true,
          fields: [
            { name: "password", value: "correct horse", kind: "password" },
            { name: "note", value: "plain text" },
          ],
          locators,
          leaseSeconds: 15,
          notAfter: 1_800_000_000_000,
        };
      },
    };
    const verifier: GrantVerifierApi = {
      async verifyForRelease(a) {
        return a.grantId === grantId ? { ok: true, leaseSeconds: 15, expiresAt: "2026-11-23T00:10:00.000Z" } : { ok: false };
      },
      async verifyDeviceRelease(a) {
        if (a.rawPath !== "/device/v1/release") return { ok: false, http: 404 };
        if (a.signature === undefined) return { ok: false, http: 401, reason: "invalid_signature" };
        if (a.clientAddress === "unknown") return { ok: false, http: 429, retryAfterSeconds: 60 };
        if (a.body === "") return { ok: false, code: "no_grant" };
        return {
          ok: true,
          tenant: "acme",
          deviceId: "ppd_76qBQ2XleSQ6hSoFpM8SJjTFUgWt4_zeO0BEtaT1r0w",
          approvalId: "s4sjL-9Cycp7mqG-tLJbtQ",
          requestDigest: "65cb90bda19d6aee286a495f060f61fc1f79fc36e742b813b1c97cb955753d07",
          recipientKey: "BEjvxpQjf1yyd8Gh-BkPat3zPaiObDKA5ic8vW0GORNv2bO7EG7kIG_TSJpFKsfI3-hazZUpZIl15eyHjp8KIu4",
          approverRef: "0123456789abcdef0123456789abcdef",
          entries: [{ name: "CLOUDFLARE_API_TOKEN", ref: "cf-prod", field: "credential" }, { name: "X", ref: "r", field: "f", version: "3" }],
        };
      },
      async checkDeviceRequest(a) {
        if (a.signature === undefined) return { ok: false, http: 401, reason: "invalid_signature" };
        return { ok: true };
      },
      async noteEntryLabels(a) {
        return { ok: a.labels.length > 0 };
      },
      async verifySiteRelease(a) {
        if (a.entries.length > 3) return { ok: false, code: "too_many_live_hosts", retryAfterSeconds: 12 };
        return a.grantId === grantId ? { ok: true, leaseSeconds: 15, expiresAt: "2026-11-23T00:10:00.000Z" } : { ok: false };
      },
    };
    // Required since P4B-11 (D43): a verifier without the device method no longer type-checks. The vault still
    // treats a missing method at run time (an approvals build from before phase 4b) as unavailable.
    // @ts-expect-error verifyDeviceRelease is required
    const older: GrantVerifierApi = { verifyForRelease: verifier.verifyForRelease };
    void older;
    const device: VerifyDeviceReleaseArgs = {
      host: "approve-test.invalid",
      method: "POST",
      rawPath: "/device/v1/release",
      query: "",
      contentDigest: "sha-256=:kpBxJR2oUjXRW9d/FXwlsOF407SSi/PAJTU5CD3cuns=:",
      signatureInput: "pp=(...)",
      signature: "pp=:AA==:",
      body: "e30",
      clientAddress: "192.0.2.1",
    };
    expect(await verifier.verifyDeviceRelease(device)).toMatchObject({ ok: true, tenant: "acme" });
    const { signature: _sig, ...unsigned } = device;
    expect(await verifier.verifyDeviceRelease(unsigned)).toEqual({ ok: false, http: 401, reason: "invalid_signature" });

    const list: ListEntriesArgs = { caller, host: "example.com" };
    const listed = await consumer.listEntries({ ...list, cursor: "c" });
    expect(listed.cursor).toBe("next");
    const release: ReleaseArgs = {
      caller,
      grantId,
      capability: "browser:login",
      target: { kind: "host", value: "example.com" },
      ref: "entry-1",
    };
    const released = await consumer.release({ ...release, version: "3" });
    expect(released.ok).toBe(true);
    const verify: VerifyForReleaseArgs = {
      tenant: "acme",
      deployment: "codemode-dev",
      principal: caller.principal,
      sessionRef,
      grantId,
      capability: "browser:login",
      target: { kind: "host", value: "example.com" },
      ref: "entry-1",
      approverRef: "0123456789abcdef0123456789abcdef",
    };
    expect(await verifier.verifyForRelease({ ...verify, version: "3" })).toEqual({
      ok: true,
      leaseSeconds: 15,
      expiresAt: "2026-11-23T00:10:00.000Z",
    });

    expectTypeOf<ReturnType<ConsumerApi["hello"]>>().toEqualTypeOf<Promise<HelloResult>>();
    expectTypeOf<ReturnType<ConsumerApi["listEntries"]>>().toEqualTypeOf<Promise<ListEntriesResult>>();
    expectTypeOf<ReturnType<ConsumerApi["release"]>>().toEqualTypeOf<Promise<ReleaseResult>>();
    expectTypeOf<ReturnType<GrantVerifierApi["verifyForRelease"]>>().toEqualTypeOf<Promise<VerifyForReleaseResult>>();
    expectTypeOf<VerifyForReleaseResult>().toEqualTypeOf<
      | { ok: true; leaseSeconds: number; expiresAt: string }
      | { ok: false; code?: never; retryAfterSeconds?: never }
      | { ok: false; code: "too_many_live_hosts"; retryAfterSeconds: number }
    >();
    // The method lists are exactly §5.10's, so a new method must be added here too.
    expectTypeOf<keyof ConsumerApi>().toEqualTypeOf<"hello" | "listEntries" | "release" | "releaseLease" | "releaseSet">();
    expectTypeOf<keyof GrantVerifierApi>().toEqualTypeOf<
      "verifyForRelease" | "verifyDeviceRelease" | "checkDeviceRequest" | "noteEntryLabels" | "verifySiteRelease"
    >();
    expectTypeOf<VerifyForReleaseArgs["target"]>().toEqualTypeOf<{ kind: string; value: string }>();
    // P3-14: the user the SCOPES entry was provisioned for; required, never absent.
    expectTypeOf<VerifyForReleaseArgs["approverRef"]>().toEqualTypeOf<string>();

    // exactOptionalPropertyTypes: an optional field may be absent, never `undefined`.
    // @ts-expect-error version cannot be explicitly undefined
    const bad1: ReleaseArgs = { ...release, version: undefined };
    // @ts-expect-error cursor cannot be explicitly undefined
    const bad2: ListEntriesArgs = { ...list, cursor: undefined };
    // @ts-expect-error a locator match is exact or subdomains only
    const bad3: Locator = { host: "example.com", match: "prefix" };
    // @ts-expect-error a field kind is cookie, header, password or text only
    const bad4: ReleaseResult = { ok: true, fields: [{ name: "n", value: "v", kind: "secret" }], locators, leaseSeconds: 1 };
    // @ts-expect-error a refusal has a code
    const bad5: ReleaseResult = { ok: false };
    // @ts-expect-error a verifier refusal carries nothing but ok: false (G6), except the live-hosts cap (RS26)
    const bad6: VerifyForReleaseResult = { ok: false, code: "no_grant" };
    const { approverRef: _pin, ...unpinned } = verify;
    // @ts-expect-error a verify always names the pinned approver (P3-14)
    const bad7: VerifyForReleaseArgs = unpinned;
    void [bad1, bad2, bad3, bad4, bad5, bad6, bad7];
  });

  it("GrantVerifierApi has verifyForRelease, verifyDeviceRelease, checkDeviceRequest, noteEntryLabels and verifySiteRelease", () => {
    expectTypeOf<keyof GrantVerifierApi>().toEqualTypeOf<
      "verifyForRelease" | "verifyDeviceRelease" | "checkDeviceRequest" | "noteEntryLabels" | "verifySiteRelease"
    >();
    // Required like the others (D43); an approvals build without it throws at run time, and the vault answers unavailable.
    expectTypeOf<GrantVerifierApi["verifySiteRelease"]>().toEqualTypeOf<(a: VerifySiteReleaseArgs) => Promise<VerifyForReleaseResult>>();
    // Required since P4B-11 (D43); an approvals build from before phase 4b lacks it at run time, and the vault answers unavailable.
    expectTypeOf<GrantVerifierApi["verifyDeviceRelease"]>().toEqualTypeOf<(a: VerifyDeviceReleaseArgs) => Promise<VerifyDeviceReleaseResult>>();
    expectTypeOf<keyof VerifyDeviceReleaseArgs>().toEqualTypeOf<
      "host" | "method" | "rawPath" | "query" | "contentDigest" | "signatureInput" | "signature" | "body" | "clientAddress"
    >();
    expectTypeOf<VerifyDeviceReleaseArgs>().toEqualTypeOf<{
      host: string;
      method: string;
      rawPath: string;
      query: string;
      contentDigest?: string;
      signatureInput?: string;
      signature?: string;
      body: string;
      clientAddress: string;
    }>();
    expectTypeOf<DeviceReleaseEntry>().toEqualTypeOf<{ name: string; ref: string; version?: string; field: string }>();
    expectTypeOf<Extract<VerifyDeviceReleaseResult, { ok: true }>>().toEqualTypeOf<{
      ok: true;
      tenant: string;
      deviceId: string;
      approvalId: string;
      requestDigest: string;
      recipientKey: string;
      approverRef: string;
      entries: DeviceReleaseEntry[];
    }>();
    // The vault Worker's identity comes from props, never an argument (V7): no tenant or deployment in the args.
    expectTypeOf<Overlap<VerifyDeviceReleaseArgs>>().toEqualTypeOf<never>();
    const base: VerifyDeviceReleaseArgs = { host: "h", method: "POST", rawPath: "/device/v1/release", query: "", body: "", clientAddress: "unknown" };
    // @ts-expect-error a header that is absent is left out, never undefined (exactOptionalPropertyTypes)
    const bad1: VerifyDeviceReleaseArgs = { ...base, signature: undefined };
    // @ts-expect-error the body is required (base64url of the exact bytes)
    const bad2: VerifyDeviceReleaseArgs = { host: "h", method: "POST", rawPath: "/", query: "", clientAddress: "x" };
    void [bad1, bad2];
  });

  it("checkDeviceRequest takes verifyDeviceRelease's arguments and answers { ok: true } or one of its refusals (VB-23)", async () => {
    // Required like verifyDeviceRelease (D43); an approvals build without it throws at run time, and the vault answers unavailable.
    expectTypeOf<GrantVerifierApi["checkDeviceRequest"]>().toEqualTypeOf<(a: VerifyDeviceReleaseArgs) => Promise<CheckDeviceRequestResult>>();
    // a pass carries nothing the vault could use instead of the full verify: no device, key, tenant or entries
    expectTypeOf<Extract<CheckDeviceRequestResult, { ok: true }>>().toEqualTypeOf<{ ok: true }>();
    // a refusal is exactly verifyDeviceRelease's refusal, so the vault answers both alike
    expectTypeOf<Extract<CheckDeviceRequestResult, { ok: false }>>().toEqualTypeOf<Extract<VerifyDeviceReleaseResult, { ok: false }>>();
    const pass: CheckDeviceRequestResult = { ok: true };
    const refusals: CheckDeviceRequestResult[] = [
      { ok: false, code: "no_grant" },
      { ok: false, http: 401, reason: "stale" },
      { ok: false, http: 429, retryAfterSeconds: 60 },
    ];
    expect([pass, ...refusals].map((r) => r.ok)).toEqual([true, false, false, false]);
    // @ts-expect-error a pass names no device
    const bad1: CheckDeviceRequestResult = { ok: true, deviceId: "ppd_x" };
    // @ts-expect-error a pass names no tenant
    const bad2: CheckDeviceRequestResult = { ok: true, tenant: "acme" };
    // @ts-expect-error a refusal is a code or an HTTP status, never bare
    const bad3: CheckDeviceRequestResult = { ok: false };
    void [bad1, bad2, bad3];
    const withoutCheck = {
      async verifyForRelease() {
        return { ok: false } as const;
      },
      async verifyDeviceRelease() {
        return { ok: false, code: "no_grant" } as const;
      },
    };
    // @ts-expect-error checkDeviceRequest is required
    const older: GrantVerifierApi = withoutCheck;
    void older;
  });

  it("noteEntryLabels takes the released approval's refs and vault entry labels and answers ok only (approval redesign §2.1 #2)", async () => {
    // Required like checkDeviceRequest (D43); an approvals build without it throws at run time, and the vault ignores that.
    expectTypeOf<GrantVerifierApi["noteEntryLabels"]>().toEqualTypeOf<(a: NoteEntryLabelsArgs) => Promise<NoteEntryLabelsResult>>();
    expectTypeOf<NoteEntryLabelsArgs>().toEqualTypeOf<{
      tenant: string;
      deviceId: string;
      approvalId: string;
      labels: { ref: string; label: string }[];
    }>();
    // The answer carries no detail: nothing about the approval, the device or why it was refused.
    expectTypeOf<NoteEntryLabelsResult>().toEqualTypeOf<{ ok: true } | { ok: false }>();
    // The vault Worker's identity (VerifierProps) comes from props, never an argument (V7); the tenant is
    // verifyDeviceRelease's answer, which the approvals Worker checks again against the verifier's tenants.
    expectTypeOf<Extract<keyof NoteEntryLabelsArgs, keyof VerifierProps>>().toEqualTypeOf<never>();
    const args: NoteEntryLabelsArgs = {
      tenant: "acme",
      deviceId: "ppd_76qBQ2XleSQ6hSoFpM8SJjTFUgWt4_zeO0BEtaT1r0w",
      approvalId: "s4sjL-9Cycp7mqG-tLJbtQ",
      labels: [{ ref: "cf-prod", label: "Cloudflare API token" }],
    };
    const results: NoteEntryLabelsResult[] = [{ ok: true }, { ok: false }];
    expect(results.map((r) => r.ok)).toEqual([true, false]);
    // @ts-expect-error a refusal carries no code
    const bad1: NoteEntryLabelsResult = { ok: false, code: "no_grant" };
    // @ts-expect-error a label entry is a ref and a label only
    const bad2: NoteEntryLabelsArgs = { ...args, labels: [{ ref: "r", label: "l", version: "3" }] };
    // @ts-expect-error the approval is named
    const bad3: NoteEntryLabelsArgs = { tenant: "acme", deviceId: args.deviceId, labels: args.labels };
    void [bad1, bad2, bad3];
    const withoutNote = {
      async verifyForRelease() {
        return { ok: false } as const;
      },
      async verifyDeviceRelease() {
        return { ok: false, code: "no_grant" } as const;
      },
      async checkDeviceRequest() {
        return { ok: true } as const;
      },
    };
    // @ts-expect-error noteEntryLabels is required
    const older: GrantVerifierApi = withoutNote;
    void older;
  });

  it("VerifyDeviceReleaseResult codes are exactly the listed sets", () => {
    type Codes = "no_grant" | "not_found" | "policy" | "unavailable";
    type Http = 400 | 401 | 403 | 404 | 405 | 413 | 429;
    type Reasons = "unknown_device" | "stale" | "invalid_signature";
    type Refusal = Extract<VerifyDeviceReleaseResult, { ok: false }>;
    expectTypeOf<Extract<Refusal, { code: string }>>().toEqualTypeOf<{ ok: false; code: Codes }>();
    expectTypeOf<Extract<Refusal, { http: number }>>().toEqualTypeOf<{ ok: false; http: Http; reason?: Reasons; retryAfterSeconds?: number }>();
    expectTypeOf<(typeof VERIFY_DEVICE_RELEASE_CODES)[number]>().toEqualTypeOf<Codes>();
    expectTypeOf<(typeof VERIFY_DEVICE_RELEASE_HTTP)[number]>().toEqualTypeOf<Http>();
    expectTypeOf<(typeof VERIFY_DEVICE_RELEASE_REASONS)[number]>().toEqualTypeOf<Reasons>();
    expect([...VERIFY_DEVICE_RELEASE_CODES]).toEqual(["no_grant", "not_found", "policy", "unavailable"]);
    expect([...VERIFY_DEVICE_RELEASE_HTTP]).toEqual([400, 401, 403, 404, 405, 413, 429]);
    expect([...VERIFY_DEVICE_RELEASE_REASONS]).toEqual(["unknown_device", "stale", "invalid_signature"]);
    for (const l of [VERIFY_DEVICE_RELEASE_CODES, VERIFY_DEVICE_RELEASE_HTTP, VERIFY_DEVICE_RELEASE_REASONS]) expect(Object.isFrozen(l)).toBe(true);
    // one list: the vault's reasons are the device wire's `unauthorized` reasons (S7 alt-3), so the two cannot drift
    expect(VERIFY_DEVICE_RELEASE_REASONS).toBe(UNAUTHORIZED_REASONS);
    // @ts-expect-error a device release refusal has no locator_mismatch (no host target)
    const bad1: VerifyDeviceReleaseResult = { ok: false, code: "locator_mismatch" };
    // @ts-expect-error 500 is the vault's own answer, never the verifier's
    const bad2: VerifyDeviceReleaseResult = { ok: false, http: 500 };
    // @ts-expect-error a refusal is a code or an HTTP status, not both
    const bad3: VerifyDeviceReleaseResult = { ok: false };
    void [bad1, bad2, bad3];
    // VAULT_CONTRACT went to 3 with GrantVerifierSignApi (plan SB21); verifyDeviceRelease is unchanged
    expect(VAULT_CONTRACT).toBe(3);
  });

  it("noteSignKeyLabel takes the signed approval and one cleaned title and answers ok only", () => {
    // Required in the type like noteEntryLabels (D43); an approvals build without it throws at run time, and the vault ignores that.
    expectTypeOf<GrantVerifierSignApi["noteSignKeyLabel"]>().toEqualTypeOf<(a: NoteSignKeyLabelArgs) => Promise<NoteSignKeyLabelResult>>();
    expectTypeOf<NoteSignKeyLabelArgs>().toEqualTypeOf<{ tenant: string; deviceId: string; approvalId: string; label: string }>();
    expectTypeOf<NoteSignKeyLabelResult>().toEqualTypeOf<{ ok: true } | { ok: false }>();
    // identity comes from props, never an argument; ref and fingerprint come from the stored approval, never from the vault
    expectTypeOf<Extract<keyof NoteSignKeyLabelArgs, keyof VerifierProps>>().toEqualTypeOf<never>();
    const args: NoteSignKeyLabelArgs = {
      tenant: "acme",
      deviceId: "ppd_76qBQ2XleSQ6hSoFpM8SJjTFUgWt4_zeO0BEtaT1r0w",
      approvalId: "s4sjL-9Cycp7mqG-tLJbtQ",
      label: "SSH Proxymoxy root key pair",
    };
    // @ts-expect-error the vault names no ref: it is read from the approval
    const bad1: NoteSignKeyLabelArgs = { ...args, ref: "ssh-key" };
    // @ts-expect-error the vault names no fingerprint: it is read from the approval
    const bad2: NoteSignKeyLabelArgs = { ...args, fingerprint: "SHA256:x" };
    // @ts-expect-error a refusal carries no code
    const bad3: NoteSignKeyLabelResult = { ok: false, code: "no_grant" };
    void [bad1, bad2, bad3];
    const withoutNote = {
      async verifyDeviceSign() {
        return { ok: false, code: "no_grant" } as const;
      },
    };
    // @ts-expect-error noteSignKeyLabel is required
    const older: GrantVerifierSignApi = withoutNote;
    void older;
    // an additive member: the vault contract is unchanged
    expect(VAULT_CONTRACT).toBe(3);
  });

  it("GrantVerifierSignApi has verifyDeviceSign, with verifyDeviceRelease's arguments; GrantVerifierApi is unchanged (SB21)", () => {
    expectTypeOf<keyof GrantVerifierSignApi>().toEqualTypeOf<"verifyDeviceSign" | "noteSignKeyLabel">();
    expectTypeOf<GrantVerifierSignApi["verifyDeviceSign"]>().toEqualTypeOf<(a: VerifyDeviceReleaseArgs) => Promise<VerifyDeviceSignResult>>();
    // a separate interface: GrantVerifierApi keeps exactly its five methods, so an approvals build implementing it still compiles
    expectTypeOf<Extract<keyof GrantVerifierApi, "verifyDeviceSign">>().toEqualTypeOf<never>();
    expectTypeOf<Extract<VerifyDeviceSignResult, { ok: true }>>().toEqualTypeOf<{
      ok: true;
      tenant: string;
      deviceId: string;
      approvalId: string;
      requestDigest: string;
      approverRef: string;
      entryRef: string;
      entryVersion?: string;
      publicKey: string;
      algorithm: "ssh-ed25519" | "ssh-mldsa44-ed25519";
      purpose: "login" | "sshsig";
    }>();
    type Codes = "no_grant" | "not_found" | "policy" | "unavailable" | "algorithm_not_allowed" | "bad_data";
    type Refusal = Extract<VerifyDeviceSignResult, { ok: false }>;
    expectTypeOf<Extract<Refusal, { code: string }>>().toEqualTypeOf<{ ok: false; code: Codes }>();
    expectTypeOf<Extract<Refusal, { http: number }>>().toEqualTypeOf<Extract<Extract<VerifyDeviceReleaseResult, { ok: false }>, { http: number }>>();
    expectTypeOf<(typeof VERIFY_DEVICE_SIGN_CODES)[number]>().toEqualTypeOf<Codes>();
    expect([...VERIFY_DEVICE_SIGN_CODES]).toEqual(["no_grant", "not_found", "policy", "unavailable", "algorithm_not_allowed", "bad_data"]);
    expect(Object.isFrozen(VERIFY_DEVICE_SIGN_CODES)).toBe(true);
    // @ts-expect-error key_mismatch is the vault's own answer (the key is read there), never the verifier's
    const bad1: VerifyDeviceSignResult = { ok: false, code: "key_mismatch" };
    // @ts-expect-error entry_inactive belongs to the release path
    const bad2: VerifyDeviceSignResult = { ok: false, code: "entry_inactive" };
    void [bad1, bad2];
    // the vault's binding is typed as both: one entrypoint serves release and sign
    const both = {} as GrantVerifierApi & GrantVerifierSignApi;
    expectTypeOf(both.verifyDeviceSign).toEqualTypeOf<GrantVerifierSignApi["verifyDeviceSign"]>();
    expectTypeOf(both.verifyDeviceRelease).toEqualTypeOf<GrantVerifierApi["verifyDeviceRelease"]>();
  });

  it("release target kind is exactly 'host'", () => {
    expectTypeOf<ReleaseArgs["target"]>().toEqualTypeOf<{ kind: "host"; value: string }>();
    const target: ReleaseArgs["target"] = { kind: "host", value: "example.com" };
    // @ts-expect-error only host targets are released
    const bad: ReleaseArgs["target"] = { kind: "mailbox", value: "me" };
    void [target, bad];
  });

  it("RELEASE_REFUSAL_CODES is exactly the six existing codes plus too_many_live_hosts", () => {
    type Expected = "no_grant" | "not_found" | "locator_mismatch" | "entry_inactive" | "too_short" | "unavailable" | "too_many_live_hosts";
    expectTypeOf<ReleaseRefusalCode>().toEqualTypeOf<Expected>();
    expectTypeOf<Extract<ReleaseResult, { ok: false }>["code"]>().toEqualTypeOf<Expected>();
    expectTypeOf<Extract<ReleaseSetResult, { ok: false }>>().toEqualTypeOf<Extract<ReleaseResult, { ok: false }>>();
    expectTypeOf<(typeof RELEASE_REFUSAL_CODES)[number]>().toEqualTypeOf<Expected>();
    // Appended, so the existing six keep their positions.
    expect([...RELEASE_REFUSAL_CODES]).toEqual(
      ["no_grant", "not_found", "locator_mismatch", "entry_inactive", "too_short", "unavailable", "too_many_live_hosts"],
    );
    expect(Object.isFrozen(RELEASE_REFUSAL_CODES)).toBe(true);
    const capped: ReleaseResult = { ok: false, code: "too_many_live_hosts", retryAfterSeconds: 30 };
    const plain: ReleaseResult = { ok: false, code: "unavailable" };
    const setCapped: ReleaseSetResult = { ok: false, code: "too_many_live_hosts", retryAfterSeconds: 30 };
    expect([capped.ok, plain.ok, setCapped.ok]).toEqual([false, false, false]);
    // The cap refusal always names when to retry; every other code keeps it optional.
    expectTypeOf<Extract<ReleaseResult, { code: "too_many_live_hosts" }>>().toEqualTypeOf<{ ok: false; code: "too_many_live_hosts"; retryAfterSeconds: number }>();
    // @ts-expect-error the cap refusal names when to retry (RS26)
    const bad1: ReleaseResult = { ok: false, code: "too_many_live_hosts" };
    // @ts-expect-error the same on a set release
    const bad2: ReleaseSetResult = { ok: false, code: "too_many_live_hosts" };
    void [bad1, bad2];
  });

  it("the live-hosts cap is the verifier's one coded refusal, and always carries retryAfterSeconds (RS26)", () => {
    const capped: VerifyForReleaseResult = { ok: false, code: "too_many_live_hosts", retryAfterSeconds: 1 };
    const bare: VerifyForReleaseResult = { ok: false };
    expect([capped.ok, bare.ok]).toEqual([false, false]);
    // @ts-expect-error the cap refusal names when to retry
    const bad1: VerifyForReleaseResult = { ok: false, code: "too_many_live_hosts" };
    // @ts-expect-error no other code is given by the verifier (G6)
    const bad2: VerifyForReleaseResult = { ok: false, code: "not_found", retryAfterSeconds: 1 };
    void [bad1, bad2];
  });

  it("ConsumerApi.releaseSet is optional", () => {
    const withoutSet: ConsumerApi = {} as Pick<ConsumerApi, "hello" | "listEntries" | "release">;
    void withoutSet;
    expectTypeOf<ConsumerApi["releaseSet"]>().toEqualTypeOf<((a: ReleaseSetArgs) => Promise<ReleaseSetResult>) | undefined>();
  });

  it("ReleaseSetArgs, ReleaseSetResult and VerifySiteReleaseArgs are the RS25 shapes", () => {
    expectTypeOf<ReleaseSetArgs>().toEqualTypeOf<{
      caller: ReleaseArgs["caller"];
      grantId: string;
      capability: string;
      target: { kind: "site"; value: string };
      entries: SiteReleaseEntry[];
    }>();
    expectTypeOf<Extract<ReleaseSetResult, { ok: true }>>().toEqualTypeOf<{
      ok: true;
      entries: { host: string; ref: string; fields: ReleasedField[]; locators: Locator[] }[];
      leaseSeconds: number;
      notAfter?: number;
    }>();
    expectTypeOf<VerifySiteReleaseArgs>().toEqualTypeOf<{
      tenant: string;
      deployment: string;
      principal: string;
      sessionRef: string;
      grantId: string;
      capability: string;
      target: { kind: "site"; value: string };
      entries: SiteReleaseEntry[];
      approverRef: string;
    }>();
    // V7: identity comes only from ctx.props, never from an argument.
    expectTypeOf<ConsumerArgOverlap<"releaseSet">>().toEqualTypeOf<never>();
    const args: ReleaseSetArgs = {
      caller,
      grantId,
      capability: "browser:login",
      target: { kind: "site", value: "example.com" },
      entries: [
        { host: "example.com", ref: "a" },
        { host: "login.example.com", ref: "b", version: "2" },
      ],
    };
    void args;
    // @ts-expect-error a set's target kind is site only
    const bad1: ReleaseSetArgs = { ...args, target: { kind: "host", value: "example.com" } };
    // @ts-expect-error a set names no single ref
    const bad2: ReleaseSetArgs = { ...args, ref: "a" };
    // @ts-expect-error a set verify carries the entries, not a single ref
    const bad3: VerifySiteReleaseArgs = { tenant: "t", deployment: "d", principal: "p", sessionRef, grantId, capability: "c", target: { kind: "site", value: "example.com" }, ref: "a", approverRef: "0".repeat(32) };
    void [bad1, bad2, bad3];
  });

  it("no ConsumerApi argument has a tenant, deployment or provider key", () => {
    // V7: identity comes only from ctx.props, never from an argument.
    expectTypeOf<ConsumerArgOverlap<"hello">>().toEqualTypeOf<never>();
    expectTypeOf<ConsumerArgOverlap<"listEntries">>().toEqualTypeOf<never>();
    expectTypeOf<ConsumerArgOverlap<"release">>().toEqualTypeOf<never>();
    expectTypeOf<ConsumerArgOverlap<"releaseLease">>().toEqualTypeOf<never>();
    expectTypeOf<Overlap<ListEntriesArgs["caller"]>>().toEqualTypeOf<never>();
    expectTypeOf<Overlap<ReleaseArgs["caller"]>>().toEqualTypeOf<never>();
    expectTypeOf<Overlap<ReleaseArgs["target"]>>().toEqualTypeOf<never>();
  });

  it("VerifierProps has exactly contract and deployment", () => {
    expectTypeOf<keyof VerifierProps>().toEqualTypeOf<"contract" | "deployment">();
    expectTypeOf<VerifierProps>().toEqualTypeOf<{ contract: number; deployment: string }>();
  });

  it("releaseLease is optional", () => {
    // Q39: not implemented in phase 3, so a ConsumerApi without it is complete.
    const withoutLease: ConsumerApi = {} as Pick<ConsumerApi, "hello" | "listEntries" | "release">;
    void withoutLease;
    expectTypeOf<ConsumerApi["releaseLease"]>().toEqualTypeOf<
      ((a: { caller: ReleaseArgs["caller"]; grantId: string }) => Promise<void>) | undefined
    >();
  });

  it("VAULT_CONTRACT is 3 (GrantVerifierSignApi, plan SB21; 2 was verify carrying approverRef, P3-14) and RELEASE_FEATURE is 'release'", () => {
    expect(VAULT_CONTRACT).toBe(3);
    expect(RELEASE_FEATURE).toBe("release");
    expectTypeOf<typeof VAULT_CONTRACT>().toEqualTypeOf<3>();
    expectTypeOf<typeof RELEASE_FEATURE>().toEqualTypeOf<"release">();
  });

  it("VAULT_LIMITS values are the Q26 numbers", () => {
    expect(VAULT_LIMITS).toEqual({
      ref: 128,
      refPattern: "^(?!\\.+$)[A-Za-z0-9._:-]{1,128}$",
      version: 64,
      versionPattern: "^(?!\\.+$)[A-Za-z0-9._-]{1,64}$",
      label: 200,
      host: 253,
      locatorsPerEntry: 16,
      entriesPerPage: 200,
      cursor: 512,
      fieldsPerRelease: 16,
      fieldName: 128,
      minValueLength: 8,
      maxValueBytes: 16384,
      approverRefPattern: "^[0-9a-f]{32}$",
    });
    expect(Object.isFrozen(VAULT_LIMITS)).toBe(true);
  });

  it("VAULT_LIMITS holds no RegExp, and the ref and version predicates cannot be widened (review L3)", () => {
    for (const [k, v] of Object.entries(VAULT_LIMITS)) {
      expect((v as unknown) instanceof RegExp, k).toBe(false);
      expect(["number", "string"]).toContain(typeof v);
    }
    // Mutating the exported pattern text is refused and does not change the predicates.
    expect(() => {
      (VAULT_LIMITS as { refPattern: string }).refPattern = ".*";
    }).toThrow(TypeError);
    expect(isReleaseRef("../../x")).toBe(false);
    // Predicates expose nothing to compile() against.
    expect(Object.keys(isReleaseRef)).toEqual([]);
    expect(Object.keys(isReleaseVersion)).toEqual([]);
    expect(Object.isFrozen(isReleaseRef)).toBe(true);
    expect(Object.isFrozen(isReleaseVersion)).toBe(true);
    // The text and the predicates agree.
    const ref = new RegExp(VAULT_LIMITS.refPattern);
    const version = new RegExp(VAULT_LIMITS.versionPattern);
    for (const s of ["a", "a.b", "a:b", ".", "..", "a/b", "", "x".repeat(65), "x".repeat(129), ".a", "a."]) {
      expect(isReleaseRef(s), s).toBe(ref.test(s));
      expect(isReleaseVersion(s), s).toBe(version.test(s));
    }
    expectTypeOf(isReleaseRef).toEqualTypeOf<(s: string) => boolean>();
    expectTypeOf(isReleaseVersion).toEqualTypeOf<(s: string) => boolean>();
  });

  it("isApproverRef is exactly 32 lower-case hex characters and agrees with approverRefPattern (P3-14)", () => {
    const pattern = new RegExp(VAULT_LIMITS.approverRefPattern);
    for (const s of ["0123456789abcdef0123456789abcdef", "f".repeat(32)]) {
      expect(isApproverRef(s), s).toBe(true);
      expect(pattern.test(s), s).toBe(true);
    }
    for (const s of ["", "0".repeat(31), "0".repeat(33), "0".repeat(64), "0123456789ABCDEF0123456789abcdef", "g".repeat(32), ` ${"0".repeat(31)}`, `${"0".repeat(32)}\n`, "PASTE_APPROVER_REF"]) {
      expect(isApproverRef(s), JSON.stringify(s)).toBe(false);
      expect(pattern.test(s), JSON.stringify(s)).toBe(false);
    }
    expect(isApproverRef(1 as unknown as string)).toBe(false);
    expect(Object.isFrozen(isApproverRef)).toBe(true);
    expectTypeOf(isApproverRef).toEqualTypeOf<(s: string) => boolean>();
  });

  it("isReleaseRef is 1..128 of [A-Za-z0-9._:-] and not dots only (Q26, review L2)", () => {
    expect(isReleaseRef("a".repeat(128))).toBe(true);
    expect(isReleaseRef("a".repeat(129))).toBe(false);
    expect(isReleaseRef("")).toBe(false);
    expect(isReleaseRef("vault:item.v-1_x")).toBe(true);
    expect(isReleaseRef("a/b")).toBe(false);
    expect(isReleaseRef("a\n")).toBe(false);
    for (const dots of [".", "..", "..."]) expect(isReleaseRef(dots), dots).toBe(false);
    expect(isReleaseRef(".a")).toBe(true);
    expect(isReleaseRef("a..")).toBe(true);
    expect(isReleaseRef(":")).toBe(true);
    expect(isReleaseRef(1 as unknown as string)).toBe(false);
  });

  it("isReleaseVersion is 1..64 of [A-Za-z0-9._-] and not dots only (Q26, review L2)", () => {
    expect(isReleaseVersion("1".repeat(64))).toBe(true);
    expect(isReleaseVersion("1".repeat(65))).toBe(false);
    expect(isReleaseVersion("a:b")).toBe(false);
    expect(isReleaseVersion("")).toBe(false);
    expect(isReleaseVersion("1.2.3-rc_1")).toBe(true);
    for (const dots of [".", "..", "..."]) expect(isReleaseVersion(dots), dots).toBe(false);
    expect(isReleaseVersion(null as unknown as string)).toBe(false);
  });
});
