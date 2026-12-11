// SPDX-License-Identifier: Apache-2.0
// Type-level tests. The `expectTypeOf` assertions and the `@ts-expect-error`
// lines are checked by `tsc --noEmit` (the package's `typecheck` script); at
// run time vitest only executes the value-level parts.
import { describe, expectTypeOf, it, expect } from "vitest";
import {
  VAULT_ERROR_CODES,
  VaultError,
  type ApprovalRecord,
  type ApprovalRequest,
  type BindingProps,
  type BrowserIdentity,
  type Decision,
  type DecisionChannel,
  type DirectoryUser,
  type EpochSeconds,
  type ProviderApi,
  type RequestResult,
  type TenantConfig,
  type VaultErrorCode,
  type VerifiedIdentity,
  ITEM_GROUP_KEY_MAX,
  ITEM_GROUP_PREFIX,
  groupedItem,
  parseGroupedItem,
} from "../src/index";

const sessionRef = "0123456789abcdef";
const hex64 = "a".repeat(64);

type PropsKeys = keyof BindingProps;
type Overlap<T> = Extract<keyof T, PropsKeys>;
type ArgOf<K extends keyof ProviderApi> = ProviderApi[K] extends (...args: infer A) => unknown ? A : never;
type ArgOverlap<K extends keyof ProviderApi> = ArgOf<K> extends [infer A] ? Overlap<A> : ArgOf<K> extends [] ? never : "unexpected arity";

describe("contract types", () => {
  it("ApprovalRequest compiles under strict and exactOptionalPropertyTypes", () => {
    const minimal: ApprovalRequest = {
      caller: { principal: "user@example.com", sessionRef },
      capability: "gmail:gmail.users.messages.batchDelete",
      target: { kind: "mailbox", value: "me" },
      display: { headline: "Delete 3 messages", facts: { count: 3, permanent: true } },
      requestDigest: hex64,
      displayDigest: hex64,
      tier: 2,
      minTier: 2,
      grant: "once",
      channel: "push",
      action: "Permanently delete Gmail messages",
      idempotencyKey: hex64 + hex64 + sessionRef,
    };
    const full: ApprovalRequest = {
      ...minimal,
      caller: { principal: "user@example.com", sessionRef, clientLabel: "Claude" },
      category: "destructive",
      reason: "cleaning up",
      grant: { maxReuseSeconds: 900 },
      release: { ref: "entry-1", version: "3" },
      display: {
        headline: "h",
        items: ["a"],
        requestLine: "DELETE /x",
        query: "a=b",
        facts: {},
        attachments: "none",
        opaqueBody: "binary",
      },
    };
    expect(full.tier).toBe(2);

    // exactOptionalPropertyTypes: an optional field may be absent, never `undefined`.
    // @ts-expect-error reason cannot be explicitly undefined
    const bad1: ApprovalRequest = { ...minimal, reason: undefined };
    // @ts-expect-error tier 4 does not exist
    const bad2: ApprovalRequest = { ...minimal, tier: 4 };
    // @ts-expect-error minTier is 1 or 2 only
    const bad3: ApprovalRequest = { ...minimal, minTier: 3 };
    // @ts-expect-error facts values are string | number | boolean
    const bad4: ApprovalRequest = { ...minimal, display: { headline: "h", facts: { x: null } } };
    void [bad1, bad2, bad3, bad4];
  });

  it("channel is 'push' | 'url'", () => {
    expectTypeOf<ApprovalRequest["channel"]>().toEqualTypeOf<"push" | "url">();
  });

  it("BindingProps is not a field of ApprovalRequest or any ProviderApi argument", () => {
    expectTypeOf<PropsKeys>().toEqualTypeOf<"contract" | "deployment" | "provider" | "tenant">();
    expectTypeOf<Overlap<ApprovalRequest>>().toEqualTypeOf<never>();
    expectTypeOf<Overlap<ApprovalRequest["caller"]>>().toEqualTypeOf<never>();
    expectTypeOf<ArgOverlap<"hello">>().toEqualTypeOf<never>();
    expectTypeOf<ArgOverlap<"requestApproval">>().toEqualTypeOf<never>();
    expectTypeOf<ArgOverlap<"getApproval">>().toEqualTypeOf<never>();
    expectTypeOf<ArgOverlap<"cancelApproval">>().toEqualTypeOf<never>();
    expectTypeOf<ArgOverlap<"redeemGrant">>().toEqualTypeOf<never>();
    expectTypeOf<ArgOverlap<"checkGrant">>().toEqualTypeOf<never>();
    expectTypeOf<ArgOverlap<"releaseGrants">>().toEqualTypeOf<never>();
    expectTypeOf<ArgOverlap<"reportOutcome">>().toEqualTypeOf<never>();
    // The method list is exactly §4.2's, so a new method must be added here too.
    expectTypeOf<keyof ProviderApi>().toEqualTypeOf<
      | "hello"
      | "requestApproval"
      | "getApproval"
      | "cancelApproval"
      | "redeemGrant"
      | "checkGrant"
      | "releaseGrants"
      | "reportOutcome"
    >();
  });

  it("RequestResult statuses are exactly the §4.2 set", () => {
    expectTypeOf<RequestResult["status"]>().toEqualTypeOf<
      "pending" | "link_required" | "not_enrolled" | "cooling_down" | "rate_limited" | "session_locked"
    >();
  });

  it("DecisionChannel kind is a string and Decision.outcome is approved|denied", () => {
    expectTypeOf<DecisionChannel["kind"]>().toEqualTypeOf<string>();
    expectTypeOf<Decision["outcome"]>().toEqualTypeOf<"approved" | "denied">();
    expectTypeOf<Decision["actor"]>().toEqualTypeOf<{ issuer: string; subject: string }>();
    expectTypeOf<Parameters<DecisionChannel["start"]>>().toEqualTypeOf<[ApprovalRecord, DirectoryUser]>();
    expectTypeOf<BrowserIdentity["kind"]>().toEqualTypeOf<string>();
    expectTypeOf<Parameters<BrowserIdentity["verify"]>>().toEqualTypeOf<[Request, TenantConfig]>();
    expectTypeOf<ReturnType<BrowserIdentity["verify"]>>().toEqualTypeOf<Promise<VerifiedIdentity | null>>();
  });

  it("VaultError codes are the §5.11 set", () => {
    type Expected =
      | "not_found"
      | "forbidden"
      | "auth_failed"
      | "throttled"
      | "unavailable"
      | "expired"
      | "malformed_entry";
    expectTypeOf<VaultErrorCode>().toEqualTypeOf<Expected>();
    expectTypeOf<VaultError["code"]>().toEqualTypeOf<Expected>();
    expect([...VAULT_ERROR_CODES].sort()).toEqual(
      ["auth_failed", "expired", "forbidden", "malformed_entry", "not_found", "throttled", "unavailable"],
    );
    // Messages are fixed text per code; nothing from a vault reaches them (§5.11 rule 6).
    const e = new VaultError("throttled", 30);
    expect(e.code).toBe("throttled");
    expect(e.retryAfterSeconds).toBe(30);
    expect(e.message).toBe(new VaultError("throttled").message);
    expect(e).toBeInstanceOf(Error);
  });
  it("the item-group grammar's exports (approval redesign card A)", () => {
    expectTypeOf(groupedItem).toEqualTypeOf<(key: string, text: string) => string>();
    expectTypeOf(parseGroupedItem).toEqualTypeOf<(item: string) => { key: string; text: string } | null>();
    expectTypeOf(ITEM_GROUP_PREFIX).toEqualTypeOf<"group:">();
    expectTypeOf(ITEM_GROUP_KEY_MAX).toEqualTypeOf<80>();
  });
  it("Decision.assurance.authTime is in seconds, the unit of VerifiedIdentity.authTime (N3)", () => {
    expectTypeOf<Decision["assurance"]["authTime"]>().toEqualTypeOf<EpochSeconds>();
    expectTypeOf<VerifiedIdentity["authTime"]>().toEqualTypeOf<EpochSeconds>();
  });
});
