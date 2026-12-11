// SPDX-License-Identifier: BUSL-1.1
/** The approver pin of a vault `SCOPES` entry (P3-14, plan item 106). */
import { isApproverRef } from "@papers-please/contract";
import { describe, expect, it } from "vitest";
import { APPROVER_REF_DOMAIN, approverRefOf, ownApproverRef } from "../../src/user/approver-ref";
import { newUserId } from "../../src/util/ids";
import { inUserDo } from "./support";
import { isRefusal } from "../../src/util/errors";
import { lp, ref12, sha256Hex } from "../../src/util/lp";

const ALICE = "AAAAAAAAAAAAAAAAAAAAAA";
const BOB = "BBBBBBBBBBBBBBBBBBBBBB";

describe("approverRefOf (P3-14)", () => {
  it("is the first 32 hex of SHA-256(LP(domain) || LP(tenant) || LP(userId)), a valid contract approverRef", async () => {
    expect(APPROVER_REF_DOMAIN).toBe("papers-please-approver-ref-v1");
    const r = await approverRefOf("acme", ALICE);
    expect(r).toBe((await sha256Hex(lp(APPROVER_REF_DOMAIN), lp("acme"), lp(ALICE))).slice(0, 32));
    expect(isApproverRef(r)).toBe(true);
    // stable
    expect(await approverRefOf("acme", ALICE)).toBe(r);
  });

  it("differs per user and per tenant, is length-prefixed, and is not the log's userRef", async () => {
    const r = await approverRefOf("acme", ALICE);
    expect(await approverRefOf("acme", BOB)).not.toBe(r);
    expect(await approverRefOf("beta", ALICE)).not.toBe(r);
    expect(await approverRefOf("ab", "c")).not.toBe(await approverRefOf("a", "bc"));
    // the AUDIT line's userRef is ref12(userId): a different value an operator cannot paste by mistake
    expect(r.startsWith(await ref12(ALICE))).toBe(false);
    expect(isApproverRef(await ref12(ALICE))).toBe(false);
  });

  it("refuses a non-string tenant or userId", async () => {
    for (const [t, u] of [[1, ALICE], ["acme", undefined], [null, null]] as const) {
      const e = await approverRefOf(t as never, u as never).catch((x: unknown) => x);
      expect(isRefusal(e, "invalid_request"), `${String(t)}/${String(u)}`).toBe(true);
    }
  });
});

describe("ownApproverRef (simplify A9h)", () => {
  it("is approverRefOf(who), computed once per object instance and who", async () => {
    const memory = new Map<string, unknown>();
    const other = { tenant: "beta", userId: newUserId() };
    await inUserDo(
      async (s) => {
        const want = await approverRefOf(s.who.tenant, s.who.userId);
        expect(await ownApproverRef(s)).toBe(want);
        const size = memory.size;
        expect(size).toBeGreaterThan(0);
        expect(await ownApproverRef(s)).toBe(want);
        expect(memory.size).toBe(size);
      },
      { memory },
    );
    // the same instance memory under another who never answers the first user's ref
    await inUserDo(async (s) => expect(await ownApproverRef(s)).toBe(await approverRefOf(other.tenant, other.userId)), { memory, who: other });
  });
});
