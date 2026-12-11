// SPDX-License-Identifier: BUSL-1.1
import { describe, expect, it } from "vitest";
import { appendAudit, readAudit } from "../../src/tenant/audit-chain";
import { createUser, listUsers } from "../../src/tenant/directory";
import { createLinkCode, nextLinkCodeDeadline } from "../../src/tenant/link-codes";
import { DEFAULT_POLICY, currentPolicy, setPolicy } from "../../src/tenant/policy";
import { nextTicketDeadline } from "../../src/tenant/tickets";
import type { TenantState } from "../../src/tenant/state";
import { inTenantDo } from "./support";

/** Runs `first` inside a transaction that then rolls back. */
function rolledBack(s: TenantState, first: () => unknown): void {
  expect(() =>
    s.storage.transactionSync(() => {
      first();
      throw new Error("roll back");
    }),
  ).toThrow("roll back");
}

describe("tenant store schemas", () => {
  it("a transaction that rolls back after the first audit call leaves the store usable", async () => {
    await inTenantDo(async (s, t) => {
      rolledBack(s, () => appendAudit(s, { event: "limit.hit" }));
      expect(appendAudit(s, { event: "limit.hit" }).seq).toBe(1);
      expect(readAudit(s, { after: 0, limit: 5, redactForAdmin: true }).rows).toHaveLength(1);
      await t.settle();
    });
  });

  it("a transaction that rolls back after the first policy call leaves the store usable", async () => {
    await inTenantDo(async (s, t) => {
      rolledBack(s, () => currentPolicy(s));
      expect(setPolicy(s, structuredClone(DEFAULT_POLICY), "a", s.now()).version).toBe(2);
      await t.settle();
    });
  });

  it("a transaction that rolls back after the first directory call leaves the store usable", async () => {
    await inTenantDo((s) => {
      rolledBack(s, () => listUsers(s));
      createUser(s, { email: "a@example.com", role: "user" });
      expect(listUsers(s)).toHaveLength(1);
    });
  });

  it("a transaction that rolls back after the first link-code or ticket call leaves the store usable", async () => {
    await inTenantDo(async (s) => {
      rolledBack(s, () => nextLinkCodeDeadline(s));
      rolledBack(s, () => nextTicketDeadline(s));
      await createLinkCode(s, { deployment: "d", principal: "p", sessionRef: "0123456789abcdef" });
      expect(nextLinkCodeDeadline(s)).not.toBeNull();
      expect(nextTicketDeadline(s)).toBeNull();
    });
  });
});
