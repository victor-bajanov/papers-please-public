// SPDX-License-Identifier: Apache-2.0
// approvalRef (plan decision 21): callers log the same 12-hex reference the
// approvals Worker logs, so the two log streams join.
import { createHash } from "node:crypto";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { approvalRef } from "../src/index";

const nodeRef = (s: string) => createHash("sha256").update(s, "utf8").digest("hex").slice(0, 12);

describe("approvalRef", () => {
  it("is hex(SHA-256(UTF-8 approvalId))[0..12]", async () => {
    for (const id of ["AAAAAAAAAAAAAAAAAAAAAA", "q2Xv9_-mZ0bTn4Lr7wYc1A", "", "é✓"]) {
      const ref = await approvalRef(id);
      expect(ref).toMatch(/^[0-9a-f]{12}$/);
      expect(ref).toBe(nodeRef(id));
    }
  });

  it("known vector", async () => {
    // First 12 hex of sha256, computed with coreutils sha256sum.
    expect(await approvalRef("q2Xv9_-mZ0bTn4Lr7wYc1A")).toBe("c0a70e515191");
    expect(await approvalRef("abc")).toBe("ba7816bf8f01");
  });

  it("equals the Worker's ref12 for the same id (test-only cross-check, no package dependency)", async () => {
    // Imported by a computed path so the contract's typecheck and build never resolve the approval package.
    const path = fileURLToPath(new URL("../../approval/src/util/lp.ts", import.meta.url));
    const { ref12 } = (await import(/* @vite-ignore */ path)) as { ref12: (x: string) => Promise<string> };
    for (const id of ["AAAAAAAAAAAAAAAAAAAAAA", "q2Xv9_-mZ0bTn4Lr7wYc1A", "é✓"]) {
      expect(await approvalRef(id)).toBe(await ref12(id));
    }
  });
});
