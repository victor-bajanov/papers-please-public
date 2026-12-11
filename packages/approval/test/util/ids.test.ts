// SPDX-License-Identifier: BUSL-1.1
import { describe, expect, it } from "vitest";
import { b64urlDecode } from "../../src/util/bytes";
import {
  USER_CODE_ALPHABET,
  isId,
  isToken,
  isUserCode,
  newApprovalId,
  newGrantId,
  newNonce,
  newTicket,
  newUserCode,
  newUserId,
} from "../../src/util/ids";

describe("ids", () => {
  it("approvalId is 22 base64url chars and 128 bits", () => {
    const seen = new Set<string>();
    for (const make of [newApprovalId, newGrantId, newUserId]) {
      for (let i = 0; i < 50; i++) {
        const id = make();
        expect(id).toMatch(/^[A-Za-z0-9_-]{22}$/);
        expect(b64urlDecode(id).length).toBe(16);
        expect(isId(id)).toBe(true);
        seen.add(id);
      }
    }
    expect(seen.size).toBe(150);
    for (const bad of ["", "a".repeat(21), "a".repeat(23), "a".repeat(21) + "/", "a".repeat(21) + ":", "a".repeat(21) + "="]) {
      expect(isId(bad), bad).toBe(false);
    }
    expect(isId(42)).toBe(false);
  });

  it("nonces and tickets are 32 random bytes (43 base64url chars)", () => {
    for (const make of [newNonce, newTicket]) {
      const t = make();
      expect(t).toMatch(/^[A-Za-z0-9_-]{43}$/);
      expect(b64urlDecode(t).length).toBe(32);
      expect(isToken(t)).toBe(true);
      expect(make()).not.toBe(t);
    }
    expect(isToken("a".repeat(42))).toBe(false);
  });

  it("user codes use only the 30-character alphabet", () => {
    expect(USER_CODE_ALPHABET).toBe("ABCDEFGHJKMNPQRSTVWXYZ23456789");
    expect(USER_CODE_ALPHABET.length).toBe(30);
    const counts = new Map<string, number>();
    for (let i = 0; i < 400; i++) {
      const code = newUserCode();
      expect(code).toHaveLength(8);
      expect(isUserCode(code)).toBe(true);
      for (const c of code) {
        expect(USER_CODE_ALPHABET).toContain(c);
        counts.set(c, (counts.get(c) ?? 0) + 1);
      }
    }
    // 3200 draws over 30 symbols: every symbol appears (no dead letters).
    expect(counts.size).toBe(30);
    for (const bad of ["ABCDEFG", "ABCDEFGHJ", "ABCDEFGI", "abcdefgh", "ABCDEFG0"]) {
      expect(isUserCode(bad), bad).toBe(false);
    }
  });
});
