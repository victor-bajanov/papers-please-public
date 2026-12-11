// SPDX-License-Identifier: BUSL-1.1
import { describe, expect, it } from "vitest";
import {
  APPROVAL_CHALLENGE_DOMAIN,
  PURPOSES,
  PURPOSE_CHALLENGE_DOMAIN,
  STANDING_CHALLENGE_DOMAIN,
  approvalChallenge,
  bindingDigestOf,
  isPurpose,
  purposeChallenge,
  standingChallenge,
  type ApprovalChallengeFields,
  type Purpose,
} from "../../src/passkeys/challenge";
import { b64url, concatBytes, hexOf, utf8 } from "../../src/util/bytes";
import { newApprovalId, newNonce, newUserId } from "../../src/util/ids";
import { lp, sha256 } from "../../src/util/lp";
import { checkUnused, consumeInTx, isCurrentPasskeyCeremony, mint } from "../../src/user/nonces";
import { inUserDo } from "../user/support";

const WHO = { tenant: "acme", userId: newUserId() };
const NONCE = newNonce();
const RECORD: ApprovalChallengeFields = {
  approvalId: newApprovalId(),
  deployment: "gmail-test",
  provider: "gmail",
  capability: "gmail:send",
  targetKey: "a".repeat(64),
  sessionRef: "s".repeat(22),
  expiresAt: 1_795_000_000_000,
  requestDigest: "b".repeat(64),
  displaySnapshotDigest: "c".repeat(64),
};

/** The purposes whose challenge is the purpose challenge (all but `standing-create`, which has its own, Card D2). */
const PLAIN_PURPOSES = PURPOSES.filter((p): p is Exclude<Purpose, "standing-create"> => p !== "standing-create");

describe("approval challenge (s5.4, Q10)", () => {
  it("is SHA-256 over LP(domain), the 12 fields in the s5.4 order (expiresAt in decimal) and LP(standingSpecDigest)", async () => {
    const want = await sha256(
      concatBytes(
        lp(APPROVAL_CHALLENGE_DOMAIN),
        lp(RECORD.approvalId),
        lp(NONCE),
        lp(WHO.tenant),
        lp(WHO.userId),
        lp(RECORD.deployment),
        lp(RECORD.provider),
        lp(RECORD.capability),
        lp(RECORD.targetKey),
        lp(RECORD.sessionRef),
        lp("1795000000000"),
        lp(RECORD.requestDigest),
        lp(RECORD.displaySnapshotDigest),
        lp(""),
      ),
    );
    expect(APPROVAL_CHALLENGE_DOMAIN).toBe("papers-please-approval-v2");
    const c = await approvalChallenge(RECORD, NONCE, WHO, "");
    expect(hexOf(c.bytes)).toBe(hexOf(want));
    expect(c.b64url).toBe(b64url(want));
    expect(c.bytes.length).toBe(32);
  });

  it("challenge changes with each of its 12 record and approver fields (the domain and the 14th, the standing digest, are pinned below)", async () => {
    const base = (await approvalChallenge(RECORD, NONCE, WHO, "")).b64url;
    const seen = new Set([base]);
    const recordFields: [keyof ApprovalChallengeFields, string | number][] = [
      ["approvalId", newApprovalId()],
      ["deployment", "xero-test"],
      ["provider", "xero"],
      ["capability", "gmail:read"],
      ["targetKey", "d".repeat(64)],
      ["sessionRef", "t".repeat(22)],
      ["expiresAt", RECORD.expiresAt + 1],
      ["requestDigest", "e".repeat(64)],
      ["displaySnapshotDigest", "f".repeat(64)],
    ];
    for (const [k, v] of recordFields) {
      const c = await approvalChallenge({ ...RECORD, [k]: v }, NONCE, WHO, "");
      expect(seen.has(c.b64url), k).toBe(false);
      seen.add(c.b64url);
    }
    seen.add((await approvalChallenge(RECORD, newNonce(), WHO, "")).b64url);
    seen.add((await approvalChallenge(RECORD, NONCE, { ...WHO, tenant: "beta" }, "")).b64url);
    seen.add((await approvalChallenge(RECORD, NONCE, { ...WHO, userId: newUserId() }, "")).b64url);
    // 9 record fields + nonce + tenant + userId, all distinct from the base; the 13th is the fixed domain (pinned above)
    expect(seen.size).toBe(13);
  });

  it("field-boundary shift yields a different challenge (Y4)", async () => {
    // approvalId "ab", tenant "c" vs approvalId "a", tenant "bc" in a naive concatenation
    const a = await approvalChallenge({ ...RECORD, deployment: "ab", provider: "c" }, NONCE, WHO, "");
    const b = await approvalChallenge({ ...RECORD, deployment: "a", provider: "bc" }, NONCE, WHO, "");
    expect(a.b64url).not.toBe(b.b64url);
    const c = await approvalChallenge({ ...RECORD, capability: "x:y", targetKey: "z" }, NONCE, WHO, "");
    const d = await approvalChallenge({ ...RECORD, capability: "x:", targetKey: "yz" }, NONCE, WHO, "");
    expect(c.b64url).not.toBe(d.b64url);
  });

  it("refuses malformed inputs instead of hashing them", async () => {
    const bad: [ApprovalChallengeFields, string, { tenant: string; userId: string }][] = [
      [{ ...RECORD, approvalId: "short" }, NONCE, WHO],
      [RECORD, "short", WHO],
      [RECORD, NONCE, { ...WHO, tenant: "ACME" }],
      [RECORD, NONCE, { ...WHO, userId: "x" }],
      [{ ...RECORD, expiresAt: 1.5 }, NONCE, WHO],
      [{ ...RECORD, expiresAt: Number.NaN }, NONCE, WHO],
      [{ ...RECORD, deployment: 5 as unknown as string }, NONCE, WHO],
    ];
    for (const [r, n, w] of bad) {
      await expect(approvalChallenge(r, n, w, "")).rejects.toThrow("papers-please: invalid_request");
    }
  });
});

describe("purpose challenges (Q10)", () => {
  const binding = "9".repeat(64);

  it("is SHA-256(LP(domain) || LP(purpose) || LP(nonce) || LP(tenant) || LP(userId) || LP(bindingDigest))", async () => {
    const want = await sha256(
      concatBytes(lp(PURPOSE_CHALLENGE_DOMAIN), lp("enrol"), lp(NONCE), lp(WHO.tenant), lp(WHO.userId), lp(binding)),
    );
    expect(PURPOSE_CHALLENGE_DOMAIN).toBe("papers-please-purpose-v1");
    const c = await purposeChallenge("enrol", NONCE, WHO.tenant, WHO.userId, binding);
    expect(c.b64url).toBe(b64url(want));
  });

  it("purpose challenges differ by purpose and binding", async () => {
    const seen = new Set<string>();
    for (const p of PLAIN_PURPOSES) seen.add((await purposeChallenge(p, NONCE, WHO.tenant, WHO.userId, binding)).b64url);
    expect(seen.size).toBe(PLAIN_PURPOSES.length);
    seen.add((await purposeChallenge("link", NONCE, WHO.tenant, WHO.userId, "8".repeat(64))).b64url);
    seen.add((await purposeChallenge("link", newNonce(), WHO.tenant, WHO.userId, binding)).b64url);
    seen.add((await purposeChallenge("link", NONCE, "beta", WHO.userId, binding)).b64url);
    seen.add((await purposeChallenge("link", NONCE, WHO.tenant, newUserId(), binding)).b64url);
    expect(seen.size).toBe(PLAIN_PURPOSES.length + 4);
  });

  it("an approval challenge never equals a purpose challenge over the same strings", async () => {
    const a = await approvalChallenge(RECORD, NONCE, WHO, "");
    const p = await purposeChallenge("admin", NONCE, WHO.tenant, WHO.userId, binding);
    expect(a.b64url).not.toBe(p.b64url);
  });

  it("refuses an unknown purpose or a binding that is not 64 lower-case hex", async () => {
    await expect(purposeChallenge("approve" as never, NONCE, WHO.tenant, WHO.userId, binding)).rejects.toThrow("papers-please: invalid_request");
    await expect(purposeChallenge("enrol", NONCE, WHO.tenant, WHO.userId, "A".repeat(64))).rejects.toThrow("papers-please: invalid_request");
    await expect(purposeChallenge("enrol", NONCE, WHO.tenant, WHO.userId, "")).rejects.toThrow("papers-please: invalid_request");
  });
});

describe("binding digest (canonical JSON)", () => {
  it("ignores insertion order and hashes the canonical JSON", async () => {
    expect(await bindingDigestOf({ b: 1, a: 2 })).toBe(await bindingDigestOf({ a: 2, b: 1 }));
    expect(await bindingDigestOf({ a: 1 })).toBe(hexOf(await sha256(utf8('{"a":1}'))));
    // a literal: SHA-256 of the 7 bytes {"a":1}, so the digest is pinned, not only recomputed
    expect(await bindingDigestOf({ a: 1 })).toBe("015abd7f5cc57a2dd94b7590f04ad8084273905ee33ec5cebeae62276a97f862");
    expect(await bindingDigestOf({ a: 1 })).not.toBe(await bindingDigestOf({ a: "1" }));
  });

  it("refuses values JSON cannot represent exactly", async () => {
    for (const v of [undefined, Number.NaN, Infinity, () => 1, new Date(0), new Map(), { a: undefined }, [undefined], 10n, "\ud800"]) {
      await expect(bindingDigestOf(v)).rejects.toThrow("papers-please: invalid_request");
    }
  });
});

describe("purpose challenges: the pp device purposes (P4B-03, D18)", () => {
  const binding = "7".repeat(64);
  const identityRef = "6".repeat(64);

  it("the two new purposes bind and verify", async () => {
    expect(PURPOSES.slice(0, 7)).toEqual(["enrol", "add-passkey", "remove-passkey", "link", "admin", "enrol-device", "device-allow"]);
    for (const purpose of ["enrol-device", "device-allow"] as const) {
      expect(isPurpose(purpose)).toBe(true);
      // bind: the challenge is the Q10 formula over this purpose and binding
      const want = await sha256(concatBytes(lp(PURPOSE_CHALLENGE_DOMAIN), lp(purpose), lp(NONCE), lp(WHO.tenant), lp(WHO.userId), lp(binding)));
      const c = await purposeChallenge(purpose, NONCE, WHO.tenant, WHO.userId, binding);
      expect(c.b64url).toBe(b64url(want));
      // and differs from every other purpose's over the same strings
      for (const other of PLAIN_PURPOSES.filter((p) => p !== purpose)) {
        expect((await purposeChallenge(other, NONCE, WHO.tenant, WHO.userId, binding)).b64url).not.toBe(c.b64url);
      }
      // verify: a nonce minted for the purpose is accepted for exactly that purpose and binding, once
      await inUserDo((s) => {
        const sql = s.storage.sql;
        const nonce = mint(sql, { purpose, identityRef, bindingDigest: binding }, s.now());
        // an assertion ceremony, so it claims the user's one current passkey ceremony
        expect(isCurrentPasskeyCeremony(sql, nonce, s.now())).toBe(true);
        expect(checkUnused(sql, nonce, { purpose: "add-passkey", identityRef, bindingDigest: binding }, s.now())).toBe(false);
        expect(checkUnused(sql, nonce, { purpose, identityRef, bindingDigest: "8".repeat(64) }, s.now())).toBe(false);
        expect(checkUnused(sql, nonce, { purpose, identityRef, bindingDigest: binding }, s.now())).toBe(true);
        s.storage.transactionSync(() => consumeInTx(sql, nonce, { purpose, identityRef, bindingDigest: binding }, s.now()));
        expect(checkUnused(sql, nonce, { purpose, identityRef, bindingDigest: binding }, s.now())).toBe(false);
      });
    }
    expect(isPurpose("enrol-devices")).toBe(false);
  });
});

// ---------------------------------------------------------------------------
// Card D2: approval challenge v2 and the standing challenge (S5, s4.2, s4.3)

/** LP(s) built by hand (u32 big-endian length, UTF-8 bytes), independent of src/util/lp. */
function handLp(s: string): Uint8Array {
  const b = new TextEncoder().encode(s);
  const out = new Uint8Array(4 + b.length);
  new DataView(out.buffer).setUint32(0, b.length, false);
  out.set(b, 4);
  return out;
}

/** Lower-case hex SHA-256 over the hand-built LP of each string, via crypto.subtle. */
async function handDigest(fields: string[]): Promise<string> {
  const parts = fields.map(handLp);
  const all = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) {
    all.set(p, o);
    o += p.length;
  }
  const d = new Uint8Array(await crypto.subtle.digest("SHA-256", all));
  return [...d].map((x) => x.toString(16).padStart(2, "0")).join("");
}

/** Fixed inputs, so the known answers below are literals (computed independently with Python's hashlib). */
const K_WHO = { tenant: "acme", userId: "A".repeat(22) };
const K_NONCE = "N".repeat(43);
const K_RECORD: ApprovalChallengeFields = { ...RECORD, approvalId: "B".repeat(22) };
const K_FIELDS = ["gmail-test", "gmail", "gmail:send", "a".repeat(64), "s".repeat(22), "1795000000000", "b".repeat(64), "c".repeat(64)];
const D64 = "d".repeat(64);
const E64 = "e".repeat(64);

describe("approval challenge v2 and the standing challenge (Card D2)", () => {
  it("the approval challenge is v2 and binds the standing spec digest (empty LP when none)", async () => {
    expect(APPROVAL_CHALLENGE_DOMAIN).toBe("papers-please-approval-v2");
    const empty = await approvalChallenge(K_RECORD, K_NONCE, K_WHO, "");
    const present = await approvalChallenge(K_RECORD, K_NONCE, K_WHO, D64);
    // known answers (hashlib over the same hand-built bytes)
    expect(hexOf(empty.bytes)).toBe("ec185161d4ed5518cd4989ebf97138b184f332cdf736a40845b9d75ecf8d2d85");
    expect(hexOf(present.bytes)).toBe("af47d23ead8ae87b67082306a6369cec05d7065dfd5f9282dd84b7a32f817a2f");
    // and the same, recomputed here with crypto.subtle over hand-built LP fields: v1's fields in order, then LP(digest)
    const head = ["papers-please-approval-v2", K_RECORD.approvalId, K_NONCE, K_WHO.tenant, K_WHO.userId, ...K_FIELDS];
    expect(hexOf(empty.bytes)).toBe(await handDigest([...head, ""]));
    expect(hexOf(present.bytes)).toBe(await handDigest([...head, D64]));
    expect(empty.b64url).toBe(b64url(empty.bytes));
    // the empty LP is present (four zero bytes), not omitted: v2 without the last field is another challenge
    expect(hexOf(empty.bytes)).not.toBe(await handDigest(head));
    // and v1 (old domain, no last field) is another challenge again
    expect(hexOf(empty.bytes)).not.toBe(await handDigest(["papers-please-approval-v1", ...head.slice(1)]));
  });

  it("a different standingSpecDigest gives a different challenge", async () => {
    const seen = new Set<string>();
    for (const d of ["", D64, E64, "0".repeat(64), "0".repeat(63) + "1"]) seen.add((await approvalChallenge(K_RECORD, K_NONCE, K_WHO, d)).b64url);
    expect(seen.size).toBe(5);
    // LP framing keeps (fields, digest) injective: moving bytes from the last record field into the digest
    // (which a naive concatenation would not notice) gives another challenge
    const shifted = await approvalChallenge({ ...K_RECORD, displaySnapshotDigest: "c".repeat(64) + D64 }, K_NONCE, K_WHO, "");
    const split = await approvalChallenge({ ...K_RECORD, displaySnapshotDigest: "c".repeat(64) }, K_NONCE, K_WHO, D64);
    expect(shifted.b64url).not.toBe(split.b64url);
    // and an empty displaySnapshotDigest with a present digest is not the present one with an empty digest
    const a = await approvalChallenge({ ...K_RECORD, displaySnapshotDigest: "" }, K_NONCE, K_WHO, D64);
    const b = await approvalChallenge({ ...K_RECORD, displaySnapshotDigest: D64 }, K_NONCE, K_WHO, "");
    expect(a.b64url).not.toBe(b.b64url);
  });

  it("refuses a standingSpecDigest that is not exactly empty or 64 lower-case hex (never hashes it)", async () => {
    const bad: unknown[] = [
      undefined,
      null,
      0,
      64,
      " ",
      "D".repeat(64),
      "d".repeat(63),
      "d".repeat(65),
      "g".repeat(64),
      ` ${"d".repeat(63)}`,
      `${"d".repeat(64)}\n`,
      "d".repeat(32),
      ["d".repeat(64)],
      { toString: () => "d".repeat(64) },
      new String("d".repeat(64)),
    ];
    for (const d of bad) {
      await expect(approvalChallenge(K_RECORD, K_NONCE, K_WHO, d as string), String(d)).rejects.toThrow("papers-please: invalid_request");
    }
  });

  it("the standing challenge binds nonce, tenant, userId and spec digest, and never equals an approval or purpose challenge", async () => {
    expect(STANDING_CHALLENGE_DOMAIN).toBe("papers-please-standing-v1");
    const c = await standingChallenge(K_NONCE, K_WHO.tenant, K_WHO.userId, E64);
    expect(hexOf(c.bytes)).toBe("a523665a44f5a40e38e0bfc3e17b4b66e3205616eff60be566e0a9e6572b6e6d");
    expect(hexOf(c.bytes)).toBe(await handDigest(["papers-please-standing-v1", K_NONCE, K_WHO.tenant, K_WHO.userId, E64]));
    expect(c.b64url).toBe(b64url(c.bytes));
    expect(c.bytes.length).toBe(32);
    // each bound field changes it
    const seen = new Set([c.b64url]);
    seen.add((await standingChallenge(newNonce(), K_WHO.tenant, K_WHO.userId, E64)).b64url);
    seen.add((await standingChallenge(K_NONCE, "beta", K_WHO.userId, E64)).b64url);
    seen.add((await standingChallenge(K_NONCE, K_WHO.tenant, newUserId(), E64)).b64url);
    seen.add((await standingChallenge(K_NONCE, K_WHO.tenant, K_WHO.userId, D64)).b64url);
    expect(seen.size).toBe(5);
    // domain separation: the first LP field (the domain) differs for every challenge kind, so no inputs make
    // two kinds hash the same bytes
    const domains = [APPROVAL_CHALLENGE_DOMAIN, PURPOSE_CHALLENGE_DOMAIN, STANDING_CHALLENGE_DOMAIN];
    expect(new Set(domains).size).toBe(3);
    // over the same strings: not any purpose challenge, not an approval challenge with or without a digest
    for (const p of PLAIN_PURPOSES) {
      expect((await purposeChallenge(p, K_NONCE, K_WHO.tenant, K_WHO.userId, E64)).b64url).not.toBe(c.b64url);
    }
    for (const d of ["", E64]) expect((await approvalChallenge(K_RECORD, K_NONCE, K_WHO, d)).b64url).not.toBe(c.b64url);
    // nor the purpose formula with the purpose "standing-create" (were anything to compute it)
    expect(await handDigest([PURPOSE_CHALLENGE_DOMAIN, "standing-create", K_NONCE, K_WHO.tenant, K_WHO.userId, E64])).not.toBe(hexOf(c.bytes));
  });

  it("the standing challenge refuses a spec digest that is not 64 lower-case hex, and a malformed nonce, tenant or userId", async () => {
    for (const d of ["", "E".repeat(64), "e".repeat(63), "e".repeat(65), undefined, null, 1]) {
      await expect(standingChallenge(K_NONCE, K_WHO.tenant, K_WHO.userId, d as string), String(d)).rejects.toThrow("papers-please: invalid_request");
    }
    await expect(standingChallenge("short", K_WHO.tenant, K_WHO.userId, E64)).rejects.toThrow("papers-please: invalid_request");
    await expect(standingChallenge(K_NONCE, "ACME", K_WHO.userId, E64)).rejects.toThrow("papers-please: invalid_request");
    await expect(standingChallenge(K_NONCE, K_WHO.tenant, "x", E64)).rejects.toThrow("papers-please: invalid_request");
  });

  it("standing-create is a purpose", async () => {
    expect(isPurpose("standing-create")).toBe(true);
    expect(PURPOSES).toEqual(["enrol", "add-passkey", "remove-passkey", "link", "admin", "enrol-device", "device-allow", "standing-create"]);
    // its challenge is the standing challenge only: the purpose formula refuses it
    await expect(purposeChallenge("standing-create", K_NONCE, K_WHO.tenant, K_WHO.userId, E64)).rejects.toThrow("papers-please: invalid_request");
    expect(isPurpose("standing")).toBe(false);
    expect(isPurpose("standing-create ")).toBe(false);
  });
});
