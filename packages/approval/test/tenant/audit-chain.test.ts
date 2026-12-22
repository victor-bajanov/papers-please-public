// SPDX-License-Identifier: BUSL-1.1
import { describe, expect, it, vi } from "vitest";
import {
  AUDIT_GENESIS,
  appendAudit,
  auditChainRpc,
  canonicalJson,
  readAudit,
  CANONICAL_JSON_MAX_DEPTH,
  AUDIT_UNMASKED_SQL,
  READ_AUDIT_REDACTED_SQL,
  READ_AUDIT_SQL,
  verifyChain,
  verifyChainPage,
  type AuditRowInput,
} from "../../src/tenant/audit-chain";
import { utf8 } from "../../src/util/bytes";
import { lp, ref12, sha256Hex, sha256HexSync } from "../../src/util/lp";
import { isRefusal } from "../../src/util/errors";
import { inTenantDo } from "./support";

const ROW: AuditRowInput = {
  event: "approval.approved",
  userId: "AAAAAAAAAAAAAAAAAAAAAA",
  actor: { issuer: "https://team.example", subject: "sub-1", email: "a@example.com", credentialRef: "abc", ip: "2001:db8::/64" },
  approvalRef: "0123456789ab",
  deployment: "gmail-test",
  capability: "gmail:send",
  targetKey: "f".repeat(64),
  sessionRef: "0123456789abcdef",
  tier: 2,
  policyVersion: 1,
  state: "approved",
  displaySnapshot: { headline: "Send mail", facts: { to: "x@y" } },
  reason: "the model said so",
};

describe("audit chain", () => {
  it("the synchronous SHA-256 matches WebCrypto across block boundaries", async () => {
    for (const n of [0, 1, 55, 56, 63, 64, 65, 119, 120, 1000]) {
      const bytes = crypto.getRandomValues(new Uint8Array(n));
      expect(sha256HexSync(bytes), `length ${n}`).toBe(await sha256Hex(bytes));
    }
    expect(sha256HexSync(utf8("abc"))).toBe("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  });

  it("canonicalJson sorts keys at every depth and refuses non-finite numbers", () => {
    expect(canonicalJson({ b: 1, a: { d: [1, { z: 1, y: null }], c: "x" } })).toBe('{"a":{"c":"x","d":[1,{"y":null,"z":1}]},"b":1}');
    expect(() => canonicalJson({ a: Number.NaN })).toThrow();
    expect(() => canonicalJson({ a: undefined })).not.toThrow();
  });

  it("canonicalJson refuses nesting deeper than the cap with invalid_request, never a stack overflow", () => {
    expect(CANONICAL_JSON_MAX_DEPTH).toBe(32);
    const nest = (n: number): unknown => {
      let v: unknown = 1;
      for (let i = 0; i < n; i++) v = { a: v };
      return v;
    };
    expect(() => canonicalJson(nest(32))).not.toThrow();
    for (const n of [33, 20000]) {
      let e: unknown;
      try {
        canonicalJson(nest(n));
      } catch (x) {
        e = x;
      }
      expect(isRefusal(e, "invalid_request"), `depth ${n}`).toBe(true);
    }
    let arr: unknown = 1;
    for (let i = 0; i < 40; i++) arr = [arr];
    expect(() => canonicalJson(arr)).toThrow("papers-please: invalid_request");
  });

  it("a lone surrogate in a text field is refused and the chain still verifies", async () => {
    await inTenantDo(async (s, t) => {
      appendAudit(s, ROW);
      const bad: AuditRowInput[] = [
        { ...ROW, reason: "x\uD800y" },
        { ...ROW, capability: "\uDC00" },
        { ...ROW, targetKey: "a\uD800" },
        { ...ROW, state: "\uD800" },
        { ...ROW, actor: { email: "a\uD800@example.com" } },
        { ...ROW, actor: { subject: "\uDFFF" } },
      ];
      for (const row of bad) {
        let e: unknown;
        try {
          appendAudit(s, row);
        } catch (x) {
          e = x;
        }
        expect(isRefusal(e, "invalid_request"), JSON.stringify(row)).toBe(true);
      }
      // a well-formed astral character is fine
      appendAudit(s, { ...ROW, reason: "ok \u{1F600}" });
      expect(verifyChain(s)).toEqual({ ok: true, count: 2 });
      await t.settle();
    });
  });

  it("verifyChainPage checks the chain a page at a time from a checkpoint", async () => {
    await inTenantDo(async (s, t) => {
      for (let i = 0; i < 5; i++) appendAudit(s, { ...ROW, policyVersion: i + 1 });
      const p1 = verifyChainPage(s, { limit: 2 });
      if (!p1.ok) throw new Error("unreachable");
      expect([p1.checked, p1.done, p1.checkpoint.seq]).toEqual([2, false, 2]);
      const p2 = verifyChainPage(s, { after: p1.checkpoint, limit: 2 });
      if (!p2.ok) throw new Error("unreachable");
      expect([p2.checked, p2.done, p2.checkpoint.seq]).toEqual([2, false, 4]);
      const p3 = verifyChainPage(s, { after: p2.checkpoint, limit: 2 });
      expect(p3).toMatchObject({ ok: true, checked: 1, done: true, checkpoint: { seq: 5 } });
      // a forged checkpoint fails at the next row
      expect(verifyChainPage(s, { after: { seq: 2, prevHash: "0".repeat(64) }, limit: 2 })).toEqual({ ok: false, atSeq: 3 });
      // tampering inside a later page is found on that page
      s.storage.sql.exec("UPDATE audit SET reason = 'edited' WHERE seq = 4");
      expect(verifyChainPage(s, { after: p1.checkpoint, limit: 2 })).toEqual({ ok: false, atSeq: 4 });
      expect(verifyChain(s)).toEqual({ ok: false, atSeq: 4 });
      await t.settle();
    });
  });

  it("append chains prevHash", async () => {
    await inTenantDo(async (s, t) => {
      const a = appendAudit(s, ROW);
      t.clock.advance(1);
      const b = appendAudit(s, { ...ROW, event: "grant.redeemed" });
      expect([a.seq, b.seq]).toEqual([1, 2]);
      const rows = readAudit(s, { after: 0, limit: 10, redactForAdmin: false }).rows;
      expect(rows).toHaveLength(2);
      const [r1, r2] = rows as [(typeof rows)[0], (typeof rows)[0]];
      const content1 = canonicalJson({ ...r1, prevHash: undefined });
      expect(r1.prevHash).toBe(await sha256Hex(lp(AUDIT_GENESIS), lp(content1)));
      const content2 = canonicalJson({ ...r2, prevHash: undefined });
      expect(r2.prevHash).toBe(await sha256Hex(lp(r1.prevHash), lp(content2)));
      expect(r1.tenant).toBe("acme");
      expect(r1.ts).toBe(s.now() - 1);
      expect(r1.displaySnapshot).toBe(canonicalJson(ROW.displaySnapshot));
      expect(verifyChain(s)).toEqual({ ok: true, count: 2 });
      await t.settle();
    });
  });

  it("a tenant row's AUDIT line carries ref12 of its new prevHash, and no content", async () => {
    const lines: string[] = [];
    const spy = vi.spyOn(console, "log").mockImplementation((l: unknown) => {
      lines.push(String(l));
    });
    try {
      await inTenantDo(async (s, t) => {
        appendAudit(s, ROW);
        await t.settle();
        const [row] = readAudit(s, { after: 0, limit: 1, redactForAdmin: false }).rows;
        expect(lines).toHaveLength(1);
        const o = JSON.parse(lines[0]!.slice("AUDIT ".length)) as Record<string, unknown>;
        expect(o.chainRef).toBe(await ref12(row!.prevHash));
        expect(lines[0]).not.toContain(row!.prevHash);
        for (const secret of [ROW.reason!, "Send mail", ROW.actor!.email!, ROW.actor!.subject!]) expect(lines[0]).not.toContain(secret);
      });
    } finally {
      spy.mockRestore();
    }
  });

  it("verifyChain detects a deleted or reordered row", async () => {
    await inTenantDo(async (s, t) => {
      for (let i = 0; i < 4; i++) appendAudit(s, { ...ROW, policyVersion: i + 1 });
      expect(verifyChain(s)).toEqual({ ok: true, count: 4 });
      s.storage.sql.exec("DELETE FROM audit WHERE seq = 2");
      expect(verifyChain(s)).toEqual({ ok: false, atSeq: 3 });
      await t.settle();
    });
    await inTenantDo(async (s, t) => {
      for (let i = 0; i < 3; i++) appendAudit(s, { ...ROW, policyVersion: i + 1 });
      // swap the contents of rows 2 and 3, keeping their seq numbers
      s.storage.sql.exec("UPDATE audit SET seq = -2 WHERE seq = 2");
      s.storage.sql.exec("UPDATE audit SET seq = 2 WHERE seq = 3");
      s.storage.sql.exec("UPDATE audit SET seq = 3 WHERE seq = -2");
      expect(verifyChain(s).ok).toBe(false);
      await t.settle();
    });
    await inTenantDo(async (s, t) => {
      for (let i = 0; i < 3; i++) appendAudit(s, { ...ROW, policyVersion: i + 1 });
      s.storage.sql.exec("DELETE FROM audit WHERE seq = 1");
      expect(verifyChain(s)).toEqual({ ok: false, atSeq: 2 });
      await t.settle();
    });
  });

  it("verifyChain detects an edited row", async () => {
    await inTenantDo(async (s, t) => {
      appendAudit(s, ROW);
      appendAudit(s, ROW);
      s.storage.sql.exec("UPDATE audit SET reason = 'edited' WHERE seq = 1");
      expect(verifyChain(s)).toEqual({ ok: false, atSeq: 1 });
      await t.settle();
    });
  });

  it("appending the same (source, sourceSeq) twice stores one row", async () => {
    await inTenantDo(async (s, t) => {
      const a = appendAudit(s, { ...ROW, sourceSeq: 7 });
      const b = appendAudit(s, { ...ROW, sourceSeq: 7, reason: "different" });
      expect(b).toEqual({ seq: a.seq, duplicate: true });
      appendAudit(s, { ...ROW, sourceSeq: 8 });
      // the same outbox seq from another user is a different source
      appendAudit(s, { ...ROW, userId: "BBBBBBBBBBBBBBBBBBBBBB", sourceSeq: 7 });
      const rows = readAudit(s, { after: 0, limit: 10, redactForAdmin: false }).rows;
      expect(rows.map((r) => [r.source, r.sourceSeq])).toEqual([
        ["user:AAAAAAAAAAAAAAAAAAAAAA", 7],
        ["user:AAAAAAAAAAAAAAAAAAAAAA", 8],
        ["user:BBBBBBBBBBBBBBBBBBBBBB", 7],
      ]);
      expect(rows[0]!.reason).toBe(ROW.reason);
      await t.settle();
    });
  });

  it("a sourceSeq without a userId, an unknown event or a bad field is invalid_request", async () => {
    await inTenantDo((s) => {
      const bad: unknown[] = [
        { ...ROW, userId: undefined, sourceSeq: 1 },
        { ...ROW, event: "approval.stolen" },
        { ...ROW, tier: "2" },
        { ...ROW, sourceSeq: -1 },
        { ...ROW, actor: "me" },
        { ...ROW, userId: "short" },
        null,
      ];
      for (const row of bad) {
        let e: unknown;
        try {
          appendAudit(s, row as AuditRowInput);
        } catch (x) {
          e = x;
        }
        expect(isRefusal(e, "invalid_request"), JSON.stringify(row)).toBe(true);
      }
      expect(readAudit(s, { after: 0, limit: 10, redactForAdmin: false }).rows).toEqual([]);
    });
  });

  it("admin read omits displaySnapshot and reason", async () => {
    await inTenantDo(async (s, t) => {
      appendAudit(s, ROW);
      const [admin] = readAudit(s, { after: 0, limit: 10, redactForAdmin: true }).rows;
      expect(admin).toBeDefined();
      expect("displaySnapshot" in admin!).toBe(false);
      expect("reason" in admin!).toBe(false);
      expect(admin!.capability).toBe("gmail:send");
      const [full] = readAudit(s, { after: 0, limit: 10, redactForAdmin: false }).rows;
      expect(full!.reason).toBe(ROW.reason);
      await t.settle();
    });
  });

  it("the redacted read statement names every audit column but displaySnapshot and reason, plus only the derived unmasked flag; the full one is unchanged (Q16, S4-c, SEC L1)", async () => {
    expect(READ_AUDIT_SQL).toBe("SELECT * FROM audit WHERE seq > ? ORDER BY seq LIMIT ?");
    expect(READ_AUDIT_REDACTED_SQL).not.toContain("reason");
    expect(READ_AUDIT_REDACTED_SQL).not.toContain("*");
    // displaySnapshot is read only inside the fixed expression that derives one boolean from its top-level `masking`
    expect(AUDIT_UNMASKED_SQL).toBe("CASE WHEN json_valid(displaySnapshot) THEN json_extract(displaySnapshot, '$.masking') IS 'off' ELSE 0 END AS unmasked");
    const m = /^SELECT (.+) FROM audit WHERE seq > \? ORDER BY seq LIMIT \?$/.exec(READ_AUDIT_REDACTED_SQL);
    expect(m).not.toBeNull();
    const list = m![1]!;
    expect(list.endsWith(`, ${AUDIT_UNMASKED_SQL}`)).toBe(true);
    const plain = list.slice(0, list.length - AUDIT_UNMASKED_SQL.length - 2);
    expect(plain).not.toContain("displaySnapshot");
    const named = plain.split(",").map((c) => c.trim());
    await inTenantDo((s) => {
      appendAudit(s, ROW);
      const columns = s.storage.sql.exec<{ name: string }>("SELECT name FROM pragma_table_info('audit') ORDER BY cid").toArray().map((r) => r.name);
      expect(named).toEqual(columns.filter((c) => c !== "displaySnapshot" && c !== "reason"));
      expect(columns).not.toContain("unmasked");
    });
  });

  it("a redacted read derives unmasked from the snapshot's top-level masking off and shows nothing else of it (SEC L1)", async () => {
    const { displaySnapshot: _d, reason: _r, ...bare } = ROW;
    await inTenantDo(async (s, t) => {
      // an unmasked device approval's decision row, and an unmasked standing use
      appendAudit(s, { ...bare, displaySnapshot: { masking: "off" } });
      appendAudit(s, { ...bare, displaySnapshot: { standingId: "ZZSTANDINGIDMARKER0001", useNumber: 3, usesInLastHour: 1, notify: true, masking: "off" } });
      // masked: no masking member, a nested one, another value, a request-shaped snapshot, none at all
      appendAudit(s, { ...bare, displaySnapshot: { standingId: "ZZSTANDINGIDMARKER0002", useNumber: 1, usesInLastHour: 1, notify: false } });
      appendAudit(s, { ...bare, displaySnapshot: { facts: { masking: "off" } } });
      appendAudit(s, { ...bare, displaySnapshot: { masking: "OFF" } });
      appendAudit(s, ROW);
      appendAudit(s, bare);
      const rows = readAudit(s, { after: 0, limit: 10, redactForAdmin: true }).rows;
      expect(rows.map((r) => r.unmasked)).toEqual([true, true, false, false, false, false, false]);
      for (const r of rows) {
        expect(typeof r.unmasked).toBe("boolean");
        expect("displaySnapshot" in r).toBe(false);
        expect("reason" in r).toBe(false);
      }
      const json = JSON.stringify(rows);
      for (const leak of ["ZZSTANDINGIDMARKER0001", "ZZSTANDINGIDMARKER0002", "useNumber", "usesInLastHour", "notify", "masking", "facts", "Send mail", ROW.reason!]) {
        expect(json).not.toContain(leak);
      }
      // the full read is unchanged: it carries the snapshot itself, not the derived flag
      for (const r of readAudit(s, { after: 0, limit: 10, redactForAdmin: false }).rows) expect("unmasked" in r).toBe(false);
      await t.settle();
    });
  });

  it("a stored snapshot that is not JSON reads as masked, and does not fail the redacted read (SEC L1)", async () => {
    await inTenantDo(async (s, t) => {
      appendAudit(s, { ...ROW, displaySnapshot: { masking: "off" } });
      s.storage.sql.exec("UPDATE audit SET displaySnapshot = 'not json {masking: off}' WHERE seq = 1");
      const [r] = readAudit(s, { after: 0, limit: 10, redactForAdmin: true }).rows;
      expect(r!.unmasked).toBe(false);
      await t.settle();
    });
  });

  it("a redacted read leaves out displaySnapshot and reason entirely and keeps every other field of the full read (C6)", async () => {
    await inTenantDo(async (s, t) => {
      const big = { headline: "Send mail", facts: { body: "b".repeat(60_000) } };
      appendAudit(s, { ...ROW, displaySnapshot: big });
      const { displaySnapshot: _snap, reason: _reason, ...bare } = ROW;
      appendAudit(s, bare);
      const full = readAudit(s, { after: 0, limit: 10, redactForAdmin: false }).rows;
      expect(full).toHaveLength(2);
      expect(full[0]!.displaySnapshot).toBe(canonicalJson(big));
      expect(full[0]!.reason).toBe(ROW.reason);
      expect("displaySnapshot" in full[1]! && "reason" in full[1]!).toBe(true);
      expect(full[1]!.displaySnapshot).toBeNull();
      // anything but an explicit false is redacted
      const variants: unknown[] = [
        { after: 0, limit: 10, redactForAdmin: true },
        { after: 0, limit: 10 },
        { after: 0, limit: 10, redactForAdmin: undefined },
        { after: 0, limit: 10, redactForAdmin: "false" },
        { after: 0, limit: 10, redactForAdmin: 0 },
        { after: 0, limit: 10, redactForAdmin: null },
      ];
      for (const args of variants) {
        const rows = readAudit(s, args as Parameters<typeof readAudit>[1]).rows;
        expect(rows, JSON.stringify(args)).toHaveLength(2);
        for (const [i, r] of rows.entries()) {
          expect("displaySnapshot" in r, JSON.stringify(args)).toBe(false);
          expect("reason" in r, JSON.stringify(args)).toBe(false);
          const { displaySnapshot: _d, reason: _r, ...rest } = full[i]!;
          // the one addition is the derived masking flag (SEC L1)
          expect(r).toEqual({ ...rest, unmasked: false });
          expect(Object.keys(r).sort()).toEqual([...Object.keys(rest), "unmasked"].sort());
        }
      }
      expect(verifyChain(s)).toEqual({ ok: true, count: 2 });
      await t.settle();
    });
  });

  it("readAudit pages by seq and caps the limit", async () => {
    await inTenantDo(async (s, t) => {
      for (let i = 0; i < 5; i++) appendAudit(s, ROW);
      const p1 = readAudit(s, { after: 0, limit: 2, redactForAdmin: true });
      expect(p1.rows.map((r) => r.seq)).toEqual([1, 2]);
      expect(p1.next).toBe(2);
      const p3 = readAudit(s, { after: 4, limit: 2, redactForAdmin: true });
      expect(p3.rows.map((r) => r.seq)).toEqual([5]);
      expect(p3.next).toBeNull();
      expect(readAudit(s, { after: 0, limit: 100000, redactForAdmin: true }).rows).toHaveLength(5);
      await t.settle();
    });
  });

  it("the Rpc factory appends and reads", async () => {
    await inTenantDo(async (s, t) => {
      const rpc = auditChainRpc(s);
      await rpc.appendAudit({ ...ROW, sourceSeq: 1 });
      await rpc.appendAudit({ ...ROW, sourceSeq: 1 });
      expect((await rpc.readAudit({ after: 0, limit: 10, redactForAdmin: true })).rows).toHaveLength(1);
      expect(await rpc.verifyChain()).toEqual({ ok: true, count: 1 });
      await t.settle();
    });
  });
});
