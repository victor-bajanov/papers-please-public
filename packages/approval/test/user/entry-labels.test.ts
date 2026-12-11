// SPDX-License-Identifier: BUSL-1.1
/**
 * Approval redesign card C: the owner's store of vault entry labels
 * (`entry_label`, one row per vault ref). Display-only: nothing that decides
 * or verifies reads it (C8). The argument check is strict: 1..16 distinct
 * refs, each a valid release ref, each label non-empty, clean and at most
 * `VAULT_LIMITS.label` UTF-16 units.
 */
import { VAULT_LIMITS } from "@papers-please/contract";
import { describe, expect, it } from "vitest";
import { checkEntryLabels, deleteAllEntryLabels, entryLabelsOf, storeEntryLabels } from "../../src/user/entry-labels";
import { ensureUserSchema } from "../../src/storage/migrate";
import { inUserDo } from "./support";
// the vault Worker's own label cleaner (test-only import: S22 scans src, never tests), so the two sides cannot drift
import { cleanLabel, usableLabel } from "../../../vault/src/util/clean-label";
import { visiblyBlank } from "../../src/util/clean-text";
import { corpusFor } from "../fixtures/hostile-corpus";

describe("checkEntryLabels", () => {
  it("accepts 1..16 distinct refs with clean labels, as fresh plain objects with only ref and label", () => {
    const got = checkEntryLabels([{ ref: "cf-acct", label: "Cloudflare account" }]);
    expect(got).toStrictEqual([{ ref: "cf-acct", label: "Cloudflare account" }]);
    expect(Object.getPrototypeOf(got![0])).toBe(Object.prototype);
    const sixteen = Array.from({ length: VAULT_LIMITS.fieldsPerRelease }, (_, i) => ({ ref: `r${i}`, label: `L${i}` }));
    expect(checkEntryLabels(sixteen)).toStrictEqual(sixteen);
    expect(checkEntryLabels([{ ref: "a", label: "x".repeat(VAULT_LIMITS.label) }])).not.toBeNull();
  });

  it("refuses every shape that is not exactly that (null, no detail)", () => {
    const seventeen = Array.from({ length: VAULT_LIMITS.fieldsPerRelease + 1 }, (_, i) => ({ ref: `r${i}`, label: `L${i}` }));
    const getter = { ref: "a" } as Record<string, unknown>;
    Object.defineProperty(getter, "label", { enumerable: true, get: () => "x" });
    const bad: unknown[] = [
      undefined,
      null,
      "x",
      {},
      [],
      seventeen,
      [null],
      ["a"],
      [{ ref: "a" }],
      [{ label: "x" }],
      [{ ref: "a", label: "x", extra: 1 }],
      [{ ref: "a", label: "" }],
      // visibly blank: only a default-ignorable mark (U+034F, which cleaning keeps), or a lone space (review finding 2)
      [{ ref: "a", label: "\u034F" }],
      [{ ref: "a", label: " " }],
      [{ ref: "a", label: "Fine" }, { ref: "b", label: "\u034F" }],
      [{ ref: "a", label: 3 }],
      [{ ref: "", label: "x" }],
      [{ ref: "..", label: "x" }],
      [{ ref: "a/b", label: "x" }],
      [{ ref: "r".repeat(VAULT_LIMITS.ref + 1), label: "x" }],
      [{ ref: "a", label: "x".repeat(VAULT_LIMITS.label + 1) }],
      [{ ref: "a", label: "line\nbreak" }],
      [{ ref: "a", label: "bidi \u202e override" }],
      [{ ref: "a", label: "zero\u200bwidth" }],
      [{ ref: "a", label: "two  spaces" }],
      [{ ref: "a", label: "lone \ud800 surrogate" }],
      [{ ref: "a", label: "x" }, { ref: "a", label: "y" }],
      [getter],
      [Object.assign(Object.create({ inherited: 1 }), { ref: "a", label: "x" })],
    ];
    for (const b of bad) expect(checkEntryLabels(b), JSON.stringify(b) ?? String(b)).toBeNull();
  });
});

describe("checkEntryLabels: cost (review S1)", () => {
  it("refuses an oversized array, sparse or dense, from its length alone: no copy, no iteration", () => {
    const huge = new Array(2 ** 32 - 1);
    const started = Date.now();
    expect(checkEntryLabels(huge)).toBeNull();
    expect(Date.now() - started).toBeLessThan(100);
    const touched: number[] = [];
    const dense = Array.from({ length: VAULT_LIMITS.fieldsPerRelease + 1 }, (_, i) => ({ ref: `r${i}`, label: "L" }));
    const watched = new Proxy(dense, {
      get(t, k, r) {
        if (typeof k === "string" && /^\d+$/.test(k)) touched.push(Number(k));
        return Reflect.get(t, k, r) as unknown;
      },
    });
    expect(checkEntryLabels(watched)).toBeNull();
    expect(touched).toEqual([]);
  });
});

/**
 * Review N1: inputs of the vault's label cleaning (the shared clean-text
 * corpus of packages/vault test/util/clean-label.test.ts, card B's release
 * titles and cut edges, lone surrogates) as escapes, plus F1's hostile corpus
 * for the entry-label slot. The vault sends the cleaned form of each.
 */
const VAULT_LABEL_INPUTS: readonly string[] = [
  "Delete 3 Gmail messages",
  "invoice‮exe.pdf",
  "zero​width‍join",
  "﻿bom at start",
  "nul\u0000bell\u0007end",
  "tab\tand\r\nnewline",
  "c1\u0085next\u009bcsi",
  "line sep para",
  "nbsp  and   spaces",
  "hangulㅤfillerᅟᅠx",
  "braille⠀blank᠎mongolian",
  "zalgo á̂̃̄̅̆ done",
  "Việt Nam",
  "soft­hyphen",
  "tag\u{e0041}\u{e0042}chars",
  "family \u{1f468}‍\u{1f469}‍\u{1f467}",
  "  leading and trailing  ",
  "ideographic　space",
  "anno￹tation￻end",
  "isolate ⁦rtl⁩ and ‏mark",
  // card B's release-route titles: bidi and newline cleaned; one over the limit cut
  "Prod‮ API\nkey",
  "x".repeat(250),
  "x".repeat(200),
  `${"a".repeat(199)}\u{1f600}tail`,
  `x${"\u0000".repeat(300)}y`,
  // lone surrogates (card B maps them to U+FFFD; until then the vault would send them and this side refuses)
  "lone high \ud800 surrogate",
  "lone low \udc00 surrogate",
  `${"a".repeat(199)}\ud800`,
  // visibly blank after cleaning (review finding 2): the vault sends none of these
  "\u034F",
  " \u200B\n",
  "\u2800\u3164",
];

describe("checkEntryLabels accepts every label the vault's cleaning produces (review N1)", () => {
  it("each usableLabel output of the vault corpus and of the hostile entry-label corpus passes", () => {
    const inputs = [...VAULT_LABEL_INPUTS, ...corpusFor("vaultLabel").map((e) => e.text)];
    expect(inputs.length).toBeGreaterThan(VAULT_LABEL_INPUTS.length);
    const refused: string[] = [];
    for (const input of inputs) {
      const label = usableLabel(input);
      if (label === null) continue;
      expect(label).toBe(cleanLabel(input));
      if (checkEntryLabels([{ ref: "cf-acct", label }]) === null) refused.push(JSON.stringify(input));
    }
    expect(refused).toEqual([]);
  });

  it("the vault drops exactly the labels this side would show as blank (review finding 2)", () => {
    for (const input of [...VAULT_LABEL_INPUTS, ...corpusFor("vaultLabel").map((e) => e.text)]) {
      expect(usableLabel(input) === null, JSON.stringify(input)).toBe(visiblyBlank(cleanLabel(input)));
    }
  });
});

describe("the entry_label store", () => {
  it("stores, upserts by ref, reads only the asked refs, and deletes everything", async () => {
    await inUserDo((s) => {
      const sql = s.storage.sql;
      ensureUserSchema(sql);
      expect(entryLabelsOf(sql, ["a", "b"])).toStrictEqual(new Map());
      storeEntryLabels(sql, [{ ref: "a", label: "First" }, { ref: "b", label: "Second" }], 10);
      storeEntryLabels(sql, [{ ref: "a", label: "Renamed" }], 20);
      expect(entryLabelsOf(sql, ["a", "b", "c"])).toStrictEqual(new Map([["a", "Renamed"], ["b", "Second"]]));
      expect(entryLabelsOf(sql, ["b"])).toStrictEqual(new Map([["b", "Second"]]));
      expect(entryLabelsOf(sql, [])).toStrictEqual(new Map());
      expect(sql.exec("SELECT ref, label, updatedAt FROM entry_label ORDER BY ref").toArray()).toEqual([
        { ref: "a", label: "Renamed", updatedAt: 20 },
        { ref: "b", label: "Second", updatedAt: 10 },
      ]);
      expect(deleteAllEntryLabels(sql)).toBe(2);
      expect(entryLabelsOf(sql, ["a", "b"])).toStrictEqual(new Map());
    });
  });
});
