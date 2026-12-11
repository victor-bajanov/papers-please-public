// SPDX-License-Identifier: Apache-2.0
// The item-group grammar (approval redesign card A, §2.1 #3): a Display item
// `group:"<json-escaped key>" <text>`. It lives inside `items`, so the digest
// and the arrival checks cover it with no change to a frozen file (E1).
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { ITEM_GROUP_KEY_MAX, ITEM_GROUP_PREFIX, LIMITS, groupedItem, parseGroupedItem } from "../src/index";

const vectorsPath = fileURLToPath(new URL("./vectors/item-group.json", import.meta.url));
/**
 * The vector file's bytes. codemode's card E keeps a byte copy and pins the
 * same hash, so a change here must be made there too.
 */
const VECTORS_SHA256 = "577cadf5e2b4b5808977ecff1397fa8e60d1b73e09836b52561ecb7a531819ce";

type BuildCase = { name: string; key: string; text: string; item?: string; error?: string };
type ParseCase = { name: string; item: string; key?: string; text?: string; result?: null };
const raw = readFileSync(vectorsPath);
const vectors = JSON.parse(raw.toString("utf8")) as {
  prefix: string;
  keyMaxUnits: number;
  itemMaxUnits: number;
  build: BuildCase[];
  parse: ParseCase[];
};

function refused(f: () => unknown): string {
  try {
    f();
  } catch (e) {
    return (e as Error).message;
  }
  return "not refused";
}

describe("item-group grammar", () => {
  it("constants and signatures", () => {
    expect(ITEM_GROUP_PREFIX).toBe("group:");
    expect(ITEM_GROUP_KEY_MAX).toBe(80);
  });

  it("round trips keys with quotes, backslashes, markup, a homoglyph, an emoji and 80 units", () => {
    for (const key of ['say "hi"', "a\\b", 'x" y', "<script>alert(1)</script>", "pаypal@example.com", "🎉", "🎉 party", "k".repeat(80), "\\\"", '"']) {
      const item = groupedItem(key, "Subject — 2026-12-01");
      expect(item.startsWith('group:"'), key).toBe(true);
      expect(parseGroupedItem(item), key).toEqual({ key, text: "Subject — 2026-12-01" });
    }
  });

  it("groupedItem is the prefix, the JSON literal, one space and the text", () => {
    expect(groupedItem("alice@example.com", "Hi")).toBe('group:"alice@example.com" Hi');
    expect(groupedItem('a"b', "t")).toBe('group:"a\\"b" t');
  });

  it("groupedItem refuses with papers-please: invalid_request", () => {
    const cases: Array<[string, string]> = [
      ["", "t"],
      ["k".repeat(81), "t"],
      ["a\nb", "t"],
      ["a‮b", "t"],
      ["a  b", "t"],
      ["a\ud800", "t"],
      ["k", ""],
      ["k", " t"],
      ["k", "a\tb"],
      ["k", "x".repeat(191)],
    ];
    for (const [key, text] of cases) {
      expect(refused(() => groupedItem(key, text)), JSON.stringify([key, text])).toBe("papers-please: invalid_request");
    }
    // The item limit is LIMITS.display.item (200 UTF-16 units): `group:"k" ` is 10 units.
    expect(LIMITS.display.item).toBe(200);
    expect(groupedItem("k", "x".repeat(190))).toHaveLength(200);
  });

  it("parseGroupedItem refuses: no prefix, an unterminated literal, two spaces, empty text, an 81-unit key, single quotes, a lone surrogate", () => {
    for (const item of [
      '"a" b',
      'group:"abc def',
      'group:"a"  b',
      'group:"a" ',
      `group:"${"k".repeat(81)}" t`,
      "group:'x' y",
      'group:"\\ud800" y',
      'group:"\ud800" y',
    ]) {
      expect(parseGroupedItem(item), JSON.stringify(item)).toBeNull();
    }
  });

  it("E1 ruling: an item whose untrusted text begins with group:\"…\" cannot forge the key", () => {
    // Built by groupedItem: the outer key wins, the inner prefix is literal text.
    const built = groupedItem("real@example.com", 'group:"evil@example.com" Your invoice');
    expect(parseGroupedItem(built)).toEqual({ key: "real@example.com", text: 'group:"evil@example.com" Your invoice' });
    // A key that tries to close its literal early stays one key.
    expect(parseGroupedItem(groupedItem('evil@example.com" fake', "t"))).toEqual({ key: 'evil@example.com" fake', text: "t" });
    // Not built by groupedItem: near-misses are refused outright.
    for (const item of ['group:"evil@example.com"  hi', 'group:"evil@example.com', ' group:"evil@example.com" hi', 'group:"evil@example.com"hi', 'group:"\\u0065vil@example.com" hi']) {
      expect(parseGroupedItem(item), item).toBeNull();
    }
    // A well-formed lookalike parses by syntax alone: parseGroupedItem carries no provenance. The page
    // groups only when every item of a request parses (all-or-nothing, card D), so one raw item among
    // ordinary ones cannot make a group appear.
    expect(parseGroupedItem('group:"evil@example.com" hi')).toEqual({ key: "evil@example.com", text: "hi" });
    // And it is exactly the canonical form groupedItem would give for that key and text.
    expect(groupedItem("evil@example.com", "hi")).toBe('group:"evil@example.com" hi');
  });

  it("parsing accepts only groupedItem's canonical output", () => {
    // Different escapes for the same key are refused, so one key has one spelling.
    expect(parseGroupedItem('group:"a/b" c')).toEqual({ key: "a/b", text: "c" });
    expect(parseGroupedItem('group:"a\\/b" c')).toBeNull();
    expect(parseGroupedItem('group:"\\u0061" c')).toBeNull();
    expect(parseGroupedItem('group:"\\u00e9" c')).toBeNull();
    expect(parseGroupedItem('group:"é" c')).toEqual({ key: "é", text: "c" });
  });

  it("the clean check agrees with cleanDialogText on the approvals corpus", () => {
    // [input, cleanDialogText(input)] from packages/approval/test/util/clean-text.test.ts (scaffold-pinned).
    const corpus: Array<[string, string]> = [
      ["Delete 3 Gmail messages", "Delete 3 Gmail messages"],
      ["invoice‮exe.pdf", "invoice exe.pdf"],
      ["zero​width‍join", "zero width join"],
      ["﻿bom at start", " bom at start"],
      ["nul\u0000bell\u0007end", "nul bell end"],
      ["tab\tand\r\nnewline", "tab and newline"],
      ["c1\u0085next\u009bcsi", "c1 next csi"],
      ["line sep para", "line sep para"],
      ["nbsp  and   spaces", "nbsp and spaces"],
      ["hangulㅤfillerᅟᅠx", "hangul filler x"],
      ["braille⠀blank᠎mongolian", "braille blank mongolian"],
      ["zalgo á̂̃̄̅̆ done", "zalgo á̂̃̄ done"],
      ["Việt Nam", "Việt Nam"],
      ["soft­hyphen", "soft hyphen"],
      ["tag󠁁󠁂chars", "tag chars"],
      ["family 👨‍👩‍👧", "family 👨 👩 👧"],
      ["  leading and trailing  ", " leading and trailing "],
      ["ideographic　space", "ideographic space"],
      ["anno￹tation￻end", "anno tation end"],
      ["isolate ⁦rtl⁩ and ‏mark", "isolate rtl and mark"],
    ];
    for (const [input, cleaned] of corpus) {
      const clean = input === cleaned;
      expect(refused(() => groupedItem(input, "t")) === "not refused", JSON.stringify(input)).toBe(clean);
      // The cleaned form is always accepted as a key.
      expect(parseGroupedItem(groupedItem(cleaned, "t"))).toEqual({ key: cleaned, text: "t" });
    }
  });

  it("the vectors file has its pinned bytes and at least 20 cases including refusals", () => {
    expect(createHash("sha256").update(raw).digest("hex")).toBe(VECTORS_SHA256);
    expect(vectors.prefix).toBe(ITEM_GROUP_PREFIX);
    expect(vectors.keyMaxUnits).toBe(ITEM_GROUP_KEY_MAX);
    expect(vectors.itemMaxUnits).toBe(LIMITS.display.item);
    expect(vectors.build.length + vectors.parse.length).toBeGreaterThanOrEqual(20);
    expect(vectors.build.filter((c) => c.error !== undefined).length).toBeGreaterThanOrEqual(5);
    expect(vectors.parse.filter((c) => c.result === null).length).toBeGreaterThanOrEqual(5);
  });

  it("every build vector", () => {
    for (const c of vectors.build) {
      if (c.error !== undefined) {
        expect(refused(() => groupedItem(c.key, c.text)), c.name).toBe(`papers-please: ${c.error}`);
      } else {
        expect(groupedItem(c.key, c.text), c.name).toBe(c.item);
        expect(parseGroupedItem(c.item as string), c.name).toEqual({ key: c.key, text: c.text });
      }
    }
  });

  it("every parse vector", () => {
    for (const c of vectors.parse) {
      if (c.result === null) {
        expect(parseGroupedItem(c.item), c.name).toBeNull();
      } else {
        expect(parseGroupedItem(c.item), c.name).toEqual({ key: c.key, text: c.text });
        // A parsed item is exactly what groupedItem gives for its parts.
        expect(groupedItem(c.key as string, c.text as string), c.name).toBe(c.item);
      }
    }
  });
});
