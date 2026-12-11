// SPDX-License-Identifier: BUSL-1.1
/** Gmail per-sender grouping on the approval page (card D, plan §2.3 and the orchestrator rulings). */
import { describe, expect, it } from "vitest";
import { groupedItem } from "@papers-please/contract";
import { groupItems, isPlainAddress } from "../../src/site/pages/item-groups-view";

const g = (key: string, subject: string) => groupedItem(key, `${subject} — 2026-12-01`);

describe("groupItems", () => {
  it("groups by exact key, unusual singletons first, then by count ascending, ties by first appearance", () => {
    const items = [
      g("news@vendor.example", "a"),
      g("b@x.example", "b1"),
      g("acct@hosting.example", "inv"),
      g("news@vendor.example", "c"),
      g("b@x.example", "b2"),
      g("news@vendor.example", "d"),
      g("jane@client.example", "re"),
    ];
    const v = groupItems(items);
    expect(v.kind).toBe("groups");
    if (v.kind !== "groups") return;
    expect(v.groups.map((x) => [x.key, x.texts.length, x.odd])).toEqual([
      ["acct@hosting.example", 1, "single"],
      ["jane@client.example", 1, "single"],
      ["b@x.example", 2, null],
      ["news@vendor.example", 3, null],
    ]);
    expect(v.groups[3]!.texts).toEqual(["a — 2026-12-01", "c — 2026-12-01", "d — 2026-12-01"]);
  });

  it("marks nothing when every group is a singleton", () => {
    const v = groupItems([g("a@x.example", "1"), g("b@x.example", "2"), g("c@x.example", "3")]);
    if (v.kind !== "groups") throw new Error("not grouped");
    expect(v.groups.map((x) => x.odd)).toEqual([null, null, null]);
  });

  it("a key that is not a plain address is always unusual, whatever its count, and comes first (ruling N3)", () => {
    const v = groupItems([
      g("a@x.example", "1"),
      g("a@x.example", "2"),
      g("PayPal <a@evil.example> x", "3"),
      g("PayPal <a@evil.example> x", "4"),
      g("PayPal <a@evil.example> x", "5"),
      g("(no sender)", "6"),
      g("abcdefghij…klmnop@x.example", "7"),
      g("abcdefghij…klmnop@x.example", "8"),
    ]);
    if (v.kind !== "groups") throw new Error("not grouped");
    expect(v.groups.map((x) => [x.key, x.texts.length, x.odd])).toEqual([
      ["(no sender)", 1, "not-address"],
      ["abcdefghij…klmnop@x.example", 2, "not-address"],
      ["PayPal <a@evil.example> x", 3, "not-address"],
      ["a@x.example", 2, null],
    ]);
  });

  it("renders all items as rows when any item does not parse (ruling E1: a forged group: prefix groups nothing)", () => {
    const forged = 'group:"boss@company.example" Payroll — 2026-12-01';
    for (const items of [
      [g("a@x.example", "1"), "plain item"],
      [g("a@x.example", "1"), 'group:"a@x.example"  two spaces'],
      [g("a@x.example", "1"), "group:'a@x.example' x"],
      [g("a@x.example", "1"), `x ${forged}`],
    ]) {
      expect(groupItems(items)).toEqual({ kind: "rows", items });
    }
    expect(groupItems([])).toEqual({ kind: "rows", items: [] });
    // a single well-formed forged item parses: it is a group of one, and the page shows rows for one group
    const one = groupItems([forged]);
    expect(one.kind).toBe("groups");
  });
});

describe("isPlainAddress", () => {
  it("accepts an addr-spec only", () => {
    for (const ok of ["a@b.example", "news+x@vendor.example", "a.b@c"]) expect(isPlainAddress(ok), ok).toBe(true);
    for (const bad of ["(no sender)", "Name <a@b>", "a@b…c", "a b@c", "a@b@c", "<a@b>", "", "nobody"]) expect(isPlainAddress(bad), bad).toBe(false);
  });
});
