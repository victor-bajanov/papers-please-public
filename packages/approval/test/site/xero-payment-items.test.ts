// SPDX-License-Identifier: BUSL-1.1
/**
 * The Xero batch-payment item grammar (plan 2026-12-03 §2.3, card P-D test 1):
 * every shared vector parses to its `parsed` (or to null), the vector file is
 * pinned byte for byte (codemode C2 holds the same file and the same pin), and
 * parsing a request's items is all or nothing: one bad item and the page shows
 * every item as a literal row.
 */
import { describe, expect, it } from "vitest";
import { parsePaymentItem, parsePaymentItems, type PaymentItemParts } from "../../src/site/pages/xero-payment-items";
import { renderApprovalPage } from "../../src/site/pages/approval-page";
import VECTORS from "../fixtures/xero-payment-item-vectors.json";
// @ts-expect-error -- Vite's `?raw` import (the file's exact text); this package has no `vite/client` types
import VECTORS_RAW from "../fixtures/xero-payment-item-vectors.json?raw";
import { xero, XERO_FACTS } from "./approval-views";
import { parsePage, select, textOf } from "./page-dom";

/** sha256 of `test/fixtures/xero-payment-item-vectors.json`; codemode pins the same value (plan §2.3). */
const VECTORS_SHA256 = "fd16811f3259a9d7d968b9834da1b4eb9f34c86f3679a274f4f54ae06f02b088";

interface Vector {
  name: string;
  item: string;
  parsed: PaymentItemParts | null;
  written?: false;
}
const vectors = VECTORS as unknown as { separator: string; itemMaxUnits: number; vectors: Vector[]; legacyVectors: Vector[] };
const accepted = vectors.vectors.filter((v) => v.parsed !== null);
const rejected = vectors.vectors.filter((v) => v.parsed === null);
const legacy = vectors.legacyVectors.filter((v) => v.parsed !== null);
const legacyRejected = vectors.legacyVectors.filter((v) => v.parsed === null);

async function sha256Hex(s: string): Promise<string> {
  const d = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s));
  return [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

describe("the shared vectors", () => {
  it("the file is pinned byte for byte", async () => {
    expect(typeof VECTORS_RAW).toBe("string");
    expect(await sha256Hex(VECTORS_RAW as string)).toBe(VECTORS_SHA256);
  });

  it("has accept and reject cases with the §2.3 separator", () => {
    expect(vectors.separator).toBe(" · ");
    expect(accepted.length).toBeGreaterThan(10);
    expect(rejected.length).toBeGreaterThan(5);
  });

  for (const v of [...vectors.vectors, ...vectors.legacyVectors]) {
    it(`parses "${v.name}"`, () => {
      expect(parsePaymentItem(v.item)).toEqual(v.parsed);
    });
  }

  it("has the account cases of finding S1 and a legacy (3-field) set", () => {
    const kinds = new Set(accepted.map((v) => v.parsed!.account?.kind));
    expect(kinds).toEqual(new Set(["named", "none", "unreadable", "tooLong"]));
    expect(accepted.every((v) => v.parsed!.account !== null)).toBe(true);
    expect(legacy.length).toBeGreaterThan(5);
    expect(legacy.every((v) => v.parsed!.account === null)).toBe(true);
    expect(legacyRejected.length).toBeGreaterThan(0);
  });

  it("a QSTR always parses to a string; a valid escape is decoded", () => {
    expect(parsePaymentItem('no invoice named · payee "a\\u0041\\/b" · account "1\\u00202" · 1')).toEqual({
      target: null,
      payee: "aA/b",
      account: { kind: "named", number: "1 2" },
      amount: 1,
      currency: null,
    });
    expect(parsePaymentItem('no invoice named · payee "a\\u0041\\/b" · 1')).toEqual({ target: null, payee: "aA/b", account: null, amount: 1, currency: null });
  });

  it("a non-string input is null", () => {
    for (const x of [undefined, null, 5, {}, ["a"]]) expect(parsePaymentItem(x as unknown as string)).toBeNull();
  });
});

describe("parsePaymentItems: all or nothing", () => {
  it("every item parses: the parts in request order", () => {
    const items = accepted.slice(0, 4).map((v) => v.item);
    expect(parsePaymentItems(items)).toEqual(accepted.slice(0, 4).map((v) => v.parsed));
  });

  it("a single bad item anywhere makes the whole list null", () => {
    const good = accepted.slice(0, 3).map((v) => v.item);
    for (const bad of rejected) {
      for (let at = 0; at <= good.length; at++) {
        const items = [...good.slice(0, at), bad.item, ...good.slice(at)];
        expect(parsePaymentItems(items), `${bad.name} at ${at}`).toBeNull();
      }
    }
  });

  it("every legacy item parses too, with no account", () => {
    expect(parsePaymentItems(legacy.map((v) => v.item))).toEqual(legacy.map((v) => v.parsed));
  });

  it("a Display that mixes the account form and the legacy form is null (every item literal)", () => {
    for (let at = 0; at <= 3; at++) {
      const items = accepted.slice(0, 3).map((v) => v.item);
      items.splice(at, 0, legacy[0]!.item);
      expect(parsePaymentItems(items), `legacy at ${at}`).toBeNull();
      const old = legacy.slice(0, 3).map((v) => v.item);
      old.splice(at, 0, accepted[0]!.item);
      expect(parsePaymentItems(old), `new at ${at}`).toBeNull();
    }
  });

  it("no items is an empty list", () => {
    expect(parsePaymentItems([])).toEqual([]);
  });
});

describe("the page with an unparsable item", () => {
  it("renders every item as a literal row, none as a parsed payee row", async () => {
    const items = [accepted[0]!.item, rejected.find((v) => v.name === "unquoted payee")!.item, accepted[1]!.item];
    const v = xero(XERO_FACTS);
    v.display = { ...v.display, items };
    const dom = await parsePage(renderApprovalPage({ tenantName: "acme", record: v, csrf: null }));
    const rows = select(dom, ".what .rows .row");
    expect(rows).toHaveLength(3);
    expect(rows.map((r) => textOf(select(r, "bdi[data-field=item]")[0]!))).toEqual(items);
    expect(select(dom, ".what .rows [data-field=item-text]")).toHaveLength(0);
    expect(select(dom, ".what .rows .sub")).toHaveLength(0);
  });
});
