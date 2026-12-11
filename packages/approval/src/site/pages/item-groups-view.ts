// SPDX-License-Identifier: BUSL-1.1
/**
 * Per-sender groups for a Gmail delete page (plan §2.3, orchestrator
 * rulings E1 and N3). Items are grouped only when every one parses with the
 * contract's `parseGroupedItem`; otherwise all of them are rows, shown
 * literally, so untrusted text that merely starts with `group:"…"` cannot
 * make a group appear beside plain items. Keys compare by exact string
 * equality. Display-only: nothing that decides reads this.
 *
 * Unusual (`odd`): a key that is not a plain addr-spec (a whole From value,
 * `(no sender)`, or a key cut with `…`) always; otherwise a group of one when
 * some other group has more than one. Unusual groups come first; within each
 * part, by count ascending, ties by first appearance.
 */
import { parseGroupedItem } from "@papers-please/contract";

/** codemode's Gmail `ADDR_SPEC` (inspectors/batch-delete.ts), so page and producer agree on "an address". */
const ADDR_SPEC = /^[^\s<>@",;:()[\]\\]+@[^\s<>@",;:()[\]\\]+$/u;

/** Whether a group key is a plain address (no `…` cut, one `@`, no spaces, brackets or quotes). */
export function isPlainAddress(key: string): boolean {
  return ADDR_SPEC.test(key) && !key.includes("…");
}

export type OddReason = "single" | "not-address";

export interface ItemGroup {
  key: string;
  /** The items' texts (after the key), in item order. */
  texts: string[];
  odd: OddReason | null;
}

export type ItemsView = { kind: "groups"; groups: ItemGroup[] } | { kind: "rows"; items: string[] };

export function groupItems(items: readonly string[]): ItemsView {
  const parsed = items.map((i) => parseGroupedItem(i));
  if (items.length === 0 || parsed.some((p) => p === null)) return { kind: "rows", items: [...items] };
  const byKey = new Map<string, { key: string; texts: string[]; first: number }>();
  parsed.forEach((p, i) => {
    const { key, text } = p!;
    let grp = byKey.get(key);
    if (!grp) {
      grp = { key, texts: [], first: i };
      byKey.set(key, grp);
    }
    grp.texts.push(text);
  });
  const all = [...byKey.values()];
  const anyMany = all.some((x) => x.texts.length > 1);
  const groups = all.map((x) => ({
    ...x,
    odd: !isPlainAddress(x.key) ? ("not-address" as const) : x.texts.length === 1 && anyMany ? ("single" as const) : null,
  }));
  groups.sort((a, b) => Number(b.odd !== null) - Number(a.odd !== null) || a.texts.length - b.texts.length || a.first - b.first);
  return { kind: "groups", groups: groups.map(({ key, texts, odd }) => ({ key, texts, odd })) };
}
