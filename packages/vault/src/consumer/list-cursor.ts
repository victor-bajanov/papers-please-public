// SPDX-License-Identifier: BUSL-1.1
/**
 * The vault-issued `listEntries` cursor (CR#3). `matchEntries` returns at
 * most `VAULT_LIMITS.entriesPerPage` entries, and one adapter page can hold
 * more matches than that, so the cursor a consumer gets back is the vault's
 * own: the adapter's cursor for the page to read (absent for the first)
 * plus the index inside that page to resume at. Nothing is dropped.
 *
 * Text: `pp1.<base64url JSON {c?, o}>.<bind>`, at most `VAULT_LIMITS.cursor`.
 * `bind` is 32 hex of SHA-256 over the deployment, the principal, the
 * normalised host and the payload, so a cursor is pinned to the scope and
 * host it was issued for, and any change to it, or a cursor that the vault
 * did not issue (a raw adapter cursor, a URL), fails to decode. It is not a
 * MAC (the vault holds no key): a consumer that recomputes it can only
 * address its own scope's pages, which it may list anyway, and the adapter
 * still refuses an adapter cursor that is not pinned to that scope (battery
 * rule 5).
 */
import { VAULT_LIMITS } from "@papers-please/contract";
import { sha256Hex, utf8 } from "../util/bytes";

const PREFIX = "pp1.";
const BIND_HEX = 32;
/** The largest in-page offset a cursor carries. */
const MAX_OFFSET = 1_000_000;
const B64URL = /^[A-Za-z0-9_-]+$/;
const CURSOR = new RegExp(`^pp1\\.([A-Za-z0-9_-]+)\\.([0-9a-f]{${BIND_HEX}})$`);

export interface ListPosition {
  /** The adapter's cursor of the page; absent for the first page. */
  c?: string;
  /** The index inside that page to resume at. */
  o: number;
}

/** What a cursor is pinned to. */
export interface CursorBinding {
  deployment: string;
  principal: string;
  host: string;
}

function b64urlEncode(s: string): string {
  let bin = "";
  for (const b of utf8(s)) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function b64urlDecode(s: string): string | null {
  if (!B64URL.test(s)) return null;
  try {
    const bin = atob(s.replace(/-/g, "+").replace(/_/g, "/"));
    const text = new TextDecoder().decode(Uint8Array.from(bin, (ch) => ch.charCodeAt(0)));
    // only the canonical encoding of valid UTF-8 round-trips
    return b64urlEncode(text) === s ? text : null;
  } catch {
    return null;
  }
}

async function bindOf(b: CursorBinding, payload: string): Promise<string> {
  const text = JSON.stringify(["papers-please-list-cursor-v1", b.deployment, b.principal, b.host, payload]);
  return (await sha256Hex(utf8(text))).slice(0, BIND_HEX);
}

function validPosition(c: unknown, o: unknown): ListPosition | null {
  if (typeof o !== "number" || !Number.isSafeInteger(o) || o < 0 || o > MAX_OFFSET) return null;
  if (c === undefined) return { o };
  if (typeof c !== "string" || c === "" || c.length > VAULT_LIMITS.cursor) return null;
  return { c, o };
}

/** The cursor for `pos` pinned to `b`, or null when it would exceed `VAULT_LIMITS.cursor` or `pos` is invalid. */
export async function encodeListCursor(b: CursorBinding, pos: ListPosition): Promise<string | null> {
  const p = validPosition(pos.c, pos.o);
  if (p === null) return null;
  const payload = b64urlEncode(JSON.stringify(p.c === undefined ? { o: p.o } : { c: p.c, o: p.o }));
  const cursor = `${PREFIX}${payload}.${await bindOf(b, payload)}`;
  return cursor.length <= VAULT_LIMITS.cursor ? cursor : null;
}

/** The position of a cursor this vault issued for `b`, or null for anything else. */
export async function decodeListCursor(b: CursorBinding, raw: string): Promise<ListPosition | null> {
  if (typeof raw !== "string" || raw.length > VAULT_LIMITS.cursor) return null;
  const m = CURSOR.exec(raw);
  if (m === null) return null;
  const [, payload, bind] = m as unknown as [string, string, string];
  if ((await bindOf(b, payload)) !== bind) return null;
  const json = b64urlDecode(payload);
  if (json === null) return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(json);
  } catch {
    return null;
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) return null;
  const keys = Object.keys(parsed);
  if (!keys.every((k) => k === "c" || k === "o")) return null;
  const { c, o } = parsed as { c?: unknown; o?: unknown };
  return validPosition(c, o);
}
