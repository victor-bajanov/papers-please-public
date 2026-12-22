// SPDX-License-Identifier: Apache-2.0
/**
 * The details of a git commit or tag object that the approval page shows
 * for a git signature (D12): for a commit the author (without its date),
 * the message's first line and the parents; for a tag its name and the
 * object it tags. They are parsed from the bytes being signed (the message
 * git hands `ssh-keygen -Y sign`), so they describe exactly what is signed;
 * whether the parents exist in the repo is the device's report (D15).
 *
 *   commit:  "tree <h>" ‖ ("parent <h>")* ‖ "author <a>" ‖ "committer <c>" ‖ other headers… ‖ "" ‖ message
 *   tag:     "object <h>" ‖ "type <t>" ‖ "tag <name>" ‖ other headers… ‖ "" ‖ message
 *
 * Hashes are lower-case hex, 40 (SHA-1) or 64 (SHA-256) characters, one
 * length per object. Text is cleaned (control and format characters become
 * a space, runs of whitespace collapse) and cut to 200 UTF-16 units with an
 * ellipsis. Anything else is `null`, never a throw.
 *
 * `gitMessageText` gives the whole message of the same object for the page
 * (SR-D24, SR-D35): the text after the header block, line breaks kept,
 * barely normalised, cut to `GIT_MESSAGE_MAX` units, with its length.
 * It is display text only: it is never part of the sign facts, so no
 * `specDigest` or standing matcher reads it; the message itself is bound by
 * the request's `message SHA-256`.
 */
import { SIGN_LIMITS } from "./limits.js";

export type GitObject =
  | { readonly kind: "commit"; readonly author: string; readonly firstLine: string; readonly parents: readonly string[] }
  | { readonly kind: "tag"; readonly tagName: string; readonly object: string };

const utf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
const HASH = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/;
const UNPRINTABLE_G = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu;
const UNPRINTABLE = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\s]/u;
const AUTHOR_DATE = / \d+ [+-]\d{4}$/;

/** `s` cut to at most `max` UTF-16 units, never inside a surrogate pair, with `…` when cut. */
export function cutText(s: string, max: number): string {
  if (s.length <= max) return s;
  let out = "";
  for (const ch of s) {
    if (out.length + ch.length > max - 1) break;
    out += ch;
  }
  return out + "…";
}

/** Control and format characters to spaces, whitespace runs to one space, trimmed, cut to the git text limit. */
export function cleanText(s: string): string {
  return cutText(s.replace(UNPRINTABLE_G, " ").replace(/\s+/g, " ").trim(), SIGN_LIMITS.gitText);
}

function headerValue(line: string | undefined, name: string): string | null {
  if (line === undefined || !line.startsWith(name + " ")) return null;
  return line.slice(name.length + 1);
}

function parse(message: Uint8Array): GitObject | null {
  let text: string;
  try {
    text = utf8.decode(message);
  } catch {
    return null;
  }
  const split = text.indexOf("\n\n");
  if (split < 0) return null;
  const headers = text.slice(0, split).split("\n");
  const body = text.slice(split + 2);
  // git's subject: the first line that is not empty once cleaned (leading blank lines are skipped)
  let firstLine = "";
  let at = 0;
  while (at <= body.length) {
    const nl = body.indexOf("\n", at);
    const line = cleanText(nl < 0 ? body.slice(at) : body.slice(at, nl));
    if (line !== "" || nl < 0) {
      firstLine = line;
      break;
    }
    at = nl + 1;
  }

  const tree = headerValue(headers[0], "tree");
  if (tree !== null) {
    if (!HASH.test(tree)) return null;
    const parents: string[] = [];
    let i = 1;
    for (; i < headers.length; i++) {
      const p = headerValue(headers[i], "parent");
      if (p === null) break;
      if (parents.length === SIGN_LIMITS.gitParents) return null;
      if (!HASH.test(p) || p.length !== tree.length) return null;
      parents.push(p);
    }
    const author = headerValue(headers[i], "author");
    if (author === null || headerValue(headers[i + 1], "committer") === null) return null;
    return Object.freeze({
      kind: "commit",
      author: cleanText(author.replace(AUTHOR_DATE, "")),
      firstLine,
      parents: Object.freeze(parents),
    });
  }

  const object = headerValue(headers[0], "object");
  if (object !== null) {
    if (!HASH.test(object)) return null;
    const type = headerValue(headers[1], "type");
    const tagName = headerValue(headers[2], "tag");
    if (type === null || !/^[a-z]+$/.test(type) || tagName === null) return null;
    if (tagName.length < 1 || tagName.length > SIGN_LIMITS.gitTagName || UNPRINTABLE.test(tagName)) return null;
    return Object.freeze({ kind: "tag", tagName, object });
  }
  return null;
}

/** The longest message text `gitMessageText` returns, UTF-16 units (an ellipsis ends a cut one). */
export const GIT_MESSAGE_MAX = 4000;

/** A git object's message for the page (`gitMessageText`). */
export interface GitMessage {
  /** The message, normalised as `gitMessageText` says, cut to `GIT_MESSAGE_MAX` units with `…` when longer. */
  readonly text: string;
  /** The normalised message's length before any cut, UTF-16 units. */
  readonly length: number;
  /** Whether `text` was cut (`length > GIT_MESSAGE_MAX`); an ellipsis the author typed is not a cut. */
  readonly cut: boolean;
  /** False when an `encoding` header names anything but UTF-8: git would re-encode the message, so the text shown is its raw bytes read as UTF-8. */
  readonly utf8: boolean;
}

const UTF8_NAME = /^utf-?8$/i;

/**
 * The full message of a git commit or tag object, for the approval page
 * (SR-D24 as amended by SR-D35): `null` when the bytes are not one
 * (`parseGitObject` is null). The text after the header block with CRLF as
 * LF, each tab as a space and each line's trailing U+0020 spaces removed,
 * leading and trailing empty lines dropped; nothing else is changed. Every
 * other control, format, separator, private-use or unassigned character is
 * kept for the page's cleaning, which marks it; signature armor is kept too
 * (the bytes signed never carry their own signature, so a trailing block is
 * the author's text). Cut to `GIT_MESSAGE_MAX` units with `…`, never inside a
 * surrogate pair, with the uncut length and a flag. An `encoding` header
 * other than UTF-8 is flagged (`utf8: false`).
 */
export function gitMessageText(message: Uint8Array): GitMessage | null {
  try {
    if (!(message instanceof Uint8Array) || parse(message) === null) return null;
    const decoded = utf8.decode(message);
    const split = decoded.indexOf("\n\n");
    const encoding = decoded
      .slice(0, split)
      .split("\n")
      .map((h) => headerValue(h, "encoding"))
      .find((v) => v !== null);
    const lines = decoded
      .slice(split + 2)
      .replace(/\r\n/g, "\n")
      .replace(/\t/g, " ")
      .split("\n")
      .map((l) => l.replace(/ +$/, ""));
    while (lines.length > 0 && lines[lines.length - 1] === "") lines.pop();
    let first = 0;
    while (first < lines.length && lines[first] === "") first++;
    const full = lines.slice(first).join("\n");
    return Object.freeze({
      text: cutText(full, GIT_MESSAGE_MAX),
      length: full.length,
      cut: full.length > GIT_MESSAGE_MAX,
      utf8: encoding === undefined || UTF8_NAME.test(encoding),
    });
  } catch {
    return null;
  }
}

/** The commit or tag details of a git object's bytes, or `null` when they are neither. */
export function parseGitObject(message: Uint8Array): GitObject | null {
  try {
    if (!(message instanceof Uint8Array)) return null;
    return parse(message);
  } catch {
    return null;
  }
}
