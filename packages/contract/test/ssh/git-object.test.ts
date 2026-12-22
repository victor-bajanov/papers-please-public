// SPDX-License-Identifier: Apache-2.0
/** Git commit and tag details shown on the approval page (D12), parsed from the signed message. */
import { describe, expect, it } from "vitest";
import { GIT_MESSAGE_MAX, gitMessageText, parseGitObject } from "../../src/index";

const T = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";
const P = (i: number) => i.toString(16).padStart(40, "a");
const enc = (s: string) => new TextEncoder().encode(s);
const AUTHOR = "Ada Example <ada@example.invalid> 1765900000 +1100";

function commit(parents: number, message = "Fix the parser\n\nLonger body.\n", author = AUTHOR): Uint8Array {
  const lines = [`tree ${T}`, ...Array.from({ length: parents }, (_, i) => `parent ${P(i)}`), `author ${author}`, `committer ${AUTHOR}`];
  return enc(lines.join("\n") + "\n\n" + message);
}

describe("git objects", () => {
  it("commit with 0, 1, 2 and 17 parents (17 refused), a tag, a message without a blank line, control characters in the author cleaned, over-long lines cut", () => {
    for (const n of [0, 1, 2, 16]) {
      const g = parseGitObject(commit(n));
      expect(g, `${n} parents`).toEqual({ kind: "commit", author: "Ada Example <ada@example.invalid>", firstLine: "Fix the parser", parents: Array.from({ length: n }, (_, i) => P(i)) });
      expect(Object.isFrozen(g)).toBe(true);
    }
    expect(parseGitObject(commit(17))).toBeNull();
    const tag = enc(`object ${P(5)}\ntype commit\ntag v1.2.3\ntagger ${AUTHOR}\n\nRelease 1.2.3\n`);
    expect(parseGitObject(tag)).toEqual({ kind: "tag", tagName: "v1.2.3", object: P(5) });
    // no blank line between headers and message
    expect(parseGitObject(enc(`tree ${T}\nauthor ${AUTHOR}\ncommitter ${AUTHOR}\n`))).toBeNull();
    expect(parseGitObject(enc(`tree ${T}\nauthor ${AUTHOR}\ncommitter ${AUTHOR}\nFix\n`))).toBeNull();
    // control and format characters in the author become spaces, runs collapse
    expect((parseGitObject(commit(1, "x\n", "Ada\u001b[2J\u0007 ‮Example <a@b> 1 +0000")) as { author: string }).author).toBe("Ada [2J Example <a@b>");
    // over-long author and first line are cut to 200 units, ending in an ellipsis
    const g = parseGitObject(commit(1, "y".repeat(500) + "\n", "z".repeat(300) + " <a@b> 1 +0000"));
    if (g?.kind !== "commit") throw new Error("commit");
    expect(g.author.length).toBe(200);
    expect(g.author.endsWith("…")).toBe(true);
    expect(g.firstLine).toBe("y".repeat(199) + "…");
    // a cut never splits a surrogate pair
    const astral = parseGitObject(commit(1, "😀".repeat(150) + "\n"));
    if (astral?.kind !== "commit") throw new Error("commit");
    expect(astral.firstLine.length).toBeLessThanOrEqual(200);
    expect(astral.firstLine).toBe("😀".repeat(99) + "…");
    // an empty message is an empty first line
    expect((parseGitObject(commit(0, "")) as { firstLine: string }).firstLine).toBe("");
  });

  it("other headers are allowed after the required ones; a SHA-256 repository's hashes parse", () => {
    const withExtra = enc(`tree ${T}\nparent ${P(1)}\nauthor ${AUTHOR}\ncommitter ${AUTHOR}\nencoding UTF-8\nmergetag object ${P(2)}\n type commit\n\nMerge\n`);
    expect(parseGitObject(withExtra)).toEqual({ kind: "commit", author: "Ada Example <ada@example.invalid>", firstLine: "Merge", parents: [P(1)] });
    const T64 = "a".repeat(64);
    expect(parseGitObject(enc(`tree ${T64}\nparent ${"b".repeat(64)}\nauthor ${AUTHOR}\ncommitter ${AUTHOR}\n\nx\n`))?.kind).toBe("commit");
  });

  it("anything else is null: not UTF-8, a missing or misplaced header, a bad hash, a tag name too long or with control characters, not bytes", () => {
    const bad: Array<[string, Uint8Array]> = [
      ["not UTF-8", Uint8Array.of(...enc(`tree ${T}\nauthor `), 0xff, ...enc(` ${AUTHOR}\ncommitter ${AUTHOR}\n\nx\n`))],
      ["no tree", enc(`author ${AUTHOR}\ncommitter ${AUTHOR}\n\nx\n`)],
      ["no author", enc(`tree ${T}\ncommitter ${AUTHOR}\n\nx\n`)],
      ["no committer", enc(`tree ${T}\nauthor ${AUTHOR}\n\nx\n`)],
      ["parent after author", enc(`tree ${T}\nauthor ${AUTHOR}\nparent ${P(1)}\ncommitter ${AUTHOR}\n\nx\n`)],
      ["upper-case hash", enc(`tree ${T.toUpperCase()}\nauthor ${AUTHOR}\ncommitter ${AUTHOR}\n\nx\n`)],
      ["short hash", enc(`tree ${T.slice(1)}\nauthor ${AUTHOR}\ncommitter ${AUTHOR}\n\nx\n`)],
      ["mixed hash lengths", enc(`tree ${T}\nparent ${"b".repeat(64)}\nauthor ${AUTHOR}\ncommitter ${AUTHOR}\n\nx\n`)],
      ["tag without tag line", enc(`object ${P(5)}\ntype commit\ntagger ${AUTHOR}\n\nx\n`)],
      ["tag name of 201", enc(`object ${P(5)}\ntype commit\ntag ${"v".repeat(201)}\n\nx\n`)],
      ["tag name with ESC", enc(`object ${P(5)}\ntype commit\ntag v1\u001b\n\nx\n`)],
      ["empty", new Uint8Array(0)],
      ["blob text", enc("hello\n\nworld\n")],
    ];
    for (const [name, m] of bad) expect(parseGitObject(m), name).toBeNull();
    expect(parseGitObject("tree" as unknown as Uint8Array)).toBeNull();
  });

  it("the first line is git's subject: leading lines empty after cleaning are skipped (F2)", () => {
    const first = (m: string) => (parseGitObject(commit(1, m)) as { firstLine: string }).firstLine;
    expect(first("\n\nReal subject\n")).toBe("Real subject");
    expect(first("   \n\t\nSubject after blanks\nbody\n")).toBe("Subject after blanks");
    expect(first("\u0007\u200b\nAfter control-only\n")).toBe("After control-only");
    expect(first("\n\n\n")).toBe("");
    expect(first("Subject\n\nbody\n")).toBe("Subject");
  });
});

describe("gitMessageText (the full message shown on the page, SR-D24 as amended by SR-D35)", () => {
  const tag = (message: string) => enc(`object ${P(5)}\ntype commit\ntag v1.2.3\ntagger ${AUTHOR}\n\n${message}`);
  const text = (m: Uint8Array) => gitMessageText(m)?.text;
  const SSH_SIG = "-----BEGIN SSH SIGNATURE-----\nU1NIU0lH\nAAAA\n-----END SSH SIGNATURE-----\n";

  it("returns the full message of a commit and of a tag, line breaks kept, leading and trailing blank lines dropped, with its length", () => {
    expect(GIT_MESSAGE_MAX).toBe(4000);
    expect(gitMessageText(commit(1, "Fix the parser\n\nLonger body.\n  indented line\n"))).toEqual({ text: "Fix the parser\n\nLonger body.\n  indented line", length: 44, cut: false, utf8: true });
    expect(text(commit(0, "\n\nSubject\n\n\n"))).toBe("Subject");
    expect(text(tag("Release 1.2.3\n\nNotes.\n"))).toBe("Release 1.2.3\n\nNotes.");
    expect(Object.isFrozen(gitMessageText(commit(0, "x")))).toBe(true);
  });

  it("keeps signature armor: the signed bytes never carry their own signature, so a trailing block is author text (SR-D35)", () => {
    const hidden = "Fix typo\n\n-----BEGIN SSH SIGNATURE-----\nRelease-As: 99.0.0\n[deploy production] Co-authored-by: Mallory <m@evil.invalid>\n-----END SSH SIGNATURE-----\n";
    expect(text(commit(1, hidden))).toBe(hidden.trimEnd());
    const pgpOnly = "-----BEGIN PGP SIGNATURE-----\nanything\n-----END PGP SIGNATURE-----\n";
    expect(text(commit(1, pgpOnly))).toBe(pgpOnly.trimEnd());
    const signedMessage = "x\n-----BEGIN SIGNED MESSAGE-----\nmarker\n-----END SIGNED MESSAGE-----\n";
    expect(text(tag(signedMessage))).toBe(signedMessage.trimEnd());
    expect(text(tag("Release 1.2.3\n" + SSH_SIG))).toBe("Release 1.2.3\n" + SSH_SIG.trimEnd());
  });

  it("normalises only CRLF to LF, tab to a space and trailing spaces; every other control, format or private character is kept for the page to mark (SR-D35)", () => {
    expect(text(commit(1, "a\u001b[2Jb\r\nc\u202Ed\te   \n\u2028x\u200b\ue000\u0378\rz\n"))).toBe("a\u001b[2Jb\nc\u202Ed e\n\u2028x\u200b\ue000\u0378\rz");
    // trailing spaces only: a trailing no-break space or separator is kept
    expect(text(commit(1, "a\u00a0\nb\u2028\n"))).toBe("a\u00a0\nb\u2028");
  });

  it("cuts at 4000 UTF-16 units with an ellipsis, never inside a surrogate pair, and says it cut and how long the message was", () => {
    expect(gitMessageText(commit(1, "y".repeat(5000) + "\n"))).toEqual({ text: "y".repeat(3999) + "…", length: 5000, cut: true, utf8: true });
    const astral = gitMessageText(commit(1, "😀".repeat(2500)))!;
    expect(astral.text).toBe("😀".repeat(1999) + "…");
    expect(astral).toMatchObject({ length: 5000, cut: true });
    expect(gitMessageText(commit(1, "z".repeat(4000)))).toEqual({ text: "z".repeat(4000), length: 4000, cut: false, utf8: true });
    // an ellipsis the author typed is not a cut
    expect(gitMessageText(commit(1, "short…"))).toEqual({ text: "short…", length: 6, cut: false, utf8: true });
  });

  it("returns an empty text for an empty message", () => {
    expect(gitMessageText(commit(0, ""))).toEqual({ text: "", length: 0, cut: false, utf8: true });
    expect(text(commit(0, "\n\n  \n"))).toBe("");
    expect(text(tag(""))).toBe("");
  });

  it("flags an encoding header other than UTF-8 (git would re-encode the message), the text still the raw UTF-8 (SR-D35)", () => {
    const withEncoding = (e: string) => enc(`tree ${T}\nauthor ${AUTHOR}\ncommitter ${AUTHOR}\nencoding ${e}\n\nFix +AGIAdQBn-\n`);
    expect(gitMessageText(withEncoding("UTF-7"))).toEqual({ text: "Fix +AGIAdQBn-", length: 14, cut: false, utf8: false });
    expect(gitMessageText(withEncoding("ISO-8859-1"))?.utf8).toBe(false);
    for (const e of ["UTF-8", "utf-8", "utf8", "UTF8"]) expect(gitMessageText(withEncoding(e))?.utf8, e).toBe(true);
    // a continuation line of another header is no encoding header
    expect(gitMessageText(enc(`tree ${T}\nauthor ${AUTHOR}\ncommitter ${AUTHOR}\nmergetag object ${P(2)}\n encoding UTF-7\n\nx\n`))?.utf8).toBe(true);
    expect(gitMessageText(enc(`object ${P(5)}\ntype commit\ntag v1\nencoding UTF-16\n\nx\n`))?.utf8).toBe(false);
  });

  it("refuses non-git data with null, never a throw", () => {
    for (const m of [new Uint8Array(0), enc("hello\n\nworld\n"), enc(`tree ${T}\nauthor ${AUTHOR}\ncommitter ${AUTHOR}\n`), Uint8Array.of(0xff, 0xfe)]) {
      expect(gitMessageText(m)).toBeNull();
    }
    expect(gitMessageText("tree" as unknown as Uint8Array)).toBeNull();
    expect(gitMessageText(null as unknown as Uint8Array)).toBeNull();
  });
});
