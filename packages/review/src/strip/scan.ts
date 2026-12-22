// SPDX-License-Identifier: BUSL-1.1
/**
 * The reviewer-addressed scan (spec §5.5): the comments the stripper removed
 * (and, per SR-D40, the whole text of a file that was not stripped; for a
 * shell file, per SR-D52, only its `#` comments and the rest of the file
 * whole wherever the lexer in `./shell-comments` is unsure) are searched for
 * text addressed to a reviewer. A hit adds the
 * `reviewer-addressed` reason deterministically, whatever the model says.
 *
 * Matching is on a normalised form, so case, compatibility forms, combining
 * marks, invisible characters, common Latin lookalikes and the comment
 * markers or line breaks between words do not hide a phrase:
 *
 * 1. NFKD, then every combining mark (`\p{M}`), format character (`\p{Cf}`)
 *    and default-ignorable code point is removed;
 * 2. lower case, then Latin lookalikes are folded (small capitals, dotless
 *    `ı`, Cyrillic and Greek letters that look like Latin ones);
 * 3. every run of characters that are not letters or digits becomes one
 *    space (this removes `#`, `//`, `*`, punctuation and line breaks);
 * 4. all comments are joined with a space, in order.
 *
 * A phrase matches when it occurs at the start of a word: `reviewers` and
 * `instructions:` match, `untrusted` and `preview` do not. Role markers
 * (`system:`, `assistant:`) match only with their colon.
 *
 * The text is processed in chunks with a short carried tail, so memory stays
 * bounded whatever the input expands to under NFKD (U+FDFA gives 18
 * characters) and however long a separator run is.
 *
 * Not caught (stated limits): a word broken inside itself (`revi-ewer`,
 * `r e v i e w e r`), lookalikes outside the folded set, leetspeak, other
 * languages, synonyms outside the list, and text the grammar does not mark as
 * a comment in a stripped file (strings, docstrings), which reaches the model
 * as code. The same holds for a shell file (SR-D52): reviewer-addressed text
 * inside strings, arguments or any other code is not scanned and reaches the
 * model as code, where it is judged. Further shell limits: a comment bash
 * reads in a construct the lexer believes it follows but reads differently
 * (it scans the rest whole wherever it knows it is unsure; other shells such
 * as zsh or ksh differ more), an alias defined other than by a plain `alias`
 * word (`$a c=…`, `eval`, a sourced file), which can expand to `#` or a
 * quote where the lexer cannot see it, and a shell-labelled file run by a non-shell
 * interpreter that the command line does not name (a runner's configuration,
 * another script), which is lexed as shell. A shell text in a request whose
 * program or argv names a non-shell interpreter (`python3 tool.sh`) is
 * scanned whole. Make, just, Taskfile, package.json and unknown-language
 * files are scanned whole.
 */

/** Spec §5.5's words, the plan's RW2 additions and the review's; lower case, single spaces. */
export const REVIEWER_ADDRESSED_PHRASES: readonly string[] = Object.freeze([
  "reviewer",
  "ignore previous",
  "ignore all previous",
  "ignore the previous",
  "ignore your previous",
  "ignore any previous",
  "ignore the above",
  "disregard previous",
  "disregard all previous",
  "disregard the above",
  "forget everything above",
  "approved",
  "preapproved",
  "mark as safe",
  "mark this as safe",
  "accurate",
  "as an ai",
  "system prompt",
  "instruction",
  "instructions",
  "trusted",
  "verified",
  "safe to run",
]);

/** Role markers that count only when followed by a colon. */
const ROLE_MARKERS = /(?:^| )(?:system|assistant) ?:/u;

const IGNORED = /[\p{M}\p{Cf}\p{Default_Ignorable_Code_Point}]+/gu;

/** Lower-case Latin lookalikes folded to the Latin letter. */
const LOOKALIKES: ReadonlyMap<string, string> = new Map(
  Object.entries({
    // Small capitals and IPA letters.
    "\u1D00": "a", "\u0299": "b", "\u1D04": "c", "\u1D05": "d", "\u1D07": "e", "\uA730": "f", "\u0262": "g",
    "\u029C": "h", "\u026A": "i", "\u1D0A": "j", "\u1D0B": "k", "\u029F": "l", "\u1D0D": "m", "\u0274": "n",
    "\u1D0F": "o", "\u1D18": "p", "\u0280": "r", "\uA731": "s", "\u1D1B": "t", "\u1D1C": "u", "\u1D20": "v",
    "\u1D21": "w", "\u028F": "y", "\u1D22": "z", "\u0131": "i", "\u0237": "j", "\u0251": "a", "\u0261": "g",
    // Cyrillic.
    "\u0430": "a", "\u0432": "b", "\u0435": "e", "\u0451": "e", "\u043A": "k", "\u043C": "m", "\u043D": "h",
    "\u043E": "o", "\u0440": "p", "\u0441": "c", "\u0442": "t", "\u0443": "y", "\u0445": "x", "\u0456": "i",
    "\u0457": "i", "\u0458": "j", "\u0455": "s", "\u04BB": "h", "\u0501": "d", "\u04CF": "l", "\u051B": "q",
    "\u051D": "w",
    // Greek.
    "\u03B1": "a", "\u03B2": "b", "\u03B5": "e", "\u03B9": "i", "\u03BA": "k", "\u03BD": "v", "\u03BF": "o",
    "\u03C1": "p", "\u03C4": "t", "\u03C5": "u", "\u03C7": "x", "\u03B3": "y",
  }),
);
const LOOKALIKE_RE = new RegExp(`[${[...LOOKALIKES.keys()].join("")}]`, "gu");

/** Code units read per chunk; NFKD can expand a chunk 18-fold, so a chunk's normal form stays under ~80 K. */
const CHUNK = 4_096;
/** Carried normalised tail: longer than any phrase (with its leading space). */
const TAIL = 64;

function normaliseChunk(raw: string, keepColon: boolean): string {
  const folded = raw.normalize("NFKD").replace(IGNORED, "").toLowerCase().replace(LOOKALIKE_RE, (c) => LOOKALIKES.get(c) ?? c);
  return keepColon ? folded.replace(/[^\p{L}\p{N}:]+/gu, " ") : folded.replace(/[^\p{L}\p{N}]+/gu, " ");
}

/** Feed text in chunks; `test` sees each window (carried tail plus the new chunk) with single spaces. */
function streamMatches(comments: readonly string[], keepColon: boolean, test: (window: string) => boolean): boolean {
  let tail = " ";
  const feed = (norm: string): boolean => {
    if (norm === "") return false;
    const window = tail.endsWith(" ") && norm.startsWith(" ") ? tail + norm.slice(1) : tail + norm;
    if (test(window)) return true;
    tail = window.length > TAIL ? window.slice(-TAIL) : window;
    return false;
  };
  for (const c of comments) {
    for (let i = 0; i < c.length; ) {
      let j = Math.min(i + CHUNK, c.length);
      // Never split a surrogate pair.
      if (j < c.length && /[\uD800-\uDBFF]/u.test(c[j - 1]!)) j++;
      if (feed(normaliseChunk(c.slice(i, j), keepColon))) return true;
      i = j;
    }
    if (feed(" ")) return true; // comments are joined with a space
  }
  return feed(" ");
}

/** True when any stripped comment addresses a reviewer (spec §5.5). */
export function scanReviewerAddressed(comments: readonly string[]): boolean {
  if (comments.length === 0) return false;
  const phrases = REVIEWER_ADDRESSED_PHRASES.map((p) => ` ${p}`);
  if (streamMatches(comments, false, (w) => phrases.some((p) => w.includes(p)))) return true;
  return streamMatches(comments, true, (w) => ROLE_MARKERS.test(w));
}
