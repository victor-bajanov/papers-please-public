// SPDX-License-Identifier: BUSL-1.1
/**
 * What the approvals ingest hands to the create path for a `pp` device
 * request (script-review plan SR-D3, SR-D8, SR-D9, SR-D10, SR-D28): the
 * trigger's verdict and, for a revision 3 body, the review material the
 * server checked against the binding (SR-D8). Plain data: it may cross an
 * RPC boundary and is read again by the create transaction (card S3).
 *
 * The material is request content (paths, script text, unresolved paths,
 * remote targets: SR-D34). It is stored with the review and purged with it;
 * it never reaches a log line, an audit line or an error.
 */

/** Why the device trigger fires (SR-D10, SR-D9, SR-D29, SR-D33); fixed words. */
export const TRIGGER_REASONS = [
  /** SR-D10 (1): a `text` file is in the bound set. */
  "text-file",
  /** SR-D10 (1) with SR-D9 / SR-D29 / SR-D33: a file whose classification the server cannot trust. */
  "unverified-file",
  /**
   * A listed interpreter runs with an option before its script that is not on its family's inert list (an option
   * that can load code the reviewer never sees, `bash -l`, `node -r`, `perl -M`), or `NODE_OPTIONS` set by a wrapper
   * carries one, or a wrapper sets a variable that loads code (`BASH_ENV`, `PERL5OPT`, `PYTHONPATH`, …): the
   * request is unverified at every assurance, with no file index.
   */
  "interpreter-option",
  /** SR-D10 (2): the program record is `text` (a `#!` script). */
  "text-program",
  /** SR-D44: the body's `unresolved` list is non-empty (code pp could not bind or follow). */
  "unresolved",
  /** SR-D10 (3): inline interpreter code in argv, or `review.inline` non-empty. */
  "inline",
  /** SR-D10 (4): the program or argv[0] is a task runner. */
  "runner",
  /** SR-D10 (4): the program or argv[0] is a wrapper whose later words name code. */
  "wrapper",
  /** SR-D42, revision 1/2: the body carries a collected `script` entry (any file count). */
  "script-files",
  /** SR-D42, revision 1/2: the device is below `enclave-app-bound`, so nothing in the old body is trusted. */
  "legacy-assurance",
  /** The trigger itself failed: reviewed, and unverified (fail closed, invariant 4). */
  "fault",
] as const;
export type TriggerReason = (typeof TRIGGER_REASONS)[number];

/** The device trigger's answer. */
export interface TriggerVerdict {
  /** Whether a review runs (else the request is out of scope, SR-D28). */
  review: boolean;
  /** Every reason that held, in `TRIGGER_REASONS` order, unique. Empty exactly when `review` is false. */
  reasons: TriggerReason[];
  /**
   * Whether the review cannot be trusted to have seen the code (SR-D9, SR-D29,
   * SR-D33, an `interpreter-option`, or a trigger fault): the review result is
   * then `not-reviewed` / `unverified`. True implies `review`. It can be true
   * with `unverifiedFiles` empty (an option or a fault names no file).
   */
  unverified: boolean;
  /** Indices (in `files`) of the unverified files, ascending; empty for revision 1/2. */
  unverifiedFiles: number[];
}

/** One checked file record, in the wire form (SR-D7) without its content, plus its language. */
export interface ReviewFileRecord {
  /** Canonical base64url of the raw path bytes. */
  path: string;
  real: string;
  role: "program" | "argument" | "import";
  /** Decimal string. */
  size: string;
  x: boolean;
  kind: "text" | "binary";
  binding: "content" | "over" | "unreadable";
  /** Lower-case hex, present iff `binding` is `content`. */
  sha256?: string;
  /** `languageOf(path, content)` (the pp-context rule); from the path alone without content. */
  language: "shell" | "python" | "javascript" | "typescript" | "make" | "just" | "taskfile" | "package-json" | "unknown";
}

/** The revision 3 review material, after SR-D8 passed in this isolate. */
export interface DeviceReviewMaterial {
  files: ReviewFileRecord[];
  /** The sent contents, each the decoded bytes of `files[idx]` (a `text` file bound by content). */
  contents: { idx: number; content: Uint8Array }[];
  /** Argv indices of inline code (SR-D6). */
  inline: number[];
  /** Base64url path and why (SR-D7). Request content (SR-D34). */
  unresolved: { path: string; why: string }[];
  /** Base64url file, line, kind, target (SR-D7). Request content (SR-D34). */
  remote: { file: string; line: number; kind: string; target: string }[];
}

/**
 * `CreateApprovalInput.review` for a device request: a revision 3 body
 * carries its material; a revision 1/2 body carries only the verdict (it is
 * never reviewable: a review it triggers is `reviewMissing` under the gate,
 * SR-D14). The intent itself is the request's `reason`.
 */
export type DeviceReviewInput =
  | { kind: "device"; revision: 3; verdict: TriggerVerdict; material: DeviceReviewMaterial }
  | { kind: "device"; revision: 2; verdict: TriggerVerdict };
