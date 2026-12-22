// SPDX-License-Identifier: BUSL-1.1
// Shared test helpers: a review input, a fake stripper, a manual clock and an in-memory KV.
import type { ReviewInput } from "@papers-please/contract";
import type { Clock } from "../src/review.js";
import type { CommentStripperLike, StripResult } from "../src/strip-api.js";
import type { KVLike } from "../src/cache.js";

export const INTENT = "Deploy the static site in ./public to the staging bucket";

export function input(over: Partial<ReviewInput> = {}): ReviewInput {
  return {
    callerKind: "device",
    context: {
      cwd: "/work/site",
      program: "/bin/sh",
      argv: ["sh", "deploy.sh"],
      env: [{ name: "TEST_TOKEN", ref: "vault:staging/token" }],
      facts: [["script", "1 file"]],
    },
    files: [
      {
        path: "/work/site/deploy.sh",
        role: "argument",
        language: "shell",
        text: "#!/bin/sh\n# upload the site\naws s3 sync ./public s3://staging.example.com\n",
      },
    ],
    inline: [],
    unresolved: [],
    remote: [],
    intent: INTENT,
    ...over,
  };
}

/** Removes `#` lines after the first (a stand-in for RW2's tree-sitter stripper). */
export class FakeStripper implements CommentStripperLike {
  readonly calls: Array<{ language: string; text: string }> = [];
  constructor(private readonly opts: { throws?: boolean; unparseable?: boolean } = {}) {}
  strip(language: string, text: string): StripResult {
    this.calls.push({ language, text });
    if (this.opts.throws) throw new Error("parse failed");
    if (this.opts.unparseable || language !== "shell") return { text, stripped: false, comments: [], kept: [] };
    const lines = text.split("\n");
    const comments: string[] = [];
    const left = lines.filter((l, i) => {
      if (i > 0 && l.trimStart().startsWith("#")) {
        comments.push(l.trim());
        return false;
      }
      return true;
    });
    // the `#!` line stays in the text and is listed in `kept`, as RW2's stripper does (SR-D43)
    const kept = lines[0]?.startsWith("#!") ? [lines[0]] : [];
    return { text: left.join("\n"), stripped: true, comments, kept };
  }
}

/** The RW2 word scan stand-in: `reviewer` or `ignore previous` in any comment. */
export function fakeScan(comments: readonly string[]): boolean {
  return comments.some((c) => /reviewer|ignore previous/i.test(c));
}

/** A clock whose time moves only when the test says so. */
export class ManualClock implements Clock {
  private t = 0;
  private sleepers: Array<{ at: number; resolve: () => void }> = [];
  get now(): number {
    return this.t;
  }
  sleep(ms: number, signal: AbortSignal): Promise<void> {
    return new Promise((resolve, reject) => {
      if (signal.aborted) return reject(new Error("aborted"));
      const s = { at: this.t + ms, resolve };
      this.sleepers.push(s);
      signal.addEventListener("abort", () => {
        this.sleepers = this.sleepers.filter((x) => x !== s);
        reject(new Error("aborted"));
      });
    });
  }
  /** Moves time forward and wakes every sleeper that is due, letting promise chains run between steps. */
  async advance(ms: number): Promise<void> {
    const end = this.t + ms;
    for (;;) {
      await flush();
      const due = this.sleepers.filter((s) => s.at <= end).sort((a, b) => a.at - b.at)[0];
      if (!due) break;
      this.t = due.at;
      this.sleepers = this.sleepers.filter((s) => s !== due);
      due.resolve();
    }
    this.t = end;
    await flush();
  }
}

export async function flush(): Promise<void> {
  for (let i = 0; i < 50; i++) await Promise.resolve();
}

export class MemoryKV implements KVLike {
  readonly map = new Map<string, string>();
  readonly puts: Array<{ key: string; value: string; ttl: number | undefined }> = [];
  async get(key: string, _type: "text"): Promise<string | null> {
    return this.map.get(key) ?? null;
  }
  async put(key: string, value: string, opts?: { expirationTtl?: number }): Promise<void> {
    this.puts.push({ key, value, ttl: opts?.expirationTtl });
    this.map.set(key, value);
  }
}

export const DESCRIBED = {
  description: "Uploads the files in ./public to the S3 bucket staging.example.com with the aws command.",
  effects: [{ kind: "network", text: "Sends the files in ./public to s3://staging.example.com" }],
  remoteSeen: [],
};

export const JUDGED_MATCHES = { accuracy: "matches", dangerous: false, reasons: [] };

/** Fixed random bytes, one array per call, cycling. */
export function fixedRandom(...fills: number[]): (n: number) => Uint8Array {
  let i = 0;
  return (n) => new Uint8Array(n).fill(fills[i++ % fills.length]!);
}
