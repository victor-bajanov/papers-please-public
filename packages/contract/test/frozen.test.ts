// SPDX-License-Identifier: Apache-2.0
// E0 and V14: the provider contract consumed as the vendored 0.1.0 tarball is
// frozen. These pins are the 0.1.0 bytes, computed with
// `git show 6863225:packages/contract/<path> | sha256sum` when this test was
// written. A failure here means a frozen file changed: escalate, do not re-pin.
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, cpSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { displayDigestHex, type Display } from "../src/index";

const root = fileURLToPath(new URL("..", import.meta.url));

/** The four files the plan freezes (E0). */
const FROZEN_CONTRACT: Record<string, string> = {
  "src/provider.ts": "132811b5f59aca5f6f94b8946c35a30fd66f198fb4acf0ac1869d702f50a2b28",
  "src/display.ts": "48c640e666fab0a7e2795928ccf12a093d1e25459b791ca9119d03058fdbd5c6",
  "src/limits.ts": "3328496477e0c22fdeeb12298bccff76dce1dfc002dc62b6ccb43438a4f26ed9",
  "src/approval-ref.ts": "4874433678999a15fe25e05379c505b0578463dc5ae1e008af1e964f56dfd752",
};

/**
 * Also shipped in the vendored 0.1.0 tarball and untouched by phase 3 (P3-01
 * scope). `test/publish.node.test.ts` is frozen too, but is not pinned here:
 * that test runs this suite in a sandbox copy that leaves it out.
 */
const UNCHANGED_IN_PHASE_3: Record<string, string> = {
  "src/identity.ts": "43584d23a17f83eadf892b0798135228ab2dfb5e7827e87a3c9eb2b50c6988b4",
  "src/decision.ts": "7c9989ac31450346b78e9ae8c086ec5b3ea4b47278153ed0d6ce5e510314dfcc",
  "src/vault-provider.ts": "adac66f82c703c44ca019fb213ce16bb386d2f70b43c60298f7d708521f2ac6d",
};

function sha256(path: string): string {
  return createHash("sha256").update(readFileSync(path)).digest("hex");
}

/** The paths under `base` whose bytes differ from the pinned hash. */
function mismatches(base: string, pins: Record<string, string>): string[] {
  return Object.entries(pins)
    .filter(([path, hex]) => sha256(join(base, path)) !== hex)
    .map(([path]) => path);
}

describe("frozen contract (E0, V14)", () => {
  it("provider.ts, display.ts, limits.ts and approval-ref.ts have their 0.1.0 bytes", () => {
    expect(mismatches(root, FROZEN_CONTRACT)).toEqual([]);
  });

  it("identity.ts, decision.ts and vault-provider.ts have their 0.1.0 bytes", () => {
    expect(mismatches(root, UNCHANGED_IN_PHASE_3)).toEqual([]);
  });

  it("a one-byte change to a frozen file is detected", () => {
    const copy = mkdtempSync(join(tmpdir(), "pp-frozen-"));
    try {
      cpSync(join(root, "src"), join(copy, "src"), { recursive: true });
      const target = join(copy, "src/limits.ts");
      writeFileSync(target, readFileSync(target, "utf8").replace("headline: 200", "headline: 201"));
      expect(mismatches(copy, FROZEN_CONTRACT)).toEqual(["src/limits.ts"]);
    } finally {
      rmSync(copy, { recursive: true, force: true });
    }
  });

  it("the known display vector is unchanged", async () => {
    // The same fixed display and pinned hex as display.test.ts, through the public export.
    const display: Display = {
      headline: "Delete 3 messages",
      items: ["Invoice March", "Re: lunch"],
      requestLine: "POST /gmail/v1/users/me/messages/batchDelete",
      query: "q=from:bob",
      facts: { count: 3, permanent: true, mailbox: "me" },
      attachments: "none",
      opaqueBody: "binary body, 12 KiB",
    };
    expect(await displayDigestHex(display, "Permanently delete Gmail messages")).toBe(
      "e879d84a3beb0d2db9b3ccc77f5f2588fcf0cced11d66b327c622f86ea27b5c9",
    );
  });
});
