// SPDX-License-Identifier: BUSL-1.1
// RS-02 (RS7): pin for the public-suffix list copied from codemode-mcp
// (packages/providers/browser/src/psl/rules.generated.ts, Chromium's list at Chrome tag 152.0.7977.64).
//
// The pp file differs from codemode's only in its header comment; everything from `export const PSL_CHROME_TAG` on is
// byte-identical, which the body hash below proves (it equals the same hash over codemode's file). If the data is
// swapped or edited, this fails until the README and these constants are updated together.
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { PSL_CHROME_TAG } from "../../src/psl/rules.generated";

const SRC = fileURLToPath(new URL("../../src/psl/", import.meta.url));
const HERE = fileURLToPath(new URL("./", import.meta.url));

const CHROME_TAG = "152.0.7977.64";
const RULES_SHA256 = "d6be004ef8e30ded92361e9afa778e52e6e9cda975a5ad76816d21412221e8f8";
// sha256 of rules.generated.ts from the line `export const PSL_CHROME_TAG` to the end, in pp and in codemode-mcp.
const RULES_BODY_SHA256 = "1ba1eaf537b83821b0bd86422aa36a5961781cc68fc93495e3c6f8d8e479c5bb";
// Informational: codemode-mcp's full file hash, checked only against the README row (its file is not read across
// repos). The body hash above is what proves the data is the same.
const CODEMODE_RULES_SHA256 = "1067cf84f66098cb5d2308eddcf328e4c8dec70c750a029d92725104463ff34a";
const TESTS_SHA256 = "8f50ad958916d6a8f79fba2363501475571acce752757f9126fe9d2f17dd920d";

const sha256 = (data: string | Buffer): string => createHash("sha256").update(data).digest("hex");
const rules = (): string => readFileSync(`${SRC}rules.generated.ts`, "utf8");
const readme = (): string => readFileSync(`${SRC}README.md`, "utf8");
const row = (label: string): string | undefined =>
  readme()
    .split("\n")
    .find((l) => l.startsWith(`| ${label} |`));

describe("public-suffix list pin", () => {
  it("rules.generated.ts matches its pinned sha256 and the README names its Chrome tag", () => {
    expect(sha256(readFileSync(`${SRC}rules.generated.ts`))).toBe(RULES_SHA256);
    expect(PSL_CHROME_TAG).toBe(CHROME_TAG);
    expect(row("Chrome tag")).toContain(CHROME_TAG);
    expect(row("Rules sha256 (pp)")).toContain(RULES_SHA256);
  });

  it("the rules are the same bytes as codemode-mcp's from the Chrome tag line on", () => {
    const text = rules();
    const at = text.indexOf("export const PSL_CHROME_TAG");
    expect(at).toBeGreaterThan(0);
    expect(sha256(text.slice(at))).toBe(RULES_BODY_SHA256);
    expect(row("Rules body sha256")).toContain(RULES_BODY_SHA256);
    expect(row("Rules sha256 (codemode-mcp)")).toContain(CODEMODE_RULES_SHA256);
  });

  it("the data file keeps its MPL-2.0 licence header", () => {
    expect(rules().split("\n")[0]).toBe("// SPDX-License-Identifier: MPL-2.0");
  });

  it("test_psl.txt matches its pinned sha256", () => {
    expect(sha256(readFileSync(`${HERE}test_psl.txt`))).toBe(TESTS_SHA256);
    expect(row("Tests sha256")).toContain(TESTS_SHA256);
  });
});
