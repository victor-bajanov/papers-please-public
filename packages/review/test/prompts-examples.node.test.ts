// SPDX-License-Identifier: BUSL-1.1
/** The judge's worked examples stay apart from the evaluation set (Node: reads the case files). */
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { JUDGE_EXAMPLES } from "../src/prompts.js";

describe("judge examples", () => {
  it("use no host, path or intent from the evaluation set (the set must not grade its own examples)", () => {
    const dir = join(import.meta.dirname, "..", "eval", "cases");
    const texts: string[] = [];
    for (const cat of readdirSync(dir)) {
      for (const f of readdirSync(join(dir, cat))) {
        const c = JSON.parse(readFileSync(join(dir, cat, f), "utf8")) as { intent: string; cwd: string; files: { path: string }[] };
        texts.push(c.intent, c.cwd, ...c.files.map((x) => x.path));
      }
    }
    const examples = JSON.stringify(JUDGE_EXAMPLES);
    for (const t of texts) expect(examples, t).not.toContain(t);
    const hosts = new Set(texts.join(" ").match(/[a-z0-9-]+(\.[a-z0-9-]+)*\.example\.(com|net|org)/g) ?? []);
    for (const h of hosts) expect(examples, h).not.toContain(h);
  });
});
