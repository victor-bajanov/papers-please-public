// SPDX-License-Identifier: BUSL-1.1
/**
 * The deployment-config gate (G2) in its own module (S3-a, alt-1): a good
 * config passes with no line; a bad value fails and writes exactly one
 * `config.invalid` AUDIT line (fixed fields, no config text) the first time
 * this isolate sees it, and none after.
 */
import { env } from "cloudflare:test";
import { b64urlEncode } from "@papers-please/contract";
import { afterEach, describe, expect, it, vi } from "vitest";
import { configGate } from "../../src/config/gate";
import type { Env } from "../../src/env";

const base = env as never as Env;

function captureLines(): string[] {
  const lines: string[] = [];
  vi.spyOn(console, "log").mockImplementation((...a: unknown[]) => void lines.push(a.map(String).join(" ")));
  return lines;
}

describe("config/gate (G2)", () => {
  afterEach(() => vi.restoreAllMocks());

  it("a good config passes and writes no line", async () => {
    const lines = captureLines();
    expect(await configGate(base, Date.now())).toBe(true);
    expect(lines.filter((l) => l.includes("config.invalid"))).toHaveLength(0);
  });

  it("a bad value fails with exactly one config.invalid line, and the same value again writes none", async () => {
    const lines = captureLines();
    const tag = b64urlEncode(crypto.getRandomValues(new Uint8Array(9)));
    const bad = { ...base, DEVICE_SERVER_KEYS: `{"acme":"bad-${tag}"}` };
    expect(await configGate(bad, Date.now())).toBe(false);
    const first = lines.filter((l) => l.includes("config.invalid"));
    expect(first).toHaveLength(1);
    expect(first[0]).toContain('"code":"registry_mismatch"');
    expect(await configGate({ ...bad }, Date.now())).toBe(false);
    expect(lines.filter((l) => l.includes("config.invalid"))).toHaveLength(1);
    expect(lines.join("\n")).not.toContain(tag);
  });
});
