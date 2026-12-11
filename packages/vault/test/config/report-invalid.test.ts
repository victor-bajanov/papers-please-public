// SPDX-License-Identifier: BUSL-1.1
/** config/report-invalid.ts: one `config.invalid` line per key per caller's Set (S6 alt-3). */
import { afterEach, describe, expect, it, vi } from "vitest";
import type { VaultConfig } from "../../src/config/load";
import { configOrReport } from "../../src/config/report-invalid";

const ENV = { DEPLOYMENT_NAME: "vault-test" };
const CONFIG = Object.freeze({}) as unknown as VaultConfig;

/** Every console line written during `fn`. */
async function capture<T>(fn: () => Promise<T>): Promise<{ value: T; lines: string[] }> {
  const lines: string[] = [];
  const spies = (["log", "info", "warn", "error", "debug"] as const).map((m) =>
    vi.spyOn(console, m).mockImplementation((...a: unknown[]) => {
      lines.push(a.map(String).join(" "));
    }),
  );
  try {
    return { value: await fn(), lines };
  } finally {
    for (const s of spies) s.mockRestore();
  }
}

function invalidLines(lines: string[]): unknown[] {
  return lines.map((l) => JSON.parse(l.replace(/^AUDIT /, "")) as Record<string, unknown>).filter((l) => l.event === "config.invalid");
}

afterEach(() => vi.restoreAllMocks());

describe("config/report-invalid", () => {
  it("a valid config is answered and reports nothing", async () => {
    const seen = new Set<string>();
    const { value, lines } = await capture(() => configOrReport(() => CONFIG, () => ["a"], seen, ENV));
    expect(value).toBe(CONFIG);
    expect(lines).toEqual([]);
    expect(seen.size).toBe(0);
  });

  it("a null config reports once per key per Set, with no key or var text", async () => {
    const seen = new Set<string>();
    const { value, lines } = await capture(async () => {
      const a = await configOrReport(() => null, () => ["x", "secret-var-text"], seen, ENV);
      await configOrReport(() => null, () => ["x", "secret-var-text"], seen, ENV);
      await configOrReport(() => null, () => ["y", null], seen, ENV);
      return a;
    });
    expect(value).toBeNull();
    const got = invalidLines(lines);
    expect(got.length).toBe(2);
    for (const l of got) expect(l).toEqual({ deployment: "vault-test", event: "config.invalid", code: "unavailable" });
    expect(lines.join("\n")).not.toContain("secret-var-text");
  });

  it("a throwing loader counts as null", async () => {
    const seen = new Set<string>();
    const { value, lines } = await capture(() =>
      configOrReport(
        () => {
          throw new Error("boom");
        },
        () => ["t"],
        seen,
        ENV,
      ),
    );
    expect(value).toBeNull();
    expect(invalidLines(lines).length).toBe(1);
    expect(lines.join("\n")).not.toContain("boom");
  });

  it("an unserialisable tuple or a throwing key thunk uses the one \"unserialisable\" key", async () => {
    const seen = new Set<string>();
    const cyclic: Record<string, unknown> = {};
    cyclic.self = cyclic;
    const { value, lines } = await capture(async () => {
      await configOrReport(() => null, () => [1n], seen, ENV);
      await configOrReport(() => null, () => [cyclic], seen, ENV);
      return configOrReport(
        () => null,
        () => {
          throw new Error("thunk");
        },
        seen,
        ENV,
      );
    });
    expect(value).toBeNull();
    expect(invalidLines(lines).length).toBe(1);
    expect([...seen]).toEqual(["unserialisable"]);
  });

  it("two Sets with the same key each report once", async () => {
    const one = new Set<string>();
    const two = new Set<string>();
    const { lines } = await capture(async () => {
      await configOrReport(() => null, () => ["same"], one, ENV);
      await configOrReport(() => null, () => ["same"], two, ENV);
      await configOrReport(() => null, () => ["same"], one, ENV);
      await configOrReport(() => null, () => ["same"], two, ENV);
    });
    expect(invalidLines(lines).length).toBe(2);
  });

  it("never throws, even when the audit line cannot be written", async () => {
    const seen = new Set<string>();
    vi.spyOn(console, "log").mockImplementation(() => {
      throw new Error("sink down");
    });
    await expect(configOrReport(() => null, () => ["z"], seen, ENV)).resolves.toBeNull();
  });
});
