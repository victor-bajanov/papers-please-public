// SPDX-License-Identifier: BUSL-1.1
/**
 * Helpers for the vault integration suite (Q41): ConsumerApi calls through a
 * stub consumer's real service binding, console capture, and a reset of the
 * runner's fakes (module state shared with the runner, `singleWorker`).
 */
import { env } from "cloudflare:test";
import { afterEach, beforeEach, vi } from "vitest";
import { fakeVerifier, resetFakeConnect } from "../harness/integration-entry";
import type { STUB_CONSUMERS } from "../harness/pool";

export type StubName = keyof typeof STUB_CONSUMERS;

export type CallResult = { ok: true; value: any } | { ok: false; error: string };

/** Calls ConsumerApi `method` through a stub consumer's real service binding. */
export async function call(stub: StubName, method: string, args?: unknown): Promise<CallResult> {
  const res = await (env as unknown as Record<StubName, Fetcher>)[stub].fetch("https://stub/call", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ method, args }),
  });
  return (await res.json()) as CallResult;
}

/** Every console line written while a test runs. */
export function captureConsole(): { lines: string[] } {
  const box = { lines: [] as string[] };
  const spies: Array<ReturnType<typeof vi.spyOn>> = [];
  beforeEach(async () => {
    box.lines = [];
    fakeVerifier.reset();
    await resetFakeConnect();
    for (const m of ["log", "info", "warn", "error", "debug"] as const) {
      spies.push(
        vi.spyOn(console, m).mockImplementation((...a: unknown[]) => {
          box.lines.push(a.map(String).join(" "));
        }),
      );
    }
  });
  afterEach(() => {
    for (const s of spies.splice(0)) s.mockRestore();
  });
  return box;
}

/** The parsed `AUDIT` lines among `lines`. */
export function auditLines(lines: readonly string[]): Array<Record<string, unknown>> {
  return lines.filter((l) => l.startsWith("AUDIT ")).map((l) => JSON.parse(l.slice("AUDIT ".length)) as Record<string, unknown>);
}
