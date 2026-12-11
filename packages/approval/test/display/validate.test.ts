// SPDX-License-Identifier: BUSL-1.1
import { displayDigestHex, type Display } from "@papers-please/contract";
import { describe, expect, it } from "vitest";
import { validateDisplay } from "../../src/display/validate";

const ACTION = "Permanently delete Gmail messages";

function good(): Display {
  return {
    headline: "Delete 3 messages from the inbox",
    items: ["Invoice 2026-11", "Re: lunch", "Weekly report"],
    requestLine: "POST /gmail/v1/users/me/messages/batchDelete",
    query: "a=1&b=2",
    facts: { Count: 3, Permanent: true, Mailbox: "me" },
    attachments: "none",
  };
}

async function check(display: unknown, action: unknown = ACTION, digest?: string) {
  const d = digest ?? (await displayDigestHex(display as Display, action as string));
  return validateDisplay(display, action, d);
}

const INVALID = "papers-please: invalid_request";

describe("validateDisplay", () => {
  it("a clean bounded display with the right digest passes", async () => {
    const d = good();
    const out = await check(d);
    expect(out.action).toBe(ACTION);
    expect(out.display).toEqual(d);
    // minimal display: headline and empty facts only
    await expect(check({ headline: "Do one thing", facts: {} })).resolves.toBeTruthy();
  });

  it("unknown keys are dropped from the returned display, not read", async () => {
    const d = { ...good(), evil: "x‮", __extra: 1 };
    const out = await check(d);
    expect(Object.keys(out.display).sort()).toEqual(["attachments", "facts", "headline", "items", "query", "requestLine"]);
  });

  it("a digest mismatch is invalid_request", async () => {
    const d = good();
    const digest = await displayDigestHex(d, ACTION);
    const other = digest.slice(0, 63) + (digest[63] === "0" ? "1" : "0");
    await expect(validateDisplay(d, ACTION, other)).rejects.toThrow(INVALID);
    await expect(validateDisplay(d, ACTION + "!", digest)).rejects.toThrow(INVALID);
    await expect(validateDisplay(d, ACTION, digest.toUpperCase())).rejects.toThrow(INVALID);
    await expect(validateDisplay(d, ACTION, undefined)).rejects.toThrow(INVALID);
    await expect(validateDisplay(d, ACTION, digest.slice(0, 62))).rejects.toThrow(INVALID);
  });

  it("each over-bound field is invalid_request", async () => {
    const cases: Array<[string, (d: Display) => void]> = [
      ["headline", (d) => (d.headline = "h".repeat(201))],
      ["items count", (d) => (d.items = Array.from({ length: 26 }, (_, i) => `item ${i}`))],
      ["item length", (d) => (d.items = ["i".repeat(201)])],
      ["requestLine", (d) => (d.requestLine = "r".repeat(341))],
      ["query pairs", (d) => (d.query = Array.from({ length: 17 }, (_, i) => `k${i}=v`).join("&"))],
      ["query length", (d) => (d.query = "q".repeat(5000))],
      ["facts count", (d) => (d.facts = Object.fromEntries(Array.from({ length: 9 }, (_, i) => [`f${i}`, i])))],
      ["fact label", (d) => (d.facts = { ["l".repeat(41)]: 1 })],
      ["fact value", (d) => (d.facts = { label: "v".repeat(201) })],
      ["attachments", (d) => (d.attachments = "a".repeat(601))],
      ["opaqueBody", (d) => (d.opaqueBody = "o".repeat(201))],
    ];
    for (const [name, mutate] of cases) {
      const d = good();
      mutate(d);
      await expect(check(d), name).rejects.toThrow(INVALID);
    }
    // the bounds themselves are allowed
    const edge = good();
    edge.headline = "h".repeat(200);
    edge.items = Array.from({ length: 25 }, () => "i".repeat(200));
    edge.requestLine = "r".repeat(340);
    edge.query = Array.from({ length: 16 }, (_, i) => `k${i}=v`).join("&");
    edge.facts = Object.fromEntries(Array.from({ length: 8 }, (_, i) => [`f${i}`, "v".repeat(200)]));
    edge.attachments = "a".repeat(600);
    edge.opaqueBody = "o".repeat(200);
    await expect(check(edge)).resolves.toBeTruthy();
  });

  it("a display that cleanDialogText would change is invalid_request (bidi, newline, zero-width)", async () => {
    const dirty = ["a‮b", "a\nb", "a​b", "a  b", "a\tb", "é̂̃̄̅"];
    const fields: Array<(d: Display, s: string) => void> = [
      (d, s) => (d.headline = s),
      (d, s) => (d.items = [s]),
      (d, s) => (d.requestLine = s),
      (d, s) => (d.query = s),
      (d, s) => (d.facts = { [s]: 1 }),
      (d, s) => (d.facts = { label: s }),
      (d, s) => (d.attachments = s),
      (d, s) => (d.opaqueBody = s),
    ];
    for (const s of dirty) {
      for (const [i, set] of fields.entries()) {
        const d = good();
        set(d, s);
        await expect(check(d), `${i} ${JSON.stringify(s)}`).rejects.toThrow(INVALID);
      }
      await expect(check(good(), `Delete ${s}`), `action ${JSON.stringify(s)}`).rejects.toThrow(INVALID);
    }
  });

  it("a lone surrogate is invalid_request (it would hash as U+FFFD)", async () => {
    const d = good();
    d.headline = "a\ud800b";
    await expect(check(d)).rejects.toThrow(INVALID);
  });

  it("a missing or over-160 action is invalid_request", async () => {
    for (const action of [undefined, "", 42, "x".repeat(161)]) {
      await expect(validateDisplay(good(), action, "0".repeat(64)), String(action)).rejects.toThrow(INVALID);
    }
    await expect(check(good(), "x".repeat(160))).resolves.toBeTruthy();
  });

  it("an empty headline is invalid_request", async () => {
    await expect(check({ headline: "", facts: {} })).rejects.toThrow(INVALID);
  });

  it("too many facts are refused before any fact value is read", async () => {
    const facts: Record<string, unknown> = {};
    for (let i = 0; i < 9; i++) {
      Object.defineProperty(facts, `f${i}`, {
        enumerable: true,
        get() {
          throw new Error("value read");
        },
      });
    }
    await expect(validateDisplay({ headline: "h", facts }, ACTION, "0".repeat(64))).rejects.toThrow(INVALID);
  });

  it("wrongly typed fields are invalid_request", async () => {
    const bad: unknown[] = [
      null,
      "display",
      [],
      { headline: 1, facts: {} },
      { headline: "h" },
      { headline: "h", facts: [] },
      { headline: "h", facts: null },
      { headline: "h", facts: { a: null } },
      { headline: "h", facts: { a: {} } },
      { headline: "h", facts: { a: Number.NaN } },
      { headline: "h", facts: { a: Number.POSITIVE_INFINITY } },
      { headline: "h", facts: {}, items: "x" },
      { headline: "h", facts: {}, items: [1] },
      { headline: "h", facts: {}, requestLine: 1 },
      { headline: "h", facts: {}, query: null },
      { headline: "h", facts: {}, attachments: false },
      { headline: "h", facts: {}, opaqueBody: [] },
    ];
    for (const d of bad) {
      await expect(validateDisplay(d, ACTION, "0".repeat(64)), JSON.stringify(d)).rejects.toThrow(INVALID);
    }
  });
});
