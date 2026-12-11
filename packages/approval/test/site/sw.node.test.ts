// SPDX-License-Identifier: BUSL-1.1
/**
 * Runs the service worker source against a fake service-worker global (Node:
 * workerd forbids evaluating code from strings). Checks behaviour, not text:
 * fixed notification texts, the WebKit declarative branch, same-origin
 * navigation only (§5.6, P6).
 */
import { describe, expect, it } from "vitest";
import { SW_JS } from "../../src/site/static";

const ORIGIN = "https://approve-acme.example.test";

interface Shown {
  title: string;
  options: Record<string, unknown>;
}

function loadSw() {
  const listeners = new Map<string, (e: unknown) => void>();
  const shown: Shown[] = [];
  const opened: string[] = [];
  const self = {
    location: new URL(`${ORIGIN}/sw.js`),
    addEventListener: (type: string, fn: (e: unknown) => void) => listeners.set(type, fn),
    skipWaiting: () => Promise.resolve(),
    clients: { claim: () => Promise.resolve(), openWindow: async (u: string) => (opened.push(u), {}) },
    registration: {
      showNotification: async (title: string, options: Record<string, unknown>) => {
        shown.push({ title, options });
      },
    },
  };
  // Shadow the network APIs: the worker must not need them.
  const run = new Function("self", "fetch", "importScripts", "caches", `"use strict";\n${SW_JS}`);
  run(self, undefined, undefined, undefined);
  const dispatch = async (type: string, event: Record<string, unknown>) => {
    const waits: Promise<unknown>[] = [];
    listeners.get(type)!({ ...event, waitUntil: (p: Promise<unknown>) => waits.push(p) });
    await Promise.all(waits);
  };
  return { listeners, shown, opened, dispatch };
}

function pushEvent(payload: unknown, extra: Record<string, unknown> = {}) {
  return {
    data: payload === undefined ? null : { json: () => (typeof payload === "string" ? JSON.parse(payload) : payload) },
    ...extra,
  };
}

const approval = (navigate: string) => ({ web_push: 8030, notification: { title: "Approval pending", body: "Open to review.", navigate } });

describe("service worker behaviour", () => {
  it("registers install, activate, push and notificationclick, and no fetch handler", () => {
    const sw = loadSw();
    expect([...sw.listeners.keys()].sort()).toEqual(["activate", "install", "notificationclick", "push"]);
  });

  it("on WebKit (proposed notification present) a declarative message is left to the browser", async () => {
    const sw = loadSw();
    await sw.dispatch("push", pushEvent(approval(`${ORIGIN}/r/AbCdEfGhIjKlMnOpQrStUv`), { notification: { title: "Approval pending" } }));
    expect(sw.shown).toEqual([]);
  });

  it("elsewhere it shows the fixed approval text with a same-origin target", async () => {
    const sw = loadSw();
    await sw.dispatch("push", pushEvent(approval(`${ORIGIN}/r/AbCdEfGhIjKlMnOpQrStUv`)));
    expect(sw.shown).toHaveLength(1);
    expect(sw.shown[0]!.title).toBe("Approval pending");
    expect(sw.shown[0]!.options.body).toBe("Open to review.");
    expect(sw.shown[0]!.options.data).toEqual({ url: `${ORIGIN}/r/AbCdEfGhIjKlMnOpQrStUv` });
  });

  it("shows the recovery title only for the recovery payload; any other title becomes the fixed one", async () => {
    const sw = loadSw();
    await sw.dispatch("push", pushEvent({ web_push: 8030, notification: { title: "Account recovery started", body: "x", navigate: `${ORIGIN}/devices` } }));
    await sw.dispatch("push", pushEvent({ web_push: 8030, notification: { title: "Send $5000 to evil", body: "Click now", navigate: `${ORIGIN}/` } }));
    expect(sw.shown.map((s) => [s.title, s.options.body])).toEqual([
      ["Account recovery started", "Open to review."],
      ["Approval pending", "Open to review."],
    ]);
  });

  it("shows the passkey-suspension titles for the owner and admin notices", async () => {
    const sw = loadSw();
    for (const [title, path] of [["A passkey was suspended", "/devices"], ["A passkey in your tenant was suspended", "/admin/audit"]]) {
      await sw.dispatch("push", pushEvent({ web_push: 8030, notification: { title, body: "Open to review.", navigate: `${ORIGIN}${path}` } }));
    }
    expect(sw.shown.map((s) => [s.title, s.options.body, (s.options.data as { url: string }).url])).toEqual([
      ["A passkey was suspended", "Open to review.", `${ORIGIN}/devices`],
      ["A passkey in your tenant was suspended", "Open to review.", `${ORIGIN}/admin/audit`],
    ]);
  });

  it("shows the fixed standing approval titles for the use and digest notices (Card H, SA-R6)", async () => {
    const sw = loadSw();
    for (const [title, path] of [["Approved by a standing approval", "/r/AbCdEfGhIjKlMnOpQrStUv"], ["Standing approvals were used", "/grants"]]) {
      await sw.dispatch("push", pushEvent({ web_push: 8030, notification: { title, body: "Open to review.", navigate: `${ORIGIN}${path}` } }));
    }
    // look-alikes of the new titles are not shown: anything else is the first fixed title
    await sw.dispatch("push", pushEvent({ web_push: 8030, notification: { title: "Approved by a standing approval: rm -rf /", navigate: `${ORIGIN}/grants` } }));
    await sw.dispatch("push", pushEvent({ web_push: 8030, notification: { title: "standing approvals were used", navigate: `${ORIGIN}/grants` } }));
    expect(sw.shown.map((s) => [s.title, s.options.body, (s.options.data as { url: string }).url])).toEqual([
      ["Approved by a standing approval", "Open to review.", `${ORIGIN}/r/AbCdEfGhIjKlMnOpQrStUv`],
      ["Standing approvals were used", "Open to review.", `${ORIGIN}/grants`],
      ["Approval pending", "Open to review.", `${ORIGIN}/grants`],
      ["Approval pending", "Open to review.", `${ORIGIN}/grants`],
    ]);
  });

  it("a cross-origin or non-URL navigate falls back to the origin root", async () => {
    const sw = loadSw();
    for (const navigate of ["https://evil.example/r/x", "javascript:alert(1)", "//evil.example/x", 7, undefined, `blob:${ORIGIN}/x`]) {
      await sw.dispatch("push", pushEvent({ web_push: 8030, notification: { title: "Approval pending", navigate } }));
    }
    await sw.dispatch("push", pushEvent("not an object"));
    await sw.dispatch("push", pushEvent(undefined));
    expect(sw.shown.length).toBe(8);
    for (const s of sw.shown) {
      expect(s.title).toBe("Approval pending");
      expect((s.options.data as { url: string }).url).toBe(`${ORIGIN}/`);
    }
  });

  it("a payload that fails to parse still shows the fixed notification (no silent push)", async () => {
    const sw = loadSw();
    await sw.dispatch("push", { data: { json: () => { throw new SyntaxError("bad"); } } });
    expect(sw.shown).toHaveLength(1);
    expect(sw.shown[0]!.title).toBe("Approval pending");
  });

  it("notificationclick opens only same-origin URLs", async () => {
    const sw = loadSw();
    const click = (url: unknown) => sw.dispatch("notificationclick", { notification: { close: () => {}, data: { url } } });
    await click(`${ORIGIN}/r/AbCdEfGhIjKlMnOpQrStUv`);
    await click("https://evil.example/phish");
    await click("javascript:alert(1)");
    await click(undefined);
    await click(`blob:${ORIGIN}/x`);
    await click(`http://approve-acme.example.test/r/x`);
    await sw.dispatch("notificationclick", { notification: { close: () => {}, data: null } });
    expect(sw.opened).toEqual([`${ORIGIN}/r/AbCdEfGhIjKlMnOpQrStUv`, `${ORIGIN}/`, `${ORIGIN}/`, `${ORIGIN}/`, `${ORIGIN}/`, `${ORIGIN}/`, `${ORIGIN}/`]);
  });
});
