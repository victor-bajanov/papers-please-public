// SPDX-License-Identifier: BUSL-1.1
import { Script } from "node:vm";
import { describe, expect, it } from "vitest";
import { ADMIN_JS } from "../../src/site/assets/admin-js";
import { STANDING_FORM_JS } from "../../src/site/assets/standing-form-js";

describe("admin.js page script", () => {
  it("is valid JavaScript", () => {
    expect(() => new Script(ADMIN_JS)).not.toThrow();
  });

  it("writes server values only as text, never as HTML, and loads nothing from elsewhere", () => {
    expect(ADMIN_JS).not.toMatch(/innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\(|new Function/);
    expect(ADMIN_JS).not.toMatch(/https?:\/\//);
    expect(ADMIN_JS).toContain("textContent");
  });

  it("POSTs JSON same-origin to fixed paths: /grants/revoke, /standing/* and /admin/<fixed action>/begin|finish", () => {
    const literal = [...ADMIN_JS.matchAll(/post\("([^"]+)",/g)].map((m) => m[1]);
    expect(literal.sort()).toEqual(["/grants/revoke", "/standing/begin", "/standing/create", "/standing/revoke"]);
    const dynamic = [...ADMIN_JS.matchAll(/post\("\/admin\/" \+ action \+ "\/(begin|finish)"/g)].map((m) => m[1]);
    expect(dynamic.sort()).toEqual(["begin", "finish"]);
    expect(ADMIN_JS).toContain("if (ACTIONS.indexOf(action) < 0) return");
    expect(ADMIN_JS).toContain('credentials: "same-origin"');
    expect(ADMIN_JS).toContain('"Content-Type": "application/json"');
  });

  it("lists exactly the server's admin actions", async () => {
    const { ADMIN_ACTION_NAMES } = await import("../../src/site/routes/admin");
    const m = /var ACTIONS = (\[[^\]]*\]);/.exec(ADMIN_JS);
    expect(JSON.parse(m![1]!).sort()).toEqual([...ADMIN_ACTION_NAMES].sort());
  });

  it("sends the same body to finish that it sent to begin, and asks for a passkey in between", () => {
    expect(ADMIN_JS).toMatch(/post\("\/admin\/" \+ action \+ "\/begin", \{ body: body \}\)[\s\S]*navigator\.credentials\.get[\s\S]*post\("\/admin\/" \+ action \+ "\/finish", \{ body: body, nonce: b\.body\.nonce, response: response \}\)/);
  });

  it("the grants page posts begin, create and revoke to /standing/* only", () => {
    const standing = [...ADMIN_JS.matchAll(/"(\/standing\/[^"]*)"/g)].map((m) => m[1]);
    expect([...new Set(standing)].sort()).toEqual(["/standing/begin", "/standing/create", "/standing/revoke"]);
    // begin carries the form, then the passkey, then create carries only the nonce, the assertion, the label and the prefill source
    // (from the snapshot taken at the confirm click, G1 re-check nit R1)
    expect(ADMIN_JS).toMatch(/post\("\/standing\/begin", \{ form: snap \}\)[\s\S]*navigator\.credentials\.get[\s\S]*post\("\/standing\/create", \{ nonce: b\.body\.nonce, response: response, label: snap\.standingLabel, fromApprovalId: snap\.standingFrom \}\)/);
    // the restatement is shown before the passkey step: begin runs only from the confirm button
    expect(ADMIN_JS.indexOf("STANDING_FORM.restate(")).toBeLessThan(ADMIN_JS.indexOf('post("/standing/begin"'));
    expect(ADMIN_JS).toMatch(/confirmBtn\.addEventListener\("click"[\s\S]*post\("\/standing\/begin"/);
    // the fragment is composed in, once, and the grants branch initialises it
    expect(ADMIN_JS.startsWith(STANDING_FORM_JS)).toBe(true);
    expect(ADMIN_JS).toContain("STANDING_FORM.init(form)");
  });

  it("explains the last-admin refusal (decision 33)", () => {
    expect(ADMIN_JS).toMatch(/last_admin: "Refused: this is the only active tenant admin/);
  });
});

// ---------------------------------------------------------------------------
// Fix round 1 (review finding 1): an edit after Review discards the reviewed snapshot

import { createContext, runInContext } from "node:vm";
import { renderGrantsPage } from "../../src/site/pages/grants-page";
import { DEFAULT_POLICY } from "../../src/tenant/policy";
import { domOf, intlIn } from "./page-dom";
import { NO_SUBSCRIPTION_LINE } from "../../src/site/pages/approval-blocks";

function grantsPageRun() {
  const html = renderGrantsPage({
    csrf: "c",
    grants: [],
    isAdmin: false,
    standing: { section: { ...DEFAULT_POLICY.standing, enabled: true }, rows: [], devices: [], prefill: null, fromApprovalId: null, now: Date.UTC(2099, 0, 1), zones: ["UTC"] },
  });
  const { root, doc } = domOf(html);
  const posted: string[] = [];
  const fetch = (path: string) => {
    posted.push(path);
    return new Promise(() => undefined);
  };
  const ctx = createContext({
    document: doc,
    Intl: intlIn("UTC"),
    Date,
    Math,
    JSON,
    Number,
    String,
    Array,
    Object,
    Promise,
    fetch,
    navigator: { credentials: { get: () => new Promise(() => undefined) } },
    location: { reload() {}, assign() {} },
    setTimeout: () => 0,
  });
  runInContext(ADMIN_JS, ctx);
  const form = root.querySelector("form[data-standing-form]")!;
  const box = root.querySelector("#standingConfirmBox")!;
  const confirm = root.querySelector("#standingConfirm")!;
  return { form, box, confirm, posted, field: (n: string) => form.querySelector(`[name="${n}"]`)! };
}

describe("admin.js standing form: review then edit", () => {
  it("any input or change after Review hides the confirmation and a confirm click creates nothing from the old snapshot", () => {
    for (const ev of ["input", "change"]) {
      const p = grantsPageRun();
      p.field("standingLabel").value = "nightly";
      p.form.fire("submit");
      expect(p.box.hidden, ev).toBe(false);
      // the owner edits a field after reviewing
      p.field("standingTargetValue").value = "narrower";
      p.form.fire(ev);
      expect(p.box.hidden, ev).toBe(true);
      p.confirm.fire("click");
      expect(p.posted, ev).toEqual([]);
      // reviewing again makes the confirm button post the new snapshot
      p.form.fire("submit");
      expect(p.box.hidden, ev).toBe(false);
      p.confirm.fire("click");
      expect(p.posted, ev).toEqual(["/standing/begin"]);
    }
  });
});

describe("admin.js standing form: fallback safety (review finding 7)", () => {
  it("the submit listener is attached before the fragment's init runs, and the form posts (never a GET with its fields in the URL)", () => {
    const submitAt = ADMIN_JS.indexOf('form.addEventListener("submit"');
    const initAt = ADMIN_JS.indexOf("STANDING_FORM.init(form)");
    expect(submitAt).toBeGreaterThan(0);
    expect(initAt).toBeGreaterThan(submitAt);
    const html = renderGrantsPage({
      csrf: "c",
      grants: [],
      isAdmin: false,
      standing: { section: { ...DEFAULT_POLICY.standing, enabled: true }, rows: [], devices: [], prefill: null, fromApprovalId: null, now: Date.UTC(2099, 0, 1), zones: ["UTC"] },
    });
    expect(html).toMatch(/<form id="standing-form"[^>]* method="post"/);
  });
});

describe("admin.js standing form: server clock (review finding 9)", () => {
  it("the restatement counts from the server instant the page carries, not the browser clock", () => {
    const p = grantsPageRun();
    p.field("standingLabel").value = "nightly";
    p.form.fire("submit");
    const list = p.form.querySelector("#standingRestate")!;
    const text = list.children.map((c) => c.textContent).join("\n");
    // the page was rendered at 2099-01-01 00:00 UTC (data-min-ms); the browser clock here is the test machine's
    expect(text).toContain("Starts now: ");
    expect(text).toContain("(2099-01-01 00:00 UTC)");
    expect(text).toContain("(2099-01-08 00:00 UTC)");
  });
});

describe("admin.js standing form: the passkey prompt (G1 re-check nit R1, Card F2)", () => {
  /** The grants page with begin answered 200 and the passkey prompt held open until `resolvePrompt`. */
  function promptRun() {
    const html = renderGrantsPage({
      csrf: "c",
      grants: [],
      isAdmin: false,
      standing: { section: { ...DEFAULT_POLICY.standing, enabled: true }, rows: [], devices: [], prefill: null, fromApprovalId: null, now: Date.UTC(2099, 0, 1), zones: ["UTC"] },
    });
    const { root, doc } = domOf(html);
    const posted: { path: string; body: Record<string, unknown> }[] = [];
    let resolvePrompt: (c: unknown) => void = () => undefined;
    const buf = new Uint8Array([1, 2, 3]).buffer;
    const cred = { id: "cred", rawId: buf, type: "public-key", response: { clientDataJSON: buf, authenticatorData: buf, signature: buf } };
    const ctx = createContext({
      document: doc,
      Intl: intlIn("UTC"),
      Date,
      Math,
      JSON,
      Number,
      String,
      Array,
      Object,
      Promise,
      atob,
      btoa,
      Uint8Array,
      fetch: async (path: string, init: { body: string }) => {
        posted.push({ path, body: JSON.parse(init.body) as Record<string, unknown> });
        const body = path === "/standing/begin" ? { nonce: "n".repeat(43), options: { challenge: "AAAA", rpId: "x", timeout: 1, allowCredentials: [] } } : {};
        return { status: 200, ok: true, json: async () => body };
      },
      navigator: {
        credentials: {
          get: () =>
            new Promise((r) => {
              resolvePrompt = r;
            }),
        },
      },
      location: { reload() {}, assign() {} },
      setTimeout: () => 0,
    });
    runInContext(ADMIN_JS, ctx);
    const form = root.querySelector("form[data-standing-form]")!;
    const field = (n: string) => form.querySelector(`[name="${n}"]`)!;
    return { form, field, posted, confirm: root.querySelector("#standingConfirm")!, status: root.querySelector("#status"), resolve: () => resolvePrompt(cred) };
  }
  const tick = () => new Promise((r) => setTimeout(r, 10));

  it("an edit and a second Review while the prompt is open cannot create the first spec with the newer label", async () => {
    for (const reviewAgain of [true, false]) {
      const p = promptRun();
      p.field("standingLabel").value = "first";
      p.form.fire("submit");
      p.confirm.fire("click");
      await tick();
      expect(p.posted.map((x) => x.path)).toEqual(["/standing/begin"]);
      // during the prompt: an edit, and (or not) a second Review
      p.field("standingLabel").value = "second";
      p.form.fire("input");
      if (reviewAgain) p.form.fire("submit");
      p.resolve();
      await tick();
      const creates = p.posted.filter((x) => x.path === "/standing/create");
      // the reviewed spec is no longer what the form shows: nothing is created, and never with the newer label
      expect(creates, String(reviewAgain)).toEqual([]);
      expect(p.posted.some((x) => x.body.label === "second"), String(reviewAgain)).toBe(false);
    }
  });

  it("with no edit during the prompt, create carries the label reviewed at the click", async () => {
    const p = promptRun();
    p.field("standingLabel").value = "first";
    p.form.fire("submit");
    p.confirm.fire("click");
    await tick();
    p.resolve();
    await tick();
    const create = p.posted.find((x) => x.path === "/standing/create")!;
    expect(create.body.label).toBe("first");
    expect(create.body.nonce).toBe("n".repeat(43));
  });
});

describe("admin.js standing form: Review refuses what cannot be created (G2 review finding 4)", () => {
  it("an empty, fractional or out-of-range life, or an out-of-range rate, shows no restatement and no confirm", async () => {
    for (const [name, v] of [["standingLifeDays", ""], ["standingLifeDays", "1.5"], ["standingLifeDays", "0"], ["standingLifeDays", "91"], ["standingUsesPerHour", ""], ["standingUsesPerHour", "0"]] as const) {
      const p = grantsPageRun();
      p.field("standingLabel").value = "nightly";
      p.field(name).value = v;
      p.form.fire("submit");
      expect(p.box.hidden, `${name}=${v}`).toBe(true);
      expect(p.form.querySelector("#standingRestate")!.children, `${name}=${v}`).toHaveLength(0);
      p.confirm.fire("click");
      await new Promise((r) => setTimeout(r, 10));
      expect(p.posted, `${name}=${v}`).toEqual([]);
    }
    // the edges are accepted and restated with an Ends line
    for (const v of ["1", "90"]) {
      const p = grantsPageRun();
      p.field("standingLabel").value = "nightly";
      p.field("standingLifeDays").value = v;
      p.form.fire("submit");
      expect(p.box.hidden, v).toBe(false);
      expect(p.form.querySelector("#standingRestate")!.children.map((c) => c.textContent).join("\n"), v).toContain("Ends ");
    }
  });
});

describe("admin.js standing form: no stored subscription (S16)", () => {
  /** The grants page with `/standing/begin` and `/standing/create` answered as given. */
  function run(answers: Record<string, { status: number; body: unknown }>) {
    const html = renderGrantsPage({
      csrf: "c",
      grants: [],
      isAdmin: false,
      standing: { section: { ...DEFAULT_POLICY.standing, enabled: true }, rows: [], devices: [], prefill: null, fromApprovalId: null, now: Date.UTC(2099, 0, 1), zones: ["UTC"] },
    });
    const { root, doc } = domOf(html);
    const posted: string[] = [];
    const buf = new Uint8Array([1, 2, 3]).buffer;
    const cred = { id: "cred", rawId: buf, type: "public-key", response: { clientDataJSON: buf, authenticatorData: buf, signature: buf } };
    const ctx = createContext({
      document: doc,
      Intl: intlIn("UTC"),
      Date,
      Math,
      JSON,
      Number,
      String,
      Array,
      Object,
      Promise,
      atob,
      btoa,
      Uint8Array,
      fetch: async (path: string) => {
        posted.push(path);
        const a = answers[path]!;
        return { status: a.status, ok: a.status === 200, json: async () => a.body };
      },
      navigator: { credentials: { get: async () => cred } },
      location: { reload() {}, assign() {} },
      setTimeout: () => 0,
    });
    runInContext(ADMIN_JS, ctx);
    const form = root.querySelector("form[data-standing-form]")!;
    form.querySelector('[name="standingLabel"]')!.value = "label";
    return { form, posted, confirm: root.querySelector("#standingConfirm")!, status: root.querySelector("#status")! };
  }
  const tick = () => new Promise((r) => setTimeout(r, 10));
  const NONCE = { nonce: "n".repeat(43), options: { challenge: "AAAA", rpId: "x", timeout: 1, allowCredentials: [] } };

  it("begin refused 409 no_subscription shows the fixed prompt text and asks for no passkey", async () => {
    const p = run({ "/standing/begin": { status: 409, body: { error: "no_subscription" } } });
    p.form.fire("submit");
    p.confirm.fire("click");
    await tick();
    expect(p.posted).toEqual(["/standing/begin"]);
    expect(p.status.textContent).toBe(NO_SUBSCRIPTION_LINE);
  });

  it("create refused 409 no_subscription shows the same text", async () => {
    const p = run({ "/standing/begin": { status: 200, body: NONCE }, "/standing/create": { status: 409, body: { error: "no_subscription" } } });
    p.form.fire("submit");
    p.confirm.fire("click");
    await tick();
    expect(p.posted).toEqual(["/standing/begin", "/standing/create"]);
    expect(p.status.textContent).toBe(NO_SUBSCRIPTION_LINE);
    expect(ADMIN_JS).toContain(JSON.stringify(NO_SUBSCRIPTION_LINE));
  });
});

describe("admin.js standing form: the kind radios show only the chosen kind's fields", () => {
  it("hides both fieldsets until a kind is chosen, then shows only the chosen one, and switches back", () => {
    const p = grantsPageRun();
    const sets = p.form.querySelectorAll("fieldset[data-kind]");
    const shown = () => sets.filter((s) => !s.hidden).map((s) => s.getAttribute("data-kind"));
    expect(sets.map((s) => s.getAttribute("data-kind")).sort()).toEqual(["device", "provider"]);
    expect(shown()).toEqual([]);
    const radio = (v: string) => p.form.querySelector(`input[name="standingCallerKind"][value="${v}"]`)!;
    for (const [v, other] of [["provider", "device"], ["device", "provider"]] as const) {
      radio(v).checked = true;
      radio(other).checked = false;
      radio(v).fire("change");
      expect(shown(), v).toEqual([v]);
    }
  });
});
