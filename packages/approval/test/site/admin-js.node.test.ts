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

// ---------------------------------------------------------------------------
// #72 SR10: the site release set editor (server-rendered rows; the script only shows, hides, clears and collects)

describe("admin.js standing form: the site release set editor (SR10)", () => {
  function setRun(prefill: Record<string, string> | null = null, answer?: { status: number; body: unknown }) {
    const html = renderGrantsPage({
      csrf: "c",
      grants: [],
      isAdmin: false,
      standing: { section: { ...DEFAULT_POLICY.standing, enabled: true }, rows: [], devices: [], prefill, fromApprovalId: prefill === null ? null : "F".repeat(22), now: Date.UTC(2099, 0, 1), zones: ["UTC"] },
    });
    const { root, doc } = domOf(html);
    let created = 0;
    const posted: { path: string; body: Record<string, unknown> }[] = [];
    const ctx = createContext({
      document: { ...doc, createElement: (t: string) => { created++; return doc.createElement(t); } },
      Intl: intlIn("UTC"),
      Date,
      Math,
      JSON,
      Number,
      String,
      Array,
      Object,
      Promise,
      fetch: async (path: string, init: { body: string }) => {
        posted.push({ path, body: JSON.parse(init.body) as Record<string, unknown> });
        if (answer === undefined) return new Promise(() => undefined);
        return { status: answer.status, ok: answer.status === 200, json: async () => answer.body };
      },
      navigator: { credentials: { get: () => new Promise(() => undefined) } },
      location: { reload() {}, assign() {} },
      setTimeout: () => 0,
    });
    runInContext(ADMIN_JS, ctx);
    const form = root.querySelector("form[data-standing-form]")!;
    const kind = form.querySelector('[name="standingTargetKind"]')!;
    /** Review, then confirm: the form body posted to /standing/begin. */
    const submit = async (): Promise<Record<string, unknown>> => {
      form.querySelector('[name="standingLabel"]')!.value = "sign in";
      form.fire("submit");
      form.querySelector("#standingConfirm")!.fire("click");
      await new Promise((r) => setTimeout(r, 10));
      return posted.filter((x) => x.path === "/standing/begin").at(-1)!.body.form as Record<string, unknown>;
    };
    const editor = form.querySelector("[data-set-editor]")!;
    const single = form.querySelector("[data-single-release]")!;
    const rows = form.querySelectorAll("[data-set-row]");
    const shownRows = () => rows.filter((r) => !r.hidden).map((r) => Number(r.getAttribute("data-set-row")));
    const setKind = (v: string, ev = "input") => {
      kind.value = v;
      kind.fire(ev);
    };
    return { root, form, kind, editor, single, rows, shownRows, setKind, posted, submit, created: () => created, add: form.querySelector("[data-set-add]")!, status: root.querySelector("#status")! };
  }

  it("collect posts the four set names as arrays in row order; the editor is hidden unless target kind is site and the single-release fields are hidden while it is; Add host unhides the next row, Remove clears and hides; the script creates no element and writes no HTML", async () => {
    const p = setRun();
    expect(p.rows).toHaveLength(16);
    // no target kind yet: the editor hidden, the single release fields shown
    expect([p.editor.hidden, p.single.hidden]).toEqual([true, false]);
    for (const [v, ev] of [["site", "input"], ["mailbox", "change"], ["site", "change"], ["sitex", "input"], ["site", "input"]] as const) {
      p.setKind(v, ev);
      expect([p.editor.hidden, p.single.hidden], `${v} ${ev}`).toEqual(v === "site" ? [false, true] : [true, false]);
    }
    // the first two rows, then Add host unhides the next hidden row, one at a time
    expect(p.shownRows()).toEqual([0, 1]);
    p.add.fire("click");
    p.add.fire("click");
    expect(p.shownRows()).toEqual([0, 1, 2, 3]);
    // fill rows 0, 1 and 3 (row 2 left blank), then Remove row 1: its fields cleared, the mode back to exact, the row hidden
    const field = (name: string, i: number) => p.form.querySelector(`#${name}-${i}`)!;
    const fill = (i: number, host: string, ref: string, mode: string, version: string) => {
      field("standingSetHost", i).value = host;
      field("standingSetRef", i).value = ref;
      field("standingSetRefMode", i).value = mode;
      field("standingSetVersion", i).value = version;
    };
    fill(0, "example.com", "ppdevitem1", "exact", "");
    fill(1, "gone.example.com", "gone", "regex", "9");
    fill(3, "login.example.com", "signin-.*", "regex", "3");
    p.form.querySelector('[data-set-remove="1"]')!.fire("click");
    expect([field("standingSetHost", 1).value, field("standingSetRef", 1).value, field("standingSetRefMode", 1).value, field("standingSetVersion", 1).value]).toEqual(["", "", "exact", ""]);
    expect(p.shownRows()).toEqual([0, 2, 3]);
    // Add host after a Remove unhides the first hidden row again
    p.add.fire("click");
    expect(p.shownRows()).toEqual([0, 1, 2, 3]);
    // text only: the editor (kind switches, Add host, Remove) created no element and wrote nothing as HTML
    // (the Review below builds its restatement lines as before, with textContent)
    expect(p.created()).toBe(0);
    expect([p.root, ...p.root.all()].reduce((n, e) => n + e.innerHTMLWrites, 0)).toBe(0);
    // every row hidden or shown, its arrays posted in row order: one item per rendered row
    p.form.querySelector('[name="standingLabel"]')!.value = "sign in";
    p.form.fire("submit");
    p.form.querySelector("#standingConfirm")!.fire("click");
    await new Promise((r) => setTimeout(r, 10));
    const begin = p.posted.find((x) => x.path === "/standing/begin")!;
    const f = begin.body.form as Record<string, unknown>;
    const blank = (n: number, v: string) => Array.from({ length: n }, () => v);
    expect(f.standingSetHost).toEqual(["example.com", "", "", "login.example.com", ...blank(12, "")]);
    expect(f.standingSetRef).toEqual(["ppdevitem1", "", "", "signin-.*", ...blank(12, "")]);
    expect(f.standingSetRefMode).toEqual(["exact", "exact", "exact", "regex", ...blank(12, "exact")]);
    expect(f.standingSetVersion).toEqual(["", "", "", "3", ...blank(12, "")]);
    expect(f.standingTargetKind).toBe("site");
    expect([p.root, ...p.root.all()].reduce((n, e) => n + e.innerHTMLWrites, 0)).toBe(0);
  });

  it("on load: a prefilled set shows its filled rows (and at least the first two); an edit of the rows after Review discards it", () => {
    const p = setRun({ standingCallerKind: "provider", standingTargetKind: "site", standingTargetValue: "example.com", standingSetHost0: "a.example.com", standingSetRef0: "r0", standingSetHost4: "e.example.com", standingSetRef4: "r4" });
    expect([p.editor.hidden, p.single.hidden]).toEqual([false, true]);
    expect(p.shownRows()).toEqual([0, 1, 4]);
    // Review, then Add host or Remove: the confirm box is hidden again (an edit after Review)
    for (const act of [() => p.add.fire("click"), () => p.form.querySelector('[data-set-remove="0"]')!.fire("click")]) {
      p.form.querySelector('[name="standingLabel"]')!.value = "sign in";
      p.form.fire("submit");
      expect(p.form.querySelector("#standingConfirmBox")!.hidden).toBe(false);
      act();
      expect(p.form.querySelector("#standingConfirmBox")!.hidden).toBe(true);
    }
  });

  it("fields the script hides are not posted: the set rows while the editor is hidden, the single release while the set editor is shown", async () => {
    // a filled set row, then another target kind: the hidden row posts nothing
    const a = setRun();
    a.setKind("site");
    a.form.querySelector("#standingSetHost-0")!.value = "example.com";
    a.form.querySelector("#standingSetRef-0")!.value = "ppdevitem1";
    a.setKind("mailbox");
    const fa = await a.submit();
    for (const n of ["standingSetHost", "standingSetRef", "standingSetRefMode", "standingSetVersion"]) expect(Object.hasOwn(fa, n), n).toBe(false);
    expect(fa.standingTargetKind).toBe("mailbox");
    // a filled single release, then target kind site: the hidden release posts nothing, the set rows do
    const b = setRun();
    b.form.querySelector('[name="standingReleaseRef"]')!.value = "vault-ref";
    b.form.querySelector('[name="standingReleaseVersion"]')!.value = "3";
    b.setKind("site");
    const fb = await b.submit();
    for (const n of ["standingReleaseRef", "standingReleaseRefMode", "standingReleaseVersion"]) expect(Object.hasOwn(fb, n), n).toBe(false);
    expect(Array.isArray(fb.standingSetHost)).toBe(true);
    // shown, both post as before
    const c = setRun();
    c.form.querySelector('[name="standingReleaseRef"]')!.value = "vault-ref";
    c.setKind("mailbox");
    const fc = await c.submit();
    expect(fc.standingReleaseRef).toBe("vault-ref");
  });

  it("a 400 invalid_form naming a set field shows its fixed label and problem, never a value", async () => {
    const p = setRun(null, { status: 400, body: { error: "invalid_form", fields: { standingSetHost: "required", standingSetRefMode: "invalid" } } });
    p.setKind("site");
    await p.submit();
    expect(p.status.textContent).toBe("Some fields need another look. Set hosts: needed; Set match modes: not valid");
  });

  it("#77: a 400 invalid_form naming standingNoMasking (the box ticked under another kind) shows a fixed label, never the field name", async () => {
    const p = setRun(null, { status: 400, body: { error: "invalid_form", fields: { standingNoMasking: "invalid" } } });
    await p.submit();
    expect(p.status.textContent).toBe("Some fields need another look. Output not masked: not valid");
  });

  it("a value put into a hidden set row after load posts as blank (its mode as exact): one item per rendered row, nothing bound that the page does not show (SEC F5)", async () => {
    const p = setRun();
    p.setKind("site");
    expect(p.shownRows()).toEqual([0, 1]);
    const field = (name: string, i: number) => p.form.querySelector(`#${name}-${i}`)!;
    field("standingSetHost", 0).value = "example.com";
    field("standingSetRef", 0).value = "ppdevitem1";
    field("standingSetHost", 1).value = "login.example.com";
    field("standingSetRef", 1).value = "ppdevitem2";
    // row 5 stays hidden, yet something (a browser, an extension) fills it
    field("standingSetHost", 5).value = "zz.example.com";
    field("standingSetRef", 5).value = ".*";
    field("standingSetRefMode", 5).value = "regex";
    field("standingSetVersion", 5).value = "9";
    expect(p.shownRows()).toEqual([0, 1]);
    const f = await p.submit();
    const blank = (n: number, v: string) => Array.from({ length: n }, () => v);
    expect(f.standingSetHost).toEqual(["example.com", "login.example.com", ...blank(14, "")]);
    expect(f.standingSetRef).toEqual(["ppdevitem1", "ppdevitem2", ...blank(14, "")]);
    expect(f.standingSetRefMode).toEqual(blank(16, "exact"));
    expect(f.standingSetVersion).toEqual(blank(16, ""));
  });

  it("the order problem and the target match mode have fixed words (CR 3, CR 4)", async () => {
    const p = setRun(null, { status: 400, body: { error: "invalid_form", fields: { standingSetHost: "order", standingTargetValueMode: "invalid" } } });
    p.setKind("site");
    await p.submit();
    expect(p.status.textContent).toBe("Some fields need another look. Set hosts: not in sorted order; Target match mode: not valid");
  });

  it("a set problem from the server is named by a fixed label, never a value", () => {
    expect(ADMIN_JS).toMatch(/standingSetHost: "Set hosts"/);
    expect(ADMIN_JS).toMatch(/standingSetRef: "Set vault entries"/);
    expect(ADMIN_JS).toMatch(/standingSetRefMode: "Set match modes"/);
    expect(ADMIN_JS).toMatch(/standingSetVersion: "Set versions"/);
  });
});

// ---------------------------------------------------------------------------
// Plan P10 (SB19): the Signing kind; the script only shows, hides and collects

describe("admin.js standing form: the Signing kind (plan P10)", () => {
  function signRun() {
    const html = renderGrantsPage({
      csrf: "c",
      grants: [],
      isAdmin: false,
      standing: {
        section: { ...DEFAULT_POLICY.standing, enabled: true },
        rows: [],
        devices: [{ deviceId: `ppd_${"Q".repeat(42)}A`, name: "laptop", fingerprint: "QQQQ-QQQQ", active: true } as never],
        prefill: null,
        fromApprovalId: null,
        now: Date.UTC(2099, 0, 1),
        zones: ["UTC"],
        sign: { usesPerHour: 100 },
      },
    });
    const { root, doc } = domOf(html);
    let created = 0;
    const posted: { path: string; body: Record<string, unknown> }[] = [];
    const ctx = createContext({
      document: { ...doc, createElement: (t: string) => { created++; return doc.createElement(t); } },
      Intl: intlIn("UTC"),
      Date,
      Math,
      JSON,
      Number,
      String,
      Array,
      Object,
      Promise,
      fetch: async (path: string, init: { body: string }) => {
        posted.push({ path, body: JSON.parse(init.body) as Record<string, unknown> });
        return new Promise(() => undefined);
      },
      navigator: { credentials: { get: () => new Promise(() => undefined) } },
      location: { reload() {}, assign() {} },
      setTimeout: () => 0,
    });
    runInContext(ADMIN_JS, ctx);
    const form = root.querySelector("form[data-standing-form]")!;
    return { root, form, posted, created: () => created };
  }

  it("the purpose radios show only the chosen purpose's fields; the hidden purpose's fields are not posted; the script creates no element and writes no HTML", async () => {
    const p = signRun();
    const kind = (v: string) => p.form.querySelector(`input[name="standingCallerKind"][value="${v}"]`)!;
    kind("sign").checked = true;
    kind("sign").fire("change");
    const sets = p.form.querySelectorAll("fieldset[data-kind]");
    expect(sets.filter((s) => !s.hidden).map((s) => s.getAttribute("data-kind"))).toEqual(["sign"]);
    const boxes = p.form.querySelectorAll("[data-sign-purpose]");
    const shown = () => boxes.filter((b) => !b.hidden).map((b) => b.getAttribute("data-sign-purpose"));
    // no purpose chosen yet: neither block
    expect(shown()).toEqual([]);
    const purpose = (v: string) => p.form.querySelector(`input[name="standingSignPurpose"][value="${v}"]`)!;
    for (const [v, other] of [["login", "sshsig"], ["sshsig", "login"], ["login", "sshsig"]] as const) {
      purpose(v).checked = true;
      purpose(other).checked = false;
      purpose(v).fire("change");
      expect(shown(), v).toEqual([v]);
    }
    const set = (n: string, v: string) => {
      p.form.querySelector(`[name="${n}"]`)!.value = v;
    };
    set("standingSignUser", "git");
    set("standingSignDestinations", `SHA256:${"A".repeat(42)}A`);
    set("standingSignRepoRoot", "/hidden-root-marker");
    set("standingLabel", "ssh");
    // the kind and purpose switches created no element and wrote nothing as HTML (Review below builds its
    // restatement lines as before, with textContent)
    expect(p.created()).toBe(0);
    expect([p.root, ...p.root.all()].reduce((n, e) => n + e.innerHTMLWrites, 0)).toBe(0);
    p.form.fire("submit");
    p.form.querySelector("#standingConfirm")!.fire("click");
    await new Promise((r) => setTimeout(r, 10));
    const f = p.posted.find((x) => x.path === "/standing/begin")!.body.form as Record<string, unknown>;
    expect(f.standingCallerKind).toBe("sign");
    expect(f.standingSignPurpose).toBe("login");
    expect(f.standingSignUser).toBe("git");
    expect(Object.hasOwn(f, "standingSignRepoRoot")).toBe(false);
    expect(Object.hasOwn(f, "standingSignRepoOrigin")).toBe(false);
    expect([p.root, ...p.root.all()].reduce((n, e) => n + e.innerHTMLWrites, 0)).toBe(0);
  });

  it("under Signing the standing rate box is hidden and the sign rate box (sign.usesPerHour) is posted; another kind shows the standing box again (review F1)", async () => {
    const p = signRun();
    const kind = (v: string) => p.form.querySelector(`input[name="standingCallerKind"][value="${v}"]`)!;
    const standingRate = p.form.querySelector('[data-rate="standing"]')!;
    const choose = (v: string) => {
      for (const k of ["device", "provider", "sign"]) kind(k).checked = k === v;
      kind(v).fire("change");
    };
    choose("sign");
    expect(standingRate.hidden).toBe(true);
    choose("device");
    expect(standingRate.hidden).toBe(false);
    choose("sign");
    expect(standingRate.hidden).toBe(true);
    const purpose = p.form.querySelector('input[name="standingSignPurpose"][value="login"]')!;
    purpose.checked = true;
    purpose.fire("change");
    p.form.querySelector('[name="standingSignUser"]')!.value = "git";
    p.form.querySelector('[name="standingSignDestinations"]')!.value = `SHA256:${"A".repeat(42)}A`;
    p.form.querySelector('[name="standingLabel"]')!.value = "ssh";
    expect(p.created()).toBe(0);
    p.form.fire("submit");
    p.form.querySelector("#standingConfirm")!.fire("click");
    await new Promise((r) => setTimeout(r, 10));
    const f = p.posted.find((x) => x.path === "/standing/begin")!.body.form as Record<string, unknown>;
    expect(f.standingSignUsesPerHour).toBe("100");
    expect([p.root, ...p.root.all()].reduce((n, e) => n + e.innerHTMLWrites, 0)).toBe(0);
  });
});

// ---------------------------------------------------------------------------
// #77 NM9: the no-masking checkbox of the device fieldset

describe("admin.js standing form: the no-masking checkbox (#77 NM9)", () => {
  async function posted(tick: boolean, prefill: Record<string, string> | null = null): Promise<Record<string, unknown>> {
    const html = renderGrantsPage({
      csrf: "c",
      grants: [],
      isAdmin: false,
      standing: { section: { ...DEFAULT_POLICY.standing, enabled: true }, rows: [], devices: [], prefill, fromApprovalId: prefill === null ? null : "F".repeat(22), now: Date.UTC(2099, 0, 1), zones: ["UTC"] },
    });
    const { root, doc } = domOf(html);
    const sent: { path: string; body: Record<string, unknown> }[] = [];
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
      fetch: async (path: string, init: { body: string }) => {
        sent.push({ path, body: JSON.parse(init.body) as Record<string, unknown> });
        return new Promise(() => undefined);
      },
      navigator: { credentials: { get: () => new Promise(() => undefined) } },
      location: { reload() {}, assign() {} },
      setTimeout: () => 0,
    });
    runInContext(ADMIN_JS, ctx);
    const form = root.querySelector("form[data-standing-form]")!;
    const box = form.querySelector('input[name="standingNoMasking"]')!;
    expect(box.getAttribute("type")).toBe("checkbox");
    if (tick) box.checked = true;
    form.querySelector('[name="standingLabel"]')!.value = "gh token";
    form.fire("submit");
    form.querySelector("#standingConfirm")!.fire("click");
    await new Promise((r) => setTimeout(r, 10));
    return sent.filter((x) => x.path === "/standing/begin").at(-1)!.body.form as Record<string, unknown>;
  }

  it("collect posts standingNoMasking as a checkbox: \"on\" when ticked, absent when not; a prefilled box posts \"on\"", async () => {
    expect((await posted(true)).standingNoMasking).toBe("on");
    expect(Object.hasOwn(await posted(false), "standingNoMasking")).toBe(false);
    expect((await posted(false, { standingCallerKind: "device", standingNoMasking: "on" })).standingNoMasking).toBe("on");
  });
});

// CR finding 1: a control in a hidden kind fieldset is not posted, so the server never names one the owner cannot see

describe("admin.js standing form: a hidden kind fieldset posts nothing (CR finding 1)", () => {
  async function switched(prefill: Record<string, string> | null, tick: string[], kind: string): Promise<Record<string, unknown>> {
    const html = renderGrantsPage({
      csrf: "c",
      grants: [],
      isAdmin: false,
      standing: {
        section: { ...DEFAULT_POLICY.standing, enabled: true },
        rows: [],
        devices: [],
        prefill,
        fromApprovalId: prefill === null ? null : "F".repeat(22),
        now: Date.UTC(2099, 0, 1),
        zones: ["UTC"],
        sign: { usesPerHour: 100 },
      },
    });
    const { root, doc } = domOf(html);
    const sent: { path: string; body: Record<string, unknown> }[] = [];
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
      fetch: async (path: string, init: { body: string }) => {
        sent.push({ path, body: JSON.parse(init.body) as Record<string, unknown> });
        return new Promise(() => undefined);
      },
      navigator: { credentials: { get: () => new Promise(() => undefined) } },
      location: { reload() {}, assign() {} },
      setTimeout: () => 0,
    });
    runInContext(ADMIN_JS, ctx);
    const form = root.querySelector("form[data-standing-form]")!;
    const radio = (v: string) => form.querySelector(`input[name="standingCallerKind"][value="${v}"]`)!;
    const choose = (v: string) => {
      for (const k of ["device", "provider", "sign"]) radio(k).checked = k === v;
      radio(v).fire("change");
    };
    choose("device");
    for (const n of tick) form.querySelector(`input[name="${n}"]`)!.checked = true;
    choose(kind);
    form.querySelector('[name="standingLabel"]')!.value = "row";
    form.fire("submit");
    form.querySelector("#standingConfirm")!.fire("click");
    await new Promise((r) => setTimeout(r, 10));
    return sent.filter((x) => x.path === "/standing/begin").at(-1)!.body.form as Record<string, unknown>;
  }

  it("a ticked or prefilled \"Output not masked\" box, then kind provider or sign, posts no standingNoMasking (nor the other device-only box)", async () => {
    for (const kind of ["provider", "sign"]) {
      const ticked = await switched(null, ["standingNoMasking", "standingGitClean"], kind);
      expect(ticked.standingCallerKind, kind).toBe(kind);
      expect(Object.hasOwn(ticked, "standingNoMasking"), kind).toBe(false);
      expect(Object.hasOwn(ticked, "standingGitClean"), kind).toBe(false);
      const prefilled = await switched({ standingCallerKind: "device", standingNoMasking: "on" }, [], kind);
      expect(Object.hasOwn(prefilled, "standingNoMasking"), kind).toBe(false);
    }
    // under device the shown box still posts
    expect((await switched(null, ["standingNoMasking"], "device")).standingNoMasking).toBe("on");
  });
});

// ---------------------------------------------------------------------------
// Card ADM (SR-D48): the review-read action's answer is written as text into #review-text

import { adminReviewConfirmResponse } from "../../src/site/pages/admin-page";

describe("admin.js review-read (card ADM)", () => {
  const HOSTILE = '<img src=x onerror="alert(1)">';
  async function run(finish: { status: number; body: unknown }) {
    const html = await adminReviewConfirmResponse({ csrf: "c", email: "alice@example.test", userId: "A".repeat(22), approvalRef: "0123456789ab" }).text();
    const { root, doc } = domOf(html);
    const posted: { path: string; body: Record<string, unknown> }[] = [];
    let reloads = 0;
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
        if (path === "/admin/review-read/begin") return { status: 200, ok: true, json: async () => ({ nonce: "n".repeat(43), options: { challenge: "AAAA", allowCredentials: [] } }) };
        return { status: finish.status, ok: finish.status === 200, json: async () => finish.body };
      },
      navigator: { credentials: { get: async () => cred } },
      location: {
        reload() {
          reloads++;
        },
        assign() {},
      },
      setTimeout: (f: () => void) => (f(), 0),
    });
    runInContext(ADMIN_JS, ctx);
    root.querySelector('[data-admin-action="review-read"]')!.fire("click");
    await new Promise((r) => setTimeout(r, 20));
    const out = root.querySelector("#review-text")!;
    const text = [out.textContent, ...out.all().map((e) => e.textContent)].join("\n");
    return { root, posted, out, text, reloads: () => reloads, status: root.querySelector("#status")! };
  }

  it("is one of the fixed actions, signs { userId, approvalRef } and posts begin then finish", async () => {
    const p = await run({ status: 200, body: { ok: true, purged: true } });
    expect(p.posted.map((x) => x.path)).toEqual(["/admin/review-read/begin", "/admin/review-read/finish"]);
    expect(p.posted[1]!.body.body).toEqual({ userId: "A".repeat(22), approvalRef: "0123456789ab" });
  });

  it("writes the intent, description and reasons as text under fixed labels, never as HTML, and does not reload the page", async () => {
    const p = await run({
      status: 200,
      body: {
        ok: true,
        review: { intent: `intent ${HOSTILE}`, description: `desc ${HOSTILE}`, reasons: [{ code: "undisclosed-action", text: `reason ${HOSTILE}` }], result: "contradicts", dangerous: true },
        notified: true,
      },
    });
    for (const t of [`intent ${HOSTILE}`, `desc ${HOSTILE}`, `reason ${HOSTILE}`, "undisclosed-action", "contradicts"]) expect(p.text).toContain(t);
    expect(p.text).toContain("Agent's stated intent (written by the agent, not checked)");
    expect(p.text).toContain("Dangerous: \nyes");
    expect(p.text).toContain("A notice was sent to the user's devices.");
    expect(p.out.all().some((e) => e.tagName === "img")).toBe(false);
    expect(p.root.all().every((e) => e.innerHTMLWrites === 0)).toBe(true);
    expect(p.reloads()).toBe(0);
  });

  it("says when no notice reached the user (sec-ADM MINOR-5)", async () => {
    const p = await run({ status: 200, body: { ok: true, review: { intent: null, description: null, reasons: [], result: "not-reviewed", dangerous: false }, notified: false } });
    expect(p.text).toContain("No notice reached the user's devices; the read is in their history and the audit chain.");
    expect(p.text).toContain("None given");
  });

  it("shows the retention notice for a purged review, and fixed words for a refusal", async () => {
    expect((await run({ status: 200, body: { ok: true, purged: true } })).text).toContain("The review text has been deleted (30-day retention).");
    const refused = await run({ status: 403, body: { error: "not_flagged" } });
    expect(refused.status.textContent).toBe("This review was not flagged, so its text cannot be read.");
    expect(refused.text).not.toContain("retention");
  });
});
