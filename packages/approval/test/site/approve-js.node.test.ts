// SPDX-License-Identifier: BUSL-1.1
import { Script, createContext, runInContext } from "node:vm";
import { describe, expect, it } from "vitest";
import { APPROVE_JS } from "../../src/site/assets/approve-js";

describe("approve.js page script", () => {
  it("is valid JavaScript", () => {
    expect(() => new Script(APPROVE_JS)).not.toThrow();
  });

  it("writes only text, never HTML, uses no eval and loads nothing from elsewhere", () => {
    expect(APPROVE_JS).not.toMatch(/innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\(|new Function|setTimeout\("/);
    expect(APPROVE_JS).not.toMatch(/https?:\/\//);
    expect(APPROVE_JS).toContain("textContent");
  });

  it("POSTs JSON same-origin to begin, approve and decline under /r/<id> only", () => {
    expect(APPROVE_JS).toContain('var base = "/r/" + id;');
    expect(APPROVE_JS).toContain("/^[A-Za-z0-9_-]{22}$/.test(id)");
    const steps = [...APPROVE_JS.matchAll(/post\("([a-z]+)"/g)].map((m) => m[1]);
    expect([...new Set(steps)].sort()).toEqual(["approve", "begin", "decline"]);
    expect(APPROVE_JS).toContain('method: "POST"');
    expect(APPROVE_JS).toContain('credentials: "same-origin"');
    expect(APPROVE_JS).toContain('"Content-Type": "application/json"');
    expect(APPROVE_JS).not.toMatch(/location\.(search|hash)/);
  });

  it("asks for user verification and sends each step's own CSRF token", () => {
    expect(APPROVE_JS).toContain('userVerification: "required"');
    expect(APPROVE_JS).toContain("navigator.credentials.get(");
    expect(APPROVE_JS).toContain('post("begin", withAck({ csrf: csrf.begin }))');
    expect(APPROVE_JS).toContain('post("approve", withAck({ csrf: csrf.approve, nonce: begun.nonce, response: assertionJson(cred) }))');
    expect(APPROVE_JS).toContain('post("decline", { csrf: csrf.decline })');
  });

  describe("begin answered 409", () => {
    /** Runs the script against a minimal fake page; clicking Approve on a T2 page posts begin and gets `begin`. */
    async function clickApprove(begin: { status: number; body: unknown }) {
      const els: Record<string, { textContent: string; className: string; disabled: boolean; click: (() => void) | undefined; addEventListener(t: string, f: () => void): void }> = {};
      for (const id of ["status", "approve", "decline"]) {
        const el = {
          textContent: "",
          className: "",
          disabled: false,
          click: undefined as undefined | (() => void),
          addEventListener(_t: string, f: () => void) {
            el.click = f;
          },
        };
        els[id] = el;
      }
      const attrs: Record<string, string> = {
        "data-approval-id": "A".repeat(22),
        "data-tier": "2",
        "data-csrf-begin": "b",
        "data-csrf-approve": "a",
        "data-csrf-decline": "d",
      };
      let reloads = 0;
      const posted: string[] = [];
      const ctx = createContext({
        document: {
          querySelector: () => ({ getAttribute: (n: string) => attrs[n] ?? null }),
          getElementById: (id: string) => els[id] ?? null,
        },
        location: {
          reload: () => {
            reloads++;
          },
        },
        navigator: { credentials: { get: async () => null } },
        fetch: async (url: string) => {
          posted.push(url);
          return { status: begin.status, json: async () => begin.body };
        },
        atob,
        btoa,
        Uint8Array,
        JSON,
        String,
        Error,
      });
      runInContext(APPROVE_JS, ctx);
      els.approve!.click!();
      await new Promise((r) => setTimeout(r, 10));
      return { reloads, posted, status: els.status!, approve: els.approve! };
    }

    it("no_passkey shows a plain message, re-enables the buttons and does not reload", async () => {
      const r = await clickApprove({ status: 409, body: { error: "no_passkey" } });
      expect(r.posted).toEqual([`/r/${"A".repeat(22)}/begin`]);
      expect(r.reloads).toBe(0);
      expect(r.status.textContent).toBe("You need a usable passkey on this device for this approval. Ask an admin for help.");
      expect(r.status.className).toBe("status error");
      expect(r.approve.disabled).toBe(false);
    });

    it("an already-decided 409 still reloads to show the decision", async () => {
      expect((await clickApprove({ status: 409, body: { error: "decided" } })).reloads).toBe(1);
    });

    it("a 409 whose body cannot be read still reloads", async () => {
      expect((await clickApprove({ status: 409, body: undefined })).reloads).toBe(1);
    });
  });

  describe("local times (redesign I15)", () => {
    interface FakeTime {
      attrs: Record<string, string>;
      textContent: string;
      inDetails: boolean;
      getAttribute(n: string): string | null;
      closest(sel: string): object | null;
    }
    function time(datetime: string, text: string, o: { inDetails?: boolean; rel?: string } = {}): FakeTime {
      const t: FakeTime = {
        attrs: { datetime, ...(o.rel ? { "data-rel": o.rel } : {}) },
        textContent: text,
        inDetails: o.inDetails ?? false,
        getAttribute: (n) => t.attrs[n] ?? null,
        closest: (sel) => (sel === "details.more" && t.inDetails ? {} : null),
      };
      return t;
    }

    /** Runs the script on a page with `times`; `pending` adds the approval id (a decided page has none). */
    function run(times: FakeTime[], o: { pending?: boolean; now?: number } = {}) {
      const expiresIn = { textContent: "" };
      const intervals: (() => void)[] = [];
      const attrs: Record<string, string> = o.pending ? { "data-approval-id": "A".repeat(22), "data-tier": "1" } : {};
      const RealDate = Date;
      const now = o.now ?? RealDate.UTC(2026, 11, 2, 4, 12, 9);
      const FakeDate = function (this: unknown, ...a: unknown[]) {
        return a.length === 0 ? new RealDate(now) : new (RealDate as unknown as new (...x: unknown[]) => Date)(...a);
      } as unknown as DateConstructor;
      FakeDate.now = () => now;
      FakeDate.parse = RealDate.parse;
      FakeDate.UTC = RealDate.UTC;
      const ctx = createContext({
        document: {
          querySelector: (sel: string) =>
            sel === 'main[data-page="approval"]' ? { getAttribute: (n: string) => attrs[n] ?? null } : sel === 'time[data-rel="expires"]' ? (times.find((t) => t.attrs["data-rel"] === "expires") ?? null) : null,
          querySelectorAll: (sel: string) => (sel === "time[datetime]" ? times : []),
          getElementById: (id: string) => (id === "expires-in" ? expiresIn : null),
        },
        location: { reload() {} },
        setInterval: (f: () => void) => {
          intervals.push(f);
          return 1;
        },
        clearInterval: () => undefined,
        Date: FakeDate,
        fetch: async () => ({ status: 200 }),
        JSON,
        String,
      });
      runInContext(APPROVE_JS, ctx);
      return { expiresIn, intervals };
    }

    const UTC_TEXT = /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} UTC$/;

    it("shows visible times in local time and leaves the UTC times in Request details as they are, on a decided page too", () => {
      for (const pending of [true, false]) {
        const visible = time("2026-12-02T04:13:09Z", "2026-12-02 04:13:09 UTC");
        const detail = time("2026-12-02T04:12:09Z", "2026-12-02 04:12:09 UTC", { inDetails: true });
        run([visible, detail], { pending });
        expect(visible.textContent, String(pending)).not.toMatch(UTC_TEXT);
        expect(visible.textContent).toMatch(/2026/);
        expect(visible.textContent).toMatch(/[A-Za-z]/);
        expect(detail.textContent).toBe("2026-12-02 04:12:09 UTC");
      }
    });

    it("an unreadable datetime is left alone", () => {
      const bad = time("not a time", "2026-12-02 04:13:09 UTC");
      run([bad], { pending: true });
      expect(bad.textContent).toBe("2026-12-02 04:13:09 UTC");
    });

    it("adds how long until the approval expires, and keeps it current", () => {
      const now = Date.UTC(2026, 11, 2, 4, 12, 9);
      const exp = time("2026-12-02T04:14:01Z", "2026-12-02 04:14:01 UTC", { rel: "expires" });
      const r = run([exp], { pending: true, now });
      expect(r.expiresIn.textContent).toBe(" (in 1 min 52 s)");
      expect(r.intervals).toHaveLength(1);
      const late = run([time("2026-12-02T04:12:00Z", "x", { rel: "expires" })], { pending: true, now });
      expect(late.expiresIn.textContent).toBe(" (time is up)");
      const hours = run([time("2026-12-02T06:42:09Z", "x", { rel: "expires" })], { pending: true, now });
      expect(hours.expiresIn.textContent).toBe(" (in 2 h 30 min)");
      const secs = run([time("2026-12-02T04:12:39Z", "x", { rel: "expires" })], { pending: true, now });
      expect(secs.expiresIn.textContent).toBe(" (in 30 s)");
    });
  });
});


// ---------------------------------------------------------------------------
// The timed standing approval block (Card F2): the script over F1's markup, run on the rendered page in a fake DOM

import { STANDING_FORM_JS } from "../../src/site/assets/standing-form-js";
import { renderApprovalPage } from "../../src/site/pages/approval-page";
import { pickerBounds } from "../../src/standing/time";
import { generic, pp } from "./approval-views";
import { NO_SUBSCRIPTION_LINE } from "../../src/site/pages/approval-blocks";
import { domOf, intlIn, type El } from "./page-dom";

/** The server's clock when it rendered the page, and the browser's, 3 h 17 min off it. */
const SERVER_NOW = Date.UTC(2099, 0, 1, 12, 0);
const BROWSER_SKEW = 3 * 3_600_000 + 17 * 60_000;
const PAGE_ZONES = ["America/New_York", "Australia/Sydney", "UTC"];
const PAGE_CSRF = { begin: "csrf-b", approve: "csrf-a", decline: "csrf-d" };

interface Answer {
  status: number;
  body?: unknown;
}

/**
 * Renders a pending T2 `pp` approval page (with the timed block unless `block` is false), runs APPROVE_JS on it in a
 * browser in `zone`, and records every POST. `answers` are the responses to the POSTs, in order (default: begin 200,
 * approve 200).
 */
function approvalPageRun(o: { zone?: string; block?: boolean; answers?: Answer[]; holdPrompt?: boolean; provider?: boolean } = {}) {
  const b = pickerBounds(SERVER_NOW, 30, "UTC")!;
  const html = renderApprovalPage({
    tenantName: "acme",
    record: o.provider ? generic({ tier: 2, minTier: 2 }) : pp(),
    csrf: PAGE_CSRF,
    standing:
      o.block === false
        ? null
        : {
            offer: { callerKind: o.provider ? "provider" : "device", ceilings: { maxDays: 30, minNotify: "history", usesPerHour: 30 }, presets: [15, 60, 240, 720, 1440], gitCollected: !o.provider, anyBody: o.provider === true },
            picker: { min: b.min, max: b.max },
            zones: PAGE_ZONES,
          },
  });
  const { root, doc } = domOf(html);
  const answers = [...(o.answers ?? [{ status: 200, body: { nonce: "n".repeat(43), options: { challenge: "AAAA", rpId: "approvals.example", timeout: 60000, allowCredentials: [] } } }, { status: 200 }])];
  const posts: { path: string; body: Record<string, unknown> }[] = [];
  let reloads = 0;
  let passkeyPrompts = 0;
  let releasePrompt: () => void = () => undefined;
  let browserNow = SERVER_NOW + BROWSER_SKEW;
  const RealDate = Date;
  const FakeDate = function (this: unknown, ...a: unknown[]) {
    return a.length === 0 ? new RealDate(browserNow) : new (RealDate as unknown as new (...x: unknown[]) => Date)(...a);
  } as unknown as DateConstructor;
  FakeDate.now = () => browserNow;
  FakeDate.parse = RealDate.parse;
  FakeDate.UTC = RealDate.UTC;
  const buf = new Uint8Array([1, 2, 3]).buffer;
  const ctx = createContext({
    document: doc,
    Intl: intlIn(o.zone ?? "Australia/Sydney"),
    Date: FakeDate,
    location: {
      reload: () => {
        reloads++;
      },
    },
    navigator: {
      credentials: {
        get: async () => {
          passkeyPrompts++;
          if (o.holdPrompt) await new Promise<void>((r) => (releasePrompt = r));
          return { id: "cred", rawId: buf, type: "public-key", response: { clientDataJSON: buf, authenticatorData: buf, signature: buf } };
        },
      },
    },
    fetch: async (path: string, init: { body: string; method: string; credentials: string }) => {
      expect([init.method, init.credentials]).toEqual(["POST", "same-origin"]);
      posts.push({ path, body: JSON.parse(init.body) as Record<string, unknown> });
      const a = answers.shift() ?? { status: 500 };
      return { status: a.status, json: async () => a.body };
    },
    atob,
    btoa,
    Uint8Array,
  });
  runInContext(APPROVE_JS, ctx);
  const byId = (id: string) => doc.getElementById(id) as El | null;
  const block = byId("standing");
  const field = (name: string) => block!.querySelector(`[name="${name}"]`)!;
  const id = "QUJDREVGR0hJSktMTU5PUA";
  return {
    root,
    block,
    field,
    byId,
    posts,
    path: (step: string) => `/r/${id}/${step}`,
    get reloads() {
      return reloads;
    },
    get passkeyPrompts() {
      return passkeyPrompts;
    },
    status: () => byId("status")!,
    /** Completes a held passkey prompt. */
    resolvePrompt: () => releasePrompt(),
    /** Moves the browser clock on. */
    wait: (ms: number) => {
      browserNow += ms;
    },
    /** Checks one life radio, as a click does (a change event that bubbles to the block). */
    life: (v: string) => {
      for (const r of block!.querySelectorAll('[name="standingLife"]')) r.checked = r.value === v;
      block!.fire("change");
    },
    approve: () => byId("approve")!.fire("click"),
    confirm: () => byId("standing-confirm")!.fire("click"),
    box: () => byId("standing-confirm-box"),
    restated: () => byId("standing-restate")!.children.map((c) => c.textContent),
  };
}

const settle = () => new Promise((r) => setTimeout(r, 10));
const STANDING_KEY = /^standing/;

describe("approve.js: the timed standing approval block (Card F2)", () => {
  it("is composed with the shared picker fragment, once, and posts only through post()", () => {
    expect(APPROVE_JS.startsWith(STANDING_FORM_JS)).toBe(true);
    expect(APPROVE_JS.split(STANDING_FORM_JS).length).toBe(2);
    expect(APPROVE_JS.match(/\bfetch\(/g)).toHaveLength(1);
    expect(APPROVE_JS).not.toMatch(/innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\(|new Function|Function\(|setTimeout\(\s*["'`]|setInterval\(\s*["'`]|\.on[a-z]+\s*=/);
  });

  it("begin carries the standing choices", async () => {
    const p = approvalPageRun();
    p.life("240");
    p.field("standingMaxUses").value = "5";
    p.field("standingNotify").value = "push";
    p.field("standingGitClean").checked = true;
    p.field("standingWindowStart").value = "09:00";
    p.field("standingWindowEnd").value = "17:00";
    for (const d of p.block!.querySelectorAll('[name="standingWindowDays"]')) d.checked = d.value === "Mon" || d.value === "Tue";
    p.field("standingMinInterval").value = "60";
    p.approve();
    await settle();
    // the restatement first: nothing posted yet
    expect(p.posts).toEqual([]);
    p.confirm();
    await settle();
    expect(p.posts.map((x) => x.path)).toEqual([p.path("begin"), p.path("approve")]);
    expect(p.posts[0]!.body).toEqual({
      csrf: "csrf-b",
      standingLife: "240",
      standingUsesPerHour: "30",
      standingMaxUses: "5",
      standingNotify: "push",
      standingGitClean: "on",
      standingTz: "Australia/Sydney",
      standingWindowStart: "09:00",
      standingWindowEnd: "17:00",
      standingWindowDays: ["Mon", "Tue"],
      standingMinInterval: "60",
    });
    // rule 1: never a standing key on /approve
    expect(p.posts[1]!.body.csrf).toBe("csrf-a");
    expect(Object.keys(p.posts[1]!.body).sort()).toEqual(["csrf", "nonce", "response"]);
    expect(p.passkeyPrompts).toBe(1);
    expect(p.reloads).toBe(1);
  });

  it("standingTz is posted only with a notBefore or a window, never for a plain life (CR-5)", async () => {
    const run = async (set: (p: ReturnType<typeof approvalPageRun>) => void) => {
      const p = approvalPageRun();
      p.life("60");
      set(p);
      p.approve();
      p.confirm();
      await settle();
      return p.posts[0]!.body;
    };
    const plain = await run((p) => {
      p.field("standingMaxUses").value = "3";
    });
    expect(plain.standingLife).toBe("60");
    expect(Object.hasOwn(plain, "standingTz")).toBe(false);
    expect((await run((p) => (p.field("standingNotBefore").value = "2099-01-02T09:00"))).standingTz).toBe("Australia/Sydney");
    const win = await run((p) => {
      p.field("standingWindowStart").value = "09:00";
      p.field("standingWindowEnd").value = "17:00";
    });
    expect(win.standingTz).toBe("Australia/Sydney");
  });

  it("usesPerHour shows only for a life above 1 h", async () => {
    const p = approvalPageRun();
    const uph = p.field("standingUsesPerHour").parentNode!;
    // "(no)" is checked when the page loads
    expect(uph.hidden).toBe(true);
    for (const [life, shown] of [["15", false], ["60", false], ["240", true], ["720", true], ["1440", true], ["no", false]] as const) {
      p.life(life);
      expect(uph.hidden, life).toBe(!shown);
    }
    // rule 1: the control is rendered and pre-filled even while hidden, and never sent for a life of 60 minutes or less
    expect(p.field("standingUsesPerHour").value).toBe("30");
    for (const life of ["15", "60"]) {
      const q = approvalPageRun();
      q.life(life);
      q.approve();
      q.confirm();
      await settle();
      expect(q.posts[0]!.body.standingLife, life).toBe(life);
      expect(Object.hasOwn(q.posts[0]!.body, "standingUsesPerHour"), life).toBe(false);
    }
  });

  it("rule 1: with \"(no)\" left, begin sends no standing key, whatever the other fields hold", async () => {
    for (const touched of [false, true]) {
      const p = approvalPageRun();
      p.field("standingMaxUses").value = "5";
      p.field("standingNotBefore").value = "2099-01-02T09:00";
      if (touched) {
        p.life("240");
        p.life("no");
      }
      p.approve();
      await settle();
      expect(p.box()?.hidden ?? true).toBe(true);
      expect(p.posts.map((x) => x.path)).toEqual([p.path("begin"), p.path("approve")]);
      expect(p.posts[0]!.body).toEqual({ csrf: "csrf-b" });
      expect(Object.keys(p.posts[1]!.body).filter((k) => STANDING_KEY.test(k))).toEqual([]);
    }
  });

  it("rule 2: a refused begin that carried standing choices is shown and never retried without them", async () => {
    const cases: [Answer, RegExp][] = [
      [{ status: 400, body: { error: "standing", detail: "gap" } }, /does not exist/],
      [{ status: 400, body: { error: "standing", detail: "repeated" } }, /twice/],
      [{ status: 400, body: { error: "standing", detail: "unavailable" } }, /cannot be created/],
      [{ status: 400, body: { error: "standing", detail: "not_offered" } }, /no longer offered/],
      [{ status: 400, body: { error: "standing", detail: "invalid" } }, /not accepted/],
      [{ status: 403 }, /not accepted/],
      [{ status: 409, body: { error: "no_passkey" } }, /usable passkey/],
      [{ status: 404 }, /not available/],
    ];
    for (const [answer, message] of cases) {
      const p = approvalPageRun({ answers: [answer] });
      p.life("60");
      p.approve();
      p.confirm();
      await settle();
      const what = JSON.stringify(answer);
      expect(p.posts.map((x) => x.path), what).toEqual([p.path("begin")]);
      expect(p.posts[0]!.body.standingLife, what).toBe("60");
      expect(p.reloads, what).toBe(0);
      expect(p.passkeyPrompts, what).toBe(0);
      expect(p.status().textContent, what).toMatch(message);
      expect(p.status().textContent, what).toMatch(/Nothing was approved|usable passkey|not available/);
      expect(p.box()!.hidden, what).toBe(true);
      // the reviewed choice is spent: a stale confirm posts nothing, and Approve asks again
      p.confirm();
      p.approve();
      await settle();
      expect(p.posts, what).toHaveLength(1);
      expect(p.box()!.hidden, what).toBe(false);
      expect(p.byId("approve")!.disabled, what).toBe(false);
    }
    // already decided: the page reloads to show it, and still nothing is posted again
    const d = approvalPageRun({ answers: [{ status: 409, body: { error: "decided" } }] });
    d.life("60");
    d.approve();
    d.confirm();
    await settle();
    expect(d.posts).toHaveLength(1);
    expect(d.reloads).toBe(1);
  });

  it("rule 2: an approve refused after a standing begin is not retried", async () => {
    const p = approvalPageRun({
      answers: [{ status: 200, body: { nonce: "n".repeat(43), options: { challenge: "AAAA", rpId: "x", timeout: 1, allowCredentials: [] } } }, { status: 403 }],
    });
    p.life("15");
    p.approve();
    p.confirm();
    await settle();
    expect(p.posts.map((x) => x.path)).toEqual([p.path("begin"), p.path("approve")]);
    expect(p.status().textContent).toMatch(/Nothing was approved/);
    expect(p.reloads).toBe(0);
    await settle();
    expect(p.posts).toHaveLength(2);
  });

  it("rule 3: the restatement in words, with the zone and UTC from the server's clock, comes before the passkey step; an edit discards it", async () => {
    const p = approvalPageRun();
    p.life("15");
    // two minutes after the page was served, by the browser's own (skewed) clock
    p.wait(120_000);
    p.approve();
    await settle();
    expect(p.posts).toEqual([]);
    expect(p.passkeyPrompts).toBe(0);
    expect(p.box()!.hidden).toBe(false);
    const text = p.restated().join("\n");
    expect(text).toMatch(/again/);
    expect(text).toContain("Australia/Sydney");
    // the server served the page at 12:00 UTC; two minutes later is 12:02 UTC (23:02 AEDT), not the browser's 15:19 UTC
    expect(text).toContain("Starts now: Thu 1 Jan 2099, 23:02");
    expect(text).toContain("(2099-01-01 12:02 UTC)");
    expect(text).toContain("(2099-01-01 12:17 UTC)");
    expect(text).not.toContain("15:19");
    // any edit after the restatement discards it: a confirm then posts nothing
    for (const ev of ["input", "change"]) {
      p.approve();
      expect(p.box()!.hidden, ev).toBe(false);
      p.field("standingMaxUses").value = "3";
      p.block!.fire(ev);
      expect(p.box()!.hidden, ev).toBe(true);
      p.confirm();
      await settle();
      expect(p.posts, ev).toEqual([]);
    }
    // Change discards it too
    p.approve();
    p.byId("standing-back")!.fire("click");
    expect(p.box()!.hidden).toBe(true);
    p.confirm();
    await settle();
    expect(p.posts).toEqual([]);
    // reviewed again, the confirm posts what was restated
    p.approve();
    p.confirm();
    await settle();
    expect(p.posts[0]!.body.standingMaxUses).toBe("3");
  });

  it("rule 3: an edit of the block during the passkey prompt aborts: no /approve, the owner reviews again (F2 review finding 1)", async () => {
    for (const ev of ["input", "change", "back"]) {
      const p = approvalPageRun({ holdPrompt: true });
      p.life("1440");
      p.approve();
      p.confirm();
      await settle();
      expect(p.posts.map((x) => x.path), ev).toEqual([p.path("begin")]);
      expect(p.passkeyPrompts, ev).toBe(1);
      // during the prompt the owner changes the life (or edits a field, or presses Change)
      if (ev === "back") p.byId("standing-back")!.fire("click");
      else if (ev === "change") p.life("15");
      else {
        p.field("standingMaxUses").value = "2";
        p.block!.fire("input");
      }
      p.resolvePrompt();
      await settle();
      expect(p.posts.map((x) => x.path), ev).toEqual([p.path("begin")]);
      expect(p.reloads, ev).toBe(0);
      expect(p.status().textContent, ev).toMatch(/changed while the passkey prompt was open.*Nothing was approved/);
      expect(p.byId("approve")!.disabled, ev).toBe(false);
      expect(p.box()!.hidden, ev).toBe(true);
      // reviewing again starts over with a new begin
      p.approve();
      expect(p.box()!.hidden, ev).toBe(false);
    }
    // no edit during the prompt: the approval goes through
    const q = approvalPageRun({ holdPrompt: true });
    q.life("1440");
    q.approve();
    q.confirm();
    await settle();
    q.resolvePrompt();
    await settle();
    expect(q.posts.map((x) => x.path)).toEqual([q.path("begin"), q.path("approve")]);
  });

  it("an emptied rate for a life above 1 h is restated as the limit the server applies (F2 review finding 2)", async () => {
    const p = approvalPageRun();
    p.life("240");
    p.field("standingUsesPerHour").value = "";
    p.approve();
    await settle();
    // the page's ceiling (the input's max), which the server stores when no rate is posted
    expect(p.restated().join("\n")).toContain("At most 30 uses in any hour");
    p.confirm();
    await settle();
    expect(Object.hasOwn(p.posts[0]!.body, "standingUsesPerHour")).toBe(false);
  });

  it("a rate that is not a whole number within its min and max shows no restatement and no confirm (G2 review finding 4)", async () => {
    for (const v of ["0", "1.5", "31"]) {
      const p = approvalPageRun();
      p.life("240");
      p.field("standingUsesPerHour").value = v;
      p.approve();
      await settle();
      expect(p.box()!.hidden, v).toBe(true);
      expect(p.restated(), v).toEqual([]);
      expect(p.status().textContent, v).toMatch(/whole number/);
      p.confirm();
      await settle();
      expect(p.posts, v).toEqual([]);
    }
  });

  it("the restatement says what the timed matcher matches, per caller kind, never \"exactly like it\" (final pass finding 6)", async () => {
    const d = approvalPageRun();
    d.life("15");
    d.approve();
    const device = d.restated()[0]!;
    expect(device).toBe("This request is allowed again: later requests with the same command, directory and secrets from this device are approved without asking you, each for one use.");
    const p = approvalPageRun({ provider: true });
    p.life("15");
    p.approve();
    const provider = p.restated()[0]!;
    expect(provider).toBe("This request is allowed again: later requests from the same service for the same action and target are approved without asking you, each for one use.");
    for (const t of [device, provider]) expect(t).not.toContain("exactly like");
  });

  it("rule 3: an invalid choice is refused before any restatement or post", async () => {
    const p = approvalPageRun({ zone: "America/New_York" });
    p.life("60");
    p.field("standingNotBefore").value = "2099-03-08T02:30";
    p.approve();
    await settle();
    expect(p.posts).toEqual([]);
    expect(p.box()?.hidden ?? true).toBe(true);
    expect(p.status().textContent).toContain("America/New_York");
  });

  it("rule 4: the zone and the picker bounds move to the browser's zone; a valid unlisted zone is added as text", () => {
    const p = approvalPageRun({ zone: "Australia/Sydney" });
    expect(p.field("standingTz").value).toBe("Australia/Sydney");
    expect(p.field("standingNotBefore").min).toBe("2099-01-01T23:00");
    const k = approvalPageRun({ zone: "Asia/Kolkata" });
    const sel = k.field("standingTz");
    expect(sel.value).toBe("Asia/Kolkata");
    expect(sel.options.map((x) => x.textContent)).toContain("Asia/Kolkata");
    expect(k.field("standingNotBefore").min).toBe("2099-01-01T17:30");
  });

  it("rule 5: the restatement is written as text, never as HTML", async () => {
    const p = approvalPageRun();
    p.life("15");
    p.approve();
    await settle();
    const list = p.byId("standing-restate")!;
    expect(list.innerHTMLWrites).toBe(0);
    expect(list.children.every((c) => c.tagName === "li")).toBe(true);
  });

  it("rule 6: without the block the page approves exactly as before", async () => {
    const p = approvalPageRun({ block: false });
    expect(p.block).toBeNull();
    p.approve();
    await settle();
    expect(p.posts.map((x) => x.path)).toEqual([p.path("begin"), p.path("approve")]);
    expect(p.posts[0]!.body).toEqual({ csrf: "csrf-b" });
    expect(p.byId("standing-confirm-box")).toBeNull();
    expect(p.reloads).toBe(1);
  });
});

describe("approve.js: no stored subscription (S16)", () => {
  it("a begin refused no_subscription shows the page's fixed prompt text, and is never retried without the choices", async () => {
    const p = approvalPageRun({ answers: [{ status: 400, body: { error: "standing", detail: "no_subscription" } }] });
    p.life("60");
    p.approve();
    p.confirm();
    await settle();
    expect(p.posts.map((x) => x.path)).toEqual([p.path("begin")]);
    expect(p.posts[0]!.body.standingLife).toBe("60");
    expect(p.reloads).toBe(0);
    expect(p.passkeyPrompts).toBe(0);
    expect(p.status().textContent).toBe(`${NO_SUBSCRIPTION_LINE} Nothing was approved.`);
    expect(p.box()!.hidden).toBe(true);
    p.confirm();
    await settle();
    expect(p.posts).toHaveLength(1);
    // the words come from the one constant, never a second wording in the script
    expect(APPROVE_JS).toContain(JSON.stringify(NO_SUBSCRIPTION_LINE));
  });
});

describe("approve.js: the review tick (card UI, SR-D23)", () => {
  /** A fake pending page; `ack`: the `#review-ack` box (absent when undefined); answers: one per POST, in order. */
  async function run(o: { tier: "1" | "2"; ack?: boolean; answers: { status: number; body?: unknown }[] }) {
    const els: Record<string, { textContent: string; className: string; disabled: boolean; checked?: boolean | undefined; click?: (() => void) | undefined; addEventListener(t: string, f: () => void): void }> = {};
    for (const id of ["status", "approve", "decline", ...(o.ack === undefined ? [] : ["review-ack"])]) {
      const el = {
        textContent: "",
        className: "",
        disabled: false,
        ...(id === "review-ack" ? { checked: o.ack } : {}),
        click: undefined as undefined | (() => void),
        addEventListener(_t: string, f: () => void) {
          el.click = f;
        },
      };
      els[id] = el;
    }
    const attrs: Record<string, string> = { "data-approval-id": "A".repeat(22), "data-tier": o.tier, "data-csrf-begin": "b", "data-csrf-approve": "a", "data-csrf-decline": "d" };
    let reloads = 0;
    const posts: { url: string; body: Record<string, unknown> }[] = [];
    const answers = [...o.answers];
    const buf = new Uint8Array([1, 2, 3]).buffer;
    const ctx = createContext({
      document: { querySelector: () => ({ getAttribute: (n: string) => attrs[n] ?? null }), getElementById: (id: string) => els[id] ?? null },
      location: { reload: () => void reloads++ },
      navigator: { credentials: { get: async () => ({ id: "c", rawId: buf, type: "public-key", response: { clientDataJSON: buf, authenticatorData: buf, signature: buf } }) } },
      fetch: async (url: string, init: { body: string }) => {
        posts.push({ url, body: JSON.parse(init.body) as Record<string, unknown> });
        const a = answers.shift() ?? { status: 500 };
        return { status: a.status, json: async () => a.body };
      },
      atob,
      btoa,
      Uint8Array,
      JSON,
      String,
      Error,
    });
    runInContext(APPROVE_JS, ctx);
    els.approve!.click!();
    await new Promise((r) => setTimeout(r, 20));
    return { posts, reloads, status: els.status! };
  }

  const BEGUN = { status: 200, body: { nonce: "n".repeat(43), options: { challenge: "AAAA", rpId: "x.example", allowCredentials: [] } } };

  it("unticked: nothing is posted and a plain message asks for the tick", async () => {
    for (const tier of ["1", "2"] as const) {
      const r = await run({ tier, ack: false, answers: [] });
      expect(r.posts).toEqual([]);
      expect(r.status.textContent).toBe("Tick \u201cI have read the warning\u201d first. Nothing was approved.");
      expect(r.status.className).toBe("status error");
    }
  });

  it("ticked, tier 2: begin and approve both carry reviewAck: true", async () => {
    const r = await run({ tier: "2", ack: true, answers: [BEGUN, { status: 200 }] });
    expect(r.posts.map((p) => [p.url.slice(-6), p.body.reviewAck])).toEqual([["/begin", true], ["pprove", true]]);
    expect(r.reloads).toBe(1);
  });

  it("ticked, tier 1: approve carries reviewAck: true", async () => {
    const r = await run({ tier: "1", ack: true, answers: [{ status: 200 }] });
    expect(r.posts.map((p) => p.body)).toEqual([{ csrf: "a", reviewAck: true }]);
  });

  it("no box on the page: no reviewAck key is sent", async () => {
    const r = await run({ tier: "2", answers: [BEGUN, { status: 200 }] });
    for (const p of r.posts) expect(Object.hasOwn(p.body, "reviewAck")).toBe(false);
    expect(r.posts[0]!.body).toEqual({ csrf: "b" });
  });

  it("a 400 review_ack (the review turned red meanwhile) says to reload and read it; no reload loop", async () => {
    for (const tier of ["1", "2"] as const) {
      const r = await run({ tier, answers: [{ status: 400, body: { error: "review_ack" } }] });
      expect(r.reloads).toBe(0);
      expect(r.status.textContent).toBe("The review of this request needs your attention. Reload the page and read it. Nothing was approved.");
    }
  });
});
