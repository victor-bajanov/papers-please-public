// SPDX-License-Identifier: BUSL-1.1
/**
 * The shared picker and restatement fragment (`STANDING_FORM_JS`, Card G1;
 * F2 adds the approval-page run). The fragment is run in a `node:vm`
 * context against a small fake DOM built from the page's rendered HTML, so
 * it binds to the real field names and ids.
 */
import { createContext, runInContext, Script } from "node:vm";
import { describe, expect, it } from "vitest";
import { STANDING_FORM_JS } from "../../src/site/assets/standing-form-js";
import { renderApprovalPage } from "../../src/site/pages/approval-page";
import { renderGrantsPage } from "../../src/site/pages/grants-page";
import { pickerBounds } from "../../src/standing/time";
import { DEFAULT_POLICY } from "../../src/tenant/policy";
import { pp } from "./approval-views";
import { domOf, El, intlIn } from "./page-dom";

const NOW = Date.UTC(2099, 0, 1, 12, 0);
const ZONES = ["UTC", "Australia/Sydney", "America/New_York", "Europe/London"];

/** The grants page (G1's run; F2 adds the approval page) with the fragment loaded in a browser in `zone`. */
function grantsPage(zone: string) {
  const html = renderGrantsPage({
    csrf: "c",
    grants: [],
    isAdmin: false,
    standing: { section: { ...DEFAULT_POLICY.standing, enabled: true, maxDays: 30 }, rows: [], devices: [], prefill: null, fromApprovalId: null, now: NOW, zones: ZONES },
  });
  return loaded(html, "form[data-standing-form]", zone);
}

/** The approval page with the timed block (Card F1's markup: no `data-min-ms`, the bounds as UTC wall times), loaded in a browser in `zone`. */
function approvalPage(zone: string) {
  const b = pickerBounds(NOW, 30, "UTC")!;
  const html = renderApprovalPage({
    tenantName: "acme",
    record: pp(),
    csrf: { begin: "b", approve: "a", decline: "d" },
    standing: {
      offer: { callerKind: "device", ceilings: { maxDays: 30, minNotify: "history", usesPerHour: 30 }, presets: [15, 60, 240, 720, 1440], gitCollected: true, anyBody: false },
      picker: { min: b.min, max: b.max },
      zones: ZONES,
    },
  });
  return loaded(html, "#standing", zone);
}

type SFApi = { init(r: El): unknown; read(r: El): unknown; restate(v: unknown, now: number): unknown; show(l: El, lines: string[]): void };

function loaded(html: string, rootSel: string, zone: string) {
  const { root, doc } = domOf(html);
  const ctx = createContext({ document: doc, Intl: intlIn(zone), Date, Math, JSON, Number, String, Array, Object, isNaN });
  runInContext(STANDING_FORM_JS + "\nthis.SF = STANDING_FORM;", ctx);
  const form = root.querySelector(rootSel)!;
  const SF = (ctx as unknown as { SF: SFApi }).SF;
  const field = (name: string) => form.querySelector(`[name="${name}"]`)!;
  return { root, doc, form, SF, field };
}

type Page = ReturnType<typeof loaded>;

/** Each page's life control: /grants takes whole days from creation, the approval page a preset counted from the start. */
const PAGES = [
  {
    name: "grants",
    load: grantsPage,
    setLife: (p: Page) => {
      p.field("standingLifeDays").value = "7";
    },
    // 7 days from creation (now)
    endUtc: "2099-01-08 12:00 UTC",
    list: (p: Page) => p.root.querySelector("#standingRestate")!,
  },
  {
    name: "approval",
    load: approvalPage,
    setLife: (p: Page) => {
      for (const r of p.form.querySelectorAll('[name="standingLife"]')) r.checked = r.value === "1440";
    },
    // 24 h from the start (09:00 AEDT on the 3rd = 22:00 UTC on the 2nd)
    endUtc: "2099-01-03 22:00 UTC",
    list: (p: Page) => p.doc.createElement("ul") as unknown as El,
  },
];

for (const page of PAGES) {
  describe(`standing-form.js on the ${page.name} page (F2: the pickers on the approval page behave as on /grants)`, () => {
    it("the window form pre-fills the browser's zone and refuses an unknown one", () => {
      const p = page.load("Australia/Sydney");
      const r = p.SF.init(p.form) as { zone: string; known: boolean };
      expect(r).toEqual({ zone: "Australia/Sydney", known: true, added: false });
      expect(p.field("standingTz").value).toBe("Australia/Sydney");
      // the notBefore bounds follow the zone: the server's instants shown as Sydney wall time (UTC+11 in January)
      expect(p.field("standingNotBefore").min).toBe("2099-01-01T23:00");
      expect(p.field("standingNotBefore").max).toBe("2099-01-31T22:59");
      // another zone chosen: the bounds move with it
      p.field("standingTz").value = "America/New_York";
      p.field("standingTz").fire("change");
      expect(p.field("standingNotBefore").min).toBe("2099-01-01T07:00");

      // a browser in a valid zone the list does not hold gets it added and selected (G1 review finding 8, F2)
      const q = page.load("Asia/Tokyo");
      expect(q.SF.init(q.form)).toEqual({ zone: "Asia/Tokyo", known: false, added: true });
      expect(q.field("standingTz").value).toBe("Asia/Tokyo");
      // an unknown zone value (a tampered select) is refused before anything is sent
      q.field("standingTz").value = "Mars/Base";
      q.field("standingWindowStart").value = "09:00";
      q.field("standingWindowEnd").value = "17:00";
      const read = q.SF.read(q.form) as { ok: boolean; field?: string };
      expect(read.ok).toBe(false);
      expect(read.field).toBe("standingTz");
    });

    it("the confirmation restates each time with its zone and UTC", () => {
      const p = page.load("Australia/Sydney");
      p.SF.init(p.form);
      p.field("standingNotBefore").value = "2099-01-03T09:00";
      page.setLife(p);
      p.field("standingWindowStart").value = "22:00";
      p.field("standingWindowEnd").value = "02:00";
      for (const d of p.form.querySelectorAll('[name="standingWindowDays"]')) d.checked = d.value === "Fri";
      const r = p.SF.read(p.form) as { ok: true; values: Record<string, unknown> };
      expect(r.ok).toBe(true);
      const lines = p.SF.restate(r.values, NOW) as string[];
      const text = lines.join("\n");
      // the start: in words, its zone, and the absolute UTC time (09:00 AEDT = 22:00 UTC the day before)
      expect(text).toContain("Starts Sat 3 Jan 2099, 09:00");
      expect(text).toContain("Australia/Sydney");
      expect(text).toContain("2099-01-02 22:00 UTC");
      // the end, by the page's life control
      expect(text).toContain("Ends ");
      expect(text).toContain(page.endUtc);
      // the window: both times in words with the zone, the next start with its UTC time
      expect(text).toContain("22:00");
      expect(text).toContain("02:00");
      expect(text).toMatch(/Fri/);
      expect(text).toContain("2099-01-09 11:00 UTC");
      for (const l of lines) expect(l).toMatch(/UTC/);

      // a start in the spring-forward gap or the repeated hour is refused with the zone named
      const ny = page.load("America/New_York");
      ny.SF.init(ny.form);
      ny.field("standingNotBefore").value = "2099-03-08T02:30";
      const gap = ny.SF.read(ny.form) as { ok: boolean; field?: string; message?: string };
      expect(gap.ok).toBe(false);
      expect(gap.field).toBe("standingNotBefore");
      expect(gap.message).toContain("America/New_York");
    });

    it("writes only text, never HTML, uses no eval", () => {
      expect(() => new Script(STANDING_FORM_JS)).not.toThrow();
      expect(STANDING_FORM_JS).not.toMatch(/innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\(|new Function|setTimeout\("|\.on[a-z]+\s*=|\son[a-z]+=["']/);
      expect(STANDING_FORM_JS).not.toMatch(/https?:\/\//);
      expect(STANDING_FORM_JS).toContain("textContent");
      // showing a restatement full of markup writes it as text
      const p = page.load("UTC");
      const list = page.list(p);
      p.SF.show(list, ['<img src=x onerror="alert(1)">', "two"]);
      expect(list.children.map((c) => [c.tagName, c.textContent])).toEqual([
        ["li", '<img src=x onerror="alert(1)">'],
        ["li", "two"],
      ]);
      expect(list.innerHTMLWrites).toBe(0);
    });

    it("a valid browser zone missing from the list (V8 lacks Asia/Kolkata, Europe/Kyiv) is added as text and selected (G1 finding 8)", () => {
      for (const zone of ["Asia/Kolkata", "Europe/Kyiv"]) {
        const p = page.load(zone);
        const sel = p.field("standingTz");
        const before = sel.options.length;
        expect(p.SF.init(p.form)).toEqual({ zone, known: false, added: true });
        expect(sel.options.length, zone).toBe(before + 1);
        const added = sel.options.find((o) => o.value === zone)!;
        expect(added.textContent).toBe(zone);
        expect(sel.innerHTMLWrites + added.innerHTMLWrites).toBe(0);
        expect(sel.value).toBe(zone);
        // the bounds follow it, and read() accepts it
        if (zone === "Asia/Kolkata") expect(p.field("standingNotBefore").min).toBe("2099-01-01T17:30");
        p.field("standingWindowStart").value = "09:00";
        p.field("standingWindowEnd").value = "17:00";
        expect((p.SF.read(p.form) as { ok: boolean }).ok).toBe(true);
        // no "not in the list" note
        const note = p.root.querySelector("#standingTzNote");
        if (note) expect(note.textContent).toBe("");
      }
    });

    it("Review refuses a life or number it cannot create; the edges min and max are accepted (G2 finding 4)", () => {
      type Read = { ok: boolean; field?: string; message?: string; values?: Record<string, unknown> };
      const fresh = () => {
        const p = page.load("UTC");
        p.SF.init(p.form);
        if (page.name === "approval") {
          for (const r of p.form.querySelectorAll('[name="standingLife"]')) r.checked = r.value === "240";
        }
        return p;
      };
      const readWith = (set: Record<string, string>): Read => {
        const p = fresh();
        for (const [k, v] of Object.entries(set)) p.field(k).value = v;
        return p.SF.read(p.form) as Read;
      };
      const refused = (set: Record<string, string>, field: string) => {
        const r = readWith(set);
        expect(r.ok, JSON.stringify(set)).toBe(false);
        expect(r.field, JSON.stringify(set)).toBe(field);
        expect(r.message, JSON.stringify(set)).toMatch(/whole number|required/);
      };
      const accepted = (set: Record<string, string>) => expect(readWith(set).ok, JSON.stringify(set)).toBe(true);

      // the numeric controls: not a whole number, or outside the input's own min/max, is refused; empty is "no limit"
      for (const [name, max] of [["standingMaxUses", "10000"], ["standingMinInterval", "86400"]] as const) {
        for (const bad of ["1.5", "0", "-1", "abc", "1e3", "07", String(Number(max) + 1)]) refused({ [name]: bad }, name);
        for (const ok of ["", "1", max]) accepted({ [name]: ok });
      }
      // the rate: max is the ceiling (30)
      for (const bad of ["1.5", "0", "31"]) refused({ standingUsesPerHour: bad }, "standingUsesPerHour");
      for (const ok of ["1", "30"]) accepted({ standingUsesPerHour: ok });

      if (page.name === "grants") {
        // the life in days is required, whole, within 1..maxDays (30)
        for (const bad of ["", "1.5", "0", "31"]) refused({ standingLifeDays: bad }, "standingLifeDays");
        for (const ok of ["1", "30"]) accepted({ standingLifeDays: ok });
        // the rate is required on /grants
        refused({ standingUsesPerHour: "" }, "standingUsesPerHour");
        // a valid form restates with an Ends line
        const p = fresh();
        p.field("standingLifeDays").value = "30";
        const r = p.SF.read(p.form) as Read;
        expect((p.SF.restate(r.values, NOW) as string[]).join("\n")).toContain("Ends ");
        // a start at or after the end of the life (from creation) can never decide: refused; a minute earlier is kept
        const late = readWith({ standingLifeDays: "1", standingNotBefore: "2099-01-02T12:00" });
        expect([late.ok, late.field]).toEqual([false, "standingNotBefore"]);
        accepted({ standingLifeDays: "1", standingNotBefore: "2099-01-02T11:59" });
      } else {
        // the rate may be left empty above 1 h (the ceiling applies); below it the hidden, unsent control is not read
        accepted({ standingUsesPerHour: "" });
        const p = fresh();
        for (const r of p.form.querySelectorAll('[name="standingLife"]')) r.checked = r.value === "15";
        p.field("standingUsesPerHour").value = "abc";
        expect((p.SF.read(p.form) as Read).ok).toBe(true);
        // a start whose preset ends after the latest allowed end (maxDays from the server's clock) is refused
        const end = (nb: string, life: string): Read => {
          const q = fresh();
          for (const r of q.form.querySelectorAll('[name="standingLife"]')) r.checked = r.value === life;
          q.field("standingNotBefore").value = nb;
          return q.SF.read(q.form) as Read;
        };
        const tooLate = end("2099-01-31T11:59", "1440");
        expect([tooLate.ok, tooLate.field]).toEqual([false, "standingNotBefore"]);
        // ends exactly at the latest end (12:00 on the 31st, 30 days after 12:00 on the 1st): accepted
        expect(end("2099-01-30T12:00", "1440").ok).toBe(true);
        expect(end("2099-01-30T12:01", "1440").ok).toBe(false);
      }
    });

    it("a zone change clears a picked start that falls outside the new range and keeps one inside it (G2-1)", () => {
      const p = page.load("America/New_York");
      p.SF.init(p.form);
      const nb = p.field("standingNotBefore");
      const tz = p.field("standingTz");
      const inRange = () => nb.value === "" || (nb.min <= nb.value && nb.value <= nb.max);
      const choose = (zone: string) => {
        tz.value = zone;
        tz.fire("change");
      };
      // the range's min in New York (07:00 on the 1st) is before Sydney's min (23:00 on the 1st): cleared, never moved
      expect(nb.min).toBe("2099-01-01T07:00");
      nb.value = nb.min;
      choose("Australia/Sydney");
      expect(nb.value).toBe("");
      expect(inRange()).toBe(true);
      // a start inside both ranges is kept as typed
      nb.value = "2099-01-10T09:00";
      choose("America/New_York");
      expect(nb.value).toBe("2099-01-10T09:00");
      // the range's max in Sydney is after New York's max: cleared
      choose("Australia/Sydney");
      nb.value = nb.max;
      choose("America/New_York");
      expect(nb.value).toBe("");
      // min <= value <= max after every zone change, from every edge
      for (const from of ZONES) {
        for (const to of ZONES) {
          for (const edge of ["min", "max"] as const) {
            choose(from);
            nb.value = nb[edge];
            choose(to);
            expect(inRange(), `${edge} ${from} -> ${to}`).toBe(true);
          }
        }
      }
    });
  });
}

describe("standing-form.js Review: hidden controls and the signing rate (P15)", () => {
  type Read = { ok: boolean; field?: string; message?: string };

  it("a number control inside a hidden container is not checked: it is not shown, so Review cannot ask for it", () => {
    for (const page of PAGES) {
      const p = page.load("UTC");
      p.SF.init(p.form);
      page.setLife(p);
      const sign = new El("input");
      for (const [k, val] of [["type", "number"], ["name", "standingSignUsesPerHour"], ["min", "1"], ["max", "20"]] as const) sign.setAttribute(k, val);
      sign.value = "abc";
      p.form.appendChild(sign);
      expect((p.SF.read(p.form) as Read).field, page.name).toBe("standingSignUsesPerHour");
      // the same control, its container hidden
      const box = new El("div");
      box.hidden = true;
      p.form.removeChild(sign);
      box.appendChild(sign);
      p.form.appendChild(box);
      expect((p.SF.read(p.form) as Read).ok, page.name).toBe(true);
    }
  });

  it("the approval page's rate follows the life rule only: a stale-hidden rate with a life above an hour is still checked (it is still sent)", () => {
    const page = PAGES.find((x) => x.name === "approval")!;
    const p = page.load("UTC");
    p.SF.init(p.form);
    page.setLife(p); // 1440 minutes: the rate is sent
    const rate = p.field("standingUsesPerHour");
    rate.value = "abc";
    // its container left hidden from an earlier life (no change event since)
    for (let n = rate.parent; n && n !== p.form; n = n.parent) n.hidden = true;
    expect((p.SF.read(p.form) as Read).field).toBe("standingUsesPerHour");
    // a life of an hour or less: never sent, never checked, hidden or not
    for (const r of p.form.querySelectorAll('[name="standingLife"]')) r.checked = r.value === "15";
    expect((p.SF.read(p.form) as Read).ok).toBe(true);
  });

  it("the signing rate standingSignUsesPerHour is checked as the other rates: whole, within its min and max", () => {
    for (const page of PAGES) {
      const fresh = (v: string): Read => {
        const p = page.load("UTC");
        p.SF.init(p.form);
        page.setLife(p);
        const sign = new El("input");
        for (const [k, val] of [["type", "number"], ["name", "standingSignUsesPerHour"], ["min", "1"], ["max", "20"]] as const) sign.setAttribute(k, val);
        sign.value = v;
        p.form.appendChild(sign);
        return p.SF.read(p.form) as Read;
      };
      for (const bad of ["abc", "1.5", "0", "21"]) {
        const r = fresh(bad);
        expect([r.ok, r.field], `${page.name} ${bad}`).toEqual([false, "standingSignUsesPerHour"]);
        expect(r.message).toMatch(/signatures in any hour must be a whole number from 1 to 20/);
      }
      for (const ok of ["", "1", "20"]) expect(fresh(ok).ok, `${page.name} ${ok}`).toBe(true);
    }
  });
});
