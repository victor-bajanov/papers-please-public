// SPDX-License-Identifier: BUSL-1.1
import { Script, createContext } from "node:vm";
import { describe, expect, it } from "vitest";
import { DEVICES_JS } from "../../src/site/assets/devices-js";

describe("devices.js page script", () => {
  it("is valid JavaScript", () => {
    expect(() => new Script(DEVICES_JS)).not.toThrow();
  });

  it("writes server values only as text, never as HTML, and loads nothing from elsewhere", () => {
    expect(DEVICES_JS).not.toMatch(/innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\(|new Function/);
    expect(DEVICES_JS).not.toMatch(/https?:\/\//);
    expect(DEVICES_JS).toContain("textContent");
  });

  it("POSTs JSON same-origin to fixed paths only", () => {
    const paths = [...DEVICES_JS.matchAll(/post\("([^"]+)"/g)].map((m) => m[1]);
    expect(paths.sort()).toEqual(
      [
        "/admin/bootstrap",
        "/devices/passkeys/add/begin",
        "/devices/passkeys/add/finish",
        "/devices/passkeys/remove/begin",
        "/devices/passkeys/remove/finish",
        "/devices/push/subscribe",
        "/devices/push/unsubscribe",
        "/devices/pp/lookup",
        "/devices/pp/begin",
        "/devices/pp/finish",
        "/devices/pp/revoke",
        "/devices/pp/allow/begin",
        "/devices/pp/allow/finish",
        "/enrol/begin",
        "/enrol/finish",
        "/link/begin",
        "/link/finish",
        "/link/lookup",
      ].sort(),
    );
    expect(DEVICES_JS).toContain('credentials: "same-origin"');
    expect(DEVICES_JS).toContain('"Content-Type": "application/json"');
  });

  it("takes the enrolment ticket from the fragment, clears it, and never puts it in a URL", () => {
    expect(DEVICES_JS).toContain("location.hash");
    expect(DEVICES_JS).toContain('history.replaceState(null, "", location.pathname)');
    expect(DEVICES_JS).not.toMatch(/[?&]ticket=/);
  });

  it("subscribes to push only from a button press, user-visible, with the VAPID key", () => {
    expect(DEVICES_JS).toContain("userVisibleOnly: true");
    expect(DEVICES_JS).toContain("applicationServerKey: b64uToBuf(key)");
    expect(DEVICES_JS).toMatch(/on\("subscribe", function \(\) \{[\s\S]*pushManager\.subscribe/);
  });

  it("registers the service worker at /sw.js with scope /", () => {
    expect(DEVICES_JS).toContain('navigator.serviceWorker.register("/sw.js", { scope: "/" })');
  });
});

// ---------------------------------------------------------------------------
// The pp section, run against a small fake DOM (P4B-12, D18, D52(h))

class El {
  attrs: Record<string, string> = {};
  value = "";
  textContent = "";
  className = "";
  disabled = false;
  readOnly = false;
  children: El[] = [];
  parent: El | null = null;
  listeners: Record<string, (() => void)[]> = {};
  constructor(
    readonly tag: string,
    attrs: Record<string, string> = {},
  ) {
    Object.assign(this.attrs, attrs);
    if (attrs.class) this.className = attrs.class;
  }
  get id(): string {
    return this.attrs.id ?? "";
  }
  getAttribute(n: string): string | null {
    return n in this.attrs ? this.attrs[n]! : null;
  }
  setAttribute(n: string, v: string): void {
    this.attrs[n] = String(v);
  }
  addEventListener(t: string, f: () => void): void {
    (this.listeners[t] ??= []).push(f);
  }
  click(): void {
    for (const f of this.listeners.click ?? []) f();
  }
  add(...kids: El[]): this {
    for (const k of kids) {
      k.parent = this;
      this.children.push(k);
    }
    return this;
  }
  all(): El[] {
    return this.children.flatMap((c) => [c, ...c.all()]);
  }
  matches(sel: string): boolean {
    const m = /^([a-z]*)(?:\[([a-z-]+)\])?$/.exec(sel);
    if (!m) throw new Error(`unsupported selector ${sel}`);
    return (m[1] === "" || m[1] === this.tag) && (m[2] === undefined || m[2] in this.attrs);
  }
  querySelector(sel: string): El | null {
    return this.all().find((e) => e.matches(sel)) ?? null;
  }
  querySelectorAll(sel: string): El[] {
    return this.all().filter((e) => e.matches(sel));
  }
  closest(sel: string): El | null {
    for (let e: El | null = this; e; e = e.parent) if (e.matches(sel)) return e;
    return null;
  }
}

interface Posted {
  path: string;
  body: Record<string, unknown>;
}

type Reply = { status: number; body: unknown };

function b64(bytes: number[]): ArrayBuffer {
  return new Uint8Array(bytes).buffer;
}

/** Runs DEVICES_JS on a /devices page built from `kids`; `reply` answers each POST. */
function runPage(kids: El[], reply: (p: Posted) => Reply | Promise<Reply>, opts: { getThrows?: boolean } = {}) {
  const logs: unknown[][] = [];
  const record = (...a: unknown[]) => void logs.push(a);
  const root = new El("html");
  const main = new El("main", { "data-page": "devices", "data-csrf": "tok" });
  const status = new El("p", { id: "status" });
  root.add(main.add(...kids, status));
  const posted: Posted[] = [];
  let release: (() => void) | null = null;
  let refuse: (() => void) | null = null;
  const gets: unknown[] = [];
  let reloads = 0;
  const document = {
    querySelector: (sel: string) => (sel === "main[data-page]" ? main : root.querySelector(sel)),
    querySelectorAll: (sel: string) => root.querySelectorAll(sel),
    getElementById: (id: string) => root.all().find((e) => e.id === id) ?? null,
  };
  const credential = {
    id: "cred-id",
    rawId: b64([1, 2, 3]),
    type: "public-key",
    response: { clientDataJSON: b64([4]), authenticatorData: b64([5]), signature: b64([6]), userHandle: null },
    getClientExtensionResults: () => ({}),
  };
  const ctx = createContext({
    document,
    window: {},
    location: { hash: "", pathname: "/devices", origin: "https://approve-acme.example.test", reload: () => void reloads++ },
    history: { replaceState: () => undefined },
    navigator: {
      credentials: {
        get: (o: unknown) => {
          if (opts.getThrows) throw new TypeError("secret detail from the browser");
          gets.push(o);
          return new Promise((resolve, reject) => {
            release = () => resolve(credential);
            refuse = () => reject(Object.assign(new Error("cancelled"), { name: "NotAllowedError" }));
          });
        },
      },
    },
    console: { log: record, info: record, warn: record, error: record, debug: record },
    atob,
    btoa,
    fetch: async (path: string, init: { body: string }) => {
      const p = { path, body: JSON.parse(init.body) as Record<string, unknown> };
      posted.push(p);
      const r = await reply(p);
      return { status: r.status, ok: r.status >= 200 && r.status < 300, json: async () => r.body };
    },
  });
  new Script(DEVICES_JS).runInContext(ctx);
  return {
    posted,
    gets,
    logs,
    status,
    reloads: () => reloads,
    /** Resolves the pending passkey prompt. */
    approve: () => {
      const r = release;
      release = null;
      refuse = null;
      if (!r) throw new Error("no passkey prompt is open");
      r();
    },
    /** Cancels the pending passkey prompt (NotAllowedError). */
    cancel: () => {
      const r = refuse;
      refuse = null;
      release = null;
      if (!r) throw new Error("no passkey prompt is open");
      r();
    },
  };
}

const settle = async () => {
  for (let i = 0; i < 20; i++) await new Promise((r) => setTimeout(r, 0));
};

function enrolForm() {
  const els = {
    code: new El("input", { id: "pp-code" }),
    lookup: new El("button", { id: "pp-lookup" }),
    details: new El("div", { id: "pp-details", class: "hidden" }),
    name: new El("bdi", { id: "pp-name" }),
    platform: new El("span", { id: "pp-platform" }),
    assurance: new El("span", { id: "pp-assurance" }),
    fingerprint: new El("code", { id: "pp-fingerprint" }),
    serverKey: new El("code", { id: "pp-server-key" }),
    allow: new El("textarea", { id: "pp-allow" }),
    expiry: new El("select", { id: "pp-expiry" }),
    confirm: new El("button", { id: "pp-confirm" }),
  };
  els.details.add(els.name, els.platform, els.assurance, els.fingerprint, els.serverKey, els.allow, els.expiry, els.confirm);
  els.expiry.value = "none";
  return els;
}

const OPTIONS = { challenge: "AAAA", allowCredentials: [{ id: "AQID", type: "public-key" }] };
const DETAILS = { name: "<img src=x onerror=alert(1)>", platform: "linux", assurance: "tpm", fingerprint: "AAAA-BBBB-CCCC-DDDD-EEEE", serverKey: "1111-2222-3333-4444-5555" };

describe("devices.js pp section", () => {
  it("nothing is shown or begun before a successful lookup", async () => {
    const f = enrolForm();
    const page = runPage([f.code, f.lookup, f.details], () => ({ status: 404, body: { error: "invalid_code" } }));
    f.confirm.click();
    await settle();
    expect(page.posted).toEqual([]);
    f.code.value = "ABCD-EFGH";
    f.lookup.click();
    await settle();
    expect(page.posted).toEqual([{ path: "/devices/pp/lookup", body: { code: "ABCD-EFGH", csrf: "tok" } }]);
    expect(f.details.className).toContain("hidden");
    expect(f.name.textContent).toBe("");
    expect(page.status.textContent).toBe("That code is not valid. Check it and try again.");
    f.confirm.click();
    await settle();
    expect(page.posted).toHaveLength(1);
  });

  it("an empty or blank code is not looked up, so it costs no miss", async () => {
    const f = enrolForm();
    const page = runPage([f.code, f.lookup, f.details], () => ({ status: 404, body: { error: "invalid_code" } }));
    for (const typed of ["", "   ", " \t "]) {
      f.code.value = typed;
      f.lookup.click();
      await settle();
    }
    expect(page.posted).toEqual([]);
    expect(page.status.textContent).toBe("Enter the code pp enrol printed.");
  });

  it("lookup writes the details as text and shows the server key fingerprint", async () => {
    const f = enrolForm();
    runPage([f.code, f.lookup, f.details], () => ({ status: 200, body: DETAILS }));
    f.code.value = "ABCDEFGH";
    f.lookup.click();
    await settle();
    expect(f.details.className).not.toContain("hidden");
    expect(f.name.textContent).toBe(DETAILS.name);
    expect(f.platform.textContent).toBe("linux");
    expect(f.assurance.textContent).toBe("tpm");
    expect(f.fingerprint.textContent).toBe(DETAILS.fingerprint);
    expect(f.serverKey.textContent).toBe(DETAILS.serverKey);
  });

  it("finish resends begin's arguments unchanged, even when the form changes during the passkey prompt (D52(h))", async () => {
    const f = enrolForm();
    const page = runPage([f.code, f.lookup, f.details], (p) => {
      if (p.path === "/devices/pp/lookup") return { status: 200, body: DETAILS };
      if (p.path === "/devices/pp/begin") return { status: 200, body: { nonce: "N".repeat(43), options: OPTIONS, binding: { allowedRefs: ["cf-prod", "cf-acct"], expiryDays: 30 } } };
      return { status: 200, body: { ok: true } };
    });
    f.code.value = "abcd-efgh";
    f.lookup.click();
    await settle();
    // the code field is locked once looked up; editing it anyway changes nothing
    expect(f.code.readOnly).toBe(true);
    f.code.value = "ZZZZZZZZ";
    f.allow.value = "cf-prod cf-acct";
    f.expiry.value = "30";
    f.confirm.click();
    await settle();
    expect(page.posted[1]).toEqual({ path: "/devices/pp/begin", body: { code: "abcd-efgh", allowList: "cf-prod cf-acct", expiry: "30", csrf: "tok" } });
    expect(f.allow.disabled).toBe(true);
    expect(f.expiry.disabled).toBe(true);
    f.allow.value = "*";
    f.expiry.value = "none";
    page.approve();
    await settle();
    expect(page.posted[2]!.path).toBe("/devices/pp/finish");
    expect(page.posted[2]!.body).toMatchObject({ code: "abcd-efgh", nonce: "N".repeat(43), allowedRefs: ["cf-prod", "cf-acct"], expiryDays: 30, csrf: "tok" });
    expect(Object.keys(page.posted[2]!.body).sort()).toEqual(["allowedRefs", "assertion", "code", "csrf", "expiryDays", "nonce"]);
    expect(page.reloads()).toBe(1);
  });

  it("a refused finish explains itself and does not reload", async () => {
    const f = enrolForm();
    const page = runPage([f.code, f.lookup, f.details], (p) => {
      if (p.path === "/devices/pp/lookup") return { status: 200, body: DETAILS };
      if (p.path === "/devices/pp/begin") return { status: 200, body: { nonce: "N".repeat(43), options: OPTIONS, binding: { allowedRefs: [], expiryDays: null } } };
      return { status: 409, body: { error: "not_claimed" } };
    });
    f.code.value = "ABCDEFGH";
    f.lookup.click();
    await settle();
    f.confirm.click();
    await settle();
    page.approve();
    await settle();
    expect(page.status.textContent).toBe("That enrolment changed or expired. Run pp enrol again and enter the new code.");
    expect(page.reloads()).toBe(0);
  });

  it("revoke posts the device id with the CSRF token and asks for no passkey", async () => {
    const li = new El("li", { "data-pp-device": "" });
    const btn = new El("button", { "data-revoke-device": "ppd_X" });
    li.add(btn);
    const page = runPage([li], () => ({ status: 200, body: { ok: true, changed: true } }));
    btn.click();
    await settle();
    expect(page.posted).toEqual([{ path: "/devices/pp/revoke", body: { deviceId: "ppd_X", csrf: "tok" } }]);
    expect(page.gets).toEqual([]);
    expect(page.reloads()).toBe(1);
  });

  it("an allow-list edit is confirmed with a passkey and finishes with begin's binding", async () => {
    const li = new El("li", { "data-pp-device": "" });
    const input = new El("input", { "data-allow-input": "" });
    const btn = new El("button", { "data-allow-device": "ppd_X" });
    li.add(input, btn);
    const page = runPage([li], (p) =>
      p.path === "/devices/pp/allow/begin"
        ? { status: 200, body: { nonce: "M".repeat(43), options: OPTIONS, binding: { deviceId: "ppd_X", allowedRefs: ["a", "b"] } } }
        : { status: 200, body: { ok: true } },
    );
    input.value = "a b";
    btn.click();
    await settle();
    expect(page.posted[0]).toEqual({ path: "/devices/pp/allow/begin", body: { deviceId: "ppd_X", allowList: "a b", csrf: "tok" } });
    expect(input.disabled).toBe(true);
    input.value = "*";
    page.approve();
    await settle();
    expect(page.posted[1]!.path).toBe("/devices/pp/allow/finish");
    expect(page.posted[1]!.body).toMatchObject({ deviceId: "ppd_X", nonce: "M".repeat(43), allowedRefs: ["a", "b"] });
    expect(page.gets).toHaveLength(1);
    expect(page.reloads()).toBe(1);
  });

  it("after a refused finish the enrol form accepts a new code without a reload", async () => {
    const f = enrolForm();
    const page = runPage([f.code, f.lookup, f.details], (p) => {
      if (p.path === "/devices/pp/lookup") return { status: 200, body: DETAILS };
      if (p.path === "/devices/pp/begin") return { status: 200, body: { nonce: "N".repeat(43), options: OPTIONS, binding: { allowedRefs: [], expiryDays: null } } };
      return { status: 409, body: { error: "too_many_devices" } };
    });
    f.code.value = "ABCDEFGH";
    f.lookup.click();
    await settle();
    f.confirm.click();
    await settle();
    page.approve();
    await settle();
    expect(page.status.textContent).toBe("You have 20 devices already. Revoke one first, then run pp enrol again.");
    expect(page.status.className).toBe("status error");
    expect(page.reloads()).toBe(0);
    // the spent code is gone, the fields are free and the old details are hidden
    expect(f.code.readOnly).toBe(false);
    expect(f.code.value).toBe("");
    expect(f.allow.disabled).toBe(false);
    expect(f.expiry.disabled).toBe(false);
    expect(f.details.className).toContain("hidden");
    for (const el of [f.name, f.platform, f.assurance, f.fingerprint, f.serverKey]) expect(el.textContent).toBe("");
    // nothing of the spent attempt is left to begin with
    f.confirm.click();
    await settle();
    expect(page.posted).toHaveLength(3);
    f.code.value = "JKLMNPQR";
    f.lookup.click();
    await settle();
    expect(page.posted[3]).toEqual({ path: "/devices/pp/lookup", body: { code: "JKLMNPQR", csrf: "tok" } });
    expect(f.details.className).not.toContain("hidden");
    expect(f.code.readOnly).toBe(true);
    f.confirm.click();
    await settle();
    expect(page.posted[4]!.path).toBe("/devices/pp/begin");
    expect(page.posted[4]!.body.code).toBe("JKLMNPQR");
  });

  it("a network failure during finish releases the form and shows a message", async () => {
    const f = enrolForm();
    const page = runPage([f.code, f.lookup, f.details], (p) => {
      if (p.path === "/devices/pp/lookup") return { status: 200, body: DETAILS };
      if (p.path === "/devices/pp/begin") return { status: 200, body: { nonce: "N".repeat(43), options: OPTIONS, binding: { allowedRefs: [], expiryDays: null } } };
      throw new TypeError("Failed to fetch");
    });
    f.code.value = "ABCDEFGH";
    f.lookup.click();
    await settle();
    f.confirm.click();
    await settle();
    page.approve();
    await settle();
    expect(page.posted.map((p) => p.path)).toEqual(["/devices/pp/lookup", "/devices/pp/begin", "/devices/pp/finish"]);
    expect(page.status.textContent).toBe("The connection failed while enrolling. Reload this page to see whether the device was added; if not, run pp enrol again and enter the new code.");
    expect(page.status.className).toBe("status error");
    expect(page.reloads()).toBe(0);
    expect(f.code.readOnly).toBe(false);
    expect(f.code.value).toBe("");
    expect(f.allow.disabled).toBe(false);
    expect(f.expiry.disabled).toBe(false);
    expect(f.details.className).toContain("hidden");
    f.code.value = "JKLMNPQR";
    f.lookup.click();
    await settle();
    expect(page.posted[3]).toEqual({ path: "/devices/pp/lookup", body: { code: "JKLMNPQR", csrf: "tok" } });
  });

  it("after a refused begin the code field is editable again", async () => {
    const f = enrolForm();
    const page = runPage([f.code, f.lookup, f.details], (p) => {
      if (p.path === "/devices/pp/lookup") return { status: 200, body: DETAILS };
      return { status: 400, body: { error: "invalid_allow_list" } };
    });
    f.code.value = "ABCDEFGH";
    f.lookup.click();
    await settle();
    f.allow.value = "bad ref list";
    f.confirm.click();
    await settle();
    expect(page.status.textContent).toBe("That allow-list is not valid: refs separated by spaces (at most 64, no repeats), or * alone for every entry.");
    expect(f.code.readOnly).toBe(false);
    expect(f.allow.disabled).toBe(false);
    expect(f.expiry.disabled).toBe(false);
    // the same code can be tried again without a second lookup (each lookup counts against the code)
    f.allow.value = "cf-prod";
    f.confirm.click();
    await settle();
    expect(page.posted.map((p) => p.path)).toEqual(["/devices/pp/lookup", "/devices/pp/begin", "/devices/pp/begin"]);
    expect(page.posted[2]!.body).toMatchObject({ code: "ABCDEFGH", allowList: "cf-prod" });
    // a different code must be looked up before anything is begun with it
    f.code.value = "JKLMNPQR";
    f.confirm.click();
    await settle();
    expect(page.posted).toHaveLength(3);
    expect(page.status.textContent).toBe("Look up the new code first.");
    f.lookup.click();
    await settle();
    expect(page.posted[3]).toEqual({ path: "/devices/pp/lookup", body: { code: "JKLMNPQR", csrf: "tok" } });
    expect(f.code.readOnly).toBe(true);
  });

  it("after a refused begin, a changed code whose lookup is refused hides the old details and begins nothing", async () => {
    const f = enrolForm();
    const page = runPage([f.code, f.lookup, f.details], (p) => {
      if (p.path === "/devices/pp/lookup") return p.body.code === "ABCDEFGH" ? { status: 200, body: DETAILS } : { status: 404, body: { error: "invalid_code" } };
      return { status: 400, body: { error: "invalid_allow_list" } };
    });
    f.code.value = "ABCDEFGH";
    f.lookup.click();
    await settle();
    f.confirm.click();
    await settle();
    expect(f.code.readOnly).toBe(false);
    f.code.value = "JKLMNPQR";
    f.lookup.click();
    await settle();
    expect(page.posted.map((p) => p.path)).toEqual(["/devices/pp/lookup", "/devices/pp/begin", "/devices/pp/lookup"]);
    expect(page.status.textContent).toBe("That code is not valid. Check it and try again.");
    expect(f.details.className).toContain("hidden");
    f.confirm.click();
    await settle();
    // typing the old code back does not bring its lookup back, and neither does an empty field
    for (const typed of ["ABCDEFGH", ""]) {
      f.code.value = typed;
      f.confirm.click();
      await settle();
    }
    expect(page.posted).toHaveLength(3);
  });

  it("a cancelled passkey prompt frees the allow-list and expiry and keeps the code locked", async () => {
    const f = enrolForm();
    const page = runPage([f.code, f.lookup, f.details], (p) => {
      if (p.path === "/devices/pp/lookup") return { status: 200, body: DETAILS };
      return { status: 200, body: { nonce: "N".repeat(43), options: OPTIONS, binding: { allowedRefs: [], expiryDays: null } } };
    });
    f.code.value = "ABCDEFGH";
    f.lookup.click();
    await settle();
    f.confirm.click();
    await settle();
    expect(f.allow.disabled).toBe(true);
    page.cancel();
    await settle();
    expect(page.status.textContent).toBe("The passkey prompt was cancelled or not allowed.");
    expect(f.allow.disabled).toBe(false);
    expect(f.expiry.disabled).toBe(false);
    expect(f.code.readOnly).toBe(true);
    expect(page.posted.map((p) => p.path)).toEqual(["/devices/pp/lookup", "/devices/pp/begin"]);
  });

  it("a network failure during begin releases the form and shows a message", async () => {
    const f = enrolForm();
    const page = runPage([f.code, f.lookup, f.details], (p) => {
      if (p.path === "/devices/pp/lookup") return { status: 200, body: DETAILS };
      throw new TypeError("Failed to fetch");
    });
    f.code.value = "ABCDEFGH";
    f.lookup.click();
    await settle();
    f.confirm.click();
    await settle();
    expect(page.status.textContent).toBe("The connection failed. Check your network and try again.");
    expect(page.status.className).toBe("status error");
    expect(f.code.readOnly).toBe(false);
    expect(f.allow.disabled).toBe(false);
    expect(f.expiry.disabled).toBe(false);
  });

  it("while the looked-up code is locked, pressing lookup again sends nothing", async () => {
    const f = enrolForm();
    const page = runPage([f.code, f.lookup, f.details], (p) => {
      if (p.path === "/devices/pp/lookup") return { status: 200, body: DETAILS };
      return { status: 200, body: { nonce: "N".repeat(43), options: OPTIONS, binding: { allowedRefs: [], expiryDays: null } } };
    });
    f.code.value = "ABCDEFGH";
    f.lookup.click();
    await settle();
    f.confirm.click();
    await settle();
    // the passkey prompt is open; a changed field (only possible around readOnly) is not looked up
    f.code.value = "JKLMNPQR";
    f.lookup.click();
    await settle();
    expect(page.posted.map((p) => p.path)).toEqual(["/devices/pp/lookup", "/devices/pp/begin"]);
    expect(f.details.className).not.toContain("hidden");
  });

  it("finish sends begin's binding even if the form was edited meanwhile", async () => {
    const f = enrolForm();
    let begins = 0;
    const page = runPage([f.code, f.lookup, f.details], (p) => {
      if (p.path === "/devices/pp/lookup") return { status: 200, body: { ...DETAILS, name: `device ${String(p.body.code)}` } };
      if (p.path === "/devices/pp/begin") {
        begins++;
        if (begins === 1) return { status: 400, body: { error: "invalid_expiry" } };
        return { status: 200, body: { nonce: "N".repeat(43), options: OPTIONS, binding: { allowedRefs: ["cf-prod"], expiryDays: 7 } } };
      }
      return { status: 200, body: { ok: true } };
    });
    f.code.value = "abcd-efgh";
    f.lookup.click();
    await settle();
    f.expiry.value = "bogus";
    f.confirm.click();
    await settle();
    // the refused begin freed the form; the retry is what binds
    f.allow.value = "cf-prod";
    f.expiry.value = "7";
    f.confirm.click();
    await settle();
    expect(f.allow.disabled).toBe(true);
    expect(f.expiry.disabled).toBe(true);
    // Confirm locked the code again (a refused begin had freed it): no lookup during the prompt
    expect(f.code.readOnly).toBe(true);
    f.allow.value = "*";
    f.expiry.value = "none";
    f.code.value = "ZZZZZZZZ";
    f.lookup.click();
    await settle();
    expect(page.posted.filter((p) => p.path === "/devices/pp/lookup")).toHaveLength(1);
    expect(f.name.textContent).toBe("device abcd-efgh");
    expect(f.details.className).not.toContain("hidden");
    page.approve();
    await settle();
    const finish = page.posted.find((p) => p.path === "/devices/pp/finish")!;
    expect(finish.body).toMatchObject({ code: "abcd-efgh", allowedRefs: ["cf-prod"], expiryDays: 7 });
    expect(Object.keys(finish.body).sort()).toEqual(["allowedRefs", "assertion", "code", "csrf", "expiryDays", "nonce"]);
    expect(page.reloads()).toBe(1);
  });

  it("a network failure while saving the allow-list re-enables the editor and shows a message", async () => {
    for (const failing of ["/devices/pp/allow/begin", "/devices/pp/allow/finish"]) {
      const li = new El("li", { "data-pp-device": "" });
      const input = new El("input", { "data-allow-input": "" });
      const btn = new El("button", { "data-allow-device": "ppd_X" });
      li.add(input, btn);
      const page = runPage([li], (p) => {
        if (p.path === failing) throw new TypeError("Failed to fetch");
        return { status: 200, body: { nonce: "M".repeat(43), options: OPTIONS, binding: { deviceId: "ppd_X", allowedRefs: ["a"] } } };
      });
      input.value = "a";
      btn.click();
      await settle();
      if (failing.endsWith("finish")) {
        page.approve();
        await settle();
      }
      expect(page.posted.at(-1)!.path).toBe(failing);
      expect(input.disabled).toBe(false);
      expect(btn.disabled).toBe(false);
      expect(page.status.textContent).toBe("The connection failed. Check your network and try again.");
      expect(page.status.className).toBe("status error");
      expect(page.reloads()).toBe(0);
    }
  });

  it("a code edited while its lookup is in flight is not shown as the looked-up code", async () => {
    const f = enrolForm();
    let answer: ((r: Reply) => void) | null = null;
    const page = runPage([f.code, f.lookup, f.details], (p) => {
      if (p.path === "/devices/pp/lookup") return new Promise<Reply>((resolve) => (answer = resolve));
      return { status: 200, body: { nonce: "N".repeat(43), options: OPTIONS, binding: { allowedRefs: [], expiryDays: null } } };
    });
    f.code.value = "ABCDEFGH";
    f.lookup.click();
    await settle();
    // the field is locked as soon as lookup is pressed
    expect(f.code.readOnly).toBe(true);
    f.code.value = "ZZZZZZZZ";
    answer!({ status: 200, body: DETAILS });
    await settle();
    expect(f.details.className).not.toContain("hidden");
    expect(f.code.value).toBe("ABCDEFGH");
    expect(f.code.readOnly).toBe(true);
    f.confirm.click();
    await settle();
    expect(page.posted[1]).toMatchObject({ path: "/devices/pp/begin", body: { code: "ABCDEFGH" } });
  });

  it("a refused or failed lookup leaves the code field editable", async () => {
    for (const [refusal, message] of [
      [{ status: 404, body: { error: "invalid_code" } }, "That code is not valid. Check it and try again."],
      [null, "The connection failed. Check your network and try again."],
    ] as const) {
      const f = enrolForm();
      const page = runPage([f.code, f.lookup, f.details], () => {
        if (refusal === null) throw new TypeError("Failed to fetch");
        return refusal;
      });
      f.code.value = "ABCDEFGH";
      f.lookup.click();
      await settle();
      expect(page.posted).toHaveLength(1);
      expect(f.code.readOnly).toBe(false);
      expect(f.details.className).toContain("hidden");
      expect(page.status.textContent).toBe(message);
      expect(page.status.className).toBe("status error");
      expect(page.logs).toEqual([]);
      // and another code can be looked up
      f.code.value = "JKLMNPQR";
      f.lookup.click();
      await settle();
      expect(page.posted).toHaveLength(2);
      expect(page.posted[1]!.body.code).toBe("JKLMNPQR");
    }
  });

  const PROMPT_FAILED ="The passkey prompt could not be started. Try again, or reload this page.";

  /** Looks a code up and presses Confirm against a begin that answers 200 with `begin`. */
  async function enrolWithBegin(begin: Record<string, unknown>, opts: { getThrows?: boolean } = {}) {
    const f = enrolForm();
    const page = runPage(
      [f.code, f.lookup, f.details],
      (p) => (p.path === "/devices/pp/lookup" ? { status: 200, body: DETAILS } : { status: 200, body: begin }),
      opts,
    );
    f.code.value = "ABCDEFGH";
    f.lookup.click();
    await settle();
    f.confirm.click();
    await settle();
    return { f, page };
  }

  function expectEnrolReleased({ f, page }: Awaited<ReturnType<typeof enrolWithBegin>>) {
    expect(page.posted.map((p) => p.path)).toEqual(["/devices/pp/lookup", "/devices/pp/begin"]);
    expect(page.gets).toEqual([]);
    expect(f.code.readOnly).toBe(false);
    expect(f.allow.disabled).toBe(false);
    expect(f.expiry.disabled).toBe(false);
    expect(f.confirm.disabled).toBe(false);
    expect(page.status.textContent).toBe(PROMPT_FAILED);
    expect(page.status.className).toBe("status error");
    expect(page.logs).toEqual([]);
    expect(page.reloads()).toBe(0);
  }

  it("a begin answer without options releases the enrol form and shows a message", async () => {
    expectEnrolReleased(await enrolWithBegin({ nonce: "N".repeat(43), binding: { allowedRefs: [], expiryDays: null } }));
  });

  it("a begin answer without a binding releases the enrol form and shows a message", async () => {
    // the passkey prompt is not even opened for an answer finish could not use
    expectEnrolReleased(await enrolWithBegin({ nonce: "N".repeat(43), options: OPTIONS }));
  });

  it("a passkey prompt that cannot start releases the enrol form and shows a message", async () => {
    const r = await enrolWithBegin({ nonce: "N".repeat(43), options: OPTIONS, binding: { allowedRefs: [], expiryDays: null } }, { getThrows: true });
    expectEnrolReleased(r);
    // the same code can be tried again without a second lookup
    r.f.confirm.click();
    await settle();
    expect(r.page.posted.map((p) => p.path)).toEqual(["/devices/pp/lookup", "/devices/pp/begin", "/devices/pp/begin"]);
  });

  it("an allow-list begin answer the script cannot use re-enables the editor and shows a message", async () => {
    const good = { nonce: "M".repeat(43), options: OPTIONS, binding: { deviceId: "ppd_X", allowedRefs: ["a"] } };
    const cases: [Record<string, unknown>, { getThrows?: boolean }][] = [
      [{ nonce: good.nonce, binding: good.binding }, {}],
      [{ nonce: good.nonce, options: OPTIONS }, {}],
      [{}, {}],
      [good, { getThrows: true }],
    ];
    for (const [answer, opts] of cases) {
      const li = new El("li", { "data-pp-device": "" });
      const input = new El("input", { "data-allow-input": "" });
      const btn = new El("button", { "data-allow-device": "ppd_X" });
      li.add(input, btn);
      const page = runPage([li], () => ({ status: 200, body: answer }), opts);
      input.value = "a";
      btn.click();
      await settle();
      expect(page.posted.map((p) => p.path)).toEqual(["/devices/pp/allow/begin"]);
      expect(page.gets).toEqual([]);
      expect(input.disabled).toBe(false);
      expect(btn.disabled).toBe(false);
      expect(page.status.textContent).toBe(PROMPT_FAILED);
      expect(page.status.className).toBe("status error");
      expect(page.logs).toEqual([]);
      expect(page.reloads()).toBe(0);
    }
  });
});
