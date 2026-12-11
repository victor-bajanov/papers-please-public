// SPDX-License-Identifier: BUSL-1.1
/**
 * A small element tree of a rendered page, built with workerd's HTMLRewriter
 * (the parser a browser-equivalent tokenizer gives), for the approval page
 * tests: which elements and attributes exist, their ancestors, and their text.
 */

export interface PageNode {
  tag: string;
  attrs: Map<string, string>;
  parent: PageNode | null;
  children: (PageNode | string)[];
}

export interface PageDom {
  all: PageNode[];
  root: PageNode;
}

const VOID = new Set(["area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track", "wbr"]);

export async function parsePage(html: string): Promise<PageDom> {
  const root: PageNode = { tag: "#root", attrs: new Map(), parent: null, children: [] };
  const all: PageNode[] = [];
  let cur = root;
  const rw = new HTMLRewriter()
    .on("*", {
      element(el) {
        const node: PageNode = { tag: el.tagName.toLowerCase(), attrs: new Map([...el.attributes].map((a): [string, string] => [String(a[0]).toLowerCase(), String(a[1] ?? "")])), parent: cur, children: [] };
        cur.children.push(node);
        all.push(node);
        if (VOID.has(node.tag)) return;
        cur = node;
        el.onEndTag(() => {
          cur = node.parent ?? root;
        });
      },
    })
    .onDocument({
      text(t) {
        if (t.text !== "") cur.children.push(t.text);
      },
    });
  await rw.transform(new Response(html)).text();
  return { all, root };
}

const ENTITIES: Record<string, string> = { amp: "&", lt: "<", gt: ">", quot: '"', "#39": "'", "#x27": "'" };

/** Decoded text of a node (HTMLRewriter hands text through raw). */
export function textOf(n: PageNode | string): string {
  if (typeof n === "string") return n.replace(/&(amp|lt|gt|quot|#39|#x27);/g, (_m, e: string) => ENTITIES[e]!);
  return n.children.map(textOf).join("");
}

export function hasClass(n: PageNode, c: string): boolean {
  return (n.attrs.get("class") ?? "").split(/\s+/).includes(c);
}

/** A tiny selector: `tag`, `.class`, `#id`, `[attr]`, `[attr=value]`, combined (no spaces). */
export function matches(n: PageNode, sel: string): boolean {
  const parts = sel.match(/^[a-z0-9]+|\.[\w-]+|#[\w-]+|\[[\w-]+(?:=[^\]]*)?\]/g) ?? [];
  if (parts.join("") !== sel) throw new Error(`selector not supported: ${sel}`);
  return parts.every((p) => {
    if (p.startsWith(".")) return hasClass(n, p.slice(1));
    if (p.startsWith("#")) return n.attrs.get("id") === p.slice(1);
    if (p.startsWith("[")) {
      const [k, v] = p.slice(1, -1).split("=");
      return v === undefined ? n.attrs.has(k!) : n.attrs.get(k!) === v.replace(/^"|"$/g, "");
    }
    return n.tag === p;
  });
}

/** Descendant selector (space-separated simple selectors). */
export function select(dom: PageDom | PageNode, sel: string): PageNode[] {
  const steps = sel.trim().split(/\s+/);
  const nodes = "all" in dom ? dom.all : descendants(dom);
  return nodes.filter((n) => {
    if (!matches(n, steps[steps.length - 1]!)) return false;
    let i = steps.length - 2;
    for (let p = n.parent; p && i >= 0; p = p.parent) if (matches(p, steps[i]!)) i--;
    return i < 0 && ("all" in dom || isWithin(n, dom));
  });
}

export function descendants(n: PageNode): PageNode[] {
  const out: PageNode[] = [];
  for (const c of n.children) if (typeof c !== "string") out.push(c, ...descendants(c));
  return out;
}

export function isWithin(n: PageNode, ancestor: PageNode): boolean {
  for (let p = n.parent; p; p = p.parent) if (p === ancestor) return true;
  return false;
}

export function closest(n: PageNode, sel: string): PageNode | null {
  for (let p: PageNode | null = n; p; p = p.parent) if (p.tag !== "#root" && matches(p, sel)) return p;
  return null;
}

/** Text not inside a `bdi` or `.literal` (what the page itself wrote). */
export function authoredText(n: PageNode): string {
  if (n.tag === "bdi" || hasClass(n, "literal") || n.tag === "script" || n.tag === "title") return " ";
  return n.children.map((c) => (typeof c === "string" ? textOf(c) : authoredText(c))).join("");
}

// ---------------------------------------------------------------------------
// A fake DOM for node:vm runs of the page scripts (Card G1): tags, attributes, values, events; text only.
// A tiny DOM: enough for the fragment (by name, by id, text, value, options)

export class El {
  children: El[] = [];
  parent: El | null = null;
  attrs = new Map<string, string>();
  listeners = new Map<string, ((ev: unknown) => void)[]>();
  textContent = "";
  value = "";
  checked = false;
  hidden = false;
  disabled = false;
  min = "";
  max = "";
  innerHTMLWrites = 0;
  constructor(readonly tagName: string) {}
  getAttribute(k: string) {
    return this.attrs.has(k) ? this.attrs.get(k)! : null;
  }
  setAttribute(k: string, v: string) {
    this.attrs.set(k, String(v));
    if (k === "min") this.min = String(v);
    if (k === "max") this.max = String(v);
  }
  removeAttribute(k: string) {
    this.attrs.delete(k);
  }
  hasAttribute(k: string) {
    return this.attrs.has(k);
  }
  appendChild(c: El) {
    c.parent = this;
    this.children.push(c);
    return c;
  }
  removeChild(c: El) {
    this.children = this.children.filter((x) => x !== c);
    return c;
  }
  get parentNode(): El | null {
    return this.parent;
  }
  get firstChild(): El | null {
    return this.children[0] ?? null;
  }
  /** A form's named controls, in document order. */
  get elements(): El[] {
    return this.all().filter((e) => ["input", "select", "textarea", "button"].includes(e.tagName));
  }
  get options() {
    return this.all().filter((e) => e.tagName === "option");
  }
  get id() {
    return this.getAttribute("id") ?? "";
  }
  get name() {
    return this.getAttribute("name") ?? "";
  }
  get type() {
    return this.getAttribute("type") ?? "";
  }
  addEventListener(t: string, f: (ev: unknown) => void) {
    this.listeners.set(t, [...(this.listeners.get(t) ?? []), f]);
  }
  fire(t: string) {
    for (const f of this.listeners.get(t) ?? []) f({ preventDefault() {}, target: this });
  }
  all(): El[] {
    return this.children.flatMap((c) => [c, ...c.all()]);
  }
  querySelectorAll(sel: string): El[] {
    return this.all().filter((e) => fakeMatches(e, sel));
  }
  querySelector(sel: string): El | null {
    return this.querySelectorAll(sel)[0] ?? null;
  }
  set innerHTML(_v: string) {
    this.innerHTMLWrites++;
  }
}

function fakeMatches(e: El, sel: string): boolean {
  const m = /^([a-z]*)((?:\[[a-z-]+(?:="[^"]*")?\]|#[\w-]+)*)$/.exec(sel.trim());
  if (m === null) throw new Error(`selector not supported: ${sel}`);
  if (m[1] && e.tagName !== m[1]) return false;
  for (const part of m[2]!.match(/\[[a-z-]+(?:="[^"]*")?\]|#[\w-]+/g) ?? []) {
    if (part.startsWith("#")) {
      if (e.id !== part.slice(1)) return false;
      continue;
    }
    const [, k, v] = /^\[([a-z-]+)(?:="([^"]*)")?\]$/.exec(part)!;
    if (!e.attrs.has(k!)) return false;
    if (v !== undefined && e.attrs.get(k!) !== v) return false;
  }
  return true;
}

const FAKE_VOID = new Set(["input", "br", "meta", "link", "img", "hr"]);
const fakeDecode = (s: string) => s.replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&amp;/g, "&");

/** The fake document of `html` (tags and attributes; `<option>`/`<textarea>` text as their value). */
export function domOf(html: string) {
  const root = new El("#root");
  let cur = root;
  const re = /<(\/?)([a-z0-9]+)([^>]*)>|([^<]+)/g;
  for (let m = re.exec(html); m !== null; m = re.exec(html)) {
    if (m[4] !== undefined) {
      if ((cur.tagName === "option" && !cur.attrs.has("value")) || cur.tagName === "textarea") cur.value += fakeDecode(m[4]);
      cur.textContent += fakeDecode(m[4]);
      continue;
    }
    const [, close, tag, rest] = m;
    if (close) {
      cur = cur.parent ?? root;
      continue;
    }
    const el = new El(tag!);
    for (const a of rest!.matchAll(/([a-z-]+)(?:="([^"]*)")?/g)) el.attrs.set(a[1]!, fakeDecode(a[2] ?? ""));
    el.value = el.attrs.get("value") ?? "";
    el.checked = el.attrs.has("checked");
    el.hidden = el.attrs.has("hidden");
    el.min = el.attrs.get("min") ?? "";
    el.max = el.attrs.get("max") ?? "";
    cur.appendChild(el);
    if (!FAKE_VOID.has(tag!)) cur = el;
  }
  // a select's value is its selected option's
  for (const s of root.all().filter((e) => e.tagName === "select")) {
    const sel = s.options.find((o) => o.attrs.has("selected")) ?? s.options[0];
    s.value = sel?.value ?? "";
  }
  const doc = {
    createElement: (t: string) => new El(t),
    getElementById: (id: string) => root.all().find((e) => e.id === id) ?? null,
    querySelector: (s: string) => root.querySelector(s),
    querySelectorAll: (s: string) => root.querySelectorAll(s),
  };
  return { root, doc };
}

/**
 * `Intl` whose default zone (no `timeZone` option) is `zone`, as a browser in that zone reports it: the name as
 * given, not V8's canonical one (Firefox and Safari report `Asia/Kolkata` where V8 says `Asia/Calcutta`).
 */
export function intlIn(zone: string): typeof Intl {
  const Real = Intl.DateTimeFormat;
  function DTF(this: unknown, locale?: string | string[], opts?: Intl.DateTimeFormatOptions) {
    if (opts?.timeZone !== undefined) return new Real(locale, opts);
    const f = new Real(locale, { ...opts, timeZone: zone });
    const resolved = f.resolvedOptions.bind(f);
    return Object.assign(f, { resolvedOptions: () => ({ ...resolved(), timeZone: zone }) });
  }
  DTF.supportedLocalesOf = Real.supportedLocalesOf;
  return Object.assign(Object.create(Intl), { DateTimeFormat: DTF }) as typeof Intl;
}

