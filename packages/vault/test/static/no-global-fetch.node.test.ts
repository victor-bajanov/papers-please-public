// SPDX-License-Identifier: BUSL-1.1
// V9, Q35: the vault Worker's shipped code (packages/vault/src,
// apps/vault/src, packages/contract/src) never reaches the global fetch. All vault I/O goes through
// the CONNECT service binding (`transport.fetch(...)`, a member call).
//
// The scanner parses each file with the TypeScript parser (regex literals,
// templates and destructuring are understood) and reports:
// - any reference to the global object by name: `globalThis`, `self`,
//   `window` or `Reflect`, except as a property name (`x.self`, `{ window: 1 }`).
//   This fails closed: shipped vault code has no need to name the global
//   object, so aliasing (`const g = globalThis`), destructuring
//   (`const { fetch } = self`), `Reflect.get(globalThis, "fetch")` and computed
//   access (`globalThis["fe" + "tch"]`) are all caught at the global's name.
//   GLOBAL_OBJECT_ALLOWED (empty) is the reviewed allow-list.
// - the identifier `fetch` anywhere except as a member name (`x.fetch`,
//   `x?.fetch`) or as the name of a method or property being defined
//   (`async fetch(req) {`, `fetch: handler`, an interface member). So a call,
//   a value use, a shorthand `{ fetch }` and a destructured `{ fetch: f }`
//   are reported.
// - element access with the literal "fetch" (`x["fetch"]`).
// - a file the parser reports syntax errors in, as `path:0 (unparseable)`.
// Limit: an alias of the global object reached without naming it (e.g.
// through `Function("return this")()`) is not seen; review covers it.
import { describe, expect, it } from "vitest";
import { REPO_ROOT, SHIPPED_ROOT_STUBS, withFixture } from "./fixture";
import { findGlobalFetchViolations, VAULT_SHIPPED_DIRS, VAULT_SHIPPED_DIRS_NOW } from "./scanners";

const scan = (files: Record<string, string>) => withFixture({ ...SHIPPED_ROOT_STUBS, ...files }, (root) => findGlobalFetchViolations(root, VAULT_SHIPPED_DIRS));

describe("no global fetch (V9)", () => {
  it("planted global fetch uses are reported with path and line", () => {
    const found = scan({
      "packages/vault/src/a.ts": "const r = await fetch(url);\n",
      "packages/vault/src/b.ts": "export const f = () => fetch(url, { method: 'GET' });\n",
      "packages/vault/src/c.ts": "const g = globalThis.fetch;\nconst h = globalThis['fetch'];\nself.fetch(u);\nwindow . fetch (u);\n",
      "packages/vault/src/d.ts": "const f = fetch;\nconst t = { transport: fetch };\nconst u = { fetch };\nfunction z() {\n  return fetch\n    (u);\n}\n",
      "packages/vault/src/e.ts": "if (fetch(u)) {}\nconst ok = cond ? fetch : other;\n",
      "packages/vault/src/f.ts": "globalThis?.fetch(u);\nglobalThis[\"fetch\"](u);\n",
      "apps/vault/src/index.ts": "export default { async fetch(r: Request) { return fetch(r); } };\n",
    });
    expect(found).toEqual([
      "apps/vault/src/index.ts:1",
      "packages/vault/src/a.ts:1",
      "packages/vault/src/b.ts:1",
      "packages/vault/src/c.ts:1",
      "packages/vault/src/c.ts:2",
      "packages/vault/src/c.ts:3",
      "packages/vault/src/c.ts:4",
      "packages/vault/src/d.ts:1",
      "packages/vault/src/d.ts:2",
      "packages/vault/src/d.ts:3",
      "packages/vault/src/d.ts:5",
      "packages/vault/src/e.ts:1",
      "packages/vault/src/e.ts:2",
      "packages/vault/src/f.ts:1",
      "packages/vault/src/f.ts:2",
    ]);
  });

  it("the reviewer's payloads (destructuring, aliasing, Reflect, computed names, a regex literal holding a backtick) are reported", () => {
    const found = scan({
      "packages/vault/src/r1.ts": "const { fetch: f } = globalThis; await f(u);\n",
      "packages/vault/src/r2.ts": "const g = globalThis;\nawait g.fetch(u);\ng['fe' + 'tch'](u);\n",
      "packages/vault/src/r3.ts": "Reflect.get(globalThis, 'fetch');\n",
      "packages/vault/src/r4.ts": "Object.getOwnPropertyDescriptor(globalThis, 'fetch');\n",
      "packages/vault/src/r5.ts": "globalThis[`fe${''}tch`];\n",
      "packages/vault/src/r6.ts": "const r = /`/; await fetch(u); const s = /`/;\n",
      "packages/vault/src/r7.ts": "const { fetch } = self;\nconst { fetch: f2 } = env;\n",
      "packages/vault/src/r8.ts": "const x = env.CONNECT['fetch'];\nconst y = env.CONNECT[`fetch`];\n",
      "packages/vault/src/r9.ts": "const w = window;\nconst R = Reflect;\nconst me = self;\n",
      "packages/vault/src/r10.ts": "export { fetch } from './x';\nimport { fetch as f } from './y';\n",
    });
    expect(found).toEqual([
      "packages/vault/src/r1.ts:1",
      "packages/vault/src/r10.ts:1",
      "packages/vault/src/r10.ts:2",
      "packages/vault/src/r2.ts:1",
      "packages/vault/src/r3.ts:1",
      "packages/vault/src/r4.ts:1",
      "packages/vault/src/r5.ts:1",
      "packages/vault/src/r6.ts:1",
      "packages/vault/src/r7.ts:1",
      "packages/vault/src/r7.ts:2",
      "packages/vault/src/r8.ts:1",
      "packages/vault/src/r8.ts:2",
      "packages/vault/src/r9.ts:1",
      "packages/vault/src/r9.ts:2",
      "packages/vault/src/r9.ts:3",
    ]);
  });

  it("a file the parser cannot read is reported as unparseable", () => {
    expect(scan({ "packages/vault/src/bad.ts": "const = ;\n" })).toEqual(["packages/vault/src/bad.ts:0 (unparseable)"]);
  });

  it("member calls, fetch-named definitions, comments, strings and look-alike names are not reported", () => {
    const fine = [
      "// the default fetch answers 404; never call fetch( directly",
      "/* fetch(x) and globalThis in a block comment */",
      "const msg = 'fetch failed: globalThis';",
      "const t = `fetch(${x})`;",
      "await transport.fetch(url, { headers });",
      "await env.CONNECT?.fetch(url);",
      "export default {",
      "  async fetch(request: Request): Promise<Response> {",
      "    return new Response(null, { status: 404 });",
      "  },",
      "};",
      "export class FakeConnect {",
      "  async fetch(req: Request) { return new Response(); }",
      "  get self() { return 1; }",
      "}",
      "interface Port { fetch(input: Request): Promise<Response>; self: number }",
      "const handler = { fetch: async () => new Response(), window: 1 };",
      "const fetchEntry = (x: unknown) => x; const prefetch = 2; fetchEntry(prefetch);",
      "const o = { a: 1 }.a; const s = obj.self; const w = obj.window;",
      "",
    ].join("\n");
    expect(scan({ "packages/vault/src/fine.ts": fine })).toEqual([]);
  });

  it("packages/vault/src and apps/vault/src never reach the global fetch", () => {
    expect(findGlobalFetchViolations(REPO_ROOT, VAULT_SHIPPED_DIRS_NOW)).toEqual([]);
  });
});
