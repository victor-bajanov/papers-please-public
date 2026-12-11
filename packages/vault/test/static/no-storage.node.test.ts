// SPDX-License-Identifier: BUSL-1.1
// V8: the vault Worker stores nothing. Its shipped code (packages/vault/src,
// apps/vault/src, packages/contract/src) never names
// `caches`, a `.storage` property (ctx.storage, state.storage), KVNamespace,
// R2Bucket, D1Database or any DurableObject* type or class. The config test
// (apps/vault) bans the bindings; S8 asserts zero writes at run time.
// Limit: a grep scanner; comments count, so a comment cannot mention them.
//
// C15/N1: one exception. apps/vault/src/connect-container.ts (that exact
// repository-relative path, nothing else) may name DurableObject* (the class
// that runs the Container); every other ban still holds there. N1 (R13) binds
// that file and apps/vault/src/connect-host.ts (the host logic, which keeps
// the full ban with no DurableObject* exception): neither may name storage,
// SQL, an alarm, a snapshot or facets in any identifier-shaped word (comments
// and strings count), and both are also checked for a unicode escape, a
// computed member access on ctx, on the container handle or on a
// parenthesised or cast expression (also split over lines or by a comment),
// `destroy`, `signal` and `monitor` on the handle (and the words `destroy` and
// `monitor` anywhere, any call of a `signal`), ctx.exports and WebSocket
// attachment calls (R13, R30).
import { describe, expect, it } from "vitest";
import { REPO_ROOT, SHIPPED_ROOT_STUBS, withFixture } from "./fixture";
import { findStorageViolations, VAULT_SHIPPED_DIRS, VAULT_SHIPPED_DIRS_NOW } from "./scanners";

describe("no storage (V8)", () => {
  it("planted storage use is reported with path and line", () => {
    const found = withFixture(
      {
        ...SHIPPED_ROOT_STUBS,
        "packages/vault/src/a.ts": "await caches.default.put(req, res);\n",
        "packages/vault/src/b.ts": "export class X { constructor(private ctx: ExecutionContext) {}\n  f() { this.ctx.storage.put('k', 1); } }\n",
        "packages/vault/src/c.ts": "type E = { KV: KVNamespace; B: R2Bucket; D: D1Database };\n",
        "packages/vault/src/d.ts": "import { DurableObject } from 'cloudflare:workers';\n",
        "packages/vault/src/e.ts": "const ns: DurableObjectNamespace = env.X;\n",
        "packages/vault/src/f.ts": "state . storage . get('x');\n",
        "packages/vault/src/g.ts": "globalThis['caches'];\n",
        "packages/vault/src/fine.ts": "const cachesize = 1; const storageKey = 'x'; const notcaches = 2;\n",
        "packages/vault/test/x.test.ts": "env.SPY_KV as KVNamespace;\n",
        "apps/vault/src/index.ts": "export class V extends DurableObject {}\n",
      },
      (root) => findStorageViolations(root, VAULT_SHIPPED_DIRS),
    );
    expect(found).toEqual([
      "apps/vault/src/index.ts:1",
      "packages/vault/src/a.ts:1",
      "packages/vault/src/b.ts:2",
      "packages/vault/src/c.ts:1",
      "packages/vault/src/d.ts:1",
      "packages/vault/src/e.ts:1",
      "packages/vault/src/f.ts:1",
      "packages/vault/src/g.ts:1",
    ]);
  });

  it("the vault Worker's shipped code uses no cache, storage, KV, R2, D1 or Durable Object", () => {
    expect(findStorageViolations(REPO_ROOT, VAULT_SHIPPED_DIRS_NOW)).toEqual([]);
  });

  describe("the one stateless Durable Object (C15, N1)", () => {
    const CC = "apps/vault/src/connect-container.ts";
    /** The shape the A7 spike's class has: the class, its state type and the namespace type, and nothing that stores. */
    const CLASS_SRC = [
      "import { DurableObject } from 'cloudflare:workers';",
      "export interface Env { CONNECT: DurableObjectNamespace<ConnectContainer>; }",
      "export class ConnectContainer extends DurableObject<Env> {",
      "  constructor(ctx: DurableObjectState, env: Env) { super(ctx, env); }",
      "  running(): boolean { return this.ctx.container?.running ?? false; }",
      "}",
      "",
    ].join("\n");
    const scan = (files: Record<string, string>) => withFixture({ ...SHIPPED_ROOT_STUBS, ...files }, (root) => findStorageViolations(root, VAULT_SHIPPED_DIRS));

    it("a DurableObject class in apps/vault/src/connect-container.ts is not reported", () => {
      expect(scan({ [CC]: CLASS_SRC })).toEqual([]);
    });

    it("the same class in apps/vault/src/index.ts or anywhere in packages/vault/src is reported", () => {
      expect(
        scan({
          "apps/vault/src/index.ts": CLASS_SRC,
          "packages/vault/src/connect-container.ts": CLASS_SRC,
          "packages/vault/src/consumer/x.ts": CLASS_SRC,
          "packages/contract/src/connect-container.ts": CLASS_SRC,
        }),
      ).toEqual([
        "apps/vault/src/index.ts:1",
        "apps/vault/src/index.ts:2",
        "apps/vault/src/index.ts:3",
        "apps/vault/src/index.ts:4",
        "packages/contract/src/connect-container.ts:1",
        "packages/contract/src/connect-container.ts:2",
        "packages/contract/src/connect-container.ts:3",
        "packages/contract/src/connect-container.ts:4",
        "packages/vault/src/connect-container.ts:1",
        "packages/vault/src/connect-container.ts:2",
        "packages/vault/src/connect-container.ts:3",
        "packages/vault/src/connect-container.ts:4",
        "packages/vault/src/consumer/x.ts:1",
        "packages/vault/src/consumer/x.ts:2",
        "packages/vault/src/consumer/x.ts:3",
        "packages/vault/src/consumer/x.ts:4",
      ]);
    });

    it("the exception is that exact path: the same name in another folder or with another extension is reported", () => {
      expect(
        scan({
          "apps/vault/src/x/connect-container.ts": CLASS_SRC,
          "apps/vault/src/connect-container.js": CLASS_SRC,
          "apps/vault/src/connect-container.mts": CLASS_SRC,
          "apps/vault/src/Connect-Container.ts": CLASS_SRC,
          "apps/vault/src/my-connect-container.ts": CLASS_SRC,
        }).map((f) => f.replace(/:\d+$/, "")),
      ).toEqual(
        [
          ...Array(4).fill("apps/vault/src/Connect-Container.ts"),
          ...Array(4).fill("apps/vault/src/connect-container.js"),
          ...Array(4).fill("apps/vault/src/connect-container.mts"),
          ...Array(4).fill("apps/vault/src/my-connect-container.ts"),
          ...Array(4).fill("apps/vault/src/x/connect-container.ts"),
        ].sort(),
      );
    });

    it("ctx.storage in connect-container.ts is reported", () => {
      const src = (extra: string) => CLASS_SRC.replace("  running()", `${extra}\n  running()`);
      for (const extra of [
        "  f() { this.ctx.storage.put('k', 1); }",
        "  f() { return this.ctx . storage; }",
        "  f() { const { storage } = this.ctx; return storage; }",
        "  f() { return this.ctx['storage']; }",
        "  f(s: DurableObjectStorage) { return s; }",
      ]) {
        expect(scan({ [CC]: src(extra) }), extra).toEqual([`${CC}:5`]);
      }
    });

    it("caches, KV, R2 and D1 in connect-container.ts are still reported", () => {
      expect(
        scan({
          [CC]: CLASS_SRC + "await caches.default.put(r, s);\ntype B = { K: KVNamespace };\ntype C = { R: R2Bucket };\ntype D = { D: D1Database };\n",
        }),
      ).toEqual([`${CC}:10`, `${CC}:7`, `${CC}:8`, `${CC}:9`]);
    });

    it("an alarm or a snapshot call in connect-container.ts is reported", () => {
      const src = (extra: string) => CLASS_SRC.replace("  running()", `${extra}\n  running()`);
      for (const extra of [
        "  f() { return this.ctx.storage.sql.exec('select 1'); }",
        "  f(q: SqlStorage) { return q; }",
        "  f() { const sql = this.x; return sql; }",
        "  f() { return this.ctx.container?.setAlarm(1); }",
        "  f() { return this.x.getAlarm(); }",
        "  f() { return this.x.deleteAlarm(); }",
        "  override async alarm() {}",
        "  f() { return this.ctx.container?.snapshot(); }",
        "  f() { return snapshotContainer(this.ctx); }",
        "  f() { return this.x.createSnapshot(); }",
        "  f() { return this.x.SNAPSHOT_ID; }",
        "  f() { return this.x['setAlarm'](1); }",
        "  // a snapshot would be kept here",
      ]) {
        expect(scan({ [CC]: src(extra) }), extra).toEqual([`${CC}:5`]);
      }
    });

    const CH = "apps/vault/src/connect-host.ts";
    /** A host-logic module: no Durable Object name, a health field named sqlite, an ordinary array index. */
    const HOST_SRC = [
      "export function health(c: { running: boolean }) { return { running: c.running, sqlite: false }; }",
      "export function first(parts: string[]) { return parts[0] ?? parts [1]; }",
      "export function start(ctx: { container: { start(o: object): void } }) { ctx.container.start({}); }",
      "",
    ].join("\n");
    const hostWith = (extra: string) => HOST_SRC + extra + "\n";

    it("connect-host.ts keeps the full V8 rule: a DurableObject name there is reported", () => {
      expect(scan({ [CH]: hostWith("import { DurableObject } from 'cloudflare:workers';") })).toEqual([`${CH}:4`]);
      expect(scan({ [CH]: hostWith("const s: DurableObjectState = x;") })).toEqual([`${CH}:4`]);
    });

    it("storage, an alarm or a snapshot in connect-host.ts is reported", () => {
      for (const extra of [
        "ctx.container.snapshot();",
        "ctx.setAlarm(1);",
        "const { storage } = ctx;",
        "ctx['storage'];",
        "storage.sql.exec('x');",
      ]) {
        expect(scan({ [CH]: hostWith(extra) }), extra).toEqual([`${CH}:4`]);
      }
    });

    it("a sqlite health field and an ordinary array index are not reported in either N1 file", () => {
      expect(scan({ [CH]: HOST_SRC, [CC]: CLASS_SRC + "const parts = ['a']; const p = parts[0]; const sqlite = false;\n" })).toEqual([]);
    });

    it("a \\u escape or a computed member access on ctx in an N1 file is reported", () => {
      for (const [path, base] of [
        [CC, CLASS_SRC],
        [CH, HOST_SRC],
      ] as const) {
        const at = base.split("\n").length;
        for (const extra of [
          "ctx.st\\u006frage.get('k');",
          "const k = '\\u0073torage';",
          "ctx[key];",
          "ctx [key];",
          "ctx?.[key];",
          "ctx ?. [key];",
          "this.ctx[key];",
          "this.ctx [ key ];",
        ]) {
          expect(scan({ [path]: base + extra + "\n" }), `${path}: ${extra}`).toEqual([`${path}:${at}`]);
        }
      }
    });

    it("facets, ctx.exports, serializeAttachment and acceptWebSocket in an N1 file are reported, the export keyword is not", () => {
      for (const [path, base] of [
        [CC, CLASS_SRC],
        [CH, HOST_SRC],
      ] as const) {
        const at = base.split("\n").length;
        for (const extra of [
          "ctx.facets.get('x');",
          "const f = facets;",
          "ctx.exports.Other;",
          "this.ctx . exports;",
          "ws.serializeAttachment({});",
          "ctx.acceptWebSocket(ws);",
        ]) {
          expect(scan({ [path]: base + extra + "\n" }), `${path}: ${extra}`).toEqual([`${path}:${at}`]);
        }
        expect(scan({ [path]: base + "export const x = 1;\nexport { x as y };\n" }), path).toEqual([]);
      }
    });

    it("a computed member on the container handle or on a parenthesised or cast expression, and destroy, signal or monitor on the handle, are reported in an N1 file (R13, R30)", () => {
      for (const [path, base] of [
        [CC, CLASS_SRC],
        [CH, HOST_SRC],
      ] as const) {
        const at = base.split("\n").length;
        for (const extra of [
          'container["snap" + "shotContainer"]();',
          "this.ctx.container[key]();",
          "this.#container [ key ];",
          "container?.[key];",
          "container ?. [key];",
          "container![key];",
          '(ctx as any)["stor" + "age"];',
          "(<any>ctx)[key];",
          "(ctx)?.[key];",
          "(ctx)![key];",
          "f()[key];",
          "container.destroy();",
          "this.ctx.container?.destroy();",
          "container.signal(15);",
          "container!.signal(9);",
          "container . monitor();",
          "this.#container.monitor();",
          "const { destroy } = c;",
          "c.monitor();",
          "c.signal(15);",
          "c?.signal?.(15);",
          "const { signal } = container; signal(15);",
        ]) {
          expect(scan({ [path]: base + extra + "\n" }), `${path}: ${extra}`).toEqual([`${path}:${at}`]);
        }
        // split over lines or by a comment: the line of the access is reported
        for (const split of ["container\n[key];", "(ctx as any)\n  [key];", "container /* x */ [key];", "container //\n.destroy();", "container\n  .signal(15);", "(ctx as any) // x\n['k'];"]) {
          expect(scan({ [path]: base + split + "\n" }), `${path}: ${JSON.stringify(split)}`).toContain(`${path}:${at}`);
        }
      }
    });

    it("an abort signal, a request's signal and a signal parameter are not reported in an N1 file", () => {
      const ok = [
        "const controller = new AbortController(); controller.abort();",
        "fetchIt(new Request('http://c/', { signal: controller.signal }));",
        "if (request.signal.aborted) controller.abort();",
        "request.signal.addEventListener('abort', onAbort, { once: true });",
        "async function limited(fn: (signal: AbortSignal) => Promise<void>) { await fn(controller.signal); }",
        "function forward(request: Request, signal: AbortSignal = request.signal) { return signal; }",
        "const containerSignal = 1; const destroyed = false; const monitoring = 2;",
        "export function g(x: number) { return (x + 1) * 2; }",
      ].join("\n");
      expect(scan({ [CH]: HOST_SRC + ok + "\n", [CC]: CLASS_SRC + ok + "\n" })).toEqual([]);
    });

    it("words that only contain those letters are not reported in connect-container.ts", () => {
      expect(scan({ [CC]: CLASS_SRC + "const mysqlish = 1; const alarmed = 2; const snapshotter = 3; const restorage = 4;\n" })).toEqual([]);
    });
  });
});
