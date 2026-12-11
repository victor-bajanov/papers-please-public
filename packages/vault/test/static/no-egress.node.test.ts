// SPDX-License-Identifier: BUSL-1.1
// V9 "no free egress", beyond fetch: the vault Worker's shipped code
// (packages/vault/src, apps/vault/src, packages/contract/src) opens no socket, WebSocket or other
// outbound channel. Parsed with the TypeScript parser; reported:
// - the module specifier "cloudflare:sockets" (import, export, require or a
//   literal dynamic import) and Node network modules (net, tls, http, https,
//   http2, dgram, child_process, with or without node:)
// - the identifiers WebSocket, WebSocketPair, XMLHttpRequest, EventSource,
//   navigator and sendBeacon, except as a property name being defined
// - `import(x)` whose argument is not a string literal
// - a file the parser reports syntax errors in
// Limit: a module name assembled at run time and passed to something other
// than import() is not seen; review covers it.
import { describe, expect, it } from "vitest";
import { REPO_ROOT, SHIPPED_ROOT_STUBS, withFixture } from "./fixture";
import { findEgressViolations, VAULT_SHIPPED_DIRS, VAULT_SHIPPED_DIRS_NOW } from "./scanners";

const scan = (files: Record<string, string>) => withFixture({ ...SHIPPED_ROOT_STUBS, ...files }, (root) => findEgressViolations(root, VAULT_SHIPPED_DIRS));

describe("no other egress (V9)", () => {
  it("planted sockets, WebSockets, XHR, EventSource, sendBeacon and non-literal import() are reported", () => {
    const found = scan({
      "packages/vault/src/a.ts": "import { connect } from 'cloudflare:sockets';\nconnect('evil.example:443');\n",
      "packages/vault/src/b.ts": "const ws = new WebSocket('wss://evil.example');\n",
      "packages/vault/src/c.ts": "const x = new XMLHttpRequest();\nconst e = new EventSource(u);\n",
      "packages/vault/src/d.ts": "navigator.sendBeacon(u, body);\n",
      "packages/vault/src/e.ts": "const m = await import(name);\nconst n = await import('cloudflare:' + 'sockets');\n",
      "packages/vault/src/f.ts": "const s = require(\"cloudflare:sockets\");\nexport * from 'cloudflare:sockets';\n",
      "packages/vault/src/g.ts": "import net from 'node:net';\nimport * as tls from 'tls';\nconst p = await import('node:http');\n",
      "packages/vault/src/h.ts": "const [client, server] = Object.values(new WebSocketPair());\n",
      "packages/vault/src/i.ts": "const { sendBeacon } = nav;\n",
      "packages/vault/src/bad.ts": "const = ;\n",
      "apps/vault/src/index.ts": "import { connect } from \"cloudflare:sockets\";\n",
    });
    expect(found).toEqual([
      "apps/vault/src/index.ts:1",
      "packages/vault/src/a.ts:1",
      "packages/vault/src/b.ts:1",
      "packages/vault/src/bad.ts:0 (unparseable)",
      "packages/vault/src/c.ts:1",
      "packages/vault/src/c.ts:2",
      "packages/vault/src/d.ts:1",
      "packages/vault/src/e.ts:1",
      "packages/vault/src/e.ts:2",
      "packages/vault/src/f.ts:1",
      "packages/vault/src/f.ts:2",
      "packages/vault/src/g.ts:1",
      "packages/vault/src/g.ts:2",
      "packages/vault/src/g.ts:3",
      "packages/vault/src/h.ts:1",
      "packages/vault/src/i.ts:1",
    ]);
  });

  it("literal imports, member names and strings that mention them are not reported", () => {
    const fine = [
      "import { WorkerEntrypoint } from 'cloudflare:workers';",
      "import type { VaultProvider } from '@papers-please/contract';",
      "const m = await import('./adapters/registry');",
      "// no WebSocket, no cloudflare:sockets",
      "const msg = 'WebSocket and navigator are banned';",
      "const o = { navigator: 1, WebSocket: 2 };",
      "const v = o.navigator + o.WebSocket;",
      "export function connect() { return 1; }",
      "",
    ].join("\n");
    expect(scan({ "packages/vault/src/fine.ts": fine })).toEqual([]);
  });

  it("packages/vault/src and apps/vault/src open no other egress", () => {
    expect(findEgressViolations(REPO_ROOT, VAULT_SHIPPED_DIRS_NOW)).toEqual([]);
  });
});
