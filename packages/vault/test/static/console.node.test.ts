// SPDX-License-Identifier: BUSL-1.1
// V2: in everything the vault Worker ships (packages/vault/src,
// apps/vault/src and packages/contract/src), `console` is named only in
// packages/vault/src/audit/log-line.ts (the bare word, so aliasing such as
// `const c = console` is caught), `reportError` (which also reaches Workers
// Logs with the error text) is named nowhere, and no shipped file passes a Request, Headers or Response (or a
// request/response/headers-named value) to JSON.stringify.
// Limits: grep scanners. A computed name (`globalThis["con" + "sole"]`) or a
// request object renamed to something neutral before stringifying is not
// seen; review covers them.
import { describe, expect, it } from "vitest";
import { REPO_ROOT, SHIPPED_ROOT_STUBS, withFixture } from "./fixture";
import { findConsoleViolations, findStringifiedRequestViolations, VAULT_SHIPPED_DIRS, VAULT_SHIPPED_DIRS_NOW } from "./scanners";

describe("console discipline (V2)", () => {
  it("a planted console use outside src/audit/log-line.ts is reported", () => {
    const found = withFixture(
      {
        ...SHIPPED_ROOT_STUBS,
        "packages/vault/src/audit/log-line.ts": "console.log('AUDIT ' + x);\n",
        "packages/vault/src/consumer/leak.ts": "export function f(x: unknown) { console.error(x); }\n",
        "packages/vault/src/adapters/x/alias.ts": "const c = console; c.log(token);\n",
        "packages/vault/src/util/destructure.ts": "const { log } = console;\n",
        "packages/vault/src/util/global.ts": "globalThis['console'].log(x);\n",
        "packages/vault/src/util/fine.ts": "const consoleish = 1; const myconsole = 2; const reportErrors = 3;\n",
        "packages/vault/src/util/report.ts": "reportError(err);\n",
        "packages/vault/test/consumer/t.test.ts": "console.log('tests may log');\n",
        "packages/approval/src/x.ts": "console.log('another package');\n",
        "apps/vault/src/leak.ts": "console.log(env);\n",
        "apps/vault/test/x.test.ts": "console.log('tests may log');\n",
      },
      (root) => findConsoleViolations(root, VAULT_SHIPPED_DIRS),
    );
    expect(found).toEqual([
      "apps/vault/src/leak.ts",
      "packages/vault/src/adapters/x/alias.ts",
      "packages/vault/src/consumer/leak.ts",
      "packages/vault/src/util/destructure.ts",
      "packages/vault/src/util/global.ts",
      "packages/vault/src/util/report.ts",
    ]);
  });

  it("planted JSON.stringify of a Request, Headers or Response is reported, also in log-line.ts", () => {
    const found = withFixture(
      {
        ...SHIPPED_ROOT_STUBS,
        "packages/vault/src/audit/log-line.ts": "const s = JSON.stringify(request);\n",
        "packages/vault/src/a.ts": "JSON.stringify({ h: res.headers });\n",
        "packages/vault/src/b.ts": "const x = JSON.stringify(\n  resp,\n);\n",
        "packages/vault/src/c.ts": "JSON.stringify(Object.fromEntries(new Headers(init)));\n",
        "packages/vault/src/d.ts": "JSON . stringify ( req )\n",
        "packages/vault/src/e.ts": "JSON.stringify(response.clone());\n",
        "packages/vault/src/fine.ts": "JSON.stringify({ code, count });\nJSON.stringify(entry.ref); const request = 1;\nJSON.stringify(requestDigest);\n",
        "packages/vault/test/x.test.ts": "JSON.stringify(request);\n",
        "apps/vault/src/s.mjs": "JSON.stringify({ headers: req.headers });\n",
      },
      (root) => findStringifiedRequestViolations(root, VAULT_SHIPPED_DIRS),
    );
    expect(found).toEqual([
      "apps/vault/src/s.mjs:1",
      "packages/vault/src/a.ts:1",
      "packages/vault/src/audit/log-line.ts:1",
      "packages/vault/src/b.ts:1",
      "packages/vault/src/c.ts:1",
      "packages/vault/src/d.ts:1",
      "packages/vault/src/e.ts:1",
    ]);
  });

  it("the vault Worker's shipped code names console only in src/audit/log-line.ts", () => {
    expect(findConsoleViolations(REPO_ROOT, VAULT_SHIPPED_DIRS_NOW)).toEqual([]);
  });

  it("the vault Worker's shipped code never stringifies a Request, Headers or Response", () => {
    expect(findStringifiedRequestViolations(REPO_ROOT, VAULT_SHIPPED_DIRS_NOW)).toEqual([]);
  });
});
