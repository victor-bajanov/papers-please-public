// SPDX-License-Identifier: BUSL-1.1
// G9: `console` is named only in packages/approval/src/audit/log-line.ts,
// across packages/approval/src and apps/approvals/src (the bare word, so
// aliasing such as `const c = console` is caught; comments can avoid it).
// Limit: a computed name (`globalThis["con" + "sole"]`) is not seen.
import { describe, expect, it } from "vitest";
import { REPO_ROOT, withFixture } from "./fixture";
import { findConsoleViolations } from "./scanners";

describe("console discipline (G9)", () => {
  it("a planted console call outside src/audit/log-line.ts is reported", () => {
    const found = withFixture(
      {
        "packages/approval/src/audit/log-line.ts": "console.log('AUDIT ' + x);\n",
        "packages/approval/src/site/leak.ts": "export function f(x: unknown) { console.error(x); }\n",
        "packages/approval/src/user/leak2.ts": "const c = console ['warn'];\n",
        "packages/approval/src/user/fine.ts": "const consoleish = 1; const myconsole = 2;\n",
        "packages/approval/src/user/alias.ts": "const c = console; c.log(x);\n",
        "packages/approval/src/user/destructure.ts": "const { log } = console;\n",
        "packages/approval/src/user/global.ts": "globalThis['console'].log(x);\n",
        "packages/approval/test/user/t.test.ts": "console.log('tests may log');\n",
        "apps/approvals/src/index.ts": "console.log(env.APPROVAL_STATE_KEY);\n",
        "apps/approvals/test/x.test.ts": "console.log('tests may log');\n",
      },
      (root) => findConsoleViolations(root),
    );
    expect(found.sort()).toEqual(
      [
        "apps/approvals/src/index.ts",
        "packages/approval/src/site/leak.ts",
        "packages/approval/src/user/alias.ts",
        "packages/approval/src/user/destructure.ts",
        "packages/approval/src/user/global.ts",
        "packages/approval/src/user/leak2.ts",
      ].sort(),
    );
  });

  it("packages/approval/src and apps/approvals/src name console only in src/audit/log-line.ts", () => {
    expect(findConsoleViolations(REPO_ROOT)).toEqual([]);
  });
});
