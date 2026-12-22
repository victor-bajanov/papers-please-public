// SPDX-License-Identifier: BUSL-1.1
// G10: every source file carries an SPDX header (Apache-2.0 in packages/contract, BUSL-1.1 elsewhere; MPL-2.0 for
// the one data file derived from the public-suffix list, packages/approval/src/psl/rules.generated.ts, RS-02).
import { describe, expect, it } from "vitest";
import { REPO_ROOT, withFixture } from "./fixture";
import { findSpdxViolations } from "./scanners";

describe("SPDX headers (G10)", () => {
  it("a planted file without a header, or with the wrong licence, is reported", () => {
    const found = withFixture(
      {
        "packages/approval/src/ok.ts": "// SPDX-License-Identifier: BUSL-1.1\nexport {};\n",
        "packages/approval/src/missing.ts": "export const x = 1;\n",
        "packages/approval/src/late.ts": "// hello\n// SPDX-License-Identifier: BUSL-1.1\n",
        "packages/contract/src/wrong.ts": "// SPDX-License-Identifier: BUSL-1.1\nexport {};\n",
        "packages/contract/src/ok.ts": "// SPDX-License-Identifier: Apache-2.0\nexport {};\n",
        "packages/approval/test/missing.test.ts": "export {};\n",
        "apps/approvals/src/missing.ts": "export {};\n",
        "apps/approvals/test/missing.node.test.ts": "export {};\n",
        "scripts/upgrade/ok.sh": "#!/usr/bin/env bash\n# SPDX-License-Identifier: BUSL-1.1\nset -euo pipefail\n",
        "scripts/upgrade/missing.sh": "#!/usr/bin/env bash\nset -euo pipefail\n",
        "scripts/missing.mjs": "export {};\n",
        "packages/approval/src/node_modules/dep/index.js": "module.exports = 1;\n",
        "packages/approval/src/data.json": "{}\n",
        "packages/approval/src/psl/rules.generated.ts": "// SPDX-License-Identifier: MPL-2.0\nexport {};\n",
        "packages/approval/src/psl/index.ts": "// SPDX-License-Identifier: MPL-2.0\nexport {};\n",
        "packages/approval/src/other/rules.generated.ts": "// SPDX-License-Identifier: MPL-2.0\nexport {};\n",
      },
      (root) => findSpdxViolations(root),
    );
    expect(found.sort()).toEqual(
      [
        "apps/approvals/src/missing.ts",
        "apps/approvals/test/missing.node.test.ts",
        "packages/approval/src/late.ts",
        "packages/approval/src/missing.ts",
        "packages/approval/src/other/rules.generated.ts",
        "packages/approval/src/psl/index.ts",
        "packages/approval/test/missing.test.ts",
        "packages/contract/src/wrong.ts",
        "scripts/missing.mjs",
        "scripts/upgrade/missing.sh",
      ].sort(),
    );
  });

  it("the public-suffix rules file alone carries MPL-2.0; BUSL-1.1 there is reported", () => {
    const found = withFixture(
      { "packages/approval/src/psl/rules.generated.ts": "// SPDX-License-Identifier: BUSL-1.1\nexport {};\n" },
      (root) => findSpdxViolations(root),
    );
    expect(found).toEqual(["packages/approval/src/psl/rules.generated.ts"]);
  });

  it("every source file in the repository carries its SPDX header", () => {
    expect(findSpdxViolations(REPO_ROOT)).toEqual([]);
  });
});
