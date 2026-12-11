// SPDX-License-Identifier: Apache-2.0
import { defineConfig } from "vitest/config";

// The contract is plain TypeScript with no runtime dependencies: its tests run in Node.
export default defineConfig({
  test: {
    include: ["test/**/*.test.ts"],
    typecheck: { enabled: false },
  },
});
