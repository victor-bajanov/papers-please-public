// SPDX-License-Identifier: BUSL-1.1
import { defineConfig } from "vitest/config";

// Node-side tests: the wrangler config and the bundle build (no deploy).
export default defineConfig({ test: { include: ["test/**/*.node.test.ts"], testTimeout: 120_000 } });
