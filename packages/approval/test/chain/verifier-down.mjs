// SPDX-License-Identifier: BUSL-1.1
// Test-only verifier that is down (P3-11): a GrantVerifierApi entrypoint
// whose every call throws, standing in for an approvals Worker that cannot
// answer. The vault Worker bound to it must release nothing. Dependency-free
// (`cloudflare:workers` is the runtime's own module). It logs nothing.
import { WorkerEntrypoint } from "cloudflare:workers";

export class GrantVerifierApi extends WorkerEntrypoint {
  async verifyForRelease() {
    throw new Error("verifier down");
  }
}

export default {
  async fetch() {
    return new Response(null, { status: 404 });
  },
};
