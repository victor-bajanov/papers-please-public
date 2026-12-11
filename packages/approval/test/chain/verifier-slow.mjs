// SPDX-License-Identifier: BUSL-1.1
// Test-only slow verifier (P4B-15): a GrantVerifierApi entrypoint that
// forwards to the approvals Worker's real entrypoint (UPSTREAM, a service
// binding with the vault's VERIFIER props). `checkDeviceRequest`, the device
// route's pre-check before it waits for Connect (C6), passes straight through
// with no hold. `verifyDeviceRelease` lets the real verifier verify and burn
// the grant, then holds the answer past the vault Worker's 2 000 ms verifier
// bound before returning it, so only the full verify's answer is late. It
// models an answer lost after the owner's transaction (D27). Dependency-free
// (`cloudflare:workers` is the runtime's own module). It logs nothing.
import { WorkerEntrypoint } from "cloudflare:workers";

/** Past the vault's VERIFY_TIMEOUT_MS (packages/vault/src/device/release-route.ts). */
const HOLD_MS = 2500;

export class GrantVerifierApi extends WorkerEntrypoint {
  async checkDeviceRequest(args) {
    return this.env.UPSTREAM.checkDeviceRequest(args);
  }

  async verifyDeviceRelease(args) {
    const answer = await this.env.UPSTREAM.verifyDeviceRelease(args);
    await new Promise((resolve) => setTimeout(resolve, HOLD_MS));
    return answer;
  }
}

export default {
  async fetch() {
    return new Response(null, { status: 404 });
  },
};
