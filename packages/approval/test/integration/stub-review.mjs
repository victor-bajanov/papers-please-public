// SPDX-License-Identifier: BUSL-1.1
// Test-only stub of the script review Worker (script-review plan SR-D16,
// SR-D25; card S3). Dependency-free; never deployed; no model is called.
// The approvals Worker reaches it over a real service binding (`REVIEW`, the
// `ReviewApi` entrypoint) exactly as it will reach the review Worker.
//
// It answers by a marker in the stated intent, so a test chooses the result:
//   "[incomplete]" → reviewed, incomplete, one undisclosed-action reason
//   "[dangerous]"  → reviewed, matches, dangerous, a persistence reason
//   "[unused-secret]" → reviewed, matches, not dangerous, one unused-secret note (the amber caution box)
//   "[malformed]"  → a result outside the contract (the caller must map it to malformed)
//   "[budget]"     → not-reviewed / budget (a why only the UserDO may give: malformed)
//   "[throw]"      → the call throws (the caller must map it to unavailable)
//   anything else  → reviewed, matches, not dangerous
// The model id is a made-up test value.
import { WorkerEntrypoint } from "cloudflare:workers";

const BASE = {
  status: "reviewed",
  description: "Deletes the one message named in the request.",
  accuracy: "matches",
  dangerous: false,
  reasons: [],
  remoteSeen: [],
  model: "test-model",
  promptVersion: "rv1",
  cacheHit: false,
};

export class ReviewApi extends WorkerEntrypoint {
  async review(input) {
    const intent = typeof input?.intent === "string" ? input.intent : "";
    if (intent.includes("[throw]")) throw new Error("stub review failure");
    if (intent.includes("[incomplete]")) return { ...BASE, accuracy: "incomplete", reasons: [{ code: "undisclosed-action", text: "It also forwards the message." }] };
    if (intent.includes("[dangerous]")) return { ...BASE, dangerous: true, reasons: [{ code: "persistence", text: "It installs a login item." }] };
    if (intent.includes("[unused-secret]")) return { ...BASE, reasons: [{ code: "unused-secret", text: "It gets a secret it never reads." }] };
    if (intent.includes("[malformed]")) return { ...BASE, accuracy: "maybe" };
    if (intent.includes("[budget]")) return { status: "not-reviewed", why: "budget" };
    return { ...BASE };
  }
}

export default {
  async fetch() {
    return new Response("stub review", { status: 404 });
  },
};
