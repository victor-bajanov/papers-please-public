// SPDX-License-Identifier: BUSL-1.1
/** The approval site (§2.3 `/`, `/r/*`; §5.3, §5.4; P1–P3, P8, Y1–Y3, Y9, I1, I2; G6, G7, G12). */
import { describe, expect, it } from "vitest";
import { BRAND_HEADER } from "../../../src/site/pages/layout";
import { DEFAULT_POLICY } from "../../../src/tenant/policy";
import {
  APPROVAL_CSRF,
  APPROVAL_ROUTES,
  approvalApprove,
  approvalBegin,
  approvalDecline,
  approvalPage,
  homePage,
} from "../../../src/site/routes/approvals";
import { CONTENT_SECURITY_POLICY } from "../../../src/site/headers";
import { APP_CSS } from "../../../src/site/assets/app-css";
import { createApproval } from "../../../src/user/create-service";
import { getForOwner, toView, type StoredApproval } from "../../../src/user/approvals";
import { insertDevice } from "../../../src/user/devices";
import type { ContextState, ScriptState } from "../../../src/device/states";
import { scriptStateOf } from "../../../src/device/binding-state";
import type { CreateApprovalInput } from "../../../src/user/create-service";
import {
  b64urlEncode,
  buildDeviceDisplay,
  deviceIdOf,
  PP_CAPABILITY,
  PP_DEPLOYMENT,
  PP_PROVIDER,
  PP_TARGET_KIND,
  requestDigestHex,
  sessionRefOf,
  SITE_TARGET_KIND,
  validateBinding,
} from "@papers-please/contract";
import { renderApprovalPage } from "../../../src/site/pages/approval-page";
import { redeem, writeGrant } from "../../../src/user/grants";
import { list as listCredentials } from "../../../src/user/credentials";
import { SUSPENDED_PAYLOAD_TITLE } from "../../../src/push/webpush";
import { decryptJson } from "../../support/push-receiver";
import type { SoftAuthenticator } from "../../support/softauth";
import { APPROVER, makeInput, seedSubscriptions, type InputOverrides } from "../../user/approval-fixtures";
import { devicePending, enrolSoftPasskey, GIT_CLEAN_CONTEXT, identity, ISSUER, policyDoc, policyWith, seedRow, World } from "./approvals-support";
import { approvalChallenge } from "../../../src/passkeys/challenge";
import { ensureUserSchema } from "../../../src/storage/migrate";
import { completeReviewInTx, insertReviewInTx, purgeReviewContent, type ReviewOutcome } from "../../../src/user/review-store";
import { closest, parsePage, select, textOf } from "../page-dom";
import { deleteAllSubscriptions } from "../../../src/user/subscriptions";
import { NO_SUBSCRIPTION_LINE, noSubscriptionPrompt } from "../../../src/site/pages/approval-blocks";

const ALICE = identity("alice");
const BOB = identity("bob");
const UNKNOWN_ID = "QUJDREVGR0hJSktMTU5PUA";

interface Setup {
  w: World;
  aliceId: string;
  auth: SoftAuthenticator;
}

async function setup(o: { backupEligible?: boolean } = {}): Promise<Setup> {
  const w = new World();
  const aliceId = await w.addUser(ALICE);
  const auth = await w.inUser(aliceId, async (s) => {
    const a = await enrolSoftPasskey(s, w.config.host, o);
    await seedSubscriptions(s, 1);
    return a;
  });
  return { w, aliceId, auth };
}

async function pendingFor(w: World, userId: string, o: InputOverrides & { category?: string } = {}): Promise<string> {
  return w.inUser(userId, async (s) => {
    const input = await makeInput({ targetValue: `t-${Math.random()}`, approver: { ...APPROVER, userId }, ...o });
    if (o.category !== undefined) input.request.category = o.category;
    const r = await createApproval(s, input, { fetch: w.deps.push.fetch, auditPort: w.deps.port });
    if (r.status !== "pending") throw new Error(r.status);
    return r.approvalId;
  });
}

async function page(w: World, id: typeof ALICE, approvalId: string, query = ""): Promise<Response> {
  const path = `/r/${approvalId}`;
  return approvalPage(w.get(path + query), await w.ctx(id, path + query));
}

async function postAs(w: World, id: typeof ALICE, approvalId: string, step: "begin" | "approve" | "decline", body: Record<string, unknown> = {}) {
  const path = `/r/${approvalId}/${step}`;
  const csrf = await w.csrf(id, APPROVAL_CSRF[step], approvalId);
  const handler = { begin: approvalBegin, approve: approvalApprove, decline: approvalDecline }[step];
  return handler(w.post(path, { csrf, ...body }), await w.ctx(id, path));
}

/** begin, sign the returned challenge, post approve. */
async function passkeyApprove(w: World, id: typeof ALICE, approvalId: string, auth: SoftAuthenticator) {
  const b = await postAs(w, id, approvalId, "begin");
  expect(b.status).toBe(200);
  const { nonce, options } = (await b.json()) as { nonce: string; options: { challenge: string; allowCredentials: unknown[] } };
  const response = await auth.assert({ challenge: options.challenge, origin: w.origin, uv: true });
  const res = await postAs(w, id, approvalId, "approve", { nonce, response });
  return { res, nonce, response, options };
}

const stateOf = (w: World, userId: string, approvalId: string) => w.inUser(userId, (s) => getForOwner(s, approvalId)?.state);

describe("approval site routes", () => {
  it("user B's GET of A's approval id is the same 404 body as an unknown id (I1)", async () => {
    const { w, aliceId } = await setup();
    await w.addUser(BOB);
    const id = await pendingFor(w, aliceId);
    const mine = await page(w, ALICE, id);
    expect(mine.status).toBe(200);
    const theirs = await page(w, BOB, id);
    const unknown = await page(w, BOB, UNKNOWN_ID);
    const malformed = await approvalPage(w.get("/r/not-an-id"), await w.ctx(BOB, "/r/not-an-id"));
    expect(theirs.status).toBe(404);
    expect(unknown.status).toBe(404);
    expect(malformed.status).toBe(404);
    const body = await theirs.text();
    expect(await unknown.text()).toBe(body);
    expect(await malformed.text()).toBe(body);
  });

  it("query parameters change nothing in the rendered bytes (P1)", async () => {
    const { w, aliceId } = await setup();
    const id = await pendingFor(w, aliceId);
    const plain = await (await page(w, ALICE, id)).text();
    const queried = await (await page(w, ALICE, id, "?tier=1&action=%3Cscript%3E&headline=Approved&csrf=x")).text();
    expect(queried).toBe(plain);
  });

  it("HTML, bidi and newline forgeries in headline, items, facts and reason render inert (P2)", async () => {
    const { w, aliceId } = await setup();
    const forged = await w.inUser(aliceId, (s) =>
      seedRow(s, {
        action: "Approve <b>nothing</b>",
        display: {
          headline: "<script>alert(1)</script>\u202Eevil",
          items: ["one\nTier: 1", "<img src=x onerror=alert(1)>"],
          facts: { "<i>Label</i>": '"><svg onload=alert(1)>', Count: 3, "Line\u2028Break": true },
          requestLine: "DELETE /x\r\nApproved: yes",
          query: "a=<b>",
          attachments: "file\u200B.pdf",
        },
        reason: '</section><script>alert("r")</script>\u2067hidden\u2069',
        clientLabel: '"><iframe src=//evil>',
      }),
    );
    const res = await page(w, ALICE, forged.approvalId);
    expect(res.status).toBe(200);
    const html = await res.text();
    expect(html.replace(BRAND_HEADER, "")).not.toMatch(/<script>alert|<img|<svg|<iframe|<i>Label|<b>nothing/);
    expect(html).not.toMatch(/[\u202E\u2028\u2067\u2069\u200B\r]/);
    expect(html).toContain("&lt;script&gt;alert(1)&lt;/script&gt;");
    expect(html).toContain("Approve &lt;b&gt;nothing&lt;/b&gt;");
    // fact values are quoted literals; a number stays a bare literal
    expect(html).toContain("&quot;\\&quot;&gt;&lt;svg onload=alert(1)&gt;&quot;");
    expect(html).toMatch(/<dt><bdi data-field="fact-label">Count<\/bdi><\/dt><dd class="literal" data-field="fact-value">3<\/dd>/);
    // the only script on the page is the first-party asset
    expect(html.match(/<script/g)).toHaveLength(1);
    expect(html).toContain('<script src="/assets/approve.js" defer></script>');
  });

  it("right-to-left letters cannot reorder literals or neighbouring fields on screen (P-C)", async () => {
    const { w, aliceId } = await setup();
    const row = await w.inUser(aliceId, (s) =>
      seedRow(s, {
        display: { headline: "\u05D0\u05D1 headline 1, 2", items: ["\u05D2 item 3, 4"], facts: { Amount: "\u05D0\u05D1 100, 5" }, requestLine: "POST /\u05D0 9" },
        reason: "\u05D3 reason 7, 8",
        targetValue: "\u05D4 target 6",
      }),
    );
    const html = await (await page(w, ALICE, row.approvalId)).text();
    // literals render in logical order (the rule is on .literal), free text is isolated
    expect(html).toContain('<dd class="literal" data-field="fact-value">&quot;\u05D0\u05D1 100, 5&quot;</dd>');
    // a line that is not q tokens is one literal token, in logical order
    expect(html).toContain('<div class="line literal" data-field="command"><span class="tok">POST /\u05D0 9</span></div>');
    expect(html).toContain('<span class="literal" data-field="target">&quot;\u05D4 target 6&quot;</span>');
    expect(html).toContain('<p class="headline"><bdi data-field="headline">\u05D0\u05D1 headline 1, 2</bdi></p>');
    expect(html).toContain('<li><bdi data-field="item">\u05D2 item 3, 4</bdi></li>');
    // the stated reason is a quoted claim in the review box (card UI): a literal, in logical order
    expect(html).toContain('<p><bdi><span class="literal" data-field="reason">&quot;\u05D3 reason 7, 8&quot;</span></bdi></p>');
    expect(html).toMatch(/<h1><bdi data-field="action">[^<]*<\/bdi><\/h1>/);
    const literalRule = /\.literal \{[^}]*\}/.exec(APP_CSS)?.[0] ?? "";
    expect(literalRule).toContain("direction: ltr;");
    expect(literalRule).toContain("unicode-bidi: bidi-override;");
    expect(APP_CSS).toMatch(/bdi \{[^}]*unicode-bidi: isolate;/);
    expect(APP_CSS).toMatch(/h2 \{[^}]*overflow-wrap: break-word;/);
  });

  it("user B's begin, approve and decline of A's approval id are the same 404 as an unknown id; A's stays pending (G6)", async () => {
    const { w, aliceId } = await setup();
    await w.addUser(BOB);
    for (const tier of [1, 2] as const) {
      const id = await pendingFor(w, aliceId, { tier });
      for (const step of ["begin", "approve", "decline"] as const) {
        const theirs = await postAs(w, BOB, id, step, { nonce: "A".repeat(43), response: { id: "x" } });
        const unknown = await postAs(w, BOB, UNKNOWN_ID, step, { nonce: "A".repeat(43), response: { id: "x" } });
        expect(theirs.status).toBe(404);
        expect(unknown.status).toBe(404);
        expect(await theirs.text()).toBe(await unknown.text());
      }
      expect(await stateOf(w, aliceId, id)).toBe("pending");
    }
  });

  it("the reason is inside the labelled grey review box only (card UI, spec §2.3)", async () => {
    const { w, aliceId } = await setup();
    const row = await w.inUser(aliceId, (s) => seedRow(s, { reason: "Because zebra-reason-7 said so" }));
    const html = await (await page(w, ALICE, row.approvalId)).text();
    expect(html.split("zebra-reason-7")).toHaveLength(2);
    const box = html.match(/<section class="review review-grey" id="review" data-review="out-of-scope">([\s\S]*?)<\/section>/);
    expect(box?.[1]).toContain('<h2 class="block-label">Agent says (not checked)</h2>');
    expect(box?.[1]).toContain("zebra-reason-7");
    // §2.3 order: heading first, the box directly under the action, before the request and the details
    expect(html.indexOf("<h1>")).toBeLessThan(html.indexOf('<section class="review'));
    expect(html.indexOf('<section class="review')).toBeLessThan(html.indexOf("Delete one message"));
    expect(html.indexOf('<section class="review')).toBeLessThan(html.indexOf('<details class="more">'));
  });

  it("'What approving grants' states the approval's own once-grant life (item 107)", async () => {
    const { w, aliceId } = await setup();
    const shown = async (policy: Record<string, unknown>) => {
      const row = await w.inUser(aliceId, (s) => seedRow(s, { policy: { limits: { ...DEFAULT_POLICY.limits }, ...policy } }));
      return (await (await page(w, ALICE, row.approvalId)).text()).match(/<p class="grants">([^<]*)<\/p>/)?.[1];
    };
    expect(await shown({ onceGrantSeconds: 120 })).toBe("One use of exactly this request, within 2 minutes of approval.");
    expect(await shown({ onceGrantSeconds: 90 })).toBe("One use of exactly this request, within 90 seconds of approval.");
    expect(await shown({ onceGrantSeconds: 60 })).toBe("One use of exactly this request, within 1 minute of approval.");
    // an approval created before item 107: the 5-minute default it will get
    expect(await shown({})).toBe("One use of exactly this request, within 5 minutes of approval.");
  });

  it("a release approval states the vault entry, the once life and the release window end (Mythos final I1)", async () => {
    const grants = async (o: InputOverrides) => {
      // a fresh world each time, so the session's create limits never bite
      const { w, aliceId } = await setup();
      const id = await pendingFor(w, aliceId, o);
      const html = await (await page(w, ALICE, id)).text();
      return html.match(/<p class="grants">([\s\S]*?)<\/p>/)?.[1];
    };
    const withVersion = await grants({ release: { ref: "ppdevitem00000000000000001", version: "v-7" }, releaseWindowSeconds: 600, onceGrantSeconds: 120 });
    expect(withVersion).toBe(
      "Approving releases the vault entry ppdevitem00000000000000001, version v-7, to gmail-test. " +
        "One use of exactly this request, within 2 minutes of approval. " +
        "The release is allowed until 10 minutes after approval.",
    );
    const noVersion = await grants({ release: { ref: "ppdevitem00000000000000002" }, releaseWindowSeconds: 900 });
    expect(noVersion).toBe(
      "Approving releases the vault entry ppdevitem00000000000000002 to gmail-test. " +
        "One use of exactly this request, within 5 minutes of approval. " +
        "The release is allowed until 15 minutes after approval.",
    );
    // a reusable release grant is limited by its reuse time, which the existing text states
    expect(await grants({ release: { ref: "ppdevitem00000000000000003" }, grant: { reuseSeconds: 3600 } })).toBe(
      "Approving releases the vault entry ppdevitem00000000000000003 to gmail-test. Reusable for 60 minutes for this target in this session.",
    );
    // a plain approval is unchanged
    expect(await grants({})).toBe("One use of exactly this request, within 5 minutes of approval.");
  });

  it("the release text is escaped (Mythos final I1)", async () => {
    const { w, aliceId } = await setup();
    const row = await w.inUser(aliceId, (s) => seedRow(s));
    const view = { ...toView({ ...row, release: { releaseRef: "e".repeat(64), windowMs: 600_000 }, releaseEntry: { ref: '<img src=x onerror="a">&', version: "<b>v</b>" } }), deployment: "<i>dep</i>" };
    const html = renderApprovalPage({ tenantName: "acme", record: view, csrf: null });
    // the only image is the layout's fixed brand header
    expect(html.replace(BRAND_HEADER, "")).not.toContain("<img");
    expect(html).not.toContain("<b>v</b>");
    expect(html).not.toContain("<i>dep</i>");
    expect(html).toContain("Approving releases the vault entry &lt;img src=x onerror=&quot;a&quot;&gt;&amp;, version &lt;b&gt;v&lt;/b&gt;, to &lt;i&gt;dep&lt;/i&gt;.");
  });

  it("approve and decline without CSRF, with a cross-site Origin, without Sec-Fetch-Site, or as GET are refused (P3)", async () => {
    const { w, aliceId } = await setup();
    const id = await pendingFor(w, aliceId, { tier: 1 });
    for (const step of ["approve", "decline", "begin"] as const) {
      const path = `/r/${id}/${step}`;
      const handler = { begin: approvalBegin, approve: approvalApprove, decline: approvalDecline }[step];
      const csrf = await w.csrf(ALICE, APPROVAL_CSRF[step], id);
      const ctx = await w.ctx(ALICE, path);
      expect((await handler(w.post(path, {}), ctx)).status).toBe(403);
      expect((await handler(w.post(path, { csrf: "A".repeat(43) }), ctx)).status).toBe(403);
      expect((await handler(w.post(path, { csrf }, { Origin: "https://evil.example" }), ctx)).status).toBe(403);
      expect((await handler(w.post(path, { csrf }, { "Sec-Fetch-Site": "cross-site" }), ctx)).status).toBe(403);
      expect((await handler(w.post(path, { csrf }, { "Sec-Fetch-Site": null }), ctx)).status).toBe(403);
      expect((await handler(w.post(path, { csrf }, {}, "GET"), ctx)).status).toBe(405);
      // a token for another purpose or another approval does not work either
      const other = step === "approve" ? "decline" : "approve";
      expect((await handler(w.post(path, { csrf: await w.csrf(ALICE, APPROVAL_CSRF[other], id) }), ctx)).status).toBe(403);
      expect((await handler(w.post(path, { csrf: await w.csrf(ALICE, APPROVAL_CSRF[step], UNKNOWN_ID) }), ctx)).status).toBe(403);
    }
    expect(await stateOf(w, aliceId, id)).toBe("pending");
    // every route is a POST except the two pages
    expect(APPROVAL_ROUTES.filter((r) => r.method === "GET").length).toBe(2);
  });

  it("approval pages carry the CSP and frame-ancestors 'none' (P8)", async () => {
    const { w, aliceId } = await setup();
    const id = await pendingFor(w, aliceId);
    for (const res of [await page(w, ALICE, id), await page(w, ALICE, UNKNOWN_ID), await homePage(w.get("/"), await w.ctx(ALICE))]) {
      expect(res.headers.get("Content-Security-Policy")).toBe(CONTENT_SECURITY_POLICY);
      expect(res.headers.get("Content-Security-Policy")).toContain("frame-ancestors 'none'");
      expect(res.headers.get("Cache-Control")).toBe("no-store");
      expect(res.headers.get("Referrer-Policy")).toBe("no-referrer");
      expect(res.headers.get("X-Content-Type-Options")).toBe("nosniff");
    }
    const html = await (await page(w, ALICE, id)).text();
    expect(html).not.toMatch(/https?:\/\/(?!approve-acme\.example\.test)/);
    expect(html).not.toMatch(/ style=|<style|\son[a-z]+=/i);
  });

  it("T1 approve with a verified session approves whatever its age; a future authTime refuses", async () => {
    const { w, aliceId } = await setup();
    const nowS = Math.floor(w.clock.now() / 1000);
    const oldToken = identity("alice", { authTime: nowS - 13 * 3600 }); // D25: iat is token issue time
    const future = identity("alice", { authTime: nowS + 3600 });
    const first = await pendingFor(w, aliceId, { tier: 1 });
    const refused = await postAs(w, future, first, "approve");
    expect(refused.status).toBe(403);
    expect(await refused.text()).toContain("You are not allowed to do that here.");
    expect(await stateOf(w, aliceId, first)).toBe("pending");
    const id = await pendingFor(w, aliceId, { tier: 1 });
    const ok = await postAs(w, oldToken, id, "approve");
    expect(ok.status).toBe(200);
    expect(await ok.text()).toContain("Approved");
    expect(await stateOf(w, aliceId, id)).toBe("approved");
  });

  it("T2 approve with a valid soft assertion approves and the grant redeems", async () => {
    const { w, aliceId, auth } = await setup();
    const id = await pendingFor(w, aliceId, { tier: 2 });
    const { res, options } = await passkeyApprove(w, ALICE, id, auth);
    expect(options.allowCredentials).toEqual([expect.objectContaining({ id: await w.inUser(aliceId, (s) => listCredentials(s)[0]!.credentialId) })]);
    expect(res.status).toBe(200);
    expect(await res.text()).toContain("Approved");
    const rec = await w.inUser(aliceId, (s) => getForOwner(s, id)!);
    const redeemed = await w.user(aliceId).redeemGrant({
      deployment: rec.deployment,
      principal: rec.principal,
      sessionRef: rec.sessionRef,
      capability: rec.capability,
      targetKey: rec.targetKey,
      requestDigest: rec.requestDigest,
      displayDigest: rec.displayDigest,
    });
    expect(redeemed.ok).toBe(true);
  });

  it("T2 approve without an assertion is refused", async () => {
    const { w, aliceId } = await setup();
    const id = await pendingFor(w, aliceId, { tier: 2 });
    expect((await postAs(w, ALICE, id, "approve")).status).toBe(403);
    expect((await postAs(w, ALICE, id, "approve", { nonce: "x", response: "y" })).status).toBe(403);
    expect(await stateOf(w, aliceId, id)).toBe("pending");
  });

  it("replayed assertion refused (Y1)", async () => {
    const { w, aliceId, auth } = await setup();
    const a = await pendingFor(w, aliceId);
    const b = await pendingFor(w, aliceId);
    const first = await passkeyApprove(w, ALICE, a, auth);
    expect(first.res.status).toBe(200);
    const replay = await postAs(w, ALICE, b, "approve", { nonce: first.nonce, response: first.response });
    expect(replay.status).toBe(403);
    expect(await stateOf(w, aliceId, b)).toBe("pending");
    expect(await w.inUser(aliceId, (s) => listCredentials(s)[0]!.suspendedAt)).toBeNull();
  });

  it("assertion over another approval's challenge refused (Y2)", async () => {
    const { w, aliceId, auth } = await setup();
    const a = await pendingFor(w, aliceId);
    const b = await pendingFor(w, aliceId);
    const ba = (await (await postAs(w, ALICE, a, "begin")).json()) as { nonce: string; options: { challenge: string } };
    const overA = await auth.assert({ challenge: ba.options.challenge, origin: w.origin, uv: true });
    // A's nonce and assertion posted to B
    expect((await postAs(w, ALICE, b, "approve", { nonce: ba.nonce, response: overA })).status).toBe(403);
    // B's own nonce with an assertion over A's challenge
    const bb = (await (await postAs(w, ALICE, b, "begin")).json()) as { nonce: string };
    const overA2 = await auth.assert({ challenge: ba.options.challenge, origin: w.origin, uv: true });
    expect((await postAs(w, ALICE, b, "approve", { nonce: bb.nonce, response: overA2 })).status).toBe(403);
    expect(await stateOf(w, aliceId, a)).toBe("pending");
    expect(await stateOf(w, aliceId, b)).toBe("pending");
  });

  it("nonce minted for identity S1 refused under S2 (Y3)", async () => {
    const { w, aliceId, auth } = await setup();
    const s2 = { ...identity("alice-second"), issuer: "https://idp-second.example.test" };
    const linked = await w.tenantDo.addIdentityLink(aliceId, { issuer: s2.issuer, subject: s2.subject }, "admin");
    expect(linked.ok).toBe(true);
    const id = await pendingFor(w, aliceId);
    const b = (await (await postAs(w, ALICE, id, "begin")).json()) as { nonce: string; options: { challenge: string } };
    const response = await auth.assert({ challenge: b.options.challenge, origin: w.origin, uv: true });
    const res = await postAs(w, s2, id, "approve", { nonce: b.nonce, response });
    expect(res.status).toBe(403);
    expect(await stateOf(w, aliceId, id)).toBe("pending");
  });

  it("user B's credential asserting over A's approval refused (I2)", async () => {
    const { w, aliceId } = await setup();
    const bobId = await w.addUser(BOB);
    const bobAuth = await w.inUser(bobId, (s) => enrolSoftPasskey(s, w.config.host));
    const id = await pendingFor(w, aliceId);
    const b = (await (await postAs(w, ALICE, id, "begin")).json()) as { nonce: string; options: { challenge: string } };
    const response = await bobAuth.assert({ challenge: b.options.challenge, origin: w.origin, uv: true });
    expect((await postAs(w, ALICE, id, "approve", { nonce: b.nonce, response })).status).toBe(403);
    // and from Bob's own session the approval is simply not there
    expect((await postAs(w, BOB, id, "approve", { nonce: b.nonce, response })).status).toBe(404);
    expect((await postAs(w, BOB, id, "decline")).status).toBe(404);
    expect(await stateOf(w, aliceId, id)).toBe("pending");
  });

  it("approve after decline → 409 with the decline time (Y9)", async () => {
    const { w, aliceId } = await setup();
    const id = await pendingFor(w, aliceId);
    const declined = await postAs(w, ALICE, id, "decline");
    expect(declined.status).toBe(200);
    expect(await declined.text()).toContain("Declined");
    const decidedAt = new Date(w.clock.now()).toISOString().slice(0, 19).replace("T", " ");
    w.clock.advance(5_000);
    const begin = await postAs(w, ALICE, id, "begin");
    expect(begin.status).toBe(409);
    const res = await postAs(w, ALICE, id, "approve");
    expect(res.status).toBe(409);
    const html = await res.text();
    expect(html).toContain("Declined");
    expect(html).toContain(decidedAt);
    expect(await stateOf(w, aliceId, id)).toBe("denied");
  });

  it("requireDeviceBoundCredential refuses a synced credential for credential_change", async () => {
    const { w, aliceId, auth } = await setup({ backupEligible: true });
    const id = await pendingFor(w, aliceId, { category: "credential_change" });
    // begun before the policy changed: the approve step still checks the asserting credential
    const b = (await (await postAs(w, ALICE, id, "begin")).json()) as { nonce: string; options: { challenge: string } };
    await w.tenantDo.setPolicy({ ...structuredClone(DEFAULT_POLICY), requireDeviceBoundCredential: true }, "admin");
    const response = await auth.assert({ challenge: b.options.challenge, origin: w.origin, uv: true });
    expect((await postAs(w, ALICE, id, "approve", { nonce: b.nonce, response })).status).toBe(403);
    expect(await stateOf(w, aliceId, id)).toBe("pending");
    // with the policy on, begin offers no synced credential
    expect((await postAs(w, ALICE, id, "begin")).status).toBe(409);
    // another category is not affected
    const other = await pendingFor(w, aliceId, { category: "destructive" });
    expect((await passkeyApprove(w, ALICE, other, auth)).res.status).toBe(200);
  });

  it("a counter fault answers 403, audits the suspension and notifies the user and the tenant admins (§5.8, decision 37)", async () => {
    const { w, aliceId, auth } = await setup();
    const carol = identity("carol");
    const carolId = await w.addUser(carol, "tenant_admin");
    await w.inUser(carolId, (s) => seedSubscriptions(s, 1));
    const first = await pendingFor(w, aliceId);
    expect((await passkeyApprove(w, ALICE, first, auth)).res.status).toBe(200);
    const second = await pendingFor(w, aliceId);
    const b = (await (await postAs(w, ALICE, second, "begin")).json()) as { nonce: string; options: { challenge: string } };
    auth.counter = 0;
    const response = await auth.assert({ challenge: b.options.challenge, origin: w.origin, uv: true });
    const before = w.deps.sent.length;
    const res = await postAs(w, ALICE, second, "approve", { nonce: b.nonce, response });
    expect(res.status).toBe(403);
    expect(await stateOf(w, aliceId, second)).toBe("pending");
    const audit = await w.tenantDo.readAudit({ after: 0, limit: 100, redactForAdmin: false });
    expect(audit.rows.map((r) => r.event)).toContain("credential.suspended");
    expect((await w.tenantDo.getUser(aliceId))?.credentialCount).toBe(0);
    const pushes = await Promise.all(w.deps.sent.slice(before).map((_, i) => decryptJson(w.pushRequest(before + i))));
    const titles = pushes.map((p) => (p as { notification: { title: string } }).notification.title).sort();
    expect(titles).toEqual([SUSPENDED_PAYLOAD_TITLE.admin, SUSPENDED_PAYLOAD_TITLE.owner].sort());
  });

  it("GET / lists pending approvals by action, device status and own history", async () => {
    const { w, aliceId } = await setup();
    const id = await pendingFor(w, aliceId, { reason: "Because <the user> asked" });
    const res = await homePage(w.get("/"), await w.ctx(ALICE));
    expect(res.status).toBe(200);
    const html = await res.text();
    expect(html).toContain(`href="/r/${id}"`);
    expect(html).toContain("Delete the message from alice@example.com");
    expect(html).toContain("Soft key");
    expect(html).toContain("Device 1");
    expect(html).toContain("Because &lt;the user&gt; asked");
    expect(html).not.toContain("<the user>");
    // nothing pending for Bob, and none of Alice's content
    await w.addUser(BOB);
    const bob = await (await homePage(w.get("/"), await w.ctx(BOB))).text();
    expect(bob).not.toContain(id);
    expect(bob).not.toContain("alice@example.com");
  });

  it("GET /: 25 redeems of one grant leave the approval history visible and show as one grant line (review M1)", async () => {
    const { w, aliceId } = await setup();
    await pendingFor(w, aliceId, { reason: "Because I asked" });
    await w.inUser(aliceId, (s) => {
      const b = { deployment: "gmail-test", principal: "p@example.com", sessionRef: "0123456789abcdef", capability: "gmail:<delete>", targetKey: "f".repeat(64) };
      writeGrant(s.storage, { ...b, approvalId: "QUJDREVGR0hJSktMTU5PUA", requestDigest: "a".repeat(64), displayDigest: "b".repeat(64), grant: { reuseSeconds: 600 }, approvedAt: s.now() });
      for (let i = 0; i < 25; i++) expect(redeem(s.storage, { ...b, requestDigest: "a".repeat(64), displayDigest: "b".repeat(64) }, s.now()).ok).toBe(true);
    });
    const html = await (await homePage(w.get("/"), await w.ctx(ALICE))).text();
    expect(html).toContain("<strong>Requested</strong>");
    expect(html).toContain("Because I asked");
    expect(html.match(/Used 25 times/g)).toHaveLength(1);
    expect(html).toContain("gmail:&lt;delete&gt;");
  });

  it("an unlinked identity gets 403 on every approval route", async () => {
    const { w, aliceId } = await setup();
    const id = await pendingFor(w, aliceId);
    const stranger = { ...identity("stranger"), issuer: ISSUER };
    const ctx = await w.ctx(stranger, `/r/${id}`);
    expect((await approvalPage(w.get(`/r/${id}`), ctx)).status).toBe(403);
    expect((await homePage(w.get("/"), await w.ctx(stranger))).status).toBe(403);
    expect((await approvalDecline(w.post(`/r/${id}/decline`, {}), ctx)).status).toBe(403);
  });
});

// ---------------------------------------------------------------------------
// P4B-13 (§5.13 "What the owner is really approving"; D32, D47; P4B-07 review note 15)

const DEVICE_LINES = [
  "Approving a command approves the code it runs.",
  "A command can be written to leak: read it in full.",
  "Policy checks for inline code are best effort; the command shown is what runs.",
] as const;
const UNBOUND_WARNING = "Files in this repository can be changed after you approve without pp noticing.";
const DEVICE_TEXT = [...DEVICE_LINES, UNBOUND_WARNING, "of the files this command names", 'id="script-warning"'];

/** A stored approval with every field fixed, so its page is the same bytes on every run. */
function fixedRecord(o: Partial<StoredApproval> = {}): StoredApproval {
  return {
    approvalId: "QUJDREVGR0hJSktMTU5PUA",
    approvalRef: "0a1b2c3d4e5f",
    approverUserId: "u-alice",
    idempotencyKey: "1".repeat(64),
    deployment: "gmail-test",
    provider: "gmail",
    capability: "gmail.messages.delete",
    category: "destructive",
    targetKind: "message",
    targetValue: "msg-1",
    targetKey: "2".repeat(64),
    sessionRef: "0123456789abcdef",
    principal: "gmail:alice@example.com",
    clientLabel: "Claude",
    display: {
      headline: "Delete one message",
      items: ["From alice@example.com", "Subject: hello"],
      facts: { From: "alice@example.com", Count: 3, Spam: false },
      requestLine: "DELETE /gmail/v1/users/me/messages/msg-1",
      query: "a=1",
      attachments: "2 files",
    },
    action: "Delete the message from alice@example.com",
    reason: "The user asked me to.",
    requestDigest: "3".repeat(64),
    displayDigest: "4".repeat(64),
    tier: 2,
    minTier: 1,
    policyVersion: 1,
    grantSpec: { mode: "once" },
    channel: "push",
    state: "pending",
    createdAt: 1_795_000_000_000,
    expiresAt: 1_795_000_120_000,
    decidedAt: null,
    decidedBy: null,
    displaySnapshotDigest: "5".repeat(64),
    notified: 0,
    policy: { limits: { ...DEFAULT_POLICY.limits } },
    ...o,
  } as StoredApproval;
}

const FIXED_CSRF = { begin: "csrf-begin-1", approve: "csrf-approve-2", decline: "csrf-decline-3" };

/** A device approval as createDeviceApproval stores it (D9, D35), for a fresh device; returns its id. */
async function devicePendingFor(w: World, userId: string, contextState: ContextState, scriptFact?: string, env: { name: string; ref: string; field: string }[] = [{ name: "TOKEN", ref: "cf-prod", field: "credential" }]): Promise<string> {
  const point = async () => {
    const kp = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])) as CryptoKeyPair;
    return new Uint8Array((await crypto.subtle.exportKey("raw", kp.publicKey)) as ArrayBuffer);
  };
  const devicePoint = await point();
  const deviceId = await deviceIdOf(devicePoint);
  const recipientKey = b64urlEncode(await point());
  return w.inUser(userId, async (s) => {
    const d = insertDevice(s, { deviceId, publicKey: b64urlEncode(devicePoint), name: "laptop", assurance: "tpm", platform: "macos", assertionRef: "Y3JlZC0x", expiryDays: null, allowedRefs: ["*"] });
    if (!d.ok) throw new Error(d.code);
    const v = validateBinding({
      deviceId,
      recipientKey,
      cwd: "/home/u/project",
      program: "/usr/bin/wrangler",
      argv: ["wrangler", "deploy"],
      env,
      passEnv: [],
      context: scriptFact === undefined ? [] : [{ name: "script", status: "collected", digestInput: b64urlEncode(new Uint8Array(32).fill(3)), facts: [["script files", scriptFact]] }],
    });
    if (!v.ok) throw new Error(v.code);
    const shown = await buildDeviceDisplay(v.binding, { name: "laptop", assurance: "tpm" });
    if (!shown.ok) throw new Error(shown.code);
    const requestDigest = await requestDigestHex(v.binding);
    const sessionRef = await sessionRefOf(deviceId, recipientKey);
    const base = await makeInput({ approver: { ...APPROVER, userId } });
    const input: CreateApprovalInput = {
      ...base,
      request: {
        caller: { principal: deviceId, sessionRef },
        capability: PP_CAPABILITY,
        target: { kind: PP_TARGET_KIND, value: deviceId },
        display: shown.display,
        requestDigest,
        displayDigest: shown.displayDigest,
        tier: 2,
        minTier: 2,
        grant: "once",
        channel: "push",
        action: shown.action,
        idempotencyKey: requestDigest + shown.displayDigest + sessionRef,
      },
      deployment: PP_DEPLOYMENT,
      provider: PP_PROVIDER,
      terms: { ...base.terms, tier: 2, grant: "once" },
      tenant: { slug: w.config.tenant, host: w.config.host },
      deviceRelease: { binding: v.binding, contextState, scriptState: scriptStateOf(v.binding) },
    };
    const r = await createApproval(s, input, { fetch: w.deps.push.fetch, auditPort: w.deps.port });
    if (r.status !== "pending") throw new Error(r.status);
    return r.approvalId;
  });
}

describe("approval page: device approvals (P4B-13)", () => {
  it("what approving grants names pp's own terms: the secrets listed, one run, the shorter of the two clocks (dev-exit finding)", async () => {
    const grants = async (env?: { name: string; ref: string; field: string }[]) => {
      const { w, aliceId } = await setup();
      const html = await (await page(w, ALICE, await devicePendingFor(w, aliceId, "none", undefined, env))).text();
      return html.match(/<p class="grants">([\s\S]*?)<\/p>/)?.[1];
    };
    // the generic service-caller sentence ("a vault entry (not named on this approval) to pp-device",
    // two clocks) is never shown for a device approval
    expect(await grants()).toBe(
      "Approving lets pp run this command once, with the vault secret listed above. If pp does not use this approval within 5 minutes, it lapses.",
    );
    expect(
      await grants([
        { name: "TOKEN", ref: "cf-prod", field: "credential" },
        { name: "OTHER", ref: "cf-other", field: "credential" },
      ]),
    ).toBe("Approving lets pp run this command once, with the 2 vault secrets listed above. If pp does not use this approval within 5 minutes, it lapses.");
  });

  it("a device approval shows both fixed lines (and the best-effort line)", async () => {
    const { w, aliceId } = await setup();
    const id = await devicePendingFor(w, aliceId, "none");
    const res = await page(w, ALICE, id);
    expect(res.status).toBe(200);
    const html = await res.text();
    for (const line of DEVICE_LINES) expect(html.split(line)).toHaveLength(2);
    // right under the command, before what approving grants and the decision (redesign §2.2)
    expect(html.indexOf('class="line literal"')).toBeLessThan(html.indexOf(DEVICE_LINES[0]));
    expect(html.indexOf(DEVICE_LINES[2])).toBeLessThan(html.indexOf('class="grants"'));
    expect(html.indexOf(DEVICE_LINES[2])).toBeLessThan(html.indexOf('id="approve"'));
  });

  it("an unbound-size and an unbound-special approval show the warning; a bound one and a none one do not", async () => {
    const shown = async (state: ContextState) => {
      const { w, aliceId } = await setup();
      const html = await (await page(w, ALICE, await devicePendingFor(w, aliceId, state))).text();
      // the fixed lines are there whatever the state
      for (const line of DEVICE_LINES) expect(html, state).toContain(line);
      return html.split(UNBOUND_WARNING).length - 1;
    };
    expect(await shown("unbound-size")).toBe(1);
    expect(await shown("unbound-special")).toBe(1);
    expect(await shown("bound")).toBe(0);
    expect(await shown("none")).toBe(0);
    // the page alone: `unavailable` (git did not run) is like `none`, its Display fact says so; a state it does not know warns (fail closed)
    const direct = (contextState: string) =>
      renderApprovalPage({ tenantName: "acme", record: { ...toView(fixedRecord()), device: { contextState: contextState as ContextState, scriptState: "bound", masking: "on", entries: [] } }, csrf: null });
    expect(direct("unavailable")).not.toContain(UNBOUND_WARNING);
    expect(direct("unbound-later")).toContain(UNBOUND_WARNING);
  });

  it("the warning is its own block, styled as a warning in both themes, after the fixed lines (review finding 1)", async () => {
    const { w, aliceId } = await setup();
    const html = await (await page(w, ALICE, await devicePendingFor(w, aliceId, "unbound-size"))).text();
    const block = html.match(/<div class="warn" id="context-warning">([\s\S]*?)<\/div>/);
    expect(block?.[1]).toContain(UNBOUND_WARNING);
    // outside the fixed-lines list, after it
    const notes = html.match(/<ul class="fixed" id="device-notes">([\s\S]*?)<\/ul>/);
    expect(notes?.[1]).toContain(DEVICE_LINES[0]);
    expect(notes?.[1]).not.toContain(UNBOUND_WARNING);
    expect(html.indexOf(DEVICE_LINES[2])).toBeLessThan(html.indexOf('id="context-warning"'));
    expect(html.indexOf('id="context-warning"')).toBeLessThan(html.indexOf('id="approve"'));
    // the stylesheet sets it apart with the warning tokens, which the dark theme redefines
    const rule = /\.warn \{[^}]*\}/.exec(APP_CSS)?.[0] ?? "";
    expect(rule).toContain("background: var(--warn-bg)");
    expect(rule).toContain("border: 1px solid var(--warn-line)");
    expect(APP_CSS).toMatch(/prefers-color-scheme: dark\)[\s\S]*--warn-bg:[\s\S]*--warn-line:/);
  });

  it("script files bound by size only show the D65 warning with their count, singular or plural, naming no file; bound and none do not", async () => {
    const htmlFor = async (scriptFact?: string) => {
      const { w, aliceId } = await setup();
      return (await page(w, ALICE, await devicePendingFor(w, aliceId, "bound", scriptFact))).text();
    };
    const one = await htmlFor("3 files, program b7d6c938d28f (1 not bound: unreadable)");
    const block1 = one.match(/<div class="warn" id="script-warning">([\s\S]*?)<\/div>/);
    expect(block1?.[1]).toContain("1 of the files this command names can be changed after you approve without pp noticing.");
    expect(one.split('id="script-warning"')).toHaveLength(2);
    const three = await htmlFor("6 files, program b7d6c938d28f (3 not bound: over 256 MiB, unreadable)");
    expect(three).toContain("3 of the files this command names can be changed after you approve without pp noticing.");
    // the warning names no file and says nothing of what kind of file it is
    for (const html of [one, three]) {
      const block = (html.match(/<div class="warn" id="script-warning">([\s\S]*?)<\/div>/)?.[1] ?? "").replace(/<[^>]*>/g, "");
      expect(block).toMatch(/^\d+ of the files this command names can be changed after you approve without pp noticing\.$/);
      for (const word of ["/", "script.", "data", "argument", "deploy", "wrangler"]) expect(block).not.toContain(word);
      // after the fixed lines, before the buttons; the git warning is not shown for a bound git state
      expect(html.indexOf(DEVICE_LINES[2]!)).toBeLessThan(html.indexOf('id="script-warning"'));
      expect(html.indexOf('id="script-warning"')).toBeLessThan(html.indexOf('id="approve"'));
      expect(html).not.toContain(UNBOUND_WARNING);
    }
    for (const fact of [undefined, "2 files, program b7d6c938d28f"]) {
      const html = await htmlFor(fact);
      expect(html, String(fact)).not.toContain('id="script-warning"');
      expect(html, String(fact)).not.toContain("of the files this command names");
    }
    // the page alone: a state it does not know warns without a count (fail closed)
    const direct = (scriptState: string) =>
      renderApprovalPage({ tenantName: "acme", record: { ...toView(fixedRecord()), device: { contextState: "bound", scriptState: scriptState as ScriptState, masking: "on", entries: [] } }, csrf: null });
    expect(direct("unbound-1")).toContain("1 of the files this command names can be changed after you approve without pp noticing.");
    expect(direct("unbound-12")).toContain("12 of the files this command names can be changed after you approve without pp noticing.");
    for (const bad of ["unbound-0", "unbound-x", "maybe"]) {
      const html = direct(bad);
      expect(html, bad).toContain('id="script-warning"');
      expect(html, bad).toContain("Files this command names can be changed after you approve without pp noticing.");
    }
    expect(direct("none")).not.toContain('id="script-warning"');
    expect(direct("bound")).not.toContain('id="script-warning"');
  });

  it("a provider approval with capability pp:run but no device marker shows none of the device text", async () => {
    const { w, aliceId } = await setup();
    const id = await w.inUser(aliceId, async (s) => {
      const input = await makeInput({ capability: PP_CAPABILITY, targetValue: "lookalike", approver: { ...APPROVER, userId: aliceId } });
      const r = await createApproval(s, { ...input, provider: PP_PROVIDER, request: { ...input.request, target: { kind: PP_TARGET_KIND, value: "dev_lookalike" } } }, { fetch: w.deps.push.fetch, auditPort: w.deps.port });
      if (r.status !== "pending") throw new Error(r.status);
      return r.approvalId;
    });
    const html = await (await page(w, ALICE, id)).text();
    expect(html).toContain("dev_lookalike");
    for (const t of DEVICE_TEXT) expect(html).not.toContain(t);
    // a view carrying the pp provider, capability and target kind but no device part renders no device text either
    const view = toView(fixedRecord({ provider: PP_PROVIDER, capability: PP_CAPABILITY, targetKind: PP_TARGET_KIND, deployment: "pp-lookalike" }));
    const direct = renderApprovalPage({ tenantName: "acme", record: view, csrf: FIXED_CSRF });
    for (const t of DEVICE_TEXT) expect(direct).not.toContain(t);
    // a plain row under the reserved deployment but without the device columns: still no device text (review nit 3)
    const reserved = toView(fixedRecord({ deployment: PP_DEPLOYMENT, provider: PP_PROVIDER, capability: PP_CAPABILITY, targetKind: PP_TARGET_KIND }));
    const reservedHtml = renderApprovalPage({ tenantName: "acme", record: reserved, csrf: FIXED_CSRF });
    for (const t of DEVICE_TEXT) expect(reservedHtml).not.toContain(t);
  });

  it("a non-device approval page is pinned byte for byte (redesign 2026-12-02: any later change to it fails here)", () => {
    const pending = renderApprovalPage({ tenantName: "acme", record: toView(fixedRecord()), csrf: FIXED_CSRF });
    const decidedRelease = renderApprovalPage({
      tenantName: "acme",
      record: toView(
        fixedRecord({
          state: "approved",
          decidedAt: 1_795_000_060_000,
          release: { releaseRef: "e".repeat(64), windowMs: 600_000 },
          releaseEntry: { ref: "ppdevitem00000000000000001", version: "v-7" },
        }),
      ),
      csrf: null,
    });
    expect(pending).toBe(PINNED_PENDING);
    expect(decidedRelease).toBe(PINNED_DECIDED_RELEASE);
  });
});

// Rendered by the redesigned approval-page.ts (card D, 2026-12-02), checked by eye against mockup v3 and by
// test/site/approval-page.test.ts; any later change to a non-device page fails here.
const PINNED_PENDING =
  "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><meta name=\"referrer\" content=\"no-referrer\"><title>Approval</title><link rel=\"stylesheet\" href=\"/assets/app.css\"><link rel=\"manifest\" href=\"/manifest.webmanifest\"><link rel=\"apple-touch-icon\" href=\"/icons/icon-180.png\"><link rel=\"icon\" type=\"image/png\" href=\"/icons/icon-192.png\"><link rel=\"icon\" type=\"image/svg+xml\" href=\"/icons/favicon.svg\"><script src=\"/assets/approve.js\" defer></script></head><body><header class=\"brand\"><a href=\"/\"><img src=\"/icons/logo.svg\" alt=\"Papers Please\"></a></header><main data-page=\"approval\" data-kind=\"generic\" data-state=\"pending\" data-item-count=\"2\" data-group-count=\"0\" data-approval-id=\"QUJDREVGR0hJSktMTU5PUA\" data-tier=\"2\" data-csrf-begin=\"csrf-begin-1\" data-csrf-approve=\"csrf-approve-2\" data-csrf-decline=\"csrf-decline-3\"><div class=\"p-status\"><span class=\"state pending\">Waiting for your decision</span><span class=\"expiry\">Expires <time datetime=\"2026-11-18T11:08:40Z\" data-rel=\"expires\">2026-11-18 11:08:40 UTC</time><span id=\"expires-in\"></span></span></div><h1><bdi data-field=\"action\">Delete the message from alice@example.com</bdi></h1><div class=\"p-who\"><span class=\"chip\"><bdi>gmail-test</bdi></span><span class=\"chip\"><bdi>acme</bdi></span></div><section class=\"review review-grey\" id=\"review\" data-review=\"out-of-scope\"><div class=\"review-claim\"><h2 class=\"block-label\">Agent says (not checked)</h2><p><bdi><span class=\"literal\" data-field=\"reason\">&quot;The user asked me to.&quot;</span></bdi></p></div></section><section class=\"what block\"><p class=\"headline\"><bdi data-field=\"headline\">Delete one message</bdi></p><ol class=\"items\"><li><bdi data-field=\"item\">From alice@example.com</bdi></li><li><bdi data-field=\"item\">Subject: hello</bdi></li></ol><div class=\"cmd\"><p class=\"cmd-label\">Request</p><div class=\"line literal\" data-field=\"command\"><span class=\"tok\">DELETE</span> <span class=\"tok\">/gmail/v1/users/me/messages/msg-1</span></div></div><div class=\"cmd\"><p class=\"cmd-label\">Query</p><span class=\"literal q\" data-field=\"query\">a=1</span></div><dl class=\"facts\"><dt><bdi data-field=\"fact-label\">From</bdi></dt><dd class=\"literal\" data-field=\"fact-value\">&quot;alice@example.com&quot;</dd><dt><bdi data-field=\"fact-label\">Count</bdi></dt><dd class=\"literal\" data-field=\"fact-value\">3</dd><dt><bdi data-field=\"fact-label\">Spam</bdi></dt><dd class=\"literal\" data-field=\"fact-value\">false</dd></dl><dl class=\"facts\"><dt>Attachments</dt><dd><bdi>2 files</bdi></dd></dl></section><section class=\"block\"><h2 class=\"block-label\">If you approve</h2><p class=\"grants\">One use of exactly this request, within 5 minutes of approval.</p></section><details class=\"more\"><summary>Request details</summary><dl class=\"facts\"><dt>Service</dt><dd><bdi>gmail-test</bdi> (<bdi>gmail</bdi>)</dd><dt>Target</dt><dd><bdi>message</bdi>: <span class=\"literal\" data-field=\"target\">&quot;msg-1&quot;</span></dd><dt>Session</dt><dd><span class=\"literal\">0123456789abcdef</span></dd><dt>Client says it is</dt><dd><span class=\"literal\" data-field=\"client-label\">&quot;Claude&quot;</span></dd><dt>Created</dt><dd><time datetime=\"2026-11-18T11:06:40Z\">2026-11-18 11:06:40 UTC</time></dd><dt>Expires</dt><dd><time datetime=\"2026-11-18T11:08:40Z\">2026-11-18 11:08:40 UTC</time></dd><dt>Confirmation</dt><dd>Passkey (tier 2)</dd></dl></details><div class=\"actions2\"><button class=\"danger\" id=\"decline\" type=\"button\">Decline</button><button class=\"primary\" id=\"approve\" type=\"button\">Approve with passkey</button></div><p class=\"status\" id=\"status\" role=\"status\"></p></main></body></html>";
const PINNED_DECIDED_RELEASE =
  "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><meta name=\"referrer\" content=\"no-referrer\"><title>Approval</title><link rel=\"stylesheet\" href=\"/assets/app.css\"><link rel=\"manifest\" href=\"/manifest.webmanifest\"><link rel=\"apple-touch-icon\" href=\"/icons/icon-180.png\"><link rel=\"icon\" type=\"image/png\" href=\"/icons/icon-192.png\"><link rel=\"icon\" type=\"image/svg+xml\" href=\"/icons/favicon.svg\"><script src=\"/assets/approve.js\" defer></script></head><body><header class=\"brand\"><a href=\"/\"><img src=\"/icons/logo.svg\" alt=\"Papers Please\"></a></header><main data-page=\"approval\" data-kind=\"generic\" data-state=\"approved\" data-item-count=\"2\" data-group-count=\"0\"><div class=\"p-status\"><span class=\"state\">Approved</span></div><h1><bdi data-field=\"action\">Delete the message from alice@example.com</bdi></h1><div class=\"p-who\"><span class=\"chip\"><bdi>gmail-test</bdi></span><span class=\"chip\"><bdi>acme</bdi></span></div><section class=\"review review-grey\" id=\"review\" data-review=\"out-of-scope\"><div class=\"review-claim\"><h2 class=\"block-label\">Agent says (not checked)</h2><p><bdi><span class=\"literal\" data-field=\"reason\">&quot;The user asked me to.&quot;</span></bdi></p></div></section><section class=\"what block\"><p class=\"headline\"><bdi data-field=\"headline\">Delete one message</bdi></p><ol class=\"items\"><li><bdi data-field=\"item\">From alice@example.com</bdi></li><li><bdi data-field=\"item\">Subject: hello</bdi></li></ol><div class=\"cmd\"><p class=\"cmd-label\">Request</p><div class=\"line literal\" data-field=\"command\"><span class=\"tok\">DELETE</span> <span class=\"tok\">/gmail/v1/users/me/messages/msg-1</span></div></div><div class=\"cmd\"><p class=\"cmd-label\">Query</p><span class=\"literal q\" data-field=\"query\">a=1</span></div><dl class=\"facts\"><dt><bdi data-field=\"fact-label\">From</bdi></dt><dd class=\"literal\" data-field=\"fact-value\">&quot;alice@example.com&quot;</dd><dt><bdi data-field=\"fact-label\">Count</bdi></dt><dd class=\"literal\" data-field=\"fact-value\">3</dd><dt><bdi data-field=\"fact-label\">Spam</bdi></dt><dd class=\"literal\" data-field=\"fact-value\">false</dd></dl><dl class=\"facts\"><dt>Attachments</dt><dd><bdi>2 files</bdi></dd></dl></section><section class=\"block\"><p class=\"grants\">Approving releases the vault entry ppdevitem00000000000000001, version v-7, to gmail-test. One use of exactly this request, within 5 minutes of approval. The release is allowed until 10 minutes after approval.</p></section><details class=\"more\"><summary>Request details</summary><dl class=\"facts\"><dt>Service</dt><dd><bdi>gmail-test</bdi> (<bdi>gmail</bdi>)</dd><dt>Target</dt><dd><bdi>message</bdi>: <span class=\"literal\" data-field=\"target\">&quot;msg-1&quot;</span></dd><dt>Session</dt><dd><span class=\"literal\">0123456789abcdef</span></dd><dt>Client says it is</dt><dd><span class=\"literal\" data-field=\"client-label\">&quot;Claude&quot;</span></dd><dt>Created</dt><dd><time datetime=\"2026-11-18T11:06:40Z\">2026-11-18 11:06:40 UTC</time></dd><dt>Expires</dt><dd><time datetime=\"2026-11-18T11:08:40Z\">2026-11-18 11:08:40 UTC</time></dd><dt>Decided</dt><dd><time datetime=\"2026-11-18T11:07:40Z\">2026-11-18 11:07:40 UTC</time></dd><dt>Confirmation</dt><dd>Passkey (tier 2)</dd></dl></details><p class=\"panel\" id=\"decided\"><strong>Approved</strong> at <time datetime=\"2026-11-18T11:07:40Z\">2026-11-18 11:07:40 UTC</time>.</p><p><a href=\"/\">Back to your approvals</a></p></main></body></html>";

describe("the client label on the approval page (G7, S3-c reuse-9)", () => {
  it("is cleaned (a bidi control becomes a space), cut at 64 UTF-16 units (LIMITS.clientLabel) without splitting a pair, with an ellipsis, quoted and escaped", () => {
    // 3 + 1 + 30 astral (60 units) + 36 = 100 units
    const label = "<b>\u202E" + "\u{1F600}".repeat(30) + "x".repeat(36);
    expect(label).toHaveLength(100);
    const html = renderApprovalPage({ tenantName: "acme", record: toView(fixedRecord({ clientLabel: label })), csrf: null });
    const shown = `&quot;&lt;b&gt; ${"\u{1F600}".repeat(30)}\u2026&quot;`;
    expect(html).toContain(`<dt>Client says it is</dt><dd><span class="literal" data-field="client-label">${shown}</span></dd>`);
    expect(html).not.toContain("\u202E");
    expect(html).not.toContain("<b>");
    // one unit more and the cut would split the 30th pair: it stops before it
    const odd = renderApprovalPage({ tenantName: "acme", record: toView(fixedRecord({ clientLabel: "ab " + "\u{1F600}".repeat(31) })), csrf: null });
    expect(odd).toContain(`&quot;ab ${"\u{1F600}".repeat(30)}\u2026&quot;`);
  });
});

// ---------------------------------------------------------------------------
// Timed standing approvals on the approval page (Card F1; §3.5, §4.2; S10, SA-R9, SA-R18, SA-R32)

async function setStanding(w: World, standing: Parameters<typeof policyWith>[0] = {}, o: Parameters<typeof policyWith>[1] = {}): Promise<void> {
  await w.tenantDo.setPolicy(policyDoc(policyWith(standing, o)), "admin");
}

const standingRowsOf = (w: World, userId: string) =>
  w.inUser(userId, (s) => {
    ensureUserSchema(s.storage.sql);
    return s.storage.sql.exec<{ spec: string; specDigest: string }>("SELECT spec, specDigest FROM standing").toArray();
  });
const stagedOf = (w: World, userId: string) =>
  w.inUser(userId, (s) => {
    ensureUserSchema(s.storage.sql);
    return s.storage.sql.exec<{ nonce: string; spec: string; specDigest: string }>("SELECT nonce, spec, specDigest FROM standing_begin").toArray();
  });

async function standingDevice(w: World, userId: string, o: { assurance?: "software" | "tpm" | "enclave-app-bound" } = {}) {
  return w.inUser(userId, (s) => devicePending(s, { tenant: w.config.tenant, host: w.config.host, deps: { fetch: w.deps.push.fetch, auditPort: w.deps.port }, context: [GIT_CLEAN_CONTEXT], ...o }));
}

async function pageDom(w: World, approvalId: string) {
  const res = await page(w, ALICE, approvalId);
  expect(res.status).toBe(200);
  const html = await res.text();
  return { html, dom: await parsePage(html) };
}

describe("approval routes: timed standing approvals (Card F1)", () => {
  it("`notBefore`, `window` and `minIntervalSeconds` are behind More limits and are bound by the challenge like the rest", async () => {
    const { w, aliceId, auth } = await setup();
    await setStanding(w);
    const { approvalId } = await standingDevice(w, aliceId);
    const { dom } = await pageDom(w, approvalId);
    const more = select(dom, "details#standing-more");
    expect(more).toHaveLength(1);
    for (const id of ["standingNotBefore", "standingWindowStart", "standingWindowEnd", "standingTz", "standingMinInterval", "standingWindowDays-Mon"]) {
      expect(select(more[0]!, `#${id}`), id).toHaveLength(1);
    }
    for (const id of ["standingLife-60", "standingMaxUses", "standingNotify", "standingGitClean"]) expect(closest(select(dom, `#${id}`)[0]!, "details"), id).toBeNull();
    // the picker's bounds come from the server clock and maxDays (UTC pre-selected)
    const nb = select(dom, "#standingNotBefore")[0]!;
    expect([nb.attrs.get("min"), nb.attrs.get("max")]).toEqual(["2099-01-01T12:00", "2099-04-01T11:59"]);
    // the zone select is the runtime's IANA list plus UTC, UTC pre-selected
    const zones = select(dom, "#standingTz option").map((o) => o.attrs.get("value"));
    expect(zones.length).toBeGreaterThan(300);
    for (const z of ["UTC", "Australia/Sydney", "America/New_York"]) expect(zones).toContain(z);
    expect(select(dom, "#standingTz option[selected]").map((o) => o.attrs.get("value"))).toEqual(["UTC"]);

    const choices = {
      standingLife: "240",
      standingUsesPerHour: "4",
      standingNotBefore: "2099-01-01T13:00",
      standingTz: "UTC",
      standingWindowStart: "08:00",
      standingWindowEnd: "18:00",
      standingWindowDays: ["Mon", "Tue"],
      standingMinInterval: "600",
    };
    // a ceremony begun with another minIntervalSeconds: its digest differs
    const other = await postAs(w, ALICE, approvalId, "begin", { ...choices, standingMinInterval: "60" });
    expect(other.status).toBe(200);
    const otherNonce = ((await other.json()) as { nonce: string }).nonce;
    const otherDigest = (await stagedOf(w, aliceId)).find((r) => r.nonce === otherNonce)!.specDigest;

    const b = await postAs(w, ALICE, approvalId, "begin", choices);
    expect(b.status).toBe(200);
    const { nonce, options } = (await b.json()) as { nonce: string; options: { challenge: string } };
    const staged = (await stagedOf(w, aliceId)).find((r) => r.nonce === nonce)!;
    expect(JSON.parse(staged.spec).limits).toStrictEqual({
      usesPerHour: 4,
      notify: "history",
      notBefore: Date.UTC(2099, 0, 1, 13, 0),
      window: { start: "08:00", end: "18:00", days: ["Mon", "Tue"], tz: "UTC" },
      minIntervalSeconds: 600,
    });
    const rec = await w.inUser(aliceId, (s) => getForOwner(s, approvalId)!);
    const who = { tenant: w.config.tenant, userId: aliceId };
    expect(options.challenge).toBe((await approvalChallenge(rec, nonce, who, staged.specDigest)).b64url);
    // signed over the other interval: refused, nothing created
    const forged = await approvalChallenge(rec, nonce, who, otherDigest);
    const bad = await postAs(w, ALICE, approvalId, "approve", { nonce, response: await auth.assert({ challenge: forged.b64url, origin: w.origin, uv: true }) });
    expect(bad.status).toBe(403);
    expect(await stateOf(w, aliceId, approvalId)).toBe("pending");
    expect(await standingRowsOf(w, aliceId)).toHaveLength(0);
    // signed over what was staged: approved, and the row is exactly the staged spec
    const ok = await postAs(w, ALICE, approvalId, "approve", { nonce, response: await auth.assert({ challenge: options.challenge, origin: w.origin, uv: true }) });
    expect(ok.status).toBe(200);
    expect(await stateOf(w, aliceId, approvalId)).toBe("approved");
    expect((await standingRowsOf(w, aliceId)).map((r) => r.specDigest)).toEqual([staged.specDigest]);
  });

  it("the option is hidden when disabled or excluded", async () => {
    const { w, aliceId } = await setup();
    const device = await standingDevice(w, aliceId, { assurance: "tpm" });
    const provider = await pendingFor(w, aliceId, { release: { ref: "ppdevitem00000000000000001" }, limits: { openPerUser: 20 } });
    const cc = await pendingFor(w, aliceId, { category: "credential_change", limits: { openPerUser: 20 } });
    const shown = async (id: string) => (await pageDom(w, id)).html.includes('id="standing"');

    // the default policy: standing approvals are off (S11); the page is exactly the page without the block
    const before = await (await page(w, ALICE, provider)).text();
    expect(before).not.toContain('id="standing"');
    expect(await shown(device.approvalId)).toBe(false);

    await setStanding(w, { minAssurance: "tpm" });
    expect(await shown(device.approvalId)).toBe(true);
    expect(await shown(provider)).toBe(true);
    expect(await shown(cc)).toBe(false); // SA-R32
    await setStanding(w, { minAssurance: "enclave-app-bound" });
    expect(await shown(device.approvalId)).toBe(false); // below minAssurance
    await setStanding(w, { neverEntries: ["ppdevitem00000000000000001"] });
    expect(await shown(provider)).toBe(false);
    await setStanding(w, {}, { rules: [{ match: { deployment: "gmail-test" }, alwaysAsk: true }] });
    expect(await shown(provider)).toBe(false);
    await setStanding(w, { enabled: false });
    expect(await shown(provider)).toBe(false);
    expect((await (await page(w, ALICE, provider)).text())).toBe(before);

    // a POST carrying standing choices for a request that is not offered is refused, not ignored
    for (const id of [provider, cc]) {
      for (const body of [{ standingLife: "60" }, { standingLife: "no" }]) {
        const r = await postAs(w, ALICE, id, "begin", body);
        expect(r.status, JSON.stringify(body)).toBe(400);
        expect(await r.json()).toEqual({ error: "standing", detail: "not_offered" });
      }
    }
    expect(await stagedOf(w, aliceId)).toHaveLength(0);
    // and a T1 approval: no option, no begin, and an approve carrying a standing field is refused
    await setStanding(w);
    const t1 = await pendingFor(w, aliceId, { tier: 1, limits: { openPerUser: 20 } });
    expect(await shown(t1)).toBe(false);
    const t1r = await postAs(w, ALICE, t1, "approve", { standingLife: "60" });
    expect(t1r.status).toBe(400);
    expect(await stateOf(w, aliceId, t1)).toBe("pending");
    expect(await standingRowsOf(w, aliceId)).toHaveLength(0);
  });

  it("a posted notBefore in the DST gap is refused server-side", async () => {
    const { w, aliceId } = await setup();
    await setStanding(w);
    const id = await pendingFor(w, aliceId);
    const r = await postAs(w, ALICE, id, "begin", { standingLife: "60", standingNotBefore: "2099-03-08T02:30", standingTz: "America/New_York" });
    expect(r.status).toBe(400);
    expect(await r.json()).toEqual({ error: "standing", detail: "gap" });
    expect(await stagedOf(w, aliceId)).toHaveLength(0);
    // the same local time an hour later exists, and is accepted
    const ok = await postAs(w, ALICE, id, "begin", { standingLife: "60", standingNotBefore: "2099-03-08T03:30", standingTz: "America/New_York" });
    expect(ok.status).toBe(200);
  });

  it("begin refuses unknown fields; approve refuses standing fields; an approve with (no) creates nothing", async () => {
    const { w, aliceId, auth } = await setup();
    await setStanding(w);
    const id = await pendingFor(w, aliceId);
    for (const body of [{ standingCwd: "/" }, { standingLife: "60", standingCwd: "/" }, { standingLife: "60", standingMaxUses: 5 }, { standingLife: "60", standingRequestLine: "x" }]) {
      const r = await postAs(w, ALICE, id, "begin", body);
      expect(r.status, JSON.stringify(body)).toBe(400);
    }
    const b = await postAs(w, ALICE, id, "begin", { standingLife: "60" });
    const { nonce, options } = (await b.json()) as { nonce: string; options: { challenge: string } };
    const response = await auth.assert({ challenge: options.challenge, origin: w.origin, uv: true });
    const withChoice = await postAs(w, ALICE, id, "approve", { nonce, response, standingLife: "1440" });
    expect(withChoice.status).toBe(400);
    expect(await stateOf(w, aliceId, id)).toBe("pending");
    expect((await postAs(w, ALICE, id, "approve", { nonce, response })).status).toBe(200);
    expect(await standingRowsOf(w, aliceId)).toHaveLength(1);

    const plain = await pendingFor(w, aliceId, { limits: { openPerUser: 20 } });
    const p = await postAs(w, ALICE, plain, "begin", { standingLife: "no" });
    const pb = (await p.json()) as { nonce: string; options: { challenge: string } };
    expect((await postAs(w, ALICE, plain, "approve", { nonce: pb.nonce, response: await auth.assert({ challenge: pb.options.challenge, origin: w.origin, uv: true }) })).status).toBe(200);
    expect(await standingRowsOf(w, aliceId)).toHaveLength(1);
  });
});

describe("approval routes: timed standing approvals for a site release set (#72 SR7, SR10)", () => {
  it("GET /r/<id> of a pending tier-2 set approval renders the block; POST begin with a life is accepted", async () => {
    const { w, aliceId, auth } = await setup();
    await setStanding(w);
    const entries = [
      { host: "example.com", ref: "ppdevitem00000000000000001" },
      { host: "login.example.com", ref: "ppdevitem00000000000000002", version: "3" },
    ];
    const approvalId = await w.inUser(aliceId, async (s) => {
      const base = await makeInput({ targetValue: "t-set", approver: { ...APPROVER, userId: aliceId } });
      const input = { ...base, request: { ...base.request, target: { kind: SITE_TARGET_KIND, value: "example.com" }, display: { headline: "Sign in", facts: {}, items: entries.map((e) => e.host) }, releases: entries } };
      const r = await createApproval(s, input, { fetch: w.deps.push.fetch, auditPort: w.deps.port });
      if (r.status !== "pending") throw new Error(r.status);
      return r.approvalId;
    });
    const { dom } = await pageDom(w, approvalId);
    expect(select(dom, "section#standing")).toHaveLength(1);
    expect(select(dom, "#standing-set").map((n) => textOf(n))).toEqual(["Later requests are approved only for exactly these hosts and vault entries."]);
    expect(select(dom, "#standing-any-body")).toHaveLength(0);

    const b = await postAs(w, ALICE, approvalId, "begin", { standingLife: "60" });
    expect(b.status).toBe(200);
    const { nonce, options } = (await b.json()) as { nonce: string; options: { challenge: string } };
    const staged = (await stagedOf(w, aliceId)).find((r) => r.nonce === nonce)!;
    expect(JSON.parse(staged.spec).matcher).toMatchObject({ targetKind: SITE_TARGET_KIND, targetValue: { eq: "example.com" }, releases: [{ host: "example.com" }, { host: "login.example.com", version: "3" }] });
    const ok = await postAs(w, ALICE, approvalId, "approve", { nonce, response: await auth.assert({ challenge: options.challenge, origin: w.origin, uv: true }) });
    expect(ok.status).toBe(200);
    expect(await stateOf(w, aliceId, approvalId)).toBe("approved");
    expect((await standingRowsOf(w, aliceId)).map((r) => r.specDigest)).toEqual([staged.specDigest]);
  });
});

describe("approval routes: timed standing approvals, fix round 1", () => {
  it("a standing field on another user's or an unknown approval id is the one 404, before any standing check (G6)", async () => {
    const { w, aliceId } = await setup();
    await setStanding(w);
    await w.addUser(BOB);
    const id = await pendingFor(w, aliceId);
    const theirs = await postAs(w, BOB, id, "approve", { standingLife: "60" });
    const unknown = await postAs(w, BOB, UNKNOWN_ID, "approve", { standingLife: "60" });
    expect(theirs.status).toBe(404);
    expect(unknown.status).toBe(404);
    expect(await theirs.text()).toBe(await unknown.text());
    expect(await stateOf(w, aliceId, id)).toBe("pending");
  });

  it("an auto-approved approval's page names it to its owner; another user gets the one 404 (SA-R45)", async () => {
    const { w, aliceId } = await setup();
    await w.addUser(BOB);
    const id = await pendingFor(w, aliceId);
    // decided as the use path decides it: the standing issuer, the row's id as subject
    await w.inUser(aliceId, (s) =>
      void s.storage.sql.exec(
        "UPDATE approval SET state = 'approved', decidedAt = ?, decidedBy = ? WHERE approvalId = ?",
        s.now(),
        JSON.stringify({ issuer: "papers-please:standing", subject: "S".repeat(22), credentialRef: "c".repeat(12) }),
        id,
      ),
    );
    const own = await page(w, ALICE, id);
    expect(own.status).toBe(200);
    const dom = await parsePage(await own.text());
    // the row is gone and no history line exists: the line without label or number
    expect(select(dom, "#standing-decided").map(textOf)).toEqual(["Approved automatically by one of your standing approvals. It is listed on Grants, where you can revoke it."]);
    const theirs = await page(w, BOB, id);
    const unknown = await page(w, BOB, UNKNOWN_ID);
    expect(theirs.status).toBe(404);
    expect(await theirs.text()).toBe(await unknown.text());
  });

  it("the approved page says, in one fixed line, that a standing approval was created and where to revoke it", async () => {
    const { w, aliceId, auth } = await setup();
    await setStanding(w);
    const id = await pendingFor(w, aliceId);
    const b = await postAs(w, ALICE, id, "begin", { standingLife: "60" });
    const { nonce, options } = (await b.json()) as { nonce: string; options: { challenge: string } };
    const res = await postAs(w, ALICE, id, "approve", { nonce, response: await auth.assert({ challenge: options.challenge, origin: w.origin, uv: true }) });
    expect(res.status).toBe(200);
    const dom = await parsePage(await res.text());
    const line = select(dom, "#standing-created");
    expect(line).toHaveLength(1);
    expect(select(line[0]!, "a").map((a) => a.attrs.get("href"))).toEqual(["/grants"]);
    expect(select(line[0]!, "[data-field]")).toHaveLength(0);

    // an ordinary passkey approval: no such line, and a later GET of the page has none either
    const plain = await pendingFor(w, aliceId, { limits: { openPerUser: 20 } });
    const { res: r2 } = await passkeyApprove(w, ALICE, plain, auth);
    expect(r2.status).toBe(200);
    expect(await r2.text()).not.toContain("standing-created");
    expect(await (await page(w, ALICE, id)).text()).not.toContain("standing-created");
  });
});

// ---------------------------------------------------------------------------
// S16 (owner decision, 2026-12-09): no timed standing approval without a stored push subscription when the
// level in force needs a push; the block shows a fixed prompt linking to /devices when there is none.

describe("approval routes: timed standing approvals need a stored subscription (S16)", () => {
  const dropSubscriptions = (w: World, userId: string) => w.inUser(userId, (s) => void deleteAllSubscriptions(s));

  it("begin with a push level and no subscription answers 400 standing no_subscription; nothing staged; (no) and a plain begin still work", async () => {
    const { w, aliceId } = await setup();
    await setStanding(w);
    const id = await pendingFor(w, aliceId);
    await dropSubscriptions(w, aliceId);
    const r = await postAs(w, ALICE, id, "begin", { standingLife: "60", standingNotify: "push" });
    expect(r.status).toBe(400);
    expect(await r.json()).toEqual({ error: "standing", detail: "no_subscription" });
    expect(await stagedOf(w, aliceId)).toHaveLength(0);
    expect((await postAs(w, ALICE, id, "begin", { standingLife: "no" })).status).toBe(200);
    expect((await postAs(w, ALICE, id, "begin")).status).toBe(200);
    // a history level needs none
    expect((await postAs(w, ALICE, id, "begin", { standingLife: "60", standingNotify: "history" })).status).toBe(200);
  });

  it("the subscription removed between begin and approve: 403, the approval stays pending, no row", async () => {
    const { w, aliceId, auth } = await setup();
    await setStanding(w);
    const id = await pendingFor(w, aliceId);
    const b = await postAs(w, ALICE, id, "begin", { standingLife: "60", standingNotify: "push" });
    expect(b.status).toBe(200);
    const { nonce, options } = (await b.json()) as { nonce: string; options: { challenge: string } };
    await dropSubscriptions(w, aliceId);
    const response = await auth.assert({ challenge: options.challenge, origin: w.origin, uv: true });
    const r = await postAs(w, ALICE, id, "approve", { nonce, response });
    expect(r.status).toBe(403);
    expect(await stateOf(w, aliceId, id)).toBe("pending");
    expect(await standingRowsOf(w, aliceId)).toHaveLength(0);
  });

  it("the block shows the fixed prompt with a link to /devices only when the owner has no subscription", async () => {
    const { w, aliceId } = await setup();
    await setStanding(w);
    const id = await pendingFor(w, aliceId);
    const withSub = (await pageDom(w, id)).html;
    expect(withSub).toContain('id="standing"');
    expect(withSub).not.toContain(NO_SUBSCRIPTION_LINE);
    expect(withSub).not.toContain('id="standing-no-subscription"');
    await dropSubscriptions(w, aliceId);
    const { html, dom } = await pageDom(w, id);
    const prompt = select(dom, "#standing #standing-no-subscription");
    expect(prompt).toHaveLength(1);
    expect(textOf(prompt[0]!)).toBe(`${NO_SUBSCRIPTION_LINE} Devices`);
    expect(select(dom, '#standing-no-subscription a[href="/devices"]')).toHaveLength(1);
    // the rest of the page is exactly the page with a subscription
    expect(html.replace(noSubscriptionPrompt(), "")).toBe(withSub);
  });
});

describe("approval routes: signing requests (plan P10)", async () => {
  const { signPending, signPolicy } = await import("../../support/sign-pending");
  const { SIGN_FORWARDED_WARNING, STANDING_SIGN_LOGIN_LINE } = await import("../../../src/site/pages/approval-blocks");
  const REPO = { root: "/home/u/repo-root-marker", origin: "git@example.invalid:o/origin-marker.git" };

  async function signWorld(sign: Parameters<typeof signPolicy>[0] = { usesPerHour: 100 }) {
    const st = await setup();
    const policy = signPolicy(sign);
    await st.w.tenantDo.setPolicy(policyDoc(policy), "admin");
    return { ...st, policy };
  }

  it("GET /r/<id> of a login, a forwarded login, a git commit, a git tag and another namespace shows the derived facts, the git message only in its own block, and nothing of the signed data, the encoded message or a signature", async () => {
    const { w, aliceId, policy } = await signWorld();
    const cases = [
      { purpose: "login" as const },
      { purpose: "login" as const, opts: { binds: 3 } },
      { purpose: "sshsig" as const, opts: { repo: REPO } },
      { purpose: "sshsig" as const, opts: { repo: REPO, message: new TextEncoder().encode(`object ${"c".repeat(40)}\ntype commit\ntag tag-name-marker\ntagger T <t@example.invalid> 1765900000 +1100\n\ntag-body-marker\n`) } },
      { purpose: "sshsig" as const, opts: { namespace: "file" } },
    ];
    for (const shape of cases) {
      const p = await w.inUser(aliceId, (s) => signPending(s, shape, { policy }));
      const { html, dom } = await pageDom(w, p.approvalId);
      const main = select(dom, "main")[0]!;
      expect(main.attrs.get("data-kind")).toBe("ssh-sign");
      expect(html).toContain(p.keyFingerprint);
      // never the signed data, the message, a signature or the key blob
      const wire = p.wire as { data: string; publicKey: string; login?: { binds: { signature: string; sessionId: string }[] }; sshsig?: { message: string } };
      expect(html).not.toContain(wire.data);
      expect(html).not.toContain(wire.publicKey);
      for (const b of wire.login?.binds ?? []) {
        expect(html).not.toContain(b.signature);
        expect(html).not.toContain(b.sessionId);
      }
      if (wire.sshsig !== undefined) expect(html).not.toContain(wire.sshsig.message);
      // the git message is shown (SR-D24 as amended by SR-D35), once, and only inside its own page-drawn block
      const opts = (shape as { opts?: { message?: Uint8Array; repo?: unknown } }).opts;
      const messageLines = select(dom, ".what dl.sign-message ol.sign-message-lines li").map((n) => textOf(n));
      if (opts?.message !== undefined) {
        expect(messageLines).toContain("tag-body-marker");
        expect(html.split("tag-body-marker")).toHaveLength(2);
      } else if (opts?.repo !== undefined) {
        expect(messageLines).toEqual(expect.arrayContaining(["message-line-marker", "body-marker"]));
        expect(html.split("body-marker")).toHaveLength(2);
      } else {
        expect(messageLines).toEqual([]);
        expect(html).not.toContain("body-marker");
      }
      if (shape.purpose === "login") {
        expect(html).toContain("git-user-marker");
        for (const h of p.hosts) expect(html).toContain(h.fingerprint);
        expect(select(dom, "#sign-forwarded").map((n) => textOf(n))).toEqual(p.hosts.length > 1 ? [SIGN_FORWARDED_WARNING] : []);
        expect(select(dom, ".what ol.sign-hops li")).toHaveLength(p.hosts.length > 1 ? p.hosts.length : 0);
      } else if (shape.opts.repo !== undefined) {
        expect(textOf(select(dom, ".sign-reported")[0]!)).toContain("repo-root-marker");
        expect(html).toContain("origin-marker");
      } else {
        expect(select(dom, ".sign-reported")).toHaveLength(0);
        expect(textOf(select(dom, ".what dl.sign-sshsig")[0]!)).toContain('"file"');
      }
    }
  });

  it("the timed block is offered for a hostbound login and a git commit with a repo; not for a plain publickey login, git without a repo, another namespace or a non-commit git message", async () => {
    const { w, aliceId, policy } = await signWorld();
    const offered = [{ purpose: "login" as const }, { purpose: "sshsig" as const, opts: { repo: REPO } }];
    const notOffered = [
      { purpose: "login" as const, opts: { method: "publickey" as const } },
      { purpose: "sshsig" as const, opts: {} },
      { purpose: "sshsig" as const, opts: { namespace: "file" } },
      { purpose: "sshsig" as const, opts: { repo: REPO, message: new TextEncoder().encode("not a git object\n") } },
    ];
    for (const shape of offered) {
      const p = await w.inUser(aliceId, (s) => signPending(s, shape, { policy }));
      const { dom } = await pageDom(w, p.approvalId);
      expect(select(dom, "section#standing")).toHaveLength(1);
      expect(select(dom, "#standingUsesPerHour")[0]!.attrs.get("max")).toBe("100");
    }
    for (const shape of notOffered) {
      const p = await w.inUser(aliceId, (s) => signPending(s, shape, { policy }));
      const { dom } = await pageDom(w, p.approvalId);
      expect(select(dom, "section#standing")).toHaveLength(0);
      const b = await postAs(w, ALICE, p.approvalId, "begin", { standingLife: "60" });
      expect(b.status).toBe(400);
      expect(await b.json()).toEqual({ error: "standing", detail: "not_offered" });
    }
  });

  it("GET /r/<id> of a hash-only SSHSIG (SB28a) shows the fixed warning first, the full hash in the contract's groups and no timed block; a begin is not_offered", async () => {
    const { SSHSIG_HASH_ONLY_WARNING } = await import("@papers-please/contract");
    const { w, aliceId, policy } = await signWorld();
    for (const opts of [{}, { hops: 2 }]) {
      const p = await w.inUser(aliceId, (s) => signPending(s, { purpose: "hash", opts }, { policy }));
      const { dom, html } = await pageDom(w, p.approvalId);
      expect(textOf(select(dom, ".warn#sign-hash-only")[0]!)).toBe(SSHSIG_HASH_ONLY_WARNING);
      expect(html.indexOf('id="sign-hash-only"')).toBeLessThan(html.indexOf('class="what'));
      const hashRow = textOf(select(dom, "dl.sign-hash")[0]!);
      // SHA-512 in 16 groups of 8 hex digits, as the contract's Display gives it
      expect(hashRow).toMatch(/Hash(?:[0-9a-f]{8} ){15}[0-9a-f]{8}/);
      expect(hashRow).toContain(opts.hops === undefined ? "no session bind (local, or forwarded by a client that does not bind)" : "yes, through 2 hops");
      expect(select(dom, "ol.sign-hops li")).toHaveLength(opts.hops ?? 0);
      expect(select(dom, "section#standing")).toHaveLength(0);
      const b = await postAs(w, ALICE, p.approvalId, "begin", { standingLife: "60" });
      expect(b.status).toBe(400);
      expect(await b.json()).toEqual({ error: "standing", detail: "not_offered" });
    }
  });

  it("approving a login with 24 h through the routes creates SB17's timed row", async () => {
    const { w, aliceId, auth, policy } = await signWorld();
    const p = await w.inUser(aliceId, (s) => signPending(s, { purpose: "login" }, { policy }));
    const { dom } = await pageDom(w, p.approvalId);
    expect(textOf(select(dom, "#standing-sign")[0]!)).toBe(STANDING_SIGN_LOGIN_LINE);
    const b = await postAs(w, ALICE, p.approvalId, "begin", { standingLife: "1440" });
    expect(b.status).toBe(200);
    const { nonce, options } = (await b.json()) as { nonce: string; options: { challenge: string } };
    const ok = await postAs(w, ALICE, p.approvalId, "approve", { nonce, response: await auth.assert({ challenge: options.challenge, origin: w.origin, uv: true }) });
    expect(ok.status).toBe(200);
    const rows = await standingRowsOf(w, aliceId);
    expect(rows).toHaveLength(1);
    expect(JSON.parse(rows[0]!.spec)).toStrictEqual({
      kind: "timed",
      life: { minutes: 1440 },
      limits: { notify: "history", usesPerHour: 100 },
      matcher: { callerKind: "sign", deviceId: p.deviceId, entryRef: "ssh-key-ref", keyFingerprint: p.keyFingerprint, purpose: "login", login: { user: "git-user-marker", destinations: [p.hosts[0]!.fingerprint], hops: [] } },
    });
  });
});

// ---------------------------------------------------------------------------
// The review box's server side (card UI, SR-D23): the tick on red and dangerous, no standing offer from them

type ReviewSeed = "reviewing" | "out-of-scope" | "matches" | "incomplete" | "contradicts" | "dangerous" | "not-reviewed";

/** Replaces `approvalId`'s review row with one in state `seed` (a provider row: no files). */
async function seedReview(w: World, userId: string, approvalId: string, seed: ReviewSeed): Promise<void> {
  await w.inUser(userId, (s) => {
    const sql = s.storage.sql;
    ensureUserSchema(sql);
    sql.exec("DELETE FROM review_content WHERE approvalId = ?", approvalId);
    sql.exec("DELETE FROM review WHERE approvalId = ?", approvalId);
    const now = s.now();
    s.storage.transactionSync(() =>
      insertReviewInTx(sql, {
        approvalId,
        kind: "provider",
        state: seed === "out-of-scope" ? "out-of-scope" : "reviewing",
        intentDigest: null,
        files: [],
        inline: [],
        unresolved: [],
        remote: [],
        contents: [],
        inputBytes: 0,
        deviceId: null,
        standingHold: null,
        deadline: seed === "out-of-scope" ? null : now + 75_000,
        createdAt: now,
      }),
    );
    if (seed === "reviewing" || seed === "out-of-scope") return;
    const outcome: ReviewOutcome =
      seed === "not-reviewed"
        ? { status: "not-reviewed", why: "timeout" }
        : {
            status: "reviewed",
            description: "Deletes one message.",
            accuracy: seed === "dangerous" ? "matches" : seed,
            dangerous: seed === "dangerous",
            reasons: seed === "dangerous" ? [{ code: "destruction", text: "Deletes data." }] : seed === "incomplete" ? [{ code: "undisclosed-action", text: "Not said." }] : [],
            remoteSeen: [],
            model: "test-model",
            promptVersion: "rv1",
            cacheHit: false,
          };
    expect(s.storage.transactionSync(() => completeReviewInTx(sql, approvalId, outcome, now))).toBe(true);
  });
}

const errorOf = async (r: Response) => ((await r.json()) as { error?: string; detail?: string });

describe("approval routes: the review tick and the standing offer (card UI, SR-D23)", () => {
  for (const seed of ["incomplete", "contradicts", "dangerous"] as const) {
    it(`${seed}: tier 2 begin and approve need reviewAck; with it the approval proceeds`, async () => {
      const { w, aliceId, auth } = await setup();
      const id = await pendingFor(w, aliceId, { tier: 2 });
      await seedReview(w, aliceId, id, seed);
      // the page carries the tick
      expect((await pageDom(w, id)).html).toContain('id="review-ack"');
      for (const body of [{}, { reviewAck: "on" }, { reviewAck: 1 }, { reviewAck: false }]) {
        const r = await postAs(w, ALICE, id, "begin", body);
        expect(r.status, JSON.stringify(body)).toBe(400);
        expect(await errorOf(r)).toEqual({ error: "review_ack" });
      }
      const b = await postAs(w, ALICE, id, "begin", { reviewAck: true });
      expect(b.status).toBe(200);
      const { nonce, options } = (await b.json()) as { nonce: string; options: { challenge: string } };
      const response = await auth.assert({ challenge: options.challenge, origin: w.origin, uv: true });
      // approve re-checks: without the tick, refused and still pending
      const no = await postAs(w, ALICE, id, "approve", { nonce, response });
      expect(no.status).toBe(400);
      expect(await errorOf(no)).toEqual({ error: "review_ack" });
      expect(await stateOf(w, aliceId, id)).toBe("pending");
      const ok = await postAs(w, ALICE, id, "approve", { nonce, response, reviewAck: true });
      expect(ok.status).toBe(200);
      expect(await stateOf(w, aliceId, id)).toBe("approved");
    });
  }

  it("red, tier 1: approve needs reviewAck; with it the approval proceeds; decline never does", async () => {
    const { w, aliceId } = await setup();
    const id = await pendingFor(w, aliceId, { tier: 1 });
    await seedReview(w, aliceId, id, "incomplete");
    const no = await postAs(w, ALICE, id, "approve");
    expect(no.status).toBe(400);
    expect(await stateOf(w, aliceId, id)).toBe("pending");
    expect((await postAs(w, ALICE, id, "approve", { reviewAck: true })).status).toBe(200);
    expect(await stateOf(w, aliceId, id)).toBe("approved");
    const other = await pendingFor(w, aliceId, { tier: 1 });
    await seedReview(w, aliceId, other, "dangerous");
    expect((await postAs(w, ALICE, other, "decline")).status).toBe(200);
    expect(await stateOf(w, aliceId, other)).toBe("denied");
  });

  for (const seed of ["matches", "not-reviewed", "out-of-scope", "reviewing"] as const) {
    it(`${seed}: no tick is needed (tier 2 begin, tier 1 approve)`, async () => {
      const { w, aliceId, auth } = await setup();
      const id = await pendingFor(w, aliceId, { tier: 2 });
      await seedReview(w, aliceId, id, seed);
      expect((await pageDom(w, id)).html).not.toContain('id="review-ack"');
      const { res } = await passkeyApprove(w, ALICE, id, auth);
      expect(res.status).toBe(200);
      const t1 = await pendingFor(w, aliceId, { tier: 1 });
      await seedReview(w, aliceId, t1, seed);
      expect((await postAs(w, ALICE, t1, "approve")).status).toBe(200);
    });
  }

  it("a review that turned red after begin: approve without the tick is refused (the reviewing page showed none)", async () => {
    const { w, aliceId, auth } = await setup();
    const id = await pendingFor(w, aliceId, { tier: 2 });
    await seedReview(w, aliceId, id, "reviewing");
    const b = await postAs(w, ALICE, id, "begin");
    expect(b.status).toBe(200);
    const { nonce, options } = (await b.json()) as { nonce: string; options: { challenge: string } };
    await w.inUser(aliceId, (s) =>
      s.storage.transactionSync(() =>
        completeReviewInTx(s.storage.sql, id, { status: "reviewed", description: "x", accuracy: "contradicts", dangerous: false, reasons: [], remoteSeen: [], model: "test-model", promptVersion: "rv1", cacheHit: false }, s.now()),
      ),
    );
    const response = await auth.assert({ challenge: options.challenge, origin: w.origin, uv: true });
    expect((await postAs(w, ALICE, id, "approve", { nonce, response })).status).toBe(400);
    expect(await stateOf(w, aliceId, id)).toBe("pending");
  });

  for (const seed of ["incomplete", "contradicts", "dangerous", "reviewing"] as const) {
    it(`${seed}: the timed offer is not rendered and a forged standing begin is refused`, async () => {
      const { w, aliceId } = await setup();
      await setStanding(w);
      const { approvalId } = await standingDevice(w, aliceId);
      // control: offered before the review row says otherwise
      expect((await pageDom(w, approvalId)).html).toContain('id="standing"');
      await seedReview(w, aliceId, approvalId, seed);
      expect((await pageDom(w, approvalId)).html).not.toContain('id="standing"');
      const r = await postAs(w, ALICE, approvalId, "begin", { standingLife: "60", reviewAck: true });
      expect(r.status).toBe(400);
      expect(await errorOf(r)).toEqual({ error: "standing", detail: "not_offered" });
      expect(await stagedOf(w, aliceId)).toHaveLength(0);
    });
  }

  it("green, amber and grey keep the timed offer", async () => {
    for (const seed of ["matches", "not-reviewed", "out-of-scope"] as const) {
      const { w, aliceId } = await setup();
      await setStanding(w);
      const { approvalId } = await standingDevice(w, aliceId);
      await seedReview(w, aliceId, approvalId, seed);
      expect((await pageDom(w, approvalId)).html, seed).toContain('id="standing"');
      expect((await postAs(w, ALICE, approvalId, "begin", { standingLife: "60" })).status, seed).toBe(200);
    }
  });
});

describe("approval routes: a review after the 30-day purge (card UI, SR-D39)", () => {
  it("the decided page and the home history render the retained facts only, with no error", async () => {
    const { w, aliceId } = await setup();
    const id = await pendingFor(w, aliceId, { tier: 1, reason: "Purge-marker intent text." });
    await seedReview(w, aliceId, id, "incomplete");
    expect((await postAs(w, ALICE, id, "approve", { reviewAck: true })).status).toBe(200);
    const before = await (await page(w, ALICE, id)).text();
    expect(before).toContain("Deletes one message.");
    await w.inUser(aliceId, (s) => s.storage.transactionSync(() => purgeReviewContent(s.storage.sql, s.now() + 31 * 86_400_000)));
    const res = await page(w, ALICE, id);
    expect(res.status).toBe(200);
    const html = await res.text();
    expect(html).toContain('id="review-purged"');
    expect(html).toContain('data-review="incomplete"');
    expect(html).not.toContain("Deletes one message.");
    expect(html).not.toContain("Purge-marker");
    const home = await homePage(w.get("/"), await w.ctx(ALICE, "/"));
    expect(home.status).toBe(200);
    const homeHtml = await home.text();
    expect(homeHtml).toContain(">Review: incomplete</span>");
    expect(homeHtml).not.toContain("Deletes one message.");
    // no review text: the review row here was seeded after the create, so the created row's own stored reason
    // (written before any review row existed; S3 omits it when the row exists at create) is not this card's to judge
    expect(homeHtml).not.toContain("Agent says");
    expect(homeHtml).not.toContain("Independent review");
  });
});
