// SPDX-License-Identifier: BUSL-1.1
import { describe, expect, it } from "vitest";
import { bindingDigestOf, purposeChallenge } from "../../src/passkeys/challenge";
import { identityRefOf } from "../../src/site/csrf";
import { ADMIN_ID, AdminWorld, ALICE } from "../site/routes/admin-support";
import { decrypt, UA } from "../support/push-receiver";

const RP = { rpID: "approve-acme.example.test", origin: "https://approve-acme.example.test" };

async function ceremony(w: AdminWorld, userId: string, body: unknown) {
  const identityRef = await identityRefOf(ADMIN_ID);
  const bindingDigest = await bindingDigestOf(body);
  const begun = await w.user(userId).beginAdminAssertion({ identityRef, rpID: RP.rpID, bindingDigest });
  return { identityRef, bindingDigest, begun };
}

describe("admin service: the admin's own assertion ceremony (§3.5, Q10)", () => {
  it("mints a nonce bound to purpose admin and the body digest, with this user's passkeys allowed", async () => {
    const w = new AdminWorld();
    const { userId, auth } = await w.enrol(ADMIN_ID, "tenant_admin");
    const { begun, bindingDigest } = await ceremony(w, userId, { action: "x", body: { a: 1 } });
    expect(begun).not.toBeNull();
    const c = await purposeChallenge("admin", begun!.nonce, "acme", userId, bindingDigest);
    expect(begun!.options.challenge).toBe(c.b64url);
    expect(begun!.options.allowCredentials?.map((x) => x.id)).toEqual([auth.id]);
  });

  it("is refused (null) for a user with no usable passkey", async () => {
    const w = new AdminWorld();
    const userId = (await w.tenantDo.createUser({ email: "x@example.test", role: "tenant_admin" })).userId;
    expect((await ceremony(w, userId, { a: 1 })).begun).toBeNull();
  });

  it("verifies once; a replay of the same assertion is refused as replay and suspends nothing", async () => {
    const w = new AdminWorld();
    const { userId, auth } = await w.enrol(ADMIN_ID, "tenant_admin");
    const { identityRef, bindingDigest, begun } = await ceremony(w, userId, { a: 1 });
    const assertion = await auth.assert({ challenge: begun!.options.challenge, origin: RP.origin, uv: true });
    const finish = () => w.user(userId).finishAdminAssertion({ identityRef, ...RP, nonce: begun!.nonce, bindingDigest, assertion: assertion as never });
    expect(await finish()).toEqual({ ok: true, credentialId: auth.id });
    expect(await finish()).toEqual({ ok: false, reason: "replay" });
    const creds = await w.user(userId).listCredentials();
    expect(creds.every((c) => c.suspendedAt === null)).toBe(true);
  });

  it("an assertion bound to body A cannot finish for body B", async () => {
    const w = new AdminWorld();
    const { userId, auth } = await w.enrol(ADMIN_ID, "tenant_admin");
    const a = await ceremony(w, userId, { action: "deprovision", body: { userId: "A" } });
    const assertion = await auth.assert({ challenge: a.begun!.options.challenge, origin: RP.origin, uv: true });
    const otherDigest = await bindingDigestOf({ action: "deprovision", body: { userId: "B" } });
    const r = await w.user(userId).finishAdminAssertion({ identityRef: a.identityRef, ...RP, nonce: a.begun!.nonce, bindingDigest: otherDigest, assertion: assertion as never });
    expect(r.ok).toBe(false);
    // the nonce for A is still unused: A itself still verifies
    const ok = await w.user(userId).finishAdminAssertion({ identityRef: a.identityRef, ...RP, nonce: a.begun!.nonce, bindingDigest: a.bindingDigest, assertion: assertion as never });
    expect(ok.ok).toBe(true);
  });

  it("an assertion for another identity's nonce is refused", async () => {
    const w = new AdminWorld();
    const { userId, auth } = await w.enrol(ADMIN_ID, "tenant_admin");
    const a = await ceremony(w, userId, { a: 1 });
    const assertion = await auth.assert({ challenge: a.begun!.options.challenge, origin: RP.origin, uv: true });
    const r = await w.user(userId).finishAdminAssertion({
      identityRef: await identityRefOf(ALICE),
      ...RP,
      nonce: a.begun!.nonce,
      bindingDigest: a.bindingDigest,
      assertion: assertion as never,
    });
    expect(r).toEqual({ ok: false, reason: "replay" });
  });
});

describe("admin service: recovery notice (§5.7)", () => {
  it("sends the fixed recovery payload to every subscription of the user", async () => {
    const w = new AdminWorld();
    const userId = (await w.tenantDo.createUser({ email: ALICE.email!, role: "user" })).userId;
    for (const n of [1, 2]) {
      await w.user(userId).addSubscription(
        { endpoint: `https://fcm.googleapis.com/fcm/send/dev-${n}`, keys: { p256dh: UA.publicKey, auth: UA.auth } },
        { vapidKeyId: "0123456789abcdef", userAgentLabel: `Device ${n}` },
      );
    }
    const r = await w.user(userId).sendRecoveryNotice({ host: "approve-acme.example.test" });
    expect(r).toEqual({ sent: 2, notified: 2 });
    expect(w.push.sent).toHaveLength(2);
    for (const req of w.push.sent) {
      const plain = await decrypt(req.body, UA.publicKey, UA.privateD, UA.auth);
      expect(JSON.parse(new TextDecoder().decode(plain))).toEqual({
        web_push: 8030,
        notification: { title: "Account recovery started", body: "Open to review.", navigate: "https://approve-acme.example.test/devices" },
      });
    }
  });

  it("removes a subscription the push service says is gone", async () => {
    const w = new AdminWorld();
    const userId = (await w.tenantDo.createUser({ email: ALICE.email!, role: "user" })).userId;
    const endpoint = "https://fcm.googleapis.com/fcm/send/gone";
    await w.user(userId).addSubscription({ endpoint, keys: { p256dh: UA.publicKey, auth: UA.auth } }, { vapidKeyId: "0123456789abcdef", userAgentLabel: "Old" });
    w.push.status.set(endpoint, 410);
    expect(await w.user(userId).sendRecoveryNotice({ host: "approve-acme.example.test" })).toEqual({ sent: 1, notified: 0 });
    expect(await w.user(userId).listSubscriptions()).toHaveLength(0);
  });

  it("sends nothing to a user with no subscription", async () => {
    const w = new AdminWorld();
    const userId = (await w.tenantDo.createUser({ email: ALICE.email!, role: "user" })).userId;
    expect(await w.user(userId).sendRecoveryNotice({ host: "approve-acme.example.test" })).toEqual({ sent: 0, notified: 0 });
  });
});
