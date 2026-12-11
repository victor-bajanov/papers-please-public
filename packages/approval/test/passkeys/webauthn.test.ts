// SPDX-License-Identifier: BUSL-1.1
/**
 * Lifted from spikes/a11-webauthn/test/webauthn.workerd.test.ts (A11, 15
 * tests) and amended for Q3: options carry our own challenge, assertion
 * options carry the user's credential ids, the assertion's userHandle must be
 * the expected user, registration returns the backup flags and AAGUID, and a
 * refusal reason is a fixed code. Runs inside workerd.
 */
import { verifyAuthenticationResponse, verifyRegistrationResponse } from "@simplewebauthn/server";
import { isoBase64URL } from "@simplewebauthn/server/helpers";
import { describe, expect, it } from "vitest";
import {
  REFUSAL_REASONS,
  authenticationOptions,
  counterAcceptable,
  registrationOptions,
  userHandleBytes,
  verifyAssertion,
  verifyRegistration,
} from "../../src/passkeys/webauthn";
import { b64url } from "../../src/util/bytes";
import { newUserId } from "../../src/util/ids";
import {
  UPSTREAM_ORIGIN,
  UPSTREAM_RPID,
  assertionChallenge,
  assertionResponse,
  attestationNone,
  attestationNoneChallenge,
  attestationPacked,
  attestationPackedChallenge,
  attestationPackedX5C,
  attestationPackedX5CChallenge,
  credential as upstreamCredential,
} from "../fixtures/simplewebauthn-upstream";
import { SoftAuthenticator } from "../support/softauth";

const RPID = "approve-acme.example.test";
const ORIGIN = `https://${RPID}`;

function challengeBytes(): Uint8Array<ArrayBuffer> {
  return crypto.getRandomValues(new Uint8Array(32));
}

describe("runtime", () => {
  it("is workerd, not Node", () => {
    expect(navigator.userAgent).toBe("Cloudflare-Workers");
  });
});

describe("upstream fixtures (library test suite, v14.1.0)", () => {
  it("verifies packed (EC2 self-attestation) registration: ES256 signature path", async () => {
    const v = await verifyRegistrationResponse({
      response: attestationPacked,
      expectedChallenge: attestationPackedChallenge,
      expectedOrigin: UPSTREAM_ORIGIN,
      expectedRPID: UPSTREAM_RPID,
    });
    expect(v.verified).toBe(true);
    expect(v.registrationInfo?.fmt).toBe("packed");
    expect(v.registrationInfo?.credential.counter).toBe(1589874425);
  });

  it("verifies packed x5c registration: X.509 parsing path", async () => {
    const v = await verifyRegistrationResponse({
      response: attestationPackedX5C,
      expectedChallenge: attestationPackedX5CChallenge,
      expectedOrigin: UPSTREAM_ORIGIN,
      expectedRPID: UPSTREAM_RPID,
      requireUserVerification: false,
    });
    expect(v.verified).toBe(true);
    expect(v.registrationInfo?.credential.counter).toBe(28);
  });

  it("verifies none-attestation registration", async () => {
    const v = await verifyRegistrationResponse({
      response: attestationNone,
      expectedChallenge: attestationNoneChallenge,
      expectedOrigin: UPSTREAM_ORIGIN,
      expectedRPID: UPSTREAM_RPID,
    });
    expect(v.verified).toBe(true);
    expect(v.registrationInfo?.fmt).toBe("none");
    expect(v.registrationInfo?.credential.id).toBe(attestationNone.id);
  });

  it("verifies an ES256 assertion and returns the new counter", async () => {
    const v = await verifyAuthenticationResponse({
      response: assertionResponse,
      expectedChallenge: assertionChallenge,
      expectedOrigin: UPSTREAM_ORIGIN,
      expectedRPID: UPSTREAM_RPID,
      credential: upstreamCredential,
      requireUserVerification: false,
    });
    expect(v.verified).toBe(true);
    expect(v.authenticationInfo.newCounter).toBe(144);
  });

  it("rejects the same assertion with one signature byte flipped", async () => {
    const sig = isoBase64URL.toBuffer(assertionResponse.response.signature);
    sig[sig.length - 1] = sig[sig.length - 1]! ^ 0x01;
    const tampered = {
      ...assertionResponse,
      response: { ...assertionResponse.response, signature: isoBase64URL.fromBuffer(sig) },
    };
    const v = await verifyAuthenticationResponse({
      response: tampered,
      expectedChallenge: assertionChallenge,
      expectedOrigin: UPSTREAM_ORIGIN,
      expectedRPID: UPSTREAM_RPID,
      credential: upstreamCredential,
      requireUserVerification: false,
    }).catch(() => ({ verified: false }));
    expect(v.verified).toBe(false);
  });

  it("rejects the upstream assertion when UV is required (fixture has UV=0)", async () => {
    await expect(
      verifyAuthenticationResponse({
        response: assertionResponse,
        expectedChallenge: assertionChallenge,
        expectedOrigin: UPSTREAM_ORIGIN,
        expectedRPID: UPSTREAM_RPID,
        credential: upstreamCredential,
        requireUserVerification: true,
      }),
    ).rejects.toThrow(/verif/i);
  });
});

/** Registers a fresh soft authenticator for `userId` and returns it with the stored credential. */
async function enrolled(userId: string, extra: { backupEligible?: boolean; backupState?: boolean } = {}) {
  const auth = await SoftAuthenticator.create(RPID);
  const challenge = challengeBytes();
  const ro = await registrationOptions({ rpID: RPID, rpName: "Papers Please", userId, userName: "u", challenge, excludeCredentialIds: [] });
  const reg = await verifyRegistration({
    response: await auth.register({ challenge: ro.challenge, origin: ORIGIN, userId: userHandleBytes(userId), uv: true, fmt: "none", ...extra }),
    expectedChallenge: ro.challenge,
    origin: ORIGIN,
    rpID: RPID,
  });
  if (!reg.ok) throw new Error(reg.reason);
  return { auth, credential: reg.credential };
}

describe("design s5.8 policy wrappers", () => {
  const userId = newUserId();

  it("registration options: discoverable, UV required, attestation none, RP ID = host, our challenge", async () => {
    const challenge = challengeBytes();
    const o = await registrationOptions({
      rpID: RPID,
      rpName: "Papers Please",
      userId,
      userName: "user-1",
      challenge,
      excludeCredentialIds: ["AAAA"],
    });
    expect(o.rp.id).toBe(RPID);
    expect(o.authenticatorSelection?.residentKey).toBe("required");
    expect(o.authenticatorSelection?.requireResidentKey).toBe(true);
    expect(o.authenticatorSelection?.userVerification).toBe("required");
    expect(o.attestation).toBe("none");
    // user.id is the userId's 16 bytes, so its base64url is the userId itself
    expect(o.user.id).toBe(userId);
    expect(o.excludeCredentials?.map((c) => c.id)).toEqual(["AAAA"]);
    expect(o.pubKeyCredParams.map((p) => p.alg)).toContain(-7);
    expect(o.challenge).toBe(b64url(challenge));
  });

  it("authentication options: UV required, allowCredentials = the given ids, our challenge", async () => {
    const challenge = challengeBytes();
    const o = await authenticationOptions({ rpID: RPID, challenge, allowCredentialIds: ["AAAA", "BBBB"] });
    expect(o.rpId).toBe(RPID);
    expect(o.userVerification).toBe("required");
    expect(o.allowCredentials?.map((c) => c.id)).toEqual(["AAAA", "BBBB"]);
    expect(o.allowCredentials?.every((c) => c.type === "public-key")).toBe(true);
    expect(o.challenge).toBe(b64url(challenge));
  });

  for (const fmt of ["none", "packed"] as const) {
    it(`software authenticator (${fmt}): register then assert with UV, discoverable`, async () => {
      const auth = await SoftAuthenticator.create(RPID);
      const ro = await registrationOptions({
        rpID: RPID,
        rpName: "Papers Please",
        userId,
        userName: "user-1",
        challenge: challengeBytes(),
        excludeCredentialIds: [],
      });
      const regResp = await auth.register({ challenge: ro.challenge, origin: ORIGIN, userId: userHandleBytes(userId), uv: true, fmt });
      const reg = await verifyRegistration({ response: regResp, expectedChallenge: ro.challenge, origin: ORIGIN, rpID: RPID });
      if (!reg.ok) throw new Error(reg.reason);
      expect(reg.credential.id).toBe(regResp.id);
      expect(reg.credential.aaguid).toBe("00000000-0000-0000-0000-000000000000");
      expect(reg.credential.backupEligible).toBe(false);
      expect(reg.credential.backupState).toBe(false);
      expect(reg.credential.transports).toEqual(["internal", "hybrid"]);

      const ao = await authenticationOptions({ rpID: RPID, challenge: challengeBytes(), allowCredentialIds: [reg.credential.id] });
      const authResp = await auth.assert({ challenge: ao.challenge, origin: ORIGIN, uv: true });
      // Discoverable: the response carries the user handle, the server finds the credential by id.
      expect(authResp.response.userHandle).toBe(userId);
      const res = await verifyAssertion({
        response: authResp,
        expectedChallenge: ao.challenge,
        origin: ORIGIN,
        rpID: RPID,
        credential: reg.credential,
        userId,
      });
      if (!res.ok) throw new Error(res.reason);
      expect(res.userVerified).toBe(true);
      expect(res.newCounter).toBe(1);
    });
  }

  it("registration returns the backup flags and the AAGUID", async () => {
    const auth = await SoftAuthenticator.create(RPID);
    const ro = await registrationOptions({ rpID: RPID, rpName: "C", userId, userName: "u", challenge: challengeBytes(), excludeCredentialIds: [] });
    const aaguid = Uint8Array.from({ length: 16 }, (_, i) => i + 1);
    const reg = await verifyRegistration({
      response: await auth.register({ challenge: ro.challenge, origin: ORIGIN, userId: userHandleBytes(userId), uv: true, fmt: "none", backupEligible: true, backupState: true, aaguid }),
      expectedChallenge: ro.challenge,
      origin: ORIGIN,
      rpID: RPID,
    });
    if (!reg.ok) throw new Error(reg.reason);
    expect(reg.credential.backupEligible).toBe(true);
    expect(reg.credential.backupState).toBe(true);
    expect(reg.credential.aaguid).toBe("01020304-0506-0708-090a-0b0c0d0e0f10");
  });

  it("refuses registration without UV", async () => {
    const auth = await SoftAuthenticator.create(RPID);
    const ro = await registrationOptions({ rpID: RPID, rpName: "C", userId, userName: "u", challenge: challengeBytes(), excludeCredentialIds: [] });
    const resp = await auth.register({ challenge: ro.challenge, origin: ORIGIN, userId: userHandleBytes(userId), uv: false, fmt: "none" });
    const reg = await verifyRegistration({ response: resp, expectedChallenge: ro.challenge, origin: ORIGIN, rpID: RPID });
    expect(reg).toEqual({ ok: false, reason: "not_verified" });
  });

  it("refuses an assertion without UV, with a wrong origin, or with a wrong challenge", async () => {
    const { auth, credential } = await enrolled(userId);
    const ao = await authenticationOptions({ rpID: RPID, challenge: challengeBytes(), allowCredentialIds: [credential.id] });
    const verify = (response: Awaited<ReturnType<SoftAuthenticator["assert"]>>, expectedChallenge = ao.challenge) =>
      verifyAssertion({ response, expectedChallenge, origin: ORIGIN, rpID: RPID, credential, userId });

    expect((await verify(await auth.assert({ challenge: ao.challenge, origin: ORIGIN, uv: false }))).ok).toBe(false);
    expect((await verify(await auth.assert({ challenge: ao.challenge, origin: "https://evil.example.com", uv: true }))).ok).toBe(false);
    const good = await auth.assert({ challenge: ao.challenge, origin: ORIGIN, uv: true });
    expect((await verify(good, b64url(challengeBytes()))).ok).toBe(false);
  });

  it("sign counter rule: both zero accepts; otherwise must strictly increase", () => {
    expect(counterAcceptable(0, 0)).toBe(true);
    expect(counterAcceptable(0, 1)).toBe(true);
    expect(counterAcceptable(5, 6)).toBe(true);
    expect(counterAcceptable(5, 5)).toBe(false);
    expect(counterAcceptable(5, 0)).toBe(false);
    expect(counterAcceptable(5, 4)).toBe(false);
  });

  it("refuses a replayed assertion whose counter did not increase", async () => {
    const { auth, credential } = await enrolled(userId);
    const ao = await authenticationOptions({ rpID: RPID, challenge: challengeBytes(), allowCredentialIds: [] });
    const r = await auth.assert({ challenge: ao.challenge, origin: ORIGIN, uv: true });
    const stored = { ...credential, counter: 7 }; // server already saw 7; authenticator says 1
    expect(await verifyAssertion({ response: r, expectedChallenge: ao.challenge, origin: ORIGIN, rpID: RPID, credential: stored, userId })).toEqual({
      ok: false,
      reason: "counter",
    });
  });

  it("a counterless authenticator (always zero) is accepted against a zero counter", async () => {
    const { auth, credential } = await enrolled(userId);
    const ao = await authenticationOptions({ rpID: RPID, challenge: challengeBytes(), allowCredentialIds: [] });
    const r = await auth.assert({ challenge: ao.challenge, origin: ORIGIN, uv: true, counterStep: 0 });
    const res = await verifyAssertion({ response: r, expectedChallenge: ao.challenge, origin: ORIGIN, rpID: RPID, credential, userId });
    expect(res).toEqual({ ok: true, newCounter: 0, userVerified: true });
  });
});

describe("P1-06 additions", () => {
  it("assertion with a userHandle of another user is refused", async () => {
    const userId = newUserId();
    const { auth, credential } = await enrolled(userId);
    const ao = await authenticationOptions({ rpID: RPID, challenge: challengeBytes(), allowCredentialIds: [] });
    const other = await auth.assert({ challenge: ao.challenge, origin: ORIGIN, uv: true, userHandle: userHandleBytes(newUserId()) });
    expect(await verifyAssertion({ response: other, expectedChallenge: ao.challenge, origin: ORIGIN, rpID: RPID, credential, userId })).toEqual({
      ok: false,
      reason: "user_handle",
    });
    const none = await auth.assert({ challenge: ao.challenge, origin: ORIGIN, uv: true, userHandle: null });
    expect(await verifyAssertion({ response: none, expectedChallenge: ao.challenge, origin: ORIGIN, rpID: RPID, credential, userId })).toEqual({
      ok: false,
      reason: "user_handle",
    });
  });

  it("an assertion by another credential id is credential_mismatch", async () => {
    const userId = newUserId();
    const a = await enrolled(userId);
    const b = await enrolled(userId);
    const ao = await authenticationOptions({ rpID: RPID, challenge: challengeBytes(), allowCredentialIds: [] });
    const r = await b.auth.assert({ challenge: ao.challenge, origin: ORIGIN, uv: true });
    expect(await verifyAssertion({ response: r, expectedChallenge: ao.challenge, origin: ORIGIN, rpID: RPID, credential: a.credential, userId })).toEqual({
      ok: false,
      reason: "credential_mismatch",
    });
  });

  it("a cross-origin (framed) assertion is refused", async () => {
    const userId = newUserId();
    const { auth, credential } = await enrolled(userId);
    const ao = await authenticationOptions({ rpID: RPID, challenge: challengeBytes(), allowCredentialIds: [] });
    for (const clientData of [{ crossOrigin: true }, { crossOrigin: true, topOrigin: "https://evil.test" }, { topOrigin: ORIGIN }]) {
      const r = await auth.assert({ challenge: ao.challenge, origin: ORIGIN, uv: true, clientData });
      expect((await verifyAssertion({ response: r, expectedChallenge: ao.challenge, origin: ORIGIN, rpID: RPID, credential, userId })).ok).toBe(false);
    }
  });

  it("reason is a fixed code, never a library message", async () => {
    const userId = newUserId();
    const { auth, credential } = await enrolled(userId);
    const ao = await authenticationOptions({ rpID: RPID, challenge: challengeBytes(), allowCredentialIds: [] });
    const good = await auth.assert({ challenge: ao.challenge, origin: ORIGIN, uv: true });
    const sig = isoBase64URL.toBuffer(good.response.signature);
    sig[10] = sig[10]! ^ 0xff;
    const cases: unknown[] = [
      await auth.assert({ challenge: ao.challenge, origin: "https://approve-acme.example.test.evil.test", uv: true }),
      await auth.assert({ challenge: ao.challenge, origin: ORIGIN, uv: false }),
      await auth.assert({ challenge: ao.challenge, origin: ORIGIN, uv: true, rpID: "approve-beta.example.test" }),
      { ...good, response: { ...good.response, signature: isoBase64URL.fromBuffer(sig) } },
      { ...good, response: { ...good.response, clientDataJSON: "!!!" } },
      { ...good, response: { ...good.response, authenticatorData: "AAAA" } },
      { ...good, rawId: "other" },
      { ...good, type: "password" },
      { ...good, response: null },
      null,
      "string",
      42,
    ];
    for (const response of cases) {
      const res = await verifyAssertion({
        response: response as never,
        expectedChallenge: ao.challenge,
        origin: ORIGIN,
        rpID: RPID,
        credential,
        userId,
      });
      expect(res.ok).toBe(false);
      if (res.ok) continue;
      expect(REFUSAL_REASONS).toContain(res.reason);
      expect(Object.keys(res).sort()).toEqual(["ok", "reason"]);
    }
    // and registration
    for (const response of [null, {}, { ...good }, { id: "x", rawId: "x", type: "public-key", response: { clientDataJSON: "e30", attestationObject: "AAAA" } }]) {
      const res = await verifyRegistration({ response: response as never, expectedChallenge: ao.challenge, origin: ORIGIN, rpID: RPID });
      expect(res.ok).toBe(false);
      if (!res.ok) expect(REFUSAL_REASONS).toContain(res.reason);
    }
  });

  it("refuses registration and assertion without user presence (UP)", async () => {
    const userId = newUserId();
    const auth = await SoftAuthenticator.create(RPID);
    const ro = await registrationOptions({ rpID: RPID, rpName: "C", userId, userName: "u", challenge: challengeBytes(), excludeCredentialIds: [] });
    const noUp = await auth.register({ challenge: ro.challenge, origin: ORIGIN, userId: userHandleBytes(userId), uv: true, up: false, fmt: "none" });
    expect(await verifyRegistration({ response: noUp, expectedChallenge: ro.challenge, origin: ORIGIN, rpID: RPID })).toEqual({ ok: false, reason: "not_verified" });
    const { auth: a2, credential } = await enrolled(userId);
    const ao = await authenticationOptions({ rpID: RPID, challenge: challengeBytes(), allowCredentialIds: [] });
    const r = await a2.assert({ challenge: ao.challenge, origin: ORIGIN, uv: true, up: false });
    expect(await verifyAssertion({ response: r, expectedChallenge: ao.challenge, origin: ORIGIN, rpID: RPID, credential, userId })).toEqual({
      ok: false,
      reason: "not_verified",
    });
  });

  it("every entry point refuses an RP ID that is not a lower-case host, and verifiers an origin other than https://<rpID>", async () => {
    const userId = newUserId();
    const { auth, credential } = await enrolled(userId);
    const ao = await authenticationOptions({ rpID: RPID, challenge: challengeBytes(), allowCredentialIds: [] });
    const r = await auth.assert({ challenge: ao.challenge, origin: ORIGIN, uv: true });
    const regResp = await (await SoftAuthenticator.create(RPID)).register({ challenge: ao.challenge, origin: ORIGIN, userId: userHandleBytes(userId), uv: true, fmt: "none" });
    for (const rpID of ["", "Approve-acme.example.test", "approve-acme.example.test:443", "https://approve-acme.example.test", "approve acme", "a..b"]) {
      expect(() => registrationOptions({ rpID, rpName: "C", userId, userName: "u", challenge: challengeBytes(), excludeCredentialIds: [] })).toThrow("papers-please: invalid_request");
      expect(() => authenticationOptions({ rpID, challenge: challengeBytes(), allowCredentialIds: [] })).toThrow("papers-please: invalid_request");
    }
    for (const [origin, rpID] of [
      ["https://approve-acme.example.test.evil.test", RPID],
      ["http://approve-acme.example.test", RPID],
      ["https://approve-beta.example.test", RPID],
      [ORIGIN + "/", RPID],
      ["https://Approve-acme.example.test", "Approve-acme.example.test"],
    ] as const) {
      await expect(verifyAssertion({ response: r, expectedChallenge: ao.challenge, origin, rpID, credential, userId })).rejects.toThrow("papers-please: invalid_request");
      await expect(verifyRegistration({ response: regResp, expectedChallenge: ao.challenge, origin, rpID })).rejects.toThrow("papers-please: invalid_request");
    }
  });

  it("userHandleBytes refuses a value that is not a userId", () => {
    expect(() => userHandleBytes("short")).toThrow("papers-please: invalid_request");
    expect(userHandleBytes(newUserId()).length).toBe(16);
  });
});
