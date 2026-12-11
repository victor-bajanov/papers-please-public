// SPDX-License-Identifier: BUSL-1.1
/** The DecisionChannel battery (§5.12, §9.2 C9): run against site-passkey and against fakes. */
import type { ApprovalRecord, Decision, DecisionChannel } from "@papers-please/contract";
import { describe, expect, it } from "vitest";
import { decisionChannelBattery, type DecisionSource } from "../../src/decision/battery";
import { SitePasskeyChannel } from "../../src/decision/site-passkey";
import { approvalChallenge } from "../../src/passkeys/challenge";
import { registrationOptions, userHandleBytes, verifyRegistration } from "../../src/passkeys/webauthn";
import { add, commitAssertionInTx, newCredentialFrom, verifyUserAssertion } from "../../src/user/credentials";
import { mint, type NonceBinding } from "../../src/user/nonces";
import type { UserState } from "../../src/user/state";
import { ref12 } from "../../src/util/lp";
import { SoftAuthenticator } from "../support/softauth";
import { clock, fakePush, HOST, recordingPort } from "../user/approval-fixtures";
import { inUserDo } from "../user/support";

const ORIGIN = `https://${HOST}`;
const ME = { issuer: "https://idp.example", subject: "alice-subject" };
const OTHER = { issuer: "https://idp.example", subject: "bob-subject" };
const BOB_ID = "BBBBBBBBBBBBBBBBBBBBBB";
const IDENTITY_REF = "7".repeat(64);

const withState = <R>(fn: (s: UserState) => Promise<R>): Promise<R> => inUserDo((s) => fn(s), { clock: clock() });

function resolver(me: string) {
  return (actor: Decision["actor"]): string | null => {
    if (actor.issuer === ME.issuer && actor.subject === ME.subject) return me;
    if (actor.issuer === OTHER.issuer && actor.subject === OTHER.subject) return BOB_ID;
    return null;
  };
}

/** The site-passkey channel, deciding as the approval routes would: nonce, soft assertion over the §5.4 challenge, verify, commit in the transaction. */
function sitePasskeySource(): DecisionSource {
  const auths = new WeakMap<UserState, SoftAuthenticator>();
  return {
    channelFor: (state) => new SitePasskeyChannel({ state, host: HOST, fetch: fakePush().fetch, auditPort: recordingPort() }),
    async setup(state) {
      const auth = await SoftAuthenticator.create(HOST);
      const ro = await registrationOptions({ rpID: HOST, rpName: "Papers Please", userId: state.who.userId, userName: "u", challenge: crypto.getRandomValues(new Uint8Array(32)), excludeCredentialIds: [] });
      const reg = await verifyRegistration({
        response: await auth.register({ challenge: ro.challenge, origin: ORIGIN, userId: userHandleBytes(state.who.userId), uv: true, fmt: "none" }),
        expectedChallenge: ro.challenge,
        origin: ORIGIN,
        rpID: HOST,
      });
      if (!reg.ok) throw new Error(reg.reason);
      add(state, newCredentialFrom(reg.credential, { label: "Soft key", enrolledVia: "enrol" }));
      auths.set(state, auth);
    },
    async decide(state, record: ApprovalRecord, outcome) {
      const authTime = Math.floor(state.now() / 1000);
      if (outcome === "denied" || record.tier === 1) {
        return { decision: { outcome, actor: ME, assurance: { userVerified: false, authTime, method: "session" }, evidence: null } };
      }
      const auth = auths.get(state)!;
      const expect: NonceBinding = { approvalId: record.approvalId, identityRef: IDENTITY_REF, bindingDigest: record.displaySnapshotDigest };
      const nonce = mint(state.storage.sql, expect, state.now());
      const challenge = await approvalChallenge(record, nonce, state.who, "");
      const response = await auth.assert({ challenge: challenge.b64url, origin: ORIGIN, uv: true });
      const v = await verifyUserAssertion(state, { response, challenge: challenge.b64url, origin: ORIGIN, rpID: HOST, nonce, expect });
      if (!v.ok) throw new Error(`assertion refused: ${v.reason}`);
      const now = state.now();
      return {
        decision: { outcome, actor: ME, assurance: { userVerified: v.userVerified, authTime, method: "passkey" }, evidence: { credentialRef: await ref12(v.credentialId) } },
        // the binding is derived from the record being decided, never from the ceremony's own copy (S1)
        sideEffects: (sql, rec) =>
          commitAssertionInTx(sql, {
            nonce,
            expect: { approvalId: rec.approvalId, identityRef: IDENTITY_REF, bindingDigest: rec.displaySnapshotDigest },
            credentialId: v.credentialId,
            newCounter: v.newCounter,
            now,
          }),
      };
    },
    resolveActor: resolver("AAAAAAAAAAAAAAAAAAAAAA"),
  };
}

/** A well-behaved fake channel (a CIBA-like source that hands back verified claims). */
function fakeSource(o: { actor?: Decision["actor"]; unbound?: boolean } = {}): DecisionSource {
  const channel: DecisionChannel = { kind: "fake", start: async () => ({ handle: "h", pollAfterSeconds: 5 }) };
  return {
    channelFor: () => channel,
    async decide(state, record, outcome) {
      return {
        decision: { outcome, actor: o.actor ?? ME, assurance: { userVerified: true, authTime: Math.floor(state.now() / 1000), method: "passkey" }, evidence: null },
        // a well-behaved channel binds its decision to the approval it was asked about (as CIBA's auth_req_id would)
        ...(o.unbound
          ? {}
          : {
              sideEffects: (_sql: SqlStorage, rec: { approvalId: string }) => {
                if (rec.approvalId !== record.approvalId) throw new Error("decision made for another approval");
              },
            }),
      };
    },
    resolveActor: resolver("AAAAAAAAAAAAAAAAAAAAAA"),
  };
}

/** Each battery run builds a dozen fresh objects; under a loaded full-suite run that can pass the 5 s default. */
const BATTERY_TIMEOUT_MS = 30_000;

describe("decisionChannelBattery (C9)", () => {
  it("the C9 battery passes against SitePasskeyChannel decisions", async () => {
    const report = await decisionChannelBattery({ source: sitePasskeySource(), withState, foreignActor: OTHER });
    expect(report.results.filter((r) => !r.ok)).toEqual([]);
    expect(report.ok).toBe(true);
    expect(report.results.length).toBeGreaterThanOrEqual(10);
  }, BATTERY_TIMEOUT_MS);

  it("a well-behaved fake channel passes", async () => {
    const report = await decisionChannelBattery({ source: fakeSource(), withState, foreignActor: OTHER });
    expect(report.results.filter((r) => !r.ok)).toEqual([]);
  }, BATTERY_TIMEOUT_MS);

  it("the battery flags a channel whose decision names another actor", async () => {
    const report = await decisionChannelBattery({ source: fakeSource({ actor: OTHER }), withState, foreignActor: OTHER });
    expect(report.ok).toBe(false);
    const failed = report.results.filter((r) => !r.ok).map((r) => r.name);
    expect(failed).toContain("approver decisions resolve to the approver and grant");
  }, BATTERY_TIMEOUT_MS);

  it("the battery flags a channel whose decision is not bound to its approval (S1)", async () => {
    const report = await decisionChannelBattery({ source: fakeSource({ unbound: true }), withState, foreignActor: OTHER });
    expect(report.results.filter((r) => !r.ok).map((r) => r.name)).toContain("a decision made for approval A never grants approval B");
  }, BATTERY_TIMEOUT_MS);

  it("the battery flags a channel that decides in start", async () => {
    const source = fakeSource();
    const deciding: DecisionSource = {
      ...source,
      channelFor: (state) => ({
        kind: "eager",
        async start(a) {
          state.storage.sql.exec("UPDATE approval SET state = 'approved', decidedAt = ? WHERE approvalId = ?", state.now(), a.approvalId);
          return {};
        },
      }),
    };
    const report = await decisionChannelBattery({ source: deciding, withState, foreignActor: OTHER });
    expect(report.results.filter((r) => !r.ok).map((r) => r.name)).toContain("start does not decide");
  }, BATTERY_TIMEOUT_MS);
});
