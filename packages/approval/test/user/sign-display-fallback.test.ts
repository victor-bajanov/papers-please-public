// SPDX-License-Identifier: BUSL-1.1
/**
 * Plan 2026-12-18 ssh key title, Card B1 test 4: `createSignApproval` step 6
 * never refuses for a title. A usable title cannot make the contract's
 * `buildSignDisplay` throw, so this file makes it throw whenever it is given
 * a third argument (the real module otherwise): the approval is still
 * created, with today's untitled Display, and no title is stored.
 */
import { b64urlEncode, deviceIdOf, type DirectoryUser } from "@papers-please/contract";
import * as contract from "@papers-please/contract";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ensureUserSchema } from "../../src/storage/migrate";
import { rowById } from "../../src/user/approvals";
import type { DeviceServiceDeps, VerifiedDeviceCall } from "../../src/user/device-service";
import { insertDevice } from "../../src/user/devices";
import { storeSignKeyLabel } from "../../src/user/entry-labels";
import { createSignApproval, type CreateSignApprovalArgs } from "../../src/user/sign-service";
import type { UserState } from "../../src/user/state";
import { DEFAULT_POLICY, type TenantPolicy } from "../../src/tenant/policy";
import { APPROVER, enrolled, fakePush, HOST, recordingPort, T0 } from "./approval-fixtures";
import { inUserDo, testClock } from "./support";
import { edKey, loginWire, signBody, SIGNING_SEED } from "../support/ssh-sign";

vi.mock("@papers-please/contract", async (importOriginal) => {
  const real = await importOriginal<typeof import("@papers-please/contract")>();
  return {
    ...real,
    buildSignDisplay: vi.fn((...args: Parameters<typeof real.buildSignDisplay>) => {
      if (args.length > 2) throw new Error("papers-please: invalid_request");
      return real.buildSignDisplay(...args);
    }),
  };
});
const buildSpy = vi.mocked(contract.buildSignDisplay);

afterEach(() => {
  vi.restoreAllMocks();
  buildSpy.mockClear();
});

const TITLE = "SSH Proxymoxy root key pair title-marker";

async function setup(s: UserState): Promise<{ deviceId: string }> {
  await enrolled(s);
  const kp = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])) as CryptoKeyPair;
  const point = new Uint8Array((await crypto.subtle.exportKey("raw", kp.publicKey)) as ArrayBuffer);
  const deviceId = await deviceIdOf(point);
  const r = insertDevice(s, { deviceId, publicKey: b64urlEncode(point), name: "laptop-name-marker", assurance: "enclave-app-bound", platform: "macos", assertionRef: "Y3JlZC0x", expiryDays: null, allowedRefs: ["*"] });
  if (!r.ok) throw new Error(r.code);
  return { deviceId };
}

function args(s: UserState, deviceId: string, body: unknown): CreateSignApprovalArgs {
  const p = structuredClone(DEFAULT_POLICY) as TenantPolicy;
  const verified: VerifiedDeviceCall = { keyid: deviceId, nonce: b64urlEncode(crypto.getRandomValues(new Uint8Array(16))), created: Math.floor(s.now() / 1000) };
  return { verified, body, tenant: { slug: "acme", host: HOST }, policy: { ...p, version: 1, sign: { ...p.sign, enabled: true } } as TenantPolicy, approver: APPROVER as DirectoryUser, approverStale: false };
}

const deps = (): DeviceServiceDeps => ({ fetch: fakePush().fetch, auditPort: recordingPort() });

describe("createSignApproval: a title that makes the Display fail falls back (plan 2026-12-18 ssh key title)", () => {
  it("a title that makes the Display fail to build gives today's Display, not invalid_request", async () => {
    await inUserDo(
      async (s, t) => {
        const lines: string[] = [];
        vi.spyOn(console, "log").mockImplementation((...a: unknown[]) => {
          lines.push(a.map(String).join(" "));
        });
        const { deviceId } = await setup(s);
        const signer = await edKey(SIGNING_SEED);
        ensureUserSchema(s.storage.sql);
        storeSignKeyLabel(s.storage.sql, "ssh-key-ref", signer.fingerprint, TITLE, s.now(), s.now());
        const { wire } = await loginWire();
        const r = (await createSignApproval(s, args(s, deviceId, await signBody(deviceId, wire)), deps())) as { status: string; approvalId: string };
        // the titled build was tried, and threw
        expect(buildSpy.mock.calls.some((c) => c.length > 2 && c[2] === TITLE)).toBe(true);
        // created, untitled, no refusal
        expect(r.status).toBe("pending");
        const rec = rowById(s.storage.sql, r.approvalId)!;
        expect((rec.display as { facts: Record<string, string> }).facts.key).toBe(`${signer.fingerprint} (Ed25519)`);
        expect(Object.hasOwn(rec.signRequest!, "keyLabel")).toBe(false);
        expect(JSON.stringify(rec)).not.toContain("title-marker");
        await t.settle();
        expect(lines.filter((l) => l.includes(`"event":"device.refused"`))).toEqual([]);
        expect(lines.join("\n")).not.toContain("title-marker");
      },
      { clock: testClock(T0) },
    );
  });

  it("without a stored title the contract is called with two arguments only", async () => {
    await inUserDo(
      async (s) => {
        const { deviceId } = await setup(s);
        const { wire } = await loginWire();
        const r = (await createSignApproval(s, args(s, deviceId, await signBody(deviceId, wire)), deps())) as { status: string };
        expect(r.status).toBe("pending");
        expect(buildSpy.mock.calls.length).toBeGreaterThan(0);
        expect(buildSpy.mock.calls.every((c) => c.length === 2)).toBe(true);
      },
      { clock: testClock(T0) },
    );
  });
});
