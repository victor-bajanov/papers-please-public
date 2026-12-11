// SPDX-License-Identifier: BUSL-1.1
/** Push subscriptions in the UserDO (§5.1 `push_subscription`, §5.6 lifecycle, Q20). */
import { describe, expect, it } from "vitest";
import { effects } from "../../src/user/approvals";
import { listHistory } from "../../src/user/history";
import {
  addSubscription,
  applyPushOutcomesInTx,
  deleteAllSubscriptions,
  endpointHash,
  listSubscriptions,
  MAX_SUBSCRIPTIONS,
  PUSH_HOST_SUFFIXES,
  recordPushOutcome,
  removeSubscription,
  subscriptionsRpc,
  toPushSubscription,
  validSubscription,
} from "../../src/user/subscriptions";
import { b64url } from "../../src/util/bytes";
import { isRefusal } from "../../src/util/errors";
import { UA } from "../support/push-receiver";
import { inUserDo, newHarnessStub, TEST_WHO } from "./support";

const KEY_ID = "0123456789abcdef";
const P256 = UA.publicKey;
const AUTH = UA.auth;

function sub(endpoint: string, keys: { p256dh?: unknown; auth?: unknown } = {}): unknown {
  return { endpoint, keys: { p256dh: P256, auth: AUTH, ...keys } };
}

const FCM = "https://fcm.googleapis.com/fcm/send/abc";
const APPLE = "https://web.push.apple.com/QGuQyavXutnMhjGgQGQPZ4-aBcDeF";

async function refusalOf(p: Promise<unknown>): Promise<string> {
  try {
    await p;
  } catch (e) {
    if (isRefusal(e)) return e.message;
    throw e;
  }
  return "no error";
}

describe("validSubscription (lifted from the device kit)", () => {
  it("accepts each allow-listed push service and returns a fresh object of known fields only", () => {
    expect(PUSH_HOST_SUFFIXES).toEqual([".push.apple.com", "fcm.googleapis.com", ".push.services.mozilla.com", ".notify.windows.com"]);
    for (const endpoint of [
      APPLE,
      FCM,
      "https://updates.push.services.mozilla.com/wpush/v2/gAAAA",
      "https://wns2-par02p.notify.windows.com/w/?token=BQYAAA",
    ]) {
      const raw = { endpoint, keys: { p256dh: P256, auth: AUTH, extra: 1 }, expirationTime: null, sneaky: "x" };
      const v = validSubscription(raw);
      expect(v, endpoint).toStrictEqual({ endpoint, keys: { p256dh: P256, auth: AUTH } });
    }
  });

  it("non-https, non-allow-listed host, short p256dh or auth refused", () => {
    const shortP256 = b64url(new Uint8Array(64).fill(4));
    const notUncompressed = b64url(new Uint8Array(65).fill(2));
    const shortAuth = b64url(new Uint8Array(15));
    const cases: unknown[] = [
      sub("http://fcm.googleapis.com/fcm/send/abc"),
      sub("https://evil.example/fcm/send/abc"),
      sub("https://fcm.googleapis.com.evil.example/x"),
      sub("https://evilfcm.googleapis.com/x"),
      sub("https://push.apple.com.evil.example/x"),
      sub("https://notpush.apple.com/x"),
      sub("https://fcm.googleapis.com:8443/fcm/send/abc"),
      sub("https://user:pw@fcm.googleapis.com/fcm/send/abc"),
      sub("https://127.0.0.1/x"),
      sub("not a url"),
      sub(`https://fcm.googleapis.com/${"a".repeat(2100)}`),
      sub(FCM, { p256dh: shortP256 }),
      sub(FCM, { p256dh: notUncompressed }),
      sub(FCM, { p256dh: "not base64url!" }),
      sub(FCM, { p256dh: 7 }),
      sub(FCM, { auth: shortAuth }),
      sub(FCM, { auth: b64url(new Uint8Array(17)) }),
      sub(FCM, { auth: undefined }),
      { endpoint: FCM },
      { endpoint: 7, keys: { p256dh: P256, auth: AUTH } },
      null,
      "string",
      [FCM],
    ];
    for (const c of cases) expect(validSubscription(c), JSON.stringify(c)?.slice(0, 120)).toBeNull();
  });
});

describe("push_subscription store", () => {
  it("add stores by hex(SHA-256(endpoint)) with vapidKeyId and a cleaned label; re-adding updates in place", async () => {
    await inUserDo(async (s, { clock }) => {
      const r = await addSubscription(s, sub(FCM), { vapidKeyId: KEY_ID, userAgentLabel: "Chrome‮ on\nAndroid" });
      expect(r).toEqual({ endpointHash: await endpointHash(FCM), created: true });
      expect(r.endpointHash).toMatch(/^[0-9a-f]{64}$/);
      const [row] = listSubscriptions(s);
      expect(row).toEqual({
        endpointHash: r.endpointHash,
        endpoint: FCM,
        p256dh: P256,
        auth: AUTH,
        vapidKeyId: KEY_ID,
        userAgentLabel: "Chrome on Android",
        createdAt: clock.now(),
        lastOkAt: null,
        failures: 0,
      });
      expect(toPushSubscription(row!)).toStrictEqual({ endpoint: FCM, keys: { p256dh: P256, auth: AUTH } });
      clock.advance(1000);
      recordPushOutcome(s, r.endpointHash, { outcome: "retry", status: 503 });
      const again = await addSubscription(s, sub(FCM), { vapidKeyId: "fedcba9876543210", userAgentLabel: "x" });
      expect(again.created).toBe(false);
      const rows = listSubscriptions(s);
      expect(rows).toHaveLength(1);
      expect(rows[0]!.createdAt).toBe(clock.now() - 1000);
      expect(rows[0]!.vapidKeyId).toBe("fedcba9876543210");
      expect(rows[0]!.failures).toBe(0);
    });
  });

  it("add refuses an invalid subscription, a bad vapidKeyId and an over-long label is cut", async () => {
    await inUserDo(async (s) => {
      expect(await refusalOf(addSubscription(s, sub("https://evil.example/x"), { vapidKeyId: KEY_ID, userAgentLabel: "" }))).toBe(
        "papers-please: invalid_request",
      );
      expect(await refusalOf(addSubscription(s, sub(FCM), { vapidKeyId: "nothex", userAgentLabel: "" }))).toBe("papers-please: invalid_request");
      await addSubscription(s, sub(FCM), { vapidKeyId: KEY_ID, userAgentLabel: "é".repeat(500) });
      expect([...listSubscriptions(s)[0]!.userAgentLabel].length).toBeLessThanOrEqual(64);
    });
  });

  it(`refuses more than ${10} subscriptions per user`, async () => {
    expect(MAX_SUBSCRIPTIONS).toBe(10);
    await inUserDo(async (s) => {
      for (let i = 0; i < MAX_SUBSCRIPTIONS; i++) await addSubscription(s, sub(`${FCM}${i}`), { vapidKeyId: KEY_ID, userAgentLabel: "" });
      expect(await refusalOf(addSubscription(s, sub(`${FCM}x`), { vapidKeyId: KEY_ID, userAgentLabel: "" }))).toBe("papers-please: invalid_request");
      // re-adding an existing one is still allowed
      expect((await addSubscription(s, sub(`${FCM}0`), { vapidKeyId: KEY_ID, userAgentLabel: "" })).created).toBe(false);
      expect(listSubscriptions(s)).toHaveLength(MAX_SUBSCRIPTIONS);
    });
  });

  it("remove deletes one by hash; deleteAll deletes every one", async () => {
    await inUserDo(async (s) => {
      const a = await addSubscription(s, sub(FCM), { vapidKeyId: KEY_ID, userAgentLabel: "a" });
      await addSubscription(s, sub(APPLE), { vapidKeyId: KEY_ID, userAgentLabel: "b" });
      expect(removeSubscription(s, a.endpointHash)).toBe(true);
      expect(removeSubscription(s, a.endpointHash)).toBe(false);
      expect(removeSubscription(s, "not a hash")).toBe(false);
      expect(listSubscriptions(s).map((r) => r.endpoint)).toEqual([APPLE]);
      await addSubscription(s, sub(FCM), { vapidKeyId: KEY_ID, userAgentLabel: "a" });
      expect(deleteAllSubscriptions(s)).toBe(2);
      expect(listSubscriptions(s)).toEqual([]);
    });
  });

  it("gone deletes and reports push-expired for 410 and push-not-found for 404", async () => {
    await inUserDo(async (s) => {
      const a = await addSubscription(s, sub(FCM), { vapidKeyId: KEY_ID, userAgentLabel: "" });
      const b = await addSubscription(s, sub(APPLE), { vapidKeyId: KEY_ID, userAgentLabel: "" });
      expect(recordPushOutcome(s, a.endpointHash, { outcome: "gone", status: 410 })).toEqual({
        event: "subscription.removed",
        subscriptionId: a.endpointHash,
        reason: "push-expired",
      });
      expect(recordPushOutcome(s, b.endpointHash, { outcome: "gone", status: 404 })).toEqual({
        event: "subscription.removed",
        subscriptionId: b.endpointHash,
        reason: "push-not-found",
      });
      expect(listSubscriptions(s)).toEqual([]);
      // already gone: nothing to report
      expect(recordPushOutcome(s, a.endpointHash, { outcome: "gone", status: 410 })).toBeNull();
    });
  });

  it("retry counts failures; ok resets", async () => {
    await inUserDo(async (s, { clock }) => {
      const a = await addSubscription(s, sub(FCM), { vapidKeyId: KEY_ID, userAgentLabel: "" });
      expect(recordPushOutcome(s, a.endpointHash, { outcome: "retry", status: 503 })).toBeNull();
      expect(recordPushOutcome(s, a.endpointHash, { outcome: "retry", status: null })).toBeNull();
      expect(listSubscriptions(s)[0]!.failures).toBe(2);
      clock.advance(5000);
      expect(recordPushOutcome(s, a.endpointHash, { outcome: "ok", status: 201 })).toBeNull();
      const [row] = listSubscriptions(s);
      expect(row!.failures).toBe(0);
      expect(row!.lastOkAt).toBe(clock.now());
    });
  });

  it("config leaves failures unchanged", async () => {
    await inUserDo(async (s) => {
      const a = await addSubscription(s, sub(FCM), { vapidKeyId: KEY_ID, userAgentLabel: "" });
      recordPushOutcome(s, a.endpointHash, { outcome: "retry", status: 500 });
      expect(recordPushOutcome(s, a.endpointHash, { outcome: "config", status: 403 })).toBeNull();
      const [row] = listSubscriptions(s);
      expect(row!.failures).toBe(1);
      expect(row!.lastOkAt).toBeNull();
    });
  });

  it("an off-curve p256dh is refused (S1)", async () => {
    const offCurve = b64url(Uint8Array.of(0x04, ...new Uint8Array(64)));
    expect(validSubscription(sub(FCM, { p256dh: offCurve }))).not.toBeNull(); // shape is fine; the curve check needs crypto
    await inUserDo(async (s) => {
      expect(await refusalOf(addSubscription(s, sub(FCM, { p256dh: offCurve }), { vapidKeyId: KEY_ID, userAgentLabel: "" }))).toBe(
        "papers-please: invalid_request",
      );
      expect(listSubscriptions(s)).toEqual([]);
    });
  });

  it("spellings of one endpoint collapse to one canonical row; a fragment is refused (S2)", async () => {
    const variants = [FCM, "https://FCM.googleapis.com/fcm/send/abc", "https://fcm.googleapis.com/fcm/send/./abc", `${FCM}\n`, `\t${FCM}`, ` ${FCM} `];
    for (const v of variants) expect(validSubscription(sub(v))?.endpoint, JSON.stringify(v)).toBe(FCM);
    expect(validSubscription(sub(`${FCM}#1`))).toBeNull();
    expect(validSubscription(sub(`${FCM}#`))).toBeNull();
    await inUserDo(async (s) => {
      const hashes = new Set<string>();
      for (const v of variants) hashes.add((await addSubscription(s, sub(v), { vapidKeyId: KEY_ID, userAgentLabel: "" })).endpointHash);
      expect([...hashes]).toEqual([await endpointHash(FCM)]);
      expect(listSubscriptions(s).map((r) => r.endpoint)).toEqual([FCM]);
    });
  });

  it("a first call inside a transaction that rolls back does not break later calls (no schema memo)", async () => {
    await inUserDo(async (s) => {
      expect(() =>
        s.storage.transactionSync(() => {
          expect(listSubscriptions(s)).toEqual([]);
          throw new Error("roll back");
        }),
      ).toThrow("roll back");
      expect(listSubscriptions(s)).toEqual([]);
      expect(removeSubscription(s, "0".repeat(64))).toBe(false);
      expect(recordPushOutcome(s, "0".repeat(64), { outcome: "ok", status: 201 })).toBeNull();
      await addSubscription(s, sub(FCM), { vapidKeyId: KEY_ID, userAgentLabel: "" });
      expect(listSubscriptions(s)).toHaveLength(1);
      expect(deleteAllSubscriptions(s)).toBe(1);
    });
  });

  it("the Rpc lists without endpoints or keys and is bound to its owner", async () => {
    const stub = newHarnessStub();
    await inUserDo(
      async (s) => {
        const rpc = subscriptionsRpc(s);
        const { endpointHash: h } = await rpc.addSubscription(sub(FCM), { vapidKeyId: KEY_ID, userAgentLabel: "Phone" });
        const listed = await rpc.listSubscriptions();
        expect(listed).toEqual([
          { endpointHash: h, userAgentLabel: "Phone", vapidKeyId: KEY_ID, createdAt: expect.any(Number), lastOkAt: null, failures: 0 },
        ]);
        expect(JSON.stringify(listed)).not.toContain("fcm.googleapis.com");
        expect(JSON.stringify(listed)).not.toContain(AUTH);
        expect(await rpc.removeSubscription(h)).toBe(true);
      },
      { stub },
    );
    await inUserDo(
      async (s) => {
        expect(await refusalOf(subscriptionsRpc(s).listSubscriptions())).toBe("papers-please: wrong_object");
      },
      { stub, who: { tenant: TEST_WHO.tenant, userId: "BBBBBBBBBBBBBBBBBBBBBB" } },
    );
  });
});

describe("applyPushOutcomesInTx (S1-a: the shared push-outcome loop)", () => {
  async function fourSubs(s: Parameters<typeof listSubscriptions>[0]) {
    const eps = [FCM, APPLE, "https://fcm.googleapis.com/fcm/send/c", "https://fcm.googleapis.com/fcm/send/d"];
    for (const e of eps) await addSubscription(s, sub(e), { vapidKeyId: KEY_ID, userAgentLabel: "" });
    const byEp = new Map(listSubscriptions(s).map((r) => [r.endpoint, r]));
    return eps.map((e) => byEp.get(e)!);
  }

  for (const configFault of [true, false]) {
    it(`gone, config, retry, ok in order with configFault ${configFault}`, async () => {
      await inUserDo(async (s, { clock }) => {
        const [gone, config, retry, ok] = await fourSubs(s);
        const pairs = [
          [gone!, { outcome: "gone", status: 410 }],
          [config!, { outcome: "config", status: 403 }],
          [retry!, { outcome: "retry", status: 503 }],
          [ok!, { outcome: "ok", status: 201 }],
        ] as const;
        const fx = effects();
        const before = listHistory(s).length;
        const out = s.storage.transactionSync(() => applyPushOutcomesInTx(s, pairs, fx, { configFault }));
        expect(out).toEqual([retry]);
        expect(fx.recorded).toBe(1);
        expect(fx.changed).toEqual([]);
        const removedLine = { event: "subscription.removed", tenant: TEST_WHO.tenant, userId: TEST_WHO.userId, subscriptionId: gone!.endpointHash };
        const faultLine = { event: "push.config-fault", tenant: TEST_WHO.tenant, userId: TEST_WHO.userId, subscriptionId: config!.endpointHash };
        expect(fx.lines).toStrictEqual(configFault ? [removedLine, faultLine] : [removedLine]);
        const hist = listHistory(s);
        expect(hist.length - before).toBe(1);
        expect(hist[0]!.event).toBe("subscription.removed");
        expect(hist[0]!.ts).toBe(clock.now());
        expect(hist[0]!.entry).toMatchObject({ event: "subscription.removed", state: "push-expired" });
        const rows = new Map(listSubscriptions(s).map((r) => [r.endpointHash, r]));
        expect(rows.has(gone!.endpointHash)).toBe(false);
        expect(rows.get(config!.endpointHash)!.failures).toBe(0);
        expect(rows.get(retry!.endpointHash)!.failures).toBe(1);
        expect(rows.get(ok!.endpointHash)!.lastOkAt).toBe(clock.now());
      });
    });
  }

  it("a 404 gone records push-not-found; an already-gone row records nothing", async () => {
    await inUserDo(async (s) => {
      const [a] = await fourSubs(s);
      const fx = effects();
      s.storage.transactionSync(() => applyPushOutcomesInTx(s, [[a!, { outcome: "gone", status: 404 }]], fx, { configFault: true }));
      expect(listHistory(s)[0]!.entry).toMatchObject({ state: "push-not-found" });
      const fx2 = effects();
      const out = s.storage.transactionSync(() => applyPushOutcomesInTx(s, [[a!, { outcome: "gone", status: 404 }]], fx2, { configFault: true }));
      expect(out).toEqual([]);
      expect(fx2).toEqual(effects());
    });
  });
});
