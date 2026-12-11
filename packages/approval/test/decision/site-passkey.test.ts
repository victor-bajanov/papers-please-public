// SPDX-License-Identifier: BUSL-1.1
/** SitePasskeyChannel (§5.12 `site-passkey`, §5.6, Q20, G8). */
import { describe, expect, it } from "vitest";
import { SitePasskeyChannel } from "../../src/decision/site-passkey";
import { getForOwner } from "../../src/user/approvals";
import { listHistory } from "../../src/user/history";
import { decryptJson } from "../support/push-receiver";
import { APPROVER, clock, FCM, fakePush, HOST, newPending, recordingPort, seedSubscriptions } from "../user/approval-fixtures";
import { inUserDo } from "../user/support";

describe("SitePasskeyChannel", () => {
  it("is the site-passkey kind and is not polled", async () => {
    await inUserDo(async (s) => {
      const ch = new SitePasskeyChannel({ state: s, host: HOST, fetch: fakePush().fetch, auditPort: recordingPort() });
      expect(ch.kind).toBe("site-passkey");
      expect("poll" in ch).toBe(false);
    });
  });

  it("start pushes the fixed payload to every subscription in parallel and counts first-attempt oks", async () => {
    await inUserDo(
      async (s, t) => {
        const id = await newPending(s, { ttlSeconds: 300 });
        await seedSubscriptions(s, 3);
        let inFlight = 0;
        let maxInFlight = 0;
        const reqs: Request[] = [];
        const ch = new SitePasskeyChannel({
          state: s,
          host: HOST,
          auditPort: recordingPort(),
          fetch: async (r) => {
            reqs.push(r);
            inFlight++;
            maxInFlight = Math.max(maxInFlight, inFlight);
            await new Promise((res) => setTimeout(res, 5));
            inFlight--;
            return new Response(null, { status: r.url === FCM(3) ? 404 : 201 });
          },
        });
        const rec = getForOwner(s, id)!;
        expect(await ch.start(rec, APPROVER)).toEqual({ notified: 2 });
        await t.settle();
        expect(maxInFlight).toBe(3);
        for (const r of reqs) {
          expect(await decryptJson(r)).toEqual({ web_push: 8030, notification: { title: "Approval pending", body: "Open to review.", navigate: `https://${HOST}/r/${id}` } });
        }
        // the 404 deleted the subscription and is in history
        expect(listHistory(s, 20).some((h) => h.event === "subscription.removed" && h.entry.state === "push-not-found")).toBe(true);
      },
      { clock: clock() },
    );
  });

  it("start for an approver other than this object's user, or an approval about to expire, sends nothing", async () => {
    const c = clock();
    await inUserDo(
      async (s) => {
        const id = await newPending(s, { ttlSeconds: 30 });
        const push = fakePush();
        const ch = new SitePasskeyChannel({ state: s, host: HOST, fetch: push.fetch, auditPort: recordingPort() });
        const rec = getForOwner(s, id)!;
        expect(await ch.start(rec, { ...APPROVER, userId: "BBBBBBBBBBBBBBBBBBBBBB" })).toEqual({ notified: 0 });
        c.advance(29_500);
        expect(await ch.start(rec, APPROVER)).toEqual({ notified: 0 });
        expect(push.requests).toHaveLength(0);
      },
      { clock: c },
    );
  });
});
