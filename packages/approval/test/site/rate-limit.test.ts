// SPDX-License-Identifier: BUSL-1.1
import { describe, expect, it } from "vitest";
import { clientKey, clientKeyOf, limitKey, limitSite } from "../../src/site/rate-limit";

function req(ip: string | null): Request {
  return new Request("https://approve-acme.example.test/", ip === null ? {} : { headers: { "CF-Connecting-IP": ip } });
}

describe("clientKey", () => {
  it("IPv4 addresses are used as is", () => {
    expect(clientKey(req("203.0.113.7"))).toBe("ip4:203.0.113.7");
    expect(clientKey(req("203.0.113.8"))).not.toBe(clientKey(req("203.0.113.7")));
  });

  it("IPv6 addresses in one /64 share a key", () => {
    const a = clientKey(req("2001:db8:1:2:aaaa:bbbb:cccc:dddd"));
    expect(a).toBe("ip6:2001:db8:1:2::/64");
    expect(clientKey(req("2001:db8:1:2::1"))).toBe(a);
    expect(clientKey(req("2001:0DB8:0001:0002:ffff::"))).toBe(a);
    expect(clientKey(req("2001:db8:1:3::1"))).not.toBe(a);
  });

  it("compressed forms expand correctly", () => {
    expect(clientKey(req("::1"))).toBe("ip6:0:0:0:0::/64");
    expect(clientKey(req("2001:db8::"))).toBe("ip6:2001:db8:0:0::/64");
    expect(clientKey(req("fe80::1:2:3:4"))).toBe("ip6:fe80:0:0:0::/64");
  });

  it("IPv4-mapped IPv6 is keyed as IPv4", () => {
    expect(clientKey(req("::ffff:203.0.113.7"))).toBe("ip4:203.0.113.7");
  });

  it("a missing or malformed address shares one fallback key", () => {
    for (const x of [null, "", "nonsense", "1.2.3", "256.1.1.1", "1::2::3", "2001:db8:1:2:3:4:5:6:7", "gggg::1"]) {
      expect(clientKey(req(x))).toBe("ip:unknown");
    }
  });
});

describe("limitSite", () => {
  function limiter(success: boolean | "throw") {
    const keys: string[] = [];
    const rl = {
      async limit({ key }: { key: string }) {
        keys.push(key);
        if (success === "throw") throw new Error("down");
        return { success };
      },
    } as unknown as RateLimit;
    return { rl, keys };
  }

  it("under the limit → null, keyed by the client key", async () => {
    const { rl, keys } = limiter(true);
    expect(await limitSite({ SITE_RATE_LIMIT: rl }, req("2001:db8:1:2::9"))).toBeNull();
    expect(keys).toEqual(["ip6:2001:db8:1:2::/64"]);
  });

  it("over the limit → 429 page", async () => {
    const { rl } = limiter(false);
    const res = await limitSite({ SITE_RATE_LIMIT: rl }, req("203.0.113.7"));
    expect(res?.status).toBe(429);
    expect(res?.headers.get("Content-Security-Policy")).toContain("default-src 'none'");
  });

  it("a limiter failure refuses (429), never allows", async () => {
    const { rl } = limiter("throw");
    expect((await limitSite({ SITE_RATE_LIMIT: rl }, req("203.0.113.7")))?.status).toBe(429);
  });

  it("the real binding in the harness answers", async () => {
    const { env } = await import("cloudflare:test");
    expect(await limitSite(env, req("198.51.100.1"))).toBeNull();
  });
});

describe("limitKey (P4B-03, D17)", () => {
  function limiter(success: boolean | "throw") {
    const keys: string[] = [];
    const rl = {
      async limit({ key }: { key: string }) {
        keys.push(key);
        if (success === "throw") throw new Error("down");
        return { success };
      },
    } as unknown as RateLimit;
    return { rl, keys };
  }

  it("limitKey uses exactly the given key", async () => {
    const { rl, keys } = limiter(true);
    expect(await limitKey({ SITE_RATE_LIMIT: rl }, "device:203.0.113.7")).toBeNull();
    expect(await limitKey({ SITE_RATE_LIMIT: rl }, "device:unknown")).toBeNull();
    expect(await limitKey({ SITE_RATE_LIMIT: rl }, "device:2001:db8::1")).toBeNull();
    // no rewriting, no prefixing, no client-address derivation
    expect(keys).toEqual(["device:203.0.113.7", "device:unknown", "device:2001:db8::1"]);
  });

  it("takes no options: every caller gets the site's 429 page and builds its own wire answer (S3-b reuse-3)", async () => {
    const { rl } = limiter(false);
    // @ts-expect-error limitKey has no third parameter; the device 429 body lives in device/http.ts
    const res = await limitKey({ SITE_RATE_LIMIT: rl }, "device:203.0.113.7", { json: true });
    expect(res?.status).toBe(429);
    expect(res?.headers.get("Content-Security-Policy")).toContain("default-src 'none'");
    expect(res?.headers.get("Content-Type")).not.toBe("application/json");
  });

  it("over the limit: the site's 429 page", async () => {
    const { rl } = limiter(false);
    const page = await limitKey({ SITE_RATE_LIMIT: rl }, "device:203.0.113.7");
    expect(page?.status).toBe(429);
    expect(page?.headers.get("Content-Security-Policy")).toContain("default-src 'none'");
  });

  it("a limiter failure, a key that is not a non-empty string, or an answer other than success: true refuses (429), never allows", async () => {
    const down = limiter("throw");
    const j = await limitKey({ SITE_RATE_LIMIT: down.rl }, "device:203.0.113.7");
    expect(j?.status).toBe(429);
    expect(j?.headers.get("Content-Security-Policy")).toContain("default-src 'none'");
    const up = limiter(true);
    for (const key of ["", undefined, null, 1, {}]) {
      const r = await limitKey({ SITE_RATE_LIMIT: up.rl }, key as string);
      expect(r?.status, String(key)).toBe(429);
      expect(r?.headers.get("Content-Security-Policy"), String(key)).toContain("default-src 'none'");
    }
    expect(up.keys).toEqual([]);
    // a limiter answering anything but success: true refuses
    const odd = { async limit() { return { success: "yes" }; } } as unknown as RateLimit;
    const o = await limitKey({ SITE_RATE_LIMIT: odd }, "device:x");
    expect(o?.status).toBe(429);
    expect(o?.headers.get("Content-Security-Policy")).toContain("default-src 'none'");
  });

  it("the real binding in the harness answers", async () => {
    const { env } = await import("cloudflare:test");
    expect(await limitKey(env, "device:198.51.100.2")).toBeNull();
  });
});

describe("clientKeyOf (S3-b alt-4): clientKey's body on a bare address", () => {
  it("agrees with clientKey on IPv4, IPv6 /64, mapped IPv4, unknown and surrounding whitespace", () => {
    const table: [string, string][] = [
      ["203.0.113.7", "ip4:203.0.113.7"],
      ["2001:db8:1:2:aaaa:bbbb:cccc:dddd", "ip6:2001:db8:1:2::/64"],
      ["2001:0DB8:0001:0002:ffff::", "ip6:2001:db8:1:2::/64"],
      ["::1", "ip6:0:0:0:0::/64"],
      ["::ffff:203.0.113.7", "ip4:203.0.113.7"],
      ["", "ip:unknown"],
      ["nonsense", "ip:unknown"],
      ["256.1.1.1", "ip:unknown"],
      ["1::2::3", "ip:unknown"],
      ["  203.0.113.7 ", "ip4:203.0.113.7"],
      ["\t2001:db8:1:2::1\t", "ip6:2001:db8:1:2::/64"],
    ];
    for (const [address, key] of table) {
      expect(clientKeyOf(address), JSON.stringify(address)).toBe(key);
      expect(clientKey(req(address)), JSON.stringify(address)).toBe(key);
    }
  });
});
