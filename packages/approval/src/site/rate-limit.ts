// SPDX-License-Identifier: BUSL-1.1
/**
 * Per-client limit on site routes (Q19, §5.5): keyed on `CF-Connecting-IP`,
 * IPv4 as is and IPv6 by its /64 (one subscriber's prefix). A missing or
 * malformed address shares one key; a limiter failure refuses (G2).
 * `limitKey` applies the same binding to a key the caller builds (the
 * device API's `device:<client address>`, phase 4b D17).
 */
import type { Env } from "../env";
import { statusPage } from "./headers";

const IPV4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
const HEXTET = /^[0-9a-f]{1,4}$/;
const UNKNOWN = "ip:unknown";

/** The eight hextets of an IPv6 address (a trailing dotted quad allowed), or null. */
function ipv6Hextets(raw: string): number[] | null {
  let s = raw.toLowerCase();
  const v4 = /:(\d+\.\d+\.\d+\.\d+)$/.exec(s);
  if (v4) {
    if (!IPV4.test(v4[1]!)) return null;
    const o = v4[1]!.split(".").map(Number);
    s = `${s.slice(0, -v4[1]!.length)}${((o[0]! << 8) | o[1]!).toString(16)}:${((o[2]! << 8) | o[3]!).toString(16)}`;
  }
  const halves = s.split("::");
  if (halves.length > 2) return null;
  const parse = (part: string): number[] | null => {
    if (part === "") return [];
    const out: number[] = [];
    for (const h of part.split(":")) {
      if (!HEXTET.test(h)) return null;
      out.push(parseInt(h, 16));
    }
    return out;
  };
  const head = parse(halves[0]!);
  if (head === null) return null;
  if (halves.length === 1) return head.length === 8 ? head : null;
  const rest = parse(halves[1]!);
  if (rest === null || head.length + rest.length > 7) return null;
  return [...head, ...new Array<number>(8 - head.length - rest.length).fill(0), ...rest];
}

/** The rate-limit key for the request's client address. */
export function clientKey(req: Request): string {
  return clientKeyOf(req.headers.get("CF-Connecting-IP") ?? "");
}

/** The rate-limit key for a client address (`clientKey`'s rule, for a caller that holds the address itself). */
export function clientKeyOf(address: string): string {
  const ip = (address ?? "").trim();
  if (IPV4.test(ip)) return `ip4:${ip}`;
  if (!ip.includes(":")) return UNKNOWN;
  const h = ipv6Hextets(ip);
  if (h === null) return UNKNOWN;
  // IPv4-mapped (::ffff:a.b.c.d) is the IPv4 client.
  if (h.slice(0, 5).every((x) => x === 0) && h[5] === 0xffff) {
    return `ip4:${h[6]! >> 8}.${h[6]! & 0xff}.${h[7]! >> 8}.${h[7]! & 0xff}`;
  }
  return `ip6:${h.slice(0, 4).map((x) => x.toString(16)).join(":")}::/64`;
}

/** `null` when the client is under the site limit; otherwise a 429 page. */
export async function limitSite(env: Pick<Env, "SITE_RATE_LIMIT">, req: Request): Promise<Response | null> {
  return limitKey(env, clientKey(req));
}

/**
 * The site limit (`SITE_RATE_LIMIT`) on exactly `key`, which the caller
 * builds (the device API uses `device:<client address>`, phase 4b D17; no
 * new binding). `null` when under the limit; otherwise the site's 429 page.
 * The device callers test only for non-null and answer with their own wire
 * 429 (`device/http.ts`'s `rateLimited()`, the verifier's `{ http: 429 }`).
 * A limiter failure, an answer other than `success: true`, or a key that is
 * not a non-empty string refuses (G2, B3).
 */
export async function limitKey(env: Pick<Env, "SITE_RATE_LIMIT">, key: string): Promise<Response | null> {
  const refuse = (): Response => statusPage(429);
  if (typeof key !== "string" || key === "") return refuse();
  try {
    const { success } = await env.SITE_RATE_LIMIT.limit({ key });
    return success === true ? null : refuse();
  } catch {
    return refuse();
  }
}
