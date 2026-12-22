// SPDX-License-Identifier: BUSL-1.1
/**
 * The Cloudflare Access adapter (§3.7). The only module that knows Access
 * exists (static test P9): the `Cf-Access-Jwt-Assertion` header, the team
 * domain on `cloudflareaccess.com`, the `/cdn-cgi/access/certs` endpoint, the
 * application `aud` tag and the `identity_nonce` claim.
 *
 * `verify` accepts only an RS256 token signed by a key from the tenant's team
 * domain certs, with `iss` = team domain, `aud` containing the tenant's tag,
 * `exp`/`nbf`/`iat` within 60 s leeway, a `sub` and an `identity_nonce` (E2:
 * without it there is no session to bind CSRF to, so the token is refused).
 * Every failure, including a certs fetch failure, is `null`; it never throws.
 * Each refusal notes one fixed reason code against the request
 * (`noteIdentityRefusal`) for the router's `identity.refused` log line.
 *
 * Signing keys are cached per adapter instance (one per isolate) and team
 * domain for 10 minutes; an expired cache that cannot be refreshed refuses
 * (no stale keys). Only a finished key map is shared between requests, never
 * a fetch in progress: a request that needs keys the cache does not have
 * fetches them itself. In Workers a promise belongs to the request that
 * created it; when that request is cancelled its fetch and timer die with
 * it, so a request waiting on another's fetch, or held off because another
 * had started one, was refused for as long as the isolate lived (production,
 * December 2026). What limits fetching instead:
 *  - a token whose `kid` is in a current cache never fetches;
 *  - an unknown `kid` refetches only when the cached keys are at least a
 *    minute old (a finished, successful fetch: nothing a cancelled request
 *    can leave behind);
 *  - after the endpoint itself gave an unusable answer (not 200, too large,
 *    not a key set) no request fetches for 5 s. A thrown or timed-out fetch
 *    sets no such pause, because a cancelled request looks the same;
 *  - the site's rate limit runs before the adapter, and each fetch has a
 *    timeout and a size cap.
 */
import type { BrowserIdentity, TenantConfig, VerifiedIdentity } from "@papers-please/contract";
import { errors, jwtVerify, type JWTHeaderParameters } from "jose";
import { statusPage } from "../site/headers";
import { utf8, utf8Decode } from "../util/bytes";
import { sha256Hex } from "../util/lp";
import { isRecord } from "../util/record";
import { readCapped } from "../util/stream";
import { noteIdentityRefusal, type IdentityRefusal } from "./refusal";
import { isWellFormedText } from "./text";

export interface AccessConfig {
  kind: "access";
  /** `https://<team>.cloudflareaccess.com`, no path, no trailing slash. */
  teamDomain: string;
  /** The Access application's audience tag: 64 lower-case hex characters. */
  aud: string;
}

const TEAM_DOMAIN = /^https:\/\/[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.cloudflareaccess\.com$/;
const AUD = /^[0-9a-f]{64}$/;
const CONFIG_KEYS = new Set(["kind", "teamDomain", "aud"]);

/** The config for kind `access`, or null (placeholders, unknown fields and anything malformed fail). */
export function validateAccessConfig(config: unknown): AccessConfig | null {
  if (!isRecord(config)) return null;
  const c = config;
  if (Object.keys(c).some((k) => !CONFIG_KEYS.has(k))) return null;
  if (c.kind !== "access") return null;
  if (typeof c.teamDomain !== "string" || !TEAM_DOMAIN.test(c.teamDomain)) return null;
  if (typeof c.aud !== "string" || !AUD.test(c.aud)) return null;
  return { kind: "access", teamDomain: c.teamDomain, aud: c.aud };
}

const HEADER = "Cf-Access-Jwt-Assertion";
const CERTS_PATH = "/cdn-cgi/access/certs";
const LEEWAY_SECONDS = 60;
const CACHE_MS = 10 * 60_000;
/** An unknown `kid` refetches only when the cached keys are at least this old. */
const REFETCH_MIN_MS = 60_000;
/** No fetch for this long after the endpoint itself gave an unusable answer. */
const BAD_ANSWER_PAUSE_MS = 5000;
const MAX_TOKEN_CHARS = 8192;
const MAX_CERTS_BYTES = 64 * 1024;
const MAX_KEYS = 16;
const COMPACT_JWS = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/;
const SESSION_DOMAIN = "papers-please-session";

export type FetchCerts = (url: string, init?: RequestInit) => Promise<Response>;

export interface AccessIdentityOptions {
  /** How certs are fetched (default global `fetch`). */
  fetchCerts?: FetchCerts;
  /** Milliseconds since the epoch (default `Date.now`). */
  now?: () => number;
  /** Certs fetch timeout (default 5000 ms). */
  fetchTimeoutMs?: number;
}

/** The finished state for one team domain. Nothing here belongs to a request: no promise, no timer, no response. */
interface CertEntry {
  keys: Map<string, CryptoKey>;
  /** When `keys` arrived, or null when none have. */
  fetchedAt: number | null;
  /** When the fetch that gave `keys` started (an older fetch that finishes later does not replace them). */
  startedAt: number;
  /** When the endpoint last gave an unusable answer. */
  badAnswerAt: number;
}

/** What one fetch of the key set gave: keys, an unusable answer from the endpoint (`bad`), or no answer at all (`none`: threw, timed out, cut off). */
type Download = { keys: Map<string, CryptoKey> } | "bad" | "none";

class Refused extends Error {
  constructor(readonly reason: IdentityRefusal) {
    super();
  }
}

/** The fixed reason for whatever `jwtVerify` or the key lookup threw; never the error's text. */
function reasonOf(e: unknown): IdentityRefusal {
  if (e instanceof Refused) return e.reason;
  if (e instanceof errors.JWTExpired) return "expired";
  if (e instanceof errors.JWTClaimValidationFailed) return "bad_claims";
  if (e instanceof errors.JWSSignatureVerificationFailed) return "bad_signature";
  return "malformed";
}

export class AccessIdentity implements BrowserIdentity {
  readonly kind = "access";
  private readonly fetchCerts: FetchCerts;
  private readonly now: () => number;
  private readonly fetchTimeoutMs: number;
  private readonly certs = new Map<string, CertEntry>();

  constructor(opts: AccessIdentityOptions = {}) {
    this.fetchCerts = opts.fetchCerts ?? ((url, init) => fetch(url, init));
    this.now = opts.now ?? (() => Date.now());
    this.fetchTimeoutMs = opts.fetchTimeoutMs ?? 5000;
  }

  async verify(req: Request, tenant: TenantConfig): Promise<VerifiedIdentity | null> {
    const refuse = (reason: IdentityRefusal): null => {
      noteIdentityRefusal(req, reason);
      return null;
    };
    try {
      const config = validateAccessConfig(tenant.identity);
      if (config === null) return refuse("config");
      const token = req.headers.get(HEADER);
      if (token === null || token.length === 0) return refuse("no_token");
      if (token.length > MAX_TOKEN_CHARS || !COMPACT_JWS.test(token)) return refuse("malformed");
      const nowMs = this.now();
      const { payload } = await jwtVerify(token, (header) => this.keyFor(config.teamDomain, header), {
        algorithms: ["RS256"],
        issuer: config.teamDomain,
        audience: config.aud,
        clockTolerance: LEEWAY_SECONDS,
        currentDate: new Date(nowMs),
        requiredClaims: ["exp", "iat", "sub"],
      });
      const { sub, iat, email } = payload;
      const nonce = payload.identity_nonce;
      if (!isWellFormedText(sub, 256)) return refuse("bad_claims");
      if (typeof iat !== "number" || !Number.isFinite(iat) || iat > nowMs / 1000 + LEEWAY_SECONDS) return refuse("bad_claims");
      if (!isWellFormedText(nonce, 1024)) return refuse("bad_claims");
      const sessionRef = (await sha256Hex(utf8(SESSION_DOMAIN), utf8(nonce))).slice(0, 16);
      const identity: VerifiedIdentity = { issuer: config.teamDomain, subject: sub, authTime: iat, sessionRef };
      if (isWellFormedText(email, 320)) identity.email = email;
      return identity;
    } catch (e) {
      return refuse(reasonOf(e));
    }
  }

  /** Access redirects to its login by itself; a request that reaches us without a valid token is refused. */
  challenge(_req: Request, _tenant: TenantConfig): Response {
    return statusPage(403);
  }

  /**
   * The key for the token's `kid`. Reads the shared cache, and fetches for
   * this request alone when the cache cannot answer; it never waits on
   * anything another request started.
   */
  private async keyFor(teamDomain: string, header: JWTHeaderParameters): Promise<CryptoKey> {
    const kid = header.kid;
    if (header.alg !== "RS256" || typeof kid !== "string" || kid.length === 0) throw new Refused("malformed");
    let entry = this.certs.get(teamDomain);
    if (entry === undefined) {
      entry = { keys: new Map(), fetchedAt: null, startedAt: Number.NEGATIVE_INFINITY, badAnswerAt: Number.NEGATIVE_INFINITY };
      this.certs.set(teamDomain, entry);
    }
    const e = entry;
    /** The cached keys' age, or null when there are none or they are past the cache lifetime. */
    const age = (): number | null => {
      if (e.fetchedAt === null) return null;
      const ms = this.now() - e.fetchedAt;
      return ms < CACHE_MS ? ms : null;
    };
    const cached = (): CryptoKey | undefined => (age() !== null ? e.keys.get(kid) : undefined);

    const hit = cached();
    if (hit !== undefined) return hit;
    const before = age();
    const mayFetch = (before === null || before >= REFETCH_MIN_MS) && this.now() - e.badAnswerAt >= BAD_ANSWER_PAUSE_MS;
    if (mayFetch) {
      const startedAt = this.now();
      const got = await this.download(teamDomain);
      if (got === "bad") e.badAnswerAt = this.now();
      else if (got !== "none" && startedAt >= e.startedAt) {
        e.keys = got.keys;
        e.fetchedAt = this.now();
        e.startedAt = startedAt;
      }
    }
    // whatever this request's own fetch gave, another request may have finished one meanwhile
    const key = cached();
    if (key !== undefined) return key;
    throw new Refused(age() !== null ? "no_key" : "certs_unavailable");
  }

  /** One fetch of the team's RS256 signing keys by `kid`, with the timeout and size caps. Never throws. */
  private async download(teamDomain: string): Promise<Download> {
    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout> | undefined;
    const timeout = new Promise<"none">((resolve) => {
      timer = setTimeout(() => {
        controller.abort();
        resolve("none");
      }, this.fetchTimeoutMs);
    });
    const work = (async (): Promise<Download> => {
      const res = await this.fetchCerts(`${teamDomain}${CERTS_PATH}`, { signal: controller.signal, redirect: "manual" });
      if (res.status !== 200) {
        await res.body?.cancel().catch(() => undefined);
        return "bad";
      }
      const declared = res.headers.get("Content-Length");
      if (declared !== null && !(/^\d+$/.test(declared) && Number(declared) <= MAX_CERTS_BYTES)) {
        await res.body?.cancel().catch(() => undefined);
        return "bad";
      }
      const body = await readCapped(res.body, MAX_CERTS_BYTES);
      // too large is the endpoint's answer; a read cut short may be this request's own cancellation
      if (!body.ok) return body.reason === "too_large" ? "bad" : "none";
      let doc: unknown;
      try {
        doc = JSON.parse(utf8Decode(body.bytes));
      } catch {
        return "bad";
      }
      if (typeof doc !== "object" || doc === null || !Array.isArray((doc as { keys?: unknown }).keys)) return "bad";
      const keys = new Map<string, CryptoKey>();
      for (const jwk of ((doc as { keys: unknown[] }).keys).slice(0, MAX_KEYS)) {
        const key = await importSigningKey(jwk);
        if (key !== null) keys.set(key.kid, key.key);
      }
      return keys.size > 0 ? { keys } : "bad";
    })().catch((): Download => "none");
    try {
      return await Promise.race([work, timeout]);
    } finally {
      clearTimeout(timer);
    }
  }
}

/** An RSA public signing key for RS256 from a JWK, or null for anything else. */
async function importSigningKey(jwk: unknown): Promise<{ kid: string; key: CryptoKey } | null> {
  if (typeof jwk !== "object" || jwk === null) return null;
  const j = jwk as Record<string, unknown>;
  if (j.kty !== "RSA" || typeof j.kid !== "string" || j.kid.length === 0 || j.kid.length > 256) return null;
  if (j.alg !== undefined && j.alg !== "RS256") return null;
  if (j.use !== undefined && j.use !== "sig") return null;
  if (typeof j.n !== "string" || typeof j.e !== "string" || j.d !== undefined) return null;
  try {
    const key = await crypto.subtle.importKey(
      "jwk",
      { kty: "RSA", n: j.n, e: j.e, alg: "RS256", ext: true },
      { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
      false,
      ["verify"],
    );
    return { kid: j.kid, key };
  } catch {
    return null;
  }
}
