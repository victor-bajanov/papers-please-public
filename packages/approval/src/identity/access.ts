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
 *
 * Certs are cached per adapter instance and team domain for 10 minutes; a
 * token with an unknown `kid` triggers at most one refetch a minute; an
 * expired cache that cannot be refreshed refuses (no stale keys).
 */
import type { BrowserIdentity, TenantConfig, VerifiedIdentity } from "@papers-please/contract";
import { jwtVerify, type JWTHeaderParameters } from "jose";
import { statusPage } from "../site/headers";
import { utf8, utf8Decode } from "../util/bytes";
import { sha256Hex } from "../util/lp";
import { isRecord } from "../util/record";
import { readCapped } from "../util/stream";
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
const REFETCH_MIN_MS = 60_000;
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

interface CertEntry {
  keys: Map<string, CryptoKey>;
  /** When the keys were last fetched successfully, or null. */
  fetchedAt: number | null;
  /** When a fetch was last started. */
  lastAttempt: number;
  inflight: Promise<void> | null;
}

class Refused extends Error {}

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
    try {
      const config = validateAccessConfig(tenant.identity);
      if (config === null) return null;
      const token = req.headers.get(HEADER);
      if (token === null || token.length > MAX_TOKEN_CHARS || !COMPACT_JWS.test(token)) return null;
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
      if (!isWellFormedText(sub, 256)) return null;
      if (typeof iat !== "number" || !Number.isFinite(iat) || iat > nowMs / 1000 + LEEWAY_SECONDS) return null;
      if (!isWellFormedText(nonce, 1024)) return null;
      const sessionRef = (await sha256Hex(utf8(SESSION_DOMAIN), utf8(nonce))).slice(0, 16);
      const identity: VerifiedIdentity = { issuer: config.teamDomain, subject: sub, authTime: iat, sessionRef };
      if (isWellFormedText(email, 320)) identity.email = email;
      return identity;
    } catch {
      return null;
    }
  }

  /** Access redirects to its login by itself; a request that reaches us without a valid token is refused. */
  challenge(_req: Request, _tenant: TenantConfig): Response {
    return statusPage(403);
  }

  private async keyFor(teamDomain: string, header: JWTHeaderParameters): Promise<CryptoKey> {
    const kid = header.kid;
    if (header.alg !== "RS256" || typeof kid !== "string" || kid.length === 0) throw new Refused();
    let entry = this.certs.get(teamDomain);
    if (entry === undefined) {
      entry = { keys: new Map(), fetchedAt: null, lastAttempt: Number.NEGATIVE_INFINITY, inflight: null };
      this.certs.set(teamDomain, entry);
    }
    if (entry.inflight !== null) await entry.inflight;
    const fresh = (e: CertEntry): boolean => e.fetchedAt !== null && this.now() - e.fetchedAt < CACHE_MS;
    if (!fresh(entry) || !entry.keys.has(kid)) {
      if (entry.inflight !== null) await entry.inflight;
      else if (this.now() - entry.lastAttempt >= REFETCH_MIN_MS) await this.refresh(teamDomain, entry);
    }
    const key = fresh(entry) ? entry.keys.get(kid) : undefined;
    if (key === undefined) throw new Refused();
    return key;
  }

  private refresh(teamDomain: string, entry: CertEntry): Promise<void> {
    entry.lastAttempt = this.now();
    const run = (async () => {
      try {
        const keys = await this.download(teamDomain);
        if (keys !== null) {
          entry.keys = keys;
          entry.fetchedAt = this.now();
        }
      } finally {
        entry.inflight = null;
      }
    })();
    entry.inflight = run;
    return run;
  }

  /** The team's RS256 signing keys by `kid`, or null on any failure. */
  private async download(teamDomain: string): Promise<Map<string, CryptoKey> | null> {
    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout> | undefined;
    const timeout = new Promise<null>((resolve) => {
      timer = setTimeout(() => {
        controller.abort();
        resolve(null);
      }, this.fetchTimeoutMs);
    });
    const work = (async (): Promise<Map<string, CryptoKey> | null> => {
      const res = await this.fetchCerts(`${teamDomain}${CERTS_PATH}`, { signal: controller.signal, redirect: "manual" });
      if (res.status !== 200) {
        await res.body?.cancel().catch(() => undefined);
        return null;
      }
      const declared = res.headers.get("Content-Length");
      if (declared !== null && !(/^\d+$/.test(declared) && Number(declared) <= MAX_CERTS_BYTES)) {
        await res.body?.cancel().catch(() => undefined);
        return null;
      }
      const body = await readCapped(res.body, MAX_CERTS_BYTES);
      if (!body.ok) return null;
      const doc: unknown = JSON.parse(utf8Decode(body.bytes));
      if (typeof doc !== "object" || doc === null || !Array.isArray((doc as { keys?: unknown }).keys)) return null;
      const keys = new Map<string, CryptoKey>();
      for (const jwk of ((doc as { keys: unknown[] }).keys).slice(0, MAX_KEYS)) {
        const key = await importSigningKey(jwk);
        if (key !== null) keys.set(key.kid, key.key);
      }
      return keys.size > 0 ? keys : null;
    })().catch(() => null);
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
