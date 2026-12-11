// SPDX-License-Identifier: BUSL-1.1
/**
 * Test support for the Access adapter (P1-05): a test RS256 key pair, a JWT
 * minter, the assertion header and a certs endpoint responder. One of the
 * few files allowed to name Access mechanics (static test P9). Public test
 * data, never a deployment secret.
 */
import { SignJWT, exportJWK, generateKeyPair, type JWK, type JWTPayload } from "jose";
import { b64url, utf8 } from "../../src/util/bytes";

/** The harness tenant `acme`'s Access config (test/harness/wrangler.harness.jsonc). */
export const TEST_TEAM_DOMAIN = "https://acme-test.cloudflareaccess.com";
export const TEST_AUD = "a".repeat(64);
/** The harness tenant `beta`'s Access config. */
export const BETA_TEAM_DOMAIN = "https://beta-test.cloudflareaccess.com";
export const BETA_AUD = "b".repeat(64);

export const ACCESS_HEADER = "Cf-Access-Jwt-Assertion";
/** The claim the adapter derives `sessionRef` from (E2), for tests outside P9's allow-list. */
export const SESSION_CLAIM = "identity_nonce";

export interface TestKey {
  kid: string;
  privateKey: CryptoKey;
  publicJwk: JWK;
}

const keys = new Map<string, Promise<TestKey>>();

/** A memoised RS256 key pair named `kid` (2048-bit). */
export function testKey(kid = "test-kid-1"): Promise<TestKey> {
  let k = keys.get(kid);
  if (k === undefined) {
    k = (async () => {
      const { privateKey, publicKey } = await generateKeyPair("RS256", { modulusLength: 2048, extractable: true });
      const publicJwk = { ...(await exportJWK(publicKey)), kid, alg: "RS256", use: "sig" };
      return { kid, privateKey, publicJwk };
    })();
    keys.set(kid, k);
  }
  return k;
}

export interface MintOptions {
  /** Signing key (default `testKey()`). */
  key?: TestKey;
  /** Overrides the header `kid` (default the key's). */
  kid?: string;
  /** `"HS256"` signs with `hmacSecret`; `"none"` produces an unsecured token. */
  alg?: "RS256" | "HS256" | "none";
  hmacSecret?: Uint8Array;
  /** Claims to delete from the defaults. */
  omit?: string[];
  /** Epoch seconds used for the default `iat`/`exp` (default 2026-11-23 12:00 UTC). */
  nowSeconds?: number;
}

/** 2026-11-23T12:00:00Z, the shared test clock's start (test/user/support.ts). */
export const TEST_NOW_SECONDS = Date.UTC(2026, 10, 23, 12, 0, 0) / 1000;

/** Default claims for a valid token for `acme`; `claims` override them. */
export function defaultClaims(nowSeconds = TEST_NOW_SECONDS): JWTPayload {
  return {
    iss: TEST_TEAM_DOMAIN,
    aud: [TEST_AUD],
    sub: "11111111-2222-3333-4444-555555555555",
    email: "alice@example.test",
    iat: nowSeconds - 60,
    nbf: nowSeconds - 60,
    exp: nowSeconds + 3600,
    identity_nonce: "nonce-alice-1",
    type: "app",
    country: "AU",
  };
}

/** A signed token with the default claims, `claims` merged over them and `opts.omit` removed. */
export async function mintAccessJwt(claims: JWTPayload = {}, opts: MintOptions = {}): Promise<string> {
  const payload: JWTPayload = { ...defaultClaims(opts.nowSeconds), ...claims };
  for (const name of opts.omit ?? []) delete payload[name];
  const alg = opts.alg ?? "RS256";
  if (alg === "none") {
    const header = b64url(utf8(JSON.stringify({ alg: "none", typ: "JWT" })));
    return `${header}.${b64url(utf8(JSON.stringify(payload)))}.`;
  }
  if (alg === "HS256") {
    const secret = opts.hmacSecret ?? utf8("hmac-test-secret-0123456789abcdef");
    return new SignJWT(payload).setProtectedHeader({ alg: "HS256", kid: opts.kid ?? "test-kid-1" }).sign(secret);
  }
  const key = opts.key ?? (await testKey());
  return new SignJWT(payload).setProtectedHeader({ alg: "RS256", kid: opts.kid ?? key.kid, typ: "JWT" }).sign(key.privateKey);
}

/** Request headers carrying `token` as the Access assertion. */
export function accessHeaders(token: string): Headers {
  return new Headers({ [ACCESS_HEADER]: token });
}

/** A GET to `https://<host>/` carrying `token`. */
export function accessRequest(token: string | null, host = "approve-acme.example.test"): Request {
  return new Request(`https://${host}/`, token === null ? {} : { headers: accessHeaders(token) });
}

/** The certs document for `keys` (Access serves `{ keys, public_cert, public_certs }`; only `keys` is read). */
export function certsJson(keyList: TestKey[]): { keys: JWK[] } {
  return { keys: keyList.map((k) => k.publicJwk) };
}

export interface CertsResponder {
  (input: RequestInfo | URL, init?: RequestInit): Promise<Response>;
  /** URLs fetched so far. */
  readonly calls: string[];
  /** Replaces the served key set. */
  setKeys(keyList: TestKey[]): void;
  /** Makes every later fetch fail (`"throw"`), return 500, or succeed again (`null`). */
  setFailure(mode: "throw" | "500" | "garbage" | null): void;
}

/**
 * A `fetchCerts` for the adapter: serves `<teamDomain>/cdn-cgi/access/certs`
 * with `keyList` (default the default test key) and 404s anything else.
 */
export async function certsResponder(teamDomain = TEST_TEAM_DOMAIN, keyList?: TestKey[]): Promise<CertsResponder> {
  let served = keyList ?? [await testKey()];
  let failure: "throw" | "500" | "garbage" | null = null;
  const calls: string[] = [];
  const fn = (async (input: RequestInfo | URL) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
    calls.push(url);
    if (failure === "throw") throw new Error("network down");
    if (failure === "500") return new Response("oops", { status: 500 });
    if (failure === "garbage") return new Response("{not json", { status: 200 });
    if (url !== `${teamDomain}/cdn-cgi/access/certs`) return new Response("not found", { status: 404 });
    return Response.json(certsJson(served));
  }) as CertsResponder;
  Object.defineProperty(fn, "calls", { value: calls });
  fn.setKeys = (k) => {
    served = k;
  };
  fn.setFailure = (m) => {
    failure = m;
  };
  return fn;
}
