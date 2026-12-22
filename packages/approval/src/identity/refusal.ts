// SPDX-License-Identifier: BUSL-1.1
/**
 * Why a browser identity adapter refused a request, for the operator's log
 * (`identity.refused`, G9). `BrowserIdentity.verify` answers only an identity
 * or null, so the reason travels beside it: the adapter notes one fixed code
 * against the `Request` object it was given and the router reads it back
 * from the same object. Nothing is shared between requests (the note dies
 * with its request), and nothing but a code from `IDENTITY_REFUSALS` can be
 * noted: no token, claim or error text has a way in.
 *
 *  - `config`: the tenant's identity config is unusable
 *  - `no_token`: the request carries no credential
 *  - `malformed`: the credential is not a token this adapter reads (shape,
 *    size, algorithm, no key id)
 *  - `no_key`: current signing keys are known and none has the token's key id
 *  - `certs_unavailable`: no current signing keys, and they could not be fetched
 *  - `bad_signature`, `bad_claims`, `expired`: the token itself
 *  - `adapter_error`: the registry seam refused what the adapter did (it
 *    threw, returned a malformed identity, or was asked for another tenant)
 */
export const IDENTITY_REFUSALS = ["config", "no_token", "malformed", "no_key", "certs_unavailable", "bad_signature", "bad_claims", "expired", "adapter_error"] as const;

export type IdentityRefusal = (typeof IDENTITY_REFUSALS)[number];

const KNOWN: ReadonlySet<unknown> = new Set(IDENTITY_REFUSALS);

const notes = new WeakMap<Request, IdentityRefusal>();

/** Notes why `req` is being refused. The first note stays; anything but a fixed code is ignored. Never throws. */
export function noteIdentityRefusal(req: Request, reason: IdentityRefusal): void {
  try {
    if (KNOWN.has(reason) && !notes.has(req)) notes.set(req, reason);
  } catch {
    // not an object a note can hang on: there is then no reason, which the router logs as `unspecified`
  }
}

/** The reason noted for `req`, or undefined. */
export function identityRefusalOf(req: Request): IdentityRefusal | undefined {
  try {
    return notes.get(req);
  } catch {
    return undefined;
  }
}
