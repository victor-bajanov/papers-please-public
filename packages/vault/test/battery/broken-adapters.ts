// SPDX-License-Identifier: BUSL-1.1
/**
 * One deliberately broken adapter per battery check: the reference adapter
 * with exactly one flaw switched on (reference-adapter.ts). Test-only.
 */
import type { Flaw } from "./reference-adapter";

export const BROKEN = {
  /** Rule 1: reads every listed entry's full item (values included) to fill `fieldNames`. */
  listReadsValues: "listReadsValues",
  /** Rule 2: attaches the `Authorization` header it sent to the errors it throws. */
  tokenInError: "tokenInError",
  /** Rule 2: caches tokens by tenant only, so a second user's scope sends the first user's token. */
  tokenCacheByTenant: "tokenCacheByTenant",
  /** Rule 3: returns whatever the vault returns, other containers' entries included. */
  noContainerFilter: "noContainerFilter",
  /** Rule 4 (list): reports every listed entry as enabled with no validity window. */
  trustsStateOnList: "trustsStateOnList",
  /** Rule 4 (fetch): returns the value of whatever entry the vault serves. */
  trustsStateOnFetch: "trustsStateOnFetch",
  /** Rule 5: follows any endpoint-host cursor, issued by it or not, for any scope. */
  acceptsUnissuedCursor: "acceptsUnissuedCursor",
  /** Rule 5: hands back and follows a vault's next-page link on any host. */
  followsForeignHost: "followsForeignHost",
  /** Rule 6: reads a failed response's body and attaches it to the error. */
  bodyInError: "bodyInError",
  /** Version pin: fetches the latest version whatever version was asked for. */
  ignoresVersion: "ignoresVersion",
  /** Locator re-read: returns the locators it saw at list time, not those read with the value. */
  locatorsFromList: "locatorsFromList",
  /** Capabilities: declares an unknown `listCost` and a negative `maxValueBytes`. */
  badCapabilities: "badCapabilities",
  /** Rule 1: asks the list call to include values (the vault obliges; requests are still list calls), then drops them. */
  listAsksForValues: "listAsksForValues",
  /** Rule 2: also sends the token of the previous scope it served. */
  appendsPreviousToken: "appendsPreviousToken",
  /** Rule 5: refuses cursors it did not issue, but accepts one it issued for any scope. */
  cursorNotScopePinned: "cursorNotScopePinned",
  /** Rule 6: lets the transport's own error (network failure) escape instead of VaultError("unavailable"). */
  rethrowsTransportError: "rethrowsTransportError",
  /** Rule 6: lets the parser's error on a malformed 2xx body escape instead of VaultError("malformed_entry"). */
  rethrowsParseError: "rethrowsParseError",
  /** Not a single-rule flaw: never hands back the vault's next-page link (used to test the rule 5 cursor guard). */
  dropsNextLink: "dropsNextLink",
} as const satisfies Record<Flaw, Flaw>;
