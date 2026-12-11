// SPDX-License-Identifier: Apache-2.0
/**
 * Field bounds of the provider contract (§4.2, §4.8, §5.3). The approvals
 * Worker refuses a request that exceeds any of them; a caller should cut its
 * own text to fit before computing `displayDigest`. Lengths are in UTF-16
 * code units (`String.prototype.length`) unless stated otherwise.
 */
export const LIMITS = {
  display: {
    headline: 200,
    items: 25,
    item: 200,
    requestLine: 340,
    /** Number of `key=value` pairs in `query`. */
    queryPairs: 16,
    facts: 8,
    factLabel: 40,
    factValue: 200,
    attachments: 600,
    opaqueBody: 200,
  },
  reason: 500,
  action: 160,
  capability: 256,
  principal: 256,
  clientLabel: 64,
  /** `Caller.sessionRef` is exactly this many lower-case hex characters. */
  sessionRefHex: 16,
  /** `requestDigest` and `displayDigest` are exactly this many lower-case hex characters. */
  digestHex: 64,
  targetKind: 32,
  targetValue: 253,
} as const;

export type Limits = typeof LIMITS;
