// SPDX-License-Identifier: BUSL-1.1
/**
 * Configuration loaders for the review Worker (plan SR-D16). The model is
 * never written in code: it comes from the `REVIEW_MODEL` var, and the
 * example configuration carries a `PASTE_…` placeholder that the loader
 * refuses, as every `PASTE_` value in this repository is refused. The key
 * comes from the `ANTHROPIC_API_KEY` secret, refused the same way.
 */
import { REVIEW_MODEL_PATTERN } from "@papers-please/contract";

export type Loaded = { ok: true; value: string } | { ok: false };

const PLACEHOLDER_PREFIX = "PASTE_";

/** `REVIEW_MODEL`: a plain identifier (the contract's `REVIEW_MODEL_PATTERN`), not empty, not a placeholder. */
export function loadReviewModel(raw: unknown): Loaded {
  if (typeof raw !== "string" || raw.startsWith(PLACEHOLDER_PREFIX)) return { ok: false };
  if (!REVIEW_MODEL_PATTERN.test(raw)) return { ok: false };
  return { ok: true, value: raw };
}

/** `ANTHROPIC_API_KEY`: a non-empty header-safe token (printable ASCII, no space), not a placeholder. */
export function loadApiKey(raw: unknown): Loaded {
  if (typeof raw !== "string" || raw.length === 0 || raw.length > 1024) return { ok: false };
  if (raw.startsWith(PLACEHOLDER_PREFIX)) return { ok: false };
  if (!/^[\x21-\x7E]+$/.test(raw)) return { ok: false };
  return { ok: true, value: raw };
}
