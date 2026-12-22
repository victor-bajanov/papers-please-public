// SPDX-License-Identifier: BUSL-1.1
/**
 * The model behind the review (plan SR-D16): two calls, `describe` and
 * `judge`, each a system prompt, one user message and a JSON schema for the
 * output. A client answers with the raw output text or a fixed outcome; it
 * never interprets the text (the flow parses it strictly) and never throws
 * on a model or network fault.
 */

/** A JSON schema object as sent in `output_config.format`. */
export type JsonSchema = { readonly [key: string]: unknown };

export interface ModelRequest {
  readonly system: string;
  readonly user: string;
  readonly schema: JsonSchema;
}

export type ModelAnswer =
  /** The model finished its turn; `text` is its output, unparsed. */
  | { readonly kind: "text"; readonly text: string }
  /** `stop_reason: "refusal"`. */
  | { readonly kind: "refusal" }
  /** `stop_reason: "max_tokens"` (the output is cut). */
  | { readonly kind: "max_tokens" }
  /** Network fault, rate limit, server error, or any API error. */
  | { readonly kind: "unavailable" }
  /** An answer of an unexpected shape (another stop reason, no text). */
  | { readonly kind: "malformed" };

export interface ModelClient {
  /** The configured model identifier; the result's `model` is this, never anything the model says. */
  readonly model: string;
  describe(request: ModelRequest, signal: AbortSignal): Promise<ModelAnswer>;
  judge(request: ModelRequest, signal: AbortSignal): Promise<ModelAnswer>;
}
