// SPDX-License-Identifier: BUSL-1.1
/**
 * `ModelClient` over the Messages API with `@anthropic-ai/sdk` (plan SR-D16).
 *
 * Request: the configured model, `max_tokens` 16000, adaptive thinking,
 * `output_config: { effort: "high", format: { type: "json_schema", schema } }`,
 * the system prompt and one user message. Deliberately absent: sampling
 * parameters (`temperature`, `top_p`, `top_k`) and forced `tool_choice`
 * (the pinned models reject them); server-side `fallbacks` (a refusal must be
 * `refused`: only the pinned model may review); streaming (16000 output
 * tokens fits a plain request inside the 60 s limit).
 *
 * The client is built with the key passed in (the `ANTHROPIC_API_KEY`
 * secret), `authToken: null`, a fixed base URL, an injectable `fetch`, and
 * `maxRetries: 0` (RW1-D7): the 60 s budget covers both calls, so a retry
 * with backoff would mostly turn an `unavailable` into a `timeout`. The key
 * travels only in the `x-api-key` header (SR-D41): this SDK version would
 * send it as `Authorization: Bearer`, so that header is removed and
 * `x-api-key` set; the request never carries both. SDK logging and
 * OpenTelemetry are off (bodies hold request content).
 *
 * The outgoing request is this client's, not the SDK's (SR-D47): every
 * request goes through `pinnedFetch`, which refuses any URL outside the API
 * origin, never follows a redirect, and writes the header set from scratch (the
 * key, the pinned API version, and the JSON content type and accept). No
 * header the SDK built is forwarded, so `ANTHROPIC_CUSTOM_HEADERS` in
 * `process.env` can set, add or replace nothing: not the credential, not
 * `anthropic-version`, `user-agent`, `accept` or any `x-stainless-*`.
 *
 * Answers: `end_turn` → the concatenated text blocks (thinking blocks are
 * ignored), or `malformed` when there is none; `refusal` → `refusal`;
 * `max_tokens` → `max_tokens`; any other stop reason → `malformed`; any
 * thrown error (HTTP status, network, abort, unparseable body) →
 * `unavailable`. It never throws.
 */
import Anthropic from "@anthropic-ai/sdk";
import type { ModelAnswer, ModelClient, ModelRequest } from "./model.js";

export const REVIEW_MAX_TOKENS = 16000;
export const ANTHROPIC_BASE_URL = "https://api.anthropic.com";
/** The API version this client sends: the one the pinned SDK version sends by itself (a test holds the two together). */
export const ANTHROPIC_VERSION = "2026-10-21";

export interface AnthropicModelClientOptions {
  /** The `ANTHROPIC_API_KEY` secret, already checked by `loadApiKey`. */
  readonly apiKey: string;
  /** The `REVIEW_MODEL` var, already checked by `loadReviewModel`. */
  readonly model: string;
  /** Defaults to the global `fetch`; tests pass a fake. */
  readonly fetch?: typeof fetch;
}

const API_ORIGIN = new URL(ANTHROPIC_BASE_URL).origin;

/**
 * The only way a request leaves this client (SR-D47). The SDK also reads
 * `ANTHROPIC_*` names from `process.env` (in workerd with no flags,
 * `process.env` holds this Worker's vars and secrets), and
 * `ANTHROPIC_CUSTOM_HEADERS` is merged into the headers it builds; so none
 * of those headers is forwarded. The returned `fetch`:
 * - rejects, without calling `inner`, unless the URL's origin is the API's
 *   (the key is never sent anywhere else, whatever made the SDK ask);
 * - sends exactly four headers, written here: `x-api-key` from the
 *   configured secret, the pinned `anthropic-version`, and the JSON
 *   `content-type` and `accept`;
 * - never follows a redirect: the request is sent with `redirect: "manual"`
 *   and any 3xx (or opaque redirect) answer is thrown as a fault, so no
 *   second request carries the key. (`redirect: "error"` would say the same
 *   in one word, but workerd refuses that value without a compatibility
 *   flag, and this Worker runs with none.)
 * Method, body and signal are the SDK's.
 */
export function pinnedFetch(inner: typeof fetch, apiKey: string): typeof fetch {
  return (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(input instanceof Request ? input.url : String(input));
    if (url.origin !== API_ORIGIN) throw new TypeError("review: request outside the API origin");
    const headers = new Headers();
    headers.set("accept", "application/json");
    headers.set("anthropic-version", ANTHROPIC_VERSION);
    headers.set("content-type", "application/json");
    headers.set("x-api-key", apiKey);
    const response = await inner(input, { ...init, headers, redirect: "manual" });
    if ((response.type as string) === "opaqueredirect" || (response.status >= 300 && response.status < 400)) {
      throw new TypeError("review: the API answered with a redirect");
    }
    return response;
  }) as typeof fetch;
}

export class AnthropicModelClient implements ModelClient {
  readonly model: string;
  private readonly client: Anthropic;

  constructor(opts: AnthropicModelClientOptions) {
    this.model = opts.model;
    this.client = new Anthropic({
      // Passing the key keeps the SDK from reading credential variables or a
      // local profile; the headers below then replace the SDK's
      // `Authorization: Bearer` with the documented `x-api-key` (SR-D41).
      apiKey: opts.apiKey,
      authToken: null,
      defaultHeaders: { "x-api-key": opts.apiKey, authorization: null },
      baseURL: ANTHROPIC_BASE_URL,
      maxRetries: 0,
      timeout: 60_000,
      // Request bodies hold script text and the intent: never logged, never traced,
      // whatever ANTHROPIC_LOG or ANTHROPIC_OPEN_TELEMETRY* say.
      logLevel: "off",
      openTelemetry: { traces: false, propagation: false },
      fetch: pinnedFetch(opts.fetch ?? ((input, init) => fetch(input, init)), opts.apiKey),
    });
  }

  describe(request: ModelRequest, signal: AbortSignal): Promise<ModelAnswer> {
    return this.call(request, signal);
  }

  judge(request: ModelRequest, signal: AbortSignal): Promise<ModelAnswer> {
    return this.call(request, signal);
  }

  private async call(request: ModelRequest, signal: AbortSignal): Promise<ModelAnswer> {
    let response: Anthropic.Message;
    try {
      response = await this.client.messages.create(
        {
          model: this.model,
          max_tokens: REVIEW_MAX_TOKENS,
          thinking: { type: "adaptive" },
          output_config: {
            effort: "high",
            format: { type: "json_schema", schema: request.schema as { [key: string]: unknown } },
          },
          system: request.system,
          messages: [{ role: "user", content: request.user }],
        },
        { signal },
      );
    } catch {
      return { kind: "unavailable" };
    }
    switch (response?.stop_reason) {
      case "refusal":
        return { kind: "refusal" };
      case "max_tokens":
        return { kind: "max_tokens" };
      case "end_turn": {
        if (!Array.isArray(response.content)) return { kind: "malformed" };
        const texts = response.content.filter((b): b is Anthropic.TextBlock => b?.type === "text");
        if (texts.length === 0 || !texts.every((b) => typeof b.text === "string")) return { kind: "malformed" };
        return { kind: "text", text: texts.map((b) => b.text).join("") };
      }
      default:
        return { kind: "malformed" };
    }
  }
}
