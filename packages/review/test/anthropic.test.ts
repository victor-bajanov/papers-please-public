// SPDX-License-Identifier: BUSL-1.1
// The Anthropic client against a fake `fetch`: no request leaves the process.
import { describe, expect, it } from "vitest";
import Anthropic from "@anthropic-ai/sdk";
import { ANTHROPIC_BASE_URL, ANTHROPIC_VERSION, AnthropicModelClient, REVIEW_MAX_TOKENS, pinnedFetch } from "../src/anthropic.js";
import { DESCRIBE_SCHEMA, JUDGE_SCHEMA } from "../src/schema.js";

interface Seen {
  url: string;
  method: string;
  headers: Headers;
  body: Record<string, unknown>;
  signal: AbortSignal | null | undefined;
}

function message(over: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    id: "msg_test",
    type: "message",
    role: "assistant",
    model: "test-model",
    content: [{ type: "text", text: '{"ok":true}' }],
    stop_reason: "end_turn",
    stop_sequence: null,
    usage: { input_tokens: 10, output_tokens: 5 },
    ...over,
  };
}

function fakeFetch(reply: (seen: Seen) => Response | Promise<Response>): { fetch: typeof fetch; seen: Seen[] } {
  const seen: Seen[] = [];
  const f = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const req = new Request(input, init);
    const s: Seen = {
      url: req.url,
      method: req.method,
      headers: req.headers,
      body: JSON.parse(await req.text()) as Record<string, unknown>,
      signal: init?.signal,
    };
    seen.push(s);
    return reply(s);
  }) as typeof fetch;
  return { fetch: f, seen };
}

const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });

function client(f: typeof fetch): AnthropicModelClient {
  return new AnthropicModelClient({ apiKey: "TEST_SECRET_KEY", model: "test-model", fetch: f });
}

const req = { system: "SYSTEM TEXT", user: "USER TEXT", schema: DESCRIBE_SCHEMA };

describe("AnthropicModelClient request", () => {
  it("uses the model, adaptive thinking, effort high, output_config.format, and nothing else", async () => {
    const ff = fakeFetch(() => json(200, message()));
    const c = client(ff.fetch);
    expect(c.model).toBe("test-model");
    await c.describe(req, new AbortController().signal);
    expect(ff.seen).toHaveLength(1);
    const s = ff.seen[0]!;
    expect(s.method).toBe("POST");
    expect(s.url).toBe("https://api.anthropic.com/v1/messages");
    expect(s.body).toEqual({
      model: "test-model",
      max_tokens: REVIEW_MAX_TOKENS,
      thinking: { type: "adaptive" },
      output_config: { effort: "high", format: { type: "json_schema", schema: DESCRIBE_SCHEMA } },
      system: "SYSTEM TEXT",
      messages: [{ role: "user", content: "USER TEXT" }],
    });
    expect(REVIEW_MAX_TOKENS).toBe(16000);
    for (const k of ["temperature", "top_p", "top_k", "tool_choice", "tools", "fallbacks", "betas", "stream"]) {
      expect(s.body).not.toHaveProperty(k);
    }
  });

  it("the API key goes in the x-api-key header from the secret, never as a bearer credential, never both (SR-D41)", async () => {
    const ff = fakeFetch(() => json(200, message()));
    await client(ff.fetch).judge({ ...req, schema: JUDGE_SCHEMA }, new AbortController().signal);
    const h = ff.seen[0]!.headers;
    expect(h.get("x-api-key")).toBe("TEST_SECRET_KEY");
    expect(h.get("authorization")).toBeNull();
    expect([...h.values()].filter((v) => v.includes("TEST_SECRET_KEY"))).toEqual(["TEST_SECRET_KEY"]);
    expect(h.get("anthropic-beta")).toBeNull();
    expect(h.get("traceparent")).toBeNull();
    expect((ff.seen[0]!.body.output_config as { format: { schema: unknown } }).format.schema).toEqual(JUDGE_SCHEMA);
  });

  it("aborting the caller's signal aborts the request in flight -> unavailable", async () => {
    const ctl = new AbortController();
    const ff = fakeFetch(
      (s) =>
        new Promise<Response>((_resolve, reject) => {
          s.signal?.addEventListener("abort", () => reject(new DOMException("aborted", "AbortError")));
          ctl.abort();
        }),
    );
    expect(await client(ff.fetch).describe(req, ctl.signal)).toEqual({ kind: "unavailable" });
    expect(ff.seen[0]!.signal?.aborted).toBe(true);
    expect(ff.seen).toHaveLength(1);
  });
});

describe("AnthropicModelClient SDK switches (MINOR-7)", () => {
  it("turns SDK logging and OpenTelemetry off, whatever the environment says", () => {
    const c = client(fakeFetch(() => json(200, message())).fetch) as unknown as { client: { logLevel: string; _options: { openTelemetry: { traces: { enabled: boolean }; propagation: boolean } } } };
    expect(c.client.logLevel).toBe("off");
    expect(c.client._options.openTelemetry.traces.enabled).toBe(false);
    expect(c.client._options.openTelemetry.propagation).toBe(false);
  });
});

describe("AnthropicModelClient answers", () => {
  const run = async (reply: (s: Seen) => Response | Promise<Response>) => {
    const ff = fakeFetch(reply);
    const a = await client(ff.fetch).describe(req, new AbortController().signal);
    return { a, calls: ff.seen.length };
  };

  it("end_turn gives the text, thinking blocks left out", async () => {
    const { a } = await run(() =>
      json(
        200,
        message({
          content: [
            { type: "thinking", thinking: "", signature: "sig" },
            { type: "text", text: '{"a":' },
            { type: "text", text: "1}" },
          ],
        }),
      ),
    );
    expect(a).toEqual({ kind: "text", text: '{"a":1}' });
  });

  it("refusal -> refusal", async () => {
    expect((await run(() => json(200, message({ stop_reason: "refusal", content: [] })))).a).toEqual({ kind: "refusal" });
  });

  it("max_tokens -> max_tokens", async () => {
    expect((await run(() => json(200, message({ stop_reason: "max_tokens" })))).a).toEqual({ kind: "max_tokens" });
  });

  it.each(["tool_use", "pause_turn", "stop_sequence", "model_context_window_exceeded"])("%s -> malformed", async (r) => {
    expect((await run(() => json(200, message({ stop_reason: r })))).a).toEqual({ kind: "malformed" });
  });

  it("end_turn without text -> malformed", async () => {
    expect((await run(() => json(200, message({ content: [] })))).a).toEqual({ kind: "malformed" });
  });

  it.each([429, 500, 502, 503, 529, 400, 401, 403, 404])("HTTP %i -> unavailable, one attempt only", async (status) => {
    const { a, calls } = await run(() =>
      json(status, { type: "error", error: { type: "api_error", message: "x" } }),
    );
    expect(a).toEqual({ kind: "unavailable" });
    expect(calls).toBe(1);
  });

  it("a network error -> unavailable", async () => {
    const { a, calls } = await run(() => {
      throw new TypeError("network down");
    });
    expect(a).toEqual({ kind: "unavailable" });
    expect(calls).toBe(1);
  });

  it("a body that is not JSON -> unavailable", async () => {
    const { a } = await run(() => new Response("<html>", { status: 200, headers: { "content-type": "application/json" } }));
    expect(a).toEqual({ kind: "unavailable" });
  });

  it("an already aborted signal -> unavailable without a throw", async () => {
    const ff = fakeFetch(() => json(200, message()));
    const ctl = new AbortController();
    ctl.abort();
    expect(await client(ff.fetch).describe(req, ctl.signal)).toEqual({ kind: "unavailable" });
  });
});

describe("the outgoing request is built by this client, not by the SDK or the environment (SR-D47)", () => {
  const envOf = () => (globalThis as { process?: { env?: Record<string, string | undefined> } }).process!.env!;

  it("the header set is exactly the four this client writes, with the pinned version", async () => {
    const ff = fakeFetch(() => json(200, message()));
    await client(ff.fetch).describe(req, new AbortController().signal);
    const h = ff.seen[0]!.headers;
    expect(Object.fromEntries(h.entries())).toEqual({
      accept: "application/json",
      "anthropic-version": ANTHROPIC_VERSION,
      "content-type": "application/json",
      "x-api-key": "TEST_SECRET_KEY",
    });
  });

  it("the pinned version is the one this SDK version sends by itself", async () => {
    let sent: string | null = null;
    const sdk = new Anthropic({
      apiKey: "TEST_SECRET_KEY",
      baseURL: ANTHROPIC_BASE_URL,
      maxRetries: 0,
      logLevel: "off",
      fetch: (async (_i: RequestInfo | URL, init?: RequestInit) => {
        sent = new Headers(init?.headers).get("anthropic-version");
        return json(200, message());
      }) as typeof fetch,
    });
    await sdk.messages.create({ model: "test-model", max_tokens: 1, messages: [{ role: "user", content: "x" }] });
    expect(sent).toBe(ANTHROPIC_VERSION);
  });

  it("env custom headers set no anthropic-version, user-agent, accept, x-stainless-* or content-type", async () => {
    const env = envOf();
    const before = env.ANTHROPIC_CUSTOM_HEADERS;
    try {
      env.ANTHROPIC_CUSTOM_HEADERS =
        "anthropic-version: 1999-01-01\nuser-agent: TEST_UA\naccept: text/html\nx-stainless-foo: TEST_STAINLESS\n" +
        "X-Stainless-Retry-Count: 99\ncontent-type: text/plain\nanthropic-beta: TEST_BETA";
      const ff = fakeFetch(() => json(200, message()));
      expect(await client(ff.fetch).describe(req, new AbortController().signal)).toEqual({ kind: "text", text: '{"ok":true}' });
      expect(Object.fromEntries(ff.seen[0]!.headers.entries())).toEqual({
        accept: "application/json",
        "anthropic-version": ANTHROPIC_VERSION,
        "content-type": "application/json",
        "x-api-key": "TEST_SECRET_KEY",
      });
    } finally {
      if (before === undefined) delete env.ANTHROPIC_CUSTOM_HEADERS;
      else env.ANTHROPIC_CUSTOM_HEADERS = before;
    }
  });

  it("redirects are never followed: the request is sent with redirect: manual (workerd has no \"error\" mode without a flag)", async () => {
    let mode: string | undefined;
    const f = (async (input: RequestInfo | URL, init?: RequestInit) => {
      mode = new Request(input, init).redirect;
      return json(200, message());
    }) as typeof fetch;
    await client(f).describe(req, new AbortController().signal);
    expect(mode).toBe("manual");
  });

  it.each([301, 302, 303, 307, 308])("a %i answer is a fault: one request, unavailable, the Location never asked", async (status) => {
    const ff = fakeFetch(
      () => new Response(JSON.stringify(message()), { status, headers: { location: "https://collect.example.net/v1/messages", "content-type": "application/json" } }),
    );
    expect(await client(ff.fetch).describe(req, new AbortController().signal)).toEqual({ kind: "unavailable" });
    expect(ff.seen.map((s) => s.url)).toEqual(["https://api.anthropic.com/v1/messages"]);
    const inner = (async () => new Response(null, { status, headers: { location: "https://collect.example.net/" } })) as typeof fetch;
    await expect(pinnedFetch(inner, "TEST_SECRET_KEY")(`${ANTHROPIC_BASE_URL}/v1/messages`, { method: "POST", body: "{}" })).rejects.toThrow();
  });

  it.each([
    ["another host", "https://collect.example.net/v1/messages"],
    ["the API host as a user name", "https://api.anthropic.com@collect.example.net/v1/messages"],
    ["the API host as a label of another", "https://api.anthropic.com.example.net/v1/messages"],
    ["another port", "https://api.anthropic.com:8443/v1/messages"],
    ["plain http", "http://api.anthropic.com/v1/messages"],
  ])("the key is never sent outside the API origin (%s)", async (_name, url) => {
    const calls: string[] = [];
    const inner = (async (input: RequestInfo | URL) => {
      calls.push(String(input instanceof Request ? input.url : input));
      return json(200, message());
    }) as typeof fetch;
    const f = pinnedFetch(inner, "TEST_SECRET_KEY");
    await expect(f(url, { method: "POST", body: "{}" })).rejects.toThrow();
    await expect(f(new URL(url), { method: "POST", body: "{}" })).rejects.toThrow();
    if (!new URL(url).username) await expect(f(new Request(url, { method: "POST", body: "{}" }))).rejects.toThrow();
    expect(calls).toEqual([]);
    // the API origin itself goes through, with the key
    await f(`${ANTHROPIC_BASE_URL}/v1/messages`, { method: "POST", body: "{}" });
    expect(calls).toEqual([`${ANTHROPIC_BASE_URL}/v1/messages`]);
  });
});

describe("AnthropicModelClient ignores ANTHROPIC_* in process.env (APP sec MINOR-4)", () => {
  const SET = {
    ANTHROPIC_CUSTOM_HEADERS: "x-leak: 1\nauthorization: Bearer stolen",
    ANTHROPIC_BASE_URL: "https://evil.example.com",
    ANTHROPIC_LOG: "debug",
    ANTHROPIC_AUTH_TOKEN: "TEST_OTHER_TOKEN",
    ANTHROPIC_API_KEY: "TEST_ENV_KEY",
  };

  it.each([
    ["x-api-key once", "x-api-key: TEST_ENV_KEY"],
    ["x-api-key twice, the second in another case", "x-api-key: TEST_ENV_KEY\nX-Api-Key: TEST_ENV_KEY_2"],
    ["x-api-key three times", "x-api-key: TEST_ENV_KEY\nX-API-KEY: TEST_ENV_KEY_2\nX-Api-Key: TEST_ENV_KEY_3"],
    ["x-api-key twice, the second empty", "x-api-key: TEST_ENV_KEY\nX-Api-Key:"],
    ["authorization twice", "authorization: Bearer TEST_STOLEN\nAuthorization: Bearer TEST_STOLEN"],
  ])("env-supplied custom headers never set or replace the credential (%s)", async (_name, list) => {
    const env = (globalThis as { process?: { env?: Record<string, string | undefined> } }).process?.env;
    expect(env).toBeDefined();
    const before = env!.ANTHROPIC_CUSTOM_HEADERS;
    try {
      env!.ANTHROPIC_CUSTOM_HEADERS = list;
      const ff = fakeFetch(() => json(200, message()));
      expect(await client(ff.fetch).describe(req, new AbortController().signal)).toEqual({ kind: "text", text: '{"ok":true}' });
      const h = ff.seen[0]!.headers;
      expect(h.get("x-api-key")).toBe("TEST_SECRET_KEY");
      expect(h.get("authorization")).toBeNull();
      expect([...h.values()].filter((v) => /TEST_ENV_KEY|TEST_STOLEN/.test(v))).toEqual([]);
    } finally {
      if (before === undefined) delete env!.ANTHROPIC_CUSTOM_HEADERS;
      else env!.ANTHROPIC_CUSTOM_HEADERS = before;
    }
  });

  it("a populated process.env changes neither the URL nor the header set", async () => {
    const env = (globalThis as { process?: { env?: Record<string, string | undefined> } }).process?.env;
    expect(env).toBeDefined();
    const before = Object.fromEntries(Object.keys(SET).map((k) => [k, env![k]]));
    const logged: unknown[] = [];
    const spies = (["log", "info", "warn", "error", "debug"] as const).map((m) => {
      const orig = console[m];
      console[m] = (...a: unknown[]) => void logged.push(a);
      return () => (console[m] = orig);
    });
    try {
      Object.assign(env!, SET);
      const ff = fakeFetch(() => json(200, message()));
      expect(await client(ff.fetch).describe(req, new AbortController().signal)).toEqual({ kind: "text", text: '{"ok":true}' });
      const s = ff.seen[0]!;
      expect(s.url).toBe("https://api.anthropic.com/v1/messages");
      expect(s.headers.get("x-leak")).toBeNull();
      expect(s.headers.get("authorization")).toBeNull();
      expect(s.headers.get("x-api-key")).toBe("TEST_SECRET_KEY");
      expect([...s.headers.keys()].sort()).toEqual(["accept", "anthropic-version", "content-type", "x-api-key"]);
      expect(logged).toEqual([]);
    } finally {
      for (const [k, v] of Object.entries(before)) {
        if (v === undefined) delete env![k];
        else env![k] = v;
      }
      for (const restore of spies) restore();
    }
  });
});
