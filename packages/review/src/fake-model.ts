// SPDX-License-Identifier: BUSL-1.1
/**
 * A scripted `ModelClient` for tests and the evaluation runner's `--fake`
 * mode: each call answers a fixed `ModelAnswer` or runs a function, and every
 * request is recorded. It makes no network call.
 */
import type { ModelAnswer, ModelClient, ModelRequest } from "./model.js";

export type FakeReply = ModelAnswer | ((request: ModelRequest, signal: AbortSignal) => Promise<ModelAnswer>);

export interface FakeCall {
  readonly method: "describe" | "judge";
  readonly request: ModelRequest;
}

/** A text answer holding `value` as JSON. */
export function answerJson(value: unknown): ModelAnswer {
  return { kind: "text", text: JSON.stringify(value) };
}

export class FakeModelClient implements ModelClient {
  readonly model: string;
  readonly calls: FakeCall[] = [];
  private readonly replies: { describe: FakeReply; judge: FakeReply };

  constructor(opts: { model?: string; describe?: FakeReply; judge?: FakeReply } = {}) {
    this.model = opts.model ?? "test-model";
    this.replies = {
      describe: opts.describe ?? { kind: "unavailable" },
      judge: opts.judge ?? { kind: "unavailable" },
    };
  }

  describe(request: ModelRequest, signal: AbortSignal): Promise<ModelAnswer> {
    return this.answer("describe", request, signal);
  }

  judge(request: ModelRequest, signal: AbortSignal): Promise<ModelAnswer> {
    return this.answer("judge", request, signal);
  }

  private async answer(method: "describe" | "judge", request: ModelRequest, signal: AbortSignal): Promise<ModelAnswer> {
    this.calls.push({ method, request });
    const reply = this.replies[method];
    return typeof reply === "function" ? reply(request, signal) : reply;
  }
}
