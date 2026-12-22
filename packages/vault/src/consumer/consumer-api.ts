// SPDX-License-Identifier: BUSL-1.1
/**
 * `ConsumerApi`, the consumer-facing entrypoint of the vault Worker (design
 * §2.1, §5.10; plan Q32), reached only by service bindings whose `props` are
 * `BindingProps`. Each of its four methods builds the logic for this
 * binding's `ctx.props` with `createConsumerApi` (which loads the config and
 * re-checks the props against `CONSUMERS` on every call, V7) and calls it.
 * There is no other public method; `releaseLease` is not served (Q39).
 * `releaseSet` (RS-11) is announced by `hello().features`.
 *
 * The verifier is the `VERIFIER` binding (the approvals Worker's
 * `GrantVerifierApi`, with props naming this deployment), the adapter is
 * built over the `CONNECT` binding only (`adapter-port.ts`). Whatever
 * escapes the logic leaves as a bare refusal from `util/errors.ts`, never
 * with its own text (V2, V4).
 */
import type {
  BindingProps,
  ConsumerApi as ConsumerApiContract,
  HelloResult,
  ListEntriesArgs,
  ListEntriesResult,
  ReleaseArgs,
  ReleaseResult,
  ReleaseSetArgs,
  ReleaseSetResult,
} from "@papers-please/contract";
import { WorkerEntrypoint } from "cloudflare:workers";
import { ADAPTER_KINDS, CAPABILITIES_BY_KIND } from "../adapters/registry";
import { loadConfig } from "../config/load";
import type { Env } from "../env";
import { vaultRefusal, vaultRefusalCodeOf } from "../util/errors";
import { adapterPort } from "./adapter-port";
import { createConsumerApi, type ConsumerDeps, type ServedConsumerApi } from "./consumer-logic";

export class ConsumerApi extends WorkerEntrypoint<Env, BindingProps> implements ConsumerApiContract {
  #api(): ServedConsumerApi {
    const env = this.env;
    const deps: ConsumerDeps = {
      env,
      config: () => loadConfig(env, ADAPTER_KINDS, CAPABILITIES_BY_KIND),
      adapterFor: adapterPort(env),
      verifier: { verifyForRelease: (a) => env.VERIFIER.verifyForRelease(a), verifySiteRelease: (a) => env.VERIFIER.verifySiteRelease(a) },
      now: () => Date.now(),
      waitUntil: (p) => this.ctx.waitUntil(p),
    };
    return createConsumerApi(this.ctx.props, deps);
  }

  /** Runs one method; whatever escapes leaves as a fresh refusal: its own code when it is one, else `unavailable`. */
  async #run<T>(fn: (api: ServedConsumerApi) => Promise<T>): Promise<T> {
    try {
      return await fn(this.#api());
    } catch (e) {
      throw vaultRefusal(vaultRefusalCodeOf(e));
    }
  }

  hello(): Promise<HelloResult> {
    return this.#run((api) => api.hello());
  }

  listEntries(a: ListEntriesArgs): Promise<ListEntriesResult> {
    return this.#run((api) => api.listEntries(a));
  }

  release(a: ReleaseArgs): Promise<ReleaseResult> {
    return this.#run((api) => api.release(a));
  }

  releaseSet(a: ReleaseSetArgs): Promise<ReleaseSetResult> {
    return this.#run((api) => api.releaseSet(a));
  }
}
