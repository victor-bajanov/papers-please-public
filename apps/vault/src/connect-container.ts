// SPDX-License-Identifier: BUSL-1.1
/**
 * The Durable Object class that runs the vault's Connect container (plan C1,
 * C5, C15, N1, N3). A thin shell: all logic is in `connect-host.ts`. Its
 * public surface is `fetch` (the C5 allow-list, then the API port) and
 * `ready()` (called directly on the stub by the vault's Connect port, R10).
 * No other method, no handler, no constructor work beyond building the host.
 * It keeps nothing: its built-in database is never used.
 */
import { DurableObject } from "cloudflare:workers";
import { ConnectHost, type ContainerLike, type HostEnv, type Readiness } from "./connect-host";

export class ConnectContainer extends DurableObject<HostEnv> {
  readonly #host: ConnectHost;

  constructor(ctx: DurableObjectState, env: HostEnv) {
    super(ctx, env);
    this.#host = new ConnectHost({ container: ctx.container as unknown as ContainerLike | undefined, env, waitUntil: (p) => ctx.waitUntil(p) });
  }

  override fetch(request: Request): Promise<Response> {
    return this.#host.fetch(request);
  }

  ready(): Promise<Readiness> {
    return this.#host.ready();
  }
}
