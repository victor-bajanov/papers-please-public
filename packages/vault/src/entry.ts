// SPDX-License-Identifier: BUSL-1.1
/**
 * The vault Worker's entry module (design §2.1; P3 V9 as narrowed by phase
 * 4b D2). The default handler serves exactly `POST /device/v1/release`
 * (`device/release-route.ts`) and `POST /device/v1/sign` (ssh-agent plan
 * SB23, D14: `device/sign-route.ts`) on a host `DEVICE_RELEASE` names. It
 * dispatches by the request's exact raw path: only `/device/v1/sign` byte for
 * byte goes to the sign route; everything else goes to the release route,
 * which answers its own path and 404s the rest. On every other host each
 * route answers 404 with an empty body for every method and path, as
 * before, and with `DEVICE_RELEASE` absent or `"{}"` no host is served (D45).
 * `ConsumerApi` is the only named entrypoint, unchanged. `apps/vault`
 * re-exports this module.
 */
import { deviceReleaseFetch } from "./device/release-route";
import { DEVICE_SIGN_PATH, deviceSignFetch, rawPathOf } from "./device/sign-route";
import type { Env } from "./env";

export { ConsumerApi } from "./consumer/consumer-api";

export default {
  /** The runtime always passes all three; called with anything less it answers as before phase 4b. */
  async fetch(request?: Request, env?: Env, ctx?: ExecutionContext): Promise<Response> {
    if (!(request instanceof Request) || typeof env !== "object" || env === null || typeof ctx !== "object" || ctx === null) {
      return new Response(null, { status: 404 });
    }
    return rawPathOf(request.url) === DEVICE_SIGN_PATH ? deviceSignFetch(request, env, ctx) : deviceReleaseFetch(request, env, ctx);
  },
} satisfies ExportedHandler<Env>;
