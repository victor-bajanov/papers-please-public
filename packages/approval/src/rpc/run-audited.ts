// SPDX-License-Identifier: BUSL-1.1
/**
 * The entrypoints' refusal wrapper (`ProviderApi`, `GrantVerifierApi`):
 * runs one RPC method and, when it throws, writes one `rpc.refused` line
 * with the method name and refusal code only (G9), unless the logic or the
 * config gate already wrote a line for it (`registry_mismatch`,
 * `contract_mismatch`). A throw that is not a refusal leaves as
 * `unavailable`, with no detail.
 *
 * `rethrow` keeps each entrypoint's own behaviour: `"original"` rethrows
 * the refusal it caught (ProviderApi), `"fresh"` a new refusal of the same
 * code (GrantVerifierApi).
 */
import { auditLine } from "../audit/log-line";
import type { Env } from "../env";
import { refusal, refusalCodeOf } from "../util/errors";

/** Refusals the logic or the config gate already wrote a line for. */
const ALREADY_AUDITED: ReadonlySet<string> = new Set(["registry_mismatch", "contract_mismatch"]);

export async function runAudited<R>(
  env: Pick<Env, "DEPLOYMENT_NAME" | "ALLOW_PII_IN_LOGS">,
  route: string,
  fn: () => Promise<R>,
  rethrow: "original" | "fresh",
): Promise<R> {
  try {
    return await fn();
  } catch (e) {
    const caught = refusalCodeOf(e);
    const code = caught ?? "unavailable";
    if (!ALREADY_AUDITED.has(code)) await auditLine(env, { event: "rpc.refused", route, code }, Date.now()).catch(() => undefined);
    if (caught === null) throw refusal("unavailable");
    throw rethrow === "original" ? e : refusal(caught);
  }
}
