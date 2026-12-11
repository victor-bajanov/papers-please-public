// SPDX-License-Identifier: BUSL-1.1
/**
 * The `BrowserIdentity` contract battery (§9.2 P10, threat 10). Run against
 * every adapter with fixtures that mint real credentials for it. It returns
 * the failed checks (empty = the adapter honours the contract) instead of
 * asserting, so it has no test-framework dependency and can be exported.
 *
 * Checks: no credential → null; each invalid credential → null and never a
 * throw; a credential for X yields X (never another subject) with a usable
 * `sessionRef` and `authTime`; two subjects never share an identity; a
 * credential for one tenant is refused by another tenant of the same kind;
 * one session gives one `sessionRef`, two sessions two; the challenge never
 * lets the request through; `kind` matches the tenant config. The router
 * half of P10 (null makes every non-public route refuse) is the router's
 * test (P1-13).
 */
import type { BrowserIdentity, TenantConfig, VerifiedIdentity } from "@papers-please/contract";

export interface BatteryFixtures {
  /** A tenant configured for the adapter's kind. */
  tenant: TenantConfig;
  /** Another tenant of the same kind with different config. */
  otherTenant: TenantConfig;
  /** A request to `tenant`'s host carrying a valid credential for `subject` in session `session`. */
  credential(tenant: TenantConfig, subject: string, session: string): Promise<Request>;
  /**
   * The subject the adapter must return for a credential minted for
   * `subject` (default: the same string).
   */
  expectedSubject?(subject: string): string;
  /** Requests to `tenant`'s host carrying credentials the adapter must refuse. */
  invalid(tenant: TenantConfig): Promise<Array<[name: string, req: Request]>>;
}

export interface BatteryResult {
  checks: number;
  failures: string[];
}

const ALICE = "battery-alice";
const BOB = "battery-bob";

export async function browserIdentityBattery(
  makeAdapter: () => BrowserIdentity,
  fx: BatteryFixtures,
): Promise<BatteryResult> {
  const failures: string[] = [];
  let checks = 0;
  const check = async (name: string, fn: () => Promise<string | null>): Promise<void> => {
    checks++;
    try {
      const problem = await fn();
      if (problem !== null) failures.push(`${name}: ${problem}`);
    } catch {
      failures.push(`${name}: threw`);
    }
  };
  const verify = async (tenant: TenantConfig, req: Request): Promise<VerifiedIdentity | null | "threw"> => {
    try {
      return await makeAdapter().verify(req, tenant);
    } catch {
      return "threw";
    }
  };
  const { tenant, otherTenant } = fx;

  await check("kind matches the tenant config", async () =>
    makeAdapter().kind === tenant.identity.kind ? null : "adapter kind differs from tenant identity.kind",
  );

  await check("no credential is refused", async () => {
    const r = await verify(tenant, new Request(`https://${tenant.host}/`));
    return r === null ? null : "a request with no credential was not refused";
  });

  await check("invalid credentials are refused without throwing", async () => {
    const bad: string[] = [];
    for (const [name, req] of await fx.invalid(tenant)) {
      const r = await verify(tenant, req);
      if (r !== null) bad.push(`${name} → ${r === "threw" ? "threw" : "accepted"}`);
    }
    return bad.length === 0 ? null : bad.join(", ");
  });

  await check("a credential for X yields X and never another subject", async () => {
    const a = await verify(tenant, await fx.credential(tenant, ALICE, "s1"));
    const b = await verify(tenant, await fx.credential(tenant, BOB, "s2"));
    if (a === null || a === "threw" || b === null || b === "threw") return "a valid credential was refused";
    if (a.subject === b.subject && a.issuer === b.issuer) return "two users resolved to the same identity (another subject)";
    const expect = fx.expectedSubject ?? ((s: string) => s);
    if (a.subject !== expect(ALICE) || b.subject !== expect(BOB)) return "a credential resolved to another subject";
    return null;
  });

  await check("identity fields are well formed", async () => {
    const a = await verify(tenant, await fx.credential(tenant, ALICE, "s1"));
    if (a === null || a === "threw") return "a valid credential was refused";
    if (typeof a.issuer !== "string" || a.issuer === "") return "empty issuer";
    if (typeof a.subject !== "string" || a.subject === "") return "empty subject";
    if (typeof a.sessionRef !== "string" || a.sessionRef === "") return "empty sessionRef";
    if (typeof a.authTime !== "number" || !Number.isFinite(a.authTime)) return "authTime not a finite number";
    if (a.email !== undefined && typeof a.email !== "string") return "email not a string";
    return null;
  });

  await check("a credential for one tenant is refused by the other tenant", async () => {
    const r = await verify(otherTenant, await fx.credential(tenant, ALICE, "s1"));
    return r === null ? null : "accepted on the other tenant";
  });

  await check("one session gives one sessionRef; two sessions give two", async () => {
    const a1 = await verify(tenant, await fx.credential(tenant, ALICE, "s1"));
    const a2 = await verify(tenant, await fx.credential(tenant, ALICE, "s1"));
    const a3 = await verify(tenant, await fx.credential(tenant, ALICE, "s3"));
    if ([a1, a2, a3].some((x) => x === null || x === "threw")) return "a valid credential was refused";
    const [x1, x2, x3] = [a1, a2, a3] as VerifiedIdentity[];
    if (x1!.sessionRef !== x2!.sessionRef) return "the same session gave two sessionRefs";
    if (x1!.sessionRef === x3!.sessionRef) return "two sessions share a sessionRef";
    if (x1!.subject !== x3!.subject || x1!.issuer !== x3!.issuer) return "a new session changed the identity";
    return null;
  });

  await check("the challenge never lets the request through", async () => {
    const res = makeAdapter().challenge(new Request(`https://${tenant.host}/`), tenant);
    if (!(res instanceof Response)) return "challenge did not return a Response";
    return res.status >= 200 && res.status < 300 ? `challenge returned ${res.status}` : null;
  });

  return { checks, failures };
}
