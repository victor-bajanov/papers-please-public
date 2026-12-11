// SPDX-License-Identifier: BUSL-1.1
/** Hand-written adapters for the registry and battery tests (never shipped). */
import type { BrowserIdentity, IdentityConfig, TenantConfig, VerifiedIdentity } from "@papers-please/contract";

const FORBIDDEN = () => new Response("forbidden", { status: 403 });

/**
 * Kind `fake-b`: trusts `X-Fake-B: <subject>:<session>` when the request's
 * host is the tenant's and the tenant config names the same `realm`.
 */
export class FakeB implements BrowserIdentity {
  readonly kind = "fake-b";
  async verify(req: Request, tenant: TenantConfig): Promise<VerifiedIdentity | null> {
    const v = req.headers.get("X-Fake-B");
    const realm = tenant.identity.realm;
    if (v === null || typeof realm !== "string" || new URL(req.url).host !== tenant.host) return null;
    const m = /^([a-z0-9-]+):([a-z0-9-]+):([a-z0-9-]+)$/.exec(v);
    if (m === null || m[1] !== realm) return null;
    return { issuer: `fake-b:${realm}`, subject: m[2]!, authTime: 1_700_000_000, sessionRef: `s-${m[3]!}` };
  }
  challenge(): Response {
    return FORBIDDEN();
  }
}

export function validateFakeB(config: IdentityConfig): IdentityConfig | null {
  return config.kind === "fake-b" && typeof config.realm === "string" ? config : null;
}

/** A deliberately wrong adapter: the same identity for every request. */
export class FixedIdentity implements BrowserIdentity {
  readonly kind: string;
  constructor(kind: string) {
    this.kind = kind;
  }
  async verify(): Promise<VerifiedIdentity | null> {
    return { issuer: "fixed", subject: "always-alice", authTime: 1, sessionRef: "fixed" };
  }
  challenge(): Response {
    return FORBIDDEN();
  }
}

/** An adapter that throws (G2: must become a refusal). */
export class ThrowingIdentity implements BrowserIdentity {
  readonly kind = "fake-b";
  async verify(): Promise<VerifiedIdentity | null> {
    throw new Error("boom");
  }
  challenge(): Response {
    return FORBIDDEN();
  }
}

/** An adapter returning a malformed identity. */
export class MalformedIdentity implements BrowserIdentity {
  readonly kind = "fake-b";
  constructor(private readonly value: unknown) {}
  async verify(): Promise<VerifiedIdentity | null> {
    return this.value as VerifiedIdentity;
  }
  challenge(): Response {
    return FORBIDDEN();
  }
}

/** A deliberately wrong adapter: a correct FakeB that swaps two named users. */
export class SwappingIdentity extends FakeB {
  constructor(private readonly a: string, private readonly b: string) {
    super();
  }
  override async verify(req: Request, tenant: TenantConfig): Promise<VerifiedIdentity | null> {
    const id = await super.verify(req, tenant);
    if (id === null) return null;
    const subject = id.subject === this.a ? this.b : id.subject === this.b ? this.a : id.subject;
    return { ...id, subject };
  }
}
