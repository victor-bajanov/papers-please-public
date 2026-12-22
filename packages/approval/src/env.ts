// SPDX-License-Identifier: BUSL-1.1
/**
 * Bindings of the approvals Worker (§2.2).
 * The Durable Object namespaces are untyped here: the classes are defined by
 * the wiring card, and `naming.ts` types the stubs it returns.
 */
import type { ReviewInput } from "@papers-please/contract";

/**
 * The script review Worker's RPC surface as this Worker binds it
 * (script-review plan SR-D16, SR-D25). Its answer is untrusted: the UserDO
 * validates it with the contract's `validateReviewResult` before storing it.
 */
export interface ReviewBinding {
  review(input: ReviewInput): Promise<unknown>;
}

export interface Env {
  USER_DO: DurableObjectNamespace;
  TENANT_DO: DurableObjectNamespace;
  /** Per-IP limit on site routes only (approximate by design). */
  SITE_RATE_LIMIT: RateLimit;
  /** Secret: P-256 private key as a JWK (JSON). Never written to storage. */
  VAPID_PRIVATE_KEY: string;
  VAPID_PUBLIC_KEY: string;
  /** An `https:` contact URL, not a personal address. */
  VAPID_SUBJECT: string;
  /** Secret: HMAC key for CSRF tokens (standard base64 of 32 bytes). */
  APPROVAL_STATE_KEY: string;
  /** Secret, temporary: set only while the bootstrap script runs (Q15). */
  APPROVALS_BOOTSTRAP_KEY?: string;
  /** JSON: `tenant → { host, identity: { kind, … } }`. */
  TENANTS: string;
  /** JSON: `deployment → { tenant, provider }`. */
  PROVIDERS: string;
  /**
   * JSON: `vault deployment → { tenants: string[] }` (Q28). The vault Workers
   * that may call `GrantVerifierApi`, each with the tenants it serves. Holds
   * names only: the approvals Worker has no vault credential (V3).
   */
  VERIFIERS: string;
  /**
   * JSON: `tenant → { serverKey, serverKeyId }` (phase 4b D20–D22). The
   * public point of each tenant's `pp` release-signing key (base64url of the
   * 65-byte uncompressed P-256 point) and its `pps_` id, which `enrol/status`
   * hands to a device. Public values only: the private key is a vault Worker
   * secret (B10). `"{}"` is valid and means no tenant serves `pp`; anything
   * malformed stops the deployment gate (`config/device-keys.ts`). Absent
   * (no such binding) reads as `"{}"` (D45); present, it is parsed strictly.
   */
  DEVICE_SERVER_KEYS?: string;
  /** `approvals` / `approvals-dev`. */
  DEPLOYMENT_NAME: string;
  /**
   * Days a decided approval is kept, as a decimal integer string in
   * 2..3650 (`config/retention.ts`); anything else fails closed.
   */
  APPROVAL_RETENTION_DAYS: string;
  /**
   * The script review Worker (`ReviewApi`, SR-D25): a service binding to an
   * entrypoint that holds no vault credential. Absent (production until the
   * operator deploys it) means every in-scope request is `not-reviewed` /
   * `disabled`, and under the standing gate falls back to a person.
   */
  REVIEW?: ReviewBinding;
  /** `"true"` is the only value that lets an email reach an `AUDIT` line. */
  ALLOW_PII_IN_LOGS?: string;
}

/** The Worker's only secrets (G3). */
export const SECRET_NAMES = ["VAPID_PRIVATE_KEY", "APPROVAL_STATE_KEY", "APPROVALS_BOOTSTRAP_KEY"] as const;

export type SecretName = (typeof SECRET_NAMES)[number];
