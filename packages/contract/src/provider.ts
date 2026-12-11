// SPDX-License-Identifier: Apache-2.0
/** The provider contract (design §4.2). */

/** The contract version this package describes. Callers state it in `props.contract`. */
export const APPROVAL_CONTRACT = 1;

/** From the binding's props; never an argument. */
export interface BindingProps {
  contract: number;
  deployment: string;
  provider: string;
  tenant: string;
}

export interface Caller {
  /** principalOf(provider, props); ≤256 chars. */
  principal: string;
  /** 16 hex: SHA-256("papers-please-approval-session" ‖ mcp-session-id)[0..8]. */
  sessionRef: string;
  /** MCP client name as registered, ≤64, shown as a quoted claim. */
  clientLabel?: string;
}

/** Already sanitised by the caller; checked again on arrival. Bounds in `LIMITS.display`. */
export interface Display {
  headline: string;
  items?: string[];
  requestLine?: string;
  query?: string;
  facts: Record<string, string | number | boolean>;
  attachments?: string;
  /** Set when the body cannot be shown. */
  opaqueBody?: string;
}

export interface Target {
  kind: string;
  value: string;
}

export type Tier = 1 | 2 | 3;
export type MinTier = 1 | 2;
export type GrantRequest = "once" | { maxReuseSeconds: number };

export interface ApprovalRequest {
  caller: Caller;
  /** ≤256. */
  capability: string;
  /** SurfaceReviewCategory. */
  category?: string;
  target: Target;
  display: Display;
  /** Model-supplied, untrusted, ≤500. */
  reason?: string;
  /** 64 hex. */
  requestDigest: string;
  /** 64 hex, over the canonical Display (`displayDigestHex`). */
  displayDigest: string;
  tier: Tier;
  minTier: MinTier;
  grant: GrantRequest;
  /** Only "push" is accepted (D19); "url" is reserved and refused as invalid. */
  channel: "push" | "url";
  /** Plain description, ≤160 chars, host-built (§4.8). */
  action: string;
  /** requestDigest ‖ displayDigest ‖ sessionRef: a retry returns the open approval. */
  idempotencyKey: string;
  /** Set only for a secret release; also inside requestDigest. Refused until `hello().features` announces "release". */
  release?: { ref: string; version?: string };
}

export type RequestResult =
  | { status: "pending"; approvalId: string; action: string; expiresAt: string; tier: Tier; url: string; notified: number }
  | { status: "link_required"; linkUrl: string; userCode: string; expiresAt: string }
  /** No passkey (T2/T3) or no device and channel = push. */
  | { status: "not_enrolled"; enrolUrl: string }
  | { status: "cooling_down" | "rate_limited" | "session_locked"; retryAfterSeconds: number };

export type ApprovalState = "pending" | "approved" | "denied" | "expired" | "failed" | "cancelled";

export interface HelloResult {
  contract: number;
  minContract: number;
  features: string[];
}

export interface GetApprovalArgs {
  caller: Caller;
  approvalId: string;
  /** ≤25000. */
  waitMs?: number;
}

export interface GetApprovalResult {
  status: ApprovalState | "not_found";
  expiresAt?: string;
  retryAfterSeconds?: number;
}

export interface CancelApprovalArgs {
  caller: Caller;
  approvalId: string;
}

export interface RedeemGrantArgs {
  caller: Caller;
  capability: string;
  target: Target;
  requestDigest: string;
  displayDigest: string;
}

export type RedeemGrantResult =
  | { ok: true; grantId: string; mode: "once" | "reusable"; expiresAt: string; leaseSeconds: number }
  | { ok: false };

export interface CheckGrantArgs {
  caller: Caller;
  grantId: string;
}

export interface ReleaseGrantsArgs {
  caller: Caller;
  grantIds?: string[];
}

export interface ReportOutcomeArgs {
  caller: Caller;
  grantId: string;
  outcome: "executed" | "failed";
  upstreamStatus?: number;
}

/**
 * The `ProviderApi` entrypoint of the approvals Worker, reached only over a
 * service binding whose `props` are `BindingProps`.
 *
 * `not_found` is the single answer for "no such approval", "another user's",
 * "another session's" and "another provider's".
 */
export interface ProviderApi {
  hello(): Promise<HelloResult>;
  requestApproval(req: ApprovalRequest): Promise<RequestResult>;
  getApproval(a: GetApprovalArgs): Promise<GetApprovalResult>;
  cancelApproval(a: CancelApprovalArgs): Promise<{ status: ApprovalState | "not_found" }>;
  redeemGrant(a: RedeemGrantArgs): Promise<RedeemGrantResult>;
  checkGrant(a: CheckGrantArgs): Promise<{ valid: boolean; leaseSeconds: number }>;
  /** Session end. */
  releaseGrants(a: ReleaseGrantsArgs): Promise<void>;
  reportOutcome(a: ReportOutcomeArgs): Promise<void>;
}
