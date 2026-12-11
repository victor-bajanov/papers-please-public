// SPDX-License-Identifier: Apache-2.0
/** The decision channel seam (design §5.12) and the records it sees (§5.1). */
import type { EpochSeconds } from "./identity.js";
import type { ApprovalState, Display, MinTier, Tier } from "./provider.js";

/** The grant an approval will write if approved, after tenant policy (§4.5). */
export type GrantSpec = { mode: "once" } | { mode: "reusable"; reuseSeconds: number };

/** An approval as stored in the approver's user object (§5.1 `approval`). */
export interface ApprovalRecord {
  approvalId: string;
  deployment: string;
  provider: string;
  capability: string;
  category: string | null;
  targetKind: string;
  targetValue: string;
  targetKey: string;
  sessionRef: string;
  principal: string;
  clientLabel: string | null;
  display: Display;
  /** Plain action description (§4.8). */
  action: string;
  reason: string | null;
  requestDigest: string;
  displayDigest: string;
  tier: Tier;
  minTier: MinTier;
  policyVersion: number;
  grantSpec: GrantSpec;
  channel: "push";
  state: ApprovalState;
  /** Milliseconds since the epoch. */
  createdAt: number;
  expiresAt: number;
  decidedAt: number | null;
  decidedBy: { issuer: string; subject: string; credentialRef: string | null } | null;
  displaySnapshotDigest: string;
}

export type DirectoryRole = "user" | "tenant_admin";
export type DirectoryStatus = "active" | "removed";

/** A user in the tenant directory (§5.1 `user`). */
export interface DirectoryUser {
  userId: string;
  email: string;
  role: DirectoryRole;
  status: DirectoryStatus;
  createdAt: number;
  lastSeenAt: number | null;
}

export interface Decision {
  outcome: "approved" | "denied";
  /** Must resolve to the approver through identity_link. */
  actor: { issuer: string; subject: string };
  assurance: {
    userVerified: boolean;
    /** When the approver last authenticated, seconds since the epoch (the unit of `VerifiedIdentity.authTime`). */
    authTime: EpochSeconds;
    method: string;
  };
  /** Stored in the audit entry: assertion, or ID token claims. */
  evidence: unknown;
}

export interface DecisionChannel {
  /** "site-passkey" | "ciba" */
  readonly kind: string;
  /** Begin asking. Returns what the object must remember to follow up. */
  start(a: ApprovalRecord, approver: DirectoryUser): Promise<{ handle?: string; pollAfterSeconds?: number }>;
  /** Called from the object's alarm for channels that are polled. */
  poll?(a: ApprovalRecord, handle: string): Promise<Decision | { pending: true; pollAfterSeconds: number }>;
}
