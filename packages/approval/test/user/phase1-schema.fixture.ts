// SPDX-License-Identifier: BUSL-1.1
/**
 * The UserDO schema of the approval, grant and history stores as phase 1
 * deployed it (commit 1e94974 on main, approvals-dev), copied verbatim from
 * that commit's `ensureSchema` functions. P3-17 builds a phase-1-shaped
 * object from it to test the in-place migration.
 */
export const PHASE1_USER_DDL: readonly string[] = [
  `CREATE TABLE IF NOT EXISTS approval (
    approvalId TEXT PRIMARY KEY,
    approvalRef TEXT NOT NULL,
    approverUserId TEXT NOT NULL,
    idempotencyKey TEXT NOT NULL,
    deployment TEXT NOT NULL,
    provider TEXT NOT NULL,
    capability TEXT NOT NULL,
    category TEXT,
    targetKind TEXT NOT NULL,
    targetValue TEXT NOT NULL,
    targetKey TEXT NOT NULL,
    sessionRef TEXT NOT NULL,
    principal TEXT NOT NULL,
    clientLabel TEXT,
    display TEXT NOT NULL,
    action TEXT NOT NULL,
    reason TEXT,
    requestDigest TEXT NOT NULL,
    displayDigest TEXT NOT NULL,
    tier INTEGER NOT NULL CHECK (tier IN (1, 2, 3)),
    minTier INTEGER NOT NULL CHECK (minTier IN (1, 2)),
    policyVersion INTEGER NOT NULL,
    grantSpec TEXT NOT NULL,
    policy TEXT NOT NULL,
    channel TEXT NOT NULL CHECK (channel = 'push'),
    state TEXT NOT NULL CHECK (state IN ('pending', 'approved', 'denied', 'expired', 'cancelled', 'failed')),
    createdAt INTEGER NOT NULL,
    expiresAt INTEGER NOT NULL,
    decidedAt INTEGER,
    decidedBy TEXT,
    coApproval TEXT,
    displaySnapshotDigest TEXT NOT NULL,
    notified INTEGER NOT NULL DEFAULT 0
  )`,
  `CREATE INDEX IF NOT EXISTS approval_by_state ON approval (state, expiresAt)`,
  `CREATE INDEX IF NOT EXISTS approval_by_idem ON approval (idempotencyKey, state)`,
  `CREATE TABLE IF NOT EXISTS "grant" (
    grantId TEXT PRIMARY KEY,
    approvalId TEXT NOT NULL UNIQUE,
    approvalRef TEXT,
    deployment TEXT NOT NULL,
    principal TEXT NOT NULL,
    capability TEXT NOT NULL,
    targetKey TEXT NOT NULL,
    sessionRef TEXT NOT NULL,
    mode TEXT NOT NULL CHECK (mode IN ('once', 'reusable')),
    requestDigest TEXT,
    displayDigest TEXT,
    releaseRef TEXT,
    releasedAt INTEGER,
    createdAt INTEGER NOT NULL,
    expiresAt INTEGER NOT NULL,
    consumedAt INTEGER,
    revokedAt INTEGER,
    revokedBy TEXT,
    lastCheckedAt INTEGER,
    outcome TEXT,
    upstreamStatus INTEGER
  )`,
  `CREATE INDEX IF NOT EXISTS grant_by_binding ON "grant" (deployment, principal, sessionRef, capability, targetKey)`,
  `CREATE INDEX IF NOT EXISTS grant_by_expiry ON "grant" (expiresAt)`,
  `CREATE TABLE IF NOT EXISTS history (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER NOT NULL,
    event TEXT NOT NULL,
    approvalId TEXT,
    entry TEXT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS history_by_ts ON history (ts)`,
  `CREATE TABLE IF NOT EXISTS audit_outbox (
    seq INTEGER PRIMARY KEY,
    entry TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    parkedAt INTEGER
  )`,
];
