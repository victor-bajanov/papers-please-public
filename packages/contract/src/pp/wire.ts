// SPDX-License-Identifier: Apache-2.0
/**
 * The `pp` DeviceApi wire contract (clients/pp/PROTOCOL.md §3, §12, §13;
 * plan D9, D15): the seven exact targets, the members of each request body,
 * the response shapes, the refusal and HTTP error codes, the id grammars, and
 * how a device request maps onto an approval. Vectors: wire/*.json.
 *
 * Grammars are pattern text plus frozen predicates, never exported RegExp
 * objects (shared mutable state, `compile`).
 */
import type { ApprovalState } from "../provider.js";
import type { Assurance, Platform } from "./binding.js";

/** The DeviceApi contract version `hello` announces (`contract` and `minContract`). */
export const DEVICE_CONTRACT = 1;
/** The `hello` feature `pp` requires. */
export const PP_FEATURE = "pp-v1";

/** The seven raw request targets, compared byte for byte (no normalisation, no percent-decoding). */
export const DEVICE_TARGETS = Object.freeze([
  "/device/v1/hello",
  "/device/v1/enrol",
  "/device/v1/enrol/status",
  "/device/v1/approvals",
  "/device/v1/approvals/get",
  "/device/v1/approvals/cancel",
  "/device/v1/release",
] as const);
export type DeviceTarget = (typeof DEVICE_TARGETS)[number];

/** Whether `path` is exactly one of `DEVICE_TARGETS`. */
export function isDeviceTarget(path: string): path is DeviceTarget {
  return typeof path === "string" && (DEVICE_TARGETS as readonly string[]).includes(path);
}

/** The members of each request body: exactly these, all required; any other member is `invalid_request`. */
export const DEVICE_REQUEST_MEMBERS = Object.freeze({
  "/device/v1/hello": Object.freeze([] as const),
  "/device/v1/enrol": Object.freeze(["publicKey", "name", "assurance", "platform"] as const),
  "/device/v1/enrol/status": Object.freeze([] as const),
  "/device/v1/approvals": Object.freeze(["binding", "requestDigest"] as const),
  "/device/v1/approvals/get": Object.freeze(["approvalId", "waitMs"] as const),
  "/device/v1/approvals/cancel": Object.freeze(["approvalId"] as const),
  "/device/v1/release": Object.freeze(["approvalId", "requestDigest", "recipientKey"] as const),
} satisfies Record<DeviceTarget, readonly string[]>);

/** Request bodies at most this many bytes; the server stops reading at one more. */
export const REQUEST_MAX = 65536;
/** `approvals/get`'s `waitMs` is 0 to this. */
export const WAIT_MS_MAX = 25000;

/** Plan D9: how a device request maps onto the approval model. */
export const PP_DEPLOYMENT = "pp-device";
export const PP_PROVIDER = "pp";
export const PP_CAPABILITY = "pp:run";
export const PP_TARGET_KIND = "device";

/** 16 random bytes as unpadded base64url, as the approvals service issues them. */
export const APPROVAL_ID_PATTERN = "^[A-Za-z0-9_-]{21}[AQgw]$";
/** Design §3.3: 8 characters of the unambiguous alphabet. */
export const USER_CODE_PATTERN = "^[ABCDEFGHJKMNPQRSTVWXYZ23456789]{8}$";

const APPROVAL_ID = new RegExp(APPROVAL_ID_PATTERN);
const USER_CODE = new RegExp(USER_CODE_PATTERN);

/** Whether `s` is an approvalId (`APPROVAL_ID_PATTERN`). */
export const isApprovalId: (s: string) => boolean = Object.freeze(function isApprovalId(s: string): boolean {
  return typeof s === "string" && APPROVAL_ID.test(s);
});

/** Whether `s` is a user code (`USER_CODE_PATTERN`). */
export const isUserCode: (s: string) => boolean = Object.freeze(function isUserCode(s: string): boolean {
  return typeof s === "string" && USER_CODE.test(s);
});

/** Design §4.2's approval states, as `approvals/get` and `approvals/cancel` report them. */
export const DEVICE_APPROVAL_STATES = Object.freeze(["pending", "approved", "denied", "expired", "failed", "cancelled"] as const satisfies readonly ApprovalState[]);

export const ENROL_REFUSAL_CODES = Object.freeze(["invalid_request", "policy"] as const);
export type EnrolRefusalCode = (typeof ENROL_REFUSAL_CODES)[number];

export const APPROVALS_REFUSAL_CODES = Object.freeze(["invalid_request", "policy", "digest_mismatch"] as const);
export type ApprovalsRefusalCode = (typeof APPROVALS_REFUSAL_CODES)[number];

/** `release`'s `{ ok: false, code }` (PROTOCOL.md §13.8). */
export const DEVICE_RELEASE_CODES = Object.freeze(["no_grant", "not_found", "entry_inactive", "too_short", "unavailable", "policy"] as const);
export type DeviceReleaseCode = (typeof DEVICE_RELEASE_CODES)[number];

/** HTTP-level errors (PROTOCOL.md §13.9): the body's `error` and its status (`unavailable`: any 5xx, 503 when sent). */
export const DEVICE_HTTP_ERRORS = Object.freeze({
  invalid_request: 400,
  unauthorized: 401,
  revoked: 403,
  not_found: 404,
  method_not_allowed: 405,
  too_large: 413,
  rate_limited: 429,
  unavailable: 503,
} as const);
export type DeviceHttpError = keyof typeof DEVICE_HTTP_ERRORS;

/** The `reason` of a 401 (PROTOCOL.md §13.9). */
export const UNAUTHORIZED_REASONS = Object.freeze(["unknown_device", "stale", "invalid_signature"] as const);
export type UnauthorizedReason = (typeof UNAUTHORIZED_REASONS)[number];

export type DeviceHttpErrorBody =
  | { error: "unauthorized"; reason: UnauthorizedReason }
  | { error: "rate_limited" | "unavailable"; retryAfterSeconds?: number }
  | { error: "invalid_request" | "revoked" | "not_found" | "method_not_allowed" | "too_large" };

// ---------------------------------------------------------------- requests and responses (200 bodies)

export type HelloRequest = Record<string, never>;
export interface HelloResponse {
  contract: number;
  minContract: number;
  features: string[];
}

export interface EnrolRequest {
  /** Base64url of the 65-byte uncompressed P-256 point. */
  publicKey: string;
  name: string;
  assurance: Assurance;
  platform: Platform;
}
export type EnrolResponse =
  | { status: "pending"; userCode: string; expiresAt: string; pollAfterSeconds: number }
  | { status: "rate_limited"; retryAfterSeconds: number }
  | { status: "refused"; code: EnrolRefusalCode };

export type EnrolStatusRequest = Record<string, never>;
export type EnrolStatusResponse =
  | { status: "pending" }
  | { status: "enrolled"; serverKey: string; serverKeyId: string }
  | { status: "expired" };

export interface ApprovalsRequest {
  /** Checked with `validateBinding`. */
  binding: unknown;
  requestDigest: string;
}
export type ApprovalsResponse =
  | { status: "pending"; approvalId: string; action: string; expiresAt: string; tier: number; url: string; notified: number }
  | { status: "not_enrolled"; enrolUrl: string }
  | { status: "cooling_down" | "rate_limited" | "session_locked"; retryAfterSeconds: number }
  | { status: "refused"; code: ApprovalsRefusalCode };

export interface ApprovalsGetRequest {
  approvalId: string;
  /** 0 to `WAIT_MS_MAX`. */
  waitMs: number;
}
export interface ApprovalsGetResponse {
  status: ApprovalState | "not_found";
  expiresAt?: string;
  retryAfterSeconds?: number;
}

export interface ApprovalsCancelRequest {
  approvalId: string;
}
export interface ApprovalsCancelResponse {
  status: ApprovalState | "not_found";
}

export interface ReleaseRequest {
  approvalId: string;
  requestDigest: string;
  /** Base64url of this run's 65-byte HPKE recipient point. */
  recipientKey: string;
}
export interface ReleasedValue {
  name: string;
  /** Base64url of the 65-byte HPKE encapsulated key. */
  enc: string;
  /** Base64url of the AES-128-GCM ciphertext. */
  ct: string;
}
export type ReleaseResponse =
  | { ok: true; leaseSeconds: number; values: ReleasedValue[]; serverSignature: string }
  | { ok: false; code: DeviceReleaseCode; retryAfterSeconds?: number };
