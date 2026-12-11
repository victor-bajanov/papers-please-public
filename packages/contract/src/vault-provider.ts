// SPDX-License-Identifier: Apache-2.0
/** The vault provider seam (design §5.11). Implemented in phase 3; the types ship now. */

export type Isolation = "per-user" | "per-container" | "adapter";

export interface VaultScope {
  tenant: string;
  userId: string;
  /** Which vault Worker secret authenticates. */
  credentialSlot: string;
  /** Region/host, mount/project/vault, prefix. */
  container: { endpoint: string; namespace?: string; path?: string };
}

export interface EntryMeta {
  /** Opaque to the consumer. */
  ref: string;
  /** Shown to the approver; never to the model. */
  label: string;
  locators: Array<{ host: string; match: "exact" | "subdomains" }>;
  version?: string;
  updatedAt?: string;
  enabled: boolean;
  notBefore?: number;
  notAfter?: number;
  /** Where the vault can give names without values. */
  fieldNames?: string[];
}

export interface SecretMaterial {
  fields: Array<{ name: string; value: string; kind?: "cookie" | "header" | "password" | "text" }>;
  version?: string;
  /** As read together with the value. */
  locators: EntryMeta["locators"];
  notAfter?: number;
  leaseId?: string;
}

export interface VaultProvider {
  /** "onepassword-connect" | "hashicorp-kv2" | "aws-secrets-manager" | … */
  readonly kind: string;
  readonly capabilities: {
    isolation: { list: Isolation; read: Isolation };
    listCost: "single" | "perEntry";
    nativeLocators: boolean;
    versions: boolean;
    leases: boolean;
    accessAudit: "always" | "configurable" | "none";
    maxValueBytes: number;
  };
  /** Metadata only; never causes a secret value to reach the Worker. */
  listEntries(scope: VaultScope, cursor?: string): Promise<{ entries: EntryMeta[]; cursor?: string }>;
  /** Called only under a live grant. `version` is the one the approval saw. */
  fetchEntry(scope: VaultScope, ref: string, opts: { version?: string }): Promise<SecretMaterial>;
  /** Give back a dynamic lease early. */
  release?(scope: VaultScope, leaseId: string): Promise<void>;
}

export const VAULT_ERROR_CODES = [
  "not_found",
  "forbidden",
  "auth_failed",
  "throttled",
  "unavailable",
  "expired",
  "malformed_entry",
] as const;

export type VaultErrorCode = (typeof VAULT_ERROR_CODES)[number];

/** Fixed text per code: vault output never reaches a message (§5.11 rule 6). */
const VAULT_ERROR_TEXT: Record<VaultErrorCode, string> = {
  not_found: "vault entry not found",
  forbidden: "vault access forbidden",
  auth_failed: "vault authentication failed",
  throttled: "vault throttled the request",
  unavailable: "vault unavailable",
  expired: "vault entry expired",
  malformed_entry: "vault entry malformed",
};

export class VaultError extends Error {
  readonly code: VaultErrorCode;
  readonly retryAfterSeconds?: number;

  constructor(code: VaultErrorCode, retryAfterSeconds?: number) {
    super(`papers-please vault: ${VAULT_ERROR_TEXT[code]}`);
    this.name = "VaultError";
    this.code = code;
    if (retryAfterSeconds !== undefined) this.retryAfterSeconds = retryAfterSeconds;
  }
}
