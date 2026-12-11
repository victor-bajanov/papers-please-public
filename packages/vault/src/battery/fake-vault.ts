// SPDX-License-Identifier: BUSL-1.1
/**
 * The control surface every adapter's fake vault server implements, so the
 * `VaultProvider` battery (battery.ts) can drive any adapter the same way
 * (§5.11, §9.2 S9–S14). The fake itself speaks the vault's own HTTP API and
 * is reached by the adapter through its transport; this interface is only
 * how the battery seeds it, bends it and reads what it saw.
 *
 * Every method is synchronous and takes effect for the next request.
 */
import type { EntryMeta, SecretMaterial, VaultScope } from "@papers-please/contract";

/** One seeded entry, in vault-neutral terms. The fake stores it in its own native shape. */
export interface FakeVaultEntry {
  /** The id the adapter reports as `EntryMeta.ref`. */
  ref: string;
  label: string;
  locators: EntryMeta["locators"];
  /** The vault's version of the entry at seed time. */
  version: string;
  /** "disabled" is the vault's own off switch (archived, disabled, deleted). */
  state: "active" | "disabled";
  /** Epoch ms. Only seeded when `supports.validityWindow`. */
  notBefore?: number;
  /** Epoch ms. Only seeded when `supports.validityWindow`. */
  notAfter?: number;
  /** The releasable fields, with their secret values. */
  fields: SecretMaterial["fields"];
}

/** One request the fake's transport received. */
export interface FakeVaultRequest {
  url: string;
  /** The request's `Authorization` header, or null. */
  authorization: string | null;
  /**
   * "list" for a names-and-metadata call (an item list, or a per-entry
   * metadata call where the vault has no list call that carries metadata);
   * "read" for any call that can return a secret value; "other" for anything
   * else, including a request to a host or path the fake does not serve.
   */
  op: "list" | "read" | "other";
}

export interface FakeVaultControl {
  /** What this vault can express. A check that needs a missing feature is reported as skipped. */
  readonly supports: {
    /** Entries can carry `notBefore`/`notAfter`. */
    validityWindow: boolean;
    /**
     * List responses can carry a next-page cursor, so `nextListCursor` takes
     * effect, and a list of five entries spans more than one page.
     */
    listCursor: boolean;
  };
  /** Adds entries to `container` (the container of a scope `scope(user)` returned). */
  seed(container: VaultScope["container"], entries: readonly FakeVaultEntry[]): void;
  /** Every response body the fake served, in order, as text. */
  bodiesRead(): string[];
  /** Every request the fake's transport received, whatever its host or path, in order. */
  requests(): FakeVaultRequest[];
  /** On: list and read also return entries of other containers (a vault that does not scope). */
  setPermissive(on: boolean): void;
  /**
   * On: the vault ignores state, so disabled, not-yet-valid and expired
   * entries are listed (with their true state in metadata) and read like
   * active ones. Off: the vault hides them.
   */
  serveInactive(on: boolean): void;
  /**
   * The next request (only that one) fails:
   * - a number: that HTTP status, with `canary` in its body and headers;
   * - "network": the transport throws an `Error` whose message holds `canary`;
   * - "malformed": status 200 with a body that does not parse, holding `canary`.
   */
  failNext(status: number | "network" | "malformed", canary: string): void;
  /** The next list response (only that one) names `url` as its next page (in its body). Ignored when `supports.listCursor` is false. */
  nextListCursor(url: string): void;
  /** Replaces the entry's locators (a vault edit: the version may change). */
  moveLocators(ref: string, locators: EntryMeta["locators"]): void;
  /** Gives the entry a new version in which every field's value is `newValue`. The old version stays readable by version where the vault keeps versions. */
  bumpVersion(ref: string, newValue: string): void;
  /** Back to the initial state: no entries, no records, every switch off, nothing pending. */
  reset(): void;
}
