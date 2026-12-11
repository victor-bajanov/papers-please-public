// SPDX-License-Identifier: BUSL-1.1
/**
 * The isolation check (design §5.11 "Isolation is a stated property", plan
 * Q31, S15), run once per isolate when the config loads. It reads each
 * adapter's declared `capabilities.isolation` and refuses a `SCOPES` layout
 * that the declared isolation cannot keep apart. A user is `(tenant, user)`:
 * the same label in two tenants is two people.
 *
 * - Each slot (one vault credential) serves exactly one user, unless every
 *   entry on it uses `adapter` isolation on both list and read (one
 *   per-tenant credential, isolation in code, residual R11), and never
 *   across tenants.
 * - Where list or read isolation is `per-container`, every entry names a
 *   namespace, and each container serves exactly one user. A container is
 *   `(transport, namespace)`. There is one transport today (every request
 *   goes through the single `CONNECT` binding; the URL host and port never
 *   choose a server), so the endpoint is NOT a container discriminator and
 *   the key is the namespace alone. A second transport would add its
 *   identity to the key, never the endpoint.
 * - Where list or read isolation is `adapter`, the tenant's
 *   `allowAdapterEnforcedIsolation` must be true.
 * - An adapter with no or malformed capabilities is refused.
 * - Within a tenant one `user` label names exactly one `approverRef` and
 *   the reverse (P3-14), so keying users by label keys them by approver.
 *
 * `DEVICE_SCOPES` entries (phase 4b D28) are checked together with `SCOPES`
 * under every rule above: a device release and a consumer release of one
 * user may share a slot and a container; two users never. The registry is a
 * required argument (an empty map is "no device scopes"), so a caller cannot
 * skip the device side by leaving it out; a missing one throws (P4B-14).
 *
 * Returns the problems found; empty means the layout is accepted. The texts
 * name rules and config labels only (no secret is in the config).
 */
import type { Isolation, VaultProvider } from "@papers-please/contract";
import { adapterIsolationAllowed, type IsolationPolicy } from "./config/isolation-policy";
import { scopeRecords, type ScopeRegistry } from "./config/scopes";
import { deviceScopeRecords, type DeviceScopeRecord, type DeviceScopeRegistry } from "./device/config";

type Capabilities = VaultProvider["capabilities"];

const ISOLATIONS: ReadonlySet<string> = new Set<Isolation>(["per-user", "per-container", "adapter"]);

function isolationOf(caps: Capabilities | undefined): { list: Isolation; read: Isolation } | null {
  if (typeof caps !== "object" || caps === null) return null;
  const iso = (caps as { isolation?: unknown }).isolation;
  if (typeof iso !== "object" || iso === null) return null;
  const { list, read } = iso as { list?: unknown; read?: unknown };
  if (typeof list !== "string" || typeof read !== "string" || !ISOLATIONS.has(list) || !ISOLATIONS.has(read)) return null;
  return { list: list as Isolation, read: read as Isolation };
}

/** What the check reads of a `SCOPES` or `DEVICE_SCOPES` record. */
type Checked = Pick<DeviceScopeRecord, "tenant" | "user" | "approverRef" | "slot" | "adapter" | "container">;

function userKey(r: Checked): string {
  return JSON.stringify([r.tenant, r.user]);
}

export function checkIsolation(
  scopes: ScopeRegistry,
  capabilitiesByKind: ReadonlyMap<string, Capabilities>,
  policy: IsolationPolicy,
  deviceScopes: DeviceScopeRegistry,
): string[] {
  if (!(deviceScopes instanceof Map)) throw new TypeError("checkIsolation: deviceScopes is required");
  const problems: string[] = [];
  const records: Checked[] = [...scopeRecords(scopes), ...deviceScopeRecords(deviceScopes)];
  /** Per tenant: label → approverRefs and approverRef → labels (one-to-one, P3-14). */
  const refsOfLabel = new Map<string, Set<string>>();
  const labelsOfRef = new Map<string, Set<string>>();
  /** slot → users, tenants, and whether every entry on it is adapter-only. */
  const slots = new Map<string, { users: Set<string>; tenants: Set<string>; adapterOnly: boolean }>();
  /** per-container container → users. */
  const containers = new Map<string, Set<string>>();

  for (const r of records) {
    const refs = refsOfLabel.get(userKey(r)) ?? new Set<string>();
    refs.add(r.approverRef);
    refsOfLabel.set(userKey(r), refs);
    const refKey = JSON.stringify([r.tenant, r.approverRef]);
    const labels = labelsOfRef.get(refKey) ?? new Set<string>();
    labels.add(r.user);
    labelsOfRef.set(refKey, labels);
    const iso = isolationOf(capabilitiesByKind.get(r.adapter));
    if (iso === null) {
      problems.push(`adapter without valid isolation capabilities: ${r.adapter}`);
      continue;
    }
    const sides = [iso.list, iso.read];
    if (sides.includes("adapter") && !adapterIsolationAllowed(policy, r.tenant)) {
      problems.push(`adapter-enforced isolation not allowed for tenant ${r.tenant} (${r.adapter})`);
    }
    const slot = slots.get(r.slot) ?? { users: new Set<string>(), tenants: new Set<string>(), adapterOnly: true };
    slot.users.add(userKey(r));
    slot.tenants.add(r.tenant);
    if (iso.list !== "adapter" || iso.read !== "adapter") slot.adapterOnly = false;
    slots.set(r.slot, slot);
    if (sides.includes("per-container")) {
      if (r.container.namespace === undefined) {
        problems.push(`per-container adapter without a namespace: ${r.adapter} (tenant ${r.tenant})`);
        continue;
      }
      // One transport: the namespace alone identifies the container (see above).
      const key = r.container.namespace;
      const users = containers.get(key) ?? new Set<string>();
      users.add(userKey(r));
      containers.set(key, users);
    }
  }

  for (const [label, refs] of refsOfLabel) {
    if (refs.size > 1) problems.push(`user ${label} is pinned to more than one approver`);
  }
  for (const [ref, labels] of labelsOfRef) {
    if (labels.size > 1) problems.push(`approver ${ref} is pinned under more than one user`);
  }
  for (const [slot, s] of slots) {
    if (s.tenants.size > 1) problems.push(`slot ${slot} serves more than one tenant`);
    else if (s.users.size > 1 && !s.adapterOnly) problems.push(`slot ${slot} serves more than one user`);
  }
  for (const [container, users] of containers) {
    if (users.size > 1) problems.push(`container ${container} serves more than one user`);
  }
  return problems;
}
