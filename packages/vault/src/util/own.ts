// SPDX-License-Identifier: BUSL-1.1
/**
 * Own data property reads for untrusted objects (RPC arguments, props,
 * adapter and vault output). Neither reads an inherited property or invokes
 * an accessor: `ownValue` treats an accessor as absent, `ownData` refuses it
 * through the caller's own refusal.
 */

/** Own data property `key` of `o`; `undefined` when `o` is not an object, `key` is absent or inherited, or it is an accessor (never invoked). */
export function ownValue(o: unknown, key: string): unknown {
  if (typeof o !== "object" || o === null) return undefined;
  const d = Object.getOwnPropertyDescriptor(o, key);
  return d !== undefined && "value" in d ? d.value : undefined;
}

/** Own data property `key` of `o`; `undefined` when absent or inherited; an accessor calls `refuse` (which throws), never the accessor. */
export function ownData(o: object, key: string, refuse: () => never): unknown {
  const d = Object.getOwnPropertyDescriptor(o, key);
  if (d === undefined) return undefined;
  if (!("value" in d)) refuse();
  return d.value;
}
