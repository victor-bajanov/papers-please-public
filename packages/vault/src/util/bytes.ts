// SPDX-License-Identifier: BUSL-1.1
/** Byte helpers for the vault Worker: UTF-8 and WebCrypto SHA-256. Audit refs are the contract's `approvalRef`. */
import { concat, hex, sha256 } from "@papers-please/contract";

const encoder = new TextEncoder();

/** UTF-8 bytes of `s` (a lone surrogate becomes U+FFFD). */
export function utf8(s: string): Uint8Array<ArrayBuffer> {
  return encoder.encode(s) as Uint8Array<ArrayBuffer>;
}

/** The UTF-8 byte length of `s`. */
export function utf8ByteLength(s: string): number {
  return encoder.encode(s).length;
}

/** Lower-case hex SHA-256 (WebCrypto) of the concatenation of `parts`. */
export async function sha256Hex(...parts: Uint8Array[]): Promise<string> {
  return hex(await sha256(concat(...parts)));
}
