// SPDX-License-Identifier: Apache-2.0
/**
 * The 12-hex reference of an approval for logs: hex(SHA-256(UTF-8
 * approvalId))[0..12]. The approvals Worker logs the same value as
 * `approvalRef` (its `ref12`), so a caller that logs it can join the two log
 * streams (plan decision 21). WebCrypto only; no dependency.
 */
export async function approvalRef(approvalId: string): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(approvalId)));
  let hex = "";
  for (let i = 0; i < 6; i++) hex += digest[i]!.toString(16).padStart(2, "0");
  return hex;
}
