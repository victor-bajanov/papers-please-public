// SPDX-License-Identifier: BUSL-1.1
/**
 * The signing-only reader of a full Connect item (D9, D19, plan SB14). Only
 * the sign route reaches it (through `fetchSigningKey`); the release reader
 * (`map.ts`, `itemToSecretMaterial`) never returns either field it reads.
 *
 * An item holds exactly one key:
 * - an `SSHKEY` field (1Password SSH Key items, field `private_key`): a
 *   PKCS#8 PEM, `kind: "pkcs8-pem"`;
 * - a `CONCEALED` field labelled `ssh-private-key` (ASCII case ignored, any
 *   purpose; D9): one base64 line of an OpenSSH private key file,
 *   `kind: "openssh-base64"`.
 * A label that is only loosely `ssh-private-key` (`isSshPrivateKeyLabelLoose`,
 * which release skips) is `not_signing_key`, never a key and never ignored.
 * A field labelled `ssh-private-key` of any other type is `not_signing_key`
 * (a key stored where it would be visible), as is a key field whose value is
 * not a non-empty string of at most 16384 characters. No key, two keys, or
 * one of each kind is `not_signing_key`.
 *
 * The optional public line is a `STRING` field with id `public_key` (SSH Key
 * items) or a `STRING` field labelled `ssh-public-key` (ASCII case ignored;
 * D9). Two of them, or one whose value is not a non-empty string of at most
 * 8192 characters, is `not_signing_key`. Nothing here parses a key: that is
 * `sign/key-material.ts`, which also checks the public line.
 *
 * Each of those is a fault of a real item, so final (`not_signing_key`, a
 * `SignKeyError`). `malformed_entry` is kept for an answer that is not a
 * Connect item at all (`fetchedItem`'s shape checks, a field that is not an
 * object), which the sign route answers `unavailable`, as the release route
 * does.
 *
 * The item's title rides along as `label`, cleaned with `usableLabel`
 * (controls, format characters and separators become spaces, runs collapse,
 * cut at `VAULT_LIMITS.label`) and absent when it would show nothing. It is
 * display-only (the sign route reports it to the verifier after a 200): it
 * is read inside its own `try` after the key is chosen, so a title never
 * changes which key is read or any refusal.
 *
 * The item checks and their order are the release reader's (`fetchedItem`).
 * Fields are read as own data members only. Errors carry fixed text only.
 */
import { VaultError } from "@papers-please/contract";
import { isPlainObject } from "../../config/shared";
import { usableLabel } from "../../util/clean-label";
import { ownValue } from "../../util/own";
import { SignKeyError, type SigningKeyMaterial } from "../../sign/key-material";
import { fetchedItem, isSshPrivateKeyLabel, isSshPrivateKeyLabelLoose } from "./map";

/** A key field's value, in characters (Connect's `maxValueBytes` bound; key-material.ts caps each kind tighter). */
export const SIGNING_KEY_MAX_CHARS = 16384;
/** A `.pub` line, in characters (a `ssh-mldsa44-ed25519` line is about 1900). */
export const PUBLIC_LINE_MAX_CHARS = 8192;

const SSH_PUBLIC_KEY_LABEL = /^ssh-public-key$/i;
const PUBLIC_KEY_ID = "public_key";

function boundedString(v: unknown, max: number): string {
  if (typeof v !== "string" || v === "" || v.length > max) throw new SignKeyError("not_signing_key");
  return v;
}

/**
 * The one signing key of a full Connect item fetched as `ref` from `vaultId`,
 * pinned to `version` when given: a fresh frozen `{ kind, value, publicLine?, label? }`.
 * `not_found`, `expired` and shape refusals (`malformed_entry`) as
 * `itemToSecretMaterial`; `not_signing_key` (a `SignKeyError`) when it holds
 * no usable key.
 */
export function itemToSigningKey(item: unknown, vaultId: string, ref: string, version?: string): SigningKeyMaterial {
  const { common, fields } = fetchedItem(item, vaultId, ref, version);
  const keys: { kind: SigningKeyMaterial["kind"]; value: unknown }[] = [];
  const publicLines: unknown[] = [];
  for (const f of fields) {
    if (!isPlainObject(f)) throw new VaultError("malformed_entry");
    const type = ownValue(f, "type");
    const label = ownValue(f, "label");
    // a label release skips but this reader would not take: refused, so neither reader is silent about it (review F1)
    if (isSshPrivateKeyLabelLoose(label) && !isSshPrivateKeyLabel(label)) throw new SignKeyError("not_signing_key");
    if (type === "SSHKEY") keys.push({ kind: "pkcs8-pem", value: ownValue(f, "value") });
    else if (isSshPrivateKeyLabel(label)) {
      // D9 keys are concealed; one stored in a visible field is refused, not used
      if (type !== "CONCEALED") throw new SignKeyError("not_signing_key");
      keys.push({ kind: "openssh-base64", value: ownValue(f, "value") });
    } else if (type === "STRING" && (ownValue(f, "id") === PUBLIC_KEY_ID || (typeof label === "string" && SSH_PUBLIC_KEY_LABEL.test(label)))) {
      publicLines.push(ownValue(f, "value"));
    }
  }
  if (keys.length === 0) throw new SignKeyError("not_signing_key");
  if (keys.length > 1 || publicLines.length > 1) throw new SignKeyError("not_signing_key");
  const key = keys[0]!;
  const value = boundedString(key.value, SIGNING_KEY_MAX_CHARS);
  const publicLine = publicLines.length === 1 ? boundedString(publicLines[0], PUBLIC_LINE_MAX_CHARS) : undefined;
  const label = titleOf(common.label);
  return Object.freeze({ kind: key.kind, value, ...(publicLine !== undefined ? { publicLine } : {}), ...(label !== null ? { label } : {}) });
}

/** The item title, cleaned (`usableLabel`), or null when it shows nothing. A title never decides a signature. */
function titleOf(title: unknown): string | null {
  try {
    return typeof title === "string" ? usableLabel(title) : null;
  } catch {
    return null;
  }
}
