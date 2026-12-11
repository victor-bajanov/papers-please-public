// SPDX-License-Identifier: BUSL-1.1
/**
 * vault-fake-connect-dev: the dev-only fake Connect Worker (plan Q36,
 * P3-09). It is the fake server of `@papers-please/vault/fake-vault`, as is,
 * with its fixed dev seed: public test data only (one vault, one item, one
 * test value), never a real credential and never a production Worker.
 *
 * Its single secret is `TOKEN_DIGESTS`, JSON `{ "<sha256 hex>": ["<vault
 * id>"] }`: digests of bearer tokens, not credentials. Without it, or when
 * it does not parse, every request is 401. Error bodies are fixed text that
 * never echoes the request. It records and logs nothing.
 *
 * Only the default export is re-exported, so nothing but the dev Worker
 * (the server, its seed and the digest parser) is bundled.
 */
export { default } from "@papers-please/vault/fake-vault";
