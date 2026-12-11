// SPDX-License-Identifier: BUSL-1.1
/**
 * The deployable vault Worker (`vault`, `vault-dev`): the library's entry
 * module as is, plus the Durable Object class that runs the Connect
 * container (plan C1). Its default handler answers 404 for everything and
 * `ConsumerApi` is its only named entrypoint (design §2.1, V9); the class is
 * reached only through the `CONNECT` binding.
 */
export { ConsumerApi, default } from "@papers-please/vault/entry";
export { ConnectContainer } from "./connect-container";
