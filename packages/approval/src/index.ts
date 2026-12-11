// SPDX-License-Identifier: BUSL-1.1
/**
 * `@papers-please/approval`: what an adapter author needs (§2.1, §9.1
 * "Adapter batteries"). The deployable Worker module is `./entry`.
 *
 * - `browserIdentityBattery`: the `BrowserIdentity` contract checks (§3.7,
 *   P10) for a sign-in adapter.
 * - `decisionChannelBattery`: the `DecisionChannel` contract checks (§5.12,
 *   C9) for a decision channel.
 * - The adapter interfaces themselves are in `@papers-please/contract`;
 *   their types are re-exported here for convenience.
 */
export { browserIdentityBattery, type BatteryFixtures, type BatteryResult } from "./identity/battery";
export {
  decisionChannelBattery,
  type BatteryCase,
  type BatteryOptions,
  type BatteryReport,
  type ChannelDecision,
  type DecisionSource,
} from "./decision/battery";
export type {
  BrowserIdentity,
  Decision,
  DecisionChannel,
  IdentityConfig,
  TenantConfig,
  VerifiedIdentity,
} from "@papers-please/contract";
