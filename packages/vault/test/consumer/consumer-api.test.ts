// SPDX-License-Identifier: BUSL-1.1
// The entrypoint serves exactly the three phase-3 methods and releaseSet (Q32, Q39, RS-11), and the
// package entry exports it beside a 404-only default handler (V9).
import { describe, expect, it } from "vitest";
import { ConsumerApi } from "../../src/consumer/consumer-api";
import { CONSUMER_API_METHODS } from "../../src/consumer/consumer-logic";
import * as entry from "../../src/entry";
import * as lib from "../../src/index";

describe("ConsumerApi entrypoint", () => {
  it("has exactly hello, listEntries, release and releaseSet; releaseLease is absent (Q39, RS-11)", () => {
    const names = Object.getOwnPropertyNames(ConsumerApi.prototype).filter((n) => n !== "constructor").sort();
    expect(names).toEqual(["hello", "listEntries", "release", "releaseSet"]);
    expect([...CONSUMER_API_METHODS].sort()).toEqual(names);
    expect("releaseLease" in ConsumerApi.prototype).toBe(false);
  });

  it("CONSUMER_API_METHODS lists four methods", () => {
    expect([...CONSUMER_API_METHODS]).toEqual(["hello", "listEntries", "release", "releaseSet"]);
  });

  it("the entry exports ConsumerApi and a default fetch that is 404 with an empty body", async () => {
    expect(Object.keys(entry).sort()).toEqual(["ConsumerApi", "default"]);
    expect(entry.ConsumerApi).toBe(ConsumerApi);
    const res = await entry.default.fetch();
    expect(res.status).toBe(404);
    expect(await res.text()).toBe("");
  });

  it("the package index exports the battery and the contract's vault types, and not the entrypoint", () => {
    expect(typeof lib.vaultProviderBattery).toBe("function");
    expect(lib.VAULT_CONTRACT).toBe(3);
    expect(typeof lib.VaultError).toBe("function");
    expect("ConsumerApi" in lib).toBe(false);
    expect("createFakeConnect" in lib).toBe(false);
  });
});
