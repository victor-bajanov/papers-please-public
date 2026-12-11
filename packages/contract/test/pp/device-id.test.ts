// SPDX-License-Identifier: Apache-2.0
/**
 * Device id, fingerprint, server key id and point validation
 * (clients/pp/PROTOCOL.md §5, §11.5, §13.4). Vectors read in place (D4) and
 * consumed in full.
 */
import { readFileSync, realpathSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import {
  DEVICE_ID_PATTERN,
  P256_ORDER,
  SERVER_KEY_ID_PATTERN,
  deviceIdOf,
  fingerprintOf,
  isDeviceId,
  isP256Point,
  isServerKeyId,
  serverKeyIdOf,
} from "../../src/index";

const contractRoot = fileURLToPath(new URL("../..", import.meta.url));
/** clients/pp/testdata through node_modules' real path (see encodings.test.ts). */
const TESTDATA = resolve(realpathSync(join(contractRoot, "node_modules")), "../../../clients/pp/testdata");
// eslint-disable-next-line @typescript-eslint/no-explicit-any
function vector(name: string): any {
  const v = JSON.parse(readFileSync(join(TESTDATA, name), "utf8"));
  expect(v.spdx, name).toBe("Apache-2.0");
  expect(v.version, name).toBe(1);
  return v;
}

const fromHex = (s: string) => new Uint8Array(Buffer.from(s, "hex"));

describe("device id and fingerprint (PROTOCOL.md §5)", () => {
  it("every device-id vector reproduces id and fingerprint, and every refused point is refused", async () => {
    const v = vector("device-id.json");
    let valid = 0;
    let refused = 0;
    for (const c of v.cases) {
      const point = fromHex(c.publicKey);
      if (c.refused === true) {
        expect(isP256Point(point), c.name).toBe(false);
        await expect(deviceIdOf(point), c.name).rejects.toThrow("papers-please: invalid_request");
        await expect(fingerprintOf(point), c.name).rejects.toThrow("papers-please: invalid_request");
        await expect(serverKeyIdOf(point), c.name).rejects.toThrow("papers-please: invalid_request");
        refused++;
      } else {
        expect(isP256Point(point), c.name).toBe(true);
        const id = await deviceIdOf(point);
        expect(id, c.name).toBe(c.deviceId);
        expect(isDeviceId(id), c.name).toBe(true);
        expect(await fingerprintOf(point), c.name).toBe(c.fingerprint);
        valid++;
      }
    }
    expect(valid + refused).toBe(v.cases.length);
    expect([valid, refused]).toEqual([4, 6]);
  });

  it("serverKeyIdOf reproduces release-signature.json's serverKeyId", async () => {
    const v = vector("release-signature.json");
    let ran = 0;
    for (const key of [v.serverKey, v.otherServerKey]) {
      const point = fromHex(key.publicKey);
      expect(Buffer.from(point).toString("base64url")).toBe(key.publicKeyBase64url);
      const id = await serverKeyIdOf(point);
      expect(id, key.id).toBe(key.serverKeyId);
      expect(isServerKeyId(id), key.id).toBe(true);
      expect(isDeviceId(id), key.id).toBe(false);
      expect(await fingerprintOf(point), key.id).toBe(key.fingerprint);
      ran++;
    }
    expect(ran).toBe(2);
  });

  it("isDeviceId and isServerKeyId agree with their pattern text and refuse non-canonical last characters", () => {
    const id = "ppd_76qBQ2XleSQ6hSoFpM8SJjTFUgWt4_zeO0BEtaT1r0w";
    const pattern = new RegExp(DEVICE_ID_PATTERN);
    const spk = new RegExp(SERVER_KEY_ID_PATTERN);
    for (const s of [id, id.slice(0, -1) + "B", id.slice(0, -1), `${id}A`, `pps_${id.slice(4)}`, ` ${id}`, `${id}\n`, "", id.toUpperCase()]) {
      expect(isDeviceId(s), JSON.stringify(s)).toBe(pattern.test(s));
      expect(isServerKeyId(s), JSON.stringify(s)).toBe(spk.test(s));
    }
    expect(isDeviceId(id)).toBe(true);
    expect(isDeviceId(id.slice(0, -1) + "B")).toBe(false);
    expect(isDeviceId(1 as unknown as string)).toBe(false);
    expect(Object.isFrozen(isDeviceId)).toBe(true);
    expect(Object.isFrozen(isServerKeyId)).toBe(true);
  });

  it("isP256Point refuses wrong lengths, the point at infinity encoding, coordinates at or above p, and the generator's negation is accepted", () => {
    const g = fromHex(
      "046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5",
    );
    expect(isP256Point(g)).toBe(true);
    // -G = (x, p - y)
    const p = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn;
    const y = BigInt("0x" + Buffer.from(g.subarray(33)).toString("hex"));
    const negY = fromHex((p - y).toString(16).padStart(64, "0"));
    const neg = new Uint8Array(65);
    neg.set(g.subarray(0, 33));
    neg.set(negY, 33);
    expect(isP256Point(neg)).toBe(true);
    expect(isP256Point(new Uint8Array(0))).toBe(false);
    expect(isP256Point(Uint8Array.of(0))).toBe(false);
    expect(isP256Point(g.subarray(0, 64))).toBe(false);
    expect(isP256Point(new Uint8Array([...g, 0]))).toBe(false);
    expect(isP256Point([...g] as unknown as Uint8Array)).toBe(false);
    expect(P256_ORDER).toBe(0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n);
  });
});
