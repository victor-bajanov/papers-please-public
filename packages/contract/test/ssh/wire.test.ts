// SPDX-License-Identifier: Apache-2.0
/** The SSH wire reader (RFC 4251 §5): every length is checked against the remaining bytes and the cap before any slice. */
import { describe, expect, it } from "vitest";
import { SshReader, readSshString } from "../../src/index";

const u32 = (n: number) => {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n, false);
  return b;
};
const cat = (...p: Uint8Array[]) => {
  const out = new Uint8Array(p.reduce((n, x) => n + x.length, 0));
  let at = 0;
  for (const x of p) {
    out.set(x, at);
    at += x.length;
  }
  return out;
};
const str = (b: Uint8Array) => cat(u32(b.length), b);

describe("SSH wire reader", () => {
  it("reads a string, a u32, a u8 and a name, and reports the remaining bytes", () => {
    const r = new SshReader(cat(str(Uint8Array.of(1, 2, 3)), u32(7), Uint8Array.of(9), str(new TextEncoder().encode("ssh-ed25519"))));
    expect(r.string(16)).toEqual(Uint8Array.of(1, 2, 3));
    expect(r.u32()).toBe(7);
    expect(r.u8()).toBe(9);
    expect(r.remaining).toBe(15);
    expect(r.name(64)).toBe("ssh-ed25519");
    expect(r.done()).toBe(true);
    expect(r.u8()).toBeNull();
  });

  it("a string longer than the remaining buffer or its cap is refused before any slice", () => {
    const body = new Uint8Array(10);
    // longer than the buffer: the length says 11, only 10 follow
    expect(new SshReader(cat(u32(11), body)).string(64)).toBeNull();
    // longer than its cap: 10 bytes are there, the cap is 9
    const capped = new SshReader(cat(u32(10), body));
    expect(capped.string(9)).toBeNull();
    // a refused read consumes nothing that matters: the reader is spent (every later read fails)
    expect(capped.u32()).toBeNull();
    // the slice never happens: a buffer whose slice would throw is never sliced
    const trap = cat(u32(20), new Uint8Array(4));
    const spy = new Proxy(trap, {
      get(t, p) {
        if (p === "slice" || p === "subarray") throw new Error("sliced");
        const v = Reflect.get(t, p);
        return typeof v === "function" ? v.bind(t) : v;
      },
    });
    expect(() => readSshString(spy as Uint8Array, 0, 64)).not.toThrow();
    expect(readSshString(trap, 0, 64)).toBeNull();
    expect(readSshString(cat(u32(3), Uint8Array.of(1, 2, 3)), 0, 3)).toEqual({ value: Uint8Array.of(1, 2, 3), next: 7 });
  });

  it("a u32 length of 0xffffffff is refused", () => {
    const b = cat(u32(0xffffffff), new Uint8Array(16));
    expect(new SshReader(b).string(Number.MAX_SAFE_INTEGER)).toBeNull();
    expect(readSshString(b, 0, Number.MAX_SAFE_INTEGER)).toBeNull();
  });

  it("a truncated length, an offset outside the buffer and a non-byte input are refused, never thrown", () => {
    expect(new SshReader(Uint8Array.of(0, 0, 1)).u32()).toBeNull();
    expect(readSshString(Uint8Array.of(0, 0, 0, 0), 5, 4)).toBeNull();
    expect(readSshString(Uint8Array.of(0, 0, 0, 0), -1, 4)).toBeNull();
    expect(readSshString("abcd" as unknown as Uint8Array, 0, 4)).toBeNull();
    expect(new SshReader("x" as unknown as Uint8Array).u8()).toBeNull();
  });

  it("a name is printable ASCII without NUL; a returned string is a copy", () => {
    expect(new SshReader(str(Uint8Array.of(0x61, 0x00))).name(8)).toBeNull();
    expect(new SshReader(str(Uint8Array.of(0x61, 0x20, 0x62))).name(8)).toBeNull();
    expect(new SshReader(str(Uint8Array.of(0xc3, 0xa9))).name(8)).toBeNull();
    expect(new SshReader(str(new Uint8Array(0))).name(8)).toBeNull();
    const src = str(Uint8Array.of(5, 6));
    const got = new SshReader(src).string(8)!;
    got[0] = 99;
    expect(src[4]).toBe(5);
  });
});
