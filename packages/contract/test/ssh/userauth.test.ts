// SPDX-License-Identifier: Apache-2.0
/** The SSH userauth request a `login` signs (RFC 4252 §7; OpenSSH ssh-agent.c parse_userauth_request). */
import { describe, expect, it } from "vitest";
import { parseUserauthRequest } from "../../src/index";
import { cat, hostKey, pubBlob, str, vectorText } from "./helpers";

const KEY = pubBlob(vectorText("ed25519.pub"));
const HYBRID = pubBlob(vectorText("mldsa44-ed25519.pub"));
const SID = new Uint8Array(32).fill(7);

interface Parts {
  sid?: Uint8Array;
  msg?: number;
  user?: string | Uint8Array;
  service?: string;
  method?: string;
  sigFollows?: number;
  alg?: string;
  key?: Uint8Array;
  host?: Uint8Array;
  tail?: Uint8Array;
}
function userauth(p: Parts = {}): Uint8Array {
  const method = p.method ?? "publickey";
  return cat(
    str(p.sid ?? SID),
    Uint8Array.of(p.msg ?? 50),
    str(p.user ?? "git"),
    str(p.service ?? "ssh-connection"),
    str(method),
    Uint8Array.of(p.sigFollows ?? 1),
    str(p.alg ?? "ssh-ed25519"),
    str(p.key ?? KEY),
    p.host ? str(p.host) : new Uint8Array(0),
    p.tail ?? new Uint8Array(0),
  );
}

describe("userauth request", () => {
  it("publickey and publickey-hostbound parse", async () => {
    const r = parseUserauthRequest(userauth());
    expect(r).not.toBeNull();
    expect(r!.sessionId).toEqual(SID);
    expect(r!.user).toBe("git");
    expect(r!.method).toBe("publickey");
    expect(r!.algorithm).toBe("ssh-ed25519");
    expect(r!.keyBlob).toEqual(KEY);
    expect(r!.hostKey).toBeUndefined();
    const host = (await hostKey("ssh-ed25519")).blob;
    const h = parseUserauthRequest(userauth({ method: "publickey-hostbound-v00@openssh.com", host }), { publicKey: KEY, algorithm: "ssh-ed25519" });
    expect(h?.method).toBe("publickey-hostbound-v00@openssh.com");
    expect(h?.hostKey).toEqual(host);
    expect(parseUserauthRequest(userauth({ alg: "ssh-mldsa44-ed25519", key: HYBRID }), { publicKey: HYBRID, algorithm: "ssh-mldsa44-ed25519" })?.algorithm).toBe("ssh-mldsa44-ed25519");
    // a UTF-8 user name of 255 bytes is the largest
    expect(parseUserauthRequest(userauth({ user: "é".repeat(127) + "a" }))?.user).toBe("é".repeat(127) + "a");
  });

  it("each refusal: wrong message byte, service, sig-follows 0, empty session id, a session id over 128, trailing bytes, a key or algorithm other than the request's", async () => {
    const expected = { publicKey: KEY, algorithm: "ssh-ed25519" };
    expect(parseUserauthRequest(userauth(), expected)).not.toBeNull();
    const bad: Array<[string, Uint8Array, typeof expected | undefined]> = [
      ["message byte 51", userauth({ msg: 51 }), expected],
      ["service ssh-userauth", userauth({ service: "ssh-userauth" }), expected],
      ["sig-follows 0", userauth({ sigFollows: 0 }), expected],
      ["sig-follows 2", userauth({ sigFollows: 2 }), expected],
      ["empty session id", userauth({ sid: new Uint8Array(0) }), expected],
      ["session id of 129 bytes", userauth({ sid: new Uint8Array(129).fill(1) }), expected],
      ["trailing byte", userauth({ tail: Uint8Array.of(0) }), expected],
      ["another key", userauth({ key: HYBRID }), expected],
      ["another algorithm", userauth({ alg: "rsa-sha2-256" }), expected],
      ["another algorithm, unchecked", userauth({ alg: "ssh-ed25519 " }), undefined],
      ["method password", userauth({ method: "password" }), expected],
      ["method keyboard-interactive", userauth({ method: "keyboard-interactive" }), expected],
      ["hostbound without host key", userauth({ method: "publickey-hostbound-v00@openssh.com" }), expected],
      ["publickey with a host key after it", userauth({ host: KEY }), expected],
      ["empty user", userauth({ user: "" }), expected],
      ["user of 256 bytes", userauth({ user: "a".repeat(256) }), expected],
      ["user with a control character", userauth({ user: "git\u0007" }), expected],
      ["user not UTF-8", userauth({ user: Uint8Array.of(0x67, 0xff) }), expected],
      ["truncated", userauth().subarray(0, 60), expected],
    ];
    for (const [name, data, exp] of bad) expect(parseUserauthRequest(data, exp), name).toBeNull();
    const host = (await hostKey("ssh-ed25519")).blob;
    // a hostbound host key that is not a host key type, and one with trailing bytes inside
    expect(parseUserauthRequest(userauth({ method: "publickey-hostbound-v00@openssh.com", host: cat(host, Uint8Array.of(1)) }), expected)).toBeNull();
    expect(parseUserauthRequest("x" as unknown as Uint8Array)).toBeNull();
  });
});
