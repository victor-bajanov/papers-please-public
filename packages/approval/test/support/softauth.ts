// SPDX-License-Identifier: BUSL-1.1
/**
 * A software WebAuthn authenticator (ES256, discoverable) for tests, lifted
 * from spikes/a11-webauthn/src/softauth.ts. It produces
 * RegistrationResponseJSON / AuthenticationResponseJSON exactly as a browser
 * hands them to the server, so verification runs the real crypto path.
 *
 * Additions over the spike (P1-06): `register` can set the backup flags
 * (BE 0x08, BS 0x10), the AAGUID and UP; `assert` can override the user handle
 * (`null` omits it) and the counter step (`counterStep: 0` models a
 * counterless authenticator), can clear UP, and can sign for another RP ID.
 * WebCrypto only.
 */
import type { AuthenticationResponseJSON, RegistrationResponseJSON } from "@simplewebauthn/server";

const enc = new TextEncoder();

export function b64url(bytes: Uint8Array): string {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function concat(...parts: Uint8Array[]): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

async function sha256(data: Uint8Array): Promise<Uint8Array<ArrayBuffer>> {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", concat(data)));
}

// ---- minimal CBOR encoder (ints, byte/text strings, maps) ----
type Cbor = number | string | Uint8Array | Map<number | string, Cbor>;

function head(major: number, n: number): Uint8Array {
  if (n < 24) return new Uint8Array([(major << 5) | n]);
  if (n < 0x100) return new Uint8Array([(major << 5) | 24, n]);
  if (n < 0x10000) return new Uint8Array([(major << 5) | 25, n >> 8, n & 0xff]);
  return new Uint8Array([(major << 5) | 26, n >>> 24, (n >> 16) & 0xff, (n >> 8) & 0xff, n & 0xff]);
}

export function cbor(v: Cbor): Uint8Array<ArrayBuffer> {
  if (typeof v === "number") return v >= 0 ? concat(head(0, v)) : concat(head(1, -1 - v));
  if (typeof v === "string") {
    const b = enc.encode(v);
    return concat(head(3, b.length), b);
  }
  if (v instanceof Uint8Array) return concat(head(2, v.length), v);
  const parts: Uint8Array[] = [head(5, v.size)];
  for (const [k, val] of v) parts.push(cbor(k), cbor(val));
  return concat(...parts);
}

/** WebCrypto ECDSA gives raw r||s; WebAuthn ES256 signatures are DER. */
export function rawToDer(raw: Uint8Array): Uint8Array<ArrayBuffer> {
  const int = (x: Uint8Array) => {
    let i = 0;
    while (i < x.length - 1 && x[i] === 0) i++;
    let v: Uint8Array = x.slice(i);
    if (v[0]! & 0x80) v = concat(new Uint8Array([0]), v);
    return concat(new Uint8Array([0x02, v.length]), v);
  };
  const body = concat(int(raw.slice(0, 32)), int(raw.slice(32)));
  return concat(new Uint8Array([0x30, body.length]), body);
}

const FLAG_UP = 0x01;
const FLAG_UV = 0x04;
const FLAG_BE = 0x08;
const FLAG_BS = 0x10;
const FLAG_AT = 0x40;

function u32(n: number): Uint8Array {
  return new Uint8Array([n >>> 24, (n >> 16) & 0xff, (n >> 8) & 0xff, n & 0xff]);
}

export interface RegisterOptions {
  challenge: string;
  origin: string;
  userId: Uint8Array;
  uv: boolean;
  fmt: "none" | "packed";
  /** UP flag (0x01); default true. */
  up?: boolean;
  /** BE flag (0x08): the credential may be synced. Default false. */
  backupEligible?: boolean;
  /** BS flag (0x10): the credential is currently backed up. Default false. */
  backupState?: boolean;
  /** 16 bytes; default all zero. */
  aaguid?: Uint8Array;
}

export interface AssertOptions {
  challenge: string;
  origin: string;
  uv: boolean;
  /** UP flag (0x01); default true. */
  up?: boolean;
  /** Overrides the stored user handle; `null` omits it from the response. */
  userHandle?: Uint8Array | null;
  /** Added to the counter before signing; default 1, `0` models a counterless authenticator. */
  counterStep?: number;
  /** Signs authenticator data for this RP ID instead of the registered one. */
  rpID?: string;
  /** Extra clientDataJSON members (e.g. crossOrigin, topOrigin). */
  clientData?: Record<string, unknown>;
}

export class SoftAuthenticator {
  counter = 0;
  userHandle: Uint8Array | undefined;
  private flagsBackup = 0;

  private constructor(
    readonly rpID: string,
    private readonly keys: CryptoKeyPair,
    readonly credentialId: Uint8Array,
  ) {}

  static async create(rpID: string): Promise<SoftAuthenticator> {
    const keys = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, [
      "sign",
      "verify",
    ])) as CryptoKeyPair;
    return new SoftAuthenticator(rpID, keys, crypto.getRandomValues(new Uint8Array(32)));
  }

  get id(): string {
    return b64url(this.credentialId);
  }

  private async sign(data: Uint8Array<ArrayBuffer>): Promise<Uint8Array> {
    const raw = new Uint8Array(
      await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, this.keys.privateKey, data),
    );
    return rawToDer(raw);
  }

  private async coseKey(): Promise<Uint8Array> {
    const raw = new Uint8Array((await crypto.subtle.exportKey("raw", this.keys.publicKey)) as ArrayBuffer);
    return cbor(
      new Map<number, Cbor>([
        [1, 2], // kty: EC2
        [3, -7], // alg: ES256
        [-1, 1], // crv: P-256
        [-2, raw.slice(1, 33)],
        [-3, raw.slice(33, 65)],
      ]),
    );
  }

  async register(p: RegisterOptions): Promise<RegistrationResponseJSON> {
    this.userHandle = p.userId;
    this.flagsBackup = (p.backupEligible ? FLAG_BE : 0) | (p.backupState ? FLAG_BS : 0);
    const clientDataJSON = enc.encode(
      JSON.stringify({ type: "webauthn.create", challenge: p.challenge, origin: p.origin, crossOrigin: false }),
    );
    const flags = (p.up === false ? 0 : FLAG_UP) | FLAG_AT | (p.uv ? FLAG_UV : 0) | this.flagsBackup;
    const credLen = new Uint8Array([this.credentialId.length >> 8, this.credentialId.length & 0xff]);
    const authData = concat(
      await sha256(enc.encode(this.rpID)),
      new Uint8Array([flags]),
      u32(this.counter),
      p.aaguid ?? new Uint8Array(16),
      credLen,
      this.credentialId,
      await this.coseKey(),
    );
    const attStmt = new Map<string, Cbor>();
    if (p.fmt === "packed") {
      attStmt.set("alg", -7);
      attStmt.set("sig", await this.sign(concat(authData, await sha256(clientDataJSON))));
    }
    const attestationObject = cbor(
      new Map<string, Cbor>([
        ["fmt", p.fmt],
        ["attStmt", attStmt],
        ["authData", authData],
      ]),
    );
    return {
      id: this.id,
      rawId: this.id,
      type: "public-key",
      clientExtensionResults: {},
      authenticatorAttachment: "platform",
      response: {
        clientDataJSON: b64url(clientDataJSON),
        attestationObject: b64url(attestationObject),
        transports: ["internal", "hybrid"],
      },
    };
  }

  async assert(p: AssertOptions): Promise<AuthenticationResponseJSON> {
    this.counter += p.counterStep ?? 1;
    const clientDataJSON = enc.encode(
      JSON.stringify({
        type: "webauthn.get",
        challenge: p.challenge,
        origin: p.origin,
        crossOrigin: false,
        ...(p.clientData ?? {}),
      }),
    );
    const authData = concat(
      await sha256(enc.encode(p.rpID ?? this.rpID)),
      new Uint8Array([(p.up === false ? 0 : FLAG_UP) | (p.uv ? FLAG_UV : 0) | this.flagsBackup]),
      u32(this.counter),
    );
    const signature = await this.sign(concat(authData, await sha256(clientDataJSON)));
    const handle = p.userHandle === undefined ? this.userHandle : p.userHandle;
    return {
      id: this.id,
      rawId: this.id,
      type: "public-key",
      clientExtensionResults: {},
      authenticatorAttachment: "platform",
      response: {
        clientDataJSON: b64url(clientDataJSON),
        authenticatorData: b64url(authData),
        signature: b64url(signature),
        ...(handle ? { userHandle: b64url(handle) } : {}),
      },
    };
  }
}
