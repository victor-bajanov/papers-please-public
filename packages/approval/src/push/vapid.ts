// SPDX-License-Identifier: BUSL-1.1
/**
 * The deployment's VAPID configuration (§5.6 "VAPID", Q20), imported once per
 * isolate. A configuration that does not import (placeholder, malformed JWK,
 * wrong curve, `x,y` that differ from `VAPID_PUBLIC_KEY`, a `d` of another
 * key, a subject that is not `https:`/`mailto:`) yields a notifier whose
 * every `notify` is `config` without contacting any push service: the
 * operator is alerted (by the caller's `push.config-fault` line) and nothing
 * degrades to an unauthenticated channel.
 */
import type { Env } from "../env";
import { sha256Hex } from "../util/lp";
import {
  importVapidJwk,
  isVapidSubject,
  VapidTokenCache,
  WebPushNotifier,
  type Notifier,
  type NotifyResult,
  type PushPayloadKind,
  type VapidKeys,
} from "./webpush";

export type VapidEnv = Pick<Env, "VAPID_PUBLIC_KEY" | "VAPID_PRIVATE_KEY" | "VAPID_SUBJECT">;

export interface LoadedVapid extends VapidKeys {
  subject: string;
  /** `hex(SHA-256(publicRaw))[0..16]`, recorded on each subscription. */
  keyId: string;
  /** JWTs per push-service origin, shared by every notifier in this isolate. */
  tokens: VapidTokenCache;
}

/** `hex(SHA-256(publicRaw))[0..16]`. */
export async function vapidKeyId(publicRaw: Uint8Array): Promise<string> {
  return (await sha256Hex(publicRaw)).slice(0, 16);
}

/** The last configuration seen and its import. One per isolate; a different configuration replaces it. */
let cached: { pub: unknown; priv: unknown; sub: unknown; value: Promise<LoadedVapid | null> } | null = null;

async function load(env: VapidEnv): Promise<LoadedVapid | null> {
  if (!isVapidSubject(env.VAPID_SUBJECT)) return null;
  try {
    const keys = await importVapidJwk(env.VAPID_PRIVATE_KEY, env.VAPID_PUBLIC_KEY);
    return {
      ...keys,
      subject: env.VAPID_SUBJECT,
      keyId: await vapidKeyId(keys.publicRaw),
      tokens: new VapidTokenCache({ subject: env.VAPID_SUBJECT, privateKey: keys.privateKey }),
    };
  } catch {
    return null;
  }
}

/** The imported VAPID configuration, or null when it is broken. Cached per isolate. */
export function loadVapid(env: VapidEnv): Promise<LoadedVapid | null> {
  const pub = env.VAPID_PUBLIC_KEY;
  const priv = env.VAPID_PRIVATE_KEY;
  const sub = env.VAPID_SUBJECT;
  if (cached === null || cached.pub !== pub || cached.priv !== priv || cached.sub !== sub) {
    cached = { pub, priv, sub, value: load(env) };
  }
  return cached.value;
}

/** Every notify is `config`; nothing is fetched. */
class BrokenConfigNotifier implements Notifier {
  readonly id = "webpush";
  readonly senderAuthenticated = true as const;
  async notify(): Promise<NotifyResult> {
    return { outcome: "config", status: null };
  }
}

export interface NotifierOptions {
  /** The tenant host from `TENANTS`. */
  host: string;
  payload: PushPayloadKind;
  fetch?: (r: Request) => Promise<Response>;
  /** Milliseconds since the epoch. */
  now?: () => number;
}

/** A Web Push notifier for `host`, or one that answers `config` to everything when VAPID is broken. */
export async function createNotifier(env: VapidEnv, opts: NotifierOptions): Promise<Notifier> {
  const v = await loadVapid(env);
  if (v === null) return new BrokenConfigNotifier();
  return new WebPushNotifier({
    vapid: { publicKey: v.publicKey, privateKey: v.privateKey, subject: v.subject },
    tokens: v.tokens,
    host: opts.host,
    payload: opts.payload,
    ...(opts.fetch ? { fetch: opts.fetch } : {}),
    ...(opts.now ? { now: opts.now } : {}),
  });
}

