// SPDX-License-Identifier: BUSL-1.1
/**
 * The Connect transport seam (plan Q27, Q35; V2, V9). Every Connect request
 * goes through `transport.fetch`, which in the vault Worker is the `CONNECT`
 * service binding: never the global fetch, so no adapter bug can reach the
 * internet.
 *
 * One GET per call, with `Authorization: Bearer <token>`, no redirects
 * followed, and a 4000 ms limit covering the response and its body. Statuses
 * map to the contract's fixed-text `VaultError` (Q34): 401 `auth_failed`,
 * 403 `forbidden`, 404 `not_found`, 429 `throttled` (integer `Retry-After`
 * 0..3600, else none), any other non-2xx, a network error, a timeout or an
 * oversized body (by `content-length` before reading, or while reading)
 * `unavailable`; a 2xx body that is not valid UTF-8 or does not parse
 * `malformed_entry`. A non-2xx body is never read, and nothing the transport
 * or the vault says reaches an error.
 */
import { VaultError } from "@papers-please/contract";
import { discard } from "../../util/read-capped";
import { freshVaultError, MAX_RETRY_AFTER } from "../../util/vault-error";

export const CONNECT_TIMEOUT_MS = 4000;
/** The largest 2xx body read; a vault answering more is `unavailable`. */
export const MAX_BODY_BYTES = 4 * 1024 * 1024;
const RETRY_AFTER = /^\d{1,4}$/;

/** What the adapter needs of the `CONNECT` binding (a `Fetcher` satisfies it). */
export interface Transport {
  fetch(request: Request): Promise<Response>;
}

/** `Retry-After` as whole seconds 0..3600, or undefined (HTTP dates, fractions, signs and larger values are dropped). */
export function retryAfterSeconds(header: string | null): number | undefined {
  if (header === null || !RETRY_AFTER.test(header)) return undefined;
  const n = Number(header);
  return n <= MAX_RETRY_AFTER ? n : undefined;
}

function statusError(status: number, headers: Headers): VaultError {
  switch (status) {
    case 401:
      return new VaultError("auth_failed");
    case 403:
      return new VaultError("forbidden");
    case 404:
      return new VaultError("not_found");
    case 429:
      return new VaultError("throttled", retryAfterSeconds(headers.get("retry-after")));
    default:
      return new VaultError("unavailable");
  }
}

/**
 * The one Connect request shape: a GET with the bearer token and JSON
 * accepted, no redirects followed. It catches nothing: the constructor's
 * error can carry the header value, so each caller calls it inside its own
 * `try` and drops that error (S6 sign-off C9).
 */
function connectRequest(url: string, token: string, signal: AbortSignal): Request {
  return new Request(url, { method: "GET", headers: { authorization: `Bearer ${token}`, accept: "application/json" }, redirect: "manual", signal });
}

async function readCapped(response: Response): Promise<string> {
  const body = response.body;
  if (body === null) return "";
  const reader = body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > MAX_BODY_BYTES) {
      void reader.cancel().catch(() => undefined);
      throw new VaultError("unavailable");
    }
    chunks.push(value);
  }
  const all = new Uint8Array(size);
  let at = 0;
  for (const c of chunks) {
    all.set(c, at);
    at += c.byteLength;
  }
  try {
    return new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(all);
  } catch {
    throw new VaultError("malformed_entry");
  }
}

async function exchange(transport: Transport, url: string, token: string, signal: AbortSignal): Promise<unknown> {
  let request: Request;
  try {
    request = connectRequest(url, token, signal);
  } catch {
    throw new VaultError("unavailable");
  }
  let response: unknown;
  try {
    response = await transport.fetch(request);
  } catch {
    throw new VaultError("unavailable");
  }
  if (!(response instanceof Response)) throw new VaultError("unavailable");
  let status: number;
  let headers: Headers;
  try {
    status = response.status;
    headers = response.headers;
  } catch {
    throw new VaultError("unavailable");
  }
  if (status < 200 || status > 299) {
    const error = statusError(status, headers);
    discard(response);
    throw error;
  }
  const length = headers.get("content-length");
  if (length !== null && !(Number(length) <= MAX_BODY_BYTES)) {
    discard(response);
    throw new VaultError("unavailable");
  }
  let text: string;
  try {
    text = await readCapped(response);
  } catch (e) {
    throw e instanceof VaultError && e.code === "malformed_entry" ? new VaultError("malformed_entry") : new VaultError("unavailable");
  }
  try {
    return JSON.parse(text) as unknown;
  } catch {
    throw new VaultError("malformed_entry");
  }
}

/**
 * GET `url` from Connect through `transport` with `token`, and return the
 * parsed 2xx JSON body. Throws only a fresh `VaultError`.
 */
export async function connectGet(transport: Transport, url: string, token: string, timeoutMs: number = CONNECT_TIMEOUT_MS): Promise<unknown> {
  const controller = new AbortController();
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      reject(new VaultError("unavailable"));
      controller.abort();
    }, timeoutMs);
  });
  try {
    return await Promise.race([exchange(transport, url, token, controller.signal), timeout]);
  } catch (e) {
    throw freshVaultError(e);
  } finally {
    clearTimeout(timer);
  }
}

/**
 * One GET of `url` through `transport` with `token`, for its status only
 * (the priming request, R27): the body is cancelled unread and no header is
 * looked at. A transport that throws, answers something that is not a
 * `Response` or does not answer within `timeoutMs` is 0 (the request is
 * aborted). Never throws, never logs.
 */
export async function connectStatus(transport: Transport, url: string, token: string, timeoutMs: number = CONNECT_TIMEOUT_MS): Promise<number> {
  const controller = new AbortController();
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<number>((resolve) => {
    timer = setTimeout(() => {
      resolve(0);
      controller.abort();
    }, timeoutMs);
  });
  const asked = (async (): Promise<number> => {
    let response: unknown;
    try {
      response = await transport.fetch(connectRequest(url, token, controller.signal));
    } catch {
      return 0;
    }
    if (!(response instanceof Response)) return 0;
    let status: unknown;
    try {
      status = response.status;
    } catch {
      return 0;
    }
    discard(response);
    return typeof status === "number" && Number.isInteger(status) && status >= 100 && status <= 599 ? status : 0;
  })();
  try {
    return await Promise.race([asked, timeout]);
  } catch {
    return 0;
  } finally {
    clearTimeout(timer);
  }
}
