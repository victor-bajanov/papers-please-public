// SPDX-License-Identifier: BUSL-1.1
/**
 * Pure checks over parsed wrangler configs, shared by the config test
 * (planted configs and the real tree) and the cross-config test (the real
 * apps/approvals config). Each returns readable problem lines, sorted; an
 * empty list means the rule holds. Config data, not the Worker's parsers:
 * P3-08's runtime-config test runs the Worker's own parsers on the same vars.
 */
export type Json = Record<string, any>;

/** Adapter kinds the vault Worker knows (the adapter registry, P3-07). */
export const ADAPTER_KINDS = ["onepassword-connect"];

const SLOT = /^[a-z0-9]{1,16}$/;
const USER = /^[a-z0-9][a-z0-9-]{0,31}$/;
const SCOPE_KEYS = ["adapter", "approverRef", "container", "slot", "user"];
/** P3-14: the pinned approver, or the committed placeholder an operator replaces (the Worker refuses the placeholder). */
const APPROVER_REF = /^[0-9a-f]{32}$/;
const APPROVER_REF_PLACEHOLDER = "PASTE_APPROVER_REF";
const CONTAINER_KEYS = ["endpoint", "namespace", "path"];
/** A Connect vault id: 26 lower-case letters and digits (the adapter's `isConnectId`); no placeholder. */
const CONNECT_VAULT_ID = /^[a-z0-9]{26}$/;

function isObject(v: unknown): v is Json {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

/** True when `raw` is exactly an `https:` origin: no path, query, fragment, userinfo or trailing slash. */
function isHttpsOrigin(raw: unknown): boolean {
  if (typeof raw !== "string") return false;
  try {
    const u = new URL(raw);
    return u.protocol === "https:" && u.origin === raw && u.username === "" && u.password === "";
  } catch {
    return false;
  }
}

/** Every CONSUMERS deployment and tenant and every SCOPES deployment ends `suffix`; SCOPES deployments are in CONSUMERS. */
export function registryNameProblems(consumers: Record<string, Json>, scopes: Record<string, Json>, suffix: string): string[] {
  const out: string[] = [];
  for (const [deployment, entry] of Object.entries(consumers)) {
    if (!deployment.endsWith(suffix)) out.push(`CONSUMERS ${deployment}: deployment does not end ${suffix}`);
    if (typeof entry?.tenant !== "string" || !entry.tenant.endsWith(suffix)) {
      out.push(`CONSUMERS ${deployment}: tenant ${String(entry?.tenant)} does not end ${suffix}`);
    }
  }
  for (const deployment of Object.keys(scopes)) {
    if (!deployment.endsWith(suffix)) out.push(`SCOPES ${deployment}: deployment does not end ${suffix}`);
    if (!Object.hasOwn(consumers, deployment)) out.push(`SCOPES ${deployment}: deployment not in CONSUMERS`);
  }
  return out.sort();
}

/**
 * Q31: the shape of every SCOPES entry (P3-14: with its `approverRef` pin), and in each tenant (from CONSUMERS)
 * one `user` per `slot` and one `user` per container (`endpoint` + `namespace`).
 * The Connect adapter declares per-container list and read isolation, so the
 * container rule applies to every known adapter here.
 */
export function scopeProblems(scopes: Record<string, Json>, consumers: Record<string, Json>): string[] {
  const out: string[] = [];
  const slotUsers = new Map<string, Set<string>>();
  const containerUsers = new Map<string, Set<string>>();
  const add = (m: Map<string, Set<string>>, k: string, user: string) => m.set(k, (m.get(k) ?? new Set()).add(user));
  for (const [deployment, principals] of Object.entries(scopes)) {
    const tenant = consumers[deployment]?.tenant;
    if (typeof tenant !== "string") {
      out.push(`SCOPES ${deployment}: deployment not in CONSUMERS`);
      continue;
    }
    for (const [principal, s] of Object.entries(principals as Record<string, Json>)) {
      const at = `SCOPES ${deployment}/${principal}`;
      if (!isObject(s)) {
        out.push(`${at}: not an object`);
        continue;
      }
      const extra = Object.keys(s).filter((k) => !SCOPE_KEYS.includes(k));
      if (extra.length) out.push(`${at}: unexpected keys ${extra.sort().join(",")}`);
      if (typeof s.slot !== "string" || !SLOT.test(s.slot)) out.push(`${at}: slot ${String(s.slot)} is not ${SLOT.source}`);
      if (typeof s.user !== "string" || !USER.test(s.user)) out.push(`${at}: user ${String(s.user)} is not ${USER.source}`);
      if (s.approverRef !== APPROVER_REF_PLACEHOLDER && (typeof s.approverRef !== "string" || !APPROVER_REF.test(s.approverRef))) {
        out.push(`${at}: approverRef ${String(s.approverRef)} is not ${APPROVER_REF.source} or ${APPROVER_REF_PLACEHOLDER}`);
      }
      if (!ADAPTER_KINDS.includes(s.adapter)) out.push(`${at}: adapter ${String(s.adapter)} is not known`);
      const c = s.container;
      if (!isObject(c)) {
        out.push(`${at}: container is not an object`);
        continue;
      }
      const cExtra = Object.keys(c).filter((k) => !CONTAINER_KEYS.includes(k));
      if (cExtra.length) out.push(`${at}: unexpected container keys ${cExtra.sort().join(",")}`);
      if (!isHttpsOrigin(c.endpoint)) out.push(`${at}: endpoint is not an https origin`);
      if (s.adapter === "onepassword-connect" && (typeof c.namespace !== "string" || !CONNECT_VAULT_ID.test(c.namespace))) {
        out.push(`${at}: namespace ${String(c.namespace)} is not ${CONNECT_VAULT_ID.source}`);
      }
      if (typeof s.user !== "string") continue;
      add(slotUsers, `tenant ${tenant}: slot ${String(s.slot)}`, s.user);
      add(containerUsers, `tenant ${tenant}: container ${String(c.endpoint)}#${String(c.namespace ?? "")}`, s.user);
    }
  }
  for (const m of [slotUsers, containerUsers]) {
    for (const [k, users] of m) if (users.size > 1) out.push(`${k} serves users ${[...users].sort().join(",")}`);
  }
  return out.sort();
}

function verifierBinding(vaultEnv: Json): Json | undefined {
  return ((vaultEnv.services ?? []) as Json[]).find((s) => s.binding === "VERIFIER");
}

/**
 * The vault env's VERIFIER binds `approvalsEnv` by name, and that env's
 * VERIFIERS entry for the binding's props deployment lists every tenant of
 * the vault env's CONSUMERS (Q28 step 2, S21).
 */
export function verifierListsConsumerTenantsProblems(vaultEnv: Json, approvalsEnv: Json): string[] {
  const out: string[] = [];
  const v = verifierBinding(vaultEnv);
  if (v?.service !== approvalsEnv.name) out.push(`VERIFIER binds ${String(v?.service)}, not ${String(approvalsEnv.name)}`);
  const deployment = v?.props?.deployment;
  let verifiers: unknown;
  try {
    verifiers = JSON.parse(approvalsEnv.vars?.VERIFIERS ?? "null");
  } catch {
    verifiers = null;
  }
  const entry = isObject(verifiers) && typeof deployment === "string" && Object.hasOwn(verifiers, deployment) ? verifiers[deployment] : undefined;
  if (!isObject(entry) || !Array.isArray(entry.tenants)) {
    out.push(`${String(approvalsEnv.name)} has no VERIFIERS entry for ${String(deployment)}`);
    return out.sort();
  }
  const consumers = JSON.parse(vaultEnv.vars?.CONSUMERS ?? "{}") as Record<string, Json>;
  const tenants = new Set(Object.values(consumers).map((c) => c.tenant));
  for (const t of [...tenants].sort()) {
    if (!entry.tenants.includes(t)) out.push(`${String(approvalsEnv.name)} VERIFIERS[${deployment}] does not list tenant ${t}`);
  }
  return out.sort();
}

/** Every CONSUMERS entry of the vault env equals the PROVIDERS entry of the same deployment in `approvalsEnv`. */
export function consumersEqualProvidersProblems(vaultEnv: Json, approvalsEnv: Json): string[] {
  const consumers = JSON.parse(vaultEnv.vars?.CONSUMERS ?? "{}") as Record<string, Json>;
  const providers = JSON.parse(approvalsEnv.vars?.PROVIDERS ?? "{}") as Record<string, Json>;
  const out: string[] = [];
  for (const [deployment, entry] of Object.entries(consumers)) {
    const p = Object.hasOwn(providers, deployment) ? providers[deployment] : undefined;
    const same =
      isObject(p) &&
      isObject(entry) &&
      Object.keys(p).sort().join() === "provider,tenant" &&
      Object.keys(entry).sort().join() === "provider,tenant" &&
      p.tenant === entry.tenant &&
      p.provider === entry.provider;
    if (!same) {
      out.push(`CONSUMERS ${deployment} differs from ${String(approvalsEnv.name)} PROVIDERS`);
    }
  }
  return out.sort();
}

// ---------------------------------------------------------------------------
// Phase 4b: the device release route and its config (plan D2, D20, D28, D45, D48)

/** The release path the vault Worker serves publicly (D2, B9). */
export const DEVICE_RELEASE_PATH = "/device/v1/release";
/** The sign path, served next to it on the same hosts (ssh-agent plan SB33, D14). */
export const DEVICE_SIGN_PATH = "/device/v1/sign";
/** The vault's public paths: exactly these two, on every device host (SB33). */
export const DEVICE_PATHS = [DEVICE_RELEASE_PATH, DEVICE_SIGN_PATH] as const;

/** Lower-case LDH labels, at least two: the approvals `TENANTS` host rule. */
const HOSTNAME = /^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;

/** The secret that holds a slot's upstream token, by adapter kind (onepassword-connect: `OP_TOKEN_<SLOT>`, its auth.ts). */
export const SLOT_SECRET_PREFIX: Record<string, string> = { "onepassword-connect": "OP_TOKEN_" };

function parsedVar(env: Json, name: string): unknown {
  try {
    return JSON.parse(env.vars?.[name] ?? "{}");
  } catch {
    return null;
  }
}

/** The host and path of a route pattern `<host>/device/v1/release` or `<host>/device/v1/sign`, or null when the pattern is anything else. */
function deviceRoute(pattern: unknown): { host: string; path: string } | null {
  if (typeof pattern !== "string") return null;
  for (const path of DEVICE_PATHS) {
    if (!pattern.endsWith(path)) continue;
    const host = pattern.slice(0, -path.length);
    return HOSTNAME.test(host) ? { host, path } : null;
  }
  return null;
}

/**
 * The vault's routes (D2, B9; P3 V9 narrowed; SB33): `route` is never used; each
 * `routes` entry is exactly `{ pattern: "<host>/device/v1/release", zone_name }`
 * or `{ pattern: "<host>/device/v1/sign", zone_name }`, and a host that has one
 * has the other, with `<host>` in the zone `zone_name`, no wildcard, no `custom_domain` (a
 * custom domain would hand the vault every path of the host) and no
 * `zone_id`; no pattern twice. `workers_dev` and `preview_urls` are false, so
 * the zone route is the only way in from the Internet.
 */
export function deviceRouteProblems(name: string, env: Json): string[] {
  const out: string[] = [];
  if (env.workers_dev !== false) out.push(`${name}: workers_dev is not false`);
  if (env.preview_urls !== false) out.push(`${name}: preview_urls is not false`);
  if (env.route !== undefined) out.push(`${name}: route is set`);
  if (env.routes === undefined) return out.sort();
  if (!Array.isArray(env.routes)) return [...out, `${name}: routes is not an array`].sort();
  const seen = new Set<string>();
  const pathsByHost = new Map<string, Set<string>>();
  for (const r of env.routes as unknown[]) {
    const at = `${name}: route ${JSON.stringify(r)}`;
    if (!isObject(r)) {
      out.push(`${at} is not an object`);
      continue;
    }
    const extra = Object.keys(r).filter((k) => k !== "pattern" && k !== "zone_name");
    if (extra.length) out.push(`${at} has keys ${extra.sort().join(",")}`);
    const route = deviceRoute(r.pattern);
    const host = route === null ? null : route.host;
    if (route === null) out.push(`${at} is not <host>${DEVICE_RELEASE_PATH} or <host>${DEVICE_SIGN_PATH}`);
    else pathsByHost.set(route.host, (pathsByHost.get(route.host) ?? new Set()).add(route.path));
    if (typeof r.zone_name !== "string" || r.zone_name === "") out.push(`${at} has no zone_name`);
    else if (host !== null && !host.endsWith(`.${r.zone_name}`)) out.push(`${at} host is not in zone ${r.zone_name}`);
    if (typeof r.pattern === "string") {
      if (seen.has(r.pattern)) out.push(`${at} is repeated`);
      seen.add(r.pattern);
    }
  }
  for (const [host, paths] of pathsByHost) for (const path of DEVICE_PATHS) if (!paths.has(path)) out.push(`${name}: host ${host} has no ${path} route`);
  return out.sort();
}

/** The well-formed device routes of an env. */
function deviceRoutes(env: Json): Array<{ host: string; path: string }> {
  return ((Array.isArray(env.routes) ? env.routes : []) as Json[]).map((r) => deviceRoute(r?.pattern)).filter((h): h is { host: string; path: string } => h !== null);
}

/** The hosts of an env's device routes (well-formed patterns only), each once, in route order. */
export function deviceRouteHosts(env: Json): string[] {
  return [...new Set(deviceRoutes(env).map((r) => r.host))];
}

/** Every `DEVICE_RELEASE` host has both device routes (SB33) in the same env; else a configured host could never be reached (pp off). */
export function deviceReleaseRouteProblems(env: Json): string[] {
  const release = parsedVar(env, "DEVICE_RELEASE");
  if (!isObject(release)) return ["DEVICE_RELEASE does not parse"];
  const routes = new Set(deviceRoutes(env).map((r) => `${r.host}${r.path}`));
  const out: string[] = [];
  for (const [tenant, e] of Object.entries(release)) {
    for (const path of DEVICE_PATHS) if (!routes.has(`${String(e?.host)}${path}`)) out.push(`DEVICE_RELEASE ${tenant}: host ${String(e?.host)} has no ${path} route`);
  }
  return out.sort();
}

/**
 * D48: before it verifies a device release the vault requires every
 * `DEVICE_SCOPES` scope of the tenant to have its upstream token, and D20:
 * the tenant's release key. So every slot secret (`OP_TOKEN_<SLOT>` for
 * Connect) and every `DEVICE_RELEASE` `keySecret` must be among `secrets`,
 * the secrets the deploy puts on this Worker: one missing turns device
 * release off for the whole tenant.
 */
export function deviceSecretProblems(env: Json, secrets: readonly string[]): string[] {
  const have = new Set(secrets);
  const out: string[] = [];
  const release = parsedVar(env, "DEVICE_RELEASE");
  const scopes = parsedVar(env, "DEVICE_SCOPES");
  if (!isObject(release)) out.push("DEVICE_RELEASE does not parse");
  else {
    for (const [tenant, e] of Object.entries(release)) {
      if (!have.has(e?.keySecret)) out.push(`DEVICE_RELEASE ${tenant}: release key secret ${String(e?.keySecret)} is not set by the deploy`);
    }
  }
  if (!isObject(scopes)) out.push("DEVICE_SCOPES does not parse");
  else {
    for (const [tenant, byRef] of Object.entries(scopes)) {
      for (const [ref, s] of Object.entries(isObject(byRef) ? byRef : {})) {
        const prefix = SLOT_SECRET_PREFIX[s?.adapter];
        const secret = prefix === undefined || typeof s?.slot !== "string" ? undefined : prefix + s.slot.toUpperCase();
        if (secret === undefined) out.push(`DEVICE_SCOPES ${tenant}/${ref}: adapter ${String(s?.adapter)} names no slot secret`);
        else if (!have.has(secret)) out.push(`DEVICE_SCOPES ${tenant}/${ref}: slot secret ${secret} is not set by the deploy`);
      }
    }
  }
  return [...new Set(out)].sort();
}

/**
 * The names of the secrets the upgrade scripts put on the vault Worker's
 * dev env: every `wrangler secret put <NAME>` line that targets `--env dev`
 * of the vault (`@apps/vault`, or a `VAULT_` config or wrangler variable). A
 * `$VAR` / `${VAR}` name is resolved from a plain `VAR="VALUE"` assignment in
 * the same script; an unresolvable name is skipped.
 */
export function vaultDevSecretPuts(script: string): string[] {
  const assigned = new Map<string, string>();
  for (const m of script.matchAll(/^([A-Z][A-Z0-9_]*)="([A-Z][A-Z0-9_]*)"\s*$/gm)) assigned.set(m[1]!, m[2]!);
  const out = new Set<string>();
  for (const line of script.split("\n")) {
    if (!/--env dev\b/.test(line) || !/@apps\/vault|VAULT_/.test(line)) continue;
    for (const m of line.matchAll(/secret put "?(\$\{?([A-Z][A-Z0-9_]*)\}?|[A-Z][A-Z0-9_]*)"?/g)) {
      const name = m[2] !== undefined ? assigned.get(m[2]) : m[1];
      if (name !== undefined) out.add(name);
    }
  }
  return [...out].sort();
}

/**
 * No Worker but the vault itself reaches the vault's default export (its
 * `fetch`, where the release route lives) through a service binding: a
 * caller bound that way could set any URL and any `CF-Connecting-IP` (the
 * verifier's rate-limit key). A binding to a vault Worker must name an
 * entrypoint other than `default` (`ConsumerApi`). `configs` is
 * `[file, parsed config]`; every env of each is checked.
 */
export function vaultDefaultBindingProblems(configs: ReadonlyArray<readonly [string, Json]>, vaultNames: readonly string[]): string[] {
  const out: string[] = [];
  for (const [file, cfg] of configs) {
    const envs: Array<[string, Json]> = [["top", cfg], ...Object.entries(isObject(cfg.env) ? (cfg.env as Record<string, Json>) : {})];
    for (const [envName, env] of envs) {
      for (const s of (Array.isArray(env?.services) ? env.services : []) as Json[]) {
        if (!vaultNames.includes(s?.service)) continue;
        if (s.entrypoint === undefined || s.entrypoint === "default") out.push(`${file} ${envName}: ${String(s.binding)} binds the default export of ${s.service}`);
      }
    }
  }
  return out.sort();
}

/**
 * The vault env's device config against the approvals env its VERIFIER
 * binds (D2, D20, D21, D53): every `DEVICE_RELEASE` tenant is a `TENANTS`
 * tenant there with the same host and is listed for this vault in
 * `VERIFIERS`; every device route's host is a `TENANTS` host there; and,
 * when `DEVICE_RELEASE` and `DEVICE_SERVER_KEYS` are both non-empty, they
 * name the same tenants with the same `serverKeyId`.
 */
export function deviceCrossConfigProblems(vaultEnv: Json, approvalsEnv: Json): string[] {
  const out: string[] = [];
  const release = parsedVar(vaultEnv, "DEVICE_RELEASE");
  const tenants = parsedVar(approvalsEnv, "TENANTS");
  const keys = parsedVar(approvalsEnv, "DEVICE_SERVER_KEYS");
  const verifiers = parsedVar(approvalsEnv, "VERIFIERS");
  if (!isObject(release)) return ["DEVICE_RELEASE does not parse"];
  if (!isObject(tenants)) return [`${String(approvalsEnv.name)} TENANTS does not parse`];
  const deployment = verifierBinding(vaultEnv)?.props?.deployment;
  const listed: unknown = isObject(verifiers) && typeof deployment === "string" && Object.hasOwn(verifiers, deployment) ? verifiers[deployment]?.tenants : undefined;
  const approvalsHosts = new Set(Object.values(tenants).map((t) => t?.host));
  for (const [tenant, e] of Object.entries(release)) {
    const t = Object.hasOwn(tenants, tenant) ? tenants[tenant] : undefined;
    if (!isObject(t)) out.push(`DEVICE_RELEASE ${tenant}: not a ${String(approvalsEnv.name)} TENANTS tenant`);
    else if (t.host !== e?.host) out.push(`DEVICE_RELEASE ${tenant}: host ${String(e?.host)} is not its ${String(approvalsEnv.name)} TENANTS host ${String(t.host)}`);
    if (!Array.isArray(listed) || !listed.includes(tenant)) out.push(`DEVICE_RELEASE ${tenant}: not listed in ${String(approvalsEnv.name)} VERIFIERS[${String(deployment)}]`);
  }
  for (const host of deviceRouteHosts(vaultEnv)) {
    if (!approvalsHosts.has(host)) out.push(`route host ${host} is not a ${String(approvalsEnv.name)} TENANTS host`);
  }
  if (!isObject(keys)) out.push(`${String(approvalsEnv.name)} DEVICE_SERVER_KEYS does not parse`);
  else if (Object.keys(release).length > 0 && Object.keys(keys).length > 0) {
    for (const tenant of [...new Set([...Object.keys(release), ...Object.keys(keys)])].sort()) {
      const a = Object.hasOwn(release, tenant) ? release[tenant]?.serverKeyId : undefined;
      const b = Object.hasOwn(keys, tenant) ? keys[tenant]?.serverKeyId : undefined;
      if (a !== b) out.push(`tenant ${tenant}: DEVICE_RELEASE serverKeyId ${String(a)} differs from ${String(approvalsEnv.name)} DEVICE_SERVER_KEYS ${String(b)}`);
    }
  }
  return out.sort();
}

/**
 * The tenant behind each device route is one the bound approvals env lets
 * this vault verify for (C19, C20; D2, D21): the vault env's VERIFIER binds
 * `approvalsEnv` by name, every device route host is a `TENANTS` host there,
 * and the tenant with that host is listed in `VERIFIERS[<the binding's props
 * deployment>]`. Otherwise a signed device request on that host reaches a
 * verifier that refuses every grant for it. A vault env with a route on the
 * other env's host fails here, since that host is not a `TENANTS` host of
 * the approvals env it binds.
 */
export function verifierListsRouteTenantsProblems(vaultEnv: Json, approvalsEnv: Json): string[] {
  const out: string[] = [];
  const v = verifierBinding(vaultEnv);
  if (v?.service !== approvalsEnv.name) out.push(`VERIFIER binds ${String(v?.service)}, not ${String(approvalsEnv.name)}`);
  const deployment = v?.props?.deployment;
  const tenants = parsedVar(approvalsEnv, "TENANTS");
  const verifiers = parsedVar(approvalsEnv, "VERIFIERS");
  if (!isObject(tenants)) return [...out, `${String(approvalsEnv.name)} TENANTS does not parse`].sort();
  const entry = isObject(verifiers) && typeof deployment === "string" && Object.hasOwn(verifiers, deployment) ? verifiers[deployment] : undefined;
  const listed: unknown[] = isObject(entry) && Array.isArray(entry.tenants) ? entry.tenants : [];
  for (const host of deviceRouteHosts(vaultEnv)) {
    const tenant = Object.entries(tenants).find(([, t]) => isObject(t) && t.host === host)?.[0];
    if (tenant === undefined) out.push(`route host ${host} is not a ${String(approvalsEnv.name)} TENANTS host`);
    else if (!listed.includes(tenant)) out.push(`${String(approvalsEnv.name)} VERIFIERS[${String(deployment)}] does not list tenant ${tenant}, whose host ${host} the vault routes`);
  }
  return out.sort();
}

/**
 * Only the vault Worker's own config (`vaultFile`) binds the approvals
 * Worker's `GrantVerifierApi` (P4B-11 review note): `verifyDeviceRelease`
 * rate-limits by the `clientAddress` its caller passes, so any other binder
 * could vary it and have no limit. `approvalsNames` are the approvals
 * Worker's names from its config; `configs` is `[file, parsed config]`, and
 * every env of each is checked. `ProviderApi` and other entrypoints are not
 * this rule's concern.
 */
export function verifierBindingProblems(configs: ReadonlyArray<readonly [string, Json]>, approvalsNames: readonly string[], vaultFile: string): string[] {
  const out: string[] = [];
  for (const [file, cfg] of configs) {
    if (file === vaultFile) continue;
    const envs: Array<[string, Json]> = [["top", cfg], ...Object.entries(isObject(cfg.env) ? (cfg.env as Record<string, Json>) : {})];
    for (const [envName, env] of envs) {
      for (const s of (Array.isArray(env?.services) ? env.services : []) as Json[]) {
        if (approvalsNames.includes(s?.service) && s.entrypoint === "GrantVerifierApi") out.push(`${file} ${envName}: ${String(s.binding)} binds GrantVerifierApi of ${s.service}`);
      }
    }
  }
  return out.sort();
}

// ---------------------------------------------------------------------------
// The Connect Container (plan C1, C4, C15, C16, N2, N8; §16 R2, R3)

/** The keys the Container adds to an env: allowed in dev only (phase A), with the exact values below. */
export const CONNECT_CONTAINER_KEYS = ["containers", "durable_objects", "migrations"];
/** The committed image until phase B pastes the pushed reference (C4); wrangler refuses it at validation. */
export const CONNECT_IMAGE_PLACEHOLDER = "PASTE_CONNECT_IMAGE";
/**
 * A digest-pinned reference in the account's managed registry (N8):
 * `registry.cloudflare.com/<32 hex account id>/<repository>@sha256:<64 hex>`,
 * the repository being lower-case path components in the OCI grammar.
 */
export const CONNECT_IMAGE_REF = /^registry\.cloudflare\.com\/[0-9a-f]{32}\/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*(?:\/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*)*@sha256:[0-9a-f]{64}$/;
/** Test-only: a syntactically valid reference the bundle tests put in place of the placeholder (R3). Never a deployment value. */
export const TEST_CONNECT_IMAGE = `registry.cloudflare.com/${"0123456789abcdef".repeat(2)}/vault-connect-test@sha256:${"0123456789abcdef".repeat(4)}`;

const CONTAINER_ENTRY_KEYS = ["class_name", "images", "scheduling_policy"];
const CONNECT_BINDINGS = { bindings: [{ name: "CONNECT", class_name: "ConnectContainer" }] };
const CONNECT_MIGRATIONS = [{ tag: "v1", new_sqlite_classes: ["ConnectContainer"] }];

/** Empty when `image` is the placeholder or a digest reference (N8); else one line saying it is neither. */
export function connectImageProblems(image: unknown): string[] {
  if (image === CONNECT_IMAGE_PLACEHOLDER || (typeof image === "string" && CONNECT_IMAGE_REF.test(image))) return [];
  return [`image ${JSON.stringify(image)} is not ${CONNECT_IMAGE_PLACEHOLDER} or a registry.cloudflare.com/<account>/<repository>@sha256:<64 hex> reference`];
}

/** Order-sensitive deep equality of JSON-shaped values (key order ignored). */
function sameJson(a: unknown, b: unknown): boolean {
  if (Array.isArray(a) || Array.isArray(b)) return Array.isArray(a) && Array.isArray(b) && a.length === b.length && a.every((x, i) => sameJson(x, b[i]));
  if (isObject(a) || isObject(b)) {
    if (!isObject(a) || !isObject(b)) return false;
    const ka = Object.keys(a).sort();
    const kb = Object.keys(b).sort();
    return ka.length === kb.length && ka.every((k, i) => k === kb[i] && sameJson(a[k], b[k]));
  }
  return a === b;
}

/**
 * N2 as amended by R2: the env's Container config is exactly one
 * `containers` entry `{ class_name: "ConnectContainer", scheduling_policy:
 * "durable_object", images: { connect: { image } } }` (no `max_instances`,
 * `instance_type`, `ssh`, `authorized_keys`, `observability`, `unsafe` or
 * `name`), with `image` the placeholder or a digest reference; one Durable
 * Object binding `{ name: "CONNECT", class_name: "ConnectContainer" }` (no
 * `script_name`, C16); one migration `{ tag: "v1", new_sqlite_classes:
 * ["ConnectContainer"] }`.
 */
export function connectContainerProblems(name: string, env: Json): string[] {
  const out: string[] = [];
  const containers = env.containers;
  if (!Array.isArray(containers) || containers.length !== 1) out.push(`${name}: containers is not exactly one entry`);
  else {
    const e = containers[0];
    if (!isObject(e)) out.push(`${name}: container entry is not an object`);
    else {
      const keys = Object.keys(e).sort();
      if (keys.join() !== CONTAINER_ENTRY_KEYS.join()) out.push(`${name}: container entry has keys ${keys.join(",")}`);
      if (e.class_name !== "ConnectContainer") out.push(`${name}: container class_name is ${String(e.class_name)}, not ConnectContainer`);
      if (e.scheduling_policy !== "durable_object") out.push(`${name}: container scheduling_policy is ${String(e.scheduling_policy)}, not durable_object`);
      const images = e.images;
      if (!isObject(images) || Object.keys(images).join() !== "connect") {
        out.push(`${name}: container images are ${isObject(images) ? Object.keys(images).sort().join(",") : String(images)}, not exactly connect`);
      } else if (!isObject(images.connect) || Object.keys(images.connect).join() !== "image") {
        out.push(`${name}: container image connect has keys ${isObject(images.connect) ? Object.keys(images.connect).sort().join(",") : String(images.connect)}, not exactly image`);
      } else {
        out.push(...connectImageProblems(images.connect.image).map((p) => `${name}: ${p}`));
      }
    }
  }
  if (!sameJson(env.durable_objects, CONNECT_BINDINGS)) out.push(`${name}: durable_objects is ${JSON.stringify(env.durable_objects)}`);
  if (!sameJson(env.migrations, CONNECT_MIGRATIONS)) out.push(`${name}: migrations is ${JSON.stringify(env.migrations)}`);
  return out.sort();
}

/**
 * Not a check: the config a bundle test hands wrangler (R3). A copy of the
 * parsed `cfg` with `main` made absolute under `appDir` (wrangler resolves
 * `main` against the config file, which the test writes to a temp dir) and,
 * in every env, each image that is exactly the placeholder replaced by
 * TEST_CONNECT_IMAGE. Nothing else changes, so the real `containers` block
 * stays inside wrangler's validation.
 */
export function testBundleConfig(cfg: Json, appDir: string): Json {
  const copy: Json = structuredClone(cfg);
  copy.main = `${appDir.replace(/\/+$/, "")}/${String(cfg.main)}`;
  const envs: Json[] = [copy, ...Object.values(isObject(copy.env) ? (copy.env as Record<string, Json>) : {})];
  for (const env of envs) {
    for (const c of (Array.isArray(env.containers) ? env.containers : []) as Json[]) {
      for (const img of Object.values(isObject(c?.images) ? (c.images as Record<string, Json>) : {})) {
        if (isObject(img) && img.image === CONNECT_IMAGE_PLACEHOLDER) img.image = TEST_CONNECT_IMAGE;
      }
    }
  }
  return copy;
}

/**
 * Keys that repeat within one object of a JSONC text (comments dropped, as
 * the JSONC reader does), as `<key> repeats at <path>` (`the top level` for
 * the root), sorted; `["unparseable"]` when the text is not JSONC. JSON.parse
 * keeps the last of two equal keys while another reader may keep the first,
 * so a repeat would let the parsed view the config tests inspect differ from
 * what is deployed. Keys inside string values (a JSON-string var) are data,
 * not keys of this text.
 */
export function duplicateKeyProblems(src: string): string[] {
  let s = "";
  for (let i = 0, inStr = false; i < src.length; ) {
    const c = src[i]!;
    if (inStr) {
      s += c;
      if (c === "\\") {
        s += src[i + 1] ?? "";
        i += 2;
        continue;
      }
      if (c === '"') inStr = false;
      i++;
    } else if (c === '"') {
      inStr = true;
      s += c;
      i++;
    } else if (c === "/" && src[i + 1] === "/") {
      while (i < src.length && src[i] !== "\n") i++;
    } else if (c === "/" && src[i + 1] === "*") {
      const end = src.indexOf("*/", i + 2);
      if (end === -1) return ["unparseable"];
      i = end + 2;
    } else {
      s += c;
      i++;
    }
  }
  const out: string[] = [];
  let p = 0;
  const ws = (): void => {
    while (p < s.length && /\s/.test(s[p]!)) p++;
  };
  const fail = (): never => {
    throw new Error("unparseable");
  };
  const str = (): string => {
    const start = p;
    if (s[p] !== '"') fail();
    p++;
    while (p < s.length && s[p] !== '"') p += s[p] === "\\" ? 2 : 1;
    if (p >= s.length) fail();
    p++;
    return JSON.parse(s.slice(start, p)) as string;
  };
  const value = (path: string): void => {
    ws();
    const c = s[p];
    if (c === "{") {
      p++;
      const seen = new Set<string>();
      ws();
      if (s[p] === "}") {
        p++;
        return;
      }
      for (;;) {
        ws();
        const k = str();
        if (seen.has(k)) out.push(`${k} repeats at ${path === "" ? "the top level" : path}`);
        seen.add(k);
        ws();
        if (s[p++] !== ":") fail();
        value(path === "" ? k : `${path}.${k}`);
        ws();
        if (s[p] === ",") p++;
        else if (s[p] === "}") {
          p++;
          return;
        } else fail();
      }
    } else if (c === "[") {
      p++;
      ws();
      if (s[p] === "]") {
        p++;
        return;
      }
      for (let n = 0; ; n++) {
        value(`${path}[${n}]`);
        ws();
        if (s[p] === ",") p++;
        else if (s[p] === "]") {
          p++;
          return;
        } else fail();
      }
    } else if (c === '"') str();
    else {
      const m = /^(?:true|false|null|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)/.exec(s.slice(p));
      if (m === null) fail();
      p += m![0].length;
    }
  };
  try {
    value("");
    ws();
    if (p !== s.length) fail();
  } catch {
    return ["unparseable"];
  }
  return out.sort();
}
