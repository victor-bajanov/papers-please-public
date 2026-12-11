// SPDX-License-Identifier: Apache-2.0
/**
 * Environment-variable names of the `pp` child (clients/pp/PROTOCOL.md §4,
 * §14.1): the name grammar, the allow-list copied into every child, and the
 * names that can change what the command loads or where it connects (best
 * effort; the shown `passed variables` fact is the real control). The port of
 * `pp-core/src/childenv.rs`; vectors: child-env.json.
 */

/** Copied from pp's environment into the child when set, with every `LC_*` (`^LC_[A-Z]+$`). */
export const ALLOW_LISTED_ENV = Object.freeze(["HOME", "USER", "LOGNAME", "SHELL", "TERM", "LANG", "TZ", "TMPDIR"] as const);

/** Refused by exact name: code loading, then traffic redirection. */
export const REFUSED_ENV_EXACT = Object.freeze([
  "GCONV_PATH",
  "GLIBC_TUNABLES",
  "NODE_OPTIONS",
  "NODE_PATH",
  "RUBYOPT",
  "RUBYLIB",
  "PERL5OPT",
  "PERL5LIB",
  "PERLLIB",
  "BASH_ENV",
  "ENV",
  "SHELLOPTS",
  "BASHOPTS",
  "PS4",
  "PROMPT_COMMAND",
  "ZDOTDIR",
  "JAVA_TOOL_OPTIONS",
  "_JAVA_OPTIONS",
  "JDK_JAVA_OPTIONS",
  "CLASSPATH",
  "HTTPS_PROXY",
  "HTTP_PROXY",
  "ALL_PROXY",
  "NO_PROXY",
  "https_proxy",
  "http_proxy",
  "all_proxy",
  "no_proxy",
  "SSL_CERT_FILE",
  "SSL_CERT_DIR",
  "NODE_EXTRA_CA_CERTS",
  "REQUESTS_CA_BUNDLE",
  "CURL_CA_BUNDLE",
  "EDITOR",
  "VISUAL",
  "PAGER",
  "XDG_CONFIG_HOME",
  "TERMINFO",
] as const);

/** Refused by prefix (`LD_*`, …). A prefix matches only whole: `LDFLAGS` is not `LD_`. */
export const REFUSED_ENV_PREFIXES = Object.freeze([
  "LD_",
  "DYLD_",
  "MALLOC_",
  "NPM_CONFIG_",
  "npm_config_",
  "PYTHON",
  "LUA_INIT",
  "LUA_PATH",
  "LUA_CPATH",
  "GIT_",
  "PP_",
] as const);

/** The longest variable name, in bytes (PROTOCOL.md §3). */
export const ENV_NAME_MAX = 128;

const NAME = /^[A-Za-z_][A-Za-z0-9_]*$/;
const LC = /^LC_[A-Z]+$/;

/** `[A-Za-z_][A-Za-z0-9_]*`, 1 to 128 bytes (PROTOCOL.md §4.1). */
export function isEnvName(s: string): boolean {
  return typeof s === "string" && s.length <= ENV_NAME_MAX && NAME.test(s);
}

/** On the allow-list (`ALLOW_LISTED_ENV` or `LC_*`). Not `PATH`, which pp always sets itself. */
export function isAllowListedEnvName(s: string): boolean {
  return typeof s === "string" && ((ALLOW_LISTED_ENV as readonly string[]).includes(s) || LC.test(s));
}

/** Can change what the command loads or where it connects (`REFUSED_ENV_EXACT`, `REFUSED_ENV_PREFIXES`). */
export function isRefusedEnvName(s: string): boolean {
  return typeof s === "string" && ((REFUSED_ENV_EXACT as readonly string[]).includes(s) || REFUSED_ENV_PREFIXES.some((p) => s.startsWith(p)));
}
