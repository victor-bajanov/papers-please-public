// SPDX-License-Identifier: Apache-2.0
/**
 * The host rule of the vault release contract (design §5.10, plan Q33),
 * shared so a consumer re-checks locators exactly as the vault Worker does.
 * WHATWG `URL` only; no dependency.
 */
import type { Locator } from "./vault.js";

const MAX_HOST = 253;
const MAX_LABEL = 63;
/** Letters, digits, hyphen and underscore. Every other character `URL` lets through (`*`, `!`, `~`, …) is refused. */
const LABEL = /^[a-z0-9_-]+$/;
const ASCII = /^[\x00-\x7f]*$/;
const IPV4 = /^\d+\.\d+\.\d+\.\d+$/;
/** In a non-ASCII raw label, any ASCII character outside letters, digits, `_` and `-`. */
const ASCII_OUTSIDE_LABEL = /[\x00-\x2c\x2e-\x2f\x3a-\x40\x5b-\x5e\x60\x7b-\x7f]/;
/** Controls, format and default-ignorable characters (ZWSP, soft hyphen, ZWJ, ZWNJ, WJ, BOM, variation selectors, CGJ, …), which IDNA drops or maps. */
const CONTROL_OR_FORMAT = /[\p{Cc}\p{Cf}\p{Default_Ignorable_Code_Point}]/u;

/**
 * The normalised form of a bare host name, or `null` if it is not one.
 *
 * Lower-cases and converts IDN labels to punycode; strips one trailing dot.
 * Trims nothing. A label with non-ASCII text may only be converted to
 * punycode: it is refused if it holds ASCII outside `[A-Za-z0-9_-]`, a
 * control or format character, or reads `xn--` after NFKC. Refuses empty strings, wildcards, ports, userinfo, paths,
 * queries, fragments, IP literals, anything `new URL("https://" + raw)`
 * rejects or changes beyond case and IDNA-to-punycode, a host over 253
 * characters and a label outside 1..63.
 */
export function normaliseHost(raw: string): string | null {
  if (typeof raw !== "string" || raw === "") return null;
  let url: URL;
  try {
    url = new URL(`https://${raw}`);
  } catch {
    return null;
  }
  if (
    url.username !== "" ||
    url.password !== "" ||
    url.port !== "" ||
    url.pathname !== "/" ||
    url.search !== "" ||
    url.hash !== "" ||
    url.href !== `https://${url.host}/`
  ) {
    return null;
  }
  const parsed = url.hostname;
  if (parsed.startsWith("[") || IPV4.test(parsed)) return null;

  // The parser may only lower-case ASCII labels and punycode non-ASCII ones;
  // any other change (stripped whitespace, mapped dots, decoded escapes) refuses.
  const rawLabels = raw.split(".");
  const outLabels = parsed.split(".");
  if (rawLabels.length !== outLabels.length) return null;
  for (let i = 0; i < rawLabels.length; i++) {
    const r = rawLabels[i]!;
    const o = outLabels[i]!;
    if (ASCII.test(r)) {
      if (r.toLowerCase() !== o) return null;
    } else if (
      ASCII_OUTSIDE_LABEL.test(r) ||
      CONTROL_OR_FORMAT.test(r) ||
      r.normalize("NFKC").toLowerCase().startsWith("xn--") ||
      !o.startsWith("xn--")
    ) {
      // A non-ASCII label may only become punycode: no stripped or decoded
      // ASCII, no dropped invisible characters, no width-mapped "xn--".
      return null;
    }
  }

  const host = parsed.endsWith(".") ? parsed.slice(0, -1) : parsed;
  if (host.length === 0 || host.length > MAX_HOST) return null;
  for (const label of host.split(".")) {
    if (label.length === 0 || label.length > MAX_LABEL || !LABEL.test(label)) return null;
  }
  return host;
}

/**
 * Whether `host` is covered by any of `locators` (Q33). `exact` matches only
 * the same normalised host; `subdomains` matches the host itself and any host
 * ending in `"." + locator host`. An empty list, an invalid host, an invalid
 * locator host, a `subdomains` locator on a single label or an unknown match
 * kind never matches.
 */
export function locatorMatches(locators: readonly Locator[], host: string): boolean {
  if (!Array.isArray(locators)) return false;
  const h = normaliseHost(host);
  if (h === null) return false;
  for (const locator of locators) {
    if (typeof locator !== "object" || locator === null) continue;
    const l = normaliseHost(locator.host);
    if (l === null) continue;
    if (matchesNormalised({ host: l, match: locator.match }, h)) return true;
  }
  return false;
}

/** The shape of `normaliseHost`'s output: lower-case labels of 1..63 `[a-z0-9_-]`, no empty or trailing label. */
const NORMALISED = /^[a-z0-9_-]{1,63}(?:\.[a-z0-9_-]{1,63})*$/;
const isNormalisedShape = (s: unknown): s is string => typeof s === "string" && s.length <= MAX_HOST && NORMALISED.test(s);

/**
 * The match rule of `locatorMatches` for a locator host and a host `h`.
 *
 * **Both arguments must already be normalised with `normaliseHost`.** This
 * function does no normalisation itself (no lower-casing, no IDNA, no
 * trailing-dot stripping, no URL parsing), so a caller that checks many
 * locators parses each host once. Passing a raw string is a bug: suffix
 * matching on an unparsed `"evil.net/x.example.com"` would be wrong. As a
 * cheap guard (one regex, no second parse) either argument that is not
 * shaped like `normaliseHost` output (upper case, an empty or trailing
 * label, a character outside `[a-z0-9_-.]`, a label over 63 or a host over
 * 253 characters) never matches. The guard does not prove the string was
 * normalised (it cannot see IDNA or IP-literal rules); use `locatorMatches`
 * for raw input.
 *
 * `exact` is plain equality; `subdomains` matches `h` equal to the locator
 * host or ending in `"." + locator host`. A single-label `subdomains`
 * locator (`com`) would cover a whole TLD, so it never matches (there is no
 * public-suffix list, no dependency). An unknown match kind never matches.
 */
export function matchesNormalised(locator: Locator, h: string): boolean {
  const l = locator.host;
  if (!isNormalisedShape(l) || !isNormalisedShape(h)) return false;
  if (locator.match === "exact") return h === l;
  if (locator.match === "subdomains") return l.includes(".") && (h === l || h.endsWith(`.${l}`));
  return false;
}
