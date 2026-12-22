// SPDX-License-Identifier: BUSL-1.1
//! The RFC 9421 profile of PROTOCOL.md §9 (plan Q12 and §13): one label, four components, five parameters
//! in a fixed order, `ecdsa-p256-sha256`, and RFC 9530 `Content-Digest`. The signer and the verifier build
//! the signature base with the same function, [`signature_base`].
//!
//! The verifier is strict: `Signature-Input` must be byte for byte the client's serialisation and
//! `Signature` must be canonical base64 of a low-S `r ‖ s`. It never panics: every malformed input is one of
//! the [`VerifyError`] codes.

use std::borrow::Cow;
use std::collections::{BTreeSet, HashSet};
use std::fmt;
use std::net::Ipv6Addr;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use p256::ecdsa::signature::Verifier as _;
use p256::ecdsa::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};

use crate::{Clock, DeviceKey, KeyError, Rng, device_id};

/// `|now − created|` must not exceed this many seconds (PROTOCOL.md §9.3 step 5).
pub const WINDOW_SECONDS: u64 = 60;

/// The nine exact request targets of PROTOCOL.md §13.1, which are also the only `@path` values.
pub const TARGETS: [&str; 9] = [
    "/device/v1/hello",
    "/device/v1/enrol",
    "/device/v1/enrol/status",
    "/device/v1/approvals",
    "/device/v1/approvals/get",
    "/device/v1/approvals/cancel",
    "/device/v1/release",
    "/device/v1/approvals/sign",
    "/device/v1/sign",
];

const METHOD: &str = "POST";
const COMPONENTS: &str = "(\"@method\" \"@authority\" \"@path\" \"content-digest\")";
const ALG: &str = "ecdsa-p256-sha256";
const TAG: &str = "papers-please-device-v1";
const NONCE_BYTES: usize = 16;

/// `sha-256=:<base64(SHA-256(body))>:` (RFC 9530), over the exact bytes sent.
pub fn content_digest(body: &[u8]) -> String {
    format!("sha-256=:{}:", STANDARD.encode(Sha256::digest(body)))
}

/// The `Signature-Input` value after `pp=` (PROTOCOL.md §9.1).
pub fn signature_params(created: u64, nonce: &str, keyid: &str) -> String {
    format!(
        "{COMPONENTS};created={created};nonce=\"{nonce}\";keyid=\"{keyid}\";alg=\"{ALG}\";tag=\"{TAG}\""
    )
}

/// The RFC 9421 §2.5 signature base of PROTOCOL.md §9.2: five lines joined by LF, no trailing LF.
/// `params` is the `Signature-Input` value after `pp=`, exactly as sent or received.
pub fn signature_base(
    method: &str,
    authority: &str,
    path: &str,
    content_digest: &str,
    params: &str,
) -> String {
    format!(
        "\"@method\": {method}\n\"@authority\": {authority}\n\"@path\": {path}\n\"content-digest\": {content_digest}\n\"@signature-params\": {params}"
    )
}

/// The three headers the client sends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedHeaders {
    /// `Content-Digest`.
    pub content_digest: String,
    /// `Signature-Input`, starting `pp=`.
    pub signature_input: String,
    /// `Signature`, `pp=:<base64>:`.
    pub signature: String,
}

/// Signs one `DeviceApi` request (PROTOCOL.md §9.1). `created` comes from `clock`, the 16-byte nonce from
/// `rng`. Refuses ([`KeyError::InvalidRequest`]) a method other than `POST`, a path other than the nine
/// targets, and an authority that is not lower-case `host[:port]` without `:443`.
pub fn sign_request(
    key: &dyn DeviceKey,
    clock: &dyn Clock,
    rng: &dyn Rng,
    method: &str,
    authority: &str,
    path: &str,
    body: &[u8],
) -> Result<SignedHeaders, KeyError> {
    if method != METHOD || !TARGETS.contains(&path) || !is_canonical_authority(authority) {
        return Err(KeyError::InvalidRequest);
    }
    let mut nonce = [0u8; NONCE_BYTES];
    rng.fill(&mut nonce)?;
    let nonce = URL_SAFE_NO_PAD.encode(nonce);
    let created = clock.now_unix();
    // The key's id must be the id of its own public key (Q4): a key that breaks the trait contract must
    // not put an arbitrary string (or a parameter injection) into Signature-Input.
    let keyid = key.device_id();
    if device_id(&key.public_key()).ok().as_deref() != Some(keyid.as_str()) {
        return Err(KeyError::Sign);
    }
    let digest = content_digest(body);
    let params = signature_params(created, &nonce, &keyid);
    let base = signature_base(method, authority, path, &digest, &params);
    let sig = key.sign(base.as_bytes())?;
    let signature = format!("pp=:{}:", STANDARD.encode(sig));
    // The verifier's own shape, range and low-S check: a key that skips normalisation (or returns DER
    // or garbage) fails here instead of on the server half of the time.
    if parse_signature(&signature).is_none() {
        return Err(KeyError::Sign);
    }
    Ok(SignedHeaders {
        content_digest: digest,
        signature_input: format!("pp={params}"),
        signature,
    })
}

/// `host` or `host:port` (PROTOCOL.md §9.2). `host` is a lower-case DNS name (labels of 1–63 characters
/// of `[a-z0-9-]`, not starting or ending with `-`, no empty label, no trailing dot, at most 253 characters;
/// dotted IPv4 fits this) or a bracketed IPv6 literal in its canonical RFC 5952 form. `port` is 1–65535
/// without leading zeros and never 443 (omitted for https) or 80 (not used).
pub(crate) fn is_canonical_authority(a: &str) -> bool {
    let (host_ok, port) = if let Some(rest) = a.strip_prefix('[') {
        let Some((inner, after)) = rest.split_once(']') else {
            return false;
        };
        let ip_ok = inner
            .parse::<Ipv6Addr>()
            .is_ok_and(|ip| ip.to_string() == inner);
        let port = match after {
            "" => None,
            p => match p.strip_prefix(':') {
                Some(p) => Some(p),
                None => return false,
            },
        };
        (ip_ok, port)
    } else {
        let (h, p) = match a.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (a, None),
        };
        (is_dns_name(h), p)
    };
    let port_ok = match port {
        None => true,
        Some(p) => {
            !p.is_empty()
                && p.len() <= 5
                && p.bytes().all(|b| b.is_ascii_digit())
                && !p.starts_with('0')
                && p.parse::<u32>()
                    .is_ok_and(|n| n <= 65_535 && n != 443 && n != 80)
        }
    };
    host_ok && port_ok
}

fn is_dns_name(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 253
        && h.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

/// A request as the server received it. `headers` holds every header line (name, value); names are matched
/// case-insensitively and repeated lines are joined with `", "` (RFC 9110 §5.3), so a header sent twice is
/// refused by the exact-match checks.
#[derive(Debug, Clone, Copy)]
pub struct ReceivedRequest<'a> {
    /// The request method.
    pub method: &'a str,
    /// The configured authority this server serves (lower-case host, `:port` unless 443), never the
    /// request's `Host` header: taking it from the request would let a request signed for tenant A be
    /// replayed to tenant B with `Host: A`. A non-canonical value is refused (`bad_signature`).
    pub authority: &'a str,
    /// The raw request target without the query.
    pub path: &'a str,
    /// The query string, `None` when the target has no `?` at all (`Some("")` for a bare `?`).
    pub query: Option<&'a str>,
    /// Header lines.
    pub headers: &'a [(&'a str, &'a str)],
    /// The exact body bytes received.
    pub body: &'a [u8],
}

/// The `keyid` of a request that verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedKeyId(String);

impl VerifiedKeyId {
    /// The device id.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Why a request was refused (PROTOCOL.md §9.3; `NotFound` is the §13.1 target check that runs first).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyError {
    /// Step 0: the target is not one of the nine (HTTP 404 before verification).
    NotFound,
    /// Step 1.
    MethodNotAllowed,
    /// Step 2.
    QueryNotAllowed,
    /// Step 3.
    MissingHeader,
    /// Step 4.
    BadSignatureInput,
    /// Step 5.
    Stale,
    /// Step 6.
    UnknownKey,
    /// Step 7.
    BadContentDigest,
    /// Step 8.
    BadSignature,
    /// Step 9.
    ReplayedNonce,
}

impl VerifyError {
    /// The wire error code.
    pub fn code(self) -> &'static str {
        match self {
            VerifyError::NotFound => "not_found",
            VerifyError::MethodNotAllowed => "method_not_allowed",
            VerifyError::QueryNotAllowed => "query_not_allowed",
            VerifyError::MissingHeader => "missing_header",
            VerifyError::BadSignatureInput => "bad_signature_input",
            VerifyError::Stale => "stale",
            VerifyError::UnknownKey => "unknown_key",
            VerifyError::BadContentDigest => "bad_content_digest",
            VerifyError::BadSignature => "bad_signature",
            VerifyError::ReplayedNonce => "replayed_nonce",
        }
    }

    /// The PROTOCOL.md §9.3 check number (0 for the §13.1 target check).
    pub fn step(self) -> u8 {
        match self {
            VerifyError::NotFound => 0,
            VerifyError::MethodNotAllowed => 1,
            VerifyError::QueryNotAllowed => 2,
            VerifyError::MissingHeader => 3,
            VerifyError::BadSignatureInput => 4,
            VerifyError::Stale => 5,
            VerifyError::UnknownKey => 6,
            VerifyError::BadContentDigest => 7,
            VerifyError::BadSignature => 8,
            VerifyError::ReplayedNonce => 9,
        }
    }
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for VerifyError {}

/// Verifies a received request (PROTOCOL.md §9.3, in order; the first failure is the result).
///
/// - `lookup(keyid)` returns the enrolled public key for `keyid` (for `enrol`, the body's `publicKey`). The
///   key must also hash to `keyid` (Q4), else `unknown_key`.
/// - `now` is integer Unix seconds; `window` is the allowed `|now − created|` ([`WINDOW_SECONDS`]).
/// - `seen_nonce(keyid, nonce, retain_until)` is called only after the signature verifies. It returns
///   `true` when `(keyid, nonce)` is already recorded (a replay); otherwise it records the pair until
///   `now > retain_until` (`retain_until = created + window`) and returns `false`. [`NonceStore::seen`] does
///   exactly this.
pub fn verify_request<L, S>(
    lookup: L,
    now: u64,
    window: u64,
    req: &ReceivedRequest<'_>,
    mut seen_nonce: S,
) -> Result<VerifiedKeyId, VerifyError>
where
    L: Fn(&str) -> Option<[u8; 65]>,
    S: FnMut(&str, &str, u64) -> bool,
{
    // 0. Exact target (§13.1): anything else is 404 before verification.
    if !TARGETS.contains(&req.path) {
        return Err(VerifyError::NotFound);
    }
    // 1, 2.
    if req.method != METHOD {
        return Err(VerifyError::MethodNotAllowed);
    }
    if req.query.is_some() {
        return Err(VerifyError::QueryNotAllowed);
    }
    // 3.
    let (Some(digest_h), Some(input_h), Some(sig_h)) = (
        header(req.headers, "content-digest"),
        header(req.headers, "signature-input"),
        header(req.headers, "signature"),
    ) else {
        return Err(VerifyError::MissingHeader);
    };
    // The configured authority must be canonical (PROTOCOL.md §9.2); anything else is a misconfiguration
    // and fails closed before any further parsing.
    if !is_canonical_authority(req.authority) {
        return Err(VerifyError::BadSignature);
    }
    // 4.
    let parsed = parse_signature_input(&input_h).ok_or(VerifyError::BadSignatureInput)?;
    // 5.
    if now.abs_diff(parsed.created) > window {
        return Err(VerifyError::Stale);
    }
    // 6.
    let public = lookup(parsed.keyid).ok_or(VerifyError::UnknownKey)?;
    match device_id(&public) {
        Ok(id) if id == parsed.keyid => {}
        _ => return Err(VerifyError::UnknownKey),
    }
    // 7.
    if *digest_h != content_digest(req.body) {
        return Err(VerifyError::BadContentDigest);
    }
    // 8.
    let sig = parse_signature(&sig_h).ok_or(VerifyError::BadSignature)?;
    let vk = VerifyingKey::from_sec1_bytes(&public).map_err(|_| VerifyError::BadSignature)?;
    let base = signature_base(
        req.method,
        req.authority,
        req.path,
        &digest_h,
        parsed.params,
    );
    vk.verify(base.as_bytes(), &sig)
        .map_err(|_| VerifyError::BadSignature)?;
    // 9.
    if seen_nonce(
        parsed.keyid,
        parsed.nonce,
        parsed.created.saturating_add(window),
    ) {
        return Err(VerifyError::ReplayedNonce);
    }
    Ok(VerifiedKeyId(parsed.keyid.to_string()))
}

/// Every line named `name` (ASCII case-insensitive), joined with `", "`; `None` when there is none.
fn header<'a>(headers: &[(&str, &'a str)], name: &str) -> Option<Cow<'a, str>> {
    let mut values = headers
        .iter()
        .filter(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v)| *v);
    let first = values.next()?;
    let mut joined: Option<String> = None;
    for v in values {
        let s = joined.get_or_insert_with(|| first.to_string());
        s.push_str(", ");
        s.push_str(v);
    }
    Some(joined.map_or(Cow::Borrowed(first), Cow::Owned))
}

struct ParsedInput<'a> {
    params: &'a str,
    created: u64,
    nonce: &'a str,
    keyid: &'a str,
}

/// Matches PROTOCOL.md §9.3 step 4 exactly:
/// `^pp=\("@method" "@authority" "@path" "content-digest"\);created=(0|[1-9][0-9]{0,14});nonce="([A-Za-z0-9_-]{21}[AQgw])";keyid="(ppd_[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048])";alg="ecdsa-p256-sha256";tag="papers-please-device-v1"$`
fn parse_signature_input(v: &str) -> Option<ParsedInput<'_>> {
    let params = v.strip_prefix("pp=")?;
    let rest = params.strip_prefix(COMPONENTS)?.strip_prefix(";created=")?;
    let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
    let (created_s, rest) = rest.split_at(digits);
    if created_s.is_empty()
        || created_s.len() > 15
        || (created_s.len() > 1 && created_s.starts_with('0'))
    {
        return None;
    }
    let created: u64 = created_s.parse().ok()?;
    let rest = rest.strip_prefix(";nonce=\"")?;
    let (nonce, rest) = take_b64url(rest, 21, b"AQgw")?;
    let keyid_and_rest = rest.strip_prefix("\";keyid=\"")?;
    let (_, rest) = take_b64url(
        keyid_and_rest.strip_prefix("ppd_")?,
        42,
        b"AEIMQUYcgkosw048",
    )?;
    let tail = format!("\";alg=\"{ALG}\";tag=\"{TAG}\"");
    if rest != tail {
        return None;
    }
    Some(ParsedInput {
        params,
        created,
        nonce,
        keyid: keyid_and_rest.get(..keyid_and_rest.len() - rest.len())?,
    })
}

/// `[A-Za-z0-9_-]{n}[last]` at the start of `s`.
fn take_b64url<'a>(s: &'a str, n: usize, last: &[u8]) -> Option<(&'a str, &'a str)> {
    let b = s.as_bytes();
    if b.len() <= n {
        return None;
    }
    let body_ok = b[..n]
        .iter()
        .all(|c| c.is_ascii_alphanumeric() || *c == b'_' || *c == b'-');
    if !body_ok || !last.contains(&b[n]) {
        return None;
    }
    Some((s.get(..=n)?, s.get(n + 1..)?))
}

/// `^pp=:([A-Za-z0-9+/]{85}[AQgw]==):$`, then `0 < r < n` and `0 < s ≤ (n − 1)/2`.
fn parse_signature(v: &str) -> Option<Signature> {
    let b64 = v.strip_prefix("pp=:")?.strip_suffix(':')?;
    let b = b64.as_bytes();
    if b.len() != 88 {
        return None;
    }
    let body_ok = b[..85]
        .iter()
        .all(|c| c.is_ascii_alphanumeric() || *c == b'+' || *c == b'/');
    if !body_ok || !b"AQgw".contains(&b[85]) || &b[86..] != b"==" {
        return None;
    }
    let raw = STANDARD.decode(b).ok()?;
    low_s_signature(&raw)
}

/// `raw` as a request signature: 64 bytes `r ‖ s` with `0 < r < n` and `0 < s ≤ (n − 1)/2`.
///
/// - `from_slice` refuses a wrong length and r or s equal to 0 or ≥ n.
/// - High S is refused: normalising must not change it.
///
/// Only for request signatures (§9.3). The server's release signature accepts both S forms on
/// purpose and must not use this.
pub(crate) fn low_s_signature(raw: &[u8]) -> Option<Signature> {
    let sig = Signature::from_slice(raw).ok()?;
    (sig.normalize_s() == sig).then_some(sig)
}

/// The default [`NonceStore`] limit: 100 000 pairs (a few MB), far above any fake or test traffic.
pub const NONCE_STORE_LIMIT: usize = 100_000;

/// An in-memory `(keyid, nonce)` record for the fakes and tests (PROTOCOL.md §9.3 step 9).
///
/// - A pair is kept while `max_now ≤ retain_until`, where `max_now` is the largest `now` the store has
///   seen (a high-water mark). A new pair with `retain_until < max_now` is refused as seen, because it
///   may have been recorded and purged already; so a clock stepping backwards never lets a replay through.
/// - Expired pairs are purged in expiry order (O(log n) each), not by a full scan.
/// - The store holds at most `limit` pairs. When it is full, a new pair is refused as if seen (fail
///   closed) and not recorded. On `enrol` anyone can produce verifying signatures with fresh keys, so a
///   real server must also rate-limit before step 9.
#[derive(Debug)]
pub struct NonceStore {
    pairs: HashSet<(String, String)>,
    by_expiry: BTreeSet<(u64, String, String)>,
    max_now: u64,
    limit: usize,
}

impl Default for NonceStore {
    fn default() -> Self {
        Self::with_limit(NONCE_STORE_LIMIT)
    }
}

impl NonceStore {
    /// An empty store with the default limit ([`NONCE_STORE_LIMIT`]).
    pub fn new() -> Self {
        Self::default()
    }

    /// An empty store holding at most `limit` pairs.
    pub fn with_limit(limit: usize) -> Self {
        NonceStore {
            pairs: HashSet::new(),
            by_expiry: BTreeSet::new(),
            max_now: 0,
            limit,
        }
    }

    /// The most pairs this store holds.
    pub fn limit(&self) -> usize {
        self.limit
    }

    /// Raises the high-water mark to `now`, purges pairs with `max_now > retain_until`, then returns `true`
    /// if `(keyid, nonce)` is recorded, its `retain_until` is below the high-water mark, or the store is
    /// full; otherwise records the pair until `retain_until` and returns `false`.
    pub fn seen(&mut self, now: u64, keyid: &str, nonce: &str, retain_until: u64) -> bool {
        self.max_now = self.max_now.max(now);
        while let Some(first) = self.by_expiry.first() {
            if first.0 >= self.max_now {
                break;
            }
            if let Some((_, k, n)) = self.by_expiry.pop_first() {
                self.pairs.remove(&(k, n));
            }
        }
        let pair = (keyid.to_string(), nonce.to_string());
        // A pair whose window ended before the high-water mark may already have been purged, so the store
        // cannot tell whether it is new: refuse it (only reachable when the clock has stepped back).
        if retain_until < self.max_now
            || self.pairs.contains(&pair)
            || self.pairs.len() >= self.limit
        {
            return true;
        }
        self.by_expiry
            .insert((retain_until, pair.0.clone(), pair.1.clone()));
        self.pairs.insert(pair);
        false
    }

    /// Whether `(keyid, nonce)` is currently recorded (no purge).
    pub fn contains(&self, keyid: &str, nonce: &str) -> bool {
        self.pairs.contains(&(keyid.to_string(), nonce.to_string()))
    }

    /// The number of recorded pairs.
    pub fn len(&self) -> usize {
        self.pairs.len()
    }

    /// Whether nothing is recorded.
    pub fn is_empty(&self) -> bool {
        self.pairs.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::SigningKey;
    use p256::ecdsa::signature::Signer as _;

    /// The P-256 group order n, big-endian.
    const N: [u8; 32] = [
        0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63,
        0x25, 0x51,
    ];

    /// `n − s` for the 32-byte big-endian `s` of `r ‖ s`.
    fn negate_s(sig: &[u8; 64]) -> [u8; 64] {
        let mut out = *sig;
        let mut borrow = 0i16;
        for i in (0..32).rev() {
            let d = i16::from(N[i]) - i16::from(sig[32 + i]) - borrow;
            borrow = i16::from(d < 0);
            out[32 + i] = u8::try_from(d.rem_euclid(256)).expect("byte");
        }
        out
    }

    #[test]
    fn low_s_signature_accepts_only_an_in_range_low_s_r_s_pair() {
        let sk = SigningKey::from_slice(&[7; 32]).expect("scalar");
        let sig: Signature = sk.sign(b"low-s");
        let low: [u8; 64] = sig.normalize_s().to_bytes().into();

        assert_eq!(low_s_signature(&low), Some(sig.normalize_s()));
        assert_eq!(low_s_signature(&negate_s(&low)), None, "high-S twin");

        let mut r_zero = low;
        r_zero[..32].fill(0);
        assert_eq!(low_s_signature(&r_zero), None, "r = 0");

        let mut s_is_n = low;
        s_is_n[32..].copy_from_slice(&N);
        assert_eq!(low_s_signature(&s_is_n), None, "s = n");
        let mut s_max = low;
        s_max[32..].fill(0xff);
        assert_eq!(low_s_signature(&s_max), None, "s > n");

        assert_eq!(low_s_signature(&low[..63]), None, "63 bytes");
    }
}
