// SPDX-License-Identifier: BUSL-1.1
//! Is a byte string a valid uncompressed P-256 point (PROTOCOL.md §5)?
//!
//! pp-core has no elliptic-curve dependency (plan Q2), and the binding must refuse a
//! `recipientKey` that is not a point (§6.1), so this checks `0x04 ‖ X ‖ Y` with `X, Y < p` and
//! `Y² = X³ − 3X + b (mod p)` with a few lines of 256-bit arithmetic. The inputs are public keys,
//! so nothing here needs to be constant time. Checked against `device-id.json`.

type U256 = [u64; 4]; // little-endian limbs

const P: U256 = [
    0xffff_ffff_ffff_ffff,
    0x0000_0000_ffff_ffff,
    0x0000_0000_0000_0000,
    0xffff_ffff_0000_0001,
];
const B: U256 = [
    0x3bce_3c3e_27d2_604b,
    0x651d_06b0_cc53_b0f6,
    0xb3eb_bd55_7698_86bc,
    0x5ac6_35d8_aa3a_93e7,
];

fn from_be(bytes: &[u8]) -> Option<U256> {
    if bytes.len() != 32 {
        return None;
    }
    let mut out = [0u64; 4];
    for (i, chunk) in bytes.chunks_exact(8).enumerate() {
        let mut limb = [0u8; 8];
        limb.copy_from_slice(chunk);
        out[3 - i] = u64::from_be_bytes(limb);
    }
    Some(out)
}

fn less_than(a: &U256, b: &U256) -> bool {
    for i in (0..4).rev() {
        if a[i] != b[i] {
            return a[i] < b[i];
        }
    }
    false
}

/// `a + b`, with the carry out.
fn add(a: &U256, b: &U256) -> (U256, bool) {
    let mut out = [0u64; 4];
    let mut carry = false;
    for i in 0..4 {
        let (s1, c1) = a[i].overflowing_add(b[i]);
        let (s2, c2) = s1.overflowing_add(u64::from(carry));
        out[i] = s2;
        carry = c1 || c2;
    }
    (out, carry)
}

/// `a − b` (wrapping).
fn sub(a: &U256, b: &U256) -> U256 {
    let mut out = [0u64; 4];
    let mut borrow = false;
    for i in 0..4 {
        let (d1, b1) = a[i].overflowing_sub(b[i]);
        let (d2, b2) = d1.overflowing_sub(u64::from(borrow));
        out[i] = d2;
        borrow = b1 || b2;
    }
    out
}

/// `(a + b) mod p` for `a, b < p`.
fn add_mod(a: &U256, b: &U256) -> U256 {
    let (s, carry) = add(a, b);
    if carry || !less_than(&s, &P) {
        sub(&s, &P)
    } else {
        s
    }
}

/// `(a − b) mod p` for `a, b < p`.
fn sub_mod(a: &U256, b: &U256) -> U256 {
    if less_than(a, b) {
        sub(&add(a, &P).0, b) // a + p − b < p, and the wrapped add is undone by the sub
    } else {
        sub(a, b)
    }
}

/// `(a · b) mod p` for `a, b < p`, by double-and-add over the bits of `b`.
fn mul_mod(a: &U256, b: &U256) -> U256 {
    let mut acc = [0u64; 4];
    for i in (0..256).rev() {
        acc = add_mod(&acc, &acc);
        if (b[i / 64] >> (i % 64)) & 1 == 1 {
            acc = add_mod(&acc, a);
        }
    }
    acc
}

/// True for a 65-byte SEC1 uncompressed point on P-256 with both coordinates below `p`.
pub fn is_valid_p256_point(point: &[u8]) -> bool {
    if point.len() != 65 || point[0] != 0x04 {
        return false;
    }
    let (Some(x), Some(y)) = (from_be(&point[1..33]), from_be(&point[33..65])) else {
        return false;
    };
    if !less_than(&x, &P) || !less_than(&y, &P) {
        return false;
    }
    let y2 = mul_mod(&y, &y);
    let x3 = mul_mod(&mul_mod(&x, &x), &x);
    let three_x = add_mod(&add_mod(&x, &x), &x);
    let rhs = add_mod(&sub_mod(&x3, &three_x), &B);
    y2 == rhs
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modular_arithmetic_wraps_at_p() {
        let one = [1, 0, 0, 0];
        let p_minus_1 = sub(&P, &one);
        assert_eq!(add_mod(&p_minus_1, &one), [0; 4]);
        assert_eq!(sub_mod(&[0; 4], &one), p_minus_1);
        // (p − 1)² = 1 (mod p)
        assert_eq!(mul_mod(&p_minus_1, &p_minus_1), one);
    }

    #[test]
    fn the_generator_is_on_the_curve() {
        let g = "046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5";
        let bytes: Vec<u8> = (0..g.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&g[i..i + 2], 16).unwrap())
            .collect();
        assert!(is_valid_p256_point(&bytes));
    }
}
