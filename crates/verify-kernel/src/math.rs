// SPDX-License-Identifier: AGPL-3.0-only
//! Pure-Rust (`#![forbid(unsafe_code)]`, `#![no_std]`) correctly-rounded
//! IEEE 754 binary64 elementary functions (`<= 0.5 ULP`, `roundTiesToEven`)
//! matching `crates/verify-math` bit-for-bit without C FFI or host `libm`.
//!
//! Fast path: exact non-FMA Dekker/Veltkamp double-double arithmetic (~105 bits)
//! with provable Ziv rounding check.
//! Accurate fallback path: normalized 256-bit software floating point (`BigF`)
//! plus 1536-bit Payne-Hanek range reduction (`2/pi`), guaranteeing exact
//! `roundTiesToEven` across all normal, subnormal, extreme-exponent, signed-zero,
//! Inf, and NaN cases on native targets and `wasm32`.

/// Canonical quiet NaN bit pattern for `f32` (matches Wasmtime NaN canonicalization).
pub const CANONICAL_QNAN_F32_BITS: u32 = 0x7fc0_0000;
/// Canonical quiet NaN bit pattern for `f64` (matches Wasmtime NaN canonicalization).
pub const CANONICAL_QNAN_F64_BITS: u64 = 0x7ff8_0000_0000_0000;

const CR_QNAN_BITS: u64 = CANONICAL_QNAN_F64_BITS;
const CR_INF_BITS: u64 = 0x7ff0_0000_0000_0000;
const CR_SIGN_MASK: u64 = 0x8000_0000_0000_0000;
const CR_ABS_MASK: u64 = 0x7fff_ffff_ffff_ffff;

/// Canonicalize any `f32` NaN to `0x7fc0_0000` (identical to Cranelift NaN canonicalization).
#[inline]
pub fn canonicalize_nan_f32(x: f32) -> f32 {
    if x.is_nan() {
        f32::from_bits(CANONICAL_QNAN_F32_BITS)
    } else {
        x
    }
}

/// Canonicalize any `f64` NaN to `0x7ff8_0000_0000_0000` (identical to Cranelift NaN canonicalization).
#[inline]
pub fn canonicalize_nan_f64(x: f64) -> f64 {
    if x.is_nan() {
        f64::from_bits(CANONICAL_QNAN_F64_BITS)
    } else {
        x
    }
}

#[inline]
fn cr_qnan() -> f64 {
    f64::from_bits(CR_QNAN_BITS)
}

#[inline]
fn cr_inf(sign: bool) -> f64 {
    f64::from_bits(CR_INF_BITS | if sign { CR_SIGN_MASK } else { 0 })
}

#[inline]
fn cr_zero(sign: bool) -> f64 {
    f64::from_bits(if sign { CR_SIGN_MASK } else { 0 })
}

#[inline]
fn cr_fabs(x: f64) -> f64 {
    f64::from_bits(x.to_bits() & CR_ABS_MASK)
}

#[inline]
fn cr_copysign(mag: f64, sgn: f64) -> f64 {
    f64::from_bits((mag.to_bits() & CR_ABS_MASK) | (sgn.to_bits() & CR_SIGN_MASK))
}

#[inline]
fn cr_isnan_u(u: u64) -> bool {
    (u & CR_ABS_MASK) > CR_INF_BITS
}

#[inline]
fn cr_isinf_u(u: u64) -> bool {
    (u & CR_ABS_MASK) == CR_INF_BITS
}

#[inline]
fn cr_iszero_u(u: u64) -> bool {
    (u & CR_ABS_MASK) == 0
}

#[inline]
fn cr_sign_u(u: u64) -> bool {
    (u >> 63) != 0
}

// Exact binary64 constants matching `crates/verify-math/csrc/cr_common.h`.
const CR_PI_HI: f64 = f64::from_bits(0x4009_21fb_5444_2d18);
const CR_PI_LO: f64 = f64::from_bits(0x3ca1_a626_3314_5c07);
const CR_PI_2_HI: f64 = f64::from_bits(0x3ff9_21fb_5444_2d18);
const CR_PI_2_MID: f64 = f64::from_bits(0x3c91_a626_3314_5c07);
const CR_PI_2_LO: f64 = f64::from_bits(0xb91f_1976_b7ed_8fbc);
const CR_PI_4_HI: f64 = f64::from_bits(0x3fe9_21fb_5444_2d18);
const CR_THREE_PI_4: f64 = f64::from_bits(0x4002_d97c_7f33_21d2);
const CR_TWO_OVER_PI_F64: f64 = f64::from_bits(0x3fe4_5f30_6dc9_c883);
const CR_TWO_POW_M27: f64 = f64::from_bits(0x3e40_0000_0000_0000);
const CR_TWO_POW_M54: f64 = f64::from_bits(0x3c90_0000_0000_0000);
const CR_TWO_POW_M56: f64 = f64::from_bits(0x3c70_0000_0000_0000);
const CR_TWO_POW_M20: f64 = f64::from_bits(0x3eb0_0000_0000_0000);
const CR_TWO_POW_P19: f64 = f64::from_bits(0x4120_0000_0000_0000);
const CR_TWO_POW_M400: f64 = f64::from_bits(0x26f0_0000_0000_0000);
const CR_TWO_POW_P400: f64 = f64::from_bits(0x58f0_0000_0000_0000);
const CR_TWO_POW_M90: f64 = f64::from_bits(0x3a50_0000_0000_0000);
const CR_TWO_POW_M92: f64 = f64::from_bits(0x3a30_0000_0000_0000);
const CR_TWO_POW_M96: f64 = f64::from_bits(0x39f0_0000_0000_0000);
const CR_TWO_POW_M98: f64 = f64::from_bits(0x39d0_0000_0000_0000);
const CR_TWO_POW_M100: f64 = f64::from_bits(0x39b0_0000_0000_0000);
const CR_TWO_POW_M105: f64 = f64::from_bits(0x3960_0000_0000_0000);
const CR_RED_BOUND: f64 = f64::from_bits(0x3fe9_3000_0000_0000); // 0x1.93p-1
const CR_INV_LN2: f64 = f64::from_bits(0x3ff7_1547_652b_82fe);
const CR_INV_LN2_64: f64 = f64::from_bits(0x4057_1547_652b_82fe);
const CR_LN2_64_L1: f64 = f64::from_bits(0x3f86_2e42_fefa_0000);
const CR_LN2_64_L2: f64 = f64::from_bits(0x3d1c_f79a_bc9e_0000);
const CR_LN2_64_L3: f64 = f64::from_bits(0x3aad_9cc0_1f97_b57a);
const CR_LN2_HI: f64 = f64::from_bits(0x3fe6_2e42_fefa_3000);
const CR_LN2_MID: f64 = f64::from_bits(0x3d53_de6a_f278_e000);
const CR_LN2_LO: f64 = f64::from_bits(0x3ac9_cc01_f97b_57a0);
const CR_SQRT2: f64 = f64::from_bits(0x3ff6_a09e_667f_3bcd);

#[inline]
fn cr_mul64(a: u64, b: u64) -> (u64, u64) {
    let p = u128::from(a) * u128::from(b);
    (p as u64, (p >> 64) as u64)
}

// ---------------- Non-FMA Dekker/Veltkamp Double-Double ----------------

#[derive(Clone, Copy)]
struct CrDd {
    hi: f64,
    lo: f64,
}

#[inline]
fn dd_quick_two_sum(a: f64, b: f64) -> CrDd {
    let s = a + b;
    let e = b - (s - a);
    CrDd { hi: s, lo: e }
}

#[inline]
fn dd_two_sum(a: f64, b: f64) -> CrDd {
    let s = a + b;
    let v = s - a;
    let e = (a - (s - v)) + (b - v);
    CrDd { hi: s, lo: e }
}

#[inline]
fn dd_split(a: f64) -> (f64, f64) {
    const C: f64 = 134_217_729.0; // 2^27 + 1
    let t = C * a;
    let ahi = t - (t - a);
    (ahi, a - ahi)
}

#[inline]
fn dd_two_prod(a: f64, b: f64) -> CrDd {
    let p = a * b;
    let (ahi, alo) = dd_split(a);
    let (bhi, blo) = dd_split(b);
    let err = ((ahi * bhi - p) + ahi * blo + alo * bhi) + alo * blo;
    CrDd { hi: p, lo: err }
}

#[inline]
fn dd_add(a: CrDd, b: CrDd) -> CrDd {
    let mut s = dd_two_sum(a.hi, b.hi);
    let t = dd_two_sum(a.lo, b.lo);
    s.lo += t.hi;
    s = dd_quick_two_sum(s.hi, s.lo);
    s.lo += t.lo;
    dd_quick_two_sum(s.hi, s.lo)
}

#[inline]
fn dd_sub(a: CrDd, b: CrDd) -> CrDd {
    dd_add(a, CrDd { hi: -b.hi, lo: -b.lo })
}

#[inline]
fn dd_mul(a: CrDd, b: CrDd) -> CrDd {
    let mut p = dd_two_prod(a.hi, b.hi);
    p.lo += a.hi * b.lo + a.lo * b.hi;
    dd_quick_two_sum(p.hi, p.lo)
}

#[inline]
fn dd_mul_d(a: CrDd, b: f64) -> CrDd {
    let mut p = dd_two_prod(a.hi, b);
    p.lo += a.lo * b;
    dd_quick_two_sum(p.hi, p.lo)
}

#[inline]
fn dd_div(a: CrDd, b: CrDd) -> CrDd {
    let q1 = a.hi / b.hi;
    let mut r = dd_sub(a, dd_mul_d(b, q1));
    let q2 = r.hi / b.hi;
    r = dd_sub(r, dd_mul_d(b, q2));
    let q3 = r.hi / b.hi;
    let s = dd_quick_two_sum(q1, q2);
    dd_add(s, CrDd { hi: q3, lo: 0.0 })
}

#[inline]
fn dd_ziv_ok(v: CrDd, err: f64) -> Option<f64> {
    let up = v.hi + (v.lo + err);
    let dn = v.hi + (v.lo - err);
    if up.to_bits() == dn.to_bits() {
        Some(up)
    } else {
        None
    }
}

// ---------------- Normalized 256-bit Software Float (`BigF`) ----------------

#[derive(Clone, Copy)]
struct BigF {
    m: [u64; 4],
    exp: i32,
    sign: bool,
    is_zero: bool,
}

const BF_PI: BigF = BigF {
    m: [
        0x020b_bea6_3b13_9b22,
        0x2902_4e08_8a67_cc74,
        0xc4c6_628b_80dc_1cd1,
        0xc90f_daa2_2168_c234,
    ],
    exp: 1,
    sign: false,
    is_zero: false,
};

const BF_PI_2: BigF = BigF {
    m: BF_PI.m,
    exp: 0,
    sign: false,
    is_zero: false,
};

const BF_ONE: BigF = BigF {
    m: [0, 0, 0, 0x8000_0000_0000_0000],
    exp: 0,
    sign: false,
    is_zero: false,
};

const BF_LN2: BigF = BigF {
    m: [
        0x8a0d_175b_8baa_fa2c,
        0x40f3_4326_7298_b62d,
        0xc9e3_b398_03f2_f6af,
        0xb172_17f7_d1cf_79ab,
    ],
    exp: -1,
    sign: false,
    is_zero: false,
};

#[inline]
const fn bf_zero(sign: bool) -> BigF {
    BigF {
        m: [0; 4],
        exp: 0,
        sign,
        is_zero: true,
    }
}

#[inline]
const fn bf_neg(mut a: BigF) -> BigF {
    a.sign = !a.sign;
    a
}

#[inline]
const fn bf_abs(mut a: BigF) -> BigF {
    a.sign = false;
    a
}

#[inline]
fn bf_sub_tiny_eps(mut a: BigF) -> BigF {
    if a.is_zero {
        return a;
    }
    if a.m == [0, 0, 0, 0x8000_0000_0000_0000] {
        a.m = [u64::MAX; 4];
        a.exp -= 1;
        return a;
    }
    let mut borrow = 1u64;
    for limb in &mut a.m {
        let old = *limb;
        *limb = old.wrapping_sub(borrow);
        borrow = u64::from(old == 0);
        if borrow == 0 {
            break;
        }
    }
    a
}

#[inline]
fn bf_from_f64(x: f64) -> BigF {
    let u = x.to_bits();
    let sign = cr_sign_u(u);
    let abs_u = u & CR_ABS_MASK;
    if abs_u == 0 {
        return bf_zero(sign);
    }
    let re = (abs_u >> 52) as i32;
    let frac = abs_u & ((1u64 << 52) - 1);
    let mut r = BigF {
        m: [0; 4],
        exp: 0,
        sign,
        is_zero: false,
    };
    if re > 0 {
        r.m[3] = ((1u64 << 52) | frac) << 11;
        r.exp = re - 1023;
    } else {
        let lz = frac.leading_zeros() as i32;
        r.m[3] = frac << lz;
        r.exp = -1022 - (lz - 11);
    }
    r
}

#[inline]
fn bf_to_f64_rne(a: BigF) -> f64 {
    if a.is_zero {
        return cr_zero(a.sign);
    }
    let sbit = if a.sign { CR_SIGN_MASK } else { 0 };
    if a.exp > 1023 {
        return f64::from_bits(sbit | CR_INF_BITS);
    }
    if a.exp >= -1022 {
        let mut sig = a.m[3] >> 11;
        let round_bit = (a.m[3] >> 10) & 1;
        let sticky = ((a.m[3] & 0x3ff) | a.m[2] | a.m[1] | a.m[0]) != 0;
        if round_bit != 0 && (sticky || (sig & 1) != 0) {
            sig += 1;
        }
        let mut exp = a.exp;
        if sig == (1u64 << 53) {
            sig >>= 1;
            exp += 1;
            if exp > 1023 {
                return f64::from_bits(sbit | CR_INF_BITS);
            }
        }
        let bits = sbit | (((exp + 1023) as u64) << 52) | (sig & ((1u64 << 52) - 1));
        return f64::from_bits(bits);
    }
    let k = -1022 - a.exp;
    if k > 54 {
        return cr_zero(a.sign);
    }
    let sh = 11 + k;
    let (mut sig, round_bit, sticky) = if sh < 64 {
        let s = a.m[3] >> sh;
        let rb = (a.m[3] >> (sh - 1)) & 1;
        let low_mask = (1u64 << (sh - 1)) - 1;
        let st = ((a.m[3] & low_mask) | a.m[2] | a.m[1] | a.m[0]) != 0;
        (s, rb, st)
    } else if sh == 64 {
        let rb = (a.m[3] >> 63) & 1;
        let st = ((a.m[3] & ((1u64 << 63) - 1)) | a.m[2] | a.m[1] | a.m[0]) != 0;
        (0, rb, st)
    } else {
        return cr_zero(a.sign);
    };
    if round_bit != 0 && (sticky || (sig & 1) != 0) {
        sig += 1;
    }
    if sig == (1u64 << 52) {
        return f64::from_bits(sbit | (1u64 << 52));
    }
    f64::from_bits(sbit | sig)
}

#[inline]
fn bf_cmp_abs(a: BigF, b: BigF) -> i32 {
    if a.is_zero && b.is_zero {
        return 0;
    }
    if a.is_zero {
        return -1;
    }
    if b.is_zero {
        return 1;
    }
    if a.exp != b.exp {
        return if a.exp > b.exp { 1 } else { -1 };
    }
    for i in (0..4).rev() {
        if a.m[i] != b.m[i] {
            return if a.m[i] > b.m[i] { 1 } else { -1 };
        }
    }
    0
}

#[inline]
fn bf_shr5(v: &mut [u64; 5], sh: i32) {
    if sh <= 0 {
        return;
    }
    if sh >= 320 {
        let any = u64::from((v[0] | v[1] | v[2] | v[3] | v[4]) != 0);
        *v = [any, 0, 0, 0, 0];
        return;
    }
    let ws = (sh / 64) as usize;
    let bs = (sh % 64) as u32;
    let mut sticky = 0u64;
    for limb in v.iter().take(ws) {
        if *limb != 0 {
            sticky = 1;
        }
    }
    if ws > 0 {
        for i in 0..(5 - ws) {
            v[i] = v[i + ws];
        }
        for limb in v.iter_mut().skip(5 - ws) {
            *limb = 0;
        }
    }
    if bs > 0 {
        if (v[0] & ((1u64 << bs) - 1)) != 0 {
            sticky = 1;
        }
        for i in 0..4 {
            v[i] = (v[i] >> bs) | (v[i + 1] << (64 - bs));
        }
        v[4] >>= bs;
    }
    v[0] |= sticky;
}

#[inline]
fn bf_norm5(mut v: [u64; 5], mut exp: i32, sign: bool) -> BigF {
    if (v[4] | v[3] | v[2] | v[1] | v[0]) == 0 {
        return bf_zero(sign);
    }
    let mut top = 4usize;
    while top > 0 && v[top] == 0 {
        top -= 1;
    }
    let lz = v[top].leading_zeros() as usize;
    let lshift = (4 - top) * 64 + lz;
    if lshift > 0 {
        let ws = lshift / 64;
        let bs = (lshift % 64) as u32;
        if ws > 0 {
            for i in (ws..5).rev() {
                v[i] = v[i - ws];
            }
            for limb in v.iter_mut().take(ws) {
                *limb = 0;
            }
        }
        if bs > 0 {
            for i in (1..5).rev() {
                v[i] = (v[i] << bs) | (v[i - 1] >> (64 - bs));
            }
            v[0] <<= bs;
        }
        exp -= lshift as i32;
    }
    let rb = v[0] >> 63;
    let st = (v[0] & ((1u64 << 63) - 1)) != 0;
    let mut r = BigF {
        m: [v[1], v[2], v[3], v[4]],
        exp,
        sign,
        is_zero: false,
    };
    if rb != 0 && (st || (r.m[0] & 1) != 0) {
        let mut c = 1u64;
        for limb in &mut r.m {
            let (s, ov) = limb.overflowing_add(c);
            *limb = s;
            c = u64::from(ov);
            if c == 0 {
                break;
            }
        }
        if c != 0 {
            r.m = [0, 0, 0, 0x8000_0000_0000_0000];
            r.exp += 1;
        }
    }
    r
}

#[inline]
fn bf_add(mut a: BigF, mut b: BigF) -> BigF {
    if a.is_zero {
        return b;
    }
    if b.is_zero {
        return a;
    }
    if bf_cmp_abs(a, b) < 0 {
        core::mem::swap(&mut a, &mut b);
    }
    let diff = a.exp - b.exp;
    if diff > 270 {
        return a;
    }
    let va = [0u64, a.m[0], a.m[1], a.m[2], a.m[3]];
    let mut vb = [0u64, b.m[0], b.m[1], b.m[2], b.m[3]];
    bf_shr5(&mut vb, diff);
    let mut res = [0u64; 5];
    if a.sign == b.sign {
        let mut carry = 0u64;
        for i in 0..5 {
            let (s1, c1) = va[i].overflowing_add(vb[i]);
            let (s2, c2) = s1.overflowing_add(carry);
            res[i] = s2;
            carry = u64::from(c1) + u64::from(c2);
        }
        if carry != 0 {
            let st = res[0] & 1;
            for i in 0..4 {
                res[i] = (res[i] >> 1) | (res[i + 1] << 63);
            }
            res[4] = (res[4] >> 1) | 0x8000_0000_0000_0000;
            res[0] |= st;
            return bf_norm5(res, a.exp + 1, a.sign);
        }
        bf_norm5(res, a.exp, a.sign)
    } else {
        let mut borrow = 0u64;
        for i in 0..5 {
            let (d1, b1) = va[i].overflowing_sub(vb[i]);
            let (d2, b2) = d1.overflowing_sub(borrow);
            res[i] = d2;
            borrow = u64::from(b1) + u64::from(b2);
        }
        bf_norm5(res, a.exp, a.sign)
    }
}

#[inline]
fn bf_sub(a: BigF, b: BigF) -> BigF {
    bf_add(a, bf_neg(b))
}

#[inline]
fn bf_mul(a: BigF, b: BigF) -> BigF {
    let sign = a.sign ^ b.sign;
    if a.is_zero || b.is_zero {
        return bf_zero(sign);
    }
    let mut p = [0u64; 8];
    for i in 0..4 {
        let mut carry = 0u64;
        for j in 0..4 {
            let (plo, phi) = cr_mul64(a.m[i], b.m[j]);
            let (s1, c1) = p[i + j].overflowing_add(plo);
            let (s2, c2) = s1.overflowing_add(carry);
            p[i + j] = s2;
            carry = phi + u64::from(c1) + u64::from(c2);
        }
        p[i + 4] = p[i + 4].wrapping_add(carry);
    }
    let sticky = u64::from((p[0] | p[1] | p[2]) != 0);
    let v = [p[3] | sticky, p[4], p[5], p[6], p[7]];
    bf_norm5(v, a.exp + b.exp + 1, sign)
}

#[inline]
fn bf_div_u32(a: BigF, d: u32) -> BigF {
    if a.is_zero {
        return a;
    }
    let d64 = u64::from(d);
    let mut rem = 0u64;
    let mut q = [0u64; 5];
    for i in (0..5).rev() {
        let cur = if i == 0 { 0 } else { a.m[i - 1] };
        let hi_num = (rem << 32) | (cur >> 32);
        let q_hi = hi_num / d64;
        rem = hi_num % d64;
        let lo_num = (rem << 32) | (cur & 0xffff_ffff);
        let q_lo = lo_num / d64;
        rem = lo_num % d64;
        q[i] = (q_hi << 32) | q_lo;
    }
    if rem != 0 {
        q[0] |= 1;
    }
    bf_norm5(q, a.exp, a.sign)
}

#[inline]
fn cr_f64_sqrt_seed(x: f64) -> f64 {
    let u = x.to_bits();
    let re = ((u >> 52) & 0x7ff) as i32;
    let e = re - 1023;
    let half_e = if e >= 0 { e / 2 } else { (e - 1) / 2 };
    let scaled_u = (((re - 2 * half_e) as u64) << 52) | (u & ((1u64 << 52) - 1));
    let s = f64::from_bits(scaled_u);
    let mut y = 0.5 * (s + 1.0);
    for _ in 0..6 {
        y = 0.5 * (y + s / y);
    }
    let yu = y.to_bits();
    let yre = (((yu >> 52) & 0x7ff) as i32) + half_e;
    f64::from_bits(((yre as u64) << 52) | (yu & ((1u64 << 52) - 1)))
}

#[inline]
fn bf_div(a: BigF, b: BigF) -> BigF {
    let sign = a.sign ^ b.sign;
    if a.is_zero {
        return bf_zero(sign);
    }
    let shift_e = b.exp;
    let mut bs = b;
    bs.exp = 0;
    bs.sign = false;
    let b_f64 = bf_to_f64_rne(bs);
    let mut x = bf_from_f64(1.0 / b_f64);
    let mut two = BF_ONE;
    two.exp = 1;
    for _ in 0..3 {
        let t = bf_sub(two, bf_mul(bs, x));
        x = bf_mul(x, t);
    }
    let mut q = bf_mul(bf_abs(a), x);
    q.exp -= shift_e;
    q.sign = sign;
    q
}

#[inline]
fn bf_sqrt(a: BigF) -> BigF {
    if a.is_zero {
        return bf_zero(a.sign);
    }
    let e = a.exp;
    let half_e = if e >= 0 { e / 2 } else { (e - 1) / 2 };
    let mut s = a;
    s.exp = e - 2 * half_e;
    s.sign = false;
    let y0 = cr_f64_sqrt_seed(bf_to_f64_rne(s));
    let mut y = bf_from_f64(y0);
    for _ in 0..3 {
        let mut sum = bf_add(y, bf_div(s, y));
        sum.exp -= 1;
        y = sum;
    }
    y.exp += half_e;
    y.sign = false;
    y
}

// ---------------- 1536-bit Payne-Hanek Range Reduction ----------------

const CR_TWO_OVER_PI: [u64; 24] = [
    0xa2f9_836e_4e44_1529,
    0xfc27_57d1_f534_ddc0,
    0xdb62_9599_3c43_9041,
    0xfe51_63ab_debb_c561,
    0xb724_6e3a_424d_d2e0,
    0x0649_2eea_09d1_921c,
    0xfe1d_eb1c_b129_a73e,
    0xe882_35f5_2ebb_4484,
    0xe99c_7026_b45f_7e41,
    0x3991_d639_8353_39f4,
    0x9c84_5f8b_bdf9_283b,
    0x1ff8_97ff_de05_980f,
    0xef2f_118b_5a0a_6d1f,
    0x6d36_7ecf_27cb_09b7,
    0x4f46_3f66_9e5f_ea2d,
    0x7527_bac7_ebe5_f17b,
    0x3d07_39f7_8a52_92ea,
    0x6bfb_5fb1_1f8d_5d08,
    0x5603_3046_fc7b_6bab,
    0xf0cf_bc20_9af4_361d,
    0xa9e3_9161_5ee6_1b08,
    0x6599_855f_14a0_6840,
    0x8dff_d880_4d73_2731,
    0x0606_1556_ca73_a8c9,
];

fn cr_payne_hanek_reduce(abs_x: f64) -> (i32, BigF) {
    let u = abs_x.to_bits();
    let re = ((u >> 52) & 0x7ff) as i32;
    let sig = (1u64 << 52) | (u & ((1u64 << 52) - 1));
    let b = (re - 1023) - 52;

    let j0 = if b >= 66 { (b - 2) / 64 } else { 0 };
    let mut acc = [0u64; 9];
    for k in 0..8usize {
        let widx = (j0 as usize) + (7 - k);
        let w = if widx < 24 { CR_TWO_OVER_PI[widx] } else { 0 };
        let (plo, phi) = cr_mul64(sig, w);
        let (s1, c1) = acc[k].overflowing_add(plo);
        acc[k] = s1;
        let (s2, c2) = acc[k + 1].overflowing_add(phi);
        let (s3, c3) = s2.overflowing_add(u64::from(c1));
        acc[k + 1] = s3;
        let mut carry = u64::from(c2) + u64::from(c3);
        let mut t = k + 2;
        while t < 9 && carry != 0 {
            let (st, ct) = acc[t].overflowing_add(carry);
            acc[t] = st;
            carry = u64::from(ct);
            t += 1;
        }
    }

    let bp = 64 * (j0 + 8) - b;
    let bp_word = (bp / 64) as usize;
    let bp_bit = (bp % 64) as u32;

    let mut q_bits = 0u64;
    if bp_word < 9 {
        q_bits = acc[bp_word] >> bp_bit;
        if bp_bit > 62 && bp_word + 1 < 9 {
            q_bits |= acc[bp_word + 1] << (64 - bp_bit);
        }
    }
    let mut quad = (q_bits & 3) as i32;

    let mut frac = [0u64; 6];
    for i in 0..6usize {
        let lo_pos = bp - 64 * (i as i32 + 1);
        let mut w = lo_pos / 64;
        let mut sh = lo_pos % 64;
        if sh < 0 {
            sh += 64;
            w -= 1;
        }
        let lo_part = if (0..9).contains(&w) {
            acc[w as usize] >> (sh as u32)
        } else {
            0
        };
        let hi_part = if sh > 0 && (0..9).contains(&(w + 1)) {
            acc[(w + 1) as usize] << (64 - sh as u32)
        } else {
            0
        };
        frac[5 - i] = lo_part | hi_part;
    }

    let mut r_sign = false;
    if (frac[5] >> 63) != 0 {
        quad = (quad + 1) & 3;
        r_sign = true;
        let mut carry = 1u64;
        for limb in &mut frac {
            let inv = !*limb;
            let (sum, ov) = inv.overflowing_add(carry);
            *limb = sum;
            carry = u64::from(ov);
        }
    }

    let mut top = 5i32;
    while top >= 0 && frac[top as usize] == 0 {
        top -= 1;
    }
    if top < 0 {
        return (quad, bf_zero(r_sign));
    }
    let lz = frac[top as usize].leading_zeros() as i32;
    let lshift = (5 - top) * 64 + lz;
    let f_exp = -1 - lshift;
    let mut norm = [0u64; 5];
    for i in 0..5usize {
        let src_msb = 383 - lshift - 64 * (i as i32);
        let src_lsb = src_msb - 63;
        let w = if src_lsb >= 0 {
            src_lsb / 64
        } else {
            (src_lsb - 63) / 64
        };
        let sh = (src_lsb - 64 * w) as u32;
        let lo_p = if (0..6).contains(&w) {
            frac[w as usize] >> sh
        } else {
            0
        };
        let hi_p = if sh > 0 && (0..6).contains(&(w + 1)) {
            frac[(w + 1) as usize] << (64 - sh)
        } else {
            0
        };
        norm[4 - i] = lo_p | hi_p;
    }
    let f = bf_norm5(norm, f_exp, r_sign);
    (quad, bf_mul(f, BF_PI_2))
}

fn bf_sin_reduced(r: BigF) -> BigF {
    if r.is_zero {
        return r;
    }
    let r2 = bf_mul(r, r);
    let mut term = r;
    let mut sum = r;
    for k in 1u32..=26 {
        term = bf_neg(bf_mul(term, r2));
        term = bf_div_u32(term, (2 * k) * (2 * k + 1));
        sum = bf_add(sum, term);
        if !term.is_zero && term.exp < sum.exp - 260 {
            break;
        }
    }
    sum
}

fn bf_cos_reduced(r: BigF) -> BigF {
    if r.is_zero {
        return BF_ONE;
    }
    let r2 = bf_mul(r, r);
    let mut term = BF_ONE;
    let mut sum = BF_ONE;
    for k in 1u32..=26 {
        term = bf_neg(bf_mul(term, r2));
        term = bf_div_u32(term, (2 * k - 1) * (2 * k));
        sum = bf_add(sum, term);
        if !term.is_zero && term.exp < sum.exp - 260 {
            break;
        }
    }
    sum
}

fn bf_atan_unit(mut u: BigF) -> BigF {
    if u.is_zero {
        return u;
    }
    let sign = u.sign;
    u = bf_abs(u);
    let mut halvings = 0i32;
    while u.exp >= -3 {
        let u2 = bf_mul(u, u);
        let denom = bf_add(BF_ONE, bf_sqrt(bf_add(BF_ONE, u2)));
        u = bf_div(u, denom);
        halvings += 1;
        if halvings >= 4 {
            break;
        }
    }
    let u2 = bf_mul(u, u);
    let mut p = u;
    let mut sum = u;
    for k in 1u32..=45 {
        p = bf_neg(bf_mul(p, u2));
        let term = bf_div_u32(p, 2 * k + 1);
        sum = bf_add(sum, term);
        if !term.is_zero && term.exp < sum.exp - 260 {
            break;
        }
    }
    sum.exp += halvings;
    sum.sign = sign;
    sum
}

fn bf_asin_half(u: BigF) -> BigF {
    if u.is_zero {
        return u;
    }
    let sign = u.sign;
    let au = bf_abs(u);
    let u2 = bf_mul(au, au);
    let denom = bf_sqrt(bf_sub(BF_ONE, u2));
    let ratio = bf_div(au, denom);
    let mut res = bf_atan_unit(ratio);
    res.sign = sign;
    res
}

fn dd_sin_poly(r: CrDd) -> CrDd {
    const D: [f64; 9] = [-6.0, -20.0, -42.0, -72.0, -110.0, -156.0, -210.0, -272.0, -342.0];
    let r2 = dd_mul(r, r);
    let mut p = r;
    let mut sum = r;
    for &d in &D {
        p = dd_div(dd_mul(p, r2), CrDd { hi: d, lo: 0.0 });
        sum = dd_add(sum, p);
    }
    sum
}

fn dd_cos_poly(r: CrDd) -> CrDd {
    const D: [f64; 9] = [-2.0, -12.0, -30.0, -56.0, -90.0, -132.0, -182.0, -240.0, -306.0];
    let r2 = dd_mul(r, r);
    let mut p = CrDd { hi: 1.0, lo: 0.0 };
    let mut sum = p;
    for &d in &D {
        p = dd_div(dd_mul(p, r2), CrDd { hi: d, lo: 0.0 });
        sum = dd_add(sum, p);
    }
    sum
}

/// Correctly-rounded `sin(x)` in binary64 (`<= 0.5 ULP`, bit-identical to `crates/verify-math`).
pub fn cr_sin(x: f64) -> f64 {
    let u = x.to_bits();
    if cr_isnan_u(u) || cr_isinf_u(u) {
        return cr_qnan();
    }
    if cr_iszero_u(u) {
        return x;
    }
    let sign = cr_sign_u(u);
    let ax = cr_fabs(x);
    if ax < CR_TWO_POW_M27 {
        return x;
    }
    if ax < CR_TWO_POW_P19 {
        let ki = (ax * CR_TWO_OVER_PI_F64 + 0.5) as i64;
        let kf = ki as f64;
        let quad = (ki as i32) & 3;
        let t1 = dd_two_prod(kf, CR_PI_2_HI);
        let t2 = dd_two_prod(kf, CR_PI_2_MID);
        let t3 = CrDd {
            hi: kf * CR_PI_2_LO,
            lo: 0.0,
        };
        let kpi2 = dd_add(dd_add(t1, t2), t3);
        let r = dd_sub(CrDd { hi: ax, lo: 0.0 }, kpi2);
        if cr_fabs(r.hi) <= CR_RED_BOUND && (quad == 1 || quad == 3 || cr_fabs(r.hi) >= CR_TWO_POW_M20) {
            let mut v = if (quad & 1) != 0 {
                dd_cos_poly(r)
            } else {
                dd_sin_poly(r)
            };
            let res_sign = sign ^ ((quad & 2) != 0);
            if res_sign {
                v.hi = -v.hi;
                v.lo = -v.lo;
            }
            let err = cr_fabs(v.hi) * CR_TWO_POW_M92 + CR_TWO_POW_M100;
            if let Some(out) = dd_ziv_ok(v, err) {
                return out;
            }
        }
    }
    let (quad, r) = if ax < CR_PI_4_HI {
        (0, bf_from_f64(ax))
    } else {
        cr_payne_hanek_reduce(ax)
    };
    let mut val = if (quad & 1) != 0 {
        bf_cos_reduced(r)
    } else {
        bf_sin_reduced(r)
    };
    if (quad & 2) != 0 {
        val = bf_neg(val);
    }
    if sign {
        val = bf_neg(val);
    }
    bf_to_f64_rne(val)
}

/// Correctly-rounded `cos(x)` in binary64 (`<= 0.5 ULP`, bit-identical to `crates/verify-math`).
pub fn cr_cos(x: f64) -> f64 {
    let u = x.to_bits();
    if cr_isnan_u(u) || cr_isinf_u(u) {
        return cr_qnan();
    }
    let ax = cr_fabs(x);
    if ax < CR_TWO_POW_M27 {
        return 1.0;
    }
    if ax < CR_TWO_POW_P19 {
        let ki = (ax * CR_TWO_OVER_PI_F64 + 0.5) as i64;
        let kf = ki as f64;
        let quad = ((ki as i32) + 1) & 3;
        let t1 = dd_two_prod(kf, CR_PI_2_HI);
        let t2 = dd_two_prod(kf, CR_PI_2_MID);
        let t3 = CrDd {
            hi: kf * CR_PI_2_LO,
            lo: 0.0,
        };
        let kpi2 = dd_add(dd_add(t1, t2), t3);
        let r = dd_sub(CrDd { hi: ax, lo: 0.0 }, kpi2);
        if cr_fabs(r.hi) <= CR_RED_BOUND && ((quad & 1) == 1 || cr_fabs(r.hi) >= CR_TWO_POW_M20) {
            let mut v = if (quad & 1) != 0 {
                dd_cos_poly(r)
            } else {
                dd_sin_poly(r)
            };
            if (quad & 2) != 0 {
                v.hi = -v.hi;
                v.lo = -v.lo;
            }
            let err = cr_fabs(v.hi) * CR_TWO_POW_M92 + CR_TWO_POW_M100;
            if let Some(out) = dd_ziv_ok(v, err) {
                return out;
            }
        }
    }
    let (quad, r) = if ax < CR_PI_4_HI {
        (0, bf_from_f64(ax))
    } else {
        cr_payne_hanek_reduce(ax)
    };
    let cquad = (quad + 1) & 3;
    let mut val = if (cquad & 1) != 0 {
        bf_cos_reduced(r)
    } else {
        bf_sin_reduced(r)
    };
    if (cquad & 2) != 0 {
        val = bf_neg(val);
    }
    bf_to_f64_rne(val)
}

/// Correctly-rounded `asin(x)` in binary64 (`<= 0.5 ULP`, bit-identical to `crates/verify-math`).
pub fn cr_asin(x: f64) -> f64 {
    let u = x.to_bits();
    if cr_isnan_u(u) {
        return cr_qnan();
    }
    let sign = cr_sign_u(u);
    let ax = cr_fabs(x);
    if ax > 1.0 {
        return cr_qnan();
    }
    if cr_iszero_u(u) {
        return x;
    }
    if ax == 1.0 {
        return if sign { -CR_PI_2_HI } else { CR_PI_2_HI };
    }
    if ax < CR_TWO_POW_M27 {
        return x;
    }
    let mut res = if ax <= 0.5 {
        bf_asin_half(bf_from_f64(ax))
    } else {
        let half_rem = 0.5 * (1.0 - ax);
        let z = bf_sqrt(bf_from_f64(half_rem));
        let mut two_asin_z = bf_asin_half(z);
        two_asin_z.exp += 1;
        bf_sub(BF_PI_2, two_asin_z)
    };
    res.sign = sign;
    bf_to_f64_rne(res)
}

/// Correctly-rounded `acos(x)` in binary64 (`<= 0.5 ULP`, bit-identical to `crates/verify-math`).
pub fn cr_acos(x: f64) -> f64 {
    let u = x.to_bits();
    if cr_isnan_u(u) {
        return cr_qnan();
    }
    let ax = cr_fabs(x);
    if ax > 1.0 {
        return cr_qnan();
    }
    if x == 1.0 {
        return 0.0;
    }
    if x == -1.0 {
        return CR_PI_HI;
    }
    if ax < CR_TWO_POW_M56 {
        return CR_PI_2_HI;
    }
    let mut res = if x > 0.5 {
        let half_rem = 0.5 * (1.0 - x);
        let z = bf_sqrt(bf_from_f64(half_rem));
        let mut r = bf_asin_half(z);
        r.exp += 1;
        r
    } else if x < -0.5 {
        let half_rem = 0.5 * (1.0 + x);
        let z = bf_sqrt(bf_from_f64(half_rem));
        let mut two_a = bf_asin_half(z);
        two_a.exp += 1;
        bf_sub(BF_PI, two_a)
    } else {
        let a = bf_asin_half(bf_from_f64(x));
        bf_sub(BF_PI_2, a)
    };
    res.sign = false;
    bf_to_f64_rne(res)
}

const DD_ATAN_TAB: [CrDd; 17] = [
    CrDd { hi: f64::from_bits(0x0000_0000_0000_0000), lo: f64::from_bits(0x0000_0000_0000_0000) },
    CrDd { hi: f64::from_bits(0x3faf_f55b_b72c_fdea), lo: f64::from_bits(0xbc3c_934d_86d2_3f1d) },
    CrDd { hi: f64::from_bits(0x3fbf_d5ba_9aac_2f6e), lo: f64::from_bits(0xbc4c_d376_8676_0c17) },
    CrDd { hi: f64::from_bits(0x3fc7_b97b_4bce_5b02), lo: f64::from_bits(0x3c53_47b0_b4f8_81ca) },
    CrDd { hi: f64::from_bits(0x3fcf_5b75_f92c_80dd), lo: f64::from_bits(0x3c68_ab6e_3cf7_afbd) },
    CrDd { hi: f64::from_bits(0x3fd3_6277_3707_ebcc), lo: f64::from_bits(0xbc69_63a5_44b6_72d8) },
    CrDd { hi: f64::from_bits(0x3fd6_f619_41e4_def1), lo: f64::from_bits(0xbc7c_63aa_e6f6_e918) },
    CrDd { hi: f64::from_bits(0x3fda_64ee_c3cc_23fd), lo: f64::from_bits(0xbc72_4dec_1b50_b7ff) },
    CrDd { hi: f64::from_bits(0x3fdd_ac67_0561_bb4f), lo: f64::from_bits(0x3c7a_2b7f_222f_65e2) },
    CrDd { hi: f64::from_bits(0x3fe0_657e_94db_30d0), lo: f64::from_bits(0xbc7d_5b49_5f63_49e6) },
    CrDd { hi: f64::from_bits(0x3fe1_e00b_abde_feb4), lo: f64::from_bits(0xbc59_28df_287a_668f) },
    CrDd { hi: f64::from_bits(0x3fe3_45f0_1cce_37bb), lo: f64::from_bits(0x3c81_0211_37c7_1102) },
    CrDd { hi: f64::from_bits(0x3fe4_978f_a326_9ee1), lo: f64::from_bits(0x3c72_419a_87f2_a458) },
    CrDd { hi: f64::from_bits(0x3fe5_d589_8716_9b18), lo: f64::from_bits(0x3c60_028e_4bc5_e7ca) },
    CrDd { hi: f64::from_bits(0x3fe7_00a7_c578_4634), lo: f64::from_bits(0xbc78_c34d_25aa_def6) },
    CrDd { hi: f64::from_bits(0x3fe8_19d0_b715_8a4d), lo: f64::from_bits(0xbc7b_f762_29d3_b917) },
    CrDd { hi: f64::from_bits(0x3fe9_21fb_5444_2d18), lo: f64::from_bits(0x3c81_a626_3314_5c07) },
];

fn dd_atan_unit(t: CrDd) -> CrDd {
    let idx = ((t.hi * 16.0 + 0.5) as i32).clamp(0, 16) as usize;
    let c = (idx as f64) * 0.0625;
    let num = dd_sub(t, CrDd { hi: c, lo: 0.0 });
    let den = dd_add(CrDd { hi: 1.0, lo: 0.0 }, dd_mul_d(t, c));
    let u = dd_div(num, den);
    let u2 = dd_mul(u, u);
    let mut p = u;
    let mut s = u;
    for k in 1..=11i32 {
        p = dd_mul(p, u2);
        let d = if (k & 1) != 0 { -(2 * k + 1) } else { 2 * k + 1 } as f64;
        s = dd_add(s, dd_div(p, CrDd { hi: d, lo: 0.0 }));
    }
    dd_add(DD_ATAN_TAB[idx], s)
}

/// Correctly-rounded `atan2(y, x)` in binary64 (`<= 0.5 ULP`, bit-identical to `crates/verify-math`).
pub fn cr_atan2(y: f64, x: f64) -> f64 {
    let uy = y.to_bits();
    let ux = x.to_bits();
    if cr_isnan_u(uy) || cr_isnan_u(ux) {
        return cr_qnan();
    }
    let sy = cr_sign_u(uy);
    let sx = cr_sign_u(ux);

    if cr_iszero_u(uy) {
        return if sx { cr_copysign(CR_PI_HI, y) } else { y };
    }
    if cr_iszero_u(ux) {
        return cr_copysign(CR_PI_2_HI, y);
    }
    if cr_isinf_u(uy) {
        if cr_isinf_u(ux) {
            return cr_copysign(if sx { CR_THREE_PI_4 } else { CR_PI_4_HI }, y);
        }
        return cr_copysign(CR_PI_2_HI, y);
    }
    if cr_isinf_u(ux) {
        return cr_copysign(if sx { CR_PI_HI } else { 0.0 }, y);
    }

    let ay = cr_fabs(y);
    let ax = cr_fabs(x);
    if (CR_TWO_POW_M400..=CR_TWO_POW_P400).contains(&ay)
        && (CR_TWO_POW_M400..=CR_TWO_POW_P400).contains(&ax)
    {
        let swap = ay > ax;
        let (num, den) = if swap { (ax, ay) } else { (ay, ax) };
        if num / den >= CR_TWO_POW_M27 {
            let t = dd_div(CrDd { hi: num, lo: 0.0 }, CrDd { hi: den, lo: 0.0 });
            let a = dd_atan_unit(t);
            let mut res = if !sx && !swap {
                a
            } else if !sx && swap {
                dd_sub(CrDd { hi: CR_PI_2_HI, lo: CR_PI_2_MID }, a)
            } else if sx && swap {
                dd_add(CrDd { hi: CR_PI_2_HI, lo: CR_PI_2_MID }, a)
            } else {
                dd_sub(CrDd { hi: CR_PI_HI, lo: CR_PI_LO }, a)
            };
            if sy {
                res.hi = -res.hi;
                res.lo = -res.lo;
            }
            let err = cr_fabs(res.hi) * CR_TWO_POW_M92 + CR_TWO_POW_M105;
            if let Some(out) = dd_ziv_ok(res, err) {
                return out;
            }
        }
    }

    let by = bf_from_f64(ay);
    let bx = bf_from_f64(ax);
    let swap = bf_cmp_abs(by, bx) > 0;
    let (bnum, bden) = if swap { (bx, by) } else { (by, bx) };
    let ratio = bf_div(bnum, bden);
    let ang = if ratio.exp < -130 {
        bf_sub_tiny_eps(ratio)
    } else {
        bf_atan_unit(ratio)
    };
    let mut res = if !sx && !swap {
        ang
    } else if !sx && swap {
        bf_sub(BF_PI_2, ang)
    } else if sx && swap {
        bf_add(BF_PI_2, ang)
    } else {
        bf_sub(BF_PI, ang)
    };
    res.sign = sy;
    bf_to_f64_rne(res)
}

#[inline]
fn u256_add(a: &mut [u64; 4], b: &[u64; 4]) {
    let mut carry = 0u64;
    for i in 0..4 {
        let (s1, c1) = a[i].overflowing_add(b[i]);
        let (s2, c2) = s1.overflowing_add(carry);
        a[i] = s2;
        carry = u64::from(c1) + u64::from(c2);
    }
}

#[inline]
fn u128_sqr_exact(lo: u64, hi: u64) -> [u64; 4] {
    let (p00_lo, p00_hi) = cr_mul64(lo, lo);
    let (p01_lo, p01_hi) = cr_mul64(lo, hi);
    let (p11_lo, p11_hi) = cr_mul64(hi, hi);
    let mut out = [p00_lo, p00_hi, p11_lo, p11_hi];
    let mid = [0, p01_lo << 1, (p01_hi << 1) | (p01_lo >> 63), p01_hi >> 63];
    u256_add(&mut out, &mid);
    out
}

#[inline]
fn u256_shl(a: &mut [u64; 4], s: usize) {
    if s == 0 {
        return;
    }
    let ws = s / 64;
    let bs = (s % 64) as u32;
    if ws > 0 {
        for i in (ws..4).rev() {
            a[i] = a[i - ws];
        }
        for limb in a.iter_mut().take(ws) {
            *limb = 0;
        }
    }
    if bs > 0 {
        for i in (1..4).rev() {
            a[i] = (a[i] << bs) | (a[i - 1] >> (64 - bs));
        }
        a[0] <<= bs;
    }
}

#[inline]
fn u256_cmp(a: &[u64; 4], b: &[u64; 4]) -> i32 {
    for i in (0..4).rev() {
        if a[i] != b[i] {
            return if a[i] > b[i] { 1 } else { -1 };
        }
    }
    0
}

fn u256_isqrt_exact(s: &[u64; 4]) -> (u64, u64, bool) {
    let mut top = 3usize;
    while top > 0 && s[top] == 0 {
        top -= 1;
    }
    if s[top] == 0 {
        return (0, 0, true);
    }
    let msb = top * 64 + (63 - s[top].leading_zeros() as usize);
    let r_msb = msb / 2;
    let mut lo = 0u64;
    let mut hi = 0u64;
    for bit in (0..=r_msb).rev() {
        let mut cand_lo = lo;
        let mut cand_hi = hi;
        if bit >= 64 {
            cand_hi |= 1u64 << (bit - 64);
        } else {
            cand_lo |= 1u64 << bit;
        }
        let sq = u128_sqr_exact(cand_lo, cand_hi);
        let cmp = u256_cmp(&sq, s);
        if cmp <= 0 {
            lo = cand_lo;
            hi = cand_hi;
            if cmp == 0 {
                return (lo, hi, true);
            }
        }
    }
    (lo, hi, false)
}

#[inline]
fn unpack_pos_f64(v: f64) -> (u64, i32) {
    let u = v.to_bits();
    let re = ((u >> 52) & 0x7ff) as i32;
    let frac = u & ((1u64 << 52) - 1);
    if re > 0 {
        ((1u64 << 52) | frac, re - 1023)
    } else {
        let lz = frac.leading_zeros() as i32;
        let sh = lz - 11;
        (frac << sh, -1022 - sh)
    }
}

/// Correctly-rounded `hypot(x, y)` in binary64 (`<= 0.5 ULP`, bit-identical to `crates/verify-math`).
pub fn cr_hypot(x: f64, y: f64) -> f64 {
    let ux = x.to_bits();
    let uy = y.to_bits();
    if cr_isinf_u(ux) || cr_isinf_u(uy) {
        return cr_inf(false);
    }
    if cr_isnan_u(ux) || cr_isnan_u(uy) {
        return cr_qnan();
    }
    let mut a = cr_fabs(x);
    let mut b = cr_fabs(y);
    if a < b {
        core::mem::swap(&mut a, &mut b);
    }
    if b == 0.0 {
        return a;
    }
    let (ma, ea) = unpack_pos_f64(a);
    let (mb, eb) = unpack_pos_f64(b);
    let d = ea - eb;
    if d >= 54 {
        return a;
    }
    let (ma_lo, ma_hi) = if d == 0 {
        (ma, 0)
    } else {
        (ma << d, ma >> (64 - d))
    };
    let mut sq_a = u128_sqr_exact(ma_lo, ma_hi);
    let sq_b = u128_sqr_exact(mb, 0);
    u256_add(&mut sq_a, &sq_b);

    let k = (64 - d) as usize;
    u256_shl(&mut sq_a, 2 * k);
    let (r_lo, r_hi, exact_zero) = u256_isqrt_exact(&sq_a);

    let lz = r_hi.leading_zeros();
    let bit_len = 128 - (lz as i32);
    let bf = BigF {
        m: [
            u64::from(!exact_zero),
            0,
            r_lo << lz,
            (r_hi << lz) | if lz > 0 { r_lo >> (64 - lz) } else { 0 },
        ],
        exp: (ea - 116) + (bit_len - 1),
        sign: false,
        is_zero: false,
    };
    bf_to_f64_rne(bf)
}

/// Correctly-rounded pure-Rust `sqrt(x)` in binary64 (`<= 0.5 ULP`, zero host `libm`).
pub fn cr_sqrt(x: f64) -> f64 {
    let u = x.to_bits();
    if cr_isnan_u(u) {
        return cr_qnan();
    }
    if cr_iszero_u(u) {
        return x; // preserves +/-0.0
    }
    if cr_sign_u(u) {
        return cr_qnan();
    }
    if cr_isinf_u(u) {
        return cr_inf(false);
    }
    // Exact integer square root on 128-bit shifted mantissa -> 100% IEEE 754 RNE.
    let (m, e) = unpack_pos_f64(x);
    // x = m * 2^(e - 52). Make exponent even:
    let (m_adj, e_even) = if (e & 1) != 0 {
        (m << 1, e - 1)
    } else {
        (m, e)
    };
    // Shift left by 128 bits (64 pairs) so root has 116-117 exact bits + sticky!
    let s = [0u64, 0u64, m_adj, 0u64];
    let (r_lo, r_hi, exact_zero) = u256_isqrt_exact(&s);
    // sqrt(m_adj * 2^128) = r * 2^0 => sqrt(x) = r * 2^((e_even - 52)/2 - 64) = r * 2^(e_even/2 - 90)
    // Wait: s = m_adj * 2^128; sqrt(s) = sqrt(m_adj) * 2^64.
    // x = m_adj * 2^(e_even - 52), so sqrt(x) = sqrt(m_adj) * 2^(e_even/2 - 26)
    //                                         = sqrt(s) * 2^(e_even/2 - 90).
    // Normalize (r_hi, r_lo):
    let (m3, m2, bit_len) = if r_hi != 0 {
        let lz = r_hi.leading_zeros();
        let bl = 128 - (lz as i32);
        let top = (r_hi << lz) | if lz > 0 { r_lo >> (64 - lz) } else { 0 };
        let next = r_lo << lz;
        (top, next, bl)
    } else {
        let lz = r_lo.leading_zeros();
        let bl = 64 - (lz as i32);
        (r_lo << lz, 0, bl)
    };
    let bf = BigF {
        m: [u64::from(!exact_zero), 0, m2, m3],
        exp: (e_even / 2 - 90) + (bit_len - 1),
        sign: false,
        is_zero: false,
    };
    bf_to_f64_rne(bf)
}

/// Pure-Rust IEEE-754 `floor(x)` with zero host `libm` dependency.
pub fn cr_floor(x: f64) -> f64 {
    let u = x.to_bits();
    let e = (((u >> 52) & 0x7ff) as i32) - 1023;
    if e >= 52 {
        return x; // already integer, Inf, or NaN
    }
    let sign = cr_sign_u(u);
    if e < 0 {
        if (u & CR_ABS_MASK) == 0 {
            return x;
        }
        return if sign { -1.0 } else { 0.0 };
    }
    let mask = (1u64 << (52 - e)) - 1;
    if (u & mask) == 0 {
        return x;
    }
    let trunc_u = u & !mask;
    if sign {
        f64::from_bits(trunc_u) - 1.0
    } else {
        f64::from_bits(trunc_u)
    }
}

/// Pure-Rust IEEE-754 `ceil(x)` with zero host `libm` dependency.
pub fn cr_ceil(x: f64) -> f64 {
    let u = x.to_bits();
    let e = (((u >> 52) & 0x7ff) as i32) - 1023;
    if e >= 52 {
        return x;
    }
    let sign = cr_sign_u(u);
    if e < 0 {
        if (u & CR_ABS_MASK) == 0 {
            return x;
        }
        return if sign { -0.0 } else { 1.0 };
    }
    let mask = (1u64 << (52 - e)) - 1;
    if (u & mask) == 0 {
        return x;
    }
    let trunc_u = u & !mask;
    if sign {
        f64::from_bits(trunc_u)
    } else {
        f64::from_bits(trunc_u) + 1.0
    }
}

/// Pure-Rust Euclidean remainder `x.rem_euclid(rhs)` without host `libm`.
pub fn cr_rem_euclid(x: f64, rhs: f64) -> f64 {
    if !x.is_finite() || !rhs.is_finite() || rhs == 0.0 {
        return cr_qnan();
    }
    let arhs = cr_fabs(rhs);
    let q = cr_floor(x / arhs);
    let mut r = x - q * arhs;
    if r < 0.0 {
        r += arhs;
    }
    if r >= arhs {
        r -= arhs;
    }
    if r == 0.0 { 0.0 } else { r }
}

const DD_EXP2_TAB: [CrDd; 64] = [
    CrDd { hi: f64::from_bits(0x3ff0_0000_0000_0000), lo: f64::from_bits(0x0000_0000_0000_0000) },
    CrDd { hi: f64::from_bits(0x3ff0_2c9a_3e77_8061), lo: f64::from_bits(0xbc71_9083_535b_085d) },
    CrDd { hi: f64::from_bits(0x3ff0_59b0_d315_8574), lo: f64::from_bits(0x3c8d_73e2_a475_b465) },
    CrDd { hi: f64::from_bits(0x3ff0_8745_1875_9bc8), lo: f64::from_bits(0x3c61_86be_4bb2_84ff) },
    CrDd { hi: f64::from_bits(0x3ff0_b558_6cf9_890f), lo: f64::from_bits(0x3c98_a62e_4adc_610b) },
    CrDd { hi: f64::from_bits(0x3ff0_e3ec_32d3_d1a2), lo: f64::from_bits(0x3c40_3a17_27c5_7b53) },
    CrDd { hi: f64::from_bits(0x3ff1_1301_d012_5b51), lo: f64::from_bits(0xbc96_c510_3944_9b3a) },
    CrDd { hi: f64::from_bits(0x3ff1_429a_aea9_2de0), lo: f64::from_bits(0xbc93_2fbf_9af1_369e) },
    CrDd { hi: f64::from_bits(0x3ff1_72b8_3c7d_517b), lo: f64::from_bits(0xbc81_9041_b9d7_8a76) },
    CrDd { hi: f64::from_bits(0x3ff1_a35b_eb6f_cb75), lo: f64::from_bits(0x3c8e_5b4c_7b49_68e4) },
    CrDd { hi: f64::from_bits(0x3ff1_d487_3168_b9aa), lo: f64::from_bits(0x3c9e_016e_00a2_643c) },
    CrDd { hi: f64::from_bits(0x3ff2_063b_8862_8cd6), lo: f64::from_bits(0x3c8d_c775_814a_8495) },
    CrDd { hi: f64::from_bits(0x3ff2_387a_6e75_6238), lo: f64::from_bits(0x3c99_b07e_b6c7_0573) },
    CrDd { hi: f64::from_bits(0x3ff2_6b45_65e2_7cdd), lo: f64::from_bits(0x3c82_bd33_9940_e9d9) },
    CrDd { hi: f64::from_bits(0x3ff2_9e9d_f51f_dee1), lo: f64::from_bits(0x3c86_12e8_afad_1255) },
    CrDd { hi: f64::from_bits(0x3ff2_d285_a6e4_030b), lo: f64::from_bits(0x3c90_0247_54db_41d5) },
    CrDd { hi: f64::from_bits(0x3ff3_06fe_0a31_b715), lo: f64::from_bits(0x3c86_f46a_d231_82e4) },
    CrDd { hi: f64::from_bits(0x3ff3_3c08_b264_16ff), lo: f64::from_bits(0x3c93_2721_8436_59a6) },
    CrDd { hi: f64::from_bits(0x3ff3_71a7_373a_a9cb), lo: f64::from_bits(0xbc96_3aea_bf42_eae2) },
    CrDd { hi: f64::from_bits(0x3ff3_a7db_34e5_9ff7), lo: f64::from_bits(0xbc75_e436_d661_f5e3) },
    CrDd { hi: f64::from_bits(0x3ff3_dea6_4c12_3422), lo: f64::from_bits(0x3c8a_da09_11f0_9ebc) },
    CrDd { hi: f64::from_bits(0x3ff4_160a_21f7_2e2a), lo: f64::from_bits(0xbc5e_f369_1c30_9278) },
    CrDd { hi: f64::from_bits(0x3ff4_4e08_6061_892d), lo: f64::from_bits(0x3c48_9b7a_04ef_80d0) },
    CrDd { hi: f64::from_bits(0x3ff4_86a2_b5c1_3cd0), lo: f64::from_bits(0x3c73_c1a3_b690_62f0) },
    CrDd { hi: f64::from_bits(0x3ff4_bfda_d536_2a27), lo: f64::from_bits(0x3c7d_4397_afec_42e2) },
    CrDd { hi: f64::from_bits(0x3ff4_f9b2_769d_2ca7), lo: f64::from_bits(0xbc94_b309_d259_57e3) },
    CrDd { hi: f64::from_bits(0x3ff5_342b_569d_4f82), lo: f64::from_bits(0xbc80_7abe_1db1_3cad) },
    CrDd { hi: f64::from_bits(0x3ff5_6f47_36b5_27da), lo: f64::from_bits(0x3c99_bb2c_011d_93ad) },
    CrDd { hi: f64::from_bits(0x3ff5_ab07_dd48_5429), lo: f64::from_bits(0x3c96_324c_0546_47ad) },
    CrDd { hi: f64::from_bits(0x3ff5_e76f_15ad_2148), lo: f64::from_bits(0x3c9b_a6f9_3080_e65e) },
    CrDd { hi: f64::from_bits(0x3ff6_247e_b03a_5585), lo: f64::from_bits(0xbc93_83c1_7e40_b497) },
    CrDd { hi: f64::from_bits(0x3ff6_6238_8255_2225), lo: f64::from_bits(0xbc9b_b609_8759_1c34) },
    CrDd { hi: f64::from_bits(0x3ff6_a09e_667f_3bcd), lo: f64::from_bits(0xbc9b_dd34_13b2_6456) },
    CrDd { hi: f64::from_bits(0x3ff6_dfb2_3c65_1a2f), lo: f64::from_bits(0xbc6b_be3a_683c_88ab) },
    CrDd { hi: f64::from_bits(0x3ff7_1f75_e8ec_5f74), lo: f64::from_bits(0xbc81_6e47_8688_7a99) },
    CrDd { hi: f64::from_bits(0x3ff7_5feb_5642_67c9), lo: f64::from_bits(0xbc90_2459_5731_6dd3) },
    CrDd { hi: f64::from_bits(0x3ff7_a114_73eb_0187), lo: f64::from_bits(0xbc84_1577_ee04_992f) },
    CrDd { hi: f64::from_bits(0x3ff7_e2f3_36cf_4e62), lo: f64::from_bits(0x3c70_5d02_ba15_797e) },
    CrDd { hi: f64::from_bits(0x3ff8_2589_994c_ce13), lo: f64::from_bits(0xbc9d_4c1d_d415_32d8) },
    CrDd { hi: f64::from_bits(0x3ff8_68d9_9b44_92ed), lo: f64::from_bits(0xbc9f_c6f8_9bd4_f6ba) },
    CrDd { hi: f64::from_bits(0x3ff8_ace5_422a_a0db), lo: f64::from_bits(0x3c96_e9f1_5686_4b27) },
    CrDd { hi: f64::from_bits(0x3ff8_f1ae_9915_7736), lo: f64::from_bits(0x3c85_cc13_a2e3_976c) },
    CrDd { hi: f64::from_bits(0x3ff9_3737_b0cd_c5e5), lo: f64::from_bits(0xbc67_5fc7_81b5_7ebc) },
    CrDd { hi: f64::from_bits(0x3ff9_7d82_9fde_4e50), lo: f64::from_bits(0xbc9d_185b_7c1b_85d1) },
    CrDd { hi: f64::from_bits(0x3ff9_c491_82a3_f090), lo: f64::from_bits(0x3c7c_7c46_b071_f2be) },
    CrDd { hi: f64::from_bits(0x3ffa_0c66_7b5d_e565), lo: f64::from_bits(0xbc93_5949_5d1c_d533) },
    CrDd { hi: f64::from_bits(0x3ffa_5503_b23e_255d), lo: f64::from_bits(0xbc9d_2f6e_db8d_41e1) },
    CrDd { hi: f64::from_bits(0x3ffa_9e6b_5579_fdbf), lo: f64::from_bits(0x3c90_fac9_0ef7_fd31) },
    CrDd { hi: f64::from_bits(0x3ffa_e89f_995a_d3ad), lo: f64::from_bits(0x3c97_a1cd_345d_cc81) },
    CrDd { hi: f64::from_bits(0x3ffb_33a2_b84f_15fb), lo: f64::from_bits(0xbc62_805e_3084_d708) },
    CrDd { hi: f64::from_bits(0x3ffb_7f76_f2fb_5e47), lo: f64::from_bits(0xbc75_584f_7e54_ac3b) },
    CrDd { hi: f64::from_bits(0x3ffb_cc1e_904b_c1d2), lo: f64::from_bits(0x3c82_3dd0_7a2d_9e84) },
    CrDd { hi: f64::from_bits(0x3ffc_199b_dd85_529c), lo: f64::from_bits(0x3c81_1065_8950_48dd) },
    CrDd { hi: f64::from_bits(0x3ffc_67f1_2e57_d14b), lo: f64::from_bits(0x3c92_884d_ff48_3cad) },
    CrDd { hi: f64::from_bits(0x3ffc_b720_dcef_9069), lo: f64::from_bits(0x3c75_03cb_d1e9_49db) },
    CrDd { hi: f64::from_bits(0x3ffd_072d_4a07_897c), lo: f64::from_bits(0xbc9c_bc37_4379_7a9c) },
    CrDd { hi: f64::from_bits(0x3ffd_5818_dcfb_a487), lo: f64::from_bits(0x3c82_ed02_d75b_3707) },
    CrDd { hi: f64::from_bits(0x3ffd_a9e6_03db_3285), lo: f64::from_bits(0x3c9c_2300_696d_b532) },
    CrDd { hi: f64::from_bits(0x3ffd_fc97_337b_9b5f), lo: f64::from_bits(0xbc91_a5cd_4f18_4b5c) },
    CrDd { hi: f64::from_bits(0x3ffe_502e_e78b_3ff6), lo: f64::from_bits(0x3c83_9e89_80a9_cc8f) },
    CrDd { hi: f64::from_bits(0x3ffe_a4af_a2a4_90da), lo: f64::from_bits(0xbc9e_9c23_179c_2893) },
    CrDd { hi: f64::from_bits(0x3ffe_fa1b_ee61_5a27), lo: f64::from_bits(0x3c9d_c7f4_86a4_b6b0) },
    CrDd { hi: f64::from_bits(0x3fff_5076_5b6e_4540), lo: f64::from_bits(0x3c99_d3e1_2dd8_a18b) },
    CrDd { hi: f64::from_bits(0x3fff_a7c1_819e_90d8), lo: f64::from_bits(0x3c87_4853_f3a5_931e) },
];

const DD_EXP_C: [CrDd; 10] = [
    CrDd { hi: f64::from_bits(0x3fe0_0000_0000_0000), lo: f64::from_bits(0x0000_0000_0000_0000) },
    CrDd { hi: f64::from_bits(0x3fc5_5555_5555_5555), lo: f64::from_bits(0x3c65_5555_5555_5555) },
    CrDd { hi: f64::from_bits(0x3fa5_5555_5555_5555), lo: f64::from_bits(0x3c45_5555_5555_5555) },
    CrDd { hi: f64::from_bits(0x3f81_1111_1111_1111), lo: f64::from_bits(0x3c01_1111_1111_1111) },
    CrDd { hi: f64::from_bits(0x3f56_c16c_16c1_6c17), lo: f64::from_bits(0xbbef_49f4_9f49_f49f) },
    CrDd { hi: f64::from_bits(0x3f2a_01a0_1a01_a01a), lo: f64::from_bits(0x3b6a_01a0_1a01_a01a) },
    CrDd { hi: f64::from_bits(0x3efa_01a0_1a01_a01a), lo: f64::from_bits(0x3b3a_01a0_1a01_a01a) },
    CrDd { hi: f64::from_bits(0x3ec7_1de3_a556_c734), lo: f64::from_bits(0xbb6c_154f_8ddc_6c00) },
    CrDd { hi: f64::from_bits(0x3e92_7e4f_b778_9f5c), lo: f64::from_bits(0x3b3c_bbc0_5b4f_a99a) },
    CrDd { hi: f64::from_bits(0x3e5a_e645_67f5_44e4), lo: f64::from_bits(0xbafc_062e_06d1_f209) },
];

fn bf_exp_fallback(x: f64) -> f64 {
    // Phase 2: 256-bit software floating-point fallback (~244 exact bits).
    let z = x * CR_INV_LN2;
    let m = if z >= 0.0 { (z + 0.5) as i32 } else { (z - 0.5) as i32 };
    let bx = bf_from_f64(x);
    let mut r = if m == 0 {
        bx
    } else {
        bf_sub(bx, bf_mul(bf_from_f64(f64::from(m)), BF_LN2))
    };
    if !r.is_zero {
        r.exp -= 5;
    }
    let mut term = BF_ONE;
    let mut sum = BF_ONE;
    for n in 1u32..=36 {
        term = bf_div_u32(bf_mul(term, r), n);
        sum = bf_add(sum, term);
        if term.is_zero || term.exp < sum.exp - 260 {
            break;
        }
    }
    for _ in 0..5 {
        sum = bf_mul(sum, sum);
    }
    sum.exp += m;
    bf_to_f64_rne(sum)
}

/// Correctly-rounded `exp(x)` in binary64 (`<= 0.5 ULP`, bit-identical to `crates/verify-math`).
pub fn cr_exp(x: f64) -> f64 {
    let u = x.to_bits();
    if cr_isnan_u(u) {
        return cr_qnan();
    }
    if cr_isinf_u(u) {
        return if cr_sign_u(u) { cr_zero(false) } else { cr_inf(false) };
    }
    if cr_fabs(x) < CR_TWO_POW_M54 {
        return 1.0;
    }
    if x >= 710.0 {
        return cr_inf(false);
    }
    if x <= -746.0 {
        return cr_zero(false);
    }

    // Phase 1: fast double-double path for guaranteed-normal output range [-707, 708].
    if (-707.0..=708.0).contains(&x) {
        let z = x * CR_INV_LN2_64;
        let k = if z >= 0.0 { (z + 0.5) as i64 } else { (z - 0.5) as i64 };
        let m = (if k >= 0 { k / 64 } else { (k - 63) / 64 }) as i32;
        let j = (k - i64::from(m) * 64) as usize;
        let kf = k as f64;

        let r0 = dd_two_sum(x, -(kf * CR_LN2_64_L1));
        let corr = dd_two_sum(kf * CR_LN2_64_L2, kf * CR_LN2_64_L3);
        let r = dd_sub(r0, corr);

        let mut p = DD_EXP_C[9];
        for i in (0..9).rev() {
            p = dd_add(DD_EXP_C[i], dd_mul(p, r));
        }
        let r2 = dd_mul(r, r);
        let exp_r = dd_add(CrDd { hi: 1.0, lo: 0.0 }, dd_add(r, dd_mul(r2, p)));
        let v = dd_mul(DD_EXP2_TAB[j], exp_r);

        let err = v.hi * CR_TWO_POW_M96;
        if let Some(out) = dd_ziv_ok(v, err) {
            let scale = f64::from_bits(((m + 1023) as u64) << 52);
            return out * scale;
        }
    }

    bf_exp_fallback(x)
}

const DD_LN_TAB: [CrDd; 65] = [
    CrDd { hi: f64::from_bits(0x0000_0000_0000_0000), lo: f64::from_bits(0x0000_0000_0000_0000) },
    CrDd { hi: f64::from_bits(0x3f8f_c0a8_b0fc_03e4), lo: f64::from_bits(0xbc18_3092_c596_42a1) },
    CrDd { hi: f64::from_bits(0x3f9f_829b_0e78_3300), lo: f64::from_bits(0x3c33_3e3f_04f1_ef23) },
    CrDd { hi: f64::from_bits(0x3fa7_7458_f632_dcfc), lo: f64::from_bits(0x3c41_8d3c_a87b_9296) },
    CrDd { hi: f64::from_bits(0x3faf_0a30_c011_62a6), lo: f64::from_bits(0x3c48_5f32_5c5b_bacd) },
    CrDd { hi: f64::from_bits(0x3fb3_41d7_961b_d1d1), lo: f64::from_bits(0xbc5b_599f_227b_ecbb) },
    CrDd { hi: f64::from_bits(0x3fb6_f0d2_8ae5_6b4c), lo: f64::from_bits(0xbc59_06d9_9184_b992) },
    CrDd { hi: f64::from_bits(0x3fba_926d_3a4a_d563), lo: f64::from_bits(0x3c59_42f4_8aa7_0ea9) },
    CrDd { hi: f64::from_bits(0x3fbe_2707_6e2a_f2e6), lo: f64::from_bits(0xbc36_1578_001e_0162) },
    CrDd { hi: f64::from_bits(0x3fc0_d77e_7cd0_8e59), lo: f64::from_bits(0x3c69_a5dc_5e90_30ac) },
    CrDd { hi: f64::from_bits(0x3fc2_9552_f81f_f523), lo: f64::from_bits(0x3c63_0177_1c40_7dbf) },
    CrDd { hi: f64::from_bits(0x3fc4_4d2b_6ccb_7d1e), lo: f64::from_bits(0x3c69_f4f6_543e_1f88) },
    CrDd { hi: f64::from_bits(0x3fc5_ff30_70a7_93d4), lo: f64::from_bits(0xbc5b_c60e_fafc_6f6e) },
    CrDd { hi: f64::from_bits(0x3fc7_ab89_0210_d909), lo: f64::from_bits(0x3c4b_e36b_2d6a_0608) },
    CrDd { hi: f64::from_bits(0x3fc9_525a_9cf4_56b4), lo: f64::from_bits(0x3c6d_904c_1d4e_2e26) },
    CrDd { hi: f64::from_bits(0x3fca_f3c9_4e80_bff3), lo: f64::from_bits(0xbc53_98cf_f364_1985) },
    CrDd { hi: f64::from_bits(0x3fcc_8ff7_c79a_9a22), lo: f64::from_bits(0xbc64_f689_f843_4012) },
    CrDd { hi: f64::from_bits(0x3fce_2707_6e2a_f2e6), lo: f64::from_bits(0xbc46_1578_001e_0162) },
    CrDd { hi: f64::from_bits(0x3fcf_b918_6d5e_3e2b), lo: f64::from_bits(0xbc6c_aaae_64f2_1acb) },
    CrDd { hi: f64::from_bits(0x3fd0_a324_e273_90e3), lo: f64::from_bits(0x3c77_dcfd_e806_1c03) },
    CrDd { hi: f64::from_bits(0x3fd1_675c_abab_a60e), lo: f64::from_bits(0x3c2c_e63e_ab88_3717) },
    CrDd { hi: f64::from_bits(0x3fd2_2941_fbcf_7966), lo: f64::from_bits(0xbc77_6f5e_b096_28af) },
    CrDd { hi: f64::from_bits(0x3fd2_e8e2_bae1_1d31), lo: f64::from_bits(0xbc78_f4cd_b95e_bdf9) },
    CrDd { hi: f64::from_bits(0x3fd3_a64c_5569_45ea), lo: f64::from_bits(0xbc6c_6865_1945_f97c) },
    CrDd { hi: f64::from_bits(0x3fd4_618b_c21c_5ec2), lo: f64::from_bits(0x3c7f_42de_cdec_cf1d) },
    CrDd { hi: f64::from_bits(0x3fd5_1aad_872d_f82d), lo: f64::from_bits(0x3c43_927a_c19f_55e3) },
    CrDd { hi: f64::from_bits(0x3fd5_d1bd_bf58_09ca), lo: f64::from_bits(0x3c74_2363_83dc_7fe1) },
    CrDd { hi: f64::from_bits(0x3fd6_86c8_1e9b_14af), lo: f64::from_bits(0xbc6d_dea0_f7f5_8e3d) },
    CrDd { hi: f64::from_bits(0x3fd7_39d7_f6bb_d007), lo: f64::from_bits(0xbc78_c76c_eb01_4b04) },
    CrDd { hi: f64::from_bits(0x3fd7_eaf8_3b82_afc3), lo: f64::from_bits(0x3c79_2ce9_79ed_2950) },
    CrDd { hi: f64::from_bits(0x3fd8_9a33_86c1_425b), lo: f64::from_bits(0xbc72_9639_dfbb_f0fb) },
    CrDd { hi: f64::from_bits(0x3fd9_4794_1c21_16fb), lo: f64::from_bits(0xbc71_6cc8_bae0_bbe4) },
    CrDd { hi: f64::from_bits(0x3fd9_f323_ecbf_984c), lo: f64::from_bits(0xbc4a_92e5_1321_7f5c) },
    CrDd { hi: f64::from_bits(0x3fda_9cec_9a9a_084a), lo: f64::from_bits(0xbc7c_adec_02b4_36af) },
    CrDd { hi: f64::from_bits(0x3fdb_44f7_7bcc_8f63), lo: f64::from_bits(0xbc7c_d044_9545_9c78) },
    CrDd { hi: f64::from_bits(0x3fdb_eb4d_9da7_1b7c), lo: f64::from_bits(0xbc40_f3c5_90a8_87ca) },
    CrDd { hi: f64::from_bits(0x3fdc_8ff7_c79a_9a22), lo: f64::from_bits(0xbc74_f689_f843_4012) },
    CrDd { hi: f64::from_bits(0x3fdd_32fe_7e00_ebd5), lo: f64::from_bits(0x3c78_77b2_32fa_fa37) },
    CrDd { hi: f64::from_bits(0x3fdd_d46a_04c1_c4a1), lo: f64::from_bits(0xbc70_4676_56d8_b892) },
    CrDd { hi: f64::from_bits(0x3fde_7442_61d6_8788), lo: f64::from_bits(0xbc5c_825c_90c3_44b9) },
    CrDd { hi: f64::from_bits(0x3fdf_128f_5faf_06ed), lo: f64::from_bits(0xbc73_28df_13bb_38c3) },
    CrDd { hi: f64::from_bits(0x3fdf_af58_8f78_f31f), lo: f64::from_bits(0xbc63_2826_0d8a_bca0) },
    CrDd { hi: f64::from_bits(0x3fe0_2552_a5a5_d0ff), lo: f64::from_bits(0xbc7c_b1cb_5140_8c00) },
    CrDd { hi: f64::from_bits(0x3fe0_723e_5c1c_df40), lo: f64::from_bits(0x3c83_95e5_8e24_45bb) },
    CrDd { hi: f64::from_bits(0x3fe0_be72_e425_2a83), lo: f64::from_bits(0xbc82_59da_1133_0801) },
    CrDd { hi: f64::from_bits(0x3fe1_09f3_9e2d_4c97), lo: f64::from_bits(0xbc30_e09b_27a4_373a) },
    CrDd { hi: f64::from_bits(0x3fe1_54c3_d2f4_d5ea), lo: f64::from_bits(0xbc85_9c33_171a_6876) },
    CrDd { hi: f64::from_bits(0x3fe1_9ee6_b467_c96f), lo: f64::from_bits(0xbc79_d1a1_1443_f10c) },
    CrDd { hi: f64::from_bits(0x3fe1_e85f_5e70_40d0), lo: f64::from_bits(0x3c7e_f62c_d2f9_f1e3) },
    CrDd { hi: f64::from_bits(0x3fe2_3130_d7be_bf43), lo: f64::from_bits(0xbc8f_4872_5e37_4d6e) },
    CrDd { hi: f64::from_bits(0x3fe2_795e_1289_b11b), lo: f64::from_bits(0xbc64_87c0_c246_978e) },
    CrDd { hi: f64::from_bits(0x3fe2_c0e9_ed44_8e8c), lo: f64::from_bits(0xbc81_a158_f391_7586) },
    CrDd { hi: f64::from_bits(0x3fe3_07d7_334f_10be), lo: f64::from_bits(0x3c6f_b590_a1f5_66da) },
    CrDd { hi: f64::from_bits(0x3fe3_4e28_9d9c_e1d3), lo: f64::from_bits(0x3c66_eb92_d885_ce4f) },
    CrDd { hi: f64::from_bits(0x3fe3_93e0_d356_2a1a), lo: f64::from_bits(0xbc85_8eef_67f2_483a) },
    CrDd { hi: f64::from_bits(0x3fe3_d902_6a71_56fb), lo: f64::from_bits(0xbc86_fef6_70bd_4b62) },
    CrDd { hi: f64::from_bits(0x3fe4_1d8f_e846_72ae), lo: f64::from_bits(0x3c89_192f_30bd_1806) },
    CrDd { hi: f64::from_bits(0x3fe4_618b_c21c_5ec2), lo: f64::from_bits(0x3c8f_42de_cdec_cf1d) },
    CrDd { hi: f64::from_bits(0x3fe4_a4f8_5db0_3ebb), lo: f64::from_bits(0x3c31_3dfa_3d37_61b6) },
    CrDd { hi: f64::from_bits(0x3fe4_e7d8_11b7_5bb1), lo: f64::from_bits(0xbc88_d3d9_ea6e_9ea9) },
    CrDd { hi: f64::from_bits(0x3fe5_2a2d_265b_c5ab), lo: f64::from_bits(0xbc61_8837_50ea_4d0a) },
    CrDd { hi: f64::from_bits(0x3fe5_6bf9_d5b3_f399), lo: f64::from_bits(0x3c80_4718_85cd_8ff3) },
    CrDd { hi: f64::from_bits(0x3fe5_ad40_4c35_9f2d), lo: f64::from_bits(0xbc43_5955_683f_7196) },
    CrDd { hi: f64::from_bits(0x3fe5_ee02_a924_1675), lo: f64::from_bits(0x3c8c_3582_57f4_9082) },
    CrDd { hi: f64::from_bits(0x3fe6_2e42_fefa_39ef), lo: f64::from_bits(0x3c7a_bc9e_3b39_803f) },
];

const DD_INV_ODD: [CrDd; 10] = [
    CrDd { hi: f64::from_bits(0x3fd5_5555_5555_5555), lo: f64::from_bits(0x3c75_5555_5555_5555) },
    CrDd { hi: f64::from_bits(0x3fc9_9999_9999_999a), lo: f64::from_bits(0xbc69_9999_9999_999a) },
    CrDd { hi: f64::from_bits(0x3fc2_4924_9249_2492), lo: f64::from_bits(0x3c62_4924_9249_2492) },
    CrDd { hi: f64::from_bits(0x3fbc_71c7_1c71_c71c), lo: f64::from_bits(0x3c5c_71c7_1c71_c71c) },
    CrDd { hi: f64::from_bits(0x3fb7_45d1_745d_1746), lo: f64::from_bits(0xbc47_45d1_745d_1746) },
    CrDd { hi: f64::from_bits(0x3fb3_b13b_13b1_3b14), lo: f64::from_bits(0xbc53_b13b_13b1_3b14) },
    CrDd { hi: f64::from_bits(0x3fb1_1111_1111_1111), lo: f64::from_bits(0x3c31_1111_1111_1111) },
    CrDd { hi: f64::from_bits(0x3fae_1e1e_1e1e_1e1e), lo: f64::from_bits(0x3c2e_1e1e_1e1e_1e1e) },
    CrDd { hi: f64::from_bits(0x3faa_f286_bca1_af28), lo: f64::from_bits(0x3c4a_f286_bca1_af28) },
    CrDd { hi: f64::from_bits(0x3fa8_6186_1861_8618), lo: f64::from_bits(0x3c48_6186_1861_8618) },
];

fn bf_ln_fallback(mut e: i32, mut m: f64) -> f64 {
    // Phase 2: 256-bit software floating-point fallback (~248 exact bits).
    if m >= CR_SQRT2 {
        m *= 0.5;
        e += 1;
    }
    let mut t = bf_from_f64(m - 1.0);
    let ln_m = if t.is_zero {
        bf_zero(false)
    } else {
        let mut halvings = 0i32;
        while !t.is_zero && t.exp >= -5 {
            let s = bf_sqrt(bf_add(BF_ONE, t));
            t = bf_div(t, bf_add(BF_ONE, s));
            halvings += 1;
        }
        let mut two = BF_ONE;
        two.exp = 1;
        let u_bf = bf_div(t, bf_add(two, t));
        let u2_bf = bf_mul(u_bf, u_bf);
        let mut p_bf = u_bf;
        let mut sum = u_bf;
        for k in 1u32..=30 {
            p_bf = bf_mul(p_bf, u2_bf);
            let term = bf_div_u32(p_bf, 2 * k + 1);
            sum = bf_add(sum, term);
            if term.is_zero || term.exp < sum.exp - 260 {
                break;
            }
        }
        sum.exp += halvings + 1;
        sum
    };
    let res = if e == 0 {
        ln_m
    } else {
        bf_add(bf_mul(bf_from_f64(f64::from(e)), BF_LN2), ln_m)
    };
    bf_to_f64_rne(res)
}

#[inline]
fn unpack_ln_f64(u: u64) -> (i32, f64) {
    let re = ((u >> 52) & 0x7ff) as i32;
    let frac = u & ((1u64 << 52) - 1);
    if re > 0 {
        (re - 1023, f64::from_bits((0x3ffu64 << 52) | frac))
    } else {
        let lz = frac.leading_zeros() as i32;
        let sh = lz - 11;
        let m_sig = (frac << sh) & ((1u64 << 52) - 1);
        (-1022 - sh, f64::from_bits((0x3ffu64 << 52) | m_sig))
    }
}

/// Correctly-rounded `ln(x)` in binary64 (`<= 0.5 ULP`, bit-identical to `crates/verify-math`).
pub fn cr_ln(x: f64) -> f64 {
    let u = x.to_bits();
    if cr_isnan_u(u) {
        return cr_qnan();
    }
    if cr_iszero_u(u) {
        return cr_inf(true);
    }
    if cr_sign_u(u) {
        return cr_qnan();
    }
    if cr_isinf_u(u) {
        return cr_inf(false);
    }
    if u == 0x3ff0_0000_0000_0000 {
        return cr_zero(false);
    }

    // Phase 1a: near-1.0 fast double-double path [0.9375, 1.0625] (zero cancellation).
    let near_one = (0.9375..=1.0625).contains(&x);
    if near_one {
        let t = x - 1.0;
        let u_dd = dd_div(CrDd { hi: t, lo: 0.0 }, dd_two_sum(2.0, t));
        let u2 = dd_mul(u_dd, u_dd);
        let mut p = DD_INV_ODD[9];
        for k in (0..9).rev() {
            p = dd_add(DD_INV_ODD[k], dd_mul(p, u2));
        }
        let s = dd_add(u_dd, dd_mul(u_dd, dd_mul(u2, p)));
        let v = CrDd {
            hi: s.hi * 2.0,
            lo: s.lo * 2.0,
        };
        if let Some(out) = dd_ziv_ok(v, cr_fabs(v.hi) * CR_TWO_POW_M92) {
            return out;
        }
    }

    // Unpack positive finite x (normal or subnormal) as x = m * 2^e, m in [1.0, 2.0).
    let (e, m) = unpack_ln_f64(u);

    // Phase 1b: general fast double-double path using 65-entry table.
    if !near_one {
        let idx = ((m - 1.0) * 64.0 + 0.5) as usize;
        let c = 1.0 + (idx as f64) * 0.015625;
        let u_dd = dd_div(CrDd { hi: m - c, lo: 0.0 }, dd_two_sum(m, c));
        let u2 = dd_mul(u_dd, u_dd);
        let mut p = DD_INV_ODD[5];
        for k in (0..5).rev() {
            p = dd_add(DD_INV_ODD[k], dd_mul(p, u2));
        }
        let s = dd_add(u_dd, dd_mul(u_dd, dd_mul(u2, p)));
        let poly = CrDd {
            hi: s.hi * 2.0,
            lo: s.lo * 2.0,
        };
        let ef = f64::from(e);
        let eln2 = dd_add(
            dd_two_sum(ef * CR_LN2_HI, ef * CR_LN2_MID),
            CrDd {
                hi: ef * CR_LN2_LO,
                lo: 0.0,
            },
        );
        let v = dd_add(eln2, dd_add(DD_LN_TAB[idx], poly));
        let err = cr_fabs(v.hi) * CR_TWO_POW_M90 + CR_TWO_POW_M98;
        if let Some(out) = dd_ziv_ok(v, err) {
            return out;
        }
    }

    bf_ln_fallback(e, m)
}

/// Deterministic `base^exp` for non-negative `base` (`base >= 0.0`), evaluated as
/// `cr_exp(exp * cr_ln(base))` for finite `base > 0.0` (matching Verge's `f^0.65`
/// thermal fan convection contract with bit-exact cross-OS / `wasm32` parity).
///
/// Special cases:
/// - `NaN` in either argument or `base < 0.0` -> canonical quiet `NaN`
/// - `exp == ±0.0` (with `base >= 0.0`) -> `1.0`
/// - `base == 1.0` (with non-NaN `exp`) -> `1.0`
/// - `base == ±0.0`: `exp > 0.0 -> +0.0`, `exp < 0.0 -> +Inf`
/// - `base == +Inf`: `exp > 0.0 -> +Inf`, `exp < 0.0 -> +0.0`
/// - `exp == ±Inf` (with finite `base > 0.0`, `base != 1.0`): standard IEEE 754 `pow` limit
#[inline]
pub fn cr_powf_pos(base: f64, exp: f64) -> f64 {
    let ub = base.to_bits();
    let ue = exp.to_bits();
    if cr_isnan_u(ub) || cr_isnan_u(ue) {
        return cr_qnan();
    }
    if base < 0.0 {
        return cr_qnan();
    }
    if cr_iszero_u(ue) || base == 1.0 {
        return 1.0;
    }
    if cr_iszero_u(ub) {
        return if cr_sign_u(ue) { cr_inf(false) } else { 0.0 };
    }
    if cr_isinf_u(ub) {
        return if cr_sign_u(ue) { 0.0 } else { cr_inf(false) };
    }
    if cr_isinf_u(ue) {
        let gt1 = base > 1.0;
        let pos_exp = !cr_sign_u(ue);
        return if gt1 == pos_exp { cr_inf(false) } else { 0.0 };
    }
    cr_exp(exp * cr_ln(base))
}

#[cfg(test)]
mod exp_ln_unit_tests {
    use super::{bf_exp_fallback, bf_ln_fallback, cr_exp, cr_ln, cr_powf_pos, unpack_ln_f64};

    #[test]
    fn no_std_cr_exp_ln_special_values_and_boundaries() {
        const QNAN: u64 = 0x7ff8_0000_0000_0000;
        const PINF: u64 = 0x7ff0_0000_0000_0000;
        const NINF: u64 = 0xfff0_0000_0000_0000;
        const PZERO: u64 = 0x0000_0000_0000_0000;
        const ONE: u64 = 0x3ff0_0000_0000_0000;

        // cr_exp special values & exact overflow/underflow/tiny thresholds
        assert_eq!(cr_exp(f64::NAN).to_bits(), QNAN);
        assert_eq!(cr_exp(f64::INFINITY).to_bits(), PINF);
        assert_eq!(cr_exp(f64::NEG_INFINITY).to_bits(), PZERO);
        assert_eq!(cr_exp(0.0).to_bits(), ONE);
        assert_eq!(cr_exp(-0.0).to_bits(), ONE);
        assert_eq!(cr_exp(f64::from_bits(0x4086_2e42_fefa_39ef)).to_bits(), 0x7fef_ffff_ffff_ff2a);
        assert_eq!(cr_exp(f64::from_bits(0x4086_2e42_fefa_39f0)).to_bits(), PINF);
        assert_eq!(cr_exp(f64::from_bits(0xc087_4910_d52d_3051)).to_bits(), 0x0000_0000_0000_0001);
        assert_eq!(cr_exp(f64::from_bits(0xc087_4910_d52d_3052)).to_bits(), PZERO);
        assert_eq!(cr_exp(f64::from_bits(0x3c9f_ffff_ffff_ffff)).to_bits(), ONE);
        assert_eq!(cr_exp(f64::from_bits(0x3ca0_0000_0000_0000)).to_bits(), 0x3ff0_0000_0000_0001);
        assert_eq!(cr_exp(f64::from_bits(0xbc90_0000_0000_0000)).to_bits(), ONE);
        assert_eq!(cr_exp(f64::from_bits(0xbc90_0000_0000_0001)).to_bits(), 0x3fef_ffff_ffff_ffff);

        // cr_ln special values, near-1 midpoint ties, and subnormals
        assert_eq!(cr_ln(f64::NAN).to_bits(), QNAN);
        assert_eq!(cr_ln(-1.0).to_bits(), QNAN);
        assert_eq!(cr_ln(f64::NEG_INFINITY).to_bits(), QNAN);
        assert_eq!(cr_ln(0.0).to_bits(), NINF);
        assert_eq!(cr_ln(-0.0).to_bits(), NINF);
        assert_eq!(cr_ln(f64::INFINITY).to_bits(), PINF);
        assert_eq!(cr_ln(1.0).to_bits(), PZERO);
        assert_eq!(cr_ln(f64::from_bits(0x3ff0_0000_0000_0001)).to_bits(), 0x3caf_ffff_ffff_ffff);
        assert_eq!(cr_ln(f64::from_bits(0x3fef_ffff_ffff_ffff)).to_bits(), 0xbca0_0000_0000_0000);
        assert_eq!(cr_ln(f64::from_bits(0x3fef_ffff_ffff_fffe)).to_bits(), 0xbcb0_0000_0000_0001);
        assert_eq!(cr_ln(f64::from_bits(0x0000_0000_0000_0001)).to_bits(), 0xc087_4385_446d_71c3);

        // cr_powf_pos contract
        assert_eq!(cr_powf_pos(0.0, 0.65).to_bits(), PZERO);
        assert_eq!(cr_powf_pos(1.0, 0.65).to_bits(), ONE);
        assert_eq!(cr_powf_pos(0.5, 0.65).to_bits(), cr_exp(0.65 * cr_ln(0.5)).to_bits());
        assert_eq!(cr_powf_pos(-0.1, 0.65).to_bits(), QNAN);
    }

    #[test]
    fn phase1_and_phase2_bigf_agree_bit_for_bit() {
        // Verify Phase-1 DD fast path and Phase-2 256-bit BigF agree identically across regimes
        let exp_samples: &[f64] = &[
            -706.5, -500.0, -100.0, -10.0, -1.0, -0.6931471805599453, -0.1, -1e-6, -1e-12,
            1e-12, 1e-6, 0.0054, 0.1, 0.6931471805599453, 1.0, 10.0, 100.0, 500.0, 707.5,
        ];
        for &x in exp_samples {
            assert_eq!(cr_exp(x).to_bits(), bf_exp_fallback(x).to_bits());
        }

        let ln_samples: &[f64] = &[
            f64::from_bits(0x0000_0000_0000_0001),
            f64::from_bits(0x000f_ffff_ffff_ffff),
            f64::from_bits(0x0010_0000_0000_0000),
            1e-100,
            0.25,
            0.5,
            0.7071067811865475,
            0.9374999,
            0.9375,
            0.999999999999,
            1.0 - 1e-12,
            1.0 + 1e-12,
            1.0625,
            1.0625001,
            1.414213562373095,
            1.4142135623730951,
            2.0,
            2.718281828459045,
            100.0,
            1e100,
            f64::MAX,
        ];
        for &x in ln_samples {
            let (e, m) = unpack_ln_f64(x.to_bits());
            assert_eq!(cr_ln(x).to_bits(), bf_ln_fallback(e, m).to_bits());
        }
    }
}
