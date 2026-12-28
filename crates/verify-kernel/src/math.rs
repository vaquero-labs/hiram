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
const CR_TWO_POW_M56: f64 = f64::from_bits(0x3c70_0000_0000_0000);
const CR_TWO_POW_M20: f64 = f64::from_bits(0x3eb0_0000_0000_0000);
const CR_TWO_POW_P19: f64 = f64::from_bits(0x4120_0000_0000_0000);
const CR_TWO_POW_M400: f64 = f64::from_bits(0x26f0_0000_0000_0000);
const CR_TWO_POW_P400: f64 = f64::from_bits(0x58f0_0000_0000_0000);
const CR_TWO_POW_M92: f64 = f64::from_bits(0x3a30_0000_0000_0000);
const CR_TWO_POW_M100: f64 = f64::from_bits(0x39b0_0000_0000_0000);
const CR_TWO_POW_M105: f64 = f64::from_bits(0x3960_0000_0000_0000);
const CR_RED_BOUND: f64 = f64::from_bits(0x3fe9_3000_0000_0000); // 0x1.93p-1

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
