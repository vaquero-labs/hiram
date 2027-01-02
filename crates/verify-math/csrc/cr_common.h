/*
 * Correctly-rounded binary64 math primitives (CORE-MATH / Ziv two-phase style,
 * compiled with -ffp-contract=off, zero host libm dependencies).
 *
 * Fast path: exact non-FMA Dekker/Veltkamp double-double arithmetic (~105 bits)
 * with provable Ziv rounding check.
 * Accurate fallback path: normalized 256-bit software floating point (`bigf_t`)
 * plus 1536-bit Payne-Hanek range reduction (`2/pi`), guaranteeing exact IEEE 754
 * roundTiesToEven (<= 0.5 ULP) across all Lefevre-Muller worst-case inputs and
 * all normal, subnormal, extreme-exponent, signed-zero, Inf, and NaN cases.
 */

#ifndef HIRAM_CR_COMMON_H
#define HIRAM_CR_COMMON_H

#include <stdint.h>
#include <string.h>

#if defined(__clang__) || defined(__GNUC__)
#pragma STDC FP_CONTRACT OFF
#endif

static inline uint64_t cr_f64_to_u64(double x) {
    uint64_t u;
    memcpy(&u, &x, sizeof(u));
    return u;
}

static inline double cr_u64_to_f64(uint64_t u) {
    double x;
    memcpy(&x, &u, sizeof(x));
    return x;
}

#define CR_QNAN_BITS UINT64_C(0x7ff8000000000000)
#define CR_INF_BITS  UINT64_C(0x7ff0000000000000)
#define CR_SIGN_MASK UINT64_C(0x8000000000000000)
#define CR_ABS_MASK  UINT64_C(0x7fffffffffffffff)

static inline double cr_qnan(void) { return cr_u64_to_f64(CR_QNAN_BITS); }
static inline double cr_inf(int sign) {
    return cr_u64_to_f64(CR_INF_BITS | (sign ? CR_SIGN_MASK : 0));
}
static inline double cr_zero(int sign) {
    return cr_u64_to_f64(sign ? CR_SIGN_MASK : 0);
}
static inline double cr_fabs(double x) {
    return cr_u64_to_f64(cr_f64_to_u64(x) & CR_ABS_MASK);
}
static inline double cr_copysign(double mag, double sgn) {
    return cr_u64_to_f64((cr_f64_to_u64(mag) & CR_ABS_MASK) | (cr_f64_to_u64(sgn) & CR_SIGN_MASK));
}
static inline int cr_isnan_u(uint64_t u) { return (u & CR_ABS_MASK) > CR_INF_BITS; }
static inline int cr_isinf_u(uint64_t u) { return (u & CR_ABS_MASK) == CR_INF_BITS; }
static inline int cr_iszero_u(uint64_t u) { return (u & CR_ABS_MASK) == 0; }
static inline int cr_sign_u(uint64_t u) { return (int)(u >> 63); }

/* Exact binary64 constants */
#define CR_PI_HI        0x1.921fb54442d18p+1
#define CR_PI_LO        0x1.1a62633145c07p-53
#define CR_PI_2_HI      0x1.921fb54442d18p+0
#define CR_PI_2_MID     0x1.1a62633145c07p-54
#define CR_PI_2_LO     -0x1.f1976b7ed8fbcp-110
#define CR_PI_4_HI      0x1.921fb54442d18p-1
#define CR_THREE_PI_4   0x1.2d97c7f3321d2p+1

/* ---------------- Portable 64x64->128 helper ---------------- */

typedef struct {
    uint64_t lo;
    uint64_t hi;
} cr_u128;

static inline cr_u128 cr_mul64(uint64_t a, uint64_t b) {
    cr_u128 r;
#if defined(__SIZEOF_INT128__)
    __uint128_t p = (__uint128_t)a * (__uint128_t)b;
    r.lo = (uint64_t)p;
    r.hi = (uint64_t)(p >> 64);
#else
    uint64_t a0 = a & 0xffffffffULL, a1 = a >> 32;
    uint64_t b0 = b & 0xffffffffULL, b1 = b >> 32;
    uint64_t p00 = a0 * b0;
    uint64_t p01 = a0 * b1;
    uint64_t p10 = a1 * b0;
    uint64_t p11 = a1 * b1;
    uint64_t mid = (p00 >> 32) + (p01 & 0xffffffffULL) + (p10 & 0xffffffffULL);
    r.lo = (p00 & 0xffffffffULL) | (mid << 32);
    r.hi = p11 + (p01 >> 32) + (p10 >> 32) + (mid >> 32);
#endif
    return r;
}

static inline int cr_clz64(uint64_t x) {
    if (x == 0) return 64;
#if defined(__clang__) || defined(__GNUC__)
    return __builtin_clzll(x);
#else
    int n = 0;
    if ((x & UINT64_C(0xffffffff00000000)) == 0) { n += 32; x <<= 32; }
    if ((x & UINT64_C(0xffff000000000000)) == 0) { n += 16; x <<= 16; }
    if ((x & UINT64_C(0xff00000000000000)) == 0) { n += 8;  x <<= 8;  }
    if ((x & UINT64_C(0xf000000000000000)) == 0) { n += 4;  x <<= 4;  }
    if ((x & UINT64_C(0xc000000000000000)) == 0) { n += 2;  x <<= 2;  }
    if ((x & UINT64_C(0x8000000000000000)) == 0) { n += 1; }
    return n;
#endif
}

/* ---------------- Non-FMA Dekker/Veltkamp Double-Double ---------------- */

typedef struct {
    double hi;
    double lo;
} cr_dd;

static inline cr_dd dd_quick_two_sum(double a, double b) {
    double s = a + b;
    double e = b - (s - a);
    cr_dd r = {s, e};
    return r;
}

static inline cr_dd dd_two_sum(double a, double b) {
    double s = a + b;
    double v = s - a;
    double e = (a - (s - v)) + (b - v);
    cr_dd r = {s, e};
    return r;
}

/* Veltkamp split (works identically with -ffp-contract=off, zero FMA dependency). */
static inline void dd_split(double a, double *hi, double *lo) {
    const double c = 134217729.0; /* 2^27 + 1 */
    double t = c * a;
    double ahi = t - (t - a);
    *hi = ahi;
    *lo = a - ahi;
}

static inline cr_dd dd_two_prod(double a, double b) {
    double p = a * b;
    double ahi, alo, bhi, blo;
    dd_split(a, &ahi, &alo);
    dd_split(b, &bhi, &blo);
    double err = ((ahi * bhi - p) + ahi * blo + alo * bhi) + alo * blo;
    cr_dd r = {p, err};
    return r;
}

static inline cr_dd dd_add(cr_dd a, cr_dd b) {
    cr_dd s = dd_two_sum(a.hi, b.hi);
    cr_dd t = dd_two_sum(a.lo, b.lo);
    s.lo += t.hi;
    s = dd_quick_two_sum(s.hi, s.lo);
    s.lo += t.lo;
    return dd_quick_two_sum(s.hi, s.lo);
}

static inline cr_dd dd_sub(cr_dd a, cr_dd b) {
    cr_dd nb = {-b.hi, -b.lo};
    return dd_add(a, nb);
}

static inline cr_dd dd_mul(cr_dd a, cr_dd b) {
    cr_dd p = dd_two_prod(a.hi, b.hi);
    p.lo += a.hi * b.lo + a.lo * b.hi;
    return dd_quick_two_sum(p.hi, p.lo);
}

static inline cr_dd dd_mul_d(cr_dd a, double b) {
    cr_dd p = dd_two_prod(a.hi, b);
    p.lo += a.lo * b;
    return dd_quick_two_sum(p.hi, p.lo);
}

static inline cr_dd dd_div(cr_dd a, cr_dd b) {
    double q1 = a.hi / b.hi;
    cr_dd r = dd_sub(a, dd_mul_d(b, q1));
    double q2 = r.hi / b.hi;
    r = dd_sub(r, dd_mul_d(b, q2));
    double q3 = r.hi / b.hi;
    cr_dd s = dd_quick_two_sum(q1, q2);
    return dd_add(s, (cr_dd){q3, 0.0});
}

/* Ziv rounding test: returns 1 if `hi + lo` with absolute error <= `err`
 * provably rounds to the exact same binary64 value `out`. */
static inline int dd_ziv_ok(cr_dd v, double err, double *out) {
    double hi = v.hi;
    double lo = v.lo;
    double up = hi + (lo + err);
    double dn = hi + (lo - err);
    if (cr_f64_to_u64(up) == cr_f64_to_u64(dn)) {
        *out = up;
        return 1;
    }
    return 0;
}

/* ---------------- Normalized 256-bit Software Float (`bigf_t`) ----------------
 * Value = (-1)^sign * (m / 2^255) * 2^exp, where m = sum_{i=0..3} m[i]*2^(64*i)
 * and 2^255 <= m < 2^256 (i.e. MSB bit 63 of m[3] is 1 whenever is_zero == 0).
 */

typedef struct {
    uint64_t m[4];
    int32_t exp;
    int8_t sign;
    int8_t is_zero;
} bigf_t;

static const bigf_t BF_PI = {
    {UINT64_C(0x020bbea63b139b22), UINT64_C(0x29024e088a67cc74),
     UINT64_C(0xc4c6628b80dc1cd1), UINT64_C(0xc90fdaa22168c234)},
    1, 0, 0
};

static const bigf_t BF_PI_2 = {
    {UINT64_C(0x020bbea63b139b22), UINT64_C(0x29024e088a67cc74),
     UINT64_C(0xc4c6628b80dc1cd1), UINT64_C(0xc90fdaa22168c234)},
    0, 0, 0
};

static const bigf_t BF_PI_4 = {
    {UINT64_C(0x020bbea63b139b22), UINT64_C(0x29024e088a67cc74),
     UINT64_C(0xc4c6628b80dc1cd1), UINT64_C(0xc90fdaa22168c234)},
    -1, 0, 0
};

static const bigf_t BF_ONE = {
    {0, 0, 0, UINT64_C(0x8000000000000000)},
    0, 0, 0
};

static const bigf_t BF_LN2 = {
    {UINT64_C(0x8a0d175b8baafa2c), UINT64_C(0x40f343267298b62d),
     UINT64_C(0xc9e3b39803f2f6af), UINT64_C(0xb17217f7d1cf79ab)},
    -1, 0, 0
};

static inline bigf_t bf_zero(int sign) {
    bigf_t z;
    z.m[0] = z.m[1] = z.m[2] = z.m[3] = 0;
    z.exp = 0;
    z.sign = (int8_t)(sign ? 1 : 0);
    z.is_zero = 1;
    return z;
}

static inline bigf_t bf_neg(bigf_t a) {
    a.sign ^= 1;
    return a;
}

static inline bigf_t bf_abs(bigf_t a) {
    a.sign = 0;
    return a;
}

/* Decrement a positive bigf_t by 1 ULP of its 256-bit mantissa (representing
 * exact mathematical `a - eps` where `0 < eps < 2^-255 * a`, breaking exact
 * binary64 halfway ties strictly downward toward zero as required for atan(r) < r). */
static inline bigf_t bf_sub_tiny_eps(bigf_t a) {
    if (a.is_zero) return a;
    if (a.m[0] == 0 && a.m[1] == 0 && a.m[2] == 0 && a.m[3] == UINT64_C(0x8000000000000000)) {
        a.m[0] = ~UINT64_C(0);
        a.m[1] = ~UINT64_C(0);
        a.m[2] = ~UINT64_C(0);
        a.m[3] = ~UINT64_C(0);
        a.exp -= 1;
        return a;
    }
    uint64_t borrow = 1;
    for (int i = 0; i < 4 && borrow; i++) {
        uint64_t old = a.m[i];
        a.m[i] = old - borrow;
        borrow = (old == 0) ? 1ULL : 0ULL;
    }
    return a;
}

static inline bigf_t bf_from_f64(double x) {
    uint64_t u = cr_f64_to_u64(x);
    int sign = cr_sign_u(u);
    uint64_t abs_u = u & CR_ABS_MASK;
    if (abs_u == 0) {
        return bf_zero(sign);
    }
    int32_t re = (int32_t)(abs_u >> 52);
    uint64_t frac = abs_u & ((UINT64_C(1) << 52) - 1);
    bigf_t r;
    r.m[0] = r.m[1] = r.m[2] = 0;
    r.sign = (int8_t)sign;
    r.is_zero = 0;
    if (re > 0) {
        r.m[3] = ((UINT64_C(1) << 52) | frac) << 11;
        r.exp = re - 1023;
    } else {
        int lz = cr_clz64(frac);
        r.m[3] = frac << lz;
        r.exp = -1022 - (lz - 11);
    }
    return r;
}

/* Exact IEEE 754 binary64 roundTiesToEven conversion from normalized 256-bit bigf_t. */
static inline double bf_to_f64_rne(bigf_t a) {
    if (a.is_zero) {
        return cr_zero(a.sign);
    }
    uint64_t sbit = a.sign ? CR_SIGN_MASK : 0;
    if (a.exp > 1023) {
        return cr_u64_to_f64(sbit | CR_INF_BITS);
    }
    if (a.exp >= -1022) {
        uint64_t sig = a.m[3] >> 11;
        uint64_t round_bit = (a.m[3] >> 10) & 1ULL;
        uint64_t sticky = ((a.m[3] & 0x3ffULL) | a.m[2] | a.m[1] | a.m[0]) != 0;
        if (round_bit && (sticky || (sig & 1ULL))) {
            sig += 1;
        }
        int32_t exp = a.exp;
        if (sig == (UINT64_C(1) << 53)) {
            sig >>= 1;
            exp += 1;
            if (exp > 1023) {
                return cr_u64_to_f64(sbit | CR_INF_BITS);
            }
        }
        uint64_t bits = sbit | ((uint64_t)(exp + 1023) << 52) | (sig & ((UINT64_C(1) << 52) - 1));
        return cr_u64_to_f64(bits);
    }
    /* Subnormal / underflow range: a.exp <= -1023 */
    int32_t k = (-1022) - a.exp; /* >= 1 */
    if (k > 54) {
        return cr_zero(a.sign);
    }
    int32_t sh = 11 + k; /* 12 .. 65 */
    uint64_t sig = 0;
    uint64_t round_bit = 0;
    uint64_t sticky = 0;
    if (sh < 64) {
        sig = a.m[3] >> sh;
        round_bit = (a.m[3] >> (sh - 1)) & 1ULL;
        uint64_t low_mask = (UINT64_C(1) << (sh - 1)) - 1;
        sticky = ((a.m[3] & low_mask) | a.m[2] | a.m[1] | a.m[0]) != 0;
    } else if (sh == 64) {
        sig = 0;
        round_bit = (a.m[3] >> 63) & 1ULL;
        sticky = ((a.m[3] & ((UINT64_C(1) << 63) - 1)) | a.m[2] | a.m[1] | a.m[0]) != 0;
    } else {
        /* sh == 65: strictly < 0.5 * 2^-1074 */
        return cr_zero(a.sign);
    }
    if (round_bit && (sticky || (sig & 1ULL))) {
        sig += 1;
    }
    if (sig == (UINT64_C(1) << 52)) {
        /* Rounded up into smallest normal (exp = -1022, raw exp = 1). */
        return cr_u64_to_f64(sbit | (UINT64_C(1) << 52));
    }
    return cr_u64_to_f64(sbit | sig);
}

static inline int bf_cmp_abs(bigf_t a, bigf_t b) {
    if (a.is_zero && b.is_zero) return 0;
    if (a.is_zero) return -1;
    if (b.is_zero) return 1;
    if (a.exp != b.exp) return (a.exp > b.exp) ? 1 : -1;
    for (int i = 3; i >= 0; i--) {
        if (a.m[i] != b.m[i]) return (a.m[i] > b.m[i]) ? 1 : -1;
    }
    return 0;
}

/* Right shift 5-limb value `v[0..5]` (v[0] is guard limb) by `sh` bits (0 <= sh < 320),
 * preserving sticky bit in bit 0 of v[0]. */
static inline void bf_shr5(uint64_t v[5], int sh) {
    if (sh <= 0) return;
    if (sh >= 320) {
        uint64_t any = (v[0] | v[1] | v[2] | v[3] | v[4]) != 0;
        v[0] = any; v[1] = v[2] = v[3] = v[4] = 0;
        return;
    }
    int ws = sh / 64;
    int bs = sh % 64;
    uint64_t sticky = 0;
    for (int i = 0; i < ws; i++) {
        if (v[i] != 0) sticky = 1;
    }
    if (ws > 0) {
        for (int i = 0; i < 5 - ws; i++) v[i] = v[i + ws];
        for (int i = 5 - ws; i < 5; i++) v[i] = 0;
    }
    if (bs > 0) {
        if ((v[0] & ((UINT64_C(1) << bs) - 1)) != 0) sticky = 1;
        for (int i = 0; i < 4; i++) {
            v[i] = (v[i] >> bs) | (v[i + 1] << (64 - bs));
        }
        v[4] >>= bs;
    }
    v[0] |= sticky;
}

/* Normalize 5-limb (v[0]=guard, v[1..4]=main) into bigf_t with round-to-nearest. */
static inline bigf_t bf_norm5(uint64_t v[5], int32_t exp, int sign) {
    if ((v[4] | v[3] | v[2] | v[1] | v[0]) == 0) {
        return bf_zero(sign);
    }
    /* Find highest set bit across v[4..0] */
    int top = 4;
    while (top > 0 && v[top] == 0) top--;
    int lz = cr_clz64(v[top]);
    int lshift = (4 - top) * 64 + lz;
    if (lshift > 0) {
        int ws = lshift / 64;
        int bs = lshift % 64;
        if (ws > 0) {
            for (int i = 4; i >= ws; i--) v[i] = v[i - ws];
            for (int i = 0; i < ws; i++) v[i] = 0;
        }
        if (bs > 0) {
            for (int i = 4; i > 0; i--) {
                v[i] = (v[i] << bs) | (v[i - 1] >> (64 - bs));
            }
            v[0] <<= bs;
        }
        exp -= lshift;
    }
    /* Round v[1..4] using v[0] */
    uint64_t rb = v[0] >> 63;
    uint64_t st = (v[0] & ((UINT64_C(1) << 63) - 1)) != 0;
    bigf_t r;
    r.m[0] = v[1]; r.m[1] = v[2]; r.m[2] = v[3]; r.m[3] = v[4];
    r.exp = exp;
    r.sign = (int8_t)(sign ? 1 : 0);
    r.is_zero = 0;
    if (rb && (st || (r.m[0] & 1ULL))) {
        uint64_t c = 1;
        for (int i = 0; i < 4 && c; i++) {
            r.m[i] += c;
            c = (r.m[i] == 0) ? 1 : 0;
        }
        if (c) {
            r.m[3] = UINT64_C(0x8000000000000000);
            r.m[2] = r.m[1] = r.m[0] = 0;
            r.exp += 1;
        }
    }
    return r;
}

static inline bigf_t bf_add(bigf_t a, bigf_t b) {
    if (a.is_zero) return b;
    if (b.is_zero) return a;
    if (bf_cmp_abs(a, b) < 0) {
        bigf_t tmp = a; a = b; b = tmp;
    }
    int32_t diff = a.exp - b.exp;
    if (diff > 270) {
        return a;
    }
    uint64_t va[5] = {0, a.m[0], a.m[1], a.m[2], a.m[3]};
    uint64_t vb[5] = {0, b.m[0], b.m[1], b.m[2], b.m[3]};
    bf_shr5(vb, diff);
    uint64_t res[5];
    if (a.sign == b.sign) {
        uint64_t carry = 0;
        for (int i = 0; i < 5; i++) {
            uint64_t s1 = va[i] + vb[i];
            uint64_t c1 = (s1 < va[i]) ? 1ULL : 0ULL;
            uint64_t s2 = s1 + carry;
            uint64_t c2 = (s2 < s1) ? 1ULL : 0ULL;
            res[i] = s2;
            carry = c1 + c2;
        }
        if (carry) {
            uint64_t st = res[0] & 1ULL;
            for (int i = 0; i < 4; i++) {
                res[i] = (res[i] >> 1) | (res[i + 1] << 63);
            }
            res[4] = (res[4] >> 1) | UINT64_C(0x8000000000000000);
            res[0] |= st;
            return bf_norm5(res, a.exp + 1, a.sign);
        }
        return bf_norm5(res, a.exp, a.sign);
    } else {
        uint64_t borrow = 0;
        for (int i = 0; i < 5; i++) {
            uint64_t d1 = va[i] - vb[i];
            uint64_t b1 = (va[i] < vb[i]) ? 1ULL : 0ULL;
            uint64_t d2 = d1 - borrow;
            uint64_t b2 = (d1 < borrow) ? 1ULL : 0ULL;
            res[i] = d2;
            borrow = b1 + b2;
        }
        return bf_norm5(res, a.exp, a.sign);
    }
}

static inline bigf_t bf_sub(bigf_t a, bigf_t b) {
    return bf_add(a, bf_neg(b));
}

static inline bigf_t bf_mul(bigf_t a, bigf_t b) {
    int sign = a.sign ^ b.sign;
    if (a.is_zero || b.is_zero) {
        return bf_zero(sign);
    }
    uint64_t p[8] = {0, 0, 0, 0, 0, 0, 0, 0};
    for (int i = 0; i < 4; i++) {
        uint64_t carry = 0;
        for (int j = 0; j < 4; j++) {
            cr_u128 prod = cr_mul64(a.m[i], b.m[j]);
            uint64_t s1 = p[i + j] + prod.lo;
            uint64_t c1 = (s1 < p[i + j]) ? 1ULL : 0ULL;
            uint64_t s2 = s1 + carry;
            uint64_t c2 = (s2 < s1) ? 1ULL : 0ULL;
            p[i + j] = s2;
            carry = prod.hi + c1 + c2;
        }
        p[i + 4] += carry;
    }
    /* p is in [2^510, 2^512), so either p[7] bit 63 is 1 or bit 62 is 1. */
    uint64_t sticky = (p[0] | p[1] | p[2]) != 0;
    uint64_t v[5] = {p[3] | sticky, p[4], p[5], p[6], p[7]};
    return bf_norm5(v, a.exp + b.exp + 1, sign);
}

static inline bigf_t bf_div_u32(bigf_t a, uint32_t d) {
    if (a.is_zero) return a;
    uint64_t rem = 0;
    uint64_t q[5] = {0, 0, 0, 0, 0};
    /* Divide 320-bit numerator {0, m[0], m[1], m[2], m[3]} by d */
    for (int i = 4; i >= 0; i--) {
        uint64_t cur = (i == 0) ? 0 : a.m[i - 1];
        /* Divide (rem << 64 | cur) by d using two 32-bit steps (portable, zero u128 div needed). */
        uint64_t hi_num = (rem << 32) | (cur >> 32);
        uint64_t q_hi = hi_num / d;
        rem = hi_num % d;
        uint64_t lo_num = (rem << 32) | (cur & 0xffffffffULL);
        uint64_t q_lo = lo_num / d;
        rem = lo_num % d;
        q[i] = (q_hi << 32) | q_lo;
    }
    if (rem != 0) q[0] |= 1ULL;
    return bf_norm5(q, a.exp, a.sign);
}

/* Pure C99 binary64 sqrt seed without host libm (exact to 53 bits in 6 Newton steps). */
static inline double cr_f64_sqrt_seed(double x) {
    uint64_t u = cr_f64_to_u64(x);
    int32_t re = (int32_t)((u >> 52) & 0x7ff);
    int32_t e = re - 1023;
    /* Scale x into [1, 4) by subtracting even exponent */
    int32_t half_e = (e >= 0) ? (e / 2) : ((e - 1) / 2);
    uint64_t scaled_u = ((uint64_t)(re - 2 * half_e) << 52) | (u & ((UINT64_C(1) << 52) - 1));
    double s = cr_u64_to_f64(scaled_u);
    double y = 0.5 * (s + 1.0);
    for (int i = 0; i < 6; i++) {
        y = 0.5 * (y + s / y);
    }
    uint64_t yu = cr_f64_to_u64(y);
    int32_t yre = (int32_t)((yu >> 52) & 0x7ff) + half_e;
    return cr_u64_to_f64(((uint64_t)yre << 52) | (yu & ((UINT64_C(1) << 52) - 1)));
}

static inline bigf_t bf_div(bigf_t a, bigf_t b) {
    int sign = a.sign ^ b.sign;
    if (a.is_zero) return bf_zero(sign);
    /* Scale b to exponent 0 so reciprocal seed stays in [0.5, 1.0]. */
    int32_t shift_e = b.exp;
    bigf_t bs = b;
    bs.exp = 0;
    bs.sign = 0;
    double b_f64 = bf_to_f64_rne(bs);
    bigf_t x = bf_from_f64(1.0 / b_f64);
    bigf_t two = BF_ONE;
    two.exp = 1;
    for (int i = 0; i < 3; i++) {
        /* x = x * (2 - bs * x) : 53 -> 106 -> 212 -> 424 bits */
        bigf_t t = bf_sub(two, bf_mul(bs, x));
        x = bf_mul(x, t);
    }
    bigf_t q = bf_mul(bf_abs(a), x);
    q.exp -= shift_e;
    q.sign = (int8_t)sign;
    return q;
}

static inline bigf_t bf_sqrt(bigf_t a) {
    if (a.is_zero) return bf_zero(a.sign);
    int32_t e = a.exp;
    int32_t half_e = (e >= 0) ? (e / 2) : ((e - 1) / 2);
    bigf_t s = a;
    s.exp = e - 2 * half_e; /* 0 or 1, so s in [1, 4) */
    s.sign = 0;
    double y0 = cr_f64_sqrt_seed(bf_to_f64_rne(s));
    bigf_t y = bf_from_f64(y0);
    for (int i = 0; i < 3; i++) {
        /* y = 0.5 * (y + s / y) */
        bigf_t sum = bf_add(y, bf_div(s, y));
        sum.exp -= 1;
        y = sum;
    }
    y.exp += half_e;
    y.sign = 0;
    return y;
}

/* ---------------- 1536-bit Payne-Hanek Range Reduction ----------------
 * 24 x 64-bit fractional words of 2/pi = sum_{j=0}^{23} W[j] * 2^(-64*(j+1)).
 */
static const uint64_t CR_TWO_OVER_PI[24] = {
    UINT64_C(0xa2f9836e4e441529),
    UINT64_C(0xfc2757d1f534ddc0),
    UINT64_C(0xdb6295993c439041),
    UINT64_C(0xfe5163abdebbc561),
    UINT64_C(0xb7246e3a424dd2e0),
    UINT64_C(0x06492eea09d1921c),
    UINT64_C(0xfe1deb1cb129a73e),
    UINT64_C(0xe88235f52ebb4484),
    UINT64_C(0xe99c7026b45f7e41),
    UINT64_C(0x3991d639835339f4),
    UINT64_C(0x9c845f8bbdf9283b),
    UINT64_C(0x1ff897ffde05980f),
    UINT64_C(0xef2f118b5a0a6d1f),
    UINT64_C(0x6d367ecf27cb09b7),
    UINT64_C(0x4f463f669e5fea2d),
    UINT64_C(0x7527bac7ebe5f17b),
    UINT64_C(0x3d0739f78a5292ea),
    UINT64_C(0x6bfb5fb11f8d5d08),
    UINT64_C(0x56033046fc7b6bab),
    UINT64_C(0xf0cfbc209af4361d),
    UINT64_C(0xa9e391615ee61b08),
    UINT64_C(0x6599855f14a06840),
    UINT64_C(0x8dffd8804d732731),
    UINT64_C(0x06061556ca73a8c9),
};

/* Reduce any finite |x| >= pi/4 via exact 1536-bit Payne-Hanek:
 *   |x| = quad * (pi/2) + r, with r in [-pi/4, pi/4] to >250 exact bits.
 * Returns quadrant mod 4 in *quad_out and signed normalized r in *r_out.
 */
static inline void cr_payne_hanek_reduce(double abs_x, int *quad_out, bigf_t *r_out) {
    uint64_t u = cr_f64_to_u64(abs_x);
    int32_t re = (int32_t)((u >> 52) & 0x7ff);
    uint64_t sig = (UINT64_C(1) << 52) | (u & ((UINT64_C(1) << 52) - 1));
    int32_t b = (re - 1023) - 52; /* |x| = sig * 2^b, b >= -53 */

    /* Choose starting word j0 such that all words j < j0 contribute exact multiples of 4:
     * word j contributes sig * W[j] * 2^(b - 64*(j+1)). Multiple of 4 iff b - 64*(j+1) >= 2. */
    int j0 = 0;
    if (b >= 66) {
        j0 = (b - 2) / 64;
    }
    /* Accumulate 8 consecutive words W[j0 .. j0+7] * sig into 9-limb little-endian buffer
     * acc[0..8], where acc[0] has weight 2^(b - 64*(j0 + 8)). */
    uint64_t acc[9] = {0, 0, 0, 0, 0, 0, 0, 0, 0};
    for (int k = 0; k < 8; k++) {
        int widx = j0 + (7 - k);
        uint64_t w = (widx < 24) ? CR_TWO_OVER_PI[widx] : 0;
        cr_u128 p = cr_mul64(sig, w);
        uint64_t s1 = acc[k] + p.lo;
        uint64_t c1 = (s1 < acc[k]) ? 1ULL : 0ULL;
        acc[k] = s1;
        uint64_t s2 = acc[k + 1] + p.hi;
        uint64_t c2 = (s2 < acc[k + 1]) ? 1ULL : 0ULL;
        uint64_t s3 = s2 + c1;
        uint64_t c3 = (s3 < s2) ? 1ULL : 0ULL;
        acc[k + 1] = s3;
        uint64_t carry = c2 + c3;
        for (int t = k + 2; t < 9 && carry; t++) {
            acc[t] += carry;
            carry = (acc[t] == 0) ? 1ULL : 0ULL;
        }
    }

    /* Position of the binary point (bit 0 = 2^0) inside the 576-bit integer acc[0..8]:
     * LSB of acc[0] has exponent e0 = b - 64*(j0 + 8), so bit 0 is at bit index bp = -e0. */
    int bp = 64 * (j0 + 8) - b; /* Always in [449, 565] -> 449+ fractional bits! */
    int bp_word = bp / 64;
    int bp_bit = bp % 64;

    /* Extract the 2-bit integer quadrant q = floor(acc / 2^bp) mod 4. */
    uint64_t q_bits = 0;
    if (bp_word < 9) {
        q_bits = acc[bp_word] >> bp_bit;
        if (bp_bit > 62 && bp_word + 1 < 9) {
            q_bits |= acc[bp_word + 1] << (64 - bp_bit);
        }
    }
    int quad = (int)(q_bits & 3ULL);

    /* Extract 384 fractional bits immediately below bit bp into frac[0..5] (frac[5] MSB = bit bp-1). */
    uint64_t frac[6] = {0, 0, 0, 0, 0, 0};
    for (int i = 0; i < 6; i++) {
        /* Top bit of frac[5-i] is bit bp - 1 - 64*i; LSB is bp - 64*(i+1). */
        int lo_pos = bp - 64 * (i + 1);
        int w = lo_pos / 64;
        int sh = lo_pos % 64;
        if (sh < 0) { sh += 64; w -= 1; }
        uint64_t lo_part = (w >= 0 && w < 9) ? (acc[w] >> sh) : 0;
        uint64_t hi_part = (sh > 0 && w + 1 >= 0 && w + 1 < 9) ? (acc[w + 1] << (64 - sh)) : 0;
        frac[5 - i] = lo_part | hi_part;
    }

    /* If frac >= 0.5 (MSB bit 63 of frac[5] is 1), round up quadrant and negate: f = 1 - frac. */
    int r_sign = 0;
    if (frac[5] >> 63) {
        quad = (quad + 1) & 3;
        r_sign = 1;
        /* Two's complement of 384-bit frac = 2^384 - frac */
        uint64_t carry = 1;
        for (int i = 0; i < 6; i++) {
            uint64_t inv = ~frac[i];
            uint64_t sum = inv + carry;
            carry = (sum < inv) ? 1ULL : 0ULL;
            frac[i] = sum;
        }
    }

    /* Normalize 384-bit frac (value = frac * 2^-384, in [0, 0.5]) into bigf_t. */
    int top = 5;
    while (top >= 0 && frac[top] == 0) top--;
    if (top < 0) {
        *quad_out = quad;
        *r_out = bf_zero(r_sign);
        return;
    }
    int lz = cr_clz64(frac[top]);
    int lshift = (5 - top) * 64 + lz; /* Leading zeros below binary point (>= 1) */
    int32_t f_exp = -1 - lshift;
    /* Extract top 5 limbs starting from bit (383 - lshift) down */
    uint64_t norm[5] = {0, 0, 0, 0, 0};
    for (int i = 0; i < 5; i++) {
        int src_msb = 383 - lshift - 64 * i;
        int src_lsb = src_msb - 63;
        int w = (src_lsb >= 0) ? (src_lsb / 64) : ((src_lsb - 63) / 64);
        int sh = src_lsb - 64 * w;
        uint64_t lo_p = (w >= 0 && w < 6) ? (frac[w] >> sh) : 0;
        uint64_t hi_p = (sh > 0 && w + 1 >= 0 && w + 1 < 6) ? (frac[w + 1] << (64 - sh)) : 0;
        norm[4 - i] = lo_p | hi_p;
    }
    bigf_t f = bf_norm5(norm, f_exp, r_sign);
    *quad_out = quad;
    *r_out = bf_mul(f, BF_PI_2);
}

/* Evaluate sin(r) and cos(r) for |r| <= pi/4 in 256-bit `bigf_t` via Taylor series
 * (26 terms -> truncation error < (pi/4)^53 / 53! < 2^-250). */
static inline bigf_t bf_sin_reduced(bigf_t r) {
    if (r.is_zero) return r;
    bigf_t r2 = bf_mul(r, r);
    bigf_t term = r;
    bigf_t sum = r;
    for (uint32_t k = 1; k <= 26; k++) {
        term = bf_neg(bf_mul(term, r2));
        term = bf_div_u32(term, (2 * k) * (2 * k + 1));
        sum = bf_add(sum, term);
        if (!term.is_zero && term.exp < sum.exp - 260) break;
    }
    return sum;
}

static inline bigf_t bf_cos_reduced(bigf_t r) {
    if (r.is_zero) return BF_ONE;
    bigf_t r2 = bf_mul(r, r);
    bigf_t term = BF_ONE;
    bigf_t sum = BF_ONE;
    for (uint32_t k = 1; k <= 26; k++) {
        term = bf_neg(bf_mul(term, r2));
        term = bf_div_u32(term, (2 * k - 1) * (2 * k));
        sum = bf_add(sum, term);
        if (!term.is_zero && term.exp < sum.exp - 260) break;
    }
    return sum;
}

/* Accurate 256-bit atan(u) for 0 <= u <= 1 via 3 exact half-angle reductions
 * u -> u / (1 + sqrt(1 + u^2)) so u3 < 0.099, then Taylor series (38 terms -> <2^-250). */
static inline bigf_t bf_atan_unit(bigf_t u) {
    if (u.is_zero) return u;
    int sign = u.sign;
    u = bf_abs(u);
    int halvings = 0;
    while (u.exp >= -3) { /* reduce until u < 0.125 */
        bigf_t u2 = bf_mul(u, u);
        bigf_t denom = bf_add(BF_ONE, bf_sqrt(bf_add(BF_ONE, u2)));
        u = bf_div(u, denom);
        halvings++;
        if (halvings >= 4) break;
    }
    bigf_t u2 = bf_mul(u, u);
    bigf_t p = u;
    bigf_t sum = u;
    for (uint32_t k = 1; k <= 45; k++) {
        p = bf_neg(bf_mul(p, u2));
        bigf_t term = bf_div_u32(p, 2 * k + 1);
        sum = bf_add(sum, term);
        if (!term.is_zero && term.exp < sum.exp - 260) break;
    }
    sum.exp += halvings;
    sum.sign = (int8_t)sign;
    return sum;
}

/* Accurate 256-bit asin(u) for 0 <= u <= 0.5 via Taylor series (or atan identity):
 * asin(u) = atan(u / sqrt(1 - u^2)) -> reuses exact bf_atan_unit + bf_sqrt with >240 bits! */
static inline bigf_t bf_asin_half(bigf_t u) {
    if (u.is_zero) return u;
    int sign = u.sign;
    bigf_t au = bf_abs(u);
    /* For |u| <= 0.5, 1 - u^2 >= 0.75 (zero cancellation), and u / sqrt(1 - u^2) <= 1/sqrt(3) < 0.58 <= 1. */
    bigf_t u2 = bf_mul(au, au);
    bigf_t denom = bf_sqrt(bf_sub(BF_ONE, u2));
    bigf_t ratio = bf_div(au, denom);
    bigf_t res = bf_atan_unit(ratio);
    res.sign = (int8_t)sign;
    return res;
}

#endif /* HIRAM_CR_COMMON_H */
