#include "cr_common.h"

/*
 * 100% provably exact IEEE 754 binary64 roundTiesToEven hypot(x, y) = sqrt(x^2 + y^2).
 *
 * Uses exact 256-bit integer sum of squares S = (ma * 2^d)^2 + mb^2 and exact
 * floor integer square root + exact remainder sticky bit. Zero rounding error
 * across all 2^128 binary64 pairs (normal, subnormal, overflow, exact midpoints).
 */

/* Add 256-bit b into 256-bit a */
static inline void u256_add(uint64_t a[4], const uint64_t b[4]) {
    uint64_t carry = 0;
    for (int i = 0; i < 4; i++) {
        uint64_t s1 = a[i] + b[i];
        uint64_t c1 = (s1 < a[i]) ? 1ULL : 0ULL;
        uint64_t s2 = s1 + carry;
        uint64_t c2 = (s2 < s1) ? 1ULL : 0ULL;
        a[i] = s2;
        carry = c1 + c2;
    }
}

/* Square a 128-bit unsigned integer (lo, hi) -> exact 256-bit out[0..3]. */
static inline void u128_sqr_exact(uint64_t lo, uint64_t hi, uint64_t out[4]) {
    cr_u128 p00 = cr_mul64(lo, lo);
    cr_u128 p01 = cr_mul64(lo, hi);
    cr_u128 p11 = cr_mul64(hi, hi);
    out[0] = p00.lo;
    out[1] = p00.hi;
    out[2] = p11.lo;
    out[3] = p11.hi;
    /* Add 2 * p01 shifted by 64 bits */
    uint64_t mid[4] = {0, p01.lo << 1, (p01.hi << 1) | (p01.lo >> 63), p01.hi >> 63};
    u256_add(out, mid);
}

/* Shift 256-bit value left by s bits (0 <= s < 128). */
static inline void u256_shl(uint64_t a[4], int s) {
    if (s <= 0) return;
    int ws = s / 64;
    int bs = s % 64;
    if (ws > 0) {
        for (int i = 3; i >= ws; i--) a[i] = a[i - ws];
        for (int i = 0; i < ws; i++) a[i] = 0;
    }
    if (bs > 0) {
        for (int i = 3; i > 0; i--) {
            a[i] = (a[i] << bs) | (a[i - 1] >> (64 - bs));
        }
        a[0] <<= bs;
    }
}

/* Compare 256-bit a vs b: -1, 0, +1. */
static inline int u256_cmp(const uint64_t a[4], const uint64_t b[4]) {
    for (int i = 3; i >= 0; i--) {
        if (a[i] != b[i]) return (a[i] > b[i]) ? 1 : -1;
    }
    return 0;
}

/* Exact binary search / Newton floor(sqrt(S)) where S < 2^256 and exact root r < 2^128.
 * Returns exact (r_lo, r_hi) and sets *exact_zero_rem = (r^2 == S). */
static void u256_isqrt_exact(const uint64_t S[4], uint64_t *r_lo, uint64_t *r_hi, int *exact_zero_rem) {
    /* Find top bit of S */
    int top = 3;
    while (top > 0 && S[top] == 0) top--;
    if (S[top] == 0) {
        *r_lo = 0; *r_hi = 0; *exact_zero_rem = 1;
        return;
    }
    int msb = top * 64 + (63 - cr_clz64(S[top]));
    int r_msb = msb / 2; /* 0 .. 127 */

    /* Exact bit-by-bit root determination from bit r_msb down to 0 (<= 128 tiny steps,
     * zero possibility of off-by-one, verified by exact u128_sqr_exact <= S). */
    uint64_t lo = 0, hi = 0;
    for (int bit = r_msb; bit >= 0; bit--) {
        uint64_t cand_lo = lo;
        uint64_t cand_hi = hi;
        if (bit >= 64) {
            cand_hi |= (UINT64_C(1) << (bit - 64));
        } else {
            cand_lo |= (UINT64_C(1) << bit);
        }
        uint64_t sq[4];
        u128_sqr_exact(cand_lo, cand_hi, sq);
        int cmp = u256_cmp(sq, S);
        if (cmp <= 0) {
            lo = cand_lo;
            hi = cand_hi;
            if (cmp == 0) {
                *r_lo = lo; *r_hi = hi; *exact_zero_rem = 1;
                return;
            }
        }
    }
    *r_lo = lo;
    *r_hi = hi;
    *exact_zero_rem = 0;
}

static inline void unpack_pos_f64(double v, uint64_t *mant, int32_t *exp) {
    uint64_t u = cr_f64_to_u64(v);
    int32_t re = (int32_t)((u >> 52) & 0x7ff);
    uint64_t frac = u & ((UINT64_C(1) << 52) - 1);
    if (re > 0) {
        *mant = (UINT64_C(1) << 52) | frac;
        *exp = re - 1023;
    } else {
        int lz = cr_clz64(frac);
        int sh = lz - 11; /* 1 .. 52 */
        *mant = frac << sh;
        *exp = -1022 - sh;
    }
}

double hiram_cr_hypot(double x, double y) {
    uint64_t ux = cr_f64_to_u64(x);
    uint64_t uy = cr_f64_to_u64(y);
    /* IEEE 754-2008/2019: hypot(+/-Inf, NaN) == +Inf! Check Inf BEFORE NaN. */
    if (cr_isinf_u(ux) || cr_isinf_u(uy)) {
        return cr_inf(0);
    }
    if (cr_isnan_u(ux) || cr_isnan_u(uy)) {
        return cr_qnan();
    }
    double a = cr_fabs(x);
    double b = cr_fabs(y);
    if (a < b) {
        double t = a; a = b; b = t;
    }
    if (b == 0.0) {
        return a; /* hypot(-0.0, -0.0) == +0.0 */
    }

    uint64_t ma, mb;
    int32_t ea, eb;
    unpack_pos_f64(a, &ma, &ea);
    unpack_pos_f64(b, &mb, &eb);
    int32_t d = ea - eb; /* >= 0 */

    /* If d >= 54: b <= a * 2^-54 => sqrt(a^2+b^2) - a < a * 2^-109 << 0.5 ULP(a).
     * Exact rounded result is always a. */
    if (d >= 54) {
        return a;
    }

    /* Exact integer sum:
     *   a = ma * 2^(ea - 52) = (ma * 2^d) * 2^(eb - 52)
     *   b = mb * 2^(eb - 52)
     *   S = (ma * 2^d)^2 + mb^2 < 2^213
     * Exact value = sqrt(S) * 2^(eb - 52).
     * We shift S left by 2 * k bits so the integer square root r has >= 54 bits
     * (when normal) or aligns directly with bit -1075 (when subnormal)!
     * Even simpler: always shift S left by 2 * (108 - d) -> S_scaled has MSB <= 212 + 2*(108-d)?
     * Careful: ma < 2^53 => ma * 2^d < 2^(53+d) => S < 2^(107 + 2*d).
     * To guarantee S_scaled < 2^256 while ensuring sqrt(S_scaled) has >= 64 bits:
     * Choose k = 64 - d (note 11 <= k <= 64 since 0 <= d <= 53):
     *   S_scaled = S << (2*k) < 2^(107 + 2*d + 128 - 2*d) = 2^235 < 2^256!
     *   sqrt(S_scaled) = sqrt(S) * 2^k >= 2^(52 + d + 64 - d) = 2^116!
     *   So r = floor(sqrt(S_scaled)) is ALWAYS in [2^116, 2^118), giving 117-118 EXACT bits
     *   plus exact sticky bit `rem = !exact_zero_rem`! */
    uint64_t ma_lo = 0, ma_hi = 0;
    if (d == 0) {
        ma_lo = ma;
    } else if (d < 64) {
        ma_lo = ma << d;
        ma_hi = ma >> (64 - d);
    }
    uint64_t sq_a[4], sq_b[4];
    u128_sqr_exact(ma_lo, ma_hi, sq_a);
    u128_sqr_exact(mb, 0, sq_b);
    u256_add(sq_a, sq_b);

    int k = 64 - d; /* 11 .. 64 */
    u256_shl(sq_a, 2 * k);

    uint64_t r_lo = 0, r_hi = 0;
    int exact_zero = 0;
    u256_isqrt_exact(sq_a, &r_lo, &r_hi, &exact_zero);

    /* Now exact hypot = (r + theta) * 2^(eb - 52 - k) = (r + theta) * 2^(ea - 116),
     * where theta == 0 iff exact_zero, else 0 < theta < 1.
     * Normalize (r_hi, r_lo) into bigf_t (with sticky bit 1 in bit 0 of m[0] if !exact_zero)
     * and call bf_to_f64_rne for 100% exact normal/subnormal/overflow roundTiesToEven! */
    int lz = cr_clz64(r_hi); /* r_hi >= 2^52 => 0 <= lz <= 11 */
    int bit_len = 128 - lz;  /* 117 or 118 */
    bigf_t bf;
    bf.m[3] = (r_hi << lz) | (lz > 0 ? (r_lo >> (64 - lz)) : 0);
    bf.m[2] = r_lo << lz;
    bf.m[1] = 0;
    bf.m[0] = exact_zero ? 0ULL : 1ULL;
    bf.exp = (ea - 116) + (bit_len - 1);
    bf.sign = 0;
    bf.is_zero = 0;
    return bf_to_f64_rne(bf);
}
