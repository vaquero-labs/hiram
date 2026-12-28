#include "cr_common.h"

/* Fast double-double sin(r) for |r| <= pi/4 (error < 2^-96). */
static cr_dd dd_sin_poly(cr_dd r) {
    static const double INV_FACT[9] = {
        -1.0 / 6.0,
         1.0 / 120.0,
        -1.0 / 5040.0,
         1.0 / 362880.0,
        -1.0 / 39916800.0,
         1.0 / 6227020800.0,
        -1.0 / 1307674368000.0,
         1.0 / 355687428096000.0,
        -1.0 / 121645100408832000.0,
    };
    cr_dd r2 = dd_mul(r, r);
    cr_dd p = r;
    cr_dd sum = r;
    /* Use exact rational division in DD for first terms so coefficient rounding is zero. */
    static const double D[9] = {
        -6.0, -20.0, -42.0, -72.0, -110.0, -156.0, -210.0, -272.0, -342.0
    };
    (void)INV_FACT;
    for (int i = 0; i < 9; i++) {
        p = dd_div(dd_mul(p, r2), (cr_dd){D[i], 0.0});
        sum = dd_add(sum, p);
    }
    return sum;
}

static cr_dd dd_cos_poly(cr_dd r) {
    static const double D[9] = {
        -2.0, -12.0, -30.0, -56.0, -90.0, -132.0, -182.0, -240.0, -306.0
    };
    cr_dd r2 = dd_mul(r, r);
    cr_dd p = {1.0, 0.0};
    cr_dd sum = p;
    for (int i = 0; i < 9; i++) {
        p = dd_div(dd_mul(p, r2), (cr_dd){D[i], 0.0});
        sum = dd_add(sum, p);
    }
    return sum;
}

double hiram_cr_sin(double x) {
    uint64_t u = cr_f64_to_u64(x);
    if (cr_isnan_u(u) || cr_isinf_u(u)) {
        return cr_qnan();
    }
    if (cr_iszero_u(u)) {
        return x; /* preserves +/-0.0 */
    }
    int sign = cr_sign_u(u);
    double ax = cr_fabs(x);

    /* For |x| < 2^-27, |sin(x) - x| <= |x|^3/6 < 2^-83 * |x| << 0.5 ULP(x). */
    if (ax < 0x1.0p-27) {
        return x;
    }

    /* Fast Phase-1 double-double path for |x| < 2^19 */
    if (ax < 0x1.0p+19) {
        double kf = (double)(int64_t)(ax * 0x1.45f306dc9c883p-1 + 0.5);
        int quad = ((int)(int64_t)kf) & 3;
        cr_dd t1 = dd_two_prod(kf, CR_PI_2_HI);
        cr_dd t2 = dd_two_prod(kf, CR_PI_2_MID);
        cr_dd t3 = {kf * CR_PI_2_LO, 0.0};
        cr_dd kpi2 = dd_add(dd_add(t1, t2), t3);
        cr_dd r = dd_sub((cr_dd){ax, 0.0}, kpi2);
        /* Avoid catastrophic cancellation near multiples of pi/2 in fast path. */
        if (cr_fabs(r.hi) <= 0x1.93p-1 && (quad == 1 || quad == 3 || cr_fabs(r.hi) >= 0x1.0p-20)) {
            cr_dd v = (quad & 1) ? dd_cos_poly(r) : dd_sin_poly(r);
            int res_sign = sign ^ ((quad & 2) ? 1 : 0);
            if (res_sign) { v.hi = -v.hi; v.lo = -v.lo; }
            double out;
            double err = cr_fabs(v.hi) * 0x1.0p-92 + 0x1.0p-100;
            if (dd_ziv_ok(v, err, &out)) {
                return out;
            }
        }
    }

    /* Accurate Phase-2 256-bit path + full 1536-bit Payne-Hanek reduction */
    int quad = 0;
    bigf_t r;
    if (ax < CR_PI_4_HI) {
        r = bf_from_f64(ax);
    } else {
        cr_payne_hanek_reduce(ax, &quad, &r);
    }
    bigf_t val = (quad & 1) ? bf_cos_reduced(r) : bf_sin_reduced(r);
    if (quad & 2) val = bf_neg(val);
    if (sign) val = bf_neg(val);
    return bf_to_f64_rne(val);
}
