#include "cr_common.h"

/* 17-entry double-double table of atan(i / 16) for i = 0..16 */
static const cr_dd DD_ATAN_TAB[17] = {
    {0x0.0p+0, 0x0.0p+0},
    {0x1.ff55bb72cfdeap-5, -0x1.c934d86d23f1dp-60},
    {0x1.fd5ba9aac2f6ep-4, -0x1.cd37686760c17p-59},
    {0x1.7b97b4bce5b02p-3,  0x1.347b0b4f881cap-58},
    {0x1.f5b75f92c80ddp-3,  0x1.8ab6e3cf7afbdp-57},
    {0x1.362773707ebccp-2, -0x1.963a544b672d8p-57},
    {0x1.6f61941e4def1p-2, -0x1.c63aae6f6e918p-56},
    {0x1.a64eec3cc23fdp-2, -0x1.24dec1b50b7ffp-56},
    {0x1.dac670561bb4fp-2,  0x1.a2b7f222f65e2p-56},
    {0x1.0657e94db30d0p-1, -0x1.d5b495f6349e6p-56},
    {0x1.1e00babdefeb4p-1, -0x1.928df287a668fp-58},
    {0x1.345f01cce37bbp-1,  0x1.1021137c71102p-55},
    {0x1.4978fa3269ee1p-1,  0x1.2419a87f2a458p-56},
    {0x1.5d58987169b18p-1,  0x1.0028e4bc5e7cap-57},
    {0x1.700a7c5784634p-1, -0x1.8c34d25aadef6p-56},
    {0x1.819d0b7158a4dp-1, -0x1.bf76229d3b917p-56},
    {0x1.921fb54442d18p-1,  0x1.1a62633145c07p-55},
};

/* Fast double-double atan(t) for 0 < t <= 1 using table lookup + |u| <= 1/32 Taylor. */
static cr_dd dd_atan_unit(cr_dd t) {
    int idx = (int)(t.hi * 16.0 + 0.5);
    if (idx < 0) idx = 0;
    if (idx > 16) idx = 16;
    double c = (double)idx * 0.0625;
    cr_dd num = dd_sub(t, (cr_dd){c, 0.0});
    cr_dd den = dd_add((cr_dd){1.0, 0.0}, dd_mul_d(t, c));
    cr_dd u = dd_div(num, den);
    cr_dd u2 = dd_mul(u, u);
    cr_dd p = u;
    cr_dd s = u;
    /* |u| <= 1/32 => |u|^23 / 23 < 2^-119 */
    for (int k = 1; k <= 11; k++) {
        p = dd_mul(p, u2);
        double d = (double)((k & 1) ? -(2 * k + 1) : (2 * k + 1));
        s = dd_add(s, dd_div(p, (cr_dd){d, 0.0}));
    }
    return dd_add(DD_ATAN_TAB[idx], s);
}

double hiram_cr_atan2(double y, double x) {
    uint64_t uy = cr_f64_to_u64(y);
    uint64_t ux = cr_f64_to_u64(x);
    if (cr_isnan_u(uy) || cr_isnan_u(ux)) {
        return cr_qnan();
    }
    int sy = cr_sign_u(uy);
    int sx = cr_sign_u(ux);

    /* IEEE 754 special cases */
    if (cr_iszero_u(uy)) {
        return sx ? cr_copysign(CR_PI_HI, y) : y;
    }
    if (cr_iszero_u(ux)) {
        return cr_copysign(CR_PI_2_HI, y);
    }
    if (cr_isinf_u(uy)) {
        if (cr_isinf_u(ux)) {
            return cr_copysign(sx ? CR_THREE_PI_4 : CR_PI_4_HI, y);
        }
        return cr_copysign(CR_PI_2_HI, y);
    }
    if (cr_isinf_u(ux)) {
        return cr_copysign(sx ? CR_PI_HI : 0.0, y);
    }

    /* Fast Phase-1 double-double path for well-scaled finite inputs */
    double ay = cr_fabs(y);
    double ax = cr_fabs(x);
    if (ay >= 0x1.0p-400 && ay <= 0x1.0p+400 && ax >= 0x1.0p-400 && ax <= 0x1.0p+400) {
        int swap = (ay > ax);
        double num = swap ? ax : ay;
        double den = swap ? ay : ax;
        if (num / den >= 0x1.0p-27) {
            cr_dd t = dd_div((cr_dd){num, 0.0}, (cr_dd){den, 0.0});
            cr_dd a = dd_atan_unit(t);
            cr_dd res;
            if (!sx && !swap) {
                res = a;
            } else if (!sx && swap) {
                res = dd_sub((cr_dd){CR_PI_2_HI, CR_PI_2_MID}, a);
            } else if (sx && swap) {
                res = dd_add((cr_dd){CR_PI_2_HI, CR_PI_2_MID}, a);
            } else {
                res = dd_sub((cr_dd){CR_PI_HI, CR_PI_LO}, a);
            }
            if (sy) { res.hi = -res.hi; res.lo = -res.lo; }
            double out;
            double err = cr_fabs(res.hi) * 0x1.0p-92 + 0x1.0p-105;
            if (dd_ziv_ok(res, err, &out)) {
                return out;
            }
        }
    }

    /* Accurate Phase-2 256-bit path: handles ALL exponents (1e-324..1e+308),
     * extreme subnormal ratios, exact x==y, and all hard-to-round midpoints! */
    bigf_t by = bf_from_f64(ay);
    bigf_t bx = bf_from_f64(ax);
    int swap = (bf_cmp_abs(by, bx) > 0);
    bigf_t bnum = swap ? bx : by;
    bigf_t bden = swap ? by : bx;
    bigf_t ratio = bf_div(bnum, bden); /* 0 < ratio <= 1, full 256-bit accuracy! */
    bigf_t ang;
    if (ratio.exp < -130) {
        /* For 0 < ratio < 2^-130, atan(ratio) = ratio - ratio^3/3 + ... lies strictly
         * below `ratio` by an infinitesimal amount; bf_sub_tiny_eps breaks exact
         * binary64 midpoint ties strictly downward toward zero. */
        ang = bf_sub_tiny_eps(ratio);
    } else {
        ang = bf_atan_unit(ratio);
    }

    bigf_t res;
    if (!sx && !swap) {
        res = ang;
    } else if (!sx && swap) {
        res = bf_sub(BF_PI_2, ang);
    } else if (sx && swap) {
        res = bf_add(BF_PI_2, ang);
    } else {
        res = bf_sub(BF_PI, ang);
    }
    res.sign = (int8_t)sy;
    return bf_to_f64_rne(res);
}
