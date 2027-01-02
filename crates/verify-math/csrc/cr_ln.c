#include "cr_common.h"

/*
 * Correctly-rounded IEEE 754 binary64 ln(x) (<= 0.5 ULP, roundTiesToEven).
 *
 * Phase 1a (near-1.0 fast path, x in [0.9375, 1.0625]):
 *   Exact Sterbenz t = x - 1, u = t / (2 + t) in double-double, 2*atanh(u) odd
 *   series (degree 21) with Ziv test — zero catastrophic cancellation even at
 *   1 +- 1e-15.
 *
 * Phase 1b (general fast path, all normal & subnormal x > 0 outside [0.9375, 1.0625]):
 *   Exact binary unpack x = m * 2^e (m in [1, 2)), 65-entry double-double table
 *   of ln(1 + idx/64), u = (m - c) / (m + c) with |u| <= 2^-8, degree-13 odd
 *   series, exact 41-bit splits of ln(2) for e*ln(2), and Ziv rounding check.
 *
 * Phase 2 (accurate 256-bit fallback):
 *   Centers m in [sqrt(2)/2, sqrt(2)), computes exact t = m - 1, applies up to 4
 *   cancellation-free square-root halvings t -> t / (1 + sqrt(1 + t)) until
 *   |t| < 2^-5, then 256-bit atanh series + e * BF_LN2 (~248 exact bits, well
 *   above the ~157-bit binary64 worst-case midpoint bound).
 */

/* 65-entry double-double table of ln(1 + i/64) for i = 0..64 */
static const cr_dd DD_LN_TAB[65] = {
    {0x0.0p+0, 0x0.0p+0},
    {0x1.fc0a8b0fc03e4p-7, -0x1.83092c59642a1p-62},
    {0x1.f829b0e783300p-6, 0x1.33e3f04f1ef23p-60},
    {0x1.77458f632dcfcp-5, 0x1.18d3ca87b9296p-59},
    {0x1.f0a30c01162a6p-5, 0x1.85f325c5bbacdp-59},
    {0x1.341d7961bd1d1p-4, -0x1.b599f227becbbp-58},
    {0x1.6f0d28ae56b4cp-4, -0x1.906d99184b992p-58},
    {0x1.a926d3a4ad563p-4, 0x1.942f48aa70ea9p-58},
    {0x1.e27076e2af2e6p-4, -0x1.61578001e0162p-60},
    {0x1.0d77e7cd08e59p-3, 0x1.9a5dc5e9030acp-57},
    {0x1.29552f81ff523p-3, 0x1.301771c407dbfp-57},
    {0x1.44d2b6ccb7d1ep-3, 0x1.9f4f6543e1f88p-57},
    {0x1.5ff3070a793d4p-3, -0x1.bc60efafc6f6ep-58},
    {0x1.7ab890210d909p-3, 0x1.be36b2d6a0608p-59},
    {0x1.9525a9cf456b4p-3, 0x1.d904c1d4e2e26p-57},
    {0x1.af3c94e80bff3p-3, -0x1.398cff3641985p-58},
    {0x1.c8ff7c79a9a22p-3, -0x1.4f689f8434012p-57},
    {0x1.e27076e2af2e6p-3, -0x1.61578001e0162p-59},
    {0x1.fb9186d5e3e2bp-3, -0x1.caaae64f21acbp-57},
    {0x1.0a324e27390e3p-2, 0x1.7dcfde8061c03p-56},
    {0x1.1675cababa60ep-2, 0x1.ce63eab883717p-61},
    {0x1.22941fbcf7966p-2, -0x1.76f5eb09628afp-56},
    {0x1.2e8e2bae11d31p-2, -0x1.8f4cdb95ebdf9p-56},
    {0x1.3a64c556945eap-2, -0x1.c68651945f97cp-57},
    {0x1.4618bc21c5ec2p-2, 0x1.f42decdeccf1dp-56},
    {0x1.51aad872df82dp-2, 0x1.3927ac19f55e3p-59},
    {0x1.5d1bdbf5809cap-2, 0x1.4236383dc7fe1p-56},
    {0x1.686c81e9b14afp-2, -0x1.ddea0f7f58e3dp-57},
    {0x1.739d7f6bbd007p-2, -0x1.8c76ceb014b04p-56},
    {0x1.7eaf83b82afc3p-2, 0x1.92ce979ed2950p-56},
    {0x1.89a3386c1425bp-2, -0x1.29639dfbbf0fbp-56},
    {0x1.947941c2116fbp-2, -0x1.16cc8bae0bbe4p-56},
    {0x1.9f323ecbf984cp-2, -0x1.a92e513217f5cp-59},
    {0x1.a9cec9a9a084ap-2, -0x1.cadec02b436afp-56},
    {0x1.b44f77bcc8f63p-2, -0x1.cd04495459c78p-56},
    {0x1.beb4d9da71b7cp-2, -0x1.0f3c590a887cap-59},
    {0x1.c8ff7c79a9a22p-2, -0x1.4f689f8434012p-56},
    {0x1.d32fe7e00ebd5p-2, 0x1.877b232fafa37p-56},
    {0x1.dd46a04c1c4a1p-2, -0x1.0467656d8b892p-56},
    {0x1.e744261d68788p-2, -0x1.c825c90c344b9p-58},
    {0x1.f128f5faf06edp-2, -0x1.328df13bb38c3p-56},
    {0x1.faf588f78f31fp-2, -0x1.328260d8abca0p-57},
    {0x1.02552a5a5d0ffp-1, -0x1.cb1cb51408c00p-56},
    {0x1.0723e5c1cdf40p-1, 0x1.395e58e2445bbp-55},
    {0x1.0be72e4252a83p-1, -0x1.259da11330801p-55},
    {0x1.109f39e2d4c97p-1, -0x1.0e09b27a4373ap-60},
    {0x1.154c3d2f4d5eap-1, -0x1.59c33171a6876p-55},
    {0x1.19ee6b467c96fp-1, -0x1.9d1a11443f10cp-56},
    {0x1.1e85f5e7040d0p-1, 0x1.ef62cd2f9f1e3p-56},
    {0x1.23130d7bebf43p-1, -0x1.f48725e374d6ep-55},
    {0x1.2795e1289b11bp-1, -0x1.487c0c246978ep-57},
    {0x1.2c0e9ed448e8cp-1, -0x1.1a158f3917586p-55},
    {0x1.307d7334f10bep-1, 0x1.fb590a1f566dap-57},
    {0x1.34e289d9ce1d3p-1, 0x1.6eb92d885ce4fp-57},
    {0x1.393e0d3562a1ap-1, -0x1.58eef67f2483ap-55},
    {0x1.3d9026a7156fbp-1, -0x1.6fef670bd4b62p-55},
    {0x1.41d8fe84672aep-1, 0x1.9192f30bd1806p-55},
    {0x1.4618bc21c5ec2p-1, 0x1.f42decdeccf1dp-55},
    {0x1.4a4f85db03ebbp-1, 0x1.13dfa3d3761b6p-60},
    {0x1.4e7d811b75bb1p-1, -0x1.8d3d9ea6e9ea9p-55},
    {0x1.52a2d265bc5abp-1, -0x1.1883750ea4d0ap-57},
    {0x1.56bf9d5b3f399p-1, 0x1.0471885cd8ff3p-55},
    {0x1.5ad404c359f2dp-1, -0x1.35955683f7196p-59},
    {0x1.5ee02a9241675p-1, 0x1.c358257f49082p-55},
    {0x1.62e42fefa39efp-1, 0x1.abc9e3b39803fp-56},
};

/* Double-double coefficients 1/(2k+1) for k = 1..10 (1/3 .. 1/21) */
static const cr_dd DD_INV_ODD[10] = {
    {0x1.5555555555555p-2,  0x1.5555555555555p-56}, /* 1/3  */
    {0x1.999999999999ap-3, -0x1.999999999999ap-57}, /* 1/5  */
    {0x1.2492492492492p-3,  0x1.2492492492492p-57}, /* 1/7  */
    {0x1.c71c71c71c71cp-4,  0x1.c71c71c71c71cp-58}, /* 1/9  */
    {0x1.745d1745d1746p-4, -0x1.745d1745d1746p-59}, /* 1/11 */
    {0x1.3b13b13b13b14p-4, -0x1.3b13b13b13b14p-58}, /* 1/13 */
    {0x1.1111111111111p-4,  0x1.1111111111111p-60}, /* 1/15 */
    {0x1.e1e1e1e1e1e1ep-5,  0x1.e1e1e1e1e1e1ep-61}, /* 1/17 */
    {0x1.af286bca1af28p-5,  0x1.af286bca1af28p-59}, /* 1/19 */
    {0x1.8618618618618p-5,  0x1.8618618618618p-59}, /* 1/21 */
};

double hiram_cr_ln(double x) {
    uint64_t u = cr_f64_to_u64(x);
    if (cr_isnan_u(u)) {
        return cr_qnan();
    }
    if (cr_iszero_u(u)) {
        return cr_inf(1); /* ln(+-0.0) = -Inf */
    }
    if (cr_sign_u(u)) {
        return cr_qnan(); /* ln(x < 0, including -Inf) = NaN */
    }
    if (cr_isinf_u(u)) {
        return cr_inf(0); /* ln(+Inf) = +Inf */
    }
    if (u == UINT64_C(0x3ff0000000000000)) {
        return cr_zero(0); /* ln(1.0) = +0.0 */
    }

    /* Phase 1a: near-1.0 fast double-double path [0.9375, 1.0625] (zero cancellation). */
    int near_one = (x >= 0.9375 && x <= 1.0625);
    if (near_one) {
        double t = x - 1.0; /* exact by Sterbenz's Lemma */
        cr_dd u_dd = dd_div((cr_dd){t, 0.0}, dd_two_sum(2.0, t));
        cr_dd u2 = dd_mul(u_dd, u_dd);
        cr_dd p = DD_INV_ODD[9]; /* 1/21 */
        for (int k = 8; k >= 0; k--) {
            p = dd_add(DD_INV_ODD[k], dd_mul(p, u2));
        }
        cr_dd s = dd_add(u_dd, dd_mul(u_dd, dd_mul(u2, p)));
        cr_dd v = {s.hi * 2.0, s.lo * 2.0};
        double out;
        if (dd_ziv_ok(v, cr_fabs(v.hi) * 0x1.0p-92, &out)) {
            return out;
        }
    }

    /* Unpack positive finite x (normal or subnormal) as x = m * 2^e, m in [1.0, 2.0). */
    int32_t re = (int32_t)((u >> 52) & 0x7ff);
    uint64_t frac = u & ((UINT64_C(1) << 52) - 1);
    int32_t e;
    double m;
    if (re > 0) {
        e = re - 1023;
        m = cr_u64_to_f64((UINT64_C(0x3ff) << 52) | frac);
    } else {
        int lz = cr_clz64(frac);
        int sh = lz - 11; /* 1 .. 52 */
        e = -1022 - sh;
        uint64_t m_sig = (frac << sh) & ((UINT64_C(1) << 52) - 1);
        m = cr_u64_to_f64((UINT64_C(0x3ff) << 52) | m_sig);
    }

    /* Phase 1b: general fast double-double path using 65-entry table. */
    if (!near_one) {
        int idx = (int)((m - 1.0) * 64.0 + 0.5);
        double c = 1.0 + (double)idx * 0.015625;
        cr_dd u_dd = dd_div((cr_dd){m - c, 0.0}, dd_two_sum(m, c));
        cr_dd u2 = dd_mul(u_dd, u_dd);
        cr_dd p = DD_INV_ODD[5]; /* 1/13 */
        for (int k = 4; k >= 0; k--) {
            p = dd_add(DD_INV_ODD[k], dd_mul(p, u2));
        }
        cr_dd s = dd_add(u_dd, dd_mul(u_dd, dd_mul(u2, p)));
        cr_dd poly = {s.hi * 2.0, s.lo * 2.0};
        double ef = (double)e;
        /* LN2_HI and LN2_MID have 41-bit significands, so ef*LN2_HI and ef*LN2_MID
         * are exact for all |e| <= 1074 < 2^11. */
        cr_dd eln2 = dd_add(
            dd_two_sum(ef * 0x1.62e42fefa3000p-1, ef * 0x1.3de6af278e000p-42),
            (cr_dd){ef * 0x1.9cc01f97b57a0p-83, 0.0}
        );
        cr_dd v = dd_add(eln2, dd_add(DD_LN_TAB[idx], poly));
        double out;
        double err = cr_fabs(v.hi) * 0x1.0p-90 + 0x1.0p-98;
        if (dd_ziv_ok(v, err, &out)) {
            return out;
        }
    }

    /* Phase 2: 256-bit software floating-point fallback (~248 exact bits). */
    if (m >= 0x1.6a09e667f3bcdp+0) { /* sqrt(2) */
        m *= 0.5;
        e += 1;
    }
    bigf_t t = bf_from_f64(m - 1.0); /* exact by Sterbenz since 0.707 < m < 1.415 */
    bigf_t ln_m;
    if (t.is_zero) {
        ln_m = bf_zero(0);
    } else {
        int halvings = 0;
        while (!t.is_zero && t.exp >= -5) {
            bigf_t s = bf_sqrt(bf_add(BF_ONE, t));
            t = bf_div(t, bf_add(BF_ONE, s));
            halvings++;
        }
        bigf_t two = BF_ONE;
        two.exp = 1;
        bigf_t u_bf = bf_div(t, bf_add(two, t));
        bigf_t u2_bf = bf_mul(u_bf, u_bf);
        bigf_t p_bf = u_bf;
        bigf_t sum = u_bf;
        for (uint32_t k = 1; k <= 30; k++) {
            p_bf = bf_mul(p_bf, u2_bf);
            bigf_t term = bf_div_u32(p_bf, 2 * k + 1);
            sum = bf_add(sum, term);
            if (term.is_zero || term.exp < sum.exp - 260) {
                break;
            }
        }
        sum.exp += halvings + 1; /* multiply by 2 * 2^halvings */
        ln_m = sum;
    }
    bigf_t res = (e == 0) ? ln_m : bf_add(bf_mul(bf_from_f64((double)e), BF_LN2), ln_m);
    return bf_to_f64_rne(res);
}
