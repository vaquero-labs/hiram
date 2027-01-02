#include "cr_common.h"

/*
 * Correctly-rounded IEEE 754 binary64 exp(x) (<= 0.5 ULP, roundTiesToEven).
 *
 * Phase 1 (fast path, x in [-707.0, 708.0]):
 *   Exact range reduction x = k * (ln(2)/64) + r with |r| <= ln(2)/128 using
 *   exact 36-bit splits of ln(2)/64 (zero rounding in k*L1 and k*L2), degree-11
 *   double-double Horner Taylor polynomial, 64-entry double-double table of
 *   2^(j/64), Ziv rounding check BEFORE exact power-of-2 scaling by 2^m.
 *
 * Phase 2 (accurate 256-bit fallback):
 *   Handles all subnormal outputs (-745.133... < x < -707.0), near-overflow
 *   inputs (708.0 < x < 709.783...), and every Lefevre-Muller hard-to-round
 *   midpoint (~158 bits worst case vs ~244 exact bits here) via 256-bit bigf_t.
 */

/* 64-entry double-double table of 2^(j/64) for j = 0..63 */
static const cr_dd DD_EXP2_TAB[64] = {
    {0x1.0000000000000p+0, 0x0.0p+0},
    {0x1.02c9a3e778061p+0, -0x1.19083535b085dp-56},
    {0x1.059b0d3158574p+0, 0x1.d73e2a475b465p-55},
    {0x1.0874518759bc8p+0, 0x1.186be4bb284ffp-57},
    {0x1.0b5586cf9890fp+0, 0x1.8a62e4adc610bp-54},
    {0x1.0e3ec32d3d1a2p+0, 0x1.03a1727c57b53p-59},
    {0x1.11301d0125b51p+0, -0x1.6c51039449b3ap-54},
    {0x1.1429aaea92de0p+0, -0x1.32fbf9af1369ep-54},
    {0x1.172b83c7d517bp+0, -0x1.19041b9d78a76p-55},
    {0x1.1a35beb6fcb75p+0, 0x1.e5b4c7b4968e4p-55},
    {0x1.1d4873168b9aap+0, 0x1.e016e00a2643cp-54},
    {0x1.2063b88628cd6p+0, 0x1.dc775814a8495p-55},
    {0x1.2387a6e756238p+0, 0x1.9b07eb6c70573p-54},
    {0x1.26b4565e27cddp+0, 0x1.2bd339940e9d9p-55},
    {0x1.29e9df51fdee1p+0, 0x1.612e8afad1255p-55},
    {0x1.2d285a6e4030bp+0, 0x1.0024754db41d5p-54},
    {0x1.306fe0a31b715p+0, 0x1.6f46ad23182e4p-55},
    {0x1.33c08b26416ffp+0, 0x1.32721843659a6p-54},
    {0x1.371a7373aa9cbp+0, -0x1.63aeabf42eae2p-54},
    {0x1.3a7db34e59ff7p+0, -0x1.5e436d661f5e3p-56},
    {0x1.3dea64c123422p+0, 0x1.ada0911f09ebcp-55},
    {0x1.4160a21f72e2ap+0, -0x1.ef3691c309278p-58},
    {0x1.44e086061892dp+0, 0x1.89b7a04ef80d0p-59},
    {0x1.486a2b5c13cd0p+0, 0x1.3c1a3b69062f0p-56},
    {0x1.4bfdad5362a27p+0, 0x1.d4397afec42e2p-56},
    {0x1.4f9b2769d2ca7p+0, -0x1.4b309d25957e3p-54},
    {0x1.5342b569d4f82p+0, -0x1.07abe1db13cadp-55},
    {0x1.56f4736b527dap+0, 0x1.9bb2c011d93adp-54},
    {0x1.5ab07dd485429p+0, 0x1.6324c054647adp-54},
    {0x1.5e76f15ad2148p+0, 0x1.ba6f93080e65ep-54},
    {0x1.6247eb03a5585p+0, -0x1.383c17e40b497p-54},
    {0x1.6623882552225p+0, -0x1.bb60987591c34p-54},
    {0x1.6a09e667f3bcdp+0, -0x1.bdd3413b26456p-54},
    {0x1.6dfb23c651a2fp+0, -0x1.bbe3a683c88abp-57},
    {0x1.71f75e8ec5f74p+0, -0x1.16e4786887a99p-55},
    {0x1.75feb564267c9p+0, -0x1.0245957316dd3p-54},
    {0x1.7a11473eb0187p+0, -0x1.41577ee04992fp-55},
    {0x1.7e2f336cf4e62p+0, 0x1.05d02ba15797ep-56},
    {0x1.82589994cce13p+0, -0x1.d4c1dd41532d8p-54},
    {0x1.868d99b4492edp+0, -0x1.fc6f89bd4f6bap-54},
    {0x1.8ace5422aa0dbp+0, 0x1.6e9f156864b27p-54},
    {0x1.8f1ae99157736p+0, 0x1.5cc13a2e3976cp-55},
    {0x1.93737b0cdc5e5p+0, -0x1.75fc781b57ebcp-57},
    {0x1.97d829fde4e50p+0, -0x1.d185b7c1b85d1p-54},
    {0x1.9c49182a3f090p+0, 0x1.c7c46b071f2bep-56},
    {0x1.a0c667b5de565p+0, -0x1.359495d1cd533p-54},
    {0x1.a5503b23e255dp+0, -0x1.d2f6edb8d41e1p-54},
    {0x1.a9e6b5579fdbfp+0, 0x1.0fac90ef7fd31p-54},
    {0x1.ae89f995ad3adp+0, 0x1.7a1cd345dcc81p-54},
    {0x1.b33a2b84f15fbp+0, -0x1.2805e3084d708p-57},
    {0x1.b7f76f2fb5e47p+0, -0x1.5584f7e54ac3bp-56},
    {0x1.bcc1e904bc1d2p+0, 0x1.23dd07a2d9e84p-55},
    {0x1.c199bdd85529cp+0, 0x1.11065895048ddp-55},
    {0x1.c67f12e57d14bp+0, 0x1.2884dff483cadp-54},
    {0x1.cb720dcef9069p+0, 0x1.503cbd1e949dbp-56},
    {0x1.d072d4a07897cp+0, -0x1.cbc3743797a9cp-54},
    {0x1.d5818dcfba487p+0, 0x1.2ed02d75b3707p-55},
    {0x1.da9e603db3285p+0, 0x1.c2300696db532p-54},
    {0x1.dfc97337b9b5fp+0, -0x1.1a5cd4f184b5cp-54},
    {0x1.e502ee78b3ff6p+0, 0x1.39e8980a9cc8fp-55},
    {0x1.ea4afa2a490dap+0, -0x1.e9c23179c2893p-54},
    {0x1.efa1bee615a27p+0, 0x1.dc7f486a4b6b0p-54},
    {0x1.f50765b6e4540p+0, 0x1.9d3e12dd8a18bp-54},
    {0x1.fa7c1819e90d8p+0, 0x1.74853f3a5931ep-55},
};

/* Double-double Taylor coefficients 1/k! for k = 2..11 */
static const cr_dd DD_EXP_C[10] = {
    {0x1.0000000000000p-1,  0x0.0p+0},              /* 1/2!  */
    {0x1.5555555555555p-3,  0x1.5555555555555p-57}, /* 1/3!  */
    {0x1.5555555555555p-5,  0x1.5555555555555p-59}, /* 1/4!  */
    {0x1.1111111111111p-7,  0x1.1111111111111p-63}, /* 1/5!  */
    {0x1.6c16c16c16c17p-10, -0x1.f49f49f49f49fp-65},/* 1/6!  */
    {0x1.a01a01a01a01ap-13, 0x1.a01a01a01a01ap-73}, /* 1/7!  */
    {0x1.a01a01a01a01ap-16, 0x1.a01a01a01a01ap-76}, /* 1/8!  */
    {0x1.71de3a556c734p-19, -0x1.c154f8ddc6c00p-73},/* 1/9!  */
    {0x1.27e4fb7789f5cp-22, 0x1.cbbc05b4fa99ap-76}, /* 1/10! */
    {0x1.ae64567f544e4p-26, -0x1.c062e06d1f209p-80},/* 1/11! */
};

double hiram_cr_exp(double x) {
    uint64_t u = cr_f64_to_u64(x);
    if (cr_isnan_u(u)) {
        return cr_qnan();
    }
    if (cr_isinf_u(u)) {
        return cr_sign_u(u) ? cr_zero(0) : cr_inf(0);
    }
    /* For |x| < 2^-54 (including +-0.0), RNE(exp(x)) is provably exact 1.0. */
    if (cr_fabs(x) < 0x1.0p-54) {
        return 1.0;
    }
    /* Fast overflow / underflow cutoffs strictly outside exact rounding boundaries:
     * exact overflow starts at 0x1.62e42fefa39f0p+9 (~709.78271289338409),
     * exact underflow to +0.0 starts at -0x1.74910d52d3052p+9 (~-745.13321910194122). */
    if (x >= 710.0) {
        return cr_inf(0);
    }
    if (x <= -746.0) {
        return cr_zero(0);
    }

    /* Phase 1: fast double-double path for guaranteed-normal output range [-707, 708]. */
    if (x >= -707.0 && x <= 708.0) {
        double z = x * 0x1.71547652b82fep+6; /* x * 64 / ln(2) */
        int64_t k = (z >= 0.0) ? (int64_t)(z + 0.5) : (int64_t)(z - 0.5);
        int32_t m = (int32_t)((k >= 0) ? (k / 64) : ((k - 63) / 64));
        int32_t j = (int32_t)(k - (int64_t)m * 64);
        double kf = (double)k;

        /* Exact 3-part reduction of x - k*(ln(2)/64) (L1, L2 have 36-bit significands,
         * so kf*L1 and kf*L2 are exact for all |k| < 2^17; total error < 2^-110). */
        cr_dd r = dd_two_sum(x, -(kf * 0x1.62e42fefa0000p-7));
        cr_dd corr = dd_two_sum(kf * 0x1.cf79abc9e0000p-46, kf * 0x1.d9cc01f97b57ap-85);
        r = dd_sub(r, corr);

        /* Degree-11 Horner Taylor series for exp(r) on |r| <= ln(2)/128. */
        cr_dd p = DD_EXP_C[9];
        for (int i = 8; i >= 0; i--) {
            p = dd_add(DD_EXP_C[i], dd_mul(p, r));
        }
        cr_dd r2 = dd_mul(r, r);
        cr_dd exp_r = dd_add((cr_dd){1.0, 0.0}, dd_add(r, dd_mul(r2, p)));
        cr_dd v = dd_mul(DD_EXP2_TAB[j], exp_r);

        /* Ziv rounding test on unscaled v in [0.99, 2.01], then exact 2^m scaling. */
        double out;
        double err = v.hi * 0x1.0p-96;
        if (dd_ziv_ok(v, err, &out)) {
            double scale = cr_u64_to_f64((uint64_t)(m + 1023) << 52);
            return out * scale;
        }
    }

    /* Phase 2: 256-bit software floating-point fallback (~244 exact bits). */
    double z = x * 0x1.71547652b82fep+0; /* x / ln(2) */
    int32_t m = (int32_t)((z >= 0.0) ? (z + 0.5) : (z - 0.5));
    bigf_t bx = bf_from_f64(x);
    bigf_t r = (m == 0) ? bx : bf_sub(bx, bf_mul(bf_from_f64((double)m), BF_LN2));
    if (!r.is_zero) {
        r.exp -= 5; /* |r_s| <= ln(2)/64 */
    }
    bigf_t term = BF_ONE;
    bigf_t sum = BF_ONE;
    for (uint32_t n = 1; n <= 36; n++) {
        term = bf_div_u32(bf_mul(term, r), n);
        sum = bf_add(sum, term);
        if (term.is_zero || term.exp < sum.exp - 260) {
            break;
        }
    }
    for (int i = 0; i < 5; i++) {
        sum = bf_mul(sum, sum);
    }
    sum.exp += m;
    return bf_to_f64_rne(sum);
}
