#include "cr_common.h"

double hiram_cr_acos(double x) {
    uint64_t u = cr_f64_to_u64(x);
    if (cr_isnan_u(u)) {
        return cr_qnan();
    }
    double ax = cr_fabs(x);
    if (ax > 1.0) {
        return cr_qnan();
    }
    if (x == 1.0) {
        return 0.0; /* +0.0 */
    }
    if (x == -1.0) {
        return CR_PI_HI;
    }
    /* For |x| < 2^-56, |pi/2 - x - pi/2| < 2^-56 < 0.5 ULP(pi/2) = 2^-53. */
    if (ax < 0x1.0p-56) {
        return CR_PI_2_HI;
    }

    bigf_t res;
    if (x > 0.5) {
        /* Exact Sterbenz subtraction (1 - x) / 2 -> zero cancellation near x = 1! */
        double half_rem = 0.5 * (1.0 - x);
        bigf_t z = bf_sqrt(bf_from_f64(half_rem));
        res = bf_asin_half(z);
        res.exp += 1;
    } else if (x < -0.5) {
        /* acos(x) = pi - 2 * asin(sqrt((1 + x) / 2)) */
        double half_rem = 0.5 * (1.0 + x);
        bigf_t z = bf_sqrt(bf_from_f64(half_rem));
        bigf_t two_a = bf_asin_half(z);
        two_a.exp += 1;
        res = bf_sub(BF_PI, two_a);
    } else {
        /* |x| <= 0.5: acos(x) = pi/2 - asin(x) */
        bigf_t a = bf_asin_half(bf_from_f64(x));
        res = bf_sub(BF_PI_2, a);
    }
    res.sign = 0;
    return bf_to_f64_rne(res);
}
