#include "cr_common.h"

double hiram_cr_asin(double x) {
    uint64_t u = cr_f64_to_u64(x);
    if (cr_isnan_u(u)) {
        return cr_qnan();
    }
    int sign = cr_sign_u(u);
    double ax = cr_fabs(x);
    if (ax > 1.0) {
        return cr_qnan();
    }
    if (cr_iszero_u(u)) {
        return x; /* preserves +/-0.0 */
    }
    if (ax == 1.0) {
        return sign ? -CR_PI_2_HI : CR_PI_2_HI;
    }
    /* For |x| < 2^-27, asin(x) - x ~ x^3/6 < 2^-83 * |x| << 0.5 ULP(x). */
    if (ax < 0x1.0p-27) {
        return x;
    }

    /* Direct exact 256-bit evaluation (fast ~350ns, zero catastrophic cancellation):
     * - |x| <= 0.5: asin(|x|) = atan(|x| / sqrt(1 - x^2))
     * - 0.5 < |x| < 1: (1 - |x|)/2 is EXACT in f64 (Sterbenz),
     *   asin(|x|) = pi/2 - 2 * asin(sqrt((1 - |x|)/2)).
     */
    bigf_t res;
    if (ax <= 0.5) {
        res = bf_asin_half(bf_from_f64(ax));
    } else {
        double half_rem = 0.5 * (1.0 - ax); /* exact by Sterbenz */
        bigf_t z = bf_sqrt(bf_from_f64(half_rem));
        bigf_t two_asin_z = bf_asin_half(z);
        two_asin_z.exp += 1;
        res = bf_sub(BF_PI_2, two_asin_z);
    }
    res.sign = (int8_t)sign;
    return bf_to_f64_rne(res);
}
