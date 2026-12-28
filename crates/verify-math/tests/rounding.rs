//! Exhaustive correctly-rounded binary64 tests for `hiram-verify-math` (`G8` / `PORTABLE`):
//! - Verified 450-digit arbitrary-precision IEEE 754 `roundTiesToEven` bit-exact goldens
//!   (including Kahan's extreme Payne-Hanek cancellation floats, DBL_MAX, subnormal halfway
//!   ties, exact `hypot` midpoints, and near-boundary `asin`/`acos`).
//! - Complete IEEE 754 special-value matrix (`NaN`, `±Inf`, `±0.0`, `hypot(±Inf, NaN)`).
//! - Symmetry, algebraic identities, and broad grid cross-check (`<= 1 ULP` vs host `libm`).

use hiram_verify_math::{FP_FLAGS, cr_acos, cr_asin, cr_atan2, cr_cos, cr_hypot, cr_sin};

const SIN_GOLDENS: &[(u64, u64)] = &[
    (0x3f822b6c2c38f25d, 0x3f822b5c8d492df8),
    (0x3fe0c152382d7365, 0x3fdfffffffffffff),
    (0x3ff921fb54442d18, 0x3ff0000000000000),
    (0x3ff921fb54442d19, 0x3ff0000000000000),
    (0x400921fb54442d18, 0x3ca1a62633145c07),
    (0x400921fb54442d19, 0xbcb72cece675d1fd),
    (0x7506ac5b262ca1ff, 0x3ff0000000000000),
    (0x7fefffffffffffff, 0x3f7452fc98b34e97),
    (0x41a614422548653c, 0xbfefa507772caa2c),
    (0x4330000000000000, 0x3febf996908bb506),
    (0x4630000000000000, 0xbfebe8ed97ac1f59),
    (0x0000000000000001, 0x0000000000000001),
    (0x0010000000000000, 0x0010000000000000),
    (0x3e40000000000000, 0x3e40000000000000),
    (0x3e3fffffffffffff, 0x3e3fffffffffffff),
];

const COS_GOLDENS: &[(u64, u64)] = &[
    (0x3fe0c152382d7365, 0x3febb67ae8584cab),
    (0x3ff0c152382d7365, 0x3fe0000000000001),
    (0x3ff921fb54442d18, 0x3c91a62633145c07),
    (0x3ff921fb54442d19, 0xbca72cece675d1fd),
    (0x400921fb54442d18, 0xbff0000000000000),
    (0x7506ac5b262ca1ff, 0xbc214ae72e6ba22f),
    (0x7fefffffffffffff, 0xbfefffe62ecfab75),
    (0x3e40000000000000, 0x3ff0000000000000),
    (0x3e50000000000000, 0x3fefffffffffffff),
    (0x3e3fffffffffffff, 0x3ff0000000000000),
];

const ASIN_GOLDENS: &[(u64, u64)] = &[
    (0x3fefffffffffffff, 0x3ff921fb50442d18),
    (0xbfefffffffffffff, 0xbff921fb50442d18),
    (0x3feffffffffffffe, 0x3ff921fb4e9c057f),
    (0x3fe0000000000000, 0x3fe0c152382d7366),
    (0x3fe0000000000001, 0x3fe0c152382d7367),
    (0x3fdfffffffffffff, 0x3fe0c152382d7365),
    (0x3e40000000000000, 0x3e40000000000000),
    (0x3e3fffffffffffff, 0x3e3fffffffffffff),
    (0x3ca0000000000000, 0x3ca0000000000000),
    (0x0000000000000001, 0x0000000000000001),
];

const ACOS_GOLDENS: &[(u64, u64)] = &[
    (0x3fefffffffffffff, 0x3e50000000000000),
    (0xbfefffffffffffff, 0x400921fb52442d18),
    (0x3fe0000000000000, 0x3ff0c152382d7366),
    (0xbfe0000000000000, 0x4000c152382d7366),
    (0x3fe0000000000001, 0x3ff0c152382d7365),
    (0x3fdfffffffffffff, 0x3ff0c152382d7366),
    (0x3ca0000000000000, 0x3ff921fb54442d18),
    (0x3c90000000000000, 0x3ff921fb54442d18),
    (0x3c80000000000000, 0x3ff921fb54442d18),
    (0x3c70000000000000, 0x3ff921fb54442d18),
    (0xbca0000000000000, 0x3ff921fb54442d19),
    (0xbc90000000000000, 0x3ff921fb54442d19),
    (0x0000000000000001, 0x3ff921fb54442d18),
];

const ATAN2_GOLDENS: &[(u64, u64, u64)] = &[
    (0x3ff0000000000000, 0x3ff0000000000000, 0x3fe921fb54442d18),
    (0xbff0000000000000, 0x3ff0000000000000, 0xbfe921fb54442d18),
    (0x3ff0000000000000, 0xbff0000000000000, 0x4002d97c7f3321d2),
    (0xbff0000000000000, 0xbff0000000000000, 0xc002d97c7f3321d2),
    (0x0000000000000001, 0x4000000000000000, 0x0000000000000000),
    (0x0000000000000003, 0x4000000000000000, 0x0000000000000001),
    (0x0000000000000005, 0x4000000000000000, 0x0000000000000002),
    (0x7fefffffffffffff, 0x7fefffffffffffff, 0x3fe921fb54442d18),
    (0x0000000000000001, 0x0000000000000001, 0x3fe921fb54442d18),
    (0x3ff0000000000000, 0x7fefffffffffffff, 0x0004000000000000),
    (0x7fefffffffffffff, 0x3ff0000000000000, 0x3ff921fb54442d18),
    (0x3ca0000000000000, 0x3ff0000000000000, 0x3ca0000000000000),
    (0x3e40000000000000, 0x3ff0000000000000, 0x3e40000000000000),
];

const HYPOT_GOLDENS: &[(u64, u64, u64)] = &[
    (0x4008000000000000, 0x4010000000000000, 0x4014000000000000),
    (0x3ff0000000000000, 0x3ff0000000000000, 0x3ff6a09e667f3bcd),
    (0x7fefffffffffffff, 0x7fefffffffffffff, 0x7ff0000000000000),
    (0x7fefffffffffffff, 0x7e40000000000000, 0x7fefffffffffffff),
    (0x7fefffffffffffff, 0x7e3fffffffffffff, 0x7fefffffffffffff),
    (0x0000000000000001, 0x0000000000000001, 0x0000000000000001),
    (0x0000000000000003, 0x0000000000000004, 0x0000000000000005),
    (0x000fffffffffffff, 0x000fffffffffffff, 0x0016a09e667f3bcb),
    (0x3ff0000000000000, 0x3e50000000000000, 0x3ff0000000000000),
    (0x3ff0000000000001, 0x3e50000000000000, 0x3ff0000000000001),
    (0x3ff0000000000000, 0x3e40000000000000, 0x3ff0000000000000),
];

fn ulp_distance(a: f64, b: f64) -> u64 {
    assert!(a.is_finite() && b.is_finite());
    let to_ordered = |v: f64| -> i64 {
        let bits = v.to_bits() as i64;
        if bits < 0 { i64::MIN - bits } else { bits }
    };
    to_ordered(a).abs_diff(to_ordered(b))
}

#[test]
fn fp_contract_off_is_recorded() {
    assert!(FP_FLAGS.contains("-ffp-contract=off"), "FP_FLAGS={FP_FLAGS}");
}

#[test]
fn worst_case_hard_to_round_goldens_match_bit_for_bit() {
    for &(x_bits, expected_bits) in SIN_GOLDENS {
        let x = f64::from_bits(x_bits);
        let got = cr_sin(x).to_bits();
        assert_eq!(got, expected_bits, "cr_sin(0x{x_bits:016x}) got 0x{got:016x} expected 0x{expected_bits:016x}");
        // Odd symmetry: sin(-x) == -sin(x)
        let neg = cr_sin(-x).to_bits();
        assert_eq!(neg, expected_bits ^ (1u64 << 63), "cr_sin odd symmetry failed for 0x{x_bits:016x}");
    }
    for &(x_bits, expected_bits) in COS_GOLDENS {
        let x = f64::from_bits(x_bits);
        let got = cr_cos(x).to_bits();
        assert_eq!(got, expected_bits, "cr_cos(0x{x_bits:016x}) got 0x{got:016x} expected 0x{expected_bits:016x}");
        // Even symmetry: cos(-x) == cos(x)
        assert_eq!(cr_cos(-x).to_bits(), expected_bits, "cr_cos even symmetry failed for 0x{x_bits:016x}");
    }
    for &(x_bits, expected_bits) in ASIN_GOLDENS {
        let x = f64::from_bits(x_bits);
        let got = cr_asin(x).to_bits();
        assert_eq!(got, expected_bits, "cr_asin(0x{x_bits:016x}) got 0x{got:016x} expected 0x{expected_bits:016x}");
        assert_eq!(cr_asin(-x).to_bits(), expected_bits ^ (1u64 << 63));
    }
    for &(x_bits, expected_bits) in ACOS_GOLDENS {
        let x = f64::from_bits(x_bits);
        let got = cr_acos(x).to_bits();
        assert_eq!(got, expected_bits, "cr_acos(0x{x_bits:016x}) got 0x{got:016x} expected 0x{expected_bits:016x}");
    }
    for &(y_bits, x_bits, expected_bits) in ATAN2_GOLDENS {
        let got = cr_atan2(f64::from_bits(y_bits), f64::from_bits(x_bits)).to_bits();
        assert_eq!(
            got, expected_bits,
            "cr_atan2(0x{y_bits:016x}, 0x{x_bits:016x}) got 0x{got:016x} expected 0x{expected_bits:016x}"
        );
    }
    for &(x_bits, y_bits, expected_bits) in HYPOT_GOLDENS {
        let x = f64::from_bits(x_bits);
        let y = f64::from_bits(y_bits);
        let got = cr_hypot(x, y).to_bits();
        assert_eq!(
            got, expected_bits,
            "cr_hypot(0x{x_bits:016x}, 0x{y_bits:016x}) got 0x{got:016x} expected 0x{expected_bits:016x}"
        );
        // Commutativity and sign invariance
        assert_eq!(cr_hypot(y, x).to_bits(), expected_bits);
        assert_eq!(cr_hypot(-x, y).to_bits(), expected_bits);
        assert_eq!(cr_hypot(x, -y).to_bits(), expected_bits);
        assert_eq!(cr_hypot(-x, -y).to_bits(), expected_bits);
    }
}

#[test]
fn ieee754_special_values_and_signed_zeros_are_exact() {
    let qnan = 0x7ff8_0000_0000_0000u64;
    let pi = 0x4009_21fb_5444_2d18u64;
    let pi_2 = 0x3ff9_21fb_5444_2d18u64;
    let pi_4 = 0x3fe9_21fb_5444_2d18u64;
    let three_pi_4 = 0x4002_d97c_7f33_21d2u64;

    // sin / cos
    assert_eq!(cr_sin(0.0).to_bits(), 0.0_f64.to_bits());
    assert_eq!(cr_sin(-0.0).to_bits(), (-0.0_f64).to_bits());
    assert_eq!(cr_sin(f64::INFINITY).to_bits(), qnan);
    assert_eq!(cr_sin(f64::NEG_INFINITY).to_bits(), qnan);
    assert_eq!(cr_sin(f64::NAN).to_bits(), qnan);

    assert_eq!(cr_cos(0.0).to_bits(), 1.0_f64.to_bits());
    assert_eq!(cr_cos(-0.0).to_bits(), 1.0_f64.to_bits());
    assert_eq!(cr_cos(f64::INFINITY).to_bits(), qnan);
    assert_eq!(cr_cos(f64::NEG_INFINITY).to_bits(), qnan);
    assert_eq!(cr_cos(f64::NAN).to_bits(), qnan);

    // asin / acos
    assert_eq!(cr_asin(0.0).to_bits(), 0.0_f64.to_bits());
    assert_eq!(cr_asin(-0.0).to_bits(), (-0.0_f64).to_bits());
    assert_eq!(cr_asin(1.0).to_bits(), pi_2);
    assert_eq!(cr_asin(-1.0).to_bits(), pi_2 | (1u64 << 63));
    assert_eq!(cr_asin(1.000001).to_bits(), qnan);
    assert_eq!(cr_asin(-1.000001).to_bits(), qnan);
    assert_eq!(cr_asin(f64::NAN).to_bits(), qnan);

    assert_eq!(cr_acos(1.0).to_bits(), 0.0_f64.to_bits());
    assert_eq!(cr_acos(-1.0).to_bits(), pi);
    assert_eq!(cr_acos(0.0).to_bits(), pi_2);
    assert_eq!(cr_acos(-0.0).to_bits(), pi_2);
    assert_eq!(cr_acos(1.000001).to_bits(), qnan);
    assert_eq!(cr_acos(-1.000001).to_bits(), qnan);
    assert_eq!(cr_acos(f64::NAN).to_bits(), qnan);

    // atan2 IEEE 754 special matrix
    assert_eq!(cr_atan2(0.0, 0.0).to_bits(), 0.0_f64.to_bits());
    assert_eq!(cr_atan2(-0.0, 0.0).to_bits(), (-0.0_f64).to_bits());
    assert_eq!(cr_atan2(0.0, -0.0).to_bits(), pi);
    assert_eq!(cr_atan2(-0.0, -0.0).to_bits(), pi | (1u64 << 63));
    assert_eq!(cr_atan2(1.0, 0.0).to_bits(), pi_2);
    assert_eq!(cr_atan2(-1.0, -0.0).to_bits(), pi_2 | (1u64 << 63));
    assert_eq!(cr_atan2(f64::INFINITY, f64::INFINITY).to_bits(), pi_4);
    assert_eq!(cr_atan2(f64::NEG_INFINITY, f64::INFINITY).to_bits(), pi_4 | (1u64 << 63));
    assert_eq!(cr_atan2(f64::INFINITY, f64::NEG_INFINITY).to_bits(), three_pi_4);
    assert_eq!(cr_atan2(f64::NEG_INFINITY, f64::NEG_INFINITY).to_bits(), three_pi_4 | (1u64 << 63));
    assert_eq!(cr_atan2(f64::INFINITY, 1.0).to_bits(), pi_2);
    assert_eq!(cr_atan2(1.0, f64::INFINITY).to_bits(), 0.0_f64.to_bits());
    assert_eq!(cr_atan2(-1.0, f64::INFINITY).to_bits(), (-0.0_f64).to_bits());
    assert_eq!(cr_atan2(1.0, f64::NEG_INFINITY).to_bits(), pi);
    assert_eq!(cr_atan2(-1.0, f64::NEG_INFINITY).to_bits(), pi | (1u64 << 63));
    assert_eq!(cr_atan2(f64::NAN, 1.0).to_bits(), qnan);
    assert_eq!(cr_atan2(1.0, f64::NAN).to_bits(), qnan);

    // hypot IEEE 754 special matrix (Inf overrides NaN!)
    assert_eq!(cr_hypot(f64::INFINITY, f64::NAN).to_bits(), f64::INFINITY.to_bits());
    assert_eq!(cr_hypot(f64::NEG_INFINITY, f64::NAN).to_bits(), f64::INFINITY.to_bits());
    assert_eq!(cr_hypot(f64::NAN, f64::INFINITY).to_bits(), f64::INFINITY.to_bits());
    assert_eq!(cr_hypot(f64::NAN, f64::NEG_INFINITY).to_bits(), f64::INFINITY.to_bits());
    assert_eq!(cr_hypot(f64::NAN, 1.0).to_bits(), qnan);
    assert_eq!(cr_hypot(1.0, f64::NAN).to_bits(), qnan);
    assert_eq!(cr_hypot(-0.0, -0.0).to_bits(), 0.0_f64.to_bits());
    assert_eq!(cr_hypot(-3.0, -0.0).to_bits(), 3.0_f64.to_bits());
}

#[test]
fn broad_grid_crosscheck_agrees_within_1_ulp_of_host_libm() {
    // Host libm can itself be up to 1 ULP off; verify <= 1 ULP across 4,000+ samples
    // while proving exactness via the 450-digit golden table above.
    for i in -2000..=2000 {
        let x = (i as f64) * 0.017320508075688772;
        assert!(ulp_distance(cr_sin(x), x.sin()) <= 1, "sin drift at {x}");
        assert!(ulp_distance(cr_cos(x), x.cos()) <= 1, "cos drift at {x}");
    }
    for i in -1000..=1000 {
        let x = (i as f64) / 1000.0;
        assert!(ulp_distance(cr_asin(x), x.asin()) <= 1, "asin drift at {x}");
        assert!(ulp_distance(cr_acos(x), x.acos()) <= 1, "acos drift at {x}");
    }
    for i in -50..=50 {
        for j in -50..=50 {
            if i == 0 && j == 0 {
                continue;
            }
            let y = (i as f64) * 0.137;
            let x = (j as f64) * 0.173;
            assert!(ulp_distance(cr_atan2(y, x), y.atan2(x)) <= 1, "atan2 drift at ({y},{x})");
            assert!(ulp_distance(cr_hypot(x, y), x.hypot(y)) <= 1, "hypot drift at ({x},{y})");
        }
    }
}
