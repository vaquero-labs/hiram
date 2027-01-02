//! Correctly-rounded IEEE 754 binary64 elementary functions (`<= 0.5 ULP`,
//! `roundTiesToEven`) compiled with `-ffp-contract=off` and zero host `libm` calls.
//!
//! Designed for cross-OS / cross-architecture (`macos-arm64`, `linux-x86_64`,
//! `linux-arm64`, `wasm32`) bit-exact geometry and toolpath verification (`G8` / `PORTABLE`).
#![deny(unsafe_op_in_unsafe_fn)]

/// Compiler floating-point flags captured by `build.rs` (always includes `-ffp-contract=off`).
pub const FP_FLAGS: &str = env!("HIRAM_VERIFY_MATH_FP_FLAGS");

unsafe extern "C" {
    fn hiram_cr_sin(x: f64) -> f64;
    fn hiram_cr_cos(x: f64) -> f64;
    fn hiram_cr_asin(x: f64) -> f64;
    fn hiram_cr_acos(x: f64) -> f64;
    fn hiram_cr_atan2(y: f64, x: f64) -> f64;
    fn hiram_cr_hypot(x: f64, y: f64) -> f64;
    fn hiram_cr_exp(x: f64) -> f64;
    fn hiram_cr_ln(x: f64) -> f64;
}

/// Correctly-rounded `sin(x)` in binary64 (`<= 0.5 ULP`, IEEE 754 `roundTiesToEven`).
#[inline]
pub fn cr_sin(x: f64) -> f64 {
    // SAFETY: Pure deterministic C99 function with value arguments and no global mutable state.
    unsafe { hiram_cr_sin(x) }
}

/// Correctly-rounded `cos(x)` in binary64 (`<= 0.5 ULP`, IEEE 754 `roundTiesToEven`).
#[inline]
pub fn cr_cos(x: f64) -> f64 {
    // SAFETY: Pure deterministic C99 function with value arguments and no global mutable state.
    unsafe { hiram_cr_cos(x) }
}

/// Correctly-rounded `asin(x)` in binary64 (`<= 0.5 ULP`, IEEE 754 `roundTiesToEven`).
#[inline]
pub fn cr_asin(x: f64) -> f64 {
    // SAFETY: Pure deterministic C99 function with value arguments and no global mutable state.
    unsafe { hiram_cr_asin(x) }
}

/// Correctly-rounded `acos(x)` in binary64 (`<= 0.5 ULP`, IEEE 754 `roundTiesToEven`).
#[inline]
pub fn cr_acos(x: f64) -> f64 {
    // SAFETY: Pure deterministic C99 function with value arguments and no global mutable state.
    unsafe { hiram_cr_acos(x) }
}

/// Correctly-rounded `atan2(y, x)` in binary64 (`<= 0.5 ULP`, IEEE 754 `roundTiesToEven`).
#[inline]
pub fn cr_atan2(y: f64, x: f64) -> f64 {
    // SAFETY: Pure deterministic C99 function with value arguments and no global mutable state.
    unsafe { hiram_cr_atan2(y, x) }
}

/// Correctly-rounded `hypot(x, y)` in binary64 (`<= 0.5 ULP`, IEEE 754 `roundTiesToEven`).
#[inline]
pub fn cr_hypot(x: f64, y: f64) -> f64 {
    // SAFETY: Pure deterministic C99 function with value arguments and no global mutable state.
    unsafe { hiram_cr_hypot(x, y) }
}

/// Correctly-rounded `exp(x)` in binary64 (`<= 0.5 ULP`, IEEE 754 `roundTiesToEven`).
#[inline]
pub fn cr_exp(x: f64) -> f64 {
    // SAFETY: Pure deterministic C99 function with value arguments and no global mutable state.
    unsafe { hiram_cr_exp(x) }
}

/// Correctly-rounded `ln(x)` in binary64 (`<= 0.5 ULP`, IEEE 754 `roundTiesToEven`).
#[inline]
pub fn cr_ln(x: f64) -> f64 {
    // SAFETY: Pure deterministic C99 function with value arguments and no global mutable state.
    unsafe { hiram_cr_ln(x) }
}

/// Deterministic `base^exp` for non-negative `base` (`base >= 0.0`), evaluated as
/// `cr_exp(exp * cr_ln(base))` for finite `base > 0.0` (bit-exact parity with
/// `hiram_verify_kernel::math::cr_powf_pos`).
#[inline]
pub fn cr_powf_pos(base: f64, exp: f64) -> f64 {
    const QNAN_BITS: u64 = 0x7ff8_0000_0000_0000;
    const INF_BITS: u64 = 0x7ff0_0000_0000_0000;
    const ABS_MASK: u64 = 0x7fff_ffff_ffff_ffff;

    let ub = base.to_bits();
    let ue = exp.to_bits();
    if (ub & ABS_MASK) > INF_BITS || (ue & ABS_MASK) > INF_BITS {
        return f64::from_bits(QNAN_BITS);
    }
    if base < 0.0 {
        return f64::from_bits(QNAN_BITS);
    }
    if (ue & ABS_MASK) == 0 || base == 1.0 {
        return 1.0;
    }
    if (ub & ABS_MASK) == 0 {
        return if (ue >> 63) != 0 { f64::INFINITY } else { 0.0 };
    }
    if (ub & ABS_MASK) == INF_BITS {
        return if (ue >> 63) != 0 { 0.0 } else { f64::INFINITY };
    }
    if (ue & ABS_MASK) == INF_BITS {
        let gt1 = base > 1.0;
        let pos_exp = (ue >> 63) == 0;
        return if gt1 == pos_exp { f64::INFINITY } else { 0.0 };
    }
    cr_exp(exp * cr_ln(base))
}
