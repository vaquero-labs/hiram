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
