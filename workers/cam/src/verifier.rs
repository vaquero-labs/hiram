//! Bounded offline RS-274 (LinuxCNC 3-axis subset) interpreter (`PARSE`)
//! and continuous analytical travel/clearance/retract/gouge checker (`SWEEP`).
pub mod canonical;
pub mod dialect;
pub mod gpu_proof;
pub mod model;

use crate::{
    BoundsMm, ContextTool, VerifyCheckResult, VerifyContext, VerifyCoverage, VerifyFindings, VerifyMotion,
    VerifyPins, VerifyReference, VerifyVerdict,
};
use hiram_runtime::{Result, sha256};
use hiram_verify_math::{cr_acos, cr_atan2, cr_cos, cr_hypot, cr_sin};
use serde::Deserialize;
use serde_json::value::RawValue;
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::f64::consts::{FRAC_PI_2, PI, TAU};

pub const DIALECT: &str = "linuxcnc-3axis-subset-v1";
pub const INTERPRETER_TAG: &str = "hiram-rs274-subset-v3";
pub const RULES_TAG: &str = "3axis-external-rules-v3";
pub const SIMULATOR_TAG: &str = "continuous-swept-box-v3";
pub const RESOLUTION_MM: f64 = 1e-6;

const MAX_LINES: usize = 200_000;
const MAX_LINE_BYTES: usize = 256;
const MAX_SEGMENTS: usize = 500_000;
const MAX_SEGMENT_LENGTH_MM: f64 = 2048.0;
const MAX_WORK_UNITS: usize = 20_000_000;
const MAX_BIG_BITS: usize = 4096;
const MAX_LINEAR_REFINE_ITERS: usize = 160;
const MAX_ARC_SUBDIV_DEPTH: u32 = 24;
const MAX_ARC_SUBDIV_STEPS: usize = 2048;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MoveKind {
    Rapid,
    Feed,
    Arc,
}

/// Analytic circular or helical arc in setup coordinates (G17 XY plane).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ArcGeometry {
    pub center_xy_mm: [f64; 2],
    pub start_offset_xy_mm: [f64; 2],
    pub radius_start_mm: f64,
    pub radius_end_mm: f64,
    pub radius_mm: f64,
    pub radius_mismatch_mm: f64,
    pub start_angle_rad: f64,
    /// Signed angular sweep in radians: positive for CCW (G3), negative for CW (G2),
    /// with `0 < |sweep_rad| <= TAU`.
    pub sweep_rad: f64,
    pub z0_mm: f64,
    pub z1_mm: f64,
}

impl ArcGeometry {
    pub fn is_full_turn(&self) -> bool {
        self.sweep_rad.abs() == TAU
    }

    pub fn helical_length_mm(&self) -> f64 {
        cr_hypot(self.radius_mm * self.sweep_rad.abs(), self.z1_mm - self.z0_mm)
    }

    pub fn point_at(&self, u: f64) -> [f64; 3] {
        let theta = self.start_angle_rad + u * self.sweep_rad;
        [
            self.center_xy_mm[0] + self.radius_mm * cr_cos(theta),
            self.center_xy_mm[1] + self.radius_mm * cr_sin(theta),
            self.z0_mm + (self.z1_mm - self.z0_mm) * u,
        ]
    }
}

/// Certified real enclosure `[lo, hi]` with `lo <= true_value <= hi`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct CertifiedInterval {
    pub lo: f64,
    pub hi: f64,
}

impl CertifiedInterval {
    pub fn exact(v: f64) -> Self {
        Self { lo: v, hi: v }
    }

    pub fn is_valid(&self) -> bool {
        self.lo.is_finite() && self.hi.is_finite() && self.lo <= self.hi
    }
}

/// Three-valued certified decision against an inclusive threshold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BoundVerdict {
    Safe,
    Violated,
    Unknown,
}

/// Tool assembly section that produced a contact or violation witness.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ToolComponent {
    CuttingFlute,
    NonCuttingShank,
    Holder,
}

impl ToolComponent {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::CuttingFlute => "flute",
            Self::NonCuttingShank => "shank",
            Self::Holder => "holder",
        }
    }
}

/// Independently rechecked geometric witness in setup coordinates.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ContactWitness {
    pub t: f64,
    pub tip_setup_mm: [f64; 3],
    pub contact_setup_mm: [f64; 3],
    pub value_mm: CertifiedInterval,
    pub component: ToolComponent,
}

/// Certified continuous sweep result for one cylinder section against one AABB.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct LinearSweepReport {
    pub verdict: BoundVerdict,
    pub interval_mm: CertifiedInterval,
    pub witness: Option<ContactWitness>,
}

/// Classify a certified penetration interval `[lo, hi]` against inclusive allowance `L`:
/// - `lo > L` => `Violated`
/// - `hi <= L` => `Safe`
/// - `lo <= L < hi` (or non-finite) => `Unknown` (never false pass).
pub fn classify_penetration_bound(interval: CertifiedInterval, limit: f64) -> BoundVerdict {
    if !interval.is_valid() || !limit.is_finite() || limit < 0.0 {
        return BoundVerdict::Unknown;
    }
    if interval.lo > limit {
        BoundVerdict::Violated
    } else if interval.hi <= limit {
        BoundVerdict::Safe
    } else {
        BoundVerdict::Unknown
    }
}

/// Classify a certified clearance interval `[lo, hi]` against minimum clearance `min_clearance`.
/// When `allow_zero_contact` is false, zero clearance (`<= 0`) is treated as a violation.
pub fn classify_clearance_bound(
    interval: CertifiedInterval,
    min_clearance: f64,
    allow_zero_contact: bool,
) -> BoundVerdict {
    if !interval.is_valid() || !min_clearance.is_finite() || min_clearance < 0.0 {
        return BoundVerdict::Unknown;
    }
    let strict_zero = !allow_zero_contact && min_clearance == 0.0;
    if strict_zero {
        if interval.hi <= 0.0 {
            BoundVerdict::Violated
        } else if interval.lo > 0.0 {
            BoundVerdict::Safe
        } else {
            BoundVerdict::Unknown
        }
    } else if interval.hi < min_clearance || (!allow_zero_contact && interval.hi <= 0.0) {
        BoundVerdict::Violated
    } else if interval.lo >= min_clearance && (allow_zero_contact || interval.lo > 0.0) {
        BoundVerdict::Safe
    } else {
        BoundVerdict::Unknown
    }
}

#[derive(Clone, Debug)]
pub struct Segment {
    pub line: u32,
    pub kind: MoveKind,
    pub start_mm: [f64; 3],
    pub end_mm: [f64; 3],
    pub arc: Option<ArcGeometry>,
    pub feed_mm_min: f64,
    pub spindle_rpm: f64,
    pub tool: u32,
    pub work_offset: String,
    start_exact: Option<[BigRat; 3]>,
    end_exact: Option<[BigRat; 3]>,
    arc_ij_exact: Option<[BigRat; 2]>,
}

#[derive(Clone, Debug)]
pub struct ParseError {
    pub line: u32,
    pub reason: String,
}

#[derive(Clone, Debug)]
pub struct ParsedProgram {
    pub units: Option<String>,
    pub work_offset: Option<String>,
    pub total_lines: u32,
    pub executed_blocks: u32,
    pub rapid_moves: u32,
    pub feed_moves: u32,
    pub arc_moves: u32,
    pub tools_used: Vec<u32>,
    pub segments: Vec<Segment>,
    pub tool_changes: Vec<(u32, u32, Option<f64>)>, // (line, tool, current_z_mm)
    pub final_z_mm: Option<f64>,
    pub program_end_line: Option<u32>,
    pub max_feed_mm_min: f64,
    pub max_spindle_rpm: f64,
    spindle_line: u32,
    feed_line: u32,
    pub errors: Vec<ParseError>,
}

const IDENTITY_4X4: [f64; 16] =
    [1.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 1.0];

impl ParsedProgram {
    pub fn bounds_mm(&self) -> ([f64; 3], [f64; 3]) {
        if self.segments.is_empty() {
            return ([0.0; 3], [0.0; 3]);
        }
        let mut lo = [f64::INFINITY; 3];
        let mut hi = [f64::NEG_INFINITY; 3];
        for seg in &self.segments {
            if let Some(arc) = &seg.arc {
                for axis in 0..3 {
                    let ext = arc_machine_axis_bounds(arc, seg.start_mm, seg.end_mm, &IDENTITY_4X4, axis);
                    lo[axis] = lo[axis].min(ext.min_mm.lo);
                    hi[axis] = hi[axis].max(ext.max_mm.hi);
                }
            } else {
                for p in [seg.start_mm, seg.end_mm] {
                    for i in 0..3 {
                        if p[i] < lo[i] {
                            lo[i] = p[i];
                        }
                        if p[i] > hi[i] {
                            hi[i] = p[i];
                        }
                    }
                }
            }
        }
        (lo, hi)
    }
}

// ===========================================================================
// Outward-rounded IEEE-754 interval arithmetic (no platform rounding modes)
// ===========================================================================

#[inline]
fn two_sum(a: f64, b: f64) -> (f64, f64) {
    let s = a + b;
    let bb = s - a;
    let err = (a - (s - bb)) + (b - bb);
    (s, err)
}

#[inline]
fn add_iv(a: f64, b: f64) -> (f64, f64) {
    if !a.is_finite() || !b.is_finite() {
        return (f64::NEG_INFINITY, f64::INFINITY);
    }
    let (s, err) = two_sum(a, b);
    if !s.is_finite() || !err.is_finite() {
        return (f64::NEG_INFINITY, f64::INFINITY);
    }
    if err == 0.0 {
        (s, s)
    } else if err > 0.0 {
        (s, s.next_up())
    } else {
        (s.next_down(), s)
    }
}

#[inline]
fn sub_iv(a: f64, b: f64) -> (f64, f64) {
    add_iv(a, -b)
}

#[inline]
fn mul_iv(a: f64, b: f64) -> (f64, f64) {
    if !a.is_finite() || !b.is_finite() {
        return (f64::NEG_INFINITY, f64::INFINITY);
    }
    if a == 0.0 || b == 0.0 {
        return (0.0, 0.0);
    }
    let p = a * b;
    if !p.is_finite() {
        return (f64::NEG_INFINITY, f64::INFINITY);
    }
    if p == 0.0 {
        return if (a > 0.0) == (b > 0.0) {
            (0.0, 0.0_f64.next_up())
        } else {
            (0.0_f64.next_down(), 0.0)
        };
    }
    if p.abs() < 1e-290 || p.abs() > 1e150 {
        return (p.next_down(), p.next_up());
    }
    let err = a.mul_add(b, -p);
    if !err.is_finite() {
        return (p.next_down(), p.next_up());
    }
    if err == 0.0 {
        (p, p)
    } else if err > 0.0 {
        (p, p.next_up())
    } else {
        (p.next_down(), p)
    }
}

#[inline]
fn div_iv(a: f64, b: f64) -> (f64, f64) {
    if !a.is_finite() || !b.is_finite() || b == 0.0 {
        return (f64::NEG_INFINITY, f64::INFINITY);
    }
    if a == 0.0 {
        return (0.0, 0.0);
    }
    let q = a / b;
    if !q.is_finite() {
        return (f64::NEG_INFINITY, f64::INFINITY);
    }
    if q == 0.0 {
        return if (a > 0.0) == (b > 0.0) {
            (0.0, 0.0_f64.next_up())
        } else {
            (0.0_f64.next_down(), 0.0)
        };
    }
    if q.abs() < 1e-290 || b.abs() < 1e-290 || q.abs() > 1e150 || b.abs() > 1e150 {
        return (q.next_down(), q.next_up());
    }
    let r = (-q).mul_add(b, a);
    if !r.is_finite() {
        return (q.next_down(), q.next_up());
    }
    if r == 0.0 {
        (q, q)
    } else if (r > 0.0) == (b > 0.0) {
        (q, q.next_up())
    } else {
        (q.next_down(), q)
    }
}

#[inline]
fn sqrt_iv(a: f64) -> (f64, f64) {
    if !a.is_finite() || a < 0.0 {
        return (0.0, f64::INFINITY);
    }
    if a == 0.0 {
        return (0.0, 0.0);
    }
    let s = a.sqrt();
    if !s.is_finite() {
        return (0.0, f64::INFINITY);
    }
    if s < 1e-150 || s > 1e150 {
        return (s.next_down().max(0.0), s.next_up());
    }
    let r = (-s).mul_add(s, a);
    if !r.is_finite() {
        return (s.next_down().max(0.0), s.next_up());
    }
    if r == 0.0 {
        (s, s)
    } else if r > 0.0 {
        (s, s.next_up())
    } else {
        (s.next_down().max(0.0), s)
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
struct Iv {
    lo: f64,
    hi: f64,
}

impl Iv {
    #[inline]
    fn point(v: f64) -> Self {
        Self { lo: v, hi: v }
    }

    #[inline]
    fn new(lo: f64, hi: f64) -> Self {
        Self { lo, hi }
    }

    #[inline]
    fn widen(self, delta: f64) -> Self {
        let d = delta.abs();
        Self { lo: sub_iv(self.lo, d).0, hi: add_iv(self.hi, d).1 }
    }

    #[inline]
    fn add(self, rhs: Self) -> Self {
        Self { lo: add_iv(self.lo, rhs.lo).0, hi: add_iv(self.hi, rhs.hi).1 }
    }

    #[inline]
    fn sub(self, rhs: Self) -> Self {
        Self { lo: sub_iv(self.lo, rhs.hi).0, hi: sub_iv(self.hi, rhs.lo).1 }
    }

    #[inline]
    fn neg(self) -> Self {
        Self { lo: -self.hi, hi: -self.lo }
    }

    #[inline]
    fn mul(self, rhs: Self) -> Self {
        let p00 = mul_iv(self.lo, rhs.lo);
        let p01 = mul_iv(self.lo, rhs.hi);
        let p10 = mul_iv(self.hi, rhs.lo);
        let p11 = mul_iv(self.hi, rhs.hi);
        Self {
            lo: p00.0.min(p01.0).min(p10.0).min(p11.0),
            hi: p00.1.max(p01.1).max(p10.1).max(p11.1),
        }
    }

    #[inline]
    fn sq(self) -> Self {
        if self.lo <= 0.0 && self.hi >= 0.0 {
            let m = self.lo.abs().max(self.hi.abs());
            Self { lo: 0.0, hi: mul_iv(m, m).1 }
        } else {
            let a = self.lo.abs().min(self.hi.abs());
            let b = self.lo.abs().max(self.hi.abs());
            Self { lo: mul_iv(a, a).0, hi: mul_iv(b, b).1 }
        }
    }

    #[inline]
    fn div(self, rhs: Self) -> Self {
        if rhs.lo <= 0.0 && rhs.hi >= 0.0 {
            return Self { lo: f64::NEG_INFINITY, hi: f64::INFINITY };
        }
        let q00 = div_iv(self.lo, rhs.lo);
        let q01 = div_iv(self.lo, rhs.hi);
        let q10 = div_iv(self.hi, rhs.lo);
        let q11 = div_iv(self.hi, rhs.hi);
        Self {
            lo: q00.0.min(q01.0).min(q10.0).min(q11.0),
            hi: q00.1.max(q01.1).max(q10.1).max(q11.1),
        }
    }

    #[inline]
    fn sqrt(self) -> Self {
        Self { lo: sqrt_iv(self.lo.max(0.0)).0, hi: sqrt_iv(self.hi.max(0.0)).1 }
    }

    #[inline]
    fn min(self, rhs: Self) -> Self {
        Self { lo: self.lo.min(rhs.lo), hi: self.hi.min(rhs.hi) }
    }

    #[inline]
    fn max(self, rhs: Self) -> Self {
        Self { lo: self.lo.max(rhs.lo), hi: self.hi.max(rhs.hi) }
    }

    #[inline]
    fn clamp_nonneg(self) -> Self {
        Self { lo: self.lo.max(0.0), hi: self.hi.max(0.0) }
    }
}

#[inline]
fn sin_iv(theta: f64) -> Iv {
    let v = cr_sin(theta);
    let eps = 4.0 * f64::EPSILON;
    Iv { lo: (v - eps).max(-1.0), hi: (v + eps).min(1.0) }
}

#[inline]
fn cos_iv(theta: f64) -> Iv {
    let v = cr_cos(theta);
    let eps = 4.0 * f64::EPSILON;
    Iv { lo: (v - eps).max(-1.0), hi: (v + eps).min(1.0) }
}

// ===========================================================================
// Bounded exact arbitrary-precision rationals (BigUint / BigInt / BigRat)
// Used lazily as an exact tie-breaker when Stage 1 intervals straddle a limit.
// ===========================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
struct BigUint {
    limbs: Vec<u32>, // little-endian base 2^32, no trailing zeros
}

impl BigUint {
    fn zero() -> Self {
        Self { limbs: Vec::new() }
    }

    fn one() -> Self {
        Self { limbs: vec![1] }
    }

    fn from_u64(v: u64) -> Self {
        let mut out = Self::zero();
        if v != 0 {
            out.limbs.push(v as u32);
            let hi = (v >> 32) as u32;
            if hi != 0 {
                out.limbs.push(hi);
            }
        }
        out
    }

    fn normalize(&mut self) {
        while self.limbs.last() == Some(&0) {
            self.limbs.pop();
        }
    }

    fn is_zero(&self) -> bool {
        self.limbs.is_empty()
    }

    fn bit_len(&self) -> usize {
        match self.limbs.last() {
            None => 0,
            Some(&top) => (self.limbs.len() - 1) * 32 + (32 - top.leading_zeros() as usize),
        }
    }

    fn trailing_zeros(&self) -> usize {
        for (i, &w) in self.limbs.iter().enumerate() {
            if w != 0 {
                return i * 32 + w.trailing_zeros() as usize;
            }
        }
        0
    }

    fn set_bit(&mut self, bit: usize) {
        let idx = bit / 32;
        if idx >= self.limbs.len() {
            self.limbs.resize(idx + 1, 0);
        }
        self.limbs[idx] |= 1u32 << (bit % 32);
    }

    fn get_shifted_limb(&self, idx: usize, limb_shift: usize, rem_shift: u32) -> u32 {
        if idx < limb_shift {
            return 0;
        }
        let src = idx - limb_shift;
        let lo = if src < self.limbs.len() { self.limbs[src] << rem_shift } else { 0 };
        let hi = if rem_shift != 0 && src > 0 && src - 1 < self.limbs.len() {
            self.limbs[src - 1] >> (32 - rem_shift)
        } else {
            0
        };
        lo | hi
    }

    fn cmp_shifted(&self, rhs: &Self, bit_shift: usize) -> Ordering {
        if rhs.is_zero() {
            return if self.is_zero() { Ordering::Equal } else { Ordering::Greater };
        }
        let rhs_bits = rhs.bit_len() + bit_shift;
        match self.bit_len().cmp(&rhs_bits) {
            Ordering::Equal => {}
            ord => return ord,
        }
        let limb_shift = bit_shift / 32;
        let rem_shift = (bit_shift % 32) as u32;
        for i in (0..self.limbs.len()).rev() {
            let a = self.limbs[i];
            let b = rhs.get_shifted_limb(i, limb_shift, rem_shift);
            match a.cmp(&b) {
                Ordering::Equal => {}
                ord => return ord,
            }
        }
        Ordering::Equal
    }

    fn sub_shifted_assign(&mut self, rhs: &Self, bit_shift: usize) {
        let limb_shift = bit_shift / 32;
        let rem_shift = (bit_shift % 32) as u32;
        let mut borrow = 0u64;
        for i in limb_shift..self.limbs.len() {
            let a = self.limbs[i] as u64;
            let b = rhs.get_shifted_limb(i, limb_shift, rem_shift) as u64 + borrow;
            if a >= b {
                self.limbs[i] = (a - b) as u32;
                borrow = 0;
            } else {
                self.limbs[i] = ((1u64 << 32) + a - b) as u32;
                borrow = 1;
            }
        }
        self.normalize();
    }

    fn add(&self, rhs: &Self) -> Option<Self> {
        let n = self.limbs.len().max(rhs.limbs.len());
        let mut limbs = Vec::with_capacity(n + 1);
        let mut carry = 0u64;
        for i in 0..n {
            let a = self.limbs.get(i).copied().unwrap_or(0) as u64;
            let b = rhs.limbs.get(i).copied().unwrap_or(0) as u64;
            let s = a + b + carry;
            limbs.push(s as u32);
            carry = s >> 32;
        }
        if carry != 0 {
            limbs.push(carry as u32);
        }
        let mut out = Self { limbs };
        out.normalize();
        (out.bit_len() <= MAX_BIG_BITS).then_some(out)
    }

    fn sub(&self, rhs: &Self) -> Self {
        let mut out = self.clone();
        out.sub_shifted_assign(rhs, 0);
        out
    }

    fn mul(&self, rhs: &Self) -> Option<Self> {
        if self.is_zero() || rhs.is_zero() {
            return Some(Self::zero());
        }
        if self.bit_len() + rhs.bit_len() > MAX_BIG_BITS + 1 {
            return None;
        }
        let mut limbs = vec![0u32; self.limbs.len() + rhs.limbs.len()];
        for (i, &a) in self.limbs.iter().enumerate() {
            let mut carry = 0u64;
            for (j, &b) in rhs.limbs.iter().enumerate() {
                let acc = limbs[i + j] as u64 + (a as u64) * (b as u64) + carry;
                limbs[i + j] = acc as u32;
                carry = acc >> 32;
            }
            limbs[i + rhs.limbs.len()] = carry as u32;
        }
        let mut out = Self { limbs };
        out.normalize();
        (out.bit_len() <= MAX_BIG_BITS).then_some(out)
    }

    fn mul_u32(&self, k: u32) -> Option<Self> {
        if self.is_zero() || k == 0 {
            return Some(Self::zero());
        }
        let mut limbs = Vec::with_capacity(self.limbs.len() + 1);
        let mut carry = 0u64;
        for &a in &self.limbs {
            let acc = (a as u64) * (k as u64) + carry;
            limbs.push(acc as u32);
            carry = acc >> 32;
        }
        if carry != 0 {
            limbs.push(carry as u32);
        }
        let mut out = Self { limbs };
        out.normalize();
        (out.bit_len() <= MAX_BIG_BITS).then_some(out)
    }

    fn add_u32(&self, k: u32) -> Option<Self> {
        self.add(&Self::from_u64(k as u64))
    }

    fn shl(&self, bits: usize) -> Option<Self> {
        if self.is_zero() || bits == 0 {
            return Some(self.clone());
        }
        if self.bit_len() + bits > MAX_BIG_BITS {
            return None;
        }
        let limb_shift = bits / 32;
        let rem = (bits % 32) as u32;
        let mut limbs = vec![0u32; self.limbs.len() + limb_shift + 1];
        for (i, &w) in self.limbs.iter().enumerate() {
            limbs[i + limb_shift] |= w << rem;
            if rem != 0 {
                limbs[i + limb_shift + 1] |= w >> (32 - rem);
            }
        }
        let mut out = Self { limbs };
        out.normalize();
        Some(out)
    }

    fn shr(&self, bits: usize) -> Self {
        if self.is_zero() || bits == 0 {
            return self.clone();
        }
        let limb_shift = bits / 32;
        if limb_shift >= self.limbs.len() {
            return Self::zero();
        }
        let rem = (bits % 32) as u32;
        let len = self.limbs.len() - limb_shift;
        let mut limbs = vec![0u32; len];
        for i in 0..len {
            let lo = self.limbs[i + limb_shift] >> rem;
            let hi = if rem != 0 && i + limb_shift + 1 < self.limbs.len() {
                self.limbs[i + limb_shift + 1] << (32 - rem)
            } else {
                0
            };
            limbs[i] = lo | hi;
        }
        let mut out = Self { limbs };
        out.normalize();
        out
    }

    fn div_rem(&self, d: &Self) -> (Self, Self) {
        debug_assert!(!d.is_zero());
        if self < d {
            return (Self::zero(), self.clone());
        }
        let mut q = Self::zero();
        let mut r = self.clone();
        let max_shift = self.bit_len() - d.bit_len();
        for s in (0..=max_shift).rev() {
            if r.cmp_shifted(d, s) != Ordering::Less {
                r.sub_shifted_assign(d, s);
                q.set_bit(s);
            }
        }
        q.normalize();
        (q, r)
    }

    fn gcd(mut a: Self, mut b: Self) -> Self {
        if a.is_zero() {
            return b;
        }
        if b.is_zero() {
            return a;
        }
        let shift = a.trailing_zeros().min(b.trailing_zeros());
        a = a.shr(a.trailing_zeros());
        loop {
            b = b.shr(b.trailing_zeros());
            if a > b {
                std::mem::swap(&mut a, &mut b);
            }
            b = b.sub(&a);
            if b.is_zero() {
                return a.shl(shift).unwrap_or(a);
            }
        }
    }

    fn pow10(exp: usize) -> Option<Self> {
        if exp > 400 {
            return None;
        }
        let mut acc = Self::one();
        for _ in 0..exp {
            acc = acc.mul_u32(10)?;
        }
        Some(acc)
    }

    fn to_f64_scaled(&self) -> (f64, i32) {
        if self.is_zero() {
            return (0.0, 0);
        }
        let bits = self.bit_len();
        if bits <= 64 {
            let lo = self.limbs.first().copied().unwrap_or(0) as u64;
            let hi = self.limbs.get(1).copied().unwrap_or(0) as u64;
            return (((hi << 32) | lo) as f64, 0);
        }
        let shift = bits - 64;
        let top = self.shr(shift);
        let lo = top.limbs.first().copied().unwrap_or(0) as u64;
        let hi = top.limbs.get(1).copied().unwrap_or(0) as u64;
        (((hi << 32) | lo) as f64, shift as i32)
    }
}

impl Ord for BigUint {
    fn cmp(&self, other: &Self) -> Ordering {
        match self.limbs.len().cmp(&other.limbs.len()) {
            Ordering::Equal => {}
            ord => return ord,
        }
        for i in (0..self.limbs.len()).rev() {
            match self.limbs[i].cmp(&other.limbs[i]) {
                Ordering::Equal => {}
                ord => return ord,
            }
        }
        Ordering::Equal
    }
}

impl PartialOrd for BigUint {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct BigInt {
    neg: bool,
    mag: BigUint,
}

impl BigInt {
    fn zero() -> Self {
        Self { neg: false, mag: BigUint::zero() }
    }

    fn from_i64(v: i64) -> Self {
        Self { neg: v < 0, mag: BigUint::from_u64(v.unsigned_abs()) }
    }

    fn is_zero(&self) -> bool {
        self.mag.is_zero()
    }

    fn neg(&self) -> Self {
        if self.is_zero() { Self::zero() } else { Self { neg: !self.neg, mag: self.mag.clone() } }
    }

    fn add(&self, rhs: &Self) -> Option<Self> {
        if self.neg == rhs.neg {
            let mag = self.mag.add(&rhs.mag)?;
            Some(Self { neg: self.neg && !mag.is_zero(), mag })
        } else {
            match self.mag.cmp(&rhs.mag) {
                Ordering::Equal => Some(Self::zero()),
                Ordering::Greater => Some(Self { neg: self.neg, mag: self.mag.sub(&rhs.mag) }),
                Ordering::Less => Some(Self { neg: rhs.neg, mag: rhs.mag.sub(&self.mag) }),
            }
        }
    }

    fn mul(&self, rhs: &Self) -> Option<Self> {
        let mag = self.mag.mul(&rhs.mag)?;
        Some(Self { neg: (self.neg ^ rhs.neg) && !mag.is_zero(), mag })
    }
}

impl Ord for BigInt {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self.neg, other.neg) {
            (true, false) => Ordering::Less,
            (false, true) => Ordering::Greater,
            (false, false) => self.mag.cmp(&other.mag),
            (true, true) => other.mag.cmp(&self.mag),
        }
    }
}

impl PartialOrd for BigInt {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct BigRat {
    num: BigInt,
    den: BigUint,
}

impl BigRat {
    fn zero() -> Self {
        Self { num: BigInt::zero(), den: BigUint::one() }
    }

    fn one() -> Self {
        Self { num: BigInt::from_i64(1), den: BigUint::one() }
    }

    fn from_i64(v: i64) -> Self {
        Self { num: BigInt::from_i64(v), den: BigUint::one() }
    }

    fn new(num: BigInt, den: BigUint) -> Option<Self> {
        if den.is_zero() {
            return None;
        }
        if num.is_zero() {
            return Some(Self::zero());
        }
        let g = BigUint::gcd(num.mag.clone(), den.clone());
        let (n, _) = num.mag.div_rem(&g);
        let (d, _) = den.div_rem(&g);
        if n.bit_len() > MAX_BIG_BITS || d.bit_len() > MAX_BIG_BITS {
            return None;
        }
        Some(Self { num: BigInt { neg: num.neg, mag: n }, den: d })
    }

    fn from_decimal_str(raw: &str) -> Option<Self> {
        let s = raw.trim();
        if s.is_empty() {
            return None;
        }
        let (neg, rest) = if let Some(r) = s.strip_prefix('-') {
            (true, r)
        } else if let Some(r) = s.strip_prefix('+') {
            (false, r)
        } else {
            (false, s)
        };
        let (mant, exp_part) = match rest.find(['e', 'E']) {
            Some(pos) => (&rest[..pos], Some(&rest[pos + 1..])),
            None => (rest, None),
        };
        let exp_val: i32 = match exp_part {
            Some(es) => es.parse::<i32>().ok()?,
            None => 0,
        };
        if exp_val.abs() > 350 {
            return None;
        }
        let mut mag = BigUint::zero();
        let mut saw_dot = false;
        let mut saw_digit = false;
        let mut frac_digits: i32 = 0;
        for b in mant.bytes() {
            match b {
                b'0'..=b'9' => {
                    saw_digit = true;
                    mag = mag.mul_u32(10)?.add_u32((b - b'0') as u32)?;
                    if saw_dot {
                        frac_digits += 1;
                    }
                }
                b'.' if !saw_dot => saw_dot = true,
                _ => return None,
            }
        }
        if !saw_digit {
            return None;
        }
        if mag.is_zero() {
            return Some(Self::zero());
        }
        let total_exp = exp_val - frac_digits;
        if total_exp >= 0 {
            let p10 = BigUint::pow10(total_exp as usize)?;
            let num = BigInt { neg, mag: mag.mul(&p10)? };
            Self::new(num, BigUint::one())
        } else {
            let p10 = BigUint::pow10((-total_exp) as usize)?;
            Self::new(BigInt { neg, mag }, p10)
        }
    }

    fn from_f64(v: f64) -> Option<Self> {
        if !v.is_finite() {
            return None;
        }
        if v == 0.0 {
            return Some(Self::zero());
        }
        let bits = v.to_bits();
        let neg = (bits >> 63) != 0;
        let exp_bits = ((bits >> 52) & 0x7ff) as i32;
        let frac = bits & ((1u64 << 52) - 1);
        let (mut mant, mut shift) =
            if exp_bits == 0 { (frac, -1074i32) } else { ((1u64 << 52) | frac, exp_bits - 1023 - 52) };
        let tz = mant.trailing_zeros() as i32;
        mant >>= tz;
        shift += tz;
        if shift.unsigned_abs() as usize > MAX_BIG_BITS - 64 {
            return None;
        }
        if shift >= 0 {
            let mag = BigUint::from_u64(mant).shl(shift as usize)?;
            Some(Self { num: BigInt { neg, mag }, den: BigUint::one() })
        } else {
            let den = BigUint::one().shl((-shift) as usize)?;
            Some(Self { num: BigInt { neg, mag: BigUint::from_u64(mant) }, den })
        }
    }

    fn is_zero(&self) -> bool {
        self.num.is_zero()
    }

    fn neg(&self) -> Self {
        Self { num: self.num.neg(), den: self.den.clone() }
    }

    fn add(&self, rhs: &Self) -> Option<Self> {
        let a = self.num.mul(&BigInt { neg: false, mag: rhs.den.clone() })?;
        let b = rhs.num.mul(&BigInt { neg: false, mag: self.den.clone() })?;
        let num = a.add(&b)?;
        let den = self.den.mul(&rhs.den)?;
        Self::new(num, den)
    }

    fn sub(&self, rhs: &Self) -> Option<Self> {
        self.add(&rhs.neg())
    }

    fn mul(&self, rhs: &Self) -> Option<Self> {
        let num = self.num.mul(&rhs.num)?;
        let den = self.den.mul(&rhs.den)?;
        Self::new(num, den)
    }

    fn div(&self, rhs: &Self) -> Option<Self> {
        if rhs.is_zero() {
            return None;
        }
        let num = BigInt { neg: self.num.neg ^ rhs.num.neg, mag: self.num.mag.mul(&rhs.den)? };
        let den = self.den.mul(&rhs.num.mag)?;
        Self::new(num, den)
    }

    fn sq(&self) -> Option<Self> {
        self.mul(self)
    }

    fn half(&self) -> Option<Self> {
        let two = BigUint::from_u64(2);
        Self::new(self.num.clone(), self.den.mul(&two)?)
    }

    fn to_f64_approx(&self) -> f64 {
        if self.is_zero() {
            return 0.0;
        }
        let (nf, ns) = self.num.mag.to_f64_scaled();
        let (df, ds) = self.den.to_f64_scaled();
        let val = (nf / df) * 2.0_f64.powi(ns - ds);
        if self.num.neg { -val } else { val }
    }

    /// Exact comparison without floating-point fallback. Returns `None` if exact
    /// cross-multiplication exceeds `MAX_BIG_BITS`, so callers fail closed to `Unknown`.
    fn try_cmp(&self, other: &Self) -> Option<Ordering> {
        match (self.num.neg, other.num.neg) {
            (true, false) => return Some(Ordering::Less),
            (false, true) => return Some(Ordering::Greater),
            _ => {}
        }
        let lhs = self.num.mag.mul(&other.den)?;
        let rhs = other.num.mag.mul(&self.den)?;
        Some(if self.num.neg { rhs.cmp(&lhs) } else { lhs.cmp(&rhs) })
    }

    fn try_lt(&self, other: &Self) -> Option<bool> {
        Some(self.try_cmp(other)? == Ordering::Less)
    }

    fn try_le(&self, other: &Self) -> Option<bool> {
        Some(self.try_cmp(other)? != Ordering::Greater)
    }

    fn try_gt(&self, other: &Self) -> Option<bool> {
        Some(self.try_cmp(other)? == Ordering::Greater)
    }

    fn try_ge(&self, other: &Self) -> Option<bool> {
        Some(self.try_cmp(other)? != Ordering::Less)
    }
}

fn try_sort_dedup_rats(cuts: &mut Vec<BigRat>) -> Option<()> {
    for i in 1..cuts.len() {
        let mut j = i;
        while j > 0 && cuts[j].try_lt(&cuts[j - 1])? {
            cuts.swap(j - 1, j);
            j -= 1;
        }
    }
    let mut out: Vec<BigRat> = Vec::with_capacity(cuts.len());
    for c in cuts.drain(..) {
        if let Some(last) = out.last()
            && last.try_cmp(&c)? == Ordering::Equal
        {
            continue;
        }
        out.push(c);
    }
    *cuts = out;
    Some(())
}

// ===========================================================================
// Exact JSON decimal extraction for VerifyContext (via serde_json::RawValue)
// ===========================================================================

#[derive(Deserialize)]
struct RawBounds<'a> {
    #[serde(borrow)]
    min: [&'a RawValue; 3],
    #[serde(borrow)]
    max: [&'a RawValue; 3],
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawPart<'a> {
    #[serde(borrow)]
    bounds_mm: RawBounds<'a>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawStock<'a> {
    #[serde(borrow)]
    bounds_mm: RawBounds<'a>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawWcs<'a> {
    #[serde(borrow)]
    model_to_setup: [&'a RawValue; 16],
    #[serde(borrow)]
    setup_to_machine: [&'a RawValue; 16],
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawMachine<'a> {
    #[serde(default, borrow)]
    travel_min_mm: Option<[&'a RawValue; 3]>,
    #[serde(default, borrow)]
    travel_max_mm: Option<[&'a RawValue; 3]>,
    #[serde(default, borrow)]
    home_position_mm: Option<[&'a RawValue; 3]>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawFixture<'a> {
    id: String,
    #[serde(borrow)]
    bounds_mm: RawBounds<'a>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawTool<'a> {
    number: u32,
    #[serde(borrow)]
    diameter_mm: &'a RawValue,
    #[serde(borrow)]
    flute_length_mm: &'a RawValue,
    #[serde(borrow)]
    stickout_mm: &'a RawValue,
    #[serde(borrow)]
    holder_diameter_mm: &'a RawValue,
    #[serde(borrow)]
    holder_length_mm: &'a RawValue,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawClearances<'a> {
    #[serde(borrow)]
    safe_retract_z_mm: &'a RawValue,
    #[serde(borrow)]
    min_fixture_clearance_mm: &'a RawValue,
    #[serde(borrow)]
    max_gouge_mm: &'a RawValue,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawContext<'a> {
    #[serde(borrow)]
    part: RawPart<'a>,
    #[serde(borrow)]
    stock: RawStock<'a>,
    #[serde(borrow)]
    wcs: RawWcs<'a>,
    #[serde(borrow)]
    machine: RawMachine<'a>,
    #[serde(borrow)]
    fixtures: Vec<RawFixture<'a>>,
    #[serde(borrow)]
    tools: Vec<RawTool<'a>>,
    #[serde(borrow)]
    clearances: RawClearances<'a>,
}

#[derive(Clone, Debug)]
struct ExactBounds {
    min: [BigRat; 3],
    max: [BigRat; 3],
}

#[derive(Clone, Debug)]
struct ExactTool {
    radius: BigRat,
    flute_length: BigRat,
    stickout: BigRat,
    holder_radius: BigRat,
    holder_length: BigRat,
}

struct ExactContext {
    part_setup: Option<ExactBounds>,
    stock: Option<ExactBounds>,
    fixtures: BTreeMap<String, ExactBounds>,
    tools: BTreeMap<u32, ExactTool>,
    safe_retract_z: Option<BigRat>,
    min_fixture_clearance: Option<BigRat>,
    max_gouge: Option<BigRat>,
    setup_home: Option<[BigRat; 3]>,
    setup_to_machine: Option<[BigRat; 16]>,
    travel_min: Option<[BigRat; 3]>,
    travel_max: Option<[BigRat; 3]>,
}

fn parse_raw_vec3(v: [&RawValue; 3]) -> Option<[BigRat; 3]> {
    Some([
        BigRat::from_decimal_str(v[0].get())?,
        BigRat::from_decimal_str(v[1].get())?,
        BigRat::from_decimal_str(v[2].get())?,
    ])
}

fn parse_raw_bounds(b: &RawBounds<'_>) -> Option<ExactBounds> {
    Some(ExactBounds { min: parse_raw_vec3(b.min)?, max: parse_raw_vec3(b.max)? })
}

fn parse_raw_mat16(m: [&RawValue; 16]) -> Option<[BigRat; 16]> {
    let mut out = Vec::with_capacity(16);
    for cell in m {
        out.push(BigRat::from_decimal_str(cell.get())?);
    }
    out.try_into().ok()
}

fn is_axis_aligned_rotation_f64(m: &[f64; 16]) -> bool {
    let r = [[m[0], m[1], m[2]], [m[4], m[5], m[6]], [m[8], m[9], m[10]]];
    for row in r {
        let mut ones = 0;
        for v in row {
            if v == 0.0 {
                continue;
            } else if v == 1.0 || v == -1.0 {
                ones += 1;
            } else {
                return false;
            }
        }
        if ones != 1 {
            return false;
        }
    }
    true
}

fn is_exact_axis_aligned_mat(m: &[BigRat; 16]) -> bool {
    let zero = BigRat::zero();
    let one = BigRat::one();
    let neg_one = one.neg();
    for row in 0..3 {
        let mut ones = 0;
        for col in 0..3 {
            let v = &m[4 * row + col];
            if *v == zero {
                continue;
            } else if *v == one || *v == neg_one {
                ones += 1;
            } else {
                return false;
            }
        }
        if ones != 1 {
            return false;
        }
    }
    true
}

fn is_exact_orthogonal_mat(m: &[BigRat; 16]) -> bool {
    let zero = BigRat::zero();
    let one = BigRat::one();
    for i in 0..3 {
        for j in 0..3 {
            let mut acc = BigRat::zero();
            for k in 0..3 {
                let Some(prod) = m[4 * k + i].mul(&m[4 * k + j]) else { return false };
                let Some(sum) = acc.add(&prod) else { return false };
                acc = sum;
            }
            let target = if i == j { &one } else { &zero };
            if &acc != target {
                return false;
            }
        }
    }
    true
}

fn exact_transform_point(m: &[BigRat; 16], p: &[BigRat; 3]) -> Option<[BigRat; 3]> {
    let mut out = [BigRat::zero(), BigRat::zero(), BigRat::zero()];
    for i in 0..3 {
        let mut acc = m[4 * i + 3].clone();
        for j in 0..3 {
            acc = acc.add(&m[4 * i + j].mul(&p[j])?)?;
        }
        out[i] = acc;
    }
    Some(out)
}

fn exact_transform_axis_aligned_bounds(m: &[BigRat; 16], b: &ExactBounds) -> Option<ExactBounds> {
    if !is_exact_axis_aligned_mat(m) {
        return None;
    }
    let mut lo: Option<[BigRat; 3]> = None;
    let mut hi: Option<[BigRat; 3]> = None;
    for ix in [&b.min[0], &b.max[0]] {
        for iy in [&b.min[1], &b.max[1]] {
            for iz in [&b.min[2], &b.max[2]] {
                let p = exact_transform_point(m, &[ix.clone(), iy.clone(), iz.clone()])?;
                match (&mut lo, &mut hi) {
                    (Some(l), Some(h)) => {
                        for k in 0..3 {
                            if p[k].try_lt(&l[k])? {
                                l[k] = p[k].clone();
                            }
                            if p[k].try_gt(&h[k])? {
                                h[k] = p[k].clone();
                            }
                        }
                    }
                    _ => {
                        lo = Some(p.clone());
                        hi = Some(p);
                    }
                }
            }
        }
    }
    Some(ExactBounds { min: lo?, max: hi? })
}

fn exact_invert_rigid_point(m: &[BigRat; 16], p: &[BigRat; 3]) -> Option<[BigRat; 3]> {
    if !is_exact_orthogonal_mat(m) {
        return None;
    }
    let mut diff = [BigRat::zero(), BigRat::zero(), BigRat::zero()];
    for j in 0..3 {
        diff[j] = p[j].sub(&m[4 * j + 3])?;
    }
    let mut out = [BigRat::zero(), BigRat::zero(), BigRat::zero()];
    for i in 0..3 {
        let mut acc = BigRat::zero();
        for j in 0..3 {
            acc = acc.add(&m[4 * j + i].mul(&diff[j])?)?;
        }
        out[i] = acc;
    }
    Some(out)
}

fn parse_exact_context(context_bytes: &[u8]) -> ExactContext {
    let empty = ExactContext {
        part_setup: None,
        stock: None,
        fixtures: BTreeMap::new(),
        tools: BTreeMap::new(),
        safe_retract_z: None,
        min_fixture_clearance: None,
        max_gouge: None,
        setup_home: None,
        setup_to_machine: None,
        travel_min: None,
        travel_max: None,
    };
    let Ok(raw) = serde_json::from_slice::<RawContext<'_>>(context_bytes) else {
        return empty;
    };
    let m_model = parse_raw_mat16(raw.wcs.model_to_setup);
    let m_machine = parse_raw_mat16(raw.wcs.setup_to_machine);
    let part_setup = m_model
        .as_ref()
        .and_then(|m| parse_raw_bounds(&raw.part.bounds_mm).and_then(|b| exact_transform_axis_aligned_bounds(m, &b)));
    let stock = parse_raw_bounds(&raw.stock.bounds_mm);
    let mut fixtures = BTreeMap::new();
    for f in &raw.fixtures {
        if let Some(b) = parse_raw_bounds(&f.bounds_mm) {
            fixtures.insert(f.id.clone(), b);
        }
    }
    let mut tools = BTreeMap::new();
    for t in &raw.tools {
        if let (Some(dia), Some(flute), Some(stick), Some(hdia), Some(hlen)) = (
            BigRat::from_decimal_str(t.diameter_mm.get()),
            BigRat::from_decimal_str(t.flute_length_mm.get()),
            BigRat::from_decimal_str(t.stickout_mm.get()),
            BigRat::from_decimal_str(t.holder_diameter_mm.get()),
            BigRat::from_decimal_str(t.holder_length_mm.get()),
        ) && let (Some(radius), Some(holder_radius)) = (dia.half(), hdia.half())
        {
            tools.insert(
                t.number,
                ExactTool { radius, flute_length: flute, stickout: stick, holder_radius, holder_length: hlen },
            );
        }
    }
    let setup_home = raw
        .machine
        .home_position_mm
        .and_then(parse_raw_vec3)
        .and_then(|h| m_machine.as_ref().and_then(|m| exact_invert_rigid_point(m, &h)));
    ExactContext {
        part_setup,
        stock,
        fixtures,
        tools,
        safe_retract_z: BigRat::from_decimal_str(raw.clearances.safe_retract_z_mm.get()),
        min_fixture_clearance: BigRat::from_decimal_str(raw.clearances.min_fixture_clearance_mm.get()),
        max_gouge: BigRat::from_decimal_str(raw.clearances.max_gouge_mm.get()),
        setup_home,
        setup_to_machine: m_machine,
        travel_min: raw.machine.travel_min_mm.and_then(parse_raw_vec3),
        travel_max: raw.machine.travel_max_mm.and_then(parse_raw_vec3),
    }
}

/// Exact rational full-turn planar circle travel predicate mirroring `spec/models/geometry.py::beyond_circle`.
fn exact_full_circle_beyond(
    start: &[BigRat; 3],
    ij: &[BigRat; 2],
    m: &[BigRat; 16],
    axis: usize,
    t_min: &BigRat,
    t_max: &BigRat,
) -> Option<(bool, bool)> {
    let mx = &m[4 * axis];
    let my = &m[4 * axis + 1];
    let mz = &m[4 * axis + 2];
    let mt = &m[4 * axis + 3];
    let cx = start[0].add(&ij[0])?;
    let cy = start[1].add(&ij[1])?;
    let center = mx.mul(&cx)?.add(&my.mul(&cy)?)?.add(&mz.mul(&start[2])?)?.add(mt)?;
    let r_sq_m = mx.sq()?.add(&my.sq()?)?.mul(&ij[0].sq()?.add(&ij[1].sq()?)?)?;
    let zero = BigRat::zero();
    let gap_max = t_max.sub(&center)?;
    let exceeds_max = gap_max.try_lt(&zero)? || r_sq_m.try_gt(&gap_max.sq()?)?;
    let gap_min = center.sub(t_min)?;
    let below_min = gap_min.try_lt(&zero)? || r_sq_m.try_gt(&gap_min.sq()?)?;
    Some((below_min, exceeds_max))
}

fn exact_bounds_from_f64(b: &BoundsMm) -> Option<ExactBounds> {
    Some(ExactBounds {
        min: [BigRat::from_f64(b.min[0])?, BigRat::from_f64(b.min[1])?, BigRat::from_f64(b.min[2])?],
        max: [BigRat::from_f64(b.max[0])?, BigRat::from_f64(b.max[1])?, BigRat::from_f64(b.max[2])?],
    })
}

fn exact_vec3_from_f64(p: [f64; 3]) -> Option<[BigRat; 3]> {
    Some([BigRat::from_f64(p[0])?, BigRat::from_f64(p[1])?, BigRat::from_f64(p[2])?])
}

// ===========================================================================
// Exact rational linear swept-cylinder-vs-AABB predicates (mirrors geometry.py)
// ===========================================================================

fn check_point_exact_penetration(
    a: &[BigRat; 3],
    b: &[BigRat; 3],
    box_b: &ExactBounds,
    radius: &BigRat,
    z_off_lo: &BigRat,
    z_off_hi: &BigRat,
    limit: &BigRat,
    t: &BigRat,
) -> Option<bool> {
    let zero = BigRat::zero();
    let one = BigRat::one();
    if t.try_lt(&zero)? || t.try_gt(&one)? {
        return Some(false);
    }
    let mut p = [BigRat::zero(), BigRat::zero(), BigRat::zero()];
    for i in 0..3 {
        p[i] = a[i].add(&b[i].sub(&a[i])?.mul(t)?)?;
    }
    let pen_z_top = box_b.max[2].sub(&p[2].add(z_off_lo)?)?;
    let pen_z_bot = p[2].add(z_off_hi)?.sub(&box_b.min[2])?;
    let pen_z = if pen_z_top.try_lt(&pen_z_bot)? { pen_z_top } else { pen_z_bot };
    if pen_z.try_le(limit)? {
        return Some(false);
    }
    if limit.try_ge(radius)? {
        let e = limit.sub(radius)?;
        let low_x = box_b.min[0].add(&e)?;
        let high_x = box_b.max[0].sub(&e)?;
        let low_y = box_b.min[1].add(&e)?;
        let high_y = box_b.max[1].sub(&e)?;
        return Some(
            p[0].try_gt(&low_x)? && p[0].try_lt(&high_x)? && p[1].try_gt(&low_y)? && p[1].try_lt(&high_y)?,
        );
    }
    let dx = if p[0].try_lt(&box_b.min[0])? {
        box_b.min[0].sub(&p[0])?
    } else if p[0].try_gt(&box_b.max[0])? {
        p[0].sub(&box_b.max[0])?
    } else {
        BigRat::zero()
    };
    let dy = if p[1].try_lt(&box_b.min[1])? {
        box_b.min[1].sub(&p[1])?
    } else if p[1].try_gt(&box_b.max[1])? {
        p[1].sub(&box_b.max[1])?
    } else {
        BigRat::zero()
    };
    let dsq = dx.sq()?.add(&dy.sq()?)?;
    let thresh = radius.sub(limit)?.sq()?;
    dsq.try_lt(&thresh)
}

/// Exact rational witness for strict penetration `pen(p(t)) > limit` on `t in [0, 1]`.
/// Returns `Some(Some(t))` if a verified witness exists, `Some(None)` if certified safe,
/// or `None` if exact arithmetic bit budget was exceeded.
fn witness_exact_penetration(
    a: &[BigRat; 3],
    b: &[BigRat; 3],
    box_b: &ExactBounds,
    radius: &BigRat,
    z_off_lo: &BigRat,
    z_off_hi: &BigRat,
    limit: &BigRat,
) -> Option<Option<BigRat>> {
    let zero = BigRat::zero();
    let one = BigRat::one();
    let delta = [b[0].sub(&a[0])?, b[1].sub(&a[1])?, b[2].sub(&a[2])?];
    let low_z = box_b.min[2].add(limit)?.sub(z_off_hi)?;
    let high_z = box_b.max[2].sub(limit)?.sub(z_off_lo)?;
    if low_z.try_ge(&high_z)? {
        return Some(None);
    }

    if limit.try_ge(radius)? {
        // Pure open-box slab intersection: low_i < a_i + t*delta_i < high_i on t in [0, 1].
        let e = limit.sub(radius)?;
        let lows = [box_b.min[0].add(&e)?, box_b.min[1].add(&e)?, low_z];
        let highs = [box_b.max[0].sub(&e)?, box_b.max[1].sub(&e)?, high_z];
        let mut t_lo = zero.clone();
        let mut lo_open = false;
        let mut t_hi = one.clone();
        let mut hi_open = false;
        for i in 0..3 {
            if lows[i].try_ge(&highs[i])? {
                return Some(None);
            }
            if delta[i].is_zero() {
                if !(lows[i].try_lt(&a[i])? && a[i].try_lt(&highs[i])?) {
                    return Some(None);
                }
            } else {
                let t1 = lows[i].sub(&a[i])?.div(&delta[i])?;
                let t2 = highs[i].sub(&a[i])?.div(&delta[i])?;
                let (s_lo, s_hi) = if t1.try_lt(&t2)? { (t1, t2) } else { (t2, t1) };
                let ord_lo = s_lo.try_cmp(&t_lo)?;
                if ord_lo == Ordering::Greater || (ord_lo == Ordering::Equal && !lo_open) {
                    t_lo = s_lo;
                    lo_open = true;
                }
                let ord_hi = s_hi.try_cmp(&t_hi)?;
                if ord_hi == Ordering::Less || (ord_hi == Ordering::Equal && !hi_open) {
                    t_hi = s_hi;
                    hi_open = true;
                }
            }
        }
        let ord = t_lo.try_cmp(&t_hi)?;
        if ord == Ordering::Greater || (ord == Ordering::Equal && (lo_open || hi_open)) {
            return Some(None);
        }
        let witness = t_lo.add(&t_hi)?.half()?;
        return if check_point_exact_penetration(a, b, box_b, radius, z_off_lo, z_off_hi, limit, &witness)? {
            Some(Some(witness))
        } else {
            None
        };
    }

    // 0 <= limit < radius: piecewise-quadratic exact solver mirroring spec/models/geometry.py.
    let mut cuts = vec![zero.clone(), one.clone()];
    let side_pairs: [(&BigRat, &BigRat); 3] =
        [(&box_b.min[0], &box_b.max[0]), (&box_b.min[1], &box_b.max[1]), (&low_z, &high_z)];
    for (i, (s0, s1)) in side_pairs.iter().enumerate() {
        if !delta[i].is_zero() {
            for side in [*s0, *s1] {
                let t = side.sub(&a[i])?.div(&delta[i])?;
                if t.try_gt(&zero)? && t.try_lt(&one)? {
                    cuts.push(t);
                }
            }
        }
    }
    try_sort_dedup_rats(&mut cuts)?;
    let threshold = radius.sub(limit)?.sq()?;
    let two = BigRat::from_i64(2);

    for pair in cuts.windows(2) {
        let left = &pair[0];
        let right = &pair[1];
        let mid = left.add(right)?.half()?;
        let z_mid = a[2].add(&mid.mul(&delta[2])?)?;
        if !(z_mid.try_gt(&low_z)? && z_mid.try_lt(&high_z)?) {
            continue;
        }
        let mut d = Vec::with_capacity(2);
        let mut v = Vec::with_capacity(2);
        for i in 0..2 {
            let x = a[i].add(&mid.mul(&delta[i])?)?;
            if x.try_lt(&box_b.min[i])? {
                d.push(a[i].sub(&box_b.min[i])?);
                v.push(delta[i].clone());
            } else if x.try_gt(&box_b.max[i])? {
                d.push(a[i].sub(&box_b.max[i])?);
                v.push(delta[i].clone());
            }
        }
        let squared = |t: &BigRat| -> Option<BigRat> {
            let mut acc = BigRat::zero();
            for (di, vi) in d.iter().zip(&v) {
                let val = di.add(&t.mul(vi)?)?;
                acc = acc.add(&val.sq()?)?;
            }
            Some(acc)
        };
        let mut vv = BigRat::zero();
        let mut dv = BigRat::zero();
        for (di, vi) in d.iter().zip(&v) {
            vv = vv.add(&vi.sq()?)?;
            dv = dv.add(&di.mul(vi)?)?;
        }
        let t_opt = if !vv.is_zero() {
            let raw_t = dv.neg().div(&vv)?;
            if raw_t.try_lt(left)? {
                left.clone()
            } else if raw_t.try_gt(right)? {
                right.clone()
            } else {
                raw_t
            }
        } else {
            mid.clone()
        };
        let minimum = squared(&t_opt)?;
        if minimum.try_lt(&threshold)? {
            let slack = threshold.sub(&minimum)?;
            let mid_val = squared(&mid)?;
            let denom = two.mul(&mid_val.sub(&minimum)?.add(&slack)?)?;
            let weight = slack.div(&denom)?;
            let witness = t_opt.add(&weight.mul(&mid.sub(&t_opt)?)?)?;
            if check_point_exact_penetration(a, b, box_b, radius, z_off_lo, z_off_hi, limit, &witness)? {
                return Some(Some(witness));
            }
            return None;
        }
    }
    Some(None)
}

/// Exact rational witness for closed contact `clearance(p(t)) <= 0` (i.e. cylinder touches or enters box).
fn witness_exact_closed_contact(
    a: &[BigRat; 3],
    b: &[BigRat; 3],
    box_b: &ExactBounds,
    radius: &BigRat,
    z_off_lo: &BigRat,
    z_off_hi: &BigRat,
) -> Option<Option<BigRat>> {
    let zero = BigRat::zero();
    let one = BigRat::one();
    let delta = [b[0].sub(&a[0])?, b[1].sub(&a[1])?, b[2].sub(&a[2])?];
    let low_z = box_b.min[2].sub(z_off_hi)?;
    let high_z = box_b.max[2].sub(z_off_lo)?;
    if low_z.try_gt(&high_z)? {
        return Some(None);
    }
    let r_sq = radius.sq()?;
    let mut cuts = vec![zero.clone(), one.clone()];
    let side_pairs: [(&BigRat, &BigRat); 3] =
        [(&box_b.min[0], &box_b.max[0]), (&box_b.min[1], &box_b.max[1]), (&low_z, &high_z)];
    for (i, (s0, s1)) in side_pairs.iter().enumerate() {
        if !delta[i].is_zero() {
            for side in [*s0, *s1] {
                let t = side.sub(&a[i])?.div(&delta[i])?;
                if t.try_gt(&zero)? && t.try_lt(&one)? {
                    cuts.push(t);
                }
            }
        }
    }
    try_sort_dedup_rats(&mut cuts)?;
    // Check all cut points (handles closed tangency at endpoints and slab intersections).
    for t in &cuts {
        let z = a[2].add(&t.mul(&delta[2])?)?;
        if z.try_lt(&low_z)? || z.try_gt(&high_z)? {
            continue;
        }
        let x = a[0].add(&t.mul(&delta[0])?)?;
        let y = a[1].add(&t.mul(&delta[1])?)?;
        let dx = if x.try_lt(&box_b.min[0])? {
            box_b.min[0].sub(&x)?
        } else if x.try_gt(&box_b.max[0])? {
            x.sub(&box_b.max[0])?
        } else {
            BigRat::zero()
        };
        let dy = if y.try_lt(&box_b.min[1])? {
            box_b.min[1].sub(&y)?
        } else if y.try_gt(&box_b.max[1])? {
            y.sub(&box_b.max[1])?
        } else {
            BigRat::zero()
        };
        if dx.sq()?.add(&dy.sq()?)?.try_le(&r_sq)? {
            return Some(Some(t.clone()));
        }
    }
    // Check interior of each piece where z stays inside [low_z, high_z].
    for pair in cuts.windows(2) {
        let left = &pair[0];
        let right = &pair[1];
        let mid = left.add(right)?.half()?;
        let z_mid = a[2].add(&mid.mul(&delta[2])?)?;
        if z_mid.try_lt(&low_z)? || z_mid.try_gt(&high_z)? {
            continue;
        }
        let mut d = Vec::with_capacity(2);
        let mut v = Vec::with_capacity(2);
        for i in 0..2 {
            let x = a[i].add(&mid.mul(&delta[i])?)?;
            if x.try_lt(&box_b.min[i])? {
                d.push(a[i].sub(&box_b.min[i])?);
                v.push(delta[i].clone());
            } else if x.try_gt(&box_b.max[i])? {
                d.push(a[i].sub(&box_b.max[i])?);
                v.push(delta[i].clone());
            }
        }
        let mut vv = BigRat::zero();
        let mut dv = BigRat::zero();
        for (di, vi) in d.iter().zip(&v) {
            vv = vv.add(&vi.sq()?)?;
            dv = dv.add(&di.mul(vi)?)?;
        }
        let t_opt = if !vv.is_zero() {
            let raw_t = dv.neg().div(&vv)?;
            if raw_t.try_lt(left)? {
                left.clone()
            } else if raw_t.try_gt(right)? {
                right.clone()
            } else {
                raw_t
            }
        } else {
            mid.clone()
        };
        let mut dsq = BigRat::zero();
        for (di, vi) in d.iter().zip(&v) {
            dsq = dsq.add(&di.add(&t_opt.mul(vi)?)?.sq()?)?;
        }
        if dsq.try_le(&r_sq)? {
            return Some(Some(t_opt));
        }
    }
    Some(None)
}

/// Exact rational witness for planar (`g_z == 0`) or vertical (`d_xy <= r`) clearance `< min_clearance` (`C > 0`).
/// Returns `Some(Some(t))` if a strict violation `< C` is witnessed, `Some(None)` if no planar/vertical
/// violation exists, or `None` on bit-budget overflow.
fn witness_exact_nonhybrid_clearance_violation(
    a: &[BigRat; 3],
    b: &[BigRat; 3],
    box_b: &ExactBounds,
    radius: &BigRat,
    z_off_lo: &BigRat,
    z_off_hi: &BigRat,
    min_clr: &BigRat,
) -> Option<Option<BigRat>> {
    let zero = BigRat::zero();
    let one = BigRat::one();
    let delta = [b[0].sub(&a[0])?, b[1].sub(&a[1])?, b[2].sub(&a[2])?];
    let z0 = box_b.min[2].sub(z_off_hi)?;
    let z1 = box_b.max[2].sub(z_off_lo)?;
    let z0_c = z0.sub(min_clr)?;
    let z1_c = z1.add(min_clr)?;
    let r_plus_c_sq = radius.add(min_clr)?.sq()?;
    let r_sq = radius.sq()?;

    // 1. Planar check: z in [z0, z1] (g_z == 0) AND d_xy^2 < (r + C)^2.
    if z0.try_le(&z1)? {
        let mut cuts = vec![zero.clone(), one.clone()];
        let sides: [(&BigRat, &BigRat); 3] =
            [(&box_b.min[0], &box_b.max[0]), (&box_b.min[1], &box_b.max[1]), (&z0, &z1)];
        for (i, (s0, s1)) in sides.iter().enumerate() {
            if !delta[i].is_zero() {
                for side in [*s0, *s1] {
                    let t = side.sub(&a[i])?.div(&delta[i])?;
                    if t.try_gt(&zero)? && t.try_lt(&one)? {
                        cuts.push(t);
                    }
                }
            }
        }
        try_sort_dedup_rats(&mut cuts)?;
        for t in &cuts {
            let z = a[2].add(&t.mul(&delta[2])?)?;
            if z.try_lt(&z0)? || z.try_gt(&z1)? {
                continue;
            }
            let x = a[0].add(&t.mul(&delta[0])?)?;
            let y = a[1].add(&t.mul(&delta[1])?)?;
            let dx = if x.try_lt(&box_b.min[0])? {
                box_b.min[0].sub(&x)?
            } else if x.try_gt(&box_b.max[0])? {
                x.sub(&box_b.max[0])?
            } else {
                BigRat::zero()
            };
            let dy = if y.try_lt(&box_b.min[1])? {
                box_b.min[1].sub(&y)?
            } else if y.try_gt(&box_b.max[1])? {
                y.sub(&box_b.max[1])?
            } else {
                BigRat::zero()
            };
            if dx.sq()?.add(&dy.sq()?)?.try_lt(&r_plus_c_sq)? {
                return Some(Some(t.clone()));
            }
        }
        for pair in cuts.windows(2) {
            let left = &pair[0];
            let right = &pair[1];
            let mid = left.add(right)?.half()?;
            let z_mid = a[2].add(&mid.mul(&delta[2])?)?;
            if z_mid.try_lt(&z0)? || z_mid.try_gt(&z1)? {
                continue;
            }
            let mut d = Vec::with_capacity(2);
            let mut v = Vec::with_capacity(2);
            for i in 0..2 {
                let x = a[i].add(&mid.mul(&delta[i])?)?;
                if x.try_lt(&box_b.min[i])? {
                    d.push(a[i].sub(&box_b.min[i])?);
                    v.push(delta[i].clone());
                } else if x.try_gt(&box_b.max[i])? {
                    d.push(a[i].sub(&box_b.max[i])?);
                    v.push(delta[i].clone());
                }
            }
            let mut vv = BigRat::zero();
            let mut dv = BigRat::zero();
            for (di, vi) in d.iter().zip(&v) {
                vv = vv.add(&vi.sq()?)?;
                dv = dv.add(&di.mul(vi)?)?;
            }
            let t_opt = if !vv.is_zero() {
                let raw_t = dv.neg().div(&vv)?;
                if raw_t.try_lt(left)? {
                    left.clone()
                } else if raw_t.try_gt(right)? {
                    right.clone()
                } else {
                    raw_t
                }
            } else {
                mid.clone()
            };
            let mut dsq = BigRat::zero();
            for (di, vi) in d.iter().zip(&v) {
                dsq = dsq.add(&di.add(&t_opt.mul(vi)?)?.sq()?)?;
            }
            if dsq.try_lt(&r_plus_c_sq)? {
                return Some(Some(t_opt));
            }
        }
    }

    // 2. Vertical check: z in (z0 - C, z1 + C) AND d_xy^2 <= r^2.
    if z0_c.try_lt(&z1_c)? {
        let mut cuts = vec![zero.clone(), one.clone()];
        let sides: [(&BigRat, &BigRat); 3] =
            [(&box_b.min[0], &box_b.max[0]), (&box_b.min[1], &box_b.max[1]), (&z0_c, &z1_c)];
        for (i, (s0, s1)) in sides.iter().enumerate() {
            if !delta[i].is_zero() {
                for side in [*s0, *s1] {
                    let t = side.sub(&a[i])?.div(&delta[i])?;
                    if t.try_gt(&zero)? && t.try_lt(&one)? {
                        cuts.push(t);
                    }
                }
            }
        }
        try_sort_dedup_rats(&mut cuts)?;
        for pair in cuts.windows(2) {
            let left = &pair[0];
            let right = &pair[1];
            let mid = left.add(right)?.half()?;
            let z_mid = a[2].add(&mid.mul(&delta[2])?)?;
            if !(z_mid.try_gt(&z0_c)? && z_mid.try_lt(&z1_c)?) {
                continue;
            }
            let mut d = Vec::with_capacity(2);
            let mut v = Vec::with_capacity(2);
            for i in 0..2 {
                let x = a[i].add(&mid.mul(&delta[i])?)?;
                if x.try_lt(&box_b.min[i])? {
                    d.push(a[i].sub(&box_b.min[i])?);
                    v.push(delta[i].clone());
                } else if x.try_gt(&box_b.max[i])? {
                    d.push(a[i].sub(&box_b.max[i])?);
                    v.push(delta[i].clone());
                }
            }
            let mut vv = BigRat::zero();
            let mut dv = BigRat::zero();
            for (di, vi) in d.iter().zip(&v) {
                vv = vv.add(&vi.sq()?)?;
                dv = dv.add(&di.mul(vi)?)?;
            }
            let t_opt = if !vv.is_zero() {
                let raw_t = dv.neg().div(&vv)?;
                if raw_t.try_lt(left)? {
                    left.clone()
                } else if raw_t.try_gt(right)? {
                    right.clone()
                } else {
                    raw_t
                }
            } else {
                mid.clone()
            };
            let mut dsq = BigRat::zero();
            for (di, vi) in d.iter().zip(&v) {
                dsq = dsq.add(&di.add(&t_opt.mul(vi)?)?.sq()?)?;
            }
            if dsq.try_le(&r_sq)? {
                // Ensure the witness lies strictly inside (z0 - C, z1 + C).
                let z_opt = a[2].add(&t_opt.mul(&delta[2])?)?;
                if z_opt.try_gt(&z0_c)? && z_opt.try_lt(&z1_c)? {
                    return Some(Some(t_opt));
                }
                if dsq.try_lt(&r_sq)? {
                    let two = BigRat::from_i64(2);
                    let slack = r_sq.sub(&dsq)?;
                    let mut mid_sq = BigRat::zero();
                    for (di, vi) in d.iter().zip(&v) {
                        mid_sq = mid_sq.add(&di.add(&mid.mul(vi)?)?.sq()?)?;
                    }
                    let denom = two.mul(&mid_sq.sub(&dsq)?.add(&slack)?)?;
                    let w = slack.div(&denom)?;
                    let witness = t_opt.add(&w.mul(&mid.sub(&t_opt)?)?)?;
                    return Some(Some(witness));
                }
            }
        }
    }
    Some(None)
}

// ===========================================================================
// Stage 1: Certified continuous analytical linear swept-cylinder-vs-AABB
// ===========================================================================

#[derive(Clone, Copy, Debug)]
struct CylinderSpec {
    radius: f64,
    z_off_lo: f64,
    z_off_hi: f64,
    component: ToolComponent,
    flute_length_for_label: Option<f64>,
}

struct ExactLinearArgs<'a> {
    a: &'a [BigRat; 3],
    b: &'a [BigRat; 3],
    box_b: &'a ExactBounds,
    radius: &'a BigRat,
    z_off_lo: &'a BigRat,
    z_off_hi: &'a BigRat,
    limit: &'a BigRat,
}

fn eval_point_on_segment_iv(a: [f64; 3], b: [f64; 3], t: Iv, extra_unc: f64) -> [Iv; 3] {
    std::array::from_fn(|i| {
        let delta = Iv::point(b[i]).sub(Iv::point(a[i]));
        let base = Iv::point(a[i]).add(t.mul(delta));
        if extra_unc > 0.0 { base.widen(extra_unc) } else { base }
    })
}

/// Exact certified signed clearance interval for a static point/box `p` and vertical cylinder against `box_b`.
/// Positive = separated Euclidean distance; negative = `-penetration_depth`.
fn cylinder_box_signed_clearance_iv(p: [Iv; 3], cyl: CylinderSpec, b: &BoundsMm) -> Iv {
    let r = Iv::point(cyl.radius);
    let bmin = [Iv::point(b.min[0]), Iv::point(b.min[1]), Iv::point(b.min[2])];
    let bmax = [Iv::point(b.max[0]), Iv::point(b.max[1]), Iv::point(b.max[2])];
    let z_lo = p[2].add(Iv::point(cyl.z_off_lo));
    let z_hi = p[2].add(Iv::point(cyl.z_off_hi));

    let dx = bmin[0].sub(p[0]).max(p[0].sub(bmax[0])).clamp_nonneg();
    let dy = bmin[1].sub(p[1]).max(p[1].sub(bmax[1])).clamp_nonneg();
    let d_xy = dx.sq().add(dy.sq()).sqrt();
    let radial_dist = d_xy.sub(r);
    let dz = bmin[2].sub(z_hi).max(z_lo.sub(bmax[2])).clamp_nonneg();

    // Lower bound: if penetration is possible (`radial_dist.lo <= 0 && dz.lo <= 0`), compute worst penetration.
    // Upper bound: if separation is possible, compute maximum separation.
    let separated_always = radial_dist.lo > 0.0 || dz.lo > 0.0;
    let intersecting_always = radial_dist.hi <= 0.0 && dz.hi <= 0.0;

    let sep_iv = if radial_dist.hi > 0.0 && dz.hi > 0.0 {
        let gxy = radial_dist.clamp_nonneg();
        gxy.sq().add(dz.sq()).sqrt()
    } else if radial_dist.hi > 0.0 {
        radial_dist.clamp_nonneg()
    } else {
        dz
    };

    if separated_always {
        return sep_iv;
    }

    let pen_z = bmax[2].sub(z_lo).min(z_hi.sub(bmin[2]));
    let pen_xy = if dx.hi == 0.0 && dy.hi == 0.0 {
        let in_x = p[0].sub(bmin[0]).min(bmax[0].sub(p[0]));
        let in_y = p[1].sub(bmin[1]).min(bmax[1].sub(p[1]));
        in_x.min(in_y).add(r)
    } else if dx.lo > 0.0 || dy.lo > 0.0 {
        r.sub(d_xy)
    } else {
        // Box straddles XY boundary: penetration is continuous across the boundary (equals r at boundary).
        let in_x = p[0].sub(bmin[0]).min(bmax[0].sub(p[0])).clamp_nonneg();
        let in_y = p[1].sub(bmin[1]).min(bmax[1].sub(p[1])).clamp_nonneg();
        let hi = r.add(in_x.min(in_y)).hi;
        let lo = r.sub(d_xy).lo;
        Iv::new(lo, hi)
    };
    let pen = pen_z.min(pen_xy).clamp_nonneg();

    if intersecting_always {
        pen.neg()
    } else {
        Iv::new(-pen.hi, sep_iv.hi)
    }
}

/// Certified penetration `[lo, hi]` (always `>= 0`) at a single point `t` on segment `a -> b`.
fn point_penetration_iv(a: [f64; 3], b: [f64; 3], cyl: CylinderSpec, box_b: &BoundsMm, t: f64, extra_unc: f64) -> Iv {
    let p = eval_point_on_segment_iv(a, b, Iv::point(t), extra_unc);
    let clr = cylinder_box_signed_clearance_iv(p, cyl, box_b);
    Iv::new((-clr.hi).max(0.0), (-clr.lo).max(0.0))
}

/// Closed-form certified lower bound on `min_{t in [t_lo, t_hi]} (dx(t)^2 + dy(t)^2)`
/// on a sub-interval where the XY slab region is evaluated safely via interval arithmetic.
fn piece_min_dxy_sq_lo(a: [f64; 3], b: [f64; 3], box_b: &BoundsMm, t_lo: f64, t_hi: f64, extra_unc: f64) -> f64 {
    let t_iv = Iv::new(t_lo, t_hi);
    let p = eval_point_on_segment_iv(a, b, t_iv, extra_unc);
    let dx_box_lo = sub_iv(box_b.min[0], p[0].hi).0.max(sub_iv(p[0].lo, box_b.max[0]).0).max(0.0);
    let dy_box_lo = sub_iv(box_b.min[1], p[1].hi).0.max(sub_iv(p[1].lo, box_b.max[1]).0).max(0.0);
    let box_bound = add_iv(mul_iv(dx_box_lo, dx_box_lo).0, mul_iv(dy_box_lo, dy_box_lo).0).0;

    if extra_unc > 0.0 {
        return box_bound;
    }

    // Check if each XY axis stays on a fixed side of the rectangle throughout [t_lo, t_hi].
    let mut d = [Iv::point(0.0); 2];
    let mut v = [Iv::point(0.0); 2];
    let mut active = 0usize;
    for i in 0..2 {
        if p[i].hi <= box_b.min[i] {
            d[active] = Iv::point(a[i]).sub(Iv::point(box_b.min[i]));
            v[active] = Iv::point(b[i]).sub(Iv::point(a[i]));
            active += 1;
        } else if p[i].lo >= box_b.max[i] {
            d[active] = Iv::point(a[i]).sub(Iv::point(box_b.max[i]));
            v[active] = Iv::point(b[i]).sub(Iv::point(a[i]));
            active += 1;
        } else if p[i].lo >= box_b.min[i] && p[i].hi <= box_b.max[i] {
            // Strictly inside slab on axis i: residual is identically 0.
        } else {
            // Straddles slab boundary: fall back to box bound.
            return box_bound;
        }
    }
    if active == 0 {
        return 0.0;
    }
    let mut vv = Iv::point(0.0);
    let mut dv = Iv::point(0.0);
    for k in 0..active {
        vv = vv.add(v[k].sq());
        dv = dv.add(d[k].mul(v[k]));
    }
    if vv.hi == 0.0 {
        // Stationary in active axes: evaluate directly at t_lo.
        let mut g = Iv::point(0.0);
        for k in 0..active {
            g = g.add(d[k].sq());
        }
        return box_bound.max(g.lo.max(0.0));
    }
    if vv.lo <= 0.0 {
        return box_bound;
    }
    let t_star = dv.neg().div(vv);
    let quad_lo = if t_star.hi <= t_lo {
        let mut g = Iv::point(0.0);
        for k in 0..active {
            g = g.add(d[k].add(v[k].mul(Iv::point(t_lo))).sq());
        }
        g.lo
    } else if t_star.lo >= t_hi {
        let mut g = Iv::point(0.0);
        for k in 0..active {
            g = g.add(d[k].add(v[k].mul(Iv::point(t_hi))).sq());
        }
        g.lo
    } else if active == 2 {
        // Lagrange identity avoids cancellation: min ||d + vt||^2 = (d0*v1 - d1*v0)^2 / (v0^2 + v1^2).
        let cross = d[0].mul(v[1]).sub(d[1].mul(v[0]));
        cross.sq().div(vv).lo
    } else {
        // 1D unconstrained minimum is 0 (only reached if line hits boundary inside piece, already checked).
        0.0
    };
    box_bound.max(quad_lo.max(0.0))
}

/// Certified upper bound on `max_{t in [t_lo, t_hi]} pen(p(t))`.
fn piece_penetration_hi(
    a: [f64; 3],
    b: [f64; 3],
    cyl: CylinderSpec,
    box_b: &BoundsMm,
    t_lo: f64,
    t_hi: f64,
    extra_unc: f64,
) -> f64 {
    let t_iv = Iv::new(t_lo, t_hi);
    let p = eval_point_on_segment_iv(a, b, t_iv, extra_unc);
    let z0 = Iv::point(box_b.min[2]).sub(Iv::point(cyl.z_off_hi));
    let z1 = Iv::point(box_b.max[2]).sub(Iv::point(cyl.z_off_lo));
    let half_z = z1.sub(z0).mul(Iv::point(0.5)).hi;
    let pen_z_hi = sub_iv(p[2].hi, z0.lo).1.min(sub_iv(z1.hi, p[2].lo).1).min(half_z);
    if pen_z_hi <= 0.0 {
        return 0.0;
    }

    let dxy_sq_lo = piece_min_dxy_sq_lo(a, b, box_b, t_lo, t_hi, extra_unc);
    let pen_xy_hi = if dxy_sq_lo > 0.0 {
        let dxy_lo = sqrt_iv(dxy_sq_lo).0;
        sub_iv(cyl.radius, dxy_lo).1
    } else {
        let half_x = Iv::point(box_b.max[0]).sub(Iv::point(box_b.min[0])).mul(Iv::point(0.5)).hi;
        let half_y = Iv::point(box_b.max[1]).sub(Iv::point(box_b.min[1])).mul(Iv::point(0.5)).hi;
        let in_x_hi = sub_iv(p[0].hi, box_b.min[0]).1.min(sub_iv(box_b.max[0], p[0].lo).1).min(half_x).max(0.0);
        let in_y_hi = sub_iv(p[1].hi, box_b.min[1]).1.min(sub_iv(box_b.max[1], p[1].lo).1).min(half_y).max(0.0);
        add_iv(cyl.radius, in_x_hi.min(in_y_hi)).1
    };
    pen_z_hi.min(pen_xy_hi).max(0.0)
}

/// Certified lower bound on `min_{t in [t_lo, t_hi]} signed_clearance(p(t))`.
fn piece_clearance_lo(
    a: [f64; 3],
    b: [f64; 3],
    cyl: CylinderSpec,
    box_b: &BoundsMm,
    t_lo: f64,
    t_hi: f64,
    extra_unc: f64,
) -> f64 {
    let pen_hi = piece_penetration_hi(a, b, cyl, box_b, t_lo, t_hi, extra_unc);
    if pen_hi > 0.0 {
        return -pen_hi;
    }
    let t_iv = Iv::new(t_lo, t_hi);
    let p = eval_point_on_segment_iv(a, b, t_iv, extra_unc);
    let z0 = Iv::point(box_b.min[2]).sub(Iv::point(cyl.z_off_hi));
    let z1 = Iv::point(box_b.max[2]).sub(Iv::point(cyl.z_off_lo));
    let dz_lo = sub_iv(z0.lo, p[2].hi).0.max(sub_iv(p[2].lo, z1.hi).0).max(0.0);
    let dxy_sq_lo = piece_min_dxy_sq_lo(a, b, box_b, t_lo, t_hi, extra_unc);
    let gxy_lo = sub_iv(sqrt_iv(dxy_sq_lo).0, cyl.radius).0.max(0.0);
    if gxy_lo > 0.0 && dz_lo > 0.0 {
        sqrt_iv(add_iv(mul_iv(gxy_lo, gxy_lo).0, mul_iv(dz_lo, dz_lo).0).0).0
    } else {
        gxy_lo.max(dz_lo)
    }
}

fn linear_slab_cuts(a: [f64; 3], b: [f64; 3], cyl: CylinderSpec, box_b: &BoundsMm, limit: f64) -> Vec<f64> {
    let mut cuts = vec![0.0, 1.0];
    let z0 = box_b.min[2] - cyl.z_off_hi;
    let z1 = box_b.max[2] - cyl.z_off_lo;
    let z_mid = 0.5 * (z0 + z1);
    let mut push_plane = |axis: usize, plane: f64| {
        let d = b[axis] - a[axis];
        if d != 0.0 {
            let t = (plane - a[axis]) / d;
            if t.is_finite() && t > 0.0 && t < 1.0 {
                cuts.push(t);
            }
        }
    };
    push_plane(0, box_b.min[0]);
    push_plane(0, box_b.max[0]);
    push_plane(1, box_b.min[1]);
    push_plane(1, box_b.max[1]);
    push_plane(2, z0);
    push_plane(2, z1);
    push_plane(2, z_mid);
    if limit > 0.0 {
        push_plane(2, z0 + limit);
        push_plane(2, z1 - limit);
        push_plane(2, z0 - limit);
        push_plane(2, z1 + limit);
    }
    cuts.sort_by(f64::total_cmp);
    cuts.dedup();
    cuts
}

fn piece_quadratic_candidate(a: [f64; 3], b: [f64; 3], box_b: &BoundsMm, t_lo: f64, t_hi: f64) -> f64 {
    let mid = t_lo + 0.5 * (t_hi - t_lo);
    let mut dv = 0.0;
    let mut vv = 0.0;
    for i in 0..2 {
        let delta = b[i] - a[i];
        let x = a[i] + mid * delta;
        if x < box_b.min[i] {
            let d = a[i] - box_b.min[i];
            dv += d * delta;
            vv += delta * delta;
        } else if x > box_b.max[i] {
            let d = a[i] - box_b.max[i];
            dv += d * delta;
            vv += delta * delta;
        }
    }
    if vv > 0.0 { (-dv / vv).clamp(t_lo, t_hi) } else { mid }
}

fn build_witness(
    t: f64,
    tip: [f64; 3],
    cyl: CylinderSpec,
    box_b: &BoundsMm,
    value_mm: CertifiedInterval,
) -> ContactWitness {
    let cx = tip[0].clamp(box_b.min[0], box_b.max[0]);
    let cy = tip[1].clamp(box_b.min[1], box_b.max[1]);
    let z_lo = tip[2] + cyl.z_off_lo;
    let z_hi = tip[2] + cyl.z_off_hi;
    let cz = if z_hi < box_b.min[2] {
        box_b.min[2]
    } else if z_lo > box_b.max[2] {
        box_b.max[2]
    } else if (box_b.max[2] - z_lo) <= (z_hi - box_b.min[2]) {
        box_b.max[2]
    } else {
        box_b.min[2]
    };
    let component = match cyl.flute_length_for_label {
        Some(flute_len) => {
            let flute_top = tip[2] + flute_len;
            if flute_top <= box_b.min[2] {
                ToolComponent::NonCuttingShank
            } else if cyl.z_off_hi <= flute_len {
                ToolComponent::CuttingFlute
            } else {
                let p_iv = [Iv::point(tip[0]), Iv::point(tip[1]), Iv::point(tip[2])];
                let flute_cyl = CylinderSpec {
                    radius: cyl.radius,
                    z_off_lo: 0.0,
                    z_off_hi: flute_len,
                    component: ToolComponent::CuttingFlute,
                    flute_length_for_label: None,
                };
                let shank_cyl = CylinderSpec {
                    radius: cyl.radius,
                    z_off_lo: flute_len,
                    z_off_hi: cyl.z_off_hi,
                    component: ToolComponent::NonCuttingShank,
                    flute_length_for_label: None,
                };
                let flute_clr = cylinder_box_signed_clearance_iv(p_iv, flute_cyl, box_b);
                let shank_clr = cylinder_box_signed_clearance_iv(p_iv, shank_cyl, box_b);
                if shank_clr.lo < flute_clr.lo {
                    ToolComponent::NonCuttingShank
                } else {
                    ToolComponent::CuttingFlute
                }
            }
        }
        None => cyl.component,
    };
    ContactWitness { t, tip_setup_mm: tip, contact_setup_mm: [cx, cy, cz], value_mm, component }
}

fn tip_at(a: [f64; 3], b: [f64; 3], t: f64) -> [f64; 3] {
    [a[0] + (b[0] - a[0]) * t, a[1] + (b[1] - a[1]) * t, a[2] + (b[2] - a[2]) * t]
}

fn swept_cylinder_box_penetration_internal(
    a: [f64; 3],
    b: [f64; 3],
    cyl: CylinderSpec,
    box_b: &BoundsMm,
    limit: f64,
    extra_unc: f64,
    exact: Option<ExactLinearArgs<'_>>,
) -> LinearSweepReport {
    let cuts = linear_slab_cuts(a, b, cyl, box_b, limit);
    let mut best_lo = 0.0f64;
    let mut best_hi_at_witness = 0.0f64;
    let mut best_t = 0.0f64;

    let eval_candidate = |t: f64, best_lo: &mut f64, best_hi_at_witness: &mut f64, best_t: &mut f64| {
        let iv = point_penetration_iv(a, b, cyl, box_b, t, extra_unc);
        if iv.lo > *best_lo || (iv.lo == *best_lo && iv.hi > *best_hi_at_witness) {
            *best_lo = iv.lo;
            *best_hi_at_witness = iv.hi;
            *best_t = t;
        }
    };

    let mut active: Vec<(f64, f64, f64)> = Vec::with_capacity(cuts.len());
    for pair in cuts.windows(2) {
        let (tl, tr) = (pair[0], pair[1]);
        let hi = piece_penetration_hi(a, b, cyl, box_b, tl, tr, extra_unc);
        if hi > 0.0 {
            let tm = tl + 0.5 * (tr - tl);
            let tq = piece_quadratic_candidate(a, b, box_b, tl, tr);
            eval_candidate(tl, &mut best_lo, &mut best_hi_at_witness, &mut best_t);
            eval_candidate(tr, &mut best_lo, &mut best_hi_at_witness, &mut best_t);
            eval_candidate(tm, &mut best_lo, &mut best_hi_at_witness, &mut best_t);
            eval_candidate(tq, &mut best_lo, &mut best_hi_at_witness, &mut best_t);
            active.push((hi, tl, tr));
        }
    }
    if active.is_empty() {
        eval_candidate(0.0, &mut best_lo, &mut best_hi_at_witness, &mut best_t);
        eval_candidate(1.0, &mut best_lo, &mut best_hi_at_witness, &mut best_t);
    }

    let mut unrefined_hi = best_lo;
    for _ in 0..MAX_LINEAR_REFINE_ITERS {
        let Some((idx, &(top_hi, tl, tr))) =
            active.iter().enumerate().max_by(|(_, x), (_, y)| x.0.total_cmp(&y.0))
        else {
            break;
        };
        let current_hi = top_hi.max(unrefined_hi);
        // Stop early once interval is tight (<= 1e-12 mm) and already decided or converged.
        let tight = current_hi - best_lo <= 1e-12;
        let decided_fail = best_lo > limit && tight;
        let decided_safe = current_hi <= limit && tight;
        if decided_fail || decided_safe || top_hi <= best_lo {
            break;
        }
        active.swap_remove(idx);
        let tm = tl + 0.5 * (tr - tl);
        if tm <= tl || tm >= tr {
            unrefined_hi = unrefined_hi.max(top_hi);
            continue;
        }
        eval_candidate(tm, &mut best_lo, &mut best_hi_at_witness, &mut best_t);
        let l_hi = piece_penetration_hi(a, b, cyl, box_b, tl, tm, extra_unc);
        let r_hi = piece_penetration_hi(a, b, cyl, box_b, tm, tr, extra_unc);
        if l_hi > best_lo {
            active.push((l_hi, tl, tm));
        } else {
            unrefined_hi = unrefined_hi.max(l_hi);
        }
        if r_hi > best_lo {
            active.push((r_hi, tm, tr));
        } else {
            unrefined_hi = unrefined_hi.max(r_hi);
        }
    }

    let mut global_hi = unrefined_hi.max(best_lo).max(best_hi_at_witness);
    for &(hi, _, _) in &active {
        global_hi = global_hi.max(hi);
    }
    let mut interval = CertifiedInterval { lo: best_lo, hi: global_hi };
    let mut verdict = classify_penetration_bound(interval, limit);

    // Stage 2: Exact rational tie-breaker when Stage 1 straddles or sits within decimal-conversion
    // rounding distance of `limit`, and no external uncertainty exists.
    let near_tie = interval.lo <= limit + 1e-9 && interval.hi >= (limit - 1e-9).max(0.0);
    if (verdict == BoundVerdict::Unknown || near_tie)
        && extra_unc == 0.0
        && let Some(ex) = exact
        && let Some(res) = witness_exact_penetration(
            ex.a,
            ex.b,
            ex.box_b,
            ex.radius,
            ex.z_off_lo,
            ex.z_off_hi,
            ex.limit,
        )
    {
        match res {
            Some(t_rat) => {
                let tw = t_rat.to_f64_approx().clamp(0.0, 1.0);
                best_t = tw;
                // Exact rational proof certifies strict exceedance (> limit).
                let strict_lo = interval.lo.max(limit.next_up());
                let strict_hi = interval.hi.max(strict_lo);
                interval = CertifiedInterval { lo: strict_lo, hi: strict_hi };
                best_hi_at_witness = strict_hi;
                best_lo = strict_lo;
                verdict = BoundVerdict::Violated;
            }
            None => {
                // Exact rational proof certifies pen(t) <= limit everywhere on [0, 1].
                let safe_hi = interval.hi.min(limit);
                let safe_lo = interval.lo.min(safe_hi);
                interval = CertifiedInterval { lo: safe_lo, hi: safe_hi };
                best_lo = best_lo.min(safe_hi);
                best_hi_at_witness = best_hi_at_witness.min(safe_hi);
                verdict = BoundVerdict::Safe;
            }
        }
    }

    let witness = if verdict == BoundVerdict::Violated || best_lo > 0.0 {
        let w_val = CertifiedInterval { lo: best_lo, hi: best_hi_at_witness.max(best_lo) };
        Some(build_witness(best_t, tip_at(a, b, best_t), cyl, box_b, w_val))
    } else {
        None
    };

    LinearSweepReport { verdict, interval_mm: interval, witness }
}

/// Public continuous analytical linear swept-cylinder-vs-AABB penetration check.
pub fn swept_cylinder_box_penetration(
    a: [f64; 3],
    b: [f64; 3],
    radius: f64,
    z_off_lo: f64,
    z_off_hi: f64,
    box_b: &BoundsMm,
    limit: f64,
) -> LinearSweepReport {
    swept_cylinder_box_penetration_with_uncertainty(a, b, radius, z_off_lo, z_off_hi, box_b, limit, 0.0)
}

/// Continuous analytical linear swept-cylinder-vs-AABB penetration check with explicit
/// outward position uncertainty `extra_uncertainty_mm >= 0` (straddling returns `Unknown`).
pub fn swept_cylinder_box_penetration_with_uncertainty(
    a: [f64; 3],
    b: [f64; 3],
    radius: f64,
    z_off_lo: f64,
    z_off_hi: f64,
    box_b: &BoundsMm,
    limit: f64,
    extra_uncertainty_mm: f64,
) -> LinearSweepReport {
    if !a.iter().all(|v| v.is_finite())
        || !b.iter().all(|v| v.is_finite())
        || !radius.is_finite()
        || radius <= 0.0
        || !z_off_lo.is_finite()
        || !z_off_hi.is_finite()
        || z_off_hi < z_off_lo
        || !box_b.valid()
        || !limit.is_finite()
        || limit < 0.0
        || !extra_uncertainty_mm.is_finite()
        || extra_uncertainty_mm < 0.0
    {
        return LinearSweepReport {
            verdict: BoundVerdict::Unknown,
            interval_mm: CertifiedInterval { lo: f64::NEG_INFINITY, hi: f64::INFINITY },
            witness: None,
        };
    }
    let cyl = CylinderSpec {
        radius,
        z_off_lo,
        z_off_hi,
        component: ToolComponent::CuttingFlute,
        flute_length_for_label: None,
    };
    let ex_a = exact_vec3_from_f64(a);
    let ex_b = exact_vec3_from_f64(b);
    let ex_box = exact_bounds_from_f64(box_b);
    let ex_r = BigRat::from_f64(radius);
    let ex_zlo = BigRat::from_f64(z_off_lo);
    let ex_zhi = BigRat::from_f64(z_off_hi);
    let ex_lim = BigRat::from_f64(limit);
    let exact = match (&ex_a, &ex_b, &ex_box, &ex_r, &ex_zlo, &ex_zhi, &ex_lim) {
        (Some(ea), Some(eb), Some(ebox), Some(er), Some(ezlo), Some(ezhi), Some(elim))
            if extra_uncertainty_mm == 0.0 =>
        {
            Some(ExactLinearArgs {
                a: ea,
                b: eb,
                box_b: ebox,
                radius: er,
                z_off_lo: ezlo,
                z_off_hi: ezhi,
                limit: elim,
            })
        }
        _ => None,
    };
    swept_cylinder_box_penetration_internal(a, b, cyl, box_b, limit, extra_uncertainty_mm, exact)
}

fn swept_cylinder_box_clearance_internal(
    a: [f64; 3],
    b: [f64; 3],
    cyl: CylinderSpec,
    box_b: &BoundsMm,
    min_clearance: f64,
    allow_zero_contact: bool,
    extra_unc: f64,
    exact: Option<ExactLinearArgs<'_>>,
) -> LinearSweepReport {
    let cuts = linear_slab_cuts(a, b, cyl, box_b, min_clearance);
    let mut best_hi = f64::INFINITY;
    let mut best_lo_at_witness = f64::INFINITY;
    let mut best_t = 0.0f64;

    let eval_candidate = |t: f64, best_hi: &mut f64, best_lo_at_witness: &mut f64, best_t: &mut f64| {
        let p = eval_point_on_segment_iv(a, b, Iv::point(t), extra_unc);
        let iv = cylinder_box_signed_clearance_iv(p, cyl, box_b);
        if iv.hi < *best_hi || (iv.hi == *best_hi && iv.lo < *best_lo_at_witness) {
            *best_hi = iv.hi;
            *best_lo_at_witness = iv.lo;
            *best_t = t;
        }
    };

    let mut active: Vec<(f64, f64, f64)> = Vec::with_capacity(cuts.len());
    for pair in cuts.windows(2) {
        let (tl, tr) = (pair[0], pair[1]);
        let tm = tl + 0.5 * (tr - tl);
        let tq = piece_quadratic_candidate(a, b, box_b, tl, tr);
        eval_candidate(tl, &mut best_hi, &mut best_lo_at_witness, &mut best_t);
        eval_candidate(tr, &mut best_hi, &mut best_lo_at_witness, &mut best_t);
        eval_candidate(tm, &mut best_hi, &mut best_lo_at_witness, &mut best_t);
        eval_candidate(tq, &mut best_hi, &mut best_lo_at_witness, &mut best_t);
        let lo = piece_clearance_lo(a, b, cyl, box_b, tl, tr, extra_unc);
        active.push((lo, tl, tr));
    }

    let mut unrefined_lo = best_hi;
    for _ in 0..MAX_LINEAR_REFINE_ITERS {
        let Some((idx, &(bot_lo, tl, tr))) =
            active.iter().enumerate().min_by(|(_, x), (_, y)| x.0.total_cmp(&y.0))
        else {
            break;
        };
        let current_lo = bot_lo.min(unrefined_lo);
        let tight = best_hi - current_lo <= 1e-12;
        let strict_zero = !allow_zero_contact && min_clearance == 0.0;
        let decided_fail =
            if strict_zero { best_hi <= 0.0 && tight } else { best_hi < min_clearance && tight };
        let decided_safe = if strict_zero {
            current_lo > 0.0 && tight
        } else {
            current_lo >= min_clearance && (allow_zero_contact || current_lo > 0.0) && tight
        };
        if decided_fail || decided_safe || bot_lo >= best_hi {
            break;
        }
        active.swap_remove(idx);
        let tm = tl + 0.5 * (tr - tl);
        if tm <= tl || tm >= tr {
            unrefined_lo = unrefined_lo.min(bot_lo);
            continue;
        }
        eval_candidate(tm, &mut best_hi, &mut best_lo_at_witness, &mut best_t);
        let l_lo = piece_clearance_lo(a, b, cyl, box_b, tl, tm, extra_unc);
        let r_lo = piece_clearance_lo(a, b, cyl, box_b, tm, tr, extra_unc);
        if l_lo < best_hi {
            active.push((l_lo, tl, tm));
        } else {
            unrefined_lo = unrefined_lo.min(l_lo);
        }
        if r_lo < best_hi {
            active.push((r_lo, tm, tr));
        } else {
            unrefined_lo = unrefined_lo.min(r_lo);
        }
    }

    let mut global_lo = unrefined_lo.min(best_hi).min(best_lo_at_witness);
    for &(lo, _, _) in &active {
        global_lo = global_lo.min(lo);
    }
    let mut interval = CertifiedInterval { lo: global_lo, hi: best_hi };
    let mut verdict = classify_clearance_bound(interval, min_clearance, allow_zero_contact);

    // Stage 2: Exact rational tie-breaker when Stage 1 straddles or sits within decimal-conversion
    // rounding distance of `min_clearance`.
    let near_tie = interval.lo <= min_clearance + 1e-9 && interval.hi >= min_clearance - 1e-9;
    if (verdict == BoundVerdict::Unknown || near_tie)
        && extra_unc == 0.0
        && let Some(ex) = exact
    {
        if min_clearance == 0.0 && !allow_zero_contact {
            if let Some(res) =
                witness_exact_closed_contact(ex.a, ex.b, ex.box_b, ex.radius, ex.z_off_lo, ex.z_off_hi)
            {
                match res {
                    Some(t_rat) => {
                        best_t = t_rat.to_f64_approx().clamp(0.0, 1.0);
                        let safe_hi = interval.hi.min(0.0);
                        let safe_lo = interval.lo.min(safe_hi);
                        interval = CertifiedInterval { lo: safe_lo, hi: safe_hi };
                        best_hi = safe_hi;
                        best_lo_at_witness = safe_lo;
                        verdict = BoundVerdict::Violated;
                    }
                    None => {
                        let safe_lo = interval.lo.max(0.0_f64.next_up());
                        let safe_hi = interval.hi.max(safe_lo);
                        interval = CertifiedInterval { lo: safe_lo, hi: safe_hi };
                        verdict = BoundVerdict::Safe;
                    }
                }
            }
        } else if min_clearance > 0.0
            && let Some(res) = witness_exact_nonhybrid_clearance_violation(
                ex.a,
                ex.b,
                ex.box_b,
                ex.radius,
                ex.z_off_lo,
                ex.z_off_hi,
                ex.limit,
            )
        {
            if let Some(t_rat) = res {
                best_t = t_rat.to_f64_approx().clamp(0.0, 1.0);
                let viol_hi = interval.hi.min(min_clearance.next_down());
                let viol_lo = interval.lo.min(viol_hi);
                interval = CertifiedInterval { lo: viol_lo, hi: viol_hi };
                best_hi = viol_hi;
                best_lo_at_witness = viol_lo;
                verdict = BoundVerdict::Violated;
            } else {
                // Only certify Safe if NO remaining straddling piece sits in the 3D hybrid corner-edge region
                // (`g_z > 0 && d_xy > r`), where distance involves a square root of two varying terms.
                let z0 = box_b.min[2] - cyl.z_off_hi;
                let z1 = box_b.max[2] - cyl.z_off_lo;
                let any_hybrid = active.iter().any(|&(lo, tl, tr)| {
                    if lo >= min_clearance {
                        return false;
                    }
                    let p = eval_point_on_segment_iv(a, b, Iv::new(tl, tr), 0.0);
                    let dz_hi = sub_iv(z0, p[2].lo).1.max(sub_iv(p[2].hi, z1).1).max(0.0);
                    let dx_hi = sub_iv(box_b.min[0], p[0].lo).1.max(sub_iv(p[0].hi, box_b.max[0]).1).max(0.0);
                    let dy_hi = sub_iv(box_b.min[1], p[1].lo).1.max(sub_iv(p[1].hi, box_b.max[1]).1).max(0.0);
                    let dxy_hi = sqrt_iv(add_iv(mul_iv(dx_hi, dx_hi).1, mul_iv(dy_hi, dy_hi).1).1).1;
                    dz_hi > 0.0 && dxy_hi > cyl.radius
                });
                if !any_hybrid {
                    let safe_lo = interval.lo.max(min_clearance);
                    let safe_hi = interval.hi.max(safe_lo);
                    interval = CertifiedInterval { lo: safe_lo, hi: safe_hi };
                    verdict = BoundVerdict::Safe;
                }
            }
        }
    }

    let witness = Some(build_witness(
        best_t,
        tip_at(a, b, best_t),
        cyl,
        box_b,
        CertifiedInterval { lo: best_lo_at_witness.min(best_hi), hi: best_hi },
    ));
    LinearSweepReport { verdict, interval_mm: interval, witness }
}

/// Public continuous analytical linear swept-cylinder-vs-AABB clearance check.
pub fn swept_cylinder_box_clearance(
    a: [f64; 3],
    b: [f64; 3],
    radius: f64,
    z_off_lo: f64,
    z_off_hi: f64,
    box_b: &BoundsMm,
    min_clearance: f64,
) -> LinearSweepReport {
    if !a.iter().all(|v| v.is_finite())
        || !b.iter().all(|v| v.is_finite())
        || !radius.is_finite()
        || radius <= 0.0
        || !z_off_lo.is_finite()
        || !z_off_hi.is_finite()
        || z_off_hi < z_off_lo
        || !box_b.valid()
        || !min_clearance.is_finite()
        || min_clearance < 0.0
    {
        return LinearSweepReport {
            verdict: BoundVerdict::Unknown,
            interval_mm: CertifiedInterval { lo: f64::NEG_INFINITY, hi: f64::INFINITY },
            witness: None,
        };
    }
    let cyl = CylinderSpec {
        radius,
        z_off_lo,
        z_off_hi,
        component: ToolComponent::CuttingFlute,
        flute_length_for_label: None,
    };
    let ex_a = exact_vec3_from_f64(a);
    let ex_b = exact_vec3_from_f64(b);
    let ex_box = exact_bounds_from_f64(box_b);
    let ex_r = BigRat::from_f64(radius);
    let ex_zlo = BigRat::from_f64(z_off_lo);
    let ex_zhi = BigRat::from_f64(z_off_hi);
    let ex_lim = BigRat::from_f64(min_clearance);
    let exact = match (&ex_a, &ex_b, &ex_box, &ex_r, &ex_zlo, &ex_zhi, &ex_lim) {
        (Some(ea), Some(eb), Some(ebox), Some(er), Some(ezlo), Some(ezhi), Some(elim)) => {
            Some(ExactLinearArgs {
                a: ea,
                b: eb,
                box_b: ebox,
                radius: er,
                z_off_lo: ezlo,
                z_off_hi: ezhi,
                limit: elim,
            })
        }
        _ => None,
    };
    swept_cylinder_box_clearance_internal(a, b, cyl, box_b, min_clearance, false, 0.0, exact)
}

/// Continuous analytical check for lateral rapid below `safe_retract_z_mm` over stock XY footprint:
/// violates iff `exists t in [0, 1]` with `z(t) < safe_z` and `dist_xy((x(t), y(t)), stock_xy) <= radius`.
fn swept_lateral_rapid_over_stock(
    a: [f64; 3],
    b: [f64; 3],
    radius: f64,
    stock: &BoundsMm,
    safe_z: f64,
    extra_unc: f64,
    exact: Option<(&[BigRat; 3], &[BigRat; 3], &ExactBounds, &BigRat, &BigRat)>,
) -> LinearSweepReport {
    // Equivalent to checking a cylinder of radius `r`, z_off = [0, 1] against a virtual box whose
    // top is `safe_z` and bottom is well below `min(a[2], b[2])`, testing strict axial `z(t) < safe_z`
    // and lateral overlap `d_xy <= r` (or strict penetration into the half-space z < safe_z with radius r).
    let z_floor = a[2].min(b[2]).min(stock.min[2]).min(safe_z) - 1000.0;
    let virt_box = BoundsMm {
        min: [stock.min[0], stock.min[1], z_floor],
        max: [stock.max[0], stock.max[1], safe_z],
    };
    let cyl = CylinderSpec {
        radius,
        z_off_lo: 0.0,
        z_off_hi: 1.0,
        component: ToolComponent::CuttingFlute,
        flute_length_for_label: None,
    };
    let ex_box_owned;
    let ex_zlo = BigRat::zero();
    let ex_zhi = BigRat::one();
    let ex_lim = BigRat::zero();
    let ex_args = if let Some((ea, eb, estock, er, esafe)) = exact {
        if let Some(floor_rat) = BigRat::from_f64(z_floor) {
            ex_box_owned = ExactBounds {
                min: [estock.min[0].clone(), estock.min[1].clone(), floor_rat],
                max: [estock.max[0].clone(), estock.max[1].clone(), esafe.clone()],
            };
            Some(ExactLinearArgs {
                a: ea,
                b: eb,
                box_b: &ex_box_owned,
                radius: er,
                z_off_lo: &ex_zlo,
                z_off_hi: &ex_zhi,
                limit: &ex_lim,
            })
        } else {
            None
        }
    } else {
        None
    };
    swept_cylinder_box_penetration_internal(a, b, cyl, &virt_box, 0.0, extra_unc, ex_args)
}

// ===========================================================================
// Analytic Helical Arc Travel Extrema & Adaptive Conservative Clearance (`ARC`)
// ===========================================================================

/// Certified min/max machine-coordinate bounds for one axis of a transformed helical arc.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ArcAxisExtrema {
    pub min_mm: CertifiedInterval,
    pub max_mm: CertifiedInterval,
    pub t_at_min: f64,
    pub t_at_max: f64,
}

fn eval_arc_machine_coord_iv(
    arc: &ArcGeometry,
    start_mm: [f64; 3],
    m_row: [f64; 4],
    theta: f64,
    u: f64,
    delta_r_proj: f64,
) -> Iv {
    let cx = Iv::point(start_mm[0]).add(Iv::point(arc.start_offset_xy_mm[0]));
    let cy = Iv::point(start_mm[1]).add(Iv::point(arc.start_offset_xy_mm[1]));
    let r = Iv::point(arc.radius_mm);
    let x = cx.add(r.mul(cos_iv(theta)));
    let y = cy.add(r.mul(sin_iv(theta)));
    let z = Iv::point(arc.z0_mm).add(Iv::point(u).mul(Iv::point(arc.z1_mm).sub(Iv::point(arc.z0_mm))));
    let base = Iv::point(m_row[0])
        .mul(x)
        .add(Iv::point(m_row[1]).mul(y))
        .add(Iv::point(m_row[2]).mul(z))
        .add(Iv::point(m_row[3]));
    if delta_r_proj > 0.0 { base.widen(delta_r_proj) } else { base }
}

/// Evaluate exact endpoints and ALL included interior stationary/cardinal points of a transformed
/// helical arc `f(theta) = C + A cos(theta) + B sin(theta) + D*theta` in machine coordinates.
pub fn arc_machine_axis_bounds(
    arc: &ArcGeometry,
    start_mm: [f64; 3],
    end_mm: [f64; 3],
    setup_to_machine: &[f64; 16],
    axis: usize,
) -> ArcAxisExtrema {
    let m_row = [
        setup_to_machine[4 * axis],
        setup_to_machine[4 * axis + 1],
        setup_to_machine[4 * axis + 2],
        setup_to_machine[4 * axis + 3],
    ];
    let eval_ep = |p: [f64; 3]| {
        Iv::point(m_row[0])
            .mul(Iv::point(p[0]))
            .add(Iv::point(m_row[1]).mul(Iv::point(p[1])))
            .add(Iv::point(m_row[2]).mul(Iv::point(p[2])))
            .add(Iv::point(m_row[3]))
    };
    let ep0 = eval_ep(start_mm);
    let ep1 = eval_ep(end_mm);

    let (mut min_possible_lo, mut min_guaranteed_hi, mut t_at_min) =
        if ep0.hi <= ep1.hi { (ep0.lo.min(ep1.lo), ep0.hi, 0.0) } else { (ep0.lo.min(ep1.lo), ep1.hi, 1.0) };
    let (mut max_guaranteed_lo, mut max_possible_hi, mut t_at_max) =
        if ep0.lo >= ep1.lo { (ep0.lo, ep0.hi.max(ep1.hi), 0.0) } else { (ep1.lo, ep0.hi.max(ep1.hi), 1.0) };

    let m_xy_sq = Iv::point(m_row[0]).sq().add(Iv::point(m_row[1]).sq());
    let m_xy = m_xy_sq.sqrt();
    let delta_r_proj = mul_iv(m_xy.hi, arc.radius_mismatch_mm).1;

    // Exact trig-free fast path for planar full-turn circles (`|sweep| == TAU`, no axial coupling).
    let d_coeff = m_row[2] * (arc.z1_mm - arc.z0_mm) / arc.sweep_rad;
    if arc.is_full_turn() && d_coeff == 0.0 {
        // Compute exact center in machine space from start_mm + start_offset_xy_mm (I, J).
        let cx = Iv::point(start_mm[0]).add(Iv::point(arc.start_offset_xy_mm[0]));
        let cy = Iv::point(start_mm[1]).add(Iv::point(arc.start_offset_xy_mm[1]));
        let center_m = Iv::point(m_row[0])
            .mul(cx)
            .add(Iv::point(m_row[1]).mul(cy))
            .add(Iv::point(m_row[2]).mul(Iv::point(arc.z0_mm)))
            .add(Iv::point(m_row[3]));
        let r_sq = Iv::point(arc.start_offset_xy_mm[0]).sq().add(Iv::point(arc.start_offset_xy_mm[1]).sq());
        let amp = m_xy_sq.mul(r_sq).sqrt();
        let hi_iv = center_m.add(amp).widen(delta_r_proj);
        let lo_iv = center_m.sub(amp).widen(delta_r_proj);
        // Find exact parameter u for max and min angles.
        let a_c = m_row[0] * arc.radius_mm;
        let b_c = m_row[1] * arc.radius_mm;
        let max_ang = cr_atan2(b_c, a_c);
        let min_ang = max_ang + PI;
        let angle_to_u = |ang: f64| {
            let mut diff = if arc.sweep_rad > 0.0 {
                ang - arc.start_angle_rad
            } else {
                arc.start_angle_rad - ang
            };
            diff = diff.rem_euclid(TAU);
            (diff / TAU).clamp(0.0, 1.0)
        };
        if hi_iv.lo > max_guaranteed_lo {
            max_guaranteed_lo = hi_iv.lo;
            t_at_max = angle_to_u(max_ang);
        }
        max_possible_hi = max_possible_hi.max(hi_iv.hi);
        if lo_iv.hi < min_guaranteed_hi {
            min_guaranteed_hi = lo_iv.hi;
            t_at_min = angle_to_u(min_ang);
        }
        min_possible_lo = min_possible_lo.min(lo_iv.lo);
        return ArcAxisExtrema {
            min_mm: CertifiedInterval { lo: min_possible_lo, hi: min_guaranteed_hi },
            max_mm: CertifiedInterval { lo: max_guaranteed_lo, hi: max_possible_hi },
            t_at_min,
            t_at_max,
        };
    }

    let a_c = m_row[0] * arc.radius_mm;
    let b_c = m_row[1] * arc.radius_mm;
    let amp = cr_hypot(a_c, b_c);
    if amp <= 0.0 {
        return ArcAxisExtrema {
            min_mm: CertifiedInterval { lo: min_possible_lo, hi: min_guaranteed_hi },
            max_mm: CertifiedInterval { lo: max_guaranteed_lo, hi: max_possible_hi },
            t_at_min,
            t_at_max,
        };
    }

    let ratio = -d_coeff / amp;
    if ratio.abs() > 1.0 + 1e-12 {
        // Strictly monotonic over all theta; endpoints are the exact global extrema.
        return ArcAxisExtrema {
            min_mm: CertifiedInterval { lo: min_possible_lo, hi: min_guaranteed_hi },
            max_mm: CertifiedInterval { lo: max_guaranteed_lo, hi: max_possible_hi },
            t_at_min,
            t_at_max,
        };
    }

    let theta0 = arc.start_angle_rad;
    let theta1 = theta0 + arc.sweep_rad;
    let (theta_lo, theta_hi) = if theta0 <= theta1 { (theta0, theta1) } else { (theta1, theta0) };

    let alpha = cr_acos(ratio.clamp(-1.0, 1.0));
    let phi0 = cr_atan2(a_c, b_c);
    // Conservative stationary-angle localization bound covering atan2, ratio, and acos near +-1.
    let delta_theta = 5e-7_f64;
    // Second-order Taylor remainder around a stationary point f'(theta*) = 0: <= 0.5 * amp * (2*dtheta)^2.
    let eps_stat = add_iv(
        mul_iv(2.0 * amp, delta_theta * delta_theta).1,
        mul_iv(add_iv(amp, d_coeff.abs()).1, 1e-13).1,
    )
    .1;

    for beta in [-phi0 + alpha, -phi0 - alpha] {
        let n_lo = ((theta_lo - beta) / TAU).floor() as i64 - 1;
        let n_hi = ((theta_hi - beta) / TAU).ceil() as i64 + 1;
        for n in n_lo..=n_hi {
            let theta = beta + (n as f64) * TAU;
            if theta < theta_lo - delta_theta || theta > theta_hi + delta_theta {
                continue;
            }
            let strictly_inside = arc.is_full_turn()
                || (theta >= theta_lo + delta_theta && theta <= theta_hi - delta_theta);
            let theta_eval = theta.clamp(theta_lo, theta_hi);
            let u = ((theta_eval - theta0) / arc.sweep_rad).clamp(0.0, 1.0);
            let val = eval_arc_machine_coord_iv(arc, start_mm, m_row, theta_eval, u, delta_r_proj);
            if strictly_inside {
                if val.lo > max_guaranteed_lo {
                    max_guaranteed_lo = val.lo;
                    t_at_max = u;
                }
                if val.hi < min_guaranteed_hi {
                    min_guaranteed_hi = val.hi;
                    t_at_min = u;
                }
            }
            max_possible_hi = max_possible_hi.max(add_iv(val.hi, eps_stat).1);
            min_possible_lo = min_possible_lo.min(sub_iv(val.lo, eps_stat).0);
        }
    }

    ArcAxisExtrema {
        min_mm: CertifiedInterval { lo: min_possible_lo, hi: min_guaranteed_hi.max(min_possible_lo) },
        max_mm: CertifiedInterval { lo: max_guaranteed_lo.min(max_possible_hi), hi: max_possible_hi },
        t_at_min,
        t_at_max,
    }
}

/// Adaptive certified clearance check for an analytic helical arc against one AABB.
/// Combines TWO rigorous conservative lower bounds on every sub-arc `[u_lo, u_hi]`:
///   1. Midpoint ball bound using exact `2*R*sin(|dtheta|/4)` (+ helical dz/2 + radius mismatch)
///   2. Linear chord continuous swept clearance minus `R*dtheta^2/8` (+ radius mismatch)
/// Eliminates the 11.7 um chordal half-spacing false-pass hole and returns `Unknown` if bounds straddle.
fn arc_cylinder_box_clearance(
    arc: &ArcGeometry,
    start_mm: [f64; 3],
    end_mm: [f64; 3],
    cyl: CylinderSpec,
    box_b: &BoundsMm,
    min_clearance: f64,
    allow_zero_contact: bool,
) -> LinearSweepReport {
    let strict_zero = !allow_zero_contact && min_clearance == 0.0;
    let dr = arc.radius_mismatch_mm;

    let eval_arc_point_iv = |u: f64| -> ([Iv; 3], [f64; 3], f64) {
        if u == 0.0 {
            return (
                [Iv::point(start_mm[0]), Iv::point(start_mm[1]), Iv::point(start_mm[2])],
                start_mm,
                0.0,
            );
        }
        if u == 1.0 {
            return ([Iv::point(end_mm[0]), Iv::point(end_mm[1]), Iv::point(end_mm[2])], end_mm, 0.0);
        }
        let theta = arc.start_angle_rad + u * arc.sweep_rad;
        let cx = Iv::point(start_mm[0]).add(Iv::point(arc.start_offset_xy_mm[0]));
        let cy = Iv::point(start_mm[1]).add(Iv::point(arc.start_offset_xy_mm[1]));
        let r = Iv::point(arc.radius_mm);
        let x = cx.add(r.mul(cos_iv(theta))).widen(dr);
        let y = cy.add(r.mul(sin_iv(theta))).widen(dr);
        let z = Iv::point(arc.z0_mm).add(Iv::point(u).mul(Iv::point(arc.z1_mm).sub(Iv::point(arc.z0_mm))));
        let p_nom = [0.5 * (x.lo + x.hi), 0.5 * (y.lo + y.hi), 0.5 * (z.lo + z.hi)];
        ([x, y, z], p_nom, dr)
    };

    struct ArcBest {
        hi: f64,
        lo_at_witness: f64,
        t: f64,
        tip: [f64; 3],
    }
    let mut best = ArcBest { hi: f64::INFINITY, lo_at_witness: f64::INFINITY, t: 0.0, tip: start_mm };

    let test_point = |u: f64, best: &mut ArcBest| -> Iv {
        let (p_iv, p_nom, _) = eval_arc_point_iv(u);
        let clr = cylinder_box_signed_clearance_iv(p_iv, cyl, box_b);
        if clr.hi < best.hi || (clr.hi == best.hi && clr.lo < best.lo_at_witness) {
            best.hi = clr.hi;
            best.lo_at_witness = clr.lo;
            best.t = u;
            best.tip = p_nom;
        }
        clr
    };

    // Start by partitioning the arc so each initial piece has |dtheta| <= PI/2.
    let init_pieces = ((arc.sweep_rad.abs() / FRAC_PI_2).ceil() as usize).max(1);
    let mut stack: Vec<(f64, f64, u32, f64)> = Vec::with_capacity(init_pieces * 4);
    let eval_subarc_lo = |u0: f64, u1: f64, best: &mut ArcBest| -> f64 {
        let um = 0.5 * (u0 + u1);
        let dtheta = (arc.sweep_rad * (u1 - u0)).abs();
        let dz = ((arc.z1_mm - arc.z0_mm) * (u1 - u0)).abs();

        // Bound 1: Midpoint ball bound using exact 2*R*sin(dtheta/4) + helical half-rise.
        // Note: `mid_clr` already includes `dr` from `eval_arc_point_iv(um)`.
        let mid_clr = test_point(um, best);
        let sin_q = sin_iv(0.25 * dtheta).hi.max(0.0);
        let xy_dev = mul_iv(mul_iv(2.0, arc.radius_mm).1, sin_q).1;
        let z_dev = mul_iv(0.5, dz).1;
        let ball_dev = sqrt_iv(add_iv(mul_iv(xy_dev, xy_dev).1, mul_iv(z_dev, z_dev).1).1).1;
        let bound_ball = sub_iv(mid_clr.lo, ball_dev).0;

        // Bound 2: Exact linear swept clearance along the nominal-r1 chord minus `R*dtheta^2/8 + dr`.
        let p0 = arc.point_at(u0);
        let p1 = arc.point_at(u1);
        let chord_lo = piece_clearance_lo(p0, p1, cyl, box_b, 0.0, 1.0, 0.0);
        let quad_dev = mul_iv(mul_iv(0.125, arc.radius_mm).1, mul_iv(dtheta, dtheta).1).1;
        // Include endpoint trig + coordinate evaluation guard + radius mismatch dr.
        let scale = arc
            .radius_mm
            .max(arc.center_xy_mm[0].abs())
            .max(arc.center_xy_mm[1].abs())
            .max(arc.z0_mm.abs())
            .max(arc.z1_mm.abs())
            .max(1.0);
        let trig_guard = mul_iv(16.0 * f64::EPSILON, scale).1;
        let total_chord_dev = add_iv(add_iv(quad_dev, dr).1, trig_guard).1;
        let bound_chord = sub_iv(chord_lo, total_chord_dev).0;

        bound_ball.max(bound_chord)
    };

    test_point(0.0, &mut best);
    test_point(1.0, &mut best);
    for i in 0..init_pieces {
        let u0 = i as f64 / init_pieces as f64;
        let u1 = (i + 1) as f64 / init_pieces as f64;
        let lo = eval_subarc_lo(u0, u1, &mut best);
        stack.push((lo, u0, 0, u1));
    }

    let mut unrefined_lo = best.hi;
    let mut steps = 0usize;
    while steps < MAX_ARC_SUBDIV_STEPS {
        // Check immediate certified violation at any evaluated true arc point.
        let violated_now =
            if strict_zero { best.hi <= 0.0 } else { best.hi < min_clearance || (!allow_zero_contact && best.hi <= 0.0) };
        if violated_now {
            break;
        }
        let Some((idx, &(bot_lo, u0, depth, u1))) =
            stack.iter().enumerate().min_by(|(_, x), (_, y)| x.0.total_cmp(&y.0))
        else {
            break;
        };
        let current_lo = bot_lo.min(unrefined_lo);
        let safe_now = if strict_zero {
            current_lo > 0.0
        } else {
            current_lo >= min_clearance && (allow_zero_contact || current_lo > 0.0)
        };
        if (safe_now && best.hi - current_lo <= 1e-6) || bot_lo >= best.hi {
            break;
        }
        stack.swap_remove(idx);
        let um = 0.5 * (u0 + u1);
        if depth >= MAX_ARC_SUBDIV_DEPTH || um <= u0 || um >= u1 {
            unrefined_lo = unrefined_lo.min(bot_lo);
            continue;
        }
        steps += 1;
        let l_lo = eval_subarc_lo(u0, um, &mut best);
        let r_lo = eval_subarc_lo(um, u1, &mut best);
        if l_lo < best.hi {
            stack.push((l_lo, u0, depth + 1, um));
        } else {
            unrefined_lo = unrefined_lo.min(l_lo);
        }
        if r_lo < best.hi {
            stack.push((r_lo, um, depth + 1, u1));
        } else {
            unrefined_lo = unrefined_lo.min(r_lo);
        }
    }

    let mut global_lo = unrefined_lo.min(best.hi).min(best.lo_at_witness);
    for &(lo, _, _, _) in &stack {
        global_lo = global_lo.min(lo);
    }
    let interval = CertifiedInterval { lo: global_lo, hi: best.hi };
    let verdict = classify_clearance_bound(interval, min_clearance, allow_zero_contact);
    let witness = Some(build_witness(
        best.t,
        best.tip,
        cyl,
        box_b,
        CertifiedInterval { lo: best.lo_at_witness.min(best.hi), hi: best.hi },
    ));
    LinearSweepReport { verdict, interval_mm: interval, witness }
}

// ===========================================================================
// RS-274 (LinuxCNC 3-axis subset) parser
// ===========================================================================

#[derive(Clone, Copy, PartialEq, Eq)]
enum Units {
    Mm,
    Inch,
}

impl Units {
    fn to_mm(self, v: f64) -> f64 {
        match self {
            Self::Mm => v,
            Self::Inch => v * 25.4,
        }
    }
    fn to_mm_exact(self, raw: &str) -> Option<BigRat> {
        let base = BigRat::from_decimal_str(raw)?;
        match self {
            Self::Mm => Some(base),
            Self::Inch => base.mul(&BigRat::new(BigInt::from_i64(127), BigUint::from_u64(5))?),
        }
    }
    fn as_str(self) -> &'static str {
        match self {
            Self::Mm => "mm",
            Self::Inch => "inch",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DistanceMode {
    Absolute,
    Incremental,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum MotionMode {
    Rapid,
    Feed,
    ArcCW,
    ArcCCW,
}

/// Strip comments `(...)` and `;...` from one line, rejecting unclosed/nested comments.
fn strip_comments(raw: &str) -> std::result::Result<String, &'static str> {
    let mut out = String::with_capacity(raw.len());
    let mut in_paren = false;
    for ch in raw.chars() {
        if ch == ';' && !in_paren {
            break;
        }
        if ch == '(' {
            if in_paren {
                return Err("nested parenthetical comment not allowed");
            }
            in_paren = true;
            continue;
        }
        if ch == ')' {
            if !in_paren {
                return Err("unmatched closing parenthesis");
            }
            in_paren = false;
            out.push(' ');
            continue;
        }
        if !in_paren {
            out.push(ch);
        }
    }
    if in_paren {
        return Err("unclosed parenthetical comment");
    }
    Ok(out)
}

#[derive(Clone, Debug)]
struct Word {
    letter: char,
    raw: String,
    value: f64,
}

fn tokenize_block(cleaned: &str) -> std::result::Result<Vec<Word>, String> {
    let s = cleaned.trim();
    if s.is_empty() || s == "%" {
        return Ok(Vec::new());
    }
    if s.contains('#') || s.contains('[') || s.contains(']') || s.contains('<') || s.contains('>') {
        return Err("unsupported macro, parameter, or expression syntax".into());
    }
    let upper = s.to_ascii_uppercase();
    // Reject O-word control flow (subprograms, conditionals, loops); allow pure O<digits> header.
    if upper.starts_with('O') {
        let rest = &upper[1..];
        let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
        let after = rest[digits.len()..].trim();
        if digits.is_empty() || !after.is_empty() {
            return Err("unsupported O-word subprogram or control flow".into());
        }
        return Ok(vec![Word {
            letter: 'O',
            raw: digits.clone(),
            value: digits.parse::<f64>().map_err(|_| "invalid O-word number")?,
        }]);
    }
    let bytes = upper.as_bytes();
    let mut i = 0usize;
    let mut words = Vec::new();
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let letter = bytes[i] as char;
        if !letter.is_ascii_alphabetic() {
            return Err(format!("unexpected character '{letter}' in block"));
        }
        i += 1;
        let start = i;
        if i < bytes.len() && matches!(bytes[i], b'+' | b'-') {
            i += 1;
        }
        let mut saw_digit = false;
        let mut saw_dot = false;
        while i < bytes.len() {
            match bytes[i] {
                b'0'..=b'9' => {
                    saw_digit = true;
                    i += 1;
                }
                b'.' if !saw_dot => {
                    saw_dot = true;
                    i += 1;
                }
                _ => break,
            }
        }
        if !saw_digit {
            return Err(format!("word '{letter}' missing numeric value"));
        }
        let raw = upper[start..i].to_owned();
        let value = raw.parse::<f64>().map_err(|_| format!("invalid number '{raw}'"))?;
        if !value.is_finite() {
            return Err(format!("non-finite numeric value '{raw}'"));
        }
        words.push(Word { letter, raw, value });
    }
    Ok(words)
}

fn code_tenths(v: f64) -> Option<i32> {
    let scaled = (v * 10.0).round();
    if !scaled.is_finite() || v < 0.0 || v * 10.0 != scaled {
        return None;
    }
    Some(scaled as i32)
}

/// Parse an NC program strictly in the bounded 3-axis LinuxCNC subset (`PARSE`),
/// preserving analytic arcs `(center, radius, start_angle, sweep, z0, z1)` without pre-discretization.
pub fn parse_program(data: &[u8]) -> ParsedProgram {
    let mut out = ParsedProgram {
        units: None,
        work_offset: None,
        total_lines: 0,
        executed_blocks: 0,
        rapid_moves: 0,
        feed_moves: 0,
        arc_moves: 0,
        tools_used: Vec::new(),
        segments: Vec::new(),
        tool_changes: Vec::new(),
        final_z_mm: None,
        program_end_line: None,
        max_feed_mm_min: 0.0,
        max_spindle_rpm: 0.0,
        spindle_line: 0,
        feed_line: 0,
        errors: Vec::new(),
    };
    let Ok(text) = std::str::from_utf8(data) else {
        out.errors.push(ParseError { line: 1, reason: "program is not valid UTF-8".into() });
        return out;
    };
    let lines: Vec<&str> = text.lines().take(MAX_LINES + 1).collect();
    out.total_lines = lines.len() as u32;
    if lines.is_empty() {
        out.errors.push(ParseError { line: 1, reason: "empty NC program".into() });
        return out;
    }
    if lines.len() > MAX_LINES {
        out.errors.push(ParseError {
            line: MAX_LINES as u32,
            reason: format!("program exceeds line ceiling ({MAX_LINES})"),
        });
        return out;
    }

    let mut units: Option<Units> = None;
    let mut plane_xy = false;
    let mut dist_mode: Option<DistanceMode> = None;
    let mut feed_per_min = false;
    let mut comp_cancelled = false;
    let mut wcs: Option<String> = None;
    let mut motion_mode: Option<MotionMode> = None;
    let mut feed_rate_raw: Option<f64> = None;
    let mut spindle_rpm: f64 = 0.0;
    let mut spindle_on = false;
    let mut staged_tool: Option<u32> = None;
    let mut active_tool: Option<u32> = None;
    let mut tools_seen = BTreeSet::new();
    let mut pos: [Option<f64>; 3] = [None, None, None];
    let mut pos_exact: [Option<BigRat>; 3] = [None, None, None];
    let mut ended = false;

    for (idx, raw_line) in lines.iter().enumerate() {
        let line_no = (idx + 1) as u32;
        if raw_line.len() > MAX_LINE_BYTES {
            out.errors.push(ParseError {
                line: line_no,
                reason: format!("line exceeds {MAX_LINE_BYTES} byte limit"),
            });
            break;
        }
        if raw_line.chars().any(|c| c.is_control() && c != '\t' && c != '\r') {
            out.errors.push(ParseError { line: line_no, reason: "control character in NC line".into() });
            break;
        }
        let cleaned = match strip_comments(raw_line) {
            Ok(c) => c,
            Err(reason) => {
                out.errors.push(ParseError { line: line_no, reason: reason.into() });
                break;
            }
        };
        let words = match tokenize_block(&cleaned) {
            Ok(w) => w,
            Err(reason) => {
                out.errors.push(ParseError { line: line_no, reason });
                break;
            }
        };
        if words.is_empty() {
            continue;
        }
        if ended {
            out.errors.push(ParseError {
                line: line_no,
                reason: "executable block after program end (M2/M30)".into(),
            });
            break;
        }
        if words.len() == 1 && words[0].letter == 'O' {
            out.executed_blocks += 1;
            continue;
        }

        out.executed_blocks += 1;
        let mut target_x: Option<(f64, String)> = None;
        let mut target_y: Option<(f64, String)> = None;
        let mut target_z: Option<(f64, String)> = None;
        let mut arc_i: Option<(f64, String)> = None;
        let mut arc_j: Option<(f64, String)> = None;
        let mut block_motion_set: Option<MotionMode> = None;
        let mut block_dwell = false;
        let mut block_m6 = false;
        let mut block_end = false;
        let mut block_err: Option<String> = None;
        let mut seen_axes = BTreeSet::new();

        let mut letters = BTreeSet::new();
        let mut groups = BTreeSet::new();
        for w in &words {
            if w.letter != 'G' && !letters.insert(w.letter) {
                block_err = Some(format!("duplicate or conflicting {} word", w.letter));
                break;
            }
            match w.letter {
                'N' => {
                    if w.value < 0.0 || w.value.fract() != 0.0 {
                        block_err = Some("invalid N line number".into());
                        break;
                    }
                }
                'G' => {
                    let Some(code) = code_tenths(w.value) else {
                        block_err = Some(format!("unsupported G code G{}", w.raw));
                        break;
                    };
                    let group = match code {
                        0 | 10 | 20 | 30 | 800 => 0,
                        170 | 180 | 190 => 170,
                        200 | 210 => 200,
                        540 | 550 | 560 | 570 | 580 | 590 => 540,
                        900 | 910 => 900,
                        930 | 940 | 950 => 940,
                        _ => code,
                    };
                    if !groups.insert(group) {
                        block_err = Some("duplicate or conflicting G codes in a modal group".into());
                        break;
                    }
                    if group == 540 && wcs.as_ref().is_some_and(|prev| prev != &format!("G{}", code / 10)) {
                        block_err = Some("changing work offsets is unsupported".into());
                        break;
                    }
                    match code {
                        0 => block_motion_set = Some(MotionMode::Rapid),
                        10 => block_motion_set = Some(MotionMode::Feed),
                        20 => block_motion_set = Some(MotionMode::ArcCW),
                        30 => block_motion_set = Some(MotionMode::ArcCCW),
                        40 => block_dwell = true,
                        170 => plane_xy = true,
                        180 | 190 => {
                            block_err = Some(format!("unsupported plane G{} (only G17 XY supported)", w.raw));
                            break;
                        }
                        200 => {
                            if units.is_some() && units != Some(Units::Inch) {
                                block_err = Some("mid-program unit switch is not permitted".into());
                                break;
                            }
                            units = Some(Units::Inch);
                        }
                        210 => {
                            if units.is_some() && units != Some(Units::Mm) {
                                block_err = Some("mid-program unit switch is not permitted".into());
                                break;
                            }
                            units = Some(Units::Mm);
                        }
                        400 => comp_cancelled = true,
                        410 | 411 | 420 | 421 => {
                            block_err = Some(format!("unmodeled cutter compensation G{}", w.raw));
                            break;
                        }
                        430 | 431 | 432 | 434 => {
                            block_err = Some(format!("unmodeled tool length compensation G{}", w.raw));
                            break;
                        }
                        490 => (),
                        520 | 530 | 680 | 690 | 920 | 921 | 922 | 923 => {
                            block_err = Some(format!("unsupported coordinate transform G{}", w.raw));
                            break;
                        }
                        540 => wcs = Some("G54".into()),
                        550 => wcs = Some("G55".into()),
                        560 => wcs = Some("G56".into()),
                        570 => wcs = Some("G57".into()),
                        580 => wcs = Some("G58".into()),
                        590 => wcs = Some("G59".into()),
                        730 | 740 | 760 | 810 | 820 | 830 | 840 | 850 | 860 | 870 | 880 | 890 => {
                            block_err = Some(format!("unsupported canned cycle G{}", w.raw));
                            break;
                        }
                        800 => motion_mode = None,
                        900 => dist_mode = Some(DistanceMode::Absolute),
                        910 => dist_mode = Some(DistanceMode::Incremental),
                        930 | 950 => {
                            block_err = Some(format!("unsupported feed mode G{} (require G94)", w.raw));
                            break;
                        }
                        940 => feed_per_min = true,
                        _ => {
                            block_err = Some(format!("unsupported or unknown G code G{}", w.raw));
                            break;
                        }
                    }
                }
                'M' => {
                    let Some(code) = code_tenths(w.value) else {
                        block_err = Some(format!("unsupported M code M{}", w.raw));
                        break;
                    };
                    match code {
                        0 | 10 => (),
                        20 | 300 => block_end = true,
                        30 | 40 => spindle_on = true,
                        50 => spindle_on = false,
                        60 => block_m6 = true,
                        70 | 80 | 90 => (),
                        980 | 990 => {
                            block_err = Some(format!("unsupported subprogram call M{}", w.raw));
                            break;
                        }
                        _ => {
                            block_err = Some(format!("unsupported or unknown M code M{}", w.raw));
                            break;
                        }
                    }
                }
                'T' => {
                    if w.value < 1.0 || w.value > 999.0 || w.value.fract() != 0.0 {
                        block_err = Some(format!("invalid tool number T{}", w.raw));
                        break;
                    }
                    staged_tool = Some(w.value as u32);
                }
                'S' => {
                    if w.value < 0.0 {
                        block_err = Some("negative spindle speed".into());
                        break;
                    }
                    spindle_rpm = w.value;
                    if spindle_rpm > out.max_spindle_rpm {
                        out.max_spindle_rpm = spindle_rpm;
                        out.spindle_line = line_no;
                    }
                }
                'F' => {
                    if w.value <= 0.0 {
                        block_err = Some("feed rate must be positive".into());
                        break;
                    }
                    let Some(u) = units else {
                        block_err = Some("feed before units".into());
                        break;
                    };
                    if u.to_mm(w.value) > out.max_feed_mm_min {
                        out.max_feed_mm_min = u.to_mm(w.value);
                        out.feed_line = line_no;
                    }
                    feed_rate_raw = Some(w.value);
                }
                'P' => {
                    if !block_dwell || w.value < 0.0 {
                        block_err = Some("unexpected or negative P word".into());
                        break;
                    }
                }
                'X' | 'Y' | 'Z' | 'I' | 'J' => {
                    if !seen_axes.insert(w.letter) {
                        block_err = Some(format!("duplicate axis word {}", w.letter));
                        break;
                    }
                    match w.letter {
                        'X' => target_x = Some((w.value, w.raw.clone())),
                        'Y' => target_y = Some((w.value, w.raw.clone())),
                        'Z' => target_z = Some((w.value, w.raw.clone())),
                        'I' => arc_i = Some((w.value, w.raw.clone())),
                        'J' => arc_j = Some((w.value, w.raw.clone())),
                        _ => unreachable!(),
                    }
                }
                'A' | 'B' | 'C' | 'U' | 'V' | 'W' => {
                    block_err = Some(format!("unsupported rotary or auxiliary axis '{}'", w.letter));
                    break;
                }
                'R' => {
                    block_err = Some("unsupported R-format arc or cycle parameter (use I/J arcs)".into());
                    break;
                }
                'H' | 'D' => {
                    block_err = Some(format!("unmodeled offset register word '{}'", w.letter));
                    break;
                }
                other => {
                    block_err = Some(format!("unknown word '{other}'"));
                    break;
                }
            }
        }
        if let Some(reason) = block_err {
            out.errors.push(ParseError { line: line_no, reason });
            break;
        }
        if (block_m6 || block_end || block_dwell) && (block_motion_set.is_some() || !seen_axes.is_empty()) {
            out.errors.push(ParseError {
                line: line_no,
                reason: "motion combined with tool change, dwell or end".into(),
            });
            break;
        }
        if block_m6 {
            let Some(t) = staged_tool else {
                out.errors
                    .push(ParseError { line: line_no, reason: "M6 tool change without T selection".into() });
                break;
            };
            active_tool = Some(t);
            tools_seen.insert(t);
            out.tool_changes.push((line_no, t, pos[2]));
        }
        if let Some(m) = block_motion_set {
            motion_mode = Some(m);
        }
        let has_motion_word = target_x.is_some()
            || target_y.is_some()
            || target_z.is_some()
            || arc_i.is_some()
            || arc_j.is_some();
        if has_motion_word {
            let Some(u) = units else {
                out.errors.push(ParseError {
                    line: line_no,
                    reason: "motion before explicit units (G20/G21)".into(),
                });
                break;
            };
            let Some(dm) = dist_mode else {
                out.errors.push(ParseError {
                    line: line_no,
                    reason: "motion before explicit distance mode (G90/G91)".into(),
                });
                break;
            };
            if !plane_xy {
                out.errors.push(ParseError {
                    line: line_no,
                    reason: "motion before explicit XY plane (G17)".into(),
                });
                break;
            }
            if !comp_cancelled {
                out.errors.push(ParseError {
                    line: line_no,
                    reason: "motion before explicit G40 cutter compensation cancel".into(),
                });
                break;
            }
            let Some(cur_wcs) = wcs.as_ref() else {
                out.errors.push(ParseError {
                    line: line_no,
                    reason: "motion before explicit work offset (G54-G59)".into(),
                });
                break;
            };
            let Some(mode) = motion_mode else {
                out.errors.push(ParseError {
                    line: line_no,
                    reason: "axis coordinates without active motion mode (G0/G1/G2/G3)".into(),
                });
                break;
            };
            let Some(tool) = active_tool else {
                out.errors.push(ParseError {
                    line: line_no,
                    reason: "motion before active tool selection (T/M6)".into(),
                });
                break;
            };
            let resolve =
                |cur: Option<f64>, val: Option<&(f64, String)>| -> std::result::Result<f64, &'static str> {
                    match (cur, val, dm) {
                        (_, Some((v, _)), DistanceMode::Absolute) => Ok(u.to_mm(*v)),
                        (Some(c), Some((v, _)), DistanceMode::Incremental) => Ok(c + u.to_mm(*v)),
                        (Some(c), None, _) => Ok(c),
                        (None, _, _) => Err("ambiguous initial axis state before first position is defined"),
                    }
                };
            let resolve_exact = |cur: Option<&BigRat>, val: Option<&(f64, String)>| -> Option<BigRat> {
                match (cur, val, dm) {
                    (_, Some((_, raw)), DistanceMode::Absolute) => u.to_mm_exact(raw),
                    (Some(c), Some((_, raw)), DistanceMode::Incremental) => c.add(&u.to_mm_exact(raw)?),
                    (Some(c), None, _) => Some(c.clone()),
                    (None, _, _) => None,
                }
            };
            let next = match (
                resolve(pos[0], target_x.as_ref()),
                resolve(pos[1], target_y.as_ref()),
                resolve(pos[2], target_z.as_ref()),
            ) {
                (Ok(x), Ok(y), Ok(z)) => [x, y, z],
                (Err(r), _, _) | (_, Err(r), _) | (_, _, Err(r)) => {
                    out.errors.push(ParseError { line: line_no, reason: r.into() });
                    break;
                }
            };
            let next_exact = [
                resolve_exact(pos_exact[0].as_ref(), target_x.as_ref()),
                resolve_exact(pos_exact[1].as_ref(), target_y.as_ref()),
                resolve_exact(pos_exact[2].as_ref(), target_z.as_ref()),
            ];
            if pos[0].is_none() && !matches!(mode, MotionMode::Rapid) {
                out.errors.push(ParseError {
                    line: line_no,
                    reason: "first move must be explicit rapid positioning".into(),
                });
                break;
            }
            if (arc_i.is_some() || arc_j.is_some()) && matches!(mode, MotionMode::Rapid | MotionMode::Feed) {
                out.errors.push(ParseError { line: line_no, reason: "arc offsets on linear motion".into() });
                break;
            }
            let start = [pos[0].unwrap_or(next[0]), pos[1].unwrap_or(next[1]), pos[2].unwrap_or(next[2])];
            let start_ex_arr = match (
                pos_exact[0].as_ref().or(next_exact[0].as_ref()),
                pos_exact[1].as_ref().or(next_exact[1].as_ref()),
                pos_exact[2].as_ref().or(next_exact[2].as_ref()),
            ) {
                (Some(x), Some(y), Some(z)) => Some([x.clone(), y.clone(), z.clone()]),
                _ => None,
            };
            let next_ex_arr = match (&next_exact[0], &next_exact[1], &next_exact[2]) {
                (Some(x), Some(y), Some(z)) => Some([x.clone(), y.clone(), z.clone()]),
                _ => None,
            };
            let feed_mm = match mode {
                MotionMode::Rapid => 0.0,
                MotionMode::Feed | MotionMode::ArcCW | MotionMode::ArcCCW => {
                    if !feed_per_min {
                        out.errors.push(ParseError {
                            line: line_no,
                            reason: "cutting move before explicit G94 feed mode".into(),
                        });
                        break;
                    }
                    let Some(f_raw) = feed_rate_raw else {
                        out.errors.push(ParseError {
                            line: line_no,
                            reason: "cutting move without positive F feed rate".into(),
                        });
                        break;
                    };
                    if !spindle_on || spindle_rpm <= 0.0 {
                        out.errors.push(ParseError {
                            line: line_no,
                            reason: "cutting move without active spindle (M3/M4 and positive S)".into(),
                        });
                        break;
                    }
                    let f_mm = u.to_mm(f_raw);
                    if f_mm > out.max_feed_mm_min {
                        out.max_feed_mm_min = f_mm;
                    }
                    f_mm
                }
            };
            match mode {
                MotionMode::Rapid => {
                    if out.segments.len() >= MAX_SEGMENTS {
                        out.errors.push(ParseError {
                            line: line_no,
                            reason: "expanded motion exceeds segment bound".into(),
                        });
                        break;
                    }
                    out.rapid_moves += 1;
                    out.segments.push(Segment {
                        line: line_no,
                        kind: MoveKind::Rapid,
                        start_mm: start,
                        end_mm: next,
                        arc: None,
                        feed_mm_min: 0.0,
                        spindle_rpm,
                        tool,
                        work_offset: cur_wcs.clone(),
                        start_exact: start_ex_arr,
                        end_exact: next_ex_arr,
                        arc_ij_exact: None,
                    });
                }
                MotionMode::Feed => {
                    if out.segments.len() >= MAX_SEGMENTS {
                        out.errors.push(ParseError {
                            line: line_no,
                            reason: "expanded motion exceeds segment bound".into(),
                        });
                        break;
                    }
                    out.feed_moves += 1;
                    out.segments.push(Segment {
                        line: line_no,
                        kind: MoveKind::Feed,
                        start_mm: start,
                        end_mm: next,
                        arc: None,
                        feed_mm_min: feed_mm,
                        spindle_rpm,
                        tool,
                        work_offset: cur_wcs.clone(),
                        start_exact: start_ex_arr,
                        end_exact: next_ex_arr,
                        arc_ij_exact: None,
                    });
                }
                MotionMode::ArcCW | MotionMode::ArcCCW => {
                    if pos[0].is_none() || pos[1].is_none() || pos[2].is_none() {
                        out.errors.push(ParseError {
                            line: line_no,
                            reason: "arc move from undefined initial position".into(),
                        });
                        break;
                    }
                    let i_mm = u.to_mm(arc_i.as_ref().map_or(0.0, |v| v.0));
                    let j_mm = u.to_mm(arc_j.as_ref().map_or(0.0, |v| v.0));
                    let i_exact = match &arc_i {
                        Some((_, raw)) => u.to_mm_exact(raw),
                        None => Some(BigRat::zero()),
                    };
                    let j_exact = match &arc_j {
                        Some((_, raw)) => u.to_mm_exact(raw),
                        None => Some(BigRat::zero()),
                    };
                    let arc_ij_exact = match (i_exact, j_exact) {
                        (Some(ie), Some(je)) => Some([ie, je]),
                        _ => None,
                    };
                    let cx = start[0] + i_mm;
                    let cy = start[1] + j_mm;
                    // Compute start/end vectors relative to center without large-coordinate cancellation.
                    let sx = -i_mm;
                    let sy = -j_mm;
                    let ex = (next[0] - start[0]) - i_mm;
                    let ey = (next[1] - start[1]) - j_mm;
                    let r1 = cr_hypot(sx, sy);
                    let r2 = cr_hypot(ex, ey);
                    let mismatch = (r1 - r2).abs();
                    if r1 < 1e-4 || r2 < 1e-4 || mismatch > 0.05 {
                        out.errors.push(ParseError {
                            line: line_no,
                            reason: "invalid arc radius or center offset (I/J)".into(),
                        });
                        break;
                    }
                    let ccw = matches!(mode, MotionMode::ArcCCW);
                    let a0 = cr_atan2(sy, sx);
                    let sweep_mag = if start[0] == next[0] && start[1] == next[1] {
                        TAU
                    } else {
                        let a1 = cr_atan2(ey, ex);
                        let mut s = if ccw { a1 - a0 } else { a0 - a1 };
                        while s <= 0.0 {
                            s += TAU;
                        }
                        s
                    };
                    let signed_sweep = if ccw { sweep_mag } else { -sweep_mag };
                    let arc = ArcGeometry {
                        center_xy_mm: [cx, cy],
                        start_offset_xy_mm: [i_mm, j_mm],
                        radius_start_mm: r1,
                        radius_end_mm: r2,
                        radius_mm: r1,
                        radius_mismatch_mm: mismatch,
                        start_angle_rad: a0,
                        sweep_rad: signed_sweep,
                        z0_mm: start[2],
                        z1_mm: next[2],
                    };
                    let arc_len = arc.helical_length_mm();
                    if !arc_len.is_finite() || arc_len > MAX_SEGMENT_LENGTH_MM || out.segments.len() >= MAX_SEGMENTS {
                        out.errors.push(ParseError {
                            line: line_no,
                            reason: "expanded arc exceeds segment bound".into(),
                        });
                        break;
                    }
                    out.arc_moves += 1;
                    out.segments.push(Segment {
                        line: line_no,
                        kind: MoveKind::Arc,
                        start_mm: start,
                        end_mm: next,
                        arc: Some(arc),
                        feed_mm_min: feed_mm,
                        spindle_rpm,
                        tool,
                        work_offset: cur_wcs.clone(),
                        start_exact: start_ex_arr,
                        end_exact: next_ex_arr,
                        arc_ij_exact,
                    });
                }
            }
            pos = [Some(next[0]), Some(next[1]), Some(next[2])];
            pos_exact = next_exact;
        }
        if block_end {
            ended = true;
            out.program_end_line = Some(line_no);
            out.final_z_mm = pos[2];
        }
    }

    out.units = units.map(|u| u.as_str().to_owned());
    out.work_offset = wcs;
    out.tools_used = tools_seen.into_iter().collect();
    if out.errors.is_empty() && out.program_end_line.is_none() {
        out.errors.push(ParseError {
            line: out.total_lines.max(1),
            reason: "program missing explicit end code (M2 or M30)".into(),
        });
    }
    if out.errors.is_empty() && out.segments.is_empty() {
        out.errors.push(ParseError {
            line: out.total_lines.max(1),
            reason: "program contains no executable motion".into(),
        });
    }
    out
}

fn transform_point_iv(m: &[f64; 16], p: [f64; 3]) -> [Iv; 3] {
    std::array::from_fn(|i| {
        Iv::point(m[4 * i])
            .mul(Iv::point(p[0]))
            .add(Iv::point(m[4 * i + 1]).mul(Iv::point(p[1])))
            .add(Iv::point(m[4 * i + 2]).mul(Iv::point(p[2])))
            .add(Iv::point(m[4 * i + 3]))
    })
}

fn transform_point(m: &[f64; 16], p: [f64; 3]) -> [f64; 3] {
    [
        m[0] * p[0] + m[1] * p[1] + m[2] * p[2] + m[3],
        m[4] * p[0] + m[5] * p[1] + m[6] * p[2] + m[7],
        m[8] * p[0] + m[9] * p[1] + m[10] * p[2] + m[11],
    ]
}

fn transform_bounds(m: &[f64; 16], b: &BoundsMm) -> BoundsMm {
    let mut lo = [f64::INFINITY; 3];
    let mut hi = [f64::NEG_INFINITY; 3];
    for ix in [b.min[0], b.max[0]] {
        for iy in [b.min[1], b.max[1]] {
            for iz in [b.min[2], b.max[2]] {
                let p = transform_point(m, [ix, iy, iz]);
                for k in 0..3 {
                    lo[k] = lo[k].min(p[k]);
                    hi[k] = hi[k].max(p[k]);
                }
            }
        }
    }
    BoundsMm { min: lo, max: hi }
}

fn rigid_orthogonality_residual(m: &[f64; 16]) -> f64 {
    let r = [[m[0], m[1], m[2]], [m[4], m[5], m[6]], [m[8], m[9], m[10]]];
    let mut max_err = 0.0f64;
    for i in 0..3 {
        for j in 0..3 {
            let dot = r[0][i] * r[0][j] + r[1][i] * r[1][j] + r[2][i] * r[2][j];
            let target = if i == j { 1.0 } else { 0.0 };
            max_err = max_err.max((dot - target).abs());
        }
    }
    max_err
}

fn segment_length(seg: &Segment) -> f64 {
    if let Some(arc) = &seg.arc {
        arc.helical_length_mm()
    } else {
        cr_hypot(
            cr_hypot(seg.end_mm[0] - seg.start_mm[0], seg.end_mm[1] - seg.start_mm[1]),
            seg.end_mm[2] - seg.start_mm[2],
        )
    }
}

fn tool_runs(seq: impl Iterator<Item = u32>) -> Vec<(u32, usize)> {
    let mut runs: Vec<(u32, usize)> = Vec::new();
    for t in seq {
        if let Some(last) = runs.last_mut()
            && last.0 == t
        {
            last.1 += 1;
        } else {
            runs.push((t, 1));
        }
    }
    runs
}

/// Allow consecutive setup steps that share one active tool to omit redundant M6 calls,
/// while still rejecting wrong order, missing tool runs, or extra M6 beyond the step count.
fn tool_changes_match_steps(changes: &[(u32, u32, Option<f64>)], step_tools: &[u32]) -> bool {
    let prog_runs = tool_runs(changes.iter().map(|x| x.1));
    let step_runs = tool_runs(step_tools.iter().copied());
    prog_runs.len() == step_runs.len()
        && prog_runs
            .iter()
            .zip(&step_runs)
            .all(|(&(pt, pc), &(st, sc))| pt == st && pc >= 1 && pc <= sc)
}

fn round_nm(v: f64) -> f64 {
    (v * 1e6).round() / 1e6
}

pub struct VerificationOutput {
    pub findings: VerifyFindings,
    pub coverage: VerifyCoverage,
    pub motion: VerifyMotion,
}

/// Independently parse and geometrically sweep a posted NC program against the
/// frozen setup context (`PARSE` + `SWEEP`). Negative findings produce an `Ok`
/// structured verification report with a blocking (`Fail` or `Unknown`) verdict.
pub fn run_verification(
    program_bytes: &[u8],
    context_bytes: &[u8],
    reference_bytes: Option<&[u8]>,
    pins: &VerifyPins,
) -> Result<VerificationOutput> {
    let ctx = VerifyContext::parse(context_bytes)?;
    let exact_ctx = parse_exact_context(context_bytes);
    let reference = reference_bytes.map(VerifyReference::parse).transpose()?;
    let prog_sha = sha256(program_bytes);
    let ctx_sha = sha256(context_bytes);
    let ref_sha = reference_bytes.map(sha256);

    let mut parsed = parse_program(program_bytes);
    // The profile starts at machine home. Invert the rigid setup transform
    // to include the entire approach in the travel and clearance checks.
    let mut first_seg_extra_unc = 0.0f64;
    if let (Some(first), Some(home)) = (parsed.segments.first_mut(), ctx.machine.home_position_mm) {
        let m = &ctx.wcs.setup_to_machine;
        first.start_mm =
            std::array::from_fn(|i| (0..3).map(|j| m[4 * j + i] * (home[j] - m[4 * j + 3])).sum());
        first.start_exact = exact_ctx.setup_home.clone();
        if first.start_exact.is_none() {
            let ortho_err = rigid_orthogonality_residual(m);
            let dist = cr_hypot(cr_hypot(home[0] - m[3], home[1] - m[7]), home[2] - m[11]);
            first_seg_extra_unc = ortho_err * dist + 16.0 * f64::EPSILON * dist.max(1.0);
        }
    }
    let mut work = 0usize;
    for seg in &parsed.segments {
        let length = segment_length(seg);
        if !length.is_finite() || length > MAX_SEGMENT_LENGTH_MM {
            return Err("resource_limit");
        }
        work = work.saturating_add(
            ((length / 0.5).ceil() as usize + 2).saturating_mul(ctx.fixtures.len() + 3),
        );
        if work > MAX_WORK_UNITS {
            return Err("resource_limit");
        }
    }
    let required_set: BTreeSet<&str> = ctx.required_checks.iter().map(String::as_str).collect();
    let is_req = |id: &str| required_set.contains(id);

    let mut checks: Vec<VerifyCheckResult> = Vec::new();
    let mut evaluated: Vec<String> = Vec::new();
    let mut unavailable: Vec<String> = Vec::new();
    let mut missing_limits: Vec<String> = Vec::new();

    // 1. syntax_state
    let mut syntax_ok = true;
    let syntax_check = if ctx.dialect != DIALECT {
        syntax_ok = false;
        VerifyCheckResult {
            id: "syntax_state".into(),
            status: VerifyVerdict::Unknown,
            required: is_req("syntax_state"),
            line_start: Some(1),
            line_end: Some(parsed.total_lines.max(1)),
            measured: None,
            limit: None,
            units: None,
            reason: format!("dialect '{}' is not supported by {INTERPRETER_TAG}", ctx.dialect),
        }
    } else if let Some(err) = parsed.errors.first() {
        syntax_ok = false;
        VerifyCheckResult {
            id: "syntax_state".into(),
            status: VerifyVerdict::Fail,
            required: is_req("syntax_state"),
            line_start: Some(err.line),
            line_end: Some(err.line),
            measured: None,
            limit: None,
            units: None,
            reason: err.reason.clone(),
        }
    } else if parsed.units.as_deref() != Some(ctx.units.as_str()) {
        syntax_ok = false;
        VerifyCheckResult {
            id: "syntax_state".into(),
            status: VerifyVerdict::Fail,
            required: is_req("syntax_state"),
            line_start: Some(1),
            line_end: Some(parsed.total_lines.max(1)),
            measured: None,
            limit: None,
            units: Some(ctx.units.clone()),
            reason: format!(
                "program units '{}' do not match setup units '{}'",
                parsed.units.as_deref().unwrap_or("unspecified"),
                ctx.units
            ),
        }
    } else if parsed.work_offset.as_deref() != Some(ctx.wcs.code.as_str()) {
        syntax_ok = false;
        VerifyCheckResult {
            id: "syntax_state".into(),
            status: VerifyVerdict::Fail,
            required: is_req("syntax_state"),
            line_start: Some(1),
            line_end: Some(parsed.total_lines.max(1)),
            measured: None,
            limit: None,
            units: None,
            reason: format!(
                "program work offset '{}' does not match setup WCS '{}'",
                parsed.work_offset.as_deref().unwrap_or("unspecified"),
                ctx.wcs.code
            ),
        }
    } else {
        VerifyCheckResult {
            id: "syntax_state".into(),
            status: VerifyVerdict::Pass,
            required: is_req("syntax_state"),
            line_start: Some(1),
            line_end: Some(parsed.total_lines.max(1)),
            measured: None,
            limit: None,
            units: None,
            reason: format!("all blocks parsed in {DIALECT} with explicit modal state"),
        }
    };
    evaluated.push("syntax_state".into());
    checks.push(syntax_check);

    // 2. motion_limits (analytic arc stationary points + certified machine-coordinate bounds)
    if ctx.machine.travel_min_mm.is_none() {
        missing_limits.push("machine.travelMinMm".into());
    }
    if ctx.machine.travel_max_mm.is_none() {
        missing_limits.push("machine.travelMaxMm".into());
    }
    if ctx.machine.max_feed_mm_min.is_none() {
        missing_limits.push("machine.maxFeedMmMin".into());
    }
    if ctx.machine.max_spindle_rpm.is_none() {
        missing_limits.push("machine.maxSpindleRpm".into());
    }
    if ctx.machine.home_position_mm.is_none() {
        missing_limits.push("machine.homePositionMm".into());
    }
    let motion_check = if !missing_limits.is_empty() {
        VerifyCheckResult {
            id: "motion_limits".into(),
            status: VerifyVerdict::Unknown,
            required: is_req("motion_limits"),
            line_start: None,
            line_end: None,
            measured: None,
            limit: None,
            units: None,
            reason: format!("missing required machine limits: {}", missing_limits.join(", ")),
        }
    } else if !syntax_ok {
        VerifyCheckResult {
            id: "motion_limits".into(),
            status: VerifyVerdict::Unknown,
            required: is_req("motion_limits"),
            line_start: None,
            line_end: None,
            measured: None,
            limit: None,
            units: None,
            reason: "cannot complete motion limits check after syntax_state failure".into(),
        }
    } else {
        let t_min = ctx.machine.travel_min_mm.unwrap();
        let t_max = ctx.machine.travel_max_mm.unwrap();
        let max_feed = ctx.machine.max_feed_mm_min.unwrap();
        let max_rpm = ctx.machine.max_spindle_rpm.unwrap();
        let home = ctx.machine.home_position_mm.unwrap();
        let mut fail: Option<(u32, f64, f64, &'static str, String)> = None;
        let mut unknown: Option<(u32, f64, f64, String)> = None;
        let mut first_line = u32::MAX;
        let mut last_line = 0u32;

        // Check home position directly in machine space (avoids round-trip error on rotated frames).
        for (axis, name) in [(0, "X"), (1, "Y"), (2, "Z")] {
            let line = parsed.segments.first().map_or(1, |s| s.line);
            if home[axis] < t_min[axis] {
                fail = Some((
                    line,
                    home[axis],
                    t_min[axis],
                    "mm",
                    format!("machine home {name}={:.6} mm below travel min {:.6} mm", home[axis], t_min[axis]),
                ));
                break;
            }
            if home[axis] > t_max[axis] {
                fail = Some((
                    line,
                    home[axis],
                    t_max[axis],
                    "mm",
                    format!("machine home {name}={:.6} mm exceeds travel max {:.6} mm", home[axis], t_max[axis]),
                ));
                break;
            }
        }

        if fail.is_none() {
            for (seg_idx, seg) in parsed.segments.iter().enumerate() {
                first_line = first_line.min(seg.line);
                last_line = last_line.max(seg.line);
                if seg.feed_mm_min > max_feed + 1e-6 {
                    fail = Some((
                        seg.line,
                        seg.feed_mm_min,
                        max_feed,
                        "mm/min",
                        format!("feed rate {:.1} exceeds machine max {:.1} mm/min", seg.feed_mm_min, max_feed),
                    ));
                    break;
                }
                if seg.spindle_rpm > max_rpm + 1e-6 {
                    fail = Some((
                        seg.line,
                        seg.spindle_rpm,
                        max_rpm,
                        "rpm",
                        format!("spindle speed {:.0} exceeds machine max {:.0} rpm", seg.spindle_rpm, max_rpm),
                    ));
                    break;
                }
                if let Some(arc) = &seg.arc {
                    for (axis, name) in [(0, "X"), (1, "Y"), (2, "Z")] {
                        let mut ext = arc_machine_axis_bounds(
                            arc,
                            seg.start_mm,
                            seg.end_mm,
                            &ctx.wcs.setup_to_machine,
                            axis,
                        );
                        // Exact rational Stage 2 tie-breaker for full-turn planar circles (`beyond_circle`).
                        let planar_axis = ctx.wcs.setup_to_machine[4 * axis + 2] * (arc.z1_mm - arc.z0_mm) == 0.0;
                        let near_min = ext.min_mm.lo <= t_min[axis] + 1e-9 && ext.min_mm.hi >= t_min[axis] - 1e-9;
                        let near_max = ext.max_mm.lo <= t_max[axis] + 1e-9 && ext.max_mm.hi >= t_max[axis] - 1e-9;
                        if arc.is_full_turn()
                            && planar_axis
                            && arc.radius_mismatch_mm == 0.0
                            && (near_min || near_max)
                            && let (Some(st), Some(ij), Some(mm), Some(tmin_r), Some(tmax_r)) = (
                                seg.start_exact.as_ref(),
                                seg.arc_ij_exact.as_ref(),
                                exact_ctx.setup_to_machine.as_ref(),
                                exact_ctx.travel_min.as_ref(),
                                exact_ctx.travel_max.as_ref(),
                            )
                            && let Some((below_min, exceeds_max)) =
                                exact_full_circle_beyond(st, ij, mm, axis, &tmin_r[axis], &tmax_r[axis])
                        {
                            if near_min {
                                if below_min {
                                    ext.min_mm.hi = ext.min_mm.hi.min(t_min[axis].next_down());
                                    ext.min_mm.lo = ext.min_mm.lo.min(ext.min_mm.hi);
                                } else {
                                    ext.min_mm.lo = ext.min_mm.lo.max(t_min[axis]);
                                    ext.min_mm.hi = ext.min_mm.hi.max(ext.min_mm.lo);
                                }
                            }
                            if near_max {
                                if exceeds_max {
                                    ext.max_mm.lo = ext.max_mm.lo.max(t_max[axis].next_up());
                                    ext.max_mm.hi = ext.max_mm.hi.max(ext.max_mm.lo);
                                } else {
                                    ext.max_mm.hi = ext.max_mm.hi.min(t_max[axis]);
                                    ext.max_mm.lo = ext.max_mm.lo.min(ext.max_mm.hi);
                                }
                            }
                        }
                        if ext.min_mm.hi < t_min[axis] {
                            let m = ext.min_mm.hi;
                            fail = Some((
                                seg.line,
                                m,
                                t_min[axis],
                                "mm",
                                format!(
                                    "arc machine {name}={m:.6} mm (bound [{:.6},{:.6}]) below travel min {:.6} mm at u={:.6}",
                                    ext.min_mm.lo, ext.min_mm.hi, t_min[axis], ext.t_at_min
                                ),
                            ));
                            break;
                        }
                        if ext.max_mm.lo > t_max[axis] {
                            let m = ext.max_mm.lo;
                            fail = Some((
                                seg.line,
                                m,
                                t_max[axis],
                                "mm",
                                format!(
                                    "arc machine {name}={m:.6} mm (bound [{:.6},{:.6}]) exceeds travel max {:.6} mm at u={:.6}",
                                    ext.max_mm.lo, ext.max_mm.hi, t_max[axis], ext.t_at_max
                                ),
                            ));
                            break;
                        }
                        if ext.min_mm.lo < t_min[axis] && unknown.is_none() {
                            unknown = Some((
                                seg.line,
                                ext.min_mm.lo,
                                t_min[axis],
                                format!(
                                    "unresolved arc machine {name} min bound [{:.6},{:.6}] mm straddles travel min {:.6} mm",
                                    ext.min_mm.lo, ext.min_mm.hi, t_min[axis]
                                ),
                            ));
                        }
                        if ext.max_mm.hi > t_max[axis] && unknown.is_none() {
                            unknown = Some((
                                seg.line,
                                ext.max_mm.hi,
                                t_max[axis],
                                format!(
                                    "unresolved arc machine {name} max bound [{:.6},{:.6}] mm straddles travel max {:.6} mm",
                                    ext.max_mm.lo, ext.max_mm.hi, t_max[axis]
                                ),
                            ));
                        }
                    }
                } else {
                    // For seg_idx == 0, start is machine home (already verified directly above).
                    let point_pairs: Vec<([f64; 3], Option<&[BigRat; 3]>)> = if seg_idx == 0 {
                        vec![(seg.end_mm, seg.end_exact.as_ref())]
                    } else {
                        vec![
                            (seg.start_mm, seg.start_exact.as_ref()),
                            (seg.end_mm, seg.end_exact.as_ref()),
                        ]
                    };
                    for (p, p_exact) in point_pairs {
                        let mut mp = transform_point_iv(&ctx.wcs.setup_to_machine, p);
                        for (axis, name) in [(0, "X"), (1, "Y"), (2, "Z")] {
                            let near_min = mp[axis].lo <= t_min[axis] + 1e-9 && mp[axis].hi >= t_min[axis] - 1e-9;
                            let near_max = mp[axis].lo <= t_max[axis] + 1e-9 && mp[axis].hi >= t_max[axis] - 1e-9;
                            if (near_min || near_max)
                                && let (Some(pe), Some(mm), Some(tmin_r), Some(tmax_r)) = (
                                    p_exact,
                                    exact_ctx.setup_to_machine.as_ref(),
                                    exact_ctx.travel_min.as_ref(),
                                    exact_ctx.travel_max.as_ref(),
                                )
                                && let Some(mp_ex) = exact_transform_point(mm, pe)
                            {
                                if near_min && let Some(below) = mp_ex[axis].try_lt(&tmin_r[axis]) {
                                    if below {
                                        mp[axis].hi = mp[axis].hi.min(t_min[axis].next_down());
                                        mp[axis].lo = mp[axis].lo.min(mp[axis].hi);
                                    } else {
                                        mp[axis].lo = mp[axis].lo.max(t_min[axis]);
                                        mp[axis].hi = mp[axis].hi.max(mp[axis].lo);
                                    }
                                }
                                if near_max && let Some(above) = mp_ex[axis].try_gt(&tmax_r[axis]) {
                                    if above {
                                        mp[axis].lo = mp[axis].lo.max(t_max[axis].next_up());
                                        mp[axis].hi = mp[axis].hi.max(mp[axis].lo);
                                    } else {
                                        mp[axis].hi = mp[axis].hi.min(t_max[axis]);
                                        mp[axis].lo = mp[axis].lo.min(mp[axis].hi);
                                    }
                                }
                            }
                            if mp[axis].hi < t_min[axis] {
                                fail = Some((
                                    seg.line,
                                    mp[axis].hi,
                                    t_min[axis],
                                    "mm",
                                    format!(
                                        "machine {name}={:.6} mm below travel min {:.6} mm",
                                        mp[axis].hi, t_min[axis]
                                    ),
                                ));
                                break;
                            }
                            if mp[axis].lo > t_max[axis] {
                                fail = Some((
                                    seg.line,
                                    mp[axis].lo,
                                    t_max[axis],
                                    "mm",
                                    format!(
                                        "machine {name}={:.6} mm exceeds travel max {:.6} mm",
                                        mp[axis].lo, t_max[axis]
                                    ),
                                ));
                                break;
                            }
                            if (mp[axis].lo < t_min[axis] || mp[axis].hi > t_max[axis]) && unknown.is_none() {
                                unknown = Some((
                                    seg.line,
                                    0.5 * (mp[axis].lo + mp[axis].hi),
                                    if mp[axis].lo < t_min[axis] { t_min[axis] } else { t_max[axis] },
                                    format!(
                                        "unresolved machine {name} bound [{:.6},{:.6}] mm straddles travel [{:.6},{:.6}] mm",
                                        mp[axis].lo, mp[axis].hi, t_min[axis], t_max[axis]
                                    ),
                                ));
                            }
                        }
                        if fail.is_some() {
                            break;
                        }
                    }
                }
                if fail.is_some() {
                    break;
                }
            }
        }
        if fail.is_none() && parsed.max_spindle_rpm > max_rpm {
            fail = Some((
                parsed.spindle_line,
                parsed.max_spindle_rpm,
                max_rpm,
                "rpm",
                "spindle command exceeds machine limit".into(),
            ));
        }
        if fail.is_none() && parsed.max_feed_mm_min > max_feed {
            fail = Some((
                parsed.feed_line,
                parsed.max_feed_mm_min,
                max_feed,
                "mm/min",
                "feed command exceeds machine limit".into(),
            ));
        }
        if let Some((line, measured, limit, units, reason)) = fail {
            VerifyCheckResult {
                id: "motion_limits".into(),
                status: VerifyVerdict::Fail,
                required: is_req("motion_limits"),
                line_start: Some(line),
                line_end: Some(line),
                measured: Some(measured),
                limit: Some(limit),
                units: Some(units.into()),
                reason,
            }
        } else if let Some((line, measured, limit, reason)) = unknown {
            VerifyCheckResult {
                id: "motion_limits".into(),
                status: VerifyVerdict::Unknown,
                required: is_req("motion_limits"),
                line_start: Some(line),
                line_end: Some(line),
                measured: Some(measured),
                limit: Some(limit),
                units: Some("mm".into()),
                reason,
            }
        } else {
            VerifyCheckResult {
                id: "motion_limits".into(),
                status: VerifyVerdict::Pass,
                required: is_req("motion_limits"),
                line_start: Some(first_line),
                line_end: Some(last_line),
                measured: Some(parsed.max_feed_mm_min),
                limit: Some(max_feed),
                units: Some("mm/min".into()),
                reason: "all motions within machine travel, feed and spindle limits".into(),
            }
        }
    };
    evaluated.push("motion_limits".into());
    checks.push(motion_check);

    // 3. tool_identity (allows consecutive steps sharing one active tool without redundant M6)
    let tool_map: BTreeMap<u32, &ContextTool> = ctx.tools.iter().map(|t| (t.number, t)).collect();
    let step_tool_seq: Vec<u32> = ctx.steps.iter().map(|s| s.tool_number).collect();
    let step_tools: BTreeSet<u32> = step_tool_seq.iter().copied().collect();
    let mut bad_tool: Option<(u32, u32, String)> = None;
    for &(line, t, _) in &parsed.tool_changes {
        if !tool_map.contains_key(&t) {
            bad_tool = Some((line, t, format!("tool T{t} is not defined in setup tool library")));
            break;
        }
        if !step_tools.contains(&t) {
            bad_tool = Some((line, t, format!("tool T{t} is not authorized by any ordered setup step")));
            break;
        }
    }
    if bad_tool.is_none() && !tool_changes_match_steps(&parsed.tool_changes, &step_tool_seq) {
        bad_tool = Some((
            parsed.tool_changes.last().map_or(1, |x| x.0),
            0,
            "ordered tool changes disagree with setup steps".into(),
        ));
    }
    let tool_check = if let Some((line, t, ref reason)) = bad_tool {
        VerifyCheckResult {
            id: "tool_identity".into(),
            status: VerifyVerdict::Fail,
            required: is_req("tool_identity"),
            line_start: Some(line),
            line_end: Some(line),
            measured: Some(t as f64),
            limit: None,
            units: Some("tool".into()),
            reason: reason.clone(),
        }
    } else if !syntax_ok {
        VerifyCheckResult {
            id: "tool_identity".into(),
            status: VerifyVerdict::Unknown,
            required: is_req("tool_identity"),
            line_start: None,
            line_end: None,
            measured: None,
            limit: None,
            units: None,
            reason: "cannot confirm full tool list after syntax_state failure".into(),
        }
    } else if parsed.tools_used.is_empty() {
        VerifyCheckResult {
            id: "tool_identity".into(),
            status: VerifyVerdict::Fail,
            required: is_req("tool_identity"),
            line_start: Some(1),
            line_end: Some(parsed.total_lines.max(1)),
            measured: Some(0.0),
            limit: Some(1.0),
            units: Some("tool".into()),
            reason: "no tool selection found in program".into(),
        }
    } else {
        let first_t_line = parsed.tool_changes.first().map(|x| x.0).unwrap_or(1);
        let last_t_line = parsed.tool_changes.last().map(|x| x.0).unwrap_or(first_t_line);
        VerifyCheckResult {
            id: "tool_identity".into(),
            status: VerifyVerdict::Pass,
            required: is_req("tool_identity"),
            line_start: Some(first_t_line),
            line_end: Some(last_t_line),
            measured: Some(parsed.tools_used.len() as f64),
            limit: Some(step_tools.len() as f64),
            units: Some("tool".into()),
            reason: format!("all selected tools {:?} match setup tool library and steps", parsed.tools_used),
        }
    };
    evaluated.push("tool_identity".into());
    checks.push(tool_check);

    // 4. clearance (continuous linear swept-cylinder-vs-AABB + adaptive analytic arc bounds)
    let clearance_check = if !syntax_ok || bad_tool.is_some() {
        VerifyCheckResult {
            id: "clearance".into(),
            status: VerifyVerdict::Unknown,
            required: is_req("clearance"),
            line_start: None,
            line_end: None,
            measured: None,
            limit: Some(ctx.clearances.min_fixture_clearance_mm),
            units: Some("mm".into()),
            reason: "clearance check blocked by upstream syntax or tool failure".into(),
        }
    } else {
        let mut min_clr = f64::INFINITY;
        let mut fail: Option<(u32, f64, f64, String)> = None;
        let mut unknown: Option<(u32, f64, f64, String)> = None;
        let mut first_line = u32::MAX;
        let mut last_line = 0u32;

        // Check tool change retract Z (for subsequent tool changes after motion)
        for &(line, _, prev_z) in &parsed.tool_changes {
            if let Some(z) = prev_z
                && z + 1e-4 < ctx.clearances.safe_retract_z_mm
            {
                fail = Some((
                    line,
                    z,
                    ctx.clearances.safe_retract_z_mm,
                    format!(
                        "missing retract before tool change (Z={z:.3} mm < safeRetractZMm={:.3} mm)",
                        ctx.clearances.safe_retract_z_mm
                    ),
                ));
                break;
            }
        }

        if fail.is_none() {
            let zero_rat = BigRat::zero();
            for (seg_idx, seg) in parsed.segments.iter().enumerate() {
                first_line = first_line.min(seg.line);
                last_line = last_line.max(seg.line);
                let tool = tool_map[&seg.tool];
                let exact_tool = exact_ctx.tools.get(&seg.tool);
                let extra_unc = if seg_idx == 0 { first_seg_extra_unc } else { 0.0 };
                let lateral = cr_hypot(seg.end_mm[0] - seg.start_mm[0], seg.end_mm[1] - seg.start_mm[1]) > 1e-4;
                let descending = seg.end_mm[2] < seg.start_mm[2] - 1e-4;

                let shaft_cyl = CylinderSpec {
                    radius: tool.diameter_mm * 0.5,
                    z_off_lo: 0.0,
                    z_off_hi: tool.stickout_mm,
                    component: ToolComponent::CuttingFlute,
                    flute_length_for_label: Some(tool.flute_length_mm),
                };
                let shank_cyl = CylinderSpec {
                    radius: tool.diameter_mm * 0.5,
                    z_off_lo: tool.flute_length_mm,
                    z_off_hi: tool.stickout_mm,
                    component: ToolComponent::NonCuttingShank,
                    flute_length_for_label: None,
                };
                let holder_cyl = CylinderSpec {
                    radius: tool.holder_diameter_mm * 0.5,
                    z_off_lo: tool.stickout_mm,
                    z_off_hi: tool.stickout_mm + tool.holder_length_mm,
                    component: ToolComponent::Holder,
                    flute_length_for_label: None,
                };

                // Helper to evaluate one cylinder against one box for either linear or arc segment.
                let eval_cyl_box = |cyl: CylinderSpec,
                                    box_b: &BoundsMm,
                                    ex_box: Option<&ExactBounds>,
                                    ex_r: Option<&BigRat>,
                                    ex_zlo: Option<&BigRat>,
                                    ex_zhi: Option<&BigRat>,
                                    min_req: f64,
                                    ex_lim: Option<&BigRat>|
                 -> LinearSweepReport {
                    if let Some(arc) = &seg.arc {
                        arc_cylinder_box_clearance(
                            arc,
                            seg.start_mm,
                            seg.end_mm,
                            cyl,
                            box_b,
                            min_req,
                            false,
                        )
                    } else {
                        let ex_args = match (
                            seg.start_exact.as_ref(),
                            seg.end_exact.as_ref(),
                            ex_box,
                            ex_r,
                            ex_zlo,
                            ex_zhi,
                            ex_lim,
                        ) {
                            (
                                Some(ea),
                                Some(eb),
                                Some(ebox),
                                Some(er),
                                Some(ezlo),
                                Some(ezhi),
                                Some(elim),
                            ) if extra_unc == 0.0 => Some(ExactLinearArgs {
                                a: ea,
                                b: eb,
                                box_b: ebox,
                                radius: er,
                                z_off_lo: ezlo,
                                z_off_hi: ezhi,
                                limit: elim,
                            }),
                            _ => None,
                        };
                        swept_cylinder_box_clearance_internal(
                            seg.start_mm,
                            seg.end_mm,
                            cyl,
                            box_b,
                            min_req,
                            false,
                            extra_unc,
                            ex_args,
                        )
                    }
                };

                // 4a. Non-cutting shank & holder vs uncut stock (strict non-contact: clearance > 0).
                let holder_top_exact = exact_tool.and_then(|t| t.stickout.add(&t.holder_length));
                if tool.stickout_mm > tool.flute_length_mm {
                    let rep = eval_cyl_box(
                        shank_cyl,
                        &ctx.stock.bounds_mm,
                        exact_ctx.stock.as_ref(),
                        exact_tool.map(|t| &t.radius),
                        exact_tool.map(|t| &t.flute_length),
                        exact_tool.map(|t| &t.stickout),
                        0.0,
                        Some(&zero_rat),
                    );
                    match rep.verdict {
                        BoundVerdict::Violated => {
                            let w = rep.witness.unwrap();
                            fail = Some((
                                seg.line,
                                rep.interval_mm.hi,
                                0.0,
                                format!(
                                    "non-cutting shank contacts stock at t={:.6} tip=({:.4},{:.4},{:.4}) clr=[{:.6},{:.6}] mm",
                                    w.t,
                                    w.tip_setup_mm[0],
                                    w.tip_setup_mm[1],
                                    w.tip_setup_mm[2],
                                    rep.interval_mm.lo,
                                    rep.interval_mm.hi
                                ),
                            ));
                            break;
                        }
                        BoundVerdict::Unknown if unknown.is_none() => {
                            unknown = Some((
                                seg.line,
                                rep.interval_mm.lo,
                                0.0,
                                format!(
                                    "unresolved non-cutting shank clearance to stock clr=[{:.6},{:.6}] mm straddles 0.000000 mm",
                                    rep.interval_mm.lo, rep.interval_mm.hi
                                ),
                            ));
                        }
                        _ => {}
                    }
                }
                {
                    let rep = eval_cyl_box(
                        holder_cyl,
                        &ctx.stock.bounds_mm,
                        exact_ctx.stock.as_ref(),
                        exact_tool.map(|t| &t.holder_radius),
                        exact_tool.map(|t| &t.stickout),
                        holder_top_exact.as_ref(),
                        0.0,
                        Some(&zero_rat),
                    );
                    match rep.verdict {
                        BoundVerdict::Violated => {
                            let w = rep.witness.unwrap();
                            fail = Some((
                                seg.line,
                                rep.interval_mm.hi,
                                0.0,
                                format!(
                                    "holder contacts stock at t={:.6} tip=({:.4},{:.4},{:.4}) clr=[{:.6},{:.6}] mm",
                                    w.t,
                                    w.tip_setup_mm[0],
                                    w.tip_setup_mm[1],
                                    w.tip_setup_mm[2],
                                    rep.interval_mm.lo,
                                    rep.interval_mm.hi
                                ),
                            ));
                            break;
                        }
                        BoundVerdict::Unknown if unknown.is_none() => {
                            unknown = Some((
                                seg.line,
                                rep.interval_mm.lo,
                                0.0,
                                format!(
                                    "unresolved holder clearance to stock clr=[{:.6},{:.6}] mm straddles 0.000000 mm",
                                    rep.interval_mm.lo, rep.interval_mm.hi
                                ),
                            ));
                        }
                        _ => {}
                    }
                }

                // 4b. Fixture clearance for tool shaft and holder.
                let min_fix = ctx.clearances.min_fixture_clearance_mm;
                for fix in &ctx.fixtures {
                    let ex_fix = exact_ctx.fixtures.get(&fix.id);
                    let rep_shaft = eval_cyl_box(
                        shaft_cyl,
                        &fix.bounds_mm,
                        ex_fix,
                        exact_tool.map(|t| &t.radius),
                        Some(&zero_rat),
                        exact_tool.map(|t| &t.stickout),
                        min_fix,
                        exact_ctx.min_fixture_clearance.as_ref(),
                    );
                    let rep_holder = eval_cyl_box(
                        holder_cyl,
                        &fix.bounds_mm,
                        ex_fix,
                        exact_tool.map(|t| &t.holder_radius),
                        exact_tool.map(|t| &t.stickout),
                        holder_top_exact.as_ref(),
                        min_fix,
                        exact_ctx.min_fixture_clearance.as_ref(),
                    );
                    min_clr = min_clr.min(rep_shaft.interval_mm.lo).min(rep_holder.interval_mm.lo);
                    for rep in [rep_shaft, rep_holder] {
                        match rep.verdict {
                            BoundVerdict::Violated => {
                                let w = rep.witness.unwrap();
                                fail = Some((
                                    seg.line,
                                    rep.interval_mm.hi,
                                    min_fix,
                                    format!(
                                        "{} violates clearance to fixture '{}' at t={:.6} tip=({:.4},{:.4},{:.4}) clr=[{:.6},{:.6}] mm < {:.6} mm",
                                        w.component.as_str(),
                                        fix.id,
                                        w.t,
                                        w.tip_setup_mm[0],
                                        w.tip_setup_mm[1],
                                        w.tip_setup_mm[2],
                                        rep.interval_mm.lo,
                                        rep.interval_mm.hi,
                                        min_fix
                                    ),
                                ));
                                break;
                            }
                            BoundVerdict::Unknown if unknown.is_none() => {
                                unknown = Some((
                                    seg.line,
                                    rep.interval_mm.lo,
                                    min_fix,
                                    format!(
                                        "unresolved clearance to fixture '{}' clr=[{:.6},{:.6}] mm straddles {:.6} mm",
                                        fix.id, rep.interval_mm.lo, rep.interval_mm.hi, min_fix
                                    ),
                                ));
                            }
                            _ => {}
                        }
                    }
                    if fail.is_some() {
                        break;
                    }
                }
                if fail.is_some() {
                    break;
                }

                // 4c. Lateral rapid below safe retract height over stock/part (continuous).
                if seg.kind == MoveKind::Rapid && lateral {
                    let ex_lat = match (
                        seg.start_exact.as_ref(),
                        seg.end_exact.as_ref(),
                        exact_ctx.stock.as_ref(),
                        exact_tool.map(|t| &t.radius),
                        exact_ctx.safe_retract_z.as_ref(),
                    ) {
                        (Some(ea), Some(eb), Some(es), Some(er), Some(ez)) if extra_unc == 0.0 => {
                            Some((ea, eb, es, er, ez))
                        }
                        _ => None,
                    };
                    let rep = swept_lateral_rapid_over_stock(
                        seg.start_mm,
                        seg.end_mm,
                        tool.diameter_mm * 0.5,
                        &ctx.stock.bounds_mm,
                        ctx.clearances.safe_retract_z_mm,
                        extra_unc,
                        ex_lat,
                    );
                    match rep.verdict {
                        BoundVerdict::Violated => {
                            let w = rep.witness.unwrap();
                            fail = Some((
                                seg.line,
                                w.tip_setup_mm[2],
                                ctx.clearances.safe_retract_z_mm,
                                format!(
                                    "lateral rapid below safe retract Z ({:.6} mm < {:.6} mm) at t={:.6} tip=({:.4},{:.4},{:.4})",
                                    w.tip_setup_mm[2],
                                    ctx.clearances.safe_retract_z_mm,
                                    w.t,
                                    w.tip_setup_mm[0],
                                    w.tip_setup_mm[1],
                                    w.tip_setup_mm[2]
                                ),
                            ));
                            break;
                        }
                        BoundVerdict::Unknown if unknown.is_none() => {
                            unknown = Some((
                                seg.line,
                                seg.start_mm[2].min(seg.end_mm[2]),
                                ctx.clearances.safe_retract_z_mm,
                                format!(
                                    "unresolved lateral rapid retract clearance over stock pen=[{:.6},{:.6}] mm",
                                    rep.interval_mm.lo, rep.interval_mm.hi
                                ),
                            ));
                        }
                        _ => {}
                    }
                }

                // 4d. Rapid plunge into stock (continuous).
                if seg.kind == MoveKind::Rapid && descending && !ctx.clearances.rapid_plunge_allowed {
                    let rep = eval_cyl_box(
                        shaft_cyl,
                        &ctx.stock.bounds_mm,
                        exact_ctx.stock.as_ref(),
                        exact_tool.map(|t| &t.radius),
                        Some(&zero_rat),
                        exact_tool.map(|t| &t.stickout),
                        0.0,
                        Some(&zero_rat),
                    );
                    match rep.verdict {
                        BoundVerdict::Violated => {
                            let w = rep.witness.unwrap();
                            fail = Some((
                                seg.line,
                                w.tip_setup_mm[2],
                                ctx.stock.bounds_mm.max[2],
                                format!(
                                    "rapid plunge into stock at Z={:.6} mm (stock top {:.6} mm) at t={:.6}",
                                    w.tip_setup_mm[2], ctx.stock.bounds_mm.max[2], w.t
                                ),
                            ));
                            break;
                        }
                        BoundVerdict::Unknown if unknown.is_none() => {
                            unknown = Some((
                                seg.line,
                                rep.interval_mm.lo,
                                ctx.stock.bounds_mm.max[2],
                                format!(
                                    "unresolved rapid plunge clearance to stock clr=[{:.6},{:.6}] mm",
                                    rep.interval_mm.lo, rep.interval_mm.hi
                                ),
                            ));
                        }
                        _ => {}
                    }
                }
            }
        }

        // Check final retract at program end
        if fail.is_none()
            && let Some(fz) = parsed.final_z_mm
            && fz + 1e-4 < ctx.clearances.safe_retract_z_mm
        {
            fail = Some((
                parsed.program_end_line.unwrap_or(parsed.total_lines.max(1)),
                fz,
                ctx.clearances.safe_retract_z_mm,
                format!(
                    "missing final retract before program end (Z={fz:.3} mm < safeRetractZMm={:.3} mm)",
                    ctx.clearances.safe_retract_z_mm
                ),
            ));
        }

        if let Some((line, measured, limit, reason)) = fail {
            VerifyCheckResult {
                id: "clearance".into(),
                status: VerifyVerdict::Fail,
                required: is_req("clearance"),
                line_start: Some(line),
                line_end: Some(line),
                measured: Some(round_nm(measured)),
                limit: Some(limit),
                units: Some("mm".into()),
                reason,
            }
        } else if let Some((line, measured, limit, reason)) = unknown {
            VerifyCheckResult {
                id: "clearance".into(),
                status: VerifyVerdict::Unknown,
                required: is_req("clearance"),
                line_start: Some(line),
                line_end: Some(line),
                measured: Some(round_nm(measured)),
                limit: Some(limit),
                units: Some("mm".into()),
                reason,
            }
        } else {
            let measured = if min_clr.is_finite() { min_clr } else { ctx.clearances.safe_retract_z_mm };
            VerifyCheckResult {
                id: "clearance".into(),
                status: VerifyVerdict::Pass,
                required: is_req("clearance"),
                line_start: Some(first_line),
                line_end: Some(last_line),
                measured: Some(round_nm(measured)),
                limit: Some(ctx.clearances.min_fixture_clearance_mm),
                units: Some("mm".into()),
                reason: "tool and holder clear all fixtures and safe retract satisfied".into(),
            }
        }
    };
    evaluated.push("clearance".into());
    checks.push(clearance_check);

    // 5. material_gouge (continuous analytical linear swept-cylinder-vs-AABB against qualified box)
    let part_setup_bounds = transform_bounds(&ctx.wcs.model_to_setup, &ctx.part.bounds_mm);
    // v1 carries a STEP digest, not geometry. Only a measured, embedded
    // rectangular solid under an axis-aligned model transform and linear motion
    // can be verified from an AABB. Never generalize to arbitrary parts or arcs.
    let model = include_bytes!("../tests/fixtures/box.step");
    let qualified = ctx.part.step_sha256 == sha256(model)
        && ctx.part.step_bytes == model.len()
        && ctx.part.units == "mm"
        && ctx.part.bounds_mm.min == [0., 0., -20.]
        && ctx.part.bounds_mm.max == [100., 80., -2.]
        && is_axis_aligned_rotation_f64(&ctx.wcs.model_to_setup)
        && parsed.arc_moves == 0
        && ctx.machine.home_position_mm.is_some()
        && ctx.policy_revision == "3axis-external-v1"
        && (0..3).all(|i| {
            ctx.stock.bounds_mm.min[i] <= part_setup_bounds.min[i]
                && ctx.stock.bounds_mm.max[i] >= part_setup_bounds.max[i]
        });
    let gouge_check = if !syntax_ok || bad_tool.is_some() || !qualified {
        VerifyCheckResult {
            id: "material_gouge".into(),
            status: VerifyVerdict::Unknown,
            required: is_req("material_gouge"),
            line_start: None,
            line_end: None,
            measured: None,
            limit: Some(ctx.clearances.max_gouge_mm),
            units: Some("mm".into()),
            reason: "unqualified solid, stock, motion, setup or upstream failure".into(),
        }
    } else {
        let limit = ctx.clearances.max_gouge_mm;
        let zero_rat = BigRat::zero();
        let mut max_pen_hi = 0.0f64;
        let mut fail: Option<(u32, f64, String)> = None;
        let mut unknown: Option<(u32, f64, String)> = None;
        let mut first_line = u32::MAX;
        let mut last_line = 0u32;

        for (seg_idx, seg) in parsed.segments.iter().enumerate() {
            first_line = first_line.min(seg.line);
            last_line = last_line.max(seg.line);
            let tool = tool_map[&seg.tool];
            let exact_tool = exact_ctx.tools.get(&seg.tool);
            let extra_unc = if seg_idx == 0 { first_seg_extra_unc } else { 0.0 };
            let holder_top_exact = exact_tool.and_then(|t| t.stickout.add(&t.holder_length));

            let shaft_cyl = CylinderSpec {
                radius: tool.diameter_mm * 0.5,
                z_off_lo: 0.0,
                z_off_hi: tool.stickout_mm,
                component: ToolComponent::CuttingFlute,
                flute_length_for_label: Some(tool.flute_length_mm),
            };
            let holder_cyl = CylinderSpec {
                radius: tool.holder_diameter_mm * 0.5,
                z_off_lo: tool.stickout_mm,
                z_off_hi: tool.stickout_mm + tool.holder_length_mm,
                component: ToolComponent::Holder,
                flute_length_for_label: None,
            };

            let shaft_ex = match (
                seg.start_exact.as_ref(),
                seg.end_exact.as_ref(),
                exact_ctx.part_setup.as_ref(),
                exact_tool.map(|t| &t.radius),
                exact_tool.map(|t| &t.stickout),
                exact_ctx.max_gouge.as_ref(),
            ) {
                (Some(ea), Some(eb), Some(ep), Some(er), Some(ezhi), Some(elim)) if extra_unc == 0.0 => {
                    Some(ExactLinearArgs {
                        a: ea,
                        b: eb,
                        box_b: ep,
                        radius: er,
                        z_off_lo: &zero_rat,
                        z_off_hi: ezhi,
                        limit: elim,
                    })
                }
                _ => None,
            };
            let holder_ex = match (
                seg.start_exact.as_ref(),
                seg.end_exact.as_ref(),
                exact_ctx.part_setup.as_ref(),
                exact_tool.map(|t| &t.holder_radius),
                exact_tool.map(|t| &t.stickout),
                holder_top_exact.as_ref(),
                exact_ctx.max_gouge.as_ref(),
            ) {
                (Some(ea), Some(eb), Some(ep), Some(er), Some(ezlo), Some(ezhi), Some(elim))
                    if extra_unc == 0.0 =>
                {
                    Some(ExactLinearArgs {
                        a: ea,
                        b: eb,
                        box_b: ep,
                        radius: er,
                        z_off_lo: ezlo,
                        z_off_hi: ezhi,
                        limit: elim,
                    })
                }
                _ => None,
            };

            let rep_shaft = swept_cylinder_box_penetration_internal(
                seg.start_mm,
                seg.end_mm,
                shaft_cyl,
                &part_setup_bounds,
                limit,
                extra_unc,
                shaft_ex,
            );
            let rep_holder = swept_cylinder_box_penetration_internal(
                seg.start_mm,
                seg.end_mm,
                holder_cyl,
                &part_setup_bounds,
                limit,
                extra_unc,
                holder_ex,
            );

            for rep in [rep_shaft, rep_holder] {
                max_pen_hi = max_pen_hi.max(rep.interval_mm.hi);
                match rep.verdict {
                    BoundVerdict::Violated => {
                        let w = rep.witness.unwrap();
                        let reported = round_nm(rep.interval_mm.lo);
                        let measured = if reported > limit { reported } else { rep.interval_mm.lo };
                        fail = Some((
                            seg.line,
                            measured,
                            format!(
                                "part gouge by {} at t={:.6} tip=({:.4},{:.4},{:.4}) contact=({:.4},{:.4},{:.4}) pen=[{:.6},{:.6}] mm > limit {:.6} mm",
                                w.component.as_str(),
                                w.t,
                                w.tip_setup_mm[0],
                                w.tip_setup_mm[1],
                                w.tip_setup_mm[2],
                                w.contact_setup_mm[0],
                                w.contact_setup_mm[1],
                                w.contact_setup_mm[2],
                                rep.interval_mm.lo,
                                rep.interval_mm.hi,
                                limit
                            ),
                        ));
                        break;
                    }
                    BoundVerdict::Unknown if unknown.is_none() => {
                        unknown = Some((
                            seg.line,
                            round_nm(rep.interval_mm.hi),
                            format!(
                                "unresolved part gouge pen=[{:.6},{:.6}] mm straddles limit {:.6} mm",
                                rep.interval_mm.lo, rep.interval_mm.hi, limit
                            ),
                        ));
                    }
                    BoundVerdict::Safe => {}
                    BoundVerdict::Unknown => {}
                }
            }
            if fail.is_some() {
                break;
            }
        }
        if let Some((line, pen, reason)) = fail {
            VerifyCheckResult {
                id: "material_gouge".into(),
                status: VerifyVerdict::Fail,
                required: is_req("material_gouge"),
                line_start: Some(line),
                line_end: Some(line),
                measured: Some(pen),
                limit: Some(limit),
                units: Some("mm".into()),
                reason,
            }
        } else if let Some((line, pen, reason)) = unknown {
            VerifyCheckResult {
                id: "material_gouge".into(),
                status: VerifyVerdict::Unknown,
                required: is_req("material_gouge"),
                line_start: Some(line),
                line_end: Some(line),
                measured: Some(pen),
                limit: Some(limit),
                units: Some("mm".into()),
                reason,
            }
        } else {
            let reported = round_nm(max_pen_hi).min(limit);
            VerifyCheckResult {
                id: "material_gouge".into(),
                status: VerifyVerdict::Pass,
                required: is_req("material_gouge"),
                line_start: Some(first_line),
                line_end: Some(last_line),
                measured: Some(reported),
                limit: Some(limit),
                units: Some("mm".into()),
                reason: "no part gouge detected within continuous certified envelope bound".into(),
            }
        }
    };
    if gouge_check.status == VerifyVerdict::Unknown {
        unavailable.push("material_gouge".into());
    } else {
        evaluated.push("material_gouge".into());
    }
    checks.push(gouge_check);

    // 6. report_complete
    let all_core_present = ["syntax_state", "motion_limits", "tool_identity", "clearance", "material_gouge"]
        .iter()
        .all(|id| checks.iter().any(|c| c.id == *id));
    checks.push(VerifyCheckResult {
        id: "report_complete".into(),
        status: if all_core_present { VerifyVerdict::Pass } else { VerifyVerdict::Fail },
        required: is_req("report_complete"),
        line_start: None,
        line_end: None,
        measured: None,
        limit: None,
        units: None,
        reason: "all required checks evaluated against bound program and context".into(),
    });
    evaluated.push("report_complete".into());

    // 7. reference_motion (optional unless policy requires it)
    let (bounds_min, bounds_max) = parsed.bounds_mm();
    let ref_comparison = if ctx.required_checks.iter().any(|c| c == "reference_motion")
        || ctx.optional_checks.iter().any(|c| c == "reference_motion")
    {
        if let Some(ref_obj) = &reference {
            if !syntax_ok {
                checks.push(VerifyCheckResult {
                    id: "reference_motion".into(),
                    status: VerifyVerdict::Unknown,
                    required: is_req("reference_motion"),
                    line_start: None,
                    line_end: None,
                    measured: None,
                    limit: Some(ref_obj.tolerance_mm),
                    units: Some("mm".into()),
                    reason: "reference comparison skipped after syntax_state failure".into(),
                });
                unavailable.push("reference_motion".into());
                "unavailable".to_owned()
            } else {
                let mut max_dev = 0.0f64;
                for i in 0..3 {
                    max_dev = max_dev.max((bounds_min[i] - ref_obj.bounds_min_mm[i]).abs());
                    max_dev = max_dev.max((bounds_max[i] - ref_obj.bounds_max_mm[i]).abs());
                }
                let matched = max_dev <= ref_obj.tolerance_mm + 1e-6
                    && parsed.tools_used == ref_obj.tools_used
                    && parsed.feed_moves == ref_obj.feed_moves
                    && parsed.rapid_moves == ref_obj.rapid_moves;
                if matched {
                    unavailable.push("reference_motion".into());
                } else {
                    evaluated.push("reference_motion".into());
                }
                checks.push(VerifyCheckResult {
                    id: "reference_motion".into(),
                    status: if matched { VerifyVerdict::Unknown } else { VerifyVerdict::Fail },
                    required: is_req("reference_motion"),
                    line_start: None,
                    line_end: None,
                    measured: Some(round_nm(max_dev)),
                    limit: Some(ref_obj.tolerance_mm),
                    units: Some("mm".into()),
                    reason: if matched {
                        "summary agrees but cannot establish path equivalence".into()
                    } else {
                        format!(
                            "interpreted motion drifted from reference (max bound deviation {max_dev:.3} mm)"
                        )
                    },
                });
                if matched { "unavailable".to_owned() } else { "drifted".to_owned() }
            }
        } else {
            unavailable.push("reference_motion".into());
            checks.push(VerifyCheckResult {
                id: "reference_motion".into(),
                status: VerifyVerdict::Unknown,
                required: is_req("reference_motion"),
                line_start: None,
                line_end: None,
                measured: None,
                limit: None,
                units: None,
                reason: "optional reference motion unavailable for external import".into(),
            });
            "unavailable".to_owned()
        }
    } else {
        "unavailable".to_owned()
    };

    // Any additional policy-required check IDs not implemented by this checker stay Unknown (never Pass!).
    for req_id in &ctx.required_checks {
        if !checks.iter().any(|c| &c.id == req_id) {
            unavailable.push(req_id.clone());
            checks.push(VerifyCheckResult {
                id: req_id.clone(),
                status: VerifyVerdict::Unknown,
                required: true,
                line_start: None,
                line_end: None,
                measured: None,
                limit: None,
                units: None,
                reason: format!("check '{req_id}' is not implemented by this verifier profile"),
            });
        }
    }

    let mut any_fail = false;
    let mut any_unknown = false;
    for c in &checks {
        if c.required {
            match c.status {
                VerifyVerdict::Fail => any_fail = true,
                VerifyVerdict::Unknown => any_unknown = true,
                VerifyVerdict::Pass => (),
            }
        }
    }
    let verdict = if any_fail {
        VerifyVerdict::Fail
    } else if any_unknown {
        VerifyVerdict::Unknown
    } else {
        VerifyVerdict::Pass
    };

    let findings = VerifyFindings {
        schema_version: 1,
        kind: "verify.findings.v1".into(),
        program_sha256: prog_sha.clone(),
        context_sha256: ctx_sha.clone(),
        reference_sha256: ref_sha,
        policy_revision: ctx.policy_revision.clone(),
        pins: pins.clone(),
        verdict,
        checks,
    };
    let coverage = VerifyCoverage {
        schema_version: 1,
        kind: "verify.coverage.v1".into(),
        program_sha256: prog_sha.clone(),
        context_sha256: ctx_sha.clone(),
        policy_revision: ctx.policy_revision.clone(),
        pins: pins.clone(),
        dialect: ctx.dialect.clone(),
        required_checks: ctx.required_checks.clone(),
        optional_checks: ctx.optional_checks.clone(),
        evaluated_checks: evaluated,
        unavailable_checks: unavailable,
        missing_limits,
        resolution_mm: RESOLUTION_MM,
        method: SIMULATOR_TAG.into(),
        assumptions: vec![
            "3-axis cartesian kinematics only".into(),
            "tool and holder modeled as concentric vertical cylinders".into(),
            "continuous analytical linear swept-cylinder-vs-AABB checks with certified [lo, hi] bounds".into(),
            "analytic helical arc travel extrema and conservative swept arc clearance enclosures".into(),
        ],
    };
    let motion = VerifyMotion {
        schema_version: 1,
        kind: "verify.motion.v1".into(),
        program_sha256: prog_sha,
        context_sha256: ctx_sha,
        pins: pins.clone(),
        dialect: ctx.dialect,
        units: parsed.units.unwrap_or_else(|| ctx.units.clone()),
        work_offset: parsed.work_offset.unwrap_or_else(|| "unknown".into()),
        total_lines: parsed.total_lines,
        executed_blocks: parsed.executed_blocks,
        rapid_moves: parsed.rapid_moves,
        feed_moves: parsed.feed_moves,
        arc_moves: parsed.arc_moves,
        tools_used: parsed.tools_used,
        bounds_min_mm: bounds_min,
        bounds_max_mm: bounds_max,
        max_feed_mm_min: parsed.max_feed_mm_min,
        max_spindle_rpm: parsed.max_spindle_rpm,
        reference_comparison: ref_comparison,
    };
    Ok(VerificationOutput { findings, coverage, motion })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture_pins() -> VerifyPins {
        VerifyPins {
            worker_sha256: "1".repeat(64),
            interpreter_sha256: "2".repeat(64),
            rules_sha256: "3".repeat(64),
            simulator_sha256: "4".repeat(64),
            machine_sha256: "5".repeat(64),
            tool_library_sha256: "6".repeat(64),
        }
    }

    const GOOD_NC: &[u8] = include_bytes!("../spec/v1/verify/program_pass.nc");
    const GOOD_CTX: &[u8] = include_bytes!("../tests/fixtures/context.json");
    const GOOD_REF: &[u8] = include_bytes!("../spec/v1/verify/reference.json");

    #[test]
    fn box_program_passes_required_checks_and_reports_old_reference_drift() {
        let pins = fixture_pins();
        let out = run_verification(GOOD_NC, GOOD_CTX, None, &pins).unwrap();
        assert_eq!(out.findings.verdict, VerifyVerdict::Pass);
        assert_eq!(out.motion.reference_comparison, "unavailable");
        assert_eq!(out.motion.rapid_moves, 3);
        assert_eq!(out.motion.feed_moves, 5);

        let with_ref = run_verification(GOOD_NC, GOOD_CTX, Some(GOOD_REF), &pins).unwrap();
        assert_eq!(with_ref.findings.verdict, VerifyVerdict::Pass);
        assert_eq!(with_ref.motion.reference_comparison, "drifted");
    }

    #[test]
    fn seeded_defects_block_with_exact_check_and_line() {
        let pins = fixture_pins();
        let good = std::str::from_utf8(GOOD_NC).unwrap();

        // 1. Unit mismatch (G20 in mm setup)
        let wrong_units = good.replace("G21", "G20");
        let r = run_verification(wrong_units.as_bytes(), GOOD_CTX, None, &pins).unwrap();
        assert_eq!(r.findings.verdict, VerifyVerdict::Fail);
        assert_eq!(
            r.findings.checks.iter().find(|c| c.id == "syntax_state").unwrap().status,
            VerifyVerdict::Fail
        );

        // 2. Work offset mismatch (G55 instead of G54)
        let wrong_wcs = good.replace("G54", "G55");
        let r = run_verification(wrong_wcs.as_bytes(), GOOD_CTX, None, &pins).unwrap();
        assert_eq!(r.findings.verdict, VerifyVerdict::Fail);
        assert_eq!(
            r.findings.checks.iter().find(|c| c.id == "syntax_state").unwrap().status,
            VerifyVerdict::Fail
        );

        // 3. Wrong tool (T9 not in setup)
        let wrong_tool = good.replace("T1 M6", "T9 M6");
        let r = run_verification(wrong_tool.as_bytes(), GOOD_CTX, None, &pins).unwrap();
        assert_eq!(r.findings.verdict, VerifyVerdict::Fail);
        let tc = r.findings.checks.iter().find(|c| c.id == "tool_identity").unwrap();
        assert_eq!(tc.status, VerifyVerdict::Fail);
        assert_eq!(tc.line_start, Some(5));

        // 4. Fixture clamp interference (move into right toe clamp X105..140, Y20..60, Z-5..18)
        let clamp_hit = good.replace("G1 X90.000 Y70.000 F600.0", "G1 X120.000 Y40.000 F600.0");
        let r = run_verification(clamp_hit.as_bytes(), GOOD_CTX, None, &pins).unwrap();
        assert_eq!(r.findings.verdict, VerifyVerdict::Fail);
        let cc = r.findings.checks.iter().find(|c| c.id == "clearance").unwrap();
        assert_eq!(cc.status, VerifyVerdict::Fail);
        assert_eq!(cc.line_start, Some(11));

        // 5. Missing retract at program end
        let no_retract = good.replace("G0 Z25.000\nM5", "G0 Z2.000\nM5");
        let r = run_verification(no_retract.as_bytes(), GOOD_CTX, None, &pins).unwrap();
        assert_eq!(r.findings.verdict, VerifyVerdict::Fail);
        assert_eq!(
            r.findings.checks.iter().find(|c| c.id == "clearance").unwrap().status,
            VerifyVerdict::Fail
        );

        // 6. Part gouge (Z-5.0 penetrates part top Z=-2.0 by 3mm > 0.05mm limit)
        let gouge = good.replace("G1 Z-1.000 F200.0", "G1 Z-5.000 F200.0");
        let r = run_verification(gouge.as_bytes(), GOOD_CTX, None, &pins).unwrap();
        assert_eq!(r.findings.verdict, VerifyVerdict::Fail);
        let gc = r.findings.checks.iter().find(|c| c.id == "material_gouge").unwrap();
        assert_eq!(gc.status, VerifyVerdict::Fail);
        assert_eq!(gc.line_start, Some(9));

        // 7. Unsupported macro / canned cycle / rotary / cutter comp / unknown word
        for (snippet, desc) in [
            ("#1 = 10.0", "macro"),
            ("G81 X20 Y20 Z-5 R2 F100", "canned cycle"),
            ("G41 D1", "cutter comp"),
            ("G0 A45.0", "rotary axis"),
            ("Q99", "unknown word"),
        ] {
            let bad = good.replace("G0 Z5.000", snippet);
            let r = run_verification(bad.as_bytes(), GOOD_CTX, None, &pins).unwrap();
            assert_eq!(r.findings.verdict, VerifyVerdict::Fail, "{desc}");
            let sc = r.findings.checks.iter().find(|c| c.id == "syntax_state").unwrap();
            assert_eq!(sc.status, VerifyVerdict::Fail, "{desc}");
            assert_eq!(sc.line_start, Some(8), "{desc}");
        }

        // 8. Missing machine travel limits -> Unknown (blocks approval!)
        let mut ctx_val: serde_json::Value = serde_json::from_slice(GOOD_CTX).unwrap();
        ctx_val["machine"].as_object_mut().unwrap().remove("travelMaxMm");
        let ctx_no_limits = serde_json::to_vec(&ctx_val).unwrap();
        let r = run_verification(GOOD_NC, &ctx_no_limits, None, &pins).unwrap();
        assert_eq!(r.findings.verdict, VerifyVerdict::Unknown);
        assert_eq!(
            r.findings.checks.iter().find(|c| c.id == "motion_limits").unwrap().status,
            VerifyVerdict::Unknown
        );
        assert!(r.coverage.missing_limits.contains(&"machine.travelMaxMm".to_owned()));
    }

    #[test]
    fn no_false_pass_from_reset_modal_conflict_or_summary_only() {
        let nc = std::str::from_utf8(GOOD_NC).unwrap();
        for block in [
            "G55\nG0 Z5\nG54",
            "G91 G90 G0 Z5",
            "G0 G1 Z5",
            "S400 S500",
            "M3 M5",
            "F9000\nF300",
            "S15000\nS6000",
        ] {
            let candidate = nc.replace("G0 Z5.000", block);
            let out = run_verification(candidate.as_bytes(), GOOD_CTX, None, &fixture_pins()).unwrap();
            assert_eq!(out.findings.verdict, VerifyVerdict::Fail, "{block}");
        }
        let old = include_bytes!("../spec/v1/verify/context.json");
        let out = run_verification(GOOD_NC, old, None, &fixture_pins()).unwrap();
        assert_eq!(out.findings.verdict, VerifyVerdict::Unknown);
        let mut r: serde_json::Value = serde_json::from_slice(GOOD_REF).unwrap();
        r["boundsMinMm"] = serde_json::json!([-100., -100., -1.]);
        r["boundsMaxMm"] = serde_json::json!([90., 70., 50.]);
        let out =
            run_verification(GOOD_NC, GOOD_CTX, Some(&serde_json::to_vec(&r).unwrap()), &fixture_pins())
                .unwrap();
        assert_eq!(out.motion.reference_comparison, "unavailable");
        assert_eq!(
            out.findings.checks.iter().find(|c| c.id == "reference_motion").unwrap().status,
            VerifyVerdict::Unknown
        );
    }

    #[test]
    fn line_tangency_and_micron_penetration_thresholds_top_corner_shank_and_holder() {
        let pins = fixture_pins();
        let good = std::str::from_utf8(GOOD_NC).unwrap();

        // 1. Top-face tangency (0 um) and 1, 5, 49, 50, 51, 60 um penetrations against 50 um limit.
        for (depth_um, expect_fail) in
            [(0u32, false), (1, false), (5, false), (49, false), (50, false), (51, true), (60, true)]
        {
            let z = format!("Z-{:.3}", 2.0 + depth_um as f64 / 1000.0);
            let prog = good.replace("Z-1.000", &z);
            let out = run_verification(prog.as_bytes(), GOOD_CTX, None, &pins).unwrap();
            let gc = out.findings.checks.iter().find(|c| c.id == "material_gouge").unwrap();
            if expect_fail {
                assert_eq!(out.findings.verdict, VerifyVerdict::Fail, "depth {depth_um} um");
                assert_eq!(gc.status, VerifyVerdict::Fail, "depth {depth_um} um");
                assert_eq!(gc.line_start, Some(9), "depth {depth_um} um");
                assert!(gc.measured.unwrap() > 0.05, "depth {depth_um} um: {:?}", gc.measured);
                assert!(gc.reason.contains("flute"), "depth {depth_um} um: {}", gc.reason);
                assert!(gc.reason.contains("pen=["), "depth {depth_um} um: {}", gc.reason);
            } else {
                assert_eq!(out.findings.verdict, VerifyVerdict::Pass, "depth {depth_um} um: {gc:?}");
                assert_eq!(gc.status, VerifyVerdict::Pass, "depth {depth_um} um: {gc:?}");
                let want = depth_um as f64 / 1000.0;
                assert!(
                    (gc.measured.unwrap() - want).abs() <= 1e-6,
                    "depth {depth_um} um: got {:?}, want {want}",
                    gc.measured
                );
            }
        }

        // Exact zero allowance (maxGougeMm = 0.0): tangency at Z=-2.000 still passes, 1 um fails.
        let mut zero_ctx: serde_json::Value = serde_json::from_slice(GOOD_CTX).unwrap();
        zero_ctx["clearances"]["maxGougeMm"] = serde_json::json!(0.0);
        let zero_ctx_bytes = serde_json::to_vec(&zero_ctx).unwrap();
        let tangent_out =
            run_verification(good.replace("Z-1.000", "Z-2.000").as_bytes(), &zero_ctx_bytes, None, &pins)
                .unwrap();
        assert_eq!(tangent_out.findings.verdict, VerifyVerdict::Pass);
        let one_um_out =
            run_verification(good.replace("Z-1.000", "Z-2.001").as_bytes(), &zero_ctx_bytes, None, &pins)
                .unwrap();
        assert_eq!(one_um_out.findings.verdict, VerifyVerdict::Fail);
        assert_eq!(
            one_um_out.findings.checks.iter().find(|c| c.id == "material_gouge").unwrap().status,
            VerifyVerdict::Fail
        );

        // 2. Corner 3-4-5 grazing at corner (100, 80) for tool radius 5.0 mm (exact decimal tie at 50 um!).
        let mut open_ctx: serde_json::Value = serde_json::from_slice(GOOD_CTX).unwrap();
        open_ctx["fixtures"] = serde_json::json!([]);
        let open_ctx_bytes = serde_json::to_vec(&open_ctx).unwrap();
        for (depth_um, expect_fail) in
            [(0u32, false), (1, false), (5, false), (49, false), (50, false), (51, true), (60, true)]
        {
            let d = depth_um as f64 / 1000.0;
            let cx = 100.0 + 0.6 * (5.0 - d);
            let cy = 80.0 + 0.8 * (5.0 - d);
            let prog = format!(
                "%\nO2001\nG90 G94 G17 G21 G40 G49 G80\nG54\nT1 M6\nS6000 M3\n\
                 G0 X120.000 Y100.000 Z25.000\nG1 Z-10.000 F200.0\n\
                 G1 X{cx:.4} Y{cy:.4} F400.0\nG1 X120.000 Y100.000 F400.0\nG0 Z25.000\nM5\nM30\n%\n"
            );
            let out = run_verification(prog.as_bytes(), &open_ctx_bytes, None, &pins).unwrap();
            let gc = out.findings.checks.iter().find(|c| c.id == "material_gouge").unwrap();
            assert_eq!(
                gc.status,
                if expect_fail { VerifyVerdict::Fail } else { VerifyVerdict::Pass },
                "corner depth {depth_um} um: {gc:?}"
            );
            if expect_fail {
                assert_eq!(gc.line_start, Some(9));
            }
        }

        // 3. Non-cutting shank penetrating part side (tip at Z=-45 => flute [-45,-20], shank [-20,0]).
        for (depth_um, expect_fail) in
            [(0u32, false), (1, false), (5, false), (49, false), (50, false), (51, true), (60, true)]
        {
            let d = depth_um as f64 / 1000.0;
            let x = 100.0 + 5.0 - d;
            let prog = format!(
                "%\nO2002\nG90 G94 G17 G21 G40 G49 G80\nG54\nT1 M6\nS6000 M3\n\
                 G0 X130.000 Y40.000 Z25.000\nG1 Z-45.000 F200.0\n\
                 G1 X{x:.3} Y40.000 F400.0\nG1 X130.000 Y40.000 F400.0\nG0 Z25.000\nM5\nM30\n%\n"
            );
            let out = run_verification(prog.as_bytes(), &open_ctx_bytes, None, &pins).unwrap();
            let gc = out.findings.checks.iter().find(|c| c.id == "material_gouge").unwrap();
            assert_eq!(
                gc.status,
                if expect_fail { VerifyVerdict::Fail } else { VerifyVerdict::Pass },
                "shank depth {depth_um} um: {gc:?}"
            );
            if expect_fail {
                assert!(gc.reason.contains("shank"), "expected shank witness: {}", gc.reason);
            }
        }

        // 4. Holder penetrating part side (tip at Z=-50 => shaft [-50,-5] clears X=120, holder [-5,+50] radius 20).
        for (depth_um, expect_fail) in
            [(0u32, false), (1, false), (5, false), (49, false), (50, false), (51, true), (60, true)]
        {
            let d = depth_um as f64 / 1000.0;
            let x = 100.0 + 20.0 - d;
            let prog = format!(
                "%\nO2003\nG90 G94 G17 G21 G40 G49 G80\nG54\nT1 M6\nS6000 M3\n\
                 G0 X140.000 Y40.000 Z25.000\nG1 Z-50.000 F200.0\n\
                 G1 X{x:.3} Y40.000 F400.0\nG1 X140.000 Y40.000 F400.0\nG0 Z25.000\nM5\nM30\n%\n"
            );
            let out = run_verification(prog.as_bytes(), &open_ctx_bytes, None, &pins).unwrap();
            let gc = out.findings.checks.iter().find(|c| c.id == "material_gouge").unwrap();
            assert_eq!(
                gc.status,
                if expect_fail { VerifyVerdict::Fail } else { VerifyVerdict::Pass },
                "holder depth {depth_um} um: {gc:?}"
            );
            if expect_fail {
                assert!(gc.reason.contains("holder"), "expected holder witness: {}", gc.reason);
            }
            // Holder also hits uncut stock in clearance whenever d >= 0 (strict non-contact).
            let cc = out.findings.checks.iter().find(|c| c.id == "clearance").unwrap();
            assert_eq!(cc.status, VerifyVerdict::Fail, "holder stock contact depth {depth_um} um");
        }
    }

    #[test]
    fn line_straddling_intervals_return_unknown_never_false_pass() {
        assert_eq!(
            classify_penetration_bound(CertifiedInterval { lo: 0.049, hi: 0.051 }, 0.05),
            BoundVerdict::Unknown
        );
        assert_eq!(
            classify_penetration_bound(CertifiedInterval { lo: 0.050, hi: 0.050_001 }, 0.05),
            BoundVerdict::Unknown
        );
        assert_eq!(
            classify_penetration_bound(CertifiedInterval { lo: 0.050_001, hi: 0.051 }, 0.05),
            BoundVerdict::Violated
        );
        assert_eq!(
            classify_penetration_bound(CertifiedInterval { lo: 0.0, hi: 0.050 }, 0.05),
            BoundVerdict::Safe
        );

        let box_b = BoundsMm { min: [0.0, 0.0, -20.0], max: [100.0, 80.0, -2.0] };
        let rep = swept_cylinder_box_penetration_with_uncertainty(
            [10.0, 10.0, 5.0],
            [10.0, 10.0, -2.050],
            5.0,
            0.0,
            45.0,
            &box_b,
            0.050,
            0.001,
        );
        assert_eq!(rep.verdict, BoundVerdict::Unknown);
        assert!(rep.interval_mm.lo <= 0.050 && rep.interval_mm.hi > 0.050);
    }

    #[test]
    fn line_differential_against_spec_geometry_oracle_cases() {
        // Exact mirror of spec/models/geometry.py Reference.test_side_corner_and_stationary.
        let box_b = BoundsMm { min: [0.0, 0.0, 0.0], max: [10.0, 10.0, 10.0] };
        for (a, b, crosses) in [
            ([-3.0, -4.0, 0.0], [-3.0, -4.0, 0.0], false),
            ([-3.0, -3.0, 0.0], [-3.0, -3.0, 0.0], true),
            ([-6.0, 5.0, 0.0], [16.0, 5.0, 0.0], true),
            ([-5.0, 5.0, 0.0], [-5.0, 5.0, 1.0], false),
            ([-6.0, 5.0, -3.0], [-4.0, 5.0, -1.0], true),
            ([-6.0, 5.0, -1.0], [-4.0, 5.0, -3.0], false),
        ] {
            let fwd = swept_cylinder_box_penetration(a, b, 5.0, 0.0, 2.0, &box_b, 0.0);
            let rev = swept_cylinder_box_penetration(b, a, 5.0, 0.0, 2.0, &box_b, 0.0);
            let want = if crosses { BoundVerdict::Violated } else { BoundVerdict::Safe };
            assert_eq!(fwd.verdict, want, "fwd {a:?} -> {b:?}: {fwd:?}");
            assert_eq!(rev.verdict, want, "rev {b:?} -> {a:?}: {rev:?}");
            if crosses {
                let w = fwd.witness.expect("witness required");
                assert!(w.value_mm.lo > 0.0, "witness must prove strict violation: {w:?}");
            }
        }

        // Exact mirror of spec/models/geometry.py Reference.test_grid_crosscheck (all 729 pairs!).
        let grid_box = BoundsMm { min: [0.0, 0.0, 0.0], max: [4.0, 4.0, 4.0] };
        let mut pts = Vec::new();
        for x in [-3.0, 1.0, 6.0] {
            for y in [-1.0, 2.0, 5.0] {
                for z in [-3.0, 1.0, 5.0] {
                    pts.push([x, y, z]);
                }
            }
        }
        for &a in &pts {
            for &b in &pts {
                let fwd = swept_cylinder_box_penetration(a, b, 2.0, 0.0, 3.0, &grid_box, 0.5);
                let rev = swept_cylinder_box_penetration(b, a, 2.0, 0.0, 3.0, &grid_box, 0.5);
                assert_ne!(fwd.verdict, BoundVerdict::Unknown, "{a:?}->{b:?}");
                assert_eq!(fwd.verdict, rev.verdict, "symmetry {a:?}->{b:?}");
                // Cross-check against exact BigRat witness oracle directly.
                let ex_a = exact_vec3_from_f64(a).unwrap();
                let ex_b = exact_vec3_from_f64(b).unwrap();
                let ex_box = exact_bounds_from_f64(&grid_box).unwrap();
                let ex_w = witness_exact_penetration(
                    &ex_a,
                    &ex_b,
                    &ex_box,
                    &BigRat::from_i64(2),
                    &BigRat::zero(),
                    &BigRat::from_i64(3),
                    &BigRat::from_decimal_str("0.5").unwrap(),
                )
                .unwrap();
                assert_eq!(fwd.verdict == BoundVerdict::Violated, ex_w.is_some(), "{a:?}->{b:?}");
            }
        }
    }

    #[test]
    fn arc_tight_circle_fails_motion_limits_cw_and_ccw_and_keeps_gouge_unknown() {
        let pins = fixture_pins();
        for (code, label) in [("G3", "CCW"), ("G2", "CW")] {
            let prog = format!(
                "%\nO3001\nG90 G94 G17 G21 G40 G49 G80\nG54\nT1 M6\nS6000 M3\n\
                 G0 X399.971421356 Y10.141421356 Z25\n\
                 {code} X399.971421356 Y10.141421356 I-0.141421356 J-0.141421356 F200\n\
                 M5\nM30\n%\n"
            );
            let parsed = parse_program(prog.as_bytes());
            assert_eq!(parsed.arc_moves, 1, "{label}");
            let arc_seg = parsed.segments.iter().find(|s| s.kind == MoveKind::Arc).unwrap();
            assert!(arc_seg.arc.is_some(), "analytic arc must be preserved");
            assert_eq!(arc_seg.line, 8);

            let out = run_verification(prog.as_bytes(), GOOD_CTX, None, &pins).unwrap();
            assert_eq!(out.findings.verdict, VerifyVerdict::Fail, "{label}");
            let ml = out.findings.checks.iter().find(|c| c.id == "motion_limits").unwrap();
            assert_eq!(ml.status, VerifyVerdict::Fail, "{label}: {ml:?}");
            assert_eq!(ml.line_start, Some(8), "{label}");
            assert!((ml.measured.unwrap() - 500.03).abs() < 1e-4, "{label}: {:?}", ml.measured);
            let mg = out.findings.checks.iter().find(|c| c.id == "material_gouge").unwrap();
            assert_eq!(mg.status, VerifyVerdict::Unknown, "{label}");
            assert!(out.coverage.unavailable_checks.contains(&"material_gouge".to_owned()));
        }

        // Exact tangent full circle at X=499.80, R=0.20 (machine X_max = 500.000) passes motion_limits.
        let tangent_circle = "%\nO3001\nG90 G94 G17 G21 G40 G49 G80\nG54\nT1 M6\nS6000 M3\n\
                              G0 X400.000 Y10.000 Z25\n\
                              G3 X400.000 Y10.000 I-0.200 J0.000 F200\nM5\nM30\n%\n";
        let out_tan = run_verification(tangent_circle.as_bytes(), GOOD_CTX, None, &pins).unwrap();
        assert_eq!(
            out_tan.findings.checks.iter().find(|c| c.id == "motion_limits").unwrap().status,
            VerifyVerdict::Pass
        );
        assert_eq!(out_tan.findings.verdict, VerifyVerdict::Unknown);
    }

    #[test]
    fn arc_wrap_partial_helix_rotated_frame_and_almost_inconsistent_radii() {
        let pins = fixture_pins();
        let mut open_ctx: serde_json::Value = serde_json::from_slice(GOOD_CTX).unwrap();
        open_ctx["fixtures"] = serde_json::json!([]);

        // 1. Angle wrap across +-PI (CW & CCW) near machine X min = 0.0 (setup X = -100.0).
        // Center at setup (-99.01, 10), radius 1.0:
        // endpoints at +-170 deg have setup X = -99.994808 (machine +0.005192 >= 0, SAFE),
        // while interior wrap across 180 deg (+-PI) reaches setup X = -100.01 (machine -0.01 < 0, FAIL on line 8).
        let r_wrap = 1.0_f64;
        let a_hi = 170.0_f64.to_radians();
        let a_lo = -170.0_f64.to_radians();
        let cx = -99.01_f64;
        let cy = 10.0_f64;
        for (code, a0, a1) in [("G3", a_hi, a_lo), ("G2", a_lo, a_hi)] {
            let sx = cx + r_wrap * cr_cos(a0);
            let sy = cy + r_wrap * cr_sin(a0);
            let ex = cx + r_wrap * cr_cos(a1);
            let ey = cy + r_wrap * cr_sin(a1);
            let prog = format!(
                "%\nO3002\nG90 G94 G17 G21 G40 G49 G80\nG54\nT1 M6\nS6000 M3\n\
                 G0 X{sx:.9} Y{sy:.9} Z25\n\
                 {code} X{ex:.9} Y{ey:.9} I{:.9} J{:.9} F200\nM5\nM30\n%\n",
                cx - sx,
                cy - sy
            );
            let out = run_verification(prog.as_bytes(), &serde_json::to_vec(&open_ctx).unwrap(), None, &pins)
                .unwrap();
            let ml = out.findings.checks.iter().find(|c| c.id == "motion_limits").unwrap();
            assert_eq!(ml.status, VerifyVerdict::Fail, "wrap {code}: {ml:?}");
            assert_eq!(ml.line_start, Some(8));
        }

        // 2. Partial arc EXCLUDING the +X cardinal point stays inside travel!
        // Center at setup (399.83, 10), r = 0.2, from 60 deg to 120 deg CCW: X <= 399.93 (machine 499.93 <= 500).
        let r = 0.2_f64;
        let p_cx = 399.83_f64;
        let p_cy = 10.0_f64;
        let (a0, a1) = (60.0_f64.to_radians(), 120.0_f64.to_radians());
        let (sx, sy) = (p_cx + r * cr_cos(a0), p_cy + r * cr_sin(a0));
        let (ex, ey) = (p_cx + r * cr_cos(a1), p_cy + r * cr_sin(a1));
        let partial_safe = format!(
            "%\nO3003\nG90 G94 G17 G21 G40 G49 G80\nG54\nT1 M6\nS6000 M3\n\
             G0 X{sx:.9} Y{sy:.9} Z25\n\
             G3 X{ex:.9} Y{ey:.9} I{:.9} J{:.9} F200\nM5\nM30\n%\n",
            p_cx - sx,
            p_cy - sy
        );
        let out =
            run_verification(partial_safe.as_bytes(), &serde_json::to_vec(&open_ctx).unwrap(), None, &pins)
                .unwrap();
        assert_eq!(
            out.findings.checks.iter().find(|c| c.id == "motion_limits").unwrap().status,
            VerifyVerdict::Pass
        );
        assert_eq!(
            out.findings.checks.iter().find(|c| c.id == "material_gouge").unwrap().status,
            VerifyVerdict::Unknown
        );
        assert_eq!(out.findings.verdict, VerifyVerdict::Unknown);

        // 3. Rotated setup frame (45 deg around Z) + tilted helix (30 deg tilt around Y -> non-zero D!).
        let s45 = std::f64::consts::FRAC_1_SQRT_2;
        let mut rot_ctx = open_ctx.clone();
        // Rotate setup by +45 deg around Z, origin at machine (499.83, 200.0, -50.0).
        // Setup circle at (0, 0), r = 0.2 has machine X = 499.83 + 0.2*cos(theta + 45 deg),
        // peaking at theta = -45 deg (NOT a setup cardinal angle!) with machine X = 500.03 > 500.0!
        rot_ctx["wcs"]["originMm"] = serde_json::json!([499.83, 200.0, -50.0]);
        rot_ctx["wcs"]["setupToMachine"] = serde_json::json!([
            s45, -s45, 0.0, 499.83,
            s45,  s45, 0.0, 200.0,
            0.0,  0.0, 1.0, -50.0,
            0.0,  0.0, 0.0, 1.0
        ]);
        // Arc from theta = -90 deg (0, -0.2) to theta = 0 deg (0.2, 0) CCW includes theta = -45 deg!
        let rot_prog = "%\nO3004\nG90 G94 G17 G21 G40 G49 G80\nG54\nT1 M6\nS6000 M3\n\
                        G0 X0.000 Y-0.200 Z25.000\n\
                        G3 X0.200 Y0.000 I0.000 J0.200 F200\nM5\nM30\n%\n";
        let out = run_verification(rot_prog.as_bytes(), &serde_json::to_vec(&rot_ctx).unwrap(), None, &pins)
            .unwrap();
        let ml = out.findings.checks.iter().find(|c| c.id == "motion_limits").unwrap();
        assert_eq!(ml.status, VerifyVerdict::Fail, "rotated frame: {ml:?}");
        assert_eq!(ml.line_start, Some(8));
        assert!(ml.measured.unwrap() > 500.029);

        // Tilted helix: rotate 30 deg around Y so machine X = cos(30)*x + sin(30)*z + tx.
        // Setup circle centered at (0, 0), r = 10, helical rise Z from 0 to 10 over 0..PI (CCW):
        // M_x(theta) = tx + 10*cos(30)*cos(theta) + sin(30)*(10/PI)*theta.
        // Derivative vanishes where sin(theta) = (sin(30)*(10/PI)) / (10*cos(30)) = tan(30)/PI ~ 0.183776.
        let c30 = cr_cos(30.0_f64.to_radians());
        let s30 = cr_sin(30.0_f64.to_radians());
        let theta_star = hiram_verify_math::cr_asin(s30 / (PI * c30));
        let peak_offset = 10.0 * c30 * cr_cos(theta_star) + s30 * (10.0 / PI) * theta_star;
        let ep0_offset = 10.0 * c30; // at theta = 0, z = 0
        assert!(peak_offset > ep0_offset + 0.1);
        let tx = 500.0 - 0.5 * (peak_offset + ep0_offset); // endpoints inside 500, interior helix peak > 500!
        let mut tilt_ctx = open_ctx.clone();
        tilt_ctx["wcs"]["originMm"] = serde_json::json!([tx, 200.0, -50.0]);
        tilt_ctx["wcs"]["setupToMachine"] = serde_json::json!([
             c30, 0.0, s30, tx,
             0.0, 1.0, 0.0, 200.0,
            -s30, 0.0, c30, -50.0,
             0.0, 0.0, 0.0, 1.0
        ]);
        let helix_prog = "%\nO3005\nG90 G94 G17 G21 G40 G49 G80\nG54\nT1 M6\nS6000 M3\n\
                          G0 X-30.000 Y0.000 Z25.000\nG1 Z0.000 F200\nG1 X10.000 Y0.000 F200\n\
                          G3 X-10.000 Y0.000 Z10.000 I-10.000 J0.000 F200\n\
                          G1 X-30.000 Y0.000 F200\nG0 Z25.000\nM5\nM30\n%\n";
        let out =
            run_verification(helix_prog.as_bytes(), &serde_json::to_vec(&tilt_ctx).unwrap(), None, &pins)
                .unwrap();
        let ml = out.findings.checks.iter().find(|c| c.id == "motion_limits").unwrap();
        assert_eq!(ml.status, VerifyVerdict::Fail, "tilted helix: {ml:?}");
        assert_eq!(ml.line_start, Some(10));

        // 4. Almost-inconsistent radii (0.049 mm <= 0.05 mm straddling travel -> Unknown; 0.051 mm -> syntax Fail).
        // Start at (390, 10) with I=-10 J=0 (center (380,10), r1 = 10), end at (380, 20.049) (r2 = 10.049):
        // Center at (390.00, 10), r1 = 9.98, r2 = 10.029 (dr = 0.049):
        // Start at (390, 0.02) (south, r1 = 9.98), end at (390, 20.029) (north, r2 = 10.029), CCW crosses east (theta = 0)!
        // Nominal east X = 390 + 9.98 = 399.98 (machine 499.98), + dr 0.049 = 500.029 > 500 -> straddles 500!
        let almost_bad = "%\nO3006\nG90 G94 G17 G21 G40 G49 G80\nG54\nT1 M6\nS6000 M3\n\
                          G0 X390.000 Y0.020 Z25.000\n\
                          G3 X390.000 Y20.029 I0.000 J9.980 F200\nM5\nM30\n%\n";
        let out =
            run_verification(almost_bad.as_bytes(), &serde_json::to_vec(&open_ctx).unwrap(), None, &pins)
                .unwrap();
        let ml = out.findings.checks.iter().find(|c| c.id == "motion_limits").unwrap();
        assert_eq!(ml.status, VerifyVerdict::Unknown, "almost-inconsistent straddle must be Unknown: {ml:?}");

        let too_bad = almost_bad.replace("Y20.029", "Y20.031"); // r2 = 10.031, |r2-r1| = 0.051 > 0.05
        let out_bad =
            run_verification(too_bad.as_bytes(), &serde_json::to_vec(&open_ctx).unwrap(), None, &pins)
                .unwrap();
        assert_eq!(
            out_bad.findings.checks.iter().find(|c| c.id == "syntax_state").unwrap().status,
            VerifyVerdict::Fail
        );
    }

    #[test]
    fn arc_clearance_closes_chordal_false_pass_hole_and_handles_helix() {
        let pins = fixture_pins();
        // Right toe clamp is X=105..140, Y=20..60, Z=-5..18; tool 1 has radius 5.0 mm; min clearance = 2.0 mm.
        // So tool center must keep X <= 98.000 mm while Z <= 18.0 mm and Y in [20, 60].
        // Full circle of radius 0.2 mm centered at (97.805, 40.0), start at 45 deg (97.946421, 40.141421):
        // Chord endpoints stay at X <= 97.946421, but true arc reaches X = 98.005 (clearance 1.995 < 2.000)!
        let hit_arc = "%\nO3007\nG90 G94 G17 G21 G40 G49 G80\nG54\nT1 M6\nS6000 M3\n\
                       G0 X97.946421356 Y40.141421356 Z25.000\nG1 Z10.000 F200\n\
                       G3 X97.946421356 Y40.141421356 I-0.141421356 J-0.141421356 F200\n\
                       G0 Z25.000\nM5\nM30\n%\n";
        let out_hit = run_verification(hit_arc.as_bytes(), GOOD_CTX, None, &pins).unwrap();
        let cc = out_hit.findings.checks.iter().find(|c| c.id == "clearance").unwrap();
        assert_eq!(cc.status, VerifyVerdict::Fail, "must catch 5 um arc fixture violation: {cc:?}");
        assert_eq!(cc.line_start, Some(9));

        // Shift center left by 10 um to (97.795, 40.0) -> X_max = 97.995, clearance = 2.005 >= 2.000 -> Pass!
        let clear_arc = hit_arc.replace("X97.946421356", "X97.936421356");
        let out_clear = run_verification(clear_arc.as_bytes(), GOOD_CTX, None, &pins).unwrap();
        let cc_ok = out_clear.findings.checks.iter().find(|c| c.id == "clearance").unwrap();
        assert_eq!(cc_ok.status, VerifyVerdict::Pass, "5 um safe arc should pass clearance: {cc_ok:?}");
        // Unqualified arc material check still keeps overall verdict Unknown.
        assert_eq!(out_clear.findings.verdict, VerifyVerdict::Unknown);

        // Helical arc descending from Z=22 (clear) to Z=16 (entering clamp Z<=18) near clamp at X=98.005.
        let helix_hit = "%\nO3008\nG90 G94 G17 G21 G40 G49 G80\nG54\nT1 M6\nS6000 M3\n\
                         G0 X97.946421356 Y40.141421356 Z25.000\nG1 Z22.000 F200\n\
                         G3 X97.946421356 Y40.141421356 Z16.000 I-0.141421356 J-0.141421356 F200\n\
                         G0 Z25.000\nM5\nM30\n%\n";
        let out_hh = run_verification(helix_hit.as_bytes(), GOOD_CTX, None, &pins).unwrap();
        assert_eq!(
            out_hh.findings.checks.iter().find(|c| c.id == "clearance").unwrap().status,
            VerifyVerdict::Fail
        );

        // Almost-inconsistent-radius arc (dr = 0.049 mm) whose clearance band [1.971, 2.069] straddles 2.0 mm
        // must return Unknown (never false pass).
        let straddle_arc = "%\nO3009\nG90 G94 G17 G21 G40 G49 G80\nG54\nT1 M6\nS6000 M3\n\
                            G0 X88.000 Y30.020 Z25.000\nG1 Z10.000 F200\n\
                            G3 X88.000 Y50.029 I0.000 J9.980 F200\n\
                            G0 Z25.000\nM5\nM30\n%\n";
        let out_straddle = run_verification(straddle_arc.as_bytes(), GOOD_CTX, None, &pins).unwrap();
        let cc_straddle = out_straddle.findings.checks.iter().find(|c| c.id == "clearance").unwrap();
        assert_eq!(
            cc_straddle.status,
            VerifyVerdict::Unknown,
            "straddling arc clearance must be Unknown: {cc_straddle:?}"
        );
        assert_eq!(out_straddle.findings.verdict, VerifyVerdict::Unknown);
    }

    #[test]
    fn consecutive_steps_sharing_active_tool_pass_while_invalid_sequences_fail() {
        let pins = fixture_pins();
        let good = std::str::from_utf8(GOOD_NC).unwrap();

        // Two consecutive steps sharing T1 -> single T1 M6 passes!
        let mut two_t1: serde_json::Value = serde_json::from_slice(GOOD_CTX).unwrap();
        two_t1["steps"] = serde_json::json!([
            {"sequence": 1, "name": "Face rough", "strategy": "face", "toolNumber": 1},
            {"sequence": 2, "name": "Face finish", "strategy": "contour", "toolNumber": 1}
        ]);
        let two_t1_bytes = serde_json::to_vec(&two_t1).unwrap();
        let out = run_verification(GOOD_NC, &two_t1_bytes, None, &pins).unwrap();
        assert_eq!(out.findings.verdict, VerifyVerdict::Pass);
        assert_eq!(
            out.findings.checks.iter().find(|c| c.id == "tool_identity").unwrap().status,
            VerifyVerdict::Pass
        );

        // Consecutive [T1, T1, T2] with program [T1 M6, T2 M6] passes!
        let mut t1_t1_t2 = two_t1.clone();
        t1_t1_t2["steps"] = serde_json::json!([
            {"sequence": 1, "name": "Face", "strategy": "face", "toolNumber": 1},
            {"sequence": 2, "name": "Contour", "strategy": "contour", "toolNumber": 1},
            {"sequence": 3, "name": "Spot", "strategy": "drill", "toolNumber": 2}
        ]);
        let t1_t1_t2_bytes = serde_json::to_vec(&t1_t1_t2).unwrap();
        let prog_t1_t2 = good.replace("M5\nM30", "T2 M6\nS6000 M3\nG0 X50.000 Y40.000 Z25.000\nM5\nM30");
        let out_t1_t2 = run_verification(prog_t1_t2.as_bytes(), &t1_t1_t2_bytes, None, &pins).unwrap();
        assert_eq!(out_t1_t2.findings.verdict, VerifyVerdict::Pass);

        // Single step [T1] with duplicate [T1 M6, T1 M6] still fails!
        let dup_m6 = good.replace("M5\nM30", "T1 M6\nG0 X20.000 Y20.000 Z25.000\nM5\nM30");
        let out_dup = run_verification(dup_m6.as_bytes(), GOOD_CTX, None, &pins).unwrap();
        assert_eq!(
            out_dup.findings.checks.iter().find(|c| c.id == "tool_identity").unwrap().status,
            VerifyVerdict::Fail
        );

        // [T1, T2, T1] with program [T1 M6, T2 M6] (missing return to T1) fails!
        let mut t1_t2_t1 = two_t1.clone();
        t1_t2_t1["steps"] = serde_json::json!([
            {"sequence": 1, "name": "Op1", "strategy": "face", "toolNumber": 1},
            {"sequence": 2, "name": "Op2", "strategy": "drill", "toolNumber": 2},
            {"sequence": 3, "name": "Op3", "strategy": "contour", "toolNumber": 1}
        ]);
        let out_missing = run_verification(
            prog_t1_t2.as_bytes(),
            &serde_json::to_vec(&t1_t2_t1).unwrap(),
            None,
            &pins,
        )
        .unwrap();
        assert_eq!(
            out_missing.findings.checks.iter().find(|c| c.id == "tool_identity").unwrap().status,
            VerifyVerdict::Fail
        );
    }

    #[test]
    fn bigrat_try_cmp_overflow_fails_closed_to_unknown() {
        // Construct two distinct rationals > 2048 bits whose cross-multiplication exceeds MAX_BIG_BITS (4096):
        // r1 = (2^2100 + 1) / 2^2100 and r2 = (2^2100 + 2) / (2^2100 + 1).
        // Both round to 1.0 in f64, so any silent f64 fallback would falsely report Ordering::Equal!
        let p = BigUint::one().shl(2100).unwrap();
        let p_plus_1 = p.add_u32(1).unwrap();
        let p_plus_2 = p.add_u32(2).unwrap();
        let r1 = BigRat::new(BigInt { neg: false, mag: p_plus_1.clone() }, p).unwrap();
        let r2 = BigRat::new(BigInt { neg: false, mag: p_plus_2 }, p_plus_1).unwrap();
        assert_eq!(r1.to_f64_approx(), 1.0);
        assert_eq!(r2.to_f64_approx(), 1.0);
        assert_eq!(r1.try_cmp(&r2), None, "cross-multiplication > MAX_BIG_BITS must fail closed");
        let mut v = vec![r1.clone(), r2.clone()];
        assert_eq!(try_sort_dedup_rats(&mut v), None);

        // Stage 2 exact predicates fail closed (`None`) on bit-budget overflow, never returning false Safe/Violated.
        let box_ex = ExactBounds {
            min: [BigRat::zero(), BigRat::zero(), BigRat::from_i64(-20)],
            max: [BigRat::from_i64(100), BigRat::from_i64(80), BigRat::from_i64(-2)],
        };
        let z_over = BigRat::from_i64(-2).sub(&r1).unwrap(); // -3 - 2^-2100
        let a_ex = [BigRat::from_i64(10), BigRat::from_i64(10), BigRat::from_i64(5)];
        let b_ex = [BigRat::from_i64(10), BigRat::from_i64(10), z_over];
        let zero = BigRat::zero();
        let stick = BigRat::from_i64(45);
        let rad = BigRat::from_i64(5);
        assert_eq!(
            witness_exact_penetration(&a_ex, &b_ex, &box_ex, &rad, &zero, &stick, &r2),
            None,
            "Stage 2 witness must return None on try_cmp overflow"
        );
        assert_eq!(
            check_point_exact_penetration(&a_ex, &b_ex, &box_ex, &rad, &zero, &stick, &r2, &BigRat::one()),
            None
        );
        assert_eq!(
            witness_exact_closed_contact(&a_ex, &b_ex, &box_ex, &r1, &zero, &r2),
            None
        );
        assert_eq!(
            witness_exact_nonhybrid_clearance_violation(&a_ex, &b_ex, &box_ex, &rad, &zero, &stick, &r2),
            None
        );
        let id_rat: [BigRat; 16] = [
            BigRat::one(), BigRat::zero(), BigRat::zero(), BigRat::zero(),
            BigRat::zero(), BigRat::one(), BigRat::zero(), BigRat::zero(),
            BigRat::zero(), BigRat::zero(), BigRat::one(), BigRat::zero(),
            BigRat::zero(), BigRat::zero(), BigRat::zero(), BigRat::one(),
        ];
        assert_eq!(
            exact_full_circle_beyond(
                &[r1.clone(), BigRat::zero(), BigRat::zero()],
                &[r2.clone(), BigRat::zero()],
                &id_rat,
                0,
                &BigRat::zero(),
                &BigRat::from_i64(500),
            ),
            None
        );

        // Stage 1 straddling at extra_unc == 0.0 (from irrational sqrt(2) distance at corner (100,80))
        // combined with overflowing Stage 2 ExactLinearArgs -> MUST unconditionally fail closed to Unknown!
        let box_f64 = BoundsMm { min: [0.0, 0.0, -20.0], max: [100.0, 80.0, -2.0] };
        let cyl = CylinderSpec {
            radius: 5.0,
            z_off_lo: 0.0,
            z_off_hi: 45.0,
            component: ToolComponent::CuttingFlute,
            flute_length_for_label: None,
        };
        let lim_irr = (5.0 - 2.0_f64.sqrt()).next_down();
        let rep_zero_unc = swept_cylinder_box_penetration_internal(
            [101.0, 81.0, -10.0],
            [101.0, 81.0, -10.0],
            cyl,
            &box_f64,
            lim_irr,
            0.0,
            Some(ExactLinearArgs {
                a: &a_ex,
                b: &b_ex,
                box_b: &box_ex,
                radius: &rad,
                z_off_lo: &zero,
                z_off_hi: &stick,
                limit: &r2,
            }),
        );
        assert!(
            rep_zero_unc.interval_mm.lo <= lim_irr && rep_zero_unc.interval_mm.hi > lim_irr,
            "expected Stage 1 to straddle irrational limit: {:?}",
            rep_zero_unc.interval_mm
        );
        assert_eq!(rep_zero_unc.verdict, BoundVerdict::Unknown);
    }
}
