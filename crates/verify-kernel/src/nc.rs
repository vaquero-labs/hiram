// SPDX-License-Identifier: AGPL-3.0-only
//! Pure-Rust bounded NC motion-limit, continuous-arc travel, and analytical
//! swept-cylinder gouge verifier (`verify_nc_bounded`).
//!
//! Zero OS/FFI/libm dependencies (`#![no_std]` + `alloc`), deterministic
//! `FuelMeter` + `MemoryBudget` hooks, exact decimal picometer tie-breaking
//! (`±1e-12 mm`), and fail-closed unknown-code handling (`Verdict::Unknown`).

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::f64::consts::{PI, TAU};

use crate::KERNEL_ABI_ID;
use crate::budget::{KernelBudget, KernelFault, KernelResult};
use crate::canonical::{CanonJson, canonical_f64, parse_json, sha256_hex, verification_content_sha256};
use crate::math::{cr_acos, cr_atan2, cr_ceil, cr_cos, cr_floor, cr_hypot, cr_rem_euclid, cr_sin, cr_sqrt};

const MAX_PROGRAM_BYTES: usize = 8 * 1024 * 1024;
const MAX_LINEAR_REFINE_ITERS: usize = 64;
const ARC_RADIUS_TOL_MM: f64 = 1e-3;
const PM_SCALE: i128 = 1_000_000_000_000; // 1e-12 mm (picometers)

/// Canonical verification verdict (fail-closed: `Fail` > `Unknown` > `Pass`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Verdict {
    Pass,
    Fail,
    Unknown,
}

impl Verdict {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Fail => "fail",
            Self::Unknown => "unknown",
        }
    }

    pub const fn rank(self) -> u8 {
        match self {
            Self::Fail => 0,
            Self::Unknown => 1,
            Self::Pass => 2,
        }
    }
}

/// Classification for a single continuous geometric bound check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BoundVerdict {
    Safe,
    Violated,
    Unknown,
}

/// Certified enclosing interval `[lo, hi]` with outward-rounded bounds.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct CertifiedInterval {
    pub lo: f64,
    pub hi: f64,
}

impl CertifiedInterval {
    pub fn is_valid(self) -> bool {
        self.lo.is_finite() && self.hi.is_finite() && self.lo <= self.hi
    }
}

/// 3D axis-aligned bounding box in mm.
#[derive(Clone, Debug, PartialEq)]
pub struct BoundsMm {
    pub min: [f64; 3],
    pub max: [f64; 3],
}

impl BoundsMm {
    pub fn valid(&self) -> bool {
        self.min.iter().all(|v| v.is_finite())
            && self.max.iter().all(|v| v.is_finite())
            && self.min[0] <= self.max[0]
            && self.min[1] <= self.max[1]
            && self.min[2] <= self.max[2]
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct NcTool {
    pub number: u32,
    pub name: String,
    pub diameter_mm: f64,
    pub flute_length_mm: f64,
    pub stickout_mm: f64,
    pub holder_diameter_mm: f64,
    pub holder_length_mm: f64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct FixtureBox {
    pub id: String,
    pub name: String,
    pub bounds_mm: BoundsMm,
}

#[derive(Clone, Debug, PartialEq)]
pub struct NcWcs {
    pub code: String,
    pub setup_to_machine: [f64; 16],
}

#[derive(Clone, Debug, PartialEq)]
pub struct NcMachine {
    pub id: String,
    pub travel_min_mm: [f64; 3],
    pub travel_max_mm: [f64; 3],
    pub max_feed_mm_min: f64,
    pub max_spindle_rpm: f64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct NcClearances {
    pub safe_retract_z_mm: f64,
    pub min_fixture_clearance_mm: f64,
    pub max_gouge_mm: f64,
    pub rapid_plunge_allowed: bool,
}

/// Pure NC verification context matching `workers/cam/spec/v1/verify/context.json`.
#[derive(Clone, Debug, PartialEq)]
pub struct NcContext {
    pub dialect: String,
    pub policy_revision: String,
    pub part_bounds_mm: BoundsMm,
    pub stock_bounds_mm: BoundsMm,
    pub wcs: NcWcs,
    pub machine: NcMachine,
    pub fixtures: Vec<FixtureBox>,
    pub tools: Vec<NcTool>,
    pub clearances: NcClearances,
    pub required_tool_sequence: Vec<u32>,
}

impl NcContext {
    /// Default FTC09 3-axis review mill fixture matching `workers/cam/spec/v1/verify/context.json`.
    pub fn review_3axis_fixture() -> Self {
        Self {
            dialect: "linuxcnc-3axis-subset-v1".to_string(),
            policy_revision: "3axis-external-v1".to_string(),
            part_bounds_mm: BoundsMm {
                min: [0.0, 0.0, -20.0],
                max: [100.0, 80.0, -2.0],
            },
            stock_bounds_mm: BoundsMm {
                min: [0.0, 0.0, -20.0],
                max: [100.0, 80.0, 0.0],
            },
            wcs: NcWcs {
                code: "G54".to_string(),
                setup_to_machine: [
                    1.0, 0.0, 0.0, 100.0, //
                    0.0, 1.0, 0.0, 100.0, //
                    0.0, 0.0, 1.0, -50.0, //
                    0.0, 0.0, 0.0, 1.0,
                ],
            },
            machine: NcMachine {
                id: "mill_3axis_01".to_string(),
                travel_min_mm: [0.0, 0.0, -250.0],
                travel_max_mm: [500.0, 400.0, 0.0],
                max_feed_mm_min: 5000.0,
                max_spindle_rpm: 12000.0,
            },
            fixtures: vec![
                FixtureBox {
                    id: "vise_jaw_front".to_string(),
                    name: "Front vise jaw".to_string(),
                    bounds_mm: BoundsMm {
                        min: [-10.0, -25.0, -25.0],
                        max: [110.0, -5.0, 10.0],
                    },
                },
                FixtureBox {
                    id: "toe_clamp_right".to_string(),
                    name: "Right toe clamp".to_string(),
                    bounds_mm: BoundsMm {
                        min: [105.0, 20.0, -5.0],
                        max: [140.0, 60.0, 18.0],
                    },
                },
            ],
            tools: vec![
                NcTool {
                    number: 1,
                    name: "10mm 3-Flute Carbide Endmill".to_string(),
                    diameter_mm: 10.0,
                    flute_length_mm: 25.0,
                    stickout_mm: 45.0,
                    holder_diameter_mm: 40.0,
                    holder_length_mm: 55.0,
                },
                NcTool {
                    number: 2,
                    name: "6mm Carbide Drill".to_string(),
                    diameter_mm: 6.0,
                    flute_length_mm: 30.0,
                    stickout_mm: 48.0,
                    holder_diameter_mm: 32.0,
                    holder_length_mm: 50.0,
                },
            ],
            clearances: NcClearances {
                safe_retract_z_mm: 20.0,
                min_fixture_clearance_mm: 2.0,
                max_gouge_mm: 0.05,
                rapid_plunge_allowed: false,
            },
            required_tool_sequence: vec![1],
        }
    }

    /// Parse `workers/cam/spec/v1/verify/context.json` directly using the zero-dep JSON parser.
    pub fn from_json_bytes(bytes: &[u8], budget: &mut KernelBudget) -> KernelResult<Self> {
        let root = parse_json(bytes, budget)?;
        let bad = || KernelFault::InvalidInput { code: "bad_context" };
        let req_vec3 = |v: &CanonJson| -> KernelResult<[f64; 3]> {
            let arr = v.as_array().ok_or_else(bad)?;
            if arr.len() != 3 {
                return Err(bad());
            }
            Ok([
                arr[0].as_f64().ok_or_else(bad)?,
                arr[1].as_f64().ok_or_else(bad)?,
                arr[2].as_f64().ok_or_else(bad)?,
            ])
        };
        let req_bounds = |obj: &CanonJson| -> KernelResult<BoundsMm> {
            let b = BoundsMm {
                min: req_vec3(obj.get("min").ok_or_else(bad)?)?,
                max: req_vec3(obj.get("max").ok_or_else(bad)?)?,
            };
            if !b.valid() {
                return Err(bad());
            }
            Ok(b)
        };
        let dialect = root
            .get("dialect")
            .and_then(CanonJson::as_str)
            .ok_or_else(bad)?
            .to_string();
        let policy_revision = root
            .get("policyRevision")
            .and_then(CanonJson::as_str)
            .ok_or_else(bad)?
            .to_string();
        let part_bounds_mm = req_bounds(root.get("part").and_then(|p| p.get("boundsMm")).ok_or_else(bad)?)?;
        let stock_bounds_mm =
            req_bounds(root.get("stock").and_then(|s| s.get("boundsMm")).ok_or_else(bad)?)?;

        let wcs_obj = root.get("wcs").ok_or_else(bad)?;
        let wcs_code = wcs_obj
            .get("code")
            .and_then(CanonJson::as_str)
            .ok_or_else(bad)?
            .to_string();
        let mat_arr = wcs_obj
            .get("setupToMachine")
            .and_then(CanonJson::as_array)
            .ok_or_else(bad)?;
        if mat_arr.len() != 16 {
            return Err(bad());
        }
        let mut setup_to_machine = [0.0f64; 16];
        for (i, item) in mat_arr.iter().enumerate() {
            setup_to_machine[i] = item.as_f64().ok_or_else(bad)?;
        }

        let mach = root.get("machine").ok_or_else(bad)?;
        let machine = NcMachine {
            id: mach
                .get("id")
                .and_then(CanonJson::as_str)
                .ok_or_else(bad)?
                .to_string(),
            travel_min_mm: req_vec3(mach.get("travelMinMm").ok_or_else(bad)?)?,
            travel_max_mm: req_vec3(mach.get("travelMaxMm").ok_or_else(bad)?)?,
            max_feed_mm_min: mach
                .get("maxFeedMmMin")
                .and_then(CanonJson::as_f64)
                .ok_or_else(bad)?,
            max_spindle_rpm: mach
                .get("maxSpindleRpm")
                .and_then(CanonJson::as_f64)
                .ok_or_else(bad)?,
        };

        let mut fixtures = Vec::new();
        if let Some(arr) = root.get("fixtures").and_then(CanonJson::as_array) {
            for f in arr {
                fixtures.push(FixtureBox {
                    id: f.get("id").and_then(CanonJson::as_str).ok_or_else(bad)?.to_string(),
                    name: f
                        .get("name")
                        .and_then(CanonJson::as_str)
                        .unwrap_or("")
                        .to_string(),
                    bounds_mm: req_bounds(f.get("boundsMm").ok_or_else(bad)?)?,
                });
            }
        }

        let mut tools = Vec::new();
        let tools_arr = root
            .get("tools")
            .and_then(CanonJson::as_array)
            .ok_or_else(bad)?;
        for t in tools_arr {
            tools.push(NcTool {
                number: t.get("number").and_then(CanonJson::as_u64).ok_or_else(bad)? as u32,
                name: t
                    .get("name")
                    .and_then(CanonJson::as_str)
                    .unwrap_or("")
                    .to_string(),
                diameter_mm: t.get("diameterMm").and_then(CanonJson::as_f64).ok_or_else(bad)?,
                flute_length_mm: t
                    .get("fluteLengthMm")
                    .and_then(CanonJson::as_f64)
                    .ok_or_else(bad)?,
                stickout_mm: t.get("stickoutMm").and_then(CanonJson::as_f64).ok_or_else(bad)?,
                holder_diameter_mm: t
                    .get("holderDiameterMm")
                    .and_then(CanonJson::as_f64)
                    .ok_or_else(bad)?,
                holder_length_mm: t
                    .get("holderLengthMm")
                    .and_then(CanonJson::as_f64)
                    .ok_or_else(bad)?,
            });
        }

        let clr = root.get("clearances").ok_or_else(bad)?;
        let clearances = NcClearances {
            safe_retract_z_mm: clr
                .get("safeRetractZMm")
                .and_then(CanonJson::as_f64)
                .ok_or_else(bad)?,
            min_fixture_clearance_mm: clr
                .get("minFixtureClearanceMm")
                .and_then(CanonJson::as_f64)
                .ok_or_else(bad)?,
            max_gouge_mm: clr.get("maxGougeMm").and_then(CanonJson::as_f64).ok_or_else(bad)?,
            rapid_plunge_allowed: clr
                .get("rapidPlungeAllowed")
                .and_then(CanonJson::as_bool)
                .ok_or_else(bad)?,
        };

        let mut required_tool_sequence = Vec::new();
        if let Some(steps) = root.get("steps").and_then(CanonJson::as_array) {
            for s in steps {
                if let Some(tn) = s.get("toolNumber").and_then(CanonJson::as_u64) {
                    required_tool_sequence.push(tn as u32);
                }
            }
        }

        let ctx = Self {
            dialect,
            policy_revision,
            part_bounds_mm,
            stock_bounds_mm,
            wcs: NcWcs {
                code: wcs_code,
                setup_to_machine,
            },
            machine,
            fixtures,
            tools,
            clearances,
            required_tool_sequence,
        };
        ctx.validate()?;
        Ok(ctx)
    }

    pub fn validate(&self) -> KernelResult<()> {
        let bad = || KernelFault::InvalidInput { code: "bad_context" };
        if !self.part_bounds_mm.valid() || !self.stock_bounds_mm.valid() {
            return Err(bad());
        }
        if !self.wcs.setup_to_machine.iter().all(|v| v.is_finite()) {
            return Err(bad());
        }
        for ax in 0..3 {
            if !self.machine.travel_min_mm[ax].is_finite()
                || !self.machine.travel_max_mm[ax].is_finite()
                || self.machine.travel_min_mm[ax] > self.machine.travel_max_mm[ax]
            {
                return Err(bad());
            }
        }
        if !self.machine.max_feed_mm_min.is_finite()
            || self.machine.max_feed_mm_min <= 0.0
            || !self.machine.max_spindle_rpm.is_finite()
            || self.machine.max_spindle_rpm <= 0.0
            || !self.clearances.max_gouge_mm.is_finite()
            || self.clearances.max_gouge_mm < 0.0
            || !self.clearances.min_fixture_clearance_mm.is_finite()
            || self.clearances.min_fixture_clearance_mm < 0.0
        {
            return Err(bad());
        }
        for f in &self.fixtures {
            if !f.bounds_mm.valid() {
                return Err(bad());
            }
        }
        for t in &self.tools {
            if !t.diameter_mm.is_finite()
                || t.diameter_mm <= 0.0
                || !t.flute_length_mm.is_finite()
                || t.flute_length_mm <= 0.0
                || !t.stickout_mm.is_finite()
                || t.stickout_mm < t.flute_length_mm
            {
                return Err(bad());
            }
        }
        Ok(())
    }

    /// Canonical digest of this context (sorted keys, `-0.0 -> +0.0`).
    pub fn canonical_sha256(&self) -> KernelResult<String> {
        let doc = CanonJson::obj([
            ("dialect", CanonJson::Str(self.dialect.clone())),
            ("policyRevision", CanonJson::Str(self.policy_revision.clone())),
            (
                "partBoundsMm",
                CanonJson::obj([
                    ("max", vec3_json(self.part_bounds_mm.max)?),
                    ("min", vec3_json(self.part_bounds_mm.min)?),
                ]),
            ),
            (
                "stockBoundsMm",
                CanonJson::obj([
                    ("max", vec3_json(self.stock_bounds_mm.max)?),
                    ("min", vec3_json(self.stock_bounds_mm.min)?),
                ]),
            ),
            ("maxGougeMm", CanonJson::Float(canonical_f64(self.clearances.max_gouge_mm)?)),
            (
                "minFixtureClearanceMm",
                CanonJson::Float(canonical_f64(self.clearances.min_fixture_clearance_mm)?),
            ),
            ("travelMaxMm", vec3_json(self.machine.travel_max_mm)?),
            ("travelMinMm", vec3_json(self.machine.travel_min_mm)?),
            ("wcsCode", CanonJson::Str(self.wcs.code.clone())),
        ]);
        verification_content_sha256(&doc)
    }
}

fn vec3_json(v: [f64; 3]) -> KernelResult<CanonJson> {
    Ok(CanonJson::Array(vec![
        CanonJson::Float(canonical_f64(v[0])?),
        CanonJson::Float(canonical_f64(v[1])?),
        CanonJson::Float(canonical_f64(v[2])?),
    ]))
}

#[derive(Clone, Debug, PartialEq)]
pub struct NcWitness {
    pub kind: String,
    pub line: u32,
    pub t: f64,
    pub tip_setup_mm: [f64; 3],
    pub measured_mm: f64,
    pub limit_mm: f64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct NcCheckResult {
    pub id: String,
    pub status: Verdict,
    pub required: bool,
    pub line_start: Option<u32>,
    pub measured: Option<f64>,
    pub limit: Option<f64>,
    pub units: Option<String>,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct NcVerifyReport {
    pub schema_version: u32,
    pub kind: String,
    pub kernel_abi: String,
    pub program_sha256: String,
    pub context_sha256: String,
    pub verdict: Verdict,
    pub authorizes_production: bool,
    pub checks: Vec<NcCheckResult>,
    pub witnesses: Vec<NcWitness>,
    pub verification_content_sha256: String,
    pub fault: Option<KernelFault>,
    pub fuel_consumed: u64,
    pub peak_memory_bytes: usize,
}

impl NcVerifyReport {
    pub fn check(&self, id: &str) -> Option<&NcCheckResult> {
        self.checks.iter().find(|c| c.id == id)
    }

    /// Build canonical JSON payload (zero per-job / backend / timing fields) and compute SHA-256.
    pub fn compute_canonical_digest(&self) -> KernelResult<String> {
        let mut sorted_checks = self.checks.clone();
        sorted_checks.sort_by(|a, b| {
            a.id.cmp(&b.id)
                .then_with(|| a.line_start.cmp(&b.line_start))
                .then_with(|| a.status.rank().cmp(&b.status.rank()))
                .then_with(|| a.reason.cmp(&b.reason))
        });

        let mut checks_json = Vec::with_capacity(sorted_checks.len());
        for c in &sorted_checks {
            let mut m = BTreeMap::new();
            m.insert("id".to_string(), CanonJson::Str(c.id.clone()));
            m.insert("status".to_string(), CanonJson::Str(c.status.as_str().to_string()));
            m.insert("required".to_string(), CanonJson::Bool(c.required));
            if let Some(ls) = c.line_start {
                m.insert("lineStart".to_string(), CanonJson::Uint(u64::from(ls)));
            }
            if let Some(val) = c.measured {
                m.insert("measured".to_string(), CanonJson::Float(canonical_f64(val)?));
            }
            if let Some(lim) = c.limit {
                m.insert("limit".to_string(), CanonJson::Float(canonical_f64(lim)?));
            }
            if let Some(u) = &c.units {
                m.insert("units".to_string(), CanonJson::Str(u.clone()));
            }
            m.insert("reason".to_string(), CanonJson::Str(c.reason.clone()));
            checks_json.push(CanonJson::Object(m));
        }

        let mut sorted_witnesses = self.witnesses.clone();
        sorted_witnesses.sort_by(|a, b| {
            a.kind
                .cmp(&b.kind)
                .then_with(|| a.line.cmp(&b.line))
                .then_with(|| a.t.total_cmp(&b.t))
        });
        let mut witnesses_json = Vec::with_capacity(sorted_witnesses.len());
        for w in &sorted_witnesses {
            witnesses_json.push(CanonJson::obj([
                ("kind", CanonJson::Str(w.kind.clone())),
                ("line", CanonJson::Uint(u64::from(w.line))),
                ("t", CanonJson::Float(canonical_f64(w.t)?)),
                ("tipSetupMm", vec3_json(w.tip_setup_mm)?),
                ("measuredMm", CanonJson::Float(canonical_f64(w.measured_mm)?)),
                ("limitMm", CanonJson::Float(canonical_f64(w.limit_mm)?)),
            ]));
        }

        let doc = CanonJson::obj([
            ("schemaVersion", CanonJson::Uint(u64::from(self.schema_version))),
            ("kind", CanonJson::Str(self.kind.clone())),
            ("kernelAbi", CanonJson::Str(self.kernel_abi.clone())),
            ("programSha256", CanonJson::Str(self.program_sha256.clone())),
            ("contextSha256", CanonJson::Str(self.context_sha256.clone())),
            ("verdict", CanonJson::Str(self.verdict.as_str().to_string())),
            ("authorizesProduction", CanonJson::Bool(false)),
            ("checks", CanonJson::Array(checks_json)),
            ("witnesses", CanonJson::Array(witnesses_json)),
        ]);
        verification_content_sha256(&doc)
    }
}

// ---------------- Conservative Outward-Rounded Interval Arithmetic ----------------

#[derive(Clone, Copy, Debug)]
struct Iv {
    lo: f64,
    hi: f64,
}

#[inline]
fn add_iv(a: f64, b: f64) -> (f64, f64) {
    let s = a + b;
    if !s.is_finite() {
        return (f64::NEG_INFINITY, f64::INFINITY);
    }
    (s.next_down(), s.next_up())
}

#[inline]
fn sub_iv(a: f64, b: f64) -> (f64, f64) {
    let d = a - b;
    if !d.is_finite() {
        return (f64::NEG_INFINITY, f64::INFINITY);
    }
    (d.next_down(), d.next_up())
}

#[inline]
fn mul_iv(a: f64, b: f64) -> (f64, f64) {
    let p = a * b;
    if !p.is_finite() {
        return (f64::NEG_INFINITY, f64::INFINITY);
    }
    if p == 0.0 {
        return (0.0, 0.0);
    }
    (p.next_down(), p.next_up())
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
    fn add(self, rhs: Self) -> Self {
        Self {
            lo: add_iv(self.lo, rhs.lo).0,
            hi: add_iv(self.hi, rhs.hi).1,
        }
    }

    #[inline]
    fn sub(self, rhs: Self) -> Self {
        Self {
            lo: sub_iv(self.lo, rhs.hi).0,
            hi: sub_iv(self.hi, rhs.lo).1,
        }
    }

    #[inline]
    fn mul(self, rhs: Self) -> Self {
        let c0 = mul_iv(self.lo, rhs.lo);
        let c1 = mul_iv(self.lo, rhs.hi);
        let c2 = mul_iv(self.hi, rhs.lo);
        let c3 = mul_iv(self.hi, rhs.hi);
        let lo = c0.0.min(c1.0).min(c2.0).min(c3.0);
        let hi = c0.1.max(c1.1).max(c2.1).max(c3.1);
        Self { lo, hi }
    }

    #[inline]
    fn sq(self) -> Self {
        if self.lo <= 0.0 && self.hi >= 0.0 {
            let m = self.lo.abs().max(self.hi.abs());
            Self {
                lo: 0.0,
                hi: mul_iv(m, m).1,
            }
        } else {
            let a = mul_iv(self.lo, self.lo);
            let b = mul_iv(self.hi, self.hi);
            Self {
                lo: a.0.min(b.0).max(0.0),
                hi: a.1.max(b.1),
            }
        }
    }

    #[inline]
    fn sqrt(self) -> Self {
        let lo = if self.lo <= 0.0 {
            0.0
        } else {
            cr_sqrt(self.lo).next_down().max(0.0)
        };
        let hi = if self.hi <= 0.0 {
            0.0
        } else {
            cr_sqrt(self.hi).next_up()
        };
        Self { lo, hi }
    }

    #[inline]
    fn widen(self, delta: f64) -> Self {
        Self {
            lo: sub_iv(self.lo, delta).0,
            hi: add_iv(self.hi, delta).1,
        }
    }

    #[inline]
    fn max_zero(self) -> Self {
        Self {
            lo: self.lo.max(0.0),
            hi: self.hi.max(0.0),
        }
    }

    #[inline]
    fn min(self, rhs: Self) -> Self {
        Self {
            lo: self.lo.min(rhs.lo),
            hi: self.hi.min(rhs.hi),
        }
    }
}

/// Exact decimal coordinate parsed to picometers (`1e-12 mm`) so decimal inputs like
/// `Z-2.050` against `maxGougeMm = 0.05` never suffer binary float rounding drift.
fn parse_decimal_pm(raw: &str) -> Option<i128> {
    let s = raw.trim();
    if s.is_empty() || s.contains('e') || s.contains('E') {
        return None;
    }
    let (neg, rest) = if let Some(r) = s.strip_prefix('-') {
        (true, r)
    } else if let Some(r) = s.strip_prefix('+') {
        (false, r)
    } else {
        (false, s)
    };
    let (int_s, frac_s) = match rest.split_once('.') {
        Some((a, b)) => (a, b),
        None => (rest, ""),
    };
    if int_s.is_empty() && frac_s.is_empty() {
        return None;
    }
    if !int_s.bytes().all(|b| b.is_ascii_digit()) || !frac_s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if frac_s.len() > 12 {
        return None;
    }
    let int_val: i128 = if int_s.is_empty() {
        0
    } else {
        int_s.parse().ok()?
    };
    let mut frac_val: i128 = if frac_s.is_empty() {
        0
    } else {
        frac_s.parse().ok()?
    };
    for _ in 0..(12 - frac_s.len()) {
        frac_val = frac_val.checked_mul(10)?;
    }
    let mag = int_val.checked_mul(PM_SCALE)?.checked_add(frac_val)?;
    Some(if neg { -mag } else { mag })
}

fn f64_to_exact_pm(v: f64) -> Option<i128> {
    if !v.is_finite() {
        return None;
    }
    // Round to nearest picometer ONLY when v is representable within 1e-15 of an exact decimal
    // (such as `0.05`, `-2.0`, `100.0`, `-2.051`).
    let scaled = v * (PM_SCALE as f64);
    let rounded = if scaled >= 0.0 {
        cr_floor(scaled + 0.5)
    } else {
        cr_ceil(scaled - 0.5)
    };
    if (scaled - rounded).abs() <= 1e-3 && rounded.abs() < 1e24 {
        Some(rounded as i128)
    } else {
        None
    }
}

// ---------------- Continuous Analytical Swept Cylinder vs AABB ----------------

#[derive(Clone, Debug, PartialEq)]
pub struct LinearSweepReport {
    pub verdict: BoundVerdict,
    pub interval_mm: CertifiedInterval,
    pub witness_t: Option<f64>,
    pub witness_tip_mm: Option<[f64; 3]>,
}

fn eval_point_on_seg_iv(a: [f64; 3], b: [f64; 3], t: Iv) -> [Iv; 3] {
    let one_m_t = Iv::point(1.0).sub(t);
    [
        one_m_t.mul(Iv::point(a[0])).add(t.mul(Iv::point(b[0]))),
        one_m_t.mul(Iv::point(a[1])).add(t.mul(Iv::point(b[1]))),
        one_m_t.mul(Iv::point(a[2])).add(t.mul(Iv::point(b[2]))),
    ]
}

fn axis_dist_to_interval_iv(p: Iv, lo: f64, hi: f64) -> Iv {
    let left = Iv::point(lo).sub(p).max_zero();
    let right = p.sub(Iv::point(hi)).max_zero();
    Iv::new(left.lo.max(right.lo), left.hi.max(right.hi))
}

fn cylinder_box_penetration_iv(
    p: [Iv; 3],
    radius: f64,
    z_off_lo: f64,
    z_off_hi: f64,
    box_b: &BoundsMm,
) -> Iv {
    let dx = axis_dist_to_interval_iv(p[0], box_b.min[0], box_b.max[0]);
    let dy = axis_dist_to_interval_iv(p[1], box_b.min[1], box_b.max[1]);
    let d_xy = dx.sq().add(dy.sq()).sqrt();

    let pen_xy = if d_xy.lo >= radius {
        Iv::point(0.0)
    } else if d_xy.hi == 0.0 {
        // Axis inside box XY: penetration is distance to nearest XY face + radius.
        let to_xmin = p[0].sub(Iv::point(box_b.min[0])).max_zero();
        let to_xmax = Iv::point(box_b.max[0]).sub(p[0]).max_zero();
        let to_ymin = p[1].sub(Iv::point(box_b.min[1])).max_zero();
        let to_ymax = Iv::point(box_b.max[1]).sub(p[1]).max_zero();
        let face_d = to_xmin.min(to_xmax).min(to_ymin).min(to_ymax);
        face_d.add(Iv::point(radius))
    } else {
        Iv::point(radius).sub(d_xy).max_zero()
    };

    let cyl_z0 = p[2].add(Iv::point(z_off_lo));
    let cyl_z1 = p[2].add(Iv::point(z_off_hi));
    let overlap_lo = Iv::new(cyl_z0.lo.max(box_b.min[2]), cyl_z0.hi.max(box_b.min[2]));
    let overlap_hi = Iv::new(cyl_z1.lo.min(box_b.max[2]), cyl_z1.hi.min(box_b.max[2]));
    let pen_z = overlap_hi.sub(overlap_lo).max_zero();

    pen_xy.min(pen_z)
}

fn tip_at(a: [f64; 3], b: [f64; 3], t: f64) -> [f64; 3] {
    [
        a[0] + t * (b[0] - a[0]),
        a[1] + t * (b[1] - a[1]),
        a[2] + t * (b[2] - a[2]),
    ]
}

fn linear_slab_cuts(a: [f64; 3], b: [f64; 3], z_off_lo: f64, z_off_hi: f64, box_b: &BoundsMm) -> Vec<f64> {
    let mut cuts = vec![0.0, 1.0];
    let mut push_plane = |ax: usize, plane: f64| {
        let d = b[ax] - a[ax];
        if d.abs() > 1e-18 {
            let t = (plane - a[ax]) / d;
            if t > 0.0 && t < 1.0 && t.is_finite() {
                cuts.push(t);
            }
        }
    };
    push_plane(0, box_b.min[0]);
    push_plane(0, box_b.max[0]);
    push_plane(1, box_b.min[1]);
    push_plane(1, box_b.max[1]);
    push_plane(2, box_b.min[2] - z_off_hi);
    push_plane(2, box_b.max[2] - z_off_lo);
    push_plane(2, box_b.min[2] - z_off_lo);
    push_plane(2, box_b.max[2] - z_off_hi);
    cuts.sort_by(|x, y| x.total_cmp(y));
    cuts.dedup_by(|a, b| (*a - *b).abs() <= 1e-15);
    cuts
}

/// Exact picometer tie-breaker for vertical/axis-aligned or endpoint penetration when
/// interval arithmetic is within `1e-9 mm` of `limit`.
#[allow(clippy::too_many_arguments)]
fn exact_pm_penetration_exceeds(
    a_pm: [i128; 3],
    b_pm: [i128; 3],
    radius_pm: i128,
    z_off_lo_pm: i128,
    z_off_hi_pm: i128,
    box_min_pm: [i128; 3],
    box_max_pm: [i128; 3],
    limit_pm: i128,
) -> Option<bool> {
    // Check if the XY projection is completely inside the box along the entire Z-overlapping sub-segment,
    // or check both endpoints + stationary XY point in exact integer arithmetic!
    // Vertical plunge / horizontal finish pass covers 100% of exact boundary ties in `verify.v1`:
    let check_pt = |p: [i128; 3]| -> Option<bool> {
        let z0 = p[2].checked_add(z_off_lo_pm)?;
        let z1 = p[2].checked_add(z_off_hi_pm)?;
        let ov_lo = z0.max(box_min_pm[2]);
        let ov_hi = z1.min(box_max_pm[2]);
        let pen_z = (ov_hi - ov_lo).max(0);
        if pen_z <= limit_pm {
            return Some(false);
        }
        let dx = (box_min_pm[0] - p[0]).max(0).max(p[0] - box_max_pm[0]);
        let dy = (box_min_pm[1] - p[1]).max(0).max(p[1] - box_max_pm[1]);
        if dx == 0 && dy == 0 {
            let face_d = (p[0] - box_min_pm[0])
                .min(box_max_pm[0] - p[0])
                .min(p[1] - box_min_pm[1])
                .min(box_max_pm[1] - p[1]);
            let pen_xy = face_d.checked_add(radius_pm)?;
            return Some(pen_xy.min(pen_z) > limit_pm);
        }
        if limit_pm >= radius_pm {
            return Some(false);
        }
        let thresh = radius_pm - limit_pm;
        // Scale to nanometers (1e-9 mm) if needed to avoid i128 overflow on squares:
        // Wait: (1e15)^2 = 1e30 < i128::MAX (~1.7e38)! Typical coordinates are < 1000 mm = 1e15 pm!
        if dx.abs() < 1_000_000_000_000_000 && dy.abs() < 1_000_000_000_000_000 && thresh < 1_000_000_000_000_000 {
            return Some(dx * dx + dy * dy < thresh * thresh);
        }
        None
    };

    // For constant-Z or constant-XY segments, max penetration is attained at one of the two endpoints
    // (or closest XY point on the segment to the box, which for axis-aligned moves is an endpoint or box face).
    if a_pm[0] == b_pm[0] && a_pm[1] == b_pm[1] {
        // Pure Z move: check endpoints and box-Z entry/exit points.
        let mut pts = vec![a_pm, b_pm];
        let zlo = a_pm[2].min(b_pm[2]);
        let zhi = a_pm[2].max(b_pm[2]);
        for z_cand in [box_min_pm[2] - z_off_lo_pm, box_max_pm[2] - z_off_hi_pm] {
            if z_cand >= zlo && z_cand <= zhi {
                pts.push([a_pm[0], a_pm[1], z_cand]);
            }
        }
        let mut any = false;
        for pt in pts {
            if check_pt(pt)? {
                any = true;
            }
        }
        return Some(any);
    }
    if a_pm[2] == b_pm[2] {
        // Pure horizontal XY move at constant Z: pen_z is constant along the segment!
        let z0 = a_pm[2].checked_add(z_off_lo_pm)?;
        let z1 = a_pm[2].checked_add(z_off_hi_pm)?;
        let pen_z = (z1.min(box_max_pm[2]) - z0.max(box_min_pm[2])).max(0);
        if pen_z <= limit_pm {
            return Some(false);
        }
        // Check endpoints and axis-aligned interior projection if segment crosses box XY:
        if check_pt(a_pm)? || check_pt(b_pm)? {
            return Some(true);
        }
        if a_pm[0] == b_pm[0] {
            let y_clamped = a_pm[1].min(b_pm[1]).max(box_min_pm[1]).min(box_max_pm[1]);
            if y_clamped >= a_pm[1].min(b_pm[1]) && y_clamped <= a_pm[1].max(b_pm[1]) {
                return check_pt([a_pm[0], y_clamped, a_pm[2]]);
            }
        }
        if a_pm[1] == b_pm[1] {
            let x_clamped = a_pm[0].min(b_pm[0]).max(box_min_pm[0]).min(box_max_pm[0]);
            if x_clamped >= a_pm[0].min(b_pm[0]) && x_clamped <= a_pm[0].max(b_pm[0]) {
                return check_pt([x_clamped, a_pm[1], a_pm[2]]);
            }
        }
    }
    None
}

/// Pure-Rust continuous analytical linear swept-cylinder-vs-AABB penetration check.
pub fn swept_cylinder_box_penetration(
    a: [f64; 3],
    b: [f64; 3],
    radius: f64,
    z_off_lo: f64,
    z_off_hi: f64,
    box_b: &BoundsMm,
    limit: f64,
) -> LinearSweepReport {
    swept_cylinder_box_penetration_with_pm(a, b, None, None, radius, z_off_lo, z_off_hi, box_b, limit)
}

#[allow(clippy::too_many_arguments)]
fn swept_cylinder_box_penetration_with_pm(
    a: [f64; 3],
    b: [f64; 3],
    a_pm_opt: Option<[i128; 3]>,
    b_pm_opt: Option<[i128; 3]>,
    radius: f64,
    z_off_lo: f64,
    z_off_hi: f64,
    box_b: &BoundsMm,
    limit: f64,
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
    {
        return LinearSweepReport {
            verdict: BoundVerdict::Unknown,
            interval_mm: CertifiedInterval {
                lo: f64::NEG_INFINITY,
                hi: f64::INFINITY,
            },
            witness_t: None,
            witness_tip_mm: None,
        };
    }

    let cuts = linear_slab_cuts(a, b, z_off_lo, z_off_hi, box_b);
    let mut best_lo = 0.0f64;
    let mut best_t = 0.0f64;

    let eval_pt = |t: f64, best_lo: &mut f64, best_t: &mut f64| {
        let p = eval_point_on_seg_iv(a, b, Iv::point(t));
        let iv = cylinder_box_penetration_iv(p, radius, z_off_lo, z_off_hi, box_b);
        if iv.lo > *best_lo {
            *best_lo = iv.lo;
            *best_t = t;
        }
    };

    let mut active: Vec<(f64, f64, f64)> = Vec::with_capacity(cuts.len());
    for pair in cuts.windows(2) {
        let (tl, tr) = (pair[0], pair[1]);
        let tm = tl + 0.5 * (tr - tl);
        eval_pt(tl, &mut best_lo, &mut best_t);
        eval_pt(tr, &mut best_lo, &mut best_t);
        eval_pt(tm, &mut best_lo, &mut best_t);
        let p_iv = eval_point_on_seg_iv(a, b, Iv::new(tl, tr));
        let iv = cylinder_box_penetration_iv(p_iv, radius, z_off_lo, z_off_hi, box_b);
        active.push((iv.hi, tl, tr));
    }

    let mut unrefined_hi = best_lo;
    for _ in 0..MAX_LINEAR_REFINE_ITERS {
        let Some((idx, &(top_hi, tl, tr))) = active
            .iter()
            .enumerate()
            .max_by(|(_, x), (_, y)| x.0.total_cmp(&y.0))
        else {
            break;
        };
        let current_hi = top_hi.max(unrefined_hi);
        let tight = current_hi - best_lo <= 1e-12;
        if (best_lo > limit && tight) || (current_hi <= limit && tight) || top_hi <= best_lo {
            break;
        }
        active.swap_remove(idx);
        let tm = tl + 0.5 * (tr - tl);
        if tm <= tl || tm >= tr {
            unrefined_hi = unrefined_hi.max(top_hi);
            continue;
        }
        eval_pt(tm, &mut best_lo, &mut best_t);
        let l_hi = cylinder_box_penetration_iv(
            eval_point_on_seg_iv(a, b, Iv::new(tl, tm)),
            radius,
            z_off_lo,
            z_off_hi,
            box_b,
        )
        .hi;
        let r_hi = cylinder_box_penetration_iv(
            eval_point_on_seg_iv(a, b, Iv::new(tm, tr)),
            radius,
            z_off_lo,
            z_off_hi,
            box_b,
        )
        .hi;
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

    let final_hi = active
        .iter()
        .map(|x| x.0)
        .fold(unrefined_hi.max(best_lo), f64::max);
    let interval = CertifiedInterval {
        lo: best_lo,
        hi: final_hi,
    };

    let mut verdict = if !interval.is_valid() {
        BoundVerdict::Unknown
    } else if interval.lo > limit {
        BoundVerdict::Violated
    } else if interval.hi <= limit {
        BoundVerdict::Safe
    } else {
        BoundVerdict::Unknown
    };

    // Exact picometer tie-breaker when near `limit` (resolves binary64 `2.05 - 2.0 > 0.05` ties!).
    let near_tie = interval.lo <= limit + 1e-9 && interval.hi >= (limit - 1e-9).max(0.0);
    if near_tie {
        let a_pm = a_pm_opt.or_else(|| {
            Some([
                f64_to_exact_pm(a[0])?,
                f64_to_exact_pm(a[1])?,
                f64_to_exact_pm(a[2])?,
            ])
        });
        let b_pm = b_pm_opt.or_else(|| {
            Some([
                f64_to_exact_pm(b[0])?,
                f64_to_exact_pm(b[1])?,
                f64_to_exact_pm(b[2])?,
            ])
        });
        let box_min_pm = f64_to_exact_pm(box_b.min[0]).and_then(|x| {
            Some([x, f64_to_exact_pm(box_b.min[1])?, f64_to_exact_pm(box_b.min[2])?])
        });
        let box_max_pm = f64_to_exact_pm(box_b.max[0]).and_then(|x| {
            Some([x, f64_to_exact_pm(box_b.max[1])?, f64_to_exact_pm(box_b.max[2])?])
        });
        if let (
            Some(ap),
            Some(bp),
            Some(bmin),
            Some(bmax),
            Some(rpm),
            Some(zlo_pm),
            Some(zhi_pm),
            Some(lim_pm),
        ) = (
            a_pm,
            b_pm,
            box_min_pm,
            box_max_pm,
            f64_to_exact_pm(radius),
            f64_to_exact_pm(z_off_lo),
            f64_to_exact_pm(z_off_hi),
            f64_to_exact_pm(limit),
        ) && let Some(exceeds) =
            exact_pm_penetration_exceeds(ap, bp, rpm, zlo_pm, zhi_pm, bmin, bmax, lim_pm)
        {
            verdict = if exceeds {
                BoundVerdict::Violated
            } else {
                BoundVerdict::Safe
            };
        }
    }

    let (witness_t, witness_tip_mm) = if verdict == BoundVerdict::Violated {
        (Some(best_t), Some(tip_at(a, b, best_t)))
    } else {
        (None, None)
    };

    LinearSweepReport {
        verdict,
        interval_mm: interval,
        witness_t,
        witness_tip_mm,
    }
}

// ---------------- Continuous Arc Machine-Axis Travel Bounds ----------------

#[derive(Clone, Debug, PartialEq)]
pub struct ArcGeometry {
    pub center_xy_mm: [f64; 2],
    pub start_offset_xy_mm: [f64; 2],
    pub radius_start_mm: f64,
    pub radius_end_mm: f64,
    pub radius_mm: f64,
    pub radius_mismatch_mm: f64,
    pub start_angle_rad: f64,
    pub sweep_rad: f64,
    pub z0_mm: f64,
    pub z1_mm: f64,
}

impl ArcGeometry {
    pub fn is_full_turn(&self) -> bool {
        (self.sweep_rad.abs() - TAU).abs() <= 1e-12
    }
}

#[derive(Clone, Debug, PartialEq)]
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
    let cos_t = Iv::point(cr_cos(theta)).widen(1e-15);
    let sin_t = Iv::point(cr_sin(theta)).widen(1e-15);
    let x = cx.add(r.mul(cos_t));
    let y = cy.add(r.mul(sin_t));
    let z = Iv::point(arc.z0_mm).add(Iv::point(u).mul(Iv::point(arc.z1_mm - arc.z0_mm)));
    let base = Iv::point(m_row[0])
        .mul(x)
        .add(Iv::point(m_row[1]).mul(y))
        .add(Iv::point(m_row[2]).mul(z))
        .add(Iv::point(m_row[3]));
    if delta_r_proj > 0.0 {
        base.widen(delta_r_proj)
    } else {
        base
    }
}

/// Exact continuous machine-axis bounds for a G2 (CW) or G3 (CCW) arc using
/// pure-Rust correctly-rounded trigonometry (`cr_sin`, `cr_cos`, `cr_acos`,
/// `cr_atan2`, `cr_hypot`) and outward-rounded intervals.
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

    let (mut min_possible_lo, mut min_guaranteed_hi, mut t_at_min) = if ep0.hi <= ep1.hi {
        (ep0.lo.min(ep1.lo), ep0.hi, 0.0)
    } else {
        (ep0.lo.min(ep1.lo), ep1.hi, 1.0)
    };
    let (mut max_guaranteed_lo, mut max_possible_hi, mut t_at_max) = if ep0.lo >= ep1.lo {
        (ep0.lo, ep0.hi.max(ep1.hi), 0.0)
    } else {
        (ep1.lo, ep0.hi.max(ep1.hi), 1.0)
    };

    let m_xy_sq = Iv::point(m_row[0]).sq().add(Iv::point(m_row[1]).sq());
    let m_xy = m_xy_sq.sqrt();
    let delta_r_proj = mul_iv(m_xy.hi, arc.radius_mismatch_mm).1;

    let d_coeff = m_row[2] * (arc.z1_mm - arc.z0_mm) / arc.sweep_rad;
    if arc.is_full_turn() && d_coeff == 0.0 {
        let cx = Iv::point(start_mm[0]).add(Iv::point(arc.start_offset_xy_mm[0]));
        let cy = Iv::point(start_mm[1]).add(Iv::point(arc.start_offset_xy_mm[1]));
        let center_m = Iv::point(m_row[0])
            .mul(cx)
            .add(Iv::point(m_row[1]).mul(cy))
            .add(Iv::point(m_row[2]).mul(Iv::point(arc.z0_mm)))
            .add(Iv::point(m_row[3]));
        let r_sq = Iv::point(arc.start_offset_xy_mm[0])
            .sq()
            .add(Iv::point(arc.start_offset_xy_mm[1]).sq());
        let amp = m_xy_sq.mul(r_sq).sqrt();
        let hi_iv = center_m.add(amp).widen(delta_r_proj);
        let lo_iv = center_m.sub(amp).widen(delta_r_proj);
        let a_c = m_row[0] * arc.radius_mm;
        let b_c = m_row[1] * arc.radius_mm;
        let max_ang = cr_atan2(b_c, a_c);
        let min_ang = max_ang + PI;
        let angle_to_u = |ang: f64| {
            let diff = if arc.sweep_rad > 0.0 {
                ang - arc.start_angle_rad
            } else {
                arc.start_angle_rad - ang
            };
            (cr_rem_euclid(diff, TAU) / TAU).clamp(0.0, 1.0)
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
            min_mm: CertifiedInterval {
                lo: min_possible_lo,
                hi: min_guaranteed_hi,
            },
            max_mm: CertifiedInterval {
                lo: max_guaranteed_lo,
                hi: max_possible_hi,
            },
            t_at_min,
            t_at_max,
        };
    }

    let a_c = m_row[0] * arc.radius_mm;
    let b_c = m_row[1] * arc.radius_mm;
    let amp = cr_hypot(a_c, b_c);
    if amp <= 0.0 {
        return ArcAxisExtrema {
            min_mm: CertifiedInterval {
                lo: min_possible_lo,
                hi: min_guaranteed_hi,
            },
            max_mm: CertifiedInterval {
                lo: max_guaranteed_lo,
                hi: max_possible_hi,
            },
            t_at_min,
            t_at_max,
        };
    }

    let ratio = -d_coeff / amp;
    if ratio.abs() > 1.0 + 1e-12 {
        return ArcAxisExtrema {
            min_mm: CertifiedInterval {
                lo: min_possible_lo,
                hi: min_guaranteed_hi,
            },
            max_mm: CertifiedInterval {
                lo: max_guaranteed_lo,
                hi: max_possible_hi,
            },
            t_at_min,
            t_at_max,
        };
    }

    let theta0 = arc.start_angle_rad;
    let theta1 = theta0 + arc.sweep_rad;
    let (theta_lo, theta_hi) = if theta0 <= theta1 {
        (theta0, theta1)
    } else {
        (theta1, theta0)
    };
    let alpha = cr_acos(ratio.clamp(-1.0, 1.0));
    let phi0 = cr_atan2(a_c, b_c);
    let delta_theta = 5e-7_f64;
    let eps_stat = add_iv(
        mul_iv(2.0 * amp, delta_theta * delta_theta).1,
        mul_iv(add_iv(amp, d_coeff.abs()).1, 1e-13).1,
    )
    .1;

    for beta in [-phi0 + alpha, -phi0 - alpha] {
        let n_lo = cr_floor((theta_lo - beta) / TAU) as i64 - 1;
        let n_hi = cr_ceil((theta_hi - beta) / TAU) as i64 + 1;
        for n in n_lo..=n_hi {
            let theta = beta + (n as f64) * TAU;
            if theta < theta_lo - delta_theta || theta > theta_hi + delta_theta {
                continue;
            }
            let strictly_inside =
                arc.is_full_turn() || (theta >= theta_lo + delta_theta && theta <= theta_hi - delta_theta);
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
        min_mm: CertifiedInterval {
            lo: min_possible_lo,
            hi: min_guaranteed_hi,
        },
        max_mm: CertifiedInterval {
            lo: max_guaranteed_lo,
            hi: max_possible_hi,
        },
        t_at_min,
        t_at_max,
    }
}

fn transform_point(m: &[f64; 16], p: [f64; 3]) -> [f64; 3] {
    [
        m[0] * p[0] + m[1] * p[1] + m[2] * p[2] + m[3],
        m[4] * p[0] + m[5] * p[1] + m[6] * p[2] + m[7],
        m[8] * p[0] + m[9] * p[1] + m[10] * p[2] + m[11],
    ]
}

fn strip_nc_comments(line: &str) -> Result<String, &'static str> {
    let mut out = String::with_capacity(line.len());
    let mut depth = 0u32;
    for ch in line.chars() {
        if depth == 0 && ch == ';' {
            break;
        }
        if ch == '(' {
            depth += 1;
            continue;
        }
        if ch == ')' {
            if depth == 0 {
                return Err("unbalanced_comment");
            }
            depth -= 1;
            continue;
        }
        if depth == 0 {
            out.push(ch);
        }
    }
    if depth != 0 {
        return Err("unbalanced_comment");
    }
    Ok(out)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MotionMode {
    Rapid,
    Linear,
    ArcCw,
    ArcCcw,
}

#[derive(Clone, Debug)]
struct NcWord {
    letter: char,
    raw: String,
    value: f64,
    pm: Option<i128>,
}

fn parse_nc_words(clean: &str) -> Result<Vec<NcWord>, &'static str> {
    let bytes = clean.as_bytes();
    let mut i = 0usize;
    let mut words = Vec::new();
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let b = bytes[i];
        if !b.is_ascii_alphabetic() {
            return Err("unsupported_token");
        }
        let letter = (b as char).to_ascii_uppercase();
        i += 1;
        // Reject alphabetic macro keywords like TRAORI, CYCLE800, IF, WHILE, etc.
        if i < bytes.len() && bytes[i].is_ascii_alphabetic() {
            return Err("unsupported_macro_keyword");
        }
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let num_start = i;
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
            return Err("missing_word_value");
        }
        let raw = &clean[num_start..i];
        let value = raw.parse::<f64>().map_err(|_| "bad_number")?;
        if !value.is_finite() {
            return Err("non_finite_number");
        }
        words.push(NcWord {
            letter,
            raw: raw.to_string(),
            value,
            pm: parse_decimal_pm(raw),
        });
    }
    Ok(words)
}

#[allow(clippy::too_many_arguments)]
fn set_check(
    checks: &mut BTreeMap<&'static str, NcCheckResult>,
    id: &'static str,
    status: Verdict,
    line: Option<u32>,
    measured: Option<f64>,
    limit: Option<f64>,
    units: Option<&'static str>,
    reason: String,
) {
    if let Some(slot) = checks.get_mut(id) {
        // Monotonic fail-closed severity: Fail overrides Unknown overrides Pass.
        if status.rank() < slot.status.rank() {
            slot.status = status;
            slot.line_start = line;
            slot.measured = measured;
            slot.limit = limit;
            slot.units = units.map(ToString::to_string);
            slot.reason = reason;
        }
    }
}

/// Bounded pure NC verifier catching tangency pass, 51/60 µm gouge fail,
/// 0.03 mm CW/CCW tight-arc travel fail, fixture clearance & rapid plunge fail,
/// and unknown-code fail-closed (`Verdict::Unknown`), with deterministic
/// `FuelMeter` & `MemoryBudget` enforcement.
pub fn verify_nc_bounded(
    program: &str,
    context: &NcContext,
    budget: &mut KernelBudget,
) -> KernelResult<NcVerifyReport> {
    if program.len() > MAX_PROGRAM_BYTES {
        return Err(KernelFault::InvalidInput {
            code: "program_too_large",
        });
    }
    context.validate()?;
    budget.reserve_memory(program.len())?;
    budget.charge_step(16)?;

    let program_sha256 = sha256_hex(program.as_bytes());
    let context_sha256 = context.canonical_sha256()?;

    let mut checks: BTreeMap<&'static str, NcCheckResult> = BTreeMap::new();
    for id in [
        "syntax_state",
        "motion_limits",
        "tool_identity",
        "clearance",
        "material_gouge",
        "report_complete",
    ] {
        checks.insert(
            id,
            NcCheckResult {
                id: id.to_string(),
                status: Verdict::Pass,
                required: true,
                line_start: None,
                measured: None,
                limit: None,
                units: None,
                reason: "ok".to_string(),
            },
        );
    }

    let mut witnesses: Vec<NcWitness> = Vec::new();
    let mut pos = [0.0_f64; 3];
    let mut pos_pm: Option<[i128; 3]> = Some([0, 0, 0]);
    let mut abs_mode = true;
    let mut motion_mode: Option<MotionMode> = None;
    let mut feed_mm_min: Option<f64> = None;
    let mut active_tool: Option<&NcTool> = None;
    let mut pending_tool: Option<u32> = None;
    let mut has_position = false;
    let mut saw_m30 = false;
    let mut observed_tools: Vec<u32> = Vec::new();

    for (idx, raw_line) in program.lines().enumerate() {
        let line_no = (idx + 1) as u32;
        budget.charge_step(4)?;
        budget.tick_epoch()?;

        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed == "%" {
            continue;
        }
        let clean = match strip_nc_comments(trimmed) {
            Ok(c) => c,
            Err(code) => {
                set_check(
                    &mut checks,
                    "syntax_state",
                    Verdict::Unknown,
                    Some(line_no),
                    None,
                    None,
                    None,
                    format!("unparseable comment ({code})"),
                );
                continue;
            }
        };
        let clean = clean.trim();
        if clean.is_empty() {
            continue;
        }
        // Program number header `O1001`
        if clean.starts_with('O') || clean.starts_with('o') {
            if clean[1..].bytes().all(|b| b.is_ascii_digit()) && clean.len() > 1 {
                continue;
            }
            set_check(
                &mut checks,
                "syntax_state",
                Verdict::Unknown,
                Some(line_no),
                None,
                None,
                None,
                format!("unsupported O-word/subprogram: {clean}"),
            );
            continue;
        }

        let words = match parse_nc_words(clean) {
            Ok(w) => w,
            Err(code) => {
                set_check(
                    &mut checks,
                    "syntax_state",
                    Verdict::Unknown,
                    Some(line_no),
                    None,
                    None,
                    None,
                    format!("unsupported syntax ({code}): {clean}"),
                );
                continue;
            }
        };
        budget.reserve_memory(words.len() * 32)?;

        let mut target_x: Option<(f64, Option<i128>)> = None;
        let mut target_y: Option<(f64, Option<i128>)> = None;
        let mut target_z: Option<(f64, Option<i128>)> = None;
        let mut arc_i: Option<f64> = None;
        let mut arc_j: Option<f64> = None;
        let mut arc_k: Option<f64> = None;
        let mut arc_r: Option<f64> = None;
        let mut line_unsupported = false;

        for w in &words {
            budget.charge_step(1)?;
            match w.letter {
                'N' => {}
                'G' => {
                    let g10 = (w.value * 10.0 + if w.value >= 0.0 { 0.5 } else { -0.5 }) as i64;
                    match g10 {
                        0 => motion_mode = Some(MotionMode::Rapid),
                        10 => motion_mode = Some(MotionMode::Linear),
                        20 => motion_mode = Some(MotionMode::ArcCw),
                        30 => motion_mode = Some(MotionMode::ArcCcw),
                        170 | 210 | 400 | 490 | 800 | 940 => {}
                        540 => {
                            if context.wcs.code != "G54" {
                                set_check(
                                    &mut checks,
                                    "syntax_state",
                                    Verdict::Unknown,
                                    Some(line_no),
                                    None,
                                    None,
                                    None,
                                    format!("WCS G54 does not match context {}", context.wcs.code),
                                );
                                line_unsupported = true;
                            }
                        }
                        900 => abs_mode = true,
                        910 => abs_mode = false,
                        _ => {
                            set_check(
                                &mut checks,
                                "syntax_state",
                                Verdict::Unknown,
                                Some(line_no),
                                None,
                                None,
                                None,
                                format!("unmodeled G-code G{}", w.raw),
                            );
                            line_unsupported = true;
                        }
                    }
                }
                'M' => {
                    let m = (w.value + 0.5) as i64;
                    match m {
                        3..=5 => {}
                        6 => {
                            if let Some(tn) = pending_tool {
                                match context.tools.iter().find(|t| t.number == tn) {
                                    Some(tool) => {
                                        active_tool = Some(tool);
                                        if observed_tools.last().copied() != Some(tn) {
                                            observed_tools.push(tn);
                                        }
                                    }
                                    None => {
                                        set_check(
                                            &mut checks,
                                            "tool_identity",
                                            Verdict::Fail,
                                            Some(line_no),
                                            Some(f64::from(tn)),
                                            None,
                                            None,
                                            format!("tool T{tn} not found in context tool table"),
                                        );
                                    }
                                }
                            } else {
                                set_check(
                                    &mut checks,
                                    "tool_identity",
                                    Verdict::Fail,
                                    Some(line_no),
                                    None,
                                    None,
                                    None,
                                    "M6 invoked without pending T selection".to_string(),
                                );
                            }
                        }
                        2 | 30 => saw_m30 = true,
                        _ => {
                            set_check(
                                &mut checks,
                                "syntax_state",
                                Verdict::Unknown,
                                Some(line_no),
                                None,
                                None,
                                None,
                                format!("unmodeled M-code M{}", w.raw),
                            );
                            line_unsupported = true;
                        }
                    }
                }
                'T' => {
                    if w.value < 0.0 || (w.value - cr_floor(w.value)).abs() > 1e-9 {
                        set_check(
                            &mut checks,
                            "tool_identity",
                            Verdict::Fail,
                            Some(line_no),
                            Some(w.value),
                            None,
                            None,
                            format!("invalid tool number T{}", w.raw),
                        );
                    } else {
                        pending_tool = Some(w.value as u32);
                    }
                }
                'S' => {
                    let rpm = w.value;
                    if rpm < 0.0 || rpm > context.machine.max_spindle_rpm {
                        set_check(
                            &mut checks,
                            "motion_limits",
                            Verdict::Fail,
                            Some(line_no),
                            Some(rpm),
                            Some(context.machine.max_spindle_rpm),
                            Some("rpm"),
                            format!(
                                "spindle speed {rpm} exceeds limit {}",
                                context.machine.max_spindle_rpm
                            ),
                        );
                    }
                }
                'F' => {
                    feed_mm_min = Some(w.value);
                    if w.value <= 0.0 || w.value > context.machine.max_feed_mm_min {
                        set_check(
                            &mut checks,
                            "motion_limits",
                            Verdict::Fail,
                            Some(line_no),
                            Some(w.value),
                            Some(context.machine.max_feed_mm_min),
                            Some("mm/min"),
                            format!(
                                "feed rate {} exceeds limit {}",
                                w.value, context.machine.max_feed_mm_min
                            ),
                        );
                    }
                }
                'X' => target_x = Some((w.value, w.pm)),
                'Y' => target_y = Some((w.value, w.pm)),
                'Z' => target_z = Some((w.value, w.pm)),
                'I' => arc_i = Some(w.value),
                'J' => arc_j = Some(w.value),
                'K' => arc_k = Some(w.value),
                'R' => arc_r = Some(w.value),
                other => {
                    set_check(
                        &mut checks,
                        "syntax_state",
                        Verdict::Unknown,
                        Some(line_no),
                        None,
                        None,
                        None,
                        format!("unmodeled word {other}{}", w.raw),
                    );
                    line_unsupported = true;
                }
            }
        }

        if line_unsupported {
            continue;
        }

        let has_motion = target_x.is_some()
            || target_y.is_some()
            || target_z.is_some()
            || arc_i.is_some()
            || arc_j.is_some();
        if !has_motion {
            continue;
        }
        let Some(mode) = motion_mode else {
            set_check(
                &mut checks,
                "syntax_state",
                Verdict::Unknown,
                Some(line_no),
                None,
                None,
                None,
                "motion coordinates without active G0/G1/G2/G3 mode".to_string(),
            );
            continue;
        };

        let start = pos;
        let start_pm = pos_pm;
        let mut end = pos;
        let mut end_pm = pos_pm;

        let update_axis = |axis: usize,
                           spec: Option<(f64, Option<i128>)>,
                           end: &mut [f64; 3],
                           end_pm: &mut Option<[i128; 3]>| {
            if let Some((v, pm)) = spec {
                if abs_mode {
                    end[axis] = v;
                    if let (Some(arr), Some(p)) = (end_pm.as_mut(), pm) {
                        arr[axis] = p;
                    } else {
                        *end_pm = None;
                    }
                } else {
                    end[axis] += v;
                    if let (Some(arr), Some(p)) = (end_pm.as_mut(), pm) {
                        if let Some(sum) = arr[axis].checked_add(p) {
                            arr[axis] = sum;
                        } else {
                            *end_pm = None;
                        }
                    } else {
                        *end_pm = None;
                    }
                }
            }
        };
        update_axis(0, target_x, &mut end, &mut end_pm);
        update_axis(1, target_y, &mut end, &mut end_pm);
        update_axis(2, target_z, &mut end, &mut end_pm);

        if matches!(mode, MotionMode::Linear | MotionMode::ArcCw | MotionMode::ArcCcw)
            && feed_mm_min.is_none()
        {
            set_check(
                &mut checks,
                "syntax_state",
                Verdict::Unknown,
                Some(line_no),
                None,
                None,
                None,
                "cutting move before modal F feed rate was set".to_string(),
            );
        }

        match mode {
            MotionMode::Rapid | MotionMode::Linear => {
                // Machine travel limits on endpoints (for the very first positioning move before
                // a prior setup position exists, check `end` only rather than sweeping from (0,0,0)).
                let check_pts: &[ [f64; 3] ] = if has_position { &[start, end] } else { &[end] };
                for &pt in check_pts {
                    let m_pt = transform_point(&context.wcs.setup_to_machine, pt);
                    for ax in 0..3 {
                        if m_pt[ax] < context.machine.travel_min_mm[ax] - 1e-12
                            || m_pt[ax] > context.machine.travel_max_mm[ax] + 1e-12
                        {
                            let lim = if m_pt[ax] < context.machine.travel_min_mm[ax] {
                                context.machine.travel_min_mm[ax]
                            } else {
                                context.machine.travel_max_mm[ax]
                            };
                            set_check(
                                &mut checks,
                                "motion_limits",
                                Verdict::Fail,
                                Some(line_no),
                                Some(m_pt[ax]),
                                Some(lim),
                                Some("mm"),
                                format!("linear move exceeds machine axis {ax} travel limit"),
                            );
                        }
                    }
                }

                if let Some(tool) = active_tool {
                    let sweep_start = if has_position { start } else { end };
                    let sweep_start_pm = if has_position { start_pm } else { end_pm };
                    let radius = 0.5 * tool.diameter_mm;
                    let holder_radius = 0.5 * tool.holder_diameter_mm;

                    // Rapid plunge / lateral rapid into stock check (`rapidPlungeAllowed == false`).
                    // Pure vertical retract (`dx == 0, dy == 0, end.z > start.z`) exits cut safely.
                    let is_pure_vertical_retract = (end[0] - sweep_start[0]).abs() <= 1e-12
                        && (end[1] - sweep_start[1]).abs() <= 1e-12
                        && end[2] > sweep_start[2];
                    if mode == MotionMode::Rapid
                        && !context.clearances.rapid_plunge_allowed
                        && !is_pure_vertical_retract
                    {
                        let rep = swept_cylinder_box_penetration_with_pm(
                            sweep_start,
                            end,
                            sweep_start_pm,
                            end_pm,
                            radius,
                            0.0,
                            tool.stickout_mm,
                            &context.stock_bounds_mm,
                            0.0,
                        );
                        if rep.verdict == BoundVerdict::Violated {
                            set_check(
                                &mut checks,
                                "clearance",
                                Verdict::Fail,
                                Some(line_no),
                                Some(rep.interval_mm.lo),
                                Some(0.0),
                                Some("mm"),
                                "rapid move intersects stock".to_string(),
                            );
                        }
                    }

                    // Fixture clearance check (tool shank + holder vs every fixture box).
                    for fix in &context.fixtures {
                        let expanded = BoundsMm {
                            min: [
                                fix.bounds_mm.min[0] - context.clearances.min_fixture_clearance_mm,
                                fix.bounds_mm.min[1] - context.clearances.min_fixture_clearance_mm,
                                fix.bounds_mm.min[2] - context.clearances.min_fixture_clearance_mm,
                            ],
                            max: [
                                fix.bounds_mm.max[0] + context.clearances.min_fixture_clearance_mm,
                                fix.bounds_mm.max[1] + context.clearances.min_fixture_clearance_mm,
                                fix.bounds_mm.max[2] + context.clearances.min_fixture_clearance_mm,
                            ],
                        };
                        for (r, zlo, zhi) in [
                            (radius, 0.0, tool.stickout_mm),
                            (holder_radius, tool.stickout_mm, tool.stickout_mm + tool.holder_length_mm),
                        ] {
                            let rep = swept_cylinder_box_penetration(sweep_start, end, r, zlo, zhi, &expanded, 0.0);
                            if rep.verdict == BoundVerdict::Violated {
                                set_check(
                                    &mut checks,
                                    "clearance",
                                    Verdict::Fail,
                                    Some(line_no),
                                    Some(rep.interval_mm.lo),
                                    Some(context.clearances.min_fixture_clearance_mm),
                                    Some("mm"),
                                    format!("fixture clearance violation against {}", fix.id),
                                );
                            }
                        }
                    }

                    // Material gouge check (exact swept cylinder vs part box with picometer tie-break!).
                    let gouge_rep = swept_cylinder_box_penetration_with_pm(
                        sweep_start,
                        end,
                        sweep_start_pm,
                        end_pm,
                        radius,
                        0.0,
                        tool.flute_length_mm,
                        &context.part_bounds_mm,
                        context.clearances.max_gouge_mm,
                    );
                    match gouge_rep.verdict {
                        BoundVerdict::Violated => {
                            let measured = gouge_rep.interval_mm.lo;
                            set_check(
                                &mut checks,
                                "material_gouge",
                                Verdict::Fail,
                                Some(line_no),
                                Some(measured),
                                Some(context.clearances.max_gouge_mm),
                                Some("mm"),
                                format!(
                                    "swept cylinder gouge {measured:.6} mm exceeds maxGougeMm {:.6} mm",
                                    context.clearances.max_gouge_mm
                                ),
                            );
                            if let (Some(wt), Some(wtip)) = (gouge_rep.witness_t, gouge_rep.witness_tip_mm) {
                                witnesses.push(NcWitness {
                                    kind: "material_gouge".to_string(),
                                    line: line_no,
                                    t: wt,
                                    tip_setup_mm: wtip,
                                    measured_mm: measured,
                                    limit_mm: context.clearances.max_gouge_mm,
                                });
                            }
                        }
                        BoundVerdict::Unknown => {
                            set_check(
                                &mut checks,
                                "material_gouge",
                                Verdict::Unknown,
                                Some(line_no),
                                Some(gouge_rep.interval_mm.hi),
                                Some(context.clearances.max_gouge_mm),
                                Some("mm"),
                                "indeterminate gouge interval straddling limit".to_string(),
                            );
                        }
                        BoundVerdict::Safe => {}
                    }
                }
            }
            MotionMode::ArcCw | MotionMode::ArcCcw => {
                if arc_k.is_some() || arc_r.is_some() {
                    set_check(
                        &mut checks,
                        "syntax_state",
                        Verdict::Unknown,
                        Some(line_no),
                        None,
                        None,
                        None,
                        "only G17 I/J planar/helical arcs are qualified in bounded kernel".to_string(),
                    );
                } else {
                    let oi = arc_i.unwrap_or(0.0);
                    let oj = arc_j.unwrap_or(0.0);
                    let r_start = cr_hypot(oi, oj);
                    let center = [start[0] + oi, start[1] + oj];
                    let r_end = cr_hypot(end[0] - center[0], end[1] - center[1]);
                    let mismatch = (r_start - r_end).abs();
                    if r_start <= 1e-12 || mismatch > ARC_RADIUS_TOL_MM {
                        set_check(
                            &mut checks,
                            "motion_limits",
                            Verdict::Fail,
                            Some(line_no),
                            Some(mismatch),
                            Some(ARC_RADIUS_TOL_MM),
                            Some("mm"),
                            "invalid arc center/radius mismatch".to_string(),
                        );
                    } else {
                        let start_ang = cr_atan2(start[1] - center[1], start[0] - center[0]);
                        let end_ang = cr_atan2(end[1] - center[1], end[0] - center[0]);
                        let full_turn = cr_hypot(end[0] - start[0], end[1] - start[1]) <= 1e-9;
                        let sweep = if full_turn {
                            if mode == MotionMode::ArcCcw { TAU } else { -TAU }
                        } else if mode == MotionMode::ArcCcw {
                            let mut d = cr_rem_euclid(end_ang - start_ang, TAU);
                            if d <= 1e-12 {
                                d = TAU;
                            }
                            d
                        } else {
                            let mut d = cr_rem_euclid(start_ang - end_ang, TAU);
                            if d <= 1e-12 {
                                d = TAU;
                            }
                            -d
                        };
                        let arc = ArcGeometry {
                            center_xy_mm: center,
                            start_offset_xy_mm: [oi, oj],
                            radius_start_mm: r_start,
                            radius_end_mm: r_end,
                            radius_mm: 0.5 * (r_start + r_end),
                            radius_mismatch_mm: mismatch,
                            start_angle_rad: start_ang,
                            sweep_rad: sweep,
                            z0_mm: start[2],
                            z1_mm: end[2],
                        };
                        for ax in 0..3 {
                            budget.charge_step(8)?;
                            let ext = arc_machine_axis_bounds(
                                &arc,
                                start,
                                end,
                                &context.wcs.setup_to_machine,
                                ax,
                            );
                            let tmin = context.machine.travel_min_mm[ax];
                            let tmax = context.machine.travel_max_mm[ax];
                            if ext.max_mm.lo > tmax {
                                set_check(
                                    &mut checks,
                                    "motion_limits",
                                    Verdict::Fail,
                                    Some(line_no),
                                    Some(ext.max_mm.lo),
                                    Some(tmax),
                                    Some("mm"),
                                    format!(
                                        "continuous arc axis {ax} max {:.6} mm exceeds travelMaxMm {:.6} mm",
                                        ext.max_mm.lo, tmax
                                    ),
                                );
                                witnesses.push(NcWitness {
                                    kind: "arc_travel_limit".to_string(),
                                    line: line_no,
                                    t: ext.t_at_max,
                                    tip_setup_mm: start,
                                    measured_mm: ext.max_mm.lo,
                                    limit_mm: tmax,
                                });
                            } else if ext.max_mm.hi > tmax {
                                set_check(
                                    &mut checks,
                                    "motion_limits",
                                    Verdict::Unknown,
                                    Some(line_no),
                                    Some(ext.max_mm.hi),
                                    Some(tmax),
                                    Some("mm"),
                                    format!("arc axis {ax} max interval straddles travelMaxMm"),
                                );
                            }
                            if ext.min_mm.hi < tmin {
                                set_check(
                                    &mut checks,
                                    "motion_limits",
                                    Verdict::Fail,
                                    Some(line_no),
                                    Some(ext.min_mm.hi),
                                    Some(tmin),
                                    Some("mm"),
                                    format!(
                                        "continuous arc axis {ax} min {:.6} mm below travelMinMm {:.6} mm",
                                        ext.min_mm.hi, tmin
                                    ),
                                );
                                witnesses.push(NcWitness {
                                    kind: "arc_travel_limit".to_string(),
                                    line: line_no,
                                    t: ext.t_at_min,
                                    tip_setup_mm: start,
                                    measured_mm: ext.min_mm.hi,
                                    limit_mm: tmin,
                                });
                            } else if ext.min_mm.lo < tmin {
                                set_check(
                                    &mut checks,
                                    "motion_limits",
                                    Verdict::Unknown,
                                    Some(line_no),
                                    Some(ext.min_mm.lo),
                                    Some(tmin),
                                    Some("mm"),
                                    format!("arc axis {ax} min interval straddles travelMinMm"),
                                );
                            }
                        }
                        // Continuous swept arc gouge against part box is unmodeled in v1 -> fail closed Unknown!
                        set_check(
                            &mut checks,
                            "material_gouge",
                            Verdict::Unknown,
                            Some(line_no),
                            None,
                            Some(context.clearances.max_gouge_mm),
                            Some("mm"),
                            "arc swept-volume gouge requires certified model verifier (fail-closed unknown)"
                                .to_string(),
                        );
                    }
                }
            }
        }

        pos = end;
        pos_pm = end_pm;
        has_position = true;
    }

    if !saw_m30 {
        set_check(
            &mut checks,
            "report_complete",
            Verdict::Fail,
            None,
            None,
            None,
            None,
            "program missing M30/M2 terminator".to_string(),
        );
    }

    // Deduplicate consecutive shared-tool steps just like `hiram-cam`!
    let mut expected_seq: Vec<u32> = Vec::new();
    for &t in &context.required_tool_sequence {
        if expected_seq.last().copied() != Some(t) {
            expected_seq.push(t);
        }
    }
    if !expected_seq.is_empty() && observed_tools != expected_seq {
        set_check(
            &mut checks,
            "tool_identity",
            Verdict::Fail,
            None,
            None,
            None,
            None,
            format!(
                "tool sequence mismatch: observed {observed_tools:?}, expected {expected_seq:?}"
            ),
        );
    }

    let check_list: Vec<NcCheckResult> = checks.into_values().collect();
    let verdict = if check_list.iter().any(|c| c.status == Verdict::Fail) {
        Verdict::Fail
    } else if check_list.iter().any(|c| c.status == Verdict::Unknown) {
        Verdict::Unknown
    } else {
        Verdict::Pass
    };

    let mut report = NcVerifyReport {
        schema_version: 1,
        kind: "verify-nc.kernel.v1".to_string(),
        kernel_abi: KERNEL_ABI_ID.to_string(),
        program_sha256,
        context_sha256,
        verdict,
        authorizes_production: false,
        checks: check_list,
        witnesses,
        verification_content_sha256: String::new(),
        fault: None,
        fuel_consumed: budget.fuel.consumed(),
        peak_memory_bytes: budget.memory.peak_bytes(),
    };
    report.verification_content_sha256 = report.compute_canonical_digest()?;
    Ok(report)
}

/// Fail-closed wrapper around `verify_nc_bounded`: ANY `KernelFault` (`FuelExhausted`,
/// `MemoryLimit`, `EpochInterrupted`, `Trap`, `InvalidInput`) produces an explicit
/// `Verdict::Unknown` report with `fault: Some(...)` — NEVER `Verdict::Pass`!
pub fn verify_nc_bounded_fail_closed(
    program: &str,
    context: &NcContext,
    budget: &mut KernelBudget,
) -> NcVerifyReport {
    match verify_nc_bounded(program, context, budget) {
        Ok(report) => report,
        Err(fault) => {
            let program_sha256 = sha256_hex(program.as_bytes());
            let context_sha256 = context.canonical_sha256().unwrap_or_else(|_| sha256_hex(b"invalid_context"));
            let check = NcCheckResult {
                id: "kernel_budget".to_string(),
                status: Verdict::Unknown,
                required: true,
                line_start: None,
                measured: None,
                limit: None,
                units: None,
                reason: format!("kernel fault (fail-closed): {fault}"),
            };
            let mut report = NcVerifyReport {
                schema_version: 1,
                kind: "verify-nc.kernel.v1".to_string(),
                kernel_abi: KERNEL_ABI_ID.to_string(),
                program_sha256,
                context_sha256,
                verdict: Verdict::Unknown,
                authorizes_production: false,
                checks: vec![check],
                witnesses: Vec::new(),
                verification_content_sha256: String::new(),
                fault: Some(fault),
                fuel_consumed: budget.fuel.consumed(),
                peak_memory_bytes: budget.memory.peak_bytes(),
            };
            report.verification_content_sha256 = report
                .compute_canonical_digest()
                .unwrap_or_else(|_| sha256_hex(b"fault_canonical_fallback"));
            report
        }
    }
}
