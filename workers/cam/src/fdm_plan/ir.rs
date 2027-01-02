//! Semantic Toolpath Intermediate Representation (IR) for deterministic pure-Rust FDM planning.
//!
//! All associative containers use `BTreeMap` / `BTreeSet` (never `HashMap` / `HashSet`) to
//! guarantee 100% canonical, cross-platform byte-identical output.

use hiram_verify_math::cr_hypot;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::OnceLock;

pub type Vec2 = [f64; 2];
pub type Vec3 = [f64; 3];

/// Canonicalize IEEE-754 negative zero (`-0.0`) to `+0.0` for deterministic formatting and hashing.
#[inline]
pub fn norm_zero(v: f64) -> f64 {
    if v == 0.0 { 0.0 } else { v }
}

#[inline]
pub fn dist2(a: Vec2, b: Vec2) -> f64 {
    cr_hypot(a[0] - b[0], a[1] - b[1])
}

#[inline]
pub fn dist_xy(a: Vec3, b: Vec3) -> f64 {
    cr_hypot(a[0] - b[0], a[1] - b[1])
}

#[inline]
pub fn dist3(a: Vec3, b: Vec3) -> f64 {
    let dx = a[0] - b[0];
    let dy = a[1] - b[1];
    let dz = a[2] - b[2];
    (dx * dx + dy * dy + dz * dz).sqrt()
}

/// Target printer firmware dialect.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FirmwareType {
    Marlin,
    Klipper,
    Bambu,
}

/// Slicer preview comment tag convention emitted by Pass 5.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum PreviewTagDialect {
    /// Automatically choose Bambu/Orca tags for `FirmwareType::Bambu` (or Bambu preambles)
    /// and PrusaSlicer tags for Marlin/Klipper.
    #[default]
    Auto,
    /// PrusaSlicer / SuperSlicer tags (`;LAYER_CHANGE`, `;Z:`, `;HEIGHT:`, `;TYPE:`, `;WIDTH:`).
    Prusa,
    /// BambuStudio / OrcaSlicer BBL tags (`; CHANGE_LAYER`, `; Z_HEIGHT:`, `; LAYER_HEIGHT:`, `; FEATURE:`, `; LINE_WIDTH:`).
    BambuOrca,
}

/// 3D axisymmetric clearance envelope of the nozzle tip, cone, fan shroud, and gantry.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct PrintheadEnvelope {
    pub tip_radius: f64,
    pub cone_angle_deg: f64,
    pub shroud_clearance_z: f64,
    pub shroud_radius: f64,
    pub gantry_clearance_z: f64,
}

impl Default for PrintheadEnvelope {
    fn default() -> Self {
        Self {
            tip_radius: 0.5,
            cone_angle_deg: 42.0,
            shroud_clearance_z: 2.8,
            shroud_radius: 24.0,
            gantry_clearance_z: 18.0,
        }
    }
}

impl PrintheadEnvelope {
    /// Minimum Z clearance (mm above nozzle tip) of the printhead at horizontal radius `radius_mm`.
    #[inline]
    pub fn clearance_z(&self, radius_mm: f64) -> f64 {
        if radius_mm <= self.tip_radius {
            return 0.0;
        }
        let cone_z = (radius_mm - self.tip_radius) * self.cone_angle_deg.to_radians().tan();
        if radius_mm <= self.shroud_radius {
            cone_z.min(self.shroud_clearance_z)
        } else {
            self.gantry_clearance_z
        }
    }
}

/// Physical thermal, retraction, and bead-geometry limits of the extruder/hotend.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct ExtruderLimits {
    pub max_retract_distance: f64,
    pub min_nozzle_temp: f64,
    pub max_nozzle_temp: f64,
    pub max_bed_temp: f64,
    pub min_line_width_ratio: f64,
    pub max_line_width_ratio: f64,
    pub min_layer_height_ratio: f64,
    pub max_layer_height_ratio: f64,
    pub max_flow_slew_rate: f64,
    pub min_width_to_height_ratio: f64,
    pub pressure_advance: f64,
}

impl Default for ExtruderLimits {
    fn default() -> Self {
        Self {
            max_retract_distance: 2.5,
            min_nozzle_temp: 160.0,
            max_nozzle_temp: 300.0,
            max_bed_temp: 120.0,
            min_line_width_ratio: 0.6,
            max_line_width_ratio: 2.2,
            min_layer_height_ratio: 0.15,
            max_layer_height_ratio: 0.85,
            max_flow_slew_rate: 80.0,
            min_width_to_height_ratio: 1.05,
            pressure_advance: 0.020,
        }
    }
}

/// Thermal and polymer material parameters for parametric cooling & weld scheduling.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MaterialProfile {
    pub name: String,
    pub t_glass_c: f64,
    pub t_slump_c: f64,
    pub tau_cool_s: f64,
    pub t_ambient_c: f64,
    pub default_nozzle_temp_c: f64,
    pub default_bed_temp_c: f64,
    pub max_fan_speed_pct: f64,
    pub layer0_fan_speed_pct: f64,
    pub thermal_conductivity_w_mk: f64,
    pub h_nat_w_m2k: f64,
    pub h_forced_w_m2k: f64,
}

impl MaterialProfile {
    pub fn pla() -> Self {
        Self {
            name: "PLA".into(),
            t_glass_c: 60.0,
            t_slump_c: 165.0,
            tau_cool_s: 12.0,
            t_ambient_c: 40.0,
            default_nozzle_temp_c: 210.0,
            default_bed_temp_c: 60.0,
            max_fan_speed_pct: 100.0,
            layer0_fan_speed_pct: 0.0,
            thermal_conductivity_w_mk: 0.15,
            h_nat_w_m2k: 18.0,
            h_forced_w_m2k: 55.0,
        }
    }

    pub fn petg() -> Self {
        Self {
            name: "PETG".into(),
            t_glass_c: 80.0,
            t_slump_c: 185.0,
            tau_cool_s: 14.0,
            t_ambient_c: 45.0,
            default_nozzle_temp_c: 245.0,
            default_bed_temp_c: 80.0,
            max_fan_speed_pct: 50.0,
            layer0_fan_speed_pct: 0.0,
            thermal_conductivity_w_mk: 0.17,
            h_nat_w_m2k: 18.0,
            h_forced_w_m2k: 55.0,
        }
    }

    pub fn abs() -> Self {
        Self {
            name: "ABS".into(),
            t_glass_c: 105.0,
            t_slump_c: 200.0,
            tau_cool_s: 18.0,
            t_ambient_c: 60.0,
            default_nozzle_temp_c: 260.0,
            default_bed_temp_c: 105.0,
            max_fan_speed_pct: 30.0,
            layer0_fan_speed_pct: 0.0,
            thermal_conductivity_w_mk: 0.19,
            h_nat_w_m2k: 18.0,
            h_forced_w_m2k: 55.0,
        }
    }

    pub fn tpu() -> Self {
        Self {
            name: "TPU".into(),
            t_glass_c: 45.0,
            t_slump_c: 155.0,
            tau_cool_s: 13.0,
            t_ambient_c: 38.0,
            default_nozzle_temp_c: 225.0,
            default_bed_temp_c: 50.0,
            max_fan_speed_pct: 80.0,
            layer0_fan_speed_pct: 0.0,
            thermal_conductivity_w_mk: 0.18,
            h_nat_w_m2k: 18.0,
            h_forced_w_m2k: 55.0,
        }
    }
}

impl Default for MaterialProfile {
    fn default() -> Self {
        Self::pla()
    }
}

/// Multi-fan hardware configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FanConfig {
    pub has_aux_fan: bool,
    pub has_chamber_fan: bool,
    pub aux_fan_index: u8,
    pub chamber_fan_index: u8,
}

impl Default for FanConfig {
    fn default() -> Self {
        Self {
            has_aux_fan: false,
            has_chamber_fan: false,
            aux_fan_index: 2,
            chamber_fan_index: 3,
        }
    }
}

/// Physical, kinematic, thermal, and printhead specification of a 3D printer.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MachineProfile {
    pub name: String,
    pub firmware: FirmwareType,
    pub bed_size: [f64; 2],
    pub printable_height: f64,
    /// Offset added to object coordinates when emitting machine XY coordinates.
    pub origin: [f64; 2],
    pub bed_slinger_y: bool,
    pub nozzle_diameter: f64,
    pub filament_diameter: f64,
    pub max_velocity: f64,
    pub max_z_velocity: f64,
    pub max_accel: f64,
    pub max_jerk: f64,
    pub max_z_accel: f64,
    pub square_corner_velocity: f64,
    pub max_volumetric_flow: f64,
    pub max_retract_speed: f64,
    pub max_tilt_deg: f64,
    pub min_layer_time: f64,
    pub min_print_speed: f64,
    pub fan_spinup_time: f64,
    pub fans: FanConfig,
    pub material: MaterialProfile,
    pub printhead: PrintheadEnvelope,
    pub park_position: [f64; 2],
    pub purge_position: [f64; 2],
    pub extruder: ExtruderLimits,
}

impl MachineProfile {
    /// Printable bed bounds `(xmin, xmax, ymin, ymax)` in object coordinates.
    #[inline]
    pub fn bed_bounds_object(&self) -> (f64, f64, f64, f64) {
        let (ox, oy) = (self.origin[0], self.origin[1]);
        let (bx, by) = (self.bed_size[0], self.bed_size[1]);
        (-ox, bx - ox, -oy, by - oy)
    }

    /// Effective extruder pressure-advance time constant (seconds).
    #[inline]
    pub fn flow_slew_time_constant_s(&self) -> f64 {
        let pa = self.extruder.pressure_advance;
        let base = if pa.is_finite() && pa > 0.0 { pa } else { 0.020 };
        base.clamp(0.015, 0.080)
    }

    /// Bambu Lab A1 mini (180×180×180 mm) using bed-space coordinates (`origin = [0, 0]`).
    pub fn bambu_a1_mini() -> Self {
        Self {
            name: "Bambu Lab A1 mini 0.4 nozzle".into(),
            firmware: FirmwareType::Bambu,
            bed_size: [180.0, 180.0],
            printable_height: 180.0,
            origin: [0.0, 0.0],
            bed_slinger_y: true,
            nozzle_diameter: 0.4,
            filament_diameter: 1.75,
            max_velocity: 500.0,
            max_z_velocity: 15.0,
            max_accel: 10_000.0,
            max_jerk: 50_000.0,
            max_z_accel: 500.0,
            square_corner_velocity: 8.0,
            max_volumetric_flow: 18.0,
            max_retract_speed: 50.0,
            max_tilt_deg: 0.0,
            min_layer_time: 6.0,
            min_print_speed: 10.0,
            fan_spinup_time: 1.2,
            fans: FanConfig::default(),
            material: MaterialProfile::pla(),
            printhead: PrintheadEnvelope {
                tip_radius: 0.5,
                cone_angle_deg: 42.0,
                shroud_clearance_z: 2.6,
                shroud_radius: 22.0,
                gantry_clearance_z: 18.0,
            },
            park_position: [15.0, 165.0],
            purge_position: [165.0, 165.0],
            extruder: ExtruderLimits::default(),
        }
    }

    /// Bambu Lab P1S (256×256×256 mm) with aux and chamber fans.
    pub fn bambu_p1s() -> Self {
        Self {
            name: "Bambu Lab P1S 0.4 nozzle".into(),
            firmware: FirmwareType::Bambu,
            bed_size: [256.0, 256.0],
            printable_height: 256.0,
            origin: [0.0, 0.0],
            bed_slinger_y: false,
            nozzle_diameter: 0.4,
            filament_diameter: 1.75,
            max_velocity: 500.0,
            max_z_velocity: 20.0,
            max_accel: 10_000.0,
            max_jerk: 60_000.0,
            max_z_accel: 600.0,
            square_corner_velocity: 9.0,
            max_volumetric_flow: 21.0,
            max_retract_speed: 50.0,
            max_tilt_deg: 0.0,
            min_layer_time: 6.0,
            min_print_speed: 10.0,
            fan_spinup_time: 1.2,
            fans: FanConfig {
                has_aux_fan: true,
                has_chamber_fan: true,
                aux_fan_index: 2,
                chamber_fan_index: 3,
            },
            material: MaterialProfile::pla(),
            printhead: PrintheadEnvelope {
                tip_radius: 0.5,
                cone_angle_deg: 42.0,
                shroud_clearance_z: 2.8,
                shroud_radius: 25.0,
                gantry_clearance_z: 18.0,
            },
            park_position: [18.0, 238.0],
            purge_position: [238.0, 238.0],
            extruder: ExtruderLimits::default(),
        }
    }

    /// Prusa MK4 (250×210×220 mm, Marlin firmware).
    pub fn prusa_mk4() -> Self {
        Self {
            name: "Prusa MK4 0.4 nozzle".into(),
            firmware: FirmwareType::Marlin,
            bed_size: [250.0, 210.0],
            printable_height: 220.0,
            origin: [0.0, 0.0],
            bed_slinger_y: true,
            nozzle_diameter: 0.4,
            filament_diameter: 1.75,
            max_velocity: 400.0,
            max_z_velocity: 12.0,
            max_accel: 12_000.0,
            max_jerk: 50_000.0,
            max_z_accel: 400.0,
            square_corner_velocity: 8.0,
            max_volumetric_flow: 24.0,
            max_retract_speed: 50.0,
            max_tilt_deg: 0.0,
            min_layer_time: 6.0,
            min_print_speed: 10.0,
            fan_spinup_time: 1.2,
            fans: FanConfig::default(),
            material: MaterialProfile::pla(),
            printhead: PrintheadEnvelope::default(),
            park_position: [10.0, 200.0],
            purge_position: [240.0, 200.0],
            extruder: ExtruderLimits::default(),
        }
    }

    /// Voron 2.4 300 mm (Klipper firmware).
    pub fn voron_24_klipper() -> Self {
        Self {
            name: "Voron 2.4 300 0.4 nozzle".into(),
            firmware: FirmwareType::Klipper,
            bed_size: [300.0, 300.0],
            printable_height: 280.0,
            origin: [0.0, 0.0],
            bed_slinger_y: false,
            nozzle_diameter: 0.4,
            filament_diameter: 1.75,
            max_velocity: 400.0,
            max_z_velocity: 25.0,
            max_accel: 8_000.0,
            max_jerk: 50_000.0,
            max_z_accel: 500.0,
            square_corner_velocity: 5.0,
            max_volumetric_flow: 24.0,
            max_retract_speed: 60.0,
            max_tilt_deg: 0.0,
            min_layer_time: 5.0,
            min_print_speed: 10.0,
            fan_spinup_time: 1.2,
            fans: FanConfig::default(),
            material: MaterialProfile::pla(),
            printhead: PrintheadEnvelope {
                tip_radius: 0.6,
                cone_angle_deg: 45.0,
                shroud_clearance_z: 3.5,
                shroud_radius: 26.0,
                gantry_clearance_z: 20.0,
            },
            park_position: [20.0, 280.0],
            purge_position: [280.0, 280.0],
            extruder: ExtruderLimits::default(),
        }
    }

    /// Return a copy using centered object coordinates (`origin = [bed_x/2, bed_y/2]`).
    pub fn with_centered_origin(mut self) -> Self {
        let ox = 0.5 * self.bed_size[0];
        let oy = 0.5 * self.bed_size[1];
        self.origin = [ox, oy];
        self.park_position = [self.park_position[0] - ox, self.park_position[1] - oy];
        self.purge_position = [self.purge_position[0] - ox, self.purge_position[1] - oy];
        self
    }

    pub fn with_material(mut self, material: MaterialProfile) -> Self {
        self.material = material;
        self
    }
}

impl Default for MachineProfile {
    fn default() -> Self {
        Self::bambu_a1_mini()
    }
}

/// Semantic role of a toolpath node, used by compiler passes and preview emission.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    OuterWall,
    InnerWall,
    Infill,
    TopSkin,
    BottomSkin,
    Bridge,
    Overhang,
    ConformalSkin,
    Optical,
    Anchor,
    SupportFreeLedge,
    Texture,
    Skirt,
    Brim,
    Travel,
    Wipe,
    Pause,
    ToolChange,
    Macro,
}

impl Role {
    pub fn as_str(&self) -> &'static str {
        match self {
            Role::OuterWall => "outer_wall",
            Role::InnerWall => "inner_wall",
            Role::Infill => "infill",
            Role::TopSkin => "top_skin",
            Role::BottomSkin => "bottom_skin",
            Role::Bridge => "bridge",
            Role::Overhang => "overhang",
            Role::ConformalSkin => "conformal_skin",
            Role::Optical => "optical",
            Role::Anchor => "anchor",
            Role::SupportFreeLedge => "support_free_ledge",
            Role::Texture => "texture",
            Role::Skirt => "skirt",
            Role::Brim => "brim",
            Role::Travel => "travel",
            Role::Wipe => "wipe",
            Role::Pause => "pause",
            Role::ToolChange => "tool_change",
            Role::Macro => "macro",
        }
    }

    pub fn is_visible_surface(&self) -> bool {
        matches!(
            self,
            Role::OuterWall
                | Role::TopSkin
                | Role::ConformalSkin
                | Role::Optical
                | Role::Texture
                | Role::Overhang
        )
    }

    pub fn to_preview_feature(&self) -> &'static str {
        match self {
            Role::OuterWall | Role::Texture => "Outer wall",
            Role::InnerWall => "Inner wall",
            Role::Infill => "Sparse infill",
            Role::TopSkin | Role::ConformalSkin | Role::Optical => "Top surface",
            Role::BottomSkin => "Bottom surface",
            Role::Bridge => "Bridge",
            Role::Overhang => "Overhang wall",
            Role::Skirt => "Skirt",
            Role::Brim => "Brim",
            Role::Anchor
            | Role::SupportFreeLedge
            | Role::Travel
            | Role::Wipe
            | Role::Pause
            | Role::ToolChange
            | Role::Macro => "Custom",
        }
    }
}

/// Links every IR node and compiled G-code line back to semantic CAD / feature intent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Provenance {
    pub feature_id: String,
    pub layer_index: Option<usize>,
    pub source_tag: String,
    pub notes: String,
}

impl Default for Provenance {
    fn default() -> Self {
        Self {
            feature_id: "default".into(),
            layer_index: None,
            source_tag: String::new(),
            notes: String::new(),
        }
    }
}

impl Provenance {
    pub fn new(feature_id: impl Into<String>, layer_index: Option<usize>) -> Self {
        Self {
            feature_id: feature_id.into(),
            layer_index,
            source_tag: String::new(),
            notes: String::new(),
        }
    }

    pub fn with_tag(mut self, tag: impl Into<String>) -> Self {
        self.source_tag = tag.into();
        self
    }
}

/// Scalar or per-segment value for line width, layer height, or print speed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum SegmentValue {
    Scalar(f64),
    PerSegment(Vec<f64>),
}

impl SegmentValue {
    pub fn at(&self, seg_idx: usize) -> f64 {
        match self {
            SegmentValue::Scalar(v) => *v,
            SegmentValue::PerSegment(arr) => {
                if arr.is_empty() {
                    0.0
                } else {
                    arr[seg_idx.min(arr.len() - 1)]
                }
            }
        }
    }

    pub fn expand(&self, n_segments: usize) -> Vec<f64> {
        match self {
            SegmentValue::Scalar(v) => vec![*v; n_segments],
            SegmentValue::PerSegment(arr) => {
                if arr.len() == n_segments {
                    arr.clone()
                } else if arr.len() > n_segments {
                    arr[..n_segments].to_vec()
                } else {
                    let mut out = arr.clone();
                    let last = *arr.last().unwrap_or(&0.0);
                    out.resize(n_segments, last);
                    out
                }
            }
        }
    }

    pub fn mean(&self) -> f64 {
        match self {
            SegmentValue::Scalar(v) => *v,
            SegmentValue::PerSegment(arr) => {
                if arr.is_empty() {
                    0.0
                } else {
                    arr.iter().sum::<f64>() / (arr.len() as f64)
                }
            }
        }
    }

    pub fn scaled(&self, factor: f64, min_val: f64) -> Self {
        match self {
            SegmentValue::Scalar(v) => SegmentValue::Scalar((v * factor).max(min_val)),
            SegmentValue::PerSegment(arr) => {
                SegmentValue::PerSegment(arr.iter().map(|v| (v * factor).max(min_val)).collect())
            }
        }
    }

    pub fn reversed(&self) -> Self {
        match self {
            SegmentValue::Scalar(v) => SegmentValue::Scalar(*v),
            SegmentValue::PerSegment(arr) => {
                let mut r = arr.clone();
                r.reverse();
                SegmentValue::PerSegment(r)
            }
        }
    }
}

/// Per-path or per-segment physical process parameters.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProcessRecipe {
    pub line_width: SegmentValue,
    pub layer_height: SegmentValue,
    pub print_speed: SegmentValue,
    pub travel_speed: f64,
    pub retract_distance: f64,
    pub retract_speed: f64,
    pub unretract_speed: f64,
    pub unretract_extra: f64,
    pub min_travel_for_retract: f64,
    pub wipe_distance: f64,
    pub wipe_while_retracting: bool,
    pub z_hop: f64,
    pub fan_speed: f64,
    pub fan_lead_time: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aux_fan_speed: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chamber_fan_speed: Option<f64>,
    pub nozzle_temp: f64,
    pub bed_temp: f64,
    pub flow_ratio: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accel: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pressure_advance: Option<f64>,
    /// Scarf seam ramp length (mm) for closed outer/texture walls (`0.0` = disabled).
    pub scarf_seam_length: f64,
}

impl Default for ProcessRecipe {
    fn default() -> Self {
        Self {
            line_width: SegmentValue::Scalar(0.40),
            layer_height: SegmentValue::Scalar(0.20),
            print_speed: SegmentValue::Scalar(40.0),
            travel_speed: 150.0,
            retract_distance: 0.8,
            retract_speed: 35.0,
            unretract_speed: 30.0,
            unretract_extra: 0.0,
            min_travel_for_retract: 1.5,
            wipe_distance: 0.0,
            wipe_while_retracting: true,
            z_hop: 0.0,
            fan_speed: 100.0,
            fan_lead_time: 0.0,
            aux_fan_speed: None,
            chamber_fan_speed: None,
            nozzle_temp: 210.0,
            bed_temp: 60.0,
            flow_ratio: 1.0,
            accel: None,
            pressure_advance: None,
            scarf_seam_length: 0.0,
        }
    }
}

impl ProcessRecipe {
    pub fn for_material(mat: &MaterialProfile) -> Self {
        Self {
            nozzle_temp: mat.default_nozzle_temp_c,
            bed_temp: mat.default_bed_temp_c,
            fan_speed: mat.max_fan_speed_pct,
            ..Self::default()
        }
    }
}

/// Semantic functional contract declared on an extruded path.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum FunctionalContract {
    Airtight,
    ConductiveTrace,
    IntentionalUnderExtrusion { min_flow_ratio: f64 },
    StressAligned,
    InterlockingInterface,
}

/// Exact analytical native `G2`/`G3` arc span covering `[start_idx..=end_idx]` in `ExtrudePath::points`.
///
/// Preserves sub-micron bore and outer cylindrical contours extracted by `slice_brep.rs`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ArcSpan {
    pub start_idx: usize,
    pub end_idx: usize,
    /// `true` => CW (`G2`), `false` => CCW (`G3`).
    pub cw: bool,
    pub center_xy: [f64; 2],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub radius_mm: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sweep_rad: Option<f64>,
}

/// A 3D extruded polyline with optional exact analytical `ArcSpan`s, semantic role, recipe, and provenance.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExtrudePath {
    pub points: Vec<Vec3>,
    pub role: Role,
    pub recipe: ProcessRecipe,
    pub provenance: Provenance,
    pub closed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stress_direction: Option<Vec<Vec3>>,
    #[serde(default)]
    pub contracts: Vec<FunctionalContract>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_normals: Option<Vec<Vec3>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub segment_flow_scale: Option<Vec<f64>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub arcs: Vec<ArcSpan>,
}

impl ExtrudePath {
    pub fn new(
        points: Vec<Vec3>,
        role: Role,
        mut recipe: ProcessRecipe,
        provenance: Provenance,
        closed: bool,
    ) -> Self {
        let mut pts = points;
        if closed && pts.len() >= 2 && dist3(pts[0], *pts.last().unwrap()) > 0.05 {
            pts.push(pts[0]);
            let n_segs = pts.len() - 1;
            for sv in [
                &mut recipe.line_width,
                &mut recipe.layer_height,
                &mut recipe.print_speed,
            ] {
                if let SegmentValue::PerSegment(arr) = sv
                    && arr.len() == n_segs - 1
                    && let Some(&last) = arr.last()
                {
                    arr.push(last);
                }
            }
        }
        Self {
            points: pts,
            role,
            recipe,
            provenance,
            closed,
            stress_direction: None,
            contracts: Vec::new(),
            tool_normals: None,
            segment_flow_scale: None,
            arcs: Vec::new(),
        }
    }

    pub fn with_arcs(mut self, arcs: Vec<ArcSpan>) -> Self {
        self.arcs = arcs;
        self
    }

    pub fn with_contract(mut self, c: FunctionalContract) -> Self {
        self.contracts.push(c);
        self
    }

    pub fn with_normals(mut self, normals: Vec<Vec3>) -> Self {
        self.tool_normals = Some(normals);
        self
    }

    #[inline]
    pub fn start(&self) -> Vec3 {
        self.points[0]
    }

    #[inline]
    pub fn end(&self) -> Vec3 {
        *self.points.last().unwrap()
    }

    pub fn length(&self) -> f64 {
        self.points.windows(2).map(|w| dist3(w[0], w[1])).sum()
    }

    pub fn reversed(&self) -> Self {
        let mut pts = self.points.clone();
        pts.reverse();
        let mut recipe = self.recipe.clone();
        recipe.line_width = recipe.line_width.reversed();
        recipe.layer_height = recipe.layer_height.reversed();
        recipe.print_speed = recipe.print_speed.reversed();
        let stress = self.stress_direction.as_ref().map(|s| {
            let mut r = s.clone();
            r.reverse();
            r
        });
        let normals = self.tool_normals.as_ref().map(|n| {
            let mut r = n.clone();
            r.reverse();
            r
        });
        let flow_scale = self.segment_flow_scale.as_ref().map(|s| {
            let mut r = s.clone();
            r.reverse();
            r
        });
        let n_pts = self.points.len();
        let mut arcs: Vec<ArcSpan> = self
            .arcs
            .iter()
            .filter(|a| a.start_idx < a.end_idx && a.end_idx < n_pts)
            .map(|a| ArcSpan {
                start_idx: n_pts - 1 - a.end_idx,
                end_idx: n_pts - 1 - a.start_idx,
                cw: !a.cw,
                center_xy: a.center_xy,
                radius_mm: a.radius_mm,
                sweep_rad: a.sweep_rad,
            })
            .collect();
        arcs.reverse();
        Self {
            points: pts,
            role: self.role,
            recipe,
            provenance: self.provenance.clone(),
            closed: self.closed,
            stress_direction: stress,
            contracts: self.contracts.clone(),
            tool_normals: normals,
            segment_flow_scale: flow_scale,
            arcs,
        }
    }
}

/// An explicit non-extruding travel path, optionally with wipe-while-retracting.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TravelMove {
    pub points: Vec<Vec3>,
    pub role: Role,
    pub speed: f64,
    pub retract: bool,
    pub retract_distance: f64,
    pub retract_speed: f64,
    pub unretract_speed: f64,
    pub unretract_extra: f64,
    pub wipe_points: Option<Vec<Vec3>>,
    pub wipe_while_retracting: bool,
    pub provenance: Provenance,
}

/// Mid-print pause (e.g., captive fastener / magnet insertion).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PauseEvent {
    pub reason: String,
    pub park_xy: Vec2,
    pub park_z_lift: f64,
    pub message: String,
    pub provenance: Provenance,
}

/// Multi-material / AMS tool change event.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolChangeEvent {
    pub tool_index: u8,
    pub purge_length_mm: f64,
    pub new_nozzle_temp: Option<f64>,
    pub provenance: Provenance,
}

/// Raw firmware G-code / macro escape hatch.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MacroEvent {
    pub gcode: String,
    pub comment: String,
    pub provenance: Provenance,
}

/// Tagged semantic IR instruction.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum IRNode {
    Extrude(ExtrudePath),
    Travel(TravelMove),
    Pause(PauseEvent),
    ToolChange(ToolChangeEvent),
    Macro(MacroEvent),
    RawPassthrough {
        lines: Vec<String>,
        label: String,
    },
}

impl IRNode {
    pub fn provenance(&self) -> &Provenance {
        static RAW_PASSTHROUGH_PROV: OnceLock<Provenance> = OnceLock::new();
        match self {
            IRNode::Extrude(p) => &p.provenance,
            IRNode::Travel(t) => &t.provenance,
            IRNode::Pause(p) => &p.provenance,
            IRNode::ToolChange(t) => &t.provenance,
            IRNode::Macro(m) => &m.provenance,
            IRNode::RawPassthrough { .. } => {
                RAW_PASSTHROUGH_PROV.get_or_init(|| Provenance::new("raw_passthrough", None))
            }
        }
    }

    pub fn role(&self) -> Role {
        match self {
            IRNode::Extrude(p) => p.role,
            IRNode::Travel(t) => t.role,
            IRNode::Pause(_) => Role::Pause,
            IRNode::ToolChange(_) => Role::ToolChange,
            IRNode::Macro(_) => Role::Macro,
            IRNode::RawPassthrough { .. } => Role::Macro,
        }
    }
}

/// XY polygon + Z range that non-extruding travels must comb around (e.g., precision bores).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KeepOutZone {
    pub name: String,
    pub polygon_xy: Vec<Vec2>,
    pub z_min: f64,
    pub z_max: f64,
}

/// A complete semantic toolpath program targeting a `MachineProfile`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Program {
    pub nodes: Vec<IRNode>,
    pub machine: MachineProfile,
    pub keepout_zones: Vec<KeepOutZone>,
    pub metadata: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preamble_raw: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub epilogue_raw: Option<String>,
}

impl Program {
    pub fn new(nodes: Vec<IRNode>, machine: MachineProfile) -> Self {
        Self {
            nodes,
            machine,
            keepout_zones: Vec::new(),
            metadata: BTreeMap::new(),
            preamble_raw: None,
            epilogue_raw: None,
        }
    }

    pub fn with_keepouts(mut self, zones: Vec<KeepOutZone>) -> Self {
        self.keepout_zones = zones;
        self
    }
}

/// Configuration for the 6-pass deterministic G-code compiler.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct CompilerConfig {
    pub enable_island_ordering: bool,
    pub enable_cooling_pass: bool,
    pub enable_parametric_fan: bool,
    pub enable_bricklayers: bool,
    pub bricklayers_flow_boost: f64,
    pub enable_reverse_overhangs: bool,
    pub enable_scarf_seam: bool,
    pub enable_combing: bool,
    pub enable_wipe: bool,
    pub enable_fan_lookahead: bool,
    pub enable_safc: bool,
    pub spiral_z_hop: bool,
    pub preview_dialect: PreviewTagDialect,
    pub split_full_circle_arcs: bool,
    pub relative_extrusion: bool,
    pub emit_role_accel: bool,
}

impl Default for CompilerConfig {
    fn default() -> Self {
        Self {
            enable_island_ordering: true,
            enable_cooling_pass: true,
            enable_parametric_fan: false,
            enable_bricklayers: false,
            bricklayers_flow_boost: 1.05,
            enable_reverse_overhangs: false,
            enable_scarf_seam: true,
            enable_combing: true,
            enable_wipe: true,
            enable_fan_lookahead: true,
            enable_safc: false,
            spiral_z_hop: false,
            preview_dialect: PreviewTagDialect::Auto,
            split_full_circle_arcs: true,
            relative_extrusion: true,
            emit_role_accel: false,
        }
    }
}

/// Provenance record attached to a 1-indexed G-code output line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvenanceEntry {
    pub node_idx: usize,
    pub feature_id: String,
    pub role: Role,
}

/// Summary telemetry emitted by the 6-pass compiler.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct CompileStats {
    pub total_extrusion_mm: f64,
    pub extrude_moves: usize,
    pub arc_moves: usize,
    pub travel_moves: usize,
    pub retractions: usize,
    pub wipes: usize,
    pub fan_preramps: usize,
    pub cooling_throttled_layers: usize,
    pub scarf_seams: usize,
    pub sloped_z_hops: usize,
    pub spiral_z_hops: usize,
    pub safc_adjusted_segments: usize,
    pub islands_reordered: usize,
    pub bricklayers_shifted: usize,
    pub reversed_overhang_loops: usize,
}

/// Deterministic compiled output of the 6-pass G-code compiler.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CompileOutput {
    pub gcode: String,
    pub lines: Vec<String>,
    /// 1-indexed G-code line number -> semantic IR provenance.
    pub provenance_map: BTreeMap<usize, ProvenanceEntry>,
    pub resolved_nodes: Vec<IRNode>,
    pub stats: CompileStats,
    pub gcode_sha256: String,
}
