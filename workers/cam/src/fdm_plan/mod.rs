//! Pure-Rust `#![forbid(unsafe_code)]`, 100%-deterministic 2D Toolpath Planner, Semantic
//! Toolpath IR, 6-Pass G-code Compiler, and Non-Planar Conformal Top-Skin engine.
//!
//! Designed to layer directly atop `crate::slice_brep` analytical B-Rep contours without
//! introducing any external dependencies or nondeterministic hash collections (`HashMap`/`HashSet`).
#![forbid(unsafe_code)]

pub mod compiler;
pub mod conformal;
pub mod geometry;
pub mod ir;

pub use compiler::{compile_program, pass_parametric_fan_control, stadium_area_mm2, stadium_extrusion_e};
pub use conformal::{
    AutoPatternChoice, ConformalOptions, ConformalPattern, ConformalReport, DepGrid,
    HeightfieldGrid, PatternGrid, PlanarClipResult, TriangleMesh, apply_conformal_top_skin_grid,
    apply_nozzle_envelope_filter, build_local_safe_travel, choose_auto_pattern,
    clip_planar_path_to_z_limit, dominant_gradient_angle_and_anisotropy,
    generate_serpentine_ribbons, generate_topo_contours, generate_uphill_streamlines,
    plan_conformal_from_heightfield, sample_scalar_grid, sample_surface_and_grad,
    schedule_conformal_strokes, split_extrude_path_at_z,
};
pub use geometry::{
    circle_xy, compute_wipe_points, fill_polygon, generate_fermat_spiral_disk,
    generate_fermat_spiral_fill, offset_polygon, offset_polygon_with_holes,
    optimize_continuous_graph_stroke, point_in_polygon, point_to_polygon_boundary_dist,
    polygon_centroid, polygon_signed_area, polyhole_xy, rect_xy, route_around_keepouts,
    segment_intersects_polygon, segments_intersect_2d,
};
pub use ir::{
    ArcSpan, CompileOutput, CompileStats, CompilerConfig, ExtrudePath, ExtruderLimits, FanConfig,
    FirmwareType, FunctionalContract, IRNode, KeepOutZone, MachineProfile, MacroEvent,
    MaterialProfile, PauseEvent, PreviewTagDialect, PrintheadEnvelope, ProcessRecipe, Program,
    Provenance, ProvenanceEntry, Role, SegmentValue, ToolChangeEvent, TravelMove, Vec2, Vec3,
    dist_xy, dist2, dist3, norm_zero,
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::f64::consts::PI;

    #[test]
    fn unit_stadium_area_and_extrusion_conservation() {
        let a = stadium_area_mm2(0.40, 0.20);
        let expected = (0.40 - 0.20) * 0.20 + PI * 0.10 * 0.10;
        assert!((a - expected).abs() < 1e-12);

        let e_full = stadium_extrusion_e(10.0, 0.40, 0.20, 1.75, 1.0);
        let e_half_1 = stadium_extrusion_e(4.0, 0.40, 0.20, 1.75, 1.0);
        let e_half_2 = stadium_extrusion_e(6.0, 0.40, 0.20, 1.75, 1.0);
        assert!((e_full - (e_half_1 + e_half_2)).abs() < 1e-12);
    }

    #[test]
    fn unit_segment_value_operations() {
        let sv = SegmentValue::PerSegment(vec![10.0, 20.0, 30.0]);
        assert!((sv.mean() - 20.0).abs() < 1e-12);
        assert_eq!(sv.at(0), 10.0);
        assert_eq!(sv.at(5), 30.0);
        assert_eq!(sv.reversed(), SegmentValue::PerSegment(vec![30.0, 20.0, 10.0]));
        assert_eq!(sv.scaled(0.5, 12.0), SegmentValue::PerSegment(vec![12.0, 12.0, 15.0]));
    }

    #[test]
    fn unit_printhead_envelope_monotone() {
        let ph = PrintheadEnvelope::default();
        assert_eq!(ph.clearance_z(0.0), 0.0);
        assert_eq!(ph.clearance_z(ph.tip_radius), 0.0);
        let z1 = ph.clearance_z(2.0);
        let z2 = ph.clearance_z(3.0);
        assert!(z1 > 0.0 && z2 > z1);
        assert!((ph.clearance_z(ph.shroud_radius) - ph.shroud_clearance_z).abs() < 1e-9);
        assert!((ph.clearance_z(ph.shroud_radius + 5.0) - ph.gantry_clearance_z).abs() < 1e-9);
    }
}
