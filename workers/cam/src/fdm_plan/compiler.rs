//! Deterministic 6-pass Semantic Toolpath IR -> Modal-Safe G-code compiler.
//!
//! - Pass 0: Deterministic per-layer island nearest-neighbor ordering.
//! - Pass 1: Dynamic layer-time cooling + optional Costa/Bellehumeur parametric auto-fan
//!           + optional BrickLayers inner-wall Z stagger + optional reverse-on-odd overhangs.
//! - Pass 2: Volume-conserving scarf seams (`F_in(t) + F_out(t) = 1.0`) with travel/wipe
//!           endpoint reconciliation; preserves native `ArcSpan`s when disabled or non-target.
//! - Pass 3: Travel insertion, visibility-graph keep-out combing, wipe, and 45° sloped or
//!           helical spiral Z-hop (strictly absolute `G0` — zero `G91` leaks).
//! - Pass 4: Backward time-integrated `M106` fan look-ahead with mid-segment splitting
//!           preserving exact `E/ds` extrusion density.
//! - Pass 5: Modal-safe G-code emission supporting Bambu/Orca and Prusa preview dialects,
//!           native sub-micron `G2`/`G3` `I/J` arcs, safe `G90`/`M83`/`M109`/`M190` preamble,
//!           zero-`G91` absolute epilogue, 1-indexed `provenance_map`, and byte-exact SHA-256.

use hiram_runtime::sha256;
use hiram_verify_math::{cr_atan2, cr_cos, cr_hypot, cr_sin};
use std::collections::BTreeMap;
use std::f64::consts::{PI, TAU};

use super::geometry::{compute_wipe_points, route_around_keepouts, segment_intersects_polygon};
use super::ir::{
    ArcSpan, CompileOutput, CompileStats, CompilerConfig, ExtrudePath, FirmwareType, IRNode,
    KeepOutZone, MacroEvent, MachineProfile, PreviewTagDialect, ProcessRecipe, Program,
    ProvenanceEntry, Role, SegmentValue, TravelMove, Vec2, Vec3, dist_xy, dist3, norm_zero,
};

/// Computes stadium-capsule cross-sectional area (mm^2) for a bead of `width` x `height`.
#[inline]
pub fn stadium_area_mm2(width: f64, height: f64) -> f64 {
    if !width.is_finite() || !height.is_finite() || width <= 0.0 || height <= 0.0 {
        return 0.0;
    }
    if width >= height {
        (width - height) * height + PI * (0.5 * height).powi(2)
    } else {
        PI * (0.5 * width) * (0.5 * height)
    }
}

/// Computes linear filament extrusion length `E` (mm) for a stadium-capsule bead cross-section.
#[inline]
pub fn stadium_extrusion_e(
    length: f64,
    width: f64,
    height: f64,
    filament_diameter: f64,
    flow_ratio: f64,
) -> f64 {
    if !length.is_finite()
        || !width.is_finite()
        || !height.is_finite()
        || !filament_diameter.is_finite()
        || !flow_ratio.is_finite()
        || length <= 0.0
        || width <= 0.0
        || height <= 0.0
        || filament_diameter <= 0.0
        || flow_ratio <= 0.0
    {
        return 0.0;
    }
    let bead_area = stadium_area_mm2(width, height);
    let fil_area = PI * (0.5 * filament_diameter).powi(2);
    if fil_area <= 1e-12 {
        return 0.0;
    }
    (length * bead_area * flow_ratio) / fil_area
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum LayerKey {
    Explicit(usize),
    ZBucket(i64),
}

fn extrude_duration_s(path: &ExtrudePath) -> f64 {
    if path.points.len() < 2 {
        return 0.0;
    }
    let mut t = 0.0;
    for i in 0..(path.points.len() - 1) {
        let d = dist3(path.points[i], path.points[i + 1]);
        let v = path.recipe.print_speed.at(i).max(1.0);
        t += d / v;
    }
    t
}

fn travel_duration_s(t: &TravelMove) -> f64 {
    if t.points.len() < 2 {
        return 0.0;
    }
    let v = t.speed.max(1.0);
    t.points.windows(2).map(|w| dist3(w[0], w[1]) / v).sum()
}

/// Pass 0: Deterministic greedy nearest-neighbor island ordering within contiguous runs
/// sharing `(Some(layer_index), role)` (preserving `SupportFreeLedge` & `Bridge`, and never
/// crossing `Travel`/`Pause`/`ToolChange`/`Macro`).
fn pass_island_ordering(nodes: &mut [IRNode], stats: &mut CompileStats) {
    let n = nodes.len();
    let mut prev_end: Option<Vec3> = None;
    let mut i = 0;

    while i < n {
        let run_key = match &nodes[i] {
            IRNode::Extrude(p)
                if p.points.len() >= 2
                    && p.provenance.layer_index.is_some()
                    && !matches!(p.role, Role::SupportFreeLedge | Role::Bridge) =>
            {
                Some((p.provenance.layer_index.unwrap(), p.role))
            }
            _ => None,
        };

        let Some((layer_idx, role)) = run_key else {
            match &nodes[i] {
                IRNode::Extrude(p) if !p.points.is_empty() => prev_end = Some(p.end()),
                IRNode::Travel(t) if !t.points.is_empty() => prev_end = t.points.last().copied(),
                _ => {}
            }
            i += 1;
            continue;
        };

        let mut j = i + 1;
        while j < n {
            let matches_run = match &nodes[j] {
                IRNode::Extrude(p) => {
                    p.points.len() >= 2
                        && p.provenance.layer_index == Some(layer_idx)
                        && p.role == role
                }
                _ => false,
            };
            if !matches_run {
                break;
            }
            j += 1;
        }

        let run_len = j - i;
        if run_len >= 2 {
            let run_paths: Vec<ExtrudePath> = nodes[i..j]
                .iter()
                .map(|node| match node {
                    IRNode::Extrude(p) => p.clone(),
                    _ => unreachable!(),
                })
                .collect();

            let mut orig_travel = 0.0;
            let mut cur_orig = prev_end;
            for p in &run_paths {
                if let Some(c) = cur_orig {
                    orig_travel += dist3(c, p.start());
                }
                cur_orig = Some(p.end());
            }

            let allow_reverse = matches!(role, Role::Infill | Role::TopSkin | Role::BottomSkin);
            let mut used = vec![false; run_len];
            let mut chosen: Vec<(usize, bool)> = Vec::with_capacity(run_len);
            let mut new_travel = 0.0;

            let mut cur_pos = if let Some(c) = prev_end {
                c
            } else {
                used[0] = true;
                chosen.push((0, false));
                run_paths[0].end()
            };

            while chosen.len() < run_len {
                let mut best: Option<(usize, bool, f64)> = None;
                for (k, p) in run_paths.iter().enumerate() {
                    if used[k] {
                        continue;
                    }
                    let d_fwd = dist3(cur_pos, p.start());
                    let (cand_rev, cand_d) = if allow_reverse && !p.closed {
                        let d_rev = dist3(cur_pos, p.end());
                        if d_rev + 1e-9 < d_fwd {
                            (true, d_rev)
                        } else {
                            (false, d_fwd)
                        }
                    } else {
                        (false, d_fwd)
                    };
                    if best.is_none_or(|(_, _, bd)| cand_d + 1e-9 < bd) {
                        best = Some((k, cand_rev, cand_d));
                    }
                }
                let (best_k, best_rev, best_d) = best.unwrap();
                used[best_k] = true;
                chosen.push((best_k, best_rev));
                new_travel += best_d;
                cur_pos = if best_rev {
                    run_paths[best_k].start()
                } else {
                    run_paths[best_k].end()
                };
            }

            if new_travel + 1e-6 < orig_travel {
                let mut moved = 0usize;
                for (new_idx, &(orig_idx, rev)) in chosen.iter().enumerate() {
                    if new_idx != orig_idx || rev {
                        moved += 1;
                    }
                    let path = if rev {
                        run_paths[orig_idx].reversed()
                    } else {
                        run_paths[orig_idx].clone()
                    };
                    nodes[i + new_idx] = IRNode::Extrude(path);
                }
                stats.islands_reordered += moved;
            }
        }

        if let IRNode::Extrude(last_p) = &nodes[j - 1] {
            prev_end = Some(last_p.end());
        }
        i = j;
    }
}

/// Pass 1: Dynamic layer-time cooling throttle & material-aware fan clamping
/// (clamps layer 0 to `material.layer0_fan_speed_pct` and layers > 0 to `material.max_fan_speed_pct`).
fn pass_cooling(nodes: &mut [IRNode], program: &Program, stats: &mut CompileStats) {
    let layer0_fan = program.machine.material.layer0_fan_speed_pct.clamp(0.0, 100.0);
    let max_fan = program.machine.material.max_fan_speed_pct.clamp(0.0, 100.0);

    let is_path_layer_0 = |path: &ExtrudePath| -> bool {
        if let Some(li) = path.provenance.layer_index {
            return li == 0;
        }
        let lh = path.recipe.layer_height.mean().max(0.05);
        let mean_z = if path.points.is_empty() {
            0.0
        } else {
            path.points.iter().map(|p| p[2]).sum::<f64>() / (path.points.len() as f64)
        };
        mean_z <= 1.25 * lh
    };

    for node in nodes.iter_mut() {
        if let IRNode::Extrude(path) = node {
            if is_path_layer_0(path) {
                path.recipe.fan_speed = path.recipe.fan_speed.min(layer0_fan);
            } else {
                path.recipe.fan_speed = path.recipe.fan_speed.min(max_fan);
            }
        }
    }

    let min_layer_time = program.machine.min_layer_time;
    if min_layer_time <= 0.0 {
        return;
    }

    let mut groups: BTreeMap<LayerKey, Vec<usize>> = BTreeMap::new();
    for (idx, node) in nodes.iter().enumerate() {
        let IRNode::Extrude(path) = node else {
            continue;
        };
        if path.points.len() < 2 {
            continue;
        }
        let mut z_min = f64::INFINITY;
        let mut z_max = f64::NEG_INFINITY;
        let mut z_sum = 0.0;
        for p in &path.points {
            z_min = z_min.min(p[2]);
            z_max = z_max.max(p[2]);
            z_sum += p[2];
        }
        let lh = path.recipe.layer_height.mean().max(0.05);
        if (z_max - z_min) > 3.0 * lh {
            continue;
        }

        let key = if let Some(li) = path.provenance.layer_index {
            LayerKey::Explicit(li)
        } else {
            let mean_z = z_sum / (path.points.len() as f64);
            LayerKey::ZBucket((mean_z / 0.15).round() as i64)
        };
        groups.entry(key).or_default().push(idx);
    }

    for indices in groups.values() {
        let layer_time: f64 = indices
            .iter()
            .filter_map(|&i| match &nodes[i] {
                IRNode::Extrude(p) => Some(extrude_duration_s(p)),
                _ => None,
            })
            .sum();

        if layer_time > 1e-6 && layer_time < min_layer_time {
            let factor = layer_time / min_layer_time;
            for &i in indices {
                if let IRNode::Extrude(ref mut path) = nodes[i] {
                    path.recipe.print_speed = path
                        .recipe
                        .print_speed
                        .scaled(factor, program.machine.min_print_speed);
                    if is_path_layer_0(path) {
                        path.recipe.fan_speed = path.recipe.fan_speed.min(layer0_fan);
                    } else {
                        path.recipe.fan_speed = max_fan;
                    }
                }
            }
            stats.cooling_throttled_layers += 1;
        }
    }
}

/// Parametric auto-fan solver (Costa / Bellehumeur / Compton-Post cooling model) solving per-path
/// part, auxiliary, and chamber fan duties from layer time, bead `L_c`, and heated-bed boundary.
pub fn pass_parametric_fan_control(program: &mut Program) {
    pass_parametric_fan_control_nodes(&mut program.nodes, &program.machine);
}

fn pass_parametric_fan_control_nodes(nodes: &mut [IRNode], machine: &MachineProfile) {
    let mut layer_times: BTreeMap<LayerKey, f64> = BTreeMap::new();

    for node in nodes.iter() {
        match node {
            IRNode::Extrude(path) if path.points.len() >= 2 => {
                let mean_z =
                    path.points.iter().map(|p| p[2]).sum::<f64>() / (path.points.len() as f64);
                let key = if let Some(li) = path.provenance.layer_index {
                    LayerKey::Explicit(li)
                } else {
                    LayerKey::ZBucket((mean_z / 0.2).round() as i64)
                };
                *layer_times.entry(key).or_insert(0.0) += extrude_duration_s(path);
            }
            IRNode::Travel(t) if t.points.len() >= 2 => {
                let mean_z = t.points.iter().map(|p| p[2]).sum::<f64>() / (t.points.len() as f64);
                let key = if let Some(li) = t.provenance.layer_index {
                    LayerKey::Explicit(li)
                } else {
                    LayerKey::ZBucket((mean_z / 0.2).round() as i64)
                };
                *layer_times.entry(key).or_insert(0.0) += travel_duration_s(t);
            }
            _ => {}
        }
    }

    let mat = &machine.material;
    let nd = machine.nozzle_diameter.max(0.1);
    let w0 = 1.05 * nd;
    let h0 = 0.50 * nd;
    let lc0 = (stadium_area_mm2(w0, h0) / (w0 + PI * h0).max(1e-6)).max(1e-6);
    let h_nat = mat.h_nat_w_m2k.max(1.0);
    let h_forced = mat.h_forced_w_m2k.max(0.0);
    let max_fan_pct = mat.max_fan_speed_pct.clamp(0.0, 100.0);
    let layer0_fan_pct = mat.layer0_fan_speed_pct.clamp(0.0, 100.0);
    let min_fan_pct = if mat.name.eq_ignore_ascii_case("PLA") {
        20.0_f64.min(max_fan_pct)
    } else {
        0.0
    };
    let h_ref = h_nat + h_forced * (max_fan_pct / 100.0).clamp(0.0, 1.0).powf(0.65);

    for node in nodes.iter_mut() {
        let IRNode::Extrude(path) = node else {
            continue;
        };
        if path.points.is_empty() {
            continue;
        }

        let lh_mean = path.recipe.layer_height.mean().max(0.05);
        let min_z = path
            .points
            .iter()
            .map(|p| p[2])
            .fold(f64::INFINITY, f64::min);
        let z_mean = path.points.iter().map(|p| p[2]).sum::<f64>() / (path.points.len() as f64);

        if path.provenance.layer_index == Some(0) || min_z <= 1.25 * lh_mean {
            path.recipe.fan_speed = layer0_fan_pct;
            if machine.fans.has_aux_fan {
                path.recipe.aux_fan_speed = Some(0.0);
            }
            continue;
        }

        if matches!(path.role, Role::Bridge | Role::Overhang) {
            path.recipe.fan_speed = max_fan_pct;
            continue;
        }

        let key = if let Some(li) = path.provenance.layer_index {
            LayerKey::Explicit(li)
        } else {
            LayerKey::ZBucket((z_mean / 0.2).round() as i64)
        };
        let dt = layer_times.get(&key).copied().unwrap_or(0.5).max(0.5);

        let w_raw = path.recipe.line_width.mean();
        let w = if w_raw.is_finite() && w_raw > 1e-3 {
            w_raw
        } else {
            w0
        };
        let h_raw = path.recipe.layer_height.mean();
        let h = if h_raw.is_finite() && h_raw > 1e-3 {
            h_raw
        } else {
            h0
        };

        let lc = stadium_area_mm2(w, h) / (w + PI * h).max(1e-6);
        let lc_ratio = (lc / lc0).clamp(0.25, 4.0);

        let t_amb = mat.t_ambient_c;
        let bed_temp = path.recipe.bed_temp;
        let t_nozzle = path.recipe.nozzle_temp;
        let t_glass = mat.t_glass_c;
        let t_slump = mat.t_slump_c;

        let t_eq = t_amb + (-z_mean.max(0.0) / 1.2).exp() * (bed_temp - t_amb);
        let target_lo = t_eq + 5.0;
        let target_hi = (t_nozzle - 10.0).max(target_lo);
        let t_target = (t_glass + 0.55 * (t_slump - t_glass)).clamp(target_lo, target_hi);

        let f_part = if t_target >= t_nozzle - 1.0 || (t_nozzle - t_eq) <= 1.0 {
            0.0
        } else {
            let ratio = ((t_target - t_eq) / (t_nozzle - t_eq)).clamp(1e-4, 0.999);
            let tau_req = (-dt / ratio.ln()).max(0.2);
            let h_req = h_ref * (mat.tau_cool_s.max(0.5) / tau_req) * lc_ratio;
            if h_req <= h_nat {
                0.0
            } else {
                ((h_req - h_nat) / h_forced.max(1.0)).powf(1.0 / 0.65)
            }
        };

        path.recipe.fan_speed = (f_part * 100.0).clamp(min_fan_pct, max_fan_pct);

        if machine.fans.has_aux_fan {
            let aux_pct = if f_part > 1.0 && max_fan_pct >= 80.0 {
                ((f_part - 1.0) * 50.0).clamp(0.0, 50.0)
            } else {
                0.0
            };
            path.recipe.aux_fan_speed = Some(aux_pct);
        }

        if machine.fans.has_chamber_fan {
            if t_glass < 70.0 {
                path.recipe.chamber_fan_speed = Some(if f_part > 0.85 { 100.0 } else { 30.0 });
            } else if mat.name.eq_ignore_ascii_case("ABS") {
                path.recipe.chamber_fan_speed = Some(0.0);
            }
        }
    }
}

/// BrickLayers staggered interlocking inner-wall Z-shift (`+0.5 * layer_height` on alternating
/// `Role::InnerWall` loops on intermediate layers, preserving first/top layers and `OuterWall`).
fn pass_bricklayers(
    nodes: &mut [IRNode],
    program: &Program,
    flow_boost: f64,
    stats: &mut CompileStats,
) {
    let mut min_z = f64::INFINITY;
    let mut max_z = f64::NEG_INFINITY;
    let mut min_layer_idx: Option<usize> = None;
    let mut max_layer_idx: Option<usize> = None;

    for node in nodes.iter() {
        let IRNode::Extrude(path) = node else {
            continue;
        };
        if path.points.is_empty() {
            continue;
        }
        let mean_z = path.points.iter().map(|p| p[2]).sum::<f64>() / (path.points.len() as f64);
        min_z = min_z.min(mean_z);
        max_z = max_z.max(mean_z);
        if let Some(li) = path.provenance.layer_index {
            min_layer_idx = Some(min_layer_idx.map_or(li, |m| m.min(li)));
            max_layer_idx = Some(max_layer_idx.map_or(li, |m| m.max(li)));
        }
    }

    if !min_z.is_finite() || !max_z.is_finite() {
        return;
    }

    let printable_height = program.machine.printable_height;
    let mut inner_wall_counts: BTreeMap<LayerKey, usize> = BTreeMap::new();

    for node in nodes.iter_mut() {
        let IRNode::Extrude(path) = node else {
            continue;
        };
        if path.role != Role::InnerWall || path.points.len() < 2 {
            continue;
        }

        let lh = path.recipe.layer_height.mean().max(0.05);
        let mean_z = path.points.iter().map(|p| p[2]).sum::<f64>() / (path.points.len() as f64);

        let is_first = path.provenance.layer_index == Some(0)
            || (min_layer_idx.is_some() && path.provenance.layer_index == min_layer_idx)
            || (mean_z - min_z).abs() <= 0.5 * lh;
        let is_top = (max_layer_idx.is_some() && path.provenance.layer_index == max_layer_idx)
            || (max_z - mean_z).abs() <= 0.5 * lh;
        if is_first || is_top {
            continue;
        }

        let key = if let Some(li) = path.provenance.layer_index {
            LayerKey::Explicit(li)
        } else {
            LayerKey::ZBucket((mean_z / (0.5 * lh).max(0.05)).round() as i64)
        };
        let count = inner_wall_counts.entry(key).or_insert(0);
        let inner_idx = *count;
        *count += 1;

        if inner_idx % 2 != 0 {
            continue;
        }

        let dz = 0.5 * lh;
        let max_pt_z = path
            .points
            .iter()
            .map(|p| p[2])
            .fold(f64::NEG_INFINITY, f64::max);
        let min_pt_z = path
            .points
            .iter()
            .map(|p| p[2])
            .fold(f64::INFINITY, f64::min);
        if min_pt_z + dz < 0.0 || max_pt_z + dz > printable_height {
            continue;
        }

        for p in &mut path.points {
            p[2] += dz;
        }
        if flow_boost > 0.0 && (flow_boost - 1.0).abs() > 1e-6 {
            path.recipe.flow_ratio *= flow_boost;
        }
        stats.bricklayers_shifted += 1;
    }
}

/// Reverse-on-Odd Overhangs pass to alternate directional nozzle-drag torque and cancel curling.
fn pass_reverse_overhangs(nodes: &mut [IRNode], stats: &mut CompileStats) {
    for node in nodes.iter_mut() {
        let IRNode::Extrude(path) = node else {
            continue;
        };
        if path.points.len() < 2 {
            continue;
        }
        let is_overhang = path.role == Role::Overhang
            || path
                .provenance
                .feature_id
                .to_ascii_lowercase()
                .contains("overhang")
            || path
                .provenance
                .source_tag
                .to_ascii_lowercase()
                .contains("overhang");
        if !is_overhang {
            continue;
        }

        let is_odd_layer = if let Some(li) = path.provenance.layer_index {
            li % 2 == 1
        } else {
            let lh = path.recipe.layer_height.mean().max(0.05);
            let mean_z =
                path.points.iter().map(|p| p[2]).sum::<f64>() / (path.points.len() as f64);
            let est_idx = ((mean_z / lh).round() as usize).saturating_sub(1);
            est_idx % 2 == 1
        };

        if is_odd_layer {
            *path = path.reversed();
            stats.reversed_overhang_loops += 1;
        }
    }
}

fn parse_relative_wipe_retract(lines: &[String], max_retract_speed: f64) -> Option<(f64, f64, f64)> {
    let mut total_retract = 0.0_f64;
    let max_f = (max_retract_speed * 60.0).max(60.0);
    let mut retract_f = 1800.0_f64.min(max_f);
    let mut wipe_f = 18000.0_f64;
    let mut in_wipe = false;
    let mut saw_e = false;

    for raw in lines {
        let trimmed = raw.trim();
        if let Some(comment) = trimmed.strip_prefix(';') {
            let cu = comment.trim().to_ascii_uppercase();
            if cu == "WIPE_START" {
                in_wipe = true;
                continue;
            }
            if cu == "WIPE_END" {
                in_wipe = false;
                continue;
            }
        }
        let code = match trimmed.find(';') {
            Some(pos) => trimmed[..pos].trim(),
            None => trimmed,
        };
        if code.is_empty() {
            continue;
        }
        let toks: Vec<&str> = code.split_whitespace().collect();
        if toks.is_empty() || !toks[0].eq_ignore_ascii_case("G1") {
            continue;
        }
        let mut line_f: Option<f64> = None;
        let mut line_has_neg_e = false;
        for &tok in &toks[1..] {
            if let Some(rest) = tok.strip_prefix('F').or_else(|| tok.strip_prefix('f')) {
                if let Ok(f) = rest.parse::<f64>()
                    && f.is_finite()
                    && f > 0.0
                {
                    line_f = Some(f);
                }
            } else if let Some(rest) = tok.strip_prefix('E').or_else(|| tok.strip_prefix('e'))
                && let Ok(e) = rest.parse::<f64>()
            {
                if !e.is_finite() || e > 1e-6 {
                    return None;
                }
                if e < -1e-6 {
                    total_retract += -e;
                    saw_e = true;
                    line_has_neg_e = true;
                }
            }
        }
        if let Some(f) = line_f {
            if in_wipe {
                wipe_f = f;
            } else if line_has_neg_e {
                retract_f = f.min(max_f).max(60.0);
            }
        }
    }

    if saw_e && total_retract > 1e-6 {
        Some((total_retract, retract_f.min(max_f).max(60.0), wipe_f))
    } else {
        None
    }
}

/// Pass 2: Volume-conserving scarf seam (`F_in(t) + F_out(t) = 1.0`) on closed `OuterWall` /
/// `Texture` loops with `scarf_seam_length > 0.0`. Reconciles immediately following `TravelMove`
/// or `RawPassthrough("wipe")` endpoints; preserves `ArcSpan`s whenever scarf does not apply.
fn pass_scarf_seam(
    nodes: &mut [IRNode],
    origin: [f64; 2],
    max_retract_speed: f64,
    stats: &mut CompileStats,
) {
    let n_nodes = nodes.len();
    for idx in 0..n_nodes {
        let old_end = match &nodes[idx] {
            IRNode::Extrude(path) => {
                if !matches!(path.role, Role::OuterWall | Role::Texture)
                    || !path.closed
                    || path.recipe.scarf_seam_length <= 0.0
                    || path.points.len() < 3
                {
                    continue;
                }
                path.end()
            }
            _ => continue,
        };

        let mut scarfed_snapshot: Option<ExtrudePath> = None;
        if let IRNode::Extrude(path) = &mut nodes[idx] {
            let total_len: f64 = path.points.windows(2).map(|w| dist3(w[0], w[1])).sum();
            let scarf_len = path.recipe.scarf_seam_length.min(0.5 * total_len);
            if scarf_len <= 1e-4 {
                continue;
            }

            let orig_segs = path.points.len() - 1;
            let orig_widths = path.recipe.line_width.expand(orig_segs);
            let orig_heights = path.recipe.layer_height.expand(orig_segs);
            let orig_speeds = path.recipe.print_speed.expand(orig_segs);
            let orig_flow_scales: Vec<f64> = match &path.segment_flow_scale {
                Some(s) => (0..orig_segs)
                    .map(|i| s.get(i).copied().unwrap_or(1.0))
                    .collect(),
                None => vec![1.0; orig_segs],
            };

            let norm_at_pt = |norms: &[Vec3], i: usize| -> Vec3 {
                if norms.is_empty() {
                    [0.0, 0.0, 1.0]
                } else {
                    norms[i.min(norms.len() - 1)]
                }
            };
            let interp_norm = |a: Vec3, b: Vec3, t: f64| -> Vec3 {
                let raw = [
                    a[0] + t * (b[0] - a[0]),
                    a[1] + t * (b[1] - a[1]),
                    a[2] + t * (b[2] - a[2]),
                ];
                let len = (raw[0] * raw[0] + raw[1] * raw[1] + raw[2] * raw[2]).sqrt();
                if len > 1e-9 {
                    [raw[0] / len, raw[1] / len, raw[2] / len]
                } else {
                    [0.0, 0.0, 1.0]
                }
            };

            let step_size = (scarf_len / 10.0).clamp(0.25, 1.0);
            let mut new_pts: Vec<Vec3> = Vec::with_capacity(path.points.len() + 24);
            let mut new_widths: Vec<f64> = Vec::new();
            let mut new_heights: Vec<f64> = Vec::new();
            let mut new_speeds: Vec<f64> = Vec::new();
            let mut new_flow_scales: Vec<f64> = Vec::new();
            let mut new_stress: Option<Vec<Vec3>> =
                path.stress_direction.as_ref().map(|_| Vec::new());
            let mut new_normals: Option<Vec<Vec3>> = path
                .tool_normals
                .as_ref()
                .map(|norms| vec![norm_at_pt(norms, 0)]);

            new_pts.push(path.points[0]);
            let mut cum_s = 0.0;

            for i in 0..orig_segs {
                let p0 = path.points[i];
                let p1 = path.points[i + 1];
                let seg_len = dist3(p0, p1);
                if seg_len < 1e-9 {
                    continue;
                }
                let w = orig_widths[i];
                let h = orig_heights[i];
                let spd = orig_speeds[i];
                let f_scale = orig_flow_scales[i];
                let st = path
                    .stress_direction
                    .as_ref()
                    .and_then(|arr| arr.get(i).copied());
                let norm_pair = path
                    .tool_normals
                    .as_ref()
                    .map(|norms| (norm_at_pt(norms, i), norm_at_pt(norms, i + 1)));

                if cum_s < scarf_len {
                    let overlap_end = (scarf_len - cum_s).min(seg_len);
                    let frac_end = (overlap_end / seg_len).clamp(0.0, 1.0);
                    let p_mid = [
                        p0[0] + frac_end * (p1[0] - p0[0]),
                        p0[1] + frac_end * (p1[1] - p0[1]),
                        p0[2] + frac_end * (p1[2] - p0[2]),
                    ];
                    let n_sub = ((overlap_end / step_size).ceil() as usize).max(1);
                    for sub in 0..n_sub {
                        let f1 = ((sub + 1) as f64) / (n_sub as f64);
                        let pt = [
                            p0[0] + f1 * (p_mid[0] - p0[0]),
                            p0[1] + f1 * (p_mid[1] - p0[1]),
                            p0[2] + f1 * (p_mid[2] - p0[2]),
                        ];
                        new_pts.push(pt);
                        new_widths.push(w);
                        new_heights.push(h);
                        new_speeds.push(spd);
                        new_flow_scales.push(f_scale);
                        if let (Some(dst), Some(v)) = (&mut new_stress, st) {
                            dst.push(v);
                        }
                        if let (Some(dst), Some((n0, n1))) = (&mut new_normals, norm_pair) {
                            dst.push(interp_norm(n0, n1, f1 * frac_end));
                        }
                    }
                    if seg_len - overlap_end > 1e-6 {
                        new_pts.push(p1);
                        new_widths.push(w);
                        new_heights.push(h);
                        new_speeds.push(spd);
                        new_flow_scales.push(f_scale);
                        if let (Some(dst), Some(v)) = (&mut new_stress, st) {
                            dst.push(v);
                        }
                        if let (Some(dst), Some((_, n1))) = (&mut new_normals, norm_pair) {
                            dst.push(n1);
                        }
                    }
                } else {
                    new_pts.push(p1);
                    new_widths.push(w);
                    new_heights.push(h);
                    new_speeds.push(spd);
                    new_flow_scales.push(f_scale);
                    if let (Some(dst), Some(v)) = (&mut new_stress, st) {
                        dst.push(v);
                    }
                    if let (Some(dst), Some((_, n1))) = (&mut new_normals, norm_pair) {
                        dst.push(n1);
                    }
                }
                cum_s += seg_len;
            }

            if new_pts.len() < 3 {
                continue;
            }

            let mut arc = vec![0.0; new_pts.len()];
            for i in 1..new_pts.len() {
                arc[i] = arc[i - 1] + dist3(new_pts[i - 1], new_pts[i]);
            }

            let mut lead_segs = 0usize;
            for seg_idx in 0..new_heights.len() {
                if arc[seg_idx + 1] <= scarf_len + 1e-5 {
                    lead_segs = seg_idx + 1;
                } else {
                    break;
                }
            }
            if lead_segs == 0 || lead_segs >= new_heights.len() {
                continue;
            }

            // Prepare complementary outgoing tail-out overlap BEFORE modifying Z for lead-in:
            //   F_in(t)  = 0.5 + 0.5 * t
            //   F_out(t) = 0.5 * (1.0 - t)
            //   F_in(t) + F_out(t) == 1.0 identically for all t in [0, 1].
            let mut tail_pts: Vec<Vec3> = Vec::with_capacity(lead_segs);
            let mut tail_widths: Vec<f64> = Vec::with_capacity(lead_segs);
            let mut tail_heights: Vec<f64> = Vec::with_capacity(lead_segs);
            let mut tail_speeds: Vec<f64> = Vec::with_capacity(lead_segs);
            let mut tail_flow_scales: Vec<f64> = Vec::with_capacity(lead_segs);
            let mut tail_stress: Option<Vec<Vec3>> =
                new_stress.as_ref().map(|_| Vec::with_capacity(lead_segs));
            let mut tail_normals: Option<Vec<Vec3>> =
                new_normals.as_ref().map(|_| Vec::with_capacity(lead_segs));

            for seg_idx in 0..lead_segs {
                let s_mid = 0.5 * (arc[seg_idx] + arc[seg_idx + 1]);
                let t = (s_mid / scarf_len).clamp(0.0, 1.0);
                let f_out = 0.5 * (1.0 - t);
                tail_pts.push(new_pts[seg_idx + 1]);
                tail_widths.push(new_widths[seg_idx]);
                tail_heights.push(new_heights[seg_idx]);
                tail_speeds.push(new_speeds[seg_idx]);
                tail_flow_scales.push(new_flow_scales[seg_idx] * f_out);
                if let (Some(dst), Some(src)) = (&mut tail_stress, &new_stress)
                    && let Some(&v) = src.get(seg_idx)
                {
                    dst.push(v);
                }
                if let (Some(dst), Some(src)) = (&mut tail_normals, &new_normals)
                    && let Some(&n) = src.get(seg_idx + 1)
                {
                    dst.push(n);
                }
            }

            let base_lh = path.recipe.layer_height.mean().max(0.05);
            for i in 0..=lead_segs {
                let t = (arc[i] / scarf_len).clamp(0.0, 1.0);
                new_pts[i][2] = (new_pts[i][2] - 0.5 * base_lh * (1.0 - t)).max(0.05);
            }
            for seg_idx in 0..lead_segs {
                let s_mid = 0.5 * (arc[seg_idx] + arc[seg_idx + 1]);
                let t = (s_mid / scarf_len).clamp(0.0, 1.0);
                new_flow_scales[seg_idx] *= 0.5 + 0.5 * t;
            }

            new_pts.extend(tail_pts);
            new_widths.extend(tail_widths);
            new_heights.extend(tail_heights);
            new_speeds.extend(tail_speeds);
            new_flow_scales.extend(tail_flow_scales);
            if let (Some(dst), Some(src)) = (&mut new_stress, tail_stress) {
                dst.extend(src);
            }
            if let (Some(dst), Some(src)) = (&mut new_normals, tail_normals) {
                dst.extend(src);
            }

            path.points = new_pts;
            path.recipe.line_width = SegmentValue::PerSegment(new_widths);
            path.recipe.layer_height = SegmentValue::PerSegment(new_heights);
            path.recipe.print_speed = SegmentValue::PerSegment(new_speeds);
            path.stress_direction = new_stress;
            path.tool_normals = new_normals;
            path.segment_flow_scale = Some(new_flow_scales);
            path.arcs.clear();
            stats.scarf_seams += 1;
            scarfed_snapshot = Some(path.clone());
        }

        // Reconcile immediately following TravelMove or RawPassthrough("wipe") endpoint.
        let Some(scarfed_path) = scarfed_snapshot else {
            continue;
        };
        let new_end = scarfed_path.end();
        let moved_dist = cr_hypot(new_end[0] - old_end[0], new_end[1] - old_end[1]);
        if moved_dist <= 0.05 || idx + 1 >= n_nodes {
            continue;
        }

        match &mut nodes[idx + 1] {
            IRNode::Travel(t) => {
                let anchored_at_old = t
                    .points
                    .first()
                    .is_some_and(|p| cr_hypot(p[0] - old_end[0], p[1] - old_end[1]) <= 0.25);
                if anchored_at_old || t.wipe_points.is_some() {
                    let mut start_pt = new_end;
                    if let Some(first_pt) = t.points.first_mut() {
                        *first_pt = new_end;
                    }
                    let xy_dist: f64 = t
                        .points
                        .windows(2)
                        .map(|w| cr_hypot(w[1][0] - w[0][0], w[1][1] - w[0][1]))
                        .sum();
                    if xy_dist > 2.0 || t.wipe_points.is_some() {
                        let wipe_len = scarfed_path.recipe.wipe_distance.max(1.5);
                        if let Some(wp) = compute_wipe_points(&scarfed_path, wipe_len) {
                            if let Some(&wend) = wp.last() {
                                start_pt = wend;
                            }
                            t.wipe_points = Some(wp);
                            if let Some(first_pt) = t.points.first_mut() {
                                *first_pt = start_pt;
                            }
                        }
                        if !t.retract && scarfed_path.recipe.retract_distance > 0.0 {
                            t.retract = true;
                            t.retract_distance = scarfed_path.recipe.retract_distance;
                            t.retract_speed = scarfed_path.recipe.retract_speed;
                            t.unretract_speed = scarfed_path.recipe.unretract_speed;
                        }
                        if t.retract && t.wipe_points.is_some() {
                            t.wipe_while_retracting = true;
                        }
                    }
                }
            }
            IRNode::RawPassthrough { label, lines } if label == "wipe" => {
                if let Some((total_retract, retract_f, wipe_f)) =
                    parse_relative_wipe_retract(lines, max_retract_speed)
                {
                    let bambu_wipe = lines.iter().any(|l| {
                        let t = l.trim();
                        t == "; WIPE_START" || t == "; WIPE_END"
                    });
                    let wipe_start_tag = if bambu_wipe { "; WIPE_START" } else { ";WIPE_START" };
                    let wipe_end_tag = if bambu_wipe { "; WIPE_END" } else { ";WIPE_END" };
                    let wipe_pts = compute_wipe_points(&scarfed_path, 2.0);
                    let mut rebuilt: Vec<String> = Vec::new();
                    let mut wipe_end = new_end;
                    if let Some(ref wp) = wipe_pts
                        && wp.len() >= 2
                    {
                        let seg_lens: Vec<f64> = wp.windows(2).map(|w| dist3(w[0], w[1])).collect();
                        let total_wlen: f64 = seg_lens.iter().sum();
                        if total_wlen > 1e-6 {
                            let pre_retract = total_retract * 0.90;
                            let wipe_retract = total_retract - pre_retract;
                            rebuilt.push(format!("G1 E-{:.6} F{:.0}", pre_retract, retract_f));
                            rebuilt.push(wipe_start_tag.to_string());
                            rebuilt.push(format!("G1 F{:.0}", wipe_f));
                            for (k, seg) in wp.windows(2).enumerate() {
                                let seg_e = wipe_retract * (seg_lens[k] / total_wlen);
                                rebuilt.push(format!(
                                    "G1 X{:.6} Y{:.6} E-{:.6}",
                                    norm_zero(seg[1][0] + origin[0]),
                                    norm_zero(seg[1][1] + origin[1]),
                                    seg_e
                                ));
                            }
                            rebuilt.push(wipe_end_tag.to_string());
                            wipe_end = *wp.last().unwrap();
                        }
                    }
                    if rebuilt.is_empty() {
                        rebuilt.push(format!("G1 E-{:.6} F{:.0}", total_retract, retract_f));
                        rebuilt.push(wipe_start_tag.to_string());
                        rebuilt.push(wipe_end_tag.to_string());
                    }
                    *lines = rebuilt;
                    if idx + 2 < n_nodes
                        && let IRNode::Travel(ref mut t) = nodes[idx + 2]
                        && let Some(first_pt) = t.points.first_mut()
                    {
                        first_pt[0] = wipe_end[0];
                        first_pt[1] = wipe_end[1];
                    }
                }
            }
            _ => {}
        }
    }
}

#[inline]
fn clamp_xy_to_bed(xy: Vec2, bounds: (f64, f64, f64, f64)) -> Vec2 {
    let (xmin, xmax, ymin, ymax) = bounds;
    [xy[0].clamp(xmin, xmax), xy[1].clamp(ymin, ymax)]
}

#[inline]
fn is_xy_in_bounds(xy: Vec2, bounds: (f64, f64, f64, f64)) -> bool {
    let (xmin, xmax, ymin, ymax) = bounds;
    xy[0] >= xmin && xy[0] <= xmax && xy[1] >= ymin && xy[1] <= ymax
}

/// 45° sloped Z-hop ramp (falling back to vertical absolute Z-hop when travel is short or near bed edge).
fn apply_z_hop(
    waypoints: &[Vec3],
    z_hop: f64,
    bed_bounds: (f64, f64, f64, f64),
    printable_height: f64,
) -> (Vec<Vec3>, bool) {
    if waypoints.len() < 2 || z_hop <= 1e-6 {
        return (waypoints.to_vec(), false);
    }
    let start = waypoints[0];
    let next = waypoints[1];
    let end = *waypoints.last().unwrap();
    let hop_z = (start[2].max(end[2]) + z_hop).min(printable_height);

    let dx = next[0] - start[0];
    let dy = next[1] - start[1];
    let seg_xy = cr_hypot(dx, dy);
    let (xmin_b, xmax_b, ymin_b, ymax_b) = bed_bounds;

    let mut used_sloped = false;
    let lift_pt = if seg_xy > 2.0 * z_hop {
        let rx = start[0] + z_hop * (dx / seg_xy);
        let ry = start[1] + z_hop * (dy / seg_xy);
        if rx >= xmin_b && rx <= xmax_b && ry >= ymin_b && ry <= ymax_b && hop_z <= printable_height
        {
            used_sloped = true;
            [rx, ry, hop_z]
        } else {
            [start[0], start[1], hop_z]
        }
    } else {
        [start[0], start[1], hop_z]
    };

    let mut lifted = Vec::with_capacity(waypoints.len() + 2);
    lifted.push(start);
    lifted.push(lift_pt);
    for &p in &waypoints[1..waypoints.len() - 1] {
        lifted.push([p[0], p[1], hop_z]);
    }
    lifted.push([end[0], end[1], hop_z]);
    lifted.push(end);

    let mut deduped: Vec<Vec3> = Vec::with_capacity(lifted.len());
    for p in lifted {
        if deduped.last().is_none_or(|&prev| dist3(prev, p) > 1e-6) {
            deduped.push(p);
        }
    }
    (deduped, used_sloped)
}

/// Upward helical spiral Z-hop linearized into absolute micro-segments checked against bed bounds,
/// printable height, and active `KeepOutZone`s. Falls back cleanly to sloped Z-hop if obstructed.
fn apply_spiral_z_hop(
    waypoints: &[Vec3],
    z_hop: f64,
    nozzle_diameter: f64,
    bed_bounds: (f64, f64, f64, f64),
    printable_height: f64,
    keepouts: &[KeepOutZone],
) -> (Vec<Vec3>, bool, bool) {
    if waypoints.len() < 2 || z_hop <= 1e-6 {
        return (waypoints.to_vec(), false, false);
    }
    let start = waypoints[0];
    let next = waypoints[1];
    let end = *waypoints.last().unwrap();
    let hop_z = (start[2].max(end[2]) + z_hop).min(printable_height);
    let dz = hop_z - start[2];
    if dz <= 1e-6 {
        let (hopped, used_sloped) = apply_z_hop(waypoints, z_hop, bed_bounds, printable_height);
        return (hopped, false, used_sloped);
    }

    let radius = (1.2 * nozzle_diameter).clamp(0.4, 0.8);
    let climb_tan = 15.0_f64.to_radians().tan();
    let phi_total = (dz / (radius * climb_tan)).clamp(PI / 3.0, TAU);
    let n_steps = ((phi_total / 15.0_f64.to_radians()).ceil() as usize).max(4);

    let mut helix_pts: Vec<Vec3> = Vec::with_capacity(n_steps + 1);
    helix_pts.push(start);
    for k in 1..=n_steps {
        let frac = (k as f64) / (n_steps as f64);
        let phi = phi_total * frac;
        let x = start[0] + radius * (cr_cos(phi) - 1.0);
        let y = start[1] + radius * cr_sin(phi);
        let z = start[2] + dz * frac;
        helix_pts.push([x, y, z]);
    }

    let mut safe = helix_pts
        .iter()
        .all(|p| is_xy_in_bounds([p[0], p[1]], bed_bounds) && p[2] <= printable_height + 1e-6);

    if safe && !keepouts.is_empty() {
        let z_lo = start[2].min(hop_z);
        let z_hi = start[2].max(hop_z);
        let next_at_hop = [next[0], next[1], hop_z];
        'kz_check: for kz in keepouts {
            if z_hi < kz.z_min - 1e-6 || z_lo > kz.z_max + 1e-6 {
                continue;
            }
            for w in helix_pts.windows(2) {
                if segment_intersects_polygon(
                    [w[0][0], w[0][1]],
                    [w[1][0], w[1][1]],
                    &kz.polygon_xy,
                ) {
                    safe = false;
                    break 'kz_check;
                }
            }
            let helix_end = *helix_pts.last().unwrap();
            if segment_intersects_polygon(
                [helix_end[0], helix_end[1]],
                [next_at_hop[0], next_at_hop[1]],
                &kz.polygon_xy,
            ) {
                safe = false;
                break 'kz_check;
            }
        }
    }

    if !safe {
        let (hopped, used_sloped) = apply_z_hop(waypoints, z_hop, bed_bounds, printable_height);
        return (hopped, false, used_sloped);
    }

    let mut lifted = Vec::with_capacity(helix_pts.len() + waypoints.len() + 1);
    lifted.extend(helix_pts);
    for &p in &waypoints[1..waypoints.len() - 1] {
        lifted.push([p[0], p[1], hop_z]);
    }
    lifted.push([end[0], end[1], hop_z]);
    lifted.push(end);

    let mut deduped: Vec<Vec3> = Vec::with_capacity(lifted.len());
    for p in lifted {
        if deduped.last().is_none_or(|&prev| dist3(prev, p) > 1e-6) {
            deduped.push(p);
        }
    }
    (deduped, true, false)
}

fn build_park_travel(
    from: Vec3,
    to_xy: Vec2,
    safe_z: f64,
    keepouts: &[KeepOutZone],
    enable_combing: bool,
) -> Vec<Vec3> {
    let lift_pt = [from[0], from[1], safe_z];
    let dest_pt = [to_xy[0], to_xy[1], safe_z];
    let mut raw = Vec::with_capacity(6);
    raw.push(from);
    if dist3(from, lift_pt) > 1e-6 {
        raw.push(lift_pt);
    }
    let xy_pts = if enable_combing && !keepouts.is_empty() {
        route_around_keepouts(lift_pt, dest_pt, keepouts, 1.0)
    } else {
        vec![lift_pt, dest_pt]
    };
    for pt in xy_pts {
        if raw.last().is_none_or(|&prev| dist3(prev, pt) > 1e-6) {
            raw.push(pt);
        }
    }
    raw
}

/// Pass 3: Travel insertion, keep-out combing, wipe calculation, sloped/spiral Z-hop, and safe
/// `ToolChangeEvent` / `PauseEvent` park & return routing.
fn pass_travel_and_combing(
    nodes: Vec<IRNode>,
    program: &Program,
    opts: &CompilerConfig,
    stats: &mut CompileStats,
) -> Vec<IRNode> {
    let mut out = Vec::with_capacity(nodes.len() * 2);
    let mut last_extrude: Option<ExtrudePath> = None;
    let mut last_pos: Option<Vec3> = None;
    let mut had_explicit_travel = false;
    let mut returning_from_park = false;
    let mut max_z_seen: f64 = 0.0;
    let bed_bounds = program.machine.bed_bounds_object();
    let printable_height = program.machine.printable_height;
    let default_recipe = ProcessRecipe::default();

    for node in nodes {
        match node {
            IRNode::Extrude(path) => {
                if path.points.len() >= 2 {
                    if let (Some(prev_pos), false) = (last_pos, had_explicit_travel) {
                        let target = path.start();
                        let travel_dist = dist3(prev_pos, target);
                        if travel_dist > 1e-4 {
                            let recipe = last_extrude
                                .as_ref()
                                .map(|e| &e.recipe)
                                .unwrap_or(&path.recipe);

                            if returning_from_park {
                                let high_z = prev_pos[2].max(target[2]).min(printable_height);
                                let start_high = [prev_pos[0], prev_pos[1], high_z];
                                let above_target = [target[0], target[1], high_z];
                                let mut waypoints = Vec::with_capacity(6);
                                waypoints.push(prev_pos);
                                if dist3(prev_pos, start_high) > 1e-6 {
                                    waypoints.push(start_high);
                                }
                                let xy_pts =
                                    if opts.enable_combing && !program.keepout_zones.is_empty() {
                                        route_around_keepouts(
                                            start_high,
                                            above_target,
                                            &program.keepout_zones,
                                            1.0,
                                        )
                                    } else {
                                        vec![start_high, above_target]
                                    };
                                for pt in xy_pts {
                                    if waypoints
                                        .last()
                                        .is_none_or(|&prev| dist3(prev, pt) > 1e-6)
                                    {
                                        waypoints.push(pt);
                                    }
                                }
                                if waypoints
                                    .last()
                                    .is_none_or(|&prev| dist3(prev, target) > 1e-6)
                                {
                                    waypoints.push(target);
                                }
                                let retract = recipe.retract_distance > 0.0;
                                out.push(IRNode::Travel(TravelMove {
                                    points: waypoints,
                                    role: Role::Travel,
                                    speed: recipe.travel_speed,
                                    retract,
                                    retract_distance: recipe.retract_distance,
                                    retract_speed: recipe.retract_speed,
                                    unretract_speed: recipe.unretract_speed,
                                    unretract_extra: recipe.unretract_extra,
                                    wipe_points: None,
                                    wipe_while_retracting: false,
                                    provenance: path.provenance.clone(),
                                }));
                            } else {
                                let retract = travel_dist >= recipe.min_travel_for_retract
                                    && recipe.retract_distance > 0.0;

                                let wipe_points = if opts.enable_wipe
                                    && travel_dist >= recipe.min_travel_for_retract
                                    && recipe.wipe_distance > 0.0
                                {
                                    last_extrude
                                        .as_ref()
                                        .and_then(|e| compute_wipe_points(e, recipe.wipe_distance))
                                } else {
                                    None
                                };

                                let travel_start = wipe_points
                                    .as_ref()
                                    .and_then(|w| w.last().copied())
                                    .unwrap_or(prev_pos);

                                let mut waypoints =
                                    if opts.enable_combing && !program.keepout_zones.is_empty() {
                                        route_around_keepouts(
                                            travel_start,
                                            target,
                                            &program.keepout_zones,
                                            1.0,
                                        )
                                    } else {
                                        vec![travel_start, target]
                                    };

                                let effective_z_hop = if recipe.z_hop > 0.0 {
                                    recipe.z_hop
                                } else if opts.spiral_z_hop {
                                    0.4
                                } else {
                                    0.0
                                };
                                if retract && effective_z_hop > 0.0 {
                                    if opts.spiral_z_hop {
                                        let (hopped, used_spiral, used_sloped) = apply_spiral_z_hop(
                                            &waypoints,
                                            effective_z_hop,
                                            program.machine.nozzle_diameter,
                                            bed_bounds,
                                            printable_height,
                                            &program.keepout_zones,
                                        );
                                        waypoints = hopped;
                                        if used_spiral {
                                            stats.spiral_z_hops += 1;
                                        } else if used_sloped {
                                            stats.sloped_z_hops += 1;
                                        }
                                    } else {
                                        let (hopped, used_sloped) = apply_z_hop(
                                            &waypoints,
                                            effective_z_hop,
                                            bed_bounds,
                                            printable_height,
                                        );
                                        waypoints = hopped;
                                        if used_sloped {
                                            stats.sloped_z_hops += 1;
                                        }
                                    }
                                }

                                out.push(IRNode::Travel(TravelMove {
                                    points: waypoints,
                                    role: Role::Travel,
                                    speed: recipe.travel_speed,
                                    retract,
                                    retract_distance: recipe.retract_distance,
                                    retract_speed: recipe.retract_speed,
                                    unretract_speed: recipe.unretract_speed,
                                    unretract_extra: recipe.unretract_extra,
                                    wipe_points,
                                    wipe_while_retracting: recipe.wipe_while_retracting,
                                    provenance: path.provenance.clone(),
                                }));
                            }
                        }
                    }
                    for &pt in &path.points {
                        max_z_seen = max_z_seen.max(pt[2]);
                    }
                    last_pos = Some(path.end());
                    last_extrude = Some(path.clone());
                    had_explicit_travel = false;
                    returning_from_park = false;
                }
                out.push(IRNode::Extrude(path));
            }
            IRNode::Travel(mut t) => {
                if let (Some(lp), Some(first)) = (last_pos, t.points.first_mut()) {
                    let dxy = cr_hypot(first[0] - lp[0], first[1] - lp[1]);
                    if dxy < 1e-3 && first[2] < lp[2] {
                        first[2] = lp[2];
                    }
                }
                if opts.enable_combing
                    && !program.keepout_zones.is_empty()
                    && t.points.len() == 2
                {
                    t.points = route_around_keepouts(
                        t.points[0],
                        t.points[1],
                        &program.keepout_zones,
                        1.0,
                    );
                }
                if opts.spiral_z_hop && t.retract && t.points.len() >= 2 {
                    let start = t.points[0];
                    let end = *t.points.last().unwrap();
                    if dist3(start, end) > 1e-4 {
                        let max_mid_z = t
                            .points
                            .iter()
                            .map(|p| p[2])
                            .fold(f64::NEG_INFINITY, f64::max);
                        let base_z = start[2].max(end[2]);
                        let recipe_hop = last_extrude
                            .as_ref()
                            .map(|e| e.recipe.z_hop)
                            .unwrap_or(0.0);
                        let effective_hop = if max_mid_z > base_z + 0.05 {
                            max_mid_z - base_z
                        } else if recipe_hop > 0.0 {
                            recipe_hop
                        } else {
                            0.4
                        };
                        let base_waypoints = if max_mid_z > base_z + 0.05 {
                            vec![start, end]
                        } else {
                            t.points.clone()
                        };
                        let (hopped, used_spiral, used_sloped) = apply_spiral_z_hop(
                            &base_waypoints,
                            effective_hop,
                            program.machine.nozzle_diameter,
                            bed_bounds,
                            printable_height,
                            &program.keepout_zones,
                        );
                        t.points = hopped;
                        if used_spiral {
                            stats.spiral_z_hops += 1;
                        } else if used_sloped {
                            stats.sloped_z_hops += 1;
                        }
                    }
                }
                if let Some(&end) = t.points.last() {
                    last_pos = Some(end);
                }
                had_explicit_travel = true;
                returning_from_park = false;
                out.push(IRNode::Travel(t));
            }
            IRNode::ToolChange(tc) => {
                let purge_xy = clamp_xy_to_bed(program.machine.purge_position, bed_bounds);
                let cur = last_pos.unwrap_or([purge_xy[0], purge_xy[1], 0.2]);
                let safe_z = (cur[2].max(max_z_seen) + 2.0).min(printable_height);
                let waypoints = build_park_travel(
                    cur,
                    purge_xy,
                    safe_z,
                    &program.keepout_zones,
                    opts.enable_combing,
                );
                let recipe = last_extrude
                    .as_ref()
                    .map(|e| &e.recipe)
                    .unwrap_or(&default_recipe);
                if waypoints.len() >= 2 {
                    out.push(IRNode::Travel(TravelMove {
                        points: waypoints,
                        role: Role::Travel,
                        speed: recipe.travel_speed,
                        retract: recipe.retract_distance > 0.0,
                        retract_distance: recipe.retract_distance,
                        retract_speed: recipe.retract_speed,
                        unretract_speed: recipe.unretract_speed,
                        unretract_extra: recipe.unretract_extra,
                        wipe_points: None,
                        wipe_while_retracting: false,
                        provenance: tc.provenance.clone(),
                    }));
                }
                out.push(IRNode::ToolChange(tc));
                last_pos = Some([purge_xy[0], purge_xy[1], safe_z]);
                had_explicit_travel = false;
                returning_from_park = true;
            }
            IRNode::Pause(mut p) => {
                if !is_xy_in_bounds(p.park_xy, bed_bounds) {
                    p.park_xy = clamp_xy_to_bed(program.machine.park_position, bed_bounds);
                }
                let cur = last_pos.unwrap_or([p.park_xy[0], p.park_xy[1], 0.2]);
                let safe_z = (cur[2].max(max_z_seen) + p.park_z_lift.max(2.0)).min(printable_height);
                let waypoints = build_park_travel(
                    cur,
                    p.park_xy,
                    safe_z,
                    &program.keepout_zones,
                    opts.enable_combing,
                );
                let recipe = last_extrude
                    .as_ref()
                    .map(|e| &e.recipe)
                    .unwrap_or(&default_recipe);
                if waypoints.len() >= 2 {
                    out.push(IRNode::Travel(TravelMove {
                        points: waypoints,
                        role: Role::Travel,
                        speed: recipe.travel_speed,
                        retract: recipe.retract_distance > 0.0,
                        retract_distance: recipe.retract_distance,
                        retract_speed: recipe.retract_speed,
                        unretract_speed: recipe.unretract_speed,
                        unretract_extra: recipe.unretract_extra,
                        wipe_points: None,
                        wipe_while_retracting: false,
                        provenance: p.provenance.clone(),
                    }));
                }
                let park_xy = p.park_xy;
                out.push(IRNode::Pause(p));
                last_pos = Some([park_xy[0], park_xy[1], safe_z]);
                had_explicit_travel = false;
                returning_from_park = true;
            }
            other => {
                out.push(other);
            }
        }
    }

    out
}

/// Splits an `ExtrudePath` at `time_before_end` seconds prior to its end, preserving exact
/// per-segment width, height, speed, and flow scale so `E / ds` is conserved identically.
fn split_extrude_before_end(
    path: &ExtrudePath,
    time_before_end: f64,
) -> Option<(ExtrudePath, ExtrudePath)> {
    let n_pts = path.points.len();
    if n_pts < 2 || time_before_end <= 1e-6 {
        return None;
    }
    let n_segs = n_pts - 1;
    let widths = path.recipe.line_width.expand(n_segs);
    let heights = path.recipe.layer_height.expand(n_segs);
    let speeds = path.recipe.print_speed.expand(n_segs);

    let mut acc = 0.0;
    for seg_idx in (0..n_segs).rev() {
        let p0 = path.points[seg_idx];
        let p1 = path.points[seg_idx + 1];
        let len = dist3(p0, p1);
        let dt = len / speeds[seg_idx].max(1.0);
        if acc + dt >= time_before_end && dt > 1e-9 {
            let need = time_before_end - acc;
            let frac_from_start = (1.0 - need / dt).clamp(0.0, 1.0);
            let split_pt = [
                p0[0] + frac_from_start * (p1[0] - p0[0]),
                p0[1] + frac_from_start * (p1[1] - p0[1]),
                p0[2] + frac_from_start * (p1[2] - p0[2]),
            ];

            let mut pts1 = path.points[..=seg_idx].to_vec();
            if dist3(*pts1.last().unwrap(), split_pt) > 1e-6 {
                pts1.push(split_pt);
            }
            let mut pts2 = vec![split_pt];
            for &p in &path.points[(seg_idx + 1)..] {
                if dist3(*pts2.last().unwrap(), p) > 1e-6 {
                    pts2.push(p);
                }
            }

            if pts1.len() < 2 || pts2.len() < 2 {
                return None;
            }

            let n1 = pts1.len() - 1;
            let n2 = pts2.len() - 1;

            let mut r1 = path.recipe.clone();
            r1.line_width = SegmentValue::PerSegment(widths[..n1.min(widths.len())].to_vec());
            r1.layer_height = SegmentValue::PerSegment(heights[..n1.min(heights.len())].to_vec());
            r1.print_speed = SegmentValue::PerSegment(speeds[..n1.min(speeds.len())].to_vec());

            let start2 = seg_idx.min(widths.len() - 1);
            let mut r2 = path.recipe.clone();
            r2.line_width =
                SegmentValue::PerSegment(widths[start2..].iter().copied().take(n2).collect());
            r2.layer_height =
                SegmentValue::PerSegment(heights[start2..].iter().copied().take(n2).collect());
            r2.print_speed =
                SegmentValue::PerSegment(speeds[start2..].iter().copied().take(n2).collect());

            let (stress1, stress2) = match &path.stress_direction {
                Some(s) => (
                    Some(s[..n1.min(s.len())].to_vec()),
                    Some(s[start2.min(s.len())..].iter().copied().take(n2).collect()),
                ),
                None => (None, None),
            };
            let (normals1, normals2) = match &path.tool_normals {
                Some(n) => (
                    Some(n[..pts1.len().min(n.len())].to_vec()),
                    Some(
                        n[start2.min(n.len())..]
                            .iter()
                            .copied()
                            .take(pts2.len())
                            .collect(),
                    ),
                ),
                None => (None, None),
            };
            let (flow_scale1, flow_scale2) = match &path.segment_flow_scale {
                Some(s) => (
                    Some(s[..n1.min(s.len())].to_vec()),
                    Some(s[start2.min(s.len())..].iter().copied().take(n2).collect()),
                ),
                None => (None, None),
            };

            let arcs1: Vec<ArcSpan> = path
                .arcs
                .iter()
                .filter(|a| a.end_idx <= seg_idx && a.end_idx < pts1.len())
                .cloned()
                .collect();
            let arcs2: Vec<ArcSpan> = if pts2.len() == path.points.len().saturating_sub(seg_idx) {
                path.arcs
                    .iter()
                    .filter(|a| a.start_idx >= seg_idx + 1 && a.end_idx < path.points.len())
                    .map(|a| ArcSpan {
                        start_idx: a.start_idx - seg_idx,
                        end_idx: a.end_idx - seg_idx,
                        cw: a.cw,
                        center_xy: a.center_xy,
                        radius_mm: a.radius_mm,
                        sweep_rad: a.sweep_rad,
                    })
                    .collect()
            } else {
                Vec::new()
            };

            let first = ExtrudePath {
                points: pts1,
                role: path.role,
                recipe: r1,
                provenance: path.provenance.clone(),
                closed: false,
                stress_direction: stress1,
                contracts: path.contracts.clone(),
                tool_normals: normals1,
                segment_flow_scale: flow_scale1,
                arcs: arcs1,
            };
            let second = ExtrudePath {
                points: pts2,
                role: path.role,
                recipe: r2,
                provenance: path.provenance.clone(),
                closed: false,
                stress_direction: stress2,
                contracts: path.contracts.clone(),
                tool_normals: normals2,
                segment_flow_scale: flow_scale2,
                arcs: arcs2,
            };
            return Some((first, second));
        }
        acc += dt;
    }
    None
}

fn format_fan_cmd(firmware: FirmwareType, pwm: u8) -> String {
    match firmware {
        FirmwareType::Bambu => format!("M106 P1 S{}", pwm),
        FirmwareType::Marlin | FirmwareType::Klipper => format!("M106 S{}", pwm),
    }
}

fn parse_m106_pwm(line: &str) -> Option<u8> {
    let code = line.split(';').next().unwrap_or("").trim();
    let mut toks = code.split_whitespace();
    let cmd = toks.next()?;
    if !cmd.eq_ignore_ascii_case("M106") {
        return None;
    }
    let mut pwm: Option<u8> = None;
    for tok in toks {
        if let Some(rest) = tok.strip_prefix('P').or_else(|| tok.strip_prefix('p')) {
            let Ok(idx) = rest.parse::<f64>() else {
                return None;
            };
            // Isolate part-cooling fan (P0 / omitted P / Bambu P1) from aux (P2),
            // chamber (P3), or other auxiliary fans (matching `orca`'s M106 P<idx> isolation).
            if !(idx >= 0.0 && (idx - idx.round()).abs() < 1e-9 && (idx.round() as u32) <= 1) {
                return None;
            }
        } else if let Some(rest) = tok.strip_prefix('S').or_else(|| tok.strip_prefix('s'))
            && let Ok(val) = rest.parse::<f64>()
        {
            pwm = Some(val.clamp(0.0, 255.0).round() as u8);
        }
    }
    pwm
}

/// Pass 4: Backward time-integrated `M106` fan look-ahead pre-ramp injection.
/// Updates `recipe.fan_speed` on all nodes between the injected pre-ramp and the target path
/// so Pass 5 preserves the pre-ramped fan duty all the way into the target overhang/bridge.
fn pass_fan_lookahead(
    nodes: Vec<IRNode>,
    firmware: FirmwareType,
    stats: &mut CompileStats,
) -> Vec<IRNode> {
    let mut out: Vec<IRNode> = Vec::with_capacity(nodes.len() + 16);
    let mut prev_fan: Option<f64> = None;

    for node in nodes {
        if let IRNode::Extrude(ref path) = node {
            let target_fan = path.recipe.fan_speed;
            if path.recipe.fan_lead_time > 0.0
                && prev_fan.is_some_and(|pf| target_fan > pf + 1e-3)
            {
                let pwm = ((target_fan / 100.0).clamp(0.0, 1.0) * 255.0).round() as u8;
                let macro_node = IRNode::Macro(MacroEvent {
                    gcode: format!("{} ; fan pre-ramp", format_fan_cmd(firmware, pwm)),
                    comment: format!("fan pre-ramp to {:.0}%", target_fan),
                    provenance: path.provenance.clone(),
                });

                let mut remaining = path.recipe.fan_lead_time;
                let mut insert_pos = out.len();
                let mut inserted = false;

                for idx in (0..out.len()).rev() {
                    match &out[idx] {
                        IRNode::Travel(t) => {
                            let dt = travel_duration_s(t);
                            insert_pos = idx;
                            if dt >= remaining {
                                out.insert(idx, macro_node.clone());
                                inserted = true;
                                break;
                            }
                            remaining -= dt;
                        }
                        IRNode::Extrude(prev_ext) => {
                            let dt = extrude_duration_s(prev_ext);
                            if dt > remaining + 1e-4
                                && let Some((first, mut second)) =
                                    split_extrude_before_end(prev_ext, remaining)
                            {
                                second.recipe.fan_speed = target_fan;
                                out[idx] = IRNode::Extrude(first);
                                out.insert(idx + 1, macro_node.clone());
                                out.insert(idx + 2, IRNode::Extrude(second));
                                insert_pos = idx + 1;
                                inserted = true;
                                break;
                            }
                            insert_pos = idx;
                            remaining -= dt;
                            if remaining <= 0.0 {
                                out.insert(idx, macro_node.clone());
                                inserted = true;
                                break;
                            }
                        }
                        _ => break,
                    }
                }

                if !inserted {
                    out.insert(insert_pos, macro_node);
                }
                // Propagate the pre-ramped fan duty to all trailing extrudes after the macro
                // so Pass 5 never reverts the fan before reaching the target path.
                for trailing in &mut out[(insert_pos + 1)..] {
                    if let IRNode::Extrude(ep) = trailing {
                        ep.recipe.fan_speed = target_fan;
                    }
                }
                stats.fan_preramps += 1;
            }
            prev_fan = Some(target_fan);
        }
        out.push(node);
    }

    out
}

fn resolve_bambu_tags(program: &Program, dialect: PreviewTagDialect) -> bool {
    match dialect {
        PreviewTagDialect::BambuOrca => true,
        PreviewTagDialect::Prusa => false,
        PreviewTagDialect::Auto => {
            if program.machine.firmware == FirmwareType::Bambu {
                return true;
            }
            let has_bambu_meta = |line: &str| {
                let t = line.trim();
                t == "; CHANGE_LAYER"
                    || t.starts_with("; Z_HEIGHT:")
                    || t.starts_with("; LAYER_HEIGHT:")
                    || t.starts_with("; FEATURE:")
            };
            program
                .preamble_raw
                .as_deref()
                .is_some_and(|s| s.lines().any(has_bambu_meta))
                || program
                    .epilogue_raw
                    .as_deref()
                    .is_some_and(|s| s.lines().any(has_bambu_meta))
        }
    }
}

fn path_to_preview_feature(path: &ExtrudePath) -> &'static str {
    let feat = path.provenance.feature_id.as_str();
    if feat == "top_surface" {
        return "Top surface";
    }
    if feat == "bottom_surface" {
        return "Bottom surface";
    }
    if feat == "internal_solid_infill" || feat == "solid_infill" {
        return "Internal solid infill";
    }
    if feat == "gap_infill" {
        return "Gap infill";
    }
    path.role.to_preview_feature()
}

/// Validates an `ArcSpan` on `path` and returns
/// `(radius, sweep_abs, arc_len_3d, width, height, speed, flow_scale)` if intact.
fn validate_arc_span(
    path: &ExtrudePath,
    span: &ArcSpan,
    max_velocity: f64,
    max_tilt_deg: f64,
) -> Option<(f64, f64, f64, f64, f64, f64, f64)> {
    if span.start_idx >= span.end_idx || span.end_idx >= path.points.len() {
        return None;
    }

    if max_tilt_deg > 0.0
        && let Some(norms) = path.tool_normals.as_ref()
        && !norms.is_empty()
    {
        for k in span.start_idx..=span.end_idx {
            let idx = if norms.len() >= path.points.len() {
                k
            } else {
                k.min(norms.len() - 1)
            };
            if norms[idx][2] < 0.9999 {
                return None;
            }
        }
    }

    let p_start = path.points[span.start_idx];
    let p_end = path.points[span.end_idx];
    let cx = span.center_xy[0];
    let cy = span.center_xy[1];
    let r_start = cr_hypot(p_start[0] - cx, p_start[1] - cy);
    let r_end = cr_hypot(p_end[0] - cx, p_end[1] - cy);
    if !r_start.is_finite()
        || !r_end.is_finite()
        || r_start < 1e-4
        || (r_end - r_start).abs() > 0.05
    {
        return None;
    }
    let radius = span.radius_mm.filter(|r| r.is_finite() && *r > 1e-4).unwrap_or(r_start);

    let w0 = path.recipe.line_width.at(span.start_idx);
    let h0 = path.recipe.layer_height.at(span.start_idx);
    let spd0 = path
        .recipe
        .print_speed
        .at(span.start_idx)
        .clamp(1.0, max_velocity);
    let flow0 = path
        .segment_flow_scale
        .as_ref()
        .and_then(|s| s.get(span.start_idx).copied())
        .unwrap_or(1.0);

    let mut total_chord_len = 0.0;
    let mut cum_chord = Vec::with_capacity(span.end_idx - span.start_idx + 1);
    cum_chord.push(0.0);

    for k in span.start_idx..span.end_idx {
        let w = path.recipe.line_width.at(k);
        let h = path.recipe.layer_height.at(k);
        let spd = path.recipe.print_speed.at(k).clamp(1.0, max_velocity);
        let fl = path
            .segment_flow_scale
            .as_ref()
            .and_then(|s| s.get(k).copied())
            .unwrap_or(1.0);
        if (w - w0).abs() > 1e-4
            || (h - h0).abs() > 1e-4
            || (spd - spd0).abs() > 0.1
            || (fl - flow0).abs() > 1e-5
        {
            return None;
        }
        total_chord_len += dist3(path.points[k], path.points[k + 1]);
        cum_chord.push(total_chord_len);
    }

    if total_chord_len <= 1e-6 && dist_xy(p_start, p_end) > 1e-4 {
        return None;
    }

    let dz = p_end[2] - p_start[2];
    for (rel_idx, k) in (span.start_idx..=span.end_idx).enumerate() {
        let p = path.points[k];
        let r_p = cr_hypot(p[0] - cx, p[1] - cy);
        if !r_p.is_finite() || (r_p - r_start).abs() > 0.05 {
            return None;
        }
        if total_chord_len > 1e-6 {
            let t = cum_chord[rel_idx] / total_chord_len;
            let expected_z = p_start[2] + dz * t;
            if (p[2] - expected_z).abs() > 0.02 {
                return None;
            }
        }
    }

    let sweep_abs = if let Some(sw) = span.sweep_rad
        && sw.is_finite()
        && sw.abs() > 1e-6
    {
        sw.abs()
    } else {
        let start_ang = cr_atan2(p_start[1] - cy, p_start[0] - cx);
        let end_ang = cr_atan2(p_end[1] - cy, p_end[0] - cx);
        let mut sweep = end_ang - start_ang;
        if span.cw {
            if sweep >= 0.0 {
                sweep -= TAU;
            }
            if sweep.abs() < 1e-6 && dist_xy(p_start, p_end) < 1e-3 {
                sweep = -TAU;
            }
        } else {
            if sweep <= 0.0 {
                sweep += TAU;
            }
            if sweep.abs() < 1e-6 && dist_xy(p_start, p_end) < 1e-3 {
                sweep = TAU;
            }
        }
        sweep.abs()
    };

    let arc_len_3d = cr_hypot(radius * sweep_abs, dz);
    if !arc_len_3d.is_finite() || arc_len_3d <= 1e-6 {
        return None;
    }

    Some((radius, sweep_abs, arc_len_3d, w0, h0, spd0, flow0))
}

/// Compiles a semantic `Program` through all 6 deterministic passes into modal-safe G-code
/// with 1-indexed provenance tracking and canonical SHA-256 digest.
pub fn compile_program(program: &Program, config: &CompilerConfig) -> CompileOutput {
    let mut stats = CompileStats::default();
    let mut nodes = program.nodes.clone();

    // Pass 0: Deterministic layer-level island nearest-neighbor ordering.
    if config.enable_island_ordering {
        pass_island_ordering(&mut nodes, &mut stats);
    }

    // Pass 1: Layer cooling + optional parametric auto-fan + optional bricklayers + reverse overhangs.
    if config.enable_cooling_pass {
        pass_cooling(&mut nodes, program, &mut stats);
    }
    if config.enable_parametric_fan {
        pass_parametric_fan_control_nodes(&mut nodes, &program.machine);
    }
    if config.enable_bricklayers {
        pass_bricklayers(&mut nodes, program, config.bricklayers_flow_boost, &mut stats);
    }
    if config.enable_reverse_overhangs {
        pass_reverse_overhangs(&mut nodes, &mut stats);
    }

    // Pass 2: Volume-conserving scarf seams (`F_in + F_out = 1.0`).
    if config.enable_scarf_seam {
        pass_scarf_seam(
            &mut nodes,
            program.machine.origin,
            program.machine.max_retract_speed,
            &mut stats,
        );
    }

    // Pass 3: Travel insertion, keepout combing, wipe, and sloped/spiral Z-hop.
    nodes = pass_travel_and_combing(nodes, program, config, &mut stats);

    // Pass 4: Backward time-integrated fan look-ahead with mid-segment E/ds conservation.
    if config.enable_fan_lookahead {
        nodes = pass_fan_lookahead(nodes, program.machine.firmware, &mut stats);
    }

    // Pass 5: Modal-safe G-code emission.
    let mut lines: Vec<String> = Vec::with_capacity(nodes.len() * 8 + 32);
    let mut provenance_map: BTreeMap<usize, ProvenanceEntry> = BTreeMap::new();

    let emit = |lines: &mut Vec<String>,
                prov_map: &mut BTreeMap<usize, ProvenanceEntry>,
                line: String,
                prov: Option<(usize, &str, Role)>| {
        lines.push(line);
        if let Some((node_idx, feat, role)) = prov {
            prov_map.insert(
                lines.len(),
                ProvenanceEntry {
                    node_idx,
                    feature_id: feat.to_string(),
                    role,
                },
            );
        }
    };

    emit(
        &mut lines,
        &mut provenance_map,
        format!("; hiram fdm_plan ({})", program.machine.name),
        None,
    );

    let first_recipe = nodes.iter().find_map(|n| match n {
        IRNode::Extrude(p) => Some(&p.recipe),
        _ => None,
    });

    let mut cur_bed_temp: Option<f64> = None;
    let mut cur_nozzle_temp: Option<f64> = None;
    let mut abs_e_accum = 0.0_f64;

    if let Some(ref raw_preamble) = program.preamble_raw {
        for raw_line in raw_preamble.lines() {
            emit(&mut lines, &mut provenance_map, raw_line.to_string(), None);
        }
        emit(&mut lines, &mut provenance_map, "G21 ; millimeters".into(), None);
        emit(&mut lines, &mut provenance_map, "G90 ; absolute positioning".into(), None);
        emit(&mut lines, &mut provenance_map, "G17 ; XY arc plane".into(), None);
        if config.relative_extrusion {
            emit(&mut lines, &mut provenance_map, "M83 ; relative extrusion".into(), None);
        } else {
            emit(&mut lines, &mut provenance_map, "M82 ; absolute extrusion".into(), None);
        }
        emit(&mut lines, &mut provenance_map, "G92 E0".into(), None);
    } else {
        // Explicit safe preamble (`G90` strictly BEFORE `M83`/`M82` so Marlin E-mode never drifts).
        emit(&mut lines, &mut provenance_map, "G21 ; millimeters".into(), None);
        emit(&mut lines, &mut provenance_map, "G90 ; absolute positioning".into(), None);
        emit(&mut lines, &mut provenance_map, "G17 ; XY arc plane".into(), None);
        if config.relative_extrusion {
            emit(&mut lines, &mut provenance_map, "M83 ; relative extrusion".into(), None);
        } else {
            emit(&mut lines, &mut provenance_map, "M82 ; absolute extrusion".into(), None);
        }
        emit(&mut lines, &mut provenance_map, "G92 E0".into(), None);

        let bed_t = first_recipe
            .map(|r| r.bed_temp)
            .unwrap_or(program.machine.material.default_bed_temp_c);
        let noz_t = first_recipe
            .map(|r| r.nozzle_temp)
            .unwrap_or(program.machine.material.default_nozzle_temp_c);
        if bed_t > 0.0 {
            emit(&mut lines, &mut provenance_map, format!("M140 S{:.0}", bed_t), None);
            emit(&mut lines, &mut provenance_map, format!("M190 S{:.0}", bed_t), None);
            cur_bed_temp = Some(bed_t);
        }
        emit(&mut lines, &mut provenance_map, format!("M104 S{:.0}", noz_t), None);
        emit(&mut lines, &mut provenance_map, format!("M109 S{:.0}", noz_t), None);
        cur_nozzle_temp = Some(noz_t);
    }

    let bambu_tags = resolve_bambu_tags(program, config.preview_dialect);
    let mut cur_fan_pwm: Option<u8> = None;
    let mut cur_aux_fan: Option<i32> = None;
    let mut cur_chamber_fan: Option<i32> = None;
    let mut cur_accel: Option<f64> = None;
    let mut cur_pa: Option<f64> = None;
    let mut cur_feedrate: Option<f64> = None;
    let mut cur_pos: Option<Vec3> = None;
    let mut max_z_emitted: f64 = 0.0;
    let mut last_emitted_layer_z: Option<f64> = None;
    let mut last_layer_idx: Option<usize> = None;
    let mut cur_feature: Option<&'static str> = None;
    let mut cur_height_tag: Option<f64> = None;
    let mut cur_width_tag: Option<f64> = None;
    let mut retracted = false;
    let mut pending_unretract: Option<(f64, f64, f64)> = None;

    let ox = program.machine.origin[0];
    let oy = program.machine.origin[1];

    for (node_idx, node) in nodes.iter().enumerate() {
        let feat = node.provenance().feature_id.as_str();
        let role = node.role();
        let prov = Some((node_idx, feat, role));

        match node {
            IRNode::Extrude(path) => {
                if path.points.len() < 2 {
                    continue;
                }

                let (z_min, z_max) = path.points.iter().fold(
                    (f64::INFINITY, f64::NEG_INFINITY),
                    |(lo, hi), p| (lo.min(p[2]), hi.max(p[2])),
                );
                let rep_z = if z_max > z_min + 0.02 {
                    z_max
                } else {
                    path.points[0][2]
                };
                let layer_idx_changed = match path.provenance.layer_index {
                    Some(li) => last_layer_idx != Some(li),
                    None => true,
                };
                let is_new_layer = layer_idx_changed
                    && last_emitted_layer_z.is_none_or(|prev_z| rep_z > prev_z + 0.02);
                if is_new_layer {
                    let layer_h = path.recipe.layer_height.mean();
                    if bambu_tags {
                        emit(&mut lines, &mut provenance_map, "; CHANGE_LAYER".into(), prov);
                        emit(
                            &mut lines,
                            &mut provenance_map,
                            format!("; Z_HEIGHT: {:.3}", norm_zero(rep_z)),
                            prov,
                        );
                        emit(
                            &mut lines,
                            &mut provenance_map,
                            format!("; LAYER_HEIGHT: {:.3}", norm_zero(layer_h)),
                            prov,
                        );
                    } else {
                        emit(&mut lines, &mut provenance_map, ";LAYER_CHANGE".into(), prov);
                        emit(
                            &mut lines,
                            &mut provenance_map,
                            format!(";Z:{:.3}", norm_zero(rep_z)),
                            prov,
                        );
                        emit(
                            &mut lines,
                            &mut provenance_map,
                            format!(";HEIGHT:{:.3}", norm_zero(layer_h)),
                            prov,
                        );
                    }
                    last_emitted_layer_z = Some(rep_z);
                    last_layer_idx = path.provenance.layer_index;
                    cur_height_tag = Some(layer_h);
                }

                let preview_feat = path_to_preview_feature(path);
                if cur_feature != Some(preview_feat) {
                    let type_line = if bambu_tags {
                        format!("; FEATURE: {}", preview_feat)
                    } else {
                        format!(";TYPE:{}", preview_feat)
                    };
                    emit(&mut lines, &mut provenance_map, type_line, prov);
                    cur_feature = Some(preview_feat);
                }

                if cur_bed_temp.is_none_or(|t| (t - path.recipe.bed_temp).abs() > 0.5)
                    && path.recipe.bed_temp > 0.0
                {
                    emit(
                        &mut lines,
                        &mut provenance_map,
                        format!("M140 S{:.0}", path.recipe.bed_temp),
                        prov,
                    );
                    cur_bed_temp = Some(path.recipe.bed_temp);
                }
                if cur_nozzle_temp.is_none_or(|t| (t - path.recipe.nozzle_temp).abs() > 0.5) {
                    emit(
                        &mut lines,
                        &mut provenance_map,
                        format!("M104 S{:.0}", path.recipe.nozzle_temp),
                        prov,
                    );
                    cur_nozzle_temp = Some(path.recipe.nozzle_temp);
                }

                if let Some(accel) = path.recipe.accel {
                    let clamped_accel = accel.clamp(50.0, program.machine.max_accel);
                    if cur_accel.is_none_or(|a| (a - clamped_accel).abs() > 1.0) {
                        emit(
                            &mut lines,
                            &mut provenance_map,
                            format!("M204 S{:.0}", clamped_accel),
                            prov,
                        );
                        cur_accel = Some(clamped_accel);
                    }
                } else if config.emit_role_accel
                    && matches!(path.role, Role::OuterWall | Role::Overhang | Role::Texture)
                {
                    let role_scale = if path.role == Role::Overhang { 0.25 } else { 0.35 };
                    let bs_scale = if program.machine.bed_slinger_y { 0.75 } else { 1.0 };
                    let target_accel = (program.machine.max_accel * role_scale * bs_scale)
                        .clamp(50.0, program.machine.max_accel);
                    if cur_accel.is_none_or(|a| (a - target_accel).abs() > 1.0) {
                        emit(
                            &mut lines,
                            &mut provenance_map,
                            format!("M204 S{:.0}", target_accel),
                            prov,
                        );
                        cur_accel = Some(target_accel);
                    }
                }

                if let Some(pa) = path.recipe.pressure_advance
                    && cur_pa.is_none_or(|p| (p - pa).abs() > 1e-4)
                {
                    let cmd = match program.machine.firmware {
                        FirmwareType::Klipper => format!("SET_PRESSURE_ADVANCE ADVANCE={:.4}", pa),
                        FirmwareType::Bambu | FirmwareType::Marlin => format!("M900 K{:.4}", pa),
                    };
                    emit(&mut lines, &mut provenance_map, cmd, prov);
                    cur_pa = Some(pa);
                }

                let pwm = ((path.recipe.fan_speed / 100.0).clamp(0.0, 1.0) * 255.0).round() as u8;
                if cur_fan_pwm != Some(pwm) {
                    emit(
                        &mut lines,
                        &mut provenance_map,
                        format_fan_cmd(program.machine.firmware, pwm),
                        prov,
                    );
                    cur_fan_pwm = Some(pwm);
                }

                if program.machine.fans.has_aux_fan
                    && let Some(aux_pct) = path.recipe.aux_fan_speed
                {
                    let aux_pwm = ((aux_pct / 100.0).clamp(0.0, 1.0) * 255.0).round() as i32;
                    if cur_aux_fan != Some(aux_pwm) {
                        emit(
                            &mut lines,
                            &mut provenance_map,
                            format!("M106 P{} S{}", program.machine.fans.aux_fan_index, aux_pwm),
                            prov,
                        );
                        cur_aux_fan = Some(aux_pwm);
                    }
                }

                if program.machine.fans.has_chamber_fan
                    && let Some(ch_pct) = path.recipe.chamber_fan_speed
                {
                    let ch_pwm = ((ch_pct / 100.0).clamp(0.0, 1.0) * 255.0).round() as i32;
                    if cur_chamber_fan != Some(ch_pwm) {
                        emit(
                            &mut lines,
                            &mut provenance_map,
                            format!(
                                "M106 P{} S{}",
                                program.machine.fans.chamber_fan_index, ch_pwm
                            ),
                            prov,
                        );
                        cur_chamber_fan = Some(ch_pwm);
                    }
                }

                // Ensure nozzle is positioned at path start via absolute G0.
                let start_pt = path.points[0];
                if cur_pos.is_none_or(|cp| dist3(cp, start_pt) > 1e-5) {
                    let travel_f =
                        (path.recipe.travel_speed.min(program.machine.max_velocity) * 60.0)
                            .max(60.0);
                    emit(
                        &mut lines,
                        &mut provenance_map,
                        format!(
                            "G0 X{:.6} Y{:.6} Z{:.6} F{:.0}",
                            norm_zero(start_pt[0] + ox),
                            norm_zero(start_pt[1] + oy),
                            norm_zero(start_pt[2]),
                            travel_f
                        ),
                        prov,
                    );
                    cur_pos = Some(start_pt);
                    cur_feedrate = Some(travel_f);
                    max_z_emitted = max_z_emitted.max(start_pt[2]);
                }

                // Unretract in place BEFORE XY deposition.
                if retracted {
                    let (r_dist, r_extra, r_spd) = pending_unretract.unwrap_or((
                        path.recipe.retract_distance,
                        path.recipe.unretract_extra,
                        path.recipe.unretract_speed,
                    ));
                    let unretract_e = r_dist + r_extra;
                    let f = (r_spd.min(program.machine.max_retract_speed) * 60.0).max(60.0);
                    abs_e_accum += unretract_e;
                    let e_out = if config.relative_extrusion {
                        unretract_e
                    } else {
                        abs_e_accum
                    };
                    emit(
                        &mut lines,
                        &mut provenance_map,
                        format!("G1 E{:.6} F{:.0} ; unretract", norm_zero(e_out), f),
                        prov,
                    );
                    cur_feedrate = Some(f);
                    retracted = false;
                    pending_unretract = None;
                    stats.total_extrusion_mm += unretract_e;
                }

                let has_per_seg_wh =
                    matches!(path.recipe.line_width, SegmentValue::PerSegment(_))
                        || matches!(path.recipe.layer_height, SegmentValue::PerSegment(_));
                let mut i = 0usize;
                let mut arc_cursor = 0usize;

                while i + 1 < path.points.len() {
                    while arc_cursor < path.arcs.len() && path.arcs[arc_cursor].start_idx < i {
                        arc_cursor += 1;
                    }
                    if arc_cursor < path.arcs.len() && path.arcs[arc_cursor].start_idx == i {
                        let span = &path.arcs[arc_cursor];
                        if let Some((radius, sweep_abs, arc_len_3d, w0, h0, mut spd0, flow_scale)) =
                            validate_arc_span(
                                path,
                                span,
                                program.machine.max_velocity,
                                program.machine.max_tilt_deg,
                            )
                        {
                            let p_start = path.points[span.start_idx];
                            let p_end = path.points[span.end_idx];
                            let mut effective_flow = path.recipe.flow_ratio * flow_scale;
                            if config.enable_safc
                                && matches!(path.role, Role::Infill | Role::Optical)
                                && arc_len_3d < 4.0
                            {
                                let safc_factor =
                                    (0.85 + 0.15 * (arc_len_3d / 4.0)).clamp(0.85, 1.0);
                                effective_flow *= safc_factor;
                                stats.safc_adjusted_segments += 1;
                            }
                            if program.machine.max_volumetric_flow > 0.0 {
                                let area = stadium_area_mm2(w0, h0) * effective_flow;
                                if area > 1e-9 {
                                    spd0 = spd0
                                        .min(program.machine.max_volumetric_flow / area)
                                        .max(1.0);
                                }
                            }
                            if cur_height_tag.is_none_or(|ch| (h0 - ch).abs() > 0.002) {
                                let h_line = if bambu_tags {
                                    format!("; LAYER_HEIGHT: {:.3}", norm_zero(h0))
                                } else {
                                    format!(";HEIGHT:{:.3}", norm_zero(h0))
                                };
                                emit(&mut lines, &mut provenance_map, h_line, prov);
                                cur_height_tag = Some(h0);
                            }
                            if cur_width_tag.is_none_or(|cw| (w0 - cw).abs() > 0.002) {
                                let w_line = if bambu_tags {
                                    format!("; LINE_WIDTH: {:.3}", norm_zero(w0))
                                } else {
                                    format!(";WIDTH:{:.3}", norm_zero(w0))
                                };
                                emit(&mut lines, &mut provenance_map, w_line, prov);
                                cur_width_tag = Some(w0);
                            }

                            let f = spd0 * 60.0;
                            let cmd = if span.cw { "G2" } else { "G3" };
                            let full_circle = sweep_abs >= TAU - 1e-5
                                && dist_xy(p_start, p_end) < 1e-4;

                            if full_circle && config.split_full_circle_arcs {
                                let mid = [
                                    2.0 * span.center_xy[0] - p_start[0],
                                    2.0 * span.center_xy[1] - p_start[1],
                                    0.5 * (p_start[2] + p_end[2]),
                                ];
                                let half_len = cr_hypot(PI * radius, 0.5 * (p_end[2] - p_start[2]));
                                let half_e = stadium_extrusion_e(
                                    half_len,
                                    w0,
                                    h0,
                                    program.machine.filament_diameter,
                                    effective_flow,
                                );
                                for (a_s, a_e) in [(p_start, mid), (mid, p_end)] {
                                    let i_off = span.center_xy[0] - a_s[0];
                                    let j_off = span.center_xy[1] - a_s[1];
                                    let need_f = cur_feedrate.is_none_or(|cf| (cf - f).abs() > 0.5);
                                    let need_z = (a_e[2] - a_s[2]).abs() >= 1e-5
                                        || cur_pos.is_none_or(|cp| (cp[2] - a_e[2]).abs() >= 1e-5);
                                    abs_e_accum += half_e;
                                    let e_out = if config.relative_extrusion {
                                        half_e
                                    } else {
                                        abs_e_accum
                                    };
                                    let mut line = format!(
                                        "{cmd} X{:.6} Y{:.6}",
                                        norm_zero(a_e[0] + ox),
                                        norm_zero(a_e[1] + oy)
                                    );
                                    if need_z {
                                        line.push_str(&format!(" Z{:.6}", norm_zero(a_e[2])));
                                    }
                                    line.push_str(&format!(
                                        " I{:.6} J{:.6} E{:.6}",
                                        norm_zero(i_off),
                                        norm_zero(j_off),
                                        norm_zero(e_out)
                                    ));
                                    if need_f {
                                        line.push_str(&format!(" F{:.0}", f));
                                    }
                                    emit(&mut lines, &mut provenance_map, line, prov);
                                    cur_feedrate = Some(f);
                                    cur_pos = Some(a_e);
                                    max_z_emitted = max_z_emitted.max(a_e[2]);
                                    stats.total_extrusion_mm += half_e;
                                    stats.extrude_moves += 1;
                                    stats.arc_moves += 1;
                                }
                            } else {
                                let de = stadium_extrusion_e(
                                    arc_len_3d,
                                    w0,
                                    h0,
                                    program.machine.filament_diameter,
                                    effective_flow,
                                );
                                let i_off = span.center_xy[0] - p_start[0];
                                let j_off = span.center_xy[1] - p_start[1];
                                let need_f = cur_feedrate.is_none_or(|cf| (cf - f).abs() > 0.5);
                                let need_z = (p_end[2] - p_start[2]).abs() >= 1e-5
                                    || cur_pos.is_none_or(|cp| (cp[2] - p_end[2]).abs() >= 1e-5);
                                abs_e_accum += de;
                                let e_out = if config.relative_extrusion {
                                    de
                                } else {
                                    abs_e_accum
                                };
                                let mut line = format!(
                                    "{cmd} X{:.6} Y{:.6}",
                                    norm_zero(p_end[0] + ox),
                                    norm_zero(p_end[1] + oy)
                                );
                                if need_z {
                                    line.push_str(&format!(" Z{:.6}", norm_zero(p_end[2])));
                                }
                                line.push_str(&format!(
                                    " I{:.6} J{:.6} E{:.6}",
                                    norm_zero(i_off),
                                    norm_zero(j_off),
                                    norm_zero(e_out)
                                ));
                                if need_f {
                                    line.push_str(&format!(" F{:.0}", f));
                                }
                                emit(&mut lines, &mut provenance_map, line, prov);
                                cur_feedrate = Some(f);
                                cur_pos = Some(p_end);
                                max_z_emitted = max_z_emitted.max(p_end[2]);
                                stats.total_extrusion_mm += de;
                                stats.extrude_moves += 1;
                                stats.arc_moves += 1;
                            }

                            i = span.end_idx;
                            arc_cursor += 1;
                            continue;
                        }
                    }

                    let p0 = path.points[i];
                    let p1 = path.points[i + 1];
                    let seg_len = dist3(p0, p1);
                    if seg_len < 1e-7 {
                        i += 1;
                        continue;
                    }
                    let w = path.recipe.line_width.at(i);
                    let h = path.recipe.layer_height.at(i);
                    let mut spd = path
                        .recipe
                        .print_speed
                        .at(i)
                        .clamp(1.0, program.machine.max_velocity);
                    let flow_scale = path
                        .segment_flow_scale
                        .as_ref()
                        .and_then(|s| s.get(i).copied())
                        .unwrap_or(1.0);
                    let mut effective_flow = path.recipe.flow_ratio * flow_scale;
                    if config.enable_safc
                        && matches!(path.role, Role::Infill | Role::Optical)
                        && seg_len < 4.0
                    {
                        let safc_factor = (0.85 + 0.15 * (seg_len / 4.0)).clamp(0.85, 1.0);
                        effective_flow *= safc_factor;
                        stats.safc_adjusted_segments += 1;
                    }
                    if has_per_seg_wh && program.machine.max_volumetric_flow > 0.0 {
                        let area = stadium_area_mm2(w, h) * effective_flow;
                        if area > 1e-9 {
                            spd = spd
                                .min(program.machine.max_volumetric_flow / area)
                                .max(1.0);
                        }
                    }

                    let de = stadium_extrusion_e(
                        seg_len,
                        w,
                        h,
                        program.machine.filament_diameter,
                        effective_flow,
                    );
                    let f = spd * 60.0;
                    let need_f = cur_feedrate.is_none_or(|cf| (cf - f).abs() > 0.5);
                    let need_z = (p1[2] - p0[2]).abs() >= 1e-5
                        || cur_pos.is_none_or(|cp| (cp[2] - p1[2]).abs() >= 1e-5);

                    if cur_height_tag.is_none_or(|ch| (h - ch).abs() > 0.002) {
                        let h_line = if bambu_tags {
                            format!("; LAYER_HEIGHT: {:.3}", norm_zero(h))
                        } else {
                            format!(";HEIGHT:{:.3}", norm_zero(h))
                        };
                        emit(&mut lines, &mut provenance_map, h_line, prov);
                        cur_height_tag = Some(h);
                    }
                    if cur_width_tag.is_none_or(|cw| (w - cw).abs() > 0.002) {
                        let w_line = if bambu_tags {
                            format!("; LINE_WIDTH: {:.3}", norm_zero(w))
                        } else {
                            format!(";WIDTH:{:.3}", norm_zero(w))
                        };
                        emit(&mut lines, &mut provenance_map, w_line, prov);
                        cur_width_tag = Some(w);
                    }

                    abs_e_accum += de;
                    let e_out = if config.relative_extrusion {
                        de
                    } else {
                        abs_e_accum
                    };
                    let mut line = format!(
                        "G1 X{:.6} Y{:.6}",
                        norm_zero(p1[0] + ox),
                        norm_zero(p1[1] + oy)
                    );
                    if need_z {
                        line.push_str(&format!(" Z{:.6}", norm_zero(p1[2])));
                    }
                    line.push_str(&format!(" E{:.6}", norm_zero(e_out)));
                    if need_f {
                        line.push_str(&format!(" F{:.0}", f));
                    }
                    emit(&mut lines, &mut provenance_map, line, prov);
                    cur_feedrate = Some(f);
                    cur_pos = Some(p1);
                    max_z_emitted = max_z_emitted.max(p1[2]);
                    stats.total_extrusion_mm += de;
                    stats.extrude_moves += 1;
                    i += 1;
                }
            }
            IRNode::Travel(t) => {
                let mut remaining_retract = if t.retract && !retracted && t.retract_distance > 0.0 {
                    t.retract_distance
                } else {
                    0.0
                };

                if let Some(ref wipe_pts) = t.wipe_points
                    && wipe_pts.len() >= 2
                {
                    let total_wipe_len: f64 = wipe_pts.windows(2).map(|w| dist3(w[0], w[1])).sum();
                    let wipe_f = if t.wipe_while_retracting && remaining_retract > 0.0 {
                        (t.retract_speed.min(program.machine.max_retract_speed) * 60.0).max(60.0)
                    } else {
                        (t.speed.min(program.machine.max_velocity) * 60.0).max(60.0)
                    };

                    if t.wipe_while_retracting && remaining_retract > 0.0 && total_wipe_len > 1e-6 {
                        for w in wipe_pts.windows(2) {
                            let dl = dist3(w[0], w[1]);
                            if dl < 1e-6 {
                                continue;
                            }
                            let de = -(remaining_retract * (dl / total_wipe_len));
                            abs_e_accum += de;
                            let e_out = if config.relative_extrusion {
                                de
                            } else {
                                abs_e_accum
                            };
                            emit(
                                &mut lines,
                                &mut provenance_map,
                                format!(
                                    "G1 X{:.6} Y{:.6} Z{:.6} E{:.6} F{:.0} ; wipe-retract",
                                    norm_zero(w[1][0] + ox),
                                    norm_zero(w[1][1] + oy),
                                    norm_zero(w[1][2]),
                                    norm_zero(e_out),
                                    wipe_f
                                ),
                                prov,
                            );
                            cur_pos = Some(w[1]);
                            cur_feedrate = Some(wipe_f);
                            max_z_emitted = max_z_emitted.max(w[1][2]);
                        }
                        retracted = true;
                        pending_unretract =
                            Some((t.retract_distance, t.unretract_extra, t.unretract_speed));
                        stats.retractions += 1;
                        remaining_retract = 0.0;
                    } else {
                        for w in wipe_pts.windows(2) {
                            if dist3(w[0], w[1]) < 1e-6 {
                                continue;
                            }
                            emit(
                                &mut lines,
                                &mut provenance_map,
                                format!(
                                    "G0 X{:.6} Y{:.6} Z{:.6} F{:.0} ; wipe",
                                    norm_zero(w[1][0] + ox),
                                    norm_zero(w[1][1] + oy),
                                    norm_zero(w[1][2]),
                                    wipe_f
                                ),
                                prov,
                            );
                            cur_pos = Some(w[1]);
                            cur_feedrate = Some(wipe_f);
                            max_z_emitted = max_z_emitted.max(w[1][2]);
                        }
                    }
                    stats.wipes += 1;
                }

                if remaining_retract > 0.0 {
                    let f =
                        (t.retract_speed.min(program.machine.max_retract_speed) * 60.0).max(60.0);
                    abs_e_accum -= remaining_retract;
                    let e_out = if config.relative_extrusion {
                        -remaining_retract
                    } else {
                        abs_e_accum
                    };
                    emit(
                        &mut lines,
                        &mut provenance_map,
                        format!("G1 E{:.6} F{:.0} ; retract", norm_zero(e_out), f),
                        prov,
                    );
                    cur_feedrate = Some(f);
                    retracted = true;
                    pending_unretract =
                        Some((t.retract_distance, t.unretract_extra, t.unretract_speed));
                    stats.retractions += 1;
                }

                let travel_f = (t.speed.min(program.machine.max_velocity) * 60.0).max(60.0);
                for &pt in &t.points {
                    if cur_pos.is_none_or(|cp| dist3(cp, pt) > 1e-5) {
                        let need_f = cur_feedrate.is_none_or(|cf| (cf - travel_f).abs() > 0.5);
                        let line = if need_f {
                            format!(
                                "G0 X{:.6} Y{:.6} Z{:.6} F{:.0}",
                                norm_zero(pt[0] + ox),
                                norm_zero(pt[1] + oy),
                                norm_zero(pt[2]),
                                travel_f
                            )
                        } else {
                            format!(
                                "G0 X{:.6} Y{:.6} Z{:.6}",
                                norm_zero(pt[0] + ox),
                                norm_zero(pt[1] + oy),
                                norm_zero(pt[2])
                            )
                        };
                        emit(&mut lines, &mut provenance_map, line, prov);
                        cur_pos = Some(pt);
                        cur_feedrate = Some(travel_f);
                        max_z_emitted = max_z_emitted.max(pt[2]);
                        stats.travel_moves += 1;
                    }
                }
            }
            IRNode::Pause(p) => {
                emit(
                    &mut lines,
                    &mut provenance_map,
                    format!("; PAUSE: {} ({})", p.reason, p.message),
                    prov,
                );
                let bed_bounds = program.machine.bed_bounds_object();
                let park_xy = if is_xy_in_bounds(p.park_xy, bed_bounds) {
                    p.park_xy
                } else {
                    clamp_xy_to_bed(program.machine.park_position, bed_bounds)
                };
                let already_parked = cur_pos.is_some_and(|cp| {
                    cr_hypot(cp[0] - park_xy[0], cp[1] - park_xy[1]) <= 1e-3
                });
                let park_z = if already_parked {
                    cur_pos.unwrap()[2]
                } else {
                    let z_f = (program.machine.max_z_velocity * 60.0).max(60.0);
                    let target_z = cur_pos
                        .map_or(p.park_z_lift, |cp| cp[2] + p.park_z_lift)
                        .min(program.machine.printable_height);
                    if p.park_z_lift > 1e-4 {
                        emit(
                            &mut lines,
                            &mut provenance_map,
                            format!("G0 Z{:.6} F{:.0}", norm_zero(target_z), z_f),
                            prov,
                        );
                    }
                    let park_f = (program.machine.max_velocity.min(180.0) * 60.0).max(60.0);
                    emit(
                        &mut lines,
                        &mut provenance_map,
                        format!(
                            "G0 X{:.6} Y{:.6} F{:.0}",
                            norm_zero(park_xy[0] + ox),
                            norm_zero(park_xy[1] + oy),
                            park_f
                        ),
                        prov,
                    );
                    target_z
                };
                let pause_cmd = match program.machine.firmware {
                    FirmwareType::Klipper => "PAUSE".to_string(),
                    FirmwareType::Bambu => {
                        if p.message.is_empty() {
                            "M400 U1".to_string()
                        } else {
                            format!("M400 U1 ; {}", p.message)
                        }
                    }
                    FirmwareType::Marlin => {
                        if p.message.is_empty() {
                            "M0".to_string()
                        } else {
                            format!("M0 {}", p.message)
                        }
                    }
                };
                emit(&mut lines, &mut provenance_map, pause_cmd, prov);
                cur_pos = Some([park_xy[0], park_xy[1], park_z]);
                cur_feedrate = None;
                max_z_emitted = max_z_emitted.max(park_z);
            }
            IRNode::ToolChange(tc) => {
                emit(&mut lines, &mut provenance_map, format!("T{}", tc.tool_index), prov);
                if let Some(temp) = tc.new_nozzle_temp {
                    emit(&mut lines, &mut provenance_map, format!("M109 S{:.0}", temp), prov);
                    cur_nozzle_temp = Some(temp);
                }
                if tc.purge_length_mm > 1e-4 {
                    abs_e_accum += tc.purge_length_mm;
                    let e_out = if config.relative_extrusion {
                        tc.purge_length_mm
                    } else {
                        abs_e_accum
                    };
                    emit(
                        &mut lines,
                        &mut provenance_map,
                        format!("G1 E{:.6} F300 ; toolchange purge", norm_zero(e_out)),
                        prov,
                    );
                    stats.total_extrusion_mm += tc.purge_length_mm;
                    cur_feedrate = Some(300.0);
                    retracted = false;
                    pending_unretract = None;
                }
            }
            IRNode::Macro(m) => {
                for raw_line in m.gcode.lines() {
                    if let Some(pwm) = parse_m106_pwm(raw_line) {
                        cur_fan_pwm = Some(pwm);
                    }
                    emit(&mut lines, &mut provenance_map, raw_line.to_string(), prov);
                }
            }
            IRNode::RawPassthrough {
                lines: raw_lines,
                label,
            } => {
                emit(
                    &mut lines,
                    &mut provenance_map,
                    format!("; [hiram:passthrough {}]", label),
                    prov,
                );
                for raw_line in raw_lines {
                    if let Some(pwm) = parse_m106_pwm(raw_line) {
                        cur_fan_pwm = Some(pwm);
                    }
                    emit(&mut lines, &mut provenance_map, raw_line.clone(), prov);
                }
                if label == "ams_toolchange" {
                    cur_pos = None;
                    cur_feedrate = None;
                    cur_nozzle_temp = None;
                    cur_accel = None;
                    cur_feature = None;
                    cur_height_tag = None;
                    cur_width_tag = None;
                } else if label == "wipe" || label == "unretract" {
                    cur_feedrate = None;
                }
            }
        }
    }

    // Modal-safe epilogue: strictly absolute G0 Z-lift & park (ZERO G91 leaks!).
    if let Some(ref raw_epilogue) = program.epilogue_raw {
        for raw_line in raw_epilogue.lines() {
            emit(&mut lines, &mut provenance_map, raw_line.to_string(), None);
        }
    } else {
        if !retracted {
            abs_e_accum -= 1.0;
            let e_out = if config.relative_extrusion {
                -1.0
            } else {
                abs_e_accum
            };
            emit(
                &mut lines,
                &mut provenance_map,
                format!("G1 E{:.6} F1800 ; final retract", norm_zero(e_out)),
                None,
            );
        }
        let lift_z = (max_z_emitted + 10.0).min(program.machine.printable_height);
        emit(
            &mut lines,
            &mut provenance_map,
            format!("G0 Z{:.6} F600 ; safe absolute Z lift", norm_zero(lift_z)),
            None,
        );
        let bed_bounds = program.machine.bed_bounds_object();
        let park_obj = clamp_xy_to_bed(program.machine.park_position, bed_bounds);
        emit(
            &mut lines,
            &mut provenance_map,
            format!(
                "G0 X{:.6} Y{:.6} F6000 ; park head",
                norm_zero(park_obj[0] + ox),
                norm_zero(park_obj[1] + oy)
            ),
            None,
        );
        let fan_off = match program.machine.firmware {
            FirmwareType::Bambu => "M106 P1 S0 ; fan off",
            FirmwareType::Marlin | FirmwareType::Klipper => "M107 ; fan off",
        };
        emit(&mut lines, &mut provenance_map, fan_off.into(), None);
        emit(&mut lines, &mut provenance_map, "M104 S0 ; nozzle off".into(), None);
        emit(&mut lines, &mut provenance_map, "M140 S0 ; bed off".into(), None);
        if program.machine.firmware != FirmwareType::Klipper {
            emit(&mut lines, &mut provenance_map, "M84 ; disable motors".into(), None);
        }
    }

    let gcode = lines.join("\n");
    let gcode_sha256 = sha256(gcode.as_bytes());

    CompileOutput {
        gcode,
        lines,
        provenance_map,
        resolved_nodes: nodes,
        stats,
        gcode_sha256,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fdm_plan::ir::Provenance;

    #[test]
    fn parse_m106_pwm_ignores_aux_and_chamber_fans_p2_p3() {
        assert_eq!(parse_m106_pwm("M106 S200"), Some(200));
        assert_eq!(parse_m106_pwm("M106 P0 S150 ; part fan"), Some(150));
        assert_eq!(parse_m106_pwm("M106 P1 S255 ; Bambu part fan"), Some(255));
        assert_eq!(parse_m106_pwm("M106 S180 P1"), Some(180));
        // Aux (P2), chamber (P3), and other non-part indices must be ignored regardless of token order.
        assert_eq!(parse_m106_pwm("M106 P2 S255 ; aux fan"), None);
        assert_eq!(parse_m106_pwm("M106 S255 P2"), None);
        assert_eq!(parse_m106_pwm("M106 P3 S128 ; chamber fan"), None);
        assert_eq!(parse_m106_pwm("M106 P4 S64"), None);
        assert_eq!(parse_m106_pwm("M1060 S255"), None);
    }

    #[test]
    fn macro_and_passthrough_aux_chamber_m106_do_not_clobber_cur_fan_pwm() {
        let mut recipe_half = ProcessRecipe::default();
        recipe_half.fan_speed = 50.0; // PWM 128

        // Use z = 0.6 (above first-layer zero-fan rule) and disable auto-cooling scaling
        // so the compiler targets exact PWM 128 (`M106 P1 S128`) on all 3 segments.
        let seg1 = IRNode::Extrude(ExtrudePath {
            points: vec![[10.0, 10.0, 0.6], [30.0, 10.0, 0.6]],
            role: Role::OuterWall,
            recipe: recipe_half.clone(),
            provenance: Provenance::default(),
            closed: false,
            stress_direction: None,
            contracts: Vec::new(),
            tool_normals: None,
            segment_flow_scale: None,
            arcs: Vec::new(),
        });
        let aux_macro = IRNode::Macro(MacroEvent {
            gcode: "M106 P2 S255 ; aux full blast".into(),
            comment: "aux fan".into(),
            provenance: Provenance::default(),
        });
        let seg2 = IRNode::Extrude(ExtrudePath {
            points: vec![[30.0, 10.0, 0.6], [50.0, 10.0, 0.6]],
            role: Role::OuterWall,
            recipe: recipe_half.clone(),
            provenance: Provenance::default(),
            closed: false,
            stress_direction: None,
            contracts: Vec::new(),
            tool_normals: None,
            segment_flow_scale: None,
            arcs: Vec::new(),
        });
        let chamber_passthrough = IRNode::RawPassthrough {
            lines: vec!["M106 P3 S0 ; chamber off".into()],
            label: "chamber_fan".into(),
        };
        let seg3 = IRNode::Extrude(ExtrudePath {
            points: vec![[50.0, 10.0, 0.6], [70.0, 10.0, 0.6]],
            role: Role::OuterWall,
            recipe: recipe_half,
            provenance: Provenance::default(),
            closed: false,
            stress_direction: None,
            contracts: Vec::new(),
            tool_normals: None,
            segment_flow_scale: None,
            arcs: Vec::new(),
        });

        let program = Program::new(
            vec![seg1, aux_macro, seg2, chamber_passthrough, seg3],
            MachineProfile::bambu_a1_mini(),
        );
        let mut cfg = CompilerConfig::default();
        cfg.enable_cooling_pass = false;
        let out = compile_program(&program, &cfg);
        // Part-cooling fan `M106 P1 S128` must be emitted only once (before seg1),
        // NOT re-emitted after either `M106 P2 S255` (Macro) or `M106 P3 S0` (RawPassthrough).
        let part_fan_cmds: Vec<&String> = out
            .lines
            .iter()
            .filter(|l| l.starts_with("M106 P1 S128"))
            .collect();
        assert_eq!(
            part_fan_cmds.len(),
            1,
            "aux/chamber M106 P2/P3 must not clobber cur_fan_pwm; lines={:?}",
            out.lines
        );
    }
}
