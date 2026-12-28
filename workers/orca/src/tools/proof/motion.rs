//! Restricted to the fixture's single-tool, metric, XY-plane dialect.
//! Tracks true modal Z moves whenever present and rejects contradictory `; Z_HEIGHT:` comments.
use super::Result;
use serde_json::{Value, json};
use std::f64::consts::{PI, TAU};

type Point = [f64; 2];

fn distance(a: Point, b: Point) -> f64 {
    (a[0] - b[0]).hypot(a[1] - b[1])
}

// Clip a chord against a 6 mm square, using its parametric interval.
fn inside(a: Point, b: Point, left: f64) -> f64 {
    let (mut start, mut end) = (0_f64, 1_f64);
    for ((x, y), lo) in a.into_iter().zip(b).zip([left, 87.]) {
        if x == y {
            if !(lo..=lo + 6.).contains(&x) {
                return 0.;
            }
        } else {
            let (p, q) = ((lo - x) / (y - x), (lo + 6. - x) / (y - x));
            start = start.max(p.min(q));
            end = end.min(p.max(q));
        }
    }
    (end - start).max(0.) * distance(a, b)
}

fn chords(a: Point, b: Point, cmd: &str, args: &[Option<f64>; 8]) -> Result<Vec<Point>> {
    if matches!(cmd, "G0" | "G1") {
        return Ok(vec![a, b]);
    }
    let [_, _, _, _, i, j, r, _] = *args;
    if r.is_some() || i.is_none() && j.is_none() {
        return Err("Unsupported arc".into());
    }
    let [x, y] = [a[0] + i.unwrap_or_default(), a[1] + j.unwrap_or_default()];
    let radius = distance(a, [x, y]);
    if radius <= 0. || radius >= 1000. || (radius - distance(b, [x, y])).abs() >= 0.05 {
        return Err("Invalid arc".into());
    }
    let angle = (a[1] - y).atan2(a[0] - x);
    let sign = if cmd == "G3" { 1. } else { -1. };
    let sweep = (sign * ((b[1] - y).atan2(b[0] - x) - angle)).rem_euclid(TAU);
    let sweep = sign * if sweep == 0. { TAU } else { sweep };
    let n = (sweep.abs() / 0.025).ceil() as usize;
    let mut points = vec![a];
    for i in 1..=n {
        let theta = angle + sweep * i as f64 / n as f64;
        points.push([x + radius * theta.cos(), y + radius * theta.sin()]);
    }
    Ok(points)
}

#[derive(Default)]
struct Windows {
    lengths: [f64; 2],
    filament: [f64; 2],
    layers: Vec<f64>,
}

impl Windows {
    fn measure(&mut self, path: &[Point], extra: f64, height: f64) -> Result<()> {
        // Divide net E across the entire move, including travel outside the windows.
        let total: f64 = path.windows(2).map(|w| distance(w[0], w[1])).sum();
        if !total.is_finite() || total <= 0. {
            return Err("Empty extrusion path".into());
        }
        self.layers.push((height * 1000.).round() / 1000.);
        for w in path.windows(2) {
            let (a, b) = (w[0], w[1]);
            let (dx, dy) = (b[0] - a[0], b[1] - a[1]);
            let t = (((90. - a[0]) * dx + (90. - a[1]) * dy) / (dx * dx + dy * dy).max(1e-12)).clamp(0., 1.);
            if (a[0] + t * dx - 90.).hypot(a[1] + t * dy - 90.) < 3.8 {
                return Err("Bore obstruction".into());
            }
            for (i, left) in [96., 78.].into_iter().enumerate() {
                let length = inside(a, b, left);
                self.lengths[i] += length;
                self.filament[i] += extra * length / total;
            }
        }
        Ok(())
    }

    fn finish(mut self) -> Result<Value> {
        self.layers.sort_by(f64::total_cmp);
        self.layers.dedup();
        if self.layers.len() < 10 || self.lengths.iter().any(|&v| v <= 0.) {
            return Err("Insufficient path evidence".into());
        }
        // Commanded filament volume divided by the sampled volume.
        let scale = PI * 0.875_f64.powi(2) / (36. * 0.2 * self.layers.len() as f64);
        let mm = self.lengths.map(|v| (v * 1000.).round() / 1000.);
        let fill = self.filament.map(|v| (v * scale * 1e6).round() / 1e6);
        Ok(json!({"layers":self.layers, "regionMm":mm[0], "controlMm":mm[1],
                  "regionFillFraction":fill[0], "controlFillFraction":fill[1]}))
    }
}

pub(super) fn observe(text: &str) -> Result<Value> {
    let mut windows = Windows::default();
    // [X, Y, Z, E]
    let mut axes = [0_f64; 4];
    let (mut relative, mut relative_e) = (false, false);
    let mut comment_height = None;
    let mut saw_actual_z = false;
    let mut debt = 0_f64;
    for line in text.lines() {
        if let Some(comment) = line.strip_prefix(';').map(str::trim_start) {
            if let Some(h) = comment.strip_prefix("Z_HEIGHT:").or_else(|| comment.strip_prefix("Z:")) {
                let z: f64 = h.trim().parse()?;
                if !z.is_finite() {
                    return Err("Invalid layer".into());
                }
                if !saw_actual_z && z > 4.5 {
                    break;
                }
                comment_height = Some(z);
            }
            continue;
        }
        let line = line.split(';').next().unwrap().to_ascii_uppercase();
        let mut words = line.split_ascii_whitespace();
        let Some(cmd) = words.next() else { continue };
        match cmd {
            "M82" | "M83" => relative_e = cmd == "M83",
            "G90" | "G91" => relative = cmd == "G91",
            "G0" | "G1" | "G2" | "G3" | "G92" => {
                // X, Y, Z, E, I, J, R, F
                let mut args = [None; 8];
                for word in words {
                    if let Some(i) = b"XYZEIJRF".iter().position(|b| *b == word.as_bytes()[0]) {
                        let v: f64 = word[1..].parse()?;
                        if !v.is_finite() {
                            return Err("Non-finite motion".into());
                        }
                        args[i] = Some(v);
                    }
                }
                if let Some(f) = args[7] {
                    if f <= 0. {
                        return Err("Non-positive feedrate".into());
                    }
                }
                let [x, y, _z0, e] = axes;
                if args[2].is_some() {
                    saw_actual_z = true;
                }
                for (i, delta) in [relative, relative, relative, relative_e].into_iter().enumerate() {
                    if let Some(v) = args[i] {
                        axes[i] = if delta && cmd != "G92" { axes[i] + v } else { v };
                    }
                    if !axes[i].is_finite() {
                        return Err("Non-finite motion".into());
                    }
                }
                if cmd == "G92" {
                    continue;
                }
                let extruded = axes[3] - e;
                let extra = extruded - debt;
                debt = (-extra).max(0.);
                let active_z = if saw_actual_z {
                    if let Some(ann) = comment_height {
                        if extra > 1e-7 && (axes[2] - ann).abs() > 0.05 {
                            return Err("Actual Z disagrees with comment Z".into());
                        }
                    }
                    Some(axes[2])
                } else {
                    comment_height
                };
                let Some(z) = active_z else { continue };
                if z > 4.5 {
                    if saw_actual_z && extra > 1e-7 {
                        break;
                    }
                    continue;
                }
                if z < 1.5 || extra <= 1e-7 {
                    continue;
                }
                let end = [axes[0], axes[1]];
                if [x, y] == end && matches!(cmd, "G0" | "G1") {
                    continue;
                }
                if (extruded - extra).abs() >= 1e-6 {
                    return Err("Mixed unretraction and motion".into());
                }
                windows.measure(&chords([x, y], end, cmd, &args)?, extra, z)?;
            }
            _ if cmd == "M200"
                || (comment_height.is_some() || saw_actual_z)
                    && (matches!(cmd, "G20" | "G18" | "G19" | "G10" | "G11" | "G90.1" | "M221")
                        || cmd.starts_with('T') && cmd != "T0") =>
            {
                return Err(format!("Unsupported modal change {cmd}").into());
            }
            _ => (),
        }
    }
    windows.finish()
}

pub(super) fn check_pair(a: &Value, b: &Value) -> Result<()> {
    let n = |v: &Value, k: &str| v[k].as_f64().ok_or("Missing motion measurement");
    if a["layers"] != b["layers"] {
        return Err("Layer windows changed".into());
    }
    if n(b, "regionMm")? < 1.25 * n(a, "regionMm")? {
        return Err("Missing reinforcement".into());
    }
    if (n(b, "controlMm")? / n(a, "controlMm")? - 1.).abs() > 0.10 {
        return Err("Control moved".into());
    }
    for (name, result, target) in [("baseline", a, 0.15), ("reinforced", b, 0.80)] {
        for (field, desired) in [("regionFillFraction", target), ("controlFillFraction", 0.15)] {
            let value = n(result, field)?;
            if (value - desired).abs() > 0.1 * desired {
                return Err(format!("{name} {field} {value} outside 10% of {desired}").into());
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_and_bore() {
        assert!((inside([95., 90.], [104., 90.], 96.) - 6.).abs() < 1e-9);
        assert_eq!(inside([95., 100.], [104., 100.], 96.), 0.);
        let mut args = [None; 8];
        args[4] = Some(-4.);
        let arc = chords([94., 90.], [86., 90.], "G3", &args).unwrap();
        assert!((arc[arc.len() / 2][1] - 94.).abs() < 0.001);
        for (tail, msg) in [
            ("G1 X100 Y90 E1", "Bore"),
            ("", "Insufficient"),
            ("G1 XNaN", "Non-finite"),
            ("G1 ZNaN", "Non-finite"),
            ("G1 Z2.6\nG1 X85 Y90 E1", "Actual Z disagrees"),
            ("M221 S10", "Unsupported"),
            ("M200", "Unsupported"),
        ] {
            let err = observe(&format!("; Z_HEIGHT: 2.0\nG1 X80 Y90\n{tail}")).unwrap_err();
            assert!(err.to_string().contains(msg), "got {err} expected {msg}");
        }
    }

    #[test]
    fn flow_changes_can_preserve_path_length() {
        let sample = |reinforced: bool, flow: f64| {
            let e = 36. * 0.2 * flow / (PI * 0.875_f64.powi(2));
            let mut text = String::from("M83\n");
            for layer in 8..23 {
                text += &format!(
                    "; Z_HEIGHT: {}\nG1 X77 Y90\nG1 E-1\nG1 E1\nG1 X85 E{}\nG1 X96\n",
                    layer as f64 / 5.,
                    0.20 * e
                );
                if reinforced {
                    text += &format!("G1 X102 E{0}\nG1 X96 E{0}\n", 0.4 * e);
                } else {
                    text += &format!("G1 X102 E{}\n", 0.15 * e);
                }
            }
            observe(&text).unwrap()
        };
        let (a, b) = (sample(false, 1.), sample(true, 1.));
        check_pair(&a, &b).unwrap();
        assert_eq!(a["controlFillFraction"], 0.15);
        assert_eq!(b["regionFillFraction"], 0.8);
        assert!(check_pair(&a, &a).is_err());
        for flow in [0.5, 1.5] {
            let changed = sample(true, flow);
            assert_eq!(changed["regionMm"], b["regionMm"]);
            assert_eq!(changed["controlMm"], b["controlMm"]);
            assert!(
                check_pair(&a, &changed).unwrap_err().to_string().contains("reinforced regionFillFraction")
            );
            assert!(
                check_pair(&sample(false, flow), &changed)
                    .unwrap_err()
                    .to_string()
                    .contains("baseline regionFillFraction")
            );
        }
        let mut bad = b.clone();
        bad["controlFillFraction"] = json!(0.2);
        assert!(check_pair(&a, &bad).is_err());
        bad = b.clone();
        bad["controlMm"] = json!(120.);
        assert!(check_pair(&a, &bad).is_err());
    }

    #[test]
    fn arcs_split_extrusion_once_with_absolute_resets() {
        let mut text = String::from("M82\n");
        for layer in 8..18 {
            text += &format!(
                "; Z_HEIGHT: {}\nG92 E0\nG1 X80 Y90\nG3 X82 Y90 I1 E1\nG1 X98\nG2 X100 Y90 I1 E3\n",
                layer as f64 / 5.
            );
        }
        let result = observe(&text).unwrap();
        let scale = PI * 0.875_f64.powi(2) / (36. * 0.2);
        for (k, expected) in [("regionFillFraction", 2. * scale), ("controlFillFraction", scale)] {
            assert!((result[k].as_f64().unwrap() - expected).abs() < 1e-6);
        }
    }
}
