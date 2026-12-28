//! Deterministic OrcaSlicer Profile Compiler (`.opc` / JSON inheritance resolution)
//! and table-driven `PrinterProfileRegistry` for locked multi-printer slicing and
//! independent FDM verification (`FARM`, `FR-FDM-2`, `G6`).

use crate::verify::{BuildVolume, Dialect, VerifyPolicy};
use crate::{Result, archive, sha256};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Number, Value, json};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

/// Maximum decompressed size of an `.opc` profile cache archive (32 MiB).
pub const MAX_OPC_BYTES: usize = 32 << 20;
/// Maximum allowed profile inheritance chain depth.
pub const MAX_INHERITANCE_DEPTH: usize = 32;

/// Canonical registry ID for the locked Bambu Lab A1 mini (0.4 mm PLA) profile (`slice.v1` default).
pub const BAMBU_A1_MINI_ID: &str = "bambu-a1-mini-04-pla";
/// Canonical registry ID for the 2nd locked printer profile: Bambu Lab P1S / X1C (0.4 mm PLA).
pub const BAMBU_P1S_ID: &str = "bambu-p1s-04-pla";

// ---------- Canonical JSON Normalization ----------

/// Recursively normalize a JSON value for deterministic canonical serialization:
/// - Object keys are sorted lexicographically at every nesting depth
/// - Floating-point `-0.0` is normalized to `0.0`
/// - Non-finite numbers are rejected fail-closed
pub fn canonicalize_json(value: &Value) -> Result<Value> {
    match value {
        Value::Null | Value::Bool(_) | Value::String(_) => Ok(value.clone()),
        Value::Number(n) => {
            if n.is_i64() || n.is_u64() {
                Ok(Value::Number(n.clone()))
            } else if let Some(f) = n.as_f64() {
                if !f.is_finite() {
                    return Err("invalid_profile");
                }
                let clean = if f == 0.0 { 0.0 } else { f };
                Number::from_f64(clean)
                    .map(Value::Number)
                    .ok_or("invalid_profile")
            } else {
                Err("invalid_profile")
            }
        }
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(canonicalize_json(item)?);
            }
            Ok(Value::Array(out))
        }
        Value::Object(map) => {
            let mut sorted: BTreeMap<&str, Value> = BTreeMap::new();
            for (k, v) in map {
                sorted.insert(k.as_str(), canonicalize_json(v)?);
            }
            let mut out = Map::with_capacity(sorted.len());
            for (k, v) in sorted {
                out.insert(k.to_owned(), v);
            }
            Ok(Value::Object(out))
        }
    }
}

/// Serialize a JSON value to canonical compact UTF-8 bytes with recursively sorted keys.
pub fn canonical_json_bytes(value: &Value) -> Result<Vec<u8>> {
    let canonical = canonicalize_json(value)?;
    serde_json::to_vec(&canonical).map_err(|_| "invalid_profile")
}

// ---------- Deterministic Profile Compiler (.opc / JSON Inheritance) ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProfileKind {
    Process,
    Machine,
    Filament,
    MachineModel,
}

impl ProfileKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Process => "process",
            Self::Machine => "machine",
            Self::Filament => "filament",
            Self::MachineModel => "machine_model",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "process" => Some(Self::Process),
            "machine" => Some(Self::Machine),
            "filament" => Some(Self::Filament),
            "machine_model" => Some(Self::MachineModel),
            _ => None,
        }
    }

    fn from_archive_path(path: &str) -> Option<Self> {
        let lower = path.to_ascii_lowercase();
        for seg in lower.split('/') {
            match seg {
                "process" => return Some(Self::Process),
                "machine" => return Some(Self::Machine),
                "filament" => return Some(Self::Filament),
                "machine_model" => return Some(Self::MachineModel),
                _ => {}
            }
        }
        None
    }
}

#[derive(Clone, Debug, PartialEq)]
struct RawProfile {
    kind: ProfileKind,
    name: String,
    inherits: Option<String>,
    fields: BTreeMap<String, Value>,
}

/// Flattened, deterministically hashed profile resolved from an inheritance chain.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CompiledProfile {
    pub kind: ProfileKind,
    pub name: String,
    /// Ordered `[root_ancestor, ..., leaf_profile]`.
    pub inheritance_chain: Vec<String>,
    /// Merged canonical effective settings (`inherits` consumed and omitted).
    pub effective_settings: BTreeMap<String, Value>,
    /// SHA-256 over canonical JSON serialization of `effective_settings`.
    pub resolved_profile_sha256: String,
}

impl CompiledProfile {
    pub fn to_canonical_json(&self) -> Result<Vec<u8>> {
        let val = serde_json::to_value(self).map_err(|_| "invalid_profile")?;
        canonical_json_bytes(&val)
    }
}

/// Complete compiled 3-preset lockfile (`process` + `machine` + `filament`)
/// bound by a single canonical `resolvedProfileSha256`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CompiledProfileBundle {
    pub schema_version: u32,
    pub kind: String,
    pub process: CompiledProfile,
    pub machine: CompiledProfile,
    pub filament: CompiledProfile,
    pub resolved_profile_sha256: String,
}

impl CompiledProfileBundle {
    pub fn to_canonical_json(&self) -> Result<Vec<u8>> {
        let val = serde_json::to_value(self).map_err(|_| "invalid_profile")?;
        canonical_json_bytes(&val)
    }
}

/// In-memory profile graph unpacked from `.opc` archives and/or raw JSON presets.
#[derive(Clone, Debug, Default)]
pub struct ProfileStore {
    profiles: BTreeMap<(ProfileKind, String), RawProfile>,
}

impl ProfileStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.profiles.len()
    }

    pub fn is_empty(&self) -> bool {
        self.profiles.is_empty()
    }

    /// Unpack a bounded `.opc` (ZIP) profile archive using Hiram's zero-unsafe
    /// `archive::unpack_isolated` and ingest every profile JSON entry in sorted order.
    pub fn load_opc_bytes(&mut self, opc_bytes: &[u8]) -> Result<usize> {
        let files = archive::unpack_isolated(opc_bytes, MAX_OPC_BYTES)?;
        let mut names: Vec<&String> = files.keys().collect();
        names.sort();
        let mut loaded = 0usize;
        for name in names {
            if !name.ends_with(".json") {
                continue;
            }
            let data = &files[name];
            if data.is_empty() || data.contains(&0) {
                return Err("invalid_profile");
            }
            let val: Value = serde_json::from_slice(data).map_err(|_| "invalid_profile")?;
            let path_hint = ProfileKind::from_archive_path(name);
            let Some(obj) = val.as_object() else {
                return Err("invalid_profile");
            };
            // Vendor root manifests (e.g. `BBL.json`) list available presets rather than
            // defining a single profile (`machine_model_list`/`process_list`, no `type`).
            let has_type = obj.get("type").and_then(Value::as_str).is_some();
            if path_hint.is_none() && !has_type {
                continue;
            }
            self.add_profile_object(path_hint, val)?;
            loaded += 1;
        }
        Ok(loaded)
    }

    /// Load an `.opc` archive from disk.
    pub fn load_opc_file(&mut self, path: &Path) -> Result<usize> {
        let meta = path.symlink_metadata().map_err(|_| "invalid_profile")?;
        if !meta.is_file() || meta.len() > MAX_OPC_BYTES as u64 {
            return Err("invalid_profile");
        }
        let bytes = fs::read(path).map_err(|_| "invalid_profile")?;
        self.load_opc_bytes(&bytes)
    }

    /// Parse and insert a single profile JSON string.
    pub fn add_json_str(&mut self, kind_hint: Option<ProfileKind>, json_str: &str) -> Result<()> {
        if json_str.as_bytes().contains(&0) {
            return Err("invalid_profile");
        }
        let val: Value = serde_json::from_str(json_str).map_err(|_| "invalid_profile")?;
        self.add_profile_object(kind_hint, val)
    }

    /// Insert a single parsed JSON object profile. Rejects malformed fields or conflicting duplicates.
    pub fn add_profile_object(&mut self, kind_hint: Option<ProfileKind>, val: Value) -> Result<()> {
        let canonical = canonicalize_json(&val)?;
        let Value::Object(map) = canonical else {
            return Err("invalid_profile");
        };
        let kind = match map.get("type") {
            Some(Value::String(s)) => ProfileKind::parse(s).ok_or("invalid_profile")?,
            Some(_) => return Err("invalid_profile"),
            None => kind_hint.ok_or("invalid_profile")?,
        };
        let name = match map.get("name") {
            Some(Value::String(s)) if !s.trim().is_empty() => s.clone(),
            _ => return Err("invalid_profile"),
        };
        let inherits = match map.get("inherits") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) if s.trim().is_empty() => None,
            Some(Value::String(s)) => Some(s.clone()),
            Some(_) => return Err("invalid_profile"),
        };
        let mut fields = BTreeMap::new();
        for (k, v) in map {
            fields.insert(k, v);
        }
        fields
            .entry("type".to_owned())
            .or_insert_with(|| Value::String(kind.as_str().to_owned()));

        let raw = RawProfile {
            kind,
            name: name.clone(),
            inherits,
            fields,
        };
        let key = (kind, name);
        if let Some(existing) = self.profiles.get(&key) {
            if existing != &raw {
                return Err("duplicate_profile");
            }
            return Ok(());
        }
        self.profiles.insert(key, raw);
        Ok(())
    }

    /// Validate the entire loaded inheritance graph fail-closed:
    /// - Rejects any cycle anywhere in the store with `Err("profile_cycle")`
    /// - Rejects any dangling parent reference with `Err("missing_parent_profile")`
    pub fn validate_graph(&self) -> Result<()> {
        for &(kind, ref name) in self.profiles.keys() {
            let _ = self.resolve_chain(kind, name)?;
        }
        Ok(())
    }

    fn resolve_chain(&self, kind: ProfileKind, target: &str) -> Result<Vec<&RawProfile>> {
        let mut chain_leaf_to_root: Vec<&RawProfile> = Vec::new();
        let mut visiting: HashSet<&str> = HashSet::new();
        let mut current = target;
        let mut is_root_lookup = true;

        loop {
            if !visiting.insert(current) {
                return Err("profile_cycle");
            }
            if visiting.len() > MAX_INHERITANCE_DEPTH {
                return Err("profile_cycle");
            }
            let Some(profile) = self.profiles.get(&(kind, current.to_owned())) else {
                return Err(if is_root_lookup {
                    "profile_not_found"
                } else {
                    "missing_parent_profile"
                });
            };
            chain_leaf_to_root.push(profile);
            match profile.inherits.as_deref() {
                Some(parent) => {
                    current = parent;
                    is_root_lookup = false;
                }
                None => break,
            }
        }
        chain_leaf_to_root.reverse();
        Ok(chain_leaf_to_root)
    }

    /// Compile one profile by flattening its entire `inherits` chain root-to-leaf
    /// into canonical sorted effective settings and computing `resolvedProfileSha256`.
    pub fn compile(&self, kind: ProfileKind, name: &str) -> Result<CompiledProfile> {
        let chain = self.resolve_chain(kind, name)?;
        let mut effective = BTreeMap::new();
        let mut chain_names = Vec::with_capacity(chain.len());

        for node in chain {
            chain_names.push(node.name.clone());
            for (k, v) in &node.fields {
                if k == "inherits" {
                    continue;
                }
                effective.insert(k.clone(), v.clone());
            }
        }
        let effective_val = Value::Object(
            effective
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
        );
        let digest = sha256(&canonical_json_bytes(&effective_val)?);
        Ok(CompiledProfile {
            kind,
            name: name.to_owned(),
            inheritance_chain: chain_names,
            effective_settings: effective,
            resolved_profile_sha256: digest,
        })
    }

    /// Compile a full 3-preset slicing bundle (`process`, `machine`, `filament`)
    /// into a deterministic lockfile with one composite `resolvedProfileSha256`.
    pub fn compile_bundle(
        &self,
        process_name: &str,
        machine_name: &str,
        filament_name: &str,
    ) -> Result<CompiledProfileBundle> {
        let process = self.compile(ProfileKind::Process, process_name)?;
        let machine = self.compile(ProfileKind::Machine, machine_name)?;
        let filament = self.compile(ProfileKind::Filament, filament_name)?;
        let payload = json!({
            "schemaVersion": 1,
            "kind": "orca-profile-lock.v1",
            "process": {
                "name": process.name,
                "inheritanceChain": process.inheritance_chain,
                "resolvedProfileSha256": process.resolved_profile_sha256,
                "effectiveSettings": process.effective_settings,
            },
            "machine": {
                "name": machine.name,
                "inheritanceChain": machine.inheritance_chain,
                "resolvedProfileSha256": machine.resolved_profile_sha256,
                "effectiveSettings": machine.effective_settings,
            },
            "filament": {
                "name": filament.name,
                "inheritanceChain": filament.inheritance_chain,
                "resolvedProfileSha256": filament.resolved_profile_sha256,
                "effectiveSettings": filament.effective_settings,
            },
        });
        let bundle_sha = sha256(&canonical_json_bytes(&payload)?);
        Ok(CompiledProfileBundle {
            schema_version: 1,
            kind: "orca-profile-lock.v1".to_owned(),
            process,
            machine,
            filament,
            resolved_profile_sha256: bundle_sha,
        })
    }
}

// ---------- Table-Driven Locked PrinterProfileRegistry ----------

/// One locked printer/process/filament envelope shared across OrcaSlicer preset
/// materialization, post-slice `project_settings.config` inspection, and
/// independent `verify-fdm.v1` verification.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PrinterProfile {
    pub id: String,
    pub display_name: String,
    pub printer_model: String,
    pub profile_version: String,
    pub process_preset: String,
    pub machine_preset: String,
    pub filament_preset: String,
    pub filament_id: String,
    pub worker_process_id: String,
    pub worker_machine_id: String,
    pub worker_filament_id: String,
    pub gcode_flavor: String,
    pub dialect: Dialect,
    pub filament_type: String,
    pub nozzle_diameter_mm: f64,
    pub nozzle_diameter_str: String,
    pub layer_height_mm: f64,
    pub layer_height_str: String,
    pub sparse_infill_density: String,
    pub build_volume: BuildVolume,
    pub max_volumetric_flow_mm3_s: f64,
    pub min_extrusion_temp_c: f64,
    pub max_nozzle_temp_c: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_bed_temp_c: Option<f64>,
    pub max_bed_temp_c: f64,
    pub max_retraction_mm: f64,
    pub verify_policy_revision: String,
}

impl PrinterProfile {
    /// Validate internal envelope invariants fail-closed.
    pub fn validate(&self) -> Result<()> {
        let non_empty = |s: &str| !s.trim().is_empty() && !s.contains(';');
        if !non_empty(&self.id)
            || !non_empty(&self.display_name)
            || !non_empty(&self.printer_model)
            || !non_empty(&self.profile_version)
            || !non_empty(&self.process_preset)
            || !non_empty(&self.machine_preset)
            || !non_empty(&self.filament_preset)
            || !non_empty(&self.filament_id)
            || !non_empty(&self.worker_process_id)
            || !non_empty(&self.worker_machine_id)
            || !non_empty(&self.worker_filament_id)
            || !non_empty(&self.gcode_flavor)
            || !non_empty(&self.filament_type)
            || !non_empty(&self.nozzle_diameter_str)
            || !non_empty(&self.layer_height_str)
            || !non_empty(&self.sparse_infill_density)
            || !non_empty(&self.verify_policy_revision)
        {
            return Err("invalid_profile");
        }
        let pos = |v: f64| v.is_finite() && v > 0.0;
        let bv = &self.build_volume;
        if !pos(self.nozzle_diameter_mm)
            || !pos(self.layer_height_mm)
            || !pos(self.max_volumetric_flow_mm3_s)
            || !pos(self.min_extrusion_temp_c)
            || !pos(self.max_nozzle_temp_c)
            || self.max_nozzle_temp_c < self.min_extrusion_temp_c
            || !pos(self.max_bed_temp_c)
            || self.min_bed_temp_c.is_some_and(|b| !b.is_finite() || b < 0.0 || b > self.max_bed_temp_c)
            || !self.max_retraction_mm.is_finite()
            || self.max_retraction_mm < 0.0
            || ![bv.x_min_mm, bv.x_max_mm, bv.y_min_mm, bv.y_max_mm, bv.z_min_mm, bv.z_max_mm]
                .iter()
                .all(|v| v.is_finite())
            || bv.x_min_mm >= bv.x_max_mm
            || bv.y_min_mm >= bv.y_max_mm
            || bv.z_min_mm >= bv.z_max_mm
        {
            return Err("invalid_profile");
        }
        Ok(())
    }

    /// Deterministic SHA-256 digest uniquely identifying this locked printer profile envelope.
    pub fn profile_sha256(&self) -> String {
        let val = serde_json::to_value(self).expect("PrinterProfile serialization is infallible");
        let bytes = canonical_json_bytes(&val).expect("PrinterProfile fields are finite");
        sha256(&bytes)
    }

    /// Preset triplet `(kind, worker_preset_name, parent_preset_name)` in Orca CLI order
    /// (`[process, machine, filament]`).
    pub fn presets(&self) -> [(&'static str, &str, &str); 3] {
        [
            ("process", self.worker_process_id.as_str(), self.process_preset.as_str()),
            ("machine", self.worker_machine_id.as_str(), self.machine_preset.as_str()),
            ("filament", self.worker_filament_id.as_str(), self.filament_preset.as_str()),
        ]
    }

    /// Write the three user-level inheriting JSON presets under `<config>/user/default/{kind}/`
    /// for `--load-settings` and `--load-filaments`.
    pub fn materialize_user_presets(&self, config: &Path) -> Result<Vec<PathBuf>> {
        let mut paths = Vec::with_capacity(3);
        for (kind, name, parent) in self.presets() {
            let dir = config.join("user/default").join(kind);
            fs::create_dir_all(&dir).map_err(|_| "storage_pressure")?;
            let mut data = json!({
                "name": name,
                "type": kind,
                "inherits": parent,
                "version": self.profile_version,
                "from": "User",
            });
            if kind == "filament" {
                data["filament_id"] = json!(self.filament_id);
            }
            let path = dir.join(format!("{name}.json"));
            fs::write(&path, data.to_string()).map_err(|_| "storage_pressure")?;
            paths.push(path);
        }
        Ok(paths)
    }

    /// Validate OrcaSlicer's emitted `Metadata/project_settings.config` strictly
    /// against this locked printer profile. Any drift or cross-printer substitution
    /// fails closed with `Err("profile_mismatch")`.
    pub fn validate_project_settings(&self, config: &Value) -> Result<()> {
        let expected_group = json!([
            self.process_preset,
            self.filament_preset,
            self.machine_preset,
        ]);
        if config["inherits_group"] != expected_group
            || config["printer_settings_id"] != self.worker_machine_id
            || config["print_settings_id"] != self.worker_process_id
            || config["filament_settings_id"] != json!([self.worker_filament_id])
            || config["printer_model"] != self.printer_model
            || config["gcode_flavor"] != self.gcode_flavor
            || config["post_process"] != json!([])
            || config["filament_type"] != json!([self.filament_type])
            || config["sparse_infill_density"] != self.sparse_infill_density
            || config["nozzle_diameter"] != json!([self.nozzle_diameter_str])
            || config["layer_height"] != self.layer_height_str
        {
            return Err("profile_mismatch");
        }
        Ok(())
    }

    /// Cross-check a compiled `.opc` bundle against this locked printer profile's
    /// physical & thermal envelope, rejecting drifted `.opc` settings fail-closed.
    pub fn verify_compiled_bundle(&self, bundle: &CompiledProfileBundle) -> Result<()> {
        let proc_s = &bundle.process.effective_settings;
        let mach_s = &bundle.machine.effective_settings;
        let fil_s = &bundle.filament.effective_settings;

        if bundle.process.name != self.process_preset
            || bundle.machine.name != self.machine_preset
            || bundle.filament.name != self.filament_preset
        {
            return Err("profile_mismatch");
        }
        if let Some(v) = proc_s.get("layer_height")
            && v != &json!(self.layer_height_str)
        {
            return Err("profile_mismatch");
        }
        if let Some(v) = proc_s.get("sparse_infill_density")
            && v != &json!(self.sparse_infill_density)
        {
            return Err("profile_mismatch");
        }
        if let Some(v) = mach_s.get("printer_model")
            && v != &json!(self.printer_model)
        {
            return Err("profile_mismatch");
        }
        if let Some(v) = mach_s.get("gcode_flavor")
            && v != &json!(self.gcode_flavor)
        {
            return Err("profile_mismatch");
        }
        if let Some(v) = mach_s.get("nozzle_diameter")
            && v != &json!([self.nozzle_diameter_str])
        {
            return Err("profile_mismatch");
        }
        if let Some(v) = fil_s.get("filament_type")
            && v != &json!([self.filament_type])
        {
            return Err("profile_mismatch");
        }
        if let Some(v) = fil_s.get("filament_max_volumetric_speed")
            && let Some(flow) = first_f64(v)
            && flow > self.max_volumetric_flow_mm3_s + 1e-6
        {
            return Err("profile_mismatch");
        }
        if let Some(v) = fil_s.get("nozzle_temperature")
            && let Some(temp) = first_f64(v)
            && (temp < self.min_extrusion_temp_c - 1e-6 || temp > self.max_nozzle_temp_c + 1e-6)
        {
            return Err("profile_mismatch");
        }
        Ok(())
    }

    /// Construct the matching `verify-fdm.v1` `VerifyPolicy` enforcing this printer's
    /// exact build volume, volumetric flow ceiling, thermal envelope, and retraction cap.
    pub fn to_verify_policy(&self) -> VerifyPolicy {
        let mut policy = VerifyPolicy::a1_mini_pla();
        policy.dialect = self.dialect;
        policy.nozzle_diameter_mm = self.nozzle_diameter_mm;
        policy.nominal_layer_height_mm = self.layer_height_mm;
        policy.max_volumetric_flow_mm3_s = self.max_volumetric_flow_mm3_s;
        policy.min_extrusion_temp_c = self.min_extrusion_temp_c;
        policy.max_nozzle_temp_c = self.max_nozzle_temp_c;
        policy.min_bed_temp_c = self.min_bed_temp_c;
        policy.max_retraction_mm = self.max_retraction_mm;
        policy.build_volume = self.build_volume;
        policy.policy_revision = Some(self.verify_policy_revision.clone());
        policy
    }
}

fn first_f64(v: &Value) -> Option<f64> {
    match v {
        Value::Number(n) => n.as_f64().filter(|f| f.is_finite()),
        Value::String(s) => s.trim().parse::<f64>().ok().filter(|f| f.is_finite()),
        Value::Array(arr) => arr.first().and_then(first_f64),
        _ => None,
    }
}

/// Static table spec backing the built-in locked printer profiles.
struct LockedPrinterSpec {
    id: &'static str,
    display_name: &'static str,
    printer_model: &'static str,
    profile_version: &'static str,
    process_preset: &'static str,
    machine_preset: &'static str,
    filament_preset: &'static str,
    filament_id: &'static str,
    worker_process_id: &'static str,
    worker_machine_id: &'static str,
    worker_filament_id: &'static str,
    gcode_flavor: &'static str,
    dialect: Dialect,
    filament_type: &'static str,
    nozzle_diameter_mm: f64,
    nozzle_diameter_str: &'static str,
    layer_height_mm: f64,
    layer_height_str: &'static str,
    sparse_infill_density: &'static str,
    build_volume: BuildVolume,
    max_volumetric_flow_mm3_s: f64,
    min_extrusion_temp_c: f64,
    max_nozzle_temp_c: f64,
    min_bed_temp_c: Option<f64>,
    max_bed_temp_c: f64,
    max_retraction_mm: f64,
    verify_policy_revision: &'static str,
}

const LOCKED_PRINTER_TABLE: &[LockedPrinterSpec] = &[
    // 1. Existing locked `slice.v1` profile: Bambu Lab A1 mini (0.4 mm PLA)
    LockedPrinterSpec {
        id: BAMBU_A1_MINI_ID,
        display_name: "Bambu Lab A1 mini (0.4 mm PLA)",
        printer_model: "Bambu Lab A1 mini",
        profile_version: "2.5.3.0",
        process_preset: "0.20mm Standard @BBL A1M",
        machine_preset: "Bambu Lab A1 mini 0.4 nozzle",
        filament_preset: "Generic PLA @BBL A1M",
        filament_id: "GFL99",
        worker_process_id: "Orca Worker process",
        worker_machine_id: "Orca Worker machine",
        worker_filament_id: "Orca Worker filament",
        gcode_flavor: "marlin",
        dialect: Dialect::Marlin,
        filament_type: "PLA",
        nozzle_diameter_mm: 0.4,
        nozzle_diameter_str: "0.4",
        layer_height_mm: 0.2,
        layer_height_str: "0.2",
        sparse_infill_density: "15%",
        build_volume: BuildVolume {
            x_min_mm: 0.0,
            x_max_mm: 180.0,
            y_min_mm: 0.0,
            y_max_mm: 180.0,
            z_min_mm: 0.0,
            z_max_mm: 180.0,
        },
        max_volumetric_flow_mm3_s: 18.0,
        min_extrusion_temp_c: 170.0,
        max_nozzle_temp_c: 300.0,
        min_bed_temp_c: None,
        max_bed_temp_c: 80.0,
        max_retraction_mm: 8.0,
        verify_policy_revision: "verify-fdm-a1-mini-v1",
    },
    // 2. Second locked printer profile: Bambu Lab P1S / X1C (0.4 mm PLA, 256x256x256 mm)
    LockedPrinterSpec {
        id: BAMBU_P1S_ID,
        display_name: "Bambu Lab P1S / X1C (0.4 mm PLA)",
        printer_model: "Bambu Lab P1S",
        profile_version: "2.5.3.0",
        process_preset: "0.20mm Standard @BBL X1C",
        machine_preset: "Bambu Lab P1S 0.4 nozzle",
        filament_preset: "Generic PLA @BBL X1C",
        filament_id: "GFL99",
        worker_process_id: "Orca Worker P1S process",
        worker_machine_id: "Orca Worker P1S machine",
        worker_filament_id: "Orca Worker P1S filament",
        gcode_flavor: "marlin",
        dialect: Dialect::Marlin,
        filament_type: "PLA",
        nozzle_diameter_mm: 0.4,
        nozzle_diameter_str: "0.4",
        layer_height_mm: 0.2,
        layer_height_str: "0.2",
        sparse_infill_density: "15%",
        build_volume: BuildVolume {
            x_min_mm: 0.0,
            x_max_mm: 256.0,
            y_min_mm: 0.0,
            y_max_mm: 256.0,
            z_min_mm: 0.0,
            z_max_mm: 256.0,
        },
        max_volumetric_flow_mm3_s: 21.0,
        min_extrusion_temp_c: 190.0,
        max_nozzle_temp_c: 300.0,
        min_bed_temp_c: Some(45.0),
        max_bed_temp_c: 100.0,
        max_retraction_mm: 6.0,
        verify_policy_revision: "verify-fdm-p1s-v1",
    },
];

impl From<&LockedPrinterSpec> for PrinterProfile {
    fn from(s: &LockedPrinterSpec) -> Self {
        Self {
            id: s.id.to_owned(),
            display_name: s.display_name.to_owned(),
            printer_model: s.printer_model.to_owned(),
            profile_version: s.profile_version.to_owned(),
            process_preset: s.process_preset.to_owned(),
            machine_preset: s.machine_preset.to_owned(),
            filament_preset: s.filament_preset.to_owned(),
            filament_id: s.filament_id.to_owned(),
            worker_process_id: s.worker_process_id.to_owned(),
            worker_machine_id: s.worker_machine_id.to_owned(),
            worker_filament_id: s.worker_filament_id.to_owned(),
            gcode_flavor: s.gcode_flavor.to_owned(),
            dialect: s.dialect,
            filament_type: s.filament_type.to_owned(),
            nozzle_diameter_mm: s.nozzle_diameter_mm,
            nozzle_diameter_str: s.nozzle_diameter_str.to_owned(),
            layer_height_mm: s.layer_height_mm,
            layer_height_str: s.layer_height_str.to_owned(),
            sparse_infill_density: s.sparse_infill_density.to_owned(),
            build_volume: s.build_volume,
            max_volumetric_flow_mm3_s: s.max_volumetric_flow_mm3_s,
            min_extrusion_temp_c: s.min_extrusion_temp_c,
            max_nozzle_temp_c: s.max_nozzle_temp_c,
            min_bed_temp_c: s.min_bed_temp_c,
            max_bed_temp_c: s.max_bed_temp_c,
            max_retraction_mm: s.max_retraction_mm,
            verify_policy_revision: s.verify_policy_revision.to_owned(),
        }
    }
}

/// Table-driven registry of locked printer profiles selectable independently for
/// both OrcaSlicer slicing and `verify-fdm.v1` verification.
#[derive(Clone, Debug)]
pub struct PrinterProfileRegistry {
    default_id: String,
    profiles: BTreeMap<String, PrinterProfile>,
}

impl Default for PrinterProfileRegistry {
    fn default() -> Self {
        Self::locked()
    }
}

impl PrinterProfileRegistry {
    /// Construct the built-in table-driven registry containing all locked printer profiles
    /// (Bambu A1 mini 0.4 mm PLA + Bambu P1S / X1C 0.4 mm PLA).
    pub fn locked() -> Self {
        let mut reg = Self {
            default_id: BAMBU_A1_MINI_ID.to_owned(),
            profiles: BTreeMap::new(),
        };
        for spec in LOCKED_PRINTER_TABLE {
            let profile = PrinterProfile::from(spec);
            reg.register(profile)
                .expect("built-in locked printer profile table must be valid and unique");
        }
        reg
    }

    /// Return the default `slice.v1` locked printer profile (`bambu-a1-mini-04-pla`).
    pub fn default_profile(&self) -> &PrinterProfile {
        self.profiles
            .get(&self.default_id)
            .expect("default printer profile always registered")
    }

    /// Look up a locked printer profile by canonical ID (fail-closed if unknown).
    pub fn get(&self, id: &str) -> Result<&PrinterProfile> {
        self.profiles.get(id).ok_or("unknown_printer_profile")
    }

    /// Resolve an optional printer profile ID, falling back to `default_profile()` when `None`.
    pub fn resolve(&self, id: Option<&str>) -> Result<&PrinterProfile> {
        match id {
            Some(id) => self.get(id),
            None => Ok(self.default_profile()),
        }
    }

    /// Return all registered profiles in deterministic canonical ID order.
    pub fn list(&self) -> Vec<&PrinterProfile> {
        self.profiles.values().collect()
    }

    /// Register an additional validated printer profile, rejecting duplicate IDs fail-closed.
    pub fn register(&mut self, profile: PrinterProfile) -> Result<()> {
        profile.validate()?;
        if self.profiles.contains_key(&profile.id) {
            return Err("duplicate_printer_profile");
        }
        self.profiles.insert(profile.id.clone(), profile);
        Ok(())
    }

    /// Render a deterministic summary array suitable for `doctor` / capability diagnostics.
    pub fn summary_json(&self) -> Value {
        Value::Array(
            self.list()
                .into_iter()
                .map(|p| {
                    json!({
                        "id": p.id,
                        "displayName": p.display_name,
                        "printerModel": p.printer_model,
                        "profileSha256": p.profile_sha256(),
                        "buildVolume": p.build_volume,
                        "maxVolumetricFlowMm3S": p.max_volumetric_flow_mm3_s,
                        "minExtrusionTempC": p.min_extrusion_temp_c,
                        "maxNozzleTempC": p.max_nozzle_temp_c,
                        "minBedTempC": p.min_bed_temp_c,
                    })
                })
                .collect(),
        )
    }
}
