//! Deterministic adversarial fault-injection hooks for `G9` negative controls:
//! - `DropSlot`: leaves a task's certificate slot `SLOT_UNSET` (or drops it)
//! - `ForgeExclusionNormal`: injects a fake `SLOT_EXCLUDED(n_sep)` on a task
//! - `ForgeStockCut`: injects a forged 64-bit packed `((z_hi_10nm << 32) | seg_id)` stock cut
//! - `OverflowCandidateRing`: forces bounded candidate ring overflow
//! - `InfiniteLoopTimeout`: simulates a hung GPU shader so supervisor kills & maps to `Unknown`

use crate::ipc::{
    CERT_FLAG_RING_OVERFLOW, GpuTaskCert, SLOT_CANDIDATE, SLOT_EXCLUDED, SLOT_UNSET,
    pack_stock_cell,
};

/// Adversarial fault injected deterministically into GPU output before returning to CPU proof checker.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub enum FaultInjection {
    #[default]
    None,
    /// Leave `certs[task_id]` as `SLOT_UNSET` (0) — tests omitted-candidate detection.
    DropSlot { task_id: u32 },
    /// Force `certs[task_id]` to `SLOT_EXCLUDED` with an arbitrary (typically invalid) normal.
    ForgeExclusionNormal { task_id: u32, normal: [f32; 3] },
    /// Overwrite cell `(cell_index)` in `packed_hi` with a forged `((z_hi_10nm << 32) | seg_id)`.
    ForgeStockCut {
        cell_index: u32,
        forged_z_hi_10nm: u32,
        forged_seg_id: u32,
    },
    /// Force candidate ring overflow (clamps effective ring capacity to `max_entries`).
    OverflowCandidateRing { max_entries: u32 },
    /// Simulate an infinite-loop / hung GPU shader that sleeps `sleep_ms` before exiting.
    InfiniteLoopTimeout { sleep_ms: u64 },
}

impl FaultInjection {
    /// Parse CLI `--fault=...` specification:
    /// - `none`
    /// - `drop-slot:<task_id>`
    /// - `forge-normal:<task_id>` or `forge-normal:<task_id>,<nx>,<ny>,<nz>`
    /// - `forge-stock-cut:<cell_idx>,<z_hi_10nm>,<seg_id>`
    /// - `overflow-ring:<max_entries>`
    /// - `infinite-loop:<sleep_ms>`
    pub fn parse_cli(spec: &str) -> Result<Self, String> {
        let s = spec.trim();
        if s.is_empty() || s.eq_ignore_ascii_case("none") {
            return Ok(Self::None);
        }
        let (kind, rest) = s
            .split_once(':')
            .ok_or_else(|| format!("invalid fault spec '{s}': expected <kind>:<args>"))?;
        match kind {
            "drop-slot" => {
                let task_id = rest
                    .parse::<u32>()
                    .map_err(|_| format!("invalid drop-slot task_id '{rest}'"))?;
                Ok(Self::DropSlot { task_id })
            }
            "forge-normal" => {
                let parts: Vec<&str> = rest.split(',').collect();
                let task_id = parts[0]
                    .parse::<u32>()
                    .map_err(|_| format!("invalid forge-normal task_id '{}'", parts[0]))?;
                let normal = if parts.len() == 4 {
                    let nx = parts[1].parse::<f32>().map_err(|_| "bad nx".to_owned())?;
                    let ny = parts[2].parse::<f32>().map_err(|_| "bad ny".to_owned())?;
                    let nz = parts[3].parse::<f32>().map_err(|_| "bad nz".to_owned())?;
                    [nx, ny, nz]
                } else if parts.len() == 1 {
                    [0.0, 0.0, 1.0]
                } else {
                    return Err("forge-normal expects <task_id> or <task_id>,<nx>,<ny>,<nz>".to_owned());
                };
                Ok(Self::ForgeExclusionNormal { task_id, normal })
            }
            "forge-stock-cut" => {
                let parts: Vec<&str> = rest.split(',').collect();
                if parts.len() != 3 {
                    return Err(
                        "forge-stock-cut expects <cell_index>,<z_hi_10nm>,<seg_id>".to_owned()
                    );
                }
                let cell_index = parts[0].parse::<u32>().map_err(|_| "bad cell_index".to_owned())?;
                let forged_z_hi_10nm =
                    parts[1].parse::<u32>().map_err(|_| "bad z_hi_10nm".to_owned())?;
                let forged_seg_id = parts[2].parse::<u32>().map_err(|_| "bad seg_id".to_owned())?;
                Ok(Self::ForgeStockCut { cell_index, forged_z_hi_10nm, forged_seg_id })
            }
            "overflow-ring" => {
                let max_entries = rest
                    .parse::<u32>()
                    .map_err(|_| format!("invalid overflow-ring max_entries '{rest}'"))?;
                Ok(Self::OverflowCandidateRing { max_entries })
            }
            "infinite-loop" => {
                let sleep_ms = rest
                    .parse::<u64>()
                    .map_err(|_| format!("invalid infinite-loop sleep_ms '{rest}'"))?;
                Ok(Self::InfiniteLoopTimeout { sleep_ms })
            }
            other => Err(format!("unknown fault kind '{other}'")),
        }
    }

    /// Encode fault into a compact 24-byte wire record (`tag: u32`, `a: u32`, `b: u32`, `c: u32`, `d: u64`).
    pub fn encode_wire(&self, out: &mut Vec<u8>) {
        match *self {
            Self::None => {
                out.extend_from_slice(&0u32.to_le_bytes());
                out.extend_from_slice(&[0u8; 20]);
            }
            Self::DropSlot { task_id } => {
                out.extend_from_slice(&1u32.to_le_bytes());
                out.extend_from_slice(&task_id.to_le_bytes());
                out.extend_from_slice(&[0u8; 16]);
            }
            Self::ForgeExclusionNormal { task_id, normal } => {
                out.extend_from_slice(&2u32.to_le_bytes());
                out.extend_from_slice(&task_id.to_le_bytes());
                out.extend_from_slice(&normal[0].to_le_bytes());
                out.extend_from_slice(&normal[1].to_le_bytes());
                out.extend_from_slice(&normal[2].to_le_bytes());
                out.extend_from_slice(&0u32.to_le_bytes());
            }
            Self::ForgeStockCut { cell_index, forged_z_hi_10nm, forged_seg_id } => {
                out.extend_from_slice(&3u32.to_le_bytes());
                out.extend_from_slice(&cell_index.to_le_bytes());
                out.extend_from_slice(&forged_z_hi_10nm.to_le_bytes());
                out.extend_from_slice(&forged_seg_id.to_le_bytes());
                out.extend_from_slice(&0u64.to_le_bytes());
            }
            Self::OverflowCandidateRing { max_entries } => {
                out.extend_from_slice(&4u32.to_le_bytes());
                out.extend_from_slice(&max_entries.to_le_bytes());
                out.extend_from_slice(&[0u8; 16]);
            }
            Self::InfiniteLoopTimeout { sleep_ms } => {
                out.extend_from_slice(&5u32.to_le_bytes());
                out.extend_from_slice(&0u32.to_le_bytes());
                out.extend_from_slice(&0u64.to_le_bytes());
                out.extend_from_slice(&sleep_ms.to_le_bytes());
            }
        }
    }

    pub fn decode_wire(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() < 24 {
            return Err("truncated_fault_spec");
        }
        let tag = u32::from_le_bytes(bytes[0..4].try_into().unwrap());
        let a = u32::from_le_bytes(bytes[4..8].try_into().unwrap());
        let b = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
        let c = u32::from_le_bytes(bytes[12..16].try_into().unwrap());
        let d = u64::from_le_bytes(bytes[16..24].try_into().unwrap());
        match tag {
            0 => Ok(Self::None),
            1 => Ok(Self::DropSlot { task_id: a }),
            2 => Ok(Self::ForgeExclusionNormal {
                task_id: a,
                normal: [
                    f32::from_bits(b),
                    f32::from_bits(c),
                    f32::from_bits((d & 0xFFFF_FFFF) as u32),
                ],
            }),
            3 => Ok(Self::ForgeStockCut {
                cell_index: a,
                forged_z_hi_10nm: b,
                forged_seg_id: c,
            }),
            4 => Ok(Self::OverflowCandidateRing { max_entries: a }),
            5 => Ok(Self::InfiniteLoopTimeout { sleep_ms: d }),
            _ => Err("unknown_fault_tag"),
        }
    }

    /// Apply task-screening fault deterministically to GPU output certificates & candidate ring.
    pub fn apply_to_screen_output(
        &self,
        certs: &mut [GpuTaskCert],
        candidate_ring: &mut Vec<u32>,
        ring_overflow: &mut bool,
    ) {
        match *self {
            Self::DropSlot { task_id } => {
                if let Some(c) = certs.get_mut(task_id as usize) {
                    *c = GpuTaskCert {
                        tag: SLOT_UNSET,
                        task_id: 0,
                        candidate_count: 0,
                        first_candidate: 0,
                        n_sep_x: 0.0,
                        n_sep_y: 0.0,
                        n_sep_z: 0.0,
                        flags: 0,
                    };
                }
            }
            Self::ForgeExclusionNormal { task_id, normal } => {
                if let Some(c) = certs.get_mut(task_id as usize) {
                    c.tag = SLOT_EXCLUDED;
                    c.task_id = task_id;
                    c.candidate_count = 0;
                    c.first_candidate = 0;
                    c.n_sep_x = normal[0];
                    c.n_sep_y = normal[1];
                    c.n_sep_z = normal[2];
                    c.flags = 0;
                }
            }
            Self::OverflowCandidateRing { max_entries } => {
                let cap = max_entries as usize;
                if candidate_ring.len() > cap || certs.iter().any(|c| c.tag == SLOT_CANDIDATE) {
                    candidate_ring.truncate(cap);
                    *ring_overflow = true;
                    let mut seen = 0usize;
                    for cert in certs.iter_mut() {
                        if cert.tag == SLOT_CANDIDATE {
                            if seen >= cap {
                                cert.candidate_count = 0;
                                cert.first_candidate = 0;
                                cert.flags |= CERT_FLAG_RING_OVERFLOW;
                            }
                            seen += 1;
                        }
                    }
                }
            }
            Self::None | Self::ForgeStockCut { .. } | Self::InfiniteLoopTimeout { .. } => {}
        }
    }

    /// Apply stock-cut fault deterministically to 64-bit packed `packed_hi` buffer.
    pub fn apply_to_stock_output(&self, packed_hi: &mut [u64]) {
        if let Self::ForgeStockCut {
            cell_index,
            forged_z_hi_10nm,
            forged_seg_id,
        } = *self
            && let Some(slot) = packed_hi.get_mut(cell_index as usize)
        {
            *slot = pack_stock_cell(forged_z_hi_10nm, forged_seg_id);
        }
    }
}
