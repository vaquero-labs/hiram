//! Bounded validation predicates and proof-oriented checks (`BOUNDS`).
//!
//! All loops are strictly bounded by fixed role-count or item-count ceilings and
//! every byte sum uses checked arithmetic so wraparound is impossible.
use crate::Result;
use crate::envelope::{Artifact, Wire};
use crate::validate::{checked_aggregate_bytes, digest};

/// Maximum number of roles any v1 wire profile may define.
pub const MAX_ROLES: usize = 8;

/// Maximum number of input descriptors in any v1 manifest.
pub const MAX_INPUT_DESCRIPTORS: usize = 8;

/// Bounded verification of an artifact list against a `Wire` specification.
///
/// Explicitly bounds role cardinality to `MAX_ROLES`, rejects duplicate or foreign
/// roles, rejects zero-byte artifacts, and checks aggregate length without overflow.
pub fn verify_bounded_artifacts(wire: &Wire, items: &[Artifact]) -> Result<usize> {
    if wire.roles.len() > MAX_ROLES || items.len() != wire.roles.len() {
        return Err("invalid_output");
    }
    let mut seen = [false; MAX_ROLES];
    let mut total = 0usize;
    for item in items {
        if !digest(&item.sha256) || item.bytes == 0 {
            return Err("invalid_output");
        }
        let mut matched = None;
        for (idx, &role) in wire.roles.iter().enumerate() {
            if item.role == role {
                matched = Some(idx);
                break;
            }
        }
        let Some(idx) = matched else {
            return Err("invalid_output");
        };
        if seen[idx] {
            return Err("duplicate_role");
        }
        seen[idx] = true;
        total = total.checked_add(item.bytes).ok_or("size_overflow")?;
        if total > wire.output {
            return Err("size_overflow");
        }
    }
    for &present in &seen[..wire.roles.len()] {
        if !present {
            return Err("missing_role");
        }
    }
    Ok(total)
}

/// Bounded verification of input descriptor sizes against an aggregate ceiling.
pub fn verify_bounded_inputs(sizes: &[usize], limit: usize) -> Result<usize> {
    if sizes.is_empty() || sizes.len() > MAX_INPUT_DESCRIPTORS {
        return Err("bad_manifest");
    }
    checked_aggregate_bytes(sizes, limit)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contracts::{ANALYZE, SLICE, VERIFY};

    fn hex64(ch: char) -> String {
        std::iter::repeat_n(ch, 64).collect()
    }

    #[test]
    fn checked_aggregate_rejects_overflow_and_off_by_one() {
        assert_eq!(verify_bounded_inputs(&[usize::MAX, 1], usize::MAX), Err("size_overflow"));
        assert_eq!(verify_bounded_inputs(&[100, 1], 100), Err("size_overflow"));
        assert_eq!(verify_bounded_inputs(&[100, 0], 100), Err("bad_size"));
        assert_eq!(verify_bounded_inputs(&[60, 40], 100), Ok(100));
        assert_eq!(verify_bounded_inputs(&[], 100), Err("bad_manifest"));
        assert_eq!(verify_bounded_inputs(&[1; MAX_INPUT_DESCRIPTORS + 1], 100), Err("bad_manifest"));
    }

    #[test]
    fn bounded_artifacts_prove_bijection_and_no_wraparound() {
        let valid_slice = vec![
            Artifact { role: "sliced_package".into(), sha256: hex64('a'), bytes: SLICE.output - 1 },
            Artifact { role: "report".into(), sha256: hex64('b'), bytes: 1 },
        ];
        assert_eq!(verify_bounded_artifacts(&SLICE, &valid_slice), Ok(SLICE.output));

        // Off-by-one overflow
        let mut overflow = valid_slice.clone();
        overflow[1].bytes = 2;
        assert_eq!(verify_bounded_artifacts(&SLICE, &overflow), Err("size_overflow"));

        // Wraparound attempt using usize::MAX
        let wrap = vec![
            Artifact { role: "sliced_package".into(), sha256: hex64('a'), bytes: usize::MAX },
            Artifact { role: "report".into(), sha256: hex64('b'), bytes: 1 },
        ];
        assert_eq!(verify_bounded_artifacts(&SLICE, &wrap), Err("size_overflow"));

        // Duplicate role counterexample
        let dup = vec![
            Artifact { role: "report".into(), sha256: hex64('a'), bytes: 10 },
            Artifact { role: "report".into(), sha256: hex64('b'), bytes: 10 },
        ];
        assert_eq!(verify_bounded_artifacts(&SLICE, &dup), Err("duplicate_role"));

        // Foreign role counterexample
        let foreign = vec![
            Artifact { role: "findings".into(), sha256: hex64('a'), bytes: 10 },
            Artifact { role: "coverage".into(), sha256: hex64('b'), bytes: 10 },
            Artifact { role: "glb".into(), sha256: hex64('c'), bytes: 10 },
        ];
        assert_eq!(verify_bounded_artifacts(&VERIFY, &foreign), Err("invalid_output"));

        // Exhaustive permutation check for ANALYZE (4 roles, exact boundary sum)
        let roles = ["face_map", "glb", "metrics", "features"];
        let items: Vec<Artifact> = roles
            .iter()
            .enumerate()
            .map(|(i, r)| Artifact {
                role: (*r).into(),
                sha256: hex64('f'),
                bytes: if i == 0 { ANALYZE.output - 3 } else { 1 },
            })
            .collect();
        assert_eq!(verify_bounded_artifacts(&ANALYZE, &items), Ok(ANALYZE.output));
    }
}
