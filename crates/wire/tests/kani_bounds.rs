// SPDX-License-Identifier: AGPL-3.0-only
//! Formal `BOUNDS` Kani proof harnesses and mirrored exhaustive finite-domain
//! property tests covering `hiram_wire::bounds` and `hiram_wire::validate`.
//!
//! Proof bounds & assumptions (`spec/models/README.md` priority 2):
//! - Role cardinality ceiling: `MAX_ROLES = 8` (covers all v1 & Wave 2 profiles,
//!   whose max role count is 4, plus an explicit 9-role over-ceiling rejection check).
//! - Input descriptor cardinality ceiling: `MAX_INPUT_DESCRIPTORS = 8` (covers all
//!   v1 & Wave 2 profiles, whose max upload count is 6, plus an explicit 9-input check).
//! - Integer domain: full `usize` range verified against exact `u128` mathematical
//!   arithmetic so wraparound / off-by-one overflow is mathematically impossible.
//! - Reachable valid witnesses are explicitly asserted for every profile (`SLICE`,
//!   `ANALYZE`, `ANALYZE_V2`, `VERIFY`, `VERIFY_V2`, `VERIFY_FDM`, `CAM`).
//!
//! Run normal finite-domain checks:
//!   `cargo test --frozen -p hiram-wire --test kani_bounds`
//! Run formal Kani model checking (when `cargo-kani` is installed on host):
//!   `cargo kani --tests -p hiram-wire --test kani_bounds`
#![allow(unexpected_cfgs)]

use hiram_wire::bounds::{
    MAX_INPUT_DESCRIPTORS, MAX_ROLES, verify_bounded_artifacts, verify_bounded_inputs,
};
use hiram_wire::{
    ANALYZE, ANALYZE_V2, Artifact, CAM, SLICE, VERIFY, VERIFY_FDM, VERIFY_FDM_V2, VERIFY_V2, Wire,
    checked_aggregate_bytes, digest, identifier,
};

const ALL_PROFILES: [(&str, Wire); 8] = [
    ("slice.v1", SLICE),
    ("analyze.v1", ANALYZE),
    ("analyze.v2", ANALYZE_V2),
    ("verify.v1", VERIFY),
    ("verify.v2", VERIFY_V2),
    ("verify-fdm.v1", VERIFY_FDM),
    ("verify-fdm.v2", VERIFY_FDM_V2),
    ("cam.v1", CAM),
];

fn valid_hex64(ch: char) -> String {
    std::iter::repeat_n(ch, 64).collect()
}

/// Mathematical `u128` reference oracle for `checked_aggregate_bytes` (no overflow possible).
fn oracle_checked_aggregate(sizes: &[usize], limit: usize) -> Result<usize, &'static str> {
    let mut running: u128 = 0;
    let limit_u128 = limit as u128;
    for &n in sizes {
        if n == 0 {
            return Err("bad_size");
        }
        running += n as u128;
        if running > usize::MAX as u128 || running > limit_u128 {
            return Err("size_overflow");
        }
    }
    Ok(running as usize)
}

/// Mathematical reference oracle for `verify_bounded_inputs`.
fn oracle_bounded_inputs(sizes: &[usize], limit: usize) -> Result<usize, &'static str> {
    if sizes.is_empty() || sizes.len() > MAX_INPUT_DESCRIPTORS {
        return Err("bad_manifest");
    }
    oracle_checked_aggregate(sizes, limit)
}

/// Mathematical reference oracle for `verify_bounded_artifacts` over exact `u128` arithmetic.
fn oracle_bounded_artifacts(wire: &Wire, items: &[Artifact]) -> Result<usize, &'static str> {
    if wire.roles.len() > MAX_ROLES || items.len() != wire.roles.len() {
        return Err("invalid_output");
    }
    let mut seen = [false; MAX_ROLES];
    let mut total: u128 = 0;
    for item in items {
        if !digest(&item.sha256) || item.bytes == 0 {
            return Err("invalid_output");
        }
        let Some(idx) = wire.roles.iter().position(|&r| r == item.role) else {
            return Err("invalid_output");
        };
        if seen[idx] {
            return Err("duplicate_role");
        }
        seen[idx] = true;
        total += item.bytes as u128;
        if total > usize::MAX as u128 || total > wire.output as u128 {
            return Err("size_overflow");
        }
    }
    if seen[..wire.roles.len()].iter().any(|&present| !present) {
        return Err("missing_role");
    }
    Ok(total as usize)
}

// ===========================================================================
// Formal Kani Proof Harnesses (`#[cfg(kani)]`)
// ===========================================================================

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    /// Proves `checked_aggregate_bytes` matches exact `u128` arithmetic across ALL
    /// symbolic `usize` inputs and limits up to `MAX_INPUT_DESCRIPTORS` items,
    /// with zero wraparound, zero panic, and exact rejection of 0 and overflow.
    #[kani::proof]
    #[kani::unwind(10)]
    fn prove_checked_aggregate_bytes_exact_no_overflow() {
        let len: usize = kani::any();
        kani::assume(len <= MAX_INPUT_DESCRIPTORS);
        let raw: [usize; MAX_INPUT_DESCRIPTORS] = kani::any();
        let limit: usize = kani::any();
        let slice = &raw[..len];

        let actual = checked_aggregate_bytes(slice, limit);
        let expected = oracle_checked_aggregate(slice, limit);
        assert_eq!(actual, expected);

        if let Ok(total) = actual {
            assert!(total <= limit);
            let mut sum_u128 = 0u128;
            for &n in slice {
                assert!(n >= 1);
                sum_u128 += n as u128;
            }
            assert_eq!(sum_u128, total as u128);
        }
    }

    /// Proves `verify_bounded_inputs` enforces `1 <= sizes.len() <= MAX_INPUT_DESCRIPTORS`,
    /// rejects empty and over-ceiling manifests, and prevents integer wraparound.
    #[kani::proof]
    #[kani::unwind(11)]
    fn prove_verify_bounded_inputs_cardinality_and_bounds() {
        let len: usize = kani::any();
        kani::assume(len <= MAX_INPUT_DESCRIPTORS + 1);
        let raw: [usize; MAX_INPUT_DESCRIPTORS + 1] = kani::any();
        let limit: usize = kani::any();
        let slice = &raw[..len];

        let actual = verify_bounded_inputs(slice, limit);
        let expected = oracle_bounded_inputs(slice, limit);
        assert_eq!(actual, expected);

        if len == 0 || len > MAX_INPUT_DESCRIPTORS {
            assert_eq!(actual, Err("bad_manifest"));
        }
    }

    /// Proves `verify_bounded_artifacts` enforces exact role bijection (no duplicates,
    /// no foreign roles, no missing roles), positive byte sizes, valid digests,
    /// overflow-free accounting, and equivalence with `Wire::artifacts` on `ANALYZE_V2` (4 roles).
    #[kani::proof]
    #[kani::unwind(10)]
    fn prove_verify_bounded_artifacts_4role_bijection_and_overflow() {
        const ROLES_WITH_FOREIGN: [&str; 5] = ["report", "glb", "face_map", "stl", "foreign_role"];
        let good_sha = "a".repeat(64);
        let bad_sha = "A".repeat(64);

        let r_idx: [usize; 4] = kani::any();
        let bytes: [usize; 4] = kani::any();
        let sha_ok: [bool; 4] = kani::any();
        for i in 0..4 {
            kani::assume(r_idx[i] < ROLES_WITH_FOREIGN.len());
        }

        let items = [
            Artifact {
                role: ROLES_WITH_FOREIGN[r_idx[0]].to_string(),
                sha256: if sha_ok[0] { good_sha.clone() } else { bad_sha.clone() },
                bytes: bytes[0],
            },
            Artifact {
                role: ROLES_WITH_FOREIGN[r_idx[1]].to_string(),
                sha256: if sha_ok[1] { good_sha.clone() } else { bad_sha.clone() },
                bytes: bytes[1],
            },
            Artifact {
                role: ROLES_WITH_FOREIGN[r_idx[2]].to_string(),
                sha256: if sha_ok[2] { good_sha.clone() } else { bad_sha.clone() },
                bytes: bytes[2],
            },
            Artifact {
                role: ROLES_WITH_FOREIGN[r_idx[3]].to_string(),
                sha256: if sha_ok[3] { good_sha.clone() } else { bad_sha.clone() },
                bytes: bytes[3],
            },
        ];

        let actual = verify_bounded_artifacts(&ANALYZE_V2, &items);
        let expected = oracle_bounded_artifacts(&ANALYZE_V2, &items);
        assert_eq!(actual, expected);
        assert_eq!(actual.is_ok(), ANALYZE_V2.artifacts(&items).is_ok());

        if let Ok(total) = actual {
            assert!(total <= ANALYZE_V2.output);
            // All 4 roles must be pairwise distinct and strictly inside 0..4.
            for i in 0..4 {
                assert!(r_idx[i] < 4);
                assert!(sha_ok[i]);
                assert!(bytes[i] >= 1);
                for j in (i + 1)..4 {
                    assert_ne!(r_idx[i], r_idx[j]);
                }
            }
        }
    }

    /// Proves a `Wire` exceeding `MAX_ROLES` is rejected cleanly without panicking or OOB indexing.
    #[kani::proof]
    #[kani::unwind(11)]
    fn prove_wire_exceeding_max_roles_rejected_without_panic() {
        const OVER_MAX_ROLES: [&str; MAX_ROLES + 1] =
            ["r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8"];
        const OVER_WIRE: Wire = Wire {
            uploads: &[("in", 1024)],
            roles: &OVER_MAX_ROLES,
            output: 1024,
        };
        let len: usize = kani::any();
        kani::assume(len <= MAX_ROLES + 1);
        let sha = "b".repeat(64);
        let mut items = Vec::with_capacity(len);
        for i in 0..len {
            items.push(Artifact {
                role: OVER_MAX_ROLES[i].to_string(),
                sha256: sha.clone(),
                bytes: 1,
            });
        }
        assert_eq!(verify_bounded_artifacts(&OVER_WIRE, &items), Err("invalid_output"));
    }

    /// Proves seeded off-by-one, wraparound, and repeated-role counterexamples fail closed.
    #[kani::proof]
    #[kani::unwind(10)]
    fn prove_seeded_off_by_one_wraparound_and_repeated_role_counterexamples() {
        let sha = "c".repeat(64);

        // Seeded off-by-one on SLICE (total = SLICE.output + 1).
        let split: usize = kani::any();
        kani::assume(split >= 1 && split <= SLICE.output);
        let off_by_one = [
            Artifact { role: "sliced_package".into(), sha256: sha.clone(), bytes: split },
            Artifact {
                role: "report".into(),
                sha256: sha.clone(),
                bytes: (SLICE.output - split) + 1,
            },
        ];
        assert_eq!(verify_bounded_artifacts(&SLICE, &off_by_one), Err("size_overflow"));
        assert!(SLICE.artifacts(&off_by_one).is_err());

        // Seeded usize::MAX wraparound attempt.
        let extra: usize = kani::any();
        kani::assume(extra >= 1);
        assert_eq!(verify_bounded_inputs(&[usize::MAX, extra], usize::MAX), Err("size_overflow"));

        // Seeded repeated-role counterexample across arbitrary positive byte sizes.
        let b0: usize = kani::any();
        let b1: usize = kani::any();
        kani::assume(b0 >= 1 && b0 <= SLICE.output / 2);
        kani::assume(b1 >= 1 && b1 <= SLICE.output / 2);
        let repeated = [
            Artifact { role: "report".into(), sha256: sha.clone(), bytes: b0 },
            Artifact { role: "report".into(), sha256: sha, bytes: b1 },
        ];
        assert_eq!(verify_bounded_artifacts(&SLICE, &repeated), Err("duplicate_role"));
        assert!(SLICE.artifacts(&repeated).is_err());
    }

    /// Proves `identifier` and `digest` length and character-class boundaries never panic.
    #[kani::proof]
    #[kani::unwind(100)]
    fn prove_identifier_and_digest_strict_boundaries() {
        let len: usize = kani::any();
        kani::assume(len <= 97);
        let byte: u8 = kani::any();
        kani::assume(byte.is_ascii());
        let buf = vec![byte; len];
        let s = std::str::from_utf8(&buf).unwrap();

        let id_ok = identifier(s);
        let expected_id =
            (1..=96).contains(&len) && (byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_');
        assert_eq!(id_ok, expected_id);

        let dig_ok = digest(s);
        let expected_dig = len == 64 && (byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
        assert_eq!(dig_ok, expected_dig);
    }
}

// ===========================================================================
// Exhaustive Finite-Domain Property Tests (Executed on Every `cargo test`)
// ===========================================================================

#[test]
fn all_wire_profiles_satisfy_static_bounds_and_have_reachable_valid_witnesses() {
    for (name, wire) in ALL_PROFILES {
        assert!(
            !wire.roles.is_empty() && wire.roles.len() <= MAX_ROLES,
            "profile {name} roles out of bounds: {}",
            wire.roles.len()
        );
        assert!(
            !wire.uploads.is_empty() && wire.uploads.len() <= MAX_INPUT_DESCRIPTORS,
            "profile {name} uploads out of bounds: {}",
            wire.uploads.len()
        );
        assert!(wire.output >= wire.roles.len(), "profile {name} output ceiling too small");

        // All declared roles must be pairwise distinct and non-empty.
        for (i, &role) in wire.roles.iter().enumerate() {
            assert!(!role.is_empty(), "profile {name} has empty role");
            assert!(
                !wire.roles[..i].contains(&role),
                "profile {name} has duplicate declared role {role}"
            );
        }

        // Reachable valid witness at exact upper output ceiling.
        let sha = valid_hex64('a');
        let n = wire.roles.len();
        let exact_max_items: Vec<Artifact> = wire
            .roles
            .iter()
            .enumerate()
            .map(|(i, &role)| Artifact {
                role: role.to_string(),
                sha256: sha.clone(),
                bytes: if i == 0 { wire.output - (n - 1) } else { 1 },
            })
            .collect();
        assert_eq!(
            verify_bounded_artifacts(&wire, &exact_max_items),
            Ok(wire.output),
            "profile {name} exact ceiling witness must pass"
        );
        assert!(
            wire.artifacts(&exact_max_items).is_ok(),
            "profile {name} Wire::artifacts must agree on valid witness"
        );

        // Reachable valid witness at exact minimum output (1 byte per role).
        let exact_min_items: Vec<Artifact> = wire
            .roles
            .iter()
            .map(|&role| Artifact {
                role: role.to_string(),
                sha256: sha.clone(),
                bytes: 1,
            })
            .collect();
        assert_eq!(verify_bounded_artifacts(&wire, &exact_min_items), Ok(n));
        assert!(wire.artifacts(&exact_min_items).is_ok());

        // Seeded off-by-one overflow on EVERY profile (output + 1).
        let mut off_by_one = exact_max_items.clone();
        off_by_one[n - 1].bytes += 1;
        assert_eq!(
            verify_bounded_artifacts(&wire, &off_by_one),
            Err("size_overflow"),
            "profile {name} off-by-one must fail"
        );
        assert!(wire.artifacts(&off_by_one).is_err());

        // Seeded usize::MAX wraparound on EVERY profile.
        let mut wrap = exact_min_items.clone();
        wrap[0].bytes = usize::MAX;
        assert_eq!(
            verify_bounded_artifacts(&wire, &wrap),
            Err("size_overflow"),
            "profile {name} wraparound must fail"
        );
        assert!(wire.artifacts(&wrap).is_err());

        // Seeded repeated-role counterexample on EVERY profile (requires >= 2 roles; all profiles have >= 2).
        let mut repeated = exact_min_items.clone();
        repeated[1].role = repeated[0].role.clone();
        assert_eq!(
            verify_bounded_artifacts(&wire, &repeated),
            Err("duplicate_role"),
            "profile {name} repeated role must fail"
        );
        assert!(wire.artifacts(&repeated).is_err());

        // Seeded foreign-role counterexample on EVERY profile.
        let mut foreign = exact_min_items.clone();
        foreign[0].role = "unqualified_foreign_role".into();
        assert_eq!(
            verify_bounded_artifacts(&wire, &foreign),
            Err("invalid_output"),
            "profile {name} foreign role must fail"
        );
        assert!(wire.artifacts(&foreign).is_err());

        // Seeded cardinality mismatch (missing 1 item and extra 1 item).
        assert_eq!(
            verify_bounded_artifacts(&wire, &exact_min_items[..n - 1]),
            Err("invalid_output")
        );
        let mut extra = exact_min_items.clone();
        extra.push(exact_min_items[0].clone());
        assert_eq!(verify_bounded_artifacts(&wire, &extra), Err("invalid_output"));
    }
}

#[test]
fn exhaustive_finite_domain_checked_aggregate_and_bounded_inputs_match_u128_oracle() {
    let limits: &[usize] = &[0, 1, 2, 7, 8, 64, 100, usize::MAX / 2, usize::MAX - 1, usize::MAX];

    // 1. Complete Cartesian product for lengths 0..=4 across critical boundary sizes.
    for &limit in limits {
        let domain = [
            0usize,
            1,
            2,
            limit.saturating_sub(1),
            limit,
            limit.saturating_add(1),
            usize::MAX / 2,
            usize::MAX,
        ];
        // len = 0
        assert_eq!(checked_aggregate_bytes(&[], limit), oracle_checked_aggregate(&[], limit));
        assert_eq!(verify_bounded_inputs(&[], limit), Err("bad_manifest"));

        // len = 1
        for &a in &domain {
            assert_eq!(checked_aggregate_bytes(&[a], limit), oracle_checked_aggregate(&[a], limit));
            assert_eq!(verify_bounded_inputs(&[a], limit), oracle_bounded_inputs(&[a], limit));
        }

        // len = 2
        for &a in &domain {
            for &b in &domain {
                let s = [a, b];
                assert_eq!(checked_aggregate_bytes(&s, limit), oracle_checked_aggregate(&s, limit));
                assert_eq!(verify_bounded_inputs(&s, limit), oracle_bounded_inputs(&s, limit));
            }
        }

        // len = 3
        for &a in &domain {
            for &b in &domain {
                for &c in &domain {
                    let s = [a, b, c];
                    assert_eq!(
                        checked_aggregate_bytes(&s, limit),
                        oracle_checked_aggregate(&s, limit)
                    );
                    assert_eq!(verify_bounded_inputs(&s, limit), oracle_bounded_inputs(&s, limit));
                }
            }
        }

        // len = 4 (subset of 5 distinct boundary values -> 5^4 = 625 cases per limit)
        let d4 = [0usize, 1, limit / 2, limit, usize::MAX];
        for &a in &d4 {
            for &b in &d4 {
                for &c in &d4 {
                    for &d in &d4 {
                        let s = [a, b, c, d];
                        assert_eq!(
                            checked_aggregate_bytes(&s, limit),
                            oracle_checked_aggregate(&s, limit)
                        );
                        assert_eq!(
                            verify_bounded_inputs(&s, limit),
                            oracle_bounded_inputs(&s, limit)
                        );
                    }
                }
            }
        }
    }

    // 2. Full length sweep 0..=(MAX_INPUT_DESCRIPTORS + 2) at exact boundary, off-by-one,
    //    zero-element injection at every slot, and wraparound at every slot.
    for len in 0..=(MAX_INPUT_DESCRIPTORS + 2) {
        let base = vec![1usize; len];
        assert_eq!(verify_bounded_inputs(&base, len), oracle_bounded_inputs(&base, len));
        if (1..=MAX_INPUT_DESCRIPTORS).contains(&len) {
            assert_eq!(verify_bounded_inputs(&base, len), Ok(len));
            // Off-by-one ceiling: limit = len - 1
            assert_eq!(verify_bounded_inputs(&base, len - 1), Err("size_overflow"));
            for slot in 0..len {
                // Zero-byte injection at every position
                let mut with_zero = base.clone();
                with_zero[slot] = 0;
                assert_eq!(verify_bounded_inputs(&with_zero, len + 10), Err("bad_size"));

                // Off-by-one increment at every position
                let mut plus_one = base.clone();
                plus_one[slot] = 2;
                assert_eq!(verify_bounded_inputs(&plus_one, len), Err("size_overflow"));

                // usize::MAX wraparound at every position (when len >= 2)
                if len >= 2 {
                    let mut wrap = base.clone();
                    wrap[slot] = usize::MAX;
                    assert_eq!(verify_bounded_inputs(&wrap, usize::MAX), Err("size_overflow"));
                }
            }
        } else {
            assert_eq!(verify_bounded_inputs(&base, usize::MAX), Err("bad_manifest"));
        }
    }
}

#[test]
fn exhaustive_role_assignment_enumeration_across_2_3_and_4_role_profiles() {
    let sha = valid_hex64('d');

    for (name, wire) in ALL_PROFILES {
        let n = wire.roles.len();
        let alphabet: Vec<&str> = wire
            .roles
            .iter()
            .copied()
            .chain(std::iter::once("foreign_role"))
            .collect();
        let base = alphabet.len(); // n + 1
        let total_assignments = base.pow(n as u32);
        let mut accepted = 0usize;
        let mut dup_rejected = 0usize;
        let mut foreign_rejected = 0usize;

        for mut code in 0..total_assignments {
            let mut items = Vec::with_capacity(n);
            let mut has_foreign = false;
            let mut seen = [false; MAX_ROLES];
            let mut has_dup = false;

            for _ in 0..n {
                let idx = code % base;
                code /= base;
                if idx == n {
                    has_foreign = true;
                } else {
                    if seen[idx] {
                        has_dup = true;
                    }
                    seen[idx] = true;
                }
                items.push(Artifact {
                    role: alphabet[idx].to_string(),
                    sha256: sha.clone(),
                    bytes: 10,
                });
            }

            let actual = verify_bounded_artifacts(&wire, &items);
            let expected = oracle_bounded_artifacts(&wire, &items);
            assert_eq!(actual, expected, "oracle mismatch on profile {name} items={items:?}");
            assert_eq!(
                actual.is_ok(),
                wire.artifacts(&items).is_ok(),
                "Wire::artifacts disagreement on profile {name} items={items:?}"
            );

            match actual {
                Ok(sum) => {
                    assert!(!has_foreign && !has_dup);
                    assert_eq!(sum, n * 10);
                    accepted += 1;
                }
                Err("duplicate_role") => {
                    assert!(has_dup);
                    dup_rejected += 1;
                }
                Err("invalid_output") => {
                    assert!(has_foreign);
                    foreign_rejected += 1;
                }
                Err(other) => panic!("unexpected error {other} on profile {name}"),
            }
        }

        // Exact combinatorial verification: accepted count MUST equal n! (bijections only).
        let n_factorial: usize = (1..=n).product();
        assert_eq!(
            accepted, n_factorial,
            "profile {name}: expected exactly {n_factorial} bijections, got {accepted}"
        );
        assert!(dup_rejected > 0 && foreign_rejected > 0);
        assert_eq!(accepted + dup_rejected + foreign_rejected, total_assignments);
    }
}

#[test]
fn wire_over_max_roles_and_digest_and_identifier_edge_counterexamples() {
    // 1. Over-MAX_ROLES wire never panics and fails closed.
    const NINE_ROLES: [&str; MAX_ROLES + 1] =
        ["r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8"];
    const OVER_WIRE: Wire = Wire { uploads: &[("in", 1024)], roles: &NINE_ROLES, output: 1024 };
    let sha = valid_hex64('e');
    let nine_items: Vec<Artifact> = NINE_ROLES
        .iter()
        .map(|&r| Artifact { role: r.into(), sha256: sha.clone(), bytes: 1 })
        .collect();
    assert_eq!(verify_bounded_artifacts(&OVER_WIRE, &nine_items), Err("invalid_output"));

    // 2. Malformed digests rejected on every slot.
    let bad_digests = [
        String::new(),
        valid_hex64('a')[..63].to_string(),
        format!("{}a", valid_hex64('a')),
        valid_hex64('A'), // uppercase rejected
        format!("{}g", &valid_hex64('a')[..63]),
        format!("{} ", &valid_hex64('a')[..63]),
    ];
    for bad in &bad_digests {
        assert!(!digest(bad), "expected digest({bad:?}) == false");
        let items = [
            Artifact { role: "sliced_package".into(), sha256: bad.clone(), bytes: 10 },
            Artifact { role: "report".into(), sha256: sha.clone(), bytes: 10 },
        ];
        assert_eq!(verify_bounded_artifacts(&SLICE, &items), Err("invalid_output"));
        assert!(SLICE.artifacts(&items).is_err());
    }

    // 3. Zero-byte artifact rejected on every slot.
    for zero_slot in 0..ANALYZE.roles.len() {
        let mut items: Vec<Artifact> = ANALYZE
            .roles
            .iter()
            .map(|&r| Artifact { role: r.into(), sha256: sha.clone(), bytes: 10 })
            .collect();
        items[zero_slot].bytes = 0;
        assert_eq!(verify_bounded_artifacts(&ANALYZE, &items), Err("invalid_output"));
        assert!(ANALYZE.artifacts(&items).is_err());
    }

    // 4. Identifier boundary checks (0, 1, 96, 97 and invalid bytes).
    assert!(!identifier(""));
    assert!(identifier("a"));
    assert!(identifier(&"a".repeat(96)));
    assert!(!identifier(&"a".repeat(97)));
    for bad_ch in [' ', '/', '.', ':', '\0', '\n', '@', '!'] {
        assert!(!identifier(&format!("ok{bad_ch}id")));
    }
}
