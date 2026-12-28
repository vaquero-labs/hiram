# Algorithms and proof obligations for Hiram

[Product primitives](../../PRD.md#technical-primitives) · [Task methods](../forward-deployed/methods.md) · [Library choices](forward-options.md) · [Measured defects](forward-deployed.md#reproductions) · [Executable checks](../../spec/models/README.md)

This is a proposed implementation specification. The Python models below are executable references with narrow domains. The production verifier, storage engine, printers and controllers have separate acceptance tests. Keep the first rollout on approved files and held reviews.

## What a verifier can claim

Freeze the original bytes, model, stock state, machine setup, tools, dialect, coordinate frames, material assumptions, units, tolerances, required checks, solver version and resource limits. A parser or execution failure has no engineering verdict. A completed run reports coverage per required check and records unsupported intervals. For a maximum violation magnitude with certified enclosure `[lo, hi]` and inclusive allowance `L`, apply the following rules.

1. **Fail** when an independently reproducible witness has `lo > L`. Save the line, motion primitive, time interval, tool component, target and occurrence, contact geometry, frame, error contributions and certifier. Keep other gaps visible.
2. **Pass** only if the checker covers the entire domain and every upper bound is at most `L`.
3. **Unknown** for missing inputs, unresolved intervals, ambiguous controller state or an exhausted certification budget. Never treat a timeout as a negative finding. All incomplete or failed reviews stay held.

Retain source and derived identities separately. For example, a STEP solid, a preview mesh and a mesh with a proven approximation bound support three different claims. A hash verifies byte identity. A proof needs stated assumptions, a predicate and a checker.

## Durable operations and recovery

The [three profile journals and review integration](forward-deployed.md#preserve-the-job-and-review-contracts) supply the local primitives. The unified gateway, separate blob store and replicated authority below are proposed additions. Make each durable transition identifiable in the trace.

1. **Reserve.** Authenticate before lookup. Atomically insert or read a unique `(principal, external key)` record. Bind the operation and options as well as immutable client input descriptors, selected profile, pins, authority, unique worker key and exact manifest. A retry reads that record before resolving current defaults. A different request conflicts. Pending admission survives a lost response.
2. **Stage.** Track `staging_bytes = Σ length(upload)` over distinct stored rows. Under one writer transaction protect pending, re-staged and live referenced bytes. Determine required space using checked arithmetic, scan eligible completed victims by last use with stable key tie-breaks, and apply all debits and credits or roll back. A re-put renews protection even on a digest hit. Preserve ambiguous legacy references until a migration can distinguish them. Test each delta against a full recount after restart.
3. **Admit and execute.** Commit the key, verified inputs and output reservation together in the worker journal. Preserve capacity for terminal records, cancellation and recovery. Replace reservations with actual retained charges exactly once. A trusted monitor establishes tree exit before reclaim. Finish only for the current claim token and permitted state. A retry can cause another execution of one job. Verify the original job ID and unique terminal result.
4. **Recover.** Query the original authority after any uncertain reply. Persist observations. A missing previously observed job blocks recovery. A never-observed key permits bounded restaging only on a healthy original authority with intact history and identical inputs. A restored older database cannot establish that condition by itself. Archive and verify exact receipt and roles before explicit ACK. Use authoritative lookup to repair a gap in any observer stream.
5. **Publish large objects.** Serialize publishers and collectors per object or use durable intents. Verify temporary bytes, sync the file, install without replacement on the same filesystem, sync the directory and commit the reference. A crash before the last step may create an orphan. Collect only after atomically excluding new references and checking reader leases, snapshots, retained epochs and outstanding intents. Test migrations, corruption and concurrent identical puts separately from the [single-object model](../../spec/models/publication.py).
6. **Rotate or replicate.** At handoff drain or fence writers, seal the previous history and preserve the lookup index. An authoritative conditional write must check both current epoch and absence of a terminal result. With no authoritative decision, stop publication. Cache keys require unambiguous length-delimited encoding of operation, input identities, options, policy, pins, ABI and output version. Recheck permissions, object integrity and applicability, mint a new receipt with provenance, and compare a sample to fresh execution.

**Trace obligation.** The router reservation and worker admission commit at different times. Record both commits, the effective owner, every observed revision and each client-visible reply. Map these to model steps or justified no-ops. A response preceding its durable commit, a conflicting winner or an unmatched transition falsifies the proposed mapping. An absence of violations in one trace is evidence for that run alone.

## Continuous CNC verification

### LINE · Flat cylinder against a box

Match the signed penetration convention of [cylinder_box_clearance](../../workers/cam/src/verifier.rs). A vertical cylinder of radius `r > 0` and height `h > 0` extends upwards from tip `p(t) = a + t(b − a)` for `0 ≤ t ≤ 1`. The box is axis aligned in the same frame. For a strict violation of `0 ≤ L < r`, both inequalities must hold at the **same** time.

```text
Zmin + L − h < z(t) < Zmax − L
dist²((x(t),y(t)), XY rectangle) < (r − L)²
```

The two axial overlaps must exceed L. Outside the rectangle the lateral penetration is radius minus distance. Inside, lateral penetration is at least the radius, so the lateral condition is automatic in this domain. An empty axial band gives no violation. For a holder, apply its own axial offset, radius and policy. Reject unsupported orientations and allowances from this solver.

**Construction.** Split at the four rectangle sides and two axial thresholds. At most seven nonempty pieces remain. Test the axial predicate at each midpoint. Within a surviving piece, the residual to the nearest point of the rectangle is affine `d + vt`, with zero component on each inside axis. Minimize `g(t) = ‖d + vt‖²` by clamping `−(d·v)/(v·v)` to the closed interval. For constant g choose its midpoint. If the minimum meets or exceeds the threshold, exclude that piece.

**Open endpoints.** Let `T = (r − L)²`, minimizer `u`, midpoint `m` and positive slack `s = T − g(u)`. Return `u + w(m − u)` where `w = s / (2(g(m) − g(u) + s))`. This lies inside the piece. Convexity gives a value at most `g(u) + s/2 < T`. Strict violations persist in a relative neighborhood by continuity, so testing the open pieces also covers the path endpoints and internal boundaries. Recompute both inequalities from the original inputs.

The [rational implementation](../../spec/models/geometry.py) takes constant many arithmetic operations per pair. Operand sizes still affect cost. It answers a threshold question. To bracket peak penetration, bisect a proven bracket within the supported range or switch to a more general solver. For separated shapes the pointwise positive gap is the hypotenuse of nonnegative axial and lateral gaps. A **minimum positive clearance** requirement needs a separate bound on that expression. Never use a failed penetration query as evidence of clearance.

**Port to Rust.** Keep exact fixture coordinates before decimal conversion. Enclose input rounding, transformations and arithmetic. Use checked fixed-point intermediates for bounded domains, filtered floating-point tests with outward error bounds elsewhere, and an independent [MPFR](https://www.mpfr.org/mpfr-current/mpfr.html) or exact fallback near ties. A fixed epsilon cannot justify every magnitude. Check stationary motion, grazing corners, reversed travel and the 49/50/51 µm boundary. Benchmark with the same box counts before asserting any FLOP count or speedup.

### ARC and DIALECT · Travel before tessellation

Interpret blocks into an ordered trace containing source offsets, modal state before and after, units, work and local offsets, plane, center convention, compensation, feed mode, retract plane and tool pose. Apply a versioned controller configuration. Preserve rapid envelopes and every cycle submove. Compare [LinuxCNC semantics](https://linuxcnc.org/docs/html/gcode/g-code.html) with its own traces. Qualify each additional controller independently. Unknown macros, setup parameters, offsets or blending policy invalidate downstream assumptions until state is re-established.

For a helix in a fixed rigid frame keep the center, basis, radius, unwrapped signed angular interval and axial rise. Check start and end consistency and full-turn syntax before lowering to chords. A transformed machine coordinate has the form

```text
f(θ) = C + A cos θ + B sin θ + Dθ
f′(θ) = −A sin θ + B cos θ + D
```

Evaluate both endpoints and **all** stationary angles on the unwrapped interval. With `R = hypot(A,B) > 0`, solve `cos(θ + atan2(A,B)) = −D/R` and enumerate the included turns. For `R = 0` the coordinate is affine. Enclose near-tangent roots and wrap boundaries. Cap turns explicitly. When D is zero and the arc spans a full turn, the maximum is `C + R`. [The exact squared comparison](../../spec/models/geometry.py) checks this subset without trigonometry. The [live regression](forward-deployed.md#nc-verdicts) misses about 30 µm of X overtravel in both directions.

For an arc of angle at most π the radial sagitta to its chord is `r(1 − cos(Δθ/2))`. A time-parametrized helix with linear rise admits a same-parameter interpolation error bound `r Δθ²/8` from the second derivative. Inflate exclusion regions before pruning. Refine or verify against the original curve for a failure. Travel extrema alone say nothing about clearance along the arc.

**Controller trials.** Freeze distinct profiles for LinuxCNC, Fanuc 0i/31i, Haas NGC, Siemens 840D/ONE and Heidenhain TNC 640/7. Start with straight and dog-leg rapid controls, G98 versus G99 return levels, tool-length changes and work offsets. Add compensation entry, look-ahead, exit and tilted frame transitions one dialect at a time. Bound macro instructions, loops and nesting. A missing probe variable is an unknown input. Compare exact posted blocks and independent reference positions before scoring path deviation.

**Timing trial.** For each constant-jerk interval of duration t integrate displacement as `v₀t + a₀t²/2 + jt³/6`. Solve feasible forward acceleration and backward braking with per-axis limits and junction conditions. A seven-interval S-curve may lose constant-speed or constant-acceleration portions on short moves. Use [Ruckig](https://docs.ruckig.com/index.html) as a jerk-limited point-to-point comparator. Include controller-specific dwell, tool changes and look-ahead in cycle estimates. Report absolute relative error per nonzero measured cycle and require independent held-out machine traces for G10.

### MODEL, CHAIN and AXES · From a box to a machine

- **Geometry.** Index trimmed faces and located occurrences. Traverse pairs of swept motion intervals and conservative bounding volumes. Discard a pair only by a separating bound, otherwise subdivide or compute a checked witness. Include solid containment even when surfaces do not intersect. [Tight Inclusion](https://github.com/Continuous-Collision-Detection/Tight-Inclusion) supplies a comparator for linear vertex–face and edge–edge motion. Curved tools, rotations and trims need their own reduction and error bounds.
- **Import parity.** For SHADOW, bound each surface-to-mesh error, both directions of [mesh Hausdorff distance](https://doc.cgal.org/6.2/Polygon_mesh_processing/group__PMP__distance__grp.html) and frame error. Sum upper bounds before comparing with 5 µm. Test topology, material side and feature identity separately. A few agreeing vertices cannot establish parity.
- **Setup changes.** Store the original operation and stock revision, evidence class, rigid transform and translational and angular uncertainty. Propagate worst-case displacement through the chain. At reach R, rotation within angle α ≤ π adds at most `2R sin(α/2)`. A covariance estimate requires a distribution and confidence level. Keep hard bounds separate. On a changed predecessor invalidate the transitive dependent set in one transaction.
- **Simultaneous axes.** Bound rotation over each interval, including intermediate orientations. Track inverse-kinematics branch, rotary wrap, travel, singularity and forward reconstruction error. Indexing into a fixed 3+2 setup does not cover the repositioning move. For a moving cutter evaluate tool-local queries under the inverse pose and enclose the minimum over time. Validate barrel, tapered, flat and ball tools independently. A sampled minimum can miss a transient sweep.
- **Physical estimates.** Compute removal-rate bounds from removed volume and elapsed time, and engagement from angular contact on each flute slice. Fit force coefficients on measured cuts and test held-out force, vibration and deflection traces by tool, material, fixture and speed. Require measured dynamics and uncertainty before predicting chatter or thin-wall error. Keep these estimates outside geometric clearance.

For AXES, compare [composite adaptively sampled fields](https://www.sciencedirect.com/science/article/pii/S0010448512000255) against a continuous CPU reference. Test a thin rib between samples, a path that returns to its initial pose, and a moving cutter that removes two separated spans. Use [jump flooding](https://www.comp.nus.edu.sg/~tants/jfa/i3d06.pdf) only to suggest medial paths. Every proposed path needs independent swept verification.

## Stock, acceleration and memory

Represent stock by definite and possible occupancy `Slo ⊆ S ⊆ Shi`. A cutter sweep has analogous bounds. Set difference is increasing in stock and decreasing in cut. Apply this rule in motion order.

```text
Slo ∖ Chi  ⊆  S ∖ C  ⊆  Shi ∖ Clo
```

Retain uncertain cells. Test holder interference against the correct time-dependent stock. Never subtract the entire future toolpath before checking an earlier pose. The [three-cell oracle](../../spec/models/geometry.py) checks every bounded stock/cut pair and every represented realization. Continuous coverage between rays is a separate obligation.

For dimensions 500 × 400 × 250 mm and pitch p, round each dimension up in cells to x, y, z. A dense four-byte field consumes `4xyz` bytes. Three perpendicular arrays of rays with k spans per ray and two 32-bit endpoints per span consume `8k(xy + yz + zx)` bytes before indexes.

| Pitch | Dense GiB | One span per ray GiB | Three spans per ray GiB |
| --- | ---: | ---: | ---: |
| 100 µm | 186.265 | 0.317 | 0.950 |
| 25 µm | 11,920.929 | 5.066 | 15.199 |
| 10 µm | 186,264.515 | 31.665 | 94.995 |

The roadmap's 95 GiB corresponds to **three spans** under this layout. A 64 × 64 tile in one projection then costs 98,304 bytes. At most 43,690 such tiles fit in 4 GiB before indexes, overflow, both occupancy bounds, scratch, meshes or command buffers. Record peak resident tiles, worst span count and fallback rate. Use sorted disjoint spans with overflow storage. One min/max pair fills holes. At 10 nm, unsigned 32-bit offsets span roughly 42.95 m. Define tile origins, outward rounding, signed differences and checked wide products. Quantization, lateral resolution and certified surface error are different quantities.

**GPU contract.** Partition time and primitive pairs on the CPU. Require a covering tree whose leaves have either independently checked exclusions or CPU verification. Recompute omitted or invalid subtrees. If full recomputation exceeds the budget, return unknown. Inflate bounds by justified geometry, grid, pose and numerical errors. [WGSL](https://www.w3.org/TR/WGSL/#floating-point-accuracy) permits absolute f32 sine/cosine error up to 2⁻¹¹ on [−π, π], about 0.244 mm per scaled component at 500 mm. Precompute enclosures. Record device, backend and driver and test a deliberately missing candidate. Zero misses on 100,000 trials remains a corpus result.

## STEP, features and downstream evidence

Resolve units, assembly references, occurrence transforms and face orientation before computing [volume, area and moments](../../PRD.md#2-geometry-and-physical-quantities). Index entity → transfer → located shape → trimmed face and annotation → datum → usage links. Preserve multiplicity. The [CTC 03 probe](forward-deployed.md#native-ap242-associations) shows why import counts do not settle a binding. Compare each link with reviewed ground truth.

Build face adjacency from shared edges. Generate coaxial patch candidates by axis and radius with uncertainty. Recheck every member against the fitted axis to avoid tolerance drift through a chain. Verify trimmed angular coverage, material side, interruptions, end faces and access. Distinguish through, blind, partial, counterbore, boss and blend. Preserve ambiguous occurrences. Match revisions using persistent identifiers when validated, then geometry and neighborhood compatibility. A symmetry tie, split or merge requires review. Reject a learned suggestion unless the same checks succeed.

Record QIF characteristic, datum system, probe units, calibration, uncertainty and part revision. Reconcile measured stock explicitly. Compare an independently supplied readback of exact posted bytes to the reviewed program. Simulated 0.35 mm movement and one changed byte must both block dependent approvals. No controller interaction belongs in this test.

## FDM and additive geometry

**MODAL and PLATE.** Parse a pinned dialect into a reducer over XYZ, E, feed, units, modes, offsets, active tool, retraction debt, temperature targets and waits, fans and planner settings. A coordinate reset changes the origin. It cannot erase physical debt. For filament-length mode, debt q and signed advance e give `q′ = max(0,q−e)` and depositing advance `max(0,e−q)`. If debt ends mid-move, split at repayment before allocating material. Model primes and stationary extrusion separately. Reject unsupported macros, volumetric mode and firmware overrides unless qualified.

The [deposition reference](../../spec/models/deposition.py) takes a **uniform depositing** XY chord in one layer. Sort and deduplicate grid crossing parameters including 0 and 1. For each consecutive pair assign its fraction of material to the midpoint's half-open cell. The intervals partition the chord, so assigned advance sums exactly to the input. Complexity is O(k log k) for k crossings. A streaming traversal can merge the two ordered crossing sequences in O(k). Treat corners consistently. Multiply by filament area for volume. The centerline map tests conservation and localization. Bead width requires a separate footprint integral.

Compare to an independent expected deposition field. Sum positive excess and deficits separately. A two-cell change from (2,2) to (3,1) preserves total mass while introducing both errors. For flow, bound instantaneous E-rate under the supported planner and multiply by filament area. Use the firmware's look-ahead, acceleration, pressure advance and shaping semantics or withhold the claim. A temperature command cannot establish measured melt temperature.

**G6 trial.** Pair each [registered mutation](../forward-deployed/README.md#release-gates) with a clean control and a changed program. Include command movement under false Z comments and a harmless comment-only edit. Test localized and compensating errors, flow, heat sequence, bore, island, travel, mode and reset. Require independent expected regions for bore and support. Publish per-class recall, clean false positives, unsupported inputs, unknowns, throughput and peak memory. Repeat by firmware. A 0.1 mm analysis pitch and 1.15× alert ratio are trial parameters.

Use [linear-motion invariant testing](https://arxiv.org/abs/2509.00699) and [GlitchFinder](https://github.com/ymh1003/GlitchFinder) as differential checks. Transform an approved model and compare the inverse-transformed deposition under a matched profile. Restrict comparisons to operations that should preserve the property being tested. An infill change or deliberate adaptive width may alter local extrusion. The original attribution of a 53–74% Arachne defect remains unverified. Use controlled mutations with known magnitudes and locations.

**ADDITIVE and IMPLICIT.** Intersect located trimmed faces with layer planes. Resolve coincident and tangent cases, orient and close contours, preserve circular arcs where supported and check offsets after posting. An inscribed polygon of radius 5 mm needs at least 158 equal sides for radial sagitta strictly below 1 µm. That calculation excludes machine and process error. Conserve bead volume at joins and turns, handle overlapping deposits explicitly and check temporal support and gantry clearance. Independently verify every proposed placement and the actual print order.

Validate expression types, units, acyclicity, node count, depth, domain and evaluation budget. Enclose each node over a cell. Exclude zero-free cells, subdivide ambiguous cells and report unresolved volume at the limit. An implicit scalar field need not be a signed distance. Compare sphere volumes and disconnected gyroid sections with independent references. For curved layers bound the entire moving nozzle, carriage and deposited stock over time. For powder packing check separation and containment in 3D. Require calibrated thermal histories and blind physical tests before accepting any compensation model.
