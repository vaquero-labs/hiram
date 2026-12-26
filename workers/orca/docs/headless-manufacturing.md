# Headless manufacturing with Orca Worker

**Use the worker to answer “What file did this build produce for this plan?”** Give the shop system responsibility for accepting a design, pricing the work and authorizing a particular machine run. Recheck release eligibility after a firmware change or a failed print even when the stored bytes stay the same.

Use public defect reports to design tests. Verify the behavior on the installed build before changing a production setup.

## Which system can act on the problem?

| Shop problem | Worker responsibility | Manufacturing system responsibility |
| --- | --- | --- |
| A preset disappears or resolves differently | Recheck the [installed pack](../src/orca/pack.rs) before each slice. Give each child copies of the three caches and fresh inheriting presets in [private scratch space](../src/orca.rs). Check selected resolved settings and hash the full settings file. | Approve expected pins independently. Compare resolved settings with a reviewed reference after any change. Keep the previous build available for pending work. |
| The toolpath is plausible but deposits too much material | Validate [package structure and statistics](../src/inspect.rs). Exercise known geometry separately with `prove`. | Compare the final plate to the plan at critical features. Hold missing or inconclusive evidence for review. Record physical inspection separately. |
| A profile or job fails on a different printer | Describe the actual slicing setup. The current profile is an A1 mini, 0.4 mm nozzle, PLA, 0.2 mm layers, one plate. | Match the file to a qualified machine, firmware, nozzle, feed path, material and bed setup. Keep device credentials and send logic in the machine controller. |
| An order is underquoted or a spool runs short | Return positive numeric `estimates.weightGrams` and `estimates.timeSeconds` for the sliced plate. Missing, malformed or nonpositive values fail with `invalid_output`. | Mark where each estimate came from. Price quantity and allowances once, reserve stock at release, check the loaded spool and reconcile material used and scrapped per run. |
| A print fails or a send reply disappears | Preserve the original receipt. Worker slots schedule slicer processes. | Reconcile the existing dispatch attempt with telemetry before any new start. Hold suspect output and the next bed cycle until disposition. Route camera alerts here. |

## Client contract

1. **Freeze the input.** Store the exact prepared 3MF and an immutable plan containing the source revision, confirmed requirements, pose, process and variant. Put the plan digest in `planSha256`. The worker checks digest syntax and treats the plan as opaque. The convenience CLI defaults it to the project hash. Persist the exact [manifest](../spec/v1/manifest.json) bytes before sending.
2. **Check eligibility.** Compare `capabilities` with the expected authority, worker, pack and profile digests. Check readiness, limits and approval of the project. [Custom input](../src/project.rs) permits reviewed single bodies in the baseline container. The built-in reinforced fixture has a special modifier. Arbitrary modifiers, slicer projects and multi-plate uploads are outside this contract. Keep approval independent of upload.
3. **Submit one logical slice.** Use [v1](../README.md#api-v1) with a stable opaque key for this attempt. Store business identifiers privately. Labels are optional, persist in the journal and do not carry plan authority. Keep the gateway stateless.
4. **Archive before ACK.** Verify receipt digest, authority, key, job ID, execution, outcome, manifest digest and pins. A cancellation before admission has no execution and can have null pins. On success verify the size and digest of both `report` and `sliced_package` and the inner plate and settings hashes. Save them privately and durably before `ack`. ACK shortens output retention to one hour from the first acknowledgment. Without ACK, outputs expire after seven days. The receipt remains.
5. **Decide separately.** `succeeded` records structural success. `warnings: null` means warning coverage is unknown. A release should bind the exact package digest, plate, current plan, setup, quantity and operator. Never substitute a normalized comparison hash for the bytes to be sent.

### Recovery

| Observation | Next action |
| --- | --- |
| Lost submit reply | Look up the same key on the same authority. If never observed and still wanted, restage and resubmit only on `unknown_key`. A previously observed job disappearing, a changed identity or `key_conflict` needs investigation. |
| Work withdrawn | Cancel with the original key and manifest digest, even before the job ID arrives. Reconcile any late terminal receipt without promoting the output. |
| Blocked worker or changed pins | Stop new submissions. Preserve the original binding for lookup, cancellation and collection. Drain before upgrading. |
| Failed or cancelled | Archive the receipt with no outputs. `deadline` is a failure code. A deliberate new slice uses a new key. |
| Lost ACK or expired artifacts | Recheck the private copy before retrying ACK. Recover missing bytes from a verified archive or request a new slice. |
| Reprint of unchanged bytes | Create a new physical run and release. A new slice key is only needed if slicing again. |

## What the fixture proof adds

Run `make prove-stdio` and `make prove` with fresh output directories and no printer connection. The [fixture comparison](../src/tools/proof/motion.rs) clips extrusion moves to two 6 × 6 mm windows. It allocates net filament feed along lines and arcs, accounts for retraction and divides commanded volume by the sampled volume. It assumes 1.75 mm filament, 0.2 mm layers and the Classic fixture profile.

On a Mac arm64 run of 2.5.3, the same 15 layers from Z1.6 through Z4.4 mm gave the following results on both transports.

| Project | Path in target | Commanded fill in target | Commanded fill in control | Engine estimate |
| --- | ---: | ---: | ---: | ---: |
| Baseline | 198.386 mm | 14.66% | 14.66% | 2.1968 g |
| Reinforced | 1,059.599 mm | 78.29% | 14.66% | 2.3783 g |

Changing only positive extrusion commands by 50% left the XY path measurements unchanged in a controlled test. The fill check catches that change, even if both projects drift together. The fixture uses a **10% relative** regression tolerance around 15% and 80%. This is a local test threshold. It cannot establish physical flow, general mesh coverage or the presence of an Arachne defect. Opposing errors can cancel in an average.

## Next qualification work

1. Add reviewed thin-frame, honeycomb, infill-crossing and bridge coupons. Test each wall generator only with a separately pinned setup. Seed localized excess, missing paths and shifted placement. Require the comparison to identify the affected layers while leaving the control clear.
2. Compare effective settings and actual pose for custom bodies. Record the scope of checks and any missing warning coverage explicitly. Keep new evidence separate from the two v1 artifacts until strict consumers support a versioned contract.
3. Repeat the fixture and recovery suite on each target host. Verify bundle provenance and isolation from network, printers and credentials independently. Require an operator-reviewed reference and physical trials for each production setup before widening the supported envelope.
