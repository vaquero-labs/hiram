# Hiram CAM

For custom STEP files, use the [source CLI](../../README.md#use-your-own-step-file)
or start `hiram cam analyze-v2 serve` for a configured gateway. Read the
[tested coverage](../../docs/research/manufacturing-corpora.md) before selecting a workflow.

The original `analyze.v1` profile handles [four NIST STEP models](examples/README.md).
It has its own journal, authority, socket and worker process. It runs without
OrcaSlicer, CamCraft, posts or proprietary feature recognition software.
The v1 service rejects unlisted STEP digests, drawings and `cam.v1` requests.

## Native runtime

The unified build links OCCT 8.0.1 from [vendored source](native/README.md).
The supervisor starts the same executable in a private child process. It clears
the environment and checks the executable digest again. The v1 worker admits
only the four approved STEP hashes. Rust serializes metrics, topology and GLB. The parent
checks the output digests, role sizes and triangle ranges before committing.

## Run the examples

Use the [workspace build prerequisites](../../README.md#build-from-source).

```sh
make build
target/release/hiram cam doctor
target/release/hiram cam demo --out cam-result
target/release/hiram cam verify doctor
make check-cam
```

`cam install` is an offline alias for `cam doctor`. Neither profile loads a Python
interpreter, an OCP wheel, a system OCCT library or a separate CAM pack.
The old adapter is retained only as a development comparison under
[`tests/oracle`](tests/oracle/). The normal geometry tests run entirely in Rust
and native code against retained measurements and real STEP fixtures.

Review both hashes before starting a persistent worker.

```sh
export HIRAM_CAM_WORKER_SHA256='<reviewed workerSha256>'
export HIRAM_CAM_BREP_PACK_SHA256='<reviewed brepPackSha256>'
target/release/hiram cam serve
```

An absolute `HIRAM_HOME` overrides `~/.hiram`. Setting
`HIRAM_CAM_SOURCE_ROOT` selects that checkout's release build and defaults
to its `.hiram`. The private socket is `$HIRAM_HOME/cam/run/worker.sock`.
Use `serve --stdio` for a supervised child. Read the startup capabilities
from stderr. Bind requests to the journal authority and check `ready`,
`pins` and `approvedSteps` before submitting work. Missing or mismatched pins
block new analysis while retained results remain accessible. The B-Rep pin hashes the UTF-8 string
`hiram-step/occt-8.0.1/v1/<workerSha256>`. It changes when any part of the
executable changes. Drain pending work and re-enroll both hashes on upgrade.

## Verify external NC

`hiram cam verify serve` and `hiram cam verify serve --stdio` run the Rust
`verify.v1` profile with a separate journal. Review the six values from
`hiram cam verify doctor` and set `HIRAM_CAM_VERIFY_<NAME>_SHA256` with names
`WORKER`, `INTERPRETER`, `RULES`, `SIMULATOR`, `MACHINE` and `TOOL_LIBRARY`.
The interpreter implements a bounded NC dialect in Rust.

The [machine object](profiles/machine.json) and [tool array](profiles/tools.json)
are embedded review examples. To replace them, set `HIRAM_CAM_VERIFY_MACHINE_FILE`
and `HIRAM_CAM_VERIFY_TOOLS_FILE` before obtaining the pins. The worker validates
and hashes the same bytes once at startup. The submitted machine must match
exactly and every submitted tool must have an identical entry in the pinned array.
A mismatch fails the job without findings. A pinned profile with missing travel
limits yields an unknown result.

The worker assumes the tool starts at the specified machine home. It checks
the entire approach, work offset, modal state, tool order, travel and command
limits. For linear moves the checker subtracts half the actual sample spacing
from clearance. Stock stays conservatively uncut when checking shank and holder.
The sweep budget is 20 million weighted sample checks. Unresolved inputs cannot
qualify for a pass. The only qualified target is the [measured box](tests/fixtures/box.step)
with the exact digest, length, units and bounds. The historical protocol fixture
pairing an FTC 09 hash with synthetic box dimensions is retained for compatibility
tests and yields unknown. Arcs and other solids lack qualified material coverage.
Matching path summaries alone cannot establish motion equivalence.

A verifier child has 30 seconds of wall time and a 35 second CPU limit. Analysis
uses 60 and 65 seconds respectively. Both have a 64 MiB file limit. On timeout
or cancellation the supervisor terminates the process group. Re-execution
requires the journal lock and the original pins. [Architecture diagram](../../docs/stack.html)

## Results and limits

Use the [v1 protocol](../../spec/v1/README.md) with a STEP descriptor and
both pins. The service runs one job at a time with room for two queued jobs.
Each admitted job reserves up to 128 MiB of output within a 512 MiB evidence
budget. Staging holds two 64 MiB input budgets plus two manifest frames.
These logical budgets exclude SQLite overhead, temporary files and process
memory. The analysis subprocess has a 60-second deadline.

| Role | What to inspect |
| --- | --- |
| `metrics` | Original units, located solid count, volume (mm³), area (mm²), bounds (mm), face and triangle counts. Each occurrence contributes once, even where solids overlap. |
| `features` | Analytic surface type, shared-edge neighbors within each solid and cylinder radii. Holes, pockets, threads and PMI stay unknown and require human review. |
| `glb` | One indexed triangle mesh in metres, Y up. Linear deflection 0.08 mm, angular deflection 0.35 rad. |
| `face_map` | STEP and GLB hashes, solid occurrence and contiguous zero-based triangle ranges. Face IDs are local to this result. |

The preview measures geometry. It does not calculate cutting time, produce
NC, simulate machining or authorize production. Keep customer intake
disabled during qualification. See [third-party notices](../../THIRD_PARTY_NOTICES.txt).
