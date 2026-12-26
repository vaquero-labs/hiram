# Hiram v1 interoperability vectors

Use the [shared framing, operations and retention rules](../../workers/orca/spec/v1/README.md).
Only the selected worker can advertise or accept a kind. Use a separate authority and
opaque key space per journal. Every manifest and receipt digest covers the original
UTF-8 bytes, including whitespace. Never decode and re-encode a signed or hashed input.

| Kind | Required blobs | Success roles, one of each | Aggregate input / output |
| --- | --- | --- | --- |
| [slice.v1](../../workers/orca/spec/v1/) | project (3MF), plate 1 | sliced_package, report | 4 / 32 MiB |
| [analyze.v1](../../workers/cam/spec/v1/analyze/) | step, optional drawing (PDF) | metrics, features, glb, face_map | 64 / 128 MiB |
| [cam.v1](../../workers/cam/spec/v1/cam/) | step, plan | program, setup, simulation | 64 / 128 MiB |

Control frames and manifests have separate 65,536-byte ceilings. Upload each blob
using its field name as the put kind. Count each descriptor's positive byte length
against the aggregate, even if two hashes match. On success require the exact
role set. Failed or cancelled jobs carry no artifacts. The receipt itself is separate.

The [CAM types](../../workers/cam/src/lib.rs) define the two proposed contracts.
Both pin the worker and B-Rep pack. Programming also pins CamCraft, the post,
kinematics and tool library. Submit one operation per job with the analysis receipt
digest and a plan describing the setup. The CAM wire vectors use illustrative inputs
and role names as synthetic output bytes. They exercise contracts only. No CAM
capability is advertised by the Orca service. The separate
[CAM preview](../../workers/cam/README.md) supports only `analyze.v1`
without a drawing for [four NIST STEP inputs](../../workers/cam/examples/README.md).

[SHA256SUMS](SHA256SUMS) fixes the original slice vectors, project bytes and CAM examples.
[cases.json](cases.json) replaces the first literal occurrence in the specified file.
Test the edited layer independently of its outer checksum so invalid inner fields
cannot hide behind an expected digest mismatch. Run both readers from the workspace.

```sh
cargo test --locked --workspace
go -C workers/orca/gateway test -count=1 ./...
```
