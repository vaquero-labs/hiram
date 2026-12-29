# Manufacturing datasets and Hiram file coverage

29 December 2026 · macOS arm64 · Local source after `586687c` · C99 ABI 1.2

**Hiram returned measurements for 1,965 of 2,033 STEP files.** Of those, 1,961 used the new custom-file route and four used the original approved route. The unmeasured files remain in the denominator. See the [per-file manifest](../../benchmarks/results/custom-files.csv) for the upstream path, byte count, SHA-256, profile, operation state, code and verifier verdict.

## What was checked

| Collection | Inputs | Outcome | What the result establishes |
| --- | ---: | --- | --- |
| [KiCad mechanical packages](https://github.com/KiCad/kicad-packages3D/tree/b8b3cfdfad88ba66f21002b3de51dc6f7d55ba5a) | 2,000 STEP | 1,944 measured, 52 `invalid_geometry`, 4 `analysis_failed` | Component import through the C path client |
| [NIST MBE PMI validation models](https://www.nist.gov/ctl/smart-connected-systems-division/smart-connected-manufacturing-systems-group/mbe-pmi-0) | 33 STEP | 21 measured, 11 `invalid_geometry`, 1 `analysis_failed` | AP203 and AP242 test cases, including the four approved examples |
| [LinuxCNC programs](https://github.com/LinuxCNC/linuxcnc/tree/e919b4a5e6cc5af14d997e98634abbb707ee984a/nc_files) | 30 NGC | 30 completed checks, all with verdict `fail` | Verification against Hiram's single test setup. These programs came without matched setups |
| [3MF Consortium](https://github.com/3MFConsortium/3mf-samples/tree/665e20dc4d7777fd4c9702bca86a2d4028440337) | 12 packages | 12 readable ZIP containers, zero slices | CRC checks and presence of `[Content_Types].xml` only. Includes an intentional `MUSTFAIL` encoding case |

The local set has 2,075 distinct file digests and 227,624,376 input bytes. It favors small mechanical components. KiCad selection took the 2,000 smallest unique STEP blobs in a partial repository tree. LinuxCNC selection used the 30 smallest distinct top-level `nc_files/*.ngc` programs in the listing. The 3MF selection used the 12 smallest distinct packages. NIST selection used all 33 `.stp` entries in the [STEP archive](https://www.nist.gov/system/files/documents/noindex/2024/06/19/NIST-PMI-STEP-Files.zip). Local short names preserve the original bytes.

Use these counts to track regressions on the same inputs. Large assemblies, production machine setups, drawings, arbitrary customer files, PMI semantics and slicer compatibility need separate evidence. An `invalid_geometry` result describes the worker's acceptance policy. It does not establish that the source file violates STEP. The NC examples can use a broader dialect than Hiram supports. No machine received commands or production authorization.

## Run one part

From the workspace root with the [native prerequisites](../../README.md#build-from-source), build without a slicer image. This workflow requires the source changes after v0.0.3-beta.

```sh
HIRAM_ORCA_EMBED_IMAGE=none cargo build --release --frozen -p hiram -p hiram-abi
./target/release/hiram file volume "tmp/manufacturing-corpus/pkg0000.step"
./target/release/hiram file convert "tmp/manufacturing-corpus/pkg0000.step" --to glb --out preview.glb
```

Replace the path with your own trusted STEP file. Choose a fresh output path. Without gateway configuration the CLI starts the necessary worker and saves its history under `~/.hiram/local-files` by default. Use `--key` for explicit recovery. A configured HTTP gateway requires a ready `cam-v2` worker for custom solids. The C client and SDKs read local files and send bytes to that gateway. Review the configured endpoint before sending proprietary files.

Use self-contained closed solids. The STEP bytes and v2 policy share a 64 MiB input limit. Assembly calculations sum occurrences, so overlapping solids can count twice. Mass and center of mass require a density policy. GLB and STL are mesh approximations.

## Reproduce or extend the run

Raw inputs, local receipts' digests and per-case measurements stay in the ignored `tmp/manufacturing-corpus/` directory on the test machine. The tracked CSV and scripts allow a new checkout to reconstruct inputs. Respect the source terms, including the [KiCad library collection license](https://www.kicad.org/libraries/license/), before redistributing data. No endorsement by the dataset creators is implied.

```sh
# Existing local run, entirely offline
python3 -B benchmarks/corpus.py tmp/manufacturing-corpus --results tmp/manufacturing-corpus/evidence.jsonl
python3 -B benchmarks/corpus.py tmp/nist --source NIST --nist-zip tmp/manufacturing-corpus/NIST-PMI-STEP-Files.zip

# New checkout, fetch just NIST first. Omit --source to fetch all four collections.
python3 -B benchmarks/corpus.py tmp/nist --source NIST --fetch
python3 -B benchmarks/custom_files.py tmp/nist --jobs 3 --out tmp/nist-results.jsonl
python3 -B benchmarks/corpus.py tmp/nist --source NIST --results tmp/nist-results.jsonl

# Local directory of your own trusted STEP, STP, NC or NGC files
python3 -B benchmarks/custom_files.py "/path/to/parts" --out tmp/my-results.jsonl
```

[corpus.py](../../benchmarks/corpus.py) verifies file sizes and SHA-256. Only `--fetch` uses the network. It uses curl and pinned Git revisions or a pinned NIST archive digest. It leaves existing files untouched. Retry the same command after a timeout. [custom_files.py](../../benchmarks/custom_files.py) uses a C99 compiler, Python 3, local loopback and isolated disposable worker homes. It reads one directory without recursion and requires a new JSONL output file. It skips 3MF. It never installs or starts a slicer. The results file contains filenames and measurements, so keep private runs local.

The runner treats a handled geometry rejection and a negative NC verdict as observed outcomes. Unexpected errors fail the run. The comparison checks for every expected filename, digest, profile, state, code and verdict, including changed rejections. Investigate differences before updating a baseline. Repeated runs may have different job identifiers, receipt digests and timings.

## Evidence and limitations

1. The [C99 program](../../sdk/c/step.c) submitted each STEP path. The Python SDK checked the operation input digest and retrieved the receipt by digest for each of the 2,063 terminal jobs. It checked the job ID, fetched the measurement role for successful STEP cases, checked its digest against the projection and required exact agreement on input SHA-256, area and volume. The 30 NC programs used the Python SDK and the [test context](../../workers/cam/tests/fixtures/context.json).
2. An earlier 1,463-case run found 297 differences in the last digits of JSON measurements. Enabling `serde_json/float_roundtrip` and [testing the decoded values](../../crates/gateway/tests/integration.rs) fixed those differences. All 1,965 measured files agreed in the final run. This checks transport fidelity. It cannot detect a shared geometry error.
3. For an independent numerical check, the C path API measured a 17 × 23 × 9 mm box, a cylinder with radius 7 mm and height 34 mm, and a sphere with radius 12 mm. Volume, area, mass at 0.001 g/mm³ and center coordinates agreed with analytical values using `rel_tol=1e-9` and `abs_tol=1e-8`. GLB and STL export completed for all three. Binary STL lengths matched the triangle counts. A truncated STEP failed. The analytical controls provide no bound on arbitrary curved geometry or mesh fidelity.
4. The selected workspace tests passed (227 tests excluding the Orca worker package, then 61 CAM tests without default features). The live test ran the otherwise ignored gateway replay and checked Rust, Python, Go and TypeScript. [G13](../../benchmarks/parity_g13.py) remains open with 16 passed, zero failed and six open checks covering production UDS v2, three other host targets, the Wasmtime host and live slicing.

The second full run used a CLI build that also rejects named pipes without blocking. All 2,063 outcomes and every measured volume and area matched the first full run. The cached ZIP replay independently reproduced all 33 NIST outcomes. A separate network re-download timed out at 90 seconds per attempt. The fetcher now allows 300 seconds for the archive and accepts `--nist-zip` for offline use.

| Local build used for the corpus | SHA-256 |
| --- | --- |
| `hiram` first run | `21f6a606524f57e9004ff169f476a5ab297664a57afdb5c5510f87b362e0f293` |
| `hiram` second run | `b7cb70dc14ef361b26a262fa3b0a26590de8dbc69cfbac6e197a180314e87e56` |
| `libhiram_client.a` | `dc54d62758b5d0344431e7d431e779de6caefd59141c4616019b4ab898271954` |

## Paired manufacturing data for further validation

| Source | Data and intended test | Access checked |
| --- | --- | --- |
| [TU Graz and Materials Center Leoben, TUGMCL_BasicMilling 0.1.0](https://doi.org/10.5281/zenodo.7753181) | Face, end, plunge and slot milling. The archive index lists five STEP files, 82 MPF programs (37 postprocessor outputs and 45 after machine checks), CAM strategy folders and 90 HDF5 files. The authors describe 500 Hz measurements. Compare programs within each operation and link recorded machine signals by run ID. | Read the Zenodo record, ZIP directory and [license](https://zenodo.org/api/records/7753181/files/License.txt/content). CC BY-NC-SA 4.0. No payloads processed. Keep commercial evaluation separate pending rights review. |
| [NIST Smart Manufacturing Systems technical data packages](https://catalog.data.gov/dataset/technical-data-packages-tdps-from-the-smart-manufacturing-systems-sms-test-bed) | Link design and manufacturing files to MTConnect observations and part identifiers. | Catalog verified. The listed `smstestbed.nist.gov` download host did not resolve here. |
| [NIST AM Bench](https://www.nist.gov/ambench/direct-am-bench-data-links-and-referencing-guidance) | Independent additive manufacturing measurements and challenge answers. Select a process-matched benchmark, units and uncertainty before comparing predictions. | Data catalog reviewed. Powder-bed results cannot validate an FDM slicer. |
| [ABC CAD dataset](https://deep-geometry.github.io/abc-dataset/) | Broader boundary representations and meshes for a stratified geometry import benchmark. | Index reviewed. Original creators retain rights. Review download terms before use. |

## Next acceptance tasks

- [ ] Reproduce `analysis_failed` on `nist20`, `pkg0258`, `pkg0259`, `pkg1349` and `pkg1725`. Record the failing importer stage and add one minimal regression case per cause.
- [ ] Classify the 63 geometry rejections by closed-solid, unit and topology checks. Compare a sample against a second reader. Preserve rejection of invalid solids.
- [ ] Add larger assemblies, more CAD exporters and independently dimensioned reference parts. Report error by units and shape family alongside import counts.
- [ ] Obtain a rights-cleared paired CAM job with stock, fixtures, offsets, tools and a reference trace. Require a known-good baseline and a deliberately mismatched setup with a reproducible witness.
- [ ] Check the 3MF conformance expectations separately from supervised slicing. Retain the intentional failure as a negative control.
