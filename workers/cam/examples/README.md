# NIST STEP examples

These four unmodified files come from the National Institute of Standards
and Technology (NIST) [MBE PMI Validation and Conformance Testing project](https://www.nist.gov/ctl/smart-connected-systems-division/smart-connected-manufacturing-systems-group/mbe-pmi-0).
NIST permits unrestricted use of these models. Their inclusion here implies
no endorsement. They are public engineering test cases. NIST cautions that
exported files can contain errors.

| STEP model | Format | Input units | Solid faces | Triangles | Why include it |
| --- | --- | --- | ---: | ---: | --- |
| [CTC 02](fixtures/nist_ctc_02_asme1_rc.stp) | AP203 | mm | 663 | 62,056 | Dense curved geometry and a separate non-solid face. Check solid-only measurements. |
| [CTC 03](fixtures/nist_ctc_03_asme1_ap242-e2.stp) | AP242 ed. 2 | mm | 120 | 3,760 | Carries product and manufacturing information (PMI). Verify geometry without claiming to interpret annotations. |
| [FTC 07](fixtures/nist_ftc_07_asme1_rd.stp) | AP203 | inch | 269 | 12,726 | Box component with internal surfaces. Check volume after inch conversion. |
| [FTC 09](fixtures/nist_ftc_09_asme1_rd.stp) | AP203 | inch | 158 | 6,628 | Plate component. Check adjacency and the mapping from mesh triangles to faces. |

The counts are Hiram regression measurements with OCCT 8.0.1. They depend on
the importer and meshing tolerances. No NIST certification or inspection
tolerance is implied.

## Reproduce the inputs

Download the [NIST STEP ZIP](https://www.nist.gov/system/files/documents/noindex/2024/06/19/NIST-PMI-STEP-Files.zip).
The archive SHA-256 is
`8fa78429e6d8d9b0d7681d223b6aa9ec98c3772185c55b1a0e3679b21c181911`.
Under `NIST-PMI-STEP-Files/`, take CTC 03 from the top level and the other
three from `AP203 geometry only/`. Preserve the filenames and line endings.
Check the committed bytes from the workspace root.

```sh
(cd workers/cam/examples/fixtures && shasum -a 256 -c SHA256SUMS)
```

The worker embeds [the digest list](fixtures/SHA256SUMS) and the original
FTC 09 plate for `hiram cam demo`. The
[benchmark](../../../benchmarks/README.md) uploads the corresponding STEP
bytes and checks the returned units, volume, face count and mesh coverage.
The files under [spec/v1](../spec/v1/) are synthetic wire examples.
