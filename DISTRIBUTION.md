# Licensing and release checks

Hiram's own code, including the imported worker, is available under the
[GNU Affero General Public License version 3 only](LICENSE) (AGPL-3.0-only).
Commercial use is welcome. No purchase or upstream contribution is required.
When you modify the software and users interact with your modified version
remotely over a network, offer those users the corresponding source for
that version at no charge. See [AGPL sections 4–6 and 13](https://opensource.org/license/agpl-3.0)
for distribution and network obligations.

Contribute code you have the right to offer under the project license.
Identify imported files, their sources and their terms in your pull request.
This repository makes no separate proprietary license grant.

## What goes in a build

- The standard beta links the CLI and both worker adapters into one executable.
  The engines are provisioned separately. Keep both
  [example notices](workers/orca/examples/licenses/) with the models.
  The native preview includes those notices, the project license and the
  [locked Rust dependency notices](THIRD_PARTY_NOTICES.txt). Update the
  notices with [Cargo.lock](Cargo.lock). Review target-specific system
  libraries, Rust runtime and Go notices for each distribution.
- The installer can provision [OrcaSlicer 2.5.3](https://github.com/OrcaSlicer/OrcaSlicer/blob/v2.5.3/README.md#license)
  separately. It runs as a subprocess. Its [license](https://github.com/OrcaSlicer/OrcaSlicer/blob/v2.5.3/LICENSE.txt),
  optional components, presets and assets retain their own terms. Keep the
  offline build and engine container local pending a redistribution review.
  Do not bundle proprietary networking plugins.
- The [CAM examples](workers/cam/examples/README.md) preserve the original
  NIST STEP files under [NIST's published terms](https://www.nist.gov/ctl/smart-connected-systems-division/smart-connected-manufacturing-systems-group/mbe-pmi-0).
  Hiram's CAM demo embeds the unmodified NIST FTC 09 plate. On Apple
  silicon, `hiram cam install` downloads a [standalone CPython build](https://github.com/astral-sh/python-build-standalone/releases/tag/20261110)
  and two wheels into a private installation. The [archive URLs and hashes](workers/cam/src/assets.rs)
  pin all three downloads. Users can also supply their own environment with the
  [OCP bindings](https://pypi.org/project/cadquery-ocp-novtk/8.0.1.2.0/)
  (Apache-2.0) and their native dependencies. The tested wheel uses
  [Open CASCADE Technology 8.0.1](https://github.com/Open-Cascade-SAS/OCCT/tree/V8_0_1),
  copyright © OPEN CASCADE SAS, under LGPL-2.1-only with the OCCT exception
  1.0. Keep the wheel's license files, build manifest, corresponding source
  information and third-party notices together if redistributing it.
- No commercial feature SDK, post or programming engine is included.
  Review [OCCT and its LGPL exception](https://github.com/Open-Cascade-SAS/OCCT#license),
  [Analysis Situs core](https://analysissitus.org/license.html) and the
  [commercial recognition features](https://www.analysissitus.org/features/features_recognize-cnc-milling-features.html)
  separately. Check [CamCraft's license](https://github.com/NeoTech/Camcraft/blob/main/LICENSE),
  [notices](https://github.com/NeoTech/Camcraft/blob/main/NOTICE), assets
  and each post at the revision selected for programming.

## Before publishing binaries

Pair every binary with the complete corresponding source, including exact
build and installation scripts. Verify signatures and checksums on a clean
host. Review the native dependency inventory, upstream source obligations
and any extra terms for bundled files. Keep private keys, journals and
engine downloads outside the source archive. The Apple silicon beta uses an ad hoc
signature. It has no Developer ID signature or Apple notarization.

Keep builds made with `HIRAM_ORCA_EMBED_IMAGE` or `HIRAM_CAM_EMBED_DIR`
private pending redistribution review. Publishing those builds requires
checking all native libraries, presets, plugins and source obligations.
The release package excludes these archives.
