# Distribution status

The repository contains the imported worker source, Hiram changes and examples.
No project license has been selected yet. Keep public binary releases, image
publication and bundled engine redistribution on hold pending maintainer review.

- Keep the [3MF Consortium](workers/orca/examples/licenses/3mf-consortium.txt)
  and [Gleinkaa](workers/orca/examples/licenses/gleinkaa.txt) notices with the
  examples. The worker embeds both texts.
- The normal build contains no OrcaSlicer image. Local installation uses a
  separately supplied or downloaded 2.5.3 release. Review the upstream license,
  corresponding source, preset and native dependency notices before distributing
  any engine, offline image or container.
- Review the dependency inventory in [Cargo.lock](Cargo.lock) and the native
  libraries linked on each target. Include applicable license texts and a build
  manifest with any release. Keep signing keys outside the checkout.
- The CAM contract contains no OCCT, commercial feature recognition, CamCraft
  or post code. Review those components separately before enabling them.
