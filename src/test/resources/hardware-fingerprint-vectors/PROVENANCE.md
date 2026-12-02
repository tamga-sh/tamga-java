# Provenance of these vectors

- **Copied from:** `docs/plans/2026-12-02-hardware-fingerprint/vectors/` in the tamga-sdk workspace
  (the cross-SDK plan folder), byte for byte, on 2026-12-02. Do not edit anything here by hand and
  do not regenerate it from this repo.
- **Scheme:** `tamga-hw-v1` (frozen 2026-12-02; review: M0-2 independent review, round 2,
  FREEZE-READY). A change to a vector or to the contract rules bumps the scheme string and needs the
  plan owner.
- **Manifest hash** (`sha256` of `MANIFEST.sha256`, copied from `FROZEN`):
  `f6796fb15f20ce90a210c60dac6cd85beb766f8637addca58ed27b48859423dd`
- **Verify a copy:** `cd src/test/resources/hardware-fingerprint-vectors && shasum -a 256 -c MANIFEST.sha256`.
  `VectorManifestTest` does the same on every build, and checks that `FROZEN` names this manifest
  hash, so a drifted copy fails the suite.
- **Added here:** only this file. `FROZEN` and `MANIFEST.sha256` are copies of the plan folder's.
- The vectors were produced by an independent script (`generate/`, standard library only, no SDK
  code). Tests iterate the files and never name a case inline.
