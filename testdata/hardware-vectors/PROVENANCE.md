# Provenance

Copied byte-for-byte from `docs/plans/2026-12-02-hardware-fingerprint/vectors/` of the tamga-sdk
workspace on 2026-12-02, after the owner-side freeze (`FROZEN`: scheme `tamga-hw-v1`, M0-2
independent review round 2).

- `MANIFEST.sha256` sha256: `f6796fb15f20ce90a210c60dac6cd85beb766f8637addca58ed27b48859423dd`
  (the value recorded in `FROZEN`).
- Verify the copy: `cd testdata/hardware-vectors && shasum -a 256 -c MANIFEST.sha256`
  (every listed file must report OK; `FROZEN` and this file are not in the manifest).
- The vectors were produced by `generate/` (standard-library Python, no SDK code), never by this SDK.
  Do not edit or regenerate them here; a change needs a new scheme string and the owner.
