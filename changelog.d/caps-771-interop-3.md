### Added

- A plain `record` ask goes out under `evidence-interop/3` first and, when the
  peer does not answer it, under `/1` and `/0` as before. An ask this node
  records is tried once unrecorded, so an older peer's refusal of `/3` is never
  in the record. The answer, its witness receipts and a refusal are checked
  under `/3`'s rules. This node still answers `/0` and `/1` only, and says so in a
  `/3` refusal; the one derived ask it sends under `/3` is for a history card (#771, #802).

### Fixed

- A settlement report that does not pass its check under a capsulectl older than
  v0.1.27 is refused naming that version, not called changed: an older capsulectl
  reads a file from a newer log as altered. `scripts/settlement-report.sh` says
  the same when a step fails (#771).

### Changed

- The Evidence page and saved receipts use capsule-viewer 0.47.0, with
  agent-action-capsule 0.24.0 and cll 0.12.0, which read bundles from a newer
  log (#771). A browser with no
  WebCrypto ML-DSA, Safari for one, now checks ML-DSA record signatures with the
  library's JavaScript verifier instead of reporting them as not checked.
