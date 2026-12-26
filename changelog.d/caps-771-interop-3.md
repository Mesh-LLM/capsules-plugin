### Fixed

- A settlement report that does not pass its check under a capsulectl older than
  v0.1.27 is refused naming that version, not called changed: an older capsulectl
  reads a file from a newer log as altered. `scripts/settlement-report.sh` says
  the same when a step fails (#771).
