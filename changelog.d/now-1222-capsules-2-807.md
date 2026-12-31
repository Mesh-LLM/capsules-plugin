### Changed

- The ledger is kept on checkpointed-local-log 0.14.1 and names its leaf format, `cll-02`, where proofs are checked. Records, checkpoints and proofs already stored are unchanged, byte for byte. 0.13 stays in the binary to answer `evidence-interop/0` and `/1` (#807).
- The deal record crate is pinned to `actionstate-deal` 0.44.0, the same code as 0.0.1, which is yanked on crates.io: a build without the lock file resolves again. No behaviour change.
