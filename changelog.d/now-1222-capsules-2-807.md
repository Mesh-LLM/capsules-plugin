### Changed

- The ledger is kept on checkpointed-local-log 0.14.1 and names its leaf format, `cll-02`, where proofs are checked. Records, checkpoints and proofs already stored are unchanged, byte for byte. 0.13 stays in the binary to answer `evidence-interop/0` and `/1` (#807).
