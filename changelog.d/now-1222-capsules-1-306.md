### Fixed

- **A checkpoint of the same size as the one before it is read (Mesh-LLM/capsules-plugin#306).** A log with nothing new can meet its cadence with a checkpoint of the same size and root (CLL draft-02 check 7). The ledger index, the `checkpoints`, `history_card/1` and checkpoint-range readers and the History page now accept one; a shrinking log, or the same size with another root, is still refused. The doctor's witness finding now goes by the checkpoint itself, not its size, so an unwitnessed one is not read as witnessed.
- **Not yet:** building such a list, and reading a `history_card/2` that holds one in the node's own checker, wait on [capsule-evidence#1111](https://github.com/action-state-group/capsule-evidence/issues/1111).
