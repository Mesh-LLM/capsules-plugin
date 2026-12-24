### Fixed

- **A ledger line with a `signature` and no `key_id`, or the reverse, is now logged** when a plain `record` answer is built (actionstate#131). Half a producer envelope is not sent, and before this it was dropped without a word.
