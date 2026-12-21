### Fixed

- **A split exchange whose main record fails to sign leaves none of its stage or main records behind (Mesh-LLM/capsules-plugin#697).** The stage-exchange records and the main record are now sealed and signed in memory first and appended together, so a signing failure no longer leaves stage records on the ledger that no exchange cites (a new nonce's subject-root record, written before them, may stay).
