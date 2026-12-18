### Changed

- **A stapled history card in a received deal half is checked through `evidencebook-deal` (Mesh-LLM/capsules-plugin#575).** The receiver calls `standard_history_check::check_staple`, so a `standard_history/1` card with a malformed value is refused, as the Goose node's check does; the `evidencebook-deal` pin moves to evidencebook 3590761f.

- **A refusal for a record the responder may never serve reads not-checked, not a mismatch (Mesh-LLM/capsules-plugin#607, action-state-group/capsule-evidence#836).** `policy_check` sets `may_be_unservable` on the proof of a held record that is a request-answered, disclosure or policy record or cites a target this node does not hold; an honest `no_such_subject` for it no longer raises a false `policy_mismatch`. A carriage that did not authenticate the asker still never yields a mismatch.
