### Changed

- **A plain `record` answer is the record's `capsule_id` preimage (actionstate#131).** The evidence interoperability profile's own inclusion check now passes on it, so no case of its conformance vectors fails on this. The producer's signature goes beside the envelope as `producer_envelope`, and a requester reports `producer_signature` as `verified`, `unresolved` or `missing`, refusing one that does not verify. Requesters on v0.1.5 and v0.1.28 accept the new form.
