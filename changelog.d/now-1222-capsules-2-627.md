### Fixed

- `R-model-stated` reads `not_evaluable`, not `not_met`, when a served half states only a weights digest and the session names its model by an alias or `hf:` id, which a digest cannot be compared with (capsules-plugin#794).
