### Fixed

- **The crate's tests compile again on main.** The two-node deal test opened the deal crate's journal and books on the plugin's shelf; since the move to `capsule-evidence-store` 0.0.6 that is another type than the one `actionstate-deal` 0.0.1 takes. The test now opens a shelf of the deal crate's line beside the plugin's (a test-only dependency). No shipped code changes.
