### Fixed

- **`capsules summary` and the Requests tab say which payments they count (Mesh-LLM/capsules-plugin#796).** They total the payments the host reported (received money on no recorded request included), not the wallet's own figure: a payment the host never reports is missing from them.
