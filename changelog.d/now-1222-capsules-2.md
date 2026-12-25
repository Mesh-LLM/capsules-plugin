### Changed

- A claim in the saved Evidence Result is graded `witnessed` when every record it cites is under this node's latest checkpoint and a witness receipt over that checkpoint verifies; it names the receipt, and "Save Result proofs" saves it. Otherwise it stays `self-attested` (capsules-plugin#732).
