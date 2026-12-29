### Added

- **A payment that no request is known for is shown and counted (Mesh-LLM/ln-payments-plugin#71).** The Requests tab lists its amount, seller and time, and "Paid today", "Paid this week" and `capsules summary` count it once. No request is guessed for it. It needs a pay-lightning that sends `unmatched_payment`.
