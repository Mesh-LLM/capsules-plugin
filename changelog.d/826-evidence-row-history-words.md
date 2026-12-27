### Fixed

- A paid row's Technical details label the request id "request", not "payment", and the latest billed token counts are shown once, on the latest "Billed tokens" entry (#826).
- The saved History page no longer says the witness registers each checkpoint shortly after it is taken; it says it may not have registered it yet (#826).
- A report's amounts are written in one unit: millisatoshi whenever any amount of the exchange is not a whole satoshi.
- `capsules show` and `capsules receipt` accept a local alias copied with its "local alias" label (#826).
- The Evidence page shows this node's signing key, as the saved History page names it (actionstate#2392).
- **The deposit sentence says only what signed records hold (#826).** A paid row now reads "Billed N msat of the M msat agreed. This record does not say how much was paid, or what happens to any amount not billed.", and says the terms mark the payment as not refundable only where they do. It no longer says the seller keeps the unused part (#828).
- "Two signed records, one per side" is said only of requests to or from another node, and the "other side's record" count leaves out requests this node alone served (#826).
