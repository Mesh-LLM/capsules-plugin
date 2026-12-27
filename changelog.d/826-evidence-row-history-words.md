### Fixed

- A paid row's Technical details label the request id "request", not "payment", and the latest billed token counts are shown once, on the latest "Billed tokens" entry (#826).
- The saved History page no longer says the witness registers each checkpoint shortly after it is taken; it says it may not have registered it yet (#826).
- A report's amounts are written in one unit: millisatoshi whenever any amount of the exchange is not a whole satoshi.
- `capsules show` and `capsules receipt` accept a local alias copied with its "local alias" label (#826).
- The Evidence page shows this node's signing key, as the saved History page names it (actionstate#2392).
