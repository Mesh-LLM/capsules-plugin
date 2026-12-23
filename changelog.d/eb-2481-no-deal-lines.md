### Added

- `capsules deal-receipts --unsealed` writes a `no_deal` line, with why where the records show it (`served`, `no_invoice`, `paid`, `missed`), for each exchange with no sealed deal, and a `refused` line for a deal it gives no receipt for. Without the flag the output is as before. `scripts/settlement-report.sh --with-receipts` passes it when its readers take those lines, and takes `--accept-refused-receipt` (action-state-group/actionstate#2481).
