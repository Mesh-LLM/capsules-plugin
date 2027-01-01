### Changed

- Receipts are drawn by capsule-viewer 0.52.2. On a Mesh deal receipt:
  - "Amount billed" now reads "Amount charged", and the figure once called "Amount agreed" reads "First invoice, known when the deal was sealed".
  - The time the deal closed is written in UTC, no longer in the reader's own time zone.
  - The payer's receipt names the node id that charged, where the payer's final accounting names one, and says when the charge is more than the first invoice.
  - Where the receipt carries them, it also says that the other side's record was confirmed, and that the payer's node's amount check failed.
