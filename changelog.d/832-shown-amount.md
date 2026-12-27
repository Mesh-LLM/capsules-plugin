### Fixed

- `capsules show` states the amount invoiced when a deal was agreed only where the deal's signed records hold it. Where they do not (a changed journal, or no report sealed yet) it says the amount is not shown, and `--json` leaves `invoiced_when_deal_agreed` out (#832).
