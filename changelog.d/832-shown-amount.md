### Fixed

- `capsules show` states the amount invoiced when a deal was agreed only where it matches a record this node signed. Otherwise it says it is not shown yet (no signed report), or warns first that the unsigned file does not match the signed record, or that the record cannot be checked and why. `--json` always carries `invoiced_when_deal_agreed_check` (#832).
- A paid row's agreed amount is read only from a deal record whose signature checks (#832).
