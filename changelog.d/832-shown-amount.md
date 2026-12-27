### Fixed

- `capsules show` states the amount invoiced when a deal was agreed only from records this node signed. Otherwise it says why: not shown yet (no signed report), the unsigned file does not match the signed record, or the signed record cannot be checked; `--json` carries the last two as `invoiced_when_deal_agreed_warning` (#832).
- A paid row's agreed amount is read only from a deal record whose signature checks (#832).
