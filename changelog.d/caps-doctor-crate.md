- **Changed: `doctor` takes its checks from evidencebook** (`capsule-evidence-store`), with this node's own
  rows and wording kept (actionstate#192). One behaviour change: the probe accepts an artifact anchored at the
  latest checkpoint or a later one, no longer at any older one.
