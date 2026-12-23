### Fixed

- **No ask is sent or closed over a ledger that cannot be read whole (Mesh-LLM/capsules-plugin#762).** A lost or unreadable entry or record, a line that is no record, or a ledger without the record this node sealed last refuses the request, the reply or the absence with the reason. Before, the unread part was treated as empty.
