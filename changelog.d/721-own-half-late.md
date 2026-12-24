### Fixed

- **A pushed half is no longer cited without this node's own half when looking for it was slow (#786).** The look could be given up after 2 s and was never made again, although the own half was in the ledger. A look still running is now awaited up to 3 s, one more is made while the citing record is sealed, and the log says why a half is left untied. An own half sealed after the citing record is still not named.
