### Changed

- **The Evidence page no longer clips a record id at 393 px, no longer flips its header line when the rows load, and its loading bars show (Mesh-LLM/capsules-plugin#551).** Each full record id in a record card's Checks box wraps inside the card; until the rows say which side this node is on, the header line names neither side (it read as buying, then changed to selling); the loading bars use a stronger fill. The "Plugin page mounted" text at the end of the page is mesh-llm's own screen-reader announcement and is unchanged.

- **Two documented limits (Mesh-LLM/capsules-plugin#510, #516).** `docs/SHARING-POLICY.md` describes how an `adjudicate` request with non-integer numbers is signed (`requester_auth_floats`); `INSTALL.md` says a restart drops pending receipt audits without an `unverified` record.
