### Fixed

- **Witness receipts signed with COSE alg -19 count again (#827).** The hosted witness moved from -8 to
  -19 on December 17, and every receipt since was stored but not counted. Both now verify, so one history
  holds and counts both.
- **The witness read-back is signed with the log's checkpoint key (#827).** A witness answers the
  checkpoint record only to such a read; the unsigned read was reported as "answered, but not as a
  witness", which also hid why receipts did not check. A refused read now says so.
