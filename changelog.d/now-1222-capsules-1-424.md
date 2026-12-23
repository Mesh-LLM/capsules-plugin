### Changed

- **Money reads in the recorded unit first (#424).** The page and `capsules` in a terminal write `3,100 msat · 3.1 sats`; on the page the sats are grey.
- **Check results and times read the same everywhere (#424).** A check reads passed only when this page redid it itself; one this node only reported says "reported, not checked here", with the mark ○ for anything not checked. The "Witnessed" chip is capitalized, and the sealed and log-repair times are in your own time zone, with the zone named.
