### Fixed

- A plugin start waits up to 5 s for another process to let go of the data directory before it
  refuses, so a plugin the host restarts after a timeout is less likely to end up disabled while
  the old process is still exiting (#820).
- INSTALL.md begins with the install steps: its "What's new" sections, which ended at 0.1.10, are
  replaced by a link to CHANGELOG.md.
