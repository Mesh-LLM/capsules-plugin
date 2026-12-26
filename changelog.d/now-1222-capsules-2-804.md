### Fixed

- The crate's tests remove the folders, keys and sockets they make in the temp
  folder, a failing test's too, and stop the plugin processes they start. CI fails
  on anything they leave (#804). Test code only.
