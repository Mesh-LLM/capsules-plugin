// SPDX-License-Identifier: BSD-3-Clause

//! What an integration test makes outside itself, each removed when dropped,
//! so a failing test leaves nothing behind (capsules-plugin#804). A struct or
//! function that holds a child and its folders declares the folders first as
//! locals, or after the child as fields, so the child is gone before they are.

#![allow(dead_code)]

use std::ops::{Deref, DerefMut};
use std::path::{Path, PathBuf};

/// A folder, or a path inside one, removed with the folder when dropped.
pub struct Scratch {
    path: PathBuf,
    _removed_on_drop: tempfile::TempDir,
}

impl Deref for Scratch {
    type Target = PathBuf;
    fn deref(&self) -> &PathBuf {
        &self.path
    }
}

impl AsRef<Path> for Scratch {
    fn as_ref(&self) -> &Path {
        &self.path
    }
}

impl AsRef<std::ffi::OsStr> for Scratch {
    fn as_ref(&self) -> &std::ffi::OsStr {
        self.path.as_os_str()
    }
}

fn held(dir: tempfile::TempDir, inside: Option<&str>) -> Scratch {
    let path = match inside {
        Some(name) => dir.path().join(name),
        None => dir.path().to_path_buf(),
    };
    Scratch {
        path,
        _removed_on_drop: dir,
    }
}

fn made(prefix: &str) -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix(prefix)
        .tempdir()
        .expect("make a test folder")
}

/// A fresh folder under the temp folder.
pub fn folder(prefix: &str) -> Scratch {
    held(made(prefix), None)
}

/// A path under a fresh folder, where nothing has been made yet: for a socket,
/// or for a folder the plugin is expected to make or not.
pub fn path_in(prefix: &str, name: &str) -> Scratch {
    held(made(prefix), Some(name))
}

/// A folder for a child's `TMPDIR`, short enough that the sockets the plugin
/// makes in it fit `sun_path` (104 bytes on macOS): under the temp folder when
/// that is short, else under `/tmp`.
pub fn short_folder() -> Scratch {
    let temp = std::env::temp_dir();
    if temp.as_os_str().len() <= 32 {
        return folder("c");
    }
    let dir = tempfile::Builder::new()
        .prefix("c")
        .tempdir_in("/tmp")
        .expect("make a short test folder");
    held(dir, None)
}

/// A child process, killed and reaped when dropped: it has exited before
/// anything it wrote to is removed.
pub struct Reaped(pub tokio::process::Child);

impl Deref for Reaped {
    type Target = tokio::process::Child;
    fn deref(&self) -> &tokio::process::Child {
        &self.0
    }
}

impl DerefMut for Reaped {
    fn deref_mut(&mut self) -> &mut tokio::process::Child {
        &mut self.0
    }
}

impl Drop for Reaped {
    fn drop(&mut self) {
        // `start_kill` only signals, so wait for the exit here.
        let _ = self.0.start_kill();
        while let Ok(None) = self.0.try_wait() {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }
}
