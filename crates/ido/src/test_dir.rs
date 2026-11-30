//! A scratch directory for one test call.

#![allow(clippy::unwrap_used)]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

/// A fresh directory under the workspace's `target/test-tmp` (never `/tmp`)
/// that no other call, test or process shares, removed when dropped. Tests
/// run in parallel, and a fixed name lets one test's `remove_dir_all` pull
/// the directory from under another's read: that was a CI flake.
#[derive(Debug)]
pub(crate) struct TestDir(PathBuf);

impl TestDir {
    /// Creates `target/test-tmp/<name>-<pid>-<n>`.
    pub(crate) fn new(name: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/test-tmp")
            .join(format!("{name}-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    /// The directory, owned.
    pub(crate) fn path_buf(&self) -> PathBuf {
        self.0.clone()
    }
}

impl std::ops::Deref for TestDir {
    type Target = Path;

    fn deref(&self) -> &Path {
        &self.0
    }
}

impl AsRef<Path> for TestDir {
    fn as_ref(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn every_call_gets_its_own_directory_and_drop_removes_it() {
    let one = TestDir::new("test-dir");
    let two = TestDir::new("test-dir");
    assert_ne!(one.path_buf(), two.path_buf());
    let kept = one.path_buf();
    assert!(kept.is_dir());
    drop(one);
    assert!(!kept.exists());
    assert!(format!("{two:?}").contains("test-dir"));
    assert_eq!(AsRef::<Path>::as_ref(&two), two.path_buf());
}
