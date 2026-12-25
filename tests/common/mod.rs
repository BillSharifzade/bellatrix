//! Helpers shared by the integration tests.
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// The `bellatrix` binary built for these tests.
pub const BIN: &str = env!("CARGO_BIN_EXE_bellatrix");

fn availability() -> &'static Result<(), String> {
    static A: OnceLock<Result<(), String>> = OnceLock::new();
    A.get_or_init(|| bellatrix::capabilities::namespaces_available(Path::new(BIN)))
}

/// True if sandboxes can run on this machine. Otherwise prints a message that
/// shows even when the test passes, and returns false so the test returns
/// early. Set `BELLATRIX_REQUIRE_SANDBOX=1` to turn a skip into a failure.
pub fn sandbox_available(test: &str) -> bool {
    match availability() {
        Ok(()) => true,
        Err(reason) => {
            // Written straight to stderr: the test harness does not capture it.
            let _ = writeln!(
                std::io::stderr(),
                "\nSKIPPED {test}: cannot create user namespaces here ({reason}).\n         This test did not check anything. See docs/TESTING.md."
            );
            assert!(
                std::env::var_os("BELLATRIX_REQUIRE_SANDBOX").is_none(),
                "BELLATRIX_REQUIRE_SANDBOX is set but sandboxes are unavailable: {reason}"
            );
            false
        }
    }
}

/// True if cgroup v2 limits can be used; prints a visible skip otherwise.
pub fn cgroup_available(test: &str) -> bool {
    match bellatrix::cgroup::find_parent() {
        Ok(_) => true,
        Err(reason) => {
            let _ = writeln!(
                std::io::stderr(),
                "\nSKIPPED {test}: no usable cgroup ({reason})."
            );
            false
        }
    }
}

/// A command that exists on this machine, or None.
pub fn tool(name: &str) -> Option<String> {
    ["/usr/bin", "/bin"]
        .iter()
        .map(|d| format!("{d}/{name}"))
        .find(|p| Path::new(p).exists())
}

/// A directory that is removed when it goes out of scope, also when the test
/// fails.
pub struct TempDir(PathBuf);

impl std::ops::Deref for TempDir {
    type Target = Path;
    fn deref(&self) -> &Path {
        &self.0
    }
}

impl AsRef<Path> for TempDir {
    fn as_ref(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn make(parent: &Path, name: &str) -> TempDir {
    let d = parent.join(format!("bellatrix-it-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("create temp dir");
    TempDir(d)
}

/// Like [`temp`], but always below `/tmp`, where the sandbox has a tmpfs of
/// its own that a bind must be mounted on top of.
pub fn temp_in_tmp(name: &str) -> TempDir {
    make(Path::new("/tmp"), name)
}

pub fn temp(name: &str) -> TempDir {
    make(&std::env::temp_dir(), name)
}
/// Runs `body` only if the sandbox is available.
#[macro_export]
macro_rules! sandboxed {
    ($name:expr) => {
        if !common::sandbox_available($name) {
            return;
        }
    };
}
