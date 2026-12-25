//! Bellatrix: a rootless Linux sandbox for untrusted programs.
//!
//! A run combines user, mount, PID, network, IPC and UTS namespaces, a minimal
//! root, Landlock, a seccomp allowlist, dropped capabilities, resource limits
//! and a wall-clock timeout. See [`Sandbox`] to run a command and
//! [`siege`] for the escape-attempt suite.

#![deny(unsafe_code)]

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
compile_error!("bellatrix supports Linux on x86_64 only");

pub mod bench;
pub mod capabilities;
pub mod cgroup;
pub mod error;
pub mod explain;
mod init;
pub mod landlock;
pub mod layer;
pub mod policy;
mod proto;
pub mod report;
pub mod rootfs;
mod sandbox;
pub mod seccomp;
pub mod siege;
#[allow(unsafe_code)]
pub mod sys;
#[cfg(test)]
#[allow(clippy::expect_used)]
mod testutil;

pub use error::{Error, SetupError};
pub use layer::{Layer, LayerState};
pub use policy::Policy;
pub use report::Report;
pub use sandbox::{INTERNAL_ARG, Outcome, Output, Sandbox};

/// Handles the helper mode of a bellatrix process.
///
/// A program that embeds bellatrix and does not point [`Sandbox::helper`] at a
/// `bellatrix` binary must call this first thing in `main`. It does nothing in
/// a normal start. When the process was started as the sandbox helper it runs
/// the helper and exits.
pub fn dispatch() {
    let mut args = std::env::args_os();
    if args.nth(1).is_some_and(|a| a == INTERNAL_ARG) {
        match args.next().as_deref().and_then(std::ffi::OsStr::to_str) {
            Some("init") => std::process::exit(init::run()),
            Some("userns-check") => std::process::exit(capabilities::namespace_check_main()),
            Some(mode @ ("bench-syscalls" | "bench-cpu")) => {
                std::process::exit(bench::work_main(mode))
            }
            _ => {}
        }
    }
}
