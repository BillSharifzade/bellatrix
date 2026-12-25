//! What this host can do, for `bellatrix doctor` and for tests that need to
//! skip when user namespaces are not available.

use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde::Serialize;

use crate::sandbox::INTERNAL_ARG;
use crate::{cgroup, sys};

/// Result of probing the host.
#[derive(Debug, Clone, Serialize)]
pub struct Capabilities {
    /// Kernel release string.
    pub kernel: String,
    /// `Ok` if a process can create all the namespaces a sandbox needs;
    /// otherwise the reason.
    pub namespaces: Result<(), String>,
    /// Landlock ABI version, if the kernel has Landlock.
    pub landlock_abi: Option<u32>,
    /// A writable cgroup with the memory and pids controllers, or why there is none.
    pub cgroup: Result<PathBuf, String>,
}

/// Tries to create every namespace in a throwaway process.
fn check_namespaces(helper: &Path) -> Result<(), String> {
    let out = Command::new(helper)
        .arg0("bellatrix-check")
        .arg(INTERNAL_ARG)
        .arg("userns-check")
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| format!("cannot start a check process: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        let msg = String::from_utf8_lossy(&out.stderr);
        Err(msg.trim().chars().take(300).collect())
    }
}

/// Used by the internal `userns-check` mode.
pub(crate) fn namespace_check_main() -> i32 {
    use nix::sched::{CloneFlags, unshare};
    let flags = CloneFlags::CLONE_NEWUSER
        | CloneFlags::CLONE_NEWNS
        | CloneFlags::CLONE_NEWPID
        | CloneFlags::CLONE_NEWNET
        | CloneFlags::CLONE_NEWIPC
        | CloneFlags::CLONE_NEWUTS;
    match unshare(flags) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("unshare failed: {e} (unprivileged user namespaces are probably disabled)");
            1
        }
    }
}

/// Probes the host, using the running binary as the check process.
pub fn detect() -> Capabilities {
    detect_with(Path::new("/proc/self/exe"))
}

/// Probes the host, starting `helper` (a bellatrix binary) for the namespace
/// check. Programs whose own `main` is not bellatrix pass the path of one.
pub fn detect_with(helper: &Path) -> Capabilities {
    Capabilities {
        kernel: std::fs::read_to_string("/proc/sys/kernel/osrelease")
            .map(|s| s.trim().to_string())
            .unwrap_or_default(),
        namespaces: check_namespaces(helper),
        landlock_abi: sys::landlock_abi(),
        cgroup: cgroup::find_parent(),
    }
}

/// `Ok` if sandboxes can run here, else the reason. Tests call this to decide
/// whether to skip.
pub fn namespaces_available(helper: &Path) -> Result<(), String> {
    check_namespaces(helper)
}
