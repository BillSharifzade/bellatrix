//! What this host can do, for `bellatrix doctor` and for tests that need to
//! skip when user namespaces are not available.

use std::os::unix::process::CommandExt;
use std::path::PathBuf;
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
    /// A delegated cgroup parent, or why there is none.
    pub cgroup: Result<PathBuf, String>,
    /// Whether the kernel accepts 32-bit `int 0x80` entry (the siege tests
    /// that the filter stops it).
    pub ia32_emulation: bool,
}

/// Tries to create every namespace in a throwaway process.
fn check_namespaces() -> Result<(), String> {
    let out = Command::new("/proc/self/exe")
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

/// Probes the host.
pub fn detect() -> Capabilities {
    Capabilities {
        kernel: std::fs::read_to_string("/proc/sys/kernel/osrelease")
            .map(|s| s.trim().to_string())
            .unwrap_or_default(),
        namespaces: check_namespaces(),
        landlock_abi: sys::landlock_abi(),
        cgroup: cgroup::find_parent(),
        ia32_emulation: std::fs::read_to_string("/proc/sys/abi/vsyscall32").is_ok()
            || std::path::Path::new("/proc/sys/abi").exists(),
    }
}

/// True if sandboxes can run here. Tests call this to decide whether to skip.
pub fn namespaces_available() -> Result<(), String> {
    check_namespaces()
}
