//! cgroup v2 limits, used when the user's cgroup subtree is delegated.
//!
//! A sandbox needs a cgroup it may create and move processes into, with the
//! `memory` and `pids` controllers enabled for children. Under systemd that
//! is the user's `app.slice` or `user@UID.service`. When no such cgroup
//! exists the caller falls back to rlimits and says so in the report.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

const ROOT: &str = "/sys/fs/cgroup";
static COUNTER: AtomicU32 = AtomicU32::new(0);

/// Counters the kernel keeps about a cgroup.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Events {
    /// Processes killed by the out-of-memory killer.
    pub oom_kills: u64,
    /// Times a fork or clone was refused because `pids.max` was reached.
    pub pids_max_hits: u64,
}

/// A cgroup created for one run.
#[derive(Debug)]
pub struct Cgroup {
    path: PathBuf,
}

/// Finds a cgroup the caller may create children in, with `memory` and
/// `pids` available. Returns the reason when there is none.
pub fn find_parent() -> Result<PathBuf, String> {
    let own = fs::read_to_string("/proc/self/cgroup").map_err(|e| format!("/proc/self/cgroup: {e}"))?;
    let rel = own
        .lines()
        .find_map(|l| l.strip_prefix("0::"))
        .ok_or("cgroup v2 is not in use")?
        .trim();
    let mut dir = PathBuf::from(ROOT).join(rel.trim_start_matches('/'));
    if !Path::new(ROOT).join("cgroup.controllers").exists() {
        return Err("cgroup v2 is not mounted".to_string());
    }
    // Try the parent first: our own cgroup holds processes, which forbids
    // enabling controllers for its children.
    while dir.pop() {
        if !dir.starts_with(ROOT) || dir == Path::new(ROOT) {
            break;
        }
        let writable = nix::unistd::access(&dir, nix::unistd::AccessFlags::W_OK).is_ok();
        let controllers = fs::read_to_string(dir.join("cgroup.subtree_control")).unwrap_or_default();
        let has = |c: &str| controllers.split_whitespace().any(|w| w == c);
        if writable && has("memory") && has("pids") {
            return Ok(dir);
        }
    }
    Err("no delegated cgroup with memory and pids controllers (is the session managed by systemd?)"
        .to_string())
}

fn write(path: &Path, value: &str) -> io::Result<()> {
    fs::write(path, value)
}

impl Cgroup {
    /// Creates `bellatrix-<pid>-<n>` under `parent`.
    pub fn create(parent: &Path) -> io::Result<Cgroup> {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = parent.join(format!("bellatrix-{}-{n}", std::process::id()));
        fs::create_dir(&path)?;
        Ok(Cgroup { path })
    }

    /// The directory of this cgroup.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Sets `memory.max` (and forbids swap, so the limit means what it says).
    pub fn set_memory(&self, bytes: u64) -> io::Result<()> {
        write(&self.path.join("memory.max"), &bytes.to_string())?;
        // Best effort: older kernels lack these files.
        let _ = write(&self.path.join("memory.swap.max"), "0");
        let _ = write(&self.path.join("memory.oom.group"), "1");
        Ok(())
    }

    /// Sets `pids.max`.
    pub fn set_pids(&self, max: u32) -> io::Result<()> {
        write(&self.path.join("pids.max"), &max.to_string())
    }

    /// Peak memory use in bytes, if the kernel records it (Linux 5.19+).
    pub fn peak_memory(&self) -> Option<u64> {
        fs::read_to_string(self.path.join("memory.peak")).ok()?.trim().parse().ok()
    }

    /// Reads the event counters.
    pub fn events(&self) -> Events {
        let get = |file: &str, key: &str| -> u64 {
            fs::read_to_string(self.path.join(file))
                .unwrap_or_default()
                .lines()
                .find_map(|l| l.strip_prefix(key)?.trim().parse().ok())
                .unwrap_or(0)
        };
        Events {
            oom_kills: get("memory.events", "oom_kill "),
            pids_max_hits: get("pids.events", "max "),
        }
    }

    /// Kills every process in the cgroup (Linux 5.14+; otherwise a no-op).
    pub fn kill_all(&self) {
        let _ = write(&self.path.join("cgroup.kill"), "1");
    }

    /// Kills everything and removes the directory.
    pub fn remove(self) {
        self.kill_all();
        for _ in 0..200 {
            match fs::remove_dir(&self.path) {
                Ok(()) => return,
                Err(e) if e.kind() == io::ErrorKind::NotFound => return,
                Err(_) => std::thread::sleep(Duration::from_millis(5)),
            }
        }
    }
}
