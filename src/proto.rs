//! Messages between the parent and the helper processes.
//!
//! The parent hands the helper one JSON document (a sealed memfd at fd 4) and
//! reads JSON lines the helper side writes to a pipe (fd 3). Both directions
//! are bounded and parsed with serde, so a confused helper cannot make the
//! parent allocate without limit.

use std::collections::BTreeSet;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::error::SetupError;
use crate::layer::{Layer, LayerState};
use crate::policy::Policy;
use crate::rootfs::Layout;

/// File descriptor number of the status pipe in the helper.
pub const STATUS_FD: i32 = 3;
/// File descriptor number of the configuration memfd in the helper.
pub const CONFIG_FD: i32 = 4;
/// Largest configuration document the helper reads.
pub const MAX_CONFIG: u64 = 4 << 20;
/// Longest status line the parent accepts.
pub const MAX_LINE: usize = 64 << 10;
/// Most status lines the parent accepts.
pub const MAX_EVENTS: usize = 256;

/// How a resource limit is enforced.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Backend {
    /// A cgroup v2 file.
    Cgroup,
    /// A `setrlimit` call.
    Rlimit,
    /// Not limited.
    None,
}

/// Everything the helper needs to build the sandbox and start the program.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InitConfig {
    /// The policy, with limits cleared for layers a control switched off.
    pub policy: Policy,
    /// The resolved filesystem layout.
    pub layout: Layout,
    /// Command and arguments.
    pub argv: Vec<String>,
    /// Final environment of the program.
    pub env: Vec<(String, String)>,
    /// Empty host directory for the new root.
    pub root: PathBuf,
    /// cgroup the helper joins, if any.
    pub cgroup: Option<PathBuf>,
    /// Layers switched off by a control experiment.
    pub disabled: BTreeSet<Layer>,
    /// Host user id, mapped to 1000 inside.
    pub uid: u32,
    /// Host group id, mapped to 1000 inside.
    pub gid: u32,
    /// How the memory limit is enforced.
    pub memory_backend: Backend,
    /// How the process limit is enforced.
    pub pids_backend: Backend,
    /// Whether a kernel without Landlock must stop the run.
    pub landlock_required: bool,
}

/// A line from the helper to the parent.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "ev", rename_all = "snake_case")]
pub enum Event {
    /// A layer was applied, skipped or switched off.
    Layer {
        /// Which layer.
        layer: Layer,
        /// What happened.
        state: LayerState,
        /// Details for people.
        detail: String,
    },
    /// The PID-namespace init process exists; this is its pid in the parent's
    /// namespace.
    Started {
        /// Host pid of the sandbox init.
        pid: i32,
    },
    /// A layer failed and the program was not started.
    Failed {
        /// The failure.
        error: SetupError,
    },
    /// The program ended.
    Exited {
        /// Exit code, if it exited.
        code: Option<i32>,
        /// Terminating signal, if it was killed.
        signal: Option<i32>,
        /// Whether the wall-clock limit fired.
        timed_out: bool,
        /// User CPU time in microseconds.
        user_us: u64,
        /// System CPU time in microseconds.
        sys_us: u64,
        /// Largest resident set seen, in kilobytes.
        max_rss_kb: u64,
    },
}
