//! The JSON report written for every run.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::layer::{Layer, LayerState};

/// How the program ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// It exited by itself.
    Exited,
    /// A signal killed it (not the timeout).
    Signaled,
    /// The wall-clock limit killed it.
    TimedOut,
}

/// One layer's state in a run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LayerReport {
    /// Which layer.
    pub layer: Layer,
    /// What happened to it.
    pub state: LayerState,
    /// Details, such as the rlimit or the number of rules.
    pub detail: String,
}

/// Whether cgroup v2 was used.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CgroupReport {
    /// True if the run had its own cgroup.
    pub used: bool,
    /// The parent cgroup, or the reason there was none.
    pub detail: String,
}

/// Everything known about a finished run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Report {
    /// Version of bellatrix that produced the report.
    pub bellatrix: String,
    /// The policy's name, if it has one.
    pub policy: Option<String>,
    /// The command line.
    pub command: Vec<String>,
    /// How the run ended.
    pub outcome: Outcome,
    /// Exit code, if the program exited.
    pub exit_code: Option<i32>,
    /// Name of the killing signal, if any.
    pub signal: Option<String>,
    /// Whether the wall-clock limit fired.
    pub timed_out: bool,
    /// Wall-clock time from spawn to the end of cleanup, in milliseconds.
    pub wall_ms: f64,
    /// User CPU time of the program and its children, in milliseconds.
    pub cpu_user_ms: f64,
    /// System CPU time, in milliseconds.
    pub cpu_system_ms: f64,
    /// Peak memory in bytes, if measured.
    pub peak_memory_bytes: Option<u64>,
    /// Where the peak came from: `cgroup` or `rusage`.
    pub peak_memory_source: Option<String>,
    /// Limits the kernel reports were reached.
    pub limits_hit: Vec<String>,
    /// How each limit was enforced: `cgroup`, `rlimit` or `none`.
    pub limit_backends: BTreeMap<String, String>,
    /// cgroup status.
    pub cgroup: CgroupReport,
    /// Every layer and what happened to it.
    pub layers: Vec<LayerReport>,
    /// Whether captured standard output was cut at `limits.output`.
    pub stdout_truncated: bool,
    /// Whether captured standard error was cut at `limits.output`.
    pub stderr_truncated: bool,
}

impl Report {
    /// The state of one layer.
    pub fn layer(&self, layer: Layer) -> Option<&LayerReport> {
        self.layers.iter().find(|l| l.layer == layer)
    }

    /// The process exit status a shell would see: the program's code, or 128
    /// plus the signal number, or 124 on timeout.
    pub fn shell_status(&self) -> i32 {
        if self.timed_out {
            return 124;
        }
        match (self.exit_code, &self.signal) {
            (Some(c), _) => c,
            (None, Some(s)) => 128 + signal_number(s).unwrap_or(0),
            _ => 1,
        }
    }
}

/// Name of a signal number, such as `SIGKILL`.
pub fn signal_name(n: i32) -> String {
    nix::sys::signal::Signal::try_from(n)
        .map_or_else(|_| format!("SIG{n}"), |s| s.as_str().to_string())
}

fn signal_number(name: &str) -> Option<i32> {
    name.parse::<nix::sys::signal::Signal>()
        .ok()
        .map(|s| s as i32)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn signal_names_round_trip() {
        for n in [1, 2, 9, 11, 15, 24, 25, 31] {
            assert_eq!(signal_number(&signal_name(n)), Some(n));
        }
        assert_eq!(signal_name(9), "SIGKILL");
        assert_eq!(signal_name(999), "SIG999");
    }
}
