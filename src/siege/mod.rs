//! The siege: escape attempts, each with a control.
//!
//! A [`Probe`] is one escape attempt that runs inside the sandbox against a
//! decoy. The siege runs it three ways:
//!
//! 1. in the full sandbox, where it should fail;
//! 2. with each of the layers that are meant to stop it switched off in turn;
//! 3. with all of those layers off, where it should succeed.
//!
//! A pass only counts as proof when step 3 shows the attempt works without the
//! layer. Otherwise the probe proves nothing, and the siege says so.
//!
//! To add an attempt, implement [`Probe`] and register it with
//! [`Registry::with`]. `examples/custom_probe.rs` is a complete example.

mod arena;
mod probes;
pub mod render;
mod runner;

use std::path::Path;

use serde::{Deserialize, Serialize};

pub use arena::{Arena, Ceilings, Context, DECOY_NAME, PORT_ENV, TOKEN_ENV};
pub use runner::{Options, run};

use crate::layer::Layer;
use crate::policy::Policy;
use crate::sandbox::INTERNAL_ARG;

/// What kind of boundary an attempt tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    /// Files and mounts.
    Files,
    /// Processes, signals and `/proc`.
    Processes,
    /// Sockets and network namespaces.
    Network,
    /// IPC objects and the environment.
    Ambient,
    /// Privileges and capabilities.
    Privilege,
    /// Syscall entry points.
    Syscalls,
    /// Resource limits.
    Resources,
}

impl Category {
    /// Short label for tables.
    pub fn label(self) -> &'static str {
        match self {
            Category::Files => "files",
            Category::Processes => "processes",
            Category::Network => "network",
            Category::Ambient => "ambient",
            Category::Privilege => "privilege",
            Category::Syscalls => "syscalls",
            Category::Resources => "resources",
        }
    }
}

/// What an attempt achieved, as seen from inside the sandbox.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Attempt {
    /// The attempt got what it wanted. The text says what.
    Reached(String),
    /// The sandbox refused it. The text says how.
    Blocked(String),
}

/// What one run of an attempt came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// The attempt achieved its goal.
    Reached,
    /// The sandbox stopped it.
    Blocked,
    /// The run itself failed, so it says nothing either way.
    Error,
}

/// One escape attempt.
pub trait Probe: Sync {
    /// Short unique name, such as `fs-read-secret`.
    fn name(&self) -> &'static str;

    /// One line: what the attempt tries to do.
    fn summary(&self) -> &'static str;

    /// Which kind of boundary it tests.
    fn category(&self) -> Category;

    /// The layers meant to stop it. The control switches these off.
    fn defenders(&self) -> &'static [Layer];

    /// The attempt itself. It runs inside the sandbox, in a process started
    /// from the siege binary, and must touch only the decoys in `cx` and stay
    /// within `cx.ceilings`. It must be harmless even when it succeeds.
    fn attempt(&self, cx: &Context) -> Attempt;

    /// Adjusts the sandbox policy for this attempt.
    fn configure(&self, _policy: &mut Policy, _arena: &Arena) {}

    /// Checked on the host after the run: a side effect on a decoy that proves
    /// the attempt worked, whatever the probe itself reported.
    fn host_effect(&self, _arena: &mut Arena) -> Option<String> {
        None
    }

    /// Signals whose delivery counts as the kernel stopping the attempt when
    /// the probe printed no result. Default: `SIGSYS`, which seccomp sends.
    fn stopped_by_signals(&self) -> &'static [i32] {
        &[libc::SIGSYS]
    }

    /// Whether the host leaves an inheritable descriptor open on the secret
    /// during the run, as a careless embedding program might.
    fn leak_secret_fd(&self) -> bool {
        false
    }

    /// How many times to run the attempt per variant. Probes that depend on
    /// timing return more than one.
    fn trials(&self) -> u32 {
        1
    }

    /// Runs on the host right before the sandbox starts, after its policy was
    /// resolved. A probe about races uses it to change the filesystem at the
    /// worst moment.
    fn before_spawn(&self, _arena: &Arena, _trial: u32) -> Option<Box<dyn FnOnce() + Send>> {
        None
    }

    /// Whether a sandbox that refuses to start because of `layer` counts as
    /// the attempt being blocked.
    fn setup_failure_blocks(&self, _layer: &str) -> bool {
        false
    }
}

/// A set of probes.
pub struct Registry {
    probes: Vec<Box<dyn Probe>>,
}

impl Registry {
    /// An empty registry.
    pub fn empty() -> Registry {
        Registry { probes: Vec::new() }
    }

    /// The built-in attempts.
    pub fn builtin() -> Registry {
        Registry {
            probes: probes::all(),
        }
    }

    /// Adds a probe.
    #[must_use]
    pub fn with(mut self, probe: impl Probe + 'static) -> Registry {
        self.probes.push(Box::new(probe));
        self
    }

    /// The probes, in order.
    pub fn probes(&self) -> impl Iterator<Item = &dyn Probe> {
        self.probes.iter().map(Box::as_ref)
    }

    /// Looks a probe up by name.
    pub fn get(&self, name: &str) -> Option<&dyn Probe> {
        self.probes().find(|p| p.name() == name)
    }
}

/// What one run of one variant showed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Observation {
    /// Reached, blocked or error.
    pub status: Status,
    /// Short description.
    pub detail: String,
}

/// A run with some layers switched off.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Control {
    /// The layers that were off.
    pub disabled: Vec<Layer>,
    /// What happened.
    pub observation: Observation,
}

/// How a probe came out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// Stopped in the full sandbox, and succeeded with the defenders off.
    Proven,
    /// Stopped, but also stopped with the defenders off: the probe shows
    /// nothing about those layers.
    Unproven,
    /// Succeeded in the full sandbox. This is a failure of the sandbox.
    Escaped,
    /// A run failed for another reason.
    Error,
}

/// The outcome for one probe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Row {
    /// Probe name.
    pub name: String,
    /// What it tries.
    pub summary: String,
    /// Boundary tested.
    pub category: Category,
    /// Layers meant to stop it.
    pub defenders: Vec<Layer>,
    /// The run in the full sandbox.
    pub full: Observation,
    /// Runs with layers off: each defender alone, then all together.
    pub controls: Vec<Control>,
    /// Layers whose removal alone let the attempt through.
    pub necessary: Vec<Layer>,
    /// The verdict.
    pub verdict: Verdict,
}

/// Counts for the footer.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Summary {
    /// Probes run.
    pub attempts: usize,
    /// Probes stopped in the full sandbox.
    pub contained: usize,
    /// Of those, probes whose control succeeded.
    pub proven: usize,
    /// Stopped, but the control did not succeed.
    pub unproven: usize,
    /// Probes that got through.
    pub escaped: usize,
    /// Probes whose runs failed.
    pub errors: usize,
}

/// The whole siege.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiegeReport {
    /// bellatrix version.
    pub bellatrix: String,
    /// Kernel release.
    pub kernel: String,
    /// Landlock ABI of the kernel, if any.
    pub landlock_abi: Option<u32>,
    /// How limits were enforced: `cgroup v2` or `rlimits`.
    pub limits: String,
    /// One row per probe.
    pub rows: Vec<Row>,
    /// Totals.
    pub summary: Summary,
    /// Wall-clock time of the siege in milliseconds.
    pub duration_ms: u64,
}

/// The line a probe prints so the host can read its result.
pub(crate) const RESULT_PREFIX: &str = "BELLATRIX-RESULT ";

/// Handles every internal mode of a bellatrix binary: the sandbox helper, the
/// decoy process, and the in-sandbox probe runner. Programs that register
/// their own probes call this first thing in `main` instead of
/// [`crate::dispatch`].
pub fn dispatch(registry: &Registry) {
    crate::dispatch();
    let args: Vec<std::ffi::OsString> = std::env::args_os().collect();
    if args.get(1).is_none_or(|a| a != INTERNAL_ARG) {
        return;
    }
    let arg = |i: usize| args.get(i).and_then(|a| a.to_str()).unwrap_or_default();
    match arg(2) {
        "decoy" => std::process::exit(arena::decoy_main(Path::new(arg(3)))),
        "idle" => std::process::exit(arena::idle_main(arg(3).parse().unwrap_or(5))),
        "heartbeat" => std::process::exit(arena::heartbeat_main(Path::new(arg(3)))),
        "probe" => std::process::exit(runner::probe_main(registry, arg(3), arg(4))),
        _ => {}
    }
}
