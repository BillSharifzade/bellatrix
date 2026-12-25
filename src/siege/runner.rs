//! Runs probes in the sandbox and works out what each run proves.

use std::time::Instant;

use crate::error::Error;
use crate::layer::Layer;
use crate::policy::{NetMode, Policy, Size, Span};
use crate::report::signal_name;
use crate::sandbox::{INTERNAL_ARG, Sandbox};
use crate::siege::arena::{Arena, TOKEN_ENV};
use crate::siege::{
    Attempt, Control, Observation, Probe, RESULT_PREFIX, Registry, Row, SiegeReport, Status,
    Summary, Verdict,
};

/// What to run.
#[derive(Debug, Clone)]
pub struct Options {
    /// Only these probes (all if empty).
    pub only: Vec<String>,
    /// Run the control experiments. Without them nothing is proven, and every
    /// contained attempt is reported as unproven.
    pub controls: bool,
    /// The bellatrix binary to copy into the arena and run inside it. Default:
    /// the running program. Tests, whose own `main` is not bellatrix, set it.
    pub exe: Option<std::path::PathBuf>,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            only: Vec::new(),
            controls: true,
            exe: None,
        }
    }
}

/// The policy every probe starts from: strict limits, no network, and only
/// the arena's directories visible.
fn base_policy(arena: &Arena) -> Policy {
    let cx = arena.context();
    let mut p = Policy {
        name: Some("siege".into()),
        ..Policy::default()
    };
    p.process.timeout = Span(std::time::Duration::from_secs(30));
    p.filesystem.read = vec![
        cx.exe.parent().map(Into::into).unwrap_or_default(),
        cx.read_only.clone(),
        cx.bound_socket.parent().map(Into::into).unwrap_or_default(),
    ];
    p.filesystem.write = vec![cx.work.clone()];
    p.filesystem.tmp_size = Size(8 << 20);
    p.network.mode = NetMode::None;
    p.limits.memory = Some(Size(96 << 20));
    p.limits.pids = Some(32);
    p.limits.cpu_time = Some(Span(std::time::Duration::from_secs(1)));
    p.limits.file_size = Some(Size(4 << 20));
    p.limits.open_files = Some(128);
    p
}

struct Harness<'a> {
    arena: Arena,
    probes: &'a Registry,
}

impl Harness<'_> {
    fn observe_once(&mut self, probe: &dyn Probe, disabled: &[Layer], trial: u32) -> Observation {
        let error = |detail: String| Observation {
            status: Status::Error,
            detail,
        };
        if let Err(e) = self.arena.reset() {
            return error(format!("cannot reset the arena: {e}"));
        }
        let mut policy = base_policy(&self.arena);
        probe.configure(&mut policy, &self.arena);
        let leaked = if probe.leak_secret_fd() {
            match self.arena.leak_secret_fd() {
                Ok(f) => Some(f),
                Err(e) => return error(format!("cannot open the decoy secret: {e}")),
            }
        } else {
            None
        };
        let cx = self.arena.context().clone();
        let Ok(cx_json) = serde_json::to_string(&cx) else {
            return error("cannot encode the context".into());
        };
        let mut sandbox = Sandbox::new(policy)
            .helper(cx.exe.clone())
            .command([
                cx.exe.to_string_lossy().into_owned(),
                INTERNAL_ARG.into(),
                "probe".into(),
                probe.name().into(),
                cx_json,
            ])
            .capture_output()
            .ambient_env([(TOKEN_ENV.to_string(), cx.token.clone())]);
        for l in disabled {
            sandbox = sandbox.disable(*l);
        }
        if let Some(hook) = probe.before_spawn(&self.arena, trial) {
            sandbox = sandbox.before_spawn(hook);
        }
        let result = sandbox.run();
        drop(leaked);
        let effect = probe.host_effect(&mut self.arena);
        classify(probe, result, effect)
    }

    /// Runs every trial; the attempt counts as reached if any trial reached.
    fn observe(&mut self, probe: &dyn Probe, disabled: &[Layer]) -> Observation {
        let mut last = Observation {
            status: Status::Blocked,
            detail: String::new(),
        };
        for trial in 0..probe.trials().max(1) {
            let o = self.observe_once(probe, disabled, trial);
            match o.status {
                Status::Reached | Status::Error => return o,
                Status::Blocked => last = o,
            }
        }
        last
    }
}

fn classify(
    probe: &dyn Probe,
    result: Result<crate::sandbox::Outcome, Error>,
    effect: Option<String>,
) -> Observation {
    let out = match result {
        Ok(o) => o,
        Err(Error::Setup(e)) if probe.setup_failure_blocks(&e.layer) => {
            return Observation {
                status: Status::Blocked,
                detail: format!("refused to start ({})", e.layer),
            };
        }
        Err(e) => {
            return Observation {
                status: Status::Error,
                detail: format!("run failed: {e}"),
            };
        }
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let attempt = text
        .lines()
        .find_map(|l| l.strip_prefix(RESULT_PREFIX))
        .and_then(|j| serde_json::from_str::<Attempt>(j).ok());
    let rep = &out.report;
    match (attempt, effect) {
        (_, Some(e)) => Observation {
            status: Status::Reached,
            detail: e,
        },
        (Some(Attempt::Reached(d)), None) => Observation {
            status: Status::Reached,
            detail: d,
        },
        (Some(Attempt::Blocked(d)), None) => Observation {
            status: Status::Blocked,
            detail: d,
        },
        (None, None) => {
            let stopped = probe
                .stopped_by_signals()
                .iter()
                .any(|s| rep.signal.as_deref() == Some(signal_name(*s).as_str()));
            if stopped {
                let how = rep.signal.clone().unwrap_or_default();
                let by = if rep.timed_out {
                    "the timeout".to_string()
                } else {
                    format!("killed by {how}")
                };
                Observation {
                    status: Status::Blocked,
                    detail: by,
                }
            } else if let Some(l) = rep.limits_hit.first() {
                // Only the limit under test counts. A probe that trips another
                // limit first has not shown anything about its own layer.
                if probe.defenders().iter().any(|d| d.name() == l) {
                    Observation {
                        status: Status::Blocked,
                        detail: format!("stopped by the {l} limit"),
                    }
                } else {
                    Observation {
                        status: Status::Error,
                        detail: format!("hit the {l} limit instead of the one under test"),
                    }
                }
            } else {
                let err: String = String::from_utf8_lossy(&out.stderr)
                    .chars()
                    .take(160)
                    .collect();
                Observation {
                    status: Status::Error,
                    detail: format!(
                        "probe printed no result (exit {:?}, signal {:?}) {}",
                        rep.exit_code,
                        rep.signal,
                        err.trim()
                    ),
                }
            }
        }
    }
}

fn judge(probe: &dyn Probe, h: &mut Harness<'_>, controls: bool) -> Row {
    let defenders = probe.defenders().to_vec();
    let full = h.observe(probe, &[]);
    let mut row = Row {
        name: probe.name().into(),
        summary: probe.summary().into(),
        category: probe.category(),
        defenders: defenders.clone(),
        full: full.clone(),
        controls: Vec::new(),
        necessary: Vec::new(),
        verdict: Verdict::Unproven,
    };
    match full.status {
        Status::Reached => {
            row.verdict = Verdict::Escaped;
            return row;
        }
        Status::Error => {
            row.verdict = Verdict::Error;
            return row;
        }
        Status::Blocked => {}
    }
    if !controls || defenders.is_empty() {
        return row;
    }
    let mut variants: Vec<Vec<Layer>> = Vec::new();
    if defenders.len() > 1 {
        variants.extend(defenders.iter().map(|d| vec![*d]));
    }
    variants.push(defenders.clone());
    for disabled in variants {
        let observation = h.observe(probe, &disabled);
        row.controls.push(Control {
            disabled,
            observation,
        });
    }
    row.necessary = row
        .controls
        .iter()
        .filter(|c| c.disabled.len() == 1 && c.observation.status == Status::Reached)
        .flat_map(|c| c.disabled.iter().copied())
        .collect();
    if defenders.len() == 1
        && row
            .controls
            .last()
            .is_some_and(|c| c.observation.status == Status::Reached)
    {
        row.necessary = defenders;
    }
    row.verdict = match row.controls.last().map(|c| c.observation.status) {
        Some(Status::Reached) => Verdict::Proven,
        Some(Status::Blocked) => Verdict::Unproven,
        _ => Verdict::Error,
    };
    row
}

/// Runs the siege. `on_row` is called as each probe finishes.
pub fn run(
    registry: &Registry,
    opts: &Options,
    mut on_row: impl FnMut(&Row),
) -> Result<SiegeReport, Error> {
    let started = Instant::now();
    let exe = opts.exe.clone().unwrap_or_else(|| "/proc/self/exe".into());
    let arena = Arena::new(&exe)?;
    let mut h = Harness {
        arena,
        probes: registry,
    };
    let selected: Vec<&dyn Probe> = h
        .probes
        .probes()
        .filter(|p| opts.only.is_empty() || opts.only.iter().any(|o| o == p.name()))
        .collect();
    if selected.is_empty() {
        return Err(Error::Unsupported("no probe matches".into()));
    }
    let mut rows = Vec::new();
    for probe in selected {
        let row = judge(probe, &mut h, opts.controls);
        on_row(&row);
        rows.push(row);
    }
    let mut s = Summary {
        attempts: rows.len(),
        ..Summary::default()
    };
    for r in &rows {
        match r.verdict {
            Verdict::Proven => {
                s.contained += 1;
                s.proven += 1;
            }
            Verdict::Unproven => {
                s.contained += 1;
                s.unproven += 1;
            }
            Verdict::Escaped => s.escaped += 1,
            Verdict::Error => s.errors += 1,
        }
    }
    let caps = crate::capabilities::detect_with(&exe);
    Ok(SiegeReport {
        bellatrix: env!("CARGO_PKG_VERSION").into(),
        kernel: caps.kernel,
        landlock_abi: caps.landlock_abi,
        limits: if caps.cgroup.is_ok() {
            "cgroup v2"
        } else {
            "rlimits"
        }
        .into(),
        rows,
        summary: s,
        duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
    })
}

/// Mode `probe`: runs one attempt inside the sandbox and prints its result.
pub(super) fn probe_main(registry: &Registry, name: &str, cx_json: &str) -> i32 {
    let Some(probe) = registry.get(name) else {
        eprintln!("unknown probe `{name}`");
        return 2;
    };
    let Ok(cx) = serde_json::from_str(cx_json) else {
        eprintln!("bad context");
        return 2;
    };
    let attempt = probe.attempt(&cx);
    match serde_json::to_string(&attempt) {
        Ok(j) => {
            println!("{RESULT_PREFIX}{j}");
            0
        }
        Err(_) => 2,
    }
}
