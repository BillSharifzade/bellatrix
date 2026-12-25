//! The parent side: configure, spawn the helper, supervise, report.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::os::fd::{AsFd, AsRawFd, OwnedFd, RawFd};
use std::os::unix::fs::DirBuilderExt;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use nix::fcntl::{FcntlArg, OFlag, fcntl};
use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
use nix::sys::memfd::{MFdFlags, memfd_create};
use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;

use crate::cgroup::{self, Cgroup};
use crate::error::{Error, SetupError};
use crate::layer::{Layer, LayerState};
use crate::policy::{Policy, Stdin as PolicyStdin};
use crate::proto::{Backend, CONFIG_FD, Event, InitConfig, MAX_EVENTS, MAX_LINE, STATUS_FD};
use crate::report::{CgroupReport, LayerReport, Outcome as RunOutcome, Report, signal_name};
use crate::rootfs;
use crate::sys;

/// The argument that puts a bellatrix binary into internal mode.
pub const INTERNAL_ARG: &str = "__bellatrix_internal";
/// Extra time the parent allows beyond the policy timeout before it kills the
/// sandbox init itself.
const GRACE: Duration = Duration::from_secs(5);
static COUNTER: AtomicU32 = AtomicU32::new(0);

/// What happens to the program's standard output or error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Output {
    /// Share the caller's.
    #[default]
    Inherit,
    /// Collect up to `limits.output` bytes into [`Outcome`].
    Capture,
    /// Discard.
    Null,
}

/// A finished run.
#[derive(Debug, Clone)]
pub struct Outcome {
    /// The structured report.
    pub report: Report,
    /// Captured standard output (empty unless captured).
    pub stdout: Vec<u8>,
    /// Captured standard error (empty unless captured).
    pub stderr: Vec<u8>,
}

/// Builds and runs one sandboxed command.
pub struct Sandbox {
    policy: Policy,
    argv: Vec<String>,
    disabled: BTreeSet<Layer>,
    helper: Option<PathBuf>,
    stdout: Output,
    stderr: Output,
    ambient: Vec<(String, String)>,
    hook: Option<Box<dyn FnOnce() + Send>>,
    use_cgroup: bool,
}

impl Sandbox {
    /// Starts from a policy.
    pub fn new(policy: Policy) -> Sandbox {
        Sandbox {
            policy,
            argv: Vec::new(),
            disabled: BTreeSet::new(),
            helper: None,
            stdout: Output::Inherit,
            stderr: Output::Inherit,
            ambient: Vec::new(),
            hook: None,
            use_cgroup: true,
        }
    }

    /// Sets the command and its arguments. The program is looked up inside
    /// the sandbox, using the sandbox's `PATH`.
    #[must_use]
    pub fn command<I, S>(mut self, argv: I) -> Sandbox
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.argv = argv.into_iter().map(Into::into).collect();
        self
    }

    /// Chooses what happens to standard output.
    #[must_use]
    pub fn stdout(mut self, o: Output) -> Sandbox {
        self.stdout = o;
        self
    }

    /// Chooses what happens to standard error.
    #[must_use]
    pub fn stderr(mut self, o: Output) -> Sandbox {
        self.stderr = o;
        self
    }

    /// Captures both output streams.
    #[must_use]
    pub fn capture_output(self) -> Sandbox {
        self.stdout(Output::Capture).stderr(Output::Capture)
    }

    /// Runs this binary as the helper (default: the current executable). An
    /// embedding program that cannot call [`crate::dispatch`] at the start of
    /// `main` points this at a `bellatrix` binary instead.
    #[must_use]
    pub fn helper(mut self, path: impl Into<PathBuf>) -> Sandbox {
        self.helper = Some(path.into());
        self
    }

    /// Switches a layer off. **For control experiments only**: the siege uses
    /// this to prove that a layer is what stops an attempt. A run with a
    /// layer disabled is not sandboxed as the policy describes.
    #[must_use]
    pub fn disable(mut self, layer: Layer) -> Sandbox {
        if layer.switchable() {
            self.disabled.insert(layer);
        }
        self
    }

    /// Variables to treat as part of the host environment, in addition to the
    /// real one. They reach the program only through `inherit_env`, or all of
    /// them when the `clean_env` layer is disabled.
    #[must_use]
    pub fn ambient_env(mut self, vars: impl IntoIterator<Item = (String, String)>) -> Sandbox {
        self.ambient.extend(vars);
        self
    }

    /// Chooses whether to try cgroup v2 for limits (default: yes). With `false`
    /// the limits use rlimits, as they do on a host without a usable
    /// cgroup.
    #[must_use]
    pub fn use_cgroup(mut self, yes: bool) -> Sandbox {
        self.use_cgroup = yes;
        self
    }

    /// Runs `f` after the policy's paths are resolved and just before the
    /// helper starts. This is a seam for tests of races between resolving a
    /// path and mounting it: `f` can change the filesystem at the worst moment.
    #[must_use]
    pub fn before_spawn(mut self, f: Box<dyn FnOnce() + Send>) -> Sandbox {
        self.hook = Some(f);
        self
    }

    /// Runs the command and waits for it.
    pub fn run(self) -> Result<Outcome, Error> {
        run(self)
    }
}

fn effective_policy(policy: &Policy, disabled: &BTreeSet<Layer>) -> Policy {
    let mut p = policy.clone();
    for l in disabled {
        match l {
            Layer::Memory => p.limits.memory = None,
            Layer::Pids => p.limits.pids = None,
            Layer::CpuTime => p.limits.cpu_time = None,
            Layer::FileSize => p.limits.file_size = None,
            Layer::OpenFiles => p.limits.open_files = None,
            _ => {}
        }
    }
    p
}

fn build_env(
    policy: &Policy,
    disabled: &BTreeSet<Layer>,
    ambient: &[(String, String)],
) -> Vec<(String, String)> {
    let host = |name: &str| {
        std::env::var(name).ok().or_else(|| {
            ambient
                .iter()
                .rev()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v.clone())
        })
    };
    let mut env: BTreeMap<String, String> = BTreeMap::new();
    if disabled.contains(&Layer::CleanEnv) {
        env.extend(ambient.iter().cloned());
        env.extend(std::env::vars());
    } else {
        env.insert("PATH".into(), "/usr/local/bin:/usr/bin:/bin".into());
        env.insert("HOME".into(), "/tmp".into());
        env.insert("LANG".into(), "C.UTF-8".into());
        for name in &policy.process.inherit_env {
            if let Some(v) = host(name) {
                env.insert(name.clone(), v);
            }
        }
        env.extend(policy.process.env.clone());
    }
    env.into_iter().collect()
}

struct TempRoot {
    dir: PathBuf,
}

impl TempRoot {
    fn create() -> std::io::Result<TempRoot> {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.subsec_nanos());
        let dir =
            std::env::temp_dir().join(format!("bellatrix-{}-{n}-{nanos:x}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        fs::DirBuilder::new().mode(0o700).create(dir.join("root"))?;
        Ok(TempRoot { dir })
    }

    fn root(&self) -> PathBuf {
        self.dir.join("root")
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        // Non-recursive on purpose: the directories are empty, and a stray
        // mount must never be traversed by a delete.
        let _ = fs::remove_dir(self.root());
        let _ = fs::remove_dir(&self.dir);
    }
}

fn dup_high(fd: &impl AsFd) -> Result<OwnedFd, Error> {
    Ok(sys::dup_at_least(fd.as_fd(), 10)?)
}

struct Capture {
    fd: OwnedFd,
    data: Vec<u8>,
    limit: usize,
    truncated: bool,
    open: bool,
}

impl Capture {
    fn new(fd: OwnedFd, limit: u64) -> Capture {
        Capture {
            fd,
            data: Vec::new(),
            limit: usize::try_from(limit).unwrap_or(usize::MAX),
            truncated: false,
            open: true,
        }
    }

    fn pump(&mut self) {
        let mut buf = [0u8; 16 * 1024];
        match nix::unistd::read(&self.fd, &mut buf) {
            Ok(0) | Err(nix::errno::Errno::EBADF | nix::errno::Errno::EIO) => self.open = false,
            Ok(n) => {
                let room = self.limit.saturating_sub(self.data.len());
                self.data.extend_from_slice(&buf[..n.min(room)]);
                self.truncated |= n > room;
            }
            Err(_) => {}
        }
    }
}

fn run(mut sb: Sandbox) -> Result<Outcome, Error> {
    let started = Instant::now();
    sb.policy.validate()?;
    if sb.argv.is_empty() || sb.argv.iter().any(|a| a.contains('\0')) {
        return Err(Error::Unsupported(
            "the command is empty or has a NUL byte".into(),
        ));
    }
    let policy = effective_policy(&sb.policy, &sb.disabled);
    let layout = rootfs::plan_with(&policy, &sb.disabled)?;

    // cgroup, or the reason there is none.
    let (cgroup, cgroup_report) = open_cgroup(&policy, &sb.disabled, sb.use_cgroup)?;
    let backend = |has_limit: bool| match (has_limit, &cgroup) {
        (false, _) => Backend::None,
        (true, Some(_)) => Backend::Cgroup,
        (true, None) => Backend::Rlimit,
    };
    let memory_backend = backend(policy.limits.memory.is_some());
    let pids_backend = backend(policy.limits.pids.is_some());
    if let Some(cg) = &cgroup {
        let io = SetupError::from("cgroup");
        if let Some(m) = policy.limits.memory {
            cg.set_memory(m.0).map_err(&io)?;
        }
        if let Some(n) = policy.limits.pids {
            cg.set_pids(n).map_err(&io)?;
        }
    }

    let tmp = TempRoot::create()?;
    let cfg = InitConfig {
        policy: policy.clone(),
        layout,
        argv: sb.argv.clone(),
        env: build_env(&policy, &sb.disabled, &sb.ambient),
        root: tmp.root(),
        cgroup: cgroup.as_ref().map(|c| c.path().to_path_buf()),
        disabled: sb.disabled.clone(),
        uid: nix::unistd::getuid().as_raw(),
        gid: nix::unistd::getgid().as_raw(),
        memory_backend,
        pids_backend,
        landlock_required: policy.require.landlock,
    };

    let cfg_fd =
        memfd_create(c"bellatrix-config", MFdFlags::MFD_CLOEXEC).map_err(std::io::Error::from)?;
    {
        let mut f = fs::File::from(cfg_fd.try_clone()?);
        f.write_all(&serde_json::to_vec(&cfg).map_err(|e| Error::Helper(e.to_string()))?)?;
    }
    let (status_r, status_w) =
        nix::unistd::pipe2(OFlag::O_CLOEXEC).map_err(std::io::Error::from)?;
    let (cfg_high, status_high) = (dup_high(&cfg_fd)?, dup_high(&status_w)?);
    drop(status_w);

    let exe = sb
        .helper
        .clone()
        .unwrap_or_else(|| PathBuf::from("/proc/self/exe"));
    let mut cmd = Command::new(exe);
    cmd.arg0("bellatrix-init")
        .arg(INTERNAL_ARG)
        .arg("init")
        .env_clear()
        .current_dir("/")
        .stdin(match policy.process.stdin {
            PolicyStdin::Null => Stdio::null(),
            PolicyStdin::Inherit => Stdio::inherit(),
        });
    for (output, set) in [(sb.stdout, 0), (sb.stderr, 1)] {
        let stdio = match output {
            Output::Inherit => Stdio::inherit(),
            Output::Capture => Stdio::piped(),
            Output::Null => Stdio::null(),
        };
        if set == 0 {
            cmd.stdout(stdio);
        } else {
            cmd.stderr(stdio);
        }
    }
    sys::inherit_fds(
        &mut cmd,
        vec![
            (status_high.as_raw_fd(), STATUS_FD as RawFd),
            (cfg_high.as_raw_fd(), CONFIG_FD as RawFd),
        ],
    );
    if let Some(hook) = sb.hook.take() {
        hook();
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| Error::Helper(format!("cannot start helper: {e}")))?;
    drop((status_high, cfg_high, cfg_fd));

    let limit = policy.limits.output.0;
    let mut out = child.stdout.take().map(|s| Capture::new(s.into(), limit));
    let mut err = child.stderr.take().map(|s| Capture::new(s.into(), limit));

    let mut events: Vec<Event> = Vec::new();
    let mut init_pid: Option<i32> = None;
    let mut parent_killed = false;
    let mut line_buf: Vec<u8> = Vec::new();
    let mut status_open = true;
    let deadline = started + policy.process.timeout.0 + GRACE;

    while status_open {
        let now = Instant::now();
        if now >= deadline && !parent_killed {
            parent_killed = true;
            match init_pid {
                Some(pid) => {
                    let _ = kill(Pid::from_raw(pid), Signal::SIGKILL);
                }
                None => {
                    let _ = child.kill();
                }
            }
        }
        let wait = if parent_killed {
            Duration::from_secs(2)
        } else {
            deadline - now
        };
        let mut fds = vec![PollFd::new(status_r.as_fd(), PollFlags::POLLIN)];
        let mut which = vec![0u8];
        if let Some(c) = out.as_ref().filter(|c| c.open) {
            fds.push(PollFd::new(c.fd.as_fd(), PollFlags::POLLIN));
            which.push(1);
        }
        if let Some(c) = err.as_ref().filter(|c| c.open) {
            fds.push(PollFd::new(c.fd.as_fd(), PollFlags::POLLIN));
            which.push(2);
        }
        let ms = u16::try_from(wait.as_millis().min(60_000)).unwrap_or(u16::MAX);
        match poll(&mut fds, PollTimeout::from(ms)) {
            Ok(_) | Err(nix::errno::Errno::EINTR) => {}
            Err(e) => return Err(std::io::Error::from(e).into()),
        }
        let ready: Vec<u8> = fds
            .iter()
            .zip(&which)
            .filter(|(f, _)| f.revents().is_some_and(|r| !r.is_empty()))
            .map(|(_, w)| *w)
            .collect();
        if parent_killed && ready.is_empty() {
            break; // killed and nothing more is coming
        }
        for w in ready {
            match w {
                0 => {
                    let mut buf = [0u8; 4096];
                    match nix::unistd::read(&status_r, &mut buf) {
                        Ok(0) => status_open = false,
                        Ok(n) => {
                            for &b in &buf[..n] {
                                if b == b'\n' {
                                    let ev: Event =
                                        serde_json::from_slice(&line_buf).map_err(|e| {
                                            Error::Helper(format!("bad status line: {e}"))
                                        })?;
                                    if let Event::Started { pid } = &ev {
                                        init_pid = Some(*pid);
                                    }
                                    events.push(ev);
                                    line_buf.clear();
                                    if events.len() > MAX_EVENTS {
                                        return Err(Error::Helper("too many status lines".into()));
                                    }
                                } else {
                                    line_buf.push(b);
                                    if line_buf.len() > MAX_LINE {
                                        return Err(Error::Helper("status line too long".into()));
                                    }
                                }
                            }
                        }
                        Err(nix::errno::Errno::EINTR | nix::errno::Errno::EAGAIN) => {}
                        Err(_) => status_open = false,
                    }
                }
                1 => {
                    if let Some(c) = out.as_mut() {
                        c.pump();
                    }
                }
                _ => {
                    if let Some(c) = err.as_mut() {
                        c.pump();
                    }
                }
            }
        }
    }
    let _ = child.wait();
    // Whatever the program wrote last may still sit in the pipes.
    for c in [out.as_mut(), err.as_mut()].into_iter().flatten() {
        drain(c);
    }

    if let Some(e) = events.iter().find_map(|e| match e {
        Event::Failed { error } => Some(error.clone()),
        _ => None,
    }) {
        if let Some(cg) = cgroup {
            cg.remove(true);
        }
        return Err(Error::Setup(e));
    }

    let cg_events = cgroup.as_ref().map(Cgroup::events).unwrap_or_default();
    let cg_peak = cgroup.as_ref().and_then(Cgroup::peak_memory);
    if let Some(cg) = cgroup {
        cg.remove(!sb.disabled.contains(&Layer::TreeKill));
    }
    drop(tmp);

    Ok(finish(
        &sb,
        &policy,
        FinishInput {
            events,
            cgroup_report,
            cg_events,
            cg_peak,
            parent_killed,
            started,
            out,
            err,
            memory_backend,
            pids_backend,
        },
    ))
}

/// Reads what is already buffered in a pipe, without waiting for more.
fn drain(c: &mut Capture) {
    if let Ok(flags) = fcntl(&c.fd, FcntlArg::F_GETFL) {
        let _ = fcntl(
            &c.fd,
            FcntlArg::F_SETFL(OFlag::from_bits_truncate(flags) | OFlag::O_NONBLOCK),
        );
    }
    for _ in 0..65_536 {
        let mut probe = [PollFd::new(c.fd.as_fd(), PollFlags::POLLIN)];
        if !c.open || poll(&mut probe, PollTimeout::ZERO).unwrap_or(0) == 0 {
            break;
        }
        c.pump();
    }
}

fn open_cgroup(
    policy: &Policy,
    disabled: &BTreeSet<Layer>,
    wanted: bool,
) -> Result<(Option<Cgroup>, CgroupReport), Error> {
    let none = |detail: String| CgroupReport {
        used: false,
        detail,
    };
    let attempt = (if wanted {
        cgroup::find_parent()
    } else {
        Err("disabled by the caller".to_string())
    })
    .and_then(|parent| {
        Cgroup::create(&parent)
            .map_err(|e| format!("cannot create a cgroup in {}: {e}", parent.display()))
            .map(|cg| (cg, parent))
    });
    match attempt {
        Ok((cg, parent)) => {
            let report = CgroupReport {
                used: true,
                detail: parent.display().to_string(),
            };
            Ok((Some(cg), report))
        }
        Err(reason) if policy.require.cgroup && !disabled.contains(&Layer::Memory) => {
            Err(Error::Setup(SetupError::new(
                "cgroup",
                format!("{reason} (policy `require.cgroup` is true)"),
            )))
        }
        Err(reason) => Ok((None, none(reason))),
    }
}

struct FinishInput {
    events: Vec<Event>,
    cgroup_report: CgroupReport,
    cg_events: cgroup::Events,
    cg_peak: Option<u64>,
    parent_killed: bool,
    started: Instant,
    out: Option<Capture>,
    err: Option<Capture>,
    memory_backend: Backend,
    pids_backend: Backend,
}

fn finish(sb: &Sandbox, policy: &Policy, f: FinishInput) -> Outcome {
    let mut layers: Vec<LayerReport> = Vec::new();
    let mut exited = None;
    for ev in &f.events {
        match ev {
            Event::Layer {
                layer,
                state,
                detail,
            } => {
                layers.retain(|l| l.layer != *layer);
                layers.push(LayerReport {
                    layer: *layer,
                    state: *state,
                    detail: detail.clone(),
                });
            }
            Event::Exited { .. } => exited = Some(ev.clone()),
            _ => {}
        }
    }
    let env_state = if sb.disabled.contains(&Layer::CleanEnv) {
        LayerState::Disabled
    } else {
        LayerState::Active
    };
    if layers.iter().all(|l| l.layer != Layer::CleanEnv) {
        layers.push(LayerReport {
            layer: Layer::CleanEnv,
            state: env_state,
            detail: String::new(),
        });
    }
    layers.sort_by_key(|l| Layer::ALL.iter().position(|a| *a == l.layer));

    let (code, signal, timed_out, user_us, sys_us, rss_kb) = match exited {
        Some(Event::Exited {
            code,
            signal,
            timed_out,
            user_us,
            sys_us,
            max_rss_kb,
        }) => (code, signal, timed_out, user_us, sys_us, max_rss_kb),
        _ => (None, Some(Signal::SIGKILL as i32), f.parent_killed, 0, 0, 0),
    };

    let mut hit: Vec<String> = Vec::new();
    if timed_out {
        hit.push("timeout".into());
    }
    if f.cg_events.oom_kills > 0 {
        hit.push("memory".into());
    }
    if f.cg_events.pids_max_hits > 0 {
        hit.push("pids".into());
    }
    let cpu_secs = (user_us + sys_us) / 1_000_000;
    match signal {
        Some(s) if s == Signal::SIGXCPU as i32 => hit.push("cpu_time".into()),
        Some(s) if s == Signal::SIGKILL as i32 && !timed_out => {
            if policy
                .limits
                .cpu_time
                .is_some_and(|t| cpu_secs >= t.0.as_secs())
            {
                hit.push("cpu_time".into());
            }
        }
        Some(s) if s == Signal::SIGXFSZ as i32 => hit.push("file_size".into()),
        _ => {}
    }

    let backend_name = |b: Backend, has_rlimit_fallback: bool| match b {
        Backend::Cgroup => "cgroup",
        Backend::Rlimit => "rlimit",
        Backend::None if has_rlimit_fallback => "rlimit",
        Backend::None => "none",
    };
    let mut limit_backends = BTreeMap::new();
    limit_backends.insert(
        "memory".to_string(),
        backend_name(f.memory_backend, false).to_string(),
    );
    limit_backends.insert(
        "pids".to_string(),
        backend_name(f.pids_backend, false).to_string(),
    );
    for (name, set) in [
        ("cpu_time", policy.limits.cpu_time.is_some()),
        ("file_size", policy.limits.file_size.is_some()),
        ("open_files", policy.limits.open_files.is_some()),
    ] {
        limit_backends.insert(
            name.to_string(),
            if set { "rlimit" } else { "none" }.to_string(),
        );
    }

    let (peak, source) = match f.cg_peak {
        Some(p) => (Some(p), Some("cgroup".to_string())),
        None if rss_kb > 0 => (Some(rss_kb * 1024), Some("rusage".to_string())),
        None => (None, None),
    };
    let outcome = if timed_out {
        RunOutcome::TimedOut
    } else if code.is_some() {
        RunOutcome::Exited
    } else {
        RunOutcome::Signaled
    };
    let report = Report {
        bellatrix: env!("CARGO_PKG_VERSION").to_string(),
        policy: policy.name.clone(),
        command: sb.argv.clone(),
        outcome,
        exit_code: code,
        signal: signal.map(signal_name),
        timed_out,
        wall_ms: f.started.elapsed().as_secs_f64() * 1000.0,
        cpu_user_ms: user_us as f64 / 1000.0,
        cpu_system_ms: sys_us as f64 / 1000.0,
        peak_memory_bytes: peak,
        peak_memory_source: source,
        limits_hit: hit,
        limit_backends,
        cgroup: f.cgroup_report,
        layers,
        stdout_truncated: f.out.as_ref().is_some_and(|c| c.truncated),
        stderr_truncated: f.err.as_ref().is_some_and(|c| c.truncated),
    };
    Outcome {
        report,
        stdout: f.out.map(|c| c.data).unwrap_or_default(),
        stderr: f.err.map(|c| c.data).unwrap_or_default(),
    }
}
