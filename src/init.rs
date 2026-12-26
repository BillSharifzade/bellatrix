//! The helper process: builds the sandbox, starts the program, reports back.
//!
//! The parent re-executes the current binary in helper mode. A freshly
//! executed process is single-threaded and holds no locks, which makes
//! `unshare(CLONE_NEWUSER)` and `fork` safe without any async-signal-safety
//! constraints. Three processes take part:
//!
//! * the helper (host PID namespace) creates the namespaces and forks;
//! * the sandbox init (PID 1 of the new namespace) builds the root, drops
//!   privileges, forks the program, reaps orphans and enforces the timeout;
//! * the program applies its own limits, Landlock and seccomp, then `execve`s.
//!
//! Any failure sends a `Failed` event and the program is never started.

use std::ffi::CString;
use std::fs;
use std::io::{Read, Seek};
use std::os::fd::{AsFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use nix::fcntl::{FcntlArg, FdFlag, fcntl};
use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
use nix::sched::{CloneFlags, unshare};
use nix::sys::resource::{Resource, UsageWho, getrusage, setrlimit};
use nix::sys::signal::{SigSet, SigmaskHow, Signal, kill, killpg, sigprocmask};
use nix::sys::signalfd::{SfdFlags, SignalFd};
use nix::sys::wait::{WaitPidFlag, WaitStatus, waitpid};
use nix::unistd::{Pid, chdir, execve, setsid};

use crate::error::SetupError;
use crate::landlock;
use crate::layer::{Layer, LayerState};
use crate::proto::{Backend, CONFIG_FD, Event, InitConfig, MAX_CONFIG, STATUS_FD};
use crate::rootfs::{self, BuildInput};
use crate::seccomp::{self, UnixSockets};
use crate::sys::{self, Fork};

static STATUS: OnceLock<OwnedFd> = OnceLock::new();

/// Exit code of the helper when the sandbox could not be set up.
pub const EXIT_SETUP_FAILED: i32 = 125;

fn emit(event: &Event) {
    let Some(fd) = STATUS.get() else { return };
    let Ok(mut line) = serde_json::to_vec(event) else {
        return;
    };
    line.push(b'\n');
    let mut rest = line.as_slice();
    while !rest.is_empty() {
        match nix::unistd::write(fd, rest) {
            Ok(0) => return,
            Ok(n) => rest = &rest[n..],
            Err(nix::errno::Errno::EINTR) => {}
            Err(_) => return,
        }
    }
}

struct Ctx {
    cfg: InitConfig,
}

impl Ctx {
    fn off(&self, l: Layer) -> bool {
        self.cfg.disabled.contains(&l)
    }

    /// Reports a layer, turning "active" into "disabled" when a control
    /// switched it off.
    fn layer(&self, l: Layer, state: LayerState, detail: impl Into<String>) {
        let state = if self.off(l) {
            LayerState::Disabled
        } else {
            state
        };
        emit(&Event::Layer {
            layer: l,
            state,
            detail: detail.into(),
        });
    }
}

/// Runs the helper. Returns the process exit code.
pub fn run() -> i32 {
    match helper() {
        Ok(code) => code,
        Err(e) => {
            emit(&Event::Failed { error: e });
            EXIT_SETUP_FAILED
        }
    }
}

fn read_config() -> Result<InitConfig, SetupError> {
    fn fail(e: impl std::fmt::Display) -> SetupError {
        SetupError::new("config", e)
    }
    let status = sys::take_inherited_fd(STATUS_FD).map_err(fail)?;
    let _ = STATUS.set(status);
    let cfg_fd = sys::take_inherited_fd(CONFIG_FD).map_err(fail)?;
    let mut file = fs::File::from(cfg_fd);
    file.rewind().map_err(fail)?;
    let mut buf = Vec::new();
    file.take(MAX_CONFIG + 1)
        .read_to_end(&mut buf)
        .map_err(fail)?;
    if buf.len() as u64 > MAX_CONFIG {
        return Err(SetupError::new("config", "configuration is too large"));
    }
    serde_json::from_slice(&buf).map_err(fail)
}

fn helper() -> Result<i32, SetupError> {
    let cfg = read_config()?;
    let ctx = Ctx { cfg };
    sigprocmask(SigmaskHow::SIG_SETMASK, Some(&SigSet::empty()), None)
        .map_err(SetupError::from("signals"))?;
    nix::sys::prctl::set_pdeathsig(Signal::SIGKILL).map_err(SetupError::from("pdeathsig"))?;
    if !ctx.off(Layer::FdClose) {
        sys::close_from(4).map_err(SetupError::from(Layer::FdClose))?;
    }

    if let Some(cg) = &ctx.cfg.cgroup {
        join_cgroup(cg, &ctx.cfg.policy.limits)?;
    }

    let mut flags = CloneFlags::CLONE_NEWUSER | CloneFlags::CLONE_NEWNS;
    let mut want = |on: bool, f: CloneFlags| {
        if on {
            flags |= f;
        }
    };
    want(!ctx.off(Layer::PidNs), CloneFlags::CLONE_NEWPID);
    want(!ctx.off(Layer::IpcNs), CloneFlags::CLONE_NEWIPC);
    want(!ctx.off(Layer::UtsNs), CloneFlags::CLONE_NEWUTS);
    // After joining the cgroup: the namespace's root is the cgroup the process
    // is in when it is created.
    want(!ctx.off(Layer::CgroupNs), CloneFlags::CLONE_NEWCGROUP);
    let own_net =
        ctx.cfg.policy.network.mode != crate::policy::NetMode::Host && !ctx.off(Layer::NetNs);
    want(own_net, CloneFlags::CLONE_NEWNET);
    unshare(flags).map_err(|e| {
        SetupError::new(
            Layer::UserNs,
            format!(
                "unshare failed: {e}. Unprivileged user namespaces may be disabled on this host"
            ),
        )
    })?;

    let user_ns = SetupError::from(Layer::UserNs);
    fs::write("/proc/self/setgroups", "deny").map_err(&user_ns)?;
    fs::write("/proc/self/uid_map", format!("1000 {} 1\n", ctx.cfg.uid)).map_err(&user_ns)?;
    fs::write("/proc/self/gid_map", format!("1000 {} 1\n", ctx.cfg.gid)).map_err(&user_ns)?;

    ctx.layer(Layer::UserNs, LayerState::Active, "uid 1000 inside");
    ctx.layer(Layer::PidNs, LayerState::Active, "");
    ctx.layer(Layer::IpcNs, LayerState::Active, "");
    ctx.layer(Layer::UtsNs, LayerState::Active, "");
    ctx.layer(Layer::CgroupNs, LayerState::Active, "");
    if ctx.cfg.policy.network.mode == crate::policy::NetMode::Host {
        ctx.layer(Layer::NetNs, LayerState::Off, "network = \"host\"");
    } else {
        ctx.layer(Layer::NetNs, LayerState::Active, "");
    }

    match sys::fork().map_err(SetupError::from("fork"))? {
        Fork::Child => {
            let code = match sandbox_init(&ctx) {
                Ok(code) => code,
                Err(e) => {
                    emit(&Event::Failed { error: e });
                    EXIT_SETUP_FAILED
                }
            };
            std::process::exit(code);
        }
        Fork::Parent(pid) => {
            emit(&Event::Started { pid });
            loop {
                match waitpid(Pid::from_raw(pid), None) {
                    Ok(WaitStatus::Exited(_, code)) => return Ok(code),
                    Ok(WaitStatus::Signaled(_, sig, _)) => return Ok(128 + sig as i32),
                    Ok(_) | Err(nix::errno::Errno::EINTR) => {}
                    Err(e) => return Err(SetupError::new("wait", e)),
                }
            }
        }
    }
}

/// Joins the cgroup the parent made. If the directory has vanished since, makes
/// it again with the same limits, so a limit is never silently dropped.
fn join_cgroup(cg: &std::path::Path, limits: &crate::policy::Limits) -> Result<(), SetupError> {
    let procs = cg.join("cgroup.procs");
    let pid = std::process::id().to_string();
    let fail =
        |e: std::io::Error| SetupError::new("cgroup", format!("cannot join {}: {e}", cg.display()));
    match fs::write(&procs, &pid) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let again = crate::cgroup::Cgroup::recreate(cg).map_err(&fail)?;
            if let Some(m) = limits.memory {
                again.set_memory(m.0).map_err(&fail)?;
            }
            if let Some(n) = limits.pids {
                again.set_pids(n).map_err(&fail)?;
            }
            fs::write(&procs, &pid).map_err(&fail)
        }
        Err(e) => Err(fail(e)),
    }
}

/// PID 1 of the sandbox.
fn sandbox_init(ctx: &Ctx) -> Result<i32, SetupError> {
    let cfg = &ctx.cfg;
    nix::sys::prctl::set_pdeathsig(Signal::SIGKILL).map_err(SetupError::from("pdeathsig"))?;

    if !ctx.off(Layer::UtsNs) {
        nix::unistd::sethostname(&cfg.policy.process.hostname)
            .map_err(SetupError::from(Layer::UtsNs))?;
    }
    if cfg.policy.network.mode == crate::policy::NetMode::Loopback && !ctx.off(Layer::NetNs) {
        sys::loopback_up().map_err(|e| SetupError::new(Layer::NetNs, format!("loopback: {e}")))?;
    }

    rootfs::build(&BuildInput {
        policy: &cfg.policy,
        layout: &cfg.layout,
        root: &cfg.root,
        disabled: &cfg.disabled,
        pid_ns: !ctx.off(Layer::PidNs),
    })?;
    ctx.layer(
        Layer::MountNs,
        LayerState::Active,
        format!("{} mounts", cfg.layout.binds.len()),
    );
    // Without the mount namespace there is no new root, so the layers that
    // shape it did not apply either. Say so instead of reporting them active.
    let rooted = if ctx.off(Layer::MountNs) {
        LayerState::Disabled
    } else {
        LayerState::Active
    };
    ctx.layer(Layer::RoMounts, rooted, "");
    let noexec = if cfg.policy.filesystem.exec_writable {
        "off by policy"
    } else {
        ""
    };
    ctx.layer(Layer::NoexecMounts, rooted, noexec);
    ctx.layer(
        Layer::BindCheck,
        rooted,
        "openat2 NO_SYMLINKS + inode check",
    );
    ctx.layer(
        Layer::LinkCheck,
        rooted,
        "no policy path passes through a symlink inside a writable path",
    );
    let pins = cfg.layout.binds.iter().filter(|b| b.pin).count();
    ctx.layer(
        Layer::BindPins,
        rooted,
        format!("{pins} directories pinned"),
    );
    ctx.layer(Layer::ProcSubset, rooted, "");

    nix::sys::prctl::set_no_new_privs().map_err(SetupError::from(Layer::NoNewPrivs))?;
    // Not dumpable: other processes of the sandbox cannot read /proc/1/environ,
    // /proc/1/mem and the like, whatever Landlock allows. Everything C1 forks
    // inherits the flag until it executes a new program.
    nix::sys::prctl::set_dumpable(false).map_err(SetupError::from(Layer::NoNewPrivs))?;
    ctx.layer(
        Layer::NoNewPrivs,
        LayerState::Active,
        "init is not dumpable",
    );
    if !ctx.off(Layer::Caps) {
        sys::drop_all_capabilities().map_err(SetupError::from(Layer::Caps))?;
    }
    ctx.layer(
        Layer::Caps,
        LayerState::Active,
        "bounding, ambient and permitted sets cleared",
    );

    let mut mask = SigSet::empty();
    mask.add(Signal::SIGCHLD);
    mask.thread_block().map_err(SetupError::from("signals"))?;
    let sfd = SignalFd::with_flags(&mask, SfdFlags::SFD_NONBLOCK | SfdFlags::SFD_CLOEXEC)
        .map_err(SetupError::from("signals"))?;

    let started = Instant::now();
    let child = match sys::fork().map_err(SetupError::from("fork"))? {
        Fork::Child => {
            drop(sfd);
            let _ = mask.thread_unblock();
            if let Err(e) = program(ctx) {
                emit(&Event::Failed { error: e });
            }
            std::process::exit(EXIT_SETUP_FAILED);
        }
        Fork::Parent(pid) => Pid::from_raw(pid),
    };

    let timeout = cfg.policy.process.timeout.0;
    let mut timed_out = false;
    let mut deadline = started + timeout;
    let mut status: Option<WaitStatus> = None;
    while status.is_none() {
        loop {
            match waitpid(None, Some(WaitPidFlag::WNOHANG)) {
                Ok(WaitStatus::StillAlive) | Err(nix::errno::Errno::ECHILD) => break,
                Ok(st) if st.pid() == Some(child) => status = Some(st),
                Ok(_) | Err(nix::errno::Errno::EINTR) => {}
                Err(_) => break,
            }
        }
        if status.is_some() {
            break;
        }
        let now = Instant::now();
        if now >= deadline {
            if timed_out {
                break; // killed once already and still not reaped: give up
            }
            timed_out = true;
            kill_tree(ctx, child);
            deadline = now + Duration::from_secs(5);
            continue;
        }
        let wait_ms = i32::try_from((deadline - now).as_millis().min(60_000)).unwrap_or(60_000);
        let mut fds = [PollFd::new(sfd.as_fd(), PollFlags::POLLIN)];
        let _ = poll(
            &mut fds,
            PollTimeout::try_from(wait_ms).unwrap_or(PollTimeout::NONE),
        );
        while let Ok(Some(_)) = sfd.read_signal() {}
    }

    // Anything the program left behind dies with the sandbox.
    if !ctx.off(Layer::TreeKill) || !ctx.off(Layer::PidNs) {
        kill_tree(ctx, child);
    }
    ctx.layer(
        Layer::TreeKill,
        LayerState::Active,
        if ctx.off(Layer::PidNs) {
            "process group"
        } else {
            "PID namespace"
        },
    );

    let (code, signal) = match status {
        Some(WaitStatus::Exited(_, c)) => (Some(c), None),
        Some(WaitStatus::Signaled(_, s, _)) => (None, Some(s as i32)),
        _ => (None, Some(Signal::SIGKILL as i32)),
    };
    let usage = getrusage(UsageWho::RUSAGE_CHILDREN).ok();
    let micros = |t: nix::sys::time::TimeVal| {
        u64::try_from(t.tv_sec() * 1_000_000 + t.tv_usec()).unwrap_or(0)
    };
    emit(&Event::Exited {
        code,
        signal,
        timed_out,
        user_us: usage.as_ref().map_or(0, |u| micros(u.user_time())),
        sys_us: usage.as_ref().map_or(0, |u| micros(u.system_time())),
        max_rss_kb: usage
            .as_ref()
            .map_or(0, |u| u64::try_from(u.max_rss()).unwrap_or(0)),
    });
    Ok(code.unwrap_or_else(|| 128 + signal.unwrap_or(9)))
}

/// Kills the program and everything it started.
fn kill_tree(ctx: &Ctx, program: Pid) {
    if !ctx.off(Layer::PidNs) {
        // Init of its own PID namespace: -1 means "every other process here".
        let _ = kill(Pid::from_raw(-1), Signal::SIGKILL);
    } else if !ctx.off(Layer::TreeKill) {
        let _ = killpg(program, Signal::SIGKILL);
        let _ = kill(program, Signal::SIGKILL);
    } else {
        let _ = kill(program, Signal::SIGKILL);
    }
}

fn find_program(argv0: &str, env: &[(String, String)]) -> Result<PathBuf, SetupError> {
    let exec_err = |m: String| SetupError::new("exec", m);
    let is_exec =
        |p: &Path| nix::unistd::access(p, nix::unistd::AccessFlags::X_OK).is_ok() && p.is_file();
    if argv0.contains('/') {
        let p = PathBuf::from(argv0);
        return if is_exec(&p) {
            Ok(p)
        } else {
            Err(exec_err(format!(
                "`{argv0}` not found or not executable inside the sandbox"
            )))
        };
    }
    let path = env
        .iter()
        .find(|(k, _)| k == "PATH")
        .map_or("/usr/local/bin:/usr/bin:/bin", |(_, v)| v.as_str());
    path.split(':')
        .filter(|d| !d.is_empty())
        .map(|d| Path::new(d).join(argv0))
        .find(|p| is_exec(p))
        .ok_or_else(|| {
            exec_err(format!(
                "`{argv0}` not found in PATH ({path}) inside the sandbox"
            ))
        })
}

fn to_cstring(s: &str, what: &str) -> Result<CString, SetupError> {
    CString::new(s).map_err(|_| SetupError::new("exec", format!("{what} contains a NUL byte")))
}

/// The program process: apply per-process limits and filters, then exec.
fn program(ctx: &Ctx) -> Result<(), SetupError> {
    let cfg = &ctx.cfg;
    let p = &cfg.policy;
    let argv0 = cfg
        .argv
        .first()
        .ok_or_else(|| SetupError::new("exec", "empty command"))?;
    let path = find_program(argv0, &cfg.env)?;
    let c_path = to_cstring(&path.to_string_lossy(), "program path")?;
    let c_args = cfg
        .argv
        .iter()
        .map(|a| to_cstring(a, "argument"))
        .collect::<Result<Vec<_>, _>>()?;
    let c_env = cfg
        .env
        .iter()
        .map(|(k, v)| to_cstring(&format!("{k}={v}"), "environment"))
        .collect::<Result<Vec<_>, _>>()?;

    setsid().map_err(SetupError::from("session"))?;
    ctx.layer(
        Layer::CleanEnv,
        LayerState::Active,
        format!("{} variables", cfg.env.len()),
    );

    let limit = |layer: Layer,
                 res: Resource,
                 soft: u64,
                 hard: u64,
                 detail: &str|
     -> Result<(), SetupError> {
        if ctx.off(layer) {
            ctx.layer(layer, LayerState::Disabled, "");
            return Ok(());
        }
        setrlimit(res, soft, hard).map_err(SetupError::from(layer))?;
        ctx.layer(layer, LayerState::Active, detail);
        Ok(())
    };
    setrlimit(Resource::RLIMIT_CORE, 0, 0).map_err(SetupError::from("core"))?;
    let unlimited = |l: Layer| ctx.layer(l, LayerState::Off, "not limited");
    match p.limits.cpu_time {
        Some(t) => {
            let s = t.0.as_secs();
            limit(
                Layer::CpuTime,
                Resource::RLIMIT_CPU,
                s,
                s + 1,
                &format!("RLIMIT_CPU {s}s"),
            )?;
        }
        None => unlimited(Layer::CpuTime),
    }
    match p.limits.file_size {
        Some(s) => limit(
            Layer::FileSize,
            Resource::RLIMIT_FSIZE,
            s.0,
            s.0,
            &format!("RLIMIT_FSIZE {s}"),
        )?,
        None => unlimited(Layer::FileSize),
    }
    match p.limits.open_files {
        Some(n) => limit(
            Layer::OpenFiles,
            Resource::RLIMIT_NOFILE,
            u64::from(n),
            u64::from(n),
            &format!("RLIMIT_NOFILE {n}"),
        )?,
        None => unlimited(Layer::OpenFiles),
    }
    match (p.limits.memory, cfg.memory_backend) {
        (Some(m), Backend::Rlimit) => limit(
            Layer::Memory,
            Resource::RLIMIT_AS,
            m.0,
            m.0,
            &format!("RLIMIT_AS {m} (address space, approximate)"),
        )?,
        (Some(m), Backend::Cgroup) => ctx.layer(
            Layer::Memory,
            LayerState::Active,
            format!("cgroup memory.max {m}"),
        ),
        _ => unlimited(Layer::Memory),
    }
    match (p.limits.pids, cfg.pids_backend) {
        (Some(n), Backend::Rlimit) => limit(
            Layer::Pids,
            Resource::RLIMIT_NPROC,
            u64::from(n),
            u64::from(n),
            &format!("RLIMIT_NPROC {n}"),
        )?,
        (Some(n), Backend::Cgroup) => ctx.layer(
            Layer::Pids,
            LayerState::Active,
            format!("cgroup pids.max {n}"),
        ),
        _ => unlimited(Layer::Pids),
    }
    ctx.layer(
        Layer::Disk,
        LayerState::Active,
        format!("/tmp limited to {}", p.filesystem.tmp_size),
    );

    chdir(&p.process.cwd).map_err(|e| {
        SetupError::new(
            "cwd",
            format!(
                "{}: {e} (the directory must exist inside the sandbox)",
                p.process.cwd.display()
            ),
        )
    })?;

    match sys::landlock_abi() {
        Some(abi) => {
            let rules = rootfs::landlock_rules(&cfg.layout, p, !ctx.off(Layer::MountNs));
            if ctx.off(Layer::Landlock) {
                ctx.layer(Layer::Landlock, LayerState::Disabled, "");
            } else {
                landlock::apply(&rules, abi).map_err(SetupError::from(Layer::Landlock))?;
                ctx.layer(
                    Layer::Landlock,
                    LayerState::Active,
                    format!("ABI {abi}, {} rules", rules.len()),
                );
            }
        }
        None if cfg.landlock_required => {
            return Err(SetupError::new(
                Layer::Landlock,
                "the kernel has no Landlock (policy `require.landlock` is true)",
            ));
        }
        None => ctx.layer(
            Layer::Landlock,
            LayerState::Unavailable,
            "kernel has no Landlock",
        ),
    }

    if ctx.off(Layer::Caps) {
        sys::retain_caps_across_exec().map_err(SetupError::from(Layer::Caps))?;
    }

    if let Some(fd) = STATUS.get() {
        fcntl(fd, FcntlArg::F_SETFD(FdFlag::FD_CLOEXEC)).map_err(SetupError::from("status"))?;
    }
    if ctx.off(Layer::FdClose) {
        ctx.layer(Layer::FdClose, LayerState::Disabled, "");
    } else {
        sys::close_from(4).map_err(SetupError::from(Layer::FdClose))?;
        ctx.layer(
            Layer::FdClose,
            LayerState::Active,
            "descriptors 4 and up closed",
        );
    }

    if ctx.off(Layer::Seccomp) {
        ctx.layer(Layer::Seccomp, LayerState::Disabled, "");
    } else {
        let unix = UnixSockets::for_landlock(sys::landlock_abi());
        let prog = seccomp::compile(&p.seccomp, p.filesystem.exec_writable, unix);
        sys::seccomp_install(prog.instructions()).map_err(SetupError::from(Layer::Seccomp))?;
        ctx.layer(
            Layer::Seccomp,
            LayerState::Active,
            format!(
                "{:?}, {} syscalls allowed{}",
                p.seccomp.profile,
                prog.allowed_count(),
                match unix {
                    UnixSockets::All => "",
                    UnixSockets::PairsOnly => ", Unix sockets only as pairs",
                }
            ),
        );
    }

    let err = execve(&c_path, &c_args, &c_env).err();
    Err(SetupError::new(
        "exec",
        format!(
            "{}: {}",
            path.display(),
            err.map_or_else(|| "failed".to_string(), |e| e.to_string())
        ),
    ))
}
