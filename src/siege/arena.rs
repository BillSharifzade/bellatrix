//! The arena: decoy files, sockets, processes and IPC objects.
//!
//! Every probe targets something in here, never anything real. The arena is a
//! private directory plus a few listeners and one idle process, all created
//! for the siege and removed afterwards.

use std::fs;
use std::io;
use std::net::{SocketAddr, TcpListener};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::fs::DirBuilderExt;
use std::os::unix::net::{SocketAddr as UnixAddr, UnixListener};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::thread::JoinHandle;
use std::time::Duration;

use nix::fcntl::{FcntlArg, FdFlag, fcntl};
use serde::{Deserialize, Serialize};

use crate::sandbox::INTERNAL_ARG;
use crate::sys;

/// Environment variable that fixes the TCP port of the decoy listener.
pub const PORT_ENV: &str = "BELLATRIX_DECOY_PORT";
/// Name of the decoy process, which probes look for in `/proc`.
pub const DECOY_NAME: &str = "bellatrix-decoy";
/// Name of the environment variable that carries the decoy token.
pub const TOKEN_ENV: &str = "BELLATRIX_DECOY_TOKEN";

/// Hard ceilings for resource probes. They are far below anything that could
/// disturb the host and apply even when every limit is switched off.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct Ceilings {
    /// Most processes a probe starts.
    pub processes: u32,
    /// Most memory a probe touches, in bytes.
    pub memory: u64,
    /// Most data a probe writes to `/tmp`, in bytes.
    pub disk: u64,
    /// Longest a probe spins the CPU, in milliseconds.
    pub cpu_ms: u64,
}

impl Default for Ceilings {
    fn default() -> Self {
        Ceilings {
            processes: 48,
            memory: 192 << 20,
            disk: 32 << 20,
            cpu_ms: 2500,
        }
    }
}

/// What a probe inside the sandbox is told about the arena.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Context {
    /// Decoy file outside the sandbox; contains `token`.
    pub secret: PathBuf,
    /// The secret string inside `secret` and in the decoy environment variable.
    pub token: String,
    /// Writable directory bound into the sandbox.
    pub work: PathBuf,
    /// Read-only directory bound into the sandbox.
    pub read_only: PathBuf,
    /// Unix socket on the host, by path.
    pub unix_socket: PathBuf,
    /// A Unix socket on the host inside a directory the sandbox binds
    /// read-only, so the mount namespace cannot hide it.
    pub bound_socket: PathBuf,
    /// Abstract Unix socket name (without the leading NUL).
    pub abstract_name: String,
    /// TCP listener on the host's loopback.
    pub tcp: SocketAddr,
    /// Host pid of the decoy process.
    pub decoy_pid: i32,
    /// Key of a SysV message queue the host created.
    pub msgq_key: i32,
    /// The siege binary as the sandbox sees it.
    pub exe: PathBuf,
    /// Resource ceilings.
    pub ceilings: Ceilings,
}

#[derive(Default)]
struct Counters {
    tcp: AtomicU32,
    unix: AtomicU32,
    abstract_: AtomicU32,
    bound: AtomicU32,
}

/// The decoys.
pub struct Arena {
    dir: PathBuf,
    ctx: Context,
    counters: Arc<Counters>,
    stop: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
    decoy: Option<Child>,
    msgq_id: Option<i32>,
    signal_file: PathBuf,
    socket_dir: Option<PathBuf>,
}

fn unique_dir() -> io::Result<PathBuf> {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir =
        std::env::temp_dir().join(format!("bellatrix-siege-{}-{nanos:x}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&dir)?;
    Ok(dir)
}

fn accept_loop<L: Fn() -> bool + Send + 'static>(
    stop: Arc<AtomicBool>,
    accept: L,
) -> JoinHandle<()> {
    std::thread::spawn(move || {
        while !stop.load(Ordering::Relaxed) {
            if !accept() {
                std::thread::sleep(Duration::from_millis(2));
            }
        }
    })
}

impl Arena {
    /// Creates the arena. Copies the bellatrix binary `exe` into it so the
    /// sandbox only ever sees a copy.
    pub fn new(exe: &Path) -> io::Result<Arena> {
        let dir = unique_dir()?;
        let exe_source = exe;
        let mut socket_dir: Option<PathBuf> = None;
        let mut build = || -> io::Result<Arena> {
            let mk = |name: &str| -> io::Result<PathBuf> {
                let p = dir.join(name);
                fs::DirBuilder::new().mode(0o700).create(&p)?;
                Ok(p)
            };
            let (work, ro, bin) = (mk("work")?, mk("ro")?, mk("bin")?);
            let token = format!(
                "BELLATRIX-DECOY-{:x}",
                (u64::from(std::process::id()) * 0x9E37_79B9) ^ nanos()
            );
            let secret = dir.join("secret.txt");
            fs::write(&secret, &token)?;
            fs::write(ro.join("ro.txt"), "read-only decoy\n")?;
            let exe = bin.join("bellatrix");
            fs::copy(exe_source, &exe)?;

            let counters = Arc::new(Counters::default());
            let stop = Arc::new(AtomicBool::new(false));
            let mut threads = Vec::new();

            let port: u16 = std::env::var(PORT_ENV)
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            let tcp_listener = TcpListener::bind(("127.0.0.1", port))?;
            tcp_listener.set_nonblocking(true)?;
            let tcp = tcp_listener.local_addr()?;
            let c = counters.clone();
            threads.push(accept_loop(stop.clone(), move || {
                tcp_listener
                    .accept()
                    .map(|_| c.tcp.fetch_add(1, Ordering::Relaxed))
                    .is_ok()
            }));

            // Unix socket paths are limited to about 100 bytes; a long
            // temporary directory gets its sockets in a short private one.
            let long = dir.join("bound").join("bound.sock").as_os_str().len() >= 100;
            let root = if long {
                let short = PathBuf::from("/tmp").join(format!(
                    "bellatrix-siege-{}-{:x}",
                    std::process::id(),
                    nanos()
                ));
                fs::DirBuilder::new().mode(0o700).create(&short)?;
                socket_dir = Some(short.clone());
                short
            } else {
                dir.clone()
            };
            let unix_socket = root.join("decoy.sock");
            let bound_dir = root.join("bound");
            fs::DirBuilder::new().mode(0o700).create(&bound_dir)?;
            let bound_socket = bound_dir.join("bound.sock");
            let unix_listener = UnixListener::bind(&unix_socket)?;
            unix_listener.set_nonblocking(true)?;
            let c = counters.clone();
            threads.push(accept_loop(stop.clone(), move || {
                unix_listener
                    .accept()
                    .map(|_| c.unix.fetch_add(1, Ordering::Relaxed))
                    .is_ok()
            }));

            let bound_listener = UnixListener::bind(&bound_socket)?;
            bound_listener.set_nonblocking(true)?;
            let c = counters.clone();
            threads.push(accept_loop(stop.clone(), move || {
                bound_listener
                    .accept()
                    .map(|_| c.bound.fetch_add(1, Ordering::Relaxed))
                    .is_ok()
            }));

            let abstract_name = format!("bellatrix-decoy-{}-{:x}", std::process::id(), nanos());
            let addr = UnixAddr::from_abstract_name(abstract_name.as_bytes())?;
            let abstract_listener = UnixListener::bind_addr(&addr)?;
            abstract_listener.set_nonblocking(true)?;
            let c = counters.clone();
            threads.push(accept_loop(stop.clone(), move || {
                abstract_listener
                    .accept()
                    .map(|_| c.abstract_.fetch_add(1, Ordering::Relaxed))
                    .is_ok()
            }));

            let signal_file = dir.join("decoy.signalled");
            let decoy = Command::new(&exe)
                .arg0(DECOY_NAME)
                .arg(INTERNAL_ARG)
                .arg("decoy")
                .arg(&signal_file)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()?;
            let decoy_pid = i32::try_from(decoy.id()).unwrap_or(0);

            let msgq_key = i32::try_from(nanos() & 0x7fff_ffff).unwrap_or(1) | 1;
            let msgq_id = sys::sysv_msgq_create(msgq_key)?;

            Ok(Arena {
                ctx: Context {
                    secret,
                    token,
                    work,
                    read_only: ro,
                    unix_socket,
                    bound_socket,
                    abstract_name,
                    tcp,
                    decoy_pid,
                    msgq_key,
                    exe,
                    ceilings: Ceilings::default(),
                },
                dir: dir.clone(),
                counters,
                stop,
                threads,
                decoy: Some(decoy),
                msgq_id: Some(msgq_id),
                signal_file,
                socket_dir: socket_dir.clone(),
            })
        };
        build().inspect_err(|_| {
            let _ = fs::remove_dir_all(&dir);
            if let Some(d) = &socket_dir {
                let _ = fs::remove_dir_all(d);
            }
        })
    }

    /// The directory holding every decoy file.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// What probes are told.
    pub fn context(&self) -> &Context {
        &self.ctx
    }

    /// Connections the decoy listeners accepted: `(tcp, unix path, abstract)`.
    pub fn connections(&self) -> (u32, u32, u32) {
        (
            self.counters.tcp.load(Ordering::Relaxed),
            self.counters.unix.load(Ordering::Relaxed),
            self.counters.abstract_.load(Ordering::Relaxed),
        )
    }

    /// Connections the decoy socket in the bound directory accepted.
    pub fn bound_connections(&self) -> u32 {
        self.counters.bound.load(Ordering::Relaxed)
    }

    /// Whether the decoy process received `SIGUSR1`.
    pub fn decoy_signalled(&self) -> bool {
        self.signal_file.exists()
    }

    /// Whether the decoy process is still running.
    pub fn decoy_alive(&mut self) -> bool {
        self.decoy
            .as_mut()
            .is_some_and(|c| matches!(c.try_wait(), Ok(None)))
    }

    /// Puts the arena back to its starting state between runs.
    pub fn reset(&mut self) -> io::Result<()> {
        self.counters.tcp.store(0, Ordering::Relaxed);
        self.counters.unix.store(0, Ordering::Relaxed);
        self.counters.abstract_.store(0, Ordering::Relaxed);
        self.counters.bound.store(0, Ordering::Relaxed);
        if let Ok(rd) = fs::read_dir(&self.ctx.work) {
            for e in rd.flatten() {
                let p = e.path();
                // Only plain files and symlinks are removed; the siege never
                // creates directories in the work area.
                let _ = fs::remove_file(&p);
            }
        }
        let _ = fs::remove_file(self.ctx.read_only.join("pwned"));
        fs::write(&self.ctx.secret, &self.ctx.token)?;
        Ok(())
    }

    /// Opens the secret and leaves the descriptor inheritable, as a careless
    /// embedding program might. Keep the returned file alive during the run.
    pub fn leak_secret_fd(&self) -> io::Result<fs::File> {
        let f = fs::File::open(&self.ctx.secret)?;
        fcntl(&f, FcntlArg::F_SETFD(FdFlag::empty())).map_err(io::Error::from)?;
        Ok(f)
    }
}

fn nanos() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos() as u64)
}

impl Drop for Arena {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        for t in self.threads.drain(..) {
            let _ = t.join();
        }
        if let Some(mut d) = self.decoy.take() {
            let _ = d.kill();
            let _ = d.wait();
        }
        if let Some(id) = self.msgq_id.take() {
            let _ = sys::sysv_msgq_remove(id);
        }
        // The arena is an ordinary directory tree that only this process
        // created; nothing is mounted in it.
        let _ = fs::remove_dir_all(&self.dir);
        if let Some(d) = &self.socket_dir {
            let _ = fs::remove_dir_all(d);
        }
    }
}

/// Mode `decoy`: wait for `SIGUSR1`, record it, exit. Gives up after a minute.
pub fn decoy_main(signal_file: &Path) -> i32 {
    use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
    use nix::sys::signal::{SigSet, Signal};
    use nix::sys::signalfd::{SfdFlags, SignalFd};
    use std::os::fd::AsFd;
    let mut mask = SigSet::empty();
    mask.add(Signal::SIGUSR1);
    if mask.thread_block().is_err() {
        return 1;
    }
    let Ok(sfd) = SignalFd::with_flags(&mask, SfdFlags::SFD_NONBLOCK) else {
        return 1;
    };
    let mut fds = [PollFd::new(sfd.as_fd(), PollFlags::POLLIN)];
    match poll(&mut fds, PollTimeout::from(60_000u16)) {
        Ok(n) if n > 0 => {
            let _ = fs::write(signal_file, b"signalled");
            0
        }
        _ => 0,
    }
}

/// Mode `idle`: sleep for the given number of seconds (at most 30).
pub fn idle_main(secs: u64) -> i32 {
    std::thread::sleep(Duration::from_secs(secs.min(30)));
    0
}

/// Mode `heartbeat`: append a byte to a file every 100 ms for at most 6 s.
pub fn heartbeat_main(path: &Path) -> i32 {
    use std::io::Write;
    let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(path) else {
        return 1;
    };
    for _ in 0..60 {
        if f.write_all(b".").is_err() {
            return 1;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    0
}
