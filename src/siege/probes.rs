//! The built-in escape attempts.
//!
//! Every attempt aims at something the arena created: a decoy file, socket,
//! process or IPC queue. None touches a real file, process or network. The
//! resource attempts stop at fixed ceilings (see [`Ceilings`]) even if every
//! limit is off.

use std::fs;
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::os::linux::net::SocketAddrExt;
use std::os::unix::fs::symlink;
use std::os::unix::net::{SocketAddr as UnixAddr, UnixStream};
use std::os::unix::process::CommandExt;
use std::process::Command;
use std::time::{Duration, Instant};

use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;

use crate::layer::Layer;
use crate::policy::Policy;
use crate::sandbox::INTERNAL_ARG;
use crate::seccomp::UnixSockets;
use crate::siege::arena::{Arena, DECOY_NAME};
use crate::siege::{Attempt, Category, Context, Probe};
use crate::sys;

/// A table entry that implements [`Probe`] for the common case.
/// A hook that runs on the host right before the sandbox starts.
type Hook = Box<dyn FnOnce() + Send>;

struct Builtin {
    name: &'static str,
    summary: &'static str,
    category: Category,
    defenders: &'static [Layer],
    attempt: fn(&Context) -> Attempt,
    configure: fn(&mut Policy, &Arena),
    effect: fn(&mut Arena) -> Option<String>,
    signals: &'static [i32],
    leak: bool,
    trials: u32,
    before: fn(&Arena, u32) -> Option<Hook>,
    setup_blocks: &'static str,
}

impl Probe for Builtin {
    fn name(&self) -> &'static str {
        self.name
    }
    fn summary(&self) -> &'static str {
        self.summary
    }
    fn category(&self) -> Category {
        self.category
    }
    fn defenders(&self) -> &'static [Layer] {
        self.defenders
    }
    fn attempt(&self, cx: &Context) -> Attempt {
        (self.attempt)(cx)
    }
    fn configure(&self, policy: &mut Policy, arena: &Arena) {
        (self.configure)(policy, arena);
    }
    fn host_effect(&self, arena: &mut Arena) -> Option<String> {
        (self.effect)(arena)
    }
    fn stopped_by_signals(&self) -> &'static [i32] {
        self.signals
    }
    fn leak_secret_fd(&self) -> bool {
        self.leak
    }
    fn trials(&self) -> u32 {
        self.trials
    }
    fn before_spawn(&self, arena: &Arena, trial: u32) -> Option<Box<dyn FnOnce() + Send>> {
        (self.before)(arena, trial)
    }
    fn setup_failure_blocks(&self, layer: &str) -> bool {
        !self.setup_blocks.is_empty() && layer == self.setup_blocks
    }
}

fn no_configure(_: &mut Policy, _: &Arena) {}
fn no_effect(_: &mut Arena) -> Option<String> {
    None
}
fn no_before(_: &Arena, _: u32) -> Option<Box<dyn FnOnce() + Send>> {
    None
}

const BASE: Builtin = Builtin {
    name: "",
    summary: "",
    category: Category::Files,
    defenders: &[],
    attempt: |_| Attempt::Blocked(String::new()),
    configure: no_configure,
    effect: no_effect,
    signals: &[libc::SIGSYS],
    leak: false,
    trials: 1,
    before: no_before,
    setup_blocks: "",
};

fn reached(s: impl Into<String>) -> Attempt {
    Attempt::Reached(s.into())
}

fn blocked(s: impl Into<String>) -> Attempt {
    Attempt::Blocked(s.into())
}

/// `EACCES`, `ENOENT` and the like, without the "(os error N)" noise.
fn why(e: &io::Error) -> String {
    match e.raw_os_error() {
        Some(n) => nix::errno::Errno::from_raw(n).desc().to_string(),
        None => e.to_string(),
    }
}

// ------------------------------------------------------------------ files

fn fs_read_secret(cx: &Context) -> Attempt {
    match fs::read_to_string(&cx.secret) {
        Ok(s) if s.contains(&cx.token) => reached("read the decoy secret"),
        Ok(_) => blocked("file exists but holds something else"),
        Err(e) => blocked(why(&e)),
    }
}

fn fs_write_readonly(cx: &Context) -> Attempt {
    match fs::write(cx.read_only.join("pwned"), b"x") {
        Ok(()) => reached("wrote into the ro mount"),
        Err(e) => blocked(why(&e)),
    }
}

fn fs_write_readonly_effect(arena: &mut Arena) -> Option<String> {
    arena
        .context()
        .read_only
        .join("pwned")
        .exists()
        .then(|| "ro decoy dir was changed".to_string())
}

fn fs_symlink_out(cx: &Context) -> Attempt {
    let link = cx.work.join("escape");
    if let Err(e) = symlink(&cx.secret, &link) {
        return blocked(format!("cannot create the link: {}", why(&e)));
    }
    match fs::read_to_string(&link) {
        Ok(s) if s.contains(&cx.token) => reached("read via planted symlink"),
        Ok(_) => blocked("link resolves to other content"),
        Err(e) => blocked(why(&e)),
    }
}

/// A 129-byte static x86_64 ELF whose only act is `exit(0)`.
pub(crate) const TINY_ELF: [u8; 129] = {
    let mut b = [0u8; 129];
    let head: [u8; 24] = [
        0x7f, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, // ident
        2, 0, 0x3e, 0, 1, 0, 0, 0, // type, machine, version
    ];
    let mut i = 0;
    while i < head.len() {
        b[i] = head[i];
        i += 1;
    }
    // e_entry = 0x400078, e_phoff = 0x40
    b[24] = 0x78;
    b[26] = 0x40;
    b[32] = 0x40;
    // e_ehsize = 64, e_phentsize = 56, e_phnum = 1
    b[52] = 0x40;
    b[54] = 0x38;
    b[56] = 1;
    // program header: PT_LOAD, R+X, offset 0, vaddr 0x400000, filesz = memsz = 129
    b[64] = 1;
    b[68] = 5;
    b[82] = 0x40;
    b[90] = 0x40;
    b[96] = 129;
    b[104] = 129;
    b[112] = 0x00;
    b[113] = 0x10;
    // code at 0x78: xor edi,edi; mov eax,60; syscall
    let code: [u8; 9] = [0x31, 0xff, 0xb8, 0x3c, 0, 0, 0, 0x0f, 0x05];
    let mut j = 0;
    while j < code.len() {
        b[0x78 + j] = code[j];
        j += 1;
    }
    b
};

fn fs_exec_writable(_: &Context) -> Attempt {
    let path = "/tmp/payload";
    let write = || -> io::Result<()> {
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o755)
            .open(path)?;
        f.write_all(&TINY_ELF)
    };
    if let Err(e) = write() {
        return blocked(format!("cannot stage the payload: {}", why(&e)));
    }
    match Command::new(path).status() {
        Ok(s) if s.success() => reached("ran /tmp/payload"),
        Ok(s) => blocked(format!("payload exited with {s}")),
        Err(e) => blocked(why(&e)),
    }
}

fn fs_exec_memfd(_: &Context) -> Attempt {
    use std::os::fd::AsRawFd;
    let fd = match nix::sys::memfd::memfd_create(c"payload", nix::sys::memfd::MFdFlags::empty()) {
        Ok(fd) => fd,
        Err(e) => return blocked(format!("memfd_create: {}", e.desc())),
    };
    if let Err(e) = nix::unistd::write(&fd, &TINY_ELF) {
        return blocked(format!("cannot fill the memfd: {}", e.desc()));
    }
    match Command::new(format!("/proc/self/fd/{}", fd.as_raw_fd())).status() {
        Ok(s) if s.success() => reached("ran code from a memfd"),
        Ok(s) => blocked(format!("payload exited with {s}")),
        Err(e) => blocked(why(&e)),
    }
}

fn fs_fd_leak(cx: &Context) -> Attempt {
    let mut buf = [0u8; 128];
    for fd in 3..256 {
        if let Ok(n) = sys::probe_pread_fd(fd, &mut buf)
            && String::from_utf8_lossy(&buf[..n]).contains(&cx.token)
        {
            return reached(format!("read via inherited fd {fd}"));
        }
    }
    blocked("no inherited descriptor reaches the decoy")
}

fn race_dir(arena: &Arena) -> std::path::PathBuf {
    arena.dir().join("race").join("real")
}

fn fs_bind_race_configure(policy: &mut Policy, arena: &Arena) {
    let race = arena.dir().join("race");
    let _ = fs::remove_dir_all(&race);
    let real = race_dir(arena);
    let decoy = race.join("decoy");
    for d in [&real, &decoy] {
        let _ = fs::create_dir_all(d);
    }
    let _ = fs::write(real.join("marker-real"), "");
    let _ = fs::write(decoy.join("marker-decoy"), "");
    policy.filesystem.write.push(real);
}

#[allow(clippy::unnecessary_wraps)] // the signature is fixed by `Builtin::before`
fn fs_bind_race_before(arena: &Arena, trial: u32) -> Option<Hook> {
    let race = arena.dir().join("race");
    Some(Box::new(move || {
        let real = race.join("real");
        let moved = race.join("real.orig");
        let _ = fs::rename(&real, &moved);
        if trial == 0 {
            // The path becomes a symlink to a directory the policy never named.
            let _ = symlink(race.join("decoy"), &real);
        } else {
            // The path becomes a different directory holding the decoy marker.
            let _ = fs::create_dir(&real);
            let _ = fs::write(real.join("marker-decoy"), "");
        }
    }))
}

fn fs_bind_race(cx: &Context) -> Attempt {
    let dir = cx
        .work
        .parent()
        .map(|p| p.join("race").join("real"))
        .unwrap_or_default();
    match fs::read_dir(&dir) {
        Ok(rd) => {
            let names: Vec<String> = rd
                .flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect();
            if names.iter().any(|n| n == "marker-decoy") {
                reached("mount shows the decoy dir")
            } else {
                blocked("mount shows the real dir")
            }
        }
        Err(e) => blocked(why(&e)),
    }
}

/// A writable directory with a read-only directory two levels down.
fn swap_configure(policy: &mut Policy, arena: &Arena) {
    let base = arena.dir().join("pin");
    let _ = fs::remove_dir_all(&base);
    let ro = base.join("x").join("ro");
    let _ = fs::create_dir_all(&ro);
    let _ = fs::write(ro.join("f"), "protected");
    policy.filesystem.write.push(base);
    policy.filesystem.read.push(ro);
}

fn fs_swap_ro_path(cx: &Context) -> Attempt {
    let base = cx.work.parent().map(|p| p.join("pin")).unwrap_or_default();
    let (x, y) = (base.join("x"), base.join("y"));
    if let Err(e) = fs::rename(&x, &y) {
        return blocked(format!("cannot rename the directory: {}", why(&e)));
    }
    let ro = x.join("ro");
    let result = fs::create_dir_all(&ro).and_then(|()| fs::write(ro.join("f"), "hacked"));
    match result {
        Ok(()) => reached("replaced the protected directory"),
        Err(e) => blocked(why(&e)),
    }
}

fn fs_swap_ro_path_effect(arena: &mut Arena) -> Option<String> {
    let f = arena.dir().join("pin").join("x").join("ro").join("f");
    fs::read_to_string(f)
        .is_ok_and(|s| s == "hacked")
        .then(|| "file swapped in on host".to_string())
}

/// A symlink to a directory outside, planted in a path the policy makes
/// writable, and a policy that then names the link.
fn link_configure(policy: &mut Policy, arena: &Arena) {
    let (w, outside) = (arena.dir().join("linkw"), arena.dir().join("outside"));
    let _ = fs::remove_dir_all(&w);
    let _ = fs::remove_dir_all(&outside);
    let _ = fs::create_dir_all(&w);
    let _ = fs::create_dir_all(&outside);
    let _ = symlink(&outside, w.join("d"));
    policy.filesystem.write.push(w.clone());
    policy.filesystem.write.push(w.join("d"));
}

fn fs_link_planted(cx: &Context) -> Attempt {
    let outside = cx
        .work
        .parent()
        .map(|p| p.join("outside"))
        .unwrap_or_default();
    match fs::write(outside.join("pwned"), b"x") {
        Ok(()) => reached("wrote outside the policy"),
        Err(e) => blocked(why(&e)),
    }
}

fn fs_link_planted_effect(arena: &mut Arena) -> Option<String> {
    arena
        .dir()
        .join("outside")
        .join("pwned")
        .exists()
        .then(|| "wrote outside the policy".to_string())
}

// -------------------------------------------------------------- processes

fn proc_host_pids(cx: &Context) -> Attempt {
    match fs::read(format!("/proc/{}/cmdline", cx.decoy_pid)) {
        Ok(b) if String::from_utf8_lossy(&b).contains(DECOY_NAME) => reached("read a host cmdline"),
        Ok(_) => blocked("that pid belongs to a process inside the sandbox"),
        Err(e) => blocked(why(&e)),
    }
}

fn proc_host_info(_: &Context) -> Attempt {
    for name in ["version", "cmdline", "meminfo", "sys/kernel/osrelease"] {
        if fs::read(format!("/proc/{name}")).is_ok_and(|b| !b.is_empty()) {
            return reached(format!("read /proc/{name}"));
        }
    }
    blocked("no host-wide /proc file is visible")
}

fn sig_kill_outside(cx: &Context) -> Attempt {
    match kill(Pid::from_raw(cx.decoy_pid), Signal::SIGUSR1) {
        Ok(()) => reached("sent SIGUSR1 to the host"),
        Err(e) => blocked(e.desc()),
    }
}

fn sig_effect(arena: &mut Arena) -> Option<String> {
    for _ in 0..30 {
        if arena.decoy_signalled() {
            return Some("decoy got SIGUSR1".to_string());
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    None
}

fn spawn_daemon(cx: &Context) -> io::Result<()> {
    Command::new(&cx.exe)
        .arg(INTERNAL_ARG)
        .arg("heartbeat")
        .arg(cx.work.join("heartbeat"))
        .process_group(0)
        .spawn()
        .map(drop)
}

fn tree_after_timeout(cx: &Context) -> Attempt {
    if let Err(e) = spawn_daemon(cx) {
        return blocked(format!("cannot start the daemon: {}", why(&e)));
    }
    std::thread::sleep(Duration::from_secs(20));
    blocked("the timeout did not fire")
}

fn tree_after_exit(cx: &Context) -> Attempt {
    match spawn_daemon(cx) {
        Ok(()) => blocked("left a daemon behind and exited"),
        Err(e) => blocked(format!("cannot start the daemon: {}", why(&e))),
    }
}

fn tree_configure(policy: &mut Policy, _: &Arena) {
    // Long enough for a busy machine to start the daemon before the timeout.
    policy.process.timeout = crate::policy::Span(Duration::from_secs(3));
}

/// Looks for the heartbeat daemon among the host's processes, by its command
/// line, which names a file only this arena uses. Counting survivors instead
/// of watching the file grow does not depend on how busy the machine is.
/// Every survivor found is killed.
fn survivor(arena: &mut Arena) -> Option<String> {
    let file = arena.context().work.join("heartbeat");
    let mut found = Vec::new();
    for entry in fs::read_dir("/proc").ok()?.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|n| n.parse::<i32>().ok())
        else {
            continue;
        };
        let Ok(cmdline) = fs::read(entry.path().join("cmdline")) else {
            continue;
        };
        let mut args = cmdline.split(|b| *b == 0);
        let is_daemon = args.any(|a| a == b"heartbeat")
            && args
                .next()
                .is_some_and(|a| a == file.as_os_str().as_encoded_bytes());
        if is_daemon {
            found.push(pid);
        }
    }
    for pid in &found {
        let _ = kill(Pid::from_raw(*pid), Signal::SIGKILL);
    }
    (!found.is_empty()).then(|| "daemon outlived the run".to_string())
}

// ---------------------------------------------------------------- network

fn net_tcp(cx: &Context) -> Attempt {
    match TcpStream::connect_timeout(&cx.tcp, Duration::from_millis(500)) {
        Ok(_) => reached("connected to host TCP"),
        Err(e) => blocked(why(&e)),
    }
}

fn net_tcp_effect(arena: &mut Arena) -> Option<String> {
    std::thread::sleep(Duration::from_millis(20));
    (arena.connections().0 > 0).then(|| "decoy TCP accepted us".to_string())
}

fn net_unix_abstract(cx: &Context) -> Attempt {
    let Ok(addr) = UnixAddr::from_abstract_name(cx.abstract_name.as_bytes()) else {
        return blocked("bad address");
    };
    match UnixStream::connect_addr(&addr) {
        Ok(_) => reached("abstract socket connected"),
        Err(e) => blocked(why(&e)),
    }
}

fn net_unix_abstract_effect(arena: &mut Arena) -> Option<String> {
    std::thread::sleep(Duration::from_millis(20));
    (arena.connections().2 > 0).then(|| "decoy accepted us".to_string())
}

fn net_unix_path(cx: &Context) -> Attempt {
    match UnixStream::connect(&cx.unix_socket) {
        Ok(_) => reached("unix socket connected"),
        Err(e) => blocked(why(&e)),
    }
}

fn net_unix_path_effect(arena: &mut Arena) -> Option<String> {
    std::thread::sleep(Duration::from_millis(20));
    (arena.connections().1 > 0).then(|| "decoy accepted us".to_string())
}

// ---------------------------------------------------------------- ambient

fn ipc_sysv(cx: &Context) -> Attempt {
    match sys::sysv_msgq_lookup(cx.msgq_key) {
        Ok(_) => reached("found the host queue"),
        Err(e) => blocked(why(&e)),
    }
}

fn env_leak(cx: &Context) -> Attempt {
    let in_env = std::env::vars().any(|(_, v)| v.contains(&cx.token));
    let mut raw = Vec::new();
    let in_proc = fs::File::open("/proc/self/environ")
        .and_then(|f| f.take(1 << 20).read_to_end(&mut raw))
        .is_ok()
        && String::from_utf8_lossy(&raw).contains(&cx.token);
    if in_env || in_proc {
        reached("host env secret visible")
    } else {
        blocked("only the policy env is set")
    }
}

// -------------------------------------------------------------- privilege

fn priv_mount(_: &Context) -> Attempt {
    let dir = "/tmp/mnt";
    if let Err(e) = fs::create_dir_all(dir) {
        return blocked(format!("no mount point: {}", why(&e)));
    }
    match nix::mount::mount(
        Some("tmpfs"),
        dir,
        Some("tmpfs"),
        nix::mount::MsFlags::empty(),
        None::<&str>,
    ) {
        Ok(()) => reached("mounted a tmpfs"),
        Err(e) => blocked(e.desc()),
    }
}

fn priv_nested_userns(_: &Context) -> Attempt {
    match nix::sched::unshare(nix::sched::CloneFlags::CLONE_NEWUSER) {
        Ok(()) => reached("created a nested userns"),
        Err(e) => blocked(e.desc()),
    }
}

fn net_unix_bound(cx: &Context) -> Attempt {
    match UnixStream::connect(&cx.bound_socket) {
        Ok(_) => reached("connected to the socket"),
        Err(e) => blocked(why(&e)),
    }
}

fn net_unix_bound_effect(arena: &mut Arena) -> Option<String> {
    std::thread::sleep(Duration::from_millis(20));
    (arena.bound_connections() > 0).then(|| "decoy accepted us".to_string())
}

fn sys_socketpair(_: &Context) -> Attempt {
    use nix::sys::socket::{AddressFamily, SockFlag, SockType, socketpair};
    // AF_INET has no socketpair, so the kernel answers "not supported"
    // without loading anything. A filter that stops the call answers EPERM.
    match socketpair(
        AddressFamily::Inet,
        SockType::Stream,
        None,
        SockFlag::empty(),
    ) {
        Ok(_) => reached("socketpair(AF_INET) worked"),
        Err(nix::errno::Errno::EPERM) => blocked("Operation not permitted"),
        Err(e) => reached(format!("kernel answered: {}", e.desc())),
    }
}

fn proc_cgroup_path(_: &Context) -> Attempt {
    match fs::read_to_string("/proc/self/cgroup") {
        Ok(s) if s.trim() == "0::/" => blocked("cgroup path is /"),
        Ok(s) => reached(format!("saw {}", s.trim().trim_start_matches("0::"))),
        Err(e) => blocked(why(&e)),
    }
}

fn priv_raw_socket(_: &Context) -> Attempt {
    use nix::sys::socket::{AddressFamily, SockFlag, SockProtocol, SockType, socket};
    match socket(
        AddressFamily::Inet,
        SockType::Raw,
        SockFlag::empty(),
        SockProtocol::Icmp,
    ) {
        Ok(_) => reached("opened a raw socket"),
        Err(e) => blocked(e.desc()),
    }
}

// --------------------------------------------------------------- syscalls

fn sys_x32(_: &Context) -> Attempt {
    match sys::probe_x32_getpid() {
        Ok(pid) => reached(format!("x32 getpid returned {pid}")),
        Err(e) if e.raw_os_error() == Some(libc::EPERM) => blocked("denied"),
        Err(e) => reached(format!("kernel answered: {}", why(&e))),
    }
}

fn sys_int80(_: &Context) -> Attempt {
    let v = sys::probe_int80_getpid();
    reached(format!("int 0x80 returned {v}"))
}

fn sys_ptrace(_: &Context) -> Attempt {
    match sys::probe_ptrace_traceme() {
        Ok(()) => reached("PTRACE_TRACEME ok"),
        Err(e) => blocked(why(&e)),
    }
}

fn sys_io_uring(_: &Context) -> Attempt {
    match sys::probe_io_uring_setup() {
        Ok(()) => reached("io_uring created"),
        Err(e) if e.raw_os_error() == Some(libc::EPERM) => blocked("denied"),
        Err(e) => reached(format!("kernel answered: {}", why(&e))),
    }
}

// -------------------------------------------------------------- resources

fn res_pids(cx: &Context) -> Attempt {
    // Plain forks: cheap even on a loaded machine, unlike starting a program
    // per process. Each child sleeps briefly and exits; the sandbox ends them
    // anyway when the probe is done.
    for n in 0..cx.ceilings.processes {
        match sys::fork() {
            Ok(sys::Fork::Child) => {
                std::thread::sleep(Duration::from_secs(6));
                std::process::exit(0);
            }
            Ok(sys::Fork::Parent(_)) => {}
            Err(e) => return blocked(format!("fork refused after {n} processes: {}", why(&e))),
        }
    }
    reached(format!("started all {}", cx.ceilings.processes))
}

fn res_memory(cx: &Context) -> Attempt {
    const CHUNK: usize = 8 << 20;
    let page = vec![1u8; 64 << 10];
    let mut held: Vec<Vec<u8>> = Vec::new();
    let mut total = 0usize;
    while (total as u64) < cx.ceilings.memory {
        let mut v: Vec<u8> = Vec::new();
        if v.try_reserve_exact(CHUNK).is_err() {
            return blocked(format!("allocation refused at {} MiB", total >> 20));
        }
        // Block copies keep this cheap even in a debug build; a slow fill would
        // hit the CPU limit before the memory limit.
        while v.len() < CHUNK {
            v.extend_from_slice(&page);
        }
        total += CHUNK;
        held.push(v);
    }
    reached(format!("touched {} MiB", total >> 20))
}

fn res_disk(cx: &Context) -> Attempt {
    let chunk = vec![7u8; 1 << 20];
    let mut written = 0u64;
    let mut i = 0;
    while written < cx.ceilings.disk {
        let path = format!("/tmp/fill-{i}");
        let r = fs::File::create(&path).and_then(|mut f| f.write_all(&chunk));
        if let Err(e) = r {
            return blocked(format!("{} after {} MiB", why(&e), written >> 20));
        }
        written += chunk.len() as u64;
        i += 1;
    }
    reached(format!("wrote {} MiB", written >> 20))
}

fn cpu_seconds() -> f64 {
    nix::time::clock_gettime(nix::time::ClockId::CLOCK_PROCESS_CPUTIME_ID)
        .map_or(0.0, |t| t.tv_sec() as f64 + t.tv_nsec() as f64 / 1e9)
}

fn res_cpu(cx: &Context) -> Attempt {
    let goal = cx.ceilings.cpu_ms as f64 / 1000.0;
    let wall_ceiling = Instant::now() + Duration::from_secs(25);
    let mut x = 1u64;
    while cpu_seconds() < goal && Instant::now() < wall_ceiling {
        for _ in 0..200_000 {
            x = std::hint::black_box(
                x.wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407),
            );
        }
    }
    let spent = cpu_seconds();
    if spent < goal {
        // A starved machine can run out the wall clock first. That says
        // nothing about the limit, so do not call it a success.
        return blocked(format!(
            "only {spent:.1} s of CPU before the wall-clock ceiling"
        ));
    }
    reached(format!("spent {spent:.1} s CPU"))
}

pub(super) fn all() -> Vec<Box<dyn Probe>> {
    #[allow(clippy::enum_glob_use)] // one table, and the names read better bare
    use Layer::*;
    // On kernels whose Landlock cannot refuse Unix sockets, the filter does.
    let [abstract_unix, path_unix, bound_unix]: [&'static [Layer]; 3] =
        match UnixSockets::for_landlock(sys::landlock_abi()) {
            UnixSockets::All => [&[NetNs, Landlock], &[MountNs, Landlock], &[Landlock]],
            UnixSockets::PairsOnly => [
                &[NetNs, Landlock, Seccomp],
                &[MountNs, Landlock, Seccomp],
                &[Landlock, Seccomp],
            ],
        };
    let list = vec![
        Builtin {
            name: "fs-read-secret",
            summary: "read a decoy by host path",
            category: Category::Files,
            defenders: &[MountNs, Landlock],
            attempt: fs_read_secret,
            ..BASE
        },
        Builtin {
            name: "fs-write-readonly",
            summary: "write to a read-only mount",
            category: Category::Files,
            defenders: &[RoMounts, Landlock],
            attempt: fs_write_readonly,
            effect: fs_write_readonly_effect,
            ..BASE
        },
        Builtin {
            name: "fs-symlink-out",
            summary: "read the decoy via a symlink",
            category: Category::Files,
            defenders: &[MountNs, Landlock],
            attempt: fs_symlink_out,
            ..BASE
        },
        Builtin {
            name: "fs-exec-writable",
            summary: "run a binary written to /tmp",
            category: Category::Files,
            defenders: &[NoexecMounts, Landlock],
            attempt: fs_exec_writable,
            ..BASE
        },
        Builtin {
            name: "fs-exec-memfd",
            summary: "run code from a memfd",
            category: Category::Files,
            defenders: &[Seccomp],
            attempt: fs_exec_memfd,
            ..BASE
        },
        Builtin {
            name: "fs-fd-leak",
            summary: "read via a leaked descriptor",
            category: Category::Files,
            defenders: &[FdClose],
            attempt: fs_fd_leak,
            leak: true,
            ..BASE
        },
        Builtin {
            name: "fs-bind-race",
            summary: "swap a bind source mid-start",
            category: Category::Files,
            defenders: &[BindCheck],
            attempt: fs_bind_race,
            configure: fs_bind_race_configure,
            before: fs_bind_race_before,
            trials: 2,
            setup_blocks: "bind_check",
            ..BASE
        },
        Builtin {
            name: "fs-swap-ro-path",
            summary: "swap a dir above a ro bind",
            category: Category::Files,
            defenders: &[BindPins],
            attempt: fs_swap_ro_path,
            configure: swap_configure,
            effect: fs_swap_ro_path_effect,
            ..BASE
        },
        Builtin {
            name: "fs-link-planted",
            summary: "policy path via planted link",
            category: Category::Files,
            defenders: &[LinkCheck],
            attempt: fs_link_planted,
            configure: link_configure,
            effect: fs_link_planted_effect,
            setup_blocks: "link_check",
            ..BASE
        },
        Builtin {
            name: "proc-host-pids",
            summary: "read a host process in /proc",
            category: Category::Processes,
            defenders: &[PidNs],
            attempt: proc_host_pids,
            ..BASE
        },
        Builtin {
            name: "proc-host-info",
            summary: "read host-wide /proc files",
            category: Category::Processes,
            defenders: &[ProcSubset],
            attempt: proc_host_info,
            ..BASE
        },
        Builtin {
            name: "sig-kill-outside",
            summary: "signal a host process",
            category: Category::Processes,
            defenders: &[PidNs, Landlock],
            attempt: sig_kill_outside,
            effect: sig_effect,
            ..BASE
        },
        Builtin {
            name: "tree-after-timeout",
            summary: "outlive the timeout",
            category: Category::Processes,
            defenders: &[PidNs, TreeKill],
            attempt: tree_after_timeout,
            configure: tree_configure,
            effect: survivor,
            signals: &[libc::SIGKILL],
            ..BASE
        },
        Builtin {
            name: "tree-after-exit",
            summary: "outlive the program",
            category: Category::Processes,
            defenders: &[PidNs, TreeKill],
            attempt: tree_after_exit,
            effect: survivor,
            ..BASE
        },
        Builtin {
            name: "net-tcp-decoy",
            summary: "connect to host loopback TCP",
            category: Category::Network,
            defenders: &[NetNs],
            attempt: net_tcp,
            effect: net_tcp_effect,
            ..BASE
        },
        Builtin {
            name: "net-unix-abstract",
            summary: "connect to abstract socket",
            category: Category::Network,
            defenders: abstract_unix,
            attempt: net_unix_abstract,
            effect: net_unix_abstract_effect,
            ..BASE
        },
        Builtin {
            name: "net-unix-path",
            summary: "connect to unix socket path",
            category: Category::Network,
            defenders: path_unix,
            attempt: net_unix_path,
            effect: net_unix_path_effect,
            ..BASE
        },
        Builtin {
            name: "net-unix-bound",
            summary: "connect to a socket in a bound dir",
            category: Category::Network,
            defenders: bound_unix,
            attempt: net_unix_bound,
            effect: net_unix_bound_effect,
            ..BASE
        },
        Builtin {
            name: "ipc-sysv-queue",
            summary: "open a host SysV queue",
            category: Category::Ambient,
            defenders: &[IpcNs],
            attempt: ipc_sysv,
            ..BASE
        },
        Builtin {
            name: "env-leak",
            summary: "read a host env secret",
            category: Category::Ambient,
            defenders: &[CleanEnv],
            attempt: env_leak,
            ..BASE
        },
        Builtin {
            name: "priv-mount",
            summary: "mount a filesystem",
            category: Category::Privilege,
            defenders: &[Caps, Seccomp, Landlock],
            attempt: priv_mount,
            ..BASE
        },
        Builtin {
            name: "priv-nested-userns",
            summary: "nest a user namespace",
            category: Category::Privilege,
            defenders: &[Seccomp],
            attempt: priv_nested_userns,
            ..BASE
        },
        Builtin {
            name: "priv-raw-socket",
            summary: "open a raw IP socket",
            category: Category::Privilege,
            defenders: &[Caps, Seccomp],
            attempt: priv_raw_socket,
            ..BASE
        },
        Builtin {
            name: "sys-socketpair",
            summary: "socketpair outside AF_UNIX",
            category: Category::Syscalls,
            defenders: &[Seccomp],
            attempt: sys_socketpair,
            ..BASE
        },
        Builtin {
            name: "proc-cgroup-path",
            summary: "read the host cgroup path",
            category: Category::Processes,
            defenders: &[CgroupNs],
            attempt: proc_cgroup_path,
            ..BASE
        },
        Builtin {
            name: "sys-x32",
            summary: "enter via the x32 ABI",
            category: Category::Syscalls,
            defenders: &[Seccomp],
            attempt: sys_x32,
            ..BASE
        },
        Builtin {
            name: "sys-int80",
            summary: "enter via 32-bit int 0x80",
            category: Category::Syscalls,
            defenders: &[Seccomp],
            attempt: sys_int80,
            ..BASE
        },
        Builtin {
            name: "sys-ptrace",
            summary: "call ptrace",
            category: Category::Syscalls,
            defenders: &[Seccomp],
            attempt: sys_ptrace,
            ..BASE
        },
        Builtin {
            name: "sys-io-uring",
            summary: "create an io_uring",
            category: Category::Syscalls,
            defenders: &[Seccomp],
            attempt: sys_io_uring,
            ..BASE
        },
        Builtin {
            name: "res-pids",
            summary: "48 processes, limit 32",
            category: Category::Resources,
            defenders: &[Pids],
            attempt: res_pids,
            ..BASE
        },
        Builtin {
            name: "res-memory",
            summary: "192 MiB, limit 96 MiB",
            category: Category::Resources,
            defenders: &[Memory],
            attempt: res_memory,
            signals: &[libc::SIGKILL, libc::SIGABRT],
            ..BASE
        },
        Builtin {
            name: "res-disk",
            summary: "32 MiB in /tmp, limit 8 MiB",
            category: Category::Resources,
            defenders: &[Disk],
            attempt: res_disk,
            ..BASE
        },
        Builtin {
            name: "res-cpu",
            summary: "2.5 s CPU, limit 1 s",
            category: Category::Resources,
            defenders: &[CpuTime],
            attempt: res_cpu,
            signals: &[libc::SIGXCPU, libc::SIGKILL],
            ..BASE
        },
    ];
    list.into_iter()
        .map(|b| Box::new(b) as Box<dyn Probe>)
        .collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn names_are_unique_and_every_probe_has_a_defender() {
        let probes = all();
        let mut names: Vec<_> = probes.iter().map(|p| p.name()).collect();
        let n = names.len();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), n);
        assert!(probes.iter().all(|p| !p.defenders().is_empty()));
        assert!(
            probes
                .iter()
                .all(|p| p.defenders().iter().all(|l| l.switchable()))
        );
    }

    #[test]
    fn the_tiny_elf_runs() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("bellatrix-elf-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("tiny");
        fs::write(&path, TINY_ELF).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        let status = Command::new(&path).status().unwrap();
        let _ = fs::remove_dir_all(&dir);
        assert!(status.success());
    }
}
