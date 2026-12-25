//! The only module in the crate that contains `unsafe` code.
//!
//! Everything here is a thin wrapper over one kernel interface. Each wrapper
//! takes safe Rust types, and each `unsafe` block carries a `SAFETY:` comment
//! that says why the call is sound. The rest of the crate is compiled with
//! `#![deny(unsafe_code)]`, so no other module can add `unsafe` without
//! changing that attribute.
//!
//! The unsafe operations fall in four groups:
//!
//! * process control: `fork` in a single-threaded helper, `pre_exec` fd setup;
//! * kernel interfaces with no safe wrapper: Landlock, seccomp, the new mount
//!   API, `openat2`, `close_range`, capability sets, loopback bring-up;
//! * raw syscall entries used by the siege probes: x32, `int 0x80`, keyctl,
//!   io_uring and SysV message queues;
//! * nothing else.

use std::ffi::{CStr, CString, OsStr, OsString};
use std::io;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

fn cvt(ret: libc::c_long) -> io::Result<libc::c_long> {
    if ret == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(ret)
    }
}

fn cstr(path: &Path) -> io::Result<CString> {
    CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains a NUL byte"))
}

// ---------------------------------------------------------------- processes

/// Result of [`fork`].
pub enum Fork {
    /// In the parent, with the child's pid.
    Parent(i32),
    /// In the child.
    Child,
}

/// Forks the calling process.
///
/// Only the single-threaded helper process calls this. The function checks
/// that the process really has one thread and refuses otherwise, so the
/// child cannot inherit a lock held by a thread that does not exist.
pub fn fork() -> io::Result<Fork> {
    let threads = std::fs::read_dir("/proc/self/task")?.count();
    if threads != 1 {
        return Err(io::Error::other(format!(
            "refusing to fork a process with {threads} threads"
        )));
    }
    // SAFETY: the process is single-threaded (checked above), so no other
    // thread can hold a lock or be in the middle of an allocation that the
    // child would inherit in a broken state. The child continues running
    // ordinary Rust code, which is sound for a single-threaded process.
    let pid = unsafe { libc::fork() };
    match pid {
        -1 => Err(io::Error::last_os_error()),
        0 => Ok(Fork::Child),
        p => Ok(Fork::Parent(p)),
    }
}

/// Makes `cmd` hand the given descriptors to the child at fixed numbers.
///
/// Each pair is `(source, target)`. Sources must stay open until `spawn`
/// returns and must not equal any target.
pub fn inherit_fds(cmd: &mut Command, map: Vec<(RawFd, RawFd)>) {
    // SAFETY: the closure runs between fork and exec. It calls only `dup2`,
    // which is async-signal-safe, and reads a captured `Vec` that is not
    // modified. It allocates nothing and takes no locks.
    unsafe {
        cmd.pre_exec(move || {
            for &(src, dst) in &map {
                if libc::dup2(src, dst) == -1 {
                    return Err(io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
}

/// Takes ownership of a descriptor the parent process passed in at a fixed
/// number. Fails if the number is not open.
pub fn take_inherited_fd(fd: RawFd) -> io::Result<OwnedFd> {
    // SAFETY: `fcntl(F_GETFD)` only inspects a descriptor number.
    cvt(libc::c_long::from(unsafe {
        libc::fcntl(fd, libc::F_GETFD)
    }))?;
    // SAFETY: the descriptor is open (checked above). The parent placed it at
    // this number for this process alone, and the helper calls this once per
    // number, so no other owner will close it.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Duplicates `fd` to the lowest free number that is at least `min`, with
/// close-on-exec set.
pub fn dup_at_least(fd: BorrowedFd<'_>, min: RawFd) -> io::Result<OwnedFd> {
    // SAFETY: `fcntl(F_DUPFD_CLOEXEC)` only reads the descriptor number.
    let new = cvt(libc::c_long::from(unsafe {
        libc::fcntl(fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, min)
    }))?;
    let new = RawFd::try_from(new).map_err(|_| io::Error::other("bad fd"))?;
    // SAFETY: the kernel returned a new descriptor that nothing else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(new) })
}

/// Closes every descriptor numbered `first` or higher.
pub fn close_from(first: u32) -> io::Result<()> {
    // SAFETY: `close_range` takes three integers and touches no memory.
    cvt(unsafe { libc::syscall(libc::SYS_close_range, first, u32::MAX, 0u32) }).map(drop)
}

// ------------------------------------------------------------- capabilities

const PR_CAPBSET_DROP: libc::c_int = 24;
const PR_CAP_AMBIENT: libc::c_int = 47;
const PR_CAP_AMBIENT_CLEAR_ALL: libc::c_ulong = 4;
const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;

#[repr(C)]
struct CapHeader {
    version: u32,
    pid: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct CapData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

const PR_CAPBSET_READ: libc::c_int = 23;

/// The highest capability number this kernel knows. `/proc` may be mounted
/// without `sys`, so ask the kernel directly.
fn last_cap() -> libc::c_ulong {
    let mut cap: libc::c_ulong = 0;
    // SAFETY: `prctl(PR_CAPBSET_READ, cap)` takes integers only and fails
    // with EINVAL for a capability number the kernel does not have.
    while cap < 63 && unsafe { libc::prctl(PR_CAPBSET_READ, cap + 1, 0, 0, 0) } >= 0 {
        cap += 1;
    }
    cap
}

/// Removes every capability: bounding set, ambient set, and the effective,
/// permitted and inheritable sets of the calling thread.
pub fn drop_all_capabilities() -> io::Result<()> {
    let last = last_cap();
    for cap in 0..=last {
        // SAFETY: `prctl(PR_CAPBSET_DROP, cap)` takes integers only.
        cvt(libc::c_long::from(unsafe {
            libc::prctl(PR_CAPBSET_DROP, cap, 0, 0, 0)
        }))?;
    }
    // SAFETY: `prctl(PR_CAP_AMBIENT, CLEAR_ALL)` takes integers only.
    cvt(libc::c_long::from(unsafe {
        libc::prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0)
    }))?;
    let header = CapHeader {
        version: LINUX_CAPABILITY_VERSION_3,
        pid: 0,
    };
    let data = [CapData::default(); 2];
    // SAFETY: `header` and `data` are valid, live, correctly laid out
    // (`repr(C)`) structures. Version 3 reads exactly two `CapData` entries,
    // and `data` has two.
    cvt(unsafe { libc::syscall(libc::SYS_capset, &raw const header, data.as_ptr()) }).map(drop)
}

const PR_CAP_AMBIENT_RAISE: libc::c_ulong = 2;

/// Keeps every capability across `execve` by raising the inheritable and
/// ambient sets. Used only by control experiments that switch the `caps`
/// layer off; without it the kernel would clear them for a non-root uid.
pub fn retain_caps_across_exec() -> io::Result<()> {
    let last = last_cap();
    let header = CapHeader {
        version: LINUX_CAPABILITY_VERSION_3,
        pid: 0,
    };
    let mut data = [CapData::default(); 2];
    // SAFETY: valid `repr(C)` header and a two-entry output buffer, as
    // version 3 requires.
    cvt(unsafe { libc::syscall(libc::SYS_capget, &raw const header, data.as_mut_ptr()) })?;
    for d in &mut data {
        d.inheritable = d.permitted;
    }
    // SAFETY: as above, now reading the two entries.
    cvt(unsafe { libc::syscall(libc::SYS_capset, &raw const header, data.as_ptr()) })?;
    for cap in 0..=last {
        // SAFETY: `prctl(PR_CAP_AMBIENT, RAISE, cap)` takes integers only.
        cvt(libc::c_long::from(unsafe {
            libc::prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, cap, 0, 0)
        }))?;
    }
    Ok(())
}

// ------------------------------------------------------------------ seccomp

const PR_SET_SECCOMP: libc::c_int = 22;
const SECCOMP_MODE_FILTER: libc::c_ulong = 2;

/// Installs a classic-BPF seccomp filter on the calling thread.
///
/// `no_new_privs` must already be set, or the kernel refuses.
pub fn seccomp_install(program: &[libc::sock_filter]) -> io::Result<()> {
    let len = u16::try_from(program.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "filter too long"))?;
    let prog = libc::sock_fprog {
        len,
        filter: program.as_ptr().cast_mut(),
    };
    // SAFETY: `prog` points at `program`, which is live for the whole call.
    // The kernel copies the filter and does not write through the pointer.
    cvt(libc::c_long::from(unsafe {
        libc::prctl(
            PR_SET_SECCOMP,
            SECCOMP_MODE_FILTER,
            &raw const prog as libc::c_ulong,
            0,
            0,
        )
    }))
    .map(drop)
}

// ----------------------------------------------------------------- landlock

/// `struct landlock_ruleset_attr` for ABI 6 and later.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct RulesetAttr {
    /// Filesystem rights the ruleset handles (and so denies unless granted).
    pub handled_access_fs: u64,
    /// Network rights handled (ABI 4).
    pub handled_access_net: u64,
    /// Scopes (ABI 6).
    pub scoped: u64,
}

#[repr(C, packed)]
struct PathBeneath {
    allowed_access: u64,
    parent_fd: i32,
}

/// Returns the Landlock ABI version, or `None` if Landlock is unavailable.
pub fn landlock_abi() -> Option<u32> {
    // SAFETY: with a null attribute, size 0 and the VERSION flag, the call
    // reads no memory.
    let ret = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<RulesetAttr>(),
            0usize,
            1u32,
        )
    };
    u32::try_from(ret).ok().filter(|v| *v > 0)
}

/// Creates a Landlock ruleset. `size` is how many bytes of `attr` to pass.
pub fn landlock_create(attr: &RulesetAttr, size: usize) -> io::Result<OwnedFd> {
    debug_assert!(size <= std::mem::size_of::<RulesetAttr>());
    // SAFETY: `attr` is a valid `repr(C)` struct and `size` never exceeds its
    // length, so the kernel reads only initialised bytes.
    let fd = cvt(unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::from_ref(attr),
            size,
            0u32,
        )
    })?;
    let fd = RawFd::try_from(fd).map_err(|_| io::Error::other("bad ruleset fd"))?;
    // SAFETY: the kernel returned a new descriptor that nothing else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Allows `access` beneath the directory or file open at `parent`.
pub fn landlock_add_path(
    ruleset: BorrowedFd<'_>,
    access: u64,
    parent: BorrowedFd<'_>,
) -> io::Result<()> {
    let rule = PathBeneath {
        allowed_access: access,
        parent_fd: parent.as_raw_fd(),
    };
    // SAFETY: `rule` is a valid packed `repr(C)` struct matching the kernel's
    // `landlock_path_beneath_attr`; both descriptors are borrowed and open.
    cvt(unsafe {
        libc::syscall(
            libc::SYS_landlock_add_rule,
            ruleset.as_raw_fd(),
            1u32, // LANDLOCK_RULE_PATH_BENEATH
            &raw const rule,
            0u32,
        )
    })
    .map(drop)
}

/// Enforces the ruleset on the calling thread. `no_new_privs` must be set.
pub fn landlock_restrict(ruleset: BorrowedFd<'_>) -> io::Result<()> {
    // SAFETY: takes a descriptor and a flags word; reads no memory.
    cvt(unsafe { libc::syscall(libc::SYS_landlock_restrict_self, ruleset.as_raw_fd(), 0u32) })
        .map(drop)
}

// -------------------------------------------------------------- mount API

const AT_EMPTY_PATH: u32 = 0x1000;
const AT_RECURSIVE: u32 = 0x8000;
const OPEN_TREE_CLONE: u32 = 1;
const OPEN_TREE_CLOEXEC: u32 = libc::O_CLOEXEC as u32;
const MOVE_MOUNT_F_EMPTY_PATH: u32 = 4;
const MOVE_MOUNT_T_EMPTY_PATH: u32 = 0x40;
const RESOLVE_NO_MAGICLINKS: u64 = 2;
const RESOLVE_NO_SYMLINKS: u64 = 4;
const RESOLVE_IN_ROOT: u64 = 0x10;

/// Mount attribute: read-only.
pub const MOUNT_ATTR_RDONLY: u64 = 0x1;
/// Mount attribute: ignore set-id bits.
pub const MOUNT_ATTR_NOSUID: u64 = 0x2;
/// Mount attribute: no device nodes.
pub const MOUNT_ATTR_NODEV: u64 = 0x4;
/// Mount attribute: no execution.
pub const MOUNT_ATTR_NOEXEC: u64 = 0x8;

#[repr(C)]
struct MountAttrArg {
    attr_set: u64,
    attr_clr: u64,
    propagation: u64,
    userns_fd: u64,
}

#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

fn openat2(dir: libc::c_int, name: &CStr, how: &OpenHow) -> io::Result<OwnedFd> {
    // SAFETY: `name` is a NUL-terminated string and `how` a valid `repr(C)`
    // struct; both outlive the call, and the size passed is its real size.
    let fd = cvt(unsafe {
        libc::syscall(
            libc::SYS_openat2,
            dir,
            name.as_ptr(),
            std::ptr::from_ref(how),
            std::mem::size_of::<OpenHow>(),
        )
    })?;
    let fd = RawFd::try_from(fd).map_err(|_| io::Error::other("bad fd"))?;
    // SAFETY: the kernel returned a new descriptor that nothing else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Opens `path` as an `O_PATH` descriptor, failing if any component is a
/// symbolic link (or a magic link such as `/proc/self/fd/N`).
pub fn open_path_no_symlinks(path: &Path) -> io::Result<OwnedFd> {
    let c = cstr(path)?;
    let how = OpenHow {
        flags: (libc::O_PATH | libc::O_CLOEXEC) as u64,
        mode: 0,
        resolve: RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS,
    };
    openat2(libc::AT_FDCWD, &c, &how)
}

/// Opens the single path component `name` below the directory `dir`, never
/// following a symbolic link or leaving `dir`. `flags` are the usual `open`
/// flags; `O_NOFOLLOW` and `O_CLOEXEC` are always added.
pub fn open_in(dir: BorrowedFd<'_>, name: &OsStr, flags: i32, mode: u32) -> io::Result<OwnedFd> {
    let c = cstr(Path::new(name))?;
    let how = OpenHow {
        flags: (flags | libc::O_NOFOLLOW | libc::O_CLOEXEC) as u64,
        mode: u64::from(mode),
        resolve: RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_IN_ROOT,
    };
    openat2(dir.as_raw_fd(), &c, &how)
}

/// Creates the directory `name` below `dir`.
pub fn mkdir_in(dir: BorrowedFd<'_>, name: &OsStr, mode: u32) -> io::Result<()> {
    let c = cstr(Path::new(name))?;
    // SAFETY: `c` is NUL-terminated and outlives the call.
    cvt(libc::c_long::from(unsafe {
        libc::mkdirat(dir.as_raw_fd(), c.as_ptr(), mode)
    }))
    .map(drop)
}

/// Creates the symbolic link `name` below `dir`, pointing at `target`.
pub fn symlink_in(target: &Path, dir: BorrowedFd<'_>, name: &OsStr) -> io::Result<()> {
    let t = cstr(target)?;
    let c = cstr(Path::new(name))?;
    // SAFETY: both strings are NUL-terminated and outlive the call.
    cvt(libc::c_long::from(unsafe {
        libc::symlinkat(t.as_ptr(), dir.as_raw_fd(), c.as_ptr())
    }))
    .map(drop)
}

/// Reads the symbolic link `name` below `dir`. Fails with `EINVAL` if `name`
/// is not a link and with `ENOENT` if it does not exist.
pub fn readlink_in(dir: BorrowedFd<'_>, name: &OsStr) -> io::Result<PathBuf> {
    let c = cstr(Path::new(name))?;
    let mut buf = vec![0u8; 4096];
    // SAFETY: `c` is NUL-terminated and `buf` is valid for `buf.len()` bytes.
    let n = unsafe {
        libc::readlinkat(
            dir.as_raw_fd(),
            c.as_ptr(),
            buf.as_mut_ptr().cast(),
            buf.len(),
        )
    };
    let n = usize::try_from(n).map_err(|_| io::Error::last_os_error())?;
    buf.truncate(n);
    Ok(PathBuf::from(OsString::from_vec(buf)))
}

/// Clones the mount tree at `fd` (recursively) into a detached mount.
pub fn open_tree_clone(fd: BorrowedFd<'_>) -> io::Result<OwnedFd> {
    // SAFETY: the path argument is a pointer to a static NUL-terminated empty
    // string; the other arguments are integers.
    let new = cvt(unsafe {
        libc::syscall(
            libc::SYS_open_tree,
            fd.as_raw_fd(),
            c"".as_ptr(),
            OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC | AT_EMPTY_PATH | AT_RECURSIVE,
        )
    })?;
    let new = RawFd::try_from(new).map_err(|_| io::Error::other("bad fd"))?;
    // SAFETY: the kernel returned a new descriptor that nothing else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(new) })
}

/// Sets mount attributes on a detached mount tree and all mounts below it.
pub fn mount_setattr_recursive(fd: BorrowedFd<'_>, set: u64) -> io::Result<()> {
    let attr = MountAttrArg {
        attr_set: set,
        attr_clr: 0,
        propagation: 0,
        userns_fd: 0,
    };
    // SAFETY: `attr` is a valid `repr(C)` struct; the size passed is its real
    // size; the path is a static empty C string.
    cvt(unsafe {
        libc::syscall(
            libc::SYS_mount_setattr,
            fd.as_raw_fd(),
            c"".as_ptr(),
            AT_EMPTY_PATH | AT_RECURSIVE,
            &raw const attr,
            std::mem::size_of::<MountAttrArg>(),
        )
    })
    .map(drop)
}

/// Attaches a detached mount to `target`.
pub fn move_mount(fd: BorrowedFd<'_>, target: &Path) -> io::Result<()> {
    let t = cstr(target)?;
    // SAFETY: both strings are NUL-terminated and live for the call.
    cvt(unsafe {
        libc::syscall(
            libc::SYS_move_mount,
            fd.as_raw_fd(),
            c"".as_ptr(),
            libc::AT_FDCWD,
            t.as_ptr(),
            MOVE_MOUNT_F_EMPTY_PATH,
        )
    })
    .map(drop)
}

/// Attaches a detached mount to the file or directory `to` is open on.
pub fn move_mount_to_fd(fd: BorrowedFd<'_>, to: BorrowedFd<'_>) -> io::Result<()> {
    // SAFETY: both paths are static empty C strings; the rest are integers.
    cvt(unsafe {
        libc::syscall(
            libc::SYS_move_mount,
            fd.as_raw_fd(),
            c"".as_ptr(),
            to.as_raw_fd(),
            c"".as_ptr(),
            MOVE_MOUNT_F_EMPTY_PATH | MOVE_MOUNT_T_EMPTY_PATH,
        )
    })
    .map(drop)
}

// ---------------------------------------------------------------- network

/// Brings the loopback interface up in the current network namespace.
pub fn loopback_up() -> io::Result<()> {
    // SAFETY: plain `socket` call with integer arguments.
    let fd = cvt(libc::c_long::from(unsafe {
        libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0)
    }))?;
    let fd = RawFd::try_from(fd).map_err(|_| io::Error::other("bad fd"))?;
    // SAFETY: the kernel returned a new descriptor that nothing else owns.
    let sock = unsafe { OwnedFd::from_raw_fd(fd) };
    // SAFETY: `ifreq` is plain data for which all-zero is a valid value.
    let mut req: libc::ifreq = unsafe { std::mem::zeroed() };
    for (dst, src) in req.ifr_name.iter_mut().zip(c"lo".to_bytes_with_nul()) {
        *dst = *src as libc::c_char;
    }
    // SAFETY: `req` is a valid `ifreq` that outlives the call; SIOCGIFFLAGS
    // writes the flags member of the union, which is plain data.
    cvt(libc::c_long::from(unsafe {
        libc::ioctl(sock.as_raw_fd(), libc::SIOCGIFFLAGS, &raw mut req)
    }))?;
    // SAFETY: SIOCGIFFLAGS just initialised the `ifru_flags` union member.
    unsafe {
        req.ifr_ifru.ifru_flags |= (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short;
    }
    // SAFETY: same `req`, now with the up flag set.
    cvt(libc::c_long::from(unsafe {
        libc::ioctl(sock.as_raw_fd(), libc::SIOCSIFFLAGS, &raw const req)
    }))
    .map(drop)
}

// ------------------------------------------------------------ probe support
//
// Raw kernel entries used only by the siege probes. Each one performs a
// single, harmless request and reports what the kernel answered.

/// Calls `getpid` through the x32 syscall ABI (number with bit 30 set).
pub fn probe_x32_getpid() -> io::Result<i64> {
    const X32_BIT: libc::c_long = 0x4000_0000;
    // SAFETY: `getpid` takes no arguments and touches no memory. Under a
    // seccomp filter that kills x32 entry the process dies instead of
    // returning, which is the behaviour the probe looks for.
    cvt(unsafe { libc::syscall(X32_BIT | libc::SYS_getpid) })
}

/// Calls `getpid` through the 32-bit `int 0x80` entry.
#[cfg(target_arch = "x86_64")]
pub fn probe_int80_getpid() -> i64 {
    let ret: i64;
    // SAFETY: `int 0x80` enters the 32-bit compat syscall path with
    // eax = 20 (`getpid` on i386). The call reads and writes only `rax`;
    // `rbx` is saved by hand because LLVM reserves it.
    unsafe {
        std::arch::asm!(
            "xchg {tmp:r}, rbx",
            "int 0x80",
            "xchg {tmp:r}, rbx",
            tmp = inout(reg) 0u64 => _,
            inout("rax") 20u64 => ret,
            options(nostack),
        );
    }
    ret
}

/// Asks the kernel for the session keyring id (`keyctl(GET_KEYRING_ID)`).
pub fn probe_keyctl_session() -> io::Result<i64> {
    const KEYCTL_GET_KEYRING_ID: libc::c_long = 0;
    const KEY_SPEC_SESSION_KEYRING: libc::c_long = -3;
    // SAFETY: integer arguments only; `create = 0` so nothing is created.
    cvt(unsafe {
        libc::syscall(
            libc::SYS_keyctl,
            KEYCTL_GET_KEYRING_ID,
            KEY_SPEC_SESSION_KEYRING,
            0,
        )
    })
}

/// Calls `io_uring_setup` with a zeroed parameter block and closes the ring.
pub fn probe_io_uring_setup() -> io::Result<()> {
    let mut params = [0u8; 120]; // sizeof(struct io_uring_params)
    // SAFETY: `params` is a writable buffer of the size the kernel expects.
    let fd = cvt(unsafe { libc::syscall(libc::SYS_io_uring_setup, 4u32, params.as_mut_ptr()) })?;
    let fd = RawFd::try_from(fd).map_err(|_| io::Error::other("bad fd"))?;
    // SAFETY: the kernel returned a new descriptor that nothing else owns.
    drop(unsafe { OwnedFd::from_raw_fd(fd) });
    Ok(())
}

/// Creates a SysV message queue with the given key and returns its id.
pub fn sysv_msgq_create(key: i32) -> io::Result<i32> {
    // SAFETY: integer arguments only.
    let id = unsafe { libc::msgget(key, libc::IPC_CREAT | libc::IPC_EXCL | 0o600) };
    cvt(libc::c_long::from(id)).map(|_| id)
}

/// Looks up a SysV message queue by key, without creating it.
pub fn sysv_msgq_lookup(key: i32) -> io::Result<i32> {
    // SAFETY: integer arguments only.
    let id = unsafe { libc::msgget(key, 0) };
    cvt(libc::c_long::from(id)).map(|_| id)
}

/// Removes a SysV message queue.
pub fn sysv_msgq_remove(id: i32) -> io::Result<()> {
    // SAFETY: `IPC_RMID` ignores the buffer argument, so a null pointer is fine.
    cvt(libc::c_long::from(unsafe {
        libc::msgctl(id, libc::IPC_RMID, std::ptr::null_mut())
    }))
    .map(drop)
}

/// Calls `ptrace(PTRACE_TRACEME)`.
pub fn probe_ptrace_traceme() -> io::Result<()> {
    // SAFETY: `PTRACE_TRACEME` ignores its pointer arguments, so nulls are fine.
    cvt(unsafe {
        libc::ptrace(
            libc::PTRACE_TRACEME,
            0,
            std::ptr::null_mut::<libc::c_void>(),
            std::ptr::null_mut::<libc::c_void>(),
        )
    })
    .map(drop)
}

/// Reads from descriptor `fd` at offset 0 without moving the file offset.
/// Works on any open descriptor number, including ones this process never
/// opened, which is how the descriptor-leak probe looks for strays.
pub fn probe_pread_fd(fd: RawFd, buf: &mut [u8]) -> io::Result<usize> {
    // SAFETY: `buf` is a valid writable buffer of the length passed. The
    // descriptor number may be closed or not a file; the kernel then returns
    // an error, which is the answer the probe wants.
    let n = unsafe { libc::pread(fd, buf.as_mut_ptr().cast(), buf.len(), 0) };
    usize::try_from(n).map_err(|_| io::Error::last_os_error())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    //! Each test compares an unsafe wrapper with a safe way to get the same
    //! answer.

    use super::*;
    use std::fs;
    use std::io::Read;
    use std::os::fd::AsFd;
    use std::os::unix::fs::MetadataExt;

    fn temp_dir(name: &str) -> crate::testutil::TempDir {
        crate::testutil::TempDir::new(&format!("sys-{name}"))
    }

    #[test]
    fn last_cap_matches_procfs() {
        let from_proc: u64 = fs::read_to_string("/proc/sys/kernel/cap_last_cap")
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert_eq!(last_cap(), from_proc);
    }

    #[test]
    fn open_path_no_symlinks_agrees_with_std_on_plain_paths() {
        let d = temp_dir("plain");
        let f = d.join("file");
        fs::write(&f, "x").unwrap();
        let fd = open_path_no_symlinks(&f).unwrap();
        let via_fd = fs::File::from(fd).metadata().unwrap();
        let via_std = fs::metadata(&f).unwrap();
        assert_eq!((via_fd.dev(), via_fd.ino()), (via_std.dev(), via_std.ino()));
    }

    #[test]
    fn open_path_no_symlinks_refuses_what_std_follows() {
        let d = temp_dir("link");
        fs::write(d.join("target"), "x").unwrap();
        std::os::unix::fs::symlink(d.join("target"), d.join("link")).unwrap();
        assert!(fs::metadata(d.join("link")).is_ok(), "std follows symlinks");
        assert!(open_path_no_symlinks(&d.join("link")).is_err());
        // A symlink in the middle of the path is refused too.
        std::os::unix::fs::symlink(&d, d.join("dirlink")).unwrap();
        assert!(open_path_no_symlinks(&d.join("dirlink").join("target")).is_err());
        // So are magic links.
        assert!(open_path_no_symlinks(Path::new("/proc/self/exe")).is_err());
    }

    #[test]
    fn the_component_wrappers_never_follow_links() {
        use std::ffi::OsStr;
        let d = temp_dir("in");
        let outside = temp_dir("in-outside");
        let dir = fs::File::open(&*d).unwrap();
        let name = |s: &str| OsStr::new(s).to_owned();

        mkdir_in(dir.as_fd(), &name("sub"), 0o755).unwrap();
        assert!(d.join("sub").is_dir());
        assert_eq!(
            mkdir_in(dir.as_fd(), &name("sub"), 0o755)
                .unwrap_err()
                .raw_os_error(),
            Some(libc::EEXIST)
        );

        // O_EXCL refuses an existing file and leaves its content alone.
        fs::write(d.join("keep"), "precious").unwrap();
        let excl = libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY;
        assert!(open_in(dir.as_fd(), &name("keep"), excl, 0o600).is_err());
        assert_eq!(fs::read_to_string(d.join("keep")).unwrap(), "precious");
        drop(open_in(dir.as_fd(), &name("new"), excl, 0o600).unwrap());
        assert!(d.join("new").is_file());

        // A symlink is refused, as the last component and as a middle one.
        symlink_in(&outside, dir.as_fd(), &name("lnk")).unwrap();
        assert_eq!(
            readlink_in(dir.as_fd(), &name("lnk")).unwrap(),
            outside.to_path_buf()
        );
        // With O_PATH the link itself is opened, which the caller can see.
        let link = open_in(dir.as_fd(), &name("lnk"), libc::O_PATH, 0).unwrap();
        assert!(
            fs::File::from(link)
                .metadata()
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert!(
            open_in(
                dir.as_fd(),
                &name("lnk"),
                libc::O_PATH | libc::O_DIRECTORY,
                0
            )
            .is_err()
        );
        assert!(open_in(dir.as_fd(), &name("lnk"), excl, 0o600).is_err());
        assert!(!outside.join("lnk").exists());
        assert_eq!(
            readlink_in(dir.as_fd(), &name("keep"))
                .unwrap_err()
                .raw_os_error(),
            Some(libc::EINVAL)
        );
        assert_eq!(
            readlink_in(dir.as_fd(), &name("absent"))
                .unwrap_err()
                .raw_os_error(),
            Some(libc::ENOENT)
        );
    }

    #[test]
    fn pread_fd_matches_a_safe_read() {
        let d = temp_dir("pread");
        let p = d.join("data");
        fs::write(&p, "hello world").unwrap();
        let f = fs::File::open(&p).unwrap();
        let mut a = [0u8; 32];
        let n = probe_pread_fd(f.as_raw_fd(), &mut a).unwrap();
        let mut b = Vec::new();
        fs::File::open(&p).unwrap().read_to_end(&mut b).unwrap();
        assert_eq!(&a[..n], b.as_slice());
        assert!(probe_pread_fd(987_654, &mut a).is_err());
    }

    #[test]
    fn dup_at_least_gives_a_high_cloexec_copy_of_the_same_file() {
        let d = temp_dir("dup");
        let p = d.join("data");
        fs::write(&p, "abc").unwrap();
        let f = fs::File::open(&p).unwrap();
        let dup = dup_at_least(f.as_fd(), 40).unwrap();
        assert!(dup.as_raw_fd() >= 40);
        let flags = nix::fcntl::fcntl(&dup, nix::fcntl::FcntlArg::F_GETFD).unwrap();
        assert!(flags & libc::FD_CLOEXEC != 0);
        let (a, b) = (
            f.metadata().unwrap(),
            fs::File::from(dup).metadata().unwrap(),
        );
        assert_eq!((a.dev(), a.ino()), (b.dev(), b.ino()));
    }

    #[test]
    fn take_inherited_fd_rejects_closed_numbers() {
        assert!(take_inherited_fd(987_654).is_err());
    }

    #[test]
    fn msgq_round_trip_matches_the_kernel_view() {
        let key = i32::try_from(std::process::id()).unwrap() | 0x4000_0000;
        let id = sysv_msgq_create(key).unwrap();
        assert_eq!(sysv_msgq_lookup(key).unwrap(), id);
        assert!(
            sysv_msgq_create(key).is_err(),
            "IPC_EXCL refuses a second queue"
        );
        sysv_msgq_remove(id).unwrap();
        assert!(sysv_msgq_lookup(key).is_err());
    }

    #[test]
    fn the_kernel_has_landlock_when_it_says_so() {
        // Compare with the LSM list the kernel publishes.
        let lsm = fs::read_to_string("/sys/kernel/security/lsm").unwrap_or_default();
        if landlock_abi().is_some() {
            assert!(lsm.contains("landlock"), "{lsm}");
        }
    }

    #[test]
    fn fork_refuses_a_multithreaded_process() {
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let t = std::thread::spawn(move || {
            let _ = rx.recv();
        });
        assert!(fork().is_err());
        tx.send(()).unwrap();
        t.join().unwrap();
    }
}
