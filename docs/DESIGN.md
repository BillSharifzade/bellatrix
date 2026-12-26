# Design

This document describes how bellatrix starts a program, which layers it applies
and in what order, what each layer is for, and what the design does not cover.
It is written for someone who wants to review or extend the code.

## Goals

1. Run an untrusted program without root and without a daemon.
2. Fail closed. If a layer the policy needs cannot be applied, the program does
   not start.
3. Say what was applied. Every run has a report that lists each layer as
   active, off, or unavailable.
4. Prove each layer does something. The siege runs escape attempts with the
   layer on and off.

## Non-goals

- Defending against kernel bugs. The program runs on the host kernel and shares
  its attack surface (see [Threat model](#threat-model)).
- Side channels (timing, cache, `/proc` statistics the policy leaves visible).
- Running other architectures. The crate refuses to compile off Linux x86_64.
- Replacing a VM. If the code is hostile and the data is valuable, use a VM.

## Process model

```
 caller (Sandbox::run)              P   parent: spawns, reads status, enforces the
   |                                    outer deadline, collects the report
   | spawn /proc/self/exe __internal init
   v
 helper                             H   single-threaded; joins the cgroup, unshares
   |                                    the namespaces, writes the id maps
   | fork
   v
 init of the new PID namespace      C1  builds the root, drops capabilities, reaps,
   |                                    enforces the timeout, kills the tree
   | fork
   v
 the program                        C2  setsid, rlimits, Landlock, seccomp, execve
```

Why three processes:

- **H is a fresh process, not a fork of the caller.** A multithreaded caller
  cannot safely fork and then run non-async-signal-safe code. Spawning a fresh
  single-threaded copy of the binary avoids the question. `sys::fork` checks
  that the process has one thread and refuses otherwise.
- **C1 is PID 1 of the new PID namespace.** The kernel kills every process in
  the namespace when PID 1 dies, so a daemon cannot outlive the run. C1 also
  reaps orphans, so zombies do not pile up.
- **C2 is separate from C1** so the program never holds the privileges C1 needs
  to build the root, and so C1 can still signal and reap it after seccomp.

H gets its configuration through fd 4, a memfd holding JSON, and reports
through fd 3, a pipe carrying JSON lines. Failure at any step sends a `Failed`
event naming the layer, and the program is never executed.

Because the helper is the same binary run again, the embedding program must call
`bellatrix::dispatch()` first in `main`, or point `Sandbox::helper` at a
bellatrix binary.

## Layers

Order matters. The sequence below is the order of application.

| Layer | Where | What it does |
|---|---|---|
| `cpu_time`, `file_size`, `open_files` | C2 | `setrlimit` |
| `memory`, `pids` | H, before unshare | cgroup v2 `memory.max`, `pids.max` when a usable cgroup exists; `RLIMIT_AS`, `RLIMIT_NPROC` otherwise |
| `user_ns` | H | `unshare(CLONE_NEWUSER)`, `setgroups deny`, map host uid to 1000 |
| `mount_ns`, `pid_ns`, `ipc_ns`, `uts_ns`, `net_ns`, `cgroup_ns` | H | `unshare`. The cgroup namespace is created after joining the cgroup, so the program sees that cgroup as `/` and not the host's path |
| `link_check` | P, at planning | policy paths are resolved link by link; one that passes through a symlink inside a writable path of the same policy is refused |
| `ro_mounts`, `noexec_mounts`, `bind_check`, `bind_pins`, `proc_subset` | C1 | build the root (below) |
| `no_new_privs` | C1 | `PR_SET_NO_NEW_PRIVS`, and `PR_SET_DUMPABLE 0` on init, so other processes of the sandbox cannot read `/proc/1/environ`, `/proc/1/mem` or `/proc/1/exe` whatever Landlock allows |
| `caps` | C1 | empty the bounding set, then clear effective, permitted, inheritable and ambient |
| `landlock` | C2 | filesystem rules inside the new root; scope flags on ABI 6 and later; the Unix-socket right (handled, never granted) on ABI 9 and later |
| `fd_close` | C2 | `close_range` for every descriptor above 3, then `CLOEXEC` on 3 |
| `clean_env` | P | the environment is built from the policy, not inherited |
| `seccomp` | C2, last | allowlist filter, loaded just before `execve` |
| `tree_kill` | C1, P | `kill(-1, SIGKILL)` inside the namespace; `cgroup.kill` outside |

### Planning the binds

`rootfs::plan` runs in the parent, once, before anything is spawned.

- **What may be bound.** `/proc` and `/dev` and everything below them are
  refused, by the path as written and by where it resolves. They belong to the
  sandbox; a host bind there would put the host's process list or devices over
  them. `/sys` is allowed and `explain` warns about it.
- **Which access a path gets.** The access of a path is that of the longest
  policy entry that contains it. An entry needs a mount of its own only if its
  nearest enclosing entry has different access, so `read A`, `write A/b`,
  `read A/b/c` gives three mounts and `A/b/c` stays read-only. A property test
  checks this against a model for random trees of nested entries.
- **Planted links.** Where the program can write, it can replace a directory
  by a symlink. A later policy that names that path would canonicalise it to
  whatever the link points at and bind that, writable if the entry is. So
  paths are resolved one link at a time (`link_check`), and a path that passes
  through a symlink located inside any writable path of the same policy is
  refused, with a message that says to name the target. The check sees only
  the policy in front of it. A link planted during one run and named by a
  different policy later cannot be recognised, and the README says so.
- **Pins.** Mounting a read-only directory inside a writable one does not stop
  the program renaming a directory above it and building a new one in its
  place. Every directory between a writable bind and a read-only bind inside
  it is therefore mounted on itself, with the access of its parent
  (`bind_pins`). A mount point cannot be renamed or removed (`EBUSY`). The
  read-only bind is a mount point as well. Landlock cannot express "read-only
  inside writable", so for such paths the mount flags are the only layer.
- **Aliases.** A policy path that is a symlink becomes a symlink in the new
  root. A link below another link is reached through it and not repeated.

### Building the root

The root is a tmpfs in a private temporary directory. Nothing on the host is
visible unless the policy names it.

1. The root tmpfs is created, with synthetic `/etc/passwd` and `/etc/group`.
2. The sandbox's own `/tmp` (size-limited, `noexec` unless `exec_writable`),
   `/dev` (a tmpfs holding bind-mounted `null`, `zero`, `full`, `random`,
   `urandom`, plus `/dev/shm`) and `/proc` (`subset=pid`, showing only the PIDs
   of the new namespace and none of the host-wide files such as `/proc/version`
   or `/proc/net`) are mounted **first**.
3. Each bind then becomes a mount, parents before children, on top. This order
   is what lets a policy name `/tmp/project`: mounted the other way round, the
   tmpfs would cover the bind. The mount point is found through a descriptor
   of the new root, one path component at a time, with
   `openat2(RESOLVE_IN_ROOT | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS)`.
   A missing directory or file is created, with `mkdirat` or
   `O_CREAT | O_EXCL | O_NOFOLLOW`, only on the sandbox's own tmpfs. An
   existing mount point is never opened for writing. Below a directory that
   came from the host nothing is created: if the target is missing there, the
   start fails, because creating it would change the host. (An earlier version
   made file targets with `fs::write`, which truncated the host's file when
   the file lay inside a writable bind.) The mount is attached to the
   descriptor, not to a path, so a link swapped in meanwhile cannot redirect it.
4. The source is opened with `openat2(RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS)`,
   then its device and inode are compared with what the parent saw when it
   resolved the policy. A mismatch aborts the start (`bind_check`).
5. The bind is made from the open descriptor with `open_tree(CLONE | RECURSIVE)`
   and `move_mount`, never from the path again. Flags (`nosuid`, `nodev`,
   `ro`, `noexec`) are applied with `mount_setattr`, per bind, so a read-only
   bind below `/tmp` can be executed even though `/tmp` is `noexec`.
6. Aliases are created the same way. A link that already exists because it is
   part of a host bind is left as it is.
7. `pivot_root(".", ".")` then `umount2(".", MNT_DETACH)`. The old root is gone
   rather than hidden.

### Seccomp

The filter is a classic BPF program compiled in safe Rust (`src/seccomp`),
loaded with `prctl`. Checks run in this order:

1. Architecture is not x86_64: kill the process.
2. Syscall number has the x32 bit (`0x40000000`): kill the process. A 32-bit
   `int 0x80` entry reports the i386 architecture and is caught by rule 1.
3. Special cases with argument checks: `clone` (refuse namespace flags),
   `clone3` (`ENOSYS`, so libc falls back to `clone`), `socket` (only
   `AF_UNIX`, `AF_INET`, `AF_INET6`; only stream, datagram and, for `AF_UNIX`,
   seqpacket types; IP protocol 0, TCP or UDP), `socketpair` (`AF_UNIX` only,
   same types), `ioctl` (refuse `TIOCSTI`, `TIOCLINUX`,
   `TIOCCONS`). When Landlock is older than ABI 9, `AF_UNIX` is refused in
   `socket`, and in `socketpair` for datagrams, with `EACCES`.
4. The allowlist, split into chunks so every jump offset fits in 8 bits.
5. Default action: `EPERM` (or kill, if the policy says so).

An allowlist was chosen over a denylist because a new syscall is refused until
someone adds it. `memfd_create` is on the allowlist only when `exec_writable`
is set: a memfd can be filled and executed, and neither `noexec` nor Landlock
sees that.

Asking the kernel for an odd family or protocol can load a module for it
(AF_KCM, AF_QIPCRTR, SCTP, DCCP), so the filter refuses them before the kernel
sees the call. An earlier version checked `socket` but allowed `socketpair`
with any family, which reached the kernel's protocol code.

The strict profile removes sockets and `fork`/`vfork`, and `clone` must carry
`CLONE_THREAD`.

The filter is tested with a small BPF interpreter. A property test checks every
syscall number against a model of the policy.

### Landlock

Rules are built per grant (read, write, device, look, list) and cover every
access right known to the detected ABI. They are applied inside the new root.
Four points follow from how Landlock works:

- A right granted on a directory applies to everything below it. The rule that
  lets the program write `/tmp` therefore also covers a read-only bind below
  `/tmp`. The mount flags still make it read-only, but Landlock cannot say so a
  second time. The same holds for execute: Landlock grants it where a bind rule
  does.
- `/` has a list-only rule (read directory, not read file), so `ls /` works.
  Because the rule applies to every directory below the root, it shows names
  only, and the new root holds only what the policy mounted. It is left out
  when the mount namespace is off (a control), since the root would then be the
  host's.
- From ABI 9 the ruleset handles the Unix-socket right and no rule grants it.
  Connecting to a pathname socket that a process outside the sandbox created
  fails with `EACCES`, even inside a granted directory. Sockets the sandbox
  creates itself stay reachable.
- On older kernels Landlock cannot refuse these sockets, and seccomp cannot
  read the path, so the filter refuses every Unix socket except connected stream
  and seqpacket pairs. Those can never be pointed elsewhere (`connect` answers
  `EISCONN`), while a datagram pair can, with `connect` or `sendto`. The filter
  answers `EACCES` even when the policy kills on violations, because libc tries
  a Unix socket when a program looks up a user name. An earlier version only
  warned; the first siege on a kernel with ABI 8 reported the escape.

When the policy sets `require.landlock` (the default) and the kernel lacks
Landlock, the program does not start.

### Resource limits

If the user can write to a cgroup v2 directory that has the `memory` and
`pids` controllers (a systemd-delegated one is not required), bellatrix
creates `bellatrix-<pid>-<n>` below it and puts H in it before anything else,
so every descendant is counted. Creating a directory and sweeping stale ones
happen under one lock, so two runs in the same process cannot remove each
other's directory; if one still vanishes, H recreates it and rejoins. It reads
`memory.peak`, `memory.events` and `pids.events` afterwards, so the report says
whether a limit fired. Otherwise it falls back to `RLIMIT_AS` and
`RLIMIT_NPROC`, which are weaker: `RLIMIT_NPROC` counts per user, not per
sandbox, and `RLIMIT_AS` counts address space, not resident memory. The report
says which backend was used for each limit (`limit_backends`). A policy with
`require.cgroup = true` refuses to start without the cgroup.

Leftover empty cgroups from crashed runs are removed the next time a run
starts, when the process that owned them is gone.

### Timeout

C1 enforces the timeout with a `signalfd` and `poll`, so there is no signal
handler. When the deadline passes it kills everything in the namespace. P keeps
a second deadline five seconds later and kills the helper itself if C1 is stuck.

## The siege

The siege is a Probe trait plus a runner. A probe has an `attempt` that runs
inside the sandbox and returns `Reached` or `Blocked`, and a list of
`defenders`, the layers meant to stop it.

For each probe the runner does:

1. a run in the full sandbox;
2. when there are two or more defenders, one run per defender with only that
   layer off;
3. a run with all defenders off.

The verdict follows from the runs:

| Full | All off | Verdict |
|---|---|---|
| blocked | reached | proven |
| blocked | blocked | unproven: the attempt shows nothing about these layers |
| reached | any | escaped |
| error | any | error |

If removing one defender alone lets the attempt through, that layer is
*necessary* (shown as `a + b`). If only removing all of them does, they are
redundant (`a | b`).

Safety of the siege itself:

- It runs a **copy** of its own binary, placed in the arena. A control that
  turns off a layer cannot touch the real binary.
- Attempts aim at decoys the siege created: a secret file, listeners on
  loopback, a Unix socket, an abstract socket, a process named
  `bellatrix-decoy`, a SysV queue and a token in the environment. None is
  a real service.
- Fork, memory, disk and CPU attempts have hard ceilings (`Ceilings`): 48
  processes, 192 MiB, 32 MiB, 2.5 s of CPU. The sandbox the siege uses has
  limits below the ceilings (32 processes, 96 MiB, 8 MiB of `/tmp`, 1 s of CPU),
  so the full run is stopped by the limit and the control, with the limit off,
  stops at the ceiling instead.
- Nothing exploits a kernel bug. Each attempt uses an ordinary system call in
  an ordinary way.
- All decoys are removed when the siege ends, including after an error.

A run where the sandbox refuses to start is not counted as "blocked" unless the
probe says it is (`setup_failure_blocks`); otherwise it is an error.

## The unsafe module

`#![deny(unsafe_code)]` applies to the crate. `src/sys.rs` is the only module
that allows it. It holds the calls the standard library and `nix` do not wrap:
fork with a single-thread check, `close_range`, capability drop, seccomp and
Landlock syscalls, `openat2`, `open_tree`, `mount_setattr`, `move_mount`, the
loopback ioctl, and a few probe helpers (x32, `int 0x80`, `io_uring_setup`, and
similar). Each block has a `SAFETY:` comment. The module has unit tests that
compare each wrapper with a safe equivalent (for example, `last_cap` against
`/proc/sys/kernel/cap_last_cap`, and `openat2` against `std::fs`).

## Policy

The policy is TOML with `deny_unknown_fields` on every table, so a misspelled
key is an error and not a silent default. Paths must be absolute with no `..`.
The file is capped at 256 KiB. `bellatrix explain` prints the effect in plain
words, and the property tests check that arbitrary text never panics the parser.

## Threat model

**In scope.** A program that is hostile or buggy and runs as an ordinary
unprivileged process: it may try to read or write files outside its grant, reach
the network, see or signal other processes, escape through a leaked descriptor
or a race in start-up, outlive its timeout, or exhaust memory, processes or disk.

**Out of scope.**

- **Kernel bugs.** The program shares the host kernel. A bug in any system call
  the filter allows, or in a namespace, cgroup or filesystem the program can
  reach, can break every layer here.
- **No independent audit.**
- Side channels, including timing and shared caches.
- Hardware faults and microarchitectural attacks.
- A policy that grants too much. `network.mode = "host"` shares the host
  network; `exec_writable` lets the program run code it wrote; a writable bind
  can be filled with anything.
- Denial of service against the host beyond the configured limits (for example
  by opening many sockets within the pid limit).

## Known gaps

- With rlimit limits, memory is limited by address space, which can stop
  programs that map a lot but touch little.
- No CPU-share limit; only CPU time and the wall clock.
- No stdin pass-through of arbitrary data apart from `null` and `inherit`.
- No aarch64.
- No `SIGINT` forwarding. Pressing Ctrl-C ends the CLI. The helper and init die
  with it (`PR_SET_PDEATHSIG`), and the PID namespace takes the program down.
- A symlink that a program planted in a writable folder during one run is
  found only if the next policy names the folder as writable too. A different
  policy that names the link cannot tell it from one the owner made.
- A bind that lies below another bind with different access is a mount of its
  own, and the mount flags are the only thing that makes it read-only:
  Landlock grants by directory and cannot subtract.
