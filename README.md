# bellatrix

A Linux sandbox that runs untrusted programs without root and without a daemon, and then attacks itself to show which layer stopped what.

![bellatrix siege: 33 escape attempts, each stopped in the full sandbox and shown to succeed when the layer that should stop it is removed](assets/siege.svg)

The table is the output of `bellatrix siege --svg`. Each attempt runs against decoys, first in the full sandbox and then with the layer that should stop it switched off. It counts as *proven* only if the second run succeeds.

## Try it in a minute

Linux on x86_64 and a Rust toolchain are required. Development and testing used Linux 7.3.9. The sandbox uses Landlock, `openat2`, `open_tree` and `mount_setattr`, which older kernels may lack. `doctor` reports what the current machine supports.

```sh
cargo build --release --locked
./target/release/bellatrix doctor
./target/release/bellatrix run -- /usr/bin/id
./target/release/bellatrix siege
```

`run` prints the program's output and a one-line summary:

```text
uid=1000(sandbox) gid=1000(sandbox) groups=1000(sandbox),65534(nogroup)
bellatrix  exited 0 · 5 ms · peak 1.0 MiB · 25 layers active, limits via cgroup v2
```

Write a policy, read what it means, then run with it:

```sh
./target/release/bellatrix init > policy.toml
./target/release/bellatrix explain policy.toml
./target/release/bellatrix run --policy policy.toml --report report.json -- /usr/bin/uname -a
```

`explain` answers in plain words. A program only exists inside the sandbox if the policy names its path: put your own tools under `filesystem.read` (or `write`). Unknown keys in a policy are errors. The exit status of `run` is the program's: 124 on timeout, 125 if the program did not start.

## What it does

All layers are applied before `execve`. If one the policy needs cannot be applied, the program does not start.

| Layer | Effect |
|---|---|
| user namespace | uid 1000 inside, no capabilities, no way to gain any |
| mount namespace | An empty tmpfs root with only the paths the policy names, `nosuid,nodev`; read-only unless the policy says write; writable paths and `/tmp` are `noexec` unless `exec_writable`. `/proc` and `/dev` are the sandbox's own and cannot be bound |
| bind check | Sources are opened with `openat2(NO_SYMLINKS)` and compared with the inode the policy saw. Mount points are made through a descriptor on the sandbox's own tmpfs; a host file is never created or opened for writing |
| link check, pins | A policy path through a symlink inside a writable path of the policy is refused. Directories between a writable bind and a read-only one inside it are mount points, so they cannot be renamed |
| PID, IPC, UTS, cgroup namespaces | No host processes, no SysV IPC, private host name, no host cgroup path. `/proc` is `subset=pid` |
| network namespace | No network by default; `loopback` and `host` are explicit |
| Landlock | A second copy of the file rules, plus refusal to connect to Unix sockets that processes outside created (ABI 9; older kernels leave this to seccomp) |
| seccomp | An allowlist. 32-bit and x32 entry kill the process. `mount`, `ptrace`, `bpf`, `io_uring`, `memfd_create` and namespace changes are refused; sockets are limited to plain TCP, UDP and Unix ones |
| `no_new_privs`, capabilities | All capabilities dropped. Init is not dumpable |
| descriptors, environment | Every descriptor above 2 is closed; the environment is rebuilt from the policy |
| limits | Memory, processes, disk, CPU time, file size, open files. cgroup v2 when a writable cgroup with the controllers exists, rlimits otherwise; the report says which |
| timeout | The whole process tree is killed |

```text
 Sandbox::run ──spawn──▶ helper (fresh process, one thread)
 (reads status,            joins the cgroup, unshares namespaces, writes id maps
  enforces the outer          │
  deadline, reports)          ▼
                           init = PID 1 of the new PID namespace
                             builds the root, drops capabilities, reaps,
                             enforces the timeout, kills the tree
                              │
                              ▼
                           program: setsid, rlimits, Landlock, seccomp, execve
```

[docs/DESIGN.md](docs/DESIGN.md) gives the order of the layers, the root build, the seccomp filter and the siege in detail.

## The siege

`bellatrix siege` runs 33 escape attempts: reading host files and processes, symlink and descriptor tricks, bind races, renaming a directory above a read-only bind, a symlink the program planted, running code from `/tmp` or a memfd, outliving the timeout, host sockets, raw sockets and `socketpair`, the x32 and `int 0x80` entries, `io_uring`, and exceeding each resource limit.

- An attempt stopped in both runs is *unproven*: it shows nothing about that layer.
- The table names the layer that stopped each attempt. `a | b` means either layer alone suffices; `a + b` means removing either one alone lets it through.
- Attempts aim at decoys the siege creates and are harmless even when they succeed. Resource attempts stop at 48 processes, 192 MiB, 32 MiB of disk and 2.5 s of CPU. The siege runs a copy of its own binary and uses no kernel exploit.

`siege --list` lists the attempts, `--only NAME` runs one, `--json FILE` and `--svg FILE` save the results. The controls weaken the sandbox on purpose and only for that run; `Sandbox::disable` exists for this.

## Using it as a library

```rust
use bellatrix::{Policy, Sandbox};

fn main() {
    bellatrix::dispatch(); // the helper is this same binary; returns at once in a normal run

    let out = Sandbox::new(Policy::default())
        .command(["/usr/bin/id"])
        .capture_output()
        .run()
        .expect("the program did not start");
    println!("{}", String::from_utf8_lossy(&out.stdout));
    println!("exit {:?} in {:.1} ms", out.report.exit_code, out.report.wall_ms);
}
```

`cargo run --example embed -- /usr/bin/id` is a longer version. `cargo run --example custom_probe` adds an attempt of your own to a siege through the `Probe` trait.

## Threat model

bellatrix is for code that is buggy or hostile but runs as an ordinary unprivileged process, such as the output of an AI agent. It limits what files, processes, network and resources that code can reach.

Not covered:

- **Kernel bugs.** The program runs on the host kernel. A bug in an allowed system call, or in a namespace, cgroup or filesystem the program can reach, can defeat every layer. The siege contains no kernel exploits and says nothing about them.
- **Review.** There has been no independent audit.
- **Side channels** such as timing and shared caches.
- **A policy that grants too much.** `network.mode = "host"` shares the host network, `exec_writable` lets the program run what it wrote, and a writable bind can be filled with anything.
- **Use of what is allowed.** A program can use all the CPU, memory and processes the policy gives it.

If the code is hostile and the data it could reach is valuable, use a virtual machine.

## Limits

- Linux on x86_64 only; the crate does not compile elsewhere.
- A symlink planted in a writable folder is caught only when the same policy names that folder as writable. A later, different policy cannot tell it from the owner's own links.
- Without a usable cgroup, memory and process limits are weaker (`RLIMIT_AS` counts address space, `RLIMIT_NPROC` counts per user). `require.cgroup = true` refuses to start instead.
- Landlock can refuse Unix sockets from outside only at ABI 9 or later. On older kernels the seccomp filter refuses all Unix sockets except connected pairs (`socketpair`), so a program that opens Unix sockets of its own does not work there. `explain` says which applies.
- Landlock cannot make a path read-only inside a writable one, nor below `/tmp`: there the mount flags are the only protection.
- No CPU-share limit, no stdin pass-through, no graceful shutdown (Ctrl-C ends the CLI; the PID namespace takes the program down).

## Tests, benchmarks, CI

`cargo test --locked` runs the unit and integration tests. Tests that need user namespaces print `SKIPPED` to standard error when the machine lacks them. [docs/TESTING.md](docs/TESTING.md) lists what is covered and how CI handles restricted runners.

On an idle i7-13620H a sandboxed start takes about 9 ms at the median, against 0.3 ms for a plain one. After that, a program that computes runs at full speed, and one that only makes system calls runs 9 to 17% slower. `scripts/bench.sh` measures both; [docs/BENCHMARKS.md](docs/BENCHMARKS.md) has the tables and conditions.

## Licence

MIT or Apache-2.0, at your option. See `LICENSE-MIT` and `LICENSE-APACHE`.
