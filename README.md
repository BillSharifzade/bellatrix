# bellatrix

A Linux sandbox that runs untrusted programs without root and without a daemon, and then attacks itself to show which layer stopped what.

![bellatrix siege: 28 escape attempts, each stopped in the full sandbox and shown to succeed when the layer that should stop it is removed](assets/siege.svg)

The table is the output of `bellatrix siege`, saved with `--svg`. Every attempt runs against decoys that the siege creates, first in the full sandbox and then again with the layer that should stop it switched off. An attempt counts as *proven* only when the second run succeeds.

## Try it in a minute

You need Linux on x86_64 and a Rust toolchain. I built and ran it on Linux 7.3.9 only. It uses Landlock, `openat2`, `open_tree` and `mount_setattr`, which older kernels may lack. `doctor` tells you what your machine supports.

```sh
cargo build --release
./target/release/bellatrix doctor
./target/release/bellatrix run -- /usr/bin/id
./target/release/bellatrix siege
```

`run` prints the program's output and a one-line summary:

```text
uid=1000(sandbox) gid=1000(sandbox) groups=1000(sandbox),65534(nogroup)
bellatrix  exited 0 · 17 ms · peak 1.4 MiB · 22 layers active, limits via cgroup v2
```

(The time depends heavily on machine load. The same command took 757 ms on another run here. See [Measured results](#measured-results).)

Write a policy, read what it means, then run with it:

```sh
./target/release/bellatrix init > policy.toml
./target/release/bellatrix explain policy.toml
./target/release/bellatrix run --policy policy.toml --report report.json -- ./my-tool
```

`explain` answers in plain words. This is part of its output for `examples/policies/agent-tool.toml`:

```text
NETWORK
  None. A new network namespace with no interfaces up: it cannot reach the internet, other machines,
  or services on this machine, including Unix sockets and abstract sockets.

LIMITS
  Wall clock  10s; then the program and everything it started are killed
  Memory      256M (cgroup memory.max here)
  Processes   at most 32 (cgroup pids.max here)
  CPU time    5s per process (RLIMIT_CPU)
```

Unknown keys in a policy are errors, so a typo does not silently become a default.

The exit status of `run` is the program's. It is 124 on timeout and 125 if the program did not start.

## What it does

The program runs behind these layers, all applied before `execve`:

| Layer | What it does |
|---|---|
| user namespace | The program is uid 1000 with no capabilities and no way to gain any. No root on the host is needed. |
| mount namespace | The root is an empty tmpfs. Only the paths the policy names are bind-mounted, `nosuid,nodev`. They are read-only unless the policy says write. Writable paths and `/tmp` are `noexec` unless `exec_writable` is set. |
| bind check | Each bind is opened with `openat2(NO_SYMLINKS)` and its inode compared with what the policy saw, so a path swapped for a symlink during start-up is refused. |
| PID, IPC, UTS namespaces | The program sees no host processes, no SysV IPC and its own host name. `/proc` is mounted with `subset=pid`. |
| network namespace | No network by default. `loopback` and `host` are explicit choices. |
| Landlock | A second copy of the file rules, enforced by the kernel inside the new root. |
| seccomp | An allowlist. 32-bit and x32 entry kill the process. `mount`, `ptrace`, `bpf`, `io_uring`, `memfd_create` and namespace changes are refused. |
| `no_new_privs`, capabilities | All capabilities dropped, including the bounding set. |
| descriptors, environment | Every descriptor above 2 is closed. The environment is rebuilt from the policy. |
| limits | Memory, processes, disk, CPU time, file size and open files. cgroup v2 when a delegated cgroup exists, rlimits otherwise. The report says which. |
| timeout | A wall-clock timeout kills the whole process tree. |

If a layer the policy needs cannot be applied, the program does not start. The JSON report lists every layer as active, off or unavailable.

```text
 your program                                  bellatrix
 ───────────────────────────────────────────────────────────────────────────
  Sandbox::run ──spawn──▶ helper (fresh process, one thread)
  (parent: reads status,    joins cgroup, unshares namespaces, writes id maps
   enforces the outer          │
   deadline, builds the        ▼
   report)                  init  = PID 1 of the new PID namespace
                              builds the root, drops capabilities,
                              reaps, enforces the timeout, kills the tree
                               │
                               ▼
                            program: setsid, rlimits, Landlock, seccomp, execve
```

[docs/DESIGN.md](docs/DESIGN.md) describes the order of the layers, the seccomp filter and the siege in detail.

## The siege

`bellatrix siege` runs 28 escape attempts: read a host file, follow a planted symlink, run a binary from `/tmp`, run code from a memfd, read a leaked descriptor, swap a bind source while the sandbox starts, read other processes in `/proc`, signal a host process, outlive the timeout, reach a host TCP, Unix or abstract socket, open a host SysV queue, read a secret from the environment, mount a filesystem, nest a user namespace, open a raw socket, enter through the x32 ABI or `int 0x80`, call `ptrace`, create an `io_uring`, and exceed the process, memory, disk and CPU limits.

Rules the siege follows:

- Each attempt has a control. The same attempt runs again with the layers that should stop it switched off, and it must succeed there. If it is stopped both times the verdict is *unproven*, and the table says so.
- The table names the layer that stopped each attempt. `a | b` means either layer alone suffices. `a + b` means removing either one alone lets it through.
- Attempts aim at decoys the siege creates: a secret file, listeners on loopback, a Unix socket, an abstract socket, a process named `bellatrix-decoy`, a SysV queue and a fake token. They are harmless even when they succeed.
- Fork, memory, disk and CPU attempts have hard ceilings: 48 processes, 192 MiB, 32 MiB of disk and 2.5 s of CPU.
- The siege runs a copy of its own binary, so a control cannot damage the real one.
- No attempt uses a kernel exploit. They are ordinary system calls used in ordinary ways.

The controls weaken the sandbox on purpose, and only for the duration of that run. `Sandbox::disable` exists for this and is documented as for experiments.

`bellatrix siege --list` lists the attempts. `--only NAME` runs one. `--json FILE` and `--svg FILE` save the results.

## Measured results

Reproduce with:

```sh
scripts/bench.sh
```

The script builds in release mode and runs `bellatrix bench`. Figures from one run:

Machine: 13th Gen Intel Core i7-13620H, kernel 7.3.9-zen1-1-zen, limits via cgroup v2. Release build.

```text
load average before the run (1, 5, 15 min): 25.08 27.26 25.01 on a 16-thread machine
CPUs available to the run: 6 (CPUs 10-15), shared with other jobs

| start-up of `true` (300 runs each) | p50 | p99 | mean |
|---|---:|---:|---:|
| plain spawn | 33.98 ms | 81.93 ms | 35.53 ms |
| `Sandbox::run` | 245.35 ms | 396.93 ms | 246.12 ms |
| difference | +211.37 ms | +315.00 ms | +210.59 ms |

| run time (median of 7, loop time inside the program) | plain | sandboxed | overhead |
|---|---:|---:|---:|
| syscall-heavy (3000000 calls: getppid, read, open) | 5702 ms | 6076 ms | +6.6% |
| CPU-heavy (400000000 xorshift steps) | 728 ms | 713 ms | -2.1% |
```

Read these numbers with care:

- **The machine was busy.** The load average was about 25 on 16 threads, so the benchmark's 6 CPUs were shared with other jobs. Even a plain spawn of `true` took 34 ms at the median here, which shows how much waiting the load added. I did not get an idle-machine run, so I do not know how much of the +211 ms is bellatrix's own work and how much is waiting for a CPU. Run the script on an idle machine for figures you can rely on.
- The CPU-heavy difference (-2.1%) is noise: the sandbox cannot make a loop faster. The syscall-heavy difference (+6.6%) may include the cost of the seccomp filter and the mount layout, but I did not measure that split, and at this load I cannot separate it from noise.
- **The figures are not stable.** A second, smaller run of the same script (100 start-ups, 3 rounds, load average 31) gave a plain-spawn p50 of 5.6 ms and a sandboxed p50 of 53 ms. The CPU-heavy loop took 3503 ms plain and 3906 ms sandboxed there, against 728 ms and 713 ms above. That spread is the load, not the code. I could not get a quiet machine for a clean run.
- The first run used a release build with `codegen-units = 1`. I later set it to 4 so the build needs less memory, and I could not re-run the full benchmark afterwards because the machine stayed busy. The second run above used the current profile.
- The sandboxed start-up includes creating and removing a cgroup, a temporary root, six namespaces and the mounts. It starts a second process (the helper) from the same binary and forks twice more.
- Run time is measured inside the program, so start-up is not counted. The syscall-heavy loop calls `getppid`, reads `/dev/zero` and opens `/dev/null`. In the sandbox each call also passes through the seccomp filter.
- I compared bellatrix only with a plain spawn of the same program. I did not run other sandboxes, so I make no comparison with them.

## Design decisions

- **A fresh helper process, not a fork of the caller.** The caller may have threads. Forking one and then calling the allocator or taking locks is undefined. The helper is the same binary run again with an internal argument, and `fork` in the helper refuses to run if the process has more than one thread. The price: an embedding program must call `bellatrix::dispatch()` first in `main`, or point `Sandbox::helper` at a bellatrix binary.
- **Two copies of the file rules.** The mount namespace and Landlock each stop a read of a host file. Either may have a bug or be unavailable. With `require.landlock = true`, the default, the program refuses to start without Landlock.
- **Allowlist, not denylist.** A new system call is refused until someone adds it. `memfd_create` is allowed only with `exec_writable`, because a memfd can be filled and run, and neither `noexec` nor Landlock sees that. The siege found this: the first version allowed it, and the attempt got through.
- **Bind from a descriptor, not a path.** The source is opened once with `openat2`, checked, and mounted from that descriptor with `open_tree` and `move_mount`. There is no second lookup to race.
- **Fail closed.** A missing path, a missing cgroup when the policy requires one, a refused namespace or an unknown key all stop the run before the program starts.
- **Honest limits.** When memory and process limits fall back to rlimits, the report says `rlimit`, not `cgroup`. `RLIMIT_AS` counts address space and `RLIMIT_NPROC` counts per user, so they are weaker.
- **Unsafe in one place.** `src/sys.rs` is the only module with `unsafe`: 42 blocks in 704 lines, tests included. Every block has a `SAFETY:` comment, and the tests compare each wrapper with a safe equivalent where one exists. The rest of the crate has `#![deny(unsafe_code)]`.
- **A probe is a trait.** `Probe` has a name, a summary, the layers meant to stop it, and an `attempt` function. Add your own with `Registry::with`. `examples/custom_probe.rs` is a complete example.

## Using it as a library

```rust
use bellatrix::{Policy, Sandbox};

fn main() {
    bellatrix::dispatch(); // the helper is this same binary; this returns at once in a normal run

    let out = Sandbox::new(Policy::default())
        .command(["/usr/bin/id"])
        .capture_output()
        .run()
        .expect("the program did not start");
    println!("{}", String::from_utf8_lossy(&out.stdout));
    println!("exit {:?} in {:.1} ms", out.report.exit_code, out.report.wall_ms);
}
```

`cargo run --example embed -- /usr/bin/id` runs a longer version. `cargo run --example custom_probe` adds a probe of your own to a siege.

## Threat model

bellatrix is for code that is buggy or hostile but runs as an ordinary unprivileged process, such as the output of an AI agent. It limits what files, processes, network and resources that code can reach.

What it does **not** defend against:

- **Kernel bugs.** The program runs on the host kernel. A bug in any system call the filter allows, or in a namespace, cgroup or filesystem the program can reach, can defeat every layer here. The siege contains no kernel exploits and says nothing about them.
- **Review.** No one other than the author has audited the design or the code.
- **Side channels** such as timing and shared caches.
- **A policy that grants too much.** `network.mode = "host"` shares the host network. `exec_writable` lets the program run what it wrote. A writable bind can be filled with anything.
- **Use of the allowed resources.** A program can use all the CPU, memory and processes the policy gives it.

If the code is hostile and the data it could reach is valuable, use a virtual machine.

## Limits

- Linux on x86_64 only. The crate does not compile elsewhere.
- Built and tested on one kernel (7.3.9). I have not run it on others.
- Without a delegated cgroup, memory and process limits are weaker (see above), and `require.cgroup = true` refuses to start.
- There is no CPU-share limit, only CPU time and the wall clock.
- Standard input is `/dev/null` or the caller's. There is no way to feed it bytes.
- Pressing Ctrl-C ends the CLI. The helper and init die with it (`PR_SET_PDEATHSIG`) and the PID namespace takes the program down. There is no graceful shutdown.
- The GitHub Actions workflow in `.github/workflows/ci.yml` passes `actionlint`. I have not run it on GitHub.

## Tests and CI

```sh
cargo test
```

There are 56 unit tests (7 of them property tests) and 23 integration tests (20 in `tests/sandbox.rs`, 3 in `tests/siege.rs`).

- Unit tests cover the policy parser, the seccomp compiler (with a small BPF interpreter and a property test over every system call number), the Landlock rules, the root builder (including a threaded stress test that swaps a bind source while it is opened), the unsafe wrappers, the report and the renderer.
- Integration tests in `tests/` run the real binary and library: exit codes, the environment, timeouts that kill the whole tree, output limits, the memory limit in a cgroup, rlimit fallback, fail-closed starts, a bind source swapped before the mount, and the complete siege. The siege test requires that descriptor leaks, bind races, `/proc` exposure, signals to outside processes, children that outlive the timeout, and the x32 and 32-bit entries are each proven.

Some machines and CI runners restrict unprivileged user namespaces. When bellatrix cannot create one, the tests that need a sandbox **skip, and say so on standard error**:

```text
SKIPPED the_full_siege_contains_everything_and_proves_it: cannot create user namespaces here (...).
         This test did not check anything. See the README section on CI.
```

The message is written directly to standard error so it shows even when the test passes. Set `BELLATRIX_REQUIRE_SANDBOX=1` to make a skip a failure. The tests also skip, visibly, when no delegated cgroup is available for the one test that needs it.

The workflow tries `sysctl kernel.apparmor_restrict_unprivileged_userns=0` before testing, because Ubuntu can restrict user namespaces that way. Then it runs `bellatrix doctor` so the log shows what the runner supports, and it runs the siege only if the runner supports sandboxes.

## Licence

MIT or Apache-2.0, at your option. See `LICENSE-MIT` and `LICENSE-APACHE`.
