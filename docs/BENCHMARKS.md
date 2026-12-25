# Benchmarks

`scripts/bench.sh` builds in release mode and runs `bellatrix bench`. It measures:

- **Start-up.** `RUNS` (default 300) spawns of `true`, once as a plain `std::process::Command` and once through `Sandbox::run`. It reports p50, p99 and mean.
- **Run time.** `ROUNDS` (default 7) runs of a syscall-heavy loop and of a CPU-heavy loop, each timed inside the program, plain and sandboxed. It reports the median.
  - Syscall-heavy: 3,000,000 calls to `getppid`, `read` on `/dev/zero` and `open` on `/dev/null`. In the sandbox every call also passes through the seccomp filter.
  - CPU-heavy: 400,000,000 xorshift steps.

```sh
scripts/bench.sh
RUNS=500 ROUNDS=9 scripts/bench.sh
```

The script prints the load average and the number of CPUs available before the table, because the figures depend on them.

The sandboxed start-up includes creating and removing a cgroup, a temporary root, six namespaces and the mounts. It starts a second process (the helper) from the same binary and forks twice more. Run time excludes start-up.

## Recorded run

13th Gen Intel Core i7-13620H, ten hardware threads visible, kernel 7.3.9-zen1-1-zen, limits through cgroup v2, no other program using more than a few percent of the CPU.

| start-up of `true` (300 runs each) | p50 | p99 | mean |
|---|---:|---:|---:|
| plain spawn | 0.29 ms | 0.41 ms | 0.30 ms |
| `Sandbox::run` | 9.12 ms | 20.45 ms | 9.38 ms |
| difference | +8.83 ms | +20.04 ms | +9.08 ms |

| run time (median of 7, loop time inside the program) | plain | sandboxed | overhead |
|---|---:|---:|---:|
| syscall-heavy (3000000 calls: getppid, read, open) | 707 ms | 827 ms | +17.0% |
| CPU-heavy (400000000 xorshift steps) | 677 ms | 675 ms | -0.4% |

## Reading the figures

- A sandboxed start costs about 9 ms at the median. That buys a cgroup, six namespaces, a new root and two extra processes, all created and removed for each run.
- A program that computes runs at full speed: the -0.4% is noise.
- A program that does nothing but system calls pays for the filter. Two runs a few minutes apart gave 17% and 9%, so read it as roughly a tenth to a fifth. How much of it is seccomp and how much Landlock was not measured.
- Only a plain spawn of the same program was compared. No other sandbox was run, so there is no comparison with other software.
