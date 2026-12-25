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

## Recorded runs

Hardware: 13th Gen Intel Core i7-13620H, 16 threads. Kernel 7.3.9-zen1-1-zen. Limits through cgroup v2. Benchmarks ran on 6 of the 16 threads (CPUs 10 to 15), shared with other jobs.

### Run A: `codegen-units = 1`, load average 25

```text
load average before the run (1, 5, 15 min): 25.08 27.26 25.01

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

### Run B: `codegen-units = 4`, load average 31, 100 start-ups and 3 rounds

```text
load average before the run (1, 5, 15 min): 31.47 31.83 33.21

| start-up of `true` (100 runs each) | p50 | p99 | mean |
|---|---:|---:|---:|
| plain spawn | 5.62 ms | 10.45 ms | 5.99 ms |
| `Sandbox::run` | 53.18 ms | 83.10 ms | 54.00 ms |
| difference | +47.56 ms | +72.65 ms | +48.01 ms |

| run time (median of 3, loop time inside the program) | plain | sandboxed | overhead |
|---|---:|---:|---:|
| syscall-heavy (3000000 calls: getppid, read, open) | 5347 ms | 6749 ms | +26.2% |
| CPU-heavy (400000000 xorshift steps) | 3503 ms | 3906 ms | +11.5% |
```

## Reading the figures

- Both runs took place on a busy machine. A plain spawn of `true` took 34 ms at the median in run A and 5.6 ms in run B, so waiting for a CPU dominates. How much of the sandboxed start-up is the sandbox's own work cannot be read from these runs.
- The CPU-heavy loop took 728 ms plain in run A and 3503 ms plain in run B. The spread comes from the load.
- The sandbox cannot make a loop faster, so the -2.1% in run A is noise. The size of the syscall-heavy overhead, and how much of it is the seccomp filter, is not established by these runs.
- Run A used the release profile with `codegen-units = 1`. The profile was then changed to 4 to reduce the memory the build needs. Only run B used it.
- Only a plain spawn of the same program was compared. No other sandbox was run, so there is no comparison with other software.
- A run on an idle machine is still needed.
