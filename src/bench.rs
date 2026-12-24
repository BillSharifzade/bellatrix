//! Overhead measurements: start-up against a plain spawn, and run time of a
//! syscall-heavy and a CPU-heavy program inside and outside the sandbox.
//!
//! The two workloads are built into the binary (internal modes
//! `bench-syscalls` and `bench-cpu`) so the same code runs in both settings.
//! Each prints the time of its own loop, which leaves start-up out.

use std::fs;
use std::io::Read;
use std::process::{Command, Stdio};
use std::time::Instant;

use serde::Serialize;

use crate::Policy;
use crate::policy::Size;
use crate::sandbox::{INTERNAL_ARG, Output, Sandbox};

const SYSCALL_ITERS: u64 = 1_000_000;
const CPU_ITERS: u64 = 400_000_000;

/// The internal workload modes. Prints the loop time in nanoseconds.
pub(crate) fn work_main(mode: &str) -> i32 {
    let t = Instant::now();
    match mode {
        "bench-syscalls" => syscalls(SYSCALL_ITERS),
        "bench-cpu" => cpu(CPU_ITERS),
        _ => return 2,
    }
    println!("{}", t.elapsed().as_nanos());
    0
}

fn syscalls(n: u64) {
    let mut zero = fs::File::open("/dev/zero").ok();
    let mut byte = [0u8; 1];
    for _ in 0..n {
        std::hint::black_box(nix::unistd::getppid());
        if let Some(f) = zero.as_mut() {
            let _ = f.read(&mut byte);
        }
        std::hint::black_box(fs::File::open("/dev/null").is_ok());
    }
}

fn cpu(n: u64) {
    let mut x = 88_172_645_463_325_252u64;
    for _ in 0..n {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x = std::hint::black_box(x.wrapping_add(0x9E37_79B9_7F4A_7C15).rotate_left(5));
    }
    std::hint::black_box(x);
}

/// Percentiles of a sample, in milliseconds.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct Stats {
    /// Median.
    pub p50: f64,
    /// 99th percentile.
    pub p99: f64,
    /// Mean.
    pub mean: f64,
    /// Fastest.
    pub min: f64,
}

fn stats(mut v: Vec<f64>) -> Stats {
    v.sort_by(f64::total_cmp);
    let at = |q: f64| v[(((v.len() - 1) as f64) * q).round() as usize];
    Stats {
        p50: at(0.5),
        p99: at(0.99),
        mean: v.iter().sum::<f64>() / v.len() as f64,
        min: v[0],
    }
}

/// Everything the benchmark measured.
#[derive(Debug, Clone, Serialize)]
pub struct BenchReport {
    /// CPU model.
    pub cpu: String,
    /// Kernel release.
    pub kernel: String,
    /// Load average (1, 5, 15 minutes) when the run started.
    pub load: String,
    /// Whether limits used a cgroup.
    pub cgroup: bool,
    /// Start-up runs per variant.
    pub startup_runs: usize,
    /// Plain spawn of `true`.
    pub plain_start: Stats,
    /// The same through `Sandbox::run`.
    pub sandbox_start: Stats,
    /// Rounds per run-time workload.
    pub rounds: usize,
    /// Syscall-heavy loop, plain (median ms).
    pub syscalls_plain: f64,
    /// Syscall-heavy loop, sandboxed (median ms).
    pub syscalls_sandbox: f64,
    /// CPU-heavy loop, plain (median ms).
    pub cpu_plain: f64,
    /// CPU-heavy loop, sandboxed (median ms).
    pub cpu_sandbox: f64,
}

fn first_line(path: &str, key: &str) -> String {
    fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .find_map(|l| {
            l.strip_prefix(key)
                .map(|r| r.trim_start_matches([':', ' ', '\t']).to_string())
        })
        .unwrap_or_default()
}

fn work_time(out: &[u8]) -> Option<f64> {
    String::from_utf8_lossy(out)
        .trim()
        .parse::<f64>()
        .ok()
        .map(|ns| ns / 1e6)
}

fn median(mut v: Vec<f64>) -> f64 {
    v.sort_by(f64::total_cmp);
    v[v.len() / 2]
}

/// Runs the benchmark.
pub fn run(startup_runs: usize, rounds: usize) -> Result<BenchReport, crate::Error> {
    let truth = ["/usr/bin/true", "/bin/true"]
        .into_iter()
        .find(|p| std::path::Path::new(p).exists())
        .ok_or_else(|| crate::Error::Unsupported("no `true` binary found".into()))?;
    let exe = std::env::current_exe()?;
    let exe_dir = exe
        .parent()
        .map(std::path::Path::to_path_buf)
        .unwrap_or_default();

    let mut policy = Policy::default();
    policy.filesystem.read.push(exe_dir);
    policy.limits.memory = Some(Size(2 << 30));
    policy.process.timeout = crate::policy::Span(std::time::Duration::from_secs(120));

    let plain_once = || -> Result<f64, crate::Error> {
        let t = Instant::now();
        let status = Command::new(truth).stdin(Stdio::null()).status()?;
        let ms = t.elapsed().as_secs_f64() * 1000.0;
        if status.success() {
            Ok(ms)
        } else {
            Err(crate::Error::Helper("true failed".into()))
        }
    };
    let sandbox_once = || -> Result<(f64, bool), crate::Error> {
        let t = Instant::now();
        let out = Sandbox::new(policy.clone())
            .command([truth])
            .stdout(Output::Null)
            .stderr(Output::Null)
            .run()?;
        Ok((t.elapsed().as_secs_f64() * 1000.0, out.report.cgroup.used))
    };
    for _ in 0..10 {
        plain_once()?;
        sandbox_once()?;
    }
    let mut plain = Vec::new();
    let mut boxed = Vec::new();
    let mut cgroup = false;
    for _ in 0..startup_runs {
        plain.push(plain_once()?);
        let (ms, cg) = sandbox_once()?;
        boxed.push(ms);
        cgroup = cg;
    }

    let exe_s = exe.to_string_lossy().into_owned();
    let mut results = [(Vec::new(), Vec::new()), (Vec::new(), Vec::new())];
    for (i, mode) in ["bench-syscalls", "bench-cpu"].into_iter().enumerate() {
        for _ in 0..rounds {
            let out = Command::new(&exe)
                .args([INTERNAL_ARG, mode])
                .stdin(Stdio::null())
                .output()?;
            results[i].0.extend(work_time(&out.stdout));
            let out = Sandbox::new(policy.clone())
                .command([exe_s.as_str(), INTERNAL_ARG, mode])
                .capture_output()
                .run()?;
            results[i].1.extend(work_time(&out.stdout));
        }
    }
    if results.iter().any(|(a, b)| a.is_empty() || b.is_empty()) {
        return Err(crate::Error::Helper("a workload produced no timing".into()));
    }
    let [(sp, sb), (cp, cb)] = results;
    Ok(BenchReport {
        cpu: first_line("/proc/cpuinfo", "model name"),
        kernel: fs::read_to_string("/proc/sys/kernel/osrelease")
            .unwrap_or_default()
            .trim()
            .to_string(),
        load: fs::read_to_string("/proc/loadavg")
            .unwrap_or_default()
            .split_whitespace()
            .take(3)
            .collect::<Vec<_>>()
            .join(" "),
        cgroup,
        startup_runs,
        plain_start: stats(plain),
        sandbox_start: stats(boxed),
        rounds,
        syscalls_plain: median(sp),
        syscalls_sandbox: median(sb),
        cpu_plain: median(cp),
        cpu_sandbox: median(cb),
    })
}

impl BenchReport {
    /// The results as a Markdown table, ready for a README.
    pub fn markdown(&self) -> String {
        let pct = |a: f64, b: f64| (b / a - 1.0) * 100.0;
        format!(
            "machine: {cpu}, kernel {kernel}, load average at start {load}, limits via {limits}\n\n\
             | start-up of `true` ({n} runs each) | p50 | p99 | mean |\n|---|---:|---:|---:|\n\
             | plain spawn | {a50:.2} ms | {a99:.2} ms | {am:.2} ms |\n\
             | `Sandbox::run` | {b50:.2} ms | {b99:.2} ms | {bm:.2} ms |\n\
             | difference | {d50:+.2} ms | {d99:+.2} ms | {dm:+.2} ms |\n\n\
             | run time (median of {r}, loop time inside the program) | plain | sandboxed | overhead |\n|---|---:|---:|---:|\n\
             | syscall-heavy ({sc} calls: getppid, read, open) | {sp:.0} ms | {sb:.0} ms | {spp:+.1}% |\n\
             | CPU-heavy ({cc} xorshift steps) | {cp:.0} ms | {cb:.0} ms | {cpp:+.1}% |\n",
            cpu = self.cpu,
            kernel = self.kernel,
            load = self.load,
            limits = if self.cgroup { "cgroup v2" } else { "rlimits" },
            n = self.startup_runs,
            a50 = self.plain_start.p50,
            a99 = self.plain_start.p99,
            am = self.plain_start.mean,
            b50 = self.sandbox_start.p50,
            b99 = self.sandbox_start.p99,
            bm = self.sandbox_start.mean,
            d50 = self.sandbox_start.p50 - self.plain_start.p50,
            d99 = self.sandbox_start.p99 - self.plain_start.p99,
            dm = self.sandbox_start.mean - self.plain_start.mean,
            r = self.rounds,
            sc = SYSCALL_ITERS * 3,
            sp = self.syscalls_plain,
            sb = self.syscalls_sandbox,
            spp = pct(self.syscalls_plain, self.syscalls_sandbox),
            cc = CPU_ITERS,
            cp = self.cpu_plain,
            cb = self.cpu_sandbox,
            cpp = pct(self.cpu_plain, self.cpu_sandbox),
        )
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn percentiles_of_a_known_sample() {
        let s = stats((1..=100).map(f64::from).collect());
        assert_eq!(s.min, 1.0);
        assert!((s.p50 - 50.0).abs() <= 1.0);
        assert!((s.p99 - 99.0).abs() <= 1.0);
        assert!((s.mean - 50.5).abs() < 1e-9);
    }

    #[test]
    fn work_time_parses_nanoseconds() {
        assert_eq!(work_time(b"2000000\n"), Some(2.0));
        assert_eq!(work_time(b"x"), None);
    }
}
