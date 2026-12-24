//! The `bellatrix` command line.

use std::io::{IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};

use bellatrix::report::Outcome as RunOutcome;
use bellatrix::siege::render::{self, Columns, Terminal};
use bellatrix::siege::{self, Registry};
use bellatrix::{LayerState, Policy, Report, Sandbox, capabilities, explain};

/// Exit status when bellatrix itself fails or refuses to start the program.
const EXIT_REFUSED: u8 = 125;

#[derive(Parser)]
#[command(
    name = "bellatrix",
    version,
    about = "Run untrusted programs in a rootless Linux sandbox",
    long_about = "Runs a program in user, mount, PID, network, IPC and UTS namespaces behind Landlock and a seccomp allowlist, without root and without a daemon."
)]
struct Cli {
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run a command in the sandbox. Exit status: the program's, 124 on timeout, 125 if it did not start
    Run {
        /// Policy file (default: the built-in default policy)
        #[arg(long, short)]
        policy: Option<PathBuf>,
        /// Write the JSON report to this file
        #[arg(long, value_name = "FILE")]
        report: Option<PathBuf>,
        /// Print the JSON report to standard error instead of the one-line summary
        #[arg(long)]
        json: bool,
        /// Print nothing after the program ends
        #[arg(long, short)]
        quiet: bool,
        /// Command and arguments (after `--`)
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Say in plain words what a policy lets a program do
    Explain {
        /// Policy file
        policy: PathBuf,
    },
    /// Print a starting policy for this machine
    Init,
    /// Check what this machine supports
    Doctor {
        /// Print JSON
        #[arg(long)]
        json: bool,
    },
    /// Run the escape attempts against the sandbox and show which layer stopped each
    Siege {
        /// Run only this attempt (repeatable)
        #[arg(long, value_name = "NAME")]
        only: Vec<String>,
        /// List the attempts and exit
        #[arg(long)]
        list: bool,
        /// Skip the control runs (nothing is proven without them)
        #[arg(long)]
        no_controls: bool,
        /// Write the full results as JSON
        #[arg(long, value_name = "FILE")]
        json: Option<PathBuf>,
        /// Write the table as an SVG image
        #[arg(long, value_name = "FILE")]
        svg: Option<PathBuf>,
    },
    /// Measure start-up and run-time overhead against a plain spawn
    Bench {
        /// Start-up runs per variant
        #[arg(long, default_value_t = 300)]
        runs: usize,
        /// Rounds per run-time workload
        #[arg(long, default_value_t = 9)]
        rounds: usize,
    },
}

fn color_out() -> bool {
    std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none()
}

fn color_err() -> bool {
    std::io::stderr().is_terminal() && std::env::var_os("NO_COLOR").is_none()
}

fn load_policy(path: Option<&PathBuf>) -> Result<Policy, ExitCode> {
    let result = match path {
        Some(p) => Policy::load(p),
        None => Ok(Policy::default()),
    };
    result.map_err(|e| {
        eprintln!("bellatrix: {e}");
        ExitCode::from(EXIT_REFUSED)
    })
}

fn human_bytes(n: u64) -> String {
    let n = n as f64;
    if n >= 1048576.0 {
        format!("{:.1} MiB", n / 1048576.0)
    } else {
        format!("{:.0} KiB", n / 1024.0)
    }
}

fn summary_line(r: &Report, color: bool) -> String {
    let how = match r.outcome {
        RunOutcome::Exited => format!("exited {}", r.exit_code.unwrap_or(0)),
        RunOutcome::Signaled => format!("killed by {}", r.signal.as_deref().unwrap_or("a signal")),
        RunOutcome::TimedOut => "timed out".to_string(),
    };
    let active = r
        .layers
        .iter()
        .filter(|l| l.state == LayerState::Active)
        .count();
    let mut parts = vec![how, format!("{:.0} ms", r.wall_ms)];
    if let Some(p) = r.peak_memory_bytes {
        parts.push(format!("peak {}", human_bytes(p)));
    }
    parts.push(format!(
        "{active} layers active, limits via {}",
        if r.cgroup.used {
            "cgroup v2"
        } else {
            "rlimits"
        }
    ));
    if !r.limits_hit.is_empty() {
        parts.push(format!("limit hit: {}", r.limits_hit.join(", ")));
    }
    let text = format!("bellatrix  {}", parts.join(" · "));
    if color {
        format!("\x1b[2m{text}\x1b[0m")
    } else {
        text
    }
}

fn run_command(
    policy: Option<PathBuf>,
    report: Option<PathBuf>,
    json: bool,
    quiet: bool,
    command: Vec<String>,
) -> ExitCode {
    let policy = match load_policy(policy.as_ref()) {
        Ok(p) => p,
        Err(code) => return code,
    };
    match Sandbox::new(policy).command(command).run() {
        Ok(out) => {
            let r = &out.report;
            if let Some(path) = report {
                let text = serde_json::to_string_pretty(r).unwrap_or_default();
                if let Err(e) = std::fs::write(&path, text) {
                    eprintln!("bellatrix: cannot write {}: {e}", path.display());
                }
            }
            if json {
                eprintln!("{}", serde_json::to_string_pretty(r).unwrap_or_default());
            } else if !quiet {
                eprintln!("{}", summary_line(r, color_err()));
            }
            ExitCode::from(u8::try_from(r.shell_status().clamp(0, 255)).unwrap_or(1))
        }
        Err(e) => {
            eprintln!("bellatrix: {e}");
            ExitCode::from(EXIT_REFUSED)
        }
    }
}

fn doctor(json: bool) -> ExitCode {
    let c = capabilities::detect();
    if json {
        println!("{}", serde_json::to_string_pretty(&c).unwrap_or_default());
    } else {
        let line = |k: &str, v: String| println!("  {k:<12}{v}");
        println!("\n  bellatrix doctor\n");
        line("kernel", c.kernel.clone());
        line(
            "namespaces",
            match &c.namespaces {
                Ok(()) => "ok: user, mount, PID, network, IPC and UTS".into(),
                Err(e) => format!("FAILED: {e}"),
            },
        );
        line(
            "landlock",
            c.landlock_abi
                .map_or("not available".into(), |v| format!("ABI {v}")),
        );
        line(
            "cgroup v2",
            match &c.cgroup {
                Ok(p) => format!("delegated at {}", p.display()),
                Err(e) => format!("not delegated, limits will use rlimits ({e})"),
            },
        );
        println!();
    }
    if c.namespaces.is_ok() && c.landlock_abi.is_some() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn siege_command(
    only: Vec<String>,
    list: bool,
    no_controls: bool,
    json: Option<PathBuf>,
    svg: Option<PathBuf>,
) -> ExitCode {
    let registry = Registry::builtin();
    if list {
        for p in registry.probes() {
            let d: Vec<_> = p.defenders().iter().map(|l| l.name()).collect();
            println!(
                "{:<22}{:<12}{:<24}{}",
                p.name(),
                p.category().label(),
                d.join(" | "),
                p.summary()
            );
        }
        return ExitCode::SUCCESS;
    }
    if let Err(e) = capabilities::namespaces_available(std::path::Path::new("/proc/self/exe")) {
        eprintln!("bellatrix: the siege needs unprivileged user namespaces: {e}");
        return ExitCode::from(EXIT_REFUSED);
    }
    let caps = capabilities::detect();
    let columns = std::env::var("COLUMNS")
        .ok()
        .and_then(|c| c.parse().ok())
        .unwrap_or(120);
    let term = Terminal {
        columns: Columns::for_width(columns),
        color: color_out(),
    };
    let count = if only.is_empty() {
        registry.probes().count()
    } else {
        only.len()
    };
    print!(
        "{}",
        term.header(
            count,
            &caps.kernel,
            caps.landlock_abi,
            if caps.cgroup.is_ok() {
                "cgroup v2"
            } else {
                "rlimits"
            }
        )
    );
    let _ = std::io::stdout().flush();
    let mut n = 0;
    let opts = siege::Options {
        only,
        controls: !no_controls,
        exe: None,
    };
    let result = siege::run(&registry, &opts, |row| {
        n += 1;
        println!("{}", term.row(n, row));
        let _ = std::io::stdout().flush();
    });
    match result {
        Ok(report) => {
            print!("{}", term.footer(&report.summary, report.duration_ms));
            for r in report
                .rows
                .iter()
                .filter(|r| matches!(r.verdict, siege::Verdict::Error | siege::Verdict::Escaped))
            {
                println!("  {}: {}", r.name, r.full.detail);
            }
            if let Some(p) = json {
                if let Err(e) = std::fs::write(&p, render::json(&report)) {
                    eprintln!("bellatrix: cannot write {}: {e}", p.display());
                }
            }
            if let Some(p) = svg {
                if let Err(e) = std::fs::write(&p, render::svg(&report)) {
                    eprintln!("bellatrix: cannot write {}: {e}", p.display());
                }
            }
            if report.summary.escaped == 0 && report.summary.errors == 0 {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Err(e) => {
            eprintln!("bellatrix: {e}");
            ExitCode::from(EXIT_REFUSED)
        }
    }
}

fn main() -> ExitCode {
    siege::dispatch(&Registry::builtin());
    match Cli::parse().command {
        Cmd::Run {
            policy,
            report,
            json,
            quiet,
            command,
        } => run_command(policy, report, json, quiet, command),
        Cmd::Explain { policy } => match Policy::load(&policy) {
            Ok(p) => {
                print!("{}", explain::explain(&p, Some(&policy)));
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("bellatrix: {e}");
                ExitCode::from(EXIT_REFUSED)
            }
        },
        Cmd::Init => {
            print!("{}", explain::template());
            ExitCode::SUCCESS
        }
        Cmd::Doctor { json } => doctor(json),
        Cmd::Siege {
            only,
            list,
            no_controls,
            json,
            svg,
        } => siege_command(only, list, no_controls, json, svg),
        Cmd::Bench { runs, rounds } => match bellatrix::bench::run(runs, rounds) {
            Ok(r) => {
                print!("{}", r.markdown());
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("bellatrix: {e}");
                ExitCode::from(EXIT_REFUSED)
            }
        },
    }
}
