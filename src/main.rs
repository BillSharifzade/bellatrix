//! The `bellatrix` command line.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};

use bellatrix::{Policy, Sandbox};

#[derive(Parser)]
#[command(name = "bellatrix", version, about = "Run untrusted programs in a rootless Linux sandbox")]
struct Cli {
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run a command in the sandbox
    Run {
        /// Policy file (default: the built-in default policy)
        #[arg(long, short)]
        policy: Option<PathBuf>,
        /// Write the JSON report to this file
        #[arg(long)]
        report: Option<PathBuf>,
        /// Command and arguments
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
}

fn main() -> ExitCode {
    bellatrix::dispatch();
    let cli = Cli::parse();
    match cli.command {
        Cmd::Run { policy, report, command } => {
            let policy = match policy {
                Some(p) => Policy::load(&p),
                None => Ok(Policy::default()),
            };
            let policy = match policy {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("bellatrix: {e}");
                    return ExitCode::from(125);
                }
            };
            match Sandbox::new(policy).command(command).run() {
                Ok(out) => {
                    let json = serde_json::to_string_pretty(&out.report).unwrap_or_default();
                    if let Some(path) = report {
                        let _ = std::fs::write(path, &json);
                    } else {
                        eprintln!("{json}");
                    }
                    ExitCode::from(u8::try_from(out.report.shell_status()).unwrap_or(1))
                }
                Err(e) => {
                    eprintln!("bellatrix: {e}");
                    ExitCode::from(125)
                }
            }
        }
    }
}
