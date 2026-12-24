//! Runs one command in a sandbox from your own program.
//!
//! ```text
//! cargo run --example embed -- /usr/bin/id
//! ```
//!
//! The sandbox starts a helper by running this same program again, so `main`
//! must call [`bellatrix::dispatch`] first. It returns at once in a normal run.

use bellatrix::{Error, Policy, Sandbox};

fn main() {
    bellatrix::dispatch();

    let argv: Vec<String> = std::env::args().skip(1).collect();
    if argv.is_empty() {
        eprintln!("usage: embed COMMAND [ARGS...]");
        std::process::exit(2);
    }

    // The default policy: no network, a read-only system, a 30 s timeout,
    // 1 GiB of memory.
    let mut policy = Policy::default();
    policy.process.timeout = bellatrix::policy::Span(std::time::Duration::from_secs(5));

    match Sandbox::new(policy).command(argv).capture_output().run() {
        Ok(out) => {
            print!("{}", String::from_utf8_lossy(&out.stdout));
            eprintln!(
                "exit {:?}, {:.1} ms, {} layers active",
                out.report.exit_code,
                out.report.wall_ms,
                out.report
                    .layers
                    .iter()
                    .filter(|l| l.state == bellatrix::LayerState::Active)
                    .count()
            );
        }
        // The program was not started. The error names the layer that failed.
        Err(Error::Setup(e)) => {
            eprintln!("not started: {e}");
            std::process::exit(125);
        }
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(125);
        }
    }
}
