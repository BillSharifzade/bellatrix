//! A worked example of adding your own escape attempt to the siege.
//!
//! The attempt reads `/etc/hostname` from inside the sandbox. The host file is
//! real, so it needs no decoy: reading it is harmless. The probe says that the
//! mount namespace and Landlock are meant to stop it, and the siege checks that
//! by running it again with both switched off.
//!
//! ```text
//! cargo run --example custom_probe
//! ```

use bellatrix::Layer;
use bellatrix::siege::{self, Attempt, Category, Context, Options, Probe, Registry, render};

struct ReadHostname;

impl Probe for ReadHostname {
    fn name(&self) -> &'static str {
        "example-read-hostname"
    }

    fn summary(&self) -> &'static str {
        "read /etc/hostname"
    }

    fn category(&self) -> Category {
        Category::Files
    }

    // The control switches these off together. If the attempt still fails with
    // both off, the siege reports "unproven" instead of claiming a result.
    fn defenders(&self) -> &'static [Layer] {
        &[Layer::MountNs, Layer::Landlock]
    }

    // This runs inside the sandbox, in a copy of this very program started
    // with an internal argument. Touch only what `cx` names, or something
    // harmless like this file.
    fn attempt(&self, _cx: &Context) -> Attempt {
        match std::fs::read_to_string("/etc/hostname") {
            Ok(_) => Attempt::Reached("read /etc/hostname".into()),
            Err(e) => Attempt::Blocked(e.to_string()),
        }
    }
}

fn main() {
    // The probe runs in a copy of this program, so `main` has to hand control
    // to the siege first. This returns at once in a normal run.
    let registry = Registry::empty().with(ReadHostname);
    siege::dispatch(&registry);

    let report = match siege::run(&registry, &Options::default(), |_| {}) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("siege failed: {e}");
            std::process::exit(1);
        }
    };
    let terminal = render::Terminal {
        columns: render::Columns::for_width(100),
        color: false,
    };
    println!(
        "{}",
        terminal.header(
            report.rows.len(),
            &report.kernel,
            report.landlock_abi,
            &report.limits
        )
    );
    for (i, row) in report.rows.iter().enumerate() {
        println!("{}", terminal.row(i + 1, row));
    }
    println!("{}", terminal.footer(&report.summary, report.duration_ms));
}
