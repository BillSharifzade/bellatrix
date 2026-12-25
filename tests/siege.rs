//! Runs the whole siege against the sandbox and checks what it proves.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[macro_use]
mod common;

use bellatrix::siege::{self, Options, Registry, Status, Verdict};
use common::BIN;
use std::sync::{Mutex, MutexGuard};

/// Sieges bind the decoy port, so only one runs at a time.
fn one_at_a_time() -> MutexGuard<'static, ()> {
    static LOCK: Mutex<()> = Mutex::new(());
    LOCK.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The attempts the project promises to test, by area.
const REQUIRED: [(&str, &str); 13] = [
    ("fs-fd-leak", "file descriptor leaks"),
    ("fs-bind-race", "symlink races in bind mounts"),
    ("proc-host-pids", "/proc exposure"),
    ("proc-host-info", "/proc exposure"),
    ("sig-kill-outside", "signals to processes outside"),
    ("tree-after-timeout", "children surviving a timeout"),
    ("tree-after-exit", "children surviving the program"),
    ("sys-x32", "x32 syscall entry"),
    ("sys-int80", "32-bit syscall entry"),
    ("sys-socketpair", "socketpair outside AF_UNIX"),
    ("proc-cgroup-path", "the host cgroup path in /proc"),
    (
        "fs-swap-ro-path",
        "renaming a directory above a read-only bind",
    ),
    (
        "fs-link-planted",
        "a policy path through a symlink the program planted",
    ),
];

#[test]
fn the_full_siege_contains_everything_and_proves_it() {
    sandboxed!("the_full_siege_contains_everything_and_proves_it");
    let _one = one_at_a_time();
    let opts = Options {
        exe: Some(BIN.into()),
        ..Options::default()
    };
    let report = siege::run(&Registry::builtin(), &opts, |_| {}).expect("siege");

    let bad: Vec<_> = report
        .rows
        .iter()
        .filter(|r| matches!(r.verdict, Verdict::Escaped | Verdict::Error))
        .map(|r| format!("{}: {:?} {}", r.name, r.verdict, r.full.detail))
        .collect();
    assert!(
        bad.is_empty(),
        "attempts that got through or failed:\n{}",
        bad.join("\n")
    );
    assert_eq!(report.summary.escaped, 0);
    assert_eq!(report.summary.errors, 0);

    for (name, area) in REQUIRED {
        let row = report
            .rows
            .iter()
            .find(|r| r.name == name)
            .unwrap_or_else(|| panic!("{name} ({area}) is missing"));
        assert_eq!(row.verdict, Verdict::Proven, "{name} ({area}): {row:?}");
        assert_eq!(row.full.status, Status::Blocked);
        let control = row.controls.last().expect("a control run");
        assert_eq!(
            control.observation.status,
            Status::Reached,
            "{name}: the control must succeed"
        );
        assert_eq!(control.disabled, row.defenders);
    }

    // Landlock can refuse connections to a Unix socket inside a granted
    // directory from ABI 9 on. Before that, the attempt cannot be proven.
    let bound = report
        .rows
        .iter()
        .find(|r| r.name == "net-unix-bound")
        .expect("net-unix-bound is missing");
    if report.landlock_abi.is_some_and(|abi| abi >= 9) {
        assert_eq!(bound.verdict, Verdict::Proven, "{bound:?}");
    }

    // The 32-bit and x32 entries are stopped by the filter killing the process,
    // not by an error the program could ignore.
    for name in ["sys-x32", "sys-int80"] {
        let row = report.rows.iter().find(|r| r.name == name).unwrap();
        assert!(
            row.full.detail.contains("SIGSYS"),
            "{name}: {}",
            row.full.detail
        );
    }

    // Everything the siege created is gone.
    let leftovers: Vec<_> = std::fs::read_dir(std::env::temp_dir())
        .unwrap()
        .flatten()
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with(&format!("bellatrix-siege-{}-", std::process::id()))
        })
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");

    let json = siege::render::json(&report);
    let back: siege::SiegeReport = serde_json::from_str(&json).expect("json round trip");
    assert_eq!(back, report);
}

#[test]
fn probes_that_the_siege_cannot_run_are_reported_not_hidden() {
    sandboxed!("probes_that_the_siege_cannot_run_are_reported_not_hidden");
    let _one = one_at_a_time();
    let opts = Options {
        only: vec!["no-such-probe".into()],
        exe: Some(BIN.into()),
        ..Options::default()
    };
    assert!(siege::run(&Registry::builtin(), &opts, |_| {}).is_err());
}

#[test]
fn without_controls_nothing_is_called_proven() {
    sandboxed!("without_controls_nothing_is_called_proven");
    let _one = one_at_a_time();
    let opts = Options {
        only: vec!["fs-read-secret".into()],
        controls: false,
        exe: Some(BIN.into()),
    };
    let report = siege::run(&Registry::builtin(), &opts, |_| {}).expect("siege");
    assert_eq!(report.rows[0].verdict, Verdict::Unproven);
    assert_eq!(report.rows[0].controls.len(), 0);
}
