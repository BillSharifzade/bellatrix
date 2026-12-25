//! End-to-end tests of the sandbox through the library and the binary.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[macro_use]
mod common;

use std::process::{Command, Stdio};

use bellatrix::{Error, Layer, LayerState, Policy, Sandbox};
use common::{BIN, cgroup_available, temp, temp_in_tmp, tool};

fn sandbox(policy: Policy) -> Sandbox {
    Sandbox::new(policy).helper(BIN)
}

fn run_ok(policy: Policy, argv: &[&str]) -> bellatrix::Outcome {
    sandbox(policy)
        .command(argv.iter().copied())
        .capture_output()
        .run()
        .expect("sandbox run")
}

#[test]
fn a_normal_run_reports_every_layer() {
    sandboxed!("a_normal_run_reports_every_layer");
    let Some(id) = tool("id") else { return };
    let out = run_ok(Policy::default(), &[&id]);
    let r = &out.report;
    assert_eq!(r.exit_code, Some(0));
    assert!(String::from_utf8_lossy(&out.stdout).contains("uid=1000"));
    for layer in Layer::ALL {
        let l = r
            .layer(layer)
            .unwrap_or_else(|| panic!("{layer} missing from the report"));
        assert!(
            !matches!(l.state, LayerState::Disabled | LayerState::Unavailable),
            "{layer}: {:?}",
            l.state
        );
    }
    for must in [
        Layer::UserNs,
        Layer::MountNs,
        Layer::PidNs,
        Layer::NetNs,
        Layer::Landlock,
        Layer::Seccomp,
        Layer::NoNewPrivs,
        Layer::Caps,
        Layer::FdClose,
    ] {
        assert_eq!(
            r.layer(must).map(|l| l.state),
            Some(LayerState::Active),
            "{must}"
        );
    }
    assert!(r.wall_ms > 0.0 && r.peak_memory_bytes.is_some());
}

#[test]
fn exit_codes_and_signals_are_reported() {
    sandboxed!("exit_codes_and_signals_are_reported");
    let Some(sh) = tool("sh") else { return };
    let out = run_ok(Policy::default(), &[&sh, "-c", "exit 7"]);
    assert_eq!(out.report.exit_code, Some(7));
    assert_eq!(out.report.shell_status(), 7);
    let out = run_ok(Policy::default(), &[&sh, "-c", "kill -KILL $$"]);
    assert_eq!(out.report.signal.as_deref(), Some("SIGKILL"));
    assert_eq!(out.report.shell_status(), 137);
}

#[test]
fn the_environment_is_rebuilt_not_inherited() {
    sandboxed!("the_environment_is_rebuilt_not_inherited");
    let Some(env) = tool("env") else { return };
    let mut p = Policy::default();
    p.process.env.insert("KEPT".into(), "yes".into());
    p.process.inherit_env = vec!["PASSED".into()];
    let secret = [
        ("PASSED".to_string(), "p".to_string()),
        ("HIDDEN".to_string(), "h".to_string()),
    ];
    let out = sandbox(p)
        .command([env.as_str()])
        .capture_output()
        .ambient_env(secret)
        .run()
        .expect("run");
    let mut lines: Vec<_> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::to_owned)
        .collect();
    lines.sort();
    assert_eq!(
        lines,
        [
            "HOME=/tmp",
            "KEPT=yes",
            "LANG=C.UTF-8",
            "PASSED=p",
            "PATH=/usr/local/bin:/usr/bin:/bin"
        ]
    );
}

#[test]
fn the_timeout_kills_the_whole_tree() {
    sandboxed!("the_timeout_kills_the_whole_tree");
    let Some(sh) = tool("sh") else { return };
    let mut p = Policy::default();
    p.process.timeout = bellatrix::policy::Span(std::time::Duration::from_secs(1));
    let started = std::time::Instant::now();
    let out = run_ok(p, &[&sh, "-c", "sleep 30 & sleep 30 & wait"]);
    assert!(out.report.timed_out);
    assert_eq!(out.report.shell_status(), 124);
    assert!(
        started.elapsed().as_secs() < 6,
        "took {:?}",
        started.elapsed()
    );
    assert!(out.report.limits_hit.contains(&"timeout".to_string()));
}

#[test]
fn captured_output_is_bounded() {
    sandboxed!("captured_output_is_bounded");
    let Some(head) = tool("head") else { return };
    let mut p = Policy::default();
    p.limits.output = bellatrix::policy::Size(1024);
    let out = run_ok(p, &[&head, "-c", "5000000", "/dev/zero"]);
    assert_eq!(out.stdout.len(), 1024);
    assert!(out.report.stdout_truncated);
    assert!(!out.report.stderr_truncated);
}

#[test]
fn a_missing_program_means_no_start() {
    sandboxed!("a_missing_program_means_no_start");
    let err = sandbox(Policy::default())
        .command(["/no/such/program"])
        .run()
        .unwrap_err();
    assert!(
        matches!(&err, Error::Setup(e) if e.layer == "exec"),
        "{err}"
    );
}

#[test]
fn a_missing_working_directory_means_no_start() {
    sandboxed!("a_missing_working_directory_means_no_start");
    let Some(t) = tool("true") else { return };
    let mut p = Policy::default();
    p.process.cwd = "/nowhere".into();
    let err = sandbox(p).command([t.as_str()]).run().unwrap_err();
    assert!(matches!(&err, Error::Setup(e) if e.layer == "cwd"), "{err}");
}

#[test]
fn a_missing_policy_path_means_no_start() {
    sandboxed!("a_missing_policy_path_means_no_start");
    let Some(t) = tool("true") else { return };
    let mut p = Policy::default();
    p.filesystem.read.push("/definitely/not/here".into());
    let err = sandbox(p).command([t.as_str()]).run().unwrap_err();
    assert!(
        matches!(&err, Error::Setup(e) if e.layer == "mount_ns"),
        "{err}"
    );
}

#[test]
fn a_bind_source_swapped_before_the_mount_means_no_start() {
    sandboxed!("a_bind_source_swapped_before_the_mount_means_no_start");
    let Some(sh) = tool("sh") else { return };
    let dir = temp("swap");
    let (work, other) = (dir.join("work"), dir.join("other"));
    std::fs::create_dir_all(&work).unwrap();
    std::fs::create_dir_all(&other).unwrap();
    let mut p = Policy::default();
    p.filesystem.write.push(work.clone());
    let (w2, o2) = (work.clone(), other.clone());
    let cmd = format!("touch {}/ran", work.display());
    let err = sandbox(p)
        .command([sh.as_str(), "-c", cmd.as_str()])
        .before_spawn(Box::new(move || {
            std::fs::remove_dir(&w2).unwrap();
            std::os::unix::fs::symlink(&o2, &w2).unwrap();
        }))
        .run()
        .unwrap_err();
    assert!(
        matches!(&err, Error::Setup(e) if e.layer == "bind_check"),
        "{err}"
    );
    assert!(
        !other.join("ran").exists(),
        "the program ran against the swapped directory"
    );
}

#[test]
fn landlock_and_the_mounts_each_hide_a_host_file() {
    sandboxed!("landlock_and_the_mounts_each_hide_a_host_file");
    let Some(cat) = tool("cat") else { return };
    let dir = temp("hide");
    let secret = dir.join("secret");
    std::fs::write(&secret, "decoy").unwrap();
    let path = secret.to_str().unwrap().to_string();
    let attempt = |off: &[Layer]| {
        let mut sb = sandbox(Policy::default())
            .command([cat.as_str(), path.as_str()])
            .capture_output();
        for l in off {
            sb = sb.disable(*l);
        }
        String::from_utf8_lossy(&sb.run().expect("run").stdout).into_owned()
    };
    assert_eq!(attempt(&[]), "");
    assert_eq!(
        attempt(&[Layer::MountNs]),
        "",
        "Landlock alone must stop it"
    );
    assert_eq!(
        attempt(&[Layer::Landlock]),
        "",
        "the mount namespace alone must stop it"
    );
    assert_eq!(
        attempt(&[Layer::MountNs, Layer::Landlock]),
        "decoy",
        "the control must succeed"
    );
}

#[test]
fn the_memory_limit_kills_with_a_cgroup() {
    sandboxed!("the_memory_limit_kills_with_a_cgroup");
    if !cgroup_available("the_memory_limit_kills_with_a_cgroup") {
        return;
    }
    let Some(tail) = tool("tail") else { return };
    let mut p = Policy::default();
    p.limits.memory = Some(bellatrix::policy::Size(24 << 20));
    p.process.timeout = bellatrix::policy::Span(std::time::Duration::from_secs(20));
    let out = run_ok(p, &[&tail, "/dev/zero"]);
    assert_eq!(out.report.limit_backends["memory"], "cgroup");
    assert!(
        out.report.limits_hit.contains(&"memory".to_string()),
        "{:?}",
        out.report
    );
    assert_eq!(out.report.signal.as_deref(), Some("SIGKILL"));
    assert!(out.report.peak_memory_bytes.unwrap_or(0) <= 25 << 20);
}

#[test]
fn without_a_cgroup_limits_fall_back_to_rlimits_and_say_so() {
    sandboxed!("without_a_cgroup_limits_fall_back_to_rlimits_and_say_so");
    let Some(tail) = tool("tail") else { return };
    let mut p = Policy::default();
    p.limits.memory = Some(bellatrix::policy::Size(64 << 20));
    let out = sandbox(p)
        .use_cgroup(false)
        .command([tail.as_str(), "/dev/zero"])
        .capture_output()
        .run()
        .unwrap();
    let r = out.report;
    assert!(!r.cgroup.used);
    assert_eq!(r.limit_backends["memory"], "rlimit");
    assert_eq!(r.limit_backends["pids"], "rlimit");
    assert_ne!(
        r.exit_code,
        Some(0),
        "tail should fail when it cannot allocate"
    );
    assert_eq!(r.peak_memory_source.as_deref(), Some("rusage"));
}

#[test]
fn requiring_a_cgroup_that_is_unavailable_means_no_start() {
    sandboxed!("requiring_a_cgroup_that_is_unavailable_means_no_start");
    let Some(t) = tool("true") else { return };
    let mut p = Policy::default();
    p.require.cgroup = true;
    let err = sandbox(p)
        .use_cgroup(false)
        .command([t.as_str()])
        .run()
        .unwrap_err();
    assert!(
        matches!(&err, Error::Setup(e) if e.layer == "cgroup"),
        "{err}"
    );
}

#[test]
fn the_cpu_limit_is_reported() {
    sandboxed!("the_cpu_limit_is_reported");
    let Some(sh) = tool("sh") else { return };
    let mut p = Policy::default();
    p.limits.cpu_time = Some(bellatrix::policy::Span(std::time::Duration::from_secs(1)));
    p.process.timeout = bellatrix::policy::Span(std::time::Duration::from_secs(20));
    let out = run_ok(p, &[&sh, "-c", "while :; do :; done"]);
    assert!(
        out.report.limits_hit.contains(&"cpu_time".to_string()),
        "{:?}",
        out.report.limits_hit
    );
    assert!(!out.report.timed_out);
}

// ---- the command line

fn cli(args: &[&str]) -> std::process::Output {
    Command::new(BIN)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .expect("run bellatrix")
}

#[test]
fn cli_run_passes_the_exit_status_through() {
    sandboxed!("cli_run_passes_the_exit_status_through");
    let Some(sh) = tool("sh") else { return };
    let out = cli(&["run", "--quiet", "--", &sh, "-c", "exit 3"]);
    assert_eq!(out.status.code(), Some(3));
    let out = cli(&["run", "--", "/no/such/program"]);
    assert_eq!(out.status.code(), Some(125));
    assert!(String::from_utf8_lossy(&out.stderr).contains("program not started"));
}

#[test]
fn cli_writes_a_json_report() {
    sandboxed!("cli_writes_a_json_report");
    let Some(t) = tool("true") else { return };
    let dir = temp("report");
    let file = dir.join("r.json");
    let out = cli(&[
        "run",
        "--quiet",
        "--report",
        file.to_str().unwrap(),
        "--",
        &t,
    ]);
    assert!(out.status.success());
    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
    assert_eq!(v["outcome"], "exited");
    assert!(v["layers"].as_array().unwrap().len() >= 26);
    assert!(v["limit_backends"]["memory"].is_string());
}

#[test]
fn cli_rejects_a_policy_with_an_unknown_key() {
    let dir = temp("badpolicy");
    let file = dir.join("p.toml");
    std::fs::write(&file, "[process]\ntimeuot = \"5s\"\n").unwrap();
    let out = cli(&[
        "run",
        "--policy",
        file.to_str().unwrap(),
        "--",
        "/usr/bin/true",
    ]);
    assert_eq!(out.status.code(), Some(125));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("timeuot"), "{err}");
    let out = cli(&["explain", file.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(125));
}

#[test]
fn cli_explain_describes_the_init_template() {
    let dir = temp("explain");
    let file = dir.join("p.toml");
    let init = cli(&["init"]);
    assert!(init.status.success());
    std::fs::write(&file, &init.stdout).unwrap();
    let out = cli(&["explain", file.to_str().unwrap()]);
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    for needle in [
        "FILES",
        "NETWORK",
        "None.",
        "LIMITS",
        "SYSTEM CALLS",
        "uid 1000",
    ] {
        assert!(text.contains(needle), "missing {needle}:\n{text}");
    }
}

#[test]
fn the_example_policies_parse_and_explain() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/policies");
    let mut seen = 0;
    for entry in std::fs::read_dir(&dir).unwrap().flatten() {
        let path = entry.path();
        if path.extension().is_some_and(|e| e == "toml") {
            let out = cli(&["explain", path.to_str().unwrap()]);
            assert!(
                out.status.success(),
                "{}: {}",
                path.display(),
                String::from_utf8_lossy(&out.stderr)
            );
            seen += 1;
        }
    }
    assert!(seen >= 2, "found {seen} example policies");
}

#[test]
fn explain_lists_only_what_is_refused() {
    let dir = temp("explain-memfd");
    let file = dir.join("p.toml");
    std::fs::write(&file, "[filesystem]\nexec_writable = true\n").unwrap();
    let out = cli(&["explain", file.to_str().unwrap()]);
    let text = String::from_utf8_lossy(&out.stdout);
    let refused = text
        .lines()
        .find(|l| l.contains("Refused:"))
        .expect("a Refused line");
    assert!(!refused.contains("memfd_create"), "{refused}");
    assert!(refused.contains("ptrace"), "{refused}");
}

#[test]
fn binds_below_tmp_stay_visible_and_keep_their_access() {
    sandboxed!("binds_below_tmp_stay_visible_and_keep_their_access");
    let Some(sh) = tool("sh") else { return };
    let base = temp_in_tmp("tmpbinds");
    let (ro, rw, bin) = (base.join("ro"), base.join("rw"), base.join("bin"));
    for d in [&ro, &rw, &bin] {
        std::fs::create_dir_all(d).unwrap();
    }
    std::fs::write(ro.join("data"), "readable\n").unwrap();
    let script = bin.join("hello.sh");
    std::fs::write(&script, "#!/bin/sh\necho ran-from-a-bind\n").unwrap();
    std::fs::set_permissions(&script, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();

    let mut p = Policy::default();
    p.filesystem.read = vec![ro.clone(), bin.clone()];
    p.filesystem.write = vec![rw.clone()];
    let program = format!(
        "cat {ro}/data; {bin}/hello.sh; echo written > {rw}/out && cat {rw}/out; \
         (echo x > {ro}/new) 2>/dev/null || echo ro-write-refused; \
         printf '#!/bin/sh\\necho bad\\n' > {rw}/s.sh; chmod +x {rw}/s.sh; \
         {rw}/s.sh 2>/dev/null || echo exec-in-writable-refused",
        ro = ro.display(),
        rw = rw.display(),
        bin = bin.display(),
    );
    let out = run_ok(p, &[&sh, "-c", &program]);
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    for want in [
        "readable",
        "ran-from-a-bind",
        "written",
        "ro-write-refused",
        "exec-in-writable-refused",
    ] {
        assert!(text.contains(want), "missing {want:?} in:\n{text}");
    }
    assert!(!text.contains("bad"), "{text}");
    assert_eq!(
        std::fs::read_to_string(rw.join("out")).unwrap(),
        "written\n"
    );
    assert!(!ro.join("new").exists());
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn a_bind_below_proc_does_not_start() {
    sandboxed!("a_bind_below_proc_does_not_start");
    let Some(t) = tool("true") else { return };
    let mut p = Policy::default();
    p.filesystem.read.push("/proc/cpuinfo".into());
    let err = sandbox(p).command([t.as_str()]).run().unwrap_err();
    assert!(matches!(err, Error::Setup(_)), "{err}");
}

#[test]
fn the_root_can_be_listed() {
    sandboxed!("the_root_can_be_listed");
    let Some(ls) = tool("ls") else { return };
    let out = run_ok(Policy::default(), &[&ls, "/"]);
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    assert_eq!(out.report.exit_code, Some(0), "{text}");
    for name in ["usr", "tmp", "dev", "proc", "etc"] {
        assert!(
            text.lines().any(|l| l == name),
            "{name} missing in:\n{text}"
        );
    }
}

#[test]
fn init_is_unreadable_even_with_landlock_off() {
    sandboxed!("init_is_unreadable_even_with_landlock_off");
    let Some(sh) = tool("sh") else { return };
    let program = "cat /proc/1/environ >/dev/null 2>&1; echo environ=$?; \
                   readlink /proc/1/exe >/dev/null 2>&1; echo exe=$?; \
                   cat /proc/1/mem >/dev/null 2>&1; echo mem=$?";
    let out = sandbox(Policy::default())
        .disable(Layer::Landlock)
        .command([sh.as_str(), "-c", program])
        .capture_output()
        .run()
        .unwrap();
    assert_eq!(
        out.report.layer(Layer::Landlock).map(|l| l.state),
        Some(LayerState::Disabled)
    );
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    for key in ["environ", "exe", "mem"] {
        let line = text
            .lines()
            .find(|l| l.starts_with(&format!("{key}=")))
            .unwrap_or_default();
        assert!(
            !line.is_empty() && line != format!("{key}=0"),
            "{key}: {text}"
        );
    }
}

#[test]
fn the_cgroup_path_is_hidden() {
    sandboxed!("the_cgroup_path_is_hidden");
    let Some(cat) = tool("cat") else { return };
    let out = run_ok(Policy::default(), &[&cat, "/proc/self/cgroup"]);
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "0::/");
    let open = sandbox(Policy::default())
        .disable(Layer::CgroupNs)
        .command([cat.as_str(), "/proc/self/cgroup"])
        .capture_output()
        .run()
        .unwrap();
    if open.report.cgroup.used {
        let text = String::from_utf8_lossy(&open.stdout).into_owned();
        assert!(text.contains("bellatrix-"), "{text}");
    }
}

#[test]
fn runs_started_at_the_same_time_all_start() {
    sandboxed!("runs_started_at_the_same_time_all_start");
    let Some(t) = tool("true") else { return };
    let handles: Vec<_> = (0..12)
        .map(|_| {
            let t = t.clone();
            std::thread::spawn(move || {
                sandbox(Policy::default())
                    .command([t.as_str()])
                    .run()
                    .map(|o| o.report.exit_code)
            })
        })
        .collect();
    for h in handles {
        assert_eq!(h.join().unwrap().expect("a run did not start"), Some(0));
    }
}

fn text(out: &bellatrix::Outcome) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn setup_message(err: &Error) -> String {
    match err {
        Error::Setup(e) => format!("{}: {}", e.layer, e.message),
        other => panic!("expected a setup failure, got {other}"),
    }
}

#[test]
fn a_read_only_file_in_a_writable_folder_is_not_touched() {
    sandboxed!("a_read_only_file_in_a_writable_folder_is_not_touched");
    let Some(sh) = tool("sh") else { return };
    let dir = temp("trunc");
    let w = dir.join("W");
    std::fs::create_dir_all(&w).unwrap();
    let config = w.join("config");
    let content = "port = 8080\nkey = 1\n";
    std::fs::write(&config, content).unwrap();
    let before = std::fs::metadata(&config).unwrap();

    let mut p = Policy::default();
    p.filesystem.write.push(w.clone());
    p.filesystem.read.push(config.clone());
    let script = format!(
        "cat {c}; (echo changed > {c}) 2>/dev/null && echo WROTE",
        c = config.display()
    );
    let out = run_ok(p.clone(), &[&sh, "-c", &script]);
    let got = text(&out);
    assert!(got.contains("port = 8080"), "the program saw: {got:?}");
    assert!(!got.contains("WROTE"), "{got}");
    let after = std::fs::metadata(&config).unwrap();
    assert_eq!(std::fs::read_to_string(&config).unwrap(), content);
    assert_eq!(
        (before.len(), before.modified().unwrap()),
        (after.len(), after.modified().unwrap()),
        "the file was rewritten"
    );

    // A start that fails after the mounts were made leaves it alone as well.
    let err = sandbox(p).command(["/no/such/program"]).run().unwrap_err();
    assert!(matches!(err, Error::Setup(_)), "{err}");
    assert_eq!(std::fs::read_to_string(&config).unwrap(), content);
    assert_eq!(std::fs::metadata(&config).unwrap().len(), before.len());
}

#[test]
fn a_target_missing_inside_a_host_folder_is_not_created() {
    sandboxed!("a_target_missing_inside_a_host_folder_is_not_created");
    let Some(t) = tool("true") else { return };
    let dir = temp("nocreate");
    let w = dir.join("W");
    std::fs::create_dir_all(w.join("sub")).unwrap();
    let mut p = Policy::default();
    p.filesystem.write.push(w.clone());
    p.filesystem.read.push(w.join("sub"));
    let sub = w.join("sub");
    let err = sandbox(p)
        .command([t.as_str()])
        .before_spawn(Box::new(move || std::fs::remove_dir(&sub).unwrap()))
        .run()
        .unwrap_err();
    let msg = setup_message(&err);
    assert!(msg.contains("would change the host"), "{msg}");
    assert!(
        !w.join("sub").exists(),
        "the sandbox created a host directory"
    );
    assert_eq!(std::fs::read_dir(&w).unwrap().count(), 0);
}

#[test]
fn a_read_only_path_keeps_its_access_when_nested_deeper() {
    sandboxed!("a_read_only_path_keeps_its_access_when_nested_deeper");
    let Some(sh) = tool("sh") else { return };
    let dir = temp("nested");
    let a = dir.join("A");
    std::fs::create_dir_all(a.join("b/c")).unwrap();
    let mut p = Policy::default();
    p.filesystem.read = vec![a.clone(), a.join("b/c")];
    p.filesystem.write = vec![a.join("b")];
    let script = format!(
        "echo x > {a}/b/c/f 2>/dev/null && echo C-WRITABLE; echo y > {a}/b/g && echo B-WRITABLE; echo z > {a}/top 2>/dev/null && echo A-WRITABLE",
        a = a.display()
    );
    let got = text(&run_ok(p, &[&sh, "-c", &script]));
    assert!(got.contains("B-WRITABLE"), "{got}");
    assert!(!got.contains("C-WRITABLE"), "{got}");
    assert!(!got.contains("A-WRITABLE"), "{got}");
    assert!(
        !a.join("b/c/f").exists(),
        "the program wrote into the read-only path"
    );
    assert!(!a.join("top").exists());
    assert_eq!(std::fs::read_to_string(a.join("b/g")).unwrap(), "y\n");
}

fn swap_script(w: &std::path::Path, mv: &str, mkdir: &str, sh: &str) -> Vec<String> {
    let script = format!(
        "{mv} {w}/x {w}/y && {mkdir} -p {w}/x/ro && echo hacked > {w}/x/ro/f && echo SWAPPED",
        w = w.display()
    );
    vec![sh.into(), "-c".into(), script]
}

#[test]
fn a_directory_above_a_read_only_bind_cannot_be_swapped_out() {
    sandboxed!("a_directory_above_a_read_only_bind_cannot_be_swapped_out");
    let (Some(sh), Some(mv), Some(mkdir)) = (tool("sh"), tool("mv"), tool("mkdir")) else {
        return;
    };
    for pinned in [true, false] {
        let dir = temp(if pinned {
            "swap-pinned"
        } else {
            "swap-control"
        });
        let w = dir.join("W");
        std::fs::create_dir_all(w.join("x/ro")).unwrap();
        std::fs::write(w.join("x/ro/f"), "protected").unwrap();
        let mut p = Policy::default();
        p.filesystem.write.push(w.clone());
        p.filesystem.read.push(w.join("x/ro"));
        let argv = swap_script(&w, &mv, &mkdir, &sh);
        let mut sb = sandbox(p).command(argv).capture_output();
        if !pinned {
            sb = sb.disable(Layer::BindPins);
        }
        let out = sb.run().unwrap();
        let host = std::fs::read_to_string(w.join("x/ro/f")).unwrap_or_default();
        if pinned {
            assert!(!text(&out).contains("SWAPPED"), "{}", text(&out));
            assert_eq!(host, "protected");
            assert!(!w.join("y").exists());
        } else {
            // The control: without the pins the same program does swap it.
            assert!(text(&out).contains("SWAPPED"), "{}", text(&out));
            assert_eq!(host, "hacked\n");
        }
    }
}

#[test]
fn a_link_planted_by_the_program_is_not_followed_by_the_next_policy() {
    sandboxed!("a_link_planted_by_the_program_is_not_followed_by_the_next_policy");
    let (Some(sh), Some(ln), Some(t)) = (tool("sh"), tool("ln"), tool("true")) else {
        return;
    };
    let dir = temp("planted");
    let (w, outside) = (dir.join("W"), dir.join("outside"));
    std::fs::create_dir_all(&w).unwrap();
    std::fs::create_dir_all(&outside).unwrap();

    // Run one: the program has W and replaces W/d by a link to a folder
    // the policy never named.
    let mut p = Policy::default();
    p.filesystem.write.push(w.clone());
    let script = format!("{ln} -s {} {}/d", outside.display(), w.display());
    let out = run_ok(p, &[&sh, "-c", &script]);
    assert_eq!(out.report.exit_code, Some(0));
    assert!(
        std::fs::symlink_metadata(w.join("d"))
            .unwrap()
            .file_type()
            .is_symlink()
    );

    // Run two names W/d as well. It is refused, and nothing is written outside.
    let mut p = Policy::default();
    p.filesystem.write = vec![w.clone(), w.join("d")];
    let err = sandbox(p.clone())
        .command([
            sh.as_str(),
            "-c",
            &format!("echo x > {}/pwned", outside.display()),
        ])
        .run()
        .unwrap_err();
    let msg = setup_message(&err);
    assert!(msg.starts_with("link_check"), "{msg}");
    assert!(msg.contains("Name the target itself"), "{msg}");
    assert!(!outside.join("pwned").exists());

    // Reading through the link is refused too; naming the target is fine.
    let mut q = Policy::default();
    q.filesystem.write.push(w.clone());
    q.filesystem.read.push(w.join("d"));
    assert!(sandbox(q).command([t.as_str()]).run().is_err());
    let mut ok = Policy::default();
    ok.filesystem.write = vec![w.clone(), outside.clone()];
    assert_eq!(run_ok(ok, &[&t]).report.exit_code, Some(0));

    // The control: with the check off the same policy does open the hole.
    let out = sandbox(p)
        .disable(Layer::LinkCheck)
        .command([
            sh.as_str(),
            "-c",
            &format!("echo x > {}/pwned", outside.display()),
        ])
        .capture_output()
        .run()
        .unwrap();
    assert_eq!(
        out.report.exit_code,
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(outside.join("pwned").exists());
}

#[test]
fn a_symlink_inside_a_read_only_bind_does_not_break_the_start() {
    sandboxed!("a_symlink_inside_a_read_only_bind_does_not_break_the_start");
    let Some(cat) = tool("cat") else { return };
    let dir = temp("rolink");
    let r = dir.join("R");
    std::fs::create_dir_all(r.join("real")).unwrap();
    std::fs::write(r.join("real/f"), "through the link").unwrap();
    std::os::unix::fs::symlink("real", r.join("link")).unwrap();
    let mut p = Policy::default();
    p.filesystem.read = vec![r.clone(), r.join("link")];
    let out = run_ok(p, &[&cat, &format!("{}/link/f", r.display())]);
    assert_eq!(text(&out), "through the link");
}

#[test]
fn the_sandboxs_proc_and_dev_cannot_be_replaced_by_the_hosts() {
    sandboxed!("the_sandboxs_proc_and_dev_cannot_be_replaced_by_the_hosts");
    let Some(t) = tool("true") else { return };
    for path in ["/proc", "/proc/self", "/dev", "/dev/shm", "/dev/null"] {
        for write in [false, true] {
            let mut p = Policy::default();
            if write {
                p.filesystem.write.push(path.into());
            } else {
                p.filesystem.read.push(path.into());
            }
            let err = sandbox(p).command([t.as_str()]).run().unwrap_err();
            let msg = setup_message(&err);
            assert!(msg.contains("cannot be bound"), "{path}: {msg}");
        }
    }
}

#[test]
fn explain_warns_about_sys_and_refuses_proc() {
    let dir = temp("explain-sys");
    let file = dir.join("p.toml");
    std::fs::write(&file, "[filesystem]\nread = [\"/sys\"]\n").unwrap();
    let out = cli(&["explain", file.to_str().unwrap()]);
    let got = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(got.contains("/sys, which describes the host"), "{got}");
    std::fs::write(&file, "[filesystem]\nread = [\"/proc\"]\n").unwrap();
    let out = cli(&["explain", file.to_str().unwrap()]);
    let got = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(got.contains("cannot be bound"), "{got}");
}
