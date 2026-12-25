//! Plain-language description of what a policy lets a program do.

use std::fmt::Write as _;
use std::path::Path;

use crate::cgroup;
use crate::policy::{NetMode, Policy, ProcMode, Profile, Stdin, Violation};
use crate::rootfs;
use crate::seccomp;
use crate::sys;

fn list(paths: &[std::path::PathBuf]) -> String {
    paths
        .iter()
        .map(|p| p.display().to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

/// Unix sockets (as files) inside `dirs`, looked for a few levels deep.
fn find_sockets(dirs: &[std::path::PathBuf]) -> Vec<std::path::PathBuf> {
    use std::os::unix::fs::FileTypeExt;
    let mut found = Vec::new();
    let mut budget = 5000usize;
    let mut stack: Vec<(std::path::PathBuf, u32)> = dirs.iter().map(|d| (d.clone(), 0)).collect();
    while let Some((dir, depth)) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        for e in rd.flatten() {
            if budget == 0 {
                return found;
            }
            budget -= 1;
            let Ok(t) = e.file_type() else { continue };
            if t.is_socket() {
                found.push(e.path());
            } else if t.is_dir() && depth < 3 {
                stack.push((e.path(), depth + 1));
            }
        }
    }
    found.sort();
    found.truncate(5);
    found
}

/// Describes `policy` in words. Paths are resolved against this machine, and
/// the cgroup line says whether limits would use cgroup v2 here.
pub fn explain(policy: &Policy, source: Option<&Path>) -> String {
    let mut s = String::new();
    let name = policy.name.as_deref().unwrap_or("unnamed policy");
    let _ = match source {
        Some(p) => writeln!(s, "{name} ({})\n", p.display()),
        None => writeln!(s, "{name}\n"),
    };
    let mut warnings: Vec<String> = Vec::new();

    let _ = writeln!(
        s,
        "The program runs as an unprivileged user (uid 1000) with no capabilities and no way to gain any. It has\nits own user, mount, PID, IPC, UTS and cgroup namespaces and its own host name, \"{}\".\n",
        policy.process.hostname
    );

    let _ = writeln!(s, "FILES");
    let _ = writeln!(
        s,
        "  It starts with an empty root and sees only these paths:"
    );
    let mut bind_dirs: Vec<std::path::PathBuf> = Vec::new();
    match rootfs::plan(policy) {
        Ok(layout) => {
            bind_dirs = layout
                .binds
                .iter()
                .filter(|b| b.is_dir)
                .map(|b| b.path.clone())
                .collect();
            let named: Vec<&rootfs::Bind> = layout.binds.iter().filter(|b| !b.pin).collect();
            let ro: Vec<_> = named
                .iter()
                .filter(|b| !b.writable)
                .map(|b| b.path.clone())
                .collect();
            let rw: Vec<_> = named
                .iter()
                .filter(|b| b.writable)
                .map(|b| b.path.clone())
                .collect();
            for b in &named {
                if b.path.starts_with("/sys") {
                    warnings.push(format!(
                        "{} is under /sys, which describes the host's kernel and hardware",
                        b.path.display()
                    ));
                }
                if b.path == Path::new("/tmp") {
                    warnings.push(
                        "/tmp is bound from the host, so the program sees and shares the host's /tmp, not a private one"
                            .into(),
                    );
                }
            }
            let _ = writeln!(
                s,
                "    read-only   {}",
                if ro.is_empty() {
                    "(none)".into()
                } else {
                    list(&ro)
                }
            );
            let _ = writeln!(
                s,
                "    read-write  {}",
                if rw.is_empty() {
                    "(none)".into()
                } else {
                    list(&rw)
                }
            );
            for a in &layout.aliases {
                let _ = writeln!(
                    s,
                    "    symlink     {} -> {}",
                    a.link.display(),
                    a.target.display()
                );
            }
            for b in named.iter().filter(|b| !b.writable) {
                let outer = named
                    .iter()
                    .filter(|a| a.is_dir && a.path != b.path && b.path.starts_with(&a.path))
                    .max_by_key(|a| a.path.components().count());
                if let Some(a) = outer.filter(|a| a.writable) {
                    let _ = writeln!(
                        s,
                        "    {} is read-only inside the writable {}. The mounts make it so and the directories between are\n    mounted too, so the program cannot rename them away; Landlock cannot repeat this rule.",
                        b.path.display(),
                        a.path.display()
                    );
                }
            }
        }
        Err(e) => {
            let _ = writeln!(s, "    cannot resolve the paths on this machine: {e}");
            warnings.push(format!("the policy cannot run here: {e}"));
        }
    }
    let exec = if policy.filesystem.exec_writable {
        "and programs can be run from it"
    } else {
        "and programs cannot be run from it"
    };
    let _ = writeln!(
        s,
        "    /tmp        in memory, {} {exec}",
        policy.filesystem.tmp_size
    );
    let _ = writeln!(s, "    /dev        null, zero, full, random, urandom");
    match policy.filesystem.proc {
        ProcMode::Minimal => {
            let _ = writeln!(
                s,
                "    /proc       process entries only (no /proc/sys, no host-wide files)"
            );
        }
        ProcMode::None => {
            let _ = writeln!(s, "    /proc       not mounted");
        }
    }
    let _ = writeln!(
        s,
        "  Nothing else exists for it: not your home directory, /etc, /sys or the real /tmp."
    );
    let _ = writeln!(
        s,
        "  Landlock enforces the same list a second time, so a mistake in the mounts is not enough."
    );
    if policy.filesystem.exec_writable {
        warnings.push("exec_writable lets the program run code it wrote itself".into());
    }
    if !policy.require.landlock {
        warnings.push("Landlock is optional: on a kernel without it, the file list is enforced by the mounts alone".into());
    }

    let _ = writeln!(s, "\nNETWORK");
    match policy.network.mode {
        NetMode::None => {
            let _ = writeln!(
                s,
                "  None. A new network namespace with no interfaces up: it cannot reach the internet, other machines,\n  or TCP services on this machine, and abstract Unix sockets are cut off with it."
            );
            match sys::landlock_abi() {
                Some(abi) if abi >= 9 => {
                    let _ = writeln!(
                        s,
                        "  Unix sockets that exist as files are out of reach as well: Landlock (ABI {abi} here) refuses to connect\n  to a socket another process created, even inside a directory the policy grants."
                    );
                }
                other => {
                    let which = other.map_or("none".to_string(), |a| format!("ABI {a}"));
                    let _ = writeln!(
                        s,
                        "  Unix sockets that exist as files are reachable if they sit inside a directory the policy grants:\n  Landlock here ({which}) cannot refuse them. Anywhere else the mounts hide them."
                    );
                    let sockets = find_sockets(&bind_dirs);
                    if sockets.is_empty() {
                        warnings.push("this kernel's Landlock cannot block connections to Unix sockets: a socket inside a granted directory is reachable".into());
                    } else {
                        warnings.push(format!(
                            "this kernel's Landlock cannot block connections to Unix sockets, and a granted directory holds some: {}",
                            list(&sockets)
                        ));
                    }
                }
            }
        }
        NetMode::Loopback => {
            let _ = writeln!(
                s,
                "  Loopback only. The program and its children can talk to each other on 127.0.0.1; nothing leaves the sandbox."
            );
        }
        NetMode::Host => {
            let _ = writeln!(
                s,
                "  The host's network, unchanged. It can reach everything this machine can, including services on loopback."
            );
            warnings.push("network = \"host\" removes the network isolation entirely".into());
        }
    }

    let _ = writeln!(s, "\nLIMITS");
    let l = &policy.limits;
    let cg = cgroup::find_parent();
    let via = |cgroup_word: &str, rlimit_word: &str| {
        if cg.is_ok() {
            cgroup_word.to_string()
        } else {
            rlimit_word.to_string()
        }
    };
    let _ = writeln!(
        s,
        "  Wall clock  {}; then the program and everything it started are killed",
        policy.process.timeout
    );
    match l.memory {
        Some(m) => {
            let _ = writeln!(
                s,
                "  Memory      {m} ({})",
                via(
                    "cgroup memory.max here",
                    "RLIMIT_AS here: limits address space, not resident memory"
                )
            );
            if cg.is_err() {
                warnings.push("no usable cgroup on this machine: the memory limit falls back to RLIMIT_AS, which counts address space".into());
            }
        }
        None => {
            let _ = writeln!(s, "  Memory      not limited");
        }
    }
    match l.pids {
        Some(n) => {
            let _ = writeln!(
                s,
                "  Processes   at most {n} ({})",
                via("cgroup pids.max here", "RLIMIT_NPROC here")
            );
        }
        None => {
            let _ = writeln!(s, "  Processes   not limited");
        }
    }
    if let Some(t) = l.cpu_time {
        let _ = writeln!(s, "  CPU time    {t} per process (RLIMIT_CPU)");
    }
    if let Some(f) = l.file_size {
        let _ = writeln!(s, "  File size   no single file larger than {f}");
    }
    if let Some(n) = l.open_files {
        let _ = writeln!(s, "  Open files  at most {n}");
    }
    let _ = writeln!(
        s,
        "  Output      kept up to {} per stream when captured",
        l.output
    );
    if policy.require.cgroup {
        let _ = writeln!(
            s,
            "  The policy requires cgroup v2: without it the program does not start."
        );
    }

    let _ = writeln!(s, "\nSYSTEM CALLS");
    let allowed = seccomp::allowed_names(&policy.seccomp, policy.filesystem.exec_writable);
    let profile = match policy.seccomp.profile {
        Profile::Standard => "standard: threads, processes, files, local and IP sockets",
        Profile::Strict => "strict: no sockets and no new processes, threads only",
    };
    let _ = writeln!(s, "  {} allowed by name ({profile}).", allowed.len());
    // Only what is really refused under this policy: `allow` or `exec_writable`
    // can lift some of these.
    let notable = [
        ("mount", "mount"),
        ("ptrace", "ptrace"),
        ("bpf", "bpf"),
        ("io_uring_setup", "io_uring"),
        ("keyctl", "keyctl"),
        ("unshare", "namespace changes"),
        ("init_module", "module loading"),
        ("memfd_create", "memfd_create"),
    ];
    let refused: Vec<&str> = notable
        .iter()
        .filter(|(syscall, _)| !allowed.contains(syscall))
        .map(|(_, label)| *label)
        .collect();
    let _ = writeln!(
        s,
        "  Refused: {}, 32-bit and x32 entry.",
        refused.join(", ")
    );
    let how = match policy.seccomp.on_violation {
        Violation::Errno => "A refused call returns EPERM.",
        Violation::Kill => "A refused call kills the program with SIGSYS.",
    };
    let _ = writeln!(s, "  {how}");
    if !policy.seccomp.allow.is_empty() {
        let _ = writeln!(s, "  Extra allowed: {}", policy.seccomp.allow.join(", "));
        warnings.push(format!(
            "seccomp.allow adds {}",
            policy.seccomp.allow.join(", ")
        ));
    }
    if !policy.seccomp.deny.is_empty() {
        let _ = writeln!(s, "  Extra denied: {}", policy.seccomp.deny.join(", "));
    }

    let _ = writeln!(s, "\nENVIRONMENT AND DESCRIPTORS");
    let mut vars: Vec<String> = vec!["PATH".into(), "HOME".into(), "LANG".into()];
    vars.extend(policy.process.env.keys().cloned());
    vars.sort();
    vars.dedup();
    let _ = writeln!(
        s,
        "  The environment is rebuilt, not inherited. It holds: {}.",
        vars.join(", ")
    );
    if !policy.process.inherit_env.is_empty() {
        let _ = writeln!(
            s,
            "  Copied from yours: {}.",
            policy.process.inherit_env.join(", ")
        );
    }
    let _ = writeln!(
        s,
        "  Every file descriptor except 0, 1 and 2 is closed. Standard input is {}.",
        match policy.process.stdin {
            Stdin::Null => "/dev/null",
            Stdin::Inherit => "yours",
        }
    );
    if policy.process.stdin == Stdin::Inherit {
        warnings.push("stdin is inherited: the program can read what you type or pipe in".into());
    }

    if !warnings.is_empty() {
        let _ = writeln!(s, "\nWATCH FOR");
        for w in warnings {
            let _ = writeln!(s, "  - {w}");
        }
    }
    s
}

/// A starting policy, with the system directories that exist here.
pub fn template() -> String {
    let sys = rootfs::system_paths();
    let mut s = String::from(
        "# bellatrix policy. Unknown keys are errors. Run `bellatrix explain` on this file to see\n# what it allows, in words.\n\nname = \"my-policy\"\n\n[process]\ntimeout = \"30s\"      # the program and everything it started are killed after this\ncwd = \"/tmp\"         # a directory that exists inside the sandbox\n# inherit_env = [\"TERM\"]\n# [process.env]\n# LANG = \"C.UTF-8\"\n\n[filesystem]\n# Standard system directories, read-only. Found on this machine:\n#   ",
    );
    s.push_str(&list(&sys));
    s.push_str(
        "\nsystem = true\nread = []             # more read-only paths, for example [\"/opt/tools\"]\nwrite = []            # read-write paths, for example [\"/home/me/work\"]\nexec_writable = false # true lets the program run files it wrote\ntmp_size = \"16M\"\n\n[network]\nmode = \"none\"         # \"none\", \"loopback\" or \"host\"\n\n[limits]\nmemory = \"1G\"\npids = 256\n# cpu_time = \"10s\"\nfile_size = \"1G\"\nopen_files = 1024\n\n[seccomp]\nprofile = \"standard\"  # or \"strict\": no sockets, no new processes\n# allow = []\n# deny = []\non_violation = \"errno\" # or \"kill\"\n\n[require]\nlandlock = true       # refuse to run on a kernel without Landlock\ncgroup = false        # true: refuse to run without cgroup v2 limits\n",
    );
    s
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn the_template_is_a_valid_policy() {
        let p = Policy::parse(&template()).unwrap();
        assert_eq!(p.name.as_deref(), Some("my-policy"));
    }

    #[test]
    fn explain_mentions_the_network_mode_and_warns_about_host() {
        let mut p = Policy::default();
        assert!(explain(&p, None).contains("None. A new network namespace"));
        p.network.mode = NetMode::Host;
        let text = explain(&p, None);
        assert!(text.contains("WATCH FOR") && text.contains("host"));
    }
}
