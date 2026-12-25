//! The defensive layers a sandbox is built from.

use serde::{Deserialize, Serialize};

/// One independent defence. The report says which were active, and the siege
/// switches them off one at a time to prove each probe is stopped by the layer
/// it claims.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Layer {
    /// New user namespace: the program runs without real privilege.
    UserNs,
    /// `pivot_root` into a minimal root that holds only what the policy lists.
    MountNs,
    /// Bind mounts are read-only unless the policy says otherwise.
    RoMounts,
    /// Writable mounts and `/tmp` are mounted `noexec`.
    NoexecMounts,
    /// Bind sources are opened without following symlinks and checked against
    /// the inode seen at policy time.
    BindCheck,
    /// A policy path that passes through a symlink inside one of the policy's
    /// writable paths is refused: a program could have planted it.
    LinkCheck,
    /// Every directory between a writable bind and a read-only bind inside it
    /// is a mount point, so the program cannot rename it away.
    BindPins,
    /// New PID namespace: host processes are invisible and unreachable.
    PidNs,
    /// New network namespace with no routes (loopback optional).
    NetNs,
    /// New IPC namespace: SysV and POSIX IPC objects are private.
    IpcNs,
    /// New UTS namespace: private host name.
    UtsNs,
    /// New cgroup namespace: the program sees its cgroup as the root, not the
    /// host's path.
    CgroupNs,
    /// `/proc` is mounted with `subset=pid`.
    ProcSubset,
    /// Landlock rules restrict file access to the listed paths.
    Landlock,
    /// Seccomp allowlist.
    Seccomp,
    /// `no_new_privs` is set.
    NoNewPrivs,
    /// All capabilities are dropped, including the bounding set.
    Caps,
    /// Every inherited descriptor except the standard three is closed.
    FdClose,
    /// The environment is rebuilt from the policy, not inherited.
    CleanEnv,
    /// The whole process tree is killed when the program ends or times out.
    TreeKill,
    /// Memory limit.
    Memory,
    /// Process and thread count limit.
    Pids,
    /// Size limit on the `/tmp` filesystem.
    Disk,
    /// Largest file the program may write.
    FileSize,
    /// Open file descriptor limit.
    OpenFiles,
    /// CPU-time limit.
    CpuTime,
}

impl Layer {
    /// Every layer, in the order reports list them.
    pub const ALL: [Layer; 26] = [
        Layer::UserNs,
        Layer::MountNs,
        Layer::RoMounts,
        Layer::NoexecMounts,
        Layer::BindCheck,
        Layer::LinkCheck,
        Layer::BindPins,
        Layer::PidNs,
        Layer::NetNs,
        Layer::IpcNs,
        Layer::UtsNs,
        Layer::CgroupNs,
        Layer::ProcSubset,
        Layer::Landlock,
        Layer::Seccomp,
        Layer::NoNewPrivs,
        Layer::Caps,
        Layer::FdClose,
        Layer::CleanEnv,
        Layer::TreeKill,
        Layer::Memory,
        Layer::Pids,
        Layer::Disk,
        Layer::FileSize,
        Layer::OpenFiles,
        Layer::CpuTime,
    ];

    /// The name used in reports and tables.
    pub fn name(self) -> &'static str {
        match self {
            Layer::UserNs => "user_ns",
            Layer::MountNs => "mount_ns",
            Layer::RoMounts => "ro_mounts",
            Layer::NoexecMounts => "noexec_mounts",
            Layer::BindCheck => "bind_check",
            Layer::LinkCheck => "link_check",
            Layer::BindPins => "bind_pins",
            Layer::PidNs => "pid_ns",
            Layer::NetNs => "net_ns",
            Layer::IpcNs => "ipc_ns",
            Layer::UtsNs => "uts_ns",
            Layer::CgroupNs => "cgroup_ns",
            Layer::ProcSubset => "proc_subset",
            Layer::Landlock => "landlock",
            Layer::Seccomp => "seccomp",
            Layer::NoNewPrivs => "no_new_privs",
            Layer::Caps => "caps",
            Layer::FdClose => "fd_close",
            Layer::CleanEnv => "clean_env",
            Layer::TreeKill => "tree_kill",
            Layer::Memory => "memory",
            Layer::Pids => "pids",
            Layer::Disk => "disk",
            Layer::FileSize => "file_size",
            Layer::OpenFiles => "open_files",
            Layer::CpuTime => "cpu_time",
        }
    }

    /// A short phrase for people.
    pub fn describe(self) -> &'static str {
        match self {
            Layer::UserNs => "user namespace",
            Layer::MountNs => "minimal root (pivot_root)",
            Layer::RoMounts => "read-only mounts",
            Layer::NoexecMounts => "noexec on writable mounts",
            Layer::BindCheck => "symlink-safe bind sources",
            Layer::LinkCheck => "no policy path through planted symlinks",
            Layer::BindPins => "read-only binds cannot be renamed away",
            Layer::PidNs => "PID namespace",
            Layer::NetNs => "network namespace",
            Layer::IpcNs => "IPC namespace",
            Layer::UtsNs => "UTS namespace",
            Layer::CgroupNs => "cgroup namespace",
            Layer::ProcSubset => "/proc limited to process entries",
            Layer::Landlock => "Landlock file rules",
            Layer::Seccomp => "seccomp allowlist",
            Layer::NoNewPrivs => "no_new_privs",
            Layer::Caps => "capabilities dropped",
            Layer::FdClose => "inherited descriptors closed",
            Layer::CleanEnv => "clean environment",
            Layer::TreeKill => "process tree kill",
            Layer::Memory => "memory limit",
            Layer::Pids => "process limit",
            Layer::Disk => "tmpfs size limit",
            Layer::FileSize => "file size limit",
            Layer::OpenFiles => "open file limit",
            Layer::CpuTime => "CPU time limit",
        }
    }

    /// Whether a control experiment may switch this layer off. The user
    /// namespace is the foundation of every other layer, and Landlock and
    /// seccomp need `no_new_privs`, so neither can be.
    pub fn switchable(self) -> bool {
        !matches!(self, Layer::UserNs | Layer::NoNewPrivs)
    }
}

impl std::fmt::Display for Layer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

/// What happened to a layer during a run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LayerState {
    /// Applied.
    Active,
    /// Not applied because the policy says so (for example `network = "host"`).
    Off,
    /// Not applied because the kernel cannot, and the policy allows that.
    Unavailable,
    /// Switched off by a control experiment.
    Disabled,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn all_is_complete_and_unique() {
        let names: HashSet<_> = Layer::ALL.iter().map(|l| l.name()).collect();
        assert_eq!(names.len(), Layer::ALL.len());
    }

    #[test]
    fn names_match_serde() {
        for l in Layer::ALL {
            let json = serde_json::to_string(&l).unwrap_or_default();
            assert_eq!(json, format!("\"{}\"", l.name()));
        }
    }
}
