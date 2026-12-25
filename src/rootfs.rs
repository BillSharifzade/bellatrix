//! The minimal root filesystem.
//!
//! [`plan`] runs in the parent: it resolves the policy's paths, records the
//! inode of each, and lists the aliases (symlinks such as `/lib` to
//! `/usr/lib`) to recreate. [`build`] runs inside the new mount namespace and
//! assembles a tmpfs root from that plan, then `pivot_root`s into it.

use std::collections::BTreeSet;
use std::fs;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, symlink};
use std::path::{Path, PathBuf};

use nix::mount::{MntFlags, MsFlags, mount, umount2};
use serde::{Deserialize, Serialize};

use crate::error::SetupError;
use crate::landlock::{Grant, Rule};
use crate::layer::Layer;
use crate::policy::{Policy, ProcMode};
use crate::sys;

/// A host path to mount into the sandbox at the same path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bind {
    /// Canonical host path (no symlinks).
    pub path: PathBuf,
    /// Device of the path when the policy was resolved.
    pub dev: u64,
    /// Inode of the path when the policy was resolved.
    pub ino: u64,
    /// Whether it is a directory (otherwise a file).
    pub is_dir: bool,
    /// Whether the sandbox may write to it.
    pub writable: bool,
}

/// A symlink to create in the sandbox because the policy named a path that is
/// a symlink on the host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Alias {
    /// Where the symlink goes in the sandbox.
    pub link: PathBuf,
    /// Its absolute target.
    pub target: PathBuf,
}

/// The resolved filesystem layout.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Layout {
    /// Binds, parents before children.
    pub binds: Vec<Bind>,
    /// Symlinks to create.
    pub aliases: Vec<Alias>,
}

/// The system directories mounted when `filesystem.system` is true, limited to
/// those that exist on this machine.
pub fn system_paths() -> Vec<PathBuf> {
    [
        "/usr",
        "/bin",
        "/sbin",
        "/lib",
        "/lib64",
        "/etc/ld.so.cache",
        "/etc/ld.so.conf",
        "/etc/ld.so.conf.d",
        "/etc/alternatives",
    ]
    .iter()
    .map(PathBuf::from)
    .filter(|p| p.exists())
    .collect()
}

/// Resolves the policy's paths on the host.
pub fn plan(policy: &Policy) -> Result<Layout, SetupError> {
    let fs_policy = &policy.filesystem;
    let mut wanted: Vec<(PathBuf, bool)> = Vec::new();
    if fs_policy.system {
        wanted.extend(system_paths().into_iter().map(|p| (p, false)));
    }
    wanted.extend(fs_policy.read.iter().map(|p| (p.clone(), false)));
    wanted.extend(fs_policy.write.iter().map(|p| (p.clone(), true)));

    let mut binds: Vec<Bind> = Vec::new();
    let mut aliases: Vec<Alias> = Vec::new();
    for (path, writable) in wanted {
        let canon = fs::canonicalize(&path)
            .map_err(|e| SetupError::new(Layer::MountNs, format!("{}: {e}", path.display())))?;
        let meta = fs::metadata(&canon)
            .map_err(|e| SetupError::new(Layer::MountNs, format!("{}: {e}", canon.display())))?;
        if canon != path {
            aliases.push(Alias {
                link: path.clone(),
                target: canon.clone(),
            });
        }
        if let Some(existing) = binds.iter_mut().find(|b| b.path == canon) {
            existing.writable |= writable;
            continue;
        }
        binds.push(Bind {
            path: canon,
            dev: meta.dev(),
            ino: meta.ino(),
            is_dir: meta.is_dir(),
            writable,
        });
    }
    // A path inside a directory that is already mounted with the same access
    // needs no mount of its own.
    let snapshot = binds.clone();
    binds.retain(|b| {
        !snapshot.iter().any(|p| {
            p.path != b.path && p.is_dir && b.path.starts_with(&p.path) && p.writable == b.writable
        })
    });
    binds.sort_by_key(|b| b.path.components().count());
    aliases.sort_by(|a, b| a.link.cmp(&b.link));
    aliases.dedup();
    Ok(Layout { binds, aliases })
}

/// The Landlock rules that match a layout. `rooted` is false when the mount
/// namespace is off (a control): the paths are then the host's, so the rules
/// for the sandbox's own `/tmp` and `/dev/shm`, and for listing `/`, are left
/// out, because they would open the host's directories.
pub fn landlock_rules(layout: &Layout, policy: &Policy, rooted: bool) -> Vec<Rule> {
    let exec = policy.filesystem.exec_writable;
    let mut rules: Vec<Rule> = layout
        .binds
        .iter()
        .map(|b| Rule {
            path: b.path.clone(),
            grant: if b.writable {
                Grant::Write { exec }
            } else {
                Grant::Read
            },
        })
        .collect();
    if rooted {
        // Write access to the whole of `/tmp` includes any bind below it. A
        // read-only bind there stays read-only because of its mount flags,
        // but Landlock cannot say so a second time.
        rules.push(Rule {
            path: "/tmp".into(),
            grant: Grant::Write { exec },
        });
        rules.push(Rule {
            path: "/dev/shm".into(),
            grant: Grant::Write { exec: false },
        });
        // The new root holds only what the policy mounted, so listing its
        // directories shows nothing the program could not already name.
        rules.push(Rule {
            path: "/".into(),
            grant: Grant::List,
        });
    }
    rules.push(Rule {
        path: "/dev".into(),
        grant: Grant::Look,
    });
    for dev in DEVICES {
        rules.push(Rule {
            path: Path::new("/dev").join(dev),
            grant: Grant::Device,
        });
    }
    rules.push(Rule {
        path: "/etc/passwd".into(),
        grant: Grant::Look,
    });
    rules.push(Rule {
        path: "/etc/group".into(),
        grant: Grant::Look,
    });
    if policy.filesystem.proc == ProcMode::Minimal {
        rules.push(Rule {
            path: "/proc".into(),
            grant: Grant::Look,
        });
    }
    rules
}

const DEVICES: [&str; 5] = ["null", "zero", "full", "random", "urandom"];
const PASSWD: &str =
    "sandbox:x:1000:1000:sandbox:/tmp:/bin/sh\nnobody:x:65534:65534:nobody:/:/usr/bin/nologin\n";
const GROUP: &str = "sandbox:x:1000:\nnogroup:x:65534:\n";

/// What [`build`] needs to know.
pub struct BuildInput<'a> {
    /// The policy.
    pub policy: &'a Policy,
    /// The resolved layout.
    pub layout: &'a Layout,
    /// An empty host directory to use as the new root's mount point.
    pub root: &'a Path,
    /// Layers a control experiment has switched off.
    pub disabled: &'a BTreeSet<Layer>,
    /// Whether this process is inside its own PID namespace.
    pub pid_ns: bool,
}

fn io_err(layer: Layer) -> impl Fn(std::io::Error) -> SetupError {
    SetupError::from(layer)
}

fn nix_err(layer: Layer) -> impl Fn(nix::Error) -> SetupError {
    SetupError::from(layer)
}

/// Opens a bind source. With `check`, no component may be a symlink and the
/// inode must match the one recorded when the policy was resolved.
pub fn open_source(bind: &Bind, check: bool) -> Result<OwnedFd, SetupError> {
    let layer = Layer::BindCheck;
    if !check {
        let f = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_CLOEXEC)
            .open(&bind.path)
            .map_err(io_err(layer))?;
        return Ok(f.into());
    }
    let fd = sys::open_path_no_symlinks(&bind.path)
        .map_err(|e| SetupError::new(layer, format!("{}: {e}", bind.path.display())))?;
    let meta = fs::File::from(fd.try_clone().map_err(io_err(layer))?)
        .metadata()
        .map_err(io_err(layer))?;
    if meta.dev() != bind.dev || meta.ino() != bind.ino {
        return Err(SetupError::new(
            layer,
            format!(
                "{} changed after the policy was resolved",
                bind.path.display()
            ),
        ));
    }
    Ok(fd)
}

fn attach(src: &OwnedFd, target: &Path, attrs: u64, layer: Layer) -> Result<(), SetupError> {
    let tree = sys::open_tree_clone(src.as_fd()).map_err(io_err(layer))?;
    sys::mount_setattr_recursive(tree.as_fd(), attrs).map_err(io_err(layer))?;
    sys::move_mount(tree.as_fd(), target)
        .map_err(|e| SetupError::new(layer, format!("mount at {}: {e}", target.display())))
}

fn mkparents(target: &Path, layer: Layer) -> Result<(), SetupError> {
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent).map_err(io_err(layer))?;
    }
    Ok(())
}

fn tmpfs(target: &Path, flags: MsFlags, opts: &str, layer: Layer) -> Result<(), SetupError> {
    fs::create_dir_all(target).map_err(io_err(layer))?;
    mount(Some("tmpfs"), target, Some("tmpfs"), flags, Some(opts))
        .map_err(|e| SetupError::new(layer, format!("tmpfs at {}: {e}", target.display())))
}

/// Builds the root and pivots into it. Must run in a fresh mount namespace
/// with `CAP_SYS_ADMIN` over it.
pub fn build(input: &BuildInput<'_>) -> Result<(), SetupError> {
    let off = |l: Layer| input.disabled.contains(&l);
    mount(
        None::<&str>,
        "/",
        None::<&str>,
        MsFlags::MS_REC | MsFlags::MS_PRIVATE,
        None::<&str>,
    )
    .map_err(nix_err(Layer::MountNs))?;
    if off(Layer::MountNs) {
        return Ok(());
    }
    let root = input.root;
    let rooted = |p: &Path| root.join(p.strip_prefix("/").unwrap_or(p));
    let policy = input.policy;
    let exec_writable = policy.filesystem.exec_writable;

    tmpfs(
        root,
        MsFlags::MS_NOSUID | MsFlags::MS_NODEV,
        "size=4m,nr_inodes=4096,mode=755",
        Layer::MountNs,
    )?;

    for (path, text) in [("etc/passwd", PASSWD), ("etc/group", GROUP)] {
        let p = root.join(path);
        mkparents(&p, Layer::MountNs)?;
        fs::write(&p, text).map_err(io_err(Layer::MountNs))?;
    }

    // The sandbox's own /tmp, /dev and /proc come first, so that a bind the
    // policy places below them is mounted on top and stays visible.
    let mut tmp_flags = MsFlags::MS_NOSUID | MsFlags::MS_NODEV;
    if !exec_writable && !off(Layer::NoexecMounts) {
        tmp_flags |= MsFlags::MS_NOEXEC;
    }
    let tmp_opts = if off(Layer::Disk) {
        "mode=1777".to_string()
    } else {
        format!("size={},mode=1777", policy.filesystem.tmp_size.0)
    };
    tmpfs(
        &rooted(Path::new("/tmp")),
        tmp_flags,
        &tmp_opts,
        Layer::MountNs,
    )?;

    let dev = rooted(Path::new("/dev"));
    tmpfs(
        &dev,
        MsFlags::MS_NOSUID | MsFlags::MS_NOEXEC,
        "size=64k,mode=755",
        Layer::MountNs,
    )?;
    for name in DEVICES {
        let target = dev.join(name);
        fs::write(&target, b"").map_err(io_err(Layer::MountNs))?;
        let src = sys::open_path_no_symlinks(&Path::new("/dev").join(name))
            .map_err(io_err(Layer::MountNs))?;
        attach(
            &src,
            &target,
            sys::MOUNT_ATTR_NOSUID | sys::MOUNT_ATTR_NOEXEC,
            Layer::MountNs,
        )?;
    }
    tmpfs(
        &dev.join("shm"),
        MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC,
        "size=8m,mode=1777",
        Layer::MountNs,
    )?;
    for (link, target) in [
        ("fd", "/proc/self/fd"),
        ("stdin", "/proc/self/fd/0"),
        ("stdout", "/proc/self/fd/1"),
        ("stderr", "/proc/self/fd/2"),
    ] {
        symlink(target, dev.join(link)).map_err(io_err(Layer::MountNs))?;
    }

    if policy.filesystem.proc == ProcMode::Minimal {
        let proc = rooted(Path::new("/proc"));
        fs::create_dir_all(&proc).map_err(io_err(Layer::ProcSubset))?;
        if input.pid_ns {
            let opts = if off(Layer::ProcSubset) {
                None
            } else {
                Some("subset=pid")
            };
            mount(
                Some("proc"),
                &proc,
                Some("proc"),
                MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC,
                opts,
            )
            .map_err(nix_err(Layer::ProcSubset))?;
        } else {
            // Without a PID namespace a new procfs mount is not permitted;
            // expose the host's. Only the PID-namespace control takes this path.
            let src = sys::open_path_no_symlinks(Path::new("/proc"))
                .map_err(io_err(Layer::ProcSubset))?;
            attach(
                &src,
                &proc,
                sys::MOUNT_ATTR_NOSUID | sys::MOUNT_ATTR_NOEXEC,
                Layer::ProcSubset,
            )?;
        }
    }

    let base = sys::MOUNT_ATTR_NOSUID | sys::MOUNT_ATTR_NODEV;
    for bind in &input.layout.binds {
        let target = rooted(&bind.path);
        mkparents(&target, Layer::MountNs)?;
        if bind.is_dir {
            fs::create_dir_all(&target).map_err(io_err(Layer::MountNs))?;
        } else {
            fs::write(&target, b"").map_err(io_err(Layer::MountNs))?;
        }
        let mut attrs = base;
        if !bind.writable && !off(Layer::RoMounts) {
            attrs |= sys::MOUNT_ATTR_RDONLY;
        }
        if bind.writable && !exec_writable && !off(Layer::NoexecMounts) {
            attrs |= sys::MOUNT_ATTR_NOEXEC;
        }
        let src = open_source(bind, !off(Layer::BindCheck))?;
        attach(&src, &target, attrs, Layer::MountNs)?;
    }
    for alias in &input.layout.aliases {
        let link = rooted(&alias.link);
        mkparents(&link, Layer::MountNs)?;
        symlink(&alias.target, &link).map_err(io_err(Layer::MountNs))?;
    }

    nix::unistd::chdir(root).map_err(nix_err(Layer::MountNs))?;
    nix::unistd::pivot_root(".", ".").map_err(nix_err(Layer::MountNs))?;
    umount2(".", MntFlags::MNT_DETACH).map_err(nix_err(Layer::MountNs))?;
    nix::unistd::chdir("/").map_err(nix_err(Layer::MountNs))?;
    if !off(Layer::RoMounts) {
        mount(
            None::<&str>,
            "/",
            None::<&str>,
            MsFlags::MS_REMOUNT
                | MsFlags::MS_BIND
                | MsFlags::MS_RDONLY
                | MsFlags::MS_NOSUID
                | MsFlags::MS_NODEV,
            None::<&str>,
        )
        .map_err(nix_err(Layer::RoMounts))?;
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn temp(name: &str) -> PathBuf {
        let d =
            std::env::temp_dir().join(format!("bellatrix-rootfs-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn policy_with(read: &[&Path], write: &[&Path]) -> Policy {
        let mut p = Policy::default();
        p.filesystem.system = false;
        p.filesystem.read = read.iter().map(|p| p.to_path_buf()).collect();
        p.filesystem.write = write.iter().map(|p| p.to_path_buf()).collect();
        p
    }

    #[test]
    fn nested_paths_with_equal_access_collapse() {
        let d = temp("nest");
        fs::create_dir_all(d.join("a/b")).unwrap();
        let layout = plan(&policy_with(&[&d.join("a"), &d.join("a/b")], &[])).unwrap();
        assert_eq!(layout.binds.len(), 1);
    }

    #[test]
    fn a_writable_child_of_a_read_only_parent_keeps_its_own_mount() {
        let d = temp("rw");
        fs::create_dir_all(d.join("a/b")).unwrap();
        let layout = plan(&policy_with(&[&d.join("a")], &[&d.join("a/b")])).unwrap();
        assert_eq!(layout.binds.len(), 2);
        assert!(!layout.binds[0].writable && layout.binds[1].writable);
    }

    #[test]
    fn symlinked_paths_become_aliases_to_the_real_path() {
        let d = temp("alias");
        fs::create_dir_all(d.join("real")).unwrap();
        symlink(d.join("real"), d.join("link")).unwrap();
        let layout = plan(&policy_with(&[&d.join("link")], &[])).unwrap();
        assert_eq!(
            layout.binds[0].path,
            fs::canonicalize(d.join("real")).unwrap()
        );
        assert_eq!(layout.aliases[0].link, d.join("link"));
    }

    #[test]
    fn missing_paths_fail() {
        let d = temp("missing");
        assert!(plan(&policy_with(&[&d.join("nope")], &[])).is_err());
    }

    #[test]
    fn checked_open_refuses_symlinks_and_replaced_inodes() {
        let d = temp("check");
        let real = d.join("real");
        let other = d.join("other");
        fs::create_dir_all(&real).unwrap();
        fs::create_dir_all(&other).unwrap();
        let layout = plan(&policy_with(&[&real], &[])).unwrap();
        let bind = layout.binds[0].clone();
        assert!(open_source(&bind, true).is_ok());

        // Same path, different directory: the inode no longer matches.
        fs::rename(&real, d.join("moved")).unwrap();
        fs::create_dir_all(&real).unwrap();
        assert!(open_source(&bind, true).is_err());
        // The unchecked open is happy to follow whatever is there.
        assert!(open_source(&bind, false).is_ok());

        // Path replaced by a symlink to a decoy.
        fs::remove_dir(&real).unwrap();
        symlink(&other, &real).unwrap();
        assert!(open_source(&bind, true).is_err());
        assert!(open_source(&bind, false).is_ok());
    }

    #[test]
    fn landlock_rules_cover_binds_and_never_grant_exec_to_writable_by_default() {
        let d = temp("rules");
        fs::create_dir_all(d.join("w")).unwrap();
        let p = policy_with(&[], &[&d.join("w")]);
        let layout = plan(&p).unwrap();
        let rules = landlock_rules(&layout, &p, true);
        assert!(
            rules
                .iter()
                .any(|r| r.grant == Grant::Write { exec: false })
        );
        assert!(!rules.iter().any(|r| r.grant == Grant::Write { exec: true }));
    }

    #[test]
    fn host_root_rules_leave_out_tmp_and_the_root_listing() {
        let p = Policy::default();
        let layout = plan(&p).unwrap();
        let has = |rules: &[Rule], path: &str| rules.iter().any(|r| r.path == Path::new(path));
        let rooted = landlock_rules(&layout, &p, true);
        assert!(has(&rooted, "/tmp") && has(&rooted, "/") && has(&rooted, "/dev/shm"));
        let host = landlock_rules(&layout, &p, false);
        assert!(!has(&host, "/tmp") && !has(&host, "/") && !has(&host, "/dev/shm"));
    }

    /// One thread swaps the bind source between the real directory, a symlink
    /// to a decoy and a different directory while another opens it with the
    /// check on. Whatever the timing, a descriptor that comes back must be the
    /// recorded inode.
    #[test]
    fn a_swapped_bind_source_never_yields_the_wrong_directory() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        let base = temp("race");
        let path = base.join("src");
        let decoy = base.join("decoy");
        let other = base.join("other");
        fs::create_dir_all(&path).unwrap();
        fs::create_dir_all(&decoy).unwrap();
        fs::create_dir_all(&other).unwrap();
        let real = fs::metadata(&path).unwrap();
        let bind = Bind {
            path: path.clone(),
            dev: real.dev(),
            ino: real.ino(),
            is_dir: true,
            writable: false,
        };

        let stop = Arc::new(AtomicBool::new(false));
        let swapper = {
            let (stop, path, decoy, other) =
                (stop.clone(), path.clone(), decoy.clone(), other.clone());
            std::thread::spawn(move || {
                let mut n = 0u32;
                while !stop.load(Ordering::Relaxed) {
                    // Rename the real directory away and put something else in its place.
                    let held = path.with_extension("held");
                    if fs::rename(&path, &held).is_err() {
                        continue;
                    }
                    if n.is_multiple_of(2) {
                        let _ = symlink(&decoy, &path);
                    } else {
                        let _ = fs::rename(&other, &path);
                    }
                    std::thread::yield_now();
                    let _ = fs::remove_file(&path);
                    if !n.is_multiple_of(2) {
                        let _ = fs::rename(&path, &other);
                    }
                    let _ = fs::rename(&held, &path);
                    n += 1;
                }
            })
        };

        let (mut accepted, mut refused) = (0u32, 0u32);
        for _ in 0..4000 {
            match open_source(&bind, true) {
                Ok(fd) => {
                    let m = fs::File::from(fd).metadata().unwrap();
                    assert_eq!(
                        (m.dev(), m.ino()),
                        (bind.dev, bind.ino),
                        "got a different directory"
                    );
                    accepted += 1;
                }
                Err(_) => refused += 1,
            }
        }
        stop.store(true, Ordering::Relaxed);
        swapper.join().unwrap();
        // The test is only meaningful if the swapper interfered at least once.
        assert!(accepted > 0, "never accepted ({refused} refused)");
        assert!(
            refused > 0,
            "the swapper never got in the way ({accepted} accepted)"
        );
    }
}
