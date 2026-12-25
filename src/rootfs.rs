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
use std::path::{Component, Path, PathBuf};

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
    /// A directory the policy did not name, mounted only so that it cannot be
    /// renamed (it lies between a writable bind and a read-only one).
    #[serde(default)]
    pub pin: bool,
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

/// Refuses paths in the sandbox's own `/proc` and `/dev`: a bind there would
/// put the host's directory over the sandbox's.
fn refuse_virtual(path: &Path) -> Result<(), SetupError> {
    for dir in ["/proc", "/dev"] {
        if path.starts_with(dir) {
            return Err(SetupError::new(
                Layer::MountNs,
                format!(
                    "{}: {dir} is provided by the sandbox and cannot be bound; a bind there would replace it with the host's",
                    path.display()
                ),
            ));
        }
    }
    Ok(())
}

/// Resolves `path` like `fs::canonicalize`, but refuses to pass through a
/// symlink that lies inside one of `write_roots`: a program with write access
/// there could have put it in place.
fn resolve_checked(path: &Path, write_roots: &[PathBuf]) -> Result<PathBuf, SetupError> {
    let fail =
        |msg: String| SetupError::new(Layer::LinkCheck, format!("{}: {msg}", path.display()));
    let mut pending: Vec<std::ffi::OsString> = Vec::new();
    let push_components = |pending: &mut Vec<std::ffi::OsString>, p: &Path| {
        for c in p.components().rev() {
            match c {
                Component::Normal(n) => pending.push(n.to_os_string()),
                Component::ParentDir => pending.push("..".into()),
                _ => {}
            }
        }
    };
    push_components(&mut pending, path);
    let mut cur = PathBuf::from("/");
    let mut links = 0u32;
    while let Some(name) = pending.pop() {
        if name == ".." {
            cur.pop();
            continue;
        }
        let next = cur.join(&name);
        let meta = fs::symlink_metadata(&next).map_err(|e| fail(e.to_string()))?;
        if !meta.file_type().is_symlink() {
            cur = next;
            continue;
        }
        links += 1;
        if links > 40 {
            return Err(fail("too many levels of symbolic links".into()));
        }
        let target = fs::read_link(&next).map_err(|e| fail(e.to_string()))?;
        if let Some(root) = write_roots
            .iter()
            .find(|r| next.starts_with(r) && next != **r)
        {
            let real = fs::canonicalize(path).map_or_else(
                |_| target.display().to_string(),
                |p| p.display().to_string(),
            );
            return Err(fail(format!(
                "passes through the symlink {}, which lies inside the writable path {}. A program with write access could have put it there. Name the target itself ({real}) in the policy",
                next.display(),
                root.display()
            )));
        }
        if target.is_absolute() {
            cur = PathBuf::from("/");
        }
        push_components(&mut pending, &target);
    }
    Ok(cur)
}

/// The nearest directory among `binds` that strictly contains `path`.
fn nearest_dir<'a>(binds: &'a [Bind], path: &Path) -> Option<&'a Bind> {
    binds
        .iter()
        .filter(|a| a.is_dir && a.path != path && path.starts_with(&a.path))
        .max_by_key(|a| a.path.components().count())
}

/// Resolves the policy's paths on the host.
pub fn plan(policy: &Policy) -> Result<Layout, SetupError> {
    plan_with(policy, &BTreeSet::new())
}

/// Like [`plan`], with the layers a control experiment has switched off.
pub fn plan_with(policy: &Policy, disabled: &BTreeSet<Layer>) -> Result<Layout, SetupError> {
    let fs_policy = &policy.filesystem;
    let mut wanted: Vec<(PathBuf, bool)> = Vec::new();
    if fs_policy.system {
        wanted.extend(system_paths().into_iter().map(|p| (p, false)));
    }
    wanted.extend(fs_policy.read.iter().map(|p| (p.clone(), false)));
    wanted.extend(fs_policy.write.iter().map(|p| (p.clone(), true)));

    // Where the program can write, it can also plant symlinks.
    let write_roots: Vec<PathBuf> = if disabled.contains(&Layer::LinkCheck) {
        Vec::new()
    } else {
        fs_policy
            .write
            .iter()
            .filter_map(|p| fs::canonicalize(p).ok())
            .collect()
    };

    let mut binds: Vec<Bind> = Vec::new();
    let mut aliases: Vec<Alias> = Vec::new();
    for (path, writable) in wanted {
        refuse_virtual(&path)?;
        let canon = if write_roots.is_empty() {
            fs::canonicalize(&path)
                .map_err(|e| SetupError::new(Layer::MountNs, format!("{}: {e}", path.display())))?
        } else {
            resolve_checked(&path, &write_roots)?
        };
        refuse_virtual(&canon)?;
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
            pin: false,
        });
    }
    // A path whose nearest enclosing bind has the same access needs no mount
    // of its own. Only the nearest one counts: a read-only path inside a
    // writable one inside a read-only one is still read-only.
    let all = binds.clone();
    binds.retain(|b| nearest_dir(&all, &b.path).is_none_or(|a| a.writable != b.writable));
    if !disabled.contains(&Layer::BindPins) {
        add_pins(&mut binds)?;
    }
    binds.sort_by_key(|b| b.path.components().count());
    // A symlink below another symlink is reached through it.
    aliases.sort_by(|a, b| a.link.cmp(&b.link));
    aliases.dedup();
    let links: Vec<PathBuf> = aliases.iter().map(|a| a.link.clone()).collect();
    aliases.retain(|a| !links.iter().any(|l| *l != a.link && a.link.starts_with(l)));
    Ok(Layout { binds, aliases })
}

/// Makes every directory between a writable bind and a read-only bind inside
/// it a mount point of its own. Without that, the program could rename such a
/// directory and build a new one in its place, and the read-only path would
/// then lead into a directory the program controls, on the host's disk.
fn add_pins(binds: &mut Vec<Bind>) -> Result<(), SetupError> {
    let kept = binds.clone();
    for b in &kept {
        let Some(outer) = nearest_dir(&kept, &b.path) else {
            continue;
        };
        if !outer.writable || b.writable {
            continue;
        }
        let mut dir = b.path.parent();
        while let Some(d) = dir.filter(|d| *d != outer.path) {
            if !binds.iter().any(|x| x.path == d) {
                let meta = fs::metadata(d).map_err(|e| {
                    SetupError::new(Layer::BindPins, format!("{}: {e}", d.display()))
                })?;
                binds.push(Bind {
                    path: d.to_path_buf(),
                    dev: meta.dev(),
                    ino: meta.ino(),
                    is_dir: true,
                    writable: true,
                    pin: true,
                });
            }
            dir = d.parent();
        }
    }
    Ok(())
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
        .filter(|b| !b.pin)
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

/// The new root, addressed by descriptor.
struct Targets {
    root: OwnedFd,
    /// Directories already mounted from the host. Below them the sandbox may
    /// not create anything.
    host: Vec<PathBuf>,
}

impl Targets {
    fn new(root: &Path) -> Result<Targets, SetupError> {
        let f = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC)
            .open(root)
            .map_err(io_err(Layer::MountNs))?;
        Ok(Targets {
            root: f.into(),
            host: Vec::new(),
        })
    }

    fn in_host(&self, dir: &Path) -> Option<&Path> {
        self.host
            .iter()
            .map(PathBuf::as_path)
            .find(|m| dir.starts_with(m))
    }

    fn missing(path: &Path, mount: &Path) -> SetupError {
        SetupError::new(
            Layer::MountNs,
            format!(
                "{} does not exist inside {}, which comes from the host. Creating it would change the host, so the start is refused",
                path.display(),
                mount.display()
            ),
        )
    }

    /// Opens the directory `dir` in the new root, creating the parts that are
    /// missing on the sandbox's own tmpfs.
    fn open_dir(&self, dir: &Path) -> Result<OwnedFd, SetupError> {
        let layer = Layer::MountNs;
        let mut cur = self.root.try_clone().map_err(io_err(layer))?;
        let mut at = PathBuf::from("/");
        for c in dir.components() {
            let Component::Normal(name) = c else { continue };
            let flags = libc::O_PATH | libc::O_DIRECTORY;
            let next = match sys::open_in(cur.as_fd(), name, flags, 0) {
                Ok(fd) => fd,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    if let Some(m) = self.in_host(&at) {
                        return Err(Self::missing(&at.join(name), m));
                    }
                    sys::mkdir_in(cur.as_fd(), name, 0o755).map_err(|e| {
                        SetupError::new(layer, format!("{}: {e}", at.join(name).display()))
                    })?;
                    sys::open_in(cur.as_fd(), name, flags, 0).map_err(io_err(layer))?
                }
                Err(e) => {
                    return Err(SetupError::new(
                        layer,
                        format!("{}: {e}", at.join(name).display()),
                    ));
                }
            };
            cur = next;
            at.push(name);
        }
        Ok(cur)
    }

    /// Returns a descriptor for the mount point of `path`, creating it on the
    /// sandbox's tmpfs if it is not there. An existing target is never opened
    /// for writing.
    fn bind_target(&self, path: &Path, is_dir: bool) -> Result<OwnedFd, SetupError> {
        let layer = Layer::MountNs;
        let err = |e: std::io::Error| SetupError::new(layer, format!("{}: {e}", path.display()));
        let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
            return Err(SetupError::new(
                layer,
                format!("{}: no parent", path.display()),
            ));
        };
        let dir = self.open_dir(parent)?;
        match sys::open_in(dir.as_fd(), name, libc::O_PATH, 0) {
            Ok(fd) => {
                let kind = fs::File::from(fd.try_clone().map_err(err)?)
                    .metadata()
                    .map_err(err)?
                    .file_type();
                if kind.is_dir() != is_dir || kind.is_symlink() {
                    return Err(SetupError::new(
                        layer,
                        format!(
                            "{}: the mount point is not a {}",
                            path.display(),
                            if is_dir { "directory" } else { "file" }
                        ),
                    ));
                }
                Ok(fd)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if let Some(m) = self.in_host(parent) {
                    return Err(Self::missing(path, m));
                }
                if is_dir {
                    sys::mkdir_in(dir.as_fd(), name, 0o755).map_err(err)?;
                } else {
                    let flags = libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY;
                    sys::open_in(dir.as_fd(), name, flags, 0o600).map_err(err)?;
                }
                sys::open_in(dir.as_fd(), name, libc::O_PATH, 0).map_err(err)
            }
            Err(e) => Err(err(e)),
        }
    }

    /// Makes the symlink `link` -> `target` on the sandbox's tmpfs. A link
    /// that is already there because it lives in a host bind stays as it is.
    fn alias(&self, link: &Path, target: &Path) -> Result<(), SetupError> {
        let layer = Layer::MountNs;
        let err = |e: std::io::Error| SetupError::new(layer, format!("{}: {e}", link.display()));
        let (Some(parent), Some(name)) = (link.parent(), link.file_name()) else {
            return Err(SetupError::new(
                layer,
                format!("{}: no parent", link.display()),
            ));
        };
        let dir = self.open_dir(parent)?;
        let host = self.in_host(parent);
        match sys::readlink_in(dir.as_fd(), name) {
            Ok(existing) if host.is_some() || existing == target => Ok(()),
            Ok(existing) => Err(SetupError::new(
                layer,
                format!(
                    "{} already points to {}, not {}",
                    link.display(),
                    existing.display(),
                    target.display()
                ),
            )),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => match host {
                Some(m) => Err(Self::missing(link, m)),
                None => sys::symlink_in(target, dir.as_fd(), name).map_err(err),
            },
            Err(e) => Err(err(e)),
        }
    }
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

    // Targets are found and made through a descriptor of the new root, one
    // component at a time, never following a link. Below a host bind nothing
    // is created: that would change the host's files.
    let mut targets = Targets::new(root)?;
    let base = sys::MOUNT_ATTR_NOSUID | sys::MOUNT_ATTR_NODEV;
    for bind in &input.layout.binds {
        let target = targets.bind_target(&bind.path, bind.is_dir)?;
        let mut attrs = base;
        if !bind.writable && !off(Layer::RoMounts) {
            attrs |= sys::MOUNT_ATTR_RDONLY;
        }
        if bind.writable && !exec_writable && !off(Layer::NoexecMounts) {
            attrs |= sys::MOUNT_ATTR_NOEXEC;
        }
        let src = open_source(bind, !off(Layer::BindCheck))?;
        let layer = Layer::MountNs;
        let tree = sys::open_tree_clone(src.as_fd()).map_err(io_err(layer))?;
        sys::mount_setattr_recursive(tree.as_fd(), attrs).map_err(io_err(layer))?;
        sys::move_mount_to_fd(tree.as_fd(), target.as_fd()).map_err(|e| {
            SetupError::new(layer, format!("mount at {}: {e}", bind.path.display()))
        })?;
        if bind.is_dir {
            targets.host.push(bind.path.clone());
        }
    }
    for alias in &input.layout.aliases {
        targets.alias(&alias.link, &alias.target)?;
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

    use crate::testutil::TempDir;

    fn temp(name: &str) -> TempDir {
        TempDir::new(&format!("rootfs-{name}"))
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

    fn dirs(base: &Path, rel: &[&str]) {
        for r in rel {
            fs::create_dir_all(base.join(r)).unwrap();
        }
    }

    #[test]
    fn only_the_nearest_enclosing_bind_counts() {
        // read A, write A/b, read A/b/c: the last one is read-only inside a
        // writable directory and must keep its own mount.
        let d = temp("nearest");
        dirs(&d, &["A/b/c"]);
        let layout = plan(&policy_with(
            &[&d.join("A"), &d.join("A/b/c")],
            &[&d.join("A/b")],
        ))
        .unwrap();
        let access: Vec<_> = layout
            .binds
            .iter()
            .map(|b| (b.path.clone(), b.writable))
            .collect();
        assert_eq!(
            access,
            vec![
                (d.join("A"), false),
                (d.join("A/b"), true),
                (d.join("A/b/c"), false),
            ]
        );
    }

    #[test]
    fn directories_above_a_read_only_bind_in_a_writable_one_are_pinned() {
        let d = temp("pins");
        dirs(&d, &["W/x/y/ro", "W/other"]);
        fs::write(d.join("W/config"), "c").unwrap();
        let layout = plan(&policy_with(
            &[&d.join("W/x/y/ro"), &d.join("W/config")],
            &[&d.join("W")],
        ))
        .unwrap();
        let pins: Vec<_> = layout
            .binds
            .iter()
            .filter(|b| b.pin)
            .map(|b| b.path.clone())
            .collect();
        assert_eq!(pins, vec![d.join("W/x"), d.join("W/x/y")]);
        assert!(
            layout
                .binds
                .iter()
                .filter(|b| b.pin)
                .all(|b| b.writable && b.is_dir)
        );
        // A file directly inside W needs no pin; pins get no Landlock rule.
        assert_eq!(layout.binds.len(), 5);
        let rules = landlock_rules(&layout, &Policy::default(), true);
        assert!(!rules.iter().any(|r| r.path == d.join("W/x")));
        // Without the layer there are none.
        let off = BTreeSet::from([Layer::BindPins]);
        let plain = plan_with(&policy_with(&[&d.join("W/x/y/ro")], &[&d.join("W")]), &off).unwrap();
        assert!(plain.binds.iter().all(|b| !b.pin));
    }

    #[test]
    fn nothing_is_pinned_when_the_outer_bind_is_read_only() {
        let d = temp("nopin");
        dirs(&d, &["R/x/w"]);
        let layout = plan(&policy_with(&[&d.join("R")], &[&d.join("R/x/w")])).unwrap();
        assert!(layout.binds.iter().all(|b| !b.pin));
    }

    #[test]
    fn proc_and_dev_cannot_be_bound() {
        for path in [
            "/proc",
            "/proc/self",
            "/proc/cpuinfo",
            "/dev",
            "/dev/shm",
            "/dev/null",
        ] {
            for write in [false, true] {
                let p = Path::new(path);
                let policy = if write {
                    policy_with(&[], &[p])
                } else {
                    policy_with(&[p], &[])
                };
                let err = plan(&policy).unwrap_err();
                assert!(err.message.contains("cannot be bound"), "{path}: {err}");
            }
        }
        // A link into /proc is refused by where it ends up.
        let d = temp("virtual");
        symlink("/proc/self", d.join("me")).unwrap();
        let err = plan(&policy_with(&[&d.join("me")], &[])).unwrap_err();
        assert!(err.message.contains("cannot be bound"), "{err}");
    }

    #[test]
    fn a_symlink_inside_a_writable_path_is_refused() {
        let d = temp("planted");
        dirs(&d, &["W", "outside"]);
        symlink(d.join("outside"), d.join("W/d")).unwrap();
        // The scenario of the report: write W and W/d.
        let err = plan(&policy_with(&[], &[&d.join("W"), &d.join("W/d")])).unwrap_err();
        assert_eq!(err.layer, "link_check");
        assert!(err.message.contains("Name the target itself"), "{err}");
        assert!(
            err.message
                .contains(&d.join("outside").display().to_string()),
            "{err}"
        );
        // Reading through it is refused as well, also below the link.
        fs::write(d.join("outside/f"), "x").unwrap();
        assert!(plan(&policy_with(&[&d.join("W/d/f")], &[&d.join("W")])).is_err());
        // A relative link and a chain of links are followed and checked.
        symlink("d", d.join("W/chain")).unwrap();
        assert!(plan(&policy_with(&[&d.join("W/chain")], &[&d.join("W")])).is_err());
        // Naming the target is fine, and so is a link outside any writable path.
        assert!(plan(&policy_with(&[], &[&d.join("W"), &d.join("outside")])).is_ok());
        symlink(d.join("outside"), d.join("elsewhere")).unwrap();
        assert!(plan(&policy_with(&[&d.join("elsewhere")], &[&d.join("W")])).is_ok());
        // The control switches the check off.
        let off = BTreeSet::from([Layer::LinkCheck]);
        let layout = plan_with(&policy_with(&[], &[&d.join("W"), &d.join("W/d")]), &off).unwrap();
        assert!(layout.binds.iter().any(|b| b.path == d.join("outside")));
    }

    #[test]
    fn a_writable_path_that_is_itself_a_link_is_allowed() {
        let d = temp("rootlink");
        dirs(&d, &["real/sub"]);
        symlink(d.join("real"), d.join("W")).unwrap();
        let layout = plan(&policy_with(&[], &[&d.join("W"), &d.join("W/sub")])).unwrap();
        assert_eq!(layout.binds.len(), 1);
        assert_eq!(layout.binds[0].path, d.join("real"));
    }

    #[test]
    fn resolve_checked_agrees_with_canonicalize() {
        let d = temp("resolve");
        dirs(&d, &["a/b", "c"]);
        symlink("b", d.join("a/rel")).unwrap();
        symlink("../c", d.join("a/up")).unwrap();
        symlink(d.join("a/rel"), d.join("abs")).unwrap();
        let root = [d.join("nowhere")];
        for p in ["a/b", "a/rel", "a/up", "abs", "abs/../up", "a/rel/../up"] {
            let path = d.join(p);
            assert_eq!(
                resolve_checked(&path, &root).unwrap(),
                fs::canonicalize(&path).unwrap(),
                "{p}"
            );
        }
        symlink("loop2", d.join("loop1")).unwrap();
        symlink("loop1", d.join("loop2")).unwrap();
        assert!(resolve_checked(&d.join("loop1"), &root).is_err());
    }

    #[test]
    fn aliases_below_another_alias_are_not_repeated() {
        let d = temp("aliases");
        dirs(&d, &["real/x"]);
        symlink(d.join("real"), d.join("l")).unwrap();
        let layout = plan(&policy_with(&[&d.join("l"), &d.join("l/x")], &[])).unwrap();
        assert_eq!(layout.aliases.len(), 1);
        assert_eq!(layout.aliases[0].link, d.join("l"));
    }

    mod access {
        use super::*;
        use proptest::prelude::*;

        const TREE: [&str; 15] = [
            "a", "a/b", "a/b/c", "a/b/d", "a/e", "a/e/i", "f", "f/g", "f/g/h", "f/g/j", "f/k", "m",
            "m/n", "m/n/o", "m/p",
        ];

        fn longest<'a>(entries: impl Iterator<Item = (&'a Path, bool)>, of: &Path) -> Option<bool> {
            entries
                .filter(|(p, _)| of.starts_with(p))
                .max_by_key(|(p, _)| p.components().count())
                .map(|(_, w)| w)
        }

        proptest! {
            #![proptest_config(ProptestConfig::with_cases(40))]

            /// Whatever is nested in whatever, a path gets the access of the
            /// longest policy entry that contains it.
            #[test]
            fn effective_access_is_that_of_the_longest_entry(
                modes in proptest::collection::vec(0u8..3, TREE.len())
            ) {
                let d = temp("prop");
                dirs(&d, &TREE);
                let base = fs::canonicalize(&*d).unwrap();
                let mut read = Vec::new();
                let mut write = Vec::new();
                let mut entries = Vec::new();
                for (rel, m) in TREE.iter().zip(&modes) {
                    let p = base.join(rel);
                    match m {
                        1 => { read.push(p.clone()); entries.push((p, false)); }
                        2 => { write.push(p.clone()); entries.push((p, true)); }
                        _ => {}
                    }
                }
                let mut policy = Policy::default();
                policy.filesystem.system = false;
                policy.filesystem.read = read;
                policy.filesystem.write = write;
                let layout = plan(&policy).unwrap();
                for rel in TREE {
                    let p = base.join(rel);
                    let want = longest(entries.iter().map(|(p, w)| (p.as_path(), *w)), &p);
                    let got = longest(layout.binds.iter().map(|b| (b.path.as_path(), b.writable)), &p);
                    prop_assert_eq!(got, want, "{}", rel);
                }
                // A pin never grants more than the writable bind around it.
                for pin in layout.binds.iter().filter(|b| b.pin) {
                    let outer = longest(
                        layout.binds.iter().filter(|b| !b.pin).map(|b| (b.path.as_path(), b.writable)),
                        &pin.path,
                    );
                    prop_assert_eq!(outer, Some(true));
                }
            }
        }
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
            pin: false,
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
