//! Landlock rule construction.
//!
//! The ruleset handles every filesystem right the kernel knows, so anything
//! not granted is denied. It is applied inside the new root, after
//! `pivot_root`, so rule paths are the paths the program sees.

use std::io;
use std::os::fd::AsFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;

use crate::sys::{self, RulesetAttr};

const EXECUTE: u64 = 1 << 0;
const WRITE_FILE: u64 = 1 << 1;
const READ_FILE: u64 = 1 << 2;
const READ_DIR: u64 = 1 << 3;
const REMOVE_DIR: u64 = 1 << 4;
const REMOVE_FILE: u64 = 1 << 5;
const MAKE_DIR: u64 = 1 << 7;
const MAKE_REG: u64 = 1 << 8;
const MAKE_SOCK: u64 = 1 << 9;
const MAKE_FIFO: u64 = 1 << 10;
const MAKE_SYM: u64 = 1 << 12;
const REFER: u64 = 1 << 13;
const TRUNCATE: u64 = 1 << 14;
const IOCTL_DEV: u64 = 1 << 15;
const RESOLVE_UNIX: u64 = 1 << 16;
/// The first ABI with [`RESOLVE_UNIX`]. Below it the seccomp filter keeps Unix
/// sockets from outside out of reach, see [`crate::seccomp::UnixSockets`].
pub const UNIX_SOCKET_ABI: u32 = 9;

const SCOPE_ABSTRACT_UNIX_SOCKET: u64 = 1 << 0;
const SCOPE_SIGNAL: u64 = 1 << 1;

/// What a rule lets the program do beneath its path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Grant {
    /// Read, list and execute.
    Read,
    /// Read, list, create, modify and delete; execute only if `exec`.
    Write {
        /// Whether files here may be executed.
        exec: bool,
    },
    /// Read and write a device node.
    Device,
    /// List and read only; no execute.
    Look,
    /// List directories only: names, not file contents. Rights below a
    /// directory apply to everything under it.
    List,
}

/// One path and what is allowed beneath it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    /// Path inside the sandbox root.
    pub path: PathBuf,
    /// What is allowed.
    pub grant: Grant,
}

/// The filesystem rights handled at a given ABI version.
pub fn handled_fs(abi: u32) -> u64 {
    let mut m = (1u64 << 13) - 1; // ABI 1: bits 0..=12
    if abi >= 2 {
        m |= REFER;
    }
    if abi >= 3 {
        m |= TRUNCATE;
    }
    if abi >= 5 {
        m |= IOCTL_DEV;
    }
    // Handled but never granted: connecting to a pathname Unix socket that a
    // process outside the sandbox created is refused, even inside a granted
    // directory.
    if abi >= UNIX_SOCKET_ABI {
        m |= RESOLVE_UNIX;
    }
    m
}

fn access_for(grant: Grant, abi: u32, is_dir: bool) -> u64 {
    let handled = handled_fs(abi);
    let mut a = match grant {
        Grant::Read => EXECUTE | READ_FILE | READ_DIR,
        Grant::Look => READ_FILE | READ_DIR,
        Grant::List => READ_DIR,
        Grant::Write { exec } => {
            READ_FILE
                | READ_DIR
                | WRITE_FILE
                | REMOVE_DIR
                | REMOVE_FILE
                | MAKE_DIR
                | MAKE_REG
                | MAKE_SOCK
                | MAKE_FIFO
                | MAKE_SYM
                | REFER
                | TRUNCATE
                | if exec { EXECUTE } else { 0 }
        }
        Grant::Device => READ_FILE | WRITE_FILE | TRUNCATE | IOCTL_DEV,
    };
    if !is_dir {
        // The kernel rejects directory-only rights on a file rule.
        a &= EXECUTE | WRITE_FILE | READ_FILE | TRUNCATE | IOCTL_DEV;
    }
    a & handled
}

/// Builds the ruleset and enforces it on the calling thread.
///
/// `no_new_privs` must be set first. `abi` comes from [`sys::landlock_abi`].
pub fn apply(rules: &[Rule], abi: u32) -> io::Result<()> {
    let mut attr = RulesetAttr {
        handled_access_fs: handled_fs(abi),
        ..RulesetAttr::default()
    };
    let mut size = 8;
    if abi >= 4 {
        size = 16;
    }
    if abi >= 6 {
        attr.scoped = SCOPE_ABSTRACT_UNIX_SOCKET | SCOPE_SIGNAL;
        size = 24;
    }
    let ruleset = sys::landlock_create(&attr, size)?;
    for rule in rules {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_CLOEXEC)
            .open(&rule.path)
            .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", rule.path.display())))?;
        let is_dir = file.metadata()?.is_dir();
        sys::landlock_add_path(
            ruleset.as_fd(),
            access_for(rule.grant, abi, is_dir),
            file.as_fd(),
        )
        .map_err(|e| io::Error::new(e.kind(), format!("rule for {}: {e}", rule.path.display())))?;
    }
    sys::landlock_restrict(ruleset.as_fd())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rights_grow_with_the_abi() {
        assert_eq!(handled_fs(1).count_ones(), 13);
        assert_eq!(handled_fs(2).count_ones(), 14);
        assert_eq!(handled_fs(3).count_ones(), 15);
        assert_eq!(handled_fs(5).count_ones(), 16);
    }

    #[test]
    fn file_rules_drop_directory_rights() {
        let a = access_for(Grant::Read, 5, false);
        assert_eq!(a, EXECUTE | READ_FILE);
        let d = access_for(Grant::Read, 5, true);
        assert_eq!(d & READ_DIR, READ_DIR);
    }

    #[test]
    fn write_grants_never_include_execute_unless_asked() {
        assert_eq!(
            access_for(Grant::Write { exec: false }, 5, true) & EXECUTE,
            0
        );
        assert_eq!(
            access_for(Grant::Write { exec: true }, 5, true) & EXECUTE,
            EXECUTE
        );
        assert_eq!(access_for(Grant::Look, 5, true) & WRITE_FILE, 0);
    }

    #[test]
    fn grants_are_limited_to_handled_rights() {
        // At ABI 1 neither REFER nor TRUNCATE exists.
        let a = access_for(Grant::Write { exec: false }, 1, true);
        assert_eq!(a & (REFER | TRUNCATE), 0);
    }
}
