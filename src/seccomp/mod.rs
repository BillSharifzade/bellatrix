//! The seccomp allowlist, compiled to classic BPF.
//!
//! The filter is built in safe code and loaded by [`crate::sys::seccomp_install`].
//! Its shape, in order:
//!
//! 1. any architecture other than x86_64 (this includes the 32-bit `int 0x80`
//!    entry) kills the process;
//! 2. any syscall number with bit 30 set (the x32 ABI) kills the process;
//! 3. a few syscalls get argument checks: `clone`, `clone3`, `socket`, `socketpair`, `ioctl`;
//! 4. every allowed syscall number returns ALLOW;
//! 5. everything else gets the policy's violation action.

mod tables;

use std::collections::BTreeSet;

use libc::sock_filter;

use crate::landlock::UNIX_SOCKET_ABI;
use crate::policy::{Profile, Seccomp, Violation};
use tables::{BASE, EXTRA, FORKS, NET, SPECIAL};

const AUDIT_ARCH_X86_64: u32 = 0xC000_003E;
const X32_BIT: u32 = 0x4000_0000;

const RET_KILL_PROCESS: u32 = 0x8000_0000;
const RET_ERRNO: u32 = 0x0005_0000;
const RET_ALLOW: u32 = 0x7fff_0000;

const BPF_LD_W_ABS: u16 = 0x20;
const BPF_AND_K: u16 = 0x54;
const BPF_JEQ_K: u16 = 0x15;
const BPF_JGE_K: u16 = 0x35;
const BPF_JSET_K: u16 = 0x45;
const BPF_JA: u16 = 0x05;
const BPF_RET_K: u16 = 0x06;

const OFF_NR: u32 = 0;
const OFF_ARCH: u32 = 4;
const fn off_arg_lo(i: u32) -> u32 {
    16 + 8 * i
}

const CLONE_THREAD: u32 = 0x0001_0000;
/// `CLONE_NEWNS | NEWCGROUP | NEWUTS | NEWIPC | NEWUSER | NEWPID | NEWNET | NEWTIME`.
const CLONE_NS_MASK: u32 = 0x7e02_0080;
const AF_UNIX: u32 = 1;
const AF_INET: u32 = 2;
const AF_INET6: u32 = 10;
const SOCK_STREAM: u32 = 1;
const SOCK_DGRAM: u32 = 2;
const SOCK_SEQPACKET: u32 = 5;
const SOCK_TYPE_MASK: u32 = 0xf;
const IPPROTO_TCP: u32 = 6;
const IPPROTO_UDP: u32 = 17;
const TIOCSTI: u32 = 0x5412;
const TIOCLINUX: u32 = 0x541c;
const TIOCCONS: u32 = 0x541d;
/// Syscalls checked per chunk; keeps every conditional jump under 255.
const CHUNK: usize = 100;

fn stmt(code: u16, k: u32) -> sock_filter {
    sock_filter {
        code,
        jt: 0,
        jf: 0,
        k,
    }
}

fn jump(code: u16, k: u32, jt: u8, jf: u8) -> sock_filter {
    sock_filter { code, jt, jf, k }
}

/// Which Unix sockets the filter lets a program make.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnixSockets {
    /// Every ordinary kind. Landlock refuses the ones that processes outside
    /// the sandbox created, so the program can only reach its own.
    All,
    /// Connected stream and seqpacket pairs, for kernels whose Landlock cannot
    /// do that. Such a pair can never be pointed at another socket. A datagram
    /// pair can, with `connect` or `sendto`, so it is refused as well.
    PairsOnly,
}

impl UnixSockets {
    /// The rule for a kernel with this Landlock ABI, if any.
    pub fn for_landlock(abi: Option<u32>) -> Self {
        if abi.is_some_and(|abi| abi >= UNIX_SOCKET_ABI) {
            Self::All
        } else {
            Self::PairsOnly
        }
    }
}

/// A compiled filter.
#[derive(Debug, Clone)]
pub struct Program {
    insns: Vec<sock_filter>,
    allowed: usize,
}

impl Program {
    /// The instructions, ready for [`crate::sys::seccomp_install`].
    pub fn instructions(&self) -> &[sock_filter] {
        &self.insns
    }

    /// How many syscalls the filter allows without argument checks.
    pub fn allowed_count(&self) -> usize {
        self.allowed
    }
}

/// Looks up a syscall by name. Includes syscalls that no profile allows, so
/// that a policy can name them in `allow`.
pub fn syscall_number(name: &str) -> Option<i64> {
    [BASE, NET, FORKS, SPECIAL, EXTRA]
        .into_iter()
        .flatten()
        .find(|(n, _)| *n == name)
        .map(|(_, nr)| *nr)
}

/// The names the policy allows without argument checks.
///
/// `memfd_create` is allowed only when the policy lets the program execute
/// files it wrote (`exec_writable`): a memfd can be filled and then executed,
/// and Landlock and `noexec` do not see it.
pub fn allowed_names(policy: &Seccomp, exec_writable: bool) -> BTreeSet<&'static str> {
    let mut set: BTreeSet<&'static str> = BASE.iter().map(|(n, _)| *n).collect();
    if exec_writable {
        set.insert("memfd_create");
    }
    if policy.profile == Profile::Standard {
        set.extend(NET.iter().chain(FORKS).map(|(n, _)| *n));
    }
    for name in &policy.allow {
        if let Some((n, _)) = [BASE, NET, FORKS, SPECIAL, EXTRA]
            .into_iter()
            .flatten()
            .find(|(n, _)| n == name)
        {
            set.insert(n);
        }
    }
    for name in &policy.deny {
        set.remove(name.as_str());
    }
    set
}

/// Whether the policy lets the program call `socket` at all. The strict
/// profile has no sockets unless `allow` names it.
pub fn allows_socket(policy: &Seccomp) -> bool {
    let named = |list: &[String]| list.iter().any(|n| n == "socket");
    (policy.profile == Profile::Standard || named(&policy.allow)) && !named(&policy.deny)
}

/// Compiles the policy to a BPF program.
pub fn compile(policy: &Seccomp, exec_writable: bool, unix: UnixSockets) -> Program {
    let names = allowed_names(policy, exec_writable);
    let denied = |n: &str| policy.deny.iter().any(|d| d == n);
    let default_ret = match policy.on_violation {
        Violation::Errno => RET_ERRNO | libc::EPERM as u32,
        Violation::Kill => RET_KILL_PROCESS,
    };
    // What Landlock answers on newer kernels. Never a kill: libc itself tries a
    // Unix socket when a program looks up a user name.
    let unix_ret = RET_ERRNO | libc::EACCES as u32;

    let mut nrs: Vec<u32> = [BASE, NET, FORKS, EXTRA]
        .into_iter()
        .flatten()
        .filter(|(n, _)| names.contains(n))
        .filter_map(|(_, nr)| u32::try_from(*nr).ok())
        .collect();
    nrs.sort_unstable();
    nrs.dedup();
    // Special syscalls are handled by their own blocks, never by the lists.
    let nr_of = |name: &str| {
        SPECIAL
            .iter()
            .find(|(n, _)| *n == name)
            .map_or(0, |(_, nr)| *nr as u32)
    };
    let special_nrs = [
        nr_of("clone"),
        nr_of("clone3"),
        nr_of("socket"),
        nr_of("socketpair"),
    ];
    nrs.retain(|nr| !special_nrs.contains(nr));

    let mut p: Vec<sock_filter> = vec![
        stmt(BPF_LD_W_ABS, OFF_ARCH),
        jump(BPF_JEQ_K, AUDIT_ARCH_X86_64, 1, 0),
        stmt(BPF_RET_K, RET_KILL_PROCESS),
        stmt(BPF_LD_W_ABS, OFF_NR),
        jump(BPF_JGE_K, X32_BIT, 0, 1),
        stmt(BPF_RET_K, RET_KILL_PROCESS),
    ];

    // clone: refuse namespace flags; in the strict profile require a thread.
    if !denied("clone") {
        let mut body = vec![
            stmt(BPF_LD_W_ABS, off_arg_lo(0)),
            jump(BPF_JSET_K, CLONE_NS_MASK, 1, 0),
            stmt(BPF_RET_K, RET_ALLOW),
            stmt(BPF_RET_K, default_ret),
        ];
        if policy.profile == Profile::Strict {
            body = vec![
                stmt(BPF_LD_W_ABS, off_arg_lo(0)),
                jump(BPF_JSET_K, CLONE_NS_MASK, 2, 0),
                jump(BPF_JSET_K, CLONE_THREAD, 0, 1),
                stmt(BPF_RET_K, RET_ALLOW),
                stmt(BPF_RET_K, default_ret),
            ];
        }
        push_block(&mut p, nr_of("clone"), &body);
    }
    // clone3 takes its flags through a pointer the filter cannot read. ENOSYS
    // makes libc fall back to `clone`, which the filter can check.
    push_block(
        &mut p,
        nr_of("clone3"),
        &[stmt(BPF_RET_K, RET_ERRNO | libc::ENOSYS as u32)],
    );
    // socket: local and IP sockets only, of the plain stream and datagram
    // kinds. Other families, raw and packet sockets, and protocol numbers such
    // as SCTP or DCCP are refused: asking for them makes the kernel try to load
    // a module for the protocol.
    if allows_socket(policy) {
        let d = default_ret;
        let mut body = Vec::new();
        if unix == UnixSockets::PairsOnly {
            body.extend([
                stmt(BPF_LD_W_ABS, off_arg_lo(0)),
                jump(BPF_JEQ_K, AF_UNIX, 0, 1),
                stmt(BPF_RET_K, unix_ret),
            ]);
        }
        body.extend([
            stmt(BPF_LD_W_ABS, off_arg_lo(0)),      // 0
            jump(BPF_JEQ_K, AF_UNIX, 3, 0),         // 1 -> 5
            jump(BPF_JEQ_K, AF_INET, 8, 0),         // 2 -> 11
            jump(BPF_JEQ_K, AF_INET6, 7, 0),        // 3 -> 11
            stmt(BPF_RET_K, d),                     // 4
            stmt(BPF_LD_W_ABS, off_arg_lo(1)),      // 5  AF_UNIX: type
            stmt(BPF_AND_K, SOCK_TYPE_MASK),        // 6
            jump(BPF_JEQ_K, SOCK_STREAM, 13, 0),    // 7 -> 21
            jump(BPF_JEQ_K, SOCK_DGRAM, 12, 0),     // 8 -> 21
            jump(BPF_JEQ_K, SOCK_SEQPACKET, 11, 0), // 9 -> 21
            stmt(BPF_RET_K, d),                     // 10
            stmt(BPF_LD_W_ABS, off_arg_lo(1)),      // 11 IP: type
            stmt(BPF_AND_K, SOCK_TYPE_MASK),        // 12
            jump(BPF_JEQ_K, SOCK_STREAM, 2, 0),     // 13 -> 16
            jump(BPF_JEQ_K, SOCK_DGRAM, 1, 0),      // 14 -> 16
            stmt(BPF_RET_K, d),                     // 15
            stmt(BPF_LD_W_ABS, off_arg_lo(2)),      // 16 IP: protocol
            jump(BPF_JEQ_K, 0, 3, 0),               // 17 -> 21
            jump(BPF_JEQ_K, IPPROTO_TCP, 2, 0),     // 18 -> 21
            jump(BPF_JEQ_K, IPPROTO_UDP, 1, 0),     // 19 -> 21
            stmt(BPF_RET_K, d),                     // 20
            stmt(BPF_RET_K, RET_ALLOW),             // 21
        ]);
        push_block(&mut p, nr_of("socket"), &body);
    }
    // socketpair makes sockets too, so it gets the same care: local ones only.
    if names.contains("socketpair") {
        let d = default_ret;
        let datagram = match unix {
            UnixSockets::All => RET_ALLOW,
            UnixSockets::PairsOnly => unix_ret,
        };
        let body = [
            stmt(BPF_LD_W_ABS, off_arg_lo(0)),     // 0
            jump(BPF_JEQ_K, AF_UNIX, 1, 0),        // 1 -> 3
            stmt(BPF_RET_K, d),                    // 2
            stmt(BPF_LD_W_ABS, off_arg_lo(1)),     // 3
            stmt(BPF_AND_K, SOCK_TYPE_MASK),       // 4
            jump(BPF_JEQ_K, SOCK_STREAM, 3, 0),    // 5 -> 9
            jump(BPF_JEQ_K, SOCK_DGRAM, 3, 0),     // 6 -> 10
            jump(BPF_JEQ_K, SOCK_SEQPACKET, 1, 0), // 7 -> 9
            stmt(BPF_RET_K, d),                    // 8
            stmt(BPF_RET_K, RET_ALLOW),            // 9
            stmt(BPF_RET_K, datagram),             // 10
        ];
        push_block(&mut p, nr_of("socketpair"), &body);
    }
    // ioctl: no terminal input injection.
    if let Some(nr) = nrs
        .iter()
        .copied()
        .find(|nr| i64::from(*nr) == libc::SYS_ioctl)
    {
        push_block(
            &mut p,
            nr,
            &[
                stmt(BPF_LD_W_ABS, off_arg_lo(1)),
                jump(BPF_JEQ_K, TIOCSTI, 3, 0),
                jump(BPF_JEQ_K, TIOCLINUX, 2, 0),
                jump(BPF_JEQ_K, TIOCCONS, 1, 0),
                stmt(BPF_RET_K, RET_ALLOW),
                stmt(BPF_RET_K, default_ret),
            ],
        );
        nrs.retain(|n| i64::from(*n) != libc::SYS_ioctl);
    }

    let allowed = nrs.len();
    for chunk in nrs.chunks(CHUNK) {
        let len = chunk.len();
        for (i, nr) in chunk.iter().enumerate() {
            // `len - i` lands on the chunk's ALLOW (len + 1 slots ahead of the first check).
            let jt = u8::try_from(len - i).unwrap_or(u8::MAX);
            p.push(jump(BPF_JEQ_K, *nr, jt, 0));
        }
        p.push(stmt(BPF_JA, 1));
        p.push(stmt(BPF_RET_K, RET_ALLOW));
    }
    p.push(stmt(BPF_RET_K, default_ret));
    Program { insns: p, allowed }
}

/// Appends `if nr == syscall { body }`. Every body ends in a return on every
/// path, and a block that does not match never runs its load, so the
/// accumulator still holds the syscall number for whatever follows.
fn push_block(p: &mut Vec<sock_filter>, nr: u32, body: &[sock_filter]) {
    let skip = u8::try_from(body.len()).unwrap_or(u8::MAX);
    p.push(jump(BPF_JEQ_K, nr, 0, skip));
    p.extend_from_slice(body);
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    /// A just-enough classic BPF interpreter for the instructions above.
    fn run(prog: &[sock_filter], arch: u32, nr: u32, args: [u64; 6]) -> u32 {
        let load = |k: u32| -> u32 {
            match k {
                0 => nr,
                4 => arch,
                16..=63 => {
                    let i = ((k - 16) / 8) as usize;
                    if (k - 16).is_multiple_of(8) {
                        args[i] as u32
                    } else {
                        (args[i] >> 32) as u32
                    }
                }
                _ => panic!("load at {k}"),
            }
        };
        let (mut a, mut pc) = (0u32, 0usize);
        loop {
            let i = prog[pc];
            pc += 1;
            match i.code {
                BPF_LD_W_ABS => a = load(i.k),
                BPF_RET_K => return i.k,
                BPF_AND_K => a &= i.k,
                BPF_JA => pc += i.k as usize,
                BPF_JEQ_K => pc += usize::from(if a == i.k { i.jt } else { i.jf }),
                BPF_JGE_K => pc += usize::from(if a >= i.k { i.jt } else { i.jf }),
                BPF_JSET_K => pc += usize::from(if a & i.k != 0 { i.jt } else { i.jf }),
                c => panic!("opcode {c:#x}"),
            }
        }
    }

    fn verdict(p: &Program, nr: i64, args: [u64; 6]) -> u32 {
        run(p.instructions(), AUDIT_ARCH_X86_64, nr as u32, args)
    }

    const EPERM_RET: u32 = RET_ERRNO | 1;

    #[test]
    fn allows_the_basics_and_denies_the_dangerous() {
        let p = compile(&Seccomp::default(), false, UnixSockets::All);
        for nr in [
            libc::SYS_read,
            libc::SYS_write,
            libc::SYS_openat,
            libc::SYS_futex,
            libc::SYS_execve,
        ] {
            assert_eq!(verdict(&p, nr, [0; 6]), RET_ALLOW, "nr {nr}");
        }
        for nr in [
            libc::SYS_ptrace,
            libc::SYS_mount,
            libc::SYS_unshare,
            libc::SYS_setns,
            libc::SYS_bpf,
            libc::SYS_io_uring_setup,
            libc::SYS_keyctl,
            libc::SYS_chroot,
            libc::SYS_pivot_root,
            libc::SYS_kexec_load,
            libc::SYS_open_tree,
        ] {
            assert_eq!(verdict(&p, nr, [0; 6]), EPERM_RET, "nr {nr}");
        }
    }

    #[test]
    fn foreign_architectures_and_x32_are_killed() {
        let p = compile(&Seccomp::default(), false, UnixSockets::All);
        // i386 and aarch64 audit arch values.
        for arch in [0x4000_0003u32, 0xC000_00B7, 0, u32::MAX] {
            assert_eq!(
                run(p.instructions(), arch, libc::SYS_getpid as u32, [0; 6]),
                RET_KILL_PROCESS
            );
        }
        for nr in [
            X32_BIT | libc::SYS_getpid as u32,
            X32_BIT,
            u32::MAX,
            X32_BIT | 512,
        ] {
            assert_eq!(
                run(p.instructions(), AUDIT_ARCH_X86_64, nr, [0; 6]),
                RET_KILL_PROCESS,
                "{nr:#x}"
            );
        }
    }

    #[test]
    fn clone_refuses_namespaces_even_with_high_bits_set() {
        let p = compile(&Seccomp::default(), false, UnixSockets::All);
        let plain = 0x0000_0011u64 | 0x0100_0000; // SIGCHLD | CLONE_SETTLS-ish
        assert_eq!(
            verdict(&p, libc::SYS_clone, [plain, 0, 0, 0, 0, 0]),
            RET_ALLOW
        );
        for flag in [
            0x1000_0000u64,
            0x2000_0000,
            0x4000_0000,
            0x0002_0000,
            0x0400_0000,
            0x0800_0000,
            0x0200_0000,
        ] {
            assert_eq!(
                verdict(&p, libc::SYS_clone, [plain | flag, 0, 0, 0, 0, 0]),
                EPERM_RET,
                "{flag:#x}"
            );
            // Bits above 32 do not hide the low-word flags.
            assert_eq!(
                verdict(
                    &p,
                    libc::SYS_clone,
                    [(7 << 32) | plain | flag, 0, 0, 0, 0, 0]
                ),
                EPERM_RET
            );
        }
        assert_eq!(
            verdict(&p, libc::SYS_clone3, [0; 6]),
            RET_ERRNO | libc::ENOSYS as u32
        );
    }

    #[test]
    fn socket_domains_are_limited() {
        let p = compile(&Seccomp::default(), false, UnixSockets::All);
        for ok in [1u64, 2, 10] {
            assert_eq!(
                verdict(&p, libc::SYS_socket, [ok, 1, 0, 0, 0, 0]),
                RET_ALLOW
            );
        }
        for bad in [16u64, 17, 40, 3, 0] {
            assert_eq!(
                verdict(&p, libc::SYS_socket, [bad, 3, 0, 0, 0, 0]),
                EPERM_RET,
                "{bad}"
            );
        }
    }

    #[test]
    fn socket_types_and_protocols_are_limited() {
        let p = compile(&Seccomp::default(), false, UnixSockets::All);
        let flags = 0o2_004_000u64; // SOCK_CLOEXEC | SOCK_NONBLOCK
        let call = |domain: u64, ty: u64, proto: u64| {
            verdict(&p, libc::SYS_socket, [domain, ty, proto, 0, 0, 0])
        };
        // Ordinary sockets, with the flag bits that libc adds.
        for (d, t, proto) in [
            (2, 1, 0),
            (2, 2, 0),
            (10, 1, 6),
            (10, 2, 17),
            (1, 1, 0),
            (1, 2, 0),
            (1, 5, 0),
        ] {
            assert_eq!(call(d, t, proto), RET_ALLOW, "{d} {t} {proto}");
            assert_eq!(
                call(d, t | flags, proto),
                RET_ALLOW,
                "{d} {t} {proto} flags"
            );
        }
        // Raw and packet sockets, other protocols that load modules (SCTP,
        // DCCP, UDP-Lite), and unknown types.
        for (d, t, proto) in [
            (2, 3, 0),
            (2, 3, 255),
            (2, 1, 132),
            (2, 5, 132),
            (2, 6, 33),
            (10, 2, 136),
            (2, 4, 0),
            (1, 3, 0),
            (2, 0, 0),
        ] {
            assert_eq!(call(d, t, proto), EPERM_RET, "{d} {t} {proto}");
            assert_eq!(
                call(d, t | flags, proto),
                EPERM_RET,
                "{d} {t} {proto} flags"
            );
        }
    }

    #[test]
    fn socketpair_is_for_unix_sockets_only() {
        let p = compile(&Seccomp::default(), false, UnixSockets::All);
        let call =
            |domain: u64, ty: u64| verdict(&p, libc::SYS_socketpair, [domain, ty, 0, 0, 0, 0]);
        for t in [1u64, 2, 5, 1 | 0o2_004_000] {
            assert_eq!(call(1, t), RET_ALLOW, "type {t}");
        }
        // AF_NETLINK, AF_INET, AF_VSOCK, AF_KCM, AF_QIPCRTR and a few others.
        for d in [0u64, 2, 10, 16, 17, 38, 40, 41, 42, 43, 44, 45] {
            assert_eq!(call(d, 1), EPERM_RET, "domain {d}");
        }
        assert_eq!(call(1, 3), EPERM_RET);
        // The strict profile has no sockets, and so no socketpair.
        let strict = compile(
            &Seccomp {
                profile: Profile::Strict,
                ..Seccomp::default()
            },
            false,
            UnixSockets::All,
        );
        assert_eq!(
            verdict(&strict, libc::SYS_socketpair, [1, 1, 0, 0, 0, 0]),
            EPERM_RET
        );
    }

    #[test]
    fn the_landlock_version_decides_about_unix_sockets() {
        assert_eq!(UnixSockets::for_landlock(None), UnixSockets::PairsOnly);
        assert_eq!(UnixSockets::for_landlock(Some(8)), UnixSockets::PairsOnly);
        assert_eq!(UnixSockets::for_landlock(Some(9)), UnixSockets::All);
        assert_eq!(UnixSockets::for_landlock(Some(12)), UnixSockets::All);
    }

    /// Where Landlock cannot tell the sockets apart, nothing that could reach
    /// a socket file gets through, whatever the policy says about violations.
    #[test]
    fn only_connected_pairs_remain_without_landlocks_help() {
        let flags = 0o2_004_000u64;
        let eacces = RET_ERRNO | libc::EACCES as u32;
        for on_violation in [Violation::Errno, Violation::Kill] {
            let policy = Seccomp {
                on_violation,
                ..Seccomp::default()
            };
            let all = compile(&policy, false, UnixSockets::All);
            let pairs = compile(&policy, false, UnixSockets::PairsOnly);
            for ty in [1u64, 2, 5, 3] {
                for ty in [ty, ty | flags] {
                    let args = [1, ty, 0, 0, 0, 0];
                    assert_eq!(verdict(&pairs, libc::SYS_socket, args), eacces, "{ty}");
                }
            }
            for (ty, want) in [(1u64, RET_ALLOW), (5, RET_ALLOW), (2, eacces)] {
                for ty in [ty, ty | flags] {
                    let args = [1, ty, 0, 0, 0, 0];
                    assert_eq!(verdict(&pairs, libc::SYS_socketpair, args), want, "{ty}");
                }
            }
            // Every other family is treated as before.
            for domain in [0u64, 2, 3, 10, 16, 17, 38, 40] {
                for ty in 0..7 {
                    for proto in [0u64, 6, 17, 132] {
                        let args = [domain, ty, proto, 0, 0, 0];
                        for nr in [libc::SYS_socket, libc::SYS_socketpair] {
                            assert_eq!(
                                verdict(&pairs, nr, args),
                                verdict(&all, nr, args),
                                "{nr} {args:?}"
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn ioctl_blocks_terminal_injection_only() {
        let p = compile(&Seccomp::default(), false, UnixSockets::All);
        assert_eq!(
            verdict(&p, libc::SYS_ioctl, [0, 0x5413, 0, 0, 0, 0]),
            RET_ALLOW
        ); // TIOCGWINSZ
        for cmd in [TIOCSTI, TIOCLINUX, TIOCCONS] {
            assert_eq!(
                verdict(&p, libc::SYS_ioctl, [0, u64::from(cmd), 0, 0, 0, 0]),
                EPERM_RET
            );
        }
    }

    #[test]
    fn strict_has_no_sockets_and_no_processes() {
        let p = compile(
            &Seccomp {
                profile: Profile::Strict,
                ..Seccomp::default()
            },
            false,
            UnixSockets::All,
        );
        assert_eq!(verdict(&p, libc::SYS_socket, [1, 1, 0, 0, 0, 0]), EPERM_RET);
        assert_eq!(verdict(&p, libc::SYS_connect, [0; 6]), EPERM_RET);
        assert_eq!(verdict(&p, libc::SYS_fork, [0; 6]), EPERM_RET);
        assert_eq!(
            verdict(&p, libc::SYS_clone, [0x11, 0, 0, 0, 0, 0]),
            EPERM_RET
        );
        let thread = 0x0001_0000 | 0x100 | 0x200 | 0x400 | 0x800;
        assert_eq!(
            verdict(&p, libc::SYS_clone, [thread, 0, 0, 0, 0, 0]),
            RET_ALLOW
        );
        assert_eq!(
            verdict(&p, libc::SYS_clone, [thread | 0x4000_0000, 0, 0, 0, 0, 0]),
            EPERM_RET
        );
    }

    #[test]
    fn allow_and_deny_lists_apply() {
        let p = compile(
            &Seccomp {
                allow: vec!["ptrace".into()],
                deny: vec!["uname".into(), "socket".into()],
                on_violation: Violation::Kill,
                ..Seccomp::default()
            },
            false,
            UnixSockets::All,
        );
        assert_eq!(verdict(&p, libc::SYS_ptrace, [0; 6]), RET_ALLOW);
        assert_eq!(verdict(&p, libc::SYS_uname, [0; 6]), RET_KILL_PROCESS);
        assert_eq!(
            verdict(&p, libc::SYS_socket, [1, 0, 0, 0, 0, 0]),
            RET_KILL_PROCESS
        );
        assert_eq!(verdict(&p, libc::SYS_mount, [0; 6]), RET_KILL_PROCESS);
    }

    #[test]
    fn every_jump_stays_inside_the_program() {
        for (profile, unix) in [
            (Profile::Standard, UnixSockets::All),
            (Profile::Standard, UnixSockets::PairsOnly),
            (Profile::Strict, UnixSockets::All),
            (Profile::Strict, UnixSockets::PairsOnly),
        ] {
            let p = compile(
                &Seccomp {
                    profile,
                    ..Seccomp::default()
                },
                false,
                unix,
            );
            let n = p.instructions().len();
            assert!(n < 4096);
            for (i, ins) in p.instructions().iter().enumerate() {
                match ins.code {
                    BPF_JA => assert!(i + 1 + ins.k as usize <= n),
                    BPF_JEQ_K | BPF_JGE_K | BPF_JSET_K => {
                        assert!(i + 1 + usize::from(ins.jt) < n);
                        assert!(i + 1 + usize::from(ins.jf) < n);
                    }
                    _ => {}
                }
            }
            assert!(matches!(
                p.instructions().last().map(|l| l.code),
                Some(BPF_RET_K)
            ));
        }
    }

    #[test]
    fn memfd_create_follows_exec_writable() {
        let off = compile(&Seccomp::default(), false, UnixSockets::All);
        let on = compile(&Seccomp::default(), true, UnixSockets::All);
        assert_eq!(verdict(&off, libc::SYS_memfd_create, [0; 6]), EPERM_RET);
        assert_eq!(verdict(&on, libc::SYS_memfd_create, [0; 6]), RET_ALLOW);
        let allowed = compile(
            &Seccomp {
                allow: vec!["memfd_create".into()],
                ..Seccomp::default()
            },
            false,
            UnixSockets::All,
        );
        assert_eq!(verdict(&allowed, libc::SYS_memfd_create, [0; 6]), RET_ALLOW);
    }

    #[test]
    fn names_resolve() {
        assert_eq!(syscall_number("read"), Some(libc::SYS_read));
        assert_eq!(syscall_number("ptrace"), Some(libc::SYS_ptrace));
        assert_eq!(syscall_number("nope"), None);
    }

    proptest! {
        /// For every syscall number, the filter agrees with a plain set lookup.
        #[test]
        fn matches_the_allowlist_for_all_numbers(nr in 0u32..1200, strict in any::<bool>()) {
            let policy = Seccomp {
                profile: if strict { Profile::Strict } else { Profile::Standard },
                ..Seccomp::default()
            };
            let p = compile(&policy, false, UnixSockets::All);
            let names = allowed_names(&policy, false);
            let known: std::collections::HashMap<u32, &str> = [BASE, NET, FORKS, SPECIAL, EXTRA]
                .into_iter().flatten().map(|(n, nr)| (*nr as u32, *n)).collect();
            let got = run(p.instructions(), AUDIT_ARCH_X86_64, nr, [0; 6]);
            let special = [
                libc::SYS_clone,
                libc::SYS_clone3,
                libc::SYS_socket,
                libc::SYS_socketpair,
                libc::SYS_ioctl,
            ];
            if !special.contains(&i64::from(nr)) {
                let expect = match known.get(&nr) {
                    Some(n) if names.contains(n) => RET_ALLOW,
                    _ => EPERM_RET,
                };
                prop_assert_eq!(got, expect);
            }
        }

        #[test]
        fn x32_and_foreign_arch_always_die(nr in any::<u32>(), arch in any::<u32>(), a0 in any::<u64>()) {
            let p = compile(&Seccomp::default(), false, UnixSockets::All);
            let got = run(p.instructions(), arch, nr, [a0; 6]);
            if arch != AUDIT_ARCH_X86_64 || nr >= X32_BIT {
                prop_assert_eq!(got, RET_KILL_PROCESS);
            }
        }
    }
}
