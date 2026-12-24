//! The policy file: what a sandboxed program may do.
//!
//! Parsing is strict. Unknown keys are errors, sizes and durations have
//! bounds, and every path must be absolute. The policy is untrusted input to
//! the sandbox builder, so the limits here are what keep a hostile file from
//! costing memory or time.

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::Duration;

use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Largest policy file that will be read.
pub const MAX_POLICY_BYTES: u64 = 256 * 1024;
const MAX_PATHS: usize = 256;
const MAX_ENV: usize = 128;
const MAX_ENV_VALUE: usize = 4096;
const MAX_SYSCALL_NAMES: usize = 512;
const MAX_SIZE: u64 = 1 << 40;
const MAX_TIMEOUT: Duration = Duration::from_secs(24 * 3600);

/// Why a policy was rejected.
#[derive(Debug, thiserror::Error)]
pub enum PolicyError {
    /// The file could not be read.
    #[error("cannot read policy {path}: {source}")]
    Read {
        /// Path of the policy file.
        path: PathBuf,
        /// Underlying error.
        source: std::io::Error,
    },
    /// The file is larger than [`MAX_POLICY_BYTES`].
    #[error("policy file is larger than {MAX_POLICY_BYTES} bytes")]
    TooLarge,
    /// The TOML is malformed, or has unknown keys or wrong types.
    #[error("{0}")]
    Syntax(String),
    /// A value is out of range or inconsistent.
    #[error("{key}: {message}")]
    Invalid {
        /// Dotted key path.
        key: String,
        /// What is wrong.
        message: String,
    },
}

fn invalid(key: impl Into<String>, message: impl Into<String>) -> PolicyError {
    PolicyError::Invalid {
        key: key.into(),
        message: message.into(),
    }
}

/// A byte count written as `64M`, `1G`, `512K` or a plain number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Size(pub u64);

impl FromStr for Size {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        let s = s.trim();
        let digits_end = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
        let (num, unit) = s.split_at(digits_end);
        if num.is_empty() || num.len() > 15 {
            return Err(format!("`{s}` is not a size such as 64M"));
        }
        let n: u64 = num.parse().map_err(|_| format!("`{s}` is not a size"))?;
        let mult: u64 = match unit.trim().to_ascii_uppercase().as_str() {
            "" | "B" => 1,
            "K" | "KB" | "KIB" => 1 << 10,
            "M" | "MB" | "MIB" => 1 << 20,
            "G" | "GB" | "GIB" => 1 << 30,
            "T" | "TB" | "TIB" => 1 << 40,
            other => return Err(format!("unknown size unit `{other}`")),
        };
        n.checked_mul(mult)
            .filter(|v| *v <= MAX_SIZE)
            .map(Size)
            .ok_or_else(|| "size is larger than 1 TiB".to_string())
    }
}

impl fmt::Display for Size {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let n = self.0;
        for (shift, unit) in [(40, "T"), (30, "G"), (20, "M"), (10, "K")] {
            if n >= (1 << shift) && n.is_multiple_of(1 << shift) {
                return write!(f, "{}{unit}", n >> shift);
            }
        }
        write!(f, "{n}")
    }
}

struct FromStrVisitor<T>(std::marker::PhantomData<T>, &'static str);

impl<T: FromStr<Err = String>> Visitor<'_> for FromStrVisitor<T> {
    type Value = T;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.1)
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<T, E> {
        v.parse().map_err(E::custom)
    }
}

impl<'de> Deserialize<'de> for Size {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_str(FromStrVisitor::<Size>(
            std::marker::PhantomData,
            "a size such as \"64M\"",
        ))
    }
}

impl Serialize for Size {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

/// A duration written as `250ms`, `10s`, `5m` or `2h`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Span(pub Duration);

impl FromStr for Span {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        let s = s.trim();
        let digits_end = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
        let (num, unit) = s.split_at(digits_end);
        if num.is_empty() || num.len() > 12 {
            return Err(format!("`{s}` is not a duration such as 10s"));
        }
        let n: u64 = num
            .parse()
            .map_err(|_| format!("`{s}` is not a duration"))?;
        let ms: u64 = match unit.trim() {
            "ms" => 1,
            "s" => 1000,
            "m" => 60_000,
            "h" => 3_600_000,
            other => return Err(format!("unknown duration unit `{other}` (use ms, s, m, h)")),
        };
        n.checked_mul(ms)
            .map(|v| Span(Duration::from_millis(v)))
            .filter(|d| d.0 <= MAX_TIMEOUT)
            .ok_or_else(|| "duration is longer than 24h".to_string())
    }
}

impl fmt::Display for Span {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let ms = self.0.as_millis();
        if ms.is_multiple_of(3_600_000) && ms > 0 {
            write!(f, "{}h", ms / 3_600_000)
        } else if ms.is_multiple_of(60_000) && ms > 0 {
            write!(f, "{}m", ms / 60_000)
        } else if ms.is_multiple_of(1000) {
            write!(f, "{}s", ms / 1000)
        } else {
            write!(f, "{ms}ms")
        }
    }
}

impl<'de> Deserialize<'de> for Span {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_str(FromStrVisitor::<Span>(
            std::marker::PhantomData,
            "a duration such as \"10s\"",
        ))
    }
}

impl Serialize for Span {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

/// What the program sees on standard input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stdin {
    /// `/dev/null`.
    #[default]
    Null,
    /// The caller's standard input.
    Inherit,
}

/// How much of `/proc` the program sees.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProcMode {
    /// Only per-process entries (`subset=pid`).
    #[default]
    Minimal,
    /// No `/proc` at all.
    None,
}

/// What network the program gets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetMode {
    /// A new, empty network namespace. Loopback is down.
    #[default]
    None,
    /// A new network namespace with loopback up.
    Loopback,
    /// The host's network. The only mode that can reach other machines.
    Host,
}

/// Which syscall allowlist to start from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Profile {
    /// General programs: threads, processes, files, sockets.
    #[default]
    Standard,
    /// Standard without sockets and without new processes (threads only).
    Strict,
}

/// What a denied syscall does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Violation {
    /// The call returns `EPERM`.
    #[default]
    Errno,
    /// The process is killed with `SIGSYS`.
    Kill,
}

/// Process settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Process {
    /// Wall-clock limit; the whole process tree is killed when it passes.
    pub timeout: Span,
    /// Working directory inside the sandbox.
    pub cwd: PathBuf,
    /// Environment variables set for the program.
    pub env: BTreeMap<String, String>,
    /// Names of host environment variables passed through.
    pub inherit_env: Vec<String>,
    /// Standard input.
    pub stdin: Stdin,
    /// Host name inside the sandbox.
    pub hostname: String,
}

impl Default for Process {
    fn default() -> Self {
        Process {
            timeout: Span(Duration::from_secs(30)),
            cwd: PathBuf::from("/tmp"),
            env: BTreeMap::new(),
            inherit_env: Vec::new(),
            stdin: Stdin::Null,
            hostname: "sandbox".to_string(),
        }
    }
}

/// Filesystem settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Filesystem {
    /// Mount the usual system directories read-only (`/usr`, `/lib`, ...).
    pub system: bool,
    /// Paths visible read-only, at the same path inside.
    pub read: Vec<PathBuf>,
    /// Paths visible read-write, at the same path inside.
    pub write: Vec<PathBuf>,
    /// Allow executing files from writable paths and `/tmp`.
    pub exec_writable: bool,
    /// Size of the in-memory `/tmp`.
    pub tmp_size: Size,
    /// `/proc` visibility.
    pub proc: ProcMode,
}

impl Default for Filesystem {
    fn default() -> Self {
        Filesystem {
            system: true,
            read: Vec::new(),
            write: Vec::new(),
            exec_writable: false,
            tmp_size: Size(16 << 20),
            proc: ProcMode::Minimal,
        }
    }
}

/// Network settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Network {
    /// Which network the program gets.
    pub mode: NetMode,
}

/// Resource limits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Limits {
    /// Memory limit (cgroup `memory.max`, else `RLIMIT_AS`).
    pub memory: Option<Size>,
    /// Maximum processes and threads (cgroup `pids.max`, else `RLIMIT_NPROC`).
    pub pids: Option<u32>,
    /// CPU-time limit (`RLIMIT_CPU`).
    pub cpu_time: Option<Span>,
    /// Largest file the program may write (`RLIMIT_FSIZE`).
    pub file_size: Option<Size>,
    /// Maximum open descriptors (`RLIMIT_NOFILE`).
    pub open_files: Option<u32>,
    /// Most output bytes kept per stream when output is captured.
    pub output: Size,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            memory: Some(Size(1 << 30)),
            pids: Some(256),
            cpu_time: None,
            file_size: Some(Size(1 << 30)),
            open_files: Some(1024),
            output: Size(4 << 20),
        }
    }
}

/// Syscall filter settings.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Seccomp {
    /// Base allowlist.
    pub profile: Profile,
    /// Extra syscalls to allow, by name.
    pub allow: Vec<String>,
    /// Syscalls to deny even if the profile allows them.
    pub deny: Vec<String>,
    /// What a denied call does.
    pub on_violation: Violation,
}

/// Which optional layers must be present for the program to start.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Require {
    /// Refuse to run if Landlock is unavailable.
    pub landlock: bool,
    /// Refuse to run if cgroup v2 limits are unavailable.
    pub cgroup: bool,
}

impl Default for Require {
    fn default() -> Self {
        Require {
            landlock: true,
            cgroup: false,
        }
    }
}

/// A complete sandbox policy.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Policy {
    /// A label shown in reports.
    pub name: Option<String>,
    /// Process settings.
    pub process: Process,
    /// Filesystem settings.
    pub filesystem: Filesystem,
    /// Network settings.
    pub network: Network,
    /// Resource limits.
    pub limits: Limits,
    /// Syscall filter.
    pub seccomp: Seccomp,
    /// Layers that must be present.
    pub require: Require,
}

impl Policy {
    /// Reads and validates a policy file.
    pub fn load(path: &Path) -> Result<Policy, PolicyError> {
        use std::io::Read;
        let read_err = |source| PolicyError::Read {
            path: path.to_path_buf(),
            source,
        };
        let file = std::fs::File::open(path).map_err(read_err)?;
        let mut text = String::new();
        file.take(MAX_POLICY_BYTES + 1)
            .read_to_string(&mut text)
            .map_err(read_err)?;
        Policy::parse(&text)
    }

    /// Parses and validates policy text.
    pub fn parse(text: &str) -> Result<Policy, PolicyError> {
        if text.len() as u64 > MAX_POLICY_BYTES {
            return Err(PolicyError::TooLarge);
        }
        let policy: Policy =
            toml::from_str(text).map_err(|e| PolicyError::Syntax(e.to_string()))?;
        policy.validate()?;
        Ok(policy)
    }

    /// Checks ranges and consistency. Called by [`Policy::parse`]; call it
    /// again after building a policy in code.
    pub fn validate(&self) -> Result<(), PolicyError> {
        let p = &self.process;
        if p.timeout.0.is_zero() {
            return Err(invalid("process.timeout", "must be greater than zero"));
        }
        check_abs("process.cwd", &p.cwd)?;
        if p.env.len() > MAX_ENV || p.inherit_env.len() > MAX_ENV {
            return Err(invalid(
                "process.env",
                format!("at most {MAX_ENV} variables"),
            ));
        }
        for (k, v) in &p.env {
            check_env_name("process.env", k)?;
            if v.len() > MAX_ENV_VALUE || v.contains('\0') {
                return Err(invalid(
                    format!("process.env.{k}"),
                    "value is too long or has a NUL",
                ));
            }
        }
        for k in &p.inherit_env {
            check_env_name("process.inherit_env", k)?;
        }
        if p.hostname.is_empty()
            || p.hostname.len() > 63
            || !p
                .hostname
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(invalid(
                "process.hostname",
                "1 to 63 letters, digits or dashes",
            ));
        }

        let f = &self.filesystem;
        if f.read.len() > MAX_PATHS || f.write.len() > MAX_PATHS {
            return Err(invalid(
                "filesystem",
                format!("at most {MAX_PATHS} paths per list"),
            ));
        }
        for (key, list) in [("filesystem.read", &f.read), ("filesystem.write", &f.write)] {
            for (i, path) in list.iter().enumerate() {
                check_abs(&format!("{key}[{i}]"), path)?;
                if path == Path::new("/") {
                    return Err(invalid(
                        format!("{key}[{i}]"),
                        "the whole filesystem cannot be exposed; list the directories you need",
                    ));
                }
            }
        }
        if f.tmp_size.0 < (64 << 10) {
            return Err(invalid("filesystem.tmp_size", "at least 64K"));
        }

        let l = &self.limits;
        if l.memory.is_some_and(|m| m.0 < (4 << 20)) {
            return Err(invalid("limits.memory", "at least 4M"));
        }
        if l.pids.is_some_and(|n| n == 0 || n > 4_000_000) {
            return Err(invalid("limits.pids", "between 1 and 4000000"));
        }
        if l.open_files.is_some_and(|n| !(8..=4_000_000).contains(&n)) {
            return Err(invalid("limits.open_files", "between 8 and 4000000"));
        }
        if l.cpu_time.is_some_and(|t| t.0.as_secs() == 0) {
            return Err(invalid("limits.cpu_time", "at least 1s"));
        }
        if l.output.0 > (1 << 30) {
            return Err(invalid("limits.output", "at most 1G"));
        }

        let s = &self.seccomp;
        if s.allow.len() > MAX_SYSCALL_NAMES || s.deny.len() > MAX_SYSCALL_NAMES {
            return Err(invalid("seccomp", "too many syscall names"));
        }
        for (key, list) in [("seccomp.allow", &s.allow), ("seccomp.deny", &s.deny)] {
            for name in list {
                if crate::seccomp::syscall_number(name).is_none() {
                    return Err(invalid(key, format!("unknown syscall `{name}`")));
                }
            }
        }
        Ok(())
    }
}

fn check_abs(key: &str, path: &Path) -> Result<(), PolicyError> {
    let s = path.as_os_str().as_encoded_bytes();
    if !path.is_absolute() {
        return Err(invalid(
            key,
            format!("`{}` is not an absolute path", path.display()),
        ));
    }
    if s.len() > 4000 || s.contains(&0) {
        return Err(invalid(key, "path is too long or has a NUL byte"));
    }
    if path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(invalid(key, format!("`{}` contains `..`", path.display())));
    }
    Ok(())
}

fn check_env_name(key: &str, name: &str) -> Result<(), PolicyError> {
    let ok = !name.is_empty()
        && name.len() <= 255
        && !name.contains(['=', '\0'])
        && !name.starts_with(|c: char| c.is_ascii_digit());
    if ok {
        Ok(())
    } else {
        Err(invalid(
            key,
            format!("`{name}` is not a valid variable name"),
        ))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn empty_policy_is_the_default() {
        assert_eq!(Policy::parse("").unwrap(), Policy::default());
    }

    #[test]
    fn unknown_keys_are_errors() {
        for bad in [
            "bogus = 1",
            "[process]\ntimeuot = \"1s\"",
            "[filesystem]\nreed = []",
            "[network]\nmode = \"none\"\nextra = true",
            "[limits]\nmem = \"1M\"",
        ] {
            let err = Policy::parse(bad).unwrap_err();
            assert!(matches!(err, PolicyError::Syntax(_)), "{bad}: {err}");
        }
    }

    #[test]
    fn wrong_types_and_values_are_errors() {
        assert!(Policy::parse("[network]\nmode = \"wifi\"").is_err());
        assert!(Policy::parse("[process]\ntimeout = 10").is_err());
        assert!(Policy::parse("[limits]\nmemory = \"lots\"").is_err());
        assert!(Policy::parse("[process]\ntimeout = \"0s\"").is_err());
        assert!(Policy::parse("[filesystem]\nread = [\"relative/path\"]").is_err());
        assert!(Policy::parse("[filesystem]\nread = [\"/usr/../etc\"]").is_err());
        assert!(Policy::parse("[filesystem]\nread = [\"/\"]").is_err());
        assert!(Policy::parse("[seccomp]\nallow = [\"not_a_syscall\"]").is_err());
        assert!(Policy::parse("[process.env]\n\"A=B\" = \"x\"").is_err());
    }

    #[test]
    fn a_full_policy_round_trips() {
        let text = r#"
name = "demo"
[process]
timeout = "5s"
cwd = "/work"
inherit_env = ["TERM"]
stdin = "inherit"
[process.env]
LANG = "C.UTF-8"
[filesystem]
read = ["/etc/hosts"]
write = ["/srv/work"]
exec_writable = true
tmp_size = "8M"
[network]
mode = "loopback"
[limits]
memory = "256M"
pids = 32
cpu_time = "2s"
[seccomp]
profile = "strict"
allow = ["getrandom"]
deny = ["uname"]
on_violation = "kill"
[require]
cgroup = true
"#;
        let p = Policy::parse(text).unwrap();
        assert_eq!(p.network.mode, NetMode::Loopback);
        assert_eq!(p.limits.memory, Some(Size(256 << 20)));
        let again = toml::to_string(&p).unwrap();
        assert_eq!(Policy::parse(&again).unwrap(), p);
    }

    #[test]
    fn sizes_and_spans() {
        assert_eq!("64M".parse::<Size>().unwrap(), Size(64 << 20));
        assert_eq!("1 G".parse::<Size>().unwrap(), Size(1 << 30));
        assert_eq!("100".parse::<Size>().unwrap(), Size(100));
        assert!("1X".parse::<Size>().is_err());
        assert!("-1".parse::<Size>().is_err());
        assert!("9999999999T".parse::<Size>().is_err());
        assert_eq!(
            "250ms".parse::<Span>().unwrap().0,
            Duration::from_millis(250)
        );
        assert_eq!("2m".parse::<Span>().unwrap().0, Duration::from_secs(120));
        assert!("25h".parse::<Span>().is_err());
        assert!("5".parse::<Span>().is_err());
    }

    #[test]
    fn oversized_input_is_rejected() {
        let big = "#".repeat(usize::try_from(MAX_POLICY_BYTES).unwrap() + 1);
        assert!(matches!(Policy::parse(&big), Err(PolicyError::TooLarge)));
    }

    proptest! {
        #[test]
        fn size_display_round_trips(n in 0u64..(1 << 40)) {
            let s = Size(n).to_string();
            prop_assert_eq!(s.parse::<Size>().unwrap(), Size(n));
        }

        #[test]
        fn span_display_round_trips(ms in 1u64..86_400_000) {
            let s = Span(Duration::from_millis(ms)).to_string();
            prop_assert_eq!(s.parse::<Span>().unwrap().0, Duration::from_millis(ms));
        }

        #[test]
        fn arbitrary_text_never_panics(text in "\\PC{0,400}") {
            let _ = Policy::parse(&text);
        }

        #[test]
        fn arbitrary_toml_like_text_never_panics(
            key in "[a-z_.\\[\\]]{1,20}", val in "[ -~]{0,30}"
        ) {
            let _ = Policy::parse(&format!("{key} = {val}"));
            let _ = Policy::parse(&format!("[{key}]\nx = {val}"));
        }

        #[test]
        fn accepted_paths_are_absolute_and_clean(path in "[ -~]{0,40}") {
            let text = format!("[filesystem]\nread = [{}]", toml::Value::String(path));
            if let Ok(p) = Policy::parse(&text) {
                for r in &p.filesystem.read {
                    prop_assert!(r.is_absolute());
                    prop_assert!(!r.components().any(|c| matches!(c, std::path::Component::ParentDir)));
                }
            }
        }
    }
}
