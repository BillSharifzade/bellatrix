# Testing

```sh
cargo test --locked
```

## What is covered

69 unit tests (property tests among them, using `proptest`), 34 end-to-end tests of the sandbox and 3 tests of the siege (`tests/`).

Unit tests:

- the policy parser, including property tests that arbitrary text never panics it and that accepted paths are absolute and clean;
- the seccomp compiler, checked with a small BPF interpreter, including a property test over every system call number, and tests of the socket and `socketpair` argument checks for both kinds of kernel;
- the planner: access of nested entries (a property test compares `plan` with the longest-entry model for random trees), pins, planted links, `/proc` and `/dev`;
- the Landlock rules, the root builder (including a threaded stress test that swaps a bind source while it is opened), the report and the renderer;
- every `unsafe` wrapper in `src/sys.rs`, compared with a safe equivalent where one exists.

Integration tests drive the real binary and library:

- exit codes and signals, the rebuilt environment, timeouts that kill the whole tree, output limits;
- the memory limit with a cgroup, the rlimit fallback, and `require.cgroup`;
- fail-closed starts: a missing program, working directory or policy path, a bind below `/proc`, a bind source swapped before the mount;
- binds below `/tmp` (read, write and executable) staying visible with the right access;
- the host files after the run: a read-only file inside a writable folder is not truncated, also when the start fails; a target missing inside a host folder is not created; nested read-only paths stay read-only; a directory above a read-only bind cannot be renamed (and can be with `bind_pins` off); a symlink planted in one run is refused by the next policy (and followed with `link_check` off); `/proc` and `/dev` cannot be bound;
- `ls /`, the hidden cgroup path, `/proc/1` unreadable with Landlock off, and many runs starting at once;
- the example policies and the CLI;
- the complete siege (`tests/siege.rs`). Descriptor leaks, bind races, the two path attempts (`fs-swap-ro-path`, `fs-link-planted`), `/proc` exposure, signals to outside processes, children that outlive the timeout, the x32 and 32-bit entries, `socketpair` and the cgroup path must each be proven. So must the Unix socket in a bound directory: by Landlock at ABI 9 or later, by the seccomp filter below that.

Run the whole suite with `TMPDIR` unset as well as set: the sandbox mounts its own `/tmp`, and binds below it are a separate case.

## Machines that restrict user namespaces

Some machines and CI runners restrict unprivileged user namespaces. When bellatrix cannot create one, tests that need a sandbox skip and print a message to standard error that shows even when the test passes:

```text
SKIPPED the_full_siege_contains_everything_and_proves_it: cannot create user namespaces here (...).
         This test did not check anything. See docs/TESTING.md.
```

Set `BELLATRIX_REQUIRE_SANDBOX=1` to turn a skip into a failure. The one test that needs a writable cgroup skips visibly when there is none.

## CI

`.github/workflows/ci.yml` runs `cargo fmt --check`, clippy with `-D warnings`, a locked release build, `bellatrix doctor` (so the log shows what the runner supports), the tests, and the siege if the runner supports sandboxes. Before testing it sets `kernel.apparmor_restrict_unprivileged_userns=0`, because Ubuntu can restrict user namespaces that way. GitHub's runners had Landlock ABI 8 in December 2026, so CI tests the filter's answer to Unix sockets; the Landlock one needs a kernel with ABI 9.

## Temporary files

Tests create their directories through guards that remove them when the test ends, also when it fails. A run leaves nothing behind in the temporary directory; `ls -d /tmp/bellatrix-*` before and after shows the same list.
