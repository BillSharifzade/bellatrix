#!/usr/bin/env bash
# Reproduces the performance figures in the README.
#
#   scripts/bench.sh            about a minute on an idle machine
#   RUNS=500 ROUNDS=9 scripts/bench.sh
#
# Start-up: RUNS spawns of `true`, plain and through Sandbox::run, p50/p99/mean.
# Run time: ROUNDS runs of a syscall-heavy and a CPU-heavy loop, each timed
# inside the program, plain and sandboxed; the median is reported.
# Results depend on the machine and on what else is running, so the load
# average is printed first.
set -euo pipefail
cd "$(dirname "$0")/.."

cargo build --release --locked --quiet
echo "load average (1, 5, 15 min): $(cut -d' ' -f1-3 /proc/loadavg)"
echo "cpus available: $(nproc)"
echo
./target/release/bellatrix bench --runs "${RUNS:-300}" --rounds "${ROUNDS:-7}"
