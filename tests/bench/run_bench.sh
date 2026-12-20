#!/bin/sh
# Alternating benchmark driver: see tests/bench/run_bench.py.
set -eu
cd "$(dirname "$0")/../.."
exec python3 tests/bench/run_bench.py "$@"
