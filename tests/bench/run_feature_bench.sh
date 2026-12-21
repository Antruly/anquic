#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
exec python3 tests/bench/run_feature_bench.py
