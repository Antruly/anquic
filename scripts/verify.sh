#!/bin/sh
# Local verification gate: check, build, optional ngtcp2 oracles, full tests.
set -eu
cd "$(dirname "$0")/.."
make check
make build
make oracle
./tests/run_tests.sh
