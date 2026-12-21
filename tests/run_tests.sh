#!/bin/sh
# Run the full anquic functional test suite.  Reference-dependent suites
# (ngtcp2 differential) skip when build/oracle is unavailable.
set -eu
cd "$(dirname "$0")/.."

# Bound memory for test binaries in constrained sandboxes.
ulimit -v 2097152 2>/dev/null || true

run() {
  echo "== $*"
  timeout 180 "$@"
}

run ./build/logic_test
run ./build/vectors_test
run ./build/conn_test
run ./build/split_test
run ./build/fuzz_test
run ./build/feature_test
if [ -x build/oracle ] && [ -x build/oracle_tool ]; then
  run python3 tests/diff_test.py
else
  echo "diff_test: skipped (build/oracle or build/oracle_tool unavailable)"
fi
if [ -x build/oracle_session ]; then
  run python3 tests/session_diff.py
else
  echo "session_diff: skipped (build/oracle_session unavailable)"
fi
echo "ALL TESTS PASSED"
