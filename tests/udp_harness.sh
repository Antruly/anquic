#!/bin/sh
# Real UDP loopback transport test using tests/udp_harness.c.
set -eu
cd "$(dirname "$0")/.."
ulimit -v 2000000 2>/dev/null || true

pick_port() {
  python3 - <<'PY'
import socket
s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1",0))
print(s.getsockname()[1])
s.close()
PY
}

run_case() {
  mode="$1"
  sport=$(pick_port)
  if [ "$mode" = "loss" ]; then pport=$(pick_port); fi
  ready=$(mktemp)
  timeout 30 ./build/udp_harness server 0 tests/certs/server.crt tests/certs/server.key >"$ready" 2>"$ready.err" &
  spid=$!
  i=0
  while [ $i -lt 100 ]; do
    if grep -q '^READY ' "$ready" 2>/dev/null; then break; fi
    sleep 0.05
    i=$((i+1))
  done
  sport=$(awk '/^READY /{print $2; exit}' "$ready")
  if [ -z "$sport" ]; then echo "server failed to start"; cat "$ready.err"; kill $spid 2>/dev/null || true; exit 1; fi
  if [ "$mode" = "loss" ]; then
    timeout 30 ./build/udp_harness proxy "$pport" "$sport" 7 >/dev/null 2>&1 &
    ppid=$!
    sleep 0.1
    if ! timeout 30 ./build/udp_harness client "$pport" 5; then kill $spid $ppid 2>/dev/null || true; exit 1; fi
    kill $ppid 2>/dev/null || true
  else
    if ! timeout 30 ./build/udp_harness client "$sport" 5; then kill $spid 2>/dev/null || true; exit 1; fi
  fi
  wait $spid || true
  grep '^PASS\|^SERVER_DONE' "$ready" || true
  rm -f "$ready" "$ready.err"
}

echo "== udp loopback (no loss)"
run_case plain
echo "== udp loopback (proxy drop every 7th datagram)"
run_case loss
echo "UDP HARNESS PASSED"
