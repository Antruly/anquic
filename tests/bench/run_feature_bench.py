#!/usr/bin/env python3
"""Timing driver for the full-feature benchmark harness.

Protocol: taskset -c 0, internal warmup in the binary, REPEATS passes of
ROUNDS alternating rounds (default 3 x 15 = 45 samples per workload).
Reports median / min for every workload, max RSS and host load average.
"""
import os
import shutil
import statistics
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
BENCH = os.path.join(ROOT, "build")
BINARY = os.path.join(BENCH, "bench_features")
TASKSET = shutil.which("taskset")
TIME = shutil.which("time") or "/usr/bin/time"

WORKLOADS = [
    ("handshake_1rtt", "ns/op", "ns"),
    ("zero_rtt_resume", "ns/op", "ns"),
    ("pkt_protect_large", "ns/op", "ns"),
    ("multistream_burst", "MB/s", "rate"),
    ("loss_recovery_round", "ns/op", "ns"),
    ("migration_cid_round", "ns/op", "ns"),
    ("datagram_roundtrip", "ns/op", "ns"),
    ("retry_handshake", "ns/op", "ns"),
    ("key_update_round", "ns/op", "ns"),
]


def loadavg():
    with open("/proc/loadavg") as f:
        return " ".join(f.read().split()[:3])


def one_run():
    cmd = [BINARY]
    if TASKSET:
        cmd = [TASKSET, "-c", "0"] + cmd
    rss = 0
    if TIME and os.path.exists(TIME):
        tcmd = [TIME, "-f", "MAXRSS_KB %M"] + cmd
        p = subprocess.run(tcmd, cwd=ROOT, capture_output=True, text=True,
                           timeout=180)
        for line in p.stderr.splitlines():
            if line.startswith("MAXRSS_KB "):
                rss = int(line.split()[1])
    else:
        p = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True,
                           timeout=180)
    if p.returncode != 0:
        raise RuntimeError(f"{BINARY} failed ({p.returncode}): {p.stderr[:200]} {p.stdout[:200]}")
    out = {}
    for line in p.stdout.splitlines():
        parts = line.split()
        if len(parts) == 4 and parts[0] == "BENCH":
            name, ns, units = parts[1], int(parts[2]), int(parts[3])
            if units <= 0 or ns <= 0:
                raise RuntimeError(f"invalid measurement: {line}")
            out[name] = (ns, units)
    missing = [w[0] for w in WORKLOADS if w[0] not in out]
    if missing:
        raise RuntimeError(f"missing workloads: {missing}")
    return out, rss


def metric(kind, ns, units):
    if kind == "rate":
        return units * 1000.0 / ns
    return ns / units


def main():
    if not os.path.exists(BINARY):
        print("feature bench: missing build/bench_features; run make bench-features")
        return 1
    repeats = int(os.environ.get("REPEATS", "3"))
    rounds = int(os.environ.get("ROUNDS", "15"))
    load0 = loadavg()
    one_run()  # discarded warmup
    samples = {w: [] for w, _, _ in WORKLOADS}
    rss_max = 0
    for _ in range(repeats):
        for r in range(rounds):
            out, rss = one_run()
            if rss > rss_max:
                rss_max = rss
            for wname, unit, kind in WORKLOADS:
                ns, units = out[wname]
                samples[wname].append(metric(kind, ns, units))
    load1 = loadavg()
    lines = []
    lines.append(f"# anquic full-feature benchmark (repeats={repeats}, rounds={rounds}, "
                 f"samples={repeats*rounds})")
    lines.append(f"# host load: {load0} -> {load1}; cpu pinned to core 0"
                 + (" via taskset" if TASKSET else " (taskset unavailable)"))
    lines.append("workload\tunit\tmedian\tmin\tRSS_KB")
    for wname, unit, _ in WORKLOADS:
        vals = samples[wname]
        lines.append(f"{wname}\t{unit}\t{statistics.median(vals):.2f}\t"
                     f"{min(vals):.2f}\t{rss_max}")
    text = "\n".join(lines)
    print(text)
    try:
        with open(os.path.join(BENCH, "feature_bench_results.tsv"), "w") as f:
            f.write(text + "\n")
    except OSError:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
