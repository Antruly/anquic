#!/usr/bin/env python3
"""Alternating benchmark driver for anquic vs ngtcp2.

Protocol: taskset -c 0, internal warmup in each binary, REPEATS passes of
ROUNDS alternating rounds (default 3 x 15 = 45 samples per configuration).
Reports median / min for every workload, plus max RSS.
"""
import os
import shutil
import statistics
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
BENCH = os.path.join(ROOT, "build")
TASKSET = shutil.which("taskset")
TIME = shutil.which("time") or "/usr/bin/time"

TOOLS = [
    ("ngtcp2-o3", os.path.join(BENCH, "bench_ngtcp2")),
    ("ngtcp2-native", os.path.join(BENCH, "bench_ngtcp2_native")),
    ("anquic-native", os.path.join(BENCH, "bench_anquic")),
    ("anquic-baseline", os.path.join(BENCH, "bench_anquic_baseline")),
]

WORKLOADS = [
    ("pkt_parse_1rtt", "ns/op", "ops"),
    ("pkt_build_1rtt", "ns/op", "ops"),
    ("frame_parse_stream", "ns/frame", "frames"),
    ("initial_handshake", "ns/op", "ops"),
    ("hkdf_expand_label", "ns/op", "ops"),
    ("stream_reassembly", "MB/s", "rate"),
    ("ack_process", "ns/op", "ops"),
    ("session_throughput", "MB/s", "rate"),
]


def one_run(binary):
    cmd = [binary]
    if TASKSET:
        cmd = [TASKSET, "-c", "0"] + cmd
    # Capture max RSS of the child with /usr/bin/time.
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
        raise RuntimeError(f"{binary} failed ({p.returncode}): {p.stderr[:200]}")
    out = {}
    for line in p.stdout.splitlines():
        parts = line.split()
        if len(parts) == 4 and parts[0] == "BENCH":
            name = parts[1]
            ns = int(parts[2])
            units = int(parts[3])
            if units <= 0 or ns <= 0:
                raise RuntimeError(f"invalid measurement: {line}")
            out[name] = (ns, units)
    missing = [w[0] for w in WORKLOADS if w[0] not in out]
    if missing:
        raise RuntimeError(f"{binary} missing workloads: {missing}")
    return out, rss


def metric(name, kind, ns, units):
    if kind == "rate":
        # MB/s with MB = 1e6 bytes
        return units * 1000.0 / ns
    return ns / units


def main():
    repeats = int(os.environ.get("REPEATS", "3"))
    rounds = int(os.environ.get("ROUNDS", "15"))
    avail = [(n, p) for n, p in TOOLS if os.path.exists(p)]
    if not avail:
        print("bench: no benchmark binaries; run make bench-build first")
        return 1

    def loadavg():
        with open("/proc/loadavg") as f:
            return " ".join(f.read().split()[:3])

    load0 = loadavg()
    # Warmup (discarded).
    for name, path in avail:
        one_run(path)

    samples = {n: {w: [] for w, _, _ in WORKLOADS} for n, _ in avail}
    rss_max = {n: 0 for n, _ in avail}
    pass_medians = {n: [] for n, _ in avail}

    for _ in range(repeats):
        pass_samples = {n: {w: [] for w, _, _ in WORKLOADS} for n, _ in avail}
        for r in range(rounds):
            order = avail if (r % 2 == 0) else list(reversed(avail))
            for name, path in order:
                out, rss = one_run(path)
                if rss > rss_max[name]:
                    rss_max[name] = rss
                for wname, _, kind in WORKLOADS:
                    ns, units = out[wname]
                    val = metric(wname, kind, ns, units)
                    samples[name][wname].append(val)
                    pass_samples[name][wname].append(val)
        for name, _ in avail:
            pass_medians[name].append({
                w: statistics.median(pass_samples[name][w]) for w, _, _ in WORKLOADS
            })

    load1 = loadavg()
    lines = []
    lines.append(f"# host load: {load0} -> {load1}")
    lines.append(f"# anquic vs ngtcp2 benchmark (repeats={repeats}, rounds={rounds}, "
                 f"samples={repeats*rounds})")
    lines.append("# host cpu pinned to core 0" + (" via taskset" if TASKSET else " (taskset unavailable)"))
    header = "metric\t" + "\t".join(w for w, _, _ in WORKLOADS) + "\tRSS_KB"
    lines.append(header)
    for name, _ in avail:
        med = []
        mins = []
        for wname, _, _ in WORKLOADS:
            vals = samples[name][wname]
            med.append(statistics.median(vals))
            mins.append(min(vals))
        unitline = [f"{m:.2f} / {mi:.2f}" for m, mi in zip(med, mins)]
        lines.append(f"{name}-median/min\t" + "\t".join(unitline) + f"\t{rss_max[name]}")
    # Ratios anquic-native vs ngtcp2-native / ngtcp2-o3 (higher is better).
    if "anquic-native" in samples and "ngtcp2-native" in samples:
        ratios = []
        ratios_o3 = []
        for wname, _, _ in WORKLOADS:
            am = statistics.median(samples["anquic-native"][wname])
            nm = statistics.median(samples["ngtcp2-native"][wname])
            rat = am / nm if wname in ("stream_reassembly", "session_throughput") else nm / am
            ratios.append(rat)
            if "ngtcp2-o3" in samples:
                no3 = statistics.median(samples["ngtcp2-o3"][wname])
                r3 = am / no3 if wname in ("stream_reassembly", "session_throughput") else no3 / am
                ratios_o3.append(r3)
            else:
                ratios_o3.append(float("nan"))
        lines.append("anquic-native/ngtcp2-native\t" + "\t".join(f"{r:.2f}x" for r in ratios))
        lines.append("anquic-native/ngtcp2-o3\t" + "\t".join(f"{r:.2f}x" for r in ratios_o3))

    text = "\n".join(lines)
    print(text)
    outpath = os.path.join(BENCH, "bench_results.tsv")
    try:
        with open(outpath, "w") as f:
            f.write(text + "\n")
    except OSError:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
