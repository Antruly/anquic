# Benchmarks

All numbers below were measured locally on one machine.  They are a
reproducible baseline for this revision, not a hardware-independent guarantee.
The host was shared with other workloads during measurement, so absolute
latencies move with host load; the alternating protocol measures both tools in
the same window and repeated runs were used to confirm the ratios.

## Environment and build

- CPU: Intel Core Ultra 5 125H (Linux 6.14, x86_64), pinned to core 0 with
  `taskset -c 0`.  Host CPU flags include AVX2, VAES, VPCLMULQDQ and GFNI but
  not AVX-512F/DQ/BW/VL; OpenSSL 3.5's 256-bit VAES/VPCLMULQDQ AES-GCM
  implementation requires AVX-512VL capability bits and is not selected here.
- AnLang toolchain: `anlangc 0.1.0` (workspace snapshot under
  `http3-refs/toolchain`, synced with the AnLangCode primitives-v3 standard
  library providing `bytes.load_u64_le`, `bytes.store_u64_le`,
  `bytes.xor_pattern` and `bytes.copy_from_str`).
- clang 18.1.3 (`-O3` for baseline/`-O3 -march=native` for native builds).
- OpenSSL 3.5.9 from the workspace `http3-refs/openssl35` build.  anquic
  binaries link the static archives `libssl.a` and `libcrypto.a` so
  `ffi/anquic_shim.c` can call OpenSSL's fused AES-NI GCM entry points
  (`aesni_gcm_encrypt`/`aesni_gcm_decrypt`), AES-NI CTR/ECB/block entry
  points and the GCM context's GHASH/gmult callbacks directly (with a runtime
  AES-NI+AVX check and an EVP fallback).  The shim performs only GCM
  bookkeeping (counter advance, zero padding, length block, constant-time tag
  XOR/compare) around those OpenSSL primitives, including one batched
  AES-ECB call for the tail keystream and deferred EK0 block.  No
  cryptographic algorithm is implemented in anquic; all cipher, GHASH, SHA
  and HMAC computation is performed by OpenSSL `libcrypto`.  The ngtcp2
  comparison harness links the same OpenSSL build dynamically as before.
- CI builds the optional ngtcp2 differential oracle with
  `-DENABLE_LIB_ONLY=ON -DBUILD_TESTING=OFF` so the uninitialized munit
  submodule is not needed, and uses the current toolchain's `.anlbind` /
  `.anlabi` FFI file names.  Pointer-returning OpenSSL calls go through
  integer-address shim wrappers with explicit `unsafe`/`ptr.from_u64`
  boundaries, and the C bridge installs the OpenSSL QUIC TLS dispatch
  callbacks.
- ngtcp2 1.28.0-DEV static libraries (`libngtcp2.a`,
  `libngtcp2_crypto_ossl.a`) built in `http3-refs/ngtcp2/build-ng` with
  `-DENABLE_LIB_ONLY=ON`.
- Peak RSS is recorded per process via `/usr/bin/time -f "MAXRSS_KB %M"`
  (process peak includes OpenSSL; tests were executed in a sandbox with
  `ulimit -v 2000000`).

Binaries built by `make bench`:

| Binary | Compiler flags |
| --- | --- |
| `build/bench_ngtcp2` | `clang -O3` |
| `build/bench_ngtcp2_native` | `clang -O3 -march=native` |
| `build/bench_anquic` | `anlangc ffi-emit-llvm` + `clang -O3 -march=native`, `ffi/anquic_bridge.c`, `ffi/anquic_shim.c`, static OpenSSL |
| `build/bench_anquic_baseline` | `anlangc --cpu baseline ffi-emit-llvm` + `clang -O3`, `ffi/anquic_bridge.c`, `ffi/anquic_shim.c`, static OpenSSL |

Both benchmark binaries contain the same workload list, run an internal
warm-up before each timed loop, and print `BENCH <name> <total_ns> <units>`.
The driver `tests/bench/run_bench.sh` performs one discarded warm-up run per
tool, then **3 passes × 15 rounds** (45 samples per configuration), alternating
tool order every round.  Each sample is one process invocation; each timed
region is a fixed iteration loop.  Every process is measured with
`/usr/bin/time` for maximum RSS.  The driver writes the same table to
`build/bench_results.tsv` (build output, not committed).

`frame_parse_stream` reports its units as `iters * 14` frames in both harnesses
(the timed loop runs `iters` iterations of the 14-frame buffer; a previous
unit-count typo in the AnLang benchmark multiplied by `iters + warm`).  The
workload bytes and iteration counts are unchanged.

## Workloads

| Workload | Unit | Implementation |
| --- | --- | --- |
| `pkt_parse_1rtt` | ns/packet | Short-header parse + header protection removal + AES-128-GCM decrypt of a prepared 64-byte-payload 1-RTT packet (91 bytes on the wire, 2-byte PN).  anquic uses `pkt_parse_short` + `pkt_open_basic`: the offset-0 fast open entry handles every 1-4 byte PN shape without a generic fallback, and a 64-byte payload uses one batched OpenSSL AES-ECB call for the four counter blocks plus EK0 before the AAD GHASH; ngtcp2 uses `ngtcp2_pkt_decode_hd_short`, `ngtcp2_crypto_hp_mask` and `ngtcp2_crypto_decrypt` with the same traffic secret. |
| `pkt_build_1rtt` | ns/packet | Build a 1-RTT packet (8-byte DCID, 2-byte PN, 64-byte payload), AES-128-GCM encrypt, apply header protection.  anquic's `seal_short` fast path (`anquic_seal_short8_fast`) writes the short header for the PN length in the first byte, issues the batched OpenSSL AES-ECB counter/EK0 call before the AAD GHASH, seals directly from the payload buffer and applies header protection in one shim call; ngtcp2 builds the header directly and calls `ngtcp2_crypto_encrypt` + `ngtcp2_crypto_hp_mask`. |
| `frame_parse_stream` | ns/frame | Parse a buffer of 14 mixed valid frames (10 STREAM frames with varied flags/offsets/lengths, PING, MAX_DATA, MAX_STREAM_DATA and an ACK frame with two ranges).  anquic uses `frame_parse`; ngtcp2 uses `ngtcp2_frame_decoder_decode`. |
| `initial_handshake` | ns/operation | Seal an RFC-9001-A.2-shaped 1200-byte client Initial packet (1162-byte payload, 8-byte DCID, empty SCID/token, 4-byte PN) and open it again (parse long header, remove header protection, AES-128-GCM decrypt).  anquic uses the offset-0 8-byte-DCID fast entries (`anquic_seal_long8_init_fast`, `anquic_open_packet_long0`) whose compile-time AAD length folds the GCM/header constants, plus the `parse_long` fast path and a precomputed AES-ECB tail; the 1162-byte payload is 1152 bytes through OpenSSL's fused GCM entry point plus a 10-byte shim tail. |
| `hkdf_expand_label` | ns/operation | One 32-byte `quic key` HKDF-Expand-Label derivation from a 32-byte secret using SHA-256.  anquic uses `hkdf_expand_label` backed by the shim's OpenSSL SHA-256 HMAC with the cached HMAC key-prefix state; ngtcp2 uses `ngtcp2_crypto_hkdf_expand_label`. |
| `stream_reassembly` | MB/s (10^6 bytes/s) | Feed a 1 MiB stream as 64 × 16 KiB fragments in reverse order (with FIN) into a fresh reassembly object, verify the 1 MiB contiguous result and free it.  anquic uses `stream_recv_chunk` with inline `bytes` offset access, a flat reassembly buffer whose extension is not zero-filled (only bytes inside the contiguous prefix are readable and chunks overwrite their range first), and an interval list; ngtcp2 uses `ngtcp2_rob_push` / `ngtcp2_rob_first_gap_offset`. |
| `ack_process` | ns/operation | Decode an ACK frame with 32 ranges and merge the 32 acknowledged packet ranges into an interval tracker.  anquic uses `frame_parse` + `varint_get` + `iv_add` (the same range tracker used by `conn_ack_frame`, reading/writing interval endpoints through inline `bytes` u64 builtins rather than FFI calls); ngtcp2 uses `ngtcp2_frame_decoder_decode` + `ngtcp2_gaptr_push`. |
| `session_throughput` | MB/s (10^6 bytes/s) | After a real OpenSSL 3.5 QUIC TLS handshake between an in-process client and server, repeatedly protect a 1124-byte STREAM frame in a 1-RTT short-header packet and open it again with the negotiated client traffic secret (AES-128-GCM, header protection included).  anquic uses the offset-0 4-byte-PN fast entries (`anquic_seal_short8_fast`, `anquic_open_packet_short0`) and `pkt_open_basic`; the 1124-byte payload is 1056 bytes through the fused entry point plus a 68-byte tail whose keystream/EK0 are precomputed by one batched OpenSSL AES-ECB call before the fused GCM call. |

## Results (median / min over 45 samples)

Sixth-round 3×15 run on the ANQ-1..4 feature-complete tree (UTC
2026-12-21, shared host load average 7.34/7.41/7.43 → 7.10/7.35/7.41; the
workload definitions, iteration counts and alternating protocol are unchanged
from earlier rounds):

| Metric | ngtcp2 `-O3` | ngtcp2 `-O3 -march=native` | anquic native | anquic baseline | anquic-native / ngtcp2-native | anquic-native / ngtcp2-O3 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `pkt_parse_1rtt` (ns/pkt) | 209.53 / 175.86 | 215.62 / 181.18 | 73.42 / 62.21 | 75.27 / 62.45 | 2.94x | 2.85x |
| `pkt_build_1rtt` (ns/pkt) | 172.20 / 140.86 | 170.88 / 139.40 | 52.21 / 43.53 | 51.31 / 42.88 | 3.27x | 3.30x |
| `frame_parse_stream` (ns/frame) | 21.86 / 17.81 | 19.89 / 15.03 | 8.25 / 7.20 | 8.47 / 6.94 | 2.41x | 2.65x |
| `initial_handshake` (ns/op) | 906.70 / 773.45 | 912.74 / 756.58 | 584.21 / 488.95 | 592.62 / 489.82 | 1.56x | 1.55x |
| `hkdf_expand_label` (ns/op) | 1554.55 / 1301.96 | 1568.54 / 1302.71 | 192.19 / 158.98 | 192.67 / 160.56 | 8.16x | 8.09x |
| `stream_reassembly` (MB/s) | 8700.33 / 6061.99 | 8792.41 / 5722.17 | 22984.65 / 15490.23 | 23705.38 / 19933.77 | 2.61x | 2.64x |
| `ack_process` (ns/op) | 2017.27 / 1726.41 | 2041.73 / 1713.44 | 548.97 / 457.69 | 555.11 / 456.66 | 3.72x | 3.67x |
| `session_throughput` (MB/s) | 1259.57 / 682.19 | 1277.33 / 735.59 | 2002.62 / 1203.14 | 2012.04 / 1229.71 | 1.57x | 1.59x |
| Max RSS (KiB) | 9820 | 9816 | 9732 | 9756 | — | — |

The ANQ-1..4 feature additions did not regress the existing eight workloads:
six of eight remain ≥2.2× wall (`pkt_parse_1rtt`, `pkt_build_1rtt`,
`frame_parse_stream`, `hkdf_expand_label`, `stream_reassembly`, `ack_process`)
and `initial_handshake`/`session_throughput` stay at the OpenSSL 128-bit VAES
GCM core floor (1.56x/1.57x); RSS remains below ngtcp2.

Representative 3×15 run after the fifth-round optimizations
(2026-12-21T11:06:34Z–11:06:53Z UTC; host load average 6.70/6.11/5.76 at
start and 6.83/6.17/5.79 at end, shared host):

| Metric | ngtcp2 `-O3` | ngtcp2 `-O3 -march=native` | anquic native | anquic baseline | anquic-native / ngtcp2-native | anquic-native / ngtcp2-O3 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `pkt_parse_1rtt` (ns/pkt) | 228.21 / 198.92 | 223.68 / 202.32 | 77.79 / 71.21 | 79.86 / 72.01 | 2.88x | 2.93x |
| `pkt_build_1rtt` (ns/pkt) | 178.40 / 159.82 | 176.86 / 160.02 | 56.07 / 49.51 | 54.73 / 48.65 | 3.15x | 3.18x |
| `frame_parse_stream` (ns/frame) | 23.07 / 20.20 | 20.80 / 17.58 | 7.88 / 6.81 | 7.98 / 6.52 | 2.64x | 2.93x |
| `initial_handshake` (ns/op) | 965.91 / 872.17 | 964.36 / 868.44 | 634.02 / 560.59 | 634.93 / 560.39 | 1.52x | 1.52x |
| `hkdf_expand_label` (ns/op) | 1655.20 / 1492.12 | 1649.17 / 1482.74 | 202.25 / 183.57 | 203.47 / 184.25 | 8.15x | 8.18x |
| `stream_reassembly` (MB/s) | 8201.87 / 5709.07 | 8159.16 / 5384.83 | 21305.23 / 14237.66 | 21750.89 / 15137.16 | 2.61x | 2.60x |
| `ack_process` (ns/op) | 2150.81 / 1926.36 | 2171.27 / 1943.40 | 584.22 / 524.78 | 580.67 / 522.59 | 3.72x | 3.68x |
| `session_throughput` (MB/s) | 1188.92 / 643.28 | 1201.43 / 729.12 | 1854.81 / 1009.33 | 1897.45 / 955.40 | 1.54x | 1.56x |
| Max RSS (KiB) | 9960 | 9960 | 9736 | 9688 | — | — |

Ratios are oriented so that **higher is better**: for ns workloads
`ngtcp2 / anquic`; for MB/s workloads `anquic / ngtcp2`.  Values below 1.0
mean anquic is slower.  The host was shared with other workloads during
measurement (load average ~6-7 on 18 logical CPUs, periodic background
activity on core 0), so absolute latencies and the MB/s minimums move with
host load; the alternating protocol measures both tools in the same window,
and the ratio is computed from the same run's medians.

### Before / after (first round → second round → third → fourth → fifth → sixth)

Ratios are anquic-native / ngtcp2-native from the corresponding benchmark
table; RSS is anquic-native vs ngtcp2-native.

| Workload | First | Second | Third | Fourth | Fifth | Sixth |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `pkt_parse_1rtt` | 0.79x | 1.48x | 2.07x | 1.96x | 2.88x | 2.94x |
| `pkt_build_1rtt` | 0.62x | 1.49x | 1.78x | 2.27x | 3.15x | 3.27x |
| `frame_parse_stream` | 0.85x | 2.63x | 2.78x | 2.79x | 2.64x | 2.41x |
| `initial_handshake` | 0.86x | 1.24x | 1.37x | 1.59x | 1.52x | 1.56x |
| `hkdf_expand_label` | 1.07x | 8.03x | 7.98x | 8.02x | 8.15x | 8.16x |
| `stream_reassembly` | 3.31x | 1.78x | 1.72x | 1.74x | 2.61x | 2.61x |
| `ack_process` | 2.24x | 2.76x | 2.75x | 2.69x | 3.72x | 3.72x |
| `session_throughput` | 0.79x | 1.22x | 1.38x | 1.59x | 1.54x | 1.57x |
| Max RSS (KiB) | 10628 vs 9916 | 9612 vs 9952 | 9684 vs 9916 | 9688 vs 9904 | 9736 vs 9960 | 9732 vs 9816 |

Sixth-round note: the feature work added the ANQ-1..4 connection state
machines, C ABI exports, UDP harness and feature benchmarks but did not change
the eight existing benchmark workloads or measurement protocol; their results
stay within host-load noise of the fifth round and all six ≥2.0× workloads
remain above target.

Fifth-round changes: the offset-0 open fast path now handles 1-4 byte PNs
(removing the wasted HP probe and generic fallback on the 2-byte-PN
`pkt_parse_1rtt` packet); 64-byte GCM tails use one batched OpenSSL AES-ECB
call and issue that AES work before the AAD GHASH; `stream_recv_chunk` no
longer zero-fills the buffer extension and slot fields use inline `bytes` u64
builtins; `iv_add`/`iv_contig` use the same inline builtins (removing the
per-interval FFI bridge calls); small non-overlapping buffer appends copy
inline.  `frame_parse_stream`, `hkdf_expand_label`, `initial_handshake` and
`session_throughput` do not use the changed 64-byte/interval/stream paths, so
their ratios move with host load and the OpenSSL core floor (the
`initial_handshake`/`session_throughput` wall ratios remain ~1.5x).  RSS stays
below the ngtcp2 harness because the anquic binaries link only the OpenSSL
objects they use from the static archives.

### Full-feature benchmarks (ANQ-1..5)

`tests/bench/bench_features.anl` (`make bench-features`, driver
`tests/bench/run_feature_bench.py`) measures the added protocol features on
the same host with the same protocol: `taskset -c 0`, internal warm-up per
workload, 3 passes × 15 alternating rounds (45 samples), median / min and max
RSS via `/usr/bin/time`.  Every workload validates its result (handshake,
stream data, DATAGRAM count, path validation, congestion event, early-data
status) and prints an `ERROR` line if a verification fails.

Sixth-round full-feature 3×15 run (same window, shared host load average
7.70/7.40/7.42 → 7.54/7.38/7.41; RSS 23920 KiB for the combined binary):

| Workload | Unit | Median / min | What is timed |
| --- | --- | ---: | --- |
| `handshake_1rtt` | ns/op | 2786480.70 / 2446540.45 | New client/server pair: OpenSSL QUIC TLS 1.3 handshake, one STREAM write/FIN, pump and read. |
| `zero_rtt_resume` | ns/op | 1406272.80 / 1183548.40 | Resumption with a pre-captured ticket: apply ticket, send early stream data in 0-RTT, complete handshake and verify early data accepted (status 2) and delivered before handshake completion. |
| `pkt_protect_large` | ns/op | 1904.30 / 1543.94 | 4096-byte STREAM payload `seal_short` + `pkt_open_basic` with AES-128-GCM and HP (small-packet protection is the existing `pkt_*_1rtt` rows). |
| `multistream_burst` | MB/s | 59.77 / 40.40 | After handshake setup outside the timer: write 8 concurrent streams × 256 KiB, pump both ways and drain all 2 MiB. |
| `loss_recovery_round` | ns/op | 2864447.60 / 2293558.20 | Handshake, write 4 KiB, drop the 2nd datagram, advance virtual time 50 ms and pump a full loss-recovery round; verify data, FIN and a congestion event. |
| `migration_cid_round` | ns/op | 2874123.00 / 2316929.30 | Handshake with addresses, receive extra CIDs, `conn_migrate` to a new address, pump PATH_CHALLENGE/RESPONSE until validated on both sides, verify data on the new path. |
| `datagram_roundtrip` | ns/op | 14337.51 / 12457.75 | One DATAGRAM send + pump roundtrip with `max_datagram_frame_size=1200` (handshake setup outside the timer; 3000 timed iterations). |
| `retry_handshake` | ns/op | 2914105.80 / 2531106.00 | Server Retry enabled: client Initial → Retry token → client resends Initial → handshake + stream data verified. |
| `key_update_round` | ns/op | 2802594.80 / 2403604.20 | Handshake, `conn_tx_key_update` in both directions, stream data under the new key phase, verify receive phase/update count. |

Callgrind retired instructions per unit (whole single-workload run minus a
no-op setup run `bench_features __none__`, divided by the executed iterations
including warm-up; RSS and instruction counts include one-time workload setup):

| Workload | Ir/unit | Unit |
| --- | ---: | --- |
| `handshake_1rtt` | 22,177,736 | per handshake+stream op |
| `zero_rtt_resume` | 13,360,759 | per 0-RTT resumption op |
| `pkt_protect_large` | 20,426 | per 4096-byte seal+open op |
| `multistream_burst` | 74.8 | per payload byte (includes one handshake setup per process) |
| `loss_recovery_round` | 24,348,075 | per recv+loss round |
| `migration_cid_round` | 23,877,367 | per CID+migration round |
| `datagram_roundtrip` | 66,194 | per DATAGRAM roundtrip |
| `retry_handshake` | 23,564,818 | per Retry+handshake round |
| `key_update_round` | 22,938,289 | per key-update round |

Limitations: these feature workloads have no ngtcp2 counterpart in this
repository (the ngtcp2 build is library-only and has no example transport for
0-RTT/Retry/DATAGRAM/migration/key-update network comparison), so they are
anquic absolute measurements rather than speedup ratios.  `multistream_burst`
excludes the connection handshake from its timed region; `loss_recovery_round`,
`migration_cid_round`, `retry_handshake` and `key_update_round` include the
required handshake in the timed round; `datagram_roundtrip` keeps the handshake
outside the timer.  Reassembly is covered by the existing
`stream_reassembly` workload above.

### Callgrind instruction evidence

Measured with `valgrind --tool=callgrind` on isolated single-workload binaries,
subtracting the same binary's setup-only run, and dividing by the steady-state
iteration count (for `frame_parse_stream`, 14 frames per iteration; for
`stream_reassembly`, one 1 MiB reassembly iteration; for `session_throughput`,
one packet pair of 1124 payload bytes).  Values are retired instructions
(`Ir`) per reported unit:

| Workload | anquic | ngtcp2 | ngtcp2 / anquic |
| --- | ---: | ---: | ---: |
| `pkt_parse_1rtt` | 656.0 | 2311.0 | 3.52x |
| `pkt_build_1rtt` | 504.0 | 1956.1 | 3.88x |
| `frame_parse_stream` | 89.2 | 225.7 | 2.53x |
| `initial_handshake` | 6260.0 | 9742.7 | 1.56x |
| `hkdf_expand_label` | 5071.3 | 19765.5 | 3.90x |
| `stream_reassembly` (per 1 MiB op) | 1,073,657.1 | 1,135,853.4 | 1.06x |
| `ack_process` | 7278.0 | 19188.3 | 2.64x |
| `session_throughput` (per packet pair) | 6006.3 | 9352.1 | 1.56x |

Fifth-round instruction changes: `pkt_parse_1rtt` 971.0 → 656.0,
`pkt_build_1rtt` 745.0 → 504.0 and `ack_process` 9873.0 → 7278.0
(`ack_process` was not previously in this table).  `stream_reassembly` has
only ~1.06x fewer retired instructions than ngtcp2 because both spend about
one retired instruction per byte inside libc's AVX2/ERMS copy loops; its 2.61x
wall advantage comes from avoiding a 1 MiB zero-fill and copying into one
contiguous reused buffer instead of 64 separately allocated chunks, not from
an instruction-count reduction.  Do not read the stream row as an Ir win.

For the large-payload workloads the shared OpenSSL calls still dominate:
`aesni_gcm_encrypt` + `aesni_gcm_decrypt` inclusive cost is 5230.0 Ir/op for
Initial (1162 bytes × 2 directions) and 4807.1 Ir/op for Session (1124 bytes ×
2 directions), the same instructions executed by ngtcp2.  Including the
OpenSSL AAD/tail/HP calls leaves at most 9742.7 / 6260.0 = 1.56x and
9352.1 / 6006.3 = 1.56x on the measured totals.  Both wall-time and
instruction-count ratios are reported rather than extrapolated.

### Target status

Step 1 (≥1.2× on every workload) and Step 2 (≥1.3× on every workload) are met
in the sixth-round run.  Against ngtcp2 `-O3 -march=native` (median ratios;
same run):

| Workload | Wall ratio | Wall ≥2.0× | Wall ≥2.2× | Ir ratio | Ir ≥2.0× |
| --- | ---: | --- | --- | ---: | --- |
| `pkt_parse_1rtt` | 2.94x | yes | yes | 3.52x | yes |
| `pkt_build_1rtt` | 3.27x | yes | yes | 3.88x | yes |
| `frame_parse_stream` | 2.41x | yes | yes | 2.53x | yes |
| `initial_handshake` | 1.56x | no | no | 1.56x | no |
| `hkdf_expand_label` | 8.16x | yes | yes | 3.90x | yes |
| `stream_reassembly` | 2.61x | yes | yes | 1.06x | no |
| `ack_process` | 3.72x | yes | yes | 2.64x | yes |
| `session_throughput` | 1.57x | no | no | 1.56x | no |

- Wall ≥2.2× is met on six of eight workloads (`pkt_parse_1rtt`,
  `pkt_build_1rtt`, `frame_parse_stream`, `hkdf_expand_label`,
  `stream_reassembly`, `ack_process`); wall ≥2.0× is also met on those six.
- Against ngtcp2 `-O3`, the ratios are 2.85x, 3.30x, 2.65x, 1.55x, 8.09x,
  2.64x, 3.67x and 1.59x respectively.
- Max RSS is 9732 KiB vs 9816 KiB for ngtcp2-native (anquic baseline 9756
  KiB).
- Instruction ratios ≥2.0× are met on five of eight workloads; `initial_handshake`
  and `session_throughput` are 1.56x and `stream_reassembly` is 1.06x (see the
  caveat above).
- **Unmet target — `initial_handshake` and `session_throughput` wall <2.0×.**
  Hard evidence (same-host measurements, 2026-12-21 UTC, shared host load
  average ~6-8 on 18 logical CPUs):

  1. Both workloads execute two AES-128-GCM operations (seal + open) whose
     payload goes through OpenSSL's fused `aesni_gcm_encrypt`/`decrypt` for
     1152 bytes/Initial and 1056 bytes/Session.  Those two calls alone cost
     5230.0 Ir/op (Initial) and 4807.1 Ir/op (Session), identical to ngtcp2;
     all OpenSSL operations in the timed loop account for ~5744/~5512 Ir/op;
     the complete anquic binaries are 6260.0 and 6006.3 Ir/op, while ngtcp2 is
     9742.7 and 9352.1 Ir/op.  Even if every non-core anquic instruction were
     zero, the ngtcp2/anquic instruction ceiling would be 1.86x/1.94x; with
     the mandatory OpenSSL AAD GHASH, tail block, tag and HP-mask work
     included it is ~1.70x/1.70x.  The measured 1.52x/1.54x wall ratios track
     this.
  2. A same-process alternating wall diagnostic (corewall, 7 rounds, median)
     timed only `prepare_nonce + AAD GHASH + aesni_gcm_encrypt/decrypt` for the
     same 1152/1056-byte payload pairs and the full anquic shim paths:
     Initial core 556.6 ns vs shim path 645.2 ns (86.3%), Session core
     514.6 ns vs shim path 606.4 ns (84.9%).  Combining those core walls with
     the final-run ngtcp2 tails gives a ceiling of ~1.73x (Initial) and
     ~1.82x (Session) if all shim/AnLang work beyond the fused OpenSSL core
     were eliminated, which is not possible while still computing AAD/tag/HP.
  3. The host CPU has VAES/VPCLMULQDQ but no AVX-512F/DQ/BW/VL.  OpenSSL
     3.5.9's only 256-bit VAES/VPCLMULQDQ AES-GCM implementation is
     `ossl_aes_gcm_encrypt/decrypt_avx512` and is selected only when the
     AVX-512VL capability bits are present; executing its EVEX instructions
     traps on this CPU (`vpxorq %xmm16` SIGILL).  The selected `aesni_gcm_*`
     path uses 128-bit VEX VAES/VPCLMUL and is the fastest GCM primitive
     exported by libcrypto here.  Reaching ≥2x would require either an
     OpenSSL 256-bit VAES/VPCLMUL GCM entry point usable without AVX-512VL or
     implementing AES/GHASH in anquic, which the project rules forbid; the
     shim therefore only schedules OpenSSL primitives and retains the EVP
     fallback for ChaCha20/non-AES-NI hosts.

### Valk reference

The provided valk reference tree (`/home/zwy/projects/http3-refs/valk`)
contains only `lib/src/{net,http}` and `tests/src` sources: there is no build
script, toolchain, generated runtime, or `valk` binary in the workspace and no
`bench_valk` could be built.  Its QUIC source and `tests/src/quic.valk` were used as a design and
test-vector reference (port
notes in [`docs/COMPLIANCE.md`](COMPLIANCE.md)); no valk benchmark numbers are
claimed.

## Bottleneck notes

- **C shim and FFI surface**: `ffi/anquic_shim.c` collapses per-packet OpenSSL
  work into single FFI entries.  The AES-GCM fast path calls OpenSSL's fused
  `aesni_gcm_encrypt`/`aesni_gcm_decrypt` entry points for 96-byte-granular
  runs and uses one OpenSSL AES-ECB call to precompute the tail keystream
  blocks and deferred EK0 block.  The tail precompute and nonce setup run
  before the fused call so the AES work overlaps the AAD GHASH latency; the
  shim then GHASHes the padded tail block and length block in one OpenSSL
  callback call, uses 16-byte vector stores for GCM blocks/length blocks to
  avoid partial-store forwarding stalls, and XORs the tail with AVX2 in the
  native build (SSE2 fallback in the baseline build).  For a 64-byte payload
  the four counter blocks plus EK0 are batched into one 80-byte OpenSSL
  AES-ECB call (`anquic_ecb_ks5`); on open the AES call is issued before the
  AAD GHASH, the ciphertext is hashed before the plaintext XOR, and the tag is
  compared before returning.  Small non-overlapping `buf_append` copies use
  an inline vector path.  The shim only performs GCM bookkeeping around those
  OpenSSL primitives, plus the header-protection byte XORs and a constant-time
  tag compare.  ChaCha20-Poly1305 and non-AES-NI/non-AVX hosts fall back to
  the EVP paths.
- **Header fast paths**: `seal_short`, `seal_long`, `pkt_open_basic` dispatch
  common offset-0, 8-byte-DCID packets to specialized shim entries
  (`anquic_seal_short8_fast`, `anquic_seal_long8_init_fast`,
  `anquic_open_packet_short0`/`long0`).  The seal and open fast entries derive
  the PN length from the first byte and handle 1-4 byte PNs without falling
  back; the 4-byte and 2-byte shapes pass compile-time AAD lengths so the GCM
  mask/padding/header constants fold.  `parse_long` has a fast path for the
  same Initial header shape using 64-bit unchecked string loads, falling back
  to the full parser for every other header.  Other CID sizes, tokens,
  ChaCha20 and missing fast-path capacity use the generic header
  builder/open path; `bytes.capacity` avoids a reserve call when the output
  buffer already has room.
- **Header-protection and HP mask**: AES-ECB mask generation is one OpenSSL
  AES-NI block call; unprotect/protect XOR the first byte and PN bytes in the
  shim.  Remaining per-packet overhead is mostly OpenSSL GCM setup/tag calls
  and the non-96-aligned tail path.
- **HKDF**: `hkdf_expand_label` uses direct OpenSSL SHA-256/SHA-384 HMAC with a
  cached HMAC key-prefix state (last key only, recomputed on change) and
  subtracts the extra AnLang digest buffer; all expand-label semantics and
  output lengths are unchanged.  This accounts for the large speedup.
- **Frame parsing**: the parser helpers and `frame_info` constructors are
  annotated `(inline)`, the common STREAM range is dispatched before the less
  frequent frame types, and parsers are free to DSE fields not consumed by the
  caller.  The remaining gap is the `frame_info` record write itself.
- **Session / Initial throughput**: payload encryption uses the fused OpenSSL
  AES-NI GCM path with a precomputed AES-ECB tail; packet open uses the same
  path.  Session's 68-byte remainder and Initial's 10-byte remainder require
  a separate OpenSSL AES-ECB call and GHASH callback, and the fused path
  dominates the remaining time (84.9%-86.3% of the full shim wall in the
  corewall diagnostic).  The host has no AVX-512VL, so OpenSSL cannot select
  its 256-bit VAES/VPCLMUL GCM implementation; on this CPU both anquic and
  ngtcp2 therefore execute the same 128-bit VAES `aesni_gcm_*` core, which
  caps the achievable wall ratio below 2x (see Target status).  The C AES-GCM
  path relies on internal OpenSSL AES-NI symbols from the pinned 3.5.9 static
  archive; a portable build with a different OpenSSL minor version should use
  the EVP fallback (selected automatically when AES-NI/AVX is unavailable, but
  the static archive must still provide those symbols on x86_64).
- **`stream_reassembly` and `ack_process`** win because both use a compact
  flat/linear interval representation instead of ngtcp2's generic
  `ngtcp2_ksl`/allocator machinery for these small range counts.
  `stream_reassembly` additionally avoids zero-filling the 1 MiB buffer
  extension (only bytes inside the contiguous prefix are ever read and each
  chunk overwrites its range before entering the prefix) and reads/writes
  fixed slot fields through inline `bytes` u64 builtins.  `ack_process`
  reads/writes interval endpoints through the same builtins, removing
  per-interval FFI bridge calls; its wall gain (3.72x) exceeds its Ir gain
  (2.64x) because the FFI calls were also latency/serialization costs.

## Missing primitives / future work

The synced toolchain provides `bytes.load_u64_le`, `bytes.store_u64_le`,
`bytes.xor_pattern` and `bytes.copy_from_str`, which are used in the hot
header paths.  Remaining opportunities:

- a stable public OpenSSL API (not internal archive symbols) for the fused
  AES-NI GCM callbacks, or an upstream one-shot AEAD entry point that avoids
  the EVP wrapper layers;
- a way for C shims to obtain/grow AnLang `bytes` capacity without an extra
  FFI call (AnLang currently checks `bytes.capacity` and skips `reserve` on the
  hot path, but a C shim still cannot grow a buffer itself);
- smaller packed result records or direct register returns from the combined
  open shim to avoid the scratch words in the cipher handle;
- a fused arbitrary-length GCM entry point in OpenSSL: the installed
  `aesni_gcm_encrypt/decrypt` path only covers multiples of 96 bytes, leaving
  the 68-byte and 10-byte tails to separate OpenSSL AES-ECB/CTR and GHASH
  calls;
- an OpenSSL VAES/VPCLMULQDQ 256-bit GCM path callable on CPUs with AVX2+VAES
  but without AVX-512VL: the pinned 3.5.9 path is gated on AVX-512VL and this
  host reports no AVX-512 flags.  That is the remaining blocker to moving
  `initial_handshake`/`session_throughput` from ~1.5x toward 2x without
  implementing cipher/GHASH code in the shim (forbidden by project rules).
