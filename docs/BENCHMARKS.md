# Benchmarks

All numbers below were measured locally on one machine.  They are a
reproducible baseline for this revision, not a hardware-independent guarantee.
The host was shared with other workloads during measurement, so absolute
latencies move with host load; the alternating protocol measures both tools in
the same window and repeated runs were used to confirm the ratios.

## Environment and build

- CPU: Intel Core Ultra 5 125H (Linux 6.14, x86_64), pinned to core 0 with
  `taskset -c 0`.
- AnLang toolchain: `anlangc 0.1.0` (workspace snapshot under
  `http3-refs/toolchain`, synced with the AnLangCode primitives-v3 standard
  library providing `bytes.load_u64_le`, `bytes.store_u64_le`,
  `bytes.xor_pattern` and `bytes.copy_from_str`).
- clang 18.1.3 (`-O3` for baseline/`-O3 -march=native` for native builds).
- OpenSSL 3.5.9 from the workspace `http3-refs/openssl35` build.  anquic
  binaries link the static archives `libssl.a` and `libcrypto.a` so
  `ffi/anquic_shim.c` can call OpenSSL's low-level `CRYPTO_gcm128_*` routines
  and x86_64 AES-NI assembly entry points directly (with a runtime AES-NI
  check and an EVP fallback).  No cryptographic primitive is implemented in
  anquic; all cipher, GHASH, SHA and HMAC work is performed by OpenSSL
  `libcrypto`.  The ngtcp2 comparison harness links the same OpenSSL build
  dynamically as before.
- ngtcp2 1.28.0-DEV static libraries (`libngtcp2.a`,
  `libngtcp2_crypto_ossl.a`) built in `http3-refs/ngtcp2/build-ng` with
  `-DENABLE_LIB_ONLY=ON`.
- Peak RSS is recorded per process via `/usr/bin/time -f "MAXRSS_KB %M"`
  (process peak includes OpenSSL; tests were executed in a sandbox with
  `ulimit -v 2097152`).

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
| `pkt_parse_1rtt` | ns/packet | Short-header parse + header protection removal + AES-128-GCM decrypt of a prepared 64-byte-payload 1-RTT packet (91 bytes on the wire).  anquic uses `pkt_parse_short` + `pkt_open_basic` (header protection, PN recovery and AEAD open are one C shim call); ngtcp2 uses `ngtcp2_pkt_decode_hd_short`, `ngtcp2_crypto_hp_mask` and `ngtcp2_crypto_decrypt` with the same traffic secret. |
| `pkt_build_1rtt` | ns/packet | Build a 1-RTT packet (8-byte DCID, 2-byte PN, 64-byte payload), AES-128-GCM encrypt, apply header protection.  anquic uses `seal_short` (one shim call encrypts from the payload buffer directly into the packet and applies header protection); ngtcp2 builds the header directly and calls `ngtcp2_crypto_encrypt` + `ngtcp2_crypto_hp_mask`. |
| `frame_parse_stream` | ns/frame | Parse a buffer of 14 mixed valid frames (10 STREAM frames with varied flags/offsets/lengths, PING, MAX_DATA, MAX_STREAM_DATA and an ACK frame with two ranges).  anquic uses `frame_parse`; ngtcp2 uses `ngtcp2_frame_decoder_decode`. |
| `initial_handshake` | ns/operation | Seal an RFC-9001-A.2-shaped 1200-byte client Initial packet (1162-byte payload, 8-byte DCID, empty SCID/token, 4-byte PN) and open it again (parse long header, remove header protection, AES-128-GCM decrypt). |
| `hkdf_expand_label` | ns/operation | One 32-byte `quic key` HKDF-Expand-Label derivation from a 32-byte secret using SHA-256.  anquic uses `hkdf_expand_label` backed by the shim's OpenSSL SHA-256 HMAC with the cached HMAC key-prefix state; ngtcp2 uses `ngtcp2_crypto_hkdf_expand_label`. |
| `stream_reassembly` | MB/s (10^6 bytes/s) | Feed a 1 MiB stream as 64 × 16 KiB fragments in reverse order (with FIN) into a fresh reassembly object, verify the 1 MiB contiguous result and free it.  anquic uses `stream_recv_chunk` (interval list + flat reassembly buffer); ngtcp2 uses `ngtcp2_rob_push` / `ngtcp2_rob_first_gap_offset`. |
| `ack_process` | ns/operation | Decode an ACK frame with 32 ranges and merge the 32 acknowledged packet ranges into an interval tracker.  anquic uses `frame_parse` + `varint_get` + `iv_add` (the same range tracker used by `conn_ack_frame`); ngtcp2 uses `ngtcp2_frame_decoder_decode` + `ngtcp2_gaptr_push`. |
| `session_throughput` | MB/s (10^6 bytes/s) | After a real OpenSSL 3.5 QUIC TLS handshake between an in-process client and server, repeatedly protect a 1124-byte STREAM frame in a 1-RTT short-header packet and open it again with the negotiated client traffic secret (AES-128-GCM, header protection included). |

## Results (median / min over 45 samples)

Representative 3×15 run after the second-round optimizations:

| Metric | ngtcp2 `-O3` | ngtcp2 `-O3 -march=native` | anquic native | anquic baseline | anquic-native / ngtcp2-native | anquic-native / ngtcp2-O3 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `pkt_parse_1rtt` (ns/pkt) | 210.17 / 173.34 | 210.96 / 175.27 | 142.92 / 119.33 | 144.02 / 119.32 | 1.48x | 1.47x |
| `pkt_build_1rtt` (ns/pkt) | 168.51 / 138.91 | 167.53 / 138.85 | 112.46 / 93.86 | 113.96 / 93.59 | 1.49x | 1.50x |
| `frame_parse_stream` (ns/frame) | 21.85 / 17.66 | 18.76 / 15.00 | 7.13 / 5.50 | 8.23 / 6.72 | 2.63x | 3.07x |
| `initial_handshake` (ns/op) | 915.78 / 754.95 | 907.09 / 750.80 | 731.17 / 604.76 | 726.98 / 602.21 | 1.24x | 1.25x |
| `hkdf_expand_label` (ns/op) | 1565.74 / 1295.51 | 1546.54 / 1279.73 | 192.61 / 158.29 | 193.28 / 159.04 | 8.03x | 8.13x |
| `stream_reassembly` (MB/s) | 8714.53 / 7978.86 | 8732.73 / 5730.38 | 15531.73 / 13515.37 | 15292.31 / 13002.69 | 1.78x | 1.78x |
| `ack_process` (ns/op) | 2044.33 / 1662.96 | 2060.27 / 1678.59 | 745.65 / 617.17 | 773.37 / 623.00 | 2.76x | 2.74x |
| `session_throughput` (MB/s) | 1269.46 / 991.88 | 1257.13 / 1180.80 | 1531.02 / 1344.45 | 1525.46 / 886.84 | 1.22x | 1.21x |
| Max RSS (KiB) | 9952 | 9952 | 9612 | 9620 | — | — |

Ratios are oriented so that **higher is better**: for ns workloads
`ngtcp2 / anquic`; for MB/s workloads `anquic / ngtcp2`.  Values below 1.0
mean anquic is slower.  The shared host produced visible jitter in absolute
numbers (medians sometimes approach 2× the minima for memory-bound and
packet-protection workloads); an earlier 3×15 run of the same binaries showed
the same Step 1 status with larger margins on several rows.

### Before / after (first round → second round)

First-round ratios are from the previous `docs/BENCHMARKS.md` revision
(ngtcp2-native / anquic-native); second-round ratios are from the table above.

| Workload | First round | Second round |
| --- | ---: | ---: |
| `pkt_parse_1rtt` | 0.79x | 1.48x |
| `pkt_build_1rtt` | 0.62x | 1.49x |
| `frame_parse_stream` | 0.85x | 2.63x |
| `initial_handshake` | 0.86x | 1.24x |
| `hkdf_expand_label` | 1.07x | 8.03x |
| `stream_reassembly` | 3.31x | 1.78x |
| `ack_process` | 2.24x | 2.76x |
| `session_throughput` | 0.79x | 1.22x |
| Max RSS (KiB) | 10628 vs 9916 | 9612 vs 9952 |

The `stream_reassembly` ratio is host-load sensitive (the first-round run and
second-round runs vary between ~1.7× and ~3.3×); it remains above the Step 1
threshold.  RSS is now below the ngtcp2 harness because the anquic binaries
link only the OpenSSL objects they use from the static archives.

### Callgrind instruction evidence

Measured with `valgrind --tool=callgrind` on isolated single-workload binaries,
subtracting the same binary's setup-only run, and dividing by the steady-state
iteration count (for `frame_parse_stream`, 14 frames per iteration).  Values
are retired instructions (`Ir`) per reported unit:

| Workload | anquic | ngtcp2 | ngtcp2 / anquic |
| --- | ---: | ---: | ---: |
| `pkt_parse_1rtt` | 1133.0 | 2311.0 | 2.04x |
| `pkt_build_1rtt` | 1026.1 | 1956.1 | 1.91x |
| `frame_parse_stream` | 89.2 | 225.7 | 2.53x |
| `initial_handshake` | 7304.0 | 9742.7 | 1.33x |
| `hkdf_expand_label` | 5071.3 | 19765.5 | 3.90x |
| `session_throughput` (per packet pair) | 7164.5 | 9323.7 | 1.30x |

The instruction-count ratios are larger than the wall-time ratios for the
large-payload AEAD paths because the remaining time is dominated by OpenSSL's
fused AES-NI/GHASH core instructions, while the saved overhead is scalar
FFI/handle code; both ratios are reported rather than extrapolated.

### Target status

Step 1 (≥1.2× on every workload) is met in the representative run:

- `pkt_parse_1rtt` 1.48×, `pkt_build_1rtt` 1.49×,
  `frame_parse_stream` 2.63×, `initial_handshake` 1.24×,
  `hkdf_expand_label` 8.03×, `stream_reassembly` 1.78×,
  `ack_process` 2.76×, `session_throughput` 1.22×.
- Max RSS is 9612 KiB vs 9952 KiB for ngtcp2-native.

Step 2 (≥1.3×) is met for `pkt_parse_1rtt`, `pkt_build_1rtt`,
`frame_parse_stream`, `hkdf_expand_label`, `stream_reassembly` and
`ack_process`; `initial_handshake` (1.24×) and `session_throughput` (1.22×)
remain below 1.3× because their large-payload AES-GCM core is the same OpenSSL
AES-NI/GHASH assembly path used by ngtcp2.

### Valk reference

The provided valk reference tree (`/home/zwy/projects/http3-refs/valk`)
contains only `lib/src/{net,http}` and `tests/src` sources: there is no build
script, toolchain, generated runtime, or `valk` binary in the workspace and no
`bench_valk` could be built.  Its QUIC source and `tests/src/quic.valk` were
used as a design and test-vector reference (port notes in
[`docs/COMPLIANCE.md`](COMPLIANCE.md)); no valk benchmark numbers are claimed.

## Bottleneck notes

- **C shim and FFI surface**: `ffi/anquic_shim.c` collapses per-packet OpenSSL
  EVP sequences into single FFI entries.  `anquic_seal_packet` copies no
  payload before sealing on the AES path: OpenSSL GCM encrypts from the
  AnLang payload buffer directly into the packet buffer, then the shim applies
  header protection.  `anquic_open_packet` removes header protection,
  reconstructs the packet number and opens the payload in one call.  AES-GCM
  uses OpenSSL `CRYPTO_gcm128_*` plus the x86_64 AES-NI assembly entry points
  from the pinned OpenSSL static archive; the fused `aesni_gcm_encrypt/decrypt`
  path handles 96-byte-aligned runs and the generic low-level path handles the
  remainder (for the session workload, 1124 bytes leave a 68-byte tail).
  ChaCha20-Poly1305 and non-AES-NI hosts fall back to the EVP paths.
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
  AES-NI GCM path; packet open uses the same path plus OpenSSL's low-level
  remainder update.  Session's 68-byte remainder is why its wall ratio is
  closer to 1.2× than the instruction ratio.  The C AES-GCM path relies on
  internal OpenSSL AES-NI symbols from the pinned 3.5.9 static archive; a
  portable build with a different OpenSSL minor version should use the EVP
  fallback (it is selected automatically when AES-NI is unavailable, but the
  static archive must still provide those symbols on x86_64).
- **`stream_reassembly` and `ack_process`** win because both use a compact
  flat/linear interval representation instead of ngtcp2's generic
  `ngtcp2_ksl`/allocator machinery for these small range counts.

## Missing primitives / future work

The synced toolchain now provides `bytes.load_u64_le`, `bytes.store_u64_le`,
`bytes.xor_pattern` and `bytes.copy_from_str`, which are used in the hot
header paths.  Remaining opportunities:

- a stable public OpenSSL API (not internal archive symbols) for the fused
  AES-NI GCM callbacks, or an upstream one-shot AEAD entry point that avoids
  the EVP wrapper layers;
- a way for C shims to obtain/grow AnLang `bytes` capacity without an extra
  FFI call, removing the remaining `bytes.reserve` boundary crossing in seal;
- smaller packed result records or direct register returns from the combined
  open shim to avoid the scratch words in the cipher handle;
- removal of the remaining 96-byte-block tail path in OpenSSL's fused GCM
  assembly (visible in `session_throughput` and `initial_handshake`).
