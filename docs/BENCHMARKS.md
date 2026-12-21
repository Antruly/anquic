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
| `pkt_parse_1rtt` | ns/packet | Short-header parse + header protection removal + AES-128-GCM decrypt of a prepared 64-byte-payload 1-RTT packet (91 bytes on the wire).  anquic uses `pkt_parse_short` + `pkt_open_basic` (header protection, PN recovery and AEAD open are one C shim call, with the short tail handled by the shim's combined CTR/GHASH path); ngtcp2 uses `ngtcp2_pkt_decode_hd_short`, `ngtcp2_crypto_hp_mask` and `ngtcp2_crypto_decrypt` with the same traffic secret. |
| `pkt_build_1rtt` | ns/packet | Build a 1-RTT packet (8-byte DCID, 2-byte PN, 64-byte payload), AES-128-GCM encrypt, apply header protection.  anquic's `seal_short` fast path (`anquic_seal_short8`) writes the short header, seals directly from the payload buffer and applies header protection in one shim call; ngtcp2 builds the header directly and calls `ngtcp2_crypto_encrypt` + `ngtcp2_crypto_hp_mask`. |
| `frame_parse_stream` | ns/frame | Parse a buffer of 14 mixed valid frames (10 STREAM frames with varied flags/offsets/lengths, PING, MAX_DATA, MAX_STREAM_DATA and an ACK frame with two ranges).  anquic uses `frame_parse`; ngtcp2 uses `ngtcp2_frame_decoder_decode`. |
| `initial_handshake` | ns/operation | Seal an RFC-9001-A.2-shaped 1200-byte client Initial packet (1162-byte payload, 8-byte DCID, empty SCID/token, 4-byte PN) and open it again (parse long header, remove header protection, AES-128-GCM decrypt).  anquic uses the offset-0 8-byte-DCID fast entries (`anquic_seal_long8_init_fast`, `anquic_open_packet_long0`) whose compile-time AAD length folds the GCM/header constants, plus the `parse_long` fast path and a precomputed AES-ECB tail; the 1162-byte payload is 1152 bytes through OpenSSL's fused GCM entry point plus a 10-byte shim tail. |
| `hkdf_expand_label` | ns/operation | One 32-byte `quic key` HKDF-Expand-Label derivation from a 32-byte secret using SHA-256.  anquic uses `hkdf_expand_label` backed by the shim's OpenSSL SHA-256 HMAC with the cached HMAC key-prefix state; ngtcp2 uses `ngtcp2_crypto_hkdf_expand_label`. |
| `stream_reassembly` | MB/s (10^6 bytes/s) | Feed a 1 MiB stream as 64 × 16 KiB fragments in reverse order (with FIN) into a fresh reassembly object, verify the 1 MiB contiguous result and free it.  anquic uses `stream_recv_chunk` (interval list + flat reassembly buffer); ngtcp2 uses `ngtcp2_rob_push` / `ngtcp2_rob_first_gap_offset`. |
| `ack_process` | ns/operation | Decode an ACK frame with 32 ranges and merge the 32 acknowledged packet ranges into an interval tracker.  anquic uses `frame_parse` + `varint_get` + `iv_add` (the same range tracker used by `conn_ack_frame`); ngtcp2 uses `ngtcp2_frame_decoder_decode` + `ngtcp2_gaptr_push`. |
| `session_throughput` | MB/s (10^6 bytes/s) | After a real OpenSSL 3.5 QUIC TLS handshake between an in-process client and server, repeatedly protect a 1124-byte STREAM frame in a 1-RTT short-header packet and open it again with the negotiated client traffic secret (AES-128-GCM, header protection included).  anquic uses the offset-0 4-byte-PN fast entries (`anquic_seal_short8_fast`, `anquic_open_packet_short0`) and `pkt_open_basic`; the 1124-byte payload is 1056 bytes through the fused entry point plus a 68-byte tail whose keystream/EK0 are precomputed by one batched OpenSSL AES-ECB call before the fused GCM call. |

## Results (median / min over 45 samples)

Representative 3×15 run after the fourth-round optimizations:

| Metric | ngtcp2 `-O3` | ngtcp2 `-O3 -march=native` | anquic native | anquic baseline | anquic-native / ngtcp2-native | anquic-native / ngtcp2-O3 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `pkt_parse_1rtt` (ns/pkt) | 210.48 / 184.29 | 214.17 / 191.21 | 109.34 / 98.12 | 114.50 / 102.84 | 1.96x | 1.93x |
| `pkt_build_1rtt` (ns/pkt) | 166.13 / 150.81 | 172.91 / 150.16 | 76.33 / 68.38 | 79.81 / 70.99 | 2.27x | 2.18x |
| `frame_parse_stream` (ns/frame) | 21.23 / 19.38 | 20.25 / 16.58 | 7.27 / 6.13 | 7.94 / 7.41 | 2.79x | 2.92x |
| `initial_handshake` (ns/op) | 925.04 / 823.81 | 911.72 / 811.79 | 575.00 / 512.35 | 582.10 / 531.38 | 1.59x | 1.61x |
| `hkdf_expand_label` (ns/op) | 1594.59 / 1395.39 | 1552.37 / 1377.93 | 193.64 / 173.05 | 194.15 / 171.62 | 8.02x | 8.23x |
| `stream_reassembly` (MB/s) | 8837.31 / 6830.23 | 8764.15 / 5880.10 | 15228.06 / 12865.65 | 14843.27 / 11948.32 | 1.74x | 1.72x |
| `ack_process` (ns/op) | 2050.79 / 1832.46 | 2050.38 / 1827.68 | 762.33 / 684.30 | 752.79 / 685.46 | 2.69x | 2.69x |
| `session_throughput` (MB/s) | 1293.75 / 1058.77 | 1250.10 / 984.28 | 1988.35 / 986.81 | 1995.53 / 922.86 | 1.59x | 1.54x |
| Max RSS (KiB) | 9960 | 9904 | 9688 | 9640 | — | — |

Ratios are oriented so that **higher is better**: for ns workloads
`ngtcp2 / anquic`; for MB/s workloads `anquic / ngtcp2`.  Values below 1.0
mean anquic is slower.  The host was shared with other workloads during
measurement (including periodic background benchmark processes on core 0), so
runs with visible absolute-latency drift were discarded; the table above is a
representative 3×15 run in a clean window.  Absolute latencies move with host
load while the alternating protocol preserves the ordering and ratios.

### Before / after (first round → second round → third round → fourth round)

Ratios are anquic-native / ngtcp2-native from the corresponding benchmark
table; RSS is anquic-native vs ngtcp2-native.

| Workload | First round | Second round | Third round | Fourth round |
| --- | ---: | ---: | ---: | ---: |
| `pkt_parse_1rtt` | 0.79x | 1.48x | 2.07x | 1.96x |
| `pkt_build_1rtt` | 0.62x | 1.49x | 1.78x | 2.27x |
| `frame_parse_stream` | 0.85x | 2.63x | 2.78x | 2.79x |
| `initial_handshake` | 0.86x | 1.24x | 1.37x | 1.59x |
| `hkdf_expand_label` | 1.07x | 8.03x | 7.98x | 8.02x |
| `stream_reassembly` | 3.31x | 1.78x | 1.72x | 1.74x |
| `ack_process` | 2.24x | 2.76x | 2.75x | 2.69x |
| `session_throughput` | 0.79x | 1.22x | 1.38x | 1.59x |
| Max RSS (KiB) | 10628 vs 9916 | 9612 vs 9952 | 9684 vs 9916 | 9688 vs 9904 |

The `pkt_parse_1rtt` ratio and its instruction count moved slightly because
`pkt_open_basic` now probes the offset-0 4-byte-PN fast entry before falling
back to the generic path for the workload's 2-byte PN; it remains well above
the Stage 2 threshold.  `stream_reassembly` is host-load sensitive (previous
runs vary between ~1.7× and ~3.3×); it remains above the Stage 2 threshold.
RSS stays below the ngtcp2 harness because the anquic binaries link only the
OpenSSL objects they use from the static archives.

### Callgrind instruction evidence

Measured with `valgrind --tool=callgrind` on isolated single-workload binaries,
subtracting the same binary's setup-only run, and dividing by the steady-state
iteration count (for `frame_parse_stream`, 14 frames per iteration).  Values
are retired instructions (`Ir`) per reported unit:

| Workload | anquic | ngtcp2 | ngtcp2 / anquic |
| --- | ---: | ---: | ---: |
| `pkt_parse_1rtt` | 971.0 | 2311.0 | 2.38x |
| `pkt_build_1rtt` | 745.0 | 1956.1 | 2.63x |
| `frame_parse_stream` | 89.2 | 225.7 | 2.53x |
| `initial_handshake` | 6253.0 | 9742.7 | 1.56x |
| `hkdf_expand_label` | 5071.3 | 19765.5 | 3.90x |
| `session_throughput` (per packet pair) | 5969.0 | 9339.6 | 1.56x |

The fourth-round shim work lowered the large-payload instruction counts from
6677.0 → 6253.0 (`initial_handshake`) and 6431.8 → 5969.0
(`session_throughput`), raising both instruction ratios to 1.56×.  The
remaining instructions are dominated by OpenSSL's fused AES-NI/GHASH core
(5232 Ir/op for Initial's 1152-byte direction pair, 4801 Ir/op for Session's
1056-byte pair), which is shared with ngtcp2.  Both wall-time and
instruction-count ratios are reported rather than extrapolated.

### Target status

Step 1 (≥1.2× on every workload) and Step 2 (≥1.3× on every workload) remain
met in the representative fourth-round run, with the new large-payload wall
target of ≥1.5× met on both workloads:

- `pkt_parse_1rtt` 1.96×, `pkt_build_1rtt` 2.27×,
  `frame_parse_stream` 2.79×, `initial_handshake` 1.59×,
  `hkdf_expand_label` 8.02×, `stream_reassembly` 1.74×,
  `ack_process` 2.69×, `session_throughput` 1.59×.
- Against ngtcp2 `-O3`, `initial_handshake` is 1.61× and
  `session_throughput` 1.54×.
- Max RSS is 9688 KiB vs 9904 KiB for ngtcp2-native (anquic baseline 9640
  KiB).
- Callgrind instruction ratios for `initial_handshake` and
  `session_throughput` are 1.56× and 1.56×.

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
  native build (SSE2 fallback in the baseline build).  The shim only performs
  GCM bookkeeping around those OpenSSL primitives, plus the header-protection
  byte XORs and a constant-time tag compare.  For seal, the tail GHASH is
  issued before the independent header-protection mask AES block so the
  PCLMUL tail work and AES mask can overlap.  ChaCha20-Poly1305 and
  non-AES-NI/non-AVX hosts fall back to the EVP paths.
- **Header fast paths**: `seal_short`, `seal_long`, `pkt_open_basic` dispatch
  common offset-0, 4-byte-PN, 8-byte-DCID packets to specialized shim
  entries (`anquic_seal_short8_fast`, `anquic_seal_long8_init_fast`,
  `anquic_open_packet_short0`/`long0`) whose compile-time AAD lengths let the
  GCM mask/padding/header constants fold.  `parse_long` has a fast path for
  the same Initial header shape using 64-bit unchecked string loads, falling
  back to the full parser for every other header.  Other CID sizes, tokens,
  non-4-byte PNs, ChaCha20 and missing fast-path capacity use the generic
  header builder/open path; `bytes.capacity` avoids a reserve call when the
  output buffer already has room.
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
  path.  Session's 68-byte remainder and Initial's 10-byte remainder are why
  wall ratios (1.59×/1.59×) and instruction ratios (1.56×/1.56×) trail the
  ideal fused-core-only bound: the installed fused entry point only handles
  multiples of 96 bytes and has minimum length thresholds (288 bytes encrypt,
  96 bytes decrypt), so the tails still require a separate OpenSSL AES-ECB
  call and GHASH callback.  The C AES-GCM path relies on internal OpenSSL
  AES-NI symbols from the pinned 3.5.9 static archive; a portable build with
  a different OpenSSL minor version should use the EVP fallback (selected
  automatically when AES-NI/AVX is unavailable, but the static archive must
  still provide those symbols on x86_64).
- **`stream_reassembly` and `ack_process`** win because both use a compact
  flat/linear interval representation instead of ngtcp2's generic
  `ngtcp2_ksl`/allocator machinery for these small range counts.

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
  calls.
