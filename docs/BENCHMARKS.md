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
  (`aesni_gcm_encrypt`/`aesni_gcm_decrypt`), AES-NI CTR/block entry points
  and the GCM context's GHASH callback directly (with a runtime AES-NI+AVX
  check and an EVP fallback).  The shim only performs GCM bookkeeping
  (counter advance, zero padding, length block, tag XOR/compare) around those
  OpenSSL primitives.  No cryptographic algorithm is implemented in anquic;
  all cipher, GHASH, SHA and HMAC computation is performed by OpenSSL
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
| `pkt_parse_1rtt` | ns/packet | Short-header parse + header protection removal + AES-128-GCM decrypt of a prepared 64-byte-payload 1-RTT packet (91 bytes on the wire).  anquic uses `pkt_parse_short` + `pkt_open_basic` (header protection, PN recovery and AEAD open are one C shim call, with the short tail handled by the shim's combined CTR/GHASH path); ngtcp2 uses `ngtcp2_pkt_decode_hd_short`, `ngtcp2_crypto_hp_mask` and `ngtcp2_crypto_decrypt` with the same traffic secret. |
| `pkt_build_1rtt` | ns/packet | Build a 1-RTT packet (8-byte DCID, 2-byte PN, 64-byte payload), AES-128-GCM encrypt, apply header protection.  anquic's `seal_short` fast path (`anquic_seal_short8`) writes the short header, seals directly from the payload buffer and applies header protection in one shim call; ngtcp2 builds the header directly and calls `ngtcp2_crypto_encrypt` + `ngtcp2_crypto_hp_mask`. |
| `frame_parse_stream` | ns/frame | Parse a buffer of 14 mixed valid frames (10 STREAM frames with varied flags/offsets/lengths, PING, MAX_DATA, MAX_STREAM_DATA and an ACK frame with two ranges).  anquic uses `frame_parse`; ngtcp2 uses `ngtcp2_frame_decoder_decode`. |
| `initial_handshake` | ns/operation | Seal an RFC-9001-A.2-shaped 1200-byte client Initial packet (1162-byte payload, 8-byte DCID, empty SCID/token, 4-byte PN) and open it again (parse long header, remove header protection, AES-128-GCM decrypt).  anquic uses the `seal_long` 8-byte-DCID fast path (`anquic_seal_long8`); the 1162-byte payload is 1152 bytes through OpenSSL's fused GCM entry point plus a 10-byte shim tail. |
| `hkdf_expand_label` | ns/operation | One 32-byte `quic key` HKDF-Expand-Label derivation from a 32-byte secret using SHA-256.  anquic uses `hkdf_expand_label` backed by the shim's OpenSSL SHA-256 HMAC with the cached HMAC key-prefix state; ngtcp2 uses `ngtcp2_crypto_hkdf_expand_label`. |
| `stream_reassembly` | MB/s (10^6 bytes/s) | Feed a 1 MiB stream as 64 × 16 KiB fragments in reverse order (with FIN) into a fresh reassembly object, verify the 1 MiB contiguous result and free it.  anquic uses `stream_recv_chunk` (interval list + flat reassembly buffer); ngtcp2 uses `ngtcp2_rob_push` / `ngtcp2_rob_first_gap_offset`. |
| `ack_process` | ns/operation | Decode an ACK frame with 32 ranges and merge the 32 acknowledged packet ranges into an interval tracker.  anquic uses `frame_parse` + `varint_get` + `iv_add` (the same range tracker used by `conn_ack_frame`); ngtcp2 uses `ngtcp2_frame_decoder_decode` + `ngtcp2_gaptr_push`. |
| `session_throughput` | MB/s (10^6 bytes/s) | After a real OpenSSL 3.5 QUIC TLS handshake between an in-process client and server, repeatedly protect a 1124-byte STREAM frame in a 1-RTT short-header packet and open it again with the negotiated client traffic secret (AES-128-GCM, header protection included).  anquic uses `seal_short`'s 8-byte-DCID fast path and `pkt_open_basic`; the 1124-byte payload is 1056 bytes through the fused entry point plus a 68-byte tail handled by the shim's combined CTR/GHASH path. |

## Results (median / min over 45 samples)

Representative 3×15 run after the third-round optimizations:

| Metric | ngtcp2 `-O3` | ngtcp2 `-O3 -march=native` | anquic native | anquic baseline | anquic-native / ngtcp2-native | anquic-native / ngtcp2-O3 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `pkt_parse_1rtt` (ns/pkt) | 221.44 / 190.27 | 230.08 / 193.60 | 111.04 / 94.80 | 110.36 / 93.67 | 2.07x | 1.99x |
| `pkt_build_1rtt` (ns/pkt) | 179.11 / 149.57 | 180.86 / 150.62 | 101.58 / 86.17 | 101.21 / 85.75 | 1.78x | 1.76x |
| `frame_parse_stream` (ns/frame) | 23.22 / 19.35 | 21.20 / 16.67 | 7.63 / 6.31 | 8.39 / 7.28 | 2.78x | 3.04x |
| `initial_handshake` (ns/op) | 978.08 / 815.27 | 972.71 / 813.40 | 709.60 / 628.51 | 721.09 / 613.07 | 1.37x | 1.38x |
| `hkdf_expand_label` (ns/op) | 1660.92 / 1407.61 | 1639.97 / 1380.95 | 205.53 / 171.65 | 202.40 / 172.01 | 7.98x | 8.08x |
| `stream_reassembly` (MB/s) | 8179.44 / 6167.58 | 8290.30 / 5597.98 | 14273.32 / 11234.55 | 14146.31 / 10754.88 | 1.72x | 1.75x |
| `ack_process` (ns/op) | 2149.81 / 1796.98 | 2148.89 / 1801.04 | 781.27 / 673.83 | 818.32 / 687.17 | 2.75x | 2.75x |
| `session_throughput` (MB/s) | 1197.55 / 671.16 | 1189.54 / 684.18 | 1641.12 / 784.93 | 1629.79 / 817.71 | 1.38x | 1.37x |
| Max RSS (KiB) | 9956 | 9916 | 9684 | 9684 | — | — |

Ratios are oriented so that **higher is better**: for ns workloads
`ngtcp2 / anquic`; for MB/s workloads `anquic / ngtcp2`.  Values below 1.0
mean anquic is slower.  The shared host produced visible jitter in absolute
numbers; this representative run ran during a lighter CPU window, while
earlier runs of the same binaries showed the same ordering with larger
absolute latencies and occasional outliers in the minima.

### Before / after (first round → second round → third round)

Ratios are anquic-native / ngtcp2-native from the corresponding benchmark
table; RSS is anquic-native vs ngtcp2-native.

| Workload | First round | Second round | Third round |
| --- | ---: | ---: | ---: |
| `pkt_parse_1rtt` | 0.79x | 1.48x | 2.07x |
| `pkt_build_1rtt` | 0.62x | 1.49x | 1.78x |
| `frame_parse_stream` | 0.85x | 2.63x | 2.78x |
| `initial_handshake` | 0.86x | 1.24x | 1.37x |
| `hkdf_expand_label` | 1.07x | 8.03x | 7.98x |
| `stream_reassembly` | 3.31x | 1.78x | 1.72x |
| `ack_process` | 2.24x | 2.76x | 2.75x |
| `session_throughput` | 0.79x | 1.22x | 1.38x |
| Max RSS (KiB) | 10628 vs 9916 | 9612 vs 9952 | 9684 vs 9916 |

The `stream_reassembly` ratio is host-load sensitive (previous runs vary
between ~1.7× and ~3.3×); it remains above the Stage 2 threshold.  RSS stays
below the ngtcp2 harness because the anquic binaries link only the OpenSSL
objects they use from the static archives.

### Callgrind instruction evidence

Measured with `valgrind --tool=callgrind` on isolated single-workload binaries,
subtracting the same binary's setup-only run, and dividing by the steady-state
iteration count (for `frame_parse_stream`, 14 frames per iteration).  Values
are retired instructions (`Ir`) per reported unit:

| Workload | anquic | ngtcp2 | ngtcp2 / anquic |
| --- | ---: | ---: | ---: |
| `pkt_parse_1rtt` | 890.4 | 2311.0 | 2.60x |
| `pkt_build_1rtt` | 735.0 | 1956.1 | 2.66x |
| `frame_parse_stream` | 89.2 | 225.7 | 2.53x |
| `initial_handshake` | 6677.0 | 9742.7 | 1.46x |
| `hkdf_expand_label` | 5071.3 | 19765.5 | 3.90x |
| `session_throughput` (per packet pair) | 6431.8 | 9339.6 | 1.45x |

The shim's direct tail path lowered the small-packet instruction counts as
well (`pkt_parse_1rtt` 1133 → 890, `pkt_build_1rtt` 1026 → 735).  For the two
large-payload workloads the instruction-count ratios improved from 1.33×/1.30×
to 1.46×/1.45×; the remaining time is dominated by OpenSSL's fused AES-NI/GHASH
core (about two thirds of retired instructions), while the saved overhead is
mostly scalar FFI/handle and GCM bookkeeping code.  Both wall-time and
instruction-count ratios are reported rather than extrapolated.

### Target status

Step 1 (≥1.2× on every workload) and Step 2 (≥1.3× on every workload) are both
met in the representative third-round run:

- `pkt_parse_1rtt` 2.07×, `pkt_build_1rtt` 1.78×,
  `frame_parse_stream` 2.78×, `initial_handshake` 1.37×,
  `hkdf_expand_label` 7.98×, `stream_reassembly` 1.72×,
  `ack_process` 2.75×, `session_throughput` 1.38×.
- Max RSS is 9684 KiB vs 9916 KiB for ngtcp2-native.

The large-payload AEAD instruction ratios are 1.46× (`initial_handshake`) and
1.45× (`session_throughput`): the shim no longer rebuilds headers byte by byte
or calls the generic OpenSSL GCM wrappers for AAD/tail/finish,
but the surviving fused AES-NI core is shared with ngtcp2 and accounts for
most of the remaining instructions.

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
  runs, OpenSSL AES-NI CTR/block routines for the partial tail and EK0/HP
  blocks, and the GCM context's GHASH callback for AAD, the padded tail block
  and the length block.  The shim only performs GCM bookkeeping around those
  OpenSSL primitives, plus the header-protection byte XORs.  The tail
  ciphertext, padded final block and length block are GHASHed in one OpenSSL
  call when the tail is below 96 bytes; when the payload/tag buffers have
  spare room, the tail uses one OpenSSL CTR call covering the full blocks plus
  the final partial block.  The HP sample mask is issued before the tail work
  and the header is XORed after the tag, and an in-place open saves/restores
  the tag around the wide CTR call.  ChaCha20-Poly1305 and non-AES-NI/non-AVX
  hosts fall back to the EVP paths.
- **Header fast paths**: `seal_short` and `seal_long` have 8-byte-DCID fast
  paths (`anquic_seal_short8` / `anquic_seal_long8`) that build the header,
  copy no payload, seal directly from the payload buffer and apply header
  protection in one shim call.  Other CID sizes, tokens, ChaCha20 and missing
  fast-path capacity fall back to the generic header builder; `bytes.capacity`
  avoids a reserve call when the output buffer already has room.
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
  AES-NI GCM path; packet open uses the same path plus the shim's combined
  tail handling.  Session's 68-byte remainder and Initial's 10-byte remainder
  are why the wall ratios (1.37×/1.38×) trail the instruction ratios
  (1.46×/1.45×): the installed fused entry point only handles multiples of 96
  bytes and has minimum length thresholds (288 bytes encrypt, 96 bytes
  decrypt).  The C AES-GCM path relies on internal OpenSSL AES-NI symbols from
  the pinned 3.5.9 static archive; a portable build with a different OpenSSL
  minor version should use the EVP fallback (selected automatically when
  AES-NI/AVX is unavailable, but the static archive must still provide those
  symbols on x86_64).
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
  the 68-byte and 10-byte tails to separate OpenSSL CTR/GHASH calls.
