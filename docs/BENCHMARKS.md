# Benchmarks

All numbers below were measured locally on one machine.  They are a
reproducible baseline for this revision, not a hardware-independent guarantee.

## Environment and build

- CPU: Intel Core Ultra 5 125H (Linux 6.14, x86_64), pinned to core 0 with
  `taskset -c 0`.
- AnLang toolchain: `anlangc 0.1.0` (workspace snapshot under
  `http3-refs/toolchain`).
- clang 18.1.3 (`-O3` for baseline/`-O3 -march=native` for native builds).
- OpenSSL 3.5.9, linked from the workspace `http3-refs/openssl35` build
  (`libssl.so.3`, `libcrypto.so.3`).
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
| `build/bench_anquic` | `anlangc ffi-emit-llvm` + `clang -O3 -march=native` |
| `build/bench_anquic_baseline` | `anlangc --cpu baseline ffi-emit-llvm` + `clang -O3` |

Both benchmark binaries contain the same workload list, run an internal
warm-up before each timed loop, and print `BENCH <name> <total_ns> <units>`.
The driver `tests/bench/run_bench.sh` performs one discarded warm-up run per
tool, then **3 passes × 15 rounds** (45 samples per configuration), alternating
tool order every round.  Each sample is one process invocation; each timed
region is a fixed iteration loop.  Every process is measured with
`/usr/bin/time` for maximum RSS.  The driver writes the same table to
`build/bench_results.tsv` (build output, not committed).

## Workloads

| Workload | Unit | Implementation |
| --- | --- | --- |
| `pkt_parse_1rtt` | ns/packet | Short-header parse + header protection removal + AES-128-GCM decrypt of a prepared 64-byte-payload 1-RTT packet (91 bytes on the wire).  anquic uses `pkt_parse_short` + `pkt_open_basic`; ngtcp2 uses `ngtcp2_pkt_decode_hd_short`, `ngtcp2_crypto_hp_mask` and `ngtcp2_crypto_decrypt` with the same traffic secret. |
| `pkt_build_1rtt` | ns/packet | Build a 1-RTT packet (8-byte DCID, 2-byte PN, 64-byte payload), AES-128-GCM encrypt, apply header protection.  anquic uses `seal_short`; ngtcp2 builds the header directly and calls `ngtcp2_crypto_encrypt` + `ngtcp2_crypto_hp_mask`. |
| `frame_parse_stream` | ns/frame | Parse a buffer of 14 mixed valid frames (10 STREAM frames with varied flags/offsets/lengths, PING, MAX_DATA, MAX_STREAM_DATA and an ACK frame with two ranges).  anquic uses `frame_parse`; ngtcp2 uses `ngtcp2_frame_decoder_decode`. |
| `initial_handshake` | ns/operation | Seal an RFC-9001-A.2-shaped 1200-byte client Initial packet (1162-byte payload, 8-byte DCID, empty SCID/token, 4-byte PN) and open it again (parse long header, remove header protection, AES-128-GCM decrypt). |
| `hkdf_expand_label` | ns/operation | One 32-byte `quic key` HKDF-Expand-Label derivation from a 32-byte secret using SHA-256.  anquic uses `hkdf_expand_label`; ngtcp2 uses `ngtcp2_crypto_hkdf_expand_label`.  Both allocate per-call OpenSSL/HMAC state. |
| `stream_reassembly` | MB/s (10^6 bytes/s) | Feed a 1 MiB stream as 64 × 16 KiB fragments in reverse order (with FIN) into a fresh reassembly object, verify the 1 MiB contiguous result and free it.  anquic uses `stream_recv_chunk` (interval list + flat reassembly buffer); ngtcp2 uses `ngtcp2_rob_push` / `ngtcp2_rob_first_gap_offset`. |
| `ack_process` | ns/operation | Decode an ACK frame with 32 ranges and merge the 32 acknowledged packet ranges into an interval tracker.  anquic uses `frame_parse` + `varint_get` + `iv_add` (the same range tracker used by `conn_ack_frame`); ngtcp2 uses `ngtcp2_frame_decoder_decode` + `ngtcp2_gaptr_push`. |
| `session_throughput` | MB/s (10^6 bytes/s) | After a real OpenSSL 3.5 QUIC TLS handshake between an in-process client and server, repeatedly encrypt↔decrypt a 1124-byte STREAM frame in a 1-RTT short-header packet with the negotiated client traffic secret (AES-128-GCM, header protection included). |

## Results (median / min over 45 samples)

| Metric | ngtcp2 `-O3` | ngtcp2 `-O3 -march=native` | anquic native | anquic baseline | anquic-native / ngtcp2-native | anquic-native / ngtcp2-O3 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `pkt_parse_1rtt` (ns/pkt) | 424.11 / 175.84 | 410.42 / 177.69 | 517.82 / 220.83 | 518.12 / 221.69 | 0.79x | 0.82x |
| `pkt_build_1rtt` (ns/pkt) | 324.61 / 139.37 | 328.58 / 139.53 | 533.05 / 226.02 | 531.93 / 221.78 | 0.62x | 0.61x |
| `frame_parse_stream` (ns/frame) | 40.21 / 17.61 | 36.06 / 15.26 | 42.37 / 19.48 | 40.71 / 19.81 | 0.85x | 0.95x |
| `initial_handshake` (ns/op) | 1448.30 / 761.58 | 1663.36 / 751.77 | 1933.28 / 927.77 | 1907.83 / 940.74 | 0.86x | 0.75x |
| `hkdf_expand_label` (ns/op) | 3147.16 / 1299.58 | 3018.83 / 1282.85 | 2819.36 / 1188.53 | 2790.68 / 1192.71 | 1.07x | 1.12x |
| `stream_reassembly` (MB/s) | 5532.55 / 3403.08 | 4361.90 / 2732.41 | 14417.16 / 3219.85 | 14431.14 / 4828.21 | 3.31x | 2.61x |
| `ack_process` (ns/op) | 4007.68 / 1700.65 | 4011.44 / 1706.07 | 1794.70 / 767.48 | 1707.99 / 732.65 | 2.24x | 2.23x |
| `session_throughput` (MB/s) | 726.30 / 466.23 | 715.95 / 512.35 | 564.51 / 302.58 | 596.20 / 401.19 | 0.79x | 0.78x |
| Max RSS (KiB) | 9916 | 9916 | 10628 | 10628 | — | — |

Ratios are oriented so that **higher is better**: for ns workloads
`ngtcp2 / anquic`; for MB/s workloads `anquic / ngtcp2`.  Values below 1.0
mean anquic is slower.  The 45 samples show noticeable host jitter (the benchmark host had other
agent workloads running on shared cores; medians can be ~2× above minima, and
`frame_parse_stream` medians differ between the two ngtcp2 builds).  The
minima are reported alongside the medians; relative packet-path ratios were
stable across runs.

### Target status

The requested targets were Step 1: at least **1.2×** faster than ngtcp2 on
every workload (and matching valk), Step 2: at least **1.3×** ahead.  This
first round **does not meet Step 1**:

- Met vs ngtcp2-native: `stream_reassembly` (3.31× median; host-load sensitive),
  `ack_process` (2.24×).
- Below parity: `pkt_build_1rtt` (0.62×), `pkt_parse_1rtt` (0.79×),
  `session_throughput` (0.79×), `frame_parse_stream` (0.85×),
  `initial_handshake` (0.86×).
- Near parity: `hkdf_expand_label` (1.07×).

Step 2 is not met except for the two interval/tracker heavy workloads.  The
valk comparison half of the targets cannot be measured in this workspace (no
buildable valk runtime), so parity with valk is not claimed.

### Valk reference

The provided valk reference tree (`/home/zwy/projects/http3-refs/valk`)
contains only `lib/src/{net,http}` and `tests/src` sources: there is no build
script, toolchain, generated runtime, or `valk` binary in the workspace and no
`bench_valk` could be built.  Its QUIC source and `tests/src/quic.valk` were
used as a design and test-vector reference (port notes in
[`docs/COMPLIANCE.md`](COMPLIANCE.md)); no valk benchmark numbers are claimed.

## Bottleneck notes

- **Packet protection (`pkt_parse_1rtt`, `pkt_build_1rtt`,
  `initial_handshake`, `session_throughput`)** is dominated by AnLang's
  heap-handle buffer abstraction and FFI marshalling around OpenSSL EVP
  calls.  Each packet performs many small `b_get_u8`/`b_set_u8`/`b_ptr_at`
  extern calls and `pkt_hdr`/struct returns, whereas the C oracle writes
  header fields directly into a stack buffer.  The `cipher_make_nonce` path
  was already reduced from 24 byte calls to one buffer copy plus two 64-bit
  load/store operations; remaining cost is per-field buffer access in
  `seal_*`, `unprotect_basic` and the EVP wrapper sequence (multiple
  `EVP_Encrypt/DecryptInit/Update/Final` + tag ctrl calls per packet vs
  ngtcp2's packed `ngtcp2_crypto_encrypt/decrypt` call).
- **`frame_parse_stream`** spends time in AnLang frame dispatch and the
  `frame_info` struct construction per frame (17 fields initialized for every
  frame even when only a few are used), compared with ngtcp2's union-based
  `ngtcp2_frame`.
- **`hkdf_expand_label`** is close to parity because both sides call OpenSSL
  primitives and allocate per call; the AnLang path creates two small byte
  buffers for the info block and digest.
- **`stream_reassembly` and `ack_process`** win because both use a compact
  flat/linear interval representation instead of ngtcp2's generic
  `ngtcp2_ksl`/allocator machinery for these small range counts.
- **Memory** is dominated by the OpenSSL shared libraries (~9.5 MiB RSS);
  anquic is ~1 MiB higher (AnLang runtime/FFI bridge plus benchmark buffers).

## Missing primitives / future work

To close the remaining packet-path gap without changing the measured workload:

- unchecked/raw byte loads and stores on AnLang `bytes` handles (avoiding one
  FFI call per field) or a byte-view of `std.vec` for header byte access;
- stack-allocated/out-parameter structs for `pkt_hdr`/`frame_info` instead of
  copying all fields per parse;
- a batched OpenSSL EVP helper surface in the FFI bridge for the standard
  SEAL/OPEN sequence (AEAD init/update/final + tag) while keeping all QUIC
  key schedule and header semantics in AnLang;
- direct pointer-returning span representations for cipher scratch buffers
  (nonce/mask) to avoid `b_get_u64`/`b_set_u64` bounds-checked calls in the
  hot loop.

None of these are available in the current AnLang snapshot, so the baseline
above is reported as measured.
