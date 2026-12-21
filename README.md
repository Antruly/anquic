<div align="center">

# anquic

### A sans-IO QUIC v1 protocol library written in AnLang with OpenSSL 3.5 crypto/TLS.

**RFC 9000 packet/frame/connection state machine, RFC 9001 key schedule and packet protection, and RFC 9002 loss recovery — in-memory datagrams only, no sockets, no I/O loop.**

[![MIT license](https://img.shields.io/badge/license-MIT-f4c430?style=flat-square)](LICENSE)
[![CI](https://github.com/Antruly/anquic/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Antruly/anquic/actions/workflows/ci.yml)
[![AnLang](https://img.shields.io/badge/AnLang-1-22d3ee?style=flat-square)](https://github.com/Antruly/AnLang)
[![Status](https://img.shields.io/badge/status-pre--1.0%20%C2%B7%20in%20development-orange?style=flat-square)](#status)

**English** · [简体中文](README.zh-CN.md)

[Overview](#overview) · [Quick start](#quick-start) · [API](#api) · [Compliance](#compliance) · [Benchmarks](#benchmarks) · [Documentation](#documentation)

</div>

> [!NOTE]
> anquic is a protocol library, not a server and not a transport implementation.
> It consumes and produces complete QUIC datagrams as byte strings through a
> sans-IO connection handle. The caller owns the UDP/socket/event-loop layer.
> TLS 1.3 and all cryptography are performed by OpenSSL 3.5 (`libssl` /
> `libcrypto`) through AnLang's C FFI; no cryptographic algorithm is written in
> AnLang.

## Overview

- **Packet layer** (`src/wire.anl`, `src/aead.anl`): variable-length
  integers (1/2/4/8 bytes, 62-bit), long headers (Initial / 0-RTT / Handshake /
  Retry), short headers, Version Negotiation, Retry integrity tag, Stateless
  Reset token detection, coalesced packets, AES-128-GCM / AES-256-GCM /
  ChaCha20-Poly1305 packet protection, AES-ECB/ChaCha20 header protection,
  packet-number encoding/decoding, and RFC 9001 key schedule
  (HKDF-Extract/Expand-Label, `quic key`/`iv`/`hp`/`ku`, key update).
- **Frame layer** (`src/frame.anl`): parse and serialization for PADDING,
  PING, ACK/ACK-ECN, RESET_STREAM, STOP_SENDING, CRYPTO, NEW_TOKEN,
  STREAM (OFF/LEN/FIN), MAX_DATA, MAX_STREAM_DATA, MAX_STREAMS,
  DATA_BLOCKED, STREAM_DATA_BLOCKED, STREAMS_BLOCKED, NEW_CONNECTION_ID,
  RETIRE_CONNECTION_ID, PATH_CHALLENGE, PATH_RESPONSE,
  CONNECTION_CLOSE (transport/application), HANDSHAKE_DONE; encryption-level
  frame rules and error classification.
- **Connection and streams** (`src/conn.anl`, `src/stream.anl`,
  `src/interval.anl`): client/server sans-IO handshake, transport parameter
  encode/decode and validation, stream state, out-of-order reassembly,
  flow control, ACK generation/processing, RFC 9002 loss detection/PTO,
  congestion window growth, idle timeout, closing/draining, events.
- **TLS 1.3 via OpenSSL** (`src/tls.anl`, `ffi/`): OpenSSL 3.5 QUIC TLS API
  (`SSL_set_quic_tls_cbs` etc.) bridged through
  `ffi/anquic_ossl.anlbind` + `ffi/anquic_bridge.c`; the hot packet-path crypto
  shim is in `ffi/anquic_shim.c`. CRYPTO frame data is fed to
  OpenSSL and TLS events are marshaled back into AnLang.
- **Strict and verified.** RFC 9001 Appendix A vectors are checked byte for
  byte; frame/TP/header/connection behavior is differentially checked against
  ngtcp2 1.28.0 with every difference classified in
  [`docs/COMPLIANCE.md`](docs/COMPLIANCE.md).

## Quick start

Requirements: the AnLang toolchain (`anlangc` + standard library), `clang`,
GNU Make, Python 3, and the OpenSSL 3.5 build. Development references (ngtcp2,
OpenSSL, valk) live outside this repository; the Makefile defaults point to
workspace paths and can be overridden:

```sh
make check                 # static AnLang check of sources and tests
make build                 # build/anquic + test binaries
make test                  # logic, vectors, conn, split, fuzz, ngtcp2 diffs
make diff-test             # frame/TP/header differential only
make session-test          # ngtcp2 session + 1-RTT error-code differential
make split-test            # split-invariance only
make fuzz-test             # adversarial packet/sequence fuzz
make bench                 # ngtcp2/anquic alternating benchmark
make lib                   # build/libanquic.so + include/anquic.h (C ABI)
make capi-test             # C ABI ctypes suite + C11 header smoke
make capi-bench            # C ABI microbenchmark binary
make udp-test              # real UDP loopback handshake/streams/close (+loss proxy)
make bench-features        # full-feature benchmark (ANQ-1..5)
```

Toolchain and reference overrides:

```make
ANLANGC ?= /home/zwy/projects/http3-refs/toolchain/anlangc
ANLANG_STD ?= /home/zwy/projects/http3-refs/toolchain/std
OPENSSL_DIR ?= /home/zwy/projects/http3-refs/openssl35
NGTCP2_DIR ?= /home/zwy/projects/http3-refs/ngtcp2
NGTCP2_BUILD ?= $(NGTCP2_DIR)/build-ng
CC ?= clang
```

`tests/diff_test.py` and `tests/session_diff.py` skip cleanly when the ngtcp2
oracle binaries are not built.

## API

Sources live in [`src/`](src): `const.anl` (constants), `util.anl` (byte
buffers, varints, hex), `aead.anl` (OpenSSL AEAD/HKDF/HP), `wire.anl` (packet
headers, sealing, packet open, Version Negotiation, Retry, Reset, transport
parameters), `frame.anl` (all frames), `stream.anl` + `interval.anl`
(streams and reassembly), `conn.anl` (connection state machine), `tls.anl`
(OpenSSL QUIC TLS callback bridge), `state_off*.anl` (connection buffer
layout), and `main.anl` (CLI banner).

### Connection handle (sans-IO)

```anl
(import "../src/conn.anl"
  (only conn_new config_client config_server conn_recv conn_send conn_expiry
        conn_handshake_complete conn_handshake_confirmed stream_write
        stream_read stream_fin conn_error_code conn_close_app conn_event_pop
        conn_free conn_config))

;; Create a client and a server endpoint (here in one process).
(let now (const u64 1000))
(let cli (call conn_new (call config_client "h3") now))
(let srv (call conn_new (call config_server "tests/certs/server.crt"
                          "tests/certs/server.key") now))

;; Drive a handshake by exchanging datagrams: conn_send returns "" when idle.
(let d (call conn_send cli now))
(let er (call conn_recv srv d (const u64 0) (str.len d) now))

;; Application data on stream 0.
(let ok (call stream_write cli (const u64 0) "hello quic" (const bool true)))
;; ... pump datagrams in both directions ...
(let data (call stream_read srv (const u64 0) (const u64 4096)))
(let fin (call stream_fin srv (const u64 0)))

;; Timers and shutdown.
(let deadline (call conn_expiry cli))          ; next expiry timestamp, 0 if none
(call conn_close_app cli (const u64 42))
(call conn_free cli)
(call conn_free srv)
```

Public connection functions:

- `conn_new(cfg, now)` with `config_client(alpn)`,
  `config_client_verify(sni, alpn, ca_file)`,
  `config_server(cert_file, key_file)`; returns a handle (`i64`).
- `conn_recv(h, datagram, off, len, now) -> u64` — feed one complete QUIC
  datagram; returns 0 or a transport error code (RFC 9000 §20.1 values, e.g.
  `7` frame encoding, `10` protocol violation, `3` flow control, `4` stream
  limit). Events are queued.
- `conn_send(h, now) -> string` — produce the next datagram to send, or `""`.
- `conn_expiry(h) -> u64` — earliest timer expiry in nanoseconds (idle/PTO/
  loss/close), `0` when closed.
- `stream_write(h, sid, data, fin) -> bool`,
  `stream_read(h, sid, max) -> string`, `stream_fin(h, sid) -> bool`.
- `conn_event_pop(h) -> conn_event` with fields `has`, `kind`, `code`,
  `stream_id`, `data` (kinds: 1 handshake, 2 stream data, 3 stream FIN,
  5 close/error/draining, 6 reset stream, 7 stop sending, 8 new token,
  9 path response, 10 handshake done, 11 version negotiation).
- `conn_handshake_complete(h)`, `conn_handshake_confirmed(h)`,
  `conn_is_closed(h)`, `conn_is_closing(h)`, `conn_error_code(h)`,
  `conn_local_cid(h)`, `conn_peer_cid(h)`, `conn_peer_params(h)`,
  `conn_path_challenge(h, data8)`, `conn_tx_key_update(h)`,
  `conn_close_app(h, code)`, `close(h, code)`, `conn_free(h)`.

### Low-level building blocks

The same primitives are available without a connection handle:

```anl
(import "../src/wire.anl"
  (only pkt_parse pkt_parse_long pkt_parse_short pkt_open_buf pkt_open_basic
        seal_short seal_long vn_build retry_build reset_build tp_decode))
(import "../src/frame.anl"
  (only frame_parse frame_put_stream frame_put_ack_header frame_put_ack_range
        frame_allowed frame_ack_eliciting))
(import "../src/aead.anl"
  (only cipher_initial cipher_init_from_secret cipher_init_from_secret_str
        cipher_seal_payload cipher_open_payload cipher_hp_mask
        hkdf_extract hkdf_expand_label cipher_update_inplace))
```

`pkt_parse`/`pkt_open_buf` open a packet (header parse, header-protection
removal, packet-number recovery, AEAD decrypt); `seal_short`/`seal_long` build,
encrypt, and protect packets; `frame_parse` decodes one frame and returns a
`frame_info` with `ok`, `err`, `ftype`, `next`, `ack_eliciting`, and frame
fields; `frame_put_*` serialize frames into a `bytes` buffer.


### C ABI shared library

`make lib` builds `build/libanquic.so` with the public header
[`include/anquic.h`](include/anquic.h) for C/C++ consumers (for example a
libuvcpp/HttpArena QUIC/H3 layer). It exports 170 `anq_*` functions covering
varint/header/Version Negotiation/Retry encode-decode, frame parse/build and
ACK ranges, packet protection/header protection/HKDF (persistent OpenSSL
cipher contexts), and a sans-IO connection/TLS handle (datagram feed/poll,
timers, streams, events, CIDs, traffic secrets, server ALPN
configuration/negotiated-ALPN query, 0-RTT/session resumption, Retry,
stateless reset, key update, migration/path validation, recovery/CC/ECN/PMTU/
pacing, QUIC v2, DATAGRAM and configurable transport parameters):

```c
#include "anquic.h"
anq_conn c = anq_conn_new_client(now_ns, (const uint8_t *)"h3", 2, NULL, 0,
                                 NULL, 0, 0);
int64_t n = anq_conn_send(c, now_ns, out, out_cap);
anq_conn_free(c);
```

Build uses `anlangc ffi-emit-llvm` plus `clang -fPIC -shared` linking the
bridge/shim and the workspace OpenSSL 3.5 static archives (the shim's
AES-NI/GCM fast entry points are not exported by `libcrypto.so.3`); `ldd`
therefore shows only `libm`/`libc`, and `ffi/anquic_capi.map` exports only
`anq_*`. Handles are single-threaded; the AnLang runtime allocator is
process-global and unsynchronized (use an external lock or per-thread
`dlopen`/`dlmopen`). See [`docs/C_API.md`](docs/C_API.md) for ownership, error
codes, thread-safety notes, integration gaps (not a drop-in ngtcp2 API,
configuration/peer-parameter gaps and the caller-buffer copy boundary) and
the C ABI microbenchmark tables (not HttpArena results).

## Compliance

Reference behavior is ngtcp2 1.28.0 (`libngtcp2` + `libngtcp2_crypto_ossl`)
with OpenSSL 3.5.9.  Every observed difference is classified with RFC
citations in [`docs/COMPLIANCE.md`](docs/COMPLIANCE.md).

- `tests/vectors_test.anl` — **64** assertions: RFC 9001 Appendix A.1–A.5
  byte-for-byte vectors, AEAD/HP/key-update round-trips for AES-128-GCM,
  AES-256-GCM, and ChaCha20-Poly1305, tamper rejection.
- `tests/logic_test.anl` — **103** assertions: RFC 9000 varint/PN examples,
  ngtcp2 STREAM/ACK/packet-number vectors, frame/TP validation, stream
  reassembly, interval merging.
- `tests/conn_test.anl` — **30** assertions: in-process OpenSSL TLS handshake,
  bidirectional stream transfer, loss recovery, closing/draining, Version
  Negotiation anti-amplification, stateless reset detection.
- `tests/feature_test.anl` — **158** assertions: 0-RTT/session resumption
  (accept and reject), Retry, stateless reset generation/detection, tx/rx key
  update, CID rotation/migration/path validation/Preferred Address/NAT
  rebinding, loss recovery/NewReno/CUBIC/PTO, ECN, PMTU, pacing, QUIC v2 and
  version_information, DATAGRAM, configurable transport parameters, stream
  control (MAX_STREAMS/STOP_SENDING/RESET_STREAM), closing/draining and PTO
  drop/retransmission.
- `tests/udp_harness.c` + `tests/udp_harness.sh` (`make udp-test`) — real UDP
  loopback transport built on the public C ABI: QUIC v1/TLS 1.3 handshake,
  five concurrent GET/POST streams with response verification and connection
  close, run directly and through a proxy dropping every 7th datagram (5/5
  responses retransmitted).  Observed pass on 20/20 consecutive lossy runs
  after the duplicate-ACK/discard-accounting fixes.
- `tests/split_test.anl` — **5** assertions: both-direction handshake and
  stream data under 1/7/13/64/1200-byte datagram framing splits.
- `tests/fuzz_test.anl` — 2500 adversarial random/mutated datagrams plus an
  80-round adversarial handshake sequence.
- `tests/capi_smoke.py` + `tests/capi_smoke.c` — **594** C ABI assertions
  through `build/libanquic.so` (varint/header/frame/RFC 9001 A.1–A.5 + three
  cipher suites/HP/packets/session, server ALPN match/mismatch/legacy and
  negotiated-ALPN query, ANQ-1..4 exports and event kinds,
  buffer-too-small/size-query and invalid handles), replaying **440** frame,
  **500** header and **132** session_diff 1-RTT frame payload cases against
  `build/oracle_tool` with matching fields; plus a C11 header smoke.
- `tests/diff_test.py` — **440** frame, **314** transport-parameter, and
  **500** packet-header cases vs ngtcp2: 0 unexpected mismatches; 11 classified
  divergence categories.
- `tests/session_diff.py` — full ngtcp2 in-memory TLS handshake and
  bidirectional STREAM exchange, plus **132** synthetic 1-RTT frame packets:
  **130** exact RFC 9000 error-code matches, **2** classified divergences
  (non-minimal frame-type error precedence, empty NEW_TOKEN precedence), 0
  unexpected.

Implemented extension blocks (ANQ-1..4: 0-RTT/resumption, Retry, stateless
reset generation, rx/tx key update, CID/migration/path validation/Preferred
Address, recovery/CC/ECN/PMTU/pacing, QUIC v2, DATAGRAM, configurable TPs,
stream control) and their remaining boundaries are documented in
[`docs/COMPLIANCE.md`](docs/COMPLIANCE.md).  Independent network interop with
ngtcp2/curl HTTP/3 was not available in this environment (curl 8.5.0 has no
HTTP/3; the workspace ngtcp2 build is library-only), so transport evidence is
the real UDP loopback harness plus the ngtcp2 in-memory session differential.

## Benchmarks

See [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md) for workload definitions,
compile flags, raw medians/minima, target status and bottleneck notes.
Protocol: `taskset -c 0`, internal warmup, 3 passes × 15 alternating rounds
(45 samples per configuration), median / min, max RSS via `/usr/bin/time`.
Host: Intel Core Ultra 5 125H, clang 18.1.3, OpenSSL 3.5.9, ngtcp2 1.28.0-DEV.
The eight existing workloads are unchanged; `make bench-features` measures
the ANQ-1..5 full-feature workloads with the same protocol.

<!-- BENCH_TABLE_START -->
Protocol: `taskset -c 0`, internal warmup, 3 passes × 15 alternating rounds
(45 samples), median / min over 45 samples, max RSS via `/usr/bin/time`; host
Intel Core Ultra 5 125H (no AVX-512 flags), clang 18.1.3, OpenSSL 3.5.9,
ngtcp2 1.28.0-DEV.  Ratios > 1.0 favour anquic (ns workloads: ngtcp2/anquic;
MB/s workloads: anquic/ngtcp2).  The C ABI shared library (`make lib`),
`make capi-test` tests, `make capi-bench` microbenchmarks and `make udp-test`
pass as well; see [`docs/C_API.md`](docs/C_API.md).  Step 1 target is ≥1.2×;
Step 2 is ≥1.3×; the new wall target is ≥2.0×/≥2.2×.

Sixth-round 3×15 run on the feature-complete tree (UTC 2026-12-21, shared host
load average 7.34/7.41/7.43 → 7.10/7.35/7.41; workloads/protocol unchanged):

| Workload | Unit | ngtcp2 native | anquic native | ngtcp2 O3 | anquic baseline | anquic/native-ngtcp2 | Step 1 | Step 2 | wall ≥2× |
| --- | --- | ---: | ---: | ---: | ---: | ---: | --- | --- | --- |
| pkt_parse_1rtt | ns/pkt | 215.62 / 181.18 | 73.42 / 62.21 | 209.53 / 175.86 | 75.27 / 62.45 | 2.94x | pass | pass | yes |
| pkt_build_1rtt | ns/pkt | 170.88 / 139.40 | 52.21 / 43.53 | 172.20 / 140.86 | 51.31 / 42.88 | 3.27x | pass | pass | yes |
| frame_parse_stream | ns/frame | 19.89 / 15.03 | 8.25 / 7.20 | 21.86 / 17.81 | 8.47 / 6.94 | 2.41x | pass | pass | yes |
| initial_handshake | ns/op | 912.74 / 756.58 | 584.21 / 488.95 | 906.70 / 773.45 | 592.62 / 489.82 | 1.56x | pass | pass | no |
| hkdf_expand_label | ns/op | 1568.54 / 1302.71 | 192.19 / 158.98 | 1554.55 / 1301.96 | 192.67 / 160.56 | 8.16x | pass | pass | yes |
| stream_reassembly | MB/s | 8792.41 / 5722.17 | 22984.65 / 15490.23 | 8700.33 / 6061.99 | 23705.38 / 19933.77 | 2.61x | pass | pass | yes |
| ack_process | ns/op | 2041.73 / 1713.44 | 548.97 / 457.69 | 2017.27 / 1726.41 | 555.11 / 456.66 | 3.72x | pass | pass | yes |
| session_throughput | MB/s | 1277.33 / 735.59 | 2002.62 / 1203.14 | 1259.57 / 682.19 | 2012.04 / 1229.71 | 1.57x | pass | pass | no |
| Max RSS | KiB | 9816 | 9732 | 9820 | 9756 | — | — | — | — |

All eight workloads meet Step 1 (≥1.2×) and Step 2 (≥1.3×); max RSS is below
ngtcp2.  Six of eight workloads reach ≥2.2× wall (`pkt_parse_1rtt`,
`pkt_build_1rtt`, `frame_parse_stream`, `hkdf_expand_label`,
`stream_reassembly`, `ack_process`).  `initial_handshake` (1.56×) and
`session_throughput` (1.57×) remain below 2×: both execute the same OpenSSL
128-bit VAES `aesni_gcm_encrypt/decrypt` core as ngtcp2, and this host has no
AVX-512VL so OpenSSL 3.5's 256-bit VAES/VPCLMUL GCM path is unavailable; see
[`docs/BENCHMARKS.md`](docs/BENCHMARKS.md) for callgrind evidence, core-floor
diagnostic and unmet-target analysis.

Full-feature 3×15 run (`make bench-features`, host load 7.70/7.40/7.42 →
7.54/7.38/7.41, RSS 23920 KiB; no ngtcp2 counterpart):

| Workload | Unit | Median / min |
| --- | --- | ---: |
| handshake_1rtt | ns/op | 2786480.70 / 2446540.45 |
| zero_rtt_resume | ns/op | 1406272.80 / 1183548.40 |
| pkt_protect_large (4096 B) | ns/op | 1904.30 / 1543.94 |
| multistream_burst (8×256 KiB) | MB/s | 59.77 / 40.40 |
| loss_recovery_round | ns/op | 2864447.60 / 2293558.20 |
| migration_cid_round | ns/op | 2874123.00 / 2316929.30 |
| datagram_roundtrip | ns/op | 14337.51 / 12457.75 |
| retry_handshake | ns/op | 2914105.80 / 2531106.00 |
| key_update_round | ns/op | 2802594.80 / 2403604.20 |

Workload definitions, callgrind Ir/unit and caveats are in
[`docs/BENCHMARKS.md`](docs/BENCHMARKS.md) (reassembly is covered by
`stream_reassembly`; small packet protection by `pkt_*_1rtt`).
<!-- BENCH_TABLE_END -->

`valk` could not be built from the provided reference tree (it contains only
`lib/src` and `tests/src` sources, no build system or binary); its source and
`tests/src/quic.valk` were used as a design/vector reference only.

## Documentation

- [`docs/COMPLIANCE.md`](docs/COMPLIANCE.md) — differential oracles, vector
  coverage, classified divergences, known scope limits.
- [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md) — benchmark protocol, results,
  target status, bottlenecks and missing primitives.
- [`docs/C_API.md`](docs/C_API.md) — C ABI shared library, ownership, error
  codes, OpenSSL linking, thread safety, integration gaps and C ABI
  microbenchmarks.
- [`CONTRIBUTING.md`](CONTRIBUTING.md), [`GOVERNANCE.md`](GOVERNANCE.md),
  [`SECURITY.md`](SECURITY.md), [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md),
  [`DISCLAIMER.md`](DISCLAIMER.md), [`AGENTS.md`](AGENTS.md),
  [`CHANGELOG.md`](CHANGELOG.md),
  [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).

## Status

Pre-1.0 and under active development.  The sans-IO handshake, stream/flow
control, packet/frame layers, OpenSSL FFI bridge, RFC 9001 vectors and ngtcp2
differential suites pass on Linux x86_64 with the pinned AnLang toolchain
snapshot.  Step 1 performance targets (≥1.2× over ngtcp2 on every workload,
see `docs/BENCHMARKS.md`) and Step 2 (≥1.3×) are met on all eight workloads.
In the sixth-round 3×15 run six of eight workloads reach ≥2.2× wall and RSS is
below ngtcp2 (9732 vs 9816 KiB); `initial_handshake`/`session_throughput`
remain 1.56×/1.57× because both tools share the same OpenSSL 128-bit VAES
AES-GCM core and this host has no AVX-512VL for OpenSSL's 256-bit VAES path
(hard evidence in [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md)).  The full
feature set (0-RTT/resumption, Retry, stateless reset, key update,
CID/migration/path validation, recovery/CC/ECN/PMTU/pacing, QUIC v2, DATAGRAM,
TP configuration, stream control) is covered by `tests/feature_test.anl`, the
C ABI (`make lib`, `make capi-test`) and the real UDP loopback harness
(`make udp-test`), and benchmarked by `make bench-features`; see
[`docs/C_API.md`](docs/C_API.md) and [`docs/COMPLIANCE.md`](docs/COMPLIANCE.md).

## License

[MIT](LICENSE) © 2026 zhuweiye.  See
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md): ngtcp2, valk and OpenSSL are
external development references or runtime dependencies and are not
redistributed in this repository.
