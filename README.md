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
libuvcpp/HttpArena QUIC/H3 layer). It exports 95 `anq_*` functions covering
varint/header/Version Negotiation/Retry encode-decode, frame parse/build and
ACK ranges, packet protection/header protection/HKDF (persistent OpenSSL
cipher contexts), and a sans-IO connection/TLS handle (datagram feed/poll,
timers, streams, events, CIDs, traffic secrets and server ALPN
configuration/negotiated-ALPN query):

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

- `tests/vectors_test.anl` — **51** assertions: RFC 9001 Appendix A.1–A.5
  byte-for-byte vectors, AEAD/HP/key-update round-trips for AES-128-GCM,
  AES-256-GCM, and ChaCha20-Poly1305, tamper rejection.
- `tests/logic_test.anl` — **103** assertions: RFC 9000 varint/PN examples,
  ngtcp2 STREAM/ACK/packet-number vectors, frame/TP validation, stream
  reassembly, interval merging.
- `tests/conn_test.anl` — **30** assertions: in-process OpenSSL TLS handshake,
  bidirectional stream transfer, loss recovery, closing/draining, Version
  Negotiation anti-amplification, stateless reset detection.
- `tests/split_test.anl` — **5** assertions: both-direction handshake and
  stream data under 1/7/13/64/1200-byte datagram framing splits.
- `tests/fuzz_test.anl` — 2500 adversarial random/mutated datagrams plus an
  80-round adversarial handshake sequence.
- `tests/capi_smoke.py` + `tests/capi_smoke.c` — **531** C ABI assertions
  through `build/libanquic.so` (varint/header/frame/RFC 9001 A.1–A.5 + three
  cipher suites/HP/packets/session, server ALPN match/mismatch/legacy and
  negotiated-ALPN query, buffer-too-small/size-query and invalid handles), replaying **440** frame, **500** header and **132** session_diff
  1-RTT frame payload cases against `build/oracle_tool` with matching fields;
  plus a C11 header smoke.
- `tests/diff_test.py` — **440** frame, **314** transport-parameter, and
  **500** packet-header cases vs ngtcp2: 0 unexpected mismatches; 13 classified
  divergence categories.
- `tests/session_diff.py` — full ngtcp2 in-memory TLS handshake and
  bidirectional STREAM exchange, plus **132** synthetic 1-RTT frame packets:
  **122** exact RFC 9000 error-code matches, **10** classified divergences
  (DATAGRAM extension, non-minimal frame-type error precedence, empty
  NEW_TOKEN precedence), 0 unexpected.

Known scope limits (0-RTT, server Retry/stateless reset generation,
receive-side key update, connection migration, DATAGRAM frames, etc.) are
listed in [`docs/COMPLIANCE.md`](docs/COMPLIANCE.md).

## Benchmarks

See [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md) for workload definitions,
compile flags, raw medians/minima, target status and bottleneck notes.
Protocol: `taskset -c 0`, internal warmup, 3 passes × 15 alternating rounds
(45 samples per configuration), median / min, max RSS via `/usr/bin/time`.
Host: Intel Core Ultra 5 125H, clang 18.1.3, OpenSSL 3.5.9, ngtcp2 1.28.0-DEV.

<!-- BENCH_TABLE_START -->
Protocol: `taskset -c 0`, internal warmup, 3 passes × 15 alternating rounds
(45 samples), median / min over 45 samples, max RSS via `/usr/bin/time`; host
Intel Core Ultra 5 125H, clang 18.1.3, OpenSSL 3.5.9, ngtcp2 1.28.0-DEV.
Ratios > 1.0 favour anquic (ns workloads: ngtcp2/anquic; MB/s workloads:
anquic/ngtcp2).  The C ABI shared library (`make lib`), `make capi-test` tests and
`make capi-bench` microbenchmarks pass as well; see
[`docs/C_API.md`](docs/C_API.md).  Step 1 target is ≥1.2×; Step 2 is ≥1.3×.

| Workload | Unit | ngtcp2 native | anquic native | ngtcp2 O3 | anquic baseline | anquic/native-ngtcp2 | Step 1 | Step 2 |
| --- | --- | ---: | ---: | ---: | ---: | ---: | --- | --- |
| pkt_parse_1rtt | ns/pkt | 214.17 / 191.21 | 109.34 / 98.12 | 210.48 / 184.29 | 114.50 / 102.84 | 1.96x | pass | pass |
| pkt_build_1rtt | ns/pkt | 172.91 / 150.16 | 76.33 / 68.38 | 166.13 / 150.81 | 79.81 / 70.99 | 2.27x | pass | pass |
| frame_parse_stream | ns/frame | 20.25 / 16.58 | 7.27 / 6.13 | 21.23 / 19.38 | 7.94 / 7.41 | 2.79x | pass | pass |
| initial_handshake | ns/op | 911.72 / 811.79 | 575.00 / 512.35 | 925.04 / 823.81 | 582.10 / 531.38 | 1.59x | pass | pass |
| hkdf_expand_label | ns/op | 1552.37 / 1377.93 | 193.64 / 173.05 | 1594.59 / 1395.39 | 194.15 / 171.62 | 8.02x | pass | pass |
| stream_reassembly | MB/s | 8764.15 / 5880.10 | 15228.06 / 12865.65 | 8837.31 / 6830.23 | 14843.27 / 11948.32 | 1.74x | pass | pass |
| ack_process | ns/op | 2050.38 / 1827.68 | 762.33 / 684.30 | 2050.79 / 1832.46 | 752.79 / 685.46 | 2.69x | pass | pass |
| session_throughput | MB/s | 1250.10 / 984.28 | 1988.35 / 986.81 | 1293.75 / 1058.77 | 1995.53 / 922.86 | 1.59x | pass | pass |
| Max RSS | KiB | 9904 | 9688 | 9960 | 9640 | — | — | — |

All eight workloads meet both the Step 1 (≥1.2×) and Step 2 (≥1.3×) targets,
max RSS is below ngtcp2, and the large-payload wall target (≥1.5×) is met on
both `initial_handshake` (1.59×) and `session_throughput` (1.59×).  The
fourth-round shim work improved those two workloads from 1.37×/1.38× to
1.59×/1.59× by adding compile-time-AAD offset-0 fast entries, precomputing
the AES-GCM tail keystream/EK0 in one OpenSSL AES-ECB call before the fused
GCM call, using 16-byte/AVX2 tail stores, and adding a fast `parse_long`
path.  Callgrind instruction ratios are 1.56× for both large-payload
workloads.  See [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md) for the
before/after comparison, callgrind instruction evidence and bottleneck
notes.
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
see `docs/BENCHMARKS.md`) and Step 2 (≥1.3×) are met on all eight workloads;
the fourth-round large-payload targets are also met (`initial_handshake` and
`session_throughput` 1.59× wall, 1.56× instructions over ngtcp2, RSS below
ngtcp2).  The C ABI shared library (`make lib`), `make capi-test` tests and
`make capi-bench` microbenchmarks pass as well; see
[`docs/C_API.md`](docs/C_API.md).

## License

[MIT](LICENSE) © 2026 zhuweiye.  See
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md): ngtcp2, valk and OpenSSL are
external development references or runtime dependencies and are not
redistributed in this repository.
