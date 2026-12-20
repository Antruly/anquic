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
  `ffi/anquic_ossl.uvb` + `ffi/anquic_bridge.c`; the hot packet-path crypto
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

## Compliance

Reference behavior is ngtcp2 1.28.0 (`libngtcp2` + `libngtcp2_crypto_ossl`)
with OpenSSL 3.5.9.  Every observed difference is classified with RFC
citations in [`docs/COMPLIANCE.md`](docs/COMPLIANCE.md).

- `tests/vectors_test.anl` — **48** assertions: RFC 9001 Appendix A.1–A.5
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
anquic/ngtcp2).  Step 1 target is ≥1.2×; Step 2 is ≥1.3×.

| Workload | Unit | ngtcp2 native | anquic native | ngtcp2 O3 | anquic baseline | anquic/native-ngtcp2 | Step 1 | Step 2 |
| --- | --- | ---: | ---: | ---: | ---: | ---: | --- | --- |
| pkt_parse_1rtt | ns/pkt | 210.96 / 175.27 | 142.92 / 119.33 | 210.17 / 173.34 | 144.02 / 119.32 | 1.48x | pass | pass |
| pkt_build_1rtt | ns/pkt | 167.53 / 138.85 | 112.46 / 93.86 | 168.51 / 138.91 | 113.96 / 93.59 | 1.49x | pass | pass |
| frame_parse_stream | ns/frame | 18.76 / 15.00 | 7.13 / 5.50 | 21.85 / 17.66 | 8.23 / 6.72 | 2.63x | pass | pass |
| initial_handshake | ns/op | 907.09 / 750.80 | 731.17 / 604.76 | 915.78 / 754.95 | 726.98 / 602.21 | 1.24x | pass | fail |
| hkdf_expand_label | ns/op | 1546.54 / 1279.73 | 192.61 / 158.29 | 1565.74 / 1295.51 | 193.28 / 159.04 | 8.03x | pass | pass |
| stream_reassembly | MB/s | 8732.73 / 5730.38 | 15531.73 / 13515.37 | 8714.53 / 7978.86 | 15292.31 / 13002.69 | 1.78x | pass | pass |
| ack_process | ns/op | 2060.27 / 1678.59 | 745.65 / 617.17 | 2044.33 / 1662.96 | 773.37 / 623.00 | 2.76x | pass | pass |
| session_throughput | MB/s | 1257.13 / 1180.80 | 1531.02 / 1344.45 | 1269.46 / 991.88 | 1525.46 / 886.84 | 1.22x | pass | fail |
| Max RSS | KiB | 9952 | 9612 | 9952 | 9620 | — | — | — |

All eight workloads meet the Step 1 target (≥1.2×) and RSS is below ngtcp2.
Step 2 (≥1.3×) is met for six workloads; `initial_handshake` (1.24×) and
`session_throughput` (1.22×) remain below it because their large-payload
AES-GCM core is the same OpenSSL AES-NI/GHASH path used by ngtcp2.  See
[`docs/BENCHMARKS.md`](docs/BENCHMARKS.md) for the before/after comparison,
callgrind instruction evidence and bottleneck notes.
<!-- BENCH_TABLE_END -->

`valk` could not be built from the provided reference tree (it contains only
`lib/src` and `tests/src` sources, no build system or binary); its source and
`tests/src/quic.valk` were used as a design/vector reference only.

## Documentation

- [`docs/COMPLIANCE.md`](docs/COMPLIANCE.md) — differential oracles, vector
  coverage, classified divergences, known scope limits.
- [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md) — benchmark protocol, results,
  target status, bottlenecks and missing primitives.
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
see `docs/BENCHMARKS.md`) are met; Step 2 (≥1.3×) is met on six of eight
workloads.

## License

[MIT](LICENSE) © 2026 zhuweiye.  See
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md): ngtcp2, valk and OpenSSL are
external development references or runtime dependencies and are not
redistributed in this repository.
