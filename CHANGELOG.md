# Changelog

All notable changes to anquic are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project follows
semantic versioning; while pre-1.0, releases increment the minor version.
Entries are generated from conventional commit subjects.

## [Unreleased]

### Added

- Sans-IO QUIC v1 core in AnLang: variable-length integers, long/short packet
  headers, Version Negotiation, Retry integrity verification, Stateless Reset
  detection, coalesced packets, packet number encoding/decoding, AEAD and
  header protection for AES-128-GCM, AES-256-GCM and ChaCha20-Poly1305,
  RFC 9001 key schedule and key update.
- Full frame parser/serializer and encryption-level validation for all RFC 9000
  frame types, with RFC 9000 transport error code classification.
- OpenSSL 3.5 QUIC TLS FFI bridge (`ffi/anquic_ossl.anlbind`,
  `ffi/anquic_bridge.c`, `src/tls.anl`) for client/server handshakes, CRYPTO
  frame transport, transport parameters and traffic-secret installation.
- Connection state machine: transport parameters, stream state and out-of-order
  reassembly, flow control, ACK handling, RFC 9002 loss detection/PTO and
  congestion window growth, idle timeout, closing/draining, events.
- RFC 9001 Appendix A.1–A.5 byte-exact vectors and multi-cipher round-trip /
  key-update tests; RFC 9000 varint/PN examples and ngtcp2/valk vector ports.
- Differential suites against ngtcp2 1.28.0: frame/transport-parameter/header
  corpus (`tests/diff_test.py`, `tests/diff/oracle.c`) and full in-memory TLS
  session plus synthetic 1-RTT error-code corpus (`tests/session_diff.py`,
  `tests/diff/oracle_session.c`), with all divergences classified in
  `docs/COMPLIANCE.md`.
- Split-invariance tests (datagram framing split at 1/7/13/64/1200 bytes both
  directions) and adversarial datagram/handshake-sequence fuzz tests.
- Benchmark harness comparing ngtcp2 and anquic across `pkt_parse_1rtt`,
  `pkt_build_1rtt`, `frame_parse_stream`, `initial_handshake`,
  `hkdf_expand_label`, `stream_reassembly`, `ack_process` and
  `session_throughput`, with 3×15 alternating rounds, median/min, RSS and
  `taskset -c 0` pinning (`docs/BENCHMARKS.md`).
- Repository documentation and rules: bilingual READMEs, CONTRIBUTING,
  SECURITY, GOVERNANCE, CODE_OF_CONDUCT, DISCLAIMER, AGENTS,
  THIRD_PARTY_NOTICES, CI/PR-title workflows and Makefile targets.
- C ABI shared library (`make lib` -> `build/libanquic.so`,
  `include/anquic.h`, 170 `anq_*` exports) exposing varint/header/VN/Retry,
  frame parse/build and ACK ranges, packet protection/header protection/HKDF
  with persistent OpenSSL contexts, and a sans-IO connection/TLS handle;
  built with `ffi-emit-llvm` + `clang -fPIC -shared` linking the bridge/shim
  and workspace OpenSSL 3.5 static archives (version script exports only
  `anq_*`).  Added server ALPN configuration (`anq_conn_new_server_alpn`,
  `anq_conn_set_server_alpn` before the handshake; legacy `anq_conn_new_server`
  keeps empty-ALPN behavior) with OpenSSL `SSL_CTX_set_alpn_select_cb` /
  `SSL_select_next_proto` rejection (`no_application_protocol`, 0x178) and
  negotiated-ALPN query (`anq_conn_alpn`, client and server).
- C ABI tests (`tests/capi_smoke.py`, `tests/capi_smoke.c`), C11 header smoke,
  microbenchmark harness (`tests/bench/bench_capi.c`, `make capi-bench`), and
  `docs/C_API.md` covering ownership/errors/threading/linking/gaps and
  copy-inclusive ns/op + callgrind instruction results.
- Zero-copy header/frame parse path (`pkt_parse_meta` in `src/wire.anl`) and
  byte-buffer variants (`conn_send_buf`, `conn_*_into`, `retry_tag_into`)
  used by the C ABI to avoid transient AnLang string allocations on
  per-packet paths; existing AnLang APIs and semantics are unchanged.
- ANQ-1 session/security block: 0-RTT early data with accept/reject handling,
  session-ticket capture/resumption (ticket bundle with remembered peer
  transport parameters), server Retry token generation/validation and client
  Retry resend, stateless reset generation/detection, transmit and receive key
  update with phase tracking, reordering window, AEAD limits and auto-update
  threshold; C ABI exports and `tests/feature_test.anl` coverage.
- ANQ-2 CID/migration block: peer/local CID rotation (`NEW_CONNECTION_ID` /
  `RETIRE_CONNECTION_ID`), `active_connection_id_limit`, address-change
  detection and NAT rebinding, `PATH_CHALLENGE`/`PATH_RESPONSE` validation,
  `Preferred Address` parsing/config and migration APIs plus events.
- ANQ-3 recovery/CC block: packet- and time-threshold loss detection, PTO with
  exponential backoff and encrypted probes, retransmission queues, ACK ranges/
  ACK delay/persistent congestion, NewReno and approximate CUBIC, per-space
  ECN counters/validation/CE congestion response, DPLPMTUD binary-search PMTU
  probes with events, and token-bucket pacing.
- ANQ-4 protocol completeness: QUIC v2 (version/handshake/retry/initial salt
  and labels, RFC 9369 vectors), `version_information` (RFC 9368), DATAGRAM
  (RFC 9221) send/receive queues and size checks, configurable local transport
  parameters, `RESET_STREAM`/`STOP_SENDING`/`MAX_STREAMS`/`DATA_BLOCKED`
  emission, closing/draining state handling, and C ABI additions (now 170
  exports).
- ANQ-5 transport/benchmark harnesses: real UDP loopback harness
  (`tests/udp_harness.c`, `tests/udp_harness.sh`, `make udp-test`) exercising
  handshake, five concurrent streams, response validation, connection close
  and a drop-every-7th-datagram proxy; full-feature benchmark harness
  (`tests/bench/bench_features.anl`, `tests/bench/run_feature_bench.py`,
  `make bench-features`) covering handshake, 0-RTT, large-packet protection,
  multistream burst, loss recovery, migration/CID, DATAGRAM, Retry and key
  update with 3×15 sampling, median/min, RSS, host load and callgrind Ir.

### Changed

- Added project-owned crypto/buffer shim `ffi/anquic_shim.c` (bound through
  `ffi/anquic_ossl.anlbind`) that batches per-packet header protection, packet
  number recovery and AEAD operations into single FFI calls, uses direct
  OpenSSL `CRYPTO_gcm128_*` and x86_64 AES-NI assembly paths with runtime
  feature detection and EVP fallback, and implements HKDF/HMAC directly on
  OpenSSL SHA-256/SHA-384 with cached HMAC key-prefix state.
- Optimized packet sealing to encrypt from the AnLang payload buffer directly
  into the output packet (no intermediate copy), optimized header construction
  and parsing with the primitives-v3 `bytes` operations, and inlined frame
  parsers / STREAM-first dispatch for `frame_parse_stream`.
- Reworked the packet-protection shim's AES-GCM fast path: AAD and
  tail/finalization bookkeeping now run directly around OpenSSL's fused
  AES-NI GCM entry points, AES-NI CTR/block routines and the GCM context's
  GHASH callback, with combined tail GHASH, a wide partial-block CTR call
  when payload/tag room permits, overlapped header-protection mask work and
  in-place tag preservation.  Added 8-byte-DCID short/long header fast shim
  calls and skipped redundant `bytes.reserve` calls when capacity is already
  sufficient; the EVP fallback remains for ChaCha20-Poly1305 and
  non-AES-NI/AVX hosts.
- anquic binaries now link the workspace OpenSSL static archives (`libssl.a`,
  `libcrypto.a`), reducing peak RSS below the ngtcp2 harness; `Makefile`
  tracks FFI sources as prerequisites.
- Corrected the `frame_parse_stream` reported frame count to `iters * 14`
  (matching the timed loop and ngtcp2 harness; workload and loop counts
  unchanged).
- Updated benchmark documentation with before/after tables, callgrind
  instruction evidence and Step 1/Step 2 status: Step 1 (≥1.2× over ngtcp2)
  and Step 2 (≥1.3×) are met on all eight workloads (`initial_handshake`
  1.37×, `session_throughput` 1.38×, RSS below ngtcp2).
- Fixed the CI ngtcp2 oracle build by configuring ngtcp2 with
  `-DBUILD_TESTING=OFF` (avoiding its uninitialized munit submodule), migrated
  the AnLang FFI binding to the current `.anlbind` / `.anlabi` names, routed
  pointer-returning OpenSSL calls through integer-address shim wrappers with
  explicit `unsafe`/`ptr.from_u64` boundaries, and installed the OpenSSL QUIC
  TLS dispatch callbacks in the C bridge.
- Fourth-round packet-protection optimization: added offset-0 4-byte-PN
  compile-time-AAD fast entries (`seal_short8_fast`, `seal_long8_init_fast`,
  `open_packet_short0`/`long0`), precomputed the GCM tail keystream and
  deferred EK0 in one OpenSSL AES-ECB call before the fused GCM call,
  vectorized tail/length-block stores with AVX2 tail XOR in native builds,
  added a fast `parse_long` path using unchecked 64-bit string loads, and
  reordered tail GHASH / HP-mask work for overlap.  `initial_handshake` and
  `session_throughput` wall ratios reached 1.59×/1.59× (from 1.37×/1.38×)
  with callgrind instruction ratios 1.56×/1.56×; RSS stays below ngtcp2.
- Fifth-round optimization: generalized the offset-0 open/seal fast entries to
  all 1-4 byte PN shapes without generic fallback (removing a duplicate HP
  probe on 2-byte-PN packets), batched the four counter blocks plus EK0 of
  64-byte GCM payloads into one OpenSSL AES-ECB call issued before the AAD
  GHASH (hashing ciphertext before plaintext XOR on open), skipped the 1 MiB
  zero-fill when extending stream reassembly buffers (only the contiguous
  prefix is readable and chunks overwrite their range first), and replaced
  per-interval/per-stream-slot FFI u64 reads with inline `bytes` u64 builtins.
  Added a 64-byte payload 4-byte-PN round-trip assertion to the RFC 9001
  vector suite.  In the new 3×15 run six of eight workloads reach ≥2.2× wall
  (`pkt_parse_1rtt` 2.88×, `pkt_build_1rtt` 3.15×, `frame_parse_stream`
  2.64×, `hkdf_expand_label` 8.15×, `stream_reassembly` 2.61×,
  `ack_process` 3.72×) with RSS below ngtcp2; `initial_handshake` (1.52×) and
  `session_throughput` (1.54×) remain below 2× and are documented with
  callgrind/core-floor evidence (shared OpenSSL 128-bit VAES GCM core, host
  lacks AVX-512VL so OpenSSL's 256-bit VAES path is unavailable).
- Sixth-round benchmark on the feature-complete tree leaves the eight
  existing workloads and measurement protocol unchanged: six reach ≥2.2× wall
  (`pkt_parse_1rtt` 2.94×, `pkt_build_1rtt` 3.27×, `frame_parse_stream`
  2.41×, `hkdf_expand_label` 8.16×, `stream_reassembly` 2.61×,
  `ack_process` 3.72×); `initial_handshake` (1.56×) and
  `session_throughput` (1.57×) remain at the OpenSSL VAES GCM core floor;
  RSS 9732 vs 9816 KiB.  Documentation synced: 170 C ABI exports, 594 C ABI
  checks, 158 feature-test assertions, 130/132 session differential exact
  matches (2 classified), 11 differential divergence categories, and the
  full-feature benchmark table/callgrind results in `docs/BENCHMARKS.md`.
- Documented transport/interop evidence honestly: real UDP loopback
  client/server works under loss injection; independent ngtcp2/curl HTTP/3
  network interop is unavailable in this environment (curl 8.5.0 without
  HTTP/3, library-only ngtcp2 build), so the independent-implementation
  evidence is the in-memory ngtcp2 session differential.

### Fixed

- Connection accounting on discarded encryption levels: in-flight bytes are
  subtracted before sent-record counts are cleared, the application space
  discard flag is set for level 2, per-space PTO/loss timers and pending
  markers are reset, and PTO requeueing only touches unacked in-flight
  packets; fixes a phantom `bytes_in_flight` that blocked new stream data
  after handshake discard.
- Duplicate ack-eliciting packets now schedule an ACK again, so a lost ACK
  cannot stall retransmission until timeout; verified by repeated lossy UDP
  loopback runs.
