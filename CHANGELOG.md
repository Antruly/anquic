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
- OpenSSL 3.5 QUIC TLS FFI bridge (`ffi/anquic_ossl.uvb`,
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
