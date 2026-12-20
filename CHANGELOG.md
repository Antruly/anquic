# Changelog

All notable changes to anhttp1 are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project follows
semantic versioning; while pre-1.0, releases increment the minor version.
Entries are generated from conventional commit subjects.

## [Unreleased]

### Added

- Repository rules and documentation aligned with the AnLang repositories:
  `README.md` / `README.zh-CN.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`,
  `SECURITY.md`, `GOVERNANCE.md`, `DISCLAIMER.md`, `AGENTS.md`,
  `THIRD_PARTY_NOTICES.md`, `docs/COMPLIANCE.md`, CI and PR-title workflows.
- Five-column benchmark protocol: pico `-O3`, pico `-O3 -march=native`,
  verilith (`target-cpu=native`), anhttp1 `--cpu native`, and anhttp1
  `--cpu baseline`, with repeat aggregation for 3×15-round runs.

## [0.1.0] - 2026-12-20

Initial public release of the strict HTTP/1.1 head parser and chunked decoder.

### Added

- Request and response head parsing: request line, status line, header fields,
  body framing (`Content-Length`, `Transfer-Encoding`, Host, HEAD/CONNECT,
  1xx/204/304 rules), and strict CRLF handling.
- Error classification aligned with verilith-http 0.1.0 strict mode
  (`ERR_*` codes 1–14, `error_is_framing`, `error_message`).
- Zero-copy header span table in a caller-reusable `std.vec` of `u32`.
- Incremental input support: `parse_request_with(last_len)` and
  `src/stream.anl` arbitrary-split accumulation.
- `ChunkedDecoder` strict 22-state machine with chunk extensions, trailers,
  64-bit overflow rejection, `keeping_trailers` mode, incremental splits, and a
  fast path for complete standard chunked bodies using
  `vec.copy_within_u32` batch moves.
- u8x32 SIMD header scanning, fused 32-byte header-line fast path, SWAR/64-bit
  framing header-name checks, and scalar fallback for unusual shapes.
- Test suites: `vectors` (117 required vectors), `logic_test` (AnLang API,
  framing, chunked, SHA-256), `diff_test` vs verilith-http (7117 records),
  `split_test` (1233 / 2206 / 7110 split cases), and `llhttp_diff` vs llhttp
  9.5.0 strict mode (6700 records, 846 classified RFC whitelist differences).
- Benchmark harness comparing picohttpparser, verilith-http and anhttp1 over
  deterministic messages (`minimal_get`, `browser_req`, `big_100_headers`,
  `post_cl`, `chunked_req`, `response_reason`, `chunked_decode_4k`).
