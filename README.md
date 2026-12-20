<div align="center">

# anhttp1

### A zero-copy HTTP/1.1 head parser and chunked decoder written in AnLang.

**RFC 9112 strict message-head parsing, body framing, and chunked decoding with reusable caller-owned buffers — no sockets, no I/O, no event loop.**

[![MIT license](https://img.shields.io/badge/license-MIT-f4c430?style=flat-square)](LICENSE)
[![CI](https://github.com/Antruly/anhttp1/actions/workflows/ci.yml/badge.svg?branch=master)](https://github.com/Antruly/anhttp1/actions/workflows/ci.yml)
[![AnLang](https://img.shields.io/badge/AnLang-1-22d3ee?style=flat-square)](https://github.com/Antruly/AnLang)
[![Status](https://img.shields.io/badge/status-pre--1.0%20%C2%B7%20in%20development-orange?style=flat-square)](#status)

**English** · [简体中文](README.zh-CN.md)

[Overview](#overview) · [Quick start](#quick-start) · [API](#api) · [Compliance](#compliance) · [Benchmarks](#benchmarks) · [Documentation](#documentation)

</div>

> [!NOTE]
> anhttp1 is a parser library, not a server and not a transport layer. It
> consumes an immutable byte slice, writes zero-copy header spans into a
> caller-supplied `std.vec` (`u32`), and returns a `parse_result`. Memory is
> allocated only when the caller's span vector grows.

![anhttp1](https://img.shields.io/badge/anhttp1-HTTP%2F1.1%20parser-0b7285?style=flat-square)

## Overview

anhttp1 implements the message-head grammar of RFC 9112 with a small,
dependency-free AnLang codebase:

- **Requests and responses.** Request line, status line, header fields, body
  framing (`Content-Length`, `Transfer-Encoding`, Host, HEAD/CONNECT/1xx/204/304
  rules) in one pass.
- **Strict by default.** Rejects bare LF/CR, obs-fold, whitespace before the
  colon, non-token field names, invalid field values, conflicting or malformed
  `Content-Length`, `Transfer-Encoding` in HTTP/1.0, missing or duplicate Host,
  and CL+TE conflicts.
- **llhttp-aligned compliance.** Verified against verilith-http 0.1.0 strict
  mode (7117-record differential corpus) and llhttp 9.5.0 strict mode
  (6700-record oracle corpus); every llhttp difference is a documented RFC
  whitelist category in [`docs/COMPLIANCE.md`](docs/COMPLIANCE.md).
- **Chunked decoder.** A strict 22-state machine mirroring verilith-http's
  `CState`, with a fast path for complete standard chunked bodies, trailer
  parsing, 64-bit overflow rejection, and incremental split-invariance.
- **SIMD-friendly.** u8x32 AVX2-style masks for header names/values, a fused
  32-byte header-line fast path, and 64-bit scalar comparisons for framing
  header names. The SIMD paths fall back to a complete scalar parser for
  unusual shapes.
- **Zero-copy spans.** Header names and values are stored as byte offsets/lengths
  in a reusable `std.vec` of `u32` values; `str.slice` returns views into the
  input buffer.

## Quick start

Requirements: the AnLang toolchain (`anlangc` + standard library). The Makefile
defaults to the workspace toolchain snapshot and can be overridden:

```sh
make check                 # static check of sources
make build                 # build/anhttp1 + build/logic_test (--cpu native)
make test                  # logic, vectors, verilith diff, split, llhttp diff
make build-bench           # pico (-O3 and -O3 -march=native), verilith, anhttp1
make bench                 # 5-column alternating benchmark
```

Toolchain overrides:

```make
ANLANGC ?= /home/zwy/projects/anhttp1-refs/toolchain/anlangc
ANLANG_STD ?= /home/zwy/projects/anhttp1-refs/toolchain/std
CC ?= clang
CPU ?= native
PICO_DIR ?= /home/zwy/projects/anhttp1-refs/picohttpparser
LLHTTP_DIR ?= /home/zwy/projects/anhttp1-refs/llhttp/gen
```

The verdict CLI (`build/anhttp1`) reads a binary record stream on stdin and is
used by the test harnesses:

```sh
printf 'GET / HTTP/1.1\r\nHost: example.com\r\n\r\n' | build/anhttp1
```

## API

Sources live in [`src/`](src): `model.anl` (types/constants/accessors),
`scan.anl` (character classes and SIMD mask helpers), `parse.anl`, `api.anl`,
`chunked.anl`, `stream.anl`, `sha256.anl` (test CLI), and `main.anl` (test CLI).

### Parsing a request or response

```anl
(import "../src/api.anl"
  (only parse_request parse_request_with parse_response parse_response_with))
(import "../src/model.anl"
  (only parse_result parse_options default_options
        status_partial status_complete status_error
        body_empty body_length body_chunked body_close
        header_count header_name header_value))

(let h (vec.new_u32 (const u64 400)))          ; reusable header span table
(let buf "POST /upload HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\n\r\nhello")
(let r (call parse_request buf h))

;; r.status: 0=Partial, 1=Complete, 2=Error; r.err is an ERR_* code or 0
(if (eq (get r status) (call status_complete))
  (do
    (println (str.slice buf (get r method_off) (get r method_len))) ; POST
    (println (get r head_len))                                      ; 65
    (println (get r body_kind))                                     ; 1 (BODY_LENGTH)
    (println (get r body_len))                                      ; 5
    (println (get r header_count))                                  ; 2
    (println (call header_name buf h (const u64 0)))                ; Host
    (println (call header_value buf h (const u64 0))))              ; example.com
  (do))
(drop r)
(vec.free_u32 h)
```

Function signatures:

```text
(fn parse_request        (buf string) (hdrs i64)                    (ret parse_result) (effects alloc))
(fn parse_request_with   (buf string) (hdrs i64) (opts parse_options) (ret parse_result) (effects alloc))
(fn parse_response       (buf string) (hdrs i64) (head bool) (connect bool) (ret parse_result) (effects alloc))
(fn parse_response_with  (buf string) (hdrs i64) (max_headers u64) (head bool) (connect bool)
                                                                     (ret parse_result) (effects alloc))
```

`hdrs` is a `std.vec` of `u32` created by the caller; it is cleared at the
start of each parse and filled with four `u32` values per header
`[name_off, name_len, value_off, value_len]`.

`parse_result` fields: `status`, `err`, `method_off`, `method_len`, `target_off`,
`target_len`, `reason_off`, `reason_len`, `minor_version`, `http_status`,
`head_len`, `body_kind`, `body_len`, `header_count`.

Error codes (`is_framing()` is true for 9–13):

| Code | Function | Meaning |
| ---: | --- | --- |
| 1 | `err_method` | method is not a non-empty token followed by one SP |
| 2 | `err_target` | invalid or empty request target |
| 3 | `err_version` | not `HTTP/1.<digit>` |
| 4 | `err_status` | invalid status line / status code / reason |
| 5 | `err_newline` | bare LF/CR or line not ended by CRLF |
| 6 | `err_header_name` | invalid field name, whitespace before colon, obs-fold |
| 7 | `err_header_value` | invalid field value byte |
| 8 | `err_too_many_headers` | header count exceeds `max_headers` |
| 9 | `err_content_length` | invalid, conflicting, or malformed Content-Length |
| 10 | `err_transfer_encoding` | invalid Transfer-Encoding / chunked ordering |
| 11 | `err_content_length_and_transfer_encoding` | CL and TE both present |
| 12 | `err_transfer_encoding_http10` | TE in an HTTP/1.0 message |
| 13 | `err_host` | missing or repeated Host |
| 14 | `err_chunked` | malformed chunked body (decoder result status 2) |

`parse_request`/`parse_response` use `max_headers = 100` and `last_len = 0`.
`parse_request_with` accepts `parse_options { last_len, max_headers }`;
non-zero `last_len` is the verilith-compatible incremental resume hint.

### Chunked decoder

```anl
(import "../src/chunked.anl"
  (only chunked_new chunked_keeping_trailers chunked_decode
        chunked_free chunked_in_data))
(import "../src/model.anl" (only chunked_result))

(let dec (call chunked_new))                 ; or (call chunked_keeping_trailers)
(let body (vec.new_u32 (const u64 8192)))    ; each u32 element is one byte (0..255)
;; fill `body` with encoded bytes, then:
(let r (call chunked_decode dec body len))
;; r.status: 0=More, 1=Done, 2=Invalid; r.out=decoded bytes;
;; r.rest=trailing bytes after the body when Done.
(call chunked_free dec)
```

The decoder decodes in place at the front of the `u32` byte buffer and matches
verilith-http's 22-state strict state machine, including chunk extensions,
trailers, overflow checks, and split-invariance. `chunked_keeping_trailers`
stops at the trailer section start (pico `consume_trailer=0` semantics).

### Incremental / split input

Two supported approaches:

1. `parse_request_with` with `last_len` (same linear-time resume semantics as
   verilith-http's `request_resume`).
2. `src/stream.anl` (`stream_new`, `stream_feed_request`,
   `stream_feed_response`, `stream_bytes`, `stream_free`) for arbitrary chunk
   splits with the same final verdict as one-shot parsing.

## Compliance

The functional baseline is **verilith-http 0.1.0 strict mode**; the
cross-check baseline is **llhttp 9.5.0 strict mode**.

- `tests/vectors.py` — 117 hand-written required vectors.
- `tests/logic_test.anl` — AnLang unit assertions (API, framing, chunked,
  SHA-256).
- `tests/diff_test.py` — 7117 records vs verilith-http; 287 classified
  authority-aligned differences, 0 unexpected.
- `tests/split_test.py` — 1233 header stream split cases, 2206 `last_len`
  cases, and 7110 chunked split cases.
- `tests/llhttp_diff.py` + `tests/llhttp/llhttp_oracle.c` — 6700 records vs
  llhttp 9.5.0: 5854 exact matches, **846 whitelisted differences**, 0
  unexpected.

The 11 documented llhttp-vs-RFC whitelist categories are explained with counts
and RFC citations in [`docs/COMPLIANCE.md`](docs/COMPLIANCE.md):

| Category | Count | llhttp vs anhttp1/RFC |
| --- | ---: | --- |
| `method_unknown` | 455 | llhttp restricts methods to its table; anhttp1 accepts any tchar method (RFC 9110 9.1) |
| `host_validation` | 147 | llhttp does not enforce Host presence/uniqueness; anhttp1 does (RFC 9112 3.2) |
| `request_line_whitespace` | 89 | llhttp accepts whitespace runs / HTTP/0.9; anhttp1 enforces strict ABNF (RFC 9112 3) |
| `te_http10` | 89 | llhttp accepts TE in HTTP/1.0; anhttp1 rejects it (RFC 9112 6.1/6.3) |
| `leading_line_lenience` | 31 | llhttp accepts leading bare LF / response empty lines; anhttp1 only skips CRLF empty lines (RFC 9112 2.2) |
| `version_strict` | 21 | llhttp accepts only 1.0/1.1; anhttp1 follows DIGIT.DIGIT (RFC 9112 2.3) |
| `version_extra_accept` | 7 | llhttp accepts HTTP/2.0 and HTTP/0.9; anhttp1 restricts to HTTP/1.x (RFC 9112 2.3) |
| `chunk_ext_bws` | 3 | llhttp rejects BWS around chunk extensions; anhttp1 accepts grammar BWS (RFC 9112 7.1.1) |
| `early_header_conflict` | 2 | llhttp reports CL+TE early; anhttp1 reports Partial until headers end (RFC 9112 2.1) |
| `duplicate_cl` | 1 | llhttp rejects identical repeated CL; anhttp1 accepts identical values (RFC 9112 6.3) |
| `te_empty_elements` | 1 | llhttp rejects empty TE list elements; anhttp1 ignores them (RFC 9110 5.6.1.2) |

## Benchmarks

See [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md) for the full measurement
protocol, compile flags, callgrind instruction profiles, and limitation notes.
Summary table (median / min ns/request; `taskset -c 0`; 3 × 15 alternating
rounds = 45 samples; update this table from the same run as `docs/BENCHMARKS.md`):

<!-- BENCH_TABLE_START -->
Values are median / min ns/request over 3 × 15 alternating rounds (45 samples per tool/message), `taskset -c 0`; compile flags are listed in [docs/BENCHMARKS.md](docs/BENCHMARKS.md).

| Message | Bytes | pico -O3 ns | pico -O3 -march=native ns | verilith ns | anhttp1 --cpu native ns | anhttp1 --cpu baseline ns | anhttp1 MB/s | pico_native / anhttp1 | verilith / anhttp1 | Step 1 | Step 2 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- | --- |
| minimal_get | 37 | 18.1 / 16.7 | 20.4 / 20.1 | 28.9 / 27.9 | 15.6 / 15.2 | 16.9 / 16.4 | 2372.8 | 1.31x | 1.85x | pass | fail |
| browser_req | 1245 | 342.4 / 338.4 | 214.9 / 213.7 | 198.3 / 195.7 | 150.9 / 150.1 | 180.2 / 178.9 | 8248.0 | 1.42x | 1.31x | pass | fail |
| big_100_headers | 7572 | 1863.5 / 1833.8 | 1191.4 / 1164.0 | 1106.0 / 1094.9 | 804.0 / 791.4 | 1119.7 / 1105.8 | 9418.5 | 1.48x | 1.38x | pass | fail |
| post_cl | 1205 | 69.7 / 67.9 | 62.5 / 61.3 | 66.6 / 64.7 | 49.5 / 48.8 | 60.7 / 60.3 | 24321.1 | 1.26x | 1.35x | pass | fail |
| chunked_req | 4404 | 68.7 / 67.2 | 67.3 / 65.8 | 72.3 / 70.8 | 46.9 / 45.9 | 58.2 / 57.6 | 93889.8 | 1.43x | 1.54x | pass | fail |
| response_reason | 440 | 145.2 / 141.4 | 131.2 / 128.0 | 121.2 / 119.1 | 94.5 / 93.2 | 118.7 / 117.7 | 4656.5 | 1.39x | 1.28x | pass | fail |
| chunked_decode_4k | 4229 | 169.3 / 165.9 | 169.0 / 164.3 | 403.8 / 394.9 | 389.7 / 382.1 | 453.1 / 441.1 | 10851.8 | 0.43x | 1.04x | fail | fail |
<!-- BENCH_TABLE_END -->

## Documentation

- [`docs/COMPLIANCE.md`](docs/COMPLIANCE.md) — llhttp oracle, whitelist
  categories and RFC citations.
- [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md) — benchmark protocol, raw results,
  instruction-level analysis and known primitive gaps.
- [`CONTRIBUTING.md`](CONTRIBUTING.md), [`GOVERNANCE.md`](GOVERNANCE.md),
  [`SECURITY.md`](SECURITY.md), [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md),
  [`DISCLAIMER.md`](DISCLAIMER.md), [`AGENTS.md`](AGENTS.md),
  [`CHANGELOG.md`](CHANGELOG.md),
  [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).

## Status

Pre-1.0 and under active development. Parsing, framing, chunked decoding and
the differential suites pass on Linux x86_64 with the pinned AnLang toolchain
snapshot. Known limitations and missing compiler primitives are tracked in the
"Known limitations" section of `docs/BENCHMARKS.md` and `README.zh-CN.md`.

## License

[MIT](LICENSE) © 2026 zhuweiye. See
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md): llhttp, picohttpparser and
verilith-http are used only as external development references/comparison
oracles and are not distributed in this repository.
