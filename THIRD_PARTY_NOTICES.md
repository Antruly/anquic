# Third-party notices

anquic's own source is licensed under the [MIT License](LICENSE).
Third-party components retain their own licences and terms; nothing in this
repository relicenses them.

This file is an inventory with pointers, not a substitute for a licence text.
The authoritative licence for any dependency is the one distributed with it.

## Runtime dependency

| Component | Version used | Purpose | Licence |
| --- | --- | --- | --- |
| OpenSSL | 3.5.9 (workspace `http3-refs/openssl35` build) | TLS 1.3 QUIC TLS API (`libssl`) and cryptography primitives (`libcrypto`) called through the FFI binding in `ffi/` | Apache License 2.0 |

OpenSSL libraries are linked at build/run time and are not redistributed in
this repository. The FFI declaration file `ffi/anquic_ossl.anlbind`, ABI descriptor
`ffi/x86_64-linux.anlabi`, marshaling helper `ffi/anquic_bridge.c` and crypto/
buffer shim `ffi/anquic_shim.c` are project code written for anquic against
the public OpenSSL C API, OpenSSL's GCM context layout/`CRYPTO_gcm128_*`
initialization, its GHASH callback and the x86_64 AES-NI assembly entry points
exported by the pinned OpenSSL 3.5.9 static archive, plus the AnLang C FFI
format; no ngtcp2 or valk source is copied into them.  The anquic test/benchmark binaries link the workspace
OpenSSL static archives (`libssl.a`, `libcrypto.a`); the ngtcp2 oracle and
benchmark harness link the same OpenSSL build dynamically.

## Development-only references (not distributed)

The following projects are used only during development as functional oracles,
vector sources or performance comparisons. No source code from them is
vendored or distributed in this repository; the C oracles under `tests/diff/`
and `tests/bench/` are harnesses written for this project that link against
separately obtained builds.

| Component | Version used for validation | Location in workspace | Purpose | Licence |
| --- | --- | --- | --- | --- |
| ngtcp2 | 1.28.0-DEV | `~/projects/http3-refs/ngtcp2` (static build in `build-ng`) | Differential oracle for headers, frames, transport parameters, full sans-IO handshake/stream session, synthetic 1-RTT error codes; benchmark comparison | MIT |
| valk | source subset (`lib/src`, `tests/src`) | `~/projects/http3-refs/valk` | Protocol layout/hot-path design reference and QUIC test-vector reference (`tests/src/quic.valk`); not buildable in this workspace | See upstream valk repository |
| OpenSSL | 3.5.9 source/build | `~/projects/http3-refs/openssl35`, `openssl-3.5.9*` | Runtime dependency and development build input | Apache License 2.0 |

## Build and test tooling

Not distributed with this repository:

| Tool | Used for | Licence |
| --- | --- | --- |
| AnLang / AnLangCode (`anlangc`, standard library) | Compiling and checking `.anl` sources and generated IR | MIT |
| LLVM / clang | Native code generation and C oracle/benchmark compilation | Apache-2.0 with LLVM exceptions / Apache-2.0 |
| GNU Make, GNU libc, binutils | Build and test scripts | GPL / LGPL |
| Python 3 | Differential test harnesses and benchmark orchestration | PSF-2.0 |
| Valgrind / callgrind | Instruction-level profiling (when used) | GPL-2.0-or-later |

## Test certificates

`tests/certs/server.crt` and `tests/certs/server.key` are self-signed test
credentials generated for this repository's test suite only and must not be
used outside local testing.
