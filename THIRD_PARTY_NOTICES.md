# Third-party notices

anhttp1's own source is licensed under the [MIT License](LICENSE).
Third-party components retain their own licences and terms; nothing in this
repository relicenses them.

This file is an inventory with pointers, not a substitute for a licence text.
The authoritative licence for any dependency is the one distributed with it.

## Development-only references (not distributed)

The following projects are used only during development to compare behaviour or
benchmark performance. No source code from them is vendored or distributed in
this repository; `tests/llhttp/llhttp_oracle.c` is a harness written for this
project that links against a separately obtained llhttp checkout.

| Component | Version used for validation | Location in workspace | Purpose | Licence |
| --- | --- | --- | --- | --- |
| llhttp | 9.5.0 strict mode | `~/projects/anhttp1-refs/llhttp/gen` (or external checkout) | Compliance oracle for `tests/llhttp_diff.py` | MIT |
| picohttpparser | workspace snapshot | `~/projects/anhttp1-refs/picohttpparser` | Benchmark comparison in `tests/bench/bench_pico.c` | MIT |
| verilith-http | 0.1.0 strict mode | `~/projects/anhttp1-refs/verilith-http-0.1.0` | Functional baseline and differential oracle (`tests/diff/`, `tests/bench/`) | See upstream repository |

The `tests/diff/Cargo.toml` and `tests/bench/Cargo.toml` manifests refer to the
local verilith-http path as a development dependency; the checker/benchmark
binaries built from them are not committed.

## Build and test tooling

Not distributed with this repository:

| Tool | Used for | Licence |
| --- | --- | --- |
| AnLang / AnLangCode (`anlangc`, standard library) | Compiling and checking `.anl` sources and the generated IR | MIT |
| LLVM / clang | Native code generation and C/C oracle/benchmark compilation | Apache-2.0 with LLVM exceptions / Apache-2.0 |
| GNU Make, GNU libc, binutils | Build and test scripts | GPL / LGPL |
| Rust / Cargo | Building verilith-http differential and benchmark helpers | MIT / Apache-2.0 |
| Python 3 | Test harnesses and benchmark orchestration | PSF-2.0 |
| Valgrind / callgrind | Instruction-level profiling used for performance analysis | GPL-2.0-or-later |

## System libraries

The compiled test binaries link against the platform C library and math library
(`libc`, `libm`, `libdl`) and zlib where required by the AnLang runtime; these
are not redistributed here and their licences attach to the built binary and
your distribution.
