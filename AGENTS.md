# AGENTS.md

Guidance for AI agents working in this repository. Humans should read
[CONTRIBUTING.md](CONTRIBUTING.md) and [docs/BENCHMARKS.md](docs/BENCHMARKS.md).

## What this repository is

anquic is a sans-IO QUIC v1 (RFC 9000/9001/9002) protocol library written in
AnLang. Its crypto and TLS 1.3 layer is delegated to OpenSSL 3.5 through the C
FFI binding in `ffi/anquic_ossl.anlbind` and `ffi/anquic_bridge.c`. The protocol
sources live in `src/{const,util,aead,wire,frame,stream,interval,conn,tls,state_off*}.anl`;
tests, differential oracles and benchmarks live under `tests/`. The AnLang
compiler and standard library are external toolchain inputs under
`~/projects/http3-refs/toolchain/` (or a checkout of Antruly/AnLangCode).
Reference implementations under `~/projects/http3-refs/{ngtcp2,valk,openssl35}`
are read-only; never modify the compiler, OpenSSL or references to make a test
or benchmark pass.

## Build and verify

```sh
make check
make build
./tests/run_tests.sh          # logic, vectors, conn, split, fuzz, ngtcp2 diffs
make diff-test                # frame/TP/header differential
make session-test             # ngtcp2 session + 1-RTT error-code differential
make split-test
make fuzz-test
make oracle                   # build ngtcp2 C oracles (oracle + oracle_session)
make bench                    # ngtcp2/anquic alternating benchmark
REPEATS=3 ROUNDS=15 ./tests/bench/run_bench.sh
```

If `build/oracle`/`build/oracle_session` are missing, `tests/diff_test.py` and
`tests/session_diff.py` skip; record skips honestly. Run test binaries with
`timeout` and a memory limit (`ulimit -v`) in constrained environments.

## Rules

- Pure AnLang plus the standard library and C FFI to OpenSSL. Never implement
  cryptography in AnLang; use OpenSSL `libcrypto`/`libssl` via the FFI binding.
- Keep the library sans-IO: no sockets, UDP, event loops, or blocking I/O.
  `conn_recv` consumes complete datagrams from caller memory; `conn_send`
  returns datagrams as strings.
- Follow [CONTRIBUTING.md](CONTRIBUTING.md): Conventional Commits, tests and
  docs in the same change, no weakening tests, no assistant/tool names in
  commits, PR descriptions or docs.
- Never claim a validation ran if it did not. Paste commands and observed
  results; say `not verified` when a check was skipped.
- Keep strict RFC 9000/9001/9002 semantics aligned with ngtcp2 1.28.0. Every
  observed difference must be classified in `docs/COMPLIANCE.md` with RFC
  citations; add categories as needed.
- Do not change benchmark workloads, iteration counts or measurement protocol
  to hide a performance gap. Keep `tests/bench/bench_ngtcp2.c` and
  `tests/bench/bench_anquic.anl` implementing the same workload definitions;
  document limitations and missing AnLang primitives in
  `docs/BENCHMARKS.md`.
- Keep README/README.zh-CN/COMPLIANCE/BENCHMARKS counts and benchmark tables in
  sync with test outputs.
- Do not commit build outputs, caches, reference sources or local absolute
  paths outside documented Makefile defaults.
