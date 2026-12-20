# AGENTS.md

Guidance for AI agents working in this repository. Humans should read
[CONTRIBUTING.md](CONTRIBUTING.md) and
[docs/BENCHMARKS.md](docs/BENCHMARKS.md).

## What this repository is

anhttp1 is a strict RFC 9112 HTTP/1.1 message-head parser and chunked decoder
written in AnLang. Its functional baseline is verilith-http 0.1.0 strict mode;
its cross-check oracle is llhttp 9.5.0 strict mode. The parser lives in
`src/{model,scan,parse,api,chunked,stream,sha256,main}.anl`; tests and the
verdict CLI live under `tests/`. The AnLang compiler and standard library are
external toolchain inputs under `~/projects/anhttp1-refs/toolchain/` (or a
checkout of Antruly/AnLangCode). Reference implementations under
`~/projects/anhttp1-refs/`, `~/projects/AnLangCode*` and
`~/projects/anlang-fm` are read-only; never modify the compiler or references to
make a test or benchmark pass.

## Build and verify

```sh
make check
make build
./tests/run_tests.sh          # logic, vectors, verilith diff, split, llhttp diff
make diff-test                # needs build/cargo-diff/release/verilith-diff
make split-test               # needs build/cargo-diff/release/verilith-diff
make llhttp-oracle llhttp-diff
make bench                    # five-column alternating benchmark
REPEATS=3 ROUNDS=15 ./tests/bench/run_bench.sh
```

If `verilith-diff` is missing, `diff_test.py` and `split_test.py` skip; if the
llhttp oracle cannot be built, `llhttp_diff.py` skips. Record skips honestly.

## Rules

- Follow [CONTRIBUTING.md](CONTRIBUTING.md): Conventional Commits, tests and
  docs in the same change, no weakening tests, no assistant/tool names in
  commits, PR descriptions or docs.
- Never claim a validation ran if it did not. Paste commands and observed
  results; say `not verified` when a check was skipped.
- Keep strict RFC 9112 semantics aligned with verilith-http 0.1.0 strict mode.
  Every llhttp difference must be classified by `tests/compliance.py` and
  documented in `docs/COMPLIANCE.md`; add categories with RFC citations.
- Do not change benchmark message sets, iteration counts, or the measured
  workload to hide a performance gap. Keep `messages.py` and the five-column
  protocol; document limitations and missing AnLang primitives instead.
- Use only existing AnLang primitives; do not edit the compiler/stdlib snapshot.
  If an unchecked load, byte view of `std.vec`, or better SIMD classification is
  needed, list it in the performance notes.
- Keep README/README.zh-CN/COMPLIANCE/BENCHMARKS counts in sync with test
  outputs (records, whitelist counts, benchmark numbers).
- Do not commit build outputs, caches, reference sources or local absolute
  paths outside documented Makefile defaults.
