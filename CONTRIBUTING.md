# Contributing to anquic

anquic welcomes focused bug fixes, QUIC wire/frame/connection correctness tests,
compliance vector additions, documentation improvements, and performance work
that keeps the strict RFC 9000/9001/9002 semantics unchanged. For changes to the
public API, error classification, or benchmark methodology, open an issue or
design discussion first so the direction is agreed before the code.

anquic follows the same AI-first, human-gate model as the AnLang repositories:
agents are first-class tools, but a human owner is responsible for every change
and its validation evidence.

## Development setup

Requirements:

- the AnLang toolchain (`anlangc` plus the standard library), typically from
  the workspace snapshot under `http3-refs/toolchain/` or a checkout of
  [Antruly/AnLangCode](https://github.com/Antruly/AnLangCode) with its `anlang`
  submodule;
- `clang` and GNU Make;
- Python 3 for the test harnesses;
- OpenSSL 3.5 (for `libssl`/`libcrypto`; the workspace build is under
  `http3-refs/openssl35`);
- optional: ngtcp2 1.28.0 static libraries (including `libngtcp2_crypto_ossl`)
  built in `http3-refs/ngtcp2/build-ng` for the differential and benchmark
  oracles.

The Makefile accepts overrides:

```sh
make ANLANGC=/path/to/anlangc ANLANG_STD=/path/to/std check
make ANLANGC=/path/to/anlangc ANLANG_STD=/path/to/std build
./tests/run_tests.sh
make bench
make oracle
```

Common checks:

```sh
make check                 # anlangc check on sources and tests
make build                 # build/anquic and test binaries
./tests/run_tests.sh       # logic, vectors, conn, split, fuzz, ngtcp2 diffs
make diff-test             # frame/TP/header differential only
make session-test          # ngtcp2 session + 1-RTT error differential
make split-test            # split-invariance tests only
make fuzz-test             # adversarial datagram/sequence fuzz
make bench                 # ngtcp2/anquic alternating benchmark
```

The ngtcp2 differentials require the C oracle binaries (`build/oracle`,
`build/oracle_session`) linked against a local ngtcp2 static build. If they are
unavailable, `tests/diff_test.py` and `tests/session_diff.py` report a skip
rather than failing, and CI still runs the standalone logic, vector, conn,
split and fuzz tests.

## Reporting issues

Include the actual result, the shortest reproduction (message bytes plus whether
you used the request, response, streaming or chunked API), the AnLang compiler
version (`anlangc --version`), OS/architecture, clang version, and any relevant
connection event/error fields. For compliance differences, state which
RFC (9000/9001/9002) or ngtcp2 behavior you compared against and include the
exact input bytes or frame definition.

Never claim that a test or benchmark ran if it did not; paste commands and
observed output, and explicitly mark skipped checks.

## Pull request rules

- One topic per PR. Keep commit subjects imperative and under about 72
  characters.
- Commit subjects and PR titles use Conventional Commits:
  `type(scope): imperative outcome`, for example
  `fix(frame): reject truncated STREAM frame in 1-RTT packet`.
  Allowed types: `feat`, `fix`, `docs`, `refactor`, `perf`, `test`, `build`,
  `ci`, `chore`, `revert`.
- Do not add assistant or tool names as co-authors in commits, PR bodies or
  documentation. Sign commits with your own identity.
- Do not weaken or delete a test to make a change pass. New behavior needs a
  regression test; changed expected vectors must be justified against the RFC
  or a documented compliance category.
- Update `docs/COMPLIANCE.md` together with the differential classifier when
  adding a new divergence category; every difference must remain classified.
- Update `docs/BENCHMARKS.md` and the benchmark tables in `README.md` /
  `README.zh-CN.md` when performance numbers or the benchmark protocol change.
  Lists and counts in the READMEs and docs must stay in sync with the tests.
- Do not commit build outputs, caches, reference checkouts, or local absolute
  paths outside the documented Makefile defaults.

## Validation expectations

Before requesting review, run the checks that cover your change and record the
observed results. In particular:

- parser/decoder changes: `make check build` and `./tests/run_tests.sh` (or the
  applicable subsets if optional references are absent);
- connection/compliance changes: `make diff-test session-test` when the ngtcp2
  oracle is available;
- performance changes: `make bench` with the 3×15-round setting documented in
  `docs/BENCHMARKS.md`, plus repeatable instruction-count evidence (callgrind or
  equivalent) if claiming a speedup.

The reference directories (`http3-refs/`, `AnLangCode/`, `anlang-fm/`) are
read-only inputs. Do not modify the compiler or the reference implementations to
make a test pass; report missing compiler primitives in the performance notes
instead.

## AI contribution policy

- AI tools are allowed for code, tests, docs and review passes.
- A human owner must review the final diff, understand the change and edge
  cases, and be able to explain the validation evidence and remaining gaps.
- Agents act within the operator's authorization and never attest to human
  review or hide skipped checks. Disclose substantial AI assistance in the PR
  body so reviewers know how to read the evidence.
- The human owner remains accountable for the complete change.

## Licensing

By contributing, you agree that your contribution is licensed under the
project's [MIT License](LICENSE) and that you have the right to submit it,
including AI-assisted content you are responsible for. Development-only
references (ngtcp2, valk) and the OpenSSL runtime dependency remain under
their upstream licences and are not redistributed here; see
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
