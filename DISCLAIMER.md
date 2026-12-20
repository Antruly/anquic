# Disclaimer

## Responsible use

anquic is a sans-IO QUIC v1 protocol library (with OpenSSL 3.5 crypto/TLS)
for lawful software development: building clients, servers, proxies, test
harnesses and protocol tooling you own or are authorised to work on.

The project does not support and will not help with:

- building malware or tooling whose purpose is to attack, deceive, or degrade
  another system;
- bypassing authentication, access controls, or transport security on systems
  you do not control;
- using the library to attack, flood, or bypass transport security on systems
  you do not control;
- violating the licences of development references (ngtcp2, valk) or OpenSSL
  and other libraries you use.

## User responsibility

You decide which datagrams you feed to the library and what you do with its
outputs. anquic implements the QUIC v1 wire/frame/connection state machine and
delegates TLS/cryptography to OpenSSL; it does not provide UDP/socket I/O,
application protocol policy, certificate verification defaults for servers, or
traffic-limiting policy. Callers should bound inputs, manage connection and
resource limits, and treat library output as one component of a complete QUIC
implementation.

The project is pre-1.0. It is tested on Linux (`x86_64`) with the toolchains
described in the README, but it is not audited for every platform, ABI, or
workload. Do not rely on it for safety-critical or regulated deployments without
your own review and validation.

## Benchmarks and claims

Benchmark numbers in `docs/BENCHMARKS.md` are measured on one machine with
specific compiler/toolchain versions, input messages, and harness rules. They
describe that measurement, not a guarantee for every workload. Where the
requested performance targets are not reached, the remaining gap and its
instruction-level/microbenchmark evidence are documented rather than hidden by
changing the benchmark methodology.

## No warranty

The software is provided under the [MIT License](LICENSE), without warranty of
any kind. See the licence for the full terms.
