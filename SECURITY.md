# Security Policy

## Supported versions

Security fixes are provided for the latest state of `master` (and the default
branch of the repository's upstream). anquic is pre-1.0; until the first tagged
release, fixes land on the default branch. Upgrade before reporting a problem
that may already have been resolved.

## Reporting a vulnerability

Do not disclose vulnerabilities in a public issue.

Use **Report a vulnerability** in the repository's **Security** tab to submit a
report privately, or contact the maintainer through the repository's listed
security contact. Include:

- the affected revision;
- operating system and architecture;
- the affected component (`wire.anl`, `frame.anl`, `aead.anl`, `conn.anl`,
  `stream.anl`, `tls.anl`, `ffi/`, or the test CLI);
- impact, the exact datagram/frame bytes or sequence that reproduces it, and any
  suggested mitigation;
- whether the issue is a parser crash/hang, incorrect accept/reject or error
  code, cryptographic/key-schedule issue, or a deviation from the documented
  RFC 9000/9001/9002 compliance rules.

Remove credentials, tokens, private paths, and unintended personal data from
logs and sample inputs.

The maintainer will acknowledge the report, assess its scope, and coordinate
remediation and disclosure timing with the reporter.

## Security boundary

anquic is a sans-IO protocol library, not a server, transport or sandbox.

- **Inputs are untrusted bytes.** Parsing must be memory-safe and terminate on
  adversarial, truncated, or malformed QUIC datagrams. The differential and
  fuzz suites cover malformed headers, truncated frames, invalid ACK ranges,
  flow-control/stream-limit violations, unknown packet/frame types and
  adversarial handshake sequences.
- **The library does not perform I/O.** It does not open sockets, files or
  network connections. The caller supplies datagrams to `conn_recv` and
  receives datagrams from `conn_send`; timers are driven by caller-supplied
  timestamps and `conn_expiry`.
- **Callers own buffers and transport.** Datagrams are byte strings; the
  connection uses internal buffers for CRYPTO/stream data and returns stream
  data as zero-copy views/strings backed by its stream buffers, so callers must
  consume or copy them before freeing the connection.
- **Cryptography and TLS are OpenSSL's responsibility.** Packet protection,
  HKDF, AEAD, header protection and TLS 1.3 run inside OpenSSL 3.5 via the FFI
  bridge. Key material must be handled according to OpenSSL and caller policy;
  secret random values and certificate files are caller-controlled.
- **Limits are the caller's responsibility.** The implementation bounds CRYPTO
  buffers, stream buffers, stream slots and ACK ranges, but callers must bound
  number of connections, datagram sizes, application-level stream data and
  certificate policy for their service.
- **Strict mode is intentional.** anquic rejects constructs that ngtcp2 accepts
  at a decoder layer (and vice versa); see
  [`docs/COMPLIANCE.md`](docs/COMPLIANCE.md) for the classified deviations and
  RFC rationale. A difference that is not in the whitelist is a bug.
- **Development references are not runtime dependencies beyond OpenSSL.**
  ngtcp2 and valk are used only for development-time comparison and are not
  distributed with this repository. See
  [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## Generated binaries

A native binary built from these sources with `anlangc build` is an ordinary
executable linked against libc and whatever runtime libraries the AnLang
toolchain uses. Treat it like any other compiled program: review the source it
came from, and do not run binaries from untrusted sources. The test CLI is for
differential testing and is not a hardened network service.

## Cryptography notice

All cryptographic operations are performed by OpenSSL 3.5 (`libcrypto`/
`libssl`). anquic does not implement cryptographic primitives itself. The
library and its test oracles are not an audited security product; the
self-signed certificate/key under `tests/certs/` is for local tests only.
