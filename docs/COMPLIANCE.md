# Compliance and differential notes

anquic implements the QUIC v1 wire and sans-IO connection layers for
RFC 9000 (transport), RFC 9001 (TLS integration and packet protection) and
RFC 9002 (loss recovery and congestion control).  TLS 1.3 and all cryptographic
primitives are provided by OpenSSL 3.5 (`libssl`/`libcrypto`) through the
FFI binding in `ffi/anquic_ossl.anlbind`, the marshaling helper
`ffi/anquic_bridge.c` and the packet-path shim `ffi/anquic_shim.c`; no
cryptographic algorithm is implemented in AnLang or in the shim (all cipher,
GHASH, hash and MAC operations are performed by OpenSSL `libcrypto`).  The
shim's batched open helper performs the same RFC 9000 Appendix A.3 packet-number
reconstruction as `decode_pn` in `src/wire.anl`, verified by the RFC 9001
vectors, split/fuzz tests and the connection-level differential suite.  Its
AES-GCM fast path calls OpenSSL's fused AES-NI GCM entry points, AES-NI
CTR/block routines and the GCM context's GHASH callback; the shim performs
only GCM bookkeeping (counter advance, zero padding, length block, tag
XOR/compare) around those OpenSSL primitives, with EVP fallback for
ChaCha20-Poly1305 and non-AES-NI/AVX hosts.

The functional reference used during development is ngtcp2 1.28.0 (with
`libngtcp2_crypto_ossl` and OpenSSL 3.5.10).  ngtcp2 is not vendored in this
repository; the differential oracles under `tests/diff/` link against a
separately obtained build.

## Test and vector coverage

| Suite | File | Scope |
| --- | --- | --- |
| RFC 9001 Appendix A | `tests/vectors_test.anl` | A.1 Initial key schedule (HKDF-Extract + Expand-Label), A.2 client Initial packet byte-for-byte, A.3 server Initial packet byte-for-byte, A.4 Retry integrity tag, A.5 ChaCha20-Poly1305 short-header packet and key update.  Also AES-128-GCM and AES-256-GCM packet protection round-trips, tampered-tag rejection, header protection and RFC 9001 §6.1 key update for all three cipher suites. |
| RFC 9000 / ngtcp2 vectors | `tests/logic_test.anl` | Appendix A.1 variable-length integer examples (`0x25`, `0x7bbd`, `0x9d7f3e7d`, `0xc2197c5eff14e88c`), Appendix A.3 packet-number decoding, ngtcp2 `ngtcp2_pkt_adjust_pkt_num` vectors, ngtcp2 STREAM/ACK frame boundaries and truncation rejection, ACK validation, transport parameter validation, interval range merging, stream reassembly. |
| Valk QUIC test port | `tests/vectors_test.anl`, `tests/logic_test.anl`, `tests/conn_test.anl` | Variable-length integer boundaries/truncation, packet-number boundaries, all-cipher AEAD + header-protection round-trip and key update, transport-parameter encode/decode and rejection, connection ID issuance/retirement checks, Version Negotiation anti-amplification, stateless reset token detection, interval range merging and out-of-order stream reassembly. |
| Frame / transport-parameter / header differential | `tests/diff_test.py` + `tests/diff/oracle.c` + `tests/oracle_tool.anl` | 440 frame cases, 314 transport-parameter cases and 500 packet-header cases compared against ngtcp2 internals. |
| Connection-level differential | `tests/session_diff.py` + `tests/diff/oracle_session.c` | A full sans-IO ngtcp2 client/server TLS handshake with bidirectional STREAM exchange over the in-memory OpenSSL 3.5 QUIC TLS API, plus 132 synthetic 1-RTT frame packets encrypted under negotiated traffic secrets and compared by RFC 9000 transport error code. |
| Split invariance | `tests/split_test.anl` | Client and server datagrams framed with a 4-byte length prefix and delivered in 1-, 7-, 13-, 64- and 1200-byte chunks, including full handshake, bidirectional stream data and FIN. |
| Adversarial fuzz | `tests/fuzz_test.anl` | 2500 random/mutated datagrams plus an 80-round adversarial handshake sequence with truncated, mutated, duplicated and injected datagrams. |
| Extension feature tests | `tests/feature_test.anl` | 158 assertions covering 0-RTT/session resumption (accept and reject), Retry, stateless reset generation/detection, tx/rx key update (including reordering/limits), CID rotation/migration/path validation/Preferred Address/NAT rebinding, loss recovery/NewReno/CUBIC/PTO, ECN, PMTU, pacing, QUIC v2 and version_information, DATAGRAM, configurable transport parameters, RESET_STREAM/STOP_SENDING/MAX_STREAMS, closing/draining and PTO drop/retransmission. |
| C ABI smoke | `tests/capi_smoke.py` + `tests/capi_smoke.c` | 594 C ABI checks plus C11 header smoke through `build/libanquic.so`; includes the ANQ-1..4 exports, RFC 9001 vectors, differential replay through the C ABI and a TLS handshake/stream/close cycle. |
| Real UDP loopback | `tests/udp_harness.c`, `tests/udp_harness.sh` | Real UDP loopback client/server from the C ABI: QUIC v1/TLS 1.3 handshake, five concurrent GET/POST streams with response verification and connection close, run directly and through a proxy that drops every 7th datagram. Test output observed: `make udp-test` passed repeatedly (20/20 consecutive runs on the lossy proxy after the duplicate-ACK/accounting fixes). |

## Classified divergences

Every difference from ngtcp2 observed by the differential suites is listed
here.  Counts are from the deterministic seeded corpora (`0x9001` for
`diff_test.py`, `0x9001ACE` for `session_diff.py`).

### Frame / transport parameter / header differential (`tests/diff_test.py`)

| Category | Count | anquic | ngtcp2 | Rationale / RFC |
| --- | ---: | --- | --- | --- |
| `frame_max_streams_limit_deferred` | 1 | rejects `MAX_STREAMS > 2^60` at frame parse | decoder carries the value; connection layer rejects | RFC 9000 §19.11 requires `FRAME_ENCODING_ERROR` for values above 2^60. |
| `frame_ncid_validation_deferred` | 1 | validates zero-length CID and `retire_prior_to <= seq` in the frame parser | validated by the connection | RFC 9000 §19.15 defines both as `FRAME_ENCODING_ERROR`. |
| `frame_new_token_empty_accepted_by_ngtcp2` | 1 | rejects empty NEW_TOKEN | decoder accepts; connection layer rejects | RFC 9000 §19.7 requires a non-empty token (`FRAME_ENCODING_ERROR`). |
| `frame_nonminimal_type_error_code` | 1 | `PROTOCOL_VIOLATION` (0x0a) | `FRAME_ENCODING_ERROR` (0x07) | RFC 9000 §12.4 forbids non-minimal frame-type encodings; anquic uses `PROTOCOL_VIOLATION`, ngtcp2 reports a frame-encoding error. |
| `pkt_length_exceeds_buffer` | 61 | rejects | header decoder succeeds | Strict check that the long-header Length field fits within the supplied datagram (RFC 9000 §17.2 / §17.2.2; ngtcp2 checks after header decode in its connection path). |
| `pkt_retry_token_representation` | 34 | Retry token length covers all bytes before the 16-byte integrity tag | reports `tokenlen = 0` in the header structure | RFC 9000 §17.2.5 defines the Retry Token as the variable-length token preceding the integrity tag; representation only. |
| `pkt_short_header_without_pn_byte` | 6 | rejects | header decoder accepts a 1+DCID-length buffer | RFC 9000 §17.3.2 requires a packet number; a short header packet without a packet-number byte is truncated. |
| `pkt_unknown_version_strict_semantics` | 7 | accepts header for dispatch | header decoder rejects/returns different status | Anti-amplification and Version Negotiation handling needs the unknown-version long header (RFC 9000 §17.2.1, §6). |
| `tp_active_cid_limit_deferred` | 1 | rejects `active_connection_id_limit < 2` | accepted by the TP decoder | RFC 9000 §18.2 requires `TRANSPORT_PARAMETER_ERROR` for values below 2. |
| `tp_duplicate_accepted_by_ngtcp2_decoder` | 5 | rejects duplicate parameters | decoder overwrites; connection may reject later | RFC 9000 §7.4.1 forbids duplicate transport parameters (`TRANSPORT_PARAMETER_ERROR`). |
| `tp_udp_payload_min_deferred` | 3 | rejects `max_udp_payload_size < 1200` | accepted by the TP decoder | RFC 9000 §18.2 requires `TRANSPORT_PARAMETER_ERROR` for values below 1200. |

All other compared cases produce identical accept/reject verdicts and decoded
fields/error classes.

### Connection-level 1-RTT differential (`tests/session_diff.py`)

130 of 132 cases produce the exact same RFC 9000 transport error code (or
both accept).  The remaining 2 are classified:

| Category | Count | anquic | ngtcp2 | Rationale / RFC |
| --- | ---: | --- | --- | --- |
| `frame_nonminimal_type_error_code` | 1 | `PROTOCOL_VIOLATION` | `FRAME_ENCODING_ERROR` | Same non-minimal frame-type encoding difference as above (RFC 9000 §12.4). |
| `new_token_empty_error_precedence` | 1 | `FRAME_ENCODING_ERROR` | `PROTOCOL_VIOLATION` | Empty NEW_TOKEN sent by a client violates both the non-empty token rule and the server-only rule (RFC 9000 §19.7); the frame-encoding check runs first in anquic. |

## Fixed during differential development

- Retiring connection ID sequence number 0 while it is the active DCID is
  rejected with `PROTOCOL_VIOLATION` (RFC 9000 §19.16; the server has only
  issued sequence number 0).
- `STREAMS_BLOCKED`, `DATA_BLOCKED`, `STREAM_DATA_BLOCKED` and
  `MAX_STREAM_DATA` now validate stream direction, stream limits and
  advertised flow-control limits (RFC 9000 §19.11–§19.14).
- A received `CONNECTION_CLOSE` stops processing further frames in the same
  packet (RFC 9000 §19.19).
- Too-many-ACK-ranges is reported as `FRAME_ENCODING_ERROR` (RFC 9000 §19.3).

## Extension coverage and remaining boundaries

The ANQ-1..4 extension blocks below are implemented and covered by
`tests/feature_test.anl`, `tests/capi_smoke.py` and the UDP harness; the
boundaries listed in each bullet are the remaining gaps rather than a claim
of full parity outside the described scope.

### Transport / interop evidence (ANQ-5)

The in-repository transport evidence is the real UDP loopback harness
`tests/udp_harness.c` / `tests/udp_harness.sh` (`make udp-test`) over the public
C ABI, with sockets and timers kept in the harness and the library still
sans-IO. Independent network interop with an ngtcp2 or curl HTTP/3 endpoint
was not possible in this environment: `/usr/bin/curl` is 8.5.0 built without
HTTP/3 (`Protocols:` omits h3), and the workspace ngtcp2 build is library-only
(`-DENABLE_LIB_ONLY=ON`) with no example client/server binaries. The
independent-implementation evidence therefore remains the ngtcp2 in-memory
TLS handshake and 1-RTT error-code differential (`tests/session_diff.py`),
plus the corpus differential (`tests/diff_test.py`); no ngtcp2 network
interop is claimed.

- **0-RTT / session resumption** (ANQ-1): TLS session tickets are captured via
  OpenSSL's new-session callback and exposed as a bundle with remembered peer
  transport parameters (`conn_session_into` / `conn_set_session_ticket`,
  `anq_conn_session_ticket` / `anq_conn_set_session_ticket`).  Clients may send
  0-RTT (long header type 0x1, level 3, application PN space) before the
  server flight; servers accept early data through OpenSSL QUIC early-data
  keys, and rejected early data is discarded and retransmitted in 1-RTT
  (`conn_early_data_status`, `conn_early_data_sent`).  NewSessionTicket
  capture is tested in `tests/feature_test.anl` and `tests/capi_smoke.py`.
- **Server-side Retry** (ANQ-1): when enabled with `conn_set_retry`, servers
  issue an RFC 9001 5.8 Retry bound to the original DCID and a version-bound
  HMAC-SHA256 token carrying ODCID/Retry SCID/timestamp; clients verify the
  tag, switch Initial keys to the Retry SCID (RFC 9001 5.2), preserve packet
  numbers (RFC 9000 17.2.5.3), accept at most one Retry, and resend
  ClientHello.  Invalid/expired tokens or mismatched destination CIDs are
  dropped without initializing TLS.
- **Stateless reset generation** (ANQ-1): `conn_stateless_reset` and
  `anq_conn_stateless_reset` build resets ending in the local reset token,
  shorter than the triggering datagram and at least 21 bytes; servers can
  auto-enqueue a reset on undecryptable short-header packets
  (`conn_set_stateless_reset_auto`).  Clients validate the short-header fixed
  bit and token suffix (`reset_token_eq`).
- **Key update** (ANQ-1): transmit updates require a confirmed handshake and an
  acknowledgement of the previous phase (RFC 9001 6.1-6.2), flip the phase bit,
  and auto-trigger at the configurable AEAD packet limit (`2^23` default).
  Receive side tracks key phase, derives/caches the next epoch while preserving
  the original HP key (`cipher_clone_next`), keeps the previous epoch for
  reordered packets, rejects a new phase older than current-phase packets or
  before handshake confirmation with `KEY_UPDATE_ERROR`, and enforces the
  receive AEAD limit (`AEAD_LIMIT_REACHED`).  Multiple consecutive updates are
  covered by `tests/feature_test.anl` and `tests/capi_smoke.py`.
- **CID rotation / migration / path validation / Preferred Address** (ANQ-2):
  eight-entry local/peer CID tables track sequence numbers, active/retired
  state and reset tokens.  Servers issue `NEW_CONNECTION_ID` frames up to the
  peer's `active_connection_id_limit` with derived reset tokens, retransmit the
  active set on loss, and accept `RETIRE_CONNECTION_ID` with sequence/DCID
  validation.  Clients process `NEW_CONNECTION_ID` (duplicate consistency,
  `retire_prior_to`, limit checks, active CID replacement) and enqueue
  `RETIRE_CONNECTION_ID`.  `Preferred Address` is parsed (IPv4/IPv6/port/CID/
  token, CID sequence 1 installed in the peer table) and configurable on
  servers via `conn_set_preferred_address`; `conn_migrate` /
  `conn_migrate_to_cid` switch to an unused peer CID and start
  `PATH_CHALLENGE`/`PATH_RESPONSE` validation with 1200-byte padded probes,
  timeout (`3 * PTO`) and `PATH_VALIDATED` event; `conn_recv_addr` detects peer
  address changes (NAT rebinding/migration) and triggers validation; the
  `disable_active_migration` TP is parsed and enforced against client migration.
  Multi-path/migrating address spoofing behaviors remain single-active-path
  sans-IO state machine scope.
- **Recovery / congestion control / ECN / PMTU / pacing** (ANQ-3): packet and
  time-threshold loss detection, PTO with exponential backoff, retransmission
  queues, ACK ranges/ACK delay and persistent-congestion detection are
  implemented; NewReno (default) and CUBIC (`conn_set_cc(..., 1)`, integer
  cubic in packet units with 0.7 beta; TCP-friendly region is approximated)
  update cwnd/ssthresh under the recovery period, and new stream data is
  congestion-window gated while ACK-only packets remain unblocked.  ECN
  state tracks per-space received ECT(0)/ECT(1)/CE counts from
  `conn_recv_ecn`/`anq_conn_recv_ecn`, emits ACK_ECN frames, validates
  ACK_ECN counts against sent ECT counts and monotonic history (disabling ECN
  on validation failure per RFC 9000 13.4.2.2), and triggers a congestion
  event on CE increase.  DPLPMTUD binary-search probes (PING+PADDING packets)
  are sent with `conn_set_pmtu`, updated on ACK, backed off on loss, and emit
  a `PMTU_UPDATED` event; max datagram size tracks the validated size.  Token
  bucket pacing (`conn_set_pacing`) rates packets at cwnd/srtt with a 10-MTU
  burst and reports timer wakeups through `conn_expiry`.  Not implemented:
  BBR, full RFC 9002 spurious-loss/RACK refinements, ECN black-hole
  detection timeout beyond count validation, and PMTU probes above the peer's
  advertised `max_udp_payload_size` (local TP max UDP payload is fixed until
  ANQ-4 configuration).
- **QUIC v2 / version_information / DATAGRAM / configurable TP / stream
  control / close states** (ANQ-4): QUIC v2 (0x6b3343cf) long-header type
  mapping, `quicv2` HKDF labels, v2 Initial salt and Retry integrity key/nonce
  are implemented through `cipher_initial_ver`, `cipher_init_from_secret_ver`,
  `retry_tag_ver`, `seal_long_ver` and `conn_set_version`; RFC 9369 Appendix A
  vectors (A.1 keys, A.4 Retry tag, A.5 ChaCha20 short header) are checked in
  `tests/vectors_test.anl`.  `version_information` (TP 0x11) is encoded and
  validated for both roles (chosen version must match the negotiated version;
  v2 requires it; VERSION_NEGOTIATION_ERROR otherwise).  DATAGRAM frames
  0x30/0x31 are parsed, framed, sent through a per-connection queue
  (`conn_dgram_send`, length-prefixed 0x31 frames), delivered as event kind 12,
  checked against the advertised `max_datagram_frame_size` (including frame
  type/length bytes) and rejected with PROTOCOL_VIOLATION when unadvertised or
  oversized; 0-RTT/1-RTT only.  Local transport parameters are configurable
  before handshake start (`conn_set_*` for idle timeout, max UDP payload,
  initial max data/stream data/streams, ACK delay exponent/max ACK delay,
  active CID limit, max datagram, disable migration, preferred address) and
  encoded through `tp_encode_local_cfg`.  `RESET_STREAM` / `STOP_SENDING` /
  `MAX_STREAMS` / `DATA_BLOCKED` / `STREAM_DATA_BLOCKED` / `STREAMS_BLOCKED`
  are queued and emitted (`conn_reset_stream`, `conn_stop_sending`,
  `conn_set_max_streams`); STOP_SENDING triggers RESET_STREAM.  Closing
  retransmits CONNECTION_CLOSE on received datagrams (rate limited), draining
  ignores packets and sends nothing, and both states expire to closed on the
  3*PTO deadline.  Not implemented: compatible version negotiation conversion
  (client only uses its selected version; incompatible VN lists v1+v2),
  client certificates/SNI multi-cert.  The following differential divergences
  changed accordingly: DATAGRAM frame cases now match ngtcp2 except the two
  non-minimal frame-type error-code precedence cases (130/132 exact 1-RTT
  matches in `session_diff.py`), and unknown-version header parsing now
  accepts v2 first-flight headers (updated counts in the tables below).
- **Remaining recovery/CC/ECN/PMTU gaps**: BBR, full RFC 9002
  spurious-loss/RACK refinements, ECN black-hole detection beyond ACK_ECN
  count validation, PMTU probes above the peer's advertised
  `max_udp_payload_size`, and multi-path scheduling are not implemented; loss
  detection and congestion control use the RFC 9002 packet/time threshold,
  NewReno and approximate CUBIC model described above.
- **TLS**: certificate verification is available through
  `config_client_verify`/CA file for clients; the server loads a certificate
  chain and key.  Server-side ALPN selection is configurable through
  `config_server_alpn`/`anq_conn_new_server_alpn` (OpenSSL
  `SSL_CTX_set_alpn_select_cb` + `SSL_select_next_proto`, plus a ClientHello
  callback requiring the ALPN extension when configured; no overlap or a
  missing ALPN offer rejects with `no_application_protocol`, RFC 7301 §3.2,
  QUIC CRYPTO_ERROR 0x178),
  while the legacy empty server ALPN configuration accepts the handshake
  without selecting a protocol.  Session tickets/resumption and 0-RTT are
  exposed through `conn_session`/`conn_set_session_ticket` and the C ABI
  (`anq_conn_session_ticket`/`anq_conn_set_session_ticket`); server
  certificate-verification callbacks and multi-certificate SNI are not
  exposed.
- **Split invariance** is tested at the datagram framing layer: `conn_recv`
  expects one complete QUIC datagram per call (a sans-IO datagram API has no
  partial-datagram state); reassembling a stream of length-prefixed datagrams
  from arbitrary chunk splits produces identical results.
