# anquic C ABI (`build/libanquic.so`)

`make lib` builds a self-contained C ABI shared library and public header for
C/C++ consumers (for example a libuvcpp/HttpArena QUIC/H3 transport layer):

- `include/anquic.h` — public header (types, error codes, 170 exported `anq_*`
  functions, stable layout of the `uint64_t`-field result structs).
- `build/libanquic.so` — AnLang protocol sources (`src/*.anl`, including
  `src/capi.anl`) plus `ffi/anquic_bridge.c`, `ffi/anquic_shim.c` and the
  workspace OpenSSL 3.5 static archives.
- `ffi/anquic_capi.map` — linker version script that exports only `anq_*`
  symbols and hides the bridge, shim and AnLang runtime symbols.

The C ABI exposes sans-IO QUIC v1 primitives (varint/header/VN/Retry,
frame parse/build/ACK ranges, packet protection + HP + HKDF, and a
connection/TLS session handle) with the same protocol semantics as the AnLang
API. It does not implement sockets, UDP or an event loop; the caller owns the
transport and polls `anq_conn_send`/`anq_conn_recv`.

## Building and linking

```sh
unset LD_LIBRARY_PATH
make check build oracle
make lib                 # build/libanquic.so + build/anquic_capi.ll
make capi-test           # tests/capi_smoke.py + tests/capi_smoke.c
make capi-bench          # build/bench_capi (microbenchmarks)
```

Build recipe used by the Makefile:

```sh
$ANLANGC ffi-emit-llvm ffi/x86_64-linux.anlabi ffi/anquic_ossl.anlbind \
    src/capi.anl build/anquic_capi.ll
clang -O3 -march=native -fPIC -shared build/anquic_capi.ll \
    ffi/anquic_bridge.c ffi/anquic_shim.c \
    -I$OPENSSL_DIR/include \
    $OSSL_STATIC_LIBDIR/libssl.a $OSSL_STATIC_LIBDIR/libcrypto.a \
    -ldl -lm -lpthread -Wl,--version-script=ffi/anquic_capi.map \
    -o build/libanquic.so
```

Why this recipe instead of `anlangc build --shared`: `anlangc build --shared`
has no ABI/binding option and rejects a module that calls the OpenSSL FFI
binding with `E_TYPE_INVALID [ANL] ... call.extern requires an FFI
environment`. `ffi-emit-llvm` performs the ABI/binding validation and emits
LLVM IR with the `anquicossl` imports resolved to the bridge/shim symbols;
clang then links that IR with the bridge, shim and OpenSSL archives into a
position-independent shared object. The shim's fast path calls OpenSSL
symbols (`aesni_gcm_encrypt`, `aesni_encrypt`, AES-NI/ECB entry points) that
are present in the workspace static `libcrypto.a` but not exported by the
shared `libcrypto.so.3`; the static archives are therefore linked into the
library (no unresolved symbols are stubbed). The workspace archives are built
position-independent and link with `-fPIC -shared`.

Dynamic dependencies of the resulting library:

```text
$ ldd build/libanquic.so
        linux-vdso.so.1
        libm.so.6 => /lib/x86_64-linux-gnu/libm.so.6
        libc.so.6 => /lib/x86_64-linux-gnu/libc.so.6
        /lib64/ld-linux-x86-64.so.2
```

OpenSSL is embedded statically, so `libssl`/`libcrypto` do not appear in
`ldd`; each process/dlopen loads its own copy of OpenSSL and the AnLang
runtime. A C consumer links with:

```sh
clang -Iinclude app.c -Lbuild -lanquic -Wl,-rpath,'$ORIGIN' -o app
```

(`-Wl,-rpath` or `LD_LIBRARY_PATH` must point at `build/` when the binary is
not in the same directory.)

## ANQ-1 additions (session, 0-RTT, Retry, stateless reset, key update)

The following additive exports cover the ANQ-1 session/security block:
`anq_conn_set_session_ticket`, `anq_conn_session_ticket`,
`anq_conn_early_data_status`, `anq_conn_early_data_sent`,
`anq_conn_set_server_ticket_key`, `anq_conn_set_retry`,
`anq_conn_stateless_reset`, `anq_conn_local_reset_token`,
`anq_conn_set_stateless_reset_auto`, `anq_conn_rx_key_phase`,
`anq_conn_tx_key_phase`, `anq_conn_rx_key_update_count`,
`anq_conn_set_key_update_limit`.  The session ticket returned by
`anq_conn_session_ticket` is an anquic bundle (magic `ANQS`, TLS session bytes,
and remembered peer transport parameters) accepted by
`anq_conn_set_session_ticket`; raw serialized TLS sessions are also accepted.

## ANQ-2 additions (CID/migration/path validation/preferred address)

Additive exports: `anq_conn_set_preferred_address`,
`anq_conn_set_disable_active_migration`, `anq_conn_recv_addr`,
`anq_conn_migrate`, `anq_conn_migrate_to_cid`, `anq_conn_path_validated`,
`anq_conn_is_migrating`, `anq_conn_peer_addr`, `anq_conn_peer_cid_seq`,
`anq_conn_peer_cid_for_seq`, `anq_conn_local_cid_for_seq`,
`anq_conn_peer_active_cid_count`, `anq_conn_peer_has_preferred`,
`anq_conn_peer_preferred_{ipv4,ipv4_port,ipv6,ipv6_port,cid,reset_token}`.
Addresses are opaque byte labels supplied by the host.

## ANQ-3 additions (recovery, CC, ECN, PMTU, pacing)

Additive exports: `anq_conn_set_cc`, `anq_conn_cwnd`, `anq_conn_ssthresh`,
`anq_conn_bytes_in_flight`, `anq_conn_congestion_events`,
`anq_conn_persistent_events`, `anq_conn_pto_count`, `anq_conn_set_ecn`,
`anq_conn_set_send_ecn`, `anq_conn_get_send_ecn`, `anq_conn_recv_ecn`,
`anq_conn_rx_ecn`, `anq_conn_tx_ecn`, `anq_conn_ecn_events`,
`anq_conn_set_pmtu`, `anq_conn_pmtu`, `anq_conn_pmtu_max`,
`anq_conn_pmtu_probe_count`, `anq_conn_pmtu_loss_count`,
`anq_conn_set_pacing`, `anq_conn_pacing_tokens`.

## ANQ-4 additions (v2, DATAGRAM, transport parameters, stream control)

Additive exports: `anq_conn_set_version`, `anq_conn_version`,
`anq_cipher_new_initial_ver`, `anq_cipher_new_from_secret_ver`,
`anq_packet_seal_long_ver`, `anq_fb_datagram`, `anq_conn_dgram_send`,
`anq_conn_dgram_pending`, `anq_conn_dgram_recv_count`,
`anq_conn_dgram_send_count`, the local TP setters
`anq_conn_set_{max_idle_ms,max_udp_payload_size,initial_max_data,initial_max_stream_data,initial_max_streams,ack_delay_exponent,max_ack_delay,active_connection_id_limit,max_datagram_frame_size}`,
and `anq_conn_reset_stream`, `anq_conn_stop_sending`,
`anq_conn_set_max_streams`.  New event kinds: `ANQ_EVENT_DATAGRAM_RECEIVED`
(12), `ANQ_EVENT_PATH_VALIDATED` (13), `ANQ_EVENT_PATH_VALIDATION_FAILED`
(14), `ANQ_EVENT_PMTU_UPDATED` (15, code = new MTU).

## Conventions, errors and ownership

Status functions return `0`/positive on success and a negative `ANQ_ERR_*`
value on failure. Functions returning a byte count or a handle return a
negative `ANQ_ERR_*` value on failure; `0` is never a valid handle.

| Code | Value | Meaning |
| --- | ---: | --- |
| `ANQ_OK` | 0 | success |
| `ANQ_ERR_INVALID_ARG` | -1 | null/out-of-range argument, bad size |
| `ANQ_ERR_BUFFER_TOO_SMALL` | -2 | output capacity too small (retained for retry where documented) |
| `ANQ_ERR_TRUNCATED` | -3 | partial varint/header/packet |
| `ANQ_ERR_MALFORMED` | -4 | malformed packet/header/frame/encoding |
| `ANQ_ERR_AUTH_FAILED` | -5 | AEAD authentication/tag failure |
| `ANQ_ERR_UNSUPPORTED` | -6 | unsupported option/cipher/type |
| `ANQ_ERR_INVALID_HANDLE` | -7 | null/invalid handle (see below) |
| `ANQ_ERR_HANDSHAKE` | -8 | TLS/handshake failure |
| `ANQ_ERR_NOMEM` | -9 | allocation failure |
| `ANQ_ERR_AGAIN` | -10 | reserved |

`anq_conn_recv` returns positive QUIC transport error codes (RFC 9000 §20.1,
e.g. `7` `FRAME_ENCODING_ERROR`, `10` `PROTOCOL_VIOLATION`) and `0` on
success; usage errors are negative `ANQ_ERR_*`.

Ownership rules:

- Handles (`anq_cipher`, `anq_frame`, `anq_fb`, `anq_conn`) are caller-owned.
  Release them with the matching `*_free` function. Passing `0` or an invalid
  handle is rejected with `ANQ_ERR_INVALID_HANDLE` where a status is returned;
  using a stale/freed non-null pointer is undefined (do not double-free).
- Parse/build functions never retain caller input buffers. `anq_frame_parse`
  returns a handle that owns a copy of the parsed frame context (so
  `anq_frame_copy_payload`, `anq_frame_copy_cid`, `anq_frame_ack_range_get`
  and the close/path accessors work without passing the original buffer);
  `anq_frame_parse_into` is the allocation-free metadata variant.
- Output buffers are written only up to the returned length. Where documented
  (`anq_varint_encode`, `anq_header_build_*`, `anq_vn_build`,
  `anq_retry_build`, `anq_packet_seal_*`, `anq_fb_copy`,
  `anq_frame_copy_*`, `anq_conn_send`, `anq_conn_event_data`,
  `anq_conn_*_cid`, `anq_conn_*_traffic_secret`), `out == NULL` performs a
  size query and returns the needed length without writing; a non-null
  buffer that is too small returns `ANQ_ERR_BUFFER_TOO_SMALL`. `anq_conn_send`
  retains one pending datagram until it is copied (or overwritten only after a
  successful copy), so a too-small buffer does not lose the packet.
- `anq_packet_open` decrypts **in place**: on success the caller's packet bytes
  contain the unprotected header and plaintext at
  `out->plaintext_offset .. +out->plaintext_length`. On authentication failure
  the caller buffer is left untouched and `ANQ_ERR_AUTH_FAILED` is returned.
- `anq_conn_event_pop` stores the popped event's payload in a per-connection
  pending slot; copy it with `anq_conn_event_data` before the next pop or
  `anq_conn_free`. `anq_conn_stream_read` consumes at most `cap` bytes and
  returns the number copied.

## Exported surface (170 symbols)

- **Version / varint / header / packet number**: `anq_abi_version`,
  `anq_varint_encode`, `anq_varint_decode`, `anq_header_parse`,
  `anq_header_build_long`, `anq_header_build_short`, `anq_vn_build`,
  `anq_retry_build`, `anq_retry_tag`, `anq_retry_verify`,
  `anq_pn_encode_len`, `anq_decode_pn`.
- **Frames**: `anq_frame_parse`, `anq_frame_parse_into`, `anq_frame_free`,
  `anq_frame_info_get`, `anq_frame_ok`, `anq_frame_next`, `anq_frame_error`,
  `anq_frame_copy_payload`, `anq_frame_copy_cid`,
  `anq_frame_copy_reset_token`, `anq_frame_copy_reason`,
  `anq_frame_copy_path_data`, `anq_frame_ack_range_get`,
  `anq_frame_allowed`, `anq_frame_ack_eliciting`; builder handle:
  `anq_fb_new`, `anq_fb_free`, `anq_fb_len`, `anq_fb_copy`,
  `anq_fb_padding`, `anq_fb_ping`, `anq_fb_ack_header`, `anq_fb_ack_range`,
  `anq_fb_ack_ecn`, `anq_fb_ack_single`, `anq_fb_reset_stream`,
  `anq_fb_stop_sending`, `anq_fb_crypto`, `anq_fb_new_token`,
  `anq_fb_stream`, `anq_fb_max_data`, `anq_fb_max_stream_data`,
  `anq_fb_max_streams`, `anq_fb_data_blocked`,
  `anq_fb_stream_data_blocked`, `anq_fb_streams_blocked`,
  `anq_fb_new_connection_id`, `anq_fb_retire_connection_id`,
  `anq_fb_path_challenge`, `anq_fb_path_response`,
  `anq_fb_connection_close`, `anq_fb_handshake_done`.
- **Crypto / packet protection**: `anq_cipher_new_initial`,
  `anq_cipher_new_from_secret`, `anq_cipher_new_raw`, `anq_cipher_free`,
  `anq_cipher_is_ready`, `anq_cipher_kind`, `anq_cipher_update`,
  `anq_hkdf_extract`, `anq_hkdf_expand_label`, `anq_hp_mask`,
  `anq_hp_protect`, `anq_hp_unprotect`, `anq_packet_seal_short`,
  `anq_packet_seal_long`, `anq_packet_open`.
- **Connection / TLS session**: `anq_conn_new_client`,
  `anq_conn_new_server`, `anq_conn_new_server_alpn`,
  `anq_conn_set_server_alpn`, `anq_conn_alpn`, `anq_conn_free`,
  `anq_conn_recv`, `anq_conn_send`, `anq_conn_expiry`,
  `anq_conn_handshake_complete`, `anq_conn_handshake_confirmed`,
  `anq_conn_is_closed`, `anq_conn_is_closing`, `anq_conn_error_code`,
  `anq_conn_close`, `anq_conn_close_app`, `anq_conn_tx_key_update`,
  `anq_conn_stream_write`, `anq_conn_stream_read`, `anq_conn_stream_fin`,
  `anq_conn_event_pop`, `anq_conn_event_data`, `anq_conn_local_cid`,
  `anq_conn_peer_cid`, `anq_conn_tx_traffic_secret`,
  `anq_conn_rx_traffic_secret`.
- **ANQ-1..4 connection additions**: the session/0-RTT/Retry/stateless-reset/
  key-update, CID/migration/preferred-address, recovery/CC/ECN/PMTU/pacing
  and v2/DATAGRAM/TP/stream-control exports listed in the sections above,
  including the local TP setters and preferred-address accessors
  `anq_conn_set_max_idle_ms`, `anq_conn_set_max_udp_payload_size`,
  `anq_conn_set_initial_max_data`, `anq_conn_set_initial_max_stream_data`,
  `anq_conn_set_initial_max_streams`, `anq_conn_set_ack_delay_exponent`,
  `anq_conn_set_max_ack_delay`,
  `anq_conn_set_active_connection_id_limit`,
  `anq_conn_set_max_datagram_frame_size`,
  `anq_conn_peer_preferred_ipv4`, `anq_conn_peer_preferred_ipv4_port`,
  `anq_conn_peer_preferred_ipv6`, `anq_conn_peer_preferred_ipv6_port`,
  `anq_conn_peer_preferred_cid`, `anq_conn_peer_preferred_reset_token`.

### Server ALPN configuration and negotiated ALPN query

- `anq_conn_new_server_alpn(now_ns, cert_file, cert_len, key_file, key_len,
  alpn, alpn_len)` creates a server connection with one ALPN protocol name.
  The `alpn` argument uses the same convention as `anq_conn_new_client`: a
  single protocol name of at most 255 bytes (for HTTP/3 pass `"h3"`, length 2),
  not a wire-encoded or comma-separated list. The server callback matches the
  client's offered ALPN list using OpenSSL `SSL_CTX_set_alpn_select_cb` +
  `SSL_select_next_proto` (the client offers its protocol via
  `SSL_set_alpn_protos`, already wired through `anq_conn_new_client`).
- No overlap between the client's ALPN offer and the server's configured
  protocol is a fatal error: the callback returns
  `SSL_TLSEXT_ERR_ALERT_FATAL`, so OpenSSL rejects the handshake with TLS alert
  `no_application_protocol` (120, RFC 7301 §3.2), surfaced by the connection
  as QUIC `CRYPTO_ERROR` `0x100 + 120 = 0x178` (376); `anq_conn_handshake_complete`
  stays 0 on both sides and `anq_conn_error_code`/`anq_conn_recv` report 376.
  A configured server also rejects a ClientHello that omits the ALPN extension
  entirely (an empty client ALPN argument) with the same
  `no_application_protocol` alert/`0x178` error, via an OpenSSL ClientHello
  callback.  The server never silently accepts a mismatched or missing ALPN
  offer once configured.
- `anq_conn_set_server_alpn(c, alpn, alpn_len)` sets or replaces the protocol
  before the server processes its first Initial packet (server TLS setup is
  lazy, so before any `anq_conn_recv` datagram). It returns 0 on success,
  `ANQ_ERR_INVALID_HANDLE` (-7) for an invalid handle, and
  `ANQ_ERR_INVALID_ARG` (-1) for a client connection, for `alpn_len > 255`, for
  `alpn == NULL` with non-zero length, or once the server handshake has
  started. `alpn_len == 0` clears the server ALPN configuration before the
  handshake.
- `anq_conn_new_server(now_ns, cert_file, cert_len, key_file, key_len)` is
  unchanged and preserves the legacy behavior: no server ALPN list/callback is
  installed, so a client ALPN offer is accepted and the handshake completes
  with no negotiated protocol (matching the pre-ALPN release). Passing
  `alpn_len == 0` to `anq_conn_new_server_alpn` behaves the same way. HTTP/3
  callers must use the new constructor or setter with `"h3"` to enforce ALPN.
- `anq_conn_alpn(c, out, cap)` returns the TLS-negotiated ALPN protocol for
  either a client or server connection: it copies up to the selected protocol
  name into `out` and returns its byte length. It returns 0 before negotiation
  completes, after a failed handshake, or when no protocol was selected
  (legacy server), `ANQ_ERR_BUFFER_TOO_SMALL` (-2) if `cap` is too small, and
  `ANQ_ERR_INVALID_HANDLE` (-7) for an invalid handle. `out == NULL` is a size
  query. OpenSSL dependency: selection/query use OpenSSL 3.5's
  `SSL_CTX_set_alpn_select_cb`, `SSL_select_next_proto`,
  `SSL_CTX_set_client_hello_cb`/`SSL_client_hello_get0_ext` and
  `SSL_get0_alpn_selected` (crypto/TLS remains entirely in the statically
  linked OpenSSL; no ALPN policy logic is implemented in AnLang or in the C
  bridge beyond matching via `SSL_select_next_proto`).

Result structs (`anq_header`, `anq_frame_info`, `anq_open_result`,
`anq_hp_result`, `anq_event`, `anq_ack_range`) contain only `uint64_t`
fields in the order declared in `include/anquic.h`, so they can be filled by
the AnLang wrappers and read directly from C/C++. The header is normative.

## Thread safety and process model

- AnLang's runtime allocator/string-tracking list is process-global and
  unsynchronized; `libanquic.so` does not change that. OpenSSL 3.5 context
  objects are created per cipher/connection handle and are confined to the
  handle's owner.
- **Each handle is single-threaded.** Calls on the same handle from two
  threads, and concurrent calls into the library from multiple threads, must
  be externally serialized with a mutex, or isolated per thread by loading a
  separate library instance per thread with `dlopen`/`dlmopen` (each shared
  object has its own AnLang runtime and static OpenSSL copy).
- Do not call `dlclose` while handles or connection state remain alive; the
  library has no global shutdown hook (the static OpenSSL and AnLang runtime
  are torn down with the process). The library also has no per-module
  `anl_str_cleanup` entry point; see the memory note below.

Memory / allocation notes:

- Hot per-packet paths avoid transient AnLang string allocations: inputs are
  copied once into AnLang `bytes` handles (`bytes.new_from_raw`) and exposed
  as zero-copy string views (`bytes.as_string`) to the existing protocol
  code; cipher contexts are reused across calls (no OpenSSL context rebuild per
  packet). Repeated 2,000,000-iteration `pkt_build_1rtt`, 500,000-iteration
  `pkt_parse_1rtt` and 100,000-iteration `frame_parse_stream` runs in
  `build/bench_capi` stayed at 6.0 MB / 6.2 MB / 3.5 MB max RSS respectively.
- Existing connection setup/handshake helpers in `conn.anl`/`wire.anl` still
  materialize a few AnLang strings (transport-parameter decode and peer-ID
  slices) that are tracked by the runtime until process exit; repeated
  client/server handshake `new`/`recv`/`send`/`free` cycles showed roughly
  1.6 KiB RSS growth per handshake (valgrind memcheck reports 0 definitely
  lost bytes, with remaining blocks reachable from the AnLang string-tracking
  list). Removing that residue needs a string-free/runtime-cleanup primitive
  or byte-buffer variants for those protocol helpers; it is listed as a gap
  rather than hidden.

## Integration gaps (libuvcpp/HttpArena QUIC/H3 layer)

This is a primitives + session C ABI, not a drop-in ngtcp2/ngtcp2_crypto
replacement:

- **API shape**: anquic is sans-IO; there are no socket callbacks, no
  `ngtcp2_conn_*`/`ngtcp2_crypto_*` symbol-compatible entry points and no
  OpenSSL QUIC callback-level exports. Callers drive datagrams with
  `anq_conn_recv`/`anq_conn_send`, timers with `anq_conn_expiry`, and streams
  with `anq_conn_stream_*`/events. HTTP/3 framing lives outside this library.
- **Configuration surface**: `anq_conn_new_client` supports ALPN, SNI and
  CA-file verification; `anq_conn_new_server_alpn`/`anq_conn_set_server_alpn`
  configure server ALPN selection (with `anq_conn_new_server` keeping the
  legacy no-server-ALPN behavior) and `anq_conn_alpn` queries the negotiated
  protocol. Both ALPN arguments are a single protocol name. Session tickets
  and 0-RTT (`anq_conn_set_session_ticket`, `anq_conn_session_ticket`,
  `anq_conn_early_data_*`, `anq_conn_set_server_ticket_key`), server Retry,
  stateless resets, key-update controls, CID/migration/Preferred Address,
  recovery/CC/ECN/PMTU/pacing, DATAGRAM and the configurable local transport
  parameters are exported (see the ANQ-1..4 additions above). Multiple server
  ALPN protocols, custom initial connection IDs/tokens, certificate callbacks
  and peer transport-parameter enumeration remain AnLang-only or absent.
- **Protocol scope**: the ANQ-1..4 extensions are implemented in the shared
  library (see `docs/COMPLIANCE.md` and `tests/feature_test.anl`); remaining
  gaps are BBR, full RACK/spurious-loss refinements, ECN black-hole timeout,
  multi-path scheduling and server certificate callbacks. The library remains
  sans-IO: a host transport must supply datagrams and timers, as demonstrated
  by `tests/udp_harness.c`.
- **Copy boundary**: every C call copies caller input into AnLang-managed
  bytes (and copies results back where applicable). The library exposes no
  zero-copy view of caller memory; this is the main difference from the
  native AnLang benchmark paths (see below).

## Tests and validation

`make capi-test` builds `tests/capi_smoke.c` (C11 header/API smoke) and runs
`tests/capi_smoke.py` (ctypes). Current output:

```text
capi_smoke: 594 checks, 0 failures
capi_smoke: RFC 9001 vectors A.1-A.5 + 3 cipher suites (AES-128-GCM,
AES-256-GCM, ChaCha20-Poly1305) checked through C ABI
capi_smoke: differential corpus via C ABI: 440 frame cases, 500 header cases,
132 session_diff 1-RTT frame payloads matched build/oracle_tool
CAPI SMOKE PASSED
C11 CAPI SMOKE PASSED
```

Coverage includes: varint boundaries/truncation/size queries/fuzz (300
random values); long/short/Initial/Handshake/VN/Retry headers round-trip and
malformed/truncated input; Retry A.4 tag and verification; packet-number
encode/decode vectors; every frame builder round-trip, truncation/error
fixtures, payload/CID/reset-token/reason/path accessors, ACK range accessors
and multi-frame chains; RFC 9001 A.1 key schedule, A.2/A.3 byte-exact Initial
packets and in-place open, A.4 Retry, A.5 ChaCha20-Poly1305 short packet and
key update, plus all three cipher suites' short/Handshake round-trips, tamper
rejection and key-update round-trips; header-protection mask/apply/remove;
multi-packet datagrams; buffer-too-small/size-query paths; null/invalid handle
and free paths; an in-process OpenSSL TLS handshake with bidirectional stream
transfers, events, key update and close; the ANQ-1..4 exports (session/0-RTT,
Retry, stateless reset, CID/migration/preferred address, recovery/ECN/PMTU/
pacing, v2/DATAGRAM/TP/stream control); server ALPN negotiation (matching
`"h3"` on client and server, configured via constructor and pre-handshake
setter, negotiated-ALPN query/size query, mismatch `"not-h3"` rejected with
`no_application_protocol` error `0x178`, missing client ALPN offer rejected,
legacy server accepting with empty negotiated ALPN); and differential replay of the
existing `tests/diff_test.py` frame/header corpora and the 132 non-empty
`tests/session_diff.py` 1-RTT frame payloads through the C ABI, comparing
every verdict/field with `build/oracle_tool`.

The existing AnLang test suites are unchanged and still pass:
`./tests/run_tests.sh` (logic, vectors, conn, split, fuzz, frame/TP/header
differential 440/314/500, session differential 132 cases with 130 exact
matches and 2 classified divergences). The C ABI additions in
`wire.anl`/`aead.anl`/`conn.anl` are byte-buffer/zero-copy-view variants and
preserve the existing AnLang API behavior.

## Microbenchmarks (C ABI)

`build/bench_capi` (source `tests/bench/bench_capi.c`) measures the same core
workloads as `tests/bench/bench_anquic.anl` through the public C ABI:
`pkt_parse_1rtt`, `pkt_build_1rtt`, `frame_parse_stream`,
`frame_build_stream` (extra C ABI-only metric), `initial_handshake` and
`hkdf_expand_label`. These are **not HttpArena results**. All numbers include
the C ABI copy boundary (caller buffer copied into AnLang bytes and back;
`anq_frame_parse_into` copies the input buffer and writes a 29-field metadata
struct per frame) and reuse persistent cipher contexts.

Timing: 9 alternating runs of `./build/bench_capi` and
`./build/bench_anquic` (`taskset -c 0`, `ulimit -v 2000000`), median / min in
ns per unit (host shared with other workloads, so absolute values move; both
tools were measured in the same window):

| Workload | Unit | C ABI median / min | AnLang native median / min | C ABI / native (min) |
| --- | --- | ---: | ---: | ---: |
| `pkt_parse_1rtt` | ns/pkt | 167.05 / 155.97 | 121.13 / 117.55 | 1.33x |
| `pkt_build_1rtt` | ns/pkt | 197.13 / 186.49 | 89.60 / 84.69 | 2.20x |
| `frame_parse_stream` | ns/frame | 96.95 / 93.24 | 8.92 / 8.64 | 10.79x |
| `frame_build_stream` | ns/frame | 45.33 / 38.38 | — | — |
| `initial_handshake` | ns/op | 1110.97 / 1072.60 | 647.17 / 639.65 | 1.68x |
| `hkdf_expand_label` | ns/op | 319.11 / 296.87 | 213.36 / 206.44 | 1.44x |

(Anquic native columns are from the same `tests/bench/bench_anquic.anl`
binary; `frame_build_stream` is not an existing native workload. No ngtcp2
numbers are claimed for the C ABI; ngtcp2 reference numbers live in
`docs/BENCHMARKS.md`.)

Retired instructions per unit (`valgrind --tool=callgrind`, subtraction of
the same binary's setup-only run with `CAPI_BENCH_WARM=0`, dividing
`Ir(N)-Ir(0)` by units; native reference Ir from `docs/BENCHMARKS.md`):

| Workload | C ABI Ir/unit | AnLang native Ir/unit |
| --- | ---: | ---: |
| `pkt_parse_1rtt` | 1604.0 | 971.0 |
| `pkt_build_1rtt` | 1952.1 | 745.0 |
| `frame_parse_stream` | 844.9 | 89.2 |
| `frame_build_stream` | 446.4 | — |
| `initial_handshake` | 10539.2 | 6253.0 |
| `hkdf_expand_label` | 6357.1 | 5071.3 |

The gap is dominated by per-call input copying, temporary `bytes` handle
allocation/free, and 29-field metadata marshaling for frame parse; packet
protection keeps the OpenSSL AES-GCM/HP contexts alive between calls (only
the packet/DCID/payload buffers cross the C ABI). The microbenchmark is a
reproducible C ABI baseline, not a claim about HttpArena request throughput.
