/*
 * anquic C ABI (QUIC v1 / RFC 9000/9001/9002 sans-IO primitives).
 *
 * Error convention: functions that report status return 0 / positive on
 * success and a negative ANQ_ERR_* value on failure.  Functions that return
 * a byte count or object handle return -ANQ_ERR_* on failure (0 is never a
 * valid object handle).  Pointer arguments are plain C pointers; the ABI
 * passes them as 64-bit integer addresses.
 *
 * Lifetime and ownership:
 *   - Returned handles (anq_cipher, anq_frame, anq_fb, anq_conn) are owned by
 *     the caller and must be released with the matching *_free function.
 *     Passing an invalid/already-freed handle returns an error; double free
 *     is undefined and must be avoided by the caller.
 *   - Input buffers are never retained by parse/build calls; output buffers
 *     are written only up to the documented length.
 *   - The library is single-threaded per handle.  See docs/C_API.md.
 */
#ifndef ANQUIC_H
#define ANQUIC_H

#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif

#define ANQ_ABI_VERSION 1u

/* Error codes (negative). */
#define ANQ_OK 0
#define ANQ_ERR_INVALID_ARG (-1)
#define ANQ_ERR_BUFFER_TOO_SMALL (-2)
#define ANQ_ERR_TRUNCATED (-3)
#define ANQ_ERR_MALFORMED (-4)
#define ANQ_ERR_AUTH_FAILED (-5)
#define ANQ_ERR_UNSUPPORTED (-6)
#define ANQ_ERR_INVALID_HANDLE (-7)
#define ANQ_ERR_HANDSHAKE (-8)
#define ANQ_ERR_NOMEM (-9)
#define ANQ_ERR_AGAIN (-10)

typedef int64_t anq_handle;

/* QUIC transport error codes (RFC 9000 section 20.1) */
#define ANQ_ERRCODE_NO_ERROR 0x00
#define ANQ_ERRCODE_FRAME_ENCODING_ERROR 0x07
#define ANQ_ERRCODE_PROTOCOL_VIOLATION 0x0a
#define ANQ_ERRCODE_CRYPTO_ERROR_BASE 0x100
#define ANQ_ERRCODE_VERSION_NEGOTIATION_ERROR 0x11

/* Cipher suites (matches anquic_ossl cipher kind order). */
#define ANQ_CIPHER_AES_128_GCM 0u
#define ANQ_CIPHER_AES_256_GCM 1u
#define ANQ_CIPHER_CHACHA20_POLY1305 2u

/* Encryption levels. */
#define ANQ_LEVEL_INITIAL 0u
#define ANQ_LEVEL_HANDSHAKE 1u
#define ANQ_LEVEL_APP 2u

/* Frame types (RFC 9000 section 19). */
#define ANQ_FRAME_PADDING 0u
#define ANQ_FRAME_PING 1u
#define ANQ_FRAME_ACK 0x02u
#define ANQ_FRAME_ACK_ECN 0x03u
#define ANQ_FRAME_RESET_STREAM 0x04u
#define ANQ_FRAME_STOP_SENDING 0x05u
#define ANQ_FRAME_CRYPTO 0x06u
#define ANQ_FRAME_NEW_TOKEN 0x07u
#define ANQ_FRAME_STREAM 0x08u
#define ANQ_FRAME_MAX_DATA 0x10u
#define ANQ_FRAME_MAX_STREAM_DATA 0x11u
#define ANQ_FRAME_MAX_STREAMS_BIDI 0x12u
#define ANQ_FRAME_MAX_STREAMS_UNI 0x13u
#define ANQ_FRAME_DATA_BLOCKED 0x14u
#define ANQ_FRAME_STREAM_DATA_BLOCKED 0x15u
#define ANQ_FRAME_STREAMS_BLOCKED_BIDI 0x16u
#define ANQ_FRAME_STREAMS_BLOCKED_UNI 0x17u
#define ANQ_FRAME_NEW_CONNECTION_ID 0x18u
#define ANQ_FRAME_RETIRE_CONNECTION_ID 0x19u
#define ANQ_FRAME_PATH_CHALLENGE 0x1au
#define ANQ_FRAME_PATH_RESPONSE 0x1bu
#define ANQ_FRAME_CONNECTION_CLOSE 0x1cu
#define ANQ_FRAME_CONNECTION_CLOSE_APP 0x1du
#define ANQ_FRAME_HANDSHAKE_DONE 0x1eu
#define ANQ_FRAME_DATAGRAM 0x30u
#define ANQ_FRAME_DATAGRAM_LEN 0x31u

/* Connection event kinds (values emitted by src/conn.anl). */
#define ANQ_EVENT_HANDSHAKE_COMPLETE 1u
#define ANQ_EVENT_STREAM_DATA 2u
#define ANQ_EVENT_STREAM_FIN 3u
#define ANQ_EVENT_CLOSED 5u
#define ANQ_EVENT_STREAM_RESET 6u
#define ANQ_EVENT_STOP_SENDING 7u
#define ANQ_EVENT_NEW_TOKEN 8u
#define ANQ_EVENT_PATH_RESPONSE 9u
#define ANQ_EVENT_HANDSHAKE_CONFIRMED 10u
#define ANQ_EVENT_VERSION_NEGOTIATION 11u
#define ANQ_EVENT_DATAGRAM_RECEIVED 12u
#define ANQ_EVENT_PATH_VALIDATED 13u
#define ANQ_EVENT_PATH_VALIDATION_FAILED 14u
#define ANQ_EVENT_PMTU_UPDATED 15u

/* Parsed QUIC packet header (all fields are uint64_t; layout is fixed). */
typedef struct anq_header {
  uint64_t ok;
  uint64_t err;
  uint64_t is_long;
  uint64_t is_vn;
  uint64_t is_retry;
  uint64_t version;
  uint64_t ptype;       /* 0 Initial, 1 0-RTT, 2 Handshake, 3 Retry, 4 short */
  uint64_t first_byte;
  uint64_t start;
  uint64_t end;         /* end offset of this packet (header + payload) */
  uint64_t pkt_len;
  uint64_t dcid_off;
  uint64_t dcid_len;
  uint64_t scid_off;
  uint64_t scid_len;
  uint64_t token_off;
  uint64_t token_len;
  uint64_t length_off;
  uint64_t pn_offset;
  uint64_t pn_len;      /* 0 until header protection is removed */
  uint64_t payload_off;
  uint64_t payload_len;
  uint64_t retry_tag_off;
} anq_header;

/* Parsed frame metadata (mirrors src/frame.anl frame_info). */
typedef struct anq_frame_info {
  uint64_t ok;
  uint64_t err;
  uint64_t ftype;
  uint64_t next;
  uint64_t ack_eliciting;
  uint64_t stream_id;
  uint64_t offset;
  uint64_t length;
  uint64_t data_offset;
  uint64_t fin;
  uint64_t error_code;
  uint64_t frame_type_field;
  uint64_t reason_offset;
  uint64_t reason_length;
  uint64_t largest_ack;
  uint64_t ack_delay;
  uint64_t first_range;
  uint64_t range_count;
  uint64_t ecn0;
  uint64_t ecn1;
  uint64_t ecn2;
  uint64_t max_value;
  uint64_t seq;
  uint64_t retire_prior_to;
  uint64_t cid_offset;
  uint64_t cid_length;
  uint64_t reset_token_offset;
  uint64_t path_data_offset;
  uint64_t ranges_offset;
} anq_frame_info;

/* Result of anq_packet_open.  On success pkt[] is modified in place: the
 * header protection is removed, the packet number bytes are rewritten in the
 * clear, and the payload ciphertext is replaced by plaintext at
 * plaintext_offset..plaintext_offset+plaintext_length. */
typedef struct anq_open_result {
  uint64_t ok;
  uint64_t err;
  uint64_t pn;
  uint64_t pn_len;
  uint64_t key_phase;
  uint64_t spin;
  uint64_t first_byte;
  uint64_t plaintext_offset;
  uint64_t plaintext_length;
  uint64_t packet_end;
} anq_open_result;

/* Result of anq_hp_unprotect (header protection removal only). */
typedef struct anq_hp_result {
  uint64_t ok;
  uint64_t err;
  uint64_t pn_len;
  uint64_t truncated_pn;
  uint64_t first_byte;
  uint64_t key_phase;
  uint64_t spin;
} anq_hp_result;

/* One decoded ACK range.  Index 0 is the first range (gap = 0). */
typedef struct anq_ack_range {
  uint64_t gap;
  uint64_t length;
  uint64_t smallest;
  uint64_t largest;
} anq_ack_range;

typedef anq_handle anq_cipher;
typedef anq_handle anq_frame;
typedef anq_handle anq_fb;
typedef anq_handle anq_conn;

/* ---- version / varint / packet number / headers ---- */

uint32_t anq_abi_version(void);

/* Encode value as minimal QUIC varint into out[0..cap).  With out == NULL
 * returns the required length without writing.  Returns 1/2/4/8 on success
 * or a negative ANQ_ERR_* value. */
int64_t anq_varint_encode(uint64_t value, uint8_t *out, uint64_t cap);

/* Decode one varint from in[0..len).  Returns consumed bytes (1/2/4/8), or
 * ANQ_ERR_TRUNCATED / ANQ_ERR_INVALID_ARG.  Writes value if out_value != NULL. */
int64_t anq_varint_decode(const uint8_t *in, uint64_t len, uint64_t *out_value);

/* Parse one QUIC packet header at pkt[0..len).  dcid_len is the local
 * connection ID length used for short headers.  Returns 0 on success (header
 * fields in *hdr, including hdr->ok/err), ANQ_ERR_TRUNCATED for a partial
 * header, ANQ_ERR_MALFORMED for an invalid header, or ANQ_ERR_INVALID_ARG. */
int32_t anq_header_parse(const uint8_t *pkt, uint64_t len, uint64_t dcid_len,
                         anq_header *hdr);

/* Build an unprotected long header (no packet-number bytes, no protection).
 * first_byte selects type bits (0xc0 | type<<4 | pn_len-1 or 0xf0 for Retry).
 * Initial (type 0) includes a varint token length + token; Retry (type 3)
 * includes token bytes with no length; Handshake/0-RTT omit token.  The
 * Length field is encoded for all non-Retry v1 headers.  With out == NULL
 * returns the required length; returns bytes written (>= 0) or ANQ_ERR_*. */
int64_t anq_header_build_long(uint8_t *out, uint64_t cap, uint64_t first_byte,
                              uint64_t version,
                              const uint8_t *dcid, uint64_t dcid_len,
                              const uint8_t *scid, uint64_t scid_len,
                              const uint8_t *token, uint64_t token_len,
                              uint64_t length);

/* Build an unprotected short header + packet number bytes.  Low two bits of
 * first_byte are replaced with (pn_len - 1).  With out == NULL returns the
 * required length. */
int64_t anq_header_build_short(uint8_t *out, uint64_t cap, uint64_t first_byte,
                               const uint8_t *dcid, uint64_t dcid_len,
                               uint64_t pn, uint64_t pn_len);

/* Version Negotiation packet with swappable client CIDs (wire.vn_build). */
int64_t anq_vn_build(uint8_t *out, uint64_t cap,
                     const uint8_t *client_dcid, uint64_t client_dcid_len,
                     const uint8_t *client_scid, uint64_t client_scid_len);

/* Retry packet including the RFC 9001 5.8 integrity tag computed over
 * odcid.  With out == NULL returns the required length. */
int64_t anq_retry_build(uint8_t *out, uint64_t cap,
                        const uint8_t *scid, uint64_t scid_len,
                        const uint8_t *dcid, uint64_t dcid_len,
                        const uint8_t *token, uint64_t token_len,
                        const uint8_t *odcid, uint64_t odcid_len);

/* Compute the 16-byte Retry integrity tag over retry-without-tag. */
int32_t anq_retry_tag(const uint8_t *odcid, uint64_t odcid_len,
                      const uint8_t *retry_wo_tag, uint64_t len,
                      uint8_t out_tag[16]);

/* Verify the Retry integrity tag of a full Retry packet.  0 = valid,
 * 1 = mismatch, negative = invalid/truncated packet. */
int32_t anq_retry_verify(const uint8_t *pkt, uint64_t len,
                         const uint8_t *odcid, uint64_t odcid_len);

/* Minimal packet-number encoding length (1..4). */
uint64_t anq_pn_encode_len(uint64_t pn, uint64_t largest_acked, int has_acked);
/* RFC 9000 Appendix A.3 packet-number reconstruction. */
uint64_t anq_decode_pn(uint64_t largest, int has_largest,
                       uint64_t truncated, uint64_t pn_len);

/* ---- frame parse / build ---- */

/* Parse one frame starting at data[off..len).  Returns a frame handle (> 0)
 * that owns a copy of the parsed metadata (the payload bytes remain readable
 * through anq_frame_copy_* accessors).  The input buffer is not retained.
 * Returns 0 on invalid arguments/allocation failure.  A syntax error still
 * yields a handle with anq_frame_ok() == 0 and anq_frame_error() set. */
anq_frame anq_frame_parse(const uint8_t *data, uint64_t len, uint64_t off);
/* Stateless variant: parse into caller-owned metadata (no handle/allocation
 * retained).  Returns 0 if parsing was attempted (out->ok/err/next describe
 * the result) or a negative error for invalid arguments. */
int32_t anq_frame_parse_into(const uint8_t *data, uint64_t len, uint64_t off,
                             anq_frame_info *out);
void anq_frame_free(anq_frame f);
int32_t anq_frame_info_get(anq_frame f, anq_frame_info *out);
int32_t anq_frame_ok(anq_frame f);
int64_t anq_frame_next(anq_frame f);
int64_t anq_frame_error(anq_frame f);

/* Copy the frame payload (STREAM/CRYPTO/NEW_TOKEN data_off..+length,
 * CONNECTION_CLOSE reason_off..+reason_length, PATH_* 8 bytes) to out.
 * out == NULL returns the required length; cap too small returns
 * ANQ_ERR_BUFFER_TOO_SMALL. */
int64_t anq_frame_copy_payload(anq_frame f, uint8_t *out, uint64_t cap);
int64_t anq_frame_copy_cid(anq_frame f, uint8_t *out, uint64_t cap);
int64_t anq_frame_copy_reset_token(anq_frame f, uint8_t out[16]);
int64_t anq_frame_copy_reason(anq_frame f, uint8_t *out, uint64_t cap);
int64_t anq_frame_copy_path_data(anq_frame f, uint8_t *out, uint64_t cap);

/* Decode ACK range `index` (0 = first range, 1..range_count = gap/length
 * pairs).  Writes gap/length/smallest/largest to *out.  Returns 0 or error. */
int32_t anq_frame_ack_range_get(anq_frame f, uint64_t index, anq_ack_range *out);

/* Frame permission / ACK-eliciting helpers (RFC 9000 Table 3). */
int32_t anq_frame_allowed(uint64_t ftype, uint64_t pkt_kind);
int32_t anq_frame_ack_eliciting(uint64_t ftype);

/* Frame builder: append frames to an internal growable buffer, then copy. */
anq_fb anq_fb_new(void);
void anq_fb_free(anq_fb b);
int64_t anq_fb_len(anq_fb b);
int64_t anq_fb_copy(anq_fb b, uint8_t *out, uint64_t cap);

int32_t anq_fb_padding(anq_fb b, uint64_t count);
int32_t anq_fb_ping(anq_fb b);
int32_t anq_fb_ack_header(anq_fb b, uint64_t largest, uint64_t delay,
                          uint64_t count, uint64_t first_range, int is_ecn,
                          uint64_t ecn0, uint64_t ecn1, uint64_t ecn2);
int32_t anq_fb_ack_range(anq_fb b, uint64_t gap, uint64_t length);
int32_t anq_fb_ack_ecn(anq_fb b, uint64_t ecn0, uint64_t ecn1, uint64_t ecn2);
int32_t anq_fb_ack_single(anq_fb b, uint64_t largest, uint64_t delay,
                          uint64_t first_range);
int32_t anq_fb_reset_stream(anq_fb b, uint64_t sid, uint64_t code,
                            uint64_t final_size);
int32_t anq_fb_stop_sending(anq_fb b, uint64_t sid, uint64_t code);
int32_t anq_fb_crypto(anq_fb b, uint64_t offset, const uint8_t *data,
                      uint64_t len);
int32_t anq_fb_new_token(anq_fb b, const uint8_t *token, uint64_t len);
int32_t anq_fb_stream(anq_fb b, uint64_t sid, uint64_t offset, int fin,
                      const uint8_t *data, uint64_t len);
int32_t anq_fb_max_data(anq_fb b, uint64_t v);
int32_t anq_fb_max_stream_data(anq_fb b, uint64_t sid, uint64_t v);
int32_t anq_fb_max_streams(anq_fb b, int bidi, uint64_t v);
int32_t anq_fb_data_blocked(anq_fb b, uint64_t v);
int32_t anq_fb_stream_data_blocked(anq_fb b, uint64_t sid, uint64_t v);
int32_t anq_fb_streams_blocked(anq_fb b, int bidi, uint64_t v);
int32_t anq_fb_new_connection_id(anq_fb b, uint64_t seq, uint64_t retire_prior_to,
                                 const uint8_t *cid, uint64_t cid_len,
                                 const uint8_t *reset_token, uint64_t token_len);
int32_t anq_fb_retire_connection_id(anq_fb b, uint64_t seq);
int32_t anq_fb_path_challenge(anq_fb b, const uint8_t data8[8]);
int32_t anq_fb_path_response(anq_fb b, const uint8_t data8[8]);
int32_t anq_fb_connection_close(anq_fb b, int is_app, uint64_t code,
                                uint64_t frame_type_field,
                                const uint8_t *reason, uint64_t reason_len);
int32_t anq_fb_handshake_done(anq_fb b);

/* ---- cryptography / packet protection ---- */

/* Create context handles.  Return 0 on failure. */
anq_cipher anq_cipher_new_initial(const uint8_t *dcid, uint64_t dcid_len,
                                  int is_server, int is_tx);
anq_cipher anq_cipher_new_from_secret(uint64_t kind, int is_tx,
                                      const uint8_t *secret, uint64_t secret_len);
anq_cipher anq_cipher_new_raw(uint64_t kind, int is_tx,
                              const uint8_t *key, uint64_t key_len,
                              const uint8_t *iv, uint64_t iv_len,
                              const uint8_t *hp_key, uint64_t hp_len);
void anq_cipher_free(anq_cipher c);
int32_t anq_cipher_is_ready(anq_cipher c);
int64_t anq_cipher_kind(anq_cipher c);
/* RFC 9001 6.1 key update (rotates AEAD key/IV/secret, keeps HP key). */
int32_t anq_cipher_update(anq_cipher c);

/* HKDF-Extract / Expand-Label (md384 = 0 SHA-256, 1 SHA-384).  Return the
 * number of bytes written (out_len) or negative error. */
int64_t anq_hkdf_extract(int md384, const uint8_t *salt, uint64_t salt_len,
                         const uint8_t *ikm, uint64_t ikm_len,
                         uint8_t *out, uint64_t out_len);
int64_t anq_hkdf_expand_label(int md384,
                              const uint8_t *secret, uint64_t secret_len,
                              const uint8_t *label, uint64_t label_len,
                              uint8_t *out, uint64_t out_len);

/* Header protection primitives.  anq_hp_mask writes 5 mask bytes from a
 * 16-byte ciphertext sample.  protect/unprotect operate on the full packet
 * in place; unprotect fills *out (optional) and returns the decoded header
 * protection fields. */
int32_t anq_hp_mask(anq_cipher c, const uint8_t sample[16], uint8_t out_mask[5]);
int32_t anq_hp_protect(anq_cipher c, uint8_t *pkt, uint64_t len,
                       uint64_t pn_offset, uint64_t pn_len, int is_long);
int32_t anq_hp_unprotect(anq_cipher c, uint8_t *pkt, uint64_t len,
                         uint64_t pn_offset, int is_long, anq_hp_result *out);

/* Build, encrypt and header-protect a short-header (1-RTT) packet.  Returns
 * total packet length (out == NULL is a size query) or a negative error. */
int64_t anq_packet_seal_short(anq_cipher c,
                              const uint8_t *dcid, uint64_t dcid_len,
                              uint64_t pn, uint64_t pn_len,
                              int key_phase, int spin,
                              const uint8_t *payload, uint64_t payload_len,
                              uint8_t *out, uint64_t cap);

/* Build, encrypt and header-protect a long-header packet.  ptype is 0
 * (Initial), 1 (0-RTT) or 2 (Handshake). */
int64_t anq_packet_seal_long(anq_cipher c, uint64_t ptype,
                             const uint8_t *dcid, uint64_t dcid_len,
                             const uint8_t *scid, uint64_t scid_len,
                             const uint8_t *token, uint64_t token_len,
                             uint64_t pn, uint64_t pn_len,
                             const uint8_t *payload, uint64_t payload_len,
                             uint8_t *out, uint64_t cap);

/* Parse, remove header protection, reconstruct the packet number and decrypt
 * one packet in place (pkt[0..len)).  Returns 0 on success, ANQ_ERR_AUTH_FAILED
 * on decryption failure, ANQ_ERR_MALFORMED/TRUNCATED on bad headers. */
int32_t anq_packet_open(anq_cipher c, uint8_t *pkt, uint64_t len,
                        uint64_t dcid_len, uint64_t largest_pn,
                        int has_largest, anq_open_result *out);

/* ---- connection / OpenSSL QUIC TLS session handle ---- */

/* Connection event metadata.  Event payload bytes (if any) are held in the
 * connection handle's pending event slot and copied via anq_conn_event_data;
 * they remain valid until the next anq_conn_event_pop. */
typedef struct anq_event {
  uint64_t kind;
  uint64_t code;
  uint64_t stream_id;
  uint64_t data_len;
} anq_event;

/* Create sans-IO client/server connections (OpenSSL 3.5 QUIC TLS callbacks).
 * alpn/sni/ca_file are byte strings (ca_file is a filesystem path).  verify
 * != 0 loads ca_file and enables peer verification.  now_ns is a monotonic
 * timestamp in nanoseconds.  Return 0 on failure. */
anq_conn anq_conn_new_client(uint64_t now_ns,
                             const uint8_t *alpn, uint64_t alpn_len,
                             const uint8_t *sni, uint64_t sni_len,
                             const uint8_t *ca_file, uint64_t ca_file_len,
                             int verify);
/* Legacy server constructor: no server ALPN list is configured, so the
 * handshake accepts a client offer without selecting a protocol (the old
 * behavior).  Use anq_conn_new_server_alpn(..., "h3", 2) to enable server
 * ALPN selection. */
anq_conn anq_conn_new_server(uint64_t now_ns,
                             const uint8_t *cert_file, uint64_t cert_len,
                             const uint8_t *key_file, uint64_t key_len);

/* Server constructor with a single ALPN protocol name (same convention as
 * anq_conn_new_client's alpn argument, at most 255 bytes).  OpenSSL selects
 * the protocol from the client's offer; if none matches, the handshake is
 * rejected with a no_application_protocol alert.  alpn_len == 0 behaves like
 * anq_conn_new_server. */
anq_conn anq_conn_new_server_alpn(uint64_t now_ns,
                                  const uint8_t *cert_file, uint64_t cert_len,
                                  const uint8_t *key_file, uint64_t key_len,
                                  const uint8_t *alpn, uint64_t alpn_len);

/* Set/replace the server ALPN protocol name before the server processes its
 * first Initial packet (before its TLS handshake starts).  alpn_len == 0
 * clears the server ALPN list (legacy behavior).  Returns 0 on success and a
 * negative ANQ_ERR_* value for invalid handles/args, a client connection, or
 * after the server handshake has started. */
int32_t anq_conn_set_server_alpn(anq_conn c, const uint8_t *alpn,
                                 uint64_t alpn_len);
void anq_conn_free(anq_conn c);

/* Feed one complete UDP datagram (bytes *), returns 0 or a positive QUIC
 * transport error code; negative values are ANQ_ERR_* usage errors. */
int64_t anq_conn_recv(anq_conn c, const uint8_t *data, uint64_t len,
                      uint64_t now_ns);

/* Poll one outgoing datagram into out[0..cap).  Returns datagram length,
 * 0 when none is pending, ANQ_ERR_BUFFER_TOO_SMALL if cap is too small (the
 * datagram is retained for the next call), or a negative error.  With
 * out == NULL returns the pending/total length for a size query (the
 * datagram is retained until copied). */
int64_t anq_conn_send(anq_conn c, uint64_t now_ns,
                      uint8_t *out, uint64_t cap);

/* Next timer expiry in nanoseconds (0 if none). */
int64_t anq_conn_expiry(anq_conn c);
int32_t anq_conn_handshake_complete(anq_conn c);
int32_t anq_conn_handshake_confirmed(anq_conn c);
int32_t anq_conn_is_closed(anq_conn c);
int32_t anq_conn_is_closing(anq_conn c);
int64_t anq_conn_error_code(anq_conn c);
int32_t anq_conn_close(anq_conn c, uint64_t code);
int32_t anq_conn_close_app(anq_conn c, uint64_t code);
int32_t anq_conn_tx_key_update(anq_conn c);

/* Stream application API.  stream_read copies up to cap bytes (cap == 0
 * returns 0 without consuming); returns bytes read or negative error. */
int32_t anq_conn_stream_write(anq_conn c, uint64_t sid,
                              const uint8_t *data, uint64_t len, int fin);
int64_t anq_conn_stream_read(anq_conn c, uint64_t sid,
                             uint8_t *out, uint64_t cap);
int32_t anq_conn_stream_fin(anq_conn c, uint64_t sid);

/* Pop one connection event into *ev.  Returns 1 if an event was popped,
 * 0 when the queue is empty, or a negative error.  Event payload (for
 * stream events) is copied with anq_conn_event_data. */
int32_t anq_conn_event_pop(anq_conn c, anq_event *ev);
int64_t anq_conn_event_data(anq_conn c, uint8_t *out, uint64_t cap);

/* Copy connection IDs / installed traffic secrets.  out == NULL is a size
 * query returning the byte length (0 if not available). */
int64_t anq_conn_local_cid(anq_conn c, uint8_t *out, uint64_t cap);
int64_t anq_conn_peer_cid(anq_conn c, uint8_t *out, uint64_t cap);

/* TLS-negotiated ALPN protocol (client or server).  Copies the selected
 * protocol into out[0..cap) and returns its length; returns 0 when no
 * protocol has been negotiated yet (or legacy server with no ALPN list),
 * ANQ_ERR_BUFFER_TOO_SMALL if cap is too small, ANQ_ERR_INVALID_HANDLE for an
 * invalid handle.  out == NULL performs a size query. */
int64_t anq_conn_alpn(anq_conn c, uint8_t *out, uint64_t cap);
int64_t anq_conn_tx_traffic_secret(anq_conn c, uint64_t level,
                                   uint8_t *out, uint64_t cap);
int64_t anq_conn_rx_traffic_secret(anq_conn c, uint64_t level,
                                   uint8_t *out, uint64_t cap);


/* ---- session resumption / 0-RTT / Retry / stateless reset / key update ---- */

/* Install a serialized TLS session ticket (or the bundle returned by
 * anq_conn_session_ticket) before the client's first handshake flight.
 * early != 0 attempts 0-RTT if the ticket permits it. */
int32_t anq_conn_set_session_ticket(anq_conn c, const uint8_t *ticket,
                                    uint64_t len, int early);
/* Copy the latest session ticket bundle (TLS session + remembered peer
 * transport parameters) as produced for a client after handshake.  out ==
 * NULL performs a size query. */
int64_t anq_conn_session_ticket(anq_conn c, uint8_t *out, uint64_t cap);
/* 0-RTT status: 0 not sent/unsupported, 1 rejected, 2 accepted. */
int64_t anq_conn_early_data_status(anq_conn c);
int32_t anq_conn_early_data_sent(anq_conn c);
/* Server-only: stable 32-byte TLS ticket key (must be set before the first
 * Initial packet; an application-wide default is used otherwise). */
int32_t anq_conn_set_server_ticket_key(anq_conn c, const uint8_t *key,
                                       uint64_t len);
/* Server-only: require address validation via Retry with HMAC key material
 * (empty key derives a random per-connection key). */
int32_t anq_conn_set_retry(anq_conn c, int enable, const uint8_t *key,
                           uint64_t len);
/* Build a stateless reset datagram shorter than trigger_len (0 if too
 * short).  out == NULL performs a size query. */
int64_t anq_conn_stateless_reset(anq_conn c, uint64_t trigger_len,
                                 uint8_t *out, uint64_t cap);
int64_t anq_conn_local_reset_token(anq_conn c, uint8_t *out, uint64_t cap);
int32_t anq_conn_set_stateless_reset_auto(anq_conn c, int enable);
/* Receive/transmit key phase and completed receive key updates. */
int64_t anq_conn_rx_key_phase(anq_conn c);
int64_t anq_conn_tx_key_phase(anq_conn c);
int64_t anq_conn_rx_key_update_count(anq_conn c);
/* Packets per key before automatic transmit key update / receive limit
 * check (0 disables the limit; default 2^23). */
int32_t anq_conn_set_key_update_limit(anq_conn c, uint64_t limit);


/* ---- CID management, migration, path validation, preferred address ---- */

int32_t anq_conn_set_preferred_address(
    anq_conn c, const uint8_t *ipv4, uint64_t ipv4_len, uint64_t port4,
    const uint8_t *ipv6, uint64_t ipv6_len, uint64_t port6,
    const uint8_t *cid, uint64_t cid_len, const uint8_t *token,
    uint64_t token_len);
int32_t anq_conn_set_disable_active_migration(anq_conn c, int disable);
/* Receive a datagram with an opaque peer address label; address changes
 * trigger server path validation (PATH_CHALLENGE/RESPONSE). */
int64_t anq_conn_recv_addr(anq_conn c, const uint8_t *data, uint64_t len,
                           uint64_t now_ns, const uint8_t *addr,
                           uint64_t addr_len);
/* Initiate client migration using an unused peer CID (automatic selection or
 * explicit sequence number).  addr is the opaque destination address label. */
int32_t anq_conn_migrate(anq_conn c, const uint8_t *addr, uint64_t addr_len,
                         uint64_t now_ns);
int32_t anq_conn_migrate_to_cid(anq_conn c, uint64_t seq,
                                const uint8_t *addr, uint64_t addr_len,
                                uint64_t now_ns);
int32_t anq_conn_path_validated(anq_conn c);
int32_t anq_conn_is_migrating(anq_conn c);
int64_t anq_conn_peer_addr(anq_conn c, uint8_t *out, uint64_t cap);
int64_t anq_conn_peer_cid_seq(anq_conn c);
int64_t anq_conn_peer_cid_for_seq(anq_conn c, uint64_t seq, uint8_t *out,
                                  uint64_t cap);
int64_t anq_conn_local_cid_for_seq(anq_conn c, uint64_t seq, uint8_t *out,
                                   uint64_t cap);
int64_t anq_conn_peer_active_cid_count(anq_conn c);
int32_t anq_conn_peer_has_preferred(anq_conn c);
int64_t anq_conn_peer_preferred_ipv4(anq_conn c, uint8_t *out, uint64_t cap);
int64_t anq_conn_peer_preferred_ipv4_port(anq_conn c);
int64_t anq_conn_peer_preferred_ipv6(anq_conn c, uint8_t *out, uint64_t cap);
int64_t anq_conn_peer_preferred_ipv6_port(anq_conn c);
int64_t anq_conn_peer_preferred_cid(anq_conn c, uint8_t *out, uint64_t cap);
int64_t anq_conn_peer_preferred_reset_token(anq_conn c, uint8_t *out,
                                            uint64_t cap);


/* ---- recovery / congestion control / ECN / PMTU / pacing ---- */

/* CC algorithm: 0 = NewReno, 1 = CUBIC. */
int32_t anq_conn_set_cc(anq_conn c, uint64_t alg);
int64_t anq_conn_cwnd(anq_conn c);
int64_t anq_conn_ssthresh(anq_conn c);
int64_t anq_conn_bytes_in_flight(anq_conn c);
int64_t anq_conn_congestion_events(anq_conn c);
int64_t anq_conn_persistent_events(anq_conn c);
int64_t anq_conn_pto_count(anq_conn c);
/* ECN: host supplies the IP ECN codepoint (0 not-ECT, 1 ECT(1), 2 ECT(0),
 * 3 CE) via anq_conn_recv_ecn / anq_conn_set_send_ecn.  Counts are per
 * packet number space (0 Initial, 1 Handshake, 2 Application) and index
 * (0 ECT(0), 1 ECT(1), 2 CE). */
int32_t anq_conn_set_ecn(anq_conn c, int enable);
int32_t anq_conn_set_send_ecn(anq_conn c, uint64_t codepoint);
int64_t anq_conn_get_send_ecn(anq_conn c);
int64_t anq_conn_recv_ecn(anq_conn c, const uint8_t *data, uint64_t len,
                          uint64_t now_ns, uint64_t ecn);
int64_t anq_conn_rx_ecn(anq_conn c, uint64_t space, uint64_t idx);
int64_t anq_conn_tx_ecn(anq_conn c, uint64_t space, uint64_t idx);
int64_t anq_conn_ecn_events(anq_conn c);
/* PMTU discovery on/off with a configured upper bound (bytes). */
int32_t anq_conn_set_pmtu(anq_conn c, int enable, uint64_t max_mtu);
int64_t anq_conn_pmtu(anq_conn c);
int64_t anq_conn_pmtu_max(anq_conn c);
int64_t anq_conn_pmtu_probe_count(anq_conn c);
int64_t anq_conn_pmtu_loss_count(anq_conn c);
int32_t anq_conn_set_pacing(anq_conn c, int enable);
int64_t anq_conn_pacing_tokens(anq_conn c);


/* ---- QUIC v2, DATAGRAM, configurable transport parameters, stream control ---- */

/* Select QUIC version (1 or 0x6b3343cf) before the handshake starts. */
int32_t anq_conn_set_version(anq_conn c, uint64_t version);
int64_t anq_conn_version(anq_conn c);
anq_cipher anq_cipher_new_initial_ver(const uint8_t *dcid, uint64_t dcid_len,
                                      int is_server, int is_tx,
                                      uint64_t version);
anq_cipher anq_cipher_new_from_secret_ver(uint64_t kind, int is_tx,
                                          const uint8_t *secret,
                                          uint64_t secret_len,
                                          uint64_t version);
int64_t anq_packet_seal_long_ver(anq_cipher c, uint64_t ptype,
                                 uint64_t version,
                                 const uint8_t *dcid, uint64_t dcid_len,
                                 const uint8_t *scid, uint64_t scid_len,
                                 const uint8_t *token, uint64_t token_len,
                                 uint64_t pn, uint64_t pn_len,
                                 const uint8_t *payload, uint64_t payload_len,
                                 uint8_t *out, uint64_t cap);
/* DATAGRAM frame builder / connection send queue.  Received DATAGRAM frames
 * are delivered as ANQ_EVENT_DATAGRAM_RECEIVED events. */
int32_t anq_fb_datagram(anq_fb b, const uint8_t *data, uint64_t len);
int32_t anq_conn_dgram_send(anq_conn c, const uint8_t *data, uint64_t len);
int64_t anq_conn_dgram_pending(anq_conn c);
int64_t anq_conn_dgram_recv_count(anq_conn c);
int64_t anq_conn_dgram_send_count(anq_conn c);
/* Local transport parameter configuration before handshake start. */
int32_t anq_conn_set_max_idle_ms(anq_conn c, uint64_t ms);
int32_t anq_conn_set_max_udp_payload_size(anq_conn c, uint64_t val);
int32_t anq_conn_set_initial_max_data(anq_conn c, uint64_t val);
int32_t anq_conn_set_initial_max_stream_data(anq_conn c, int bidi,
                                             uint64_t val);
int32_t anq_conn_set_initial_max_streams(anq_conn c, int bidi, uint64_t val);
int32_t anq_conn_set_ack_delay_exponent(anq_conn c, uint64_t val);
int32_t anq_conn_set_max_ack_delay(anq_conn c, uint64_t ms);
int32_t anq_conn_set_active_connection_id_limit(anq_conn c, uint64_t val);
int32_t anq_conn_set_max_datagram_frame_size(anq_conn c, uint64_t val);
/* Queue RESET_STREAM / STOP_SENDING and increase receive MAX_STREAMS. */
int32_t anq_conn_reset_stream(anq_conn c, uint64_t sid, uint64_t code);
int32_t anq_conn_stop_sending(anq_conn c, uint64_t sid, uint64_t code);
int32_t anq_conn_set_max_streams(anq_conn c, int bidi, uint64_t val);

#ifdef __cplusplus
}
#endif
#endif /* ANQUIC_H */
