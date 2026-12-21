#!/usr/bin/env python3
"""C ABI smoke and differential-equivalence tests for build/libanquic.so.

Covers the exported include/anquic.h surface with ctypes: varints, QUIC
headers/VN/Retry, frame parse/build/ACK ranges, RFC 9001 vectors through the
C ABI, header protection, packet seal/open, buffer-too-small/size queries,
handle lifetime/error paths and an in-process OpenSSL TLS connection.

When build/oracle_tool is available it replays the existing frame and
packet-header differential corpora (tests/diff_test.py and the 1-RTT frame
corpus from tests/session_diff.py) through the C ABI and checks that every
verdict/field matches the existing AnLang oracle tool byte-for-byte.
"""
import ctypes
import os
import random
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LIB = os.path.join(ROOT, "build", "libanquic.so")
ORACLE = os.path.join(ROOT, "build", "oracle_tool")
sys.path.insert(0, os.path.join(ROOT, "tests"))

c_void_p = ctypes.c_void_p
c_uint64 = ctypes.c_uint64
c_int64 = ctypes.c_int64
c_int32 = ctypes.c_int32
c_uint32 = ctypes.c_uint32

checks = 0
failures = []


def check(name, cond):
    global checks
    checks += 1
    if not cond:
        failures.append(name)
        print(f"FAIL {name}")


def cbuf(data):
    return (ctypes.c_ubyte * len(data)).from_buffer_copy(data)


lib = ctypes.CDLL(LIB)


def proto(name, restype, *argtypes):
    fn = getattr(lib, name)
    fn.restype = restype
    fn.argtypes = list(argtypes)
    return fn


u8p = ctypes.c_char_p
u64 = c_uint64
i64 = c_int64
i32 = c_int32

p_abi_version = proto("anq_abi_version", ctypes.c_uint32)
p_varint_encode = proto("anq_varint_encode", i64, u64, c_void_p, u64)
p_varint_decode = proto("anq_varint_decode", i64, u8p, u64, c_void_p)
p_hdr_parse = proto("anq_header_parse", i32, u8p, u64, u64, c_void_p)
p_hdr_build_long = proto("anq_header_build_long", i64, c_void_p, u64, u64, u64,
                          u8p, u64, u8p, u64, u8p, u64, u64)
p_hdr_build_short = proto("anq_header_build_short", i64, c_void_p, u64, u64,
                          u8p, u64, u64, u64)
p_vn_build = proto("anq_vn_build", i64, c_void_p, u64, u8p, u64, u8p, u64)
p_retry_build = proto("anq_retry_build", i64, c_void_p, u64, u8p, u64, u8p, u64,
                      u8p, u64, u8p, u64)
p_retry_tag = proto("anq_retry_tag", i32, u8p, u64, u8p, u64, c_void_p)
p_retry_verify = proto("anq_retry_verify", i32, u8p, u64, u8p, u64)
p_pn_encode_len = proto("anq_pn_encode_len", u64, u64, u64, i32)
p_decode_pn = proto("anq_decode_pn", u64, u64, i32, u64, u64)

p_frame_parse = proto("anq_frame_parse", i64, u8p, u64, u64)
p_frame_free = proto("anq_frame_free", None, i64)
p_frame_info_get = proto("anq_frame_info_get", i32, i64, c_void_p)
p_frame_ok = proto("anq_frame_ok", i32, i64)
p_frame_next = proto("anq_frame_next", i64, i64)
p_frame_error = proto("anq_frame_error", i64, i64)
p_frame_copy_payload = proto("anq_frame_copy_payload", i64, i64, c_void_p, u64)
p_frame_copy_cid = proto("anq_frame_copy_cid", i64, i64, c_void_p, u64)
p_frame_copy_reset_token = proto("anq_frame_copy_reset_token", i64, i64, c_void_p)
p_frame_copy_reason = proto("anq_frame_copy_reason", i64, i64, c_void_p, u64)
p_frame_copy_path_data = proto("anq_frame_copy_path_data", i64, i64, c_void_p, u64)
p_frame_ack_range = proto("anq_frame_ack_range_get", i32, i64, u64, c_void_p)
p_frame_allowed = proto("anq_frame_allowed", i32, u64, u64)
p_frame_ack_eliciting = proto("anq_frame_ack_eliciting", i32, u64)

p_fb_new = proto("anq_fb_new", i64)
p_fb_free = proto("anq_fb_free", None, i64)
p_fb_len = proto("anq_fb_len", i64, i64)
p_fb_copy = proto("anq_fb_copy", i64, i64, c_void_p, u64)
p_fb_padding = proto("anq_fb_padding", i32, i64, u64)
p_fb_ping = proto("anq_fb_ping", i32, i64)
p_fb_ack_header = proto("anq_fb_ack_header", i32, i64, u64, u64, u64, u64, i32, u64, u64, u64)
p_fb_ack_range = proto("anq_fb_ack_range", i32, i64, u64, u64)
p_fb_ack_ecn = proto("anq_fb_ack_ecn", i32, i64, u64, u64, u64)
p_fb_ack_single = proto("anq_fb_ack_single", i32, i64, u64, u64, u64)
p_fb_reset_stream = proto("anq_fb_reset_stream", i32, i64, u64, u64, u64)
p_fb_stop_sending = proto("anq_fb_stop_sending", i32, i64, u64, u64)
p_fb_crypto = proto("anq_fb_crypto", i32, i64, u64, u8p, u64)
p_fb_new_token = proto("anq_fb_new_token", i32, i64, u8p, u64)
p_fb_stream = proto("anq_fb_stream", i32, i64, u64, u64, i32, u8p, u64)
p_fb_max_data = proto("anq_fb_max_data", i32, i64, u64)
p_fb_max_stream_data = proto("anq_fb_max_stream_data", i32, i64, u64, u64)
p_fb_max_streams = proto("anq_fb_max_streams", i32, i64, i32, u64)
p_fb_data_blocked = proto("anq_fb_data_blocked", i32, i64, u64)
p_fb_stream_data_blocked = proto("anq_fb_stream_data_blocked", i32, i64, u64, u64)
p_fb_streams_blocked = proto("anq_fb_streams_blocked", i32, i64, i32, u64)
p_fb_ncid = proto("anq_fb_new_connection_id", i32, i64, u64, u64, u8p, u64, u8p, u64)
p_fb_retire_cid = proto("anq_fb_retire_connection_id", i32, i64, u64)
p_fb_path_challenge = proto("anq_fb_path_challenge", i32, i64, u8p)
p_fb_path_response = proto("anq_fb_path_response", i32, i64, u8p)
p_fb_close = proto("anq_fb_connection_close", i32, i64, i32, u64, u64, u8p, u64)
p_fb_hsd = proto("anq_fb_handshake_done", i32, i64)

p_cipher_initial = proto("anq_cipher_new_initial", i64, u8p, u64, i32, i32)
p_cipher_secret = proto("anq_cipher_new_from_secret", i64, u64, i32, u8p, u64)
p_cipher_raw = proto("anq_cipher_new_raw", i64, u64, i32, u8p, u64, u8p, u64, u8p, u64)
p_cipher_free = proto("anq_cipher_free", None, i64)
p_cipher_ready = proto("anq_cipher_is_ready", i32, i64)
p_cipher_kind = proto("anq_cipher_kind", i64, i64)
p_cipher_update = proto("anq_cipher_update", i32, i64)
p_hkdf_extract = proto("anq_hkdf_extract", i64, i32, u8p, u64, u8p, u64, c_void_p, u64)
p_hkdf_label = proto("anq_hkdf_expand_label", i64, i32, u8p, u64, u8p, u64, c_void_p, u64)
p_hp_mask = proto("anq_hp_mask", i32, i64, u8p, c_void_p)
p_hp_protect = proto("anq_hp_protect", i32, i64, c_void_p, u64, u64, u64, i32)
p_hp_unprotect = proto("anq_hp_unprotect", i32, i64, c_void_p, u64, u64, i32, c_void_p)
p_seal_short = proto("anq_packet_seal_short", i64, i64, u8p, u64, u64, u64, i32, i32,
                     u8p, u64, c_void_p, u64)
p_seal_long = proto("anq_packet_seal_long", i64, i64, u64, u8p, u64, u8p, u64,
                    u8p, u64, u64, u64, u8p, u64, c_void_p, u64)
p_packet_open = proto("anq_packet_open", i32, i64, c_void_p, u64, u64, u64, i32, c_void_p)

p_conn_new_client = proto("anq_conn_new_client", i64, u64, u8p, u64, u8p, u64, u8p, u64, i32)
p_conn_new_server = proto("anq_conn_new_server", i64, u64, u8p, u64, u8p, u64)
p_conn_new_server_alpn = proto("anq_conn_new_server_alpn", i64, u64, u8p, u64, u8p, u64, u8p, u64)
p_conn_set_server_alpn = proto("anq_conn_set_server_alpn", i32, i64, u8p, u64)
p_conn_alpn = proto("anq_conn_alpn", i64, i64, c_void_p, u64)
p_conn_free = proto("anq_conn_free", None, i64)
p_conn_recv = proto("anq_conn_recv", i64, i64, u8p, u64, u64)
p_conn_send = proto("anq_conn_send", i64, i64, u64, c_void_p, u64)
p_conn_expiry = proto("anq_conn_expiry", i64, i64)
p_conn_hs_complete = proto("anq_conn_handshake_complete", i32, i64)
p_conn_hs_confirmed = proto("anq_conn_handshake_confirmed", i32, i64)
p_conn_is_closed = proto("anq_conn_is_closed", i32, i64)
p_conn_is_closing = proto("anq_conn_is_closing", i32, i64)
p_conn_error = proto("anq_conn_error_code", i64, i64)
p_conn_close = proto("anq_conn_close", i32, i64, u64)
p_conn_close_app = proto("anq_conn_close_app", i32, i64, u64)
p_conn_key_update = proto("anq_conn_tx_key_update", i32, i64)
p_conn_stream_write = proto("anq_conn_stream_write", i32, i64, u64, u8p, u64, i32)
p_conn_stream_read = proto("anq_conn_stream_read", i64, i64, u64, c_void_p, u64)
p_conn_stream_fin = proto("anq_conn_stream_fin", i32, i64, u64)
p_conn_event_pop = proto("anq_conn_event_pop", i32, i64, c_void_p)
p_conn_event_data = proto("anq_conn_event_data", i64, i64, c_void_p, u64)
p_conn_local_cid = proto("anq_conn_local_cid", i64, i64, c_void_p, u64)
p_conn_peer_cid = proto("anq_conn_peer_cid", i64, i64, c_void_p, u64)
p_conn_tx_secret = proto("anq_conn_tx_traffic_secret", i64, i64, u64, c_void_p, u64)
p_conn_rx_secret = proto("anq_conn_rx_traffic_secret", i64, i64, u64, c_void_p, u64)
p_conn_set_session = proto("anq_conn_set_session_ticket", i32, i64, u8p, u64, i32)
p_conn_session = proto("anq_conn_session_ticket", i64, i64, c_void_p, u64)
p_conn_early_status = proto("anq_conn_early_data_status", i64, i64)
p_conn_early_sent = proto("anq_conn_early_data_sent", i32, i64)
p_conn_srv_tkey = proto("anq_conn_set_server_ticket_key", i32, i64, u8p, u64)
p_conn_set_retry = proto("anq_conn_set_retry", i32, i64, i32, u8p, u64)
p_conn_reset = proto("anq_conn_stateless_reset", i64, i64, u64, c_void_p, u64)
p_conn_reset_tok = proto("anq_conn_local_reset_token", i64, i64, c_void_p, u64)
p_conn_reset_auto = proto("anq_conn_set_stateless_reset_auto", i32, i64, i32)
p_conn_rx_phase = proto("anq_conn_rx_key_phase", i64, i64)
p_conn_tx_phase = proto("anq_conn_tx_key_phase", i64, i64)
p_conn_rx_ku_count = proto("anq_conn_rx_key_update_count", i64, i64)
p_conn_ku_limit = proto("anq_conn_set_key_update_limit", i32, i64, u64)
p_conn_set_pref = proto("anq_conn_set_preferred_address", i32, i64, u8p, u64, u64, u8p, u64, u64, u8p, u64, u8p, u64)
p_conn_set_disable_mig = proto("anq_conn_set_disable_active_migration", i32, i64, i32)
p_conn_recv_addr = proto("anq_conn_recv_addr", i64, i64, u8p, u64, u64, u8p, u64)
p_conn_migrate_to_cid = proto("anq_conn_migrate_to_cid", i32, i64, u64, u8p, u64, u64)
p_conn_path_validated = proto("anq_conn_path_validated", i32, i64)
p_conn_has_pref = proto("anq_conn_peer_has_preferred", i32, i64)
p_conn_pref_v4 = proto("anq_conn_peer_preferred_ipv4", i64, i64, c_void_p, u64)
p_conn_pref_v4p = proto("anq_conn_peer_preferred_ipv4_port", i64, i64)
p_conn_pref_v6 = proto("anq_conn_peer_preferred_ipv6", i64, i64, c_void_p, u64)
p_conn_pref_v6p = proto("anq_conn_peer_preferred_ipv6_port", i64, i64)
p_conn_pref_cid = proto("anq_conn_peer_preferred_cid", i64, i64, c_void_p, u64)
p_conn_pref_tok = proto("anq_conn_peer_preferred_reset_token", i64, i64, c_void_p, u64)
p_conn_peer_cid_seq = proto("anq_conn_peer_cid_seq", i64, i64)
p_conn_peer_cid_for = proto("anq_conn_peer_cid_for_seq", i64, i64, u64, c_void_p, u64)
p_conn_active_cid_cnt = proto("anq_conn_peer_active_cid_count", i64, i64)
p_conn_peer_addr = proto("anq_conn_peer_addr", i64, i64, c_void_p, u64)
p_conn_set_cc = proto("anq_conn_set_cc", i32, i64, u64)
p_conn_cwnd = proto("anq_conn_cwnd", i64, i64)
p_conn_cong_ev = proto("anq_conn_congestion_events", i64, i64)
p_conn_set_ecn = proto("anq_conn_set_ecn", i32, i64, i32)
p_conn_set_send_ecn = proto("anq_conn_set_send_ecn", i32, i64, u64)
p_conn_recv_ecn = proto("anq_conn_recv_ecn", i64, i64, u8p, u64, u64, u64)
p_conn_rx_ecn = proto("anq_conn_rx_ecn", i64, i64, u64, u64)
p_conn_tx_ecn = proto("anq_conn_tx_ecn", i64, i64, u64, u64)
p_conn_ecn_ev = proto("anq_conn_ecn_events", i64, i64)
p_conn_set_pmtu = proto("anq_conn_set_pmtu", i32, i64, i32, u64)
p_conn_pmtu = proto("anq_conn_pmtu", i64, i64)
p_conn_pmtu_probes = proto("anq_conn_pmtu_probe_count", i64, i64)
p_conn_set_pacing = proto("anq_conn_set_pacing", i32, i64, i32)
p_conn_pacing_tok = proto("anq_conn_pacing_tokens", i64, i64)
p_conn_set_version = proto("anq_conn_set_version", i32, i64, u64)
p_conn_version = proto("anq_conn_version", i64, i64)
p_cipher_init_ver = proto("anq_cipher_new_initial_ver", i64, u8p, u64, i32, i32, u64)
p_cipher_secret_ver = proto("anq_cipher_new_from_secret_ver", i64, u64, i32, u8p, u64, u64)
p_seal_long_ver = proto("anq_packet_seal_long_ver", i64, i64, u64, u64, u8p, u64, u8p, u64, u8p, u64, u64, u64, u8p, u64, c_void_p, u64)
p_fb_dgram = proto("anq_fb_datagram", i32, i64, u8p, u64)
p_conn_dgram_send = proto("anq_conn_dgram_send", i32, i64, u8p, u64)
p_conn_dgram_pending = proto("anq_conn_dgram_pending", i64, i64)
p_conn_dgram_recv = proto("anq_conn_dgram_recv_count", i64, i64)
p_conn_dgram_sent = proto("anq_conn_dgram_send_count", i64, i64)
p_conn_set_dgmax = proto("anq_conn_set_max_datagram_frame_size", i32, i64, u64)
p_conn_set_max_idle = proto("anq_conn_set_max_idle_ms", i32, i64, u64)
p_conn_set_max_udp = proto("anq_conn_set_max_udp_payload_size", i32, i64, u64)
p_conn_set_init_data = proto("anq_conn_set_initial_max_data", i32, i64, u64)
p_conn_set_init_sd = proto("anq_conn_set_initial_max_stream_data", i32, i64, i32, u64)
p_conn_set_init_sts = proto("anq_conn_set_initial_max_streams", i32, i64, i32, u64)
p_conn_set_ackexp = proto("anq_conn_set_ack_delay_exponent", i32, i64, u64)
p_conn_set_maxack = proto("anq_conn_set_max_ack_delay", i32, i64, u64)
p_conn_set_acidl = proto("anq_conn_set_active_connection_id_limit", i32, i64, u64)
p_conn_reset_stream = proto("anq_conn_reset_stream", i32, i64, u64, u64)
p_conn_stop_sending = proto("anq_conn_stop_sending", i32, i64, u64, u64)
p_conn_set_max_streams = proto("anq_conn_set_max_streams", i32, i64, i32, u64)

HEADER_FIELDS = [
    "ok", "err", "is_long", "is_vn", "is_retry", "version", "ptype",
    "first_byte", "start", "end", "pkt_len", "dcid_off", "dcid_len",
    "scid_off", "scid_len", "token_off", "token_len", "length_off",
    "pn_offset", "pn_len", "payload_off", "payload_len", "retry_tag_off",
]
FRAME_FIELDS = [
    "ok", "err", "ftype", "next", "ack_eliciting", "stream_id", "offset",
    "length", "data_offset", "fin", "error_code", "frame_type_field",
    "reason_offset", "reason_length", "largest_ack", "ack_delay",
    "first_range", "range_count", "ecn0", "ecn1", "ecn2", "max_value",
    "seq", "retire_prior_to", "cid_offset", "cid_length", "reset_token_offset",
    "path_data_offset", "ranges_offset",
]


def parse_header(data, dcid_len):
    hdr = (c_uint64 * len(HEADER_FIELDS))()
    rc = p_hdr_parse(data, len(data), dcid_len, hdr)
    return rc, dict(zip(HEADER_FIELDS, hdr))


# ---- 1. ABI and varints ----
check("abi version", p_abi_version() == 1)

varint_cases = [
    (0, b"\x00"), (37, b"\x25"), (63, b"\x3f"), (64, b"\x40\x40"),
    (15293, b"\x7b\xbd"), (16383, b"\x7f\xff"), (16384, b"\x80\x00\x40\x00"),
    (494878333, b"\x9d\x7f\x3e\x7d"), (1073741823, b"\xbf\xff\xff\xff"),
    (1073741824, b"\xc0\x00\x00\x00\x40\x00\x00\x00"),
    (151288809941952652, b"\xc2\x19\x7c\x5e\xff\x14\xe8\x8c"),
    (2**62 - 1, b"\xff" * 8),
]
for v, enc in varint_cases:
    buf = (ctypes.c_ubyte * 8)()
    n = p_varint_encode(v, buf, 8)
    check(f"varint encode {v}", n == len(enc) and bytes(buf[:n]) == enc)
    val = c_uint64()
    m = p_varint_decode(enc, len(enc), ctypes.byref(val))
    check(f"varint decode {v}", m == len(enc) and val.value == v)
    # size query and buffer-too-small
    check(f"varint size query {v}", p_varint_encode(v, None, 0) == len(enc))
    if len(enc) > 1:
        small = (ctypes.c_ubyte * 8)()
        check(f"varint too small {v}", p_varint_encode(v, small, len(enc) - 1) == -2)
    if len(enc) > 1:
        check(f"varint truncated {v}",
              p_varint_decode(enc[:-1], len(enc) - 1, ctypes.byref(val)) == -3)
check("varint too large", p_varint_encode(2**62, (ctypes.c_ubyte * 8)(), 8) == -1)
for i in range(1, 8):
    check(f"varint truncated bytes {i}",
          p_varint_decode(b"\xc0" + b"\x00" * (i - 1), i, None) == -3)
rng = random.Random(12345)
for _ in range(300):
    v = rng.randrange(0, 1 << 62)
    buf = (ctypes.c_ubyte * 8)()
    n = p_varint_encode(v, buf, 8)
    enc = bytes(buf[:n])
    val = c_uint64()
    check("varint fuzz", n in (1, 2, 4, 8) and p_varint_decode(enc, n, ctypes.byref(val)) == n
          and val.value == v)

# ---- 2. headers, VN, Retry, packet numbers ----
out = (ctypes.c_ubyte * 256)()
dcid = bytes.fromhex("8394c8f03e515708")
# long Initial header with token
n = p_hdr_build_long(out, 256, 0xc0, 1, dcid, 8,
                     b"\x01\x02\x03\x04", 4, b"\xaa\xbb", 2, 1182)
check("build long Initial size query", p_hdr_build_long(None, 0, 0xc0, 1,
      dcid, 8, b"\x01\x02\x03\x04", 4, b"\xaa\xbb", 2, 1182) == n)
hdr_bytes = bytes(out[:n])
check("Initial header bytes",
      hdr_bytes == b"\xc0\x00\x00\x00\x01\x08" + dcid +
                    b"\x04\x01\x02\x03\x04\x02\xaa\xbb\x44\x9e")
# header-only long parse requires the advertised Length to fit in the buffer
n = p_hdr_build_long(out, 256, 0xc0, 1, dcid, 8, b"\x01\x02\x03\x04", 4,
                     b"\xaa\xbb", 2, 17)
init_hdr = bytes(out[:n])
full = init_hdr + b"\x00" * 17
rc, h = parse_header(full, 0)
check("parse Initial header",
      rc == 0 and h["ok"] == 1 and h["is_long"] == 1 and h["ptype"] == 0
      and h["version"] == 1 and h["dcid_len"] == 8 and h["scid_len"] == 4
      and h["token_len"] == 2 and h["pn_offset"] == 23 and h["payload_len"] == 17
      and h["end"] == len(full))
check("parse Initial prefix", full[h["dcid_off"]:h["dcid_off"] + 8] == dcid)
check("parse Initial token", full[h["token_off"]:h["token_off"] + 2] == b"\xaa\xbb")
check("Initial header small cap",
      p_hdr_build_long((ctypes.c_ubyte * 4)(), 4, 0xc0, 1,
                       b"\x83\x94\xc8\xf0\x3e\x51\x57\x08", 8, b"", 0, None, 0, 0x44) == -2)
# Handshake long header (no token)
n = p_hdr_build_long(out, 256, 0xe0, 1, b"\x11" * 8, 8, b"", 0, None, 0, 0x40)
check("Handshake header bytes",
      bytes(out[:n]) == b"\xe0\x00\x00\x00\x01\x08" + b"\x11" * 8 + b"\x00\x40\x40")
full = bytes(out[:n]) + b"\x00" * 64
rc, h = parse_header(full, 0)
check("parse Handshake header", rc == 0 and h["ptype"] == 2 and h["token_len"] == 0
      and h["pn_offset"] == 17 and h["payload_len"] == 64)
# Short header with 2-byte PN
n = p_hdr_build_short(out, 256, 0x40, b"\x83\x94\xc8\xf0\x3e\x51\x57\x08", 8, 0x1234, 2)
check("short header bytes",
      bytes(out[:n]) == b"\x41\x83\x94\xc8\xf0\x3e\x51\x57\x08\x12\x34")
rc, h = parse_header(bytes(out[:n]) + b"\x00" * 20, 8)
check("parse short header", rc == 0 and h["is_long"] == 0 and h["ptype"] == 4
      and h["dcid_len"] == 8 and h["pn_offset"] == 9 and h["payload_len"] == 22)
# 1-byte PN short header
n = p_hdr_build_short(out, 256, 0x64, b"\x01\x02\x03\x04\x05\x06\x07\x08", 8, 0x42, 1)
check("short 1-byte pn", bytes(out[:n])[-1] == 0x42 and (bytes(out[:1])[0] & 3) == 0)
# malformed / truncated
inbuf = b"\xc0\x00\x00\x00\x01\x08\x83\x94"
check("header truncated", parse_header(inbuf, 0)[0] == -3)
check("header malformed dcid len", parse_header(b"\xc0\x00\x00\x00\x01\x15" + b"\x00" * 24, 0)[0] == -4)
check("header fixed bit clear", parse_header(b"\x80\x00\x00\x00\x01" + b"\x00" * 20, 0)[0] == -4)
check("header invalid arg", p_hdr_parse(b"\x00", 1, 0, None) == -1)
# VN
n = p_vn_build(out, 64, b"\x01\x02\x03\x04\x05\x06\x07\x08", 8, b"\xaa\xbb", 2)
vn = bytes(out[:n])
check("VN bytes", vn == b"\x80\x00\x00\x00\x00\x02\xaa\xbb\x08\x01\x02\x03\x04\x05\x06\x07\x08"
      b"\x00\x00\x00\x01")
rc, h = parse_header(vn, 0)
check("VN parse", rc == 0 and h["is_vn"] == 1 and h["dcid_len"] == 2 and h["scid_len"] == 8)
# Retry A.4 vector
odcid = bytes.fromhex("8394c8f03e515708")
scid = bytes.fromhex("f067a5502a4262b5")
n = p_retry_build(out, 128, scid, 8, b"", 0, b"token", 5, odcid, 8)
retry_pkt = bytes(out[:n])
retry_exp = bytes.fromhex("ff000000010008f067a5502a4262b5746f6b656e04a265ba2eff4d829058fb3f0f2496ba")
check("Retry A.4 packet", retry_pkt == retry_exp)
check("Retry size query", p_retry_build(None, 0, scid, 8, b"", 0, b"token", 5, odcid, 8) == n)
tag = (ctypes.c_ubyte * 16)()
check("Retry tag API", p_retry_tag(odcid, 8, retry_pkt[:-16], len(retry_pkt) - 16, tag) == 0
      and bytes(tag) == retry_exp[-16:])
check("Retry verify ok", p_retry_verify(retry_pkt, len(retry_pkt), odcid, 8) == 0)
bad_retry = retry_pkt[:-1] + bytes([retry_pkt[-1] ^ 1])
check("Retry verify tampered", p_retry_verify(bad_retry, len(bad_retry), odcid, 8) == 1)
check("Retry verify not-retry", p_retry_verify(b"\x00" * 30, 30, odcid, 8) == -4)
# packet number helpers (RFC 9000 A.3 / ngtcp2 vectors from logic_test)
check("pn len vectors",
      [p_pn_encode_len(*a) for a in [(0, 0, 0), (127, 0, 1), (128, 0, 1),
                                      (32768, 0, 1), (8388608, 0, 1)]] == [1, 1, 2, 3, 4])
pn_vectors = [
    (2821665002, 1, 39730, 2, 2821692210),
    (0, 0, 0, 1, 0), (0, 0, 42, 1, 42),
    (254, 1, 1, 1, 257), (257, 1, 254, 1, 254),
    (2860708622, 1, 8084, 2, 2860720020),
]
for largest, has, trunc, plen, want in pn_vectors:
    check(f"decode_pn {want}", p_decode_pn(largest, has, trunc, plen) == want)

# ---- 3. frame builders/parse/accessors ----
def fb_bytes(build):
    b = p_fb_new()
    build(b)
    n = p_fb_len(b)
    buf = (ctypes.c_ubyte * max(n, 1))()
    m = p_fb_copy(b, buf, n)
    p_fb_free(b)
    return bytes(buf[:m])


def frame_get(data, off=0):
    f = p_frame_parse(data, len(data), off)
    info = (c_uint64 * len(FRAME_FIELDS))()
    rc = p_frame_info_get(f, info) if f else -1
    d = dict(zip(FRAME_FIELDS, info)) if rc == 0 else None
    return f, d


# every builder frame roundtrip
f, d = frame_get(fb_bytes(lambda b: p_fb_padding(b, 3)))
check("padding parse", d["ok"] == 1 and d["ftype"] == 0 and d["next"] == 1)
p_frame_free(f)
for name, fn, want_ft, checks_fn in [
    ("ping", lambda b: p_fb_ping(b), 1, None),
    ("ack_single", lambda b: p_fb_ack_single(b, 100, 5, 10), 2,
     lambda d: d["largest_ack"] == 100 and d["ack_delay"] == 5 and d["first_range"] == 10),
    ("reset_stream", lambda b: p_fb_reset_stream(b, 4, 7, 1234), 4,
     lambda d: d["stream_id"] == 4 and d["error_code"] == 7 and d["max_value"] == 1234),
    ("stop_sending", lambda b: p_fb_stop_sending(b, 4, 9), 5,
     lambda d: d["stream_id"] == 4 and d["error_code"] == 9),
    ("crypto", lambda b: p_fb_crypto(b, 16, b"crypto-data", 11), 6,
     lambda d: d["offset"] == 16 and d["length"] == 11),
    ("new_token", lambda b: p_fb_new_token(b, b"tok123", 6), 7,
     lambda d: d["length"] == 6),
    ("stream", lambda b: p_fb_stream(b, 8, 64, 1, b"stream-data", 11), 0x0f,
     lambda d: d["stream_id"] == 8 and d["offset"] == 64 and d["length"] == 11 and d["fin"] == 1),
    ("max_data", lambda b: p_fb_max_data(b, 1000), 0x10, lambda d: d["max_value"] == 1000),
    ("max_stream_data", lambda b: p_fb_max_stream_data(b, 4, 2048), 0x11,
     lambda d: d["stream_id"] == 4 and d["max_value"] == 2048),
    ("max_streams_bidi", lambda b: p_fb_max_streams(b, 1, 32), 0x12, lambda d: d["max_value"] == 32),
    ("max_streams_uni", lambda b: p_fb_max_streams(b, 0, 8), 0x13, lambda d: d["max_value"] == 8),
    ("data_blocked", lambda b: p_fb_data_blocked(b, 99), 0x14, lambda d: d["max_value"] == 99),
    ("stream_data_blocked", lambda b: p_fb_stream_data_blocked(b, 4, 55), 0x15,
     lambda d: d["stream_id"] == 4 and d["max_value"] == 55),
    ("streams_blocked_bidi", lambda b: p_fb_streams_blocked(b, 1, 12), 0x16, lambda d: d["max_value"] == 12),
    ("streams_blocked_uni", lambda b: p_fb_streams_blocked(b, 0, 3), 0x17, lambda d: d["max_value"] == 3),
    ("new_connection_id", lambda b: p_fb_ncid(b, 3, 1, b"\x01\x02\x03\x04", 4, bytes(range(16)), 16), 0x18,
     lambda d: d["seq"] == 3 and d["retire_prior_to"] == 1 and d["cid_length"] == 4),
    ("retire_connection_id", lambda b: p_fb_retire_cid(b, 2), 0x19, lambda d: d["max_value"] == 2),
    ("path_challenge", lambda b: p_fb_path_challenge(b, b"12345678"), 0x1a, lambda d: d["length"] == 8),
    ("path_response", lambda b: p_fb_path_response(b, b"87654321"), 0x1b, lambda d: d["length"] == 8),
    ("connection_close", lambda b: p_fb_close(b, 0, 10, 0x06, b"bye", 3), 0x1c,
     lambda d: d["error_code"] == 10 and d["frame_type_field"] == 6 and d["reason_length"] == 3),
    ("connection_close_app", lambda b: p_fb_close(b, 1, 0x100, 0, b"app-bye", 7), 0x1d,
     lambda d: d["error_code"] == 0x100 and d["reason_length"] == 7),
    ("handshake_done", lambda b: p_fb_hsd(b), 0x1e, lambda d: d["ack_eliciting"] == 1),
]:
    data = fb_bytes(fn)
    f, d = frame_get(data)
    ok = f != 0 and d["ok"] == 1 and d["next"] == len(data)
    if want_ft == 0x0f:
        ok = ok and (8 <= d["ftype"] <= 15)
    else:
        ok = ok and d["ftype"] == want_ft
    if checks_fn:
        ok = ok and checks_fn(d)
    check(f"frame roundtrip {name}", ok)
    if f:
        p_frame_free(f)

# ACK with 3 ranges + ECN
def build_ack(b):
    p_fb_ack_header(b, 1000, 5, 2, 10, 1, 0, 0, 0)
    p_fb_ack_range(b, 5, 4)
    p_fb_ack_range(b, 5, 4)
    p_fb_ack_ecn(b, 7, 8, 9)
ack_data = fb_bytes(build_ack)
f, d = frame_get(ack_data)
check("ack ecn parse", d["ok"] == 1 and d["ftype"] == 3 and d["range_count"] == 2
      and d["ecn0"] == 7 and d["ecn1"] == 8 and d["ecn2"] == 9)
ranges = [(0, 10, 990, 1000), (5, 4, 979, 983), (5, 4, 968, 972)]
for i, want in enumerate(ranges):
    r = (c_uint64 * 4)()
    check(f"ack range {i}", p_frame_ack_range(f, i, r) == 0
          and tuple(r) == (want[0], want[1], want[2], want[3]))
check("ack range oob", p_frame_ack_range(f, 3, (c_uint64 * 4)()) == -1)
p_frame_free(f)

# payload/CID/reason/path accessors + size query
f, d = frame_get(fb_bytes(lambda b: p_fb_stream(b, 4, 10, 0, b"hello", 5)))
buf = (ctypes.c_ubyte * 16)()
check("stream payload copy", p_frame_copy_payload(f, buf, 16) == 5 and bytes(buf[:5]) == b"hello")
check("stream payload size query", p_frame_copy_payload(f, None, 0) == 5)
check("stream payload too small", p_frame_copy_payload(f, buf, 4) == -2)
p_frame_free(f)
f, _ = frame_get(fb_bytes(lambda b: p_fb_crypto(b, 0, b"abc", 3)))
check("crypto payload copy", p_frame_copy_payload(f, buf, 16) == 3 and bytes(buf[:3]) == b"abc")
p_frame_free(f)
f, _ = frame_get(fb_bytes(lambda b: p_fb_new_token(b, b"nt", 2)))
check("new_token payload copy", p_frame_copy_payload(f, buf, 16) == 2 and bytes(buf[:2]) == b"nt")
p_frame_free(f)
f, _ = frame_get(fb_bytes(lambda b: p_fb_ncid(b, 1, 0, b"\xab\xcd\xef\x01", 4, bytes(range(16)), 16)))
check("ncid cid copy", p_frame_copy_cid(f, buf, 16) == 4 and bytes(buf[:4]) == b"\xab\xcd\xef\x01")
check("ncid reset token copy", p_frame_copy_reset_token(f, buf) == 16 and bytes(buf) == bytes(range(16)))
p_frame_free(f)
f, _ = frame_get(fb_bytes(lambda b: p_fb_close(b, 0, 1, 0, b"reason", 6)))
check("close reason copy", p_frame_copy_reason(f, buf, 16) == 6 and bytes(buf[:6]) == b"reason")
p_frame_free(f)
f, _ = frame_get(fb_bytes(lambda b: p_fb_path_challenge(b, b"abcdefgh")))
check("path data copy", p_frame_copy_path_data(f, buf, 16) == 8 and bytes(buf[:8]) == b"abcdefgh")
p_frame_free(f)

# frame errors: truncation, unknown type, non-minimal type, empty input
findings = [
    ("empty", b"", 0, 7),
    ("unknown type", b"\x1f", 0, 7),
    ("non-minimal type", b"\x40\x01", 0, 10),
    ("truncated stream", b"\x0b\x00\x05hel", 0, 7),
    ("truncated ack", b"\x02\x40", 0, 7),
    ("bad ack range", b"\x02\x00\x00\x00\x05", 0, 7),
    ("new token empty", b"\x07\x00", 0, 7),
    ("ncid zero len", b"\x18\x00\x00\x00", 0, 7),
]
for nm, data, want_ok, want_err in findings:
    f, d = frame_get(data)
    check(f"frame error {nm}", f != 0 and d["ok"] == want_ok and d["err"] == want_err)
    if f:
        p_frame_free(f)
# multi-frame buffer chain (14 frames like the benchmark)
def build_multi(b):
    for i in range(10):
        p_fb_stream(b, i * 4, i * 64, 0, b"A" * (4 + (i % 4) * 8), 4 + (i % 4) * 8)
    p_fb_ping(b)
    p_fb_max_data(b, 1000000)
    p_fb_max_stream_data(b, 0, 4096)
    p_fb_ack_header(b, 1000, 5, 2, 10, 0, 0, 0, 0)
    p_fb_ack_range(b, 5, 4)
    p_fb_ack_range(b, 5, 4)
multi = fb_bytes(build_multi)
off, cnt = 0, 0
while off < len(multi):
    f, d = frame_get(multi, off)
    if not d or not d["ok"]:
        break
    cnt += 1
    off = d["next"]
    p_frame_free(f)
check("multi-frame parse 14", cnt == 14 and off == len(multi))
check("frame allowed/ack-eliciting",
      p_frame_allowed(0x08, 0) == 0 and p_frame_allowed(0x06, 0) == 1
      and p_frame_allowed(0x08, 3) == 1 and p_frame_ack_eliciting(0x02) == 0
      and p_frame_ack_eliciting(0x08) == 1 and p_frame_ack_eliciting(0x01) == 1)
# frame builder size query / too small / invalid handle
b = p_fb_new()
p_fb_stream(b, 0, 0, 1, b"hello", 5)
n = p_fb_len(b)
check("fb size query", p_fb_copy(b, None, 0) == n)
check("fb too small", p_fb_copy(b, (ctypes.c_ubyte * 32)(), n - 1) == -2)
check("fb invalid", p_fb_len(0) == -7 and p_fb_ping(0) == -7)
p_fb_free(b)
p_fb_free(0)
p_frame_free(0)
check("frame invalid handle",
      p_frame_info_get(0, (c_uint64 * len(FRAME_FIELDS))()) == -7
      and p_frame_ok(0) == -7 and p_frame_next(0) == -7
      and p_frame_copy_payload(0, buf, 16) == -7)

# ---- 4. crypto, RFC 9001 vectors, header protection, packets ----
def hkdf_label_bytes(md384, secret, label, out_len):
    ob = (ctypes.c_ubyte * out_len)()
    rc = p_hkdf_label(md384, secret, len(secret), label, len(label), ob, out_len)
    return rc, bytes(ob)

# A.1: HKDF-Extract + Expand-Label
dcid = bytes.fromhex("8394c8f03e515708")
salt = bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")
prk = (ctypes.c_ubyte * 32)()
check("A.1 HKDF-Extract",
      p_hkdf_extract(0, salt, 20, dcid, 8, prk, 32) == 32
      and bytes(prk).hex() == "7db5df06e7a69e432496adedb00851923595221596ae2ae9fb8115c1e9ed0a44")
a1_checks = [
    ("client in", "c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea"),
    ("server in", "3c199828fd139efd216c155ad844cc81fb82fa8d7446fa7d78be803acdda951b"),
]
secrets = {}
for label, want in a1_checks:
    rc, got = hkdf_label_bytes(0, bytes(prk), label.encode(), 32)
    secrets[label] = got
    check(f"A.1 {label}", rc == 32 and got.hex() == want)
for label, want in [
    ("quic key", "1f369613dd76d5467730efcbe3b1a22d"),
    ("quic iv", "fa044b2f42a3fd3b46fb255c"),
    ("quic hp", "9f50449e04a0e810283a1e9933adedd2"),
]:
    rc, got = hkdf_label_bytes(0, secrets["client in"], label.encode(), len(bytes.fromhex(want)))
    check(f"A.1 client {label}", rc == len(got) and got.hex() == want)
for label, want in [
    ("quic key", "cf3a5331653c364c88f0f379b6067e37"),
    ("quic iv", "0ac1493ca1905853b0bba03e"),
    ("quic hp", "c206b8d9b9f0f37644430b490eeaa314"),
]:
    rc, got = hkdf_label_bytes(0, secrets["server in"], label.encode(), len(bytes.fromhex(want)))
    check(f"A.1 server {label}", rc == len(got) and got.hex() == want)

# A.2 client Initial packet
a2_payload_hex = (
    "060040f1010000ed0303ebf8fa56f12939b9584a3896472ec40bb863cfd3e868"
    "04fe3a47f06a2b69484c00000413011302010000c000000010000e00000b6578"
    "616d706c652e636f6dff01000100000a00080006001d00170018001000070005"
    "04616c706e000500050100000000003300260024001d00209370b2c9caa47fba"
    "baf4559fedba753de171fa71f50f1ce15d43e994ec74d748002b000302030400"
    "0d0010000e0403050306030203080408050806002d00020101001c0002400100"
    "3900320408ffffffffffffffff05048000ffff07048000ffff0801100104800075"
    "300901100f088394c8f03e51570806048000ffff"
)
a2_payload = bytes.fromhex(a2_payload_hex) + b"\x00" * (1162 - len(bytes.fromhex(a2_payload_hex)))
import re
_src = open(os.path.join(ROOT, "tests", "vectors_test.anl")).read()
_hexes = re.findall(r'"([0-9a-f]{200,})"', _src)
a2_expected = bytes.fromhex(_hexes[1])
a3_expected = bytes.fromhex(_hexes[3])

c_tx = p_cipher_initial(dcid, 8, 0, 1)
c_rx = p_cipher_initial(dcid, 8, 0, 0)
check("cipher initial handles", c_tx != 0 and c_rx != 0 and p_cipher_ready(c_tx) == 1)
check("cipher kind", p_cipher_kind(c_tx) == 0 and p_cipher_kind(0) == -7)
out1300 = (ctypes.c_ubyte * 1300)()
n = p_seal_long(c_tx, 0, dcid, 8, b"", 0, b"", 0, 2, 4, a2_payload, len(a2_payload),
                out1300, 1300)
check("A.2 seal byte-exact", n == 1200 and bytes(out1300[:n]) == a2_expected)
check("A.2 seal size query", p_seal_long(c_tx, 0, dcid, 8, b"", 0, b"", 0, 2, 4,
      a2_payload, len(a2_payload), None, 0) == 1200)
check("A.2 seal too small", p_seal_long(c_tx, 0, dcid, 8, b"", 0, b"", 0, 2, 4,
      a2_payload, len(a2_payload), out1300, 100) == -2)
# open the exact vector in place
pkt = cbuf(a2_expected)
ores = (c_uint64 * 10)()
rc = p_packet_open(c_tx, pkt, len(a2_expected), 8, 0, 0, ores)
check("A.2 open", rc == 0 and ores[0] == 1 and ores[2] == 2 and ores[3] == 4
      and ores[4] == 0 and ores[7] == 22 and ores[8] == 1162 and ores[9] == 1200)
check("A.2 plaintext", bytes(pkt)[ores[7]:ores[7] + ores[8]] == a2_payload)
# tampered tag rejected
bad = cbuf(a2_expected[:-1] + bytes([a2_expected[-1] ^ 1]))
ores2 = (c_uint64 * 10)()
check("A.2 tamper rejected", p_packet_open(c_tx, bad, len(a2_expected), 8, 0, 0, ores2) == -5
      and ores2[0] == 0)
# truncated packet
trunc = cbuf(a2_expected[:20])
check("A.2 truncated open", p_packet_open(c_tx, trunc, 20, 8, 0, 0, ores2) == -3)
# A.3 server Initial packet
c_srv = p_cipher_initial(dcid, 8, 1, 1)
s3 = bytes.fromhex("f067a5502a4262b5")
pl3 = bytes.fromhex(
    "02000000000600405a020000560303eefce7f7b37ba1d1632e96677825ddf73988"
    "cfc79825df566dc5430b9a045a1200130100002e00330024001d00209d3c940d"
    "89690b84d08a60993c144eca684d1081287c834d5311bcf32bb9da1a002b0002"
    "0304"
)
out256 = (ctypes.c_ubyte * 256)()
n3 = p_seal_long(c_srv, 0, b"", 0, s3, 8, b"", 0, 1, 2, pl3, len(pl3), out256, 256)
check("A.3 server Initial", n3 == 135 and bytes(out256[:n3]) == a3_expected)
p_cipher_free(c_srv)
# A.5 ChaCha20-Poly1305 short packet + key update
sec5 = bytes.fromhex("9ac312a7f877468ebe69422748ad00a15443f18203a07d6060f688f30f21632b")
k5 = bytes.fromhex("c6d98ff3441c3fe1b2182094f69caa2ed4b716b65488960a7a984979fb23e1c8")
i5 = bytes.fromhex("e0459b3474bdd0e44a41c144")
h5 = bytes.fromhex("25a282b9e82f06f21f488917a4fc8f1b73573685608597d0efcb076b0ab7a7a4")
c5 = p_cipher_raw(2, 1, k5, 32, i5, 12, h5, 32)
out64 = (ctypes.c_ubyte * 64)()
n5 = p_seal_short(c5, b"", 0, 654360564, 3, 0, 0, b"\x01", 1, out64, 64)
check("A.5 ChaCha short packet",
      n5 == 21 and bytes(out64[:n5]).hex() == "4cfe4189655e5cd55c41f69080575d7999c25a5bfb")
p_cipher_free(c5)
# A.5 key update derivation
for label, want in [
    ("quic key", "c6d98ff3441c3fe1b2182094f69caa2ed4b716b65488960a7a984979fb23e1c8"),
    ("quic iv", "e0459b3474bdd0e44a41c144"),
    ("quic hp", "25a282b9e82f06f21f488917a4fc8f1b73573685608597d0efcb076b0ab7a7a4"),
    ("quic ku", "1223504755036d556342ee9361d253421a826c9ecdf3c7148684b36b714881f9"),
]:
    rc, got = hkdf_label_bytes(0, sec5, label.encode(), len(bytes.fromhex(want)))
    check(f"A.5 {label}", rc == len(got) and got.hex() == want)
# roundtrips for all three suites: seal/open short, long Handshake, key update, tamper
for name, kind, seclen in [("AES-128-GCM", 0, 32), ("AES-256-GCM", 1, 48),
                           ("ChaCha20-Poly1305", 2, 32)]:
    secret = bytes([0x41 + kind]) * seclen
    tx = p_cipher_secret(kind, 1, secret, seclen)
    rx = p_cipher_secret(kind, 0, secret, seclen)
    check(f"{name} cipher handles", tx != 0 and rx != 0
          and p_cipher_ready(tx) == 1 and p_cipher_kind(tx) == kind)
    dcid8 = b"\x01\x02\x03\x04\x05\x06\x07\x08"
    payload = b"hello quic aead payload!"
    out128 = (ctypes.c_ubyte * 128)()
    n = p_seal_short(tx, dcid8, 8, 4660, 2, 0, 0, payload, len(payload), out128, 128)
    raw = bytes(out128[:n])
    pbuf = cbuf(raw)
    ores = (c_uint64 * 10)()
    rc = p_packet_open(rx, pbuf, n, 8, 0, 0, ores)
    check(f"{name} short roundtrip", rc == 0 and ores[2] == 4660 and ores[3] == 2
          and bytes(pbuf)[ores[7]:ores[7] + ores[8]] == payload)
    # tamper tag
    bad = cbuf(raw[:-1] + bytes([raw[-1] ^ 1]))
    check(f"{name} tamper rejected", p_packet_open(rx, bad, n, 8, 0, 0, ores) == -5)
    # Handshake long-header roundtrip with same suite
    n = p_seal_long(tx, 2, dcid8, 8, b"\xaa\xbb\xcc\xdd", 4, b"", 0, 7, 2,
                    payload, len(payload), out128, 128)
    raw = bytes(out128[:n])
    pbuf = cbuf(raw)
    rc = p_packet_open(rx, pbuf, n, 8, 0, 0, ores)
    check(f"{name} Handshake roundtrip", rc == 0 and ores[2] == 7 and ores[3] == 2
          and ores[7] == 22 and bytes(pbuf)[ores[7]:ores[7] + ores[8]] == payload)
    # key update (RFC 9001 6.1) then roundtrip on new phase
    check(f"{name} key update", p_cipher_update(tx) == 0 and p_cipher_update(rx) == 0)
    n = p_seal_short(tx, dcid8, 8, 4661, 2, 1, 0, payload, len(payload), out128, 128)
    raw2 = bytes(out128[:n])
    pbuf = cbuf(raw2)
    rc = p_packet_open(rx, pbuf, n, 8, 4660, 1, ores)
    check(f"{name} key-update roundtrip", rc == 0 and ores[2] == 4661
          and ores[4] == 1 and bytes(pbuf)[ores[7]:ores[7] + ores[8]] == payload)
    p_cipher_free(tx)
    p_cipher_free(rx)

# header protection mask / apply / remove
c_hp = p_cipher_initial(dcid, 8, 0, 1)
# seal a small 1-RTT packet with this key? use AES-128-GCM from secret derived hp separately:
sec_a1 = secrets["client in"]
txhp = p_cipher_secret(0, 1, sec_a1, 32)
rxhp = p_cipher_secret(0, 0, sec_a1, 32)
out128 = (ctypes.c_ubyte * 128)()
n = p_seal_short(txhp, dcid, 8, 0x1234, 2, 0, 0, b"header protection test", 22, out128, 128)
sealed = bytes(out128[:n])
rc, h = parse_header(sealed, 8)
check("hp parse sealed", rc == 0 and h["is_long"] == 0 and h["pn_offset"] == 9)
prot_first = sealed[0]
prot_pn = sealed[9:11]
sample = sealed[h["pn_offset"] + 4:h["pn_offset"] + 20]
mask = (ctypes.c_ubyte * 5)()
check("hp mask", p_hp_mask(txhp, sample, mask) == 0 and len(bytes(mask)) == 5)
# unprotect header only
pbuf = cbuf(sealed)
hpres = (c_uint64 * 7)()
rc = p_hp_unprotect(txhp, pbuf, n, h["pn_offset"], 0, hpres)
unpro = bytes(pbuf)
trunc_pn = int.from_bytes(prot_pn, "big") ^ int.from_bytes(bytes(mask)[1:3], "big")
check("hp unprotect fields",
      rc == 0 and hpres[0] == 1 and hpres[2] == 2 and hpres[3] == 0x1234
      and hpres[5] == 0 and (unpro[0] ^ prot_first) == (bytes(mask)[0] & 0x1f))
check("hp unprotect pn bytes", unpro[9:11] == trunc_pn.to_bytes(2, "big"))
# protect again restores sealed bytes
check("hp protect", p_hp_protect(txhp, pbuf, n, h["pn_offset"], 2, 0) == 0
      and bytes(pbuf) == sealed)
# full open with rx (same key direction)
pbuf = cbuf(sealed)
ores = (c_uint64 * 10)()
rc = p_packet_open(rxhp, pbuf, n, 8, 0, 0, ores)
check("hp full open", rc == 0 and ores[2] == 0x1234 and ores[3] == 2
      and bytes(pbuf)[ores[7]:ores[7] + ores[8]] == b"header protection test")
check("hp invalid handle", p_hp_mask(0, sample, mask) == -7 and p_hp_protect(0, pbuf, n, 9, 2, 0) == -7
      and p_hp_unprotect(0, pbuf, n, 9, 0, hpres) == -7)
p_cipher_free(txhp)
p_cipher_free(rxhp)
p_cipher_free(c_tx)
p_cipher_free(c_rx)
p_cipher_free(0)
check("cipher invalid handle", p_cipher_ready(0) == -7 and p_cipher_kind(0) == -7
      and p_cipher_update(0) == -7)
check("hkdf invalid args", p_hkdf_extract(0, None, 0, None, 0, None, 32) == -1
      and p_hkdf_label(0, b"x", 1, b"y", 1, None, 32) == -1)

# multi-packet datagram: concatenate A.2 Initial + a 1-RTT packet and parse sequential
c_multi_tx = p_cipher_initial(dcid, 8, 0, 1)
# Build a short packet under the same Initial cipher to keep the test self-contained
out64 = (ctypes.c_ubyte * 64)()
ns = p_seal_short(c_multi_tx, dcid, 8, 3, 2, 0, 0, b"second", 6, out64, 64)
pkt2 = bytes(out64[:ns])
stream = a2_expected + pkt2
h1 = parse_header(stream, 8)[1]
check("multi-packet header 1", h1["ok"] == 1 and h1["end"] == len(a2_expected))
h2 = parse_header(stream[len(a2_expected):], 8)[1]
check("multi-packet header 2", h2["ok"] == 1 and h2["is_long"] == 0 and h2["pkt_len"] == len(pkt2))
buf2 = cbuf(pkt2)
ores = (c_uint64 * 10)()
check("multi-packet open 2", p_packet_open(c_multi_tx, buf2, len(pkt2), 8, 2, 1, ores) == 0
      and ores[2] == 3 and bytes(buf2)[ores[7]:ores[7] + ores[8]] == b"second")
p_cipher_free(c_multi_tx)

# ---- 5. frame/header differential corpus equivalence with existing AnLang ----
diff_frames = 0
diff_headers = 0
diff_session_frames = 0
if os.path.exists(ORACLE):
    import diff_test as _dt
    import session_diff as _sd

    def run_oracle(args):
        p = subprocess.run([ORACLE] + args, cwd=ROOT, capture_output=True,
                           text=True, timeout=10)
        if p.returncode != 0:
            raise RuntimeError(f"oracle_tool {args[0]} failed: {p.stderr[:120]}")
        return p.stdout.strip().splitlines()

    def norm(v):
        if v in ("true", "1"):
            return 1
        if v in ("false", "0"):
            return 0
        return int(v)

    def oracle_frame_chain(hx):
        lines = run_oracle(["frame", hx])
        out = []
        for ln in lines:
            p = ln.split()
            if p and p[0] == "FR":
                out.append([norm(x) for x in p[1:]])
            elif p and p[0] == "END":
                return out, int(p[1])
        return out, 0

    def capi_frame_chain(data):
        out = []
        off = 0
        while off < len(data):
            f, d = frame_get(data, off)
            if not f:
                break
            row = [d["ok"], d["err"], d["ftype"], d["next"], d["ack_eliciting"],
                   d["stream_id"], d["offset"], d["length"], d["error_code"],
                   d["max_value"], d["largest_ack"], d["ack_delay"],
                   d["range_count"], d["first_range"], d["ecn0"], d["ecn1"],
                   d["ecn2"], d["seq"], d["retire_prior_to"], d["cid_length"],
                   d["fin"]]
            out.append(row)
            ok = d["ok"]
            nxt = d["next"]
            p_frame_free(f)
            if not ok or nxt <= off:
                break
            off = nxt
        return out

    def compare_frame_case(hx):
        data = bytes.fromhex(hx)
        ora, cnt = oracle_frame_chain(hx)
        cap = capi_frame_chain(data)
        return ora == cap and cnt == len(cap)

    rng = random.Random(0x9001)
    frame_cases = _dt.frame_corpus(rng)
    bad = []
    for hx in frame_cases:
        if not compare_frame_case(hx):
            bad.append(hx)
    check("diff frame corpus via C ABI", not bad and len(frame_cases) > 0)
    diff_frames = len(frame_cases)
    if bad:
        print("frame mismatches sample:", bad[:3])

    def oracle_pkt(hx, dl):
        lines = run_oracle(["pkt", hx, str(dl)])
        for ln in lines:
            p = ln.split()
            if p and p[0] == "PK":
                return [norm(x) for x in p[1:]]
        raise RuntimeError("no PK line")

    pkt_bad = []
    for hx, dl in _dt.pkt_corpus(rng):
        want = oracle_pkt(hx, dl)
        rc, h = parse_header(bytes.fromhex(hx), dl)
        got = [h["ok"], h["err"], h["is_long"], h["is_vn"], h["is_retry"],
               h["version"], h["ptype"], h["pkt_len"], h["dcid_len"],
               h["scid_len"], h["token_len"], h["pn_offset"]]
        if want != got:
            pkt_bad.append((hx, dl, want, got))
    check("diff header corpus via C ABI", not pkt_bad)
    diff_headers = 500
    if pkt_bad:
        print("header mismatches sample:", pkt_bad[:2])

    sd_cases = _sd.corpus(random.Random(0x9001ACE))
    sd_bad = []
    for name in sorted(sd_cases):
        payload = sd_cases[name]
        if not payload:
            continue
        if not compare_frame_case(payload.hex()):
            sd_bad.append(name)
    check("session_diff frame corpus via C ABI", not sd_bad)
    diff_session_frames = sum(1 for v in sd_cases.values() if v)
    if sd_bad:
        print("session frame mismatches sample:", sd_bad[:3])
else:
    print("capi_smoke: differential corpus check skipped (build/oracle_tool unavailable)")

# ---- 6. connection / TLS session through C ABI ----
p_conn_free(0)
p_conn_recv(0, b"x", 1, 0)
check("conn invalid handle",
      p_conn_recv(0, b"x", 1, 0) == -7 and p_conn_send(0, 0, None, 0) == -7
      and p_conn_expiry(0) == -7 and p_conn_hs_complete(0) == -7
      and p_conn_error(0) == -7 and p_conn_stream_write(0, 0, b"x", 1, 0) == -7
      and p_conn_stream_read(0, 0, (ctypes.c_ubyte * 1)(), 1) == -7)

now = 1000
hc = p_conn_new_client(now, b"h3", 2, b"", 0, b"", 0, 0)
cert = os.path.join(ROOT, "tests", "certs", "server.crt").encode()
key = os.path.join(ROOT, "tests", "certs", "server.key").encode()
hs = p_conn_new_server(now, cert, len(cert), key, len(key))
check("conn handles", hc != 0 and hs != 0)
sendbuf = (ctypes.c_ubyte * 65535)()


def conn_send_one(c, allow_size_probe=False):
    # exercise size query / too-small retention once per connection when asked
    if allow_size_probe:
        n = p_conn_send(c, now, None, 0)
        if n > 0:
            check("conn send size query retained",
                  p_conn_send(c, now, sendbuf, 1) == -2)
            m = p_conn_send(c, now, sendbuf, 65535)
            return m, bytes(sendbuf[:m])
    n = p_conn_send(c, now, sendbuf, 65535)
    if n <= 0:
        return n, b""
    return n, bytes(sendbuf[:n])


def pump(src, dst, probe=False):
    count = 0
    first = True
    while True:
        n, dg = conn_send_one(src, probe and first)
        first = False
        if n <= 0:
            if n < 0:
                failures.append(f"conn send error {n}")
            break
        er = p_conn_recv(dst, dg, len(dg), now)
        if er != 0:
            failures.append(f"conn recv error {er}")
        count += 1
    return count


for rnd in range(30):
    pump(hc, hs, probe=(rnd == 0))
    pump(hs, hc, probe=(rnd == 0))
    now += 1_000_000
    if p_conn_hs_complete(hc) and p_conn_hs_complete(hs):
        break
pump(hc, hs)
pump(hs, hc)
check("conn handshake complete", p_conn_hs_complete(hc) == 1 and p_conn_hs_complete(hs) == 1)
check("conn handshake confirmed", p_conn_hs_confirmed(hc) == 1 and p_conn_hs_confirmed(hs) == 1)
check("conn not closed", p_conn_is_closed(hc) == 0 and p_conn_is_closing(hc) == 0
      and p_conn_error(hc) == 0)
cidbuf = (ctypes.c_ubyte * 32)()
lc = p_conn_local_cid(hc, cidbuf, 32)
pc = p_conn_peer_cid(hc, cidbuf, 32)
check("conn cids", lc > 0 and pc > 0 and p_conn_local_cid(hc, None, 0) == lc)
secretsz = p_conn_tx_secret(hc, 2, cidbuf, 32)
check("conn traffic secret", secretsz in (32, 48)
      and p_conn_rx_secret(hc, 2, cidbuf, 32) == secretsz)
check("conn expiry", p_conn_expiry(hc) >= 0)
# stream transfer both directions (stream 0)
msg = bytes((i * 7) & 0xff for i in range(4096))
check("conn stream_write", p_conn_stream_write(hc, 0, msg, len(msg), 1) == 0)
got = bytearray()
outbuf = (ctypes.c_ubyte * 1024)()
for _ in range(30):
    pump(hc, hs)
    pump(hs, hc)
    while True:
        n = p_conn_stream_read(hs, 0, outbuf, 1024)
        if n <= 0:
            break
        got += bytes(outbuf[:n])
    if len(got) >= len(msg):
        break
check("conn stream_read client->server", bytes(got) == msg and p_conn_stream_fin(hs, 0) == 1)
reply = b"server reply payload"
check("conn server write", p_conn_stream_write(hs, 0, reply, len(reply), 1) == 0)
got2 = bytearray()
for _ in range(20):
    pump(hs, hc)
    pump(hc, hs)
    n = p_conn_stream_read(hc, 0, outbuf, 1024)
    if n > 0:
        got2 += bytes(outbuf[:n])
    if bytes(got2) == reply:
        break
check("conn stream_read server->client", bytes(got2) == reply and p_conn_stream_fin(hc, 0) == 1)
# events: handshake complete + stream data/fin events present
ev = (c_uint64 * 4)()
evs = []
while True:
    r = p_conn_event_pop(hs, ev)
    if r <= 0:
        break
    data = b""
    if ev[3]:
        dsz = p_conn_event_data(hs, None, 0)
        check("conn event data size", dsz == ev[3])
        if dsz > 0:
            db = (ctypes.c_ubyte * dsz)()
            check("conn event data copy", p_conn_event_data(hs, db, dsz) == dsz)
            data = bytes(db)
    evs.append((ev[0], ev[1], ev[2], data))
check("conn events", any(e[0] == 1 for e in evs) and any(e[0] == 2 and e[2] == 0 for e in evs)
      and any(e[0] == 3 and e[2] == 0 for e in evs))
# key update: local transmit rotation is supported; automatic receive-side
# rotation is a documented scope limitation (docs/COMPLIANCE.md)
check("conn tx key update", p_conn_key_update(hc) == 0)
# close and free
check("conn close_app", p_conn_close_app(hc, 0x100) == 0)
pump(hc, hs)
check("conn closing/closed state", p_conn_is_closing(hc) == 1 or p_conn_is_closed(hc) == 1)
p_conn_free(hc)
p_conn_free(hs)
p_conn_free(0)

# ---- 6b. server ALPN negotiation and query ----
def conn_alpn(c):
    n = p_conn_alpn(c, None, 0)
    if n <= 0:
        return n, b""
    b = (ctypes.c_ubyte * n)()
    m = p_conn_alpn(c, b, n)
    return m, bytes(b[:m])


def run_alpn_case(client_alpn, make_server):
    t0 = 1000
    t = t0
    hc = p_conn_new_client(t0, client_alpn, len(client_alpn), b"", 0, b"", 0, 0)
    hs = make_server(t0)
    recv_errs = []

    def send_all(src, dst):
        while True:
            n = p_conn_send(src, t, sendbuf, 65535)
            if n <= 0:
                if n < 0:
                    recv_errs.append(n)
                break
            r = p_conn_recv(dst, bytes(sendbuf[:n]), n, t)
            if r != 0:
                recv_errs.append(r)
                return

    for _ in range(40):
        send_all(hc, hs)
        send_all(hs, hc)
        t += 1_000_000
        if recv_errs or (p_conn_hs_complete(hc) and p_conn_hs_complete(hs)):
            break
    if not recv_errs:
        send_all(hc, hs)
        send_all(hs, hc)
    return hc, hs, recv_errs


check("conn alpn invalid handle",
      p_conn_alpn(0, None, 0) == -7
      and p_conn_set_server_alpn(0, b"h3", 2) == -7)
check("conn server alpn constructor rejects bad args",
      p_conn_new_server_alpn(1000, cert, len(cert), key, len(key), None, 2) == 0
      and p_conn_new_server_alpn(1000, cert, len(cert), key, len(key), b"h3", 256) == 0)
hc_ok, hs_ok, errs_ok = run_alpn_case(
    b"h3", lambda t: p_conn_new_server_alpn(
        t, cert, len(cert), key, len(key), b"h3", 2))
check("conn alpn match handshake complete",
      hc_ok != 0 and hs_ok != 0 and not errs_ok
      and p_conn_hs_complete(hc_ok) == 1 and p_conn_hs_complete(hs_ok) == 1)
check("conn alpn match selected h3",
      conn_alpn(hc_ok) == (2, b"h3") and conn_alpn(hs_ok) == (2, b"h3"))
alpn_small = (ctypes.c_ubyte * 1)()
check("conn alpn size query and small buffer",
      p_conn_alpn(hc_ok, None, 0) == 2 and p_conn_alpn(hc_ok, alpn_small, 1) == -2)
p_conn_free(hc_ok)
p_conn_free(hs_ok)

hc_bad, hs_bad, errs_bad = run_alpn_case(
    b"not-h3", lambda t: p_conn_new_server_alpn(
        t, cert, len(cert), key, len(key), b"h3", 2))
check("conn alpn mismatch rejected with no_application_protocol",
      hc_bad != 0 and hs_bad != 0
      and p_conn_hs_complete(hc_bad) == 0 and p_conn_hs_complete(hs_bad) == 0
      and p_conn_error(hs_bad) == 0x178 and p_conn_error(hc_bad) == 0x178
      and 0x178 in errs_bad)
check("conn alpn mismatch no selection",
      conn_alpn(hc_bad) == (0, b"") and conn_alpn(hs_bad) == (0, b""))
p_conn_free(hc_bad)
p_conn_free(hs_bad)

hc_none, hs_none, errs_none = run_alpn_case(
    b"", lambda t: p_conn_new_server_alpn(
        t, cert, len(cert), key, len(key), b"h3", 2))
check("conn alpn missing client offer rejected",
      hc_none != 0 and hs_none != 0
      and p_conn_hs_complete(hc_none) == 0 and p_conn_hs_complete(hs_none) == 0
      and p_conn_error(hs_none) == 0x178 and 0x178 in errs_none)
p_conn_free(hc_none)
p_conn_free(hs_none)

h_pre = p_conn_new_server(1000, cert, len(cert), key, len(key))
check("conn set server alpn before handshake and validates args",
      h_pre != 0 and p_conn_set_server_alpn(h_pre, b"h3", 2) == 0
      and p_conn_set_server_alpn(h_pre, None, 2) == -1
      and p_conn_set_server_alpn(h_pre, b"h3", 256) == -1)
p_conn_free(h_pre)

holder = {}


def make_setter_server(t):
    s = p_conn_new_server(t, cert, len(cert), key, len(key))
    holder["s"] = s
    holder["rc"] = p_conn_set_server_alpn(s, b"h3", 2)
    return s


hc_set, hs_set, errs_set = run_alpn_case(b"h3", make_setter_server)
check("conn set server alpn affects handshake",
      holder.get("rc") == 0 and not errs_set
      and p_conn_hs_complete(hc_set) == 1
      and p_conn_hs_complete(hs_set) == 1
      and conn_alpn(hc_set) == (2, b"h3") and conn_alpn(hs_set) == (2, b"h3"))
check("conn set server alpn rejects client / late calls",
      p_conn_set_server_alpn(hc_set, b"h3", 2) == -1
      and p_conn_set_server_alpn(hs_set, b"h3", 2) == -1)
p_conn_free(hc_set)
p_conn_free(hs_set)

hc_legacy, hs_legacy, errs_legacy = run_alpn_case(
    b"not-h3", lambda t: p_conn_new_server(t, cert, len(cert), key, len(key)))
check("conn legacy server accepts without ALPN selection",
      not errs_legacy and p_conn_hs_complete(hc_legacy) == 1
      and p_conn_hs_complete(hs_legacy) == 1
      and conn_alpn(hc_legacy) == (0, b"")
      and conn_alpn(hs_legacy) == (0, b""))
p_conn_free(hc_legacy)
p_conn_free(hs_legacy)

# ---- 6c. ANQ-1 session/0-RTT/Retry/stateless reset/key update via C ABI ----
def c_pump(a, b, t):
    errs = []
    for src, dst in ((a, b), (b, a)):
        while True:
            n = p_conn_send(src, t, sendbuf, 65535)
            if n <= 0:
                if n < 0:
                    errs.append(n)
                break
            r = p_conn_recv(dst, bytes(sendbuf[:n]), n, t)
            if r != 0:
                errs.append(r)
                break
        if errs:
            break
    return errs


def c_handshake(hc, hs, t0=1000):
    t = t0
    errs = []
    for _ in range(40):
        errs += c_pump(hc, hs, t)
        t += 1_000_000
        if errs or (p_conn_hs_complete(hc) == 1 and p_conn_hs_complete(hs) == 1):
            break
    return t, errs


# key update round-trip and phases
t = 1000
hc_ku = p_conn_new_client(t, b"h3", 2, b"", 0, b"", 0, 0)
hs_ku = p_conn_new_server_alpn(t, cert, len(cert), key, len(key), b"h3", 2)
t, errs_ku = c_handshake(hc_ku, hs_ku)
check("capi ku handshake", not errs_ku and p_conn_hs_complete(hs_ku) == 1)
check("capi ku initial phase", p_conn_tx_phase(hc_ku) == 0 and p_conn_rx_phase(hs_ku) == 0)
check("capi ku initiate", p_conn_key_update(hc_ku) == 0 and p_conn_tx_phase(hc_ku) == 1)
check("capi ku write", p_conn_stream_write(hc_ku, 0, b"ku-data", 7, 1) == 0)
t, _ = 1000, c_pump(hc_ku, hs_ku, t)
kuout = (ctypes.c_ubyte * 64)()
kn = p_conn_stream_read(hs_ku, 0, kuout, 64)
check("capi ku data and rotation",
      kn == 7 and bytes(kuout[:7]) == b"ku-data"
      and p_conn_rx_phase(hs_ku) == 1 and p_conn_rx_ku_count(hs_ku) == 1)
check("capi ku limit setter", p_conn_ku_limit(hc_ku, 1 << 20) == 0)
p_conn_free(hc_ku)
p_conn_free(hs_ku)

# Retry
t = 1000
hc_rt = p_conn_new_client(t, b"h3", 2, b"", 0, b"", 0, 0)
hs_rt = p_conn_new_server_alpn(t, cert, len(cert), key, len(key), b"h3", 2)
rkey = b"0123456789abcdef0123456789abcdef"
check("capi retry enable", p_conn_set_retry(hs_rt, 1, rkey, len(rkey)) == 0)
n = p_conn_send(hc_rt, t, sendbuf, 65535)
check("capi retry initial", n > 0)
check("capi retry recv initial", p_conn_recv(hs_rt, bytes(sendbuf[:n]), n, t) == 0)
rpn = p_conn_send(hs_rt, t, sendbuf, 65535)
check("capi retry packet", rpn > 0 and (sendbuf[0] & 0x80) != 0)
check("capi retry server waiting", p_conn_hs_complete(hs_rt) == 0)
check("capi retry client accepts", p_conn_recv(hc_rt, bytes(sendbuf[:rpn]), rpn, t) == 0)
t, errs_rt = c_handshake(hc_rt, hs_rt)
check("capi retry handshake", not errs_rt and p_conn_hs_complete(hc_rt) == 1
      and p_conn_hs_complete(hs_rt) == 1)
p_conn_free(hc_rt)
p_conn_free(hs_rt)

# stateless reset generation/detection
t, _ = 1000, None
hc_sr = p_conn_new_client(1000, b"h3", 2, b"", 0, b"", 0, 0)
hs_sr = p_conn_new_server_alpn(1000, cert, len(cert), key, len(key), b"h3", 2)
c_handshake(hc_sr, hs_sr, 1000)
rtok = (ctypes.c_ubyte * 16)()
check("capi reset token", p_conn_reset_tok(hs_sr, rtok, 16) == 16)
rsz = p_conn_reset(hs_sr, 100, None, 0)
rs = (ctypes.c_ubyte * rsz)()
check("capi reset build", rsz >= 21 and rsz < 100
      and p_conn_reset(hs_sr, 100, rs, rsz) == rsz
      and bytes(rs[rsz - 16:]) == bytes(rtok))
check("capi reset auto setter", p_conn_reset_auto(hs_sr, 1) == 0)
check("capi reset closes client",
      p_conn_recv(hc_sr, bytes(rs), rsz, 1000) == 0 and p_conn_is_closing(hc_sr) == 1)
p_conn_free(hc_sr)
p_conn_free(hs_sr)

# session resumption + 0-RTT accept/reject
t = 1000
hc_s0 = p_conn_new_client(t, b"h3", 2, b"", 0, b"", 0, 0)
hs_s0 = p_conn_new_server_alpn(t, cert, len(cert), key, len(key), b"h3", 2)
t, _ = c_handshake(hc_s0, hs_s0, t)
for _ in range(6):
    c_pump(hs_s0, hc_s0, t)
    t += 1_000_000
stsz = p_conn_session(hc_s0, None, 0)
stbuf = (ctypes.c_ubyte * stsz)() if stsz > 0 else None
check("capi session ticket captured", stsz > 84 and p_conn_session(hc_s0, stbuf, stsz) == stsz)
sess = bytes(stbuf[:stsz]) if stsz > 0 else b""
p_conn_free(hc_s0)
p_conn_free(hs_s0)
t = 1000
hc_s1 = p_conn_new_client(t, b"h3", 2, b"", 0, b"", 0, 0)
hs_s1 = p_conn_new_server_alpn(t, cert, len(cert), key, len(key), b"h3", 2)
check("capi session ticket apply", p_conn_set_session(hc_s1, sess, len(sess), 1) == 0)
check("capi early write", p_conn_stream_write(hc_s1, 0, b"early-capi", 10, 1) == 0)
n = p_conn_send(hc_s1, t, sendbuf, 65535)
check("capi early initial", n > 0 and p_conn_recv(hs_s1, bytes(sendbuf[:n]), n, t) == 0)
# send client 0-RTT before server flight
while True:
    n0 = p_conn_send(hc_s1, t, sendbuf, 65535)
    if n0 <= 0:
        break
    check("capi early 0-RTT recv", p_conn_recv(hs_s1, bytes(sendbuf[:n0]), n0, t) == 0)
check("capi early sent flag", p_conn_early_sent(hc_s1) == 1)
er = (ctypes.c_ubyte * 64)()
en = p_conn_stream_read(hs_s1, 0, er, 64)
check("capi 0-RTT accepted before handshake",
      en == 10 and bytes(er[:10]) == b"early-capi" and p_conn_hs_complete(hs_s1) == 0)
t, errs_s = c_handshake(hc_s1, hs_s1, t)
check("capi 0-RTT handshake and accept status",
      not errs_s and p_conn_early_status(hc_s1) == 2)
p_conn_free(hc_s1)
p_conn_free(hs_s1)
# reject: different server ticket key
t = 1000
hc_s2 = p_conn_new_client(t, b"h3", 2, b"", 0, b"", 0, 0)
hs_s2 = p_conn_new_server_alpn(t, cert, len(cert), key, len(key), b"h3", 2)
altkey = b"f" * 32
check("capi reject setup",
      p_conn_set_session(hc_s2, sess, len(sess), 1) == 0
      and p_conn_srv_tkey(hs_s2, altkey, 32) == 0)
check("capi reject write", p_conn_stream_write(hc_s2, 0, b"early-rej", 9, 1) == 0)
n = p_conn_send(hc_s2, t, sendbuf, 65535)
p_conn_recv(hs_s2, bytes(sendbuf[:n]), n, t)
for _ in range(3):
    while True:
        n0 = p_conn_send(hc_s2, t, sendbuf, 65535)
        if n0 <= 0:
            break
        p_conn_recv(hs_s2, bytes(sendbuf[:n0]), n0, t)
    while True:
        n1 = p_conn_send(hs_s2, t, sendbuf, 65535)
        if n1 <= 0:
            break
        p_conn_recv(hc_s2, bytes(sendbuf[:n1]), n1, t)
t, _ = c_handshake(hc_s2, hs_s2, t)
got_rej = bytearray()
for _ in range(25):
    c_pump(hc_s2, hs_s2, t)
    t += 1_000_000
    while True:
        rn = p_conn_stream_read(hs_s2, 0, er, 64)
        if rn <= 0:
            break
        got_rej += bytes(er[:rn])
    if bytes(got_rej) == b"early-rej" and p_conn_stream_fin(hs_s2, 0) == 1:
        break
check("capi 0-RTT rejected fallback",
      bytes(got_rej) == b"early-rej" and p_conn_stream_fin(hs_s2, 0) == 1
      and p_conn_early_status(hc_s2) == 1)
p_conn_free(hc_s2)
p_conn_free(hs_s2)

# ---- 6d. ANQ-2 CID/migration/preferred address via C ABI ----
def emit_str(fn, c, *extra):
    n = fn(c, *extra, None, 0)
    if n <= 0:
        return n, b""
    b = (ctypes.c_ubyte * n)()
    m = fn(c, *extra, b, n)
    return m, bytes(b[:m])


t = 1000
hc_m = p_conn_new_client(t, b"h3", 2, b"", 0, b"", 0, 0)
hs_m = p_conn_new_server_alpn(t, cert, len(cert), key, len(key), b"h3", 2)
pv4 = bytes([127, 0, 0, 1])
pv6 = bytes([0] * 15 + [1])
pcid = b"prefcid1"
ptok = b"0123456789abcdef"
check("capi pref set",
      p_conn_set_pref(hs_m, pv4, 4, 4433, pv6, 16, 443, pcid, len(pcid), ptok, 16) == 0)
t_m = t
errs_m = []

def send_all_m(src, dst, saddr, use_addr):
    while True:
        n = p_conn_send(src, t_m, sendbuf, 65535)
        if n <= 0:
            if n < 0:
                errs_m.append(n)
            break
        dg = bytes(sendbuf[:n])
        if use_addr:
            r = p_conn_recv_addr(dst, dg, n, t_m, saddr, len(saddr))
        else:
            r = p_conn_recv(dst, dg, n, t_m)
        if r != 0:
            errs_m.append(r)
            break

for _ in range(40):
    send_all_m(hc_m, hs_m, b"10.0.0.1:1111", True)
    send_all_m(hs_m, hc_m, b"10.0.0.2:4433", False)
    t_m += 1_000_000
    if errs_m or (p_conn_hs_complete(hc_m) == 1 and p_conn_hs_complete(hs_m) == 1):
        break
check("capi pref handshake", not errs_m and p_conn_hs_complete(hc_m) == 1 and p_conn_hs_complete(hs_m) == 1)
check("capi pref parsed",
      p_conn_has_pref(hc_m) == 1
      and emit_str(p_conn_pref_v4, hc_m) == (4, pv4)
      and p_conn_pref_v4p(hc_m) == 4433
      and emit_str(p_conn_pref_v6, hc_m) == (16, pv6)
      and p_conn_pref_v6p(hc_m) == 443
      and emit_str(p_conn_pref_cid, hc_m) == (len(pcid), pcid)
      and emit_str(p_conn_pref_tok, hc_m) == (16, ptok))
check("capi cid seq1",
      p_conn_active_cid_cnt(hc_m) >= 2
      and emit_str(p_conn_peer_cid_for, hc_m, 1) == (len(pcid), pcid))
check("capi migrate to cid",
      p_conn_migrate_to_cid(hc_m, 1, b"10.0.0.9:4433", 13, t_m) == 0
      and p_conn_peer_cid_seq(hc_m) == 1
      and p_conn_path_validated(hc_m) == 0)
for _ in range(20):
    send_all_m(hc_m, hs_m, b"10.0.0.1:1111", True)
    send_all_m(hs_m, hc_m, b"10.0.0.9:4433", True)
    t_m += 1_000_000
    if p_conn_path_validated(hc_m) == 1 and p_conn_path_validated(hs_m) == 1:
        break
check("capi migrate path validated",
      p_conn_path_validated(hc_m) == 1 and p_conn_path_validated(hs_m) == 1)
check("capi peer addr target", emit_str(p_conn_peer_addr, hc_m) == (13, b"10.0.0.9:4433"))
check("capi disable migration flag",
      p_conn_set_disable_mig(hs_m, 1) == -1)  # server TLS already started
p_conn_free(hc_m)
p_conn_free(hs_m)

# ---- 6e. ANQ-3 CC/ECN/PMTU/pacing via C ABI ----
t = 1000
hc_c = p_conn_new_client(t, b"h3", 2, b"", 0, b"", 0, 0)
hs_c = p_conn_new_server_alpn(t, cert, len(cert), key, len(key), b"h3", 2)
check("capi cc cubic set", p_conn_set_cc(hc_c, 1) == 0 and p_conn_cwnd(hc_c) > 0)
t, _ = c_handshake(hc_c, hs_c, t)
check("capi ecn enable", p_conn_set_ecn(hc_c, 1) == 0 and p_conn_set_ecn(hs_c, 1) == 0
      and p_conn_set_send_ecn(hc_c, 2) == 0)
check("capi ecn write", p_conn_stream_write(hc_c, 0, b"ecn-capi", 8, 0) == 0)
n = p_conn_send(hc_c, t, sendbuf, 65535)
dg = bytes(sendbuf[:n])
check("capi ecn recv", n > 0 and p_conn_recv_ecn(hs_c, dg, n, t, 2) == 0)
check("capi ecn counts",
      p_conn_rx_ecn(hs_c, 2, 0) == 1 and p_conn_tx_ecn(hc_c, 2, 0) >= 1)
na = p_conn_send(hs_c, t, sendbuf, 65535)
check("capi ecn ack", na > 0 and p_conn_recv_ecn(hc_c, bytes(sendbuf[:na]), na, t, 2) == 0
      and p_conn_ecn_ev(hc_c) == 0)
check("capi pmtu set", p_conn_set_pmtu(hc_c, 1, 1400) == 0 and p_conn_pmtu(hc_c) == 1200)
for _ in range(16):
    while True:
        n = p_conn_send(hc_c, t, sendbuf, 65535)
        if n <= 0:
            break
        p_conn_recv(hs_c, bytes(sendbuf[:n]), n, t)
    while True:
        n = p_conn_send(hs_c, t, sendbuf, 65535)
        if n <= 0:
            break
        p_conn_recv(hc_c, bytes(sendbuf[:n]), n, t)
    t += 1_000_000
check("capi pmtu raised", p_conn_pmtu(hc_c) > 1200 and p_conn_pmtu_probes(hc_c) > 0)
check("capi pacing enable", p_conn_set_pacing(hc_c, 1) == 0)
check("capi pacing write", p_conn_stream_write(hc_c, 4, b"p" * 20000, 20000, 0) == 0)
burst = 0
while True:
    n = p_conn_send(hc_c, t, sendbuf, 65535)
    if n <= 0:
        break
    burst += 1
check("capi pacing burst limited", 0 < burst <= 16
      and p_conn_pacing_tok(hc_c) >= 0 and p_conn_expiry(hc_c) > t)
p_conn_free(hc_c)
p_conn_free(hs_c)

# ---- 6f. ANQ-4 v2/DATAGRAM/TP config/stream control via C ABI ----
V2 = 0x6b3343cf
t = 1000
hc_v2 = p_conn_new_client(t, b"h3", 2, b"", 0, b"", 0, 0)
hs_v2 = p_conn_new_server_alpn(t, cert, len(cert), key, len(key), b"h3", 2)
check("capi v2 version set",
      p_conn_set_version(hc_v2, V2) == 0 and p_conn_version(hc_v2) == V2)
t, errs_v2 = c_handshake(hc_v2, hs_v2, t)
check("capi v2 handshake", not errs_v2 and p_conn_hs_complete(hs_v2) == 1
      and p_conn_version(hc_v2) == V2 and p_conn_version(hs_v2) == V2)
check("capi v2 stream write",
      p_conn_stream_write(hc_v2, 0, b"v2-capi", 7, 1) == 0)
c_pump(hc_v2, hs_v2, t)
vn = p_conn_stream_read(hs_v2, 0, outbuf, 64)
check("capi v2 stream read", vn == 7 and bytes(outbuf[:7]) == b"v2-capi")
v2c = p_cipher_init_ver(bytes.fromhex("8394c8f03e515708"), 8, 0, 1, V2)
check("capi v2 initial cipher", v2c != 0)
if v2c:
    sec = bytes.fromhex("9ac312a7f877468ebe69422748ad00a15443f18203a07d6060f688f30f21632b")
    v2raw = p_cipher_secret_ver(0, 1, sec, 32, V2)
    check("capi v2 secret cipher", v2raw != 0)
    if v2raw:
        pkt = (ctypes.c_ubyte * 64)()
        plb = b"\x01" + b"\x00" * 7
        n = p_seal_long_ver(v2raw, 0, V2, b"", 0, b"", 0, None, 0, 1, 4, plb, 8, pkt, 64)
        check("capi v2 seal long", n > 0 and bytes(pkt[1:5]) == bytes.fromhex("6b3343cf"))
        p_cipher_free(v2raw)
    p_cipher_free(v2c)
p_conn_free(hc_v2)
p_conn_free(hs_v2)

# DATAGRAM + TP config
t = 1000
hc_d = p_conn_new_client(t, b"h3", 2, b"", 0, b"", 0, 0)
hs_d = p_conn_new_server_alpn(t, cert, len(cert), key, len(key), b"h3", 2)
check("capi tp config",
      p_conn_set_dgmax(hc_d, 1200) == 0 and p_conn_set_dgmax(hs_d, 1200) == 0
      and p_conn_set_max_idle(hc_d, 8000) == 0 and p_conn_set_max_udp(hc_d, 1300) == 0
      and p_conn_set_init_data(hc_d, 200000) == 0
      and p_conn_set_init_sd(hc_d, 1, 12000) == 0 and p_conn_set_init_sd(hc_d, 0, 3000) == 0
      and p_conn_set_init_sts(hc_d, 1, 2) == 0 and p_conn_set_init_sts(hs_d, 1, 1) == 0
      and p_conn_set_ackexp(hc_d, 4) == 0
      and p_conn_set_maxack(hc_d, 40) == 0 and p_conn_set_acidl(hc_d, 4) == 0)
t, errs_d = c_handshake(hc_d, hs_d, t)
check("capi tp config handshake", not errs_d and p_conn_hs_complete(hs_d) == 1)
check("capi dgram send", p_conn_dgram_send(hc_d, b"dg-capi", 7) == 0
      and p_conn_dgram_pending(hc_d) > 0)
c_pump(hc_d, hs_d, t)
check("capi dgram recv count",
      p_conn_dgram_sent(hc_d) == 1 and p_conn_dgram_recv(hs_d) == 1)
ev = (c_uint64 * 4)()
got_dg = False
while True:
    r = p_conn_event_pop(hs_d, ev)
    if r <= 0:
        break
    if ev[0] == 12 and ev[3] == 7:
        db = (ctypes.c_ubyte * 7)()
        p_conn_event_data(hs_d, db, 7)
        got_dg = bytes(db) == b"dg-capi"
check("capi dgram event payload", got_dg)
# stream control
check("capi stream reset/stop",
      p_conn_reset_stream(hc_d, 0, 7) == 0
      and p_conn_set_max_streams(hs_d, 1, 3) == 0)
p_conn_stop_sending(hs_d, 0, 9)
c_pump(hc_d, hs_d, t)
check("capi stream control no error",
      p_conn_error(hc_d) == 0 and p_conn_error(hs_d) == 0)
p_conn_free(hc_d)
p_conn_free(hs_d)

print(f"capi_smoke: {checks} checks, {len(failures)} failures")
print(f"capi_smoke: RFC 9001 vectors A.1-A.5 + 3 cipher suites (AES-128-GCM, "
      f"AES-256-GCM, ChaCha20-Poly1305) checked through C ABI")
if os.path.exists(ORACLE):
    print(f"capi_smoke: differential corpus via C ABI: {diff_frames} frame cases, "
          f"{diff_headers} header cases, {diff_session_frames} session_diff 1-RTT "
          f"frame payloads matched build/oracle_tool")
if failures:
    print("FAILURES:")
    for f in failures:
        print(" ", f)
    sys.exit(1)
print("CAPI SMOKE PASSED")
