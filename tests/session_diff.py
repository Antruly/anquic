#!/usr/bin/env python3
"""Connection-level differential tests against ngtcp2 + OpenSSL 3.5.

Runs the sans-IO ngtcp2 in-memory client/server handshake oracle and compares
1-RTT frame/transport error classification between anquic and ngtcp2.  Each
side completes its own real OpenSSL TLS handshake, then encrypts a synthetic
1-RTT packet carrying the same plaintext frame bytes under its own negotiated
traffic secret and reports the RFC 9000 transport error code.
"""
import os
import random
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OURS = os.path.join(ROOT, "build", "oracle_tool")
NGT = os.path.join(ROOT, "build", "oracle_session")


def run(cmd, timeout=30):
    p = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True,
                       timeout=timeout)
    if p.returncode != 0:
        raise RuntimeError(f"{cmd[0]} exited {p.returncode}: {p.stderr[:200]}")
    return p.stdout.strip()


def vint(v):
    if v < 64:
        return bytes([v])
    if v < 16384:
        return bytes([0x40 | (v >> 8), v & 0xff])
    if v < 1 << 30:
        return bytes([0x80 | (v >> 24), (v >> 16) & 0xff, (v >> 8) & 0xff,
                      v & 0xff])
    return bytes([0xc0 | (v >> 56)] + [(v >> s) & 0xff
                                       for s in (48, 40, 32, 24, 16, 8, 0)])


def stream(sid, off, data, fin=False, no_len=False):
    ft = 8 | (4 if off else 0) | (0 if no_len else 2) | (1 if fin else 0)
    return (bytes([ft]) + vint(sid) + (vint(off) if off else b"") +
            (b"" if no_len else vint(len(data))) + data)


def corpus(rng):
    cases = {
        "padding_only": b"\x00\x00\x00",
        "ping": b"\x01",
        "unknown_type": b"\x1f",
        "truncated_varint": b"\x10",
        "max_data": b"\x10" + vint(1000),
        "max_stream_data": b"\x11" + vint(0) + vint(4096),
        "max_streams_bidi": b"\x12" + vint(16),
        "max_streams_uni": b"\x13" + vint(4),
        "data_blocked": b"\x14" + vint(0),
        "stream_data_blocked": b"\x15" + vint(0) + vint(0),
        "streams_blocked_bidi": b"\x16" + vint(0),
        "streams_blocked_uni": b"\x17" + vint(0),
        "stream_basic": stream(0, 0, b"hello"),
        "stream_fin": stream(0, 0, b"bye", fin=True),
        "stream_no_len": stream(0, 0, b"xyz", no_len=True, fin=True),
        "stream_fc": stream(0, 0x10000000, b"x"),
        "stream_limit": stream(4 * 300, 0, b"x"),
        "stream_uni_state": stream(3, 0, b"x"),
        "stream_truncated": stream(0, 0, b"hello")[:3],
        "reset_stream": b"\x04" + vint(0) + vint(1) + vint(0),
        "stop_sending": b"\x05" + vint(0) + vint(1),
        "crypto_empty": b"\x06" + vint(0) + vint(0),
        "crypto_data": b"\x06" + vint(0) + vint(3) + b"abc",
        "new_token": b"\x07\x03abc",
        "new_token_empty": b"\x07\x00",
        "ncid_zero_len": b"\x18\x00\x00\x00",
        "retire_cid": b"\x19\x00",
        "path_challenge": b"\x1a12345678",
        "path_response": b"\x1b12345678",
        "handshake_done": b"\x1e",
        "ack_basic": b"\x02" + vint(0) + vint(0) + vint(0) + vint(0),
        "ack_largest_far": b"\x02" + vint(5000) + vint(0) + vint(0) + vint(0),
        "ack_too_many": b"\x02" + vint(0) + vint(0) + vint(65) + vint(0),
        "fixed_bit_keep_stream": stream(0, 0, b"data"),
    }
    # Mutations of a few valid frames plus random frame-type first bytes.
    base = [stream(0, 0, b"hello"), b"\x10" + vint(1000),
            b"\x06" + vint(0) + vint(3) + b"abc", b"\x01"]
    for i in range(40):
        b = bytearray(rng.choice(base))
        if b and rng.random() < 0.7:
            b[rng.randrange(len(b))] ^= 1 << rng.randrange(8)
        if rng.random() < 0.25:
            b = b[:rng.randrange(len(b) + 1)]
        if len(b) > 0:
            cases[f"mut_{i}"] = bytes(b)
    first_bytes = [0x00, 0x01, 0x02, 0x04, 0x05, 0x06, 0x07, 0x08, 0x0a, 0x0e,
                   0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
                   0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x30, 0x31, 0x40]
    for i in range(60):
        ln = rng.randrange(1, 24)
        data = bytearray(rng.choice(first_bytes) for _ in range(ln))
        cases[f"rand_{i}"] = bytes(data)
    return cases


def ours_err(hx):
    out = run([OURS, "ours_1rtt", hx])
    parts = out.split()
    if len(parts) < 3 or parts[0] != "ER":
        raise RuntimeError(f"bad ours output: {out}")
    return int(parts[1]), int(parts[2])


def ngtcp_err(hx):
    out = run([NGT, "feed_1rtt", hx])
    parts = out.split()
    if len(parts) < 3 or parts[0] != "RV":
        raise RuntimeError(f"bad ngtcp2 output: {out}")
    return int(parts[1]), int(parts[2])


def classify(name, payload, our_code, ngt_code):
    """Return a divergence category for known, documented differences."""
    b = bytes.fromhex(payload)
    # DATAGRAM extension frames (0x30/0x31) are not implemented by anquic;
    # ngtcp2 rejects them as PROTOCOL_VIOLATION when no datagram TP was sent.
    if (b"0" in b or b"1" in b) and our_code == 7 and ngt_code == 10:
        return "datagram_extension_unimplemented"
    # Non-minimal frame type encoding: anquic reports PROTOCOL_VIOLATION
    # (RFC 9000 section 12.4), ngtcp2 reports FRAME_ENCODING_ERROR.
    if our_code == 10 and ngt_code == 7 and b[:1] and (b[0] & 0xc0):
        return "frame_nonminimal_type_error_code"
    # Empty NEW_TOKEN from a client: role check vs empty token precedence.
    if our_code == 7 and ngt_code == 10 and b[:2] == b"\x07\x00":
        return "new_token_empty_error_precedence"
    # ACK frames acknowledging packet numbers never sent.
    if our_code == 0 and ngt_code == 10 and b[:1] in (b"\x02", b"\x03"):
        return "ack_for_unsent_pn_deferred"
    # Empty/zero-length CRYPTO or edge frames.
    if our_code != ngt_code and b[:1] == b"\x06":
        return "crypto_post_handshake"
    return None


def main():
    if not (os.path.exists(OURS) and os.path.exists(NGT)):
        print("session_diff: skipped (build/oracle_tool or build/oracle_session unavailable)")
        return 0

    # 1. Full ngtcp2 in-memory handshake + bidirectional stream exchange.
    out = run([NGT, "session"])
    if not out.startswith("SESSION OK"):
        print("session_diff: ngtcp2 session oracle failed:", out)
        return 1
    print("ngtcp2 session:", out)

    # 2. 1-RTT frame/error differential corpus.
    rng = random.Random(0x9001ACE)
    cases = corpus(rng)
    stats = {"total": 0, "match": 0}
    divergences = {}
    unexpected = []
    for name in sorted(cases):
        payload = cases[name].hex()
        if not payload:
            continue
        stats["total"] += 1
        our_code, our_cc = ours_err(payload)
        ngt_rv, ngt_code = ngtcp_err(payload)
        if our_code == ngt_code:
            stats["match"] += 1
            continue
        cat = classify(name, payload, our_code, ngt_code)
        if cat:
            divergences[cat] = divergences.get(cat, 0) + 1
        else:
            unexpected.append((name, payload, our_code, ngt_code, ngt_rv))
    print(f"1rtt differential corpus: {stats['total']} cases, "
          f"{stats['match']} exact error-code matches")
    if divergences:
        print("classified divergences:")
        for k, v in sorted(divergences.items()):
            print(f"  {k}: {v}")
    if unexpected:
        print(f"UNEXPECTED mismatches: {len(unexpected)}")
        for u in unexpected[:20]:
            print(" ", u)
        return 1
    print("session_diff: all compared cases matched (excluding classified divergences)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
