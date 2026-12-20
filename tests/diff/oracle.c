/* Differential oracle using ngtcp2 1.28.0 internals (packet headers, frames,
 * transport parameters).  Development/test-only; ngtcp2 is not vendored. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <inttypes.h>
#include <limits.h>

#include <ngtcp2/ngtcp2.h>
#include "ngtcp2_pkt.h"
#include "ngtcp2_transport_params.h"

static int hexval(int c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

static size_t decode_hex(const char *s, uint8_t *out, size_t cap) {
  size_t n = strlen(s), j = 0;
  if (n & 1) return 0;
  for (size_t i = 0; i + 1 < n && j < cap; i += 2) {
    int a = hexval((unsigned char)s[i]), b = hexval((unsigned char)s[i + 1]);
    if (a < 0 || b < 0) return 0;
    out[j++] = (uint8_t)((a << 4) | b);
  }
  return j;
}

static void do_frame(const uint8_t *data, size_t len) {
  ngtcp2_frame_decoder frd;
  size_t off = 0;
  uint64_t cnt = 0;
  memset(&frd, 0, sizeof(frd));
  while (off < len) {
    ngtcp2_frame fr;
    memset(&fr, 0, sizeof(fr));
    ngtcp2_ssize nread = ngtcp2_frame_decoder_decode(&frd, &fr, data + off, len - off);
    uint64_t ok = nread > 0;
    uint64_t ftype = 0, sid = 0, offset = 0, flen = 0, ecode = 0, maxval = 0;
    uint64_t largest = 0, delay = 0, rangecnt = 0, first = 0;
    uint64_t ecn0 = 0, ecn1 = 0, ecn2 = 0, seq = 0, rpt = 0, cidlen = 0, fin = 0;
    uint64_t err = 0;
    if (ok) {
      ftype = fr.hd.type;
      switch (fr.hd.type) {
      case NGTCP2_FRAME_STREAM:
        sid = (uint64_t)fr.stream.stream_id;
        offset = fr.stream.offset;
        for (size_t i = 0; i < fr.stream.datacnt; ++i) flen += fr.stream.data[i].len;
        fin = fr.stream.fin != 0;
        break;
      case NGTCP2_FRAME_CRYPTO:
        offset = fr.stream.offset;
        for (size_t i = 0; i < fr.stream.datacnt; ++i) flen += fr.stream.data[i].len;
        break;
      case NGTCP2_FRAME_ACK:
      case NGTCP2_FRAME_ACK_ECN:
        if (ngtcp2_pkt_validate_ack(&fr.ack, INT64_MIN) != 0) {
          ok = 0; err = 7; break;
        }
        largest = (uint64_t)fr.ack.largest_ack;
        delay = fr.ack.ack_delay;
        rangecnt = fr.ack.rangecnt;
        first = fr.ack.first_ack_range;
        ecn0 = fr.ack.ecn.ect0;
        ecn1 = fr.ack.ecn.ect1;
        ecn2 = fr.ack.ecn.ce;
        break;
      case NGTCP2_FRAME_RESET_STREAM:
        sid = (uint64_t)fr.reset_stream.stream_id;
        ecode = fr.reset_stream.app_error_code;
        maxval = fr.reset_stream.final_size;
        break;
      case NGTCP2_FRAME_STOP_SENDING:
        sid = (uint64_t)fr.stop_sending.stream_id;
        ecode = fr.stop_sending.app_error_code;
        break;
      case NGTCP2_FRAME_MAX_DATA:
        maxval = fr.max_data.max_data;
        break;
      case NGTCP2_FRAME_MAX_STREAM_DATA:
        sid = (uint64_t)fr.max_stream_data.stream_id;
        maxval = fr.max_stream_data.max_stream_data;
        break;
      case NGTCP2_FRAME_MAX_STREAMS_BIDI:
      case NGTCP2_FRAME_MAX_STREAMS_UNI:
        maxval = fr.max_streams.max_streams;
        break;
      case NGTCP2_FRAME_DATA_BLOCKED:
        maxval = fr.data_blocked.max_data;
        break;
      case NGTCP2_FRAME_STREAM_DATA_BLOCKED:
        sid = (uint64_t)fr.stream_data_blocked.stream_id;
        maxval = fr.stream_data_blocked.max_stream_data;
        break;
      case NGTCP2_FRAME_STREAMS_BLOCKED_BIDI:
      case NGTCP2_FRAME_STREAMS_BLOCKED_UNI:
        maxval = fr.streams_blocked.max_streams;
        break;
      case NGTCP2_FRAME_NEW_CONNECTION_ID:
        seq = fr.new_connection_id.seq;
        rpt = fr.new_connection_id.retire_prior_to;
        cidlen = fr.new_connection_id.cid.datalen;
        break;
      case NGTCP2_FRAME_RETIRE_CONNECTION_ID:
        maxval = fr.retire_connection_id.seq;
        break;
      case NGTCP2_FRAME_CONNECTION_CLOSE:
      case NGTCP2_FRAME_CONNECTION_CLOSE_APP:
        ecode = fr.connection_close.error_code;
        break;
      case NGTCP2_FRAME_NEW_TOKEN:
        flen = fr.new_token.tokenlen;
        break;
      default:
        break;
      }
    } else {
      err = 7; /* NGTCP2_ERR_FRAME_ENCODING */
    }
    int ae = 1;
    if (ok) {
      switch (fr.hd.type) {
      case NGTCP2_FRAME_PADDING:
      case NGTCP2_FRAME_ACK:
      case NGTCP2_FRAME_ACK_ECN:
      case NGTCP2_FRAME_DATA_BLOCKED:
      case NGTCP2_FRAME_STREAM_DATA_BLOCKED:
      case NGTCP2_FRAME_STREAMS_BLOCKED_BIDI:
      case NGTCP2_FRAME_STREAMS_BLOCKED_UNI:
      case NGTCP2_FRAME_CONNECTION_CLOSE:
      case NGTCP2_FRAME_CONNECTION_CLOSE_APP:
        ae = 0; break;
      default: ae = 1; break;
      }
    } else ae = 0;
    printf("FR %d %" PRIu64 " %" PRIu64 " %zu %d %" PRIu64 " %" PRIu64 " %" PRIu64
           " %" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64
           " %" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64 " %d\n",
           (int)ok, err, ftype, ok ? (size_t)(off + (size_t)nread) : 0, ae,
           sid, offset, flen, ecode, maxval, largest, delay, rangecnt, first,
           ecn0, ecn1, ecn2, seq, rpt, cidlen, (int)fin);
    cnt++;
    if (!ok) break;
    if (nread <= 0) break;
    off += (size_t)nread;
  }
  printf("END %" PRIu64 "\n", cnt);
}

static void do_tp(const uint8_t *data, size_t len) {
  ngtcp2_transport_params p;
  memset(&p, 0, sizeof(p));
  int rv = ngtcp2_transport_params_decode_versioned(
      NGTCP2_TRANSPORT_PARAMS_VERSION, &p, data, len);
  int ok = rv == 0;
  uint64_t err = 0;
  if (!ok) {
    if (rv == NGTCP2_ERR_MALFORMED_TRANSPORT_PARAM) err = 8;
    else if (rv == NGTCP2_ERR_TRANSPORT_PARAM) err = 8;
    else err = 8;
  }
  printf("TP %d %" PRIu64, ok, err);
  if (ok) {
    printf(" %" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64
           " %" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64 " %zu %zu %zu %d\n",
           (uint64_t)(p.max_idle_timeout / NGTCP2_MILLISECONDS),
           p.max_udp_payload_size, p.initial_max_data,
           p.initial_max_stream_data_bidi_local,
           p.initial_max_stream_data_bidi_remote,
           p.initial_max_stream_data_uni, p.initial_max_streams_bidi,
           p.initial_max_streams_uni, p.ack_delay_exponent,
           (uint64_t)(p.max_ack_delay / NGTCP2_MILLISECONDS),
           p.active_connection_id_limit,
           p.original_dcid_present ? p.original_dcid.datalen : 0,
           p.initial_scid_present ? p.initial_scid.datalen : 0,
           p.retry_scid_present ? p.retry_scid.datalen : 0,
           p.stateless_reset_token_present != 0);
  } else {
    printf("\n");
  }
}

static void do_pkt(const uint8_t *data, size_t len, size_t dcidlen) {
  ngtcp2_pkt_hd hd;
  memset(&hd, 0, sizeof(hd));
  ngtcp2_ssize nr;
  int is_long = len > 0 && (data[0] & 0x80) != 0;
  if (is_long) nr = ngtcp2_pkt_decode_hd_long(&hd, data, len);
  else nr = ngtcp2_pkt_decode_hd_short(&hd, data, len, dcidlen);
  int ok = nr > 0;
  uint64_t ptype = 0;
  uint64_t pktlen = 0;
  uint64_t pnoff = ok ? (uint64_t)nr : 0;
  int is_vn = 0, is_retry = 0;
  if (ok) {
    switch (hd.type) {
    case NGTCP2_PKT_VERSION_NEGOTIATION: ptype = 0; is_vn = 1; break;
    case NGTCP2_PKT_INITIAL: ptype = 0; break;
    case NGTCP2_PKT_0RTT: ptype = 1; break;
    case NGTCP2_PKT_HANDSHAKE: ptype = 2; break;
    case NGTCP2_PKT_RETRY: ptype = 3; is_retry = 1; break;
    case NGTCP2_PKT_1RTT: ptype = 4; break;
    default: ptype = 0; break;
    }
    if (is_long) {
      if (is_vn || is_retry) pktlen = len;
      else pktlen = (uint64_t)nr + hd.len;
    } else {
      pktlen = len;
    }
  }
  printf("PK %d %d %d %d %d %" PRIu32 " %" PRIu64 " %" PRIu64 " %zu %zu %zu %" PRIu64 "\n",
         ok, ok ? 0 : 1, is_long ? 1 : 0, is_vn, is_retry, hd.version,
         ptype, pktlen, ok ? hd.dcid.datalen : 0, ok ? hd.scid.datalen : 0,
         ok ? hd.tokenlen : 0, pnoff);
}

int main(int argc, char **argv) {
  if (argc < 3) {
    fprintf(stderr, "usage: oracle frame|tp|pkt <hex> [dcidlen]\n");
    return 2;
  }
  static uint8_t buf[1 << 20];
  size_t len = decode_hex(argv[2], buf, sizeof(buf));
  if (strcmp(argv[1], "frame") == 0) do_frame(buf, len);
  else if (strcmp(argv[1], "tp") == 0) do_tp(buf, len);
  else if (strcmp(argv[1], "pkt") == 0) do_pkt(buf, len, argc > 3 ? (size_t)strtoul(argv[3], NULL, 10) : 0);
  else return 2;
  return 0;
}
