/* C11 header/ABI smoke test for include/anquic.h (see tests/capi_smoke.py
 * for the full ctypes suite). */
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include "anquic.h"

#define CHECK(cond) do { \
  if (!(cond)) { fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); return 1; } \
} while (0)

int main(void) {
  CHECK(anq_abi_version() == ANQ_ABI_VERSION);
  uint8_t vb[8];
  CHECK(anq_varint_encode(15293, vb, sizeof(vb)) == 2);
  CHECK(vb[0] == 0x7b && vb[1] == 0xbd);
  uint64_t v = 0;
  CHECK(anq_varint_decode(vb, 2, &v) == 2 && v == 15293);
  CHECK(anq_varint_encode(2, NULL, 0) == 1);

  uint8_t pkt[64];
  const uint8_t dcid[8] = {1,2,3,4,5,6,7,8};
  int64_t plen = anq_packet_seal_short(
      0, dcid, 8, 0, 0, 0, 0, NULL, 0, NULL, 0);
  CHECK(plen == -1); /* invalid cipher handle */
  anq_cipher tx = anq_cipher_new_initial(dcid, 8, 0, 1);
  anq_cipher rx = anq_cipher_new_initial(dcid, 8, 1, 0);
  CHECK(tx != 0 && rx != 0);
  CHECK(anq_cipher_is_ready(tx) == 1);
  const uint8_t payload[] = "hello quic";
  int64_t n = anq_packet_seal_short(tx, dcid, 8, 7, 2, 0, 0,
                                    payload, sizeof(payload) - 1, pkt, sizeof(pkt));
  CHECK(n > 0);
  anq_header h;
  memset(&h, 0, sizeof(h));
  CHECK(anq_header_parse(pkt, (uint64_t)n, 8, &h) == 0);
  CHECK(h.ok == 1 && h.is_long == 0 && h.pn_offset == 9);
  anq_open_result ores;
  memset(&ores, 0, sizeof(ores));
  CHECK(anq_packet_open(rx, pkt, (uint64_t)n, 8, 0, 0, &ores) == 0);
  CHECK(ores.ok == 1 && ores.pn == 7 && ores.plaintext_length == sizeof(payload) - 1);
  CHECK(memcmp(pkt + ores.plaintext_offset, payload, ores.plaintext_length) == 0);
  anq_cipher_free(tx);
  anq_cipher_free(rx);

  anq_fb fb = anq_fb_new();
  CHECK(fb != 0);
  CHECK(anq_fb_stream(fb, 4, 0, 1, (const uint8_t *)"abcdef", 6) == 0);
  uint8_t fbuf[64];
  int64_t flen = anq_fb_copy(fb, fbuf, sizeof(fbuf));
  CHECK(flen > 0);
  anq_fb_free(fb);
  anq_frame_info fi;
  memset(&fi, 0, sizeof(fi));
  CHECK(anq_frame_parse_into(fbuf, (uint64_t)flen, 0, &fi) == 0);
  CHECK(fi.ok == 1 && fi.ftype >= 8 && fi.ftype <= 15 && fi.fin == 1 && fi.stream_id == 4);
  CHECK(anq_frame_ack_eliciting(0x0e) == 1);
  anq_frame f = anq_frame_parse(fbuf, (uint64_t)flen, 0);
  CHECK(f != 0);
  uint8_t pbuf[16];
  CHECK(anq_frame_copy_payload(f, pbuf, sizeof(pbuf)) == 6);
  CHECK(memcmp(pbuf, "abcdef", 6) == 0);
  anq_frame_free(f);

  CHECK(anq_conn_alpn(0, NULL, 0) == ANQ_ERR_INVALID_HANDLE);
  CHECK(anq_conn_set_server_alpn(0, (const uint8_t *)"h3", 2) == ANQ_ERR_INVALID_HANDLE);
  CHECK(anq_conn_new_server_alpn(0, NULL, 0, NULL, 0, NULL, 0) == 0);

  puts("C11 CAPI SMOKE PASSED");
  return 0;
}
