/* ngtcp2 + OpenSSL 3.5 benchmark harness (development-only).
 *
 * Links against separately built ngtcp2 (libngtcp2 + libngtcp2_crypto_ossl)
 * and OpenSSL 3.5.  Prints one line per workload:
 *   BENCH <name> <total_ns> <units>
 * where units are operations, frames, or bytes depending on the workload.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <time.h>
#include <arpa/inet.h>
#include <netinet/in.h>

#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>
#include <ngtcp2/ngtcp2_crypto_ossl.h>
#include <openssl/ssl.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

#include "ngtcp2_pkt.h"
#include "ngtcp2_gaptr.h"
#include "ngtcp2_rob.h"
#include "shared.h"

static uint64_t now_ns(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static void report(const char *name, uint64_t ns, uint64_t units) {
  printf("BENCH %s %llu %llu\n", name, (unsigned long long)ns,
         (unsigned long long)units);
}

static void make_nonce(uint8_t nonce[12], const uint8_t iv[12], uint64_t pn) {
  memcpy(nonce, iv, 12);
  for (int i = 0; i < 8; i++) {
    nonce[11 - i] ^= (uint8_t)(pn >> (8 * i));
  }
}

typedef struct cset {
  ngtcp2_crypto_aead aead;
  ngtcp2_crypto_aead_ctx enc_ctx;
  ngtcp2_crypto_aead_ctx dec_ctx;
  ngtcp2_crypto_cipher hp;
  ngtcp2_crypto_cipher_ctx hp_ctx;
  ngtcp2_crypto_md md;
  uint8_t key[16];
  uint8_t iv[12];
  uint8_t hpkey[16];
} cset;

static int cset_init_from_secret(cset *cs, const uint8_t *secret,
                                 size_t seclen) {
  ngtcp2_crypto_md_sha256(&cs->md);
  ngtcp2_crypto_aead_init(&cs->aead, (void *)EVP_aes_128_gcm());
  if (ngtcp2_crypto_derive_packet_protection_key(
        cs->key, cs->iv, cs->hpkey, NGTCP2_PROTO_VER_V1, &cs->aead, &cs->md,
        secret, seclen) != 0) {
    return -1;
  }
  if (ngtcp2_crypto_aead_ctx_encrypt_init(&cs->enc_ctx, &cs->aead, cs->key,
                                          12) != 0) {
    return -1;
  }
  if (ngtcp2_crypto_aead_ctx_decrypt_init(&cs->dec_ctx, &cs->aead, cs->key,
                                          12) != 0) {
    return -1;
  }
  cs->hp.native_handle = (void *)EVP_aes_128_ecb();
  if (ngtcp2_crypto_cipher_ctx_encrypt_init(&cs->hp_ctx, &cs->hp,
                                            cs->hpkey) != 0) {
    return -1;
  }
  return 0;
}

static void cset_free(cset *cs) {
  ngtcp2_crypto_aead_ctx_free(&cs->enc_ctx);
  ngtcp2_crypto_aead_ctx_free(&cs->dec_ctx);
  ngtcp2_crypto_cipher_ctx_free(&cs->hp_ctx);
}

/* ---- shared frame builder helpers ---- */

static uint8_t *put_varint(uint8_t *p, uint64_t v) {
  if (v < 64) {
    *p++ = (uint8_t)v;
  } else if (v < 16384) {
    *p++ = (uint8_t)(0x40 | (v >> 8));
    *p++ = (uint8_t)v;
  } else if (v < (1ULL << 30)) {
    *p++ = (uint8_t)(0x80 | (v >> 24));
    *p++ = (uint8_t)(v >> 16);
    *p++ = (uint8_t)(v >> 8);
    *p++ = (uint8_t)v;
  } else {
    *p++ = (uint8_t)(0xc0 | (v >> 56));
    for (int s = 48; s >= 0; s -= 8) *p++ = (uint8_t)(v >> s);
  }
  return p;
}

static size_t build_stream_frame(uint8_t *out, uint64_t sid, uint64_t off,
                                 const uint8_t *data, size_t len) {
  uint8_t *p = out;
  uint8_t ft = 0x08 | 0x02;
  if (off) ft |= 0x04;
  *p++ = ft;
  p = put_varint(p, sid);
  if (off) p = put_varint(p, off);
  p = put_varint(p, (uint64_t)len);
  if (len) memcpy(p, data, len);
  return (size_t)((p + len) - out);
}

static size_t build_ack_frame(uint8_t *out, uint64_t largest, uint64_t delay,
                              uint64_t first, unsigned n_ranges) {
  uint8_t *p = out;
  *p++ = 0x02;
  p = put_varint(p, largest);
  p = put_varint(p, delay);
  p = put_varint(p, n_ranges);
  p = put_varint(p, first);
  for (unsigned i = 0; i < n_ranges; i++) {
    p = put_varint(p, 5); /* gap */
    p = put_varint(p, 4); /* range length */
  }
  return (size_t)(p - out);
}

/* ---- workloads ---- */

static void bench_pkt_build_1rtt(void) {
  cset cs;
  uint8_t secret[32];
  memset(secret, 0x41, sizeof(secret));
  if (cset_init_from_secret(&cs, secret, sizeof(secret)) != 0) exit(1);
  const uint8_t dcid[8] = {'0', '1', '2', '3', '4', '5', '6', '7'};
  uint8_t payload[64];
  memset(payload, 0x00, sizeof(payload));
  payload[0] = 0x01;
  uint8_t pkt[128], mask[16], nonce[12];
  const int iters = 60000, warm = 6000;
  uint64_t ns = 0;
  for (int i = 0; i < iters + warm; i++) {
    if (i == warm) ns = now_ns();
    uint64_t pn = (uint64_t)(i & 0x3fffffff);
    pkt[0] = 0x41;
    memcpy(pkt + 1, dcid, 8);
    pkt[9] = (uint8_t)(pn >> 8);
    pkt[10] = (uint8_t)pn;
    memcpy(pkt + 11, payload, sizeof(payload));
    make_nonce(nonce, cs.iv, pn);
    if (ngtcp2_crypto_encrypt(pkt + 11, &cs.aead, &cs.enc_ctx, pkt + 11,
                              sizeof(payload), nonce, 12, pkt, 11) != 0)
      exit(1);
    if (ngtcp2_crypto_hp_mask(mask, &cs.hp, &cs.hp_ctx, pkt + 9 + 4) != 0)
      exit(1);
    pkt[0] ^= (uint8_t)(mask[0] & 0x1f);
    pkt[9] ^= mask[1];
    pkt[10] ^= mask[2];
  }
  ns = now_ns() - ns;
  report("pkt_build_1rtt", ns, (uint64_t)(iters));
  cset_free(&cs);
}

static void bench_pkt_parse_1rtt(void) {
  cset cs;
  uint8_t secret[32];
  memset(secret, 0x41, sizeof(secret));
  if (cset_init_from_secret(&cs, secret, sizeof(secret)) != 0) exit(1);
  const uint8_t dcid[8] = {'0', '1', '2', '3', '4', '5', '6', '7'};
  uint8_t payload[64];
  memset(payload, 0x00, sizeof(payload));
  payload[0] = 0x01;
  uint8_t tmpl[128], mask[16], nonce[12];
  uint64_t pn = 1;
  tmpl[0] = 0x41;
  memcpy(tmpl + 1, dcid, 8);
  tmpl[9] = 0;
  tmpl[10] = 1;
  memcpy(tmpl + 11, payload, sizeof(payload));
  make_nonce(nonce, cs.iv, pn);
  if (ngtcp2_crypto_encrypt(tmpl + 11, &cs.aead, &cs.enc_ctx, tmpl + 11,
                            sizeof(payload), nonce, 12, tmpl, 11) != 0)
    exit(1);
  if (ngtcp2_crypto_hp_mask(mask, &cs.hp, &cs.hp_ctx, tmpl + 9 + 4) != 0)
    exit(1);
  tmpl[0] ^= (uint8_t)(mask[0] & 0x1f);
  tmpl[9] ^= mask[1];
  tmpl[10] ^= mask[2];
  const size_t plen = 11 + sizeof(payload) + 16;
  const int iters = 60000, warm = 6000;
  uint8_t buf[128], out[128];
  uint64_t ns = 0;
  for (int i = 0; i < iters + warm; i++) {
    if (i == warm) ns = now_ns();
    memcpy(buf, tmpl, plen);
    ngtcp2_pkt_hd hd;
    memset(&hd, 0, sizeof(hd));
    if (ngtcp2_pkt_decode_hd_short(&hd, buf, plen, 8) <= 0) exit(1);
    size_t pn_off = 9;
    if (ngtcp2_crypto_hp_mask(mask, &cs.hp, &cs.hp_ctx, buf + pn_off + 4) != 0)
      exit(1);
    buf[0] ^= (uint8_t)(mask[0] & 0x1f);
    size_t pn_len = (size_t)(buf[0] & 3) + 1;
    for (size_t k = 0; k < pn_len; k++) buf[pn_off + k] ^= mask[1 + k];
    uint64_t trunc = 0;
    for (size_t k = 0; k < pn_len; k++)
      trunc = (trunc << 8) | buf[pn_off + k];
    uint64_t dpn = ngtcp2_pkt_adjust_pkt_num(-1, (int64_t)trunc, pn_len);
    size_t aadlen = pn_off + pn_len;
    make_nonce(nonce, cs.iv, dpn);
    if (ngtcp2_crypto_decrypt(out, &cs.aead, &cs.dec_ctx, buf + aadlen,
                              plen - aadlen, nonce, 12, buf, aadlen) != 0)
      exit(1);
  }
  ns = now_ns() - ns;
  report("pkt_parse_1rtt", ns, (uint64_t)(iters));
  cset_free(&cs);
}

static size_t build_initial_decrypt_buf(uint8_t *pkt, uint8_t *work,
                                        const cset *cs, uint64_t pn,
                                        const uint8_t payload[1162]) {
  static const uint8_t dcid[8] = {0x83, 0x94, 0xc8, 0xf0,
                                  0x3e, 0x51, 0x57, 0x08};
  uint8_t *p = pkt;
  *p++ = 0xc3; /* Initial, 4-byte PN */
  *p++ = 0; *p++ = 0; *p++ = 0; *p++ = 1;
  *p++ = 8;
  memcpy(p, dcid, 8);
  p += 8;
  *p++ = 0; /* SCID len */
  *p++ = 0; /* token len */
  *p++ = 0x44;
  *p++ = 0x9e; /* length 1182 */
  size_t pn_off = (size_t)(p - pkt);
  *p++ = (uint8_t)(pn >> 24);
  *p++ = (uint8_t)(pn >> 16);
  *p++ = (uint8_t)(pn >> 8);
  *p++ = (uint8_t)pn;
  size_t aadlen = (size_t)(p - pkt);
  memcpy(p, payload, 1162);
  uint8_t nonce[12], mask[16];
  make_nonce(nonce, cs->iv, pn);
  if (ngtcp2_crypto_encrypt(pkt + aadlen, &cs->aead, &cs->enc_ctx, pkt + aadlen,
                            1162, nonce, 12, pkt, aadlen) != 0)
    exit(1);
  size_t total = aadlen + 1162 + 16;
  if (ngtcp2_crypto_hp_mask(mask, &cs->hp, &cs->hp_ctx, pkt + pn_off + 4) != 0)
    exit(1);
  pkt[0] ^= (uint8_t)(mask[0] & 0x0f);
  for (size_t k = 0; k < 4; k++) pkt[pn_off + k] ^= mask[1 + k];
  memcpy(work, pkt, total);
  return total;
}

static void bench_initial_handshake(void) {
  uint8_t payload[1162];
  memset(payload, 0x00, sizeof(payload));
  payload[0] = 0x06; /* CRYPTO frame */
  payload[1] = 0x00;
  payload[2] = 0x00;
  payload[3] = 0x40;
  payload[4] = 0x7a;
  for (size_t i = 5; i < sizeof(payload); i++) payload[i] = (uint8_t)(i * 7);
  ngtcp2_cid dcid;
  static const uint8_t dcid_bytes[8] = {0x83, 0x94, 0xc8, 0xf0,
                                        0x3e, 0x51, 0x57, 0x08};
  memcpy(dcid.data, dcid_bytes, 8);
  dcid.datalen = 8;
  uint8_t rxsec[32], txsec[32], initsec[32];
  if (ngtcp2_crypto_derive_initial_secrets(rxsec, txsec, initsec,
                                           NGTCP2_PROTO_VER_V1, &dcid,
                                           NGTCP2_CRYPTO_SIDE_CLIENT) != 0)
    exit(1);
  cset cs;
  if (cset_init_from_secret(&cs, txsec, sizeof(txsec)) != 0) exit(1);
  uint8_t pkt[1300], work[1300], out[1300], nonce[12], mask[16];
  const int iters = 4000, warm = 400;
  uint64_t ns = 0;
  for (int i = 0; i < iters + warm; i++) {
    if (i == warm) ns = now_ns();
    uint64_t pn = (uint64_t)i;
    size_t total = build_initial_decrypt_buf(pkt, work, &cs, pn, payload);
    ngtcp2_pkt_hd hd;
    memset(&hd, 0, sizeof(hd));
    if (ngtcp2_pkt_decode_hd_long(&hd, work, total) <= 0) exit(1);
    size_t pn_off = 18;
    if (ngtcp2_crypto_hp_mask(mask, &cs.hp, &cs.hp_ctx, work + pn_off + 4) != 0)
      exit(1);
    work[0] ^= (uint8_t)(mask[0] & 0x0f);
    for (size_t k = 0; k < 4; k++) work[pn_off + k] ^= mask[1 + k];
    uint64_t trunc = 0;
    for (size_t k = 0; k < 4; k++) trunc = (trunc << 8) | work[pn_off + k];
    size_t aadlen = pn_off + 4;
    size_t ctlen = total - aadlen;
    make_nonce(nonce, cs.iv, trunc);
    if (ngtcp2_crypto_decrypt(out, &cs.aead, &cs.dec_ctx, work + aadlen, ctlen,
                              nonce, 12, work, aadlen) != 0)
      exit(1);
  }
  ns = now_ns() - ns;
  report("initial_handshake", ns, (uint64_t)iters);
  cset_free(&cs);
}

static void bench_hkdf_expand_label(void) {
  ngtcp2_crypto_md md;
  ngtcp2_crypto_md_sha256(&md);
  uint8_t secret[32], out[32];
  memset(secret, 0x42, sizeof(secret));
  const uint8_t label[] = "quic key";
  const int iters = 20000, warm = 2000;
  uint64_t ns = 0;
  for (int i = 0; i < iters + warm; i++) {
    if (i == warm) ns = now_ns();
    if (ngtcp2_crypto_hkdf_expand_label(out, sizeof(out), &md, secret,
                                        sizeof(secret), label,
                                        sizeof(label) - 1) != 0)
      exit(1);
  }
  ns = now_ns() - ns;
  report("hkdf_expand_label", ns, (uint64_t)iters);
  (void)out;
}

static size_t build_mixed_frames(uint8_t *buf) {
  uint8_t data[40];
  for (size_t i = 0; i < sizeof(data); i++) data[i] = (uint8_t)(i + 1);
  uint8_t *p = buf;
  for (int i = 0; i < 10; i++) {
    size_t len = (size_t)(4 + (i % 4) * 8);
    p += build_stream_frame(p, (uint64_t)i * 4, (uint64_t)i * 64, data, len);
  }
  *p++ = 0x01; /* PING */
  *p++ = 0x10; p = put_varint(p, 1000000); /* MAX_DATA */
  *p++ = 0x11; p = put_varint(p, 0); p = put_varint(p, 4096);
  p += build_ack_frame(p, 1000, 5, 10, 2);
  return (size_t)(p - buf);
}

static void bench_frame_parse_stream(void) {
  uint8_t fbuf[512];
  size_t fbuf_len = build_mixed_frames(fbuf);
  const int iters = 12000, warm = 1200;
  uint64_t ns = 0;
  uint64_t frames = 0;
  uint64_t total_frames = 0;
  for (int i = 0; i < iters + warm; i++) {
    if (i == warm) ns = now_ns();
    size_t off = 0;
    frames = 0;
    while (off < fbuf_len) {
      ngtcp2_frame_decoder frd;
      ngtcp2_frame fr;
      memset(&frd, 0, sizeof(frd));
      memset(&fr, 0, sizeof(fr));
      ngtcp2_ssize n = ngtcp2_frame_decoder_decode(&frd, &fr, fbuf + off,
                                                   fbuf_len - off);
      if (n <= 0) exit(1);
      off += (size_t)n;
      frames++;
    }
  }
  (void)total_frames;
  ns = now_ns() - ns;
  report("frame_parse_stream", ns, (uint64_t)iters * frames);
}

static void bench_stream_reassembly(void) {
  const size_t total = 1 << 20;
  const size_t chunk = 16384;
  uint8_t *src = malloc(total);
  if (!src) exit(1);
  for (size_t i = 0; i < total; i++) src[i] = (uint8_t)(i * 13 + 7);
  const int iters = 24, warm = 3;
  uint64_t ns = 0;
  for (int it = 0; it < iters + warm; it++) {
    if (it == warm) ns = now_ns();
    ngtcp2_rob rob;
    if (ngtcp2_rob_init(&rob, chunk, ngtcp2_mem_default()) != 0) exit(1);
    size_t sum = 0;
    for (size_t off = total; off > 0; off -= chunk) {
      size_t base = off - chunk;
      ngtcp2_ssize n = ngtcp2_rob_push(&rob, base, src + base, chunk);
      if (n != (ngtcp2_ssize)chunk) exit(1);
      sum += (size_t)n;
    }
    if (sum != total) exit(1);
    if (ngtcp2_rob_first_gap_offset(&rob) != total) exit(1);
    ngtcp2_rob_free(&rob);
  }
  ns = now_ns() - ns;
  report("stream_reassembly", ns, (uint64_t)iters * total);
  free(src);
}

static void bench_ack_process(void) {
  uint8_t abuf[256];
  size_t alen = build_ack_frame(abuf, 100000, 5, 4, 32);
  const int iters = 20000, warm = 2000;
  uint64_t ns = 0;
  for (int it = 0; it < iters + warm; it++) {
    if (it == warm) ns = now_ns();
    ngtcp2_frame_decoder frd;
    ngtcp2_frame fr;
    memset(&frd, 0, sizeof(frd));
    memset(&fr, 0, sizeof(fr));
    if (ngtcp2_frame_decoder_decode(&frd, &fr, abuf, alen) <= 0) exit(1);
    ngtcp2_gaptr g;
    ngtcp2_gaptr_init(&g, ngtcp2_mem_default());
    uint64_t largest = (uint64_t)fr.ack.largest_ack;
    uint64_t first = fr.ack.first_ack_range;
    uint64_t hi = largest;
    uint64_t prevlo = largest - first;
    if (ngtcp2_gaptr_push(&g, prevlo, hi - prevlo + 1) != 0) exit(1);
    for (size_t i = 0; i < fr.ack.rangecnt; i++) {
      uint64_t gap = fr.ack.ranges[i].gap;
      uint64_t rlen = fr.ack.ranges[i].len;
      uint64_t nhi = prevlo - gap - 2;
      uint64_t nlo = nhi - rlen;
      if (ngtcp2_gaptr_push(&g, nlo, nhi - nlo + 1) != 0) exit(1);
      prevlo = nlo;
    }
    ngtcp2_gaptr_free(&g);
  }
  ns = now_ns() - ns;
  report("ack_process", ns, (uint64_t)iters);
}

/* ---- established-session throughput ---- */

typedef struct endpoint {
  ngtcp2_crypto_conn_ref conn_ref;
  ngtcp2_conn *conn;
  ngtcp2_crypto_ossl_ctx *ossl;
  SSL_CTX *ctx;
  SSL *ssl;
  int is_server;
  ngtcp2_cid scid;
  uint8_t rx[16384];
  size_t rxlen;
} endpoint;

static ngtcp2_conn *ep_get_conn(ngtcp2_crypto_conn_ref *ref) {
  endpoint *e = (endpoint *)ref->user_data;
  return e ? e->conn : NULL;
}

static void rand_cb(uint8_t *dest, size_t destlen,
                    const ngtcp2_rand_ctx *rand_ctx) {
  (void)rand_ctx;
  if (RAND_bytes(dest, (int)destlen) != 1) memset(dest, 0, destlen);
}

static int get_new_connection_id_cb(ngtcp2_conn *conn, ngtcp2_cid *cid,
                                    ngtcp2_stateless_reset_token *token,
                                    size_t cidlen, void *user_data) {
  static const uint8_t secret[] = "anquic-bench-reset";
  (void)conn;
  (void)user_data;
  if (RAND_bytes(cid->data, (int)cidlen) != 1)
    return NGTCP2_ERR_CALLBACK_FAILURE;
  cid->datalen = cidlen;
  if (ngtcp2_crypto_generate_stateless_reset_token(
        token->data, secret, sizeof(secret) - 1, cid) != 0)
    return NGTCP2_ERR_CALLBACK_FAILURE;
  return 0;
}

static int recv_stream_data_cb(ngtcp2_conn *conn, uint32_t flags,
                               int64_t stream_id, uint64_t offset,
                               const uint8_t *data, size_t datalen,
                               void *user_data, void *stream_user_data) {
  endpoint *e = (endpoint *)user_data;
  (void)flags;
  (void)stream_user_data;
  if (offset + datalen <= sizeof(e->rx)) {
    if (offset + datalen > e->rxlen) e->rxlen = (size_t)(offset + datalen);
  }
  ngtcp2_conn_extend_max_stream_offset(conn, stream_id, datalen);
  ngtcp2_conn_extend_max_offset(conn, datalen);
  return 0;
}

static int alpn_select_cb(SSL *ssl, const unsigned char **out,
                          unsigned char *outlen, const unsigned char *in,
                          unsigned int inlen, void *arg) {
  (void)ssl;
  (void)arg;
  for (unsigned int i = 0; i < inlen;) {
    unsigned char l = in[i];
    if (i + 1 + l > inlen) break;
    if (l == 2 && in[i + 1] == 'h' && in[i + 2] == '3') {
      *out = in + i + 1;
      *outlen = l;
      return SSL_TLSEXT_ERR_OK;
    }
    i += 1 + (unsigned int)l;
  }
  return SSL_TLSEXT_ERR_NOACK;
}

static char g_client_secret_hex[128];

static void keylog_cb(const SSL *ssl, const char *line) {
  (void)ssl;
  if (strncmp(line, "CLIENT_TRAFFIC_SECRET_0 ", 24) != 0) return;
  line += 24;
  const char *sp = strchr(line, ' ');
  if (!sp) return;
  const char *p = sp + 1;
  size_t n = strcspn(p, "\r\n");
  if (n >= sizeof(g_client_secret_hex)) n = sizeof(g_client_secret_hex) - 1;
  memcpy(g_client_secret_hex, p, n);
  g_client_secret_hex[n] = '\0';
}

static void fill_params(ngtcp2_transport_params *p) {
  ngtcp2_transport_params_default(p);
  p->initial_max_stream_data_bidi_local = 4194304;
  p->initial_max_stream_data_bidi_remote = 4194304;
  p->initial_max_stream_data_uni = 1048576;
  p->initial_max_data = 16777216;
  p->initial_max_streams_bidi = 256;
  p->initial_max_streams_uni = 16;
  p->max_idle_timeout = 30 * NGTCP2_SECONDS;
  p->active_connection_id_limit = 2;
}

static struct sockaddr_in g_client_addr, g_server_addr;

static void init_addrs(void) {
  memset(&g_client_addr, 0, sizeof(g_client_addr));
  memset(&g_server_addr, 0, sizeof(g_server_addr));
  g_client_addr.sin_family = AF_INET;
  g_client_addr.sin_port = htons(11111);
  g_client_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  g_server_addr.sin_family = AF_INET;
  g_server_addr.sin_port = htons(443);
  g_server_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
}

static ngtcp2_path make_path(int server) {
  ngtcp2_path p;
  if (server) {
    p.local.addr = (struct sockaddr *)&g_server_addr;
    p.local.addrlen = sizeof(g_server_addr);
    p.remote.addr = (struct sockaddr *)&g_client_addr;
    p.remote.addrlen = sizeof(g_client_addr);
  } else {
    p.local.addr = (struct sockaddr *)&g_client_addr;
    p.local.addrlen = sizeof(g_client_addr);
    p.remote.addr = (struct sockaddr *)&g_server_addr;
    p.remote.addrlen = sizeof(g_server_addr);
  }
  p.user_data = NULL;
  return p;
}

static ngtcp2_callbacks make_callbacks(int server) {
  ngtcp2_callbacks cb;
  memset(&cb, 0, sizeof(cb));
  if (server)
    cb.recv_client_initial = ngtcp2_crypto_recv_client_initial_cb;
  else
    cb.client_initial = ngtcp2_crypto_client_initial_cb;
  cb.recv_crypto_data = ngtcp2_crypto_recv_crypto_data_cb;
  cb.encrypt = ngtcp2_crypto_encrypt_cb;
  cb.decrypt = ngtcp2_crypto_decrypt_cb;
  cb.hp_mask = ngtcp2_crypto_hp_mask_cb;
  cb.recv_stream_data = recv_stream_data_cb;
  if (!server) cb.recv_retry = ngtcp2_crypto_recv_retry_cb;
  cb.rand = rand_cb;
  cb.update_key = ngtcp2_crypto_update_key_cb;
  cb.delete_crypto_aead_ctx = ngtcp2_crypto_delete_crypto_aead_ctx_cb;
  cb.delete_crypto_cipher_ctx = ngtcp2_crypto_delete_crypto_cipher_ctx_cb;
  cb.version_negotiation = ngtcp2_crypto_version_negotiation_cb;
  cb.get_new_connection_id2 = get_new_connection_id_cb;
  cb.get_path_challenge_data2 = ngtcp2_crypto_get_path_challenge_data2_cb;
  return cb;
}

static int client_setup(endpoint *e, uint64_t ts) {
  ngtcp2_callbacks cb = make_callbacks(0);
  ngtcp2_settings settings;
  ngtcp2_transport_params params;
  ngtcp2_cid dcid, scid;
  ngtcp2_path path = make_path(0);
  memset(e, 0, sizeof(*e));
  e->conn_ref.get_conn = ep_get_conn;
  e->conn_ref.user_data = e;
  e->ctx = SSL_CTX_new(TLS_client_method());
  if (!e->ctx) return -1;
  SSL_CTX_set_verify(e->ctx, SSL_VERIFY_NONE, NULL);
  SSL_CTX_set_ciphersuites(e->ctx, "TLS_AES_128_GCM_SHA256");
  SSL_CTX_set_keylog_callback(e->ctx, keylog_cb);
  e->ssl = SSL_new(e->ctx);
  if (!e->ssl) return -1;
  if (ngtcp2_crypto_ossl_ctx_new(&e->ossl, NULL) != 0) return -1;
  ngtcp2_crypto_ossl_ctx_set_ssl(e->ossl, e->ssl);
  SSL_set_app_data(e->ssl, &e->conn_ref);
  if (ngtcp2_crypto_ossl_configure_client_session(e->ssl) != 0) return -1;
  SSL_set_connect_state(e->ssl);
  {
    static const unsigned char alpn[] = {2, 'h', '3'};
    SSL_set_alpn_protos(e->ssl, alpn, sizeof(alpn));
    SSL_set_tlsext_host_name(e->ssl, "localhost");
  }
  if (RAND_bytes(dcid.data, 8) != 1) return -1;
  dcid.datalen = 8;
  if (RAND_bytes(scid.data, 8) != 1) return -1;
  scid.datalen = 8;
  ngtcp2_settings_default(&settings);
  settings.initial_ts = ts;
  fill_params(&params);
  if (ngtcp2_conn_client_new(&e->conn, &dcid, &scid, &path,
                             NGTCP2_PROTO_VER_V1, &cb, &settings, &params,
                             NULL, e) != 0)
    return -1;
  ngtcp2_conn_set_tls_native_handle(e->conn, e->ossl);
  return 0;
}

static int server_setup(endpoint *e, const ngtcp2_cid *client_dcid,
                        const ngtcp2_cid *client_scid, uint64_t ts) {
  ngtcp2_callbacks cb = make_callbacks(1);
  ngtcp2_settings settings;
  ngtcp2_transport_params params;
  ngtcp2_cid scid;
  ngtcp2_path path = make_path(1);
  memset(e, 0, sizeof(*e));
  e->conn_ref.get_conn = ep_get_conn;
  e->conn_ref.user_data = e;
  e->is_server = 1;
  e->ctx = SSL_CTX_new(TLS_server_method());
  if (!e->ctx) return -1;
  SSL_CTX_set_ciphersuites(e->ctx, "TLS_AES_128_GCM_SHA256");
  if (SSL_CTX_use_certificate_chain_file(e->ctx, "tests/certs/server.crt") != 1)
    return -1;
  if (SSL_CTX_use_PrivateKey_file(e->ctx, "tests/certs/server.key",
                                  SSL_FILETYPE_PEM) != 1)
    return -1;
  SSL_CTX_set_alpn_select_cb(e->ctx, alpn_select_cb, NULL);
  SSL_CTX_set_verify(e->ctx, SSL_VERIFY_NONE, NULL);
  e->ssl = SSL_new(e->ctx);
  if (!e->ssl) return -1;
  if (ngtcp2_crypto_ossl_ctx_new(&e->ossl, NULL) != 0) return -1;
  ngtcp2_crypto_ossl_ctx_set_ssl(e->ossl, e->ssl);
  SSL_set_app_data(e->ssl, &e->conn_ref);
  if (ngtcp2_crypto_ossl_configure_server_session(e->ssl) != 0) return -1;
  SSL_set_accept_state(e->ssl);
  if (RAND_bytes(scid.data, 8) != 1) return -1;
  scid.datalen = 8;
  e->scid = scid;
  ngtcp2_settings_default(&settings);
  settings.initial_ts = ts;
  fill_params(&params);
  params.original_dcid = *client_dcid;
  params.original_dcid_present = 1;
  if (ngtcp2_conn_server_new(&e->conn, client_scid, &scid, &path,
                             NGTCP2_PROTO_VER_V1, &cb, &settings, &params,
                             NULL, e) != 0)
    return -1;
  ngtcp2_conn_set_tls_native_handle(e->conn, e->ossl);
  return 0;
}

static void ep_free(endpoint *e) {
  if (e->conn) ngtcp2_conn_del(e->conn);
  if (e->ssl) {
    SSL_set_app_data(e->ssl, NULL);
    SSL_free(e->ssl);
  }
  if (e->ossl) ngtcp2_crypto_ossl_ctx_del(e->ossl);
  if (e->ctx) SSL_CTX_free(e->ctx);
}

static int pump_one(endpoint *from, endpoint *to, uint64_t ts) {
  uint8_t buf[1500];
  for (;;) {
    ngtcp2_path p = make_path(from->is_server);
    ngtcp2_pkt_info pi;
    memset(&pi, 0, sizeof(pi));
    ngtcp2_ssize n = ngtcp2_conn_write_pkt(from->conn, &p, &pi, buf,
                                           sizeof(buf), ts);
    if (n < 0) return -1;
    if (n == 0) break;
    ngtcp2_path tp = make_path(to->is_server);
    int rv = ngtcp2_conn_read_pkt(to->conn, &tp, &pi, buf, (size_t)n, ts);
    if (rv != 0 && rv != NGTCP2_ERR_DISCARD_PKT) return -1;
  }
  return 0;
}

static int hex_decode(const char *hex, uint8_t *out, size_t cap,
                      size_t *plen) {
  size_t n = strlen(hex), j = 0;
  if (n & 1) return -1;
  for (size_t i = 0; i + 1 < n && j < cap; i += 2) {
    int a, b;
    int ca = hex[i], cb = hex[i + 1];
    a = (ca >= '0' && ca <= '9') ? ca - '0'
        : (ca >= 'a' && ca <= 'f') ? ca - 'a' + 10 : ca - 'A' + 10;
    b = (cb >= '0' && cb <= '9') ? cb - '0'
        : (cb >= 'a' && cb <= 'f') ? cb - 'a' + 10 : cb - 'A' + 10;
    out[j++] = (uint8_t)((a << 4) | b);
  }
  *plen = j;
  return 0;
}

static void bench_session_throughput(void) {
  endpoint client, server;
  uint8_t buf[1500];
  uint64_t ts = 1000000;
  int rv;
  init_addrs();
  g_client_secret_hex[0] = '\0';
  if (ngtcp2_crypto_ossl_init() != 0) exit(1);
  if (client_setup(&client, ts) != 0) exit(1);
  ngtcp2_path cp = make_path(0);
  ngtcp2_pkt_info pi;
  memset(&pi, 0, sizeof(pi));
  ngtcp2_ssize n = ngtcp2_conn_write_pkt(client.conn, &cp, &pi, buf,
                                         sizeof(buf), ts);
  if (n <= 0) exit(1);
  ngtcp2_pkt_hd hd;
  memset(&hd, 0, sizeof(hd));
  if (ngtcp2_pkt_decode_hd_long(&hd, buf, (size_t)n) <= 0) exit(1);
  if (server_setup(&server, &hd.dcid, &hd.scid, ts) != 0) exit(1);
  {
    ngtcp2_path sp = make_path(1);
    rv = ngtcp2_conn_read_pkt(server.conn, &sp, &pi, buf, (size_t)n, ts);
    if (rv != 0) exit(1);
  }
  for (int i = 0; i < 60; i++) {
    if (pump_one(&client, &server, ts) != 0) exit(1);
    if (pump_one(&server, &client, ts) != 0) exit(1);
    if (ngtcp2_conn_get_handshake_completed(client.conn) &&
        ngtcp2_conn_get_handshake_completed(server.conn))
      break;
    ts += 1000000;
  }
  if (!ngtcp2_conn_get_handshake_completed(client.conn) ||
      !ngtcp2_conn_get_handshake_completed(server.conn))
    exit(1);
  if (g_client_secret_hex[0] == '\0') exit(1);
  uint8_t secret[64];
  size_t seclen = 0;
  if (hex_decode(g_client_secret_hex, secret, sizeof(secret), &seclen) != 0)
    exit(1);
  cset cs;
  if (cset_init_from_secret(&cs, secret, seclen) != 0) exit(1);
  if (cs.iv[0] == 0 && cs.iv[1] == 0) { /* silence unused warnings */ }

  uint8_t data[1120];
  for (size_t i = 0; i < sizeof(data); i++) data[i] = (uint8_t)(i * 5 + 1);
  uint8_t stream_frame[1200];
  size_t flen = build_stream_frame(stream_frame, 0, 0, data, sizeof(data));
  uint8_t dcid[8];
  memcpy(dcid, server.scid.data, 8);
  size_t aadlen = 1 + 8 + 4;
  size_t total = aadlen + flen + 16;
  const int iters = 6000, warm = 600;
  uint8_t pkt[1500], out[1500], nonce[12], mask[16];
  uint64_t ns = 0;
  for (int i = 0; i < iters + warm; i++) {
    if (i == warm) ns = now_ns();
    uint64_t pn = (uint64_t)i;
    pkt[0] = 0x43;
    memcpy(pkt + 1, dcid, 8);
    pkt[9] = (uint8_t)(pn >> 24);
    pkt[10] = (uint8_t)(pn >> 16);
    pkt[11] = (uint8_t)(pn >> 8);
    pkt[12] = (uint8_t)pn;
    memcpy(pkt + aadlen, stream_frame, flen);
    make_nonce(nonce, cs.iv, pn);
    if (ngtcp2_crypto_encrypt(pkt + aadlen, &cs.aead, &cs.enc_ctx,
                              pkt + aadlen, flen, nonce, 12, pkt,
                              aadlen) != 0)
      exit(1);
    if (ngtcp2_crypto_hp_mask(mask, &cs.hp, &cs.hp_ctx, pkt + 9 + 4) != 0)
      exit(1);
    pkt[0] ^= (uint8_t)(mask[0] & 0x1f);
    for (int k = 0; k < 4; k++) pkt[9 + k] ^= mask[1 + k];
    /* Decrypt the produced packet in place after unmasking the header. */
    if (ngtcp2_crypto_hp_mask(mask, &cs.hp, &cs.hp_ctx, pkt + 9 + 4) != 0)
      exit(1);
    pkt[0] ^= (uint8_t)(mask[0] & 0x1f);
    for (int k = 0; k < 4; k++) pkt[9 + k] ^= mask[1 + k];
    make_nonce(nonce, cs.iv, pn);
    if (ngtcp2_crypto_decrypt(pkt + aadlen, &cs.aead, &cs.dec_ctx,
                              pkt + aadlen, flen + 16, nonce, 12, pkt,
                              aadlen) != 0)
      exit(1);
  }
  ns = now_ns() - ns;
  report("session_throughput", ns, (uint64_t)iters * (uint64_t)flen);
  cset_free(&cs);
  ep_free(&client);
  ep_free(&server);
  ngtcp2_crypto_ossl_free();
}

int main(int argc, char **argv) {
  (void)argc;
  (void)argv;
  bench_pkt_parse_1rtt();
  bench_pkt_build_1rtt();
  bench_frame_parse_stream();
  bench_initial_handshake();
  bench_hkdf_expand_label();
  bench_stream_reassembly();
  bench_ack_process();
  bench_session_throughput();
  return 0;
}
