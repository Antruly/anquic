/*
 * anquic FFI bridge.
 *
 * AnLang's FFI surface has no raw pointer dereference or allocation
 * primitives.  This file provides the minimal ABI bridge needed to:
 *   1. read/write fields in AnLang `bytes` heap buffers from C/OpenSSL;
 *   2. convert between raw pointers and i64 handles;
 *   3. allocate OSSL_DISPATCH tables and marshal OpenSSL QUIC TLS
 *      callbacks (RFC 9001 / OpenSSL 3.5 SSL_set_quic_tls_cbs) into an
 *      event queue that AnLang consumes after each SSL_do_handshake call.
 *
 * It contains no QUIC protocol, framing, key schedule or TLS policy logic.
 * All of that lives in the AnLang sources under src/.
 */

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <openssl/ssl.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/core_names.h>
#include <openssl/tls1.h>

/* Layout of AnLang's `bytes` handle header (emitted by the compiler). */
typedef struct AnqBytesHdr {
  uint8_t *data;
  int64_t len;
  int64_t cap;
} AnqBytesHdr;

static AnqBytesHdr *anquic_hdr(int64_t handle) {
  if (handle <= 0) return NULL;
  return (AnqBytesHdr *)(uintptr_t)handle;
}

int64_t anquic_buf_data(int64_t handle) {
  AnqBytesHdr *h = anquic_hdr(handle);
  return h ? (int64_t)(uintptr_t)h->data : 0;
}

int64_t anquic_buf_ptr(int64_t handle, int64_t off) {
  AnqBytesHdr *h = anquic_hdr(handle);
  if (!h || off < 0 || off > h->cap) return 0;
  return (int64_t)(uintptr_t)(h->data + off);
}

int64_t anquic_buf_len(int64_t handle) {
  AnqBytesHdr *h = anquic_hdr(handle);
  return h ? h->len : 0;
}

int64_t anquic_buf_cap(int64_t handle) {
  AnqBytesHdr *h = anquic_hdr(handle);
  return h ? h->cap : 0;
}

int32_t anquic_buf_set_len(int64_t handle, int64_t len) {
  AnqBytesHdr *h = anquic_hdr(handle);
  if (!h || len < 0 || len > h->cap) return 0;
  h->len = len;
  return 1;
}

int32_t anquic_buf_zero(int64_t handle, int64_t off, int64_t len) {
  AnqBytesHdr *h = anquic_hdr(handle);
  if (!h || off < 0 || len < 0 || off > h->cap - len) return 0;
  memset(h->data + off, 0, (size_t)len);
  return 1;
}

int32_t anquic_buf_write(int64_t handle, int64_t off, const void *src,
                         int64_t len) {
  AnqBytesHdr *h = anquic_hdr(handle);
  if (!h || !src || off < 0 || len < 0 || off > h->cap - len) return 0;
  memcpy(h->data + off, src, (size_t)len);
  return 1;
}

int32_t anquic_buf_read(int64_t handle, int64_t off, void *dst, int64_t len) {
  AnqBytesHdr *h = anquic_hdr(handle);
  if (!h || !dst || off < 0 || len < 0 || off > h->len - len) return 0;
  memcpy(dst, h->data + off, (size_t)len);
  return 1;
}

int32_t anquic_buf_copy(int64_t dst, int64_t doff, int64_t src, int64_t soff,
                        int64_t len) {
  AnqBytesHdr *d = anquic_hdr(dst);
  AnqBytesHdr *s = anquic_hdr(src);
  if (!d || !s || doff < 0 || soff < 0 || len < 0) return 0;
  if (doff > d->cap - len || soff > s->len - len) return 0;
  memmove(d->data + doff, s->data + soff, (size_t)len);
  return 1;
}

int32_t anquic_buf_get_u8(int64_t handle, int64_t off) {
  AnqBytesHdr *h = anquic_hdr(handle);
  if (!h || off < 0 || off >= h->len) return 0;
  return (int32_t)h->data[off];
}

int32_t anquic_buf_set_u8(int64_t handle, int64_t off, int32_t v) {
  AnqBytesHdr *h = anquic_hdr(handle);
  if (!h || off < 0 || off >= h->cap) return 0;
  h->data[off] = (uint8_t)v;
  return 1;
}

int32_t anquic_buf_get_u32(int64_t handle, int64_t off) {
  AnqBytesHdr *h = anquic_hdr(handle);
  if (!h || off < 0 || off > h->len - 4) return 0;
  uint32_t v;
  memcpy(&v, h->data + off, 4);
  return (int32_t)v;
}

int32_t anquic_buf_set_u32(int64_t handle, int64_t off, int32_t val) {
  AnqBytesHdr *h = anquic_hdr(handle);
  if (!h || off < 0 || off > h->cap - 4) return 0;
  uint32_t v = (uint32_t)val;
  memcpy(h->data + off, &v, 4);
  return 1;
}

int64_t anquic_buf_get_u64(int64_t handle, int64_t off) {
  AnqBytesHdr *h = anquic_hdr(handle);
  if (!h || off < 0 || off > h->len - 8) return 0;
  uint64_t v;
  memcpy(&v, h->data + off, 8);
  return (int64_t)v;
}

int32_t anquic_buf_set_u64(int64_t handle, int64_t off, int64_t val) {
  AnqBytesHdr *h = anquic_hdr(handle);
  if (!h || off < 0 || off > h->cap - 8) return 0;
  uint64_t v = (uint64_t)val;
  memcpy(h->data + off, &v, 8);
  return 1;
}

int64_t anquic_alloc(uint64_t n) {
  if (n == 0) n = 1;
  return (int64_t)(uintptr_t)malloc((size_t)n);
}

void anquic_free(void *p) { free(p); }

int64_t anquic_null(void) { return 0; }

int64_t anquic_ptr_to_i64(const void *p) { return (int64_t)(uintptr_t)p; }

void anquic_write_u64(void *p, uint64_t v) {
  if (p) memcpy(p, &v, 8);
}

void anquic_write_i64(void *p, int64_t v) {
  if (p) memcpy(p, &v, 8);
}

void anquic_write_u32(void *p, uint32_t v) {
  if (p) memcpy(p, &v, 4);
}

void anquic_write_ptr(void *p, const void *v) {
  if (p) memcpy(p, &v, sizeof(v));
}

uint64_t anquic_read_u64(const void *p) {
  uint64_t v = 0;
  if (p) memcpy(&v, p, 8);
  return v;
}

int64_t anquic_now_ns(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
}

/* ---- OpenSSL QUIC TLS callback bridge (OpenSSL 3.5 API) --------------- */

typedef struct AnqDispatch {
  int function_id;
  void (*function)(void);
} AnqDispatch;

static int anquic_q_send(void *ssl, const uint8_t *buf, size_t len,
                         size_t *consumed, void *arg);
static int anquic_q_recv(void *ssl, const uint8_t **buf_out, size_t *len_out,
                         void *arg);
static int anquic_q_release(void *ssl, size_t released, void *arg);
static int anquic_q_secret(void *ssl, uint32_t level, int dir,
                           const uint8_t *secret, size_t len, void *arg);
static int anquic_q_tp(void *ssl, const uint8_t *params, size_t len, void *arg);
static int anquic_q_alert(void *ssl, uint8_t code, void *arg);

#define ANQ_TLS_EV_SEND 0
#define ANQ_TLS_EV_SECRET 1
#define ANQ_TLS_EV_TPARAMS 2
#define ANQ_TLS_EV_ALERT 3

typedef struct AnqTlsEvent {
  int32_t kind;
  int32_t level;
  int32_t dir;
  int32_t code;
  uint8_t *data;
  size_t len;
} AnqTlsEvent;

typedef struct AnqTlsBridge {
  void *ctx;
  void *ssl;
  AnqDispatch dispatch[7];
  const uint8_t *rx_ptr[4];
  size_t rx_len[4];
  size_t rx_off[4];
  int32_t rx_level;
  int32_t tx_level;
  AnqTlsEvent *events;
  size_t ev_count;
  size_t ev_cap;
  uint8_t *alpn_list;
  size_t alpn_len;
  uint8_t *session;
  size_t session_len;
  int32_t early_enabled;
  uint8_t ticket_key[32];
  int32_t ticket_key_set;
} AnqTlsBridge;

/* Server-side ALPN selection is delegated to OpenSSL's
 * SSL_select_next_proto(); this callback only bridges the configured
 * server protocol list into the OpenSSL QUIC handshake.  A client offer with
 * no overlap is rejected with a fatal no_application_protocol alert. */
static int anquic_alpn_select_cb(SSL *ssl, const unsigned char **out,
                                 unsigned char *outlen,
                                 const unsigned char *in, unsigned int inlen,
                                 void *arg) {
  (void)ssl;
  AnqTlsBridge *b = (AnqTlsBridge *)arg;
  if (!b || !b->alpn_list || b->alpn_len == 0) {
    return SSL_TLSEXT_ERR_ALERT_FATAL;
  }
  unsigned char *sel = NULL;
  unsigned char sel_len = 0;
  int r = SSL_select_next_proto(&sel, &sel_len, b->alpn_list,
                                 (unsigned int)b->alpn_len, in, inlen);
  if (r != OPENSSL_NPN_NEGOTIATED || sel == NULL || sel_len == 0) {
    return SSL_TLSEXT_ERR_ALERT_FATAL;
  }
  *out = sel;
  *outlen = sel_len;
  return SSL_TLSEXT_ERR_OK;
}

/* A configured server requires the client to offer ALPN at all; OpenSSL's
 * alpn_select callback is not invoked when the ClientHello lacks the
 * extension, so reject that case here with no_application_protocol. */
static int anquic_client_hello_cb(SSL *ssl, int *al, void *arg) {
  AnqTlsBridge *b = (AnqTlsBridge *)arg;
  if (!b || b->alpn_len == 0) return SSL_CLIENT_HELLO_SUCCESS;
  const unsigned char *ext = NULL;
  size_t extlen = 0;
  if (SSL_client_hello_get0_ext(
          ssl, TLSEXT_TYPE_application_layer_protocol_negotiation,
          &ext, &extlen) != 1 ||
      !ext || extlen < 2) {
    if (al) *al = SSL_AD_NO_APPLICATION_PROTOCOL;
    return SSL_CLIENT_HELLO_ERROR;
  }
  return SSL_CLIENT_HELLO_SUCCESS;
}

static int anquic_ev_push(AnqTlsBridge *b, int32_t kind, int32_t level,
                          int32_t dir, int32_t code, const void *data,
                          size_t len) {
  if (!b) return 0;
  if (b->ev_count == b->ev_cap) {
    size_t nc = b->ev_cap ? b->ev_cap * 2 : 16;
    AnqTlsEvent *ne = (AnqTlsEvent *)realloc(b->events, nc * sizeof(*ne));
    if (!ne) return 0;
    b->events = ne;
    b->ev_cap = nc;
  }
  uint8_t *copy = NULL;
  if (len) {
    copy = (uint8_t *)malloc(len ? len : 1);
    if (!copy) return 0;
    if (data) memcpy(copy, data, len);
    else memset(copy, 0, len);
  }
  AnqTlsEvent *e = &b->events[b->ev_count++];
  e->kind = kind;
  e->level = level;
  e->dir = dir;
  e->code = code;
  e->data = copy;
  e->len = len;
  return 1;
}

int64_t anquic_tls_new(void) {
  AnqTlsBridge *b = (AnqTlsBridge *)calloc(1, sizeof(*b));
  if (!b) return 0;
  static const int ids[6] = {
    2001, 2002, 2003, 2004, 2005, 2006
  };
  void (*const fns[6])(void) = {
    (void (*)(void))anquic_q_send,
    (void (*)(void))anquic_q_recv,
    (void (*)(void))anquic_q_release,
    (void (*)(void))anquic_q_secret,
    (void (*)(void))anquic_q_tp,
    (void (*)(void))anquic_q_alert
  };
  for (int i = 0; i < 6; ++i) {
    b->dispatch[i].function_id = ids[i];
    b->dispatch[i].function = fns[i];
  }
  b->dispatch[6].function_id = 0;
  b->dispatch[6].function = NULL;
  return (int64_t)(uintptr_t)b;
}

void anquic_tls_free(void *vp) {
  AnqTlsBridge *b = (AnqTlsBridge *)vp;
  if (!b) return;
  for (size_t i = 0; i < b->ev_count; ++i) free(b->events[i].data);
  free(b->events);
  free(b->alpn_list);
  free(b->session);
  free(b);
}

int32_t anquic_tls_set_alpn_list(void *vp, void *ctx, const uint8_t *protos,
                                 int64_t len) {
  AnqTlsBridge *b = (AnqTlsBridge *)vp;
  if (!b || !ctx || !protos || len <= 0 || len > 65535) return 0;
  uint8_t *copy = (uint8_t *)malloc((size_t)len);
  if (!copy) return 0;
  memcpy(copy, protos, (size_t)len);
  free(b->alpn_list);
  b->alpn_list = copy;
  b->alpn_len = (size_t)len;
  SSL_CTX_set_alpn_select_cb((SSL_CTX *)ctx, anquic_alpn_select_cb, b);
  SSL_CTX_set_client_hello_cb((SSL_CTX *)ctx, anquic_client_hello_cb, b);
  return 1;
}

int64_t anquic_tls_alpn_len(const void *vp) {
  const AnqTlsBridge *b = (const AnqTlsBridge *)vp;
  if (!b || !b->ssl) return 0;
  const unsigned char *p = NULL;
  unsigned int len = 0;
  SSL_get0_alpn_selected((const SSL *)b->ssl, &p, &len);
  if (!p || len == 0) return 0;
  return (int64_t)len;
}

int64_t anquic_tls_alpn_copy(void *vp, uint8_t *dst, int64_t cap) {
  AnqTlsBridge *b = (AnqTlsBridge *)vp;
  if (!b || !b->ssl) return 0;
  const unsigned char *p = NULL;
  unsigned int len = 0;
  SSL_get0_alpn_selected((SSL *)b->ssl, &p, &len);
  if (!p || len == 0) return 0;
  if (!dst || cap < 0 || (uint64_t)cap < (uint64_t)len) return -1;
  memcpy(dst, p, len);
  return (int64_t)len;
}

void anquic_tls_set_ctx(void *vp, void *ctx) {
  AnqTlsBridge *b = (AnqTlsBridge *)vp;
  if (b) b->ctx = ctx;
}

int64_t anquic_tls_get_ctx(void *vp) {
  AnqTlsBridge *b = (AnqTlsBridge *)vp;
  return b ? (int64_t)(uintptr_t)b->ctx : 0;
}

void anquic_tls_set_ssl(void *vp, void *ssl) {
  AnqTlsBridge *b = (AnqTlsBridge *)vp;
  if (b) b->ssl = ssl;
}

int64_t anquic_tls_get_ssl(void *vp) {
  AnqTlsBridge *b = (AnqTlsBridge *)vp;
  return b ? (int64_t)(uintptr_t)b->ssl : 0;
}

int64_t anquic_tls_dispatch_ptr(void *vp) {
  AnqTlsBridge *b = (AnqTlsBridge *)vp;
  return b ? (int64_t)(uintptr_t)&b->dispatch[0] : 0;
}

/* ---- TLS session tickets / early data (RFC 8446, RFC 9001 4.6) ---- */

static void anquic_bridge_set_session(AnqTlsBridge *b, const uint8_t *data,
                                      size_t len) {
  uint8_t *copy = NULL;
  if (len) {
    copy = (uint8_t *)malloc(len);
    if (!copy) return;
    memcpy(copy, data, len);
  }
  free(b->session);
  b->session = copy;
  b->session_len = len;
}

static int anquic_new_session_cb(SSL *ssl, SSL_SESSION *sess) {
  AnqTlsBridge *b = (AnqTlsBridge *)SSL_get_app_data(ssl);
  if (!b || !sess) return 0;
  int len = i2d_SSL_SESSION(sess, NULL);
  if (len <= 0) return 0;
  unsigned char *buf = (unsigned char *)malloc((size_t)len);
  if (!buf) return 0;
  unsigned char *p = buf;
  if (i2d_SSL_SESSION(sess, &p) != len) {
    free(buf);
    return 0;
  }
  anquic_bridge_set_session(b, buf, (size_t)len);
  free(buf);
  return 0;
}

static uint8_t anquic_default_ticket_name[16];
static uint8_t anquic_default_ticket_key[32];
static int anquic_default_ticket_init = 0;

static void anquic_ensure_default_ticket_key(void) {
  if (anquic_default_ticket_init) return;
  if (RAND_bytes(anquic_default_ticket_key, 32) != 1 ||
      RAND_bytes(anquic_default_ticket_name, 16) != 1) {
    memset(anquic_default_ticket_key, 0x5a, 32);
    memset(anquic_default_ticket_name, 0x3c, 16);
  }
  anquic_default_ticket_init = 1;
}

static int anquic_ticket_key_cb(SSL *ssl, unsigned char *key_name,
                                unsigned char *iv, EVP_CIPHER_CTX *cctx,
                                EVP_MAC_CTX *hctx, int enc) {
  AnqTlsBridge *b = (AnqTlsBridge *)SSL_get_app_data(ssl);
  anquic_ensure_default_ticket_key();
  const uint8_t *key = anquic_default_ticket_key;
  const uint8_t *name = anquic_default_ticket_name;
  if (b && b->ticket_key_set) {
    key = b->ticket_key;
    name = b->ticket_key;
  }
  if (enc == 1) {
    memcpy(key_name, name, 16);
    if (RAND_bytes(iv, 16) != 1) return 0;
  } else {
    if (memcmp(key_name, name, 16) != 0) return 0;
  }
  if (!EVP_CipherInit_ex(cctx, EVP_aes_256_cbc(), NULL, key, iv, enc))
    return 0;
  OSSL_PARAM params[2];
  params[0] = OSSL_PARAM_construct_utf8_string("digest", "SHA256", 0);
  params[1] = OSSL_PARAM_construct_end();
  if (!EVP_MAC_init(hctx, key, 32, params)) return 0;
  return 1;
}

int32_t anquic_tls_client_session_setup(void *vp) {
  AnqTlsBridge *b = (AnqTlsBridge *)vp;
  if (!b || !b->ctx || !b->ssl) return 0;
  SSL_CTX *ctx = (SSL_CTX *)b->ctx;
  SSL *ssl = (SSL *)b->ssl;
  SSL_set_app_data(ssl, b);
  SSL_CTX_set_session_cache_mode(
      ctx, SSL_SESS_CACHE_CLIENT | SSL_SESS_CACHE_NO_INTERNAL);
  SSL_CTX_sess_set_new_cb(ctx, anquic_new_session_cb);
  return 1;
}

int32_t anquic_tls_server_ctx_setup(void *vp) {
  AnqTlsBridge *b = (AnqTlsBridge *)vp;
  if (!b || !b->ctx) return 0;
  SSL_CTX *ctx = (SSL_CTX *)b->ctx;
  SSL_CTX_set_max_early_data(ctx, UINT32_MAX);
  SSL_CTX_set_options(ctx, SSL_OP_NO_ANTI_REPLAY);
  if (!SSL_CTX_set_tlsext_ticket_key_evp_cb(ctx, anquic_ticket_key_cb))
    return 0;
  return 1;
}

int32_t anquic_tls_server_session_setup(void *vp) {
  AnqTlsBridge *b = (AnqTlsBridge *)vp;
  if (!b || !b->ctx || !b->ssl) return 0;
  SSL_CTX *ctx = (SSL_CTX *)b->ctx;
  SSL *ssl = (SSL *)b->ssl;
  SSL_set_app_data(ssl, b);
  SSL_CTX_set_max_early_data(ctx, UINT32_MAX);
  SSL_CTX_set_options(ctx, SSL_OP_NO_ANTI_REPLAY);
  if (!SSL_CTX_set_tlsext_ticket_key_evp_cb(ctx, anquic_ticket_key_cb))
    return 0;
  SSL_set_quic_tls_early_data_enabled(ssl, 1);
  return 1;
}

int32_t anquic_tls_set_ticket_key(void *vp, const uint8_t *key,
                                  int64_t len) {
  AnqTlsBridge *b = (AnqTlsBridge *)vp;
  if (!b || !key || len != 32) return 0;
  memcpy(b->ticket_key, key, 32);
  b->ticket_key_set = 1;
  return 1;
}

int32_t anquic_tls_apply_session(void *vp, const uint8_t *data, int64_t len,
                                 int32_t enable_early) {
  AnqTlsBridge *b = (AnqTlsBridge *)vp;
  if (!b || !b->ssl || !data || len <= 0) return 0;
  const unsigned char *p = data;
  SSL_SESSION *sess = d2i_SSL_SESSION(NULL, &p, (long)len);
  if (!sess) return 0;
  int ok = SSL_set_session((SSL *)b->ssl, sess);
  int early = 0;
  if (ok && enable_early && SSL_SESSION_get_max_early_data(sess) > 0) {
    early = SSL_set_quic_tls_early_data_enabled((SSL *)b->ssl, 1);
    if (early) b->early_enabled = 1;
  }
  SSL_SESSION_free(sess);
  return (ok == 1) ? 1 : 0;
}

int64_t anquic_tls_session_len(void *vp) {
  const AnqTlsBridge *b = (const AnqTlsBridge *)vp;
  return b ? (int64_t)b->session_len : 0;
}

int64_t anquic_tls_session_copy(void *vp, uint8_t *dst, int64_t cap) {
  AnqTlsBridge *b = (AnqTlsBridge *)vp;
  if (!b) return 0;
  if (!dst || cap < 0 || (uint64_t)cap < b->session_len) return -1;
  if (b->session_len && dst) memcpy(dst, b->session, b->session_len);
  return (int64_t)b->session_len;
}

int32_t anquic_tls_early_data_status(void *vp) {
  AnqTlsBridge *b = (AnqTlsBridge *)vp;
  if (!b || !b->ssl) return 0;
  return (int32_t)SSL_get_early_data_status((SSL *)b->ssl);
}







void anquic_tls_set_rx(void *vp, int32_t level, const uint8_t *data,
                       int64_t len) {
  AnqTlsBridge *b = (AnqTlsBridge *)vp;
  if (!b || level < 0 || level > 3) return;
  b->rx_ptr[level] = data;
  b->rx_len[level] = len > 0 ? (size_t)len : 0;
  b->rx_off[level] = 0;
}

int64_t anquic_tls_rx_consumed(void *vp, int32_t level) {
  AnqTlsBridge *b = (AnqTlsBridge *)vp;
  if (!b || level < 0 || level > 3) return 0;
  return (int64_t)b->rx_off[level];
}

int32_t anquic_tls_rx_level(void *vp) {
  AnqTlsBridge *b = (AnqTlsBridge *)vp;
  return b ? b->rx_level : 0;
}

int32_t anquic_cb_send(void *vp, const uint8_t *buf, int64_t len,
                       void *consumed) {
  AnqTlsBridge *b = (AnqTlsBridge *)vp;
  if (!b) return 0;
  if (!anquic_ev_push(b, ANQ_TLS_EV_SEND, b->tx_level, 0, 0, buf, len > 0 ? (size_t)len : 0))
    return 0;
  if (consumed) memcpy(consumed, &(size_t){(size_t)(len > 0 ? len : 0)}, sizeof(size_t));
  return 1;
}

int32_t anquic_cb_recv(void *vp, void *buf_out, void *len_out) {
  AnqTlsBridge *b = (AnqTlsBridge *)vp;
  if (!b) return 0;
  int lvl = b->rx_level;
  if (lvl < 0) lvl = 0;
  if (lvl > 3) lvl = 3;
  const uint8_t *p = b->rx_ptr[lvl];
  size_t rem = b->rx_len[lvl] > b->rx_off[lvl] ? b->rx_len[lvl] - b->rx_off[lvl] : 0;
  if (p && rem) p += b->rx_off[lvl];
  else p = NULL;
  if (buf_out) memcpy(buf_out, &p, sizeof(p));
  if (len_out) memcpy(len_out, &rem, sizeof(size_t));
  return 1;
}

int32_t anquic_cb_release(void *vp, int64_t released) {
  AnqTlsBridge *b = (AnqTlsBridge *)vp;
  if (!b) return 0;
  int lvl = b->rx_level;
  if (lvl < 0) lvl = 0;
  if (lvl > 3) lvl = 3;
  size_t n = released > 0 ? (size_t)released : 0;
  b->rx_off[lvl] += n;
  if (b->rx_off[lvl] > b->rx_len[lvl]) b->rx_off[lvl] = b->rx_len[lvl];
  return 1;
}

int32_t anquic_cb_secret(void *vp, uint32_t level, int32_t dir,
                         const uint8_t *secret, int64_t len) {
  AnqTlsBridge *b = (AnqTlsBridge *)vp;
  if (!b) return 0;
  /* OSSL levels: NONE=0, EARLY=1, HANDSHAKE=2, APPLICATION=3.
     anquic levels: 0 Initial, 1 Handshake, 2 1-RTT, 3 0-RTT. */
  int32_t qlvl = 0;
  if (level == 2) qlvl = 1;
  else if (level == 3) qlvl = 2;
  else if (level == 1) qlvl = 3;
  if (dir == 0) b->rx_level = qlvl;
  else if (qlvl != 3) b->tx_level = qlvl;
  return anquic_ev_push(b, ANQ_TLS_EV_SECRET, qlvl, dir, 0, secret,
                        len > 0 ? (size_t)len : 0);
}

int32_t anquic_cb_tp(void *vp, const uint8_t *params, int64_t len) {
  AnqTlsBridge *b = (AnqTlsBridge *)vp;
  if (!b) return 0;
  return anquic_ev_push(b, ANQ_TLS_EV_TPARAMS, 0, 0, 0, params,
                        len > 0 ? (size_t)len : 0);
}

int32_t anquic_cb_alert(void *vp, uint32_t code) {
  AnqTlsBridge *b = (AnqTlsBridge *)vp;
  if (!b) return 0;
  return anquic_ev_push(b, ANQ_TLS_EV_ALERT, 0, 0, (int32_t)code, NULL, 0);
}

static int anquic_q_send(void *ssl, const uint8_t *buf, size_t len,
                         size_t *consumed, void *arg) {
  (void)ssl;
  return anquic_cb_send(arg, buf, (int64_t)len, consumed);
}

static int anquic_q_recv(void *ssl, const uint8_t **buf_out, size_t *len_out,
                         void *arg) {
  (void)ssl;
  return anquic_cb_recv(arg, (void *)buf_out, (void *)len_out);
}

static int anquic_q_release(void *ssl, size_t released, void *arg) {
  (void)ssl;
  return anquic_cb_release(arg, (int64_t)released);
}

static int anquic_q_secret(void *ssl, uint32_t level, int dir,
                           const uint8_t *secret, size_t len, void *arg) {
  (void)ssl;
  return anquic_cb_secret(arg, level, dir, secret, (int64_t)len);
}

static int anquic_q_tp(void *ssl, const uint8_t *params, size_t len, void *arg) {
  (void)ssl;
  return anquic_cb_tp(arg, params, (int64_t)len);
}

static int anquic_q_alert(void *ssl, uint8_t code, void *arg) {
  (void)ssl;
  return anquic_cb_alert(arg, (uint32_t)code);
}

int64_t anquic_tls_ev_count(void *vp) {
  AnqTlsBridge *b = (AnqTlsBridge *)vp;
  return b ? (int64_t)b->ev_count : 0;
}

int64_t anquic_tls_ev_kind(void *vp, int64_t i) {
  AnqTlsBridge *b = (AnqTlsBridge *)vp;
  if (!b || i < 0 || (size_t)i >= b->ev_count) return -1;
  return b->events[i].kind;
}

int64_t anquic_tls_ev_level(void *vp, int64_t i) {
  AnqTlsBridge *b = (AnqTlsBridge *)vp;
  if (!b || i < 0 || (size_t)i >= b->ev_count) return 0;
  return b->events[i].level;
}

int64_t anquic_tls_ev_dir(void *vp, int64_t i) {
  AnqTlsBridge *b = (AnqTlsBridge *)vp;
  if (!b || i < 0 || (size_t)i >= b->ev_count) return 0;
  return b->events[i].dir;
}

int64_t anquic_tls_ev_code(void *vp, int64_t i) {
  AnqTlsBridge *b = (AnqTlsBridge *)vp;
  if (!b || i < 0 || (size_t)i >= b->ev_count) return 0;
  return b->events[i].code;
}

int64_t anquic_tls_ev_len(void *vp, int64_t i) {
  AnqTlsBridge *b = (AnqTlsBridge *)vp;
  if (!b || i < 0 || (size_t)i >= b->ev_count) return 0;
  return (int64_t)b->events[i].len;
}

int64_t anquic_tls_ev_copy(void *vp, int64_t i, uint8_t *dst, int64_t cap) {
  AnqTlsBridge *b = (AnqTlsBridge *)vp;
  if (!b || i < 0 || (size_t)i >= b->ev_count) return -1;
  AnqTlsEvent *e = &b->events[i];
  if (cap < 0 || (size_t)cap < e->len) return -1;
  if (e->len && dst) memcpy(dst, e->data, e->len);
  return (int64_t)e->len;
}

void anquic_tls_ev_clear(void *vp) {
  AnqTlsBridge *b = (AnqTlsBridge *)vp;
  if (!b) return;
  for (size_t i = 0; i < b->ev_count; ++i) {
    free(b->events[i].data);
    b->events[i].data = NULL;
    b->events[i].len = 0;
  }
  b->ev_count = 0;
}
