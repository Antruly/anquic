/* Sans-IO ngtcp2 + OpenSSL 3.5 differential oracle.
 *
 * Development/test-only.  Links against a separately built ngtcp2
 * (libngtcp2 + libngtcp2_crypto_ossl) and OpenSSL 3.5.  Nothing from
 * ngtcp2 is vendored in this repository.
 *
 * Modes:
 *   session                 in-memory client<->server handshake + stream data
 *   server_init <hex>       feed one datagram to a fresh ngtcp2 server and
 *                           report accept/reject + mapped QUIC transport error
 *   ver                     print a version marker
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <inttypes.h>
#include <arpa/inet.h>
#include <netinet/in.h>

#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>
#include <ngtcp2/ngtcp2_crypto_ossl.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/rand.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>

#include "ngtcp2_pkt.h"

typedef struct endpoint {
  ngtcp2_crypto_conn_ref conn_ref;
  ngtcp2_conn *conn;
  ngtcp2_crypto_ossl_ctx *ossl;
  SSL_CTX *ctx;
  SSL *ssl;
  int is_server;
  ngtcp2_cid scid;
  int handshake_cb;
  uint8_t rx[8192];
  size_t rxlen;
} endpoint;

static ngtcp2_conn *ep_get_conn(ngtcp2_crypto_conn_ref *ref) {
  endpoint *e = (endpoint *)ref->user_data;
  return e ? e->conn : NULL;
}

static void rand_cb(uint8_t *dest, size_t destlen,
                    const ngtcp2_rand_ctx *rand_ctx) {
  (void)rand_ctx;
  if (RAND_bytes(dest, (int)destlen) != 1) {
    memset(dest, 0, destlen);
  }
}

static int get_new_connection_id_cb(ngtcp2_conn *conn, ngtcp2_cid *cid,
                                    ngtcp2_stateless_reset_token *token,
                                    size_t cidlen, void *user_data) {
  static const uint8_t secret[] = "anquic-oracle-reset";
  (void)conn;
  (void)user_data;
  if (RAND_bytes(cid->data, (int)cidlen) != 1) {
    return NGTCP2_ERR_CALLBACK_FAILURE;
  }
  cid->datalen = cidlen;
  if (ngtcp2_crypto_generate_stateless_reset_token(
        token->data, secret, sizeof(secret) - 1, cid) != 0) {
    return NGTCP2_ERR_CALLBACK_FAILURE;
  }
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
    memcpy(e->rx + offset, data, datalen);
    if (offset + datalen > e->rxlen) {
      e->rxlen = (size_t)(offset + datalen);
    }
  }
  ngtcp2_conn_extend_max_stream_offset(conn, stream_id, datalen);
  ngtcp2_conn_extend_max_offset(conn, datalen);
  return 0;
}

static int handshake_completed_cb(ngtcp2_conn *conn, void *user_data) {
  endpoint *e = (endpoint *)user_data;
  (void)conn;
  e->handshake_cb = 1;
  return 0;
}

static int alpn_select_cb(SSL *ssl, const unsigned char **out,
                          unsigned char *outlen, const unsigned char *in,
                          unsigned int inlen, void *arg) {
  (void)ssl;
  (void)arg;
  for (unsigned int i = 0; i < inlen;) {
    unsigned char l = in[i];
    if (i + 1 + l > inlen) {
      break;
    }
    if (l == 2 && in[i + 1] == 'h' && in[i + 2] == '3') {
      *out = in + i + 1;
      *outlen = l;
      return SSL_TLSEXT_ERR_OK;
    }
    i += 1 + (unsigned int)l;
  }
  return SSL_TLSEXT_ERR_NOACK;
}

static ngtcp2_callbacks make_client_callbacks(void) {
  ngtcp2_callbacks cb;
  memset(&cb, 0, sizeof(cb));
  cb.client_initial = ngtcp2_crypto_client_initial_cb;
  cb.recv_crypto_data = ngtcp2_crypto_recv_crypto_data_cb;
  cb.handshake_completed = handshake_completed_cb;
  cb.encrypt = ngtcp2_crypto_encrypt_cb;
  cb.decrypt = ngtcp2_crypto_decrypt_cb;
  cb.hp_mask = ngtcp2_crypto_hp_mask_cb;
  cb.recv_stream_data = recv_stream_data_cb;
  cb.recv_retry = ngtcp2_crypto_recv_retry_cb;
  cb.rand = rand_cb;
  cb.update_key = ngtcp2_crypto_update_key_cb;
  cb.delete_crypto_aead_ctx = ngtcp2_crypto_delete_crypto_aead_ctx_cb;
  cb.delete_crypto_cipher_ctx = ngtcp2_crypto_delete_crypto_cipher_ctx_cb;
  cb.version_negotiation = ngtcp2_crypto_version_negotiation_cb;
  cb.get_new_connection_id2 = get_new_connection_id_cb;
  cb.get_path_challenge_data2 = ngtcp2_crypto_get_path_challenge_data2_cb;
  return cb;
}

static ngtcp2_callbacks make_server_callbacks(void) {
  ngtcp2_callbacks cb;
  memset(&cb, 0, sizeof(cb));
  cb.recv_client_initial = ngtcp2_crypto_recv_client_initial_cb;
  cb.recv_crypto_data = ngtcp2_crypto_recv_crypto_data_cb;
  cb.handshake_completed = handshake_completed_cb;
  cb.encrypt = ngtcp2_crypto_encrypt_cb;
  cb.decrypt = ngtcp2_crypto_decrypt_cb;
  cb.hp_mask = ngtcp2_crypto_hp_mask_cb;
  cb.recv_stream_data = recv_stream_data_cb;
  cb.rand = rand_cb;
  cb.update_key = ngtcp2_crypto_update_key_cb;
  cb.delete_crypto_aead_ctx = ngtcp2_crypto_delete_crypto_aead_ctx_cb;
  cb.delete_crypto_cipher_ctx = ngtcp2_crypto_delete_crypto_cipher_ctx_cb;
  cb.version_negotiation = ngtcp2_crypto_version_negotiation_cb;
  cb.get_new_connection_id2 = get_new_connection_id_cb;
  cb.get_path_challenge_data2 = ngtcp2_crypto_get_path_challenge_data2_cb;
  return cb;
}

static void fill_params(ngtcp2_transport_params *p) {
  ngtcp2_transport_params_default(p);
  /* Match the defaults in AnLang conn_new so flow-control errors compare. */
  p->initial_max_stream_data_bidi_local = 4194304;
  p->initial_max_stream_data_bidi_remote = 4194304;
  p->initial_max_stream_data_uni = 1048576;
  p->initial_max_data = 16777216;
  p->initial_max_streams_bidi = 256;
  p->initial_max_streams_uni = 16;
  p->max_idle_timeout = 30 * NGTCP2_SECONDS;
  p->active_connection_id_limit = 2;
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

static struct sockaddr_in g_client_addr;
static struct sockaddr_in g_server_addr;

static void oracle_log_write(void *user_data, char *msg, size_t len) {
  (void)user_data;
  if (getenv("ORACLE_DEBUG")) fwrite(msg, 1, len, stderr);
}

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

static ngtcp2_path client_path(void) {
  ngtcp2_path p;
  p.local.addr = (struct sockaddr *)&g_client_addr;
  p.local.addrlen = sizeof(g_client_addr);
  p.remote.addr = (struct sockaddr *)&g_server_addr;
  p.remote.addrlen = sizeof(g_server_addr);
  p.user_data = NULL;
  return p;
}

static ngtcp2_path server_path(void) {
  ngtcp2_path p;
  p.local.addr = (struct sockaddr *)&g_server_addr;
  p.local.addrlen = sizeof(g_server_addr);
  p.remote.addr = (struct sockaddr *)&g_client_addr;
  p.remote.addrlen = sizeof(g_client_addr);
  p.user_data = NULL;
  return p;
}

static int client_setup(endpoint *e, uint64_t ts) {
  ngtcp2_callbacks cb = make_client_callbacks();
  ngtcp2_settings settings;
  ngtcp2_transport_params params;
  ngtcp2_cid dcid, scid;
  ngtcp2_path path = client_path();
  int rv;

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
  e->scid = scid;

  ngtcp2_settings_default(&settings);
  settings.initial_ts = ts;
  fill_params(&params);

  rv = ngtcp2_conn_client_new(&e->conn, &dcid, &scid, &path,
                              NGTCP2_PROTO_VER_V1, &cb, &settings, &params,
                              NULL, e);
  if (rv != 0) {
    fprintf(stderr, "client_new: %s\n", ngtcp2_strerror(rv));
    return -1;
  }
  ngtcp2_conn_set_tls_native_handle(e->conn, e->ossl);
  return 0;
}

static int server_setup(endpoint *e, const ngtcp2_cid *client_dcid,
                        const ngtcp2_cid *client_scid, uint64_t ts) {
  ngtcp2_callbacks cb = make_server_callbacks();
  ngtcp2_settings settings;
  ngtcp2_transport_params params;
  ngtcp2_cid scid;
  ngtcp2_path path = server_path();
  int rv;

  memset(e, 0, sizeof(*e));
  e->conn_ref.get_conn = ep_get_conn;
  e->conn_ref.user_data = e;
  e->is_server = 1;

  e->ctx = SSL_CTX_new(TLS_server_method());
  if (!e->ctx) return -1;
  SSL_CTX_set_ciphersuites(e->ctx, "TLS_AES_128_GCM_SHA256");
  if (SSL_CTX_use_certificate_chain_file(e->ctx, "tests/certs/server.crt") != 1) {
    fprintf(stderr, "load cert failed: %s\n",
            ERR_error_string(ERR_get_error(), NULL));
    return -1;
  }
  if (SSL_CTX_use_PrivateKey_file(e->ctx, "tests/certs/server.key",
                                  SSL_FILETYPE_PEM) != 1) {
    fprintf(stderr, "load key failed: %s\n",
            ERR_error_string(ERR_get_error(), NULL));
    return -1;
  }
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
  settings.log_write = oracle_log_write;
  fill_params(&params);
  params.original_dcid = *client_dcid;
  params.original_dcid_present = 1;

  rv = ngtcp2_conn_server_new(&e->conn, client_scid, &scid, &path,
                              NGTCP2_PROTO_VER_V1, &cb, &settings, &params,
                              NULL, e);
  if (rv != 0) {
    fprintf(stderr, "server_new: %s\n", ngtcp2_strerror(rv));
    return -1;
  }
  ngtcp2_conn_set_tls_native_handle(e->conn, e->ossl);
  return 0;
}

static void ep_free(endpoint *e) {
  if (e->conn) {
    ngtcp2_conn_del(e->conn);
    e->conn = NULL;
  }
  if (e->ssl) {
    SSL_set_app_data(e->ssl, NULL);
    SSL_free(e->ssl);
    e->ssl = NULL;
  }
  if (e->ossl) {
    ngtcp2_crypto_ossl_ctx_del(e->ossl);
    e->ossl = NULL;
  }
  if (e->ctx) {
    SSL_CTX_free(e->ctx);
    e->ctx = NULL;
  }
}

/* Write all pending packets from |from| and feed them to |to|.  Returns
 * number of datagrams produced or -1 on error. */
static int pump_one(endpoint *from, endpoint *to, uint64_t ts, size_t *bytes) {
  int count = 0;
  uint8_t buf[1500];
  for (;;) {
    ngtcp2_path p = from->is_server ? server_path() : client_path();
    ngtcp2_pkt_info pi;
    memset(&pi, 0, sizeof(pi));
    ngtcp2_ssize n = ngtcp2_conn_write_pkt(from->conn, &p, &pi, buf,
                                           sizeof(buf), ts);
    if (n < 0) {
      fprintf(stderr, "write_pkt: %s\n", ngtcp2_strerror((int)n));
      return -1;
    }
    if (n == 0) break;
    ngtcp2_path tp = to->is_server ? server_path() : client_path();
    int rv = ngtcp2_conn_read_pkt(to->conn, &tp, &pi, buf, (size_t)n, ts);
    if (rv != 0 && rv != NGTCP2_ERR_DISCARD_PKT) {
      fprintf(stderr, "read_pkt(%s): %s\n", to->is_server ? "server" : "client",
              ngtcp2_strerror(rv));
      return -1;
    }
    if (bytes) *bytes += (size_t)n;
    count++;
  }
  return count;
}

static int run_session(void) {
  endpoint client, server;
  uint64_t ts = 1000000;
  uint8_t buf[1500];
  ngtcp2_path cp = client_path();
  ngtcp2_pkt_info pi;
  ngtcp2_ssize n;
  int rv;
  int c2s = 0, s2c = 0;
  size_t c2s_bytes = 0, s2c_bytes = 0;
  int i;

  init_addrs();
  if (ngtcp2_crypto_ossl_init() != 0) {
    fprintf(stderr, "ossl_init failed\n");
    return 1;
  }
  if (client_setup(&client, ts) != 0) return 1;

  /* Produce the client Initial, then create the server from its header. */
  memset(&pi, 0, sizeof(pi));
  n = ngtcp2_conn_write_pkt(client.conn, &cp, &pi, buf, sizeof(buf), ts);
  if (n <= 0) {
    fprintf(stderr, "initial write_pkt: %s\n", ngtcp2_strerror((int)n));
    return 1;
  }
  {
    ngtcp2_pkt_hd hd;
    memset(&hd, 0, sizeof(hd));
    if (ngtcp2_pkt_decode_hd_long(&hd, buf, (size_t)n) <= 0) {
      fprintf(stderr, "decode_hd_long failed\n");
      return 1;
    }
    if (server_setup(&server, &hd.dcid, &hd.scid, ts) != 0) return 1;
  }
  {
    ngtcp2_path sp = server_path();
    rv = ngtcp2_conn_read_pkt(server.conn, &sp, &pi, buf, (size_t)n, ts);
    if (rv != 0) {
      fprintf(stderr, "server initial read: %s\n", ngtcp2_strerror(rv));
      return 1;
    }
    c2s++;
    c2s_bytes += (size_t)n;
  }

  for (i = 0; i < 60; i++) {
    int c = pump_one(&client, &server, ts, &c2s_bytes);
    int s = pump_one(&server, &client, ts, &s2c_bytes);
    if (c < 0 || s < 0) return 1;
    c2s += c;
    s2c += s;
    if (ngtcp2_conn_get_handshake_completed(client.conn) &&
        ngtcp2_conn_get_handshake_completed(server.conn)) {
      break;
    }
    ts += 1000000;
  }
  if (!ngtcp2_conn_get_handshake_completed(client.conn) ||
      !ngtcp2_conn_get_handshake_completed(server.conn)) {
    fprintf(stderr, "handshake did not complete\n");
    return 1;
  }

  /* Client sends 1024 bytes on stream 0 with FIN. */
  {
    int64_t sid = -1;
    rv = ngtcp2_conn_open_bidi_stream(client.conn, &sid, NULL);
    if (rv != 0) {
      fprintf(stderr, "open_bidi_stream: %s\n", ngtcp2_strerror(rv));
      return 1;
    }
    uint8_t payload[1024];
    for (size_t k = 0; k < sizeof(payload); k++) {
      payload[k] = (uint8_t)(k * 7 + 3);
    }
    size_t sent = 0;
    uint32_t sflags = NGTCP2_WRITE_STREAM_FLAG_FIN;
    int guard;
    for (guard = 0; guard < 20 && sent < sizeof(payload); guard++) {
      ngtcp2_vec vec = {payload + sent, sizeof(payload) - sent};
      ngtcp2_ssize datalen = 0;
      cp = client_path();
      memset(&pi, 0, sizeof(pi));
      n = ngtcp2_conn_writev_stream(client.conn, &cp, &pi, buf, sizeof(buf),
                                    &datalen, sflags, sid, &vec, 1, ts);
      if (n < 0) {
        fprintf(stderr, "writev_stream: %s\n", ngtcp2_strerror((int)n));
        return 1;
      }
      if (n > 0) {
        ngtcp2_path sp = server_path();
        rv = ngtcp2_conn_read_pkt(server.conn, &sp, &pi, buf, (size_t)n, ts);
        if (rv != 0) {
          fprintf(stderr, "server stream read: %s\n", ngtcp2_strerror(rv));
          return 1;
        }
        c2s++;
        c2s_bytes += (size_t)n;
      }
      if (datalen > 0) sent += (size_t)datalen;
      if (pump_one(&server, &client, ts, &s2c_bytes) < 0) return 1;
      ts += 1000000;
    }
    if (sent != sizeof(payload)) {
      fprintf(stderr, "short client stream write: %zu\n", sent);
      return 1;
    }
    /* Exchange ACKs so both sides settle. */
    for (i = 0; i < 6; i++) {
      if (pump_one(&server, &client, ts, &s2c_bytes) < 0) return 1;
      if (pump_one(&client, &server, ts, &c2s_bytes) < 0) return 1;
      ts += 1000000;
    }
    if (server.rxlen != sizeof(payload) ||
        memcmp(server.rx, payload, sizeof(payload)) != 0) {
      fprintf(stderr, "server received %zu bytes (mismatch)\n", server.rxlen);
      return 1;
    }

    /* Server replies with 256 bytes on the same stream. */
    uint8_t reply[256];
    for (size_t k = 0; k < sizeof(reply); k++) {
      reply[k] = (uint8_t)(255 - (k % 251));
    }
    size_t rsent = 0;
    for (guard = 0; guard < 20 && rsent < sizeof(reply); guard++) {
      ngtcp2_vec rvec = {reply + rsent, sizeof(reply) - rsent};
      ngtcp2_ssize datalen = 0;
      ngtcp2_path sp = server_path();
      memset(&pi, 0, sizeof(pi));
      n = ngtcp2_conn_writev_stream(server.conn, &sp, &pi, buf, sizeof(buf),
                                    &datalen, NGTCP2_WRITE_STREAM_FLAG_FIN, sid,
                                    &rvec, 1, ts);
      if (n < 0) {
        fprintf(stderr, "server writev_stream: %s\n", ngtcp2_strerror((int)n));
        return 1;
      }
      if (n > 0) {
        ngtcp2_path rcp = client_path();
        rv = ngtcp2_conn_read_pkt(client.conn, &rcp, &pi, buf, (size_t)n, ts);
        if (rv != 0) {
          fprintf(stderr, "client stream read: %s\n", ngtcp2_strerror(rv));
          return 1;
        }
        s2c++;
        s2c_bytes += (size_t)n;
      }
      if (datalen > 0) rsent += (size_t)datalen;
      if (pump_one(&client, &server, ts, &c2s_bytes) < 0) return 1;
      ts += 1000000;
    }
    if (rsent != sizeof(reply)) {
      fprintf(stderr, "short server stream write: %zu\n", rsent);
      return 1;
    }
    for (i = 0; i < 6; i++) {
      if (pump_one(&client, &server, ts, &c2s_bytes) < 0) return 1;
      if (pump_one(&server, &client, ts, &s2c_bytes) < 0) return 1;
      ts += 1000000;
    }
    if (client.rxlen != sizeof(reply) ||
        memcmp(client.rx, reply, sizeof(reply)) != 0) {
      fprintf(stderr, "client received %zu bytes (mismatch)\n", client.rxlen);
      return 1;
    }
    const char *cc = SSL_get_cipher_name(client.ssl);
    const char *sc = SSL_get_cipher_name(server.ssl);
    printf("SESSION OK cipher=%s/%s c2s=%d s2c=%d client_rx=%zu server_rx=%zu "
           "bytes=%zu/%zu\n",
           cc ? cc : "?", sc ? sc : "?", c2s, s2c, client.rxlen,
           server.rxlen, c2s_bytes, s2c_bytes);
  }

  ep_free(&client);
  ep_free(&server);
  ngtcp2_crypto_ossl_free();
  return 0;
}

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

static uint64_t map_ngtcp2_error(int rv) {
  switch (rv) {
  case NGTCP2_ERR_PROTO: return 0x0a;               /* PROTOCOL_VIOLATION */
  case NGTCP2_ERR_FRAME_ENCODING: return 0x07;      /* FRAME_ENCODING_ERROR */
  case NGTCP2_ERR_FLOW_CONTROL: return 0x03;        /* FLOW_CONTROL_ERROR */
  case NGTCP2_ERR_STREAM_LIMIT: return 0x04;        /* STREAM_LIMIT_ERROR */
  case NGTCP2_ERR_STREAM_STATE: return 0x05;        /* STREAM_STATE_ERROR */
  case NGTCP2_ERR_FINAL_SIZE: return 0x06;          /* FINAL_SIZE_ERROR */
  case NGTCP2_ERR_TRANSPORT_PARAM: return 0x08;     /* TRANSPORT_PARAMETER_ERROR */
  case NGTCP2_ERR_CRYPTO_BUFFER_EXCEEDED: return 0x0d;
  case NGTCP2_ERR_ACK_FRAME: return 0x07;
  default: return 0;
  }
}

static int run_server_init(const char *hex) {
  static uint8_t pkt[65536];
  size_t len = decode_hex(hex, pkt, sizeof(pkt));
  endpoint server;
  ngtcp2_pkt_hd hd;
  uint64_t ts = 1000000;
  ngtcp2_path sp;
  ngtcp2_pkt_info pi;
  int rv;

  if (len == 0) {
    printf("RV -201 0\n");
    return 0;
  }
  init_addrs();
  if (ngtcp2_crypto_ossl_init() != 0) return 1;
  memset(&hd, 0, sizeof(hd));
  if (ngtcp2_pkt_decode_hd_long(&hd, pkt, len) <= 0) {
    printf("RV -217 7\n");
    ngtcp2_crypto_ossl_free();
    return 0;
  }
  if (server_setup(&server, &hd.dcid, &hd.scid, ts) != 0) return 1;
  sp = server_path();
  memset(&pi, 0, sizeof(pi));
  rv = ngtcp2_conn_read_pkt(server.conn, &sp, &pi, pkt, len, ts);
  printf("RV %d %" PRIu64 "\n", rv, rv == 0 ? (uint64_t)0 : map_ngtcp2_error(rv));
  ep_free(&server);
  ngtcp2_crypto_ossl_free();
  return 0;
}


static int hex_decode_or_die(const char *hex, uint8_t *out, size_t cap,
                             size_t *plen) {
  size_t n = decode_hex(hex, out, cap);
  if (n == 0) return -1;
  *plen = n;
  return 0;
}

static int hmac_sha256(const uint8_t *key, size_t keylen, const uint8_t *msg,
                       size_t msglen, uint8_t out[32]) {
  unsigned int olen = 32;
  if (!HMAC(EVP_sha256(), key, (int)keylen, msg, msglen, out, &olen)) return -1;
  return olen == 32 ? 0 : -1;
}

static int hkdf_expand_label(const uint8_t *secret, size_t seclen,
                             const char *label, uint8_t *out, size_t outlen) {
  uint8_t info[160];
  size_t infolen = 0;
  size_t llen = strlen(label);
  if (outlen > 32 || 6 + llen + 16 >= sizeof(info)) return -1;
  info[infolen++] = (uint8_t)(outlen >> 8);
  info[infolen++] = (uint8_t)outlen;
  info[infolen++] = (uint8_t)(6 + llen);
  memcpy(info + infolen, "tls13 ", 6);
  infolen += 6;
  memcpy(info + infolen, label, llen);
  infolen += llen;
  info[infolen++] = 0;
  info[infolen++] = 1;
  uint8_t dig[32];
  if (hmac_sha256(secret, seclen, info, infolen, dig) != 0) return -1;
  memcpy(out, dig, outlen);
  return 0;
}

static int build_1rtt_packet(const uint8_t *secret, size_t seclen,
                             const uint8_t *dcid, size_t dcidlen,
                             const uint8_t *payload, size_t payloadlen,
                             uint8_t *out, size_t cap) {
  uint8_t key[16], iv[12], hp[16];
  uint8_t nonce[12];
  uint32_t pn = 100000;
  size_t aadlen, total;
  int l;

  if (dcidlen > 20) return -1;
  if (hkdf_expand_label(secret, seclen, "quic key", key, sizeof(key)) != 0)
    return -1;
  if (hkdf_expand_label(secret, seclen, "quic iv", iv, sizeof(iv)) != 0)
    return -1;
  if (hkdf_expand_label(secret, seclen, "quic hp", hp, sizeof(hp)) != 0)
    return -1;
  if (13 + payloadlen + 16 > cap) return -1;

  out[0] = (uint8_t)(0x40 | (4 - 1));
  memcpy(out + 1, dcid, dcidlen);
  out[1 + dcidlen] = (uint8_t)(pn >> 24);
  out[2 + dcidlen] = (uint8_t)(pn >> 16);
  out[3 + dcidlen] = (uint8_t)(pn >> 8);
  out[4 + dcidlen] = (uint8_t)pn;
  aadlen = 5 + dcidlen;
  memcpy(out + aadlen, payload, payloadlen);
  memcpy(nonce, iv, 12);
  nonce[8] ^= (uint8_t)(pn >> 24);
  nonce[9] ^= (uint8_t)(pn >> 16);
  nonce[10] ^= (uint8_t)(pn >> 8);
  nonce[11] ^= (uint8_t)pn;

  EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
  if (!c) return -1;
  int ok = 1;
  ok &= EVP_EncryptInit_ex(c, EVP_aes_128_gcm(), NULL, NULL, NULL) == 1;
  ok &= EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_AEAD_SET_IVLEN, 12, NULL) == 1;
  ok &= EVP_EncryptInit_ex(c, NULL, NULL, key, nonce) == 1;
  ok &= EVP_EncryptUpdate(c, NULL, &l, out, (int)aadlen) == 1;
  if (payloadlen > 0)
    ok &= EVP_EncryptUpdate(c, out + aadlen, &l, payload,
                            (int)payloadlen) == 1;
  uint8_t fin[16];
  ok &= EVP_EncryptFinal_ex(c, fin, &l) == 1;
  ok &= EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_AEAD_GET_TAG, 16,
                            out + aadlen + payloadlen) == 1;
  EVP_CIPHER_CTX_free(c);
  if (!ok) return -1;
  total = aadlen + payloadlen + 16;
  /* Header protection: AES-128-ECB over the 16-byte sample at pn_off + 4. */
  uint8_t sample[16], mask[16];
  size_t pn_off = 1 + dcidlen;
  memcpy(sample, out + pn_off + 4, 16);
  EVP_CIPHER_CTX *hc = EVP_CIPHER_CTX_new();
  if (!hc) return -1;
  int hok = 1;
  hok &= EVP_EncryptInit_ex(hc, EVP_aes_128_ecb(), NULL, hp, NULL) == 1;
  hok &= EVP_CIPHER_CTX_set_padding(hc, 0) == 1;
  hok &= EVP_EncryptUpdate(hc, mask, &l, sample, 16) == 1;
  EVP_CIPHER_CTX_free(hc);
  if (!hok) return -1;
  out[0] ^= (uint8_t)(mask[0] & 0x1f);
  out[pn_off] ^= mask[1];
  out[pn_off + 1] ^= mask[2];
  out[pn_off + 2] ^= mask[3];
  out[pn_off + 3] ^= mask[4];
  return (int)total;
}

static int run_feed_1rtt(const char *payload_hex) {
  endpoint client, server;
  uint64_t ts = 1000000;
  uint8_t buf[1500];
  ngtcp2_path cp = client_path();
  ngtcp2_pkt_info pi;
  ngtcp2_ssize n;
  int rv, i, c2s = 0, s2c = 0;
  size_t c2s_bytes = 0, s2c_bytes = 0;
  static uint8_t payload[65536];
  size_t payloadlen = 0;
  static uint8_t pkt[70000];
  static uint8_t secret[64];
  size_t seclen = 0;

  if (hex_decode_or_die(payload_hex, payload, sizeof(payload), &payloadlen) != 0)
    return 1;
  init_addrs();
  g_client_secret_hex[0] = '\0';
  if (ngtcp2_crypto_ossl_init() != 0) return 1;
  if (client_setup(&client, ts) != 0) return 1;
  memset(&pi, 0, sizeof(pi));
  n = ngtcp2_conn_write_pkt(client.conn, &cp, &pi, buf, sizeof(buf), ts);
  if (n <= 0) return 1;
  {
    ngtcp2_pkt_hd hd;
    memset(&hd, 0, sizeof(hd));
    if (ngtcp2_pkt_decode_hd_long(&hd, buf, (size_t)n) <= 0) return 1;
    if (server_setup(&server, &hd.dcid, &hd.scid, ts) != 0) return 1;
  }
  {
    ngtcp2_path sp = server_path();
    rv = ngtcp2_conn_read_pkt(server.conn, &sp, &pi, buf, (size_t)n, ts);
    if (rv != 0) return 1;
    c2s++;
    c2s_bytes += (size_t)n;
  }
  for (i = 0; i < 60; i++) {
    int c = pump_one(&client, &server, ts, &c2s_bytes);
    int s = pump_one(&server, &client, ts, &s2c_bytes);
    if (c < 0 || s < 0) return 1;
    c2s += c;
    s2c += s;
    if (ngtcp2_conn_get_handshake_completed(client.conn) &&
        ngtcp2_conn_get_handshake_completed(server.conn)) {
      break;
    }
    ts += 1000000;
  }
  if (!ngtcp2_conn_get_handshake_completed(client.conn) ||
      !ngtcp2_conn_get_handshake_completed(server.conn)) {
    fprintf(stderr, "handshake did not complete\n");
    return 1;
  }
  if (hex_decode_or_die(g_client_secret_hex, secret, sizeof(secret), &seclen) != 0) {
    fprintf(stderr, "missing keylog secret\n");
    return 1;
  }
  int total = build_1rtt_packet(secret, seclen, server.scid.data,
                                server.scid.datalen, payload, payloadlen,
                                pkt, sizeof(pkt));
  if (total <= 0) {
    fprintf(stderr, "build_1rtt_packet failed\n");
    return 1;
  }
  {
    ngtcp2_path sp = server_path();
    memset(&pi, 0, sizeof(pi));
    rv = ngtcp2_conn_read_pkt(server.conn, &sp, &pi, pkt, (size_t)total, ts);
    printf("RV %d %" PRIu64 "\n", rv,
           rv == 0 ? (uint64_t)0 : map_ngtcp2_error(rv));
  }
  ep_free(&client);
  ep_free(&server);
  ngtcp2_crypto_ossl_free();
  return 0;
}

int main(int argc, char **argv) {
  if (argc < 2) {
    fprintf(stderr, "usage: oracle_session session|server_init <hex>\n");
    return 2;
  }
  if (strcmp(argv[1], "session") == 0) return run_session();
  if (strcmp(argv[1], "server_init") == 0 && argc >= 3)
    return run_server_init(argv[2]);
  if (strcmp(argv[1], "feed_1rtt") == 0 && argc >= 3)
    return run_feed_1rtt(argv[2]);
  if (strcmp(argv[1], "ver") == 0) {
    printf("ngtcp2 %s\n", ngtcp2_version(0)->version_str);
    return 0;
  }
  fprintf(stderr, "unknown mode\n");
  return 2;
}
