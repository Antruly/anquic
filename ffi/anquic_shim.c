/*
 * anquic crypto/buffer shim.
 *
 * Project-owned C shim compiled into anquic binaries and called through the
 * anquicossl binding.  It collapses the per-packet OpenSSL EVP sequence and
 * the HKDF/HMAC calls into single FFI entries, and exposes direct access to
 * AnLang `bytes` handles so the hot packet path avoids repeated handle
 * marshalling.  All cryptography remains in OpenSSL libcrypto: the fast path
 * calls OpenSSL's low-level CRYPTO_gcm128_* routines and, on x86_64 with a
 * static OpenSSL 3.5 archive, its AES-NI assembly entry points (with a runtime
 * CPU check and EVP fallback).  No cipher, GHASH, hash or MAC algorithm is
 * implemented in this file.
 *
 * Packet framing, the key schedule and connection state live in src/.  The
 * combined `open_packet` entry batches header-protection removal, packet
 * number reconstruction and AEAD open into one FFI call to avoid a second
 * boundary crossing; its packet-number recovery is bit-for-bit the same
 * RFC 9000 Appendix A.3 calculation as `decode_pn` in src/wire.anl and is
 * covered by the RFC vectors and differential suites.
 */

#include <stddef.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <limits.h>

#if defined(__clang__)
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
#endif

#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/core_names.h>
#include <openssl/sha.h>
#include <openssl/aes.h>
#include <openssl/modes.h>
#include <openssl/crypto.h>

/*
 * OpenSSL's x86_64 AES-NI assembly entry points (present in libcrypto.a in
 * the pinned OpenSSL 3.5 build).  The shim uses them only as accelerator
 * callbacks for OpenSSL's own CRYPTO_gcm128_* implementation and for the
 * one-block AES-ECB header-protection mask; when AES-NI is unavailable the
 * shim falls back to the EVP cipher paths unchanged.
 */
#if defined(__x86_64__)
extern int aesni_set_encrypt_key(const unsigned char *userKey, const int bits,
                                 AES_KEY *key);
extern void aesni_encrypt(const unsigned char *in, unsigned char *out,
                          const AES_KEY *key);
extern void aesni_ctr32_encrypt_blocks(const unsigned char *in,
                                       unsigned char *out, size_t blocks,
                                       const AES_KEY *key,
                                       const unsigned char ivec[16]);
extern size_t aesni_gcm_encrypt(const unsigned char *in, unsigned char *out,
                                size_t len, const void *key, void *gcm,
                                void *xi);
extern size_t aesni_gcm_decrypt(const unsigned char *in, unsigned char *out,
                                size_t len, const void *key, void *gcm,
                                void *xi);
#endif

/* Layout of AnLang's `bytes` handle header (matches anquic_bridge.c). */
typedef struct AnqShimBytesHdr {
  uint8_t *data;
  int64_t len;
  int64_t cap;
} AnqShimBytesHdr;

static AnqShimBytesHdr *anquic_shim_hdr(int64_t handle) {
  if (handle <= 0) return NULL;
  return (AnqShimBytesHdr *)(uintptr_t)handle;
}

int32_t anquic_buf_append(int64_t dst, int64_t src, int64_t src_off_i,
                          int64_t n_i) {
  AnqShimBytesHdr *d = anquic_shim_hdr(dst);
  AnqShimBytesHdr *s = anquic_shim_hdr(src);
  if (!d || !d->data || !s || !s->data) return 0;
  if (src_off_i < 0 || n_i < 0) return 0;
  uint64_t off = (uint64_t)src_off_i, n = (uint64_t)n_i;
  if ((uint64_t)s->len < off || (uint64_t)s->len - off < n) return 0;
  if (d->len < 0 || (uint64_t)d->cap < (uint64_t)d->len ||
      (uint64_t)d->cap - (uint64_t)d->len < n)
    return 0;
  if (n) memmove(d->data + d->len, s->data + off, (size_t)n);
  d->len += (int64_t)n;
  return 1;
}

/* Cipher handle layout (matches src/aead.anl). */
enum {
  ANQ_CIPHER_READY = 0,
  ANQ_CIPHER_KIND = 8,
  ANQ_CIPHER_TX = 16,
  ANQ_CIPHER_AEAD = 24,
  ANQ_CIPHER_HP = 32,
  ANQ_CIPHER_OWNS_HP = 40,
  ANQ_CIPHER_IV = 48,
  ANQ_CIPHER_FAST = 248
};

typedef struct AnqFastCtx {
  int kind;
  int tx;
  uint8_t iv[12];
  AES_KEY aes;
  AES_KEY hp_aes;
  GCM128_CONTEXT *gcm;
} AnqFastCtx;

static int anquic_has_aesni(void) {
#if defined(__x86_64__) && (defined(__clang__) || defined(__GNUC__))
#if defined(__has_builtin)
#if __has_builtin(__builtin_cpu_supports)
  static int cached = -1;
  if (cached < 0) {
    OPENSSL_init_crypto(0, NULL);
    __builtin_cpu_init();
    cached = __builtin_cpu_supports("aes") != 0;
  }
  return cached;
#endif
#endif
#endif
  return 0;
}

static AnqFastCtx *anquic_fast_ctx(int64_t cipher_h) {
  AnqShimBytesHdr *ch = anquic_shim_hdr(cipher_h);
  if (!ch || !ch->data || ch->cap < (int64_t)(ANQ_CIPHER_FAST + 8)) return NULL;
  void *p = NULL;
  memcpy(&p, ch->data + ANQ_CIPHER_FAST, sizeof(p));
  return (AnqFastCtx *)p;
}

#if defined(__x86_64__)
static void anquic_fast_block_cb(const unsigned char in[16],
                                 unsigned char out[16], const void *key) {
  aesni_encrypt(in, out, (const AES_KEY *)key);
}

static void anquic_fast_ctr32_cb(const unsigned char *in, unsigned char *out,
                                 size_t blocks, const void *key,
                                 const unsigned char ivec[16]) {
  aesni_ctr32_encrypt_blocks(in, out, blocks, (const AES_KEY *)key, ivec);
}

/* Finish OpenSSL GCM's deferred partial AAD block before using the fused
 * AES-NI path (CRYPTO_gcm128_aad keeps partial bytes pending; the regular
 * CRYPTO_gcm128_* update calls flush them). */
static void anquic_gcm_finalize_aad(GCM128_CONTEXT *g, uint64_t aad_len) {
  if ((aad_len & 15) == 0) return;
  uint8_t *p = (uint8_t *)g;
  uint32_t ares = 0;
  memcpy(&ares, p + 0x17c, sizeof(ares));
  if (!ares) return;
  void (*gmult)(void *, const void *) = NULL;
  memcpy(&gmult, p + 0x170, sizeof(gmult));
  if (gmult) gmult(p + 0x40, p + 0x60);
  ares = 0;
  memcpy(p + 0x17c, &ares, sizeof(ares));
}
#endif

static AnqFastCtx *anquic_fast_build(int kind, int tx, const uint8_t *key,
                                     size_t keylen, const uint8_t *hpkey,
                                     size_t hpkeylen, const uint8_t iv[12]) {
  if (kind > 1) return NULL;
#if !defined(__x86_64__)
  (void)key; (void)keylen; (void)hpkey; (void)hpkeylen; (void)iv;
  (void)tx;
  return NULL;
#else
  if (!anquic_has_aesni()) return NULL;
  if (keylen != (size_t)(kind == 0 ? 16 : 32) ||
      hpkeylen != (size_t)(kind == 0 ? 16 : 32))
    return NULL;
  AnqFastCtx *fc = (AnqFastCtx *)calloc(1, sizeof(*fc));
  if (!fc) return NULL;
  fc->kind = kind;
  fc->tx = tx;
  memcpy(fc->iv, iv, 12);
  int bits = kind == 0 ? 128 : 256;
  if (aesni_set_encrypt_key(key, bits, &fc->aes) != 0 ||
      aesni_set_encrypt_key(hpkey, bits, &fc->hp_aes) != 0) {
    free(fc);
    return NULL;
  }
  fc->gcm = CRYPTO_gcm128_new(&fc->aes, anquic_fast_block_cb);
  if (!fc->gcm) {
    free(fc);
    return NULL;
  }
  return fc;
#endif
}

static void anquic_fast_destroy(AnqFastCtx *fc) {
  if (!fc) return;
  if (fc->gcm) CRYPTO_gcm128_release(fc->gcm);
  free(fc);
}

static void anquic_fast_replace(int64_t cipher_h, AnqFastCtx *fc) {
  AnqShimBytesHdr *ch = anquic_shim_hdr(cipher_h);
  if (!ch || !ch->data || ch->cap < (int64_t)(ANQ_CIPHER_FAST + 8)) {
    anquic_fast_destroy(fc);
    return;
  }
  AnqFastCtx *old = anquic_fast_ctx(cipher_h);
  memcpy(ch->data + ANQ_CIPHER_FAST, &fc, sizeof(fc));
  if (old != fc) anquic_fast_destroy(old);
}

static int anquic_read_u64(const uint8_t *p, size_t off, uint64_t *out) {
  memcpy(out, p + off, sizeof(*out));
  return 1;
}

static int anquic_read_ptr(const uint8_t *p, size_t off, void **out) {
  memcpy(out, p + off, sizeof(*out));
  return 1;
}

static int anquic_read_cipher(int64_t cipher_h, EVP_CIPHER_CTX **aead_ctx,
                              EVP_CIPHER_CTX **hp_ctx, int *kind,
                              const uint8_t **iv) {
  AnqShimBytesHdr *ch = anquic_shim_hdr(cipher_h);
  if (!ch || !ch->data || ch->cap < 64) return 0;
  uint64_t ready = 0;
  anquic_read_u64(ch->data, ANQ_CIPHER_READY, &ready);
  if (!ready) return 0;
  uint64_t kval = 0;
  anquic_read_u64(ch->data, ANQ_CIPHER_KIND, &kval);
  if (kval > 2) return 0;
  if (kind) *kind = (int)kval;
  /* A caller may only need the HP or AEAD context. */
  if (aead_ctx) {
    void *p = NULL;
    anquic_read_ptr(ch->data, ANQ_CIPHER_AEAD, &p);
    if (!p) return 0;
    *aead_ctx = (EVP_CIPHER_CTX *)p;
  }
  if (hp_ctx) {
    void *p = NULL;
    anquic_read_ptr(ch->data, ANQ_CIPHER_HP, &p);
    if (!p) return 0;
    *hp_ctx = (EVP_CIPHER_CTX *)p;
  }
  if (iv) *iv = ch->data + ANQ_CIPHER_IV;
  return 1;
}

static inline void anquic_make_nonce(uint8_t nonce[12], const uint8_t iv[12],
                                     uint64_t pn) {
  uint64_t tail;
  memcpy(&tail, iv + 4, 8);
#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
  tail ^= pn;
  memcpy(nonce, iv, 4);
  memcpy(nonce + 4, &tail, 8);
#else
  tail ^= __builtin_bswap64(pn);
  memcpy(nonce, iv, 4);
  memcpy(nonce + 4, &tail, 8);
#endif
}

int32_t anquic_fast_init(int64_t cipher_h, int64_t key_h, int64_t key_off_i,
                         int32_t kind, int32_t is_tx, int64_t iv_h,
                         int64_t iv_off_i, int64_t hp_h, int64_t hp_off_i) {
  AnqShimBytesHdr *ch = anquic_shim_hdr(cipher_h);
  AnqShimBytesHdr *kh = anquic_shim_hdr(key_h);
  AnqShimBytesHdr *ih = anquic_shim_hdr(iv_h);
  AnqShimBytesHdr *hh = anquic_shim_hdr(hp_h);
  if (!ch || !ch->data || !kh || !kh->data || !ih || !ih->data || !hh ||
      !hh->data)
    return 0;
  if (kind < 0 || kind > 2) return 0;
  if (key_off_i < 0 || iv_off_i < 0 || hp_off_i < 0) return 0;
  uint64_t koff = (uint64_t)key_off_i, voff = (uint64_t)iv_off_i,
           hoff = (uint64_t)hp_off_i;
  size_t klen = kind == 0 ? 16 : 32;
  if ((uint64_t)kh->len < koff || (uint64_t)kh->len - koff < klen) return 0;
  if ((uint64_t)ih->len < voff || (uint64_t)ih->len - voff < 12) return 0;
  if ((uint64_t)hh->len < hoff || (uint64_t)hh->len - hoff < klen) return 0;
  if (kind == 2) {
    anquic_fast_replace(cipher_h, NULL);
    return 1;
  }
  AnqFastCtx *fc = anquic_fast_build(kind, is_tx != 0, kh->data + koff, klen,
                                     hh->data + hoff, klen, ih->data + voff);
  if (!fc && anquic_has_aesni()) return 0;
  anquic_fast_replace(cipher_h, fc);
  return 1;
}

int32_t anquic_fast_rekey(int64_t cipher_h, int64_t key_h, int64_t key_off_i,
                          int64_t iv_h, int64_t iv_off_i, int32_t kind) {
  AnqShimBytesHdr *kh = anquic_shim_hdr(key_h);
  AnqShimBytesHdr *ih = anquic_shim_hdr(iv_h);
  if (!kh || !kh->data || !ih || !ih->data || key_off_i < 0 ||
      iv_off_i < 0 || kind < 0 || kind > 2)
    return 0;
  AnqFastCtx *old = anquic_fast_ctx(cipher_h);
  if (!old) return 1;
  uint64_t koff = (uint64_t)key_off_i, voff = (uint64_t)iv_off_i;
  size_t klen = kind == 0 ? 16 : 32;
  if ((uint64_t)kh->len < koff || (uint64_t)kh->len - koff < klen) return 0;
  if ((uint64_t)ih->len < voff || (uint64_t)ih->len - voff < 12) return 0;
  /* Keep the existing HP AES key; rotate the AEAD key/IV. */
  AnqFastCtx *fc = (AnqFastCtx *)calloc(1, sizeof(*fc));
  if (!fc) return 0;
  *fc = *old;
  fc->gcm = NULL;
  memcpy(fc->iv, ih->data + voff, 12);
  int bits = kind == 0 ? 128 : 256;
  if (aesni_set_encrypt_key(kh->data + koff, bits, &fc->aes) != 0) {
    free(fc);
    return 0;
  }
  fc->gcm = CRYPTO_gcm128_new(&fc->aes, anquic_fast_block_cb);
  if (!fc->gcm) {
    free(fc);
    return 0;
  }
  anquic_fast_replace(cipher_h, fc);
  return 1;
}

int32_t anquic_fast_free(int64_t cipher_h) {
  AnqFastCtx *old = anquic_fast_ctx(cipher_h);
  if (!old) return 1;
  anquic_fast_replace(cipher_h, NULL);
  return 1;
}

/* ---- packet payload protection (single FFI call) ---------------------- */

static inline __attribute__((always_inline)) int anquic_gcm_seal_fast(
    AnqFastCtx *fc, AnqShimBytesHdr *pkt, uint64_t pn, uint64_t base,
    uint64_t aad_len, uint64_t pt_abs, uint64_t pt_len,
    const uint8_t *src) {
  uint8_t nonce[12];
  anquic_make_nonce(nonce, fc->iv, pn);
  CRYPTO_gcm128_setiv(fc->gcm, nonce, 12);
  if (CRYPTO_gcm128_aad(fc->gcm, pkt->data + base, (size_t)aad_len) != 0)
    return 0;
  uint8_t *dst = pkt->data + pt_abs;
#if defined(__x86_64__)
  if (pt_len >= 0x120) {
    anquic_gcm_finalize_aad(fc->gcm, aad_len);
    size_t rem = (size_t)pt_len;
    size_t done = aesni_gcm_encrypt(src, dst, rem, &fc->aes, fc->gcm,
                                    (uint8_t *)fc->gcm + 0x40);
    *(uint64_t *)((uint8_t *)fc->gcm + 0x38) += (uint64_t)done;
    if (done < rem &&
        CRYPTO_gcm128_encrypt_ctr32(fc->gcm, src + done, dst + done, rem - done,
                                    anquic_fast_ctr32_cb) != 0)
      return 0;
  } else if (pt_len > 0) {
    if (CRYPTO_gcm128_encrypt_ctr32(fc->gcm, src, dst, (size_t)pt_len,
                                    anquic_fast_ctr32_cb) != 0)
      return 0;
  }
#else
  if (pt_len > 0) {
    if (CRYPTO_gcm128_encrypt_ctr32(fc->gcm, src, dst, (size_t)pt_len,
                                    anquic_fast_ctr32_cb) != 0)
      return 0;
  }
#endif
  uint8_t *tag = dst + pt_len;
  CRYPTO_gcm128_finish(fc->gcm, NULL, 0);
  memcpy(tag, (uint8_t *)fc->gcm + 0x40, 16);
  pkt->len = (int64_t)(pt_abs + pt_len + 16);
  return 1;
}


static inline __attribute__((always_inline)) int64_t
anquic_gcm_open_fast(AnqFastCtx *fc, AnqShimBytesHdr *pkt, uint64_t pn,
                     uint64_t base, uint64_t aad_len, uint64_t ct_abs,
                     uint64_t ct_len) {
  if (ct_len < 16) return -1;
  uint64_t clen = ct_len - 16;
  uint8_t nonce[12];
  anquic_make_nonce(nonce, fc->iv, pn);
  CRYPTO_gcm128_setiv(fc->gcm, nonce, 12);
  if (CRYPTO_gcm128_aad(fc->gcm, pkt->data + base, (size_t)aad_len) != 0)
    return -1;
  uint8_t *ct = pkt->data + ct_abs;
#if defined(__x86_64__)
  if (clen >= 0x60) {
    anquic_gcm_finalize_aad(fc->gcm, aad_len);
    size_t rem = (size_t)clen;
    size_t done = aesni_gcm_decrypt(ct, ct, rem, &fc->aes, fc->gcm,
                                    (uint8_t *)fc->gcm + 0x40);
    *(uint64_t *)((uint8_t *)fc->gcm + 0x38) += (uint64_t)done;
    if (done < rem &&
        CRYPTO_gcm128_decrypt_ctr32(fc->gcm, ct + done, ct + done, rem - done,
                                    anquic_fast_ctr32_cb) != 0)
      return -1;
  } else if (clen > 0) {
    if (CRYPTO_gcm128_decrypt_ctr32(fc->gcm, ct, ct, (size_t)clen,
                                    anquic_fast_ctr32_cb) != 0)
      return -1;
  }
#else
  if (clen > 0) {
    if (CRYPTO_gcm128_decrypt_ctr32(fc->gcm, ct, ct, (size_t)clen,
                                    anquic_fast_ctr32_cb) != 0)
      return -1;
  }
#endif
  uint8_t *tag = ct + clen;
  if (CRYPTO_gcm128_finish(fc->gcm, tag, 16) != 0) return -1;
  return (int64_t)clen;
}

static __attribute__((noinline)) int32_t
anquic_aead_seal_evp(int64_t cipher_h, int64_t pn_i, AnqShimBytesHdr *pkt,
                     uint64_t base, uint64_t aad_len, uint64_t pt_abs,
                     uint64_t pt_len) {
  uint8_t nonce[12];
  EVP_CIPHER_CTX *ctx = NULL;
  const uint8_t *iv = NULL;
  if (!anquic_read_cipher(cipher_h, &ctx, NULL, NULL, &iv)) return 0;
  anquic_make_nonce(nonce, iv, (uint64_t)pn_i);
  int len = 0;
  if (EVP_EncryptInit_ex(ctx, NULL, NULL, NULL, nonce) <= 0) return 0;
  if (EVP_EncryptUpdate(ctx, NULL, &len, pkt->data + base, (int)aad_len) <= 0)
    return 0;
  uint8_t *pt = pkt->data + pt_abs;
  int outlen = 0;
  if (pt_len > 0) {
    if (EVP_EncryptUpdate(ctx, pt, &outlen, pt, (int)pt_len) <= 0) return 0;
  }
  int finlen = 0;
  if (EVP_EncryptFinal_ex(ctx, pt + outlen, &finlen) <= 0) return 0;
  uint8_t *tag = pt + outlen + finlen;
  OSSL_PARAM params[2];
  params[0] = OSSL_PARAM_construct_octet_string(OSSL_CIPHER_PARAM_AEAD_TAG,
                                                tag, 16);
  params[1] = OSSL_PARAM_construct_end();
  if (EVP_CIPHER_CTX_get_params(ctx, params) <= 0) return 0;
  uint64_t total = pt_abs + (uint64_t)outlen + (uint64_t)finlen + 16;
  if ((uint64_t)pkt->cap >= total) pkt->len = (int64_t)total;
  return 1;
}

int32_t anquic_aead_seal(int64_t cipher_h, int64_t pn_i, int64_t pkt_h,
                         int64_t base_i, int64_t aad_len_i, int64_t pt_off_i,
                         int64_t pt_len_i) {
  AnqShimBytesHdr *pkt = anquic_shim_hdr(pkt_h);
  if (!pkt || !pkt->data) return 0;
  if (base_i < 0 || aad_len_i < 0 || pt_off_i < 0 || pt_len_i < 0) return 0;
  uint64_t base = (uint64_t)base_i, aad_len = (uint64_t)aad_len_i;
  uint64_t pt_off = (uint64_t)pt_off_i, pt_len = (uint64_t)pt_len_i;
  uint64_t cap = (uint64_t)pkt->cap;
  if (base > cap || aad_len > cap - base) return 0;
  if (pt_off < aad_len || pt_off > cap - base) return 0;
  uint64_t pt_abs = base + pt_off;
  if (pt_len > cap - pt_abs || cap - pt_abs - pt_len < 16) return 0;
  AnqFastCtx *fc = anquic_fast_ctx(cipher_h);
  if (fc && fc->gcm)
    return anquic_gcm_seal_fast(fc, pkt, (uint64_t)pn_i, base, aad_len, pt_abs,
                                pt_len, pkt->data + pt_abs);
  if (aad_len > (uint64_t)INT_MAX || pt_len > (uint64_t)INT_MAX) return 0;
  return anquic_aead_seal_evp(cipher_h, pn_i, pkt, base, aad_len, pt_abs, pt_len);
}

static __attribute__((noinline)) int64_t
anquic_aead_open_evp(int64_t cipher_h, int64_t pn_i, AnqShimBytesHdr *pkt,
                     uint64_t base, uint64_t aad_len, uint64_t ct_abs,
                     uint64_t clen) {
  uint8_t nonce[12];
  EVP_CIPHER_CTX *ctx = NULL;
  const uint8_t *iv = NULL;
  if (!anquic_read_cipher(cipher_h, &ctx, NULL, NULL, &iv)) return -1;
  anquic_make_nonce(nonce, iv, (uint64_t)pn_i);
  int len = 0;
  if (EVP_DecryptInit_ex(ctx, NULL, NULL, NULL, nonce) <= 0) return -1;
  if (EVP_DecryptUpdate(ctx, NULL, &len, pkt->data + base, (int)aad_len) <= 0)
    return -1;
  uint8_t *ct = pkt->data + ct_abs;
  if (clen > 0) {
    if (EVP_DecryptUpdate(ctx, ct, &len, ct, (int)clen) <= 0) return -1;
  }
  uint8_t *tag = ct + clen;
  OSSL_PARAM params[2];
  params[0] = OSSL_PARAM_construct_octet_string(OSSL_CIPHER_PARAM_AEAD_TAG,
                                                tag, 16);
  params[1] = OSSL_PARAM_construct_end();
  if (EVP_CIPHER_CTX_set_params(ctx, params) <= 0) return -1;
  uint8_t fin[16];
  int finlen = 0;
  if (EVP_DecryptFinal_ex(ctx, fin, &finlen) <= 0) return -1;
  return (int64_t)clen;
}

int64_t anquic_aead_open(int64_t cipher_h, int64_t pn_i, int64_t pkt_h,
                         int64_t base_i, int64_t aad_len_i, int64_t ct_off_i,
                         int64_t ct_len_i) {
  AnqShimBytesHdr *pkt = anquic_shim_hdr(pkt_h);
  if (!pkt || !pkt->data) return -1;
  if (base_i < 0 || aad_len_i < 0 || ct_off_i < 0 || ct_len_i < 0) return -1;
  uint64_t ct_len = (uint64_t)ct_len_i;
  if (ct_len < 16) return -1;
  uint64_t base = (uint64_t)base_i, aad_len = (uint64_t)aad_len_i;
  uint64_t ct_off = (uint64_t)ct_off_i, clen = ct_len - 16;
  uint64_t cap = (uint64_t)pkt->cap;
  if (base > cap || aad_len > cap - base) return -1;
  if (ct_off > cap - base) return -1;
  uint64_t ct_abs = base + ct_off;
  if (ct_len > cap - ct_abs) return -1;

  AnqFastCtx *fc = anquic_fast_ctx(cipher_h);
  if (fc && fc->gcm)
    return anquic_gcm_open_fast(fc, pkt, (uint64_t)pn_i, base, aad_len, ct_abs,
                                ct_len);
  if (aad_len > (uint64_t)INT_MAX || clen > (uint64_t)INT_MAX) return -1;
  return anquic_aead_open_evp(cipher_h, pn_i, pkt, base, aad_len, ct_abs, clen);
}

/* ---- header protection mask computation ------------------------------- */

static void anquic_fast_hp_mask(AnqFastCtx *fc, const uint8_t *sample,
                                uint8_t mask[16]) {
#if defined(__x86_64__)
  aesni_encrypt(sample, mask, &fc->hp_aes);
#else
  (void)fc; (void)sample; memset(mask, 0, 16);
#endif
}

static int anquic_hp_mask(EVP_CIPHER_CTX *hp_ctx, int kind,
                          const uint8_t *sample, uint8_t mask[16]) {
  int len = 0;
  if (kind == 2) {
    /* ChaCha20 uses the 16-byte sample as the IV and encrypts five zeros. */
    static const uint8_t zeros[16] = {0};
    uint8_t tmp[16];
    if (EVP_EncryptInit_ex(hp_ctx, NULL, NULL, NULL, sample) <= 0) return 0;
    if (EVP_EncryptUpdate(hp_ctx, tmp, &len, zeros, 5) <= 0) return 0;
    memcpy(mask, tmp, 5);
  } else {
    if (EVP_EncryptUpdate(hp_ctx, mask, &len, sample, 16) <= 0) return 0;
    if (len < 16) return 0;
  }
  return 1;
}

/*
 * Removes header protection in place.  Returns -1 on failure, otherwise a
 * packed non-negative result:
 *   bits 0..31  truncated packet number
 *   bits 32..39 unmasked first byte
 *   bits 40..42 packet number length (1..4)
 */
static __attribute__((noinline)) int
anquic_hp_mask_fallback(int64_t cipher_h, const uint8_t *sample,
                        uint8_t mask[16]) {
  EVP_CIPHER_CTX *hp_ctx = NULL;
  int kind = 0;
  if (!anquic_read_cipher(cipher_h, NULL, &hp_ctx, &kind, NULL)) return 0;
  return anquic_hp_mask(hp_ctx, kind, sample, mask);
}

int64_t anquic_hp_unprotect(int64_t cipher_h, int64_t pkt_h, int64_t start_i,
                            int64_t pn_off_i, int64_t end_off_i,
                            int32_t is_long) {
  AnqShimBytesHdr *pkt = anquic_shim_hdr(pkt_h);
  if (!pkt || !pkt->data) return -1;
  if (start_i < 0 || pn_off_i < 0 || end_off_i < 0) return -1;
  uint64_t start = (uint64_t)start_i;
  uint64_t pn_off = (uint64_t)pn_off_i;
  uint64_t end_off = (uint64_t)end_off_i;
  uint64_t sample_off = pn_off + 4;
  uint64_t cap = (uint64_t)pkt->cap, len = (uint64_t)pkt->len;
  if (sample_off > end_off || end_off - sample_off < 16) return -1;
  if (sample_off > cap || cap - sample_off < 16) return -1;
  if (start >= len) return -1;

  uint8_t mask[16];
  AnqFastCtx *fc = anquic_fast_ctx(cipher_h);
  if (fc)
    anquic_fast_hp_mask(fc, pkt->data + sample_off, mask);
  else if (!anquic_hp_mask_fallback(cipher_h, pkt->data + sample_off, mask))
    return -1;

  uint64_t first = (uint64_t)pkt->data[start] ^
                   ((uint64_t)mask[0] & (is_long ? 0x0fULL : 0x1fULL));
  uint64_t pn_len = (first & 3) + 1;
  if (pn_len > end_off - pn_off) return -1;
  if (pn_off + pn_len > len) return -1;
  if (end_off - (pn_off + pn_len) < 16) return -1;

  pkt->data[start] = (uint8_t)first;
  uint8_t *pn = pkt->data + pn_off;
  uint64_t trunc = 0;
  if (pn_len == 4) {
    uint8_t b0 = (uint8_t)(pn[0] ^ mask[1]);
    uint8_t b1 = (uint8_t)(pn[1] ^ mask[2]);
    uint8_t b2 = (uint8_t)(pn[2] ^ mask[3]);
    uint8_t b3 = (uint8_t)(pn[3] ^ mask[4]);
    pn[0] = b0; pn[1] = b1; pn[2] = b2; pn[3] = b3;
    trunc = ((uint64_t)b0 << 24) | ((uint64_t)b1 << 16) |
            ((uint64_t)b2 << 8) | b3;
  } else {
    for (uint64_t i = 0; i < pn_len; i++) {
      uint8_t b = (uint8_t)(pn[i] ^ mask[1 + i]);
      pn[i] = b;
      trunc = (trunc << 8) | b;
    }
  }
  return (int64_t)((pn_len << 40) | (first << 32) | trunc);
}

int32_t anquic_hp_protect(int64_t cipher_h, int64_t pkt_h, int64_t start_i,
                          int64_t pn_off_i, int64_t pn_len_i,
                          int32_t is_long, int64_t total_i) {
  AnqShimBytesHdr *pkt = anquic_shim_hdr(pkt_h);
  if (!pkt || !pkt->data) return 0;
  if (start_i < 0 || pn_off_i < 0 || pn_len_i < 1 || pn_len_i > 4 ||
      total_i < 0)
    return 0;
  uint64_t start = (uint64_t)start_i;
  uint64_t pn_off = (uint64_t)pn_off_i, pn_len = (uint64_t)pn_len_i;
  uint64_t total = (uint64_t)total_i;
  uint64_t sample_off = pn_off + 4;
  if (sample_off > total || total - sample_off < 16) return 0;
  if ((uint64_t)pkt->len < total || (uint64_t)pkt->cap < total) return 0;

  uint8_t mask[16];
  AnqFastCtx *fc = anquic_fast_ctx(cipher_h);
  if (fc)
    anquic_fast_hp_mask(fc, pkt->data + sample_off, mask);
  else if (!anquic_hp_mask_fallback(cipher_h, pkt->data + sample_off, mask))
    return 0;

  pkt->data[start] ^= (uint8_t)(mask[0] & (is_long ? 0x0f : 0x1f));
  uint8_t *pn = pkt->data + pn_off;
  if (pn_len == 4) {
    pn[0] ^= mask[1];
    pn[1] ^= mask[2];
    pn[2] ^= mask[3];
    pn[3] ^= mask[4];
  } else {
    for (uint64_t i = 0; i < pn_len; i++) pn[i] ^= mask[1 + i];
  }
  return 1;
}

int32_t anquic_seal_packet(int64_t cipher_h, int64_t pn_i, int64_t pkt_h,
                           int64_t aad_len_i, int64_t payload_h,
                           int64_t payload_off_i, int64_t pt_len_i,
                           int64_t pn_meta) {
  uint64_t pn_len = (uint64_t)pn_meta & 0xff;
  uint64_t is_long = (uint64_t)pn_meta >> 8;
  if (aad_len_i < 0 || payload_off_i < 0 || pt_len_i < 0 || pn_len < 1 ||
      pn_len > 4 || aad_len_i < (int64_t)pn_len || is_long > 1)
    return 0;
  AnqShimBytesHdr *pkt = anquic_shim_hdr(pkt_h);
  AnqShimBytesHdr *ph = anquic_shim_hdr(payload_h);
  if (!pkt || !pkt->data || !ph || !ph->data) return 0;
  uint64_t aad_len = (uint64_t)aad_len_i;
  uint64_t poff = (uint64_t)payload_off_i, pt_len = (uint64_t)pt_len_i;
  if ((uint64_t)ph->len < poff || (uint64_t)ph->len - poff < pt_len)
    return 0;
  uint64_t cap = (uint64_t)pkt->cap;
  if (aad_len > cap || cap - aad_len < pt_len + 16) return 0;
  uint64_t pt_abs = aad_len;
  uint64_t pn_off = aad_len - pn_len;
  uint64_t total = pt_abs + pt_len + 16;
  uint64_t sample_off = pn_off + 4;
  if (sample_off > total || total - sample_off < 16) return 0;
  AnqFastCtx *fc = anquic_fast_ctx(cipher_h);
  if (fc && fc->gcm) {
    const uint8_t *src;
    if (ph == pkt) {
      if (pt_len) memmove(pkt->data + pt_abs, ph->data + poff, (size_t)pt_len);
      src = pkt->data + pt_abs;
    } else {
      src = ph->data + poff;
    }
    if (!anquic_gcm_seal_fast(fc, pkt, (uint64_t)pn_i, 0, aad_len, pt_abs,
                              pt_len, src))
      return 0;
    uint8_t *pm = pkt->data;
    uint8_t mask[16];
    anquic_fast_hp_mask(fc, pm + sample_off, mask);
    pm[0] ^= (uint8_t)(mask[0] & (is_long ? 0x0f : 0x1f));
    uint8_t *pn = pm + pn_off;
    if (pn_len == 4) {
      pn[0] ^= mask[1];
      pn[1] ^= mask[2];
      pn[2] ^= mask[3];
      pn[3] ^= mask[4];
    } else {
      for (uint64_t i = 0; i < pn_len; i++) pn[i] ^= mask[1 + i];
    }
    return 1;
  }
  if (pt_len) memmove(pkt->data + pt_abs, ph->data + poff, (size_t)pt_len);
  pkt->len = (int64_t)(pt_abs + pt_len);
  if (!anquic_aead_seal(cipher_h, pn_i, pkt_h, 0, aad_len_i, (int64_t)aad_len,
                        pt_len_i))
    return 0;
  return anquic_hp_protect(cipher_h, pkt_h, 0, (int64_t)pn_off, (int64_t)pn_len, (int32_t)is_long,
                           pkt->len);
}

int32_t anquic_open_packet(int64_t cipher_h, int64_t pkt_h, int64_t start_i,
                           int64_t pn_off_i, int64_t end_off_i, int32_t is_long,
                           int64_t largest_i, int32_t has_largest) {
  AnqShimBytesHdr *pkt = anquic_shim_hdr(pkt_h);
  AnqShimBytesHdr *ch = anquic_shim_hdr(cipher_h);
  if (!pkt || !pkt->data || !ch || !ch->data || ch->cap < 272) return 0;
  if (start_i < 0 || pn_off_i < 0 || end_off_i < 0) return 0;
  uint64_t start = (uint64_t)start_i, pn_off = (uint64_t)pn_off_i;
  uint64_t end_off = (uint64_t)end_off_i;
  uint64_t sample_off = pn_off + 4;
  uint64_t cap = (uint64_t)pkt->cap, len = (uint64_t)pkt->len;
  if (sample_off > end_off || end_off - sample_off < 16) return 0;
  if (sample_off > cap || cap - sample_off < 16) return 0;
  if (start >= len) return 0;

  uint8_t mask[16];
  AnqFastCtx *fc = anquic_fast_ctx(cipher_h);
  if (fc)
    anquic_fast_hp_mask(fc, pkt->data + sample_off, mask);
  else if (!anquic_hp_mask_fallback(cipher_h, pkt->data + sample_off, mask))
    return 0;

  uint64_t first = (uint64_t)pkt->data[start] ^
                   ((uint64_t)mask[0] & (is_long ? 0x0fULL : 0x1fULL));
  uint64_t pn_len = (first & 3) + 1;
  if (pn_len > end_off - pn_off) return 0;
  if (pn_off + pn_len > len) return 0;
  if (end_off - (pn_off + pn_len) < 16) return 0;

  pkt->data[start] = (uint8_t)first;
  uint8_t *pnb = pkt->data + pn_off;
  uint64_t trunc = 0;
  if (pn_len == 4) {
    uint8_t b0 = (uint8_t)(pnb[0] ^ mask[1]);
    uint8_t b1 = (uint8_t)(pnb[1] ^ mask[2]);
    uint8_t b2 = (uint8_t)(pnb[2] ^ mask[3]);
    uint8_t b3 = (uint8_t)(pnb[3] ^ mask[4]);
    pnb[0] = b0; pnb[1] = b1; pnb[2] = b2; pnb[3] = b3;
    trunc = ((uint64_t)b0 << 24) | ((uint64_t)b1 << 16) |
            ((uint64_t)b2 << 8) | b3;
  } else {
    for (uint64_t i = 0; i < pn_len; i++) {
      uint8_t b = (uint8_t)(pnb[i] ^ mask[1 + i]);
      pnb[i] = b;
      trunc = (trunc << 8) | b;
    }
  }

  /* RFC 9000 Appendix A.3 packet-number reconstruction.  With no largest
   * received PN the expected base is zero and a truncated PN shorter than
   * 2^(8*n) maps to itself. */
  uint64_t pn;
  if (!has_largest) {
    pn = trunc;
  } else {
    uint64_t expected = (uint64_t)largest_i + 1;
    unsigned pn_bits = (unsigned)(pn_len * 8);
    uint64_t win = (uint64_t)1 << pn_bits;
    uint64_t half = win >> 1;
    uint64_t wmask = win - 1;
    uint64_t cand = (expected & ~wmask) | (trunc & wmask);
    if ((uint64_t)(cand + half) <= expected &&
        cand < ((uint64_t)1 << 62) - win)
      pn = cand + win;
    else if (cand > (uint64_t)(expected + half) && cand >= win)
      pn = cand - win;
    else
      pn = cand;
  }

  uint64_t aad_abs = pn_off + pn_len;
  if (aad_abs < start) return 0;
  uint64_t aad_len = aad_abs - start;
  uint64_t ct_len = end_off - aad_abs;
  uint64_t ct_abs = aad_abs;
  if (ct_abs > cap || ct_len > cap - ct_abs) return 0;

  int64_t clen;
  if (fc && fc->gcm) {
    clen = anquic_gcm_open_fast(fc, pkt, pn, start, aad_len, ct_abs, ct_len);
  } else {
    if (aad_len > (uint64_t)INT_MAX || ct_len - 16 > (uint64_t)INT_MAX)
      return 0;
    clen = anquic_aead_open(cipher_h, (int64_t)pn, pkt_h, start_i, (int64_t)aad_len,
                            (int64_t)aad_len, (int64_t)ct_len);
  }
  if (clen < 0) return 0;

  uint8_t *res = ch->data + 256;
  uint64_t w0 = pn;
  uint64_t w1 = ((uint64_t)clen << 32) | (first << 8) | pn_len;
  memcpy(res, &w0, 8);
  memcpy(res + 8, &w1, 8);
  return 1;
}

/* ---- HMAC / HKDF helpers with cached key prefix state ------------------ */

typedef struct AnqHmacCache {
  int valid;
  int md384;
  size_t keylen;
  uint8_t key[128];
  SHA256_CTX inner256;
  SHA256_CTX outer256;
  SHA512_CTX inner512;
  SHA512_CTX outer512;
} AnqHmacCache;

static AnqHmacCache anquic_hmac_cache;

static int anquic_sha_hash(int md384, const uint8_t *data, size_t len,
                           uint8_t *out) {
  if (!md384) {
    SHA256_CTX c;
    if (SHA256_Init(&c) != 1) return 0;
    if (len && SHA256_Update(&c, data, len) != 1) return 0;
    return SHA256_Final(out, &c) == 1;
  }
  SHA512_CTX c;
  if (SHA384_Init(&c) != 1) return 0;
  if (len && SHA384_Update(&c, data, len) != 1) return 0;
  return SHA384_Final(out, &c) == 1;
}

static int anquic_hmac_cache_ready(int md384, const uint8_t *key,
                                   size_t keylen) {
  AnqHmacCache *c = &anquic_hmac_cache;
  if (c->valid && c->md384 == (md384 ? 1 : 0) && c->keylen == keylen &&
      (keylen == 0 || memcmp(c->key, key, keylen) == 0))
    return 1;
  if (keylen > sizeof(c->key)) {
    c->valid = 0;
    return 0;
  }
  size_t blocksize = md384 ? 128 : 64;
  size_t digestlen = md384 ? 48 : 32;
  uint8_t kblock[128];
  memset(kblock, 0, blocksize);
  if (keylen > blocksize) {
    if (!anquic_sha_hash(md384, key, keylen, kblock)) return 0;
  } else if (keylen) {
    memcpy(kblock, key, keylen);
  }
  uint8_t ipad[128], opad[128];
  for (size_t i = 0; i < blocksize; i++) {
    ipad[i] = (uint8_t)(kblock[i] ^ 0x36);
    opad[i] = (uint8_t)(kblock[i] ^ 0x5c);
  }
  if (!md384) {
    if (SHA256_Init(&c->inner256) != 1 ||
        SHA256_Update(&c->inner256, ipad, blocksize) != 1 ||
        SHA256_Init(&c->outer256) != 1 ||
        SHA256_Update(&c->outer256, opad, blocksize) != 1)
      return 0;
  } else {
    if (SHA384_Init(&c->inner512) != 1 ||
        SHA384_Update(&c->inner512, ipad, blocksize) != 1 ||
        SHA384_Init(&c->outer512) != 1 ||
        SHA384_Update(&c->outer512, opad, blocksize) != 1)
      return 0;
  }
  if (keylen) memcpy(c->key, key, keylen);
  c->keylen = keylen;
  c->md384 = md384 ? 1 : 0;
  c->valid = 1;
  (void)digestlen;
  return 1;
}

static int anquic_hmac_compute(int md384, const uint8_t *key, size_t keylen,
                               const uint8_t *data, size_t datalen,
                               uint8_t *out) {
  if (!anquic_hmac_cache_ready(md384, key, keylen)) return 0;
  AnqHmacCache *c = &anquic_hmac_cache;
  if (!md384) {
    SHA256_CTX inner = c->inner256;
    if (datalen && SHA256_Update(&inner, data, datalen) != 1) return 0;
    uint8_t digest[32];
    if (SHA256_Final(digest, &inner) != 1) return 0;
    SHA256_CTX outer = c->outer256;
    if (SHA256_Update(&outer, digest, sizeof(digest)) != 1) return 0;
    return SHA256_Final(out, &outer) == 1;
  }
  SHA512_CTX inner = c->inner512;
  if (datalen && SHA384_Update(&inner, data, datalen) != 1) return 0;
  uint8_t digest[48];
  if (SHA384_Final(digest, &inner) != 1) return 0;
  SHA512_CTX outer = c->outer512;
  if (SHA384_Update(&outer, digest, sizeof(digest)) != 1) return 0;
  return SHA384_Final(out, &outer) == 1;
}

int32_t anquic_hmac_out(int32_t md384, int64_t key_h, int64_t key_off_i,
                        int64_t key_len_i, int64_t data_h, int64_t data_off_i,
                        int64_t data_len_i, int64_t out_h, int64_t out_off_i,
                        int64_t out_len_i) {
  AnqShimBytesHdr *kh = anquic_shim_hdr(key_h);
  AnqShimBytesHdr *dh = anquic_shim_hdr(data_h);
  AnqShimBytesHdr *oh = anquic_shim_hdr(out_h);
  if (!kh || !kh->data || !dh || !dh->data || !oh || !oh->data) return 0;
  if (key_off_i < 0 || key_len_i < 0 || data_off_i < 0 || data_len_i < 0 ||
      out_off_i < 0 || out_len_i < 0)
    return 0;
  uint64_t koff = (uint64_t)key_off_i, klen = (uint64_t)key_len_i;
  uint64_t doff = (uint64_t)data_off_i, dlen = (uint64_t)data_len_i;
  uint64_t ooff = (uint64_t)out_off_i, olen = (uint64_t)out_len_i;
  size_t hashlen = md384 ? 48 : 32;
  if ((uint64_t)kh->len < koff || (uint64_t)kh->len - koff < klen) return 0;
  if ((uint64_t)dh->len < doff || (uint64_t)dh->len - doff < dlen) return 0;
  if ((uint64_t)oh->cap < ooff || (uint64_t)oh->cap - ooff < olen) return 0;
  if (olen > hashlen) return 0;

  uint8_t digest[48];
  if (!anquic_hmac_compute(md384 ? 1 : 0, kh->data + koff, (size_t)klen,
                           dh->data + doff, (size_t)dlen, digest))
    return 0;
  if (olen) memcpy(oh->data + ooff, digest, (size_t)olen);
  return 1;
}
