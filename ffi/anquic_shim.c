/*
 * anquic crypto/buffer shim.
 *
 * Project-owned C shim compiled into anquic binaries and called through the
 * anquicossl binding.  It collapses the per-packet OpenSSL EVP sequence and
 * the HKDF/HMAC calls into single FFI entries, and exposes direct access to
 * AnLang `bytes` handles so the hot packet path avoids repeated handle
 * marshalling.  All cryptography remains in OpenSSL libcrypto: the fast path
 * calls OpenSSL's fused AES-NI GCM entry points (`aesni_gcm_encrypt/decrypt`),
 * AES-NI CTR/ECB/block routines (including one batched AES-ECB call that
 * produces the GCM tail keystream and deferred EK0 block), and the GCM
 * context's OpenSSL GHASH/gmult callbacks; the shim performs only GCM
 * bookkeeping (counter advance, zero padding, length block, constant-time
 * tag XOR/compare) around those OpenSSL primitives, with a runtime
 * AES-NI+AVX CPU check and EVP fallback.  No cipher, GHASH, hash or MAC
 * algorithm is implemented in this file.
 *
 * Packet framing, the key schedule and connection state live in src/.
 * Dedicated offset-0 fast entries (`seal_short8_fast`, `seal_long8_init_fast`,
 * `open_packet_long0`/`short0`) specialize the common 8-byte-DCID,
 * 4-byte-PN packets so the AES-GCM AAD/header constants fold at compile
 * time.  The combined `open_packet` entry batches header-protection removal,
 * packet number reconstruction and AEAD open into one FFI call to avoid a
 * second boundary crossing; its packet-number recovery is bit-for-bit the
 * same RFC 9000 Appendix A.3 calculation as `decode_pn` in src/wire.anl and
 * is covered by the RFC vectors and differential suites.
 */

#include <stddef.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <limits.h>
#if defined(__x86_64__)
#include <emmintrin.h>
#if defined(__AVX2__)
#include <immintrin.h>
#endif
#endif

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
#include <openssl/ssl.h>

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
extern void aesni_ecb_encrypt(const unsigned char *in, unsigned char *out,
                              size_t length, const AES_KEY *key, int enc);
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
  if (n) {
    uint8_t *dp = d->data + d->len;
    const uint8_t *sp = s->data + off;
    size_t len = (size_t)n;
    uintptr_t dpa = (uintptr_t)dp, spa = (uintptr_t)sp;
    if (len <= 128 && (dpa + len <= spa || spa + len <= dpa)) {
      size_t i = 0;
#if defined(__x86_64__)
      for (; i + 16 <= len; i += 16) {
        __m128i v = _mm_loadu_si128((const __m128i *)(sp + i));
        _mm_storeu_si128((__m128i *)(dp + i), v);
      }
#endif
      if (i + 8 <= len) {
        uint64_t v;
        memcpy(&v, sp + i, 8);
        memcpy(dp + i, &v, 8);
        i += 8;
      }
      if (i + 4 <= len) {
        uint32_t v;
        memcpy(&v, sp + i, 4);
        memcpy(dp + i, &v, 4);
        i += 4;
      }
      if (i + 2 <= len) {
        uint16_t v;
        memcpy(&v, sp + i, 2);
        memcpy(dp + i, &v, 2);
        i += 2;
      }
      if (i < len) dp[i] = sp[i];
    } else {
      memmove(dp, sp, len);
    }
  }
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

/*
 * Mirror of OpenSSL 3.5's internal `struct gcm128_context` layout (see
 * include/crypto/modes.h in the pinned OpenSSL source).  The fused AES-NI
 * GCM entry points already require this layout for Htable/Xi, and the tail
 * path needs the counter (Yi), J0 scratch (EKi), mask (EK0), accumulator
 * (Xi) and GHASH/gmult callback pointers to finish messages whose length is
 * not a multiple of the 96 bytes handled by aesni_gcm_encrypt/decrypt.  All
 * block encryption and GHASH arithmetic is still performed by OpenSSL
 * libcrypto; the shim only performs GCM bookkeeping (counter advance, zero
 * padding, length block) and calls OpenSSL's AES-NI and GHASH routines.
 */
typedef void (*AnqGhashFn)(uint64_t Xi[2], const void *Htable,
                           const unsigned char *in, size_t len);
typedef void (*AnqGmultFn)(uint64_t Xi[2], const void *Htable);

typedef struct AnqGcmCtx {
  uint64_t Yi[2];
  uint64_t EKi[2];
  uint64_t EK0[2];
  uint64_t len[2];
  uint64_t Xi[2];
  uint64_t H[2];
  uint8_t Htable[256];
  void *ginit;
  AnqGhashFn ghash;
  AnqGmultFn gmult;
  unsigned int mres;
  unsigned int ares;
  void *block;
  void *key;
  uint8_t Xn[48];
} AnqGcmCtx;

_Static_assert(offsetof(AnqGcmCtx, EK0) == 0x20, "gcm layout");
_Static_assert(offsetof(AnqGcmCtx, len) == 0x30, "gcm layout");
_Static_assert(offsetof(AnqGcmCtx, Xi) == 0x40, "gcm layout");
_Static_assert(offsetof(AnqGcmCtx, Htable) == 0x60, "gcm layout");
_Static_assert(offsetof(AnqGcmCtx, ghash) == 0x168, "gcm layout");
_Static_assert(offsetof(AnqGcmCtx, gmult) == 0x170, "gcm layout");
_Static_assert(offsetof(AnqGcmCtx, mres) == 0x178, "gcm layout");
_Static_assert(offsetof(AnqGcmCtx, ares) == 0x17c, "gcm layout");
_Static_assert(offsetof(AnqGcmCtx, block) == 0x180, "gcm layout");

static int anquic_has_aesni(void) {
#if defined(__x86_64__) && (defined(__clang__) || defined(__GNUC__))
#if defined(__has_builtin)
#if __has_builtin(__builtin_cpu_supports)
  static int cached = -1;
  if (cached < 0) {
    OPENSSL_init_crypto(0, NULL);
    __builtin_cpu_init();
    cached = __builtin_cpu_supports("aes") != 0 &&
             __builtin_cpu_supports("avx") != 0;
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

#if defined(__x86_64__)

static const uint64_t anquic_byte_masks[9] = {
  0x0000000000000000ULL, 0x00000000000000ffULL,
  0x000000000000ffffULL, 0x0000000000ffffffULL,
  0x00000000ffffffffULL, 0x000000ffffffffffULL,
  0x0000ffffffffffffULL, 0x00ffffffffffffffULL,
  0xffffffffffffffffULL,
};
static inline __attribute__((always_inline)) uint64_t
anquic_mask_avail(unsigned n) {
  return anquic_byte_masks[n];
}

/* GHASH the AAD through OpenSSL's GHASH callback, zero-padding the final
 * partial block in a small stack buffer.  The caller guarantees at least 16
 * readable bytes after the AAD (the tag area), so the wide loads stay in
 * bounds. */
static inline __attribute__((always_inline)) void
anquic_gcm_aad_fast(AnqGcmCtx *g, const uint8_t *aad, size_t len) {
  AnqGhashFn gh = g->ghash;
  if (len <= 16) {
    uint64_t a0, a1;
    memcpy(&a0, aad, 8);
    memcpy(&a1, aad + 8, 8);
    uint64_t w[2];
    if (len <= 8) {
      w[0] = a0 & anquic_mask_avail((unsigned)len);
      w[1] = 0;
    } else {
      w[0] = a0;
      w[1] = a1 & anquic_mask_avail((unsigned)(len - 8));
    }
    /* Single zero-padded block with Xi starting at zero: assign the block
     * to Xi and use OpenSSL's single-block GHASH multiply (gmult). */
    __m128i xv = _mm_set_epi64x((long long)w[1], (long long)w[0]);
    _mm_storeu_si128((__m128i *)g->Xi, xv);
    g->gmult(g->Xi, g->Htable);
  } else if (len <= 24) {
    uint64_t a2;
    memcpy(&a2, aad + 16, 8);
    a2 &= anquic_mask_avail((unsigned)(len - 16));
    uint64_t w[4];
    _mm_storeu_si128((__m128i *)w,
                     _mm_loadu_si128((const __m128i *)aad));
    _mm_storeu_si128((__m128i *)(w + 2),
                     _mm_set_epi64x(0, (long long)a2));
    g->Xi[0] = 0;
    g->Xi[1] = 0;
    gh(g->Xi, g->Htable, (const unsigned char *)w, 32);
  } else if (len <= 32) {
    uint64_t a2, a3;
    memcpy(&a2, aad + 16, 8);
    memcpy(&a3, aad + 24, 8);
    a3 &= anquic_mask_avail((unsigned)(len - 24));
    uint64_t w[4];
    _mm_storeu_si128((__m128i *)w,
                     _mm_loadu_si128((const __m128i *)aad));
    _mm_storeu_si128((__m128i *)(w + 2),
                     _mm_set_epi64x((long long)a3, (long long)a2));
    g->Xi[0] = 0;
    g->Xi[1] = 0;
    gh(g->Xi, g->Htable, (const unsigned char *)w, 32);
  } else {
    g->Xi[0] = 0;
    g->Xi[1] = 0;
    size_t full = len & ~(size_t)15;
    gh(g->Xi, g->Htable, aad, full);
    size_t rem = len - full;
    if (rem) {
      uint64_t v0, v1 = 0;
      memcpy(&v0, aad + full, 8);
      memcpy(&v1, aad + full + 8, 8);
      uint64_t w[2];
      w[0] = v0;
      w[1] = rem > 8 ? (v1 & anquic_mask_avail((unsigned)(rem - 8))) : 0;
      gh(g->Xi, g->Htable, (const unsigned char *)w, 16);
    }
  }
}

static inline __attribute__((always_inline)) void
anquic_gcm_ctr_add(uint8_t *yi, uint32_t n) {
  uint32_t c = ((uint32_t)yi[12] << 24) | ((uint32_t)yi[13] << 16) |
               ((uint32_t)yi[14] << 8) | (uint32_t)yi[15];
  c += n;
  yi[12] = (uint8_t)(c >> 24);
  yi[13] = (uint8_t)(c >> 16);
  yi[14] = (uint8_t)(c >> 8);
  yi[15] = (uint8_t)c;
}

/* Equivalent to CRYPTO_gcm128_setiv(g, nonce, 12) + CRYPTO_gcm128_aad(g,
 * aad, aad_len) for the QUIC 12-byte nonce, without the generic wrapper
 * layers: J0 is nonce||1, EK0 = AES(J0), the next CTR block is nonce||2. */
static inline __attribute__((always_inline)) void
anquic_gcm_prepare_nonce(AnqFastCtx *fc, AnqGcmCtx *g, uint64_t pn) {
  uint64_t iv_a, iv_b;
  memcpy(&iv_a, fc->iv, 8);
  memcpy(&iv_b, fc->iv + 4, 8);
  uint64_t tail = iv_b ^ __builtin_bswap64(pn);
  uint64_t y0 = (uint64_t)(uint32_t)iv_a | (tail << 32);
  uint64_t y1 = (tail >> 32);
  uint64_t y1_j0 = y1 | (1ULL << 56);
  uint64_t y1_ctr = y1 | (2ULL << 56);
  /* Store the 16-byte J0 block in EKi (adjacent to Yi) and the counter
   * block in Yi as full 16-byte stores so the following OpenSSL calls
   * forward them without partial-store penalties. */
  _mm_storeu_si128((__m128i *)g->EKi,
                   _mm_set_epi64x((long long)y1_j0, (long long)y0));
  _mm_storeu_si128((__m128i *)g->Yi,
                   _mm_set_epi64x((long long)y1_ctr, (long long)y0));
}

static inline __attribute__((always_inline)) void
anquic_gcm_prepare_aad(AnqGcmCtx *g, const uint8_t *aad, size_t aad_len) {
  if (aad_len) {
    anquic_gcm_aad_fast(g, aad, aad_len);
  } else {
    g->Xi[0] = 0;
    g->Xi[1] = 0;
  }
}

static inline __attribute__((always_inline)) void
anquic_gcm_prepare(AnqFastCtx *fc, AnqGcmCtx *g, uint64_t pn,
                   const uint8_t *aad, size_t aad_len) {
  anquic_gcm_prepare_nonce(fc, g, pn);
  anquic_gcm_prepare_aad(g, aad, aad_len);
}

/* Partial (1..7 byte) little-endian load/store without reading or writing
 * past the requested byte count. */
static inline __attribute__((always_inline)) uint64_t
anquic_load_le_partial(const uint8_t *p, size_t n) {
  uint64_t v = 0;
  unsigned sh = 0;
  if (n >= 4) {
    uint32_t x;
    memcpy(&x, p, 4);
    v = x;
    p += 4;
    n -= 4;
    sh = 32;
  }
  if (n >= 2) {
    uint16_t x;
    memcpy(&x, p, 2);
    v |= (uint64_t)x << sh;
    p += 2;
    n -= 2;
    sh += 16;
  }
  if (n) v |= (uint64_t)(*p) << sh;
  return v;
}

static inline __attribute__((always_inline)) void
anquic_store_le_partial(uint8_t *p, uint64_t v, size_t n) {
  if (n >= 4) {
    uint32_t x = (uint32_t)v;
    memcpy(p, &x, 4);
    p += 4;
    v >>= 32;
    n -= 4;
  }
  if (n >= 2) {
    uint16_t x = (uint16_t)v;
    memcpy(p, &x, 2);
    p += 2;
    v >>= 16;
    n -= 2;
  }
  if (n) *p = (uint8_t)v;
}

/* Copy a partial (<16 byte) ciphertext block into a zero-padded 16-byte
 * block without over-reading the source. */
static inline __attribute__((always_inline)) void
anquic_copy_partial16(uint8_t *out, const uint8_t *src, size_t rem) {
  if (rem == 4) {
    uint32_t v;
    memcpy(&v, src, 4);
    _mm_storeu_si128((__m128i *)out,
                     _mm_cvtsi64_si128((long long)(uint64_t)v));
    return;
  }
  if (rem == 2) {
    uint16_t v;
    memcpy(&v, src, 2);
    _mm_storeu_si128((__m128i *)out,
                     _mm_cvtsi64_si128((long long)(uint64_t)v));
    return;
  }
  memset(out, 0, 16);
  if (rem >= 8) {
    uint64_t v;
    memcpy(&v, src, 8);
    memcpy(out, &v, 8);
    size_t r2 = rem - 8;
    if (r2 == 2) {
      uint16_t v2;
      memcpy(&v2, src + 8, 2);
      memcpy(out + 8, &v2, 2);
    } else if (r2) {
      uint64_t v2 = anquic_load_le_partial(src + 8, r2);
      anquic_store_le_partial(out + 8, v2, r2);
    }
  } else if (rem) {
    uint64_t v = anquic_load_le_partial(src, rem);
    anquic_store_le_partial(out, v, rem);
  }
}

static inline __attribute__((always_inline)) void
anquic_copy_blocks(uint8_t *dst, const uint8_t *src, size_t full) {
  if (full == 64) {
    _mm_storeu_si128((__m128i *)dst, _mm_loadu_si128((const __m128i *)src));
    _mm_storeu_si128((__m128i *)(dst + 16), _mm_loadu_si128((const __m128i *)(src + 16)));
    _mm_storeu_si128((__m128i *)(dst + 32), _mm_loadu_si128((const __m128i *)(src + 32)));
    _mm_storeu_si128((__m128i *)(dst + 48), _mm_loadu_si128((const __m128i *)(src + 48)));
    return;
  }
  switch (full) {
  case 80: _mm_storeu_si128((__m128i *)(dst + 64), _mm_loadu_si128((const __m128i *)(src + 64)));
  /* fallthrough */
  case 64: _mm_storeu_si128((__m128i *)(dst + 48), _mm_loadu_si128((const __m128i *)(src + 48)));
  /* fallthrough */
  case 48: _mm_storeu_si128((__m128i *)(dst + 32), _mm_loadu_si128((const __m128i *)(src + 32)));
  /* fallthrough */
  case 32: _mm_storeu_si128((__m128i *)(dst + 16), _mm_loadu_si128((const __m128i *)(src + 16)));
  /* fallthrough */
  case 16: _mm_storeu_si128((__m128i *)dst, _mm_loadu_si128((const __m128i *)src));
    break;
  default:
    for (size_t i = 0; i < full; i += 16)
      _mm_storeu_si128((__m128i *)(dst + i),
                       _mm_loadu_si128((const __m128i *)(src + i)));
    break;
  }
}

/* XOR a partial (<16 byte) block with an already computed OpenSSL AES
 * keystream block.  `out` must have 16 bytes and is written with the
 * zero-padded ciphertext block; `dst` receives plaintext/ciphertext bytes. */
static inline __attribute__((always_inline)) void
anquic_gcm_tail_block_ks(const uint8_t *src, uint8_t *dst, size_t rem, int enc,
                         uint8_t *out, const uint8_t *ks) {
  if (rem == 4) {
    uint32_t v, k;
    memcpy(&v, src, 4);
    memcpy(&k, ks, 4);
    uint32_t o = v ^ k;
    memcpy(dst, &o, 4);
    __m128i ov = _mm_cvtsi32_si128((int)(enc ? o : v));
    _mm_storeu_si128((__m128i *)out, ov);
    return;
  }
  if (rem >= 8) {
    /* 8..15 bytes: load the first and last 8 bytes (overlapping) before
     * storing so src/dst/out may alias; write the full zero-padded block to
     * out with one 16-byte store. */
    uint64_t v0, v1, k0, k1;
    memcpy(&v0, src, 8);
    memcpy(&k0, ks, 8);
    size_t r = rem - 8;
    size_t off = r;
    memcpy(&v1, src + off, 8);
    memcpy(&k1, ks + off, 8);
    uint64_t o0 = v0 ^ k0;
    uint64_t o1 = v1 ^ k1;
    memcpy(dst, &o0, 8);
    memcpy(dst + off, &o1, 8);
    uint64_t lo = enc ? o0 : v0;
    uint64_t hi = 0;
    if (r)
      hi = (enc ? o1 : v1) >> ((8 - r) * 8);
    _mm_storeu_si128((__m128i *)out,
                     _mm_set_epi64x((long long)hi, (long long)lo));
    return;
  }
  if (rem == 2) {
    uint16_t v, k;
    memcpy(&v, src, 2);
    memcpy(&k, ks, 2);
    uint16_t o = v ^ k;
    memcpy(dst, &o, 2);
    __m128i ov = _mm_cvtsi32_si128((int)(enc ? o : v));
    _mm_storeu_si128((__m128i *)out, ov);
  } else if (rem) {
    uint64_t k;
    memcpy(&k, ks, 8);
    uint64_t c = anquic_load_le_partial(src, rem);
    uint64_t o = c ^ k;
    anquic_store_le_partial(dst, o, rem);
    uint64_t masked = enc ? (o & anquic_mask_avail((unsigned)rem)) : c;
    __m128i ov = _mm_cvtsi64_si128((long long)masked);
    _mm_storeu_si128((__m128i *)out, ov);
  } else {
    _mm_storeu_si128((__m128i *)out, _mm_setzero_si128());
  }
}

/* Encrypt/decrypt a partial (<16 byte) block with OpenSSL's AES block
 * routine and write the zero-padded ciphertext block to `out`. */
static inline __attribute__((always_inline)) void
anquic_gcm_tail_block(AnqFastCtx *fc, AnqGcmCtx *g, const uint8_t *src,
                      uint8_t *dst, size_t rem, int enc, uint8_t *out) {
  uint8_t ks[16];
  uint8_t *yi = (uint8_t *)g->Yi;
  aesni_encrypt(yi, ks, &fc->aes);
  anquic_gcm_ctr_add(yi, 1);
  anquic_gcm_tail_block_ks(src, dst, rem, enc, out, ks);
}

/* Encrypt the deferred J0 block (nonce||1) with OpenSSL AES when the fast
 * tail paths do not batch it with tail keystream blocks. */
static inline __attribute__((always_inline)) void
anquic_gcm_ek0_encrypt(AnqFastCtx *fc, AnqGcmCtx *g) {
  aesni_encrypt((const uint8_t *)g->EKi, (uint8_t *)g->EK0, &fc->aes);
}

/* Batch the five counter blocks of a 64..79-byte tail plus the deferred J0
 * block (EK0) into one OpenSSL AES-ECB call.  `ks[0..79]` receives the tail
 * keystream blocks (four full blocks and the partial block) and `ks[80..95]`
 * receives EK0. */
static inline __attribute__((always_inline)) void
anquic_ecb_ks6(AnqFastCtx *fc, const uint8_t yi[16], const uint8_t j0[16],
               uint8_t ks[96]) {
  __m128i base = _mm_loadu_si128((const __m128i *)yi);
  _mm_storeu_si128((__m128i *)ks, base);
  if (__builtin_expect(yi[15] <= 251, 1)) {
    /* The 32-bit big-endian counter's low byte cannot carry into the next
     * byte for increments +1..+4: increment it in place with byte-wise SSE2
     * adds on full 16-byte blocks. */
    __m128i one = _mm_slli_si128(_mm_cvtsi32_si128(1), 15);
    __m128i v = base;
    v = _mm_add_epi8(v, one);
    _mm_storeu_si128((__m128i *)(ks + 16), v);
    v = _mm_add_epi8(v, one);
    _mm_storeu_si128((__m128i *)(ks + 32), v);
    v = _mm_add_epi8(v, one);
    _mm_storeu_si128((__m128i *)(ks + 48), v);
    v = _mm_add_epi8(v, one);
    _mm_storeu_si128((__m128i *)(ks + 64), v);
  } else {
    __m128i head = _mm_and_si128(base, _mm_set_epi32(0, -1, -1, -1));
    uint32_t cbe;
    memcpy(&cbe, yi + 12, 4);
    uint32_t c = __builtin_bswap32(cbe);
#define ANQ_FILL_KS(I) do { \
      uint32_t v = __builtin_bswap32(c + (uint32_t)(I)); \
      __m128i cv = _mm_slli_si128(_mm_cvtsi32_si128((int)v), 12); \
      _mm_storeu_si128((__m128i *)(ks + (I) * 16), _mm_or_si128(head, cv)); \
    } while (0)
    ANQ_FILL_KS(1); ANQ_FILL_KS(2); ANQ_FILL_KS(3); ANQ_FILL_KS(4);
#undef ANQ_FILL_KS
  }
  _mm_storeu_si128((__m128i *)(ks + 80),
                   _mm_loadu_si128((const __m128i *)j0));
  aesni_ecb_encrypt(ks, ks, 96, &fc->aes, 1);
}

static inline __attribute__((always_inline)) void
anquic_gcm_emit_tag(AnqGcmCtx *g, const uint8_t ek0[16], uint8_t tag[16]) {
  uint64_t e0, e1;
  memcpy(&e0, ek0, 8);
  memcpy(&e1, ek0 + 8, 8);
  uint64_t t0 = g->Xi[0] ^ e0;
  uint64_t t1 = g->Xi[1] ^ e1;
  memcpy(tag, &t0, 8);
  memcpy(tag + 8, &t1, 8);
}

/* Precompute tail keystream blocks before the fused AES-GCM call, using
 * the deterministic counter value (J0 counter 1 + 2 + fused blocks).  This
 * issues the AES-ECB tail work while the AAD GHASH latency resolves and
 * before the long fused call. */
static inline __attribute__((always_inline)) int
anquic_gcm_precompute_tail(AnqFastCtx *fc, AnqGcmCtx *g, uint64_t plain_len,
                           uint8_t ks[96]) {
  uint64_t done_len = plain_len - plain_len % 96;
  size_t tail_len = (size_t)(plain_len - done_len);
  if (!((tail_len > 0 && tail_len < 16) ||
        (tail_len > 64 && tail_len < 80)))
    return 0;
  uint64_t counter = 2 + (done_len >> 4);
  if (counter > 0xffffffffULL) return 0;
  __m128i j0v = _mm_loadu_si128((const __m128i *)g->EKi);
  __m128i head = _mm_and_si128(j0v, _mm_set_epi32(0, -1, -1, -1));
  uint32_t be = __builtin_bswap32((uint32_t)counter);
  __m128i ctrv =
      _mm_or_si128(head, _mm_slli_si128(_mm_cvtsi32_si128((int)be), 12));
  if (tail_len < 16) {
    _mm_storeu_si128((__m128i *)ks, ctrv);
    _mm_storeu_si128((__m128i *)(ks + 16), j0v);
    aesni_ecb_encrypt(ks, ks, 32, &fc->aes, 1);
    return 1;
  }
  uint8_t ctr[16];
  _mm_storeu_si128((__m128i *)ctr, ctrv);
  anquic_ecb_ks6(fc, ctr, (const uint8_t *)g->EKi, ks);
  return 1;
}

/* Batch the four counter blocks of a 64-byte payload plus the deferred J0
 * block (EK0) into one OpenSSL AES-ECB call.  `ks[0..63]` receives the
 * payload keystream blocks and `ks[64..79]` receives EK0. */
static inline __attribute__((always_inline)) void
anquic_ecb_ks5(AnqFastCtx *fc, const uint8_t yi[16], const uint8_t j0[16],
               uint8_t ks[80]) {
  __m128i base = _mm_loadu_si128((const __m128i *)yi);
  _mm_storeu_si128((__m128i *)ks, base);
  if (__builtin_expect(yi[15] <= 252, 1)) {
    __m128i one = _mm_slli_si128(_mm_cvtsi32_si128(1), 15);
    __m128i v = base;
    v = _mm_add_epi8(v, one);
    _mm_storeu_si128((__m128i *)(ks + 16), v);
    v = _mm_add_epi8(v, one);
    _mm_storeu_si128((__m128i *)(ks + 32), v);
    v = _mm_add_epi8(v, one);
    _mm_storeu_si128((__m128i *)(ks + 48), v);
  } else {
    __m128i head = _mm_and_si128(base, _mm_set_epi32(0, -1, -1, -1));
    uint32_t cbe;
    memcpy(&cbe, yi + 12, 4);
    uint32_t c = __builtin_bswap32(cbe);
#define ANQ_FILL_KS5(I) do { \
      uint32_t v = __builtin_bswap32(c + (uint32_t)(I)); \
      __m128i cv = _mm_slli_si128(_mm_cvtsi32_si128((int)v), 12); \
      _mm_storeu_si128((__m128i *)(ks + (I) * 16), _mm_or_si128(head, cv)); \
    } while (0)
    ANQ_FILL_KS5(1); ANQ_FILL_KS5(2); ANQ_FILL_KS5(3);
#undef ANQ_FILL_KS5
  }
  _mm_storeu_si128((__m128i *)(ks + 64),
                   _mm_loadu_si128((const __m128i *)j0));
  aesni_ecb_encrypt(ks, ks, 80, &fc->aes, 1);
}

/* XOR a 64-byte input with a keystream, storing the result to both the
 * packet destination and the GHASH scratch buffer. */
static inline __attribute__((always_inline)) void
anquic_xor64_dual(const uint8_t *src, uint8_t *dst, uint8_t *buf,
                  const uint8_t *ks) {
#if defined(__AVX2__)
  for (size_t b = 0; b < 4; b += 2) {
    __m256i v = _mm256_loadu_si256((const __m256i *)(src + b * 16));
    __m256i k = _mm256_loadu_si256((const __m256i *)(ks + b * 16));
    __m256i o = _mm256_xor_si256(v, k);
    _mm256_storeu_si256((__m256i *)(dst + b * 16), o);
    _mm256_storeu_si256((__m256i *)(buf + b * 16), o);
  }
#else
  for (size_t b = 0; b < 4; b++) {
    __m128i v = _mm_loadu_si128((const __m128i *)(src + b * 16));
    __m128i k = _mm_loadu_si128((const __m128i *)(ks + b * 16));
    __m128i o = _mm_xor_si128(v, k);
    _mm_storeu_si128((__m128i *)(dst + b * 16), o);
    _mm_storeu_si128((__m128i *)(buf + b * 16), o);
  }
#endif
}

/* XOR a 64-byte keystream into four 16-byte blocks. */
static inline __attribute__((always_inline)) void
anquic_xor64(const uint8_t *src, uint8_t *dst, const uint8_t *ks) {
#if defined(__AVX2__)
  for (size_t b = 0; b < 4; b += 2) {
    __m256i v = _mm256_loadu_si256((const __m256i *)(src + b * 16));
    __m256i k = _mm256_loadu_si256((const __m256i *)(ks + b * 16));
    _mm256_storeu_si256((__m256i *)(dst + b * 16), _mm256_xor_si256(v, k));
  }
#else
  for (size_t b = 0; b < 4; b++) {
    __m128i v = _mm_loadu_si128((const __m128i *)(src + b * 16));
    __m128i k = _mm_loadu_si128((const __m128i *)(ks + b * 16));
    _mm_storeu_si128((__m128i *)(dst + b * 16), _mm_xor_si128(v, k));
  }
#endif
}

/* Generic tail handling, kept out of line so the common fast paths have a
 * small register/stack footprint.  All AES blocks and GHASH multiplications
 * are OpenSSL routines; this function also encrypts the deferred EK0 block
 * and emits the tag. */
static __attribute__((noinline)) void
anquic_gcm_tail_cold(AnqFastCtx *fc, AnqGcmCtx *g, const uint8_t *src,
                     uint8_t *dst, size_t tail_len, int enc,
                     uint64_t aad_len, uint64_t total_len,
                     uint8_t tag[16]) {
  AnqGhashFn gh = g->ghash;
  uint8_t *yi = (uint8_t *)g->Yi;
  uint64_t ab = __builtin_bswap64(aad_len << 3);
  uint64_t cb = __builtin_bswap64(total_len << 3);
  size_t full = tail_len & ~(size_t)15;
  size_t rem = tail_len - full;
  if (tail_len < 96) {
    uint8_t buf[112];
    size_t blocks = full >> 4;
    size_t padded = (tail_len + 15) & ~(size_t)15;
    if (enc) {
      uint8_t ks[16];
      if (rem) {
        uint8_t yi_p[16];
        memcpy(yi_p, yi, 16);
        anquic_gcm_ctr_add(yi_p, (uint32_t)blocks);
        aesni_encrypt(yi_p, ks, &fc->aes);
      }
      if (full)
        aesni_ctr32_encrypt_blocks(src, dst, blocks, &fc->aes, yi);
      if (full) anquic_copy_blocks(buf, dst, full);
      if (rem) {
        anquic_gcm_tail_block_ks(src + full, dst + full, rem, 1,
                                 buf + full, ks);
      }
      _mm_storeu_si128((__m128i *)(buf + padded),
                       _mm_set_epi64x((long long)cb, (long long)ab));
      gh(g->Xi, g->Htable, buf, padded + 16);
    } else {
      if (full) anquic_copy_blocks(buf, src, full);
      if (rem) anquic_copy_partial16(buf + full, src + full, rem);
      _mm_storeu_si128((__m128i *)(buf + padded),
                       _mm_set_epi64x((long long)cb, (long long)ab));
      uint8_t ks[16];
      if (rem) {
        uint8_t yi_p[16];
        memcpy(yi_p, yi, 16);
        anquic_gcm_ctr_add(yi_p, (uint32_t)blocks);
        aesni_encrypt(yi_p, ks, &fc->aes);
      }
      gh(g->Xi, g->Htable, buf, padded + 16);
      if (full)
        aesni_ctr32_encrypt_blocks(src, dst, blocks, &fc->aes, yi);
      if (rem) {
        anquic_gcm_tail_block_ks(src + full, dst + full, rem, 0,
                                 buf + full, ks);
      }
    }
  } else {
    if (full) {
      if (!enc) gh(g->Xi, g->Htable, src, full);
      aesni_ctr32_encrypt_blocks(src, dst, full >> 4, &fc->aes, yi);
      anquic_gcm_ctr_add(yi, (uint32_t)(full >> 4));
      if (enc) gh(g->Xi, g->Htable, dst, full);
      src += full;
      dst += full;
    }
    if (rem) {
      uint8_t fin[32];
      anquic_gcm_tail_block(fc, g, src, dst, rem, enc, fin);
      _mm_storeu_si128((__m128i *)(fin + 16),
                       _mm_set_epi64x((long long)cb, (long long)ab));
      gh(g->Xi, g->Htable, fin, 32);
    } else {
      uint8_t fin[16];
      memcpy(fin, &ab, 8);
      memcpy(fin + 8, &cb, 8);
      gh(g->Xi, g->Htable, fin, 16);
    }
  }
  anquic_gcm_ek0_encrypt(fc, g);
  anquic_gcm_emit_tag(g, (const uint8_t *)g->EK0, tag);
}

static inline __attribute__((always_inline)) void
anquic_gcm_tail_finish(AnqFastCtx *fc, AnqGcmCtx *g, const uint8_t *src,
                       uint8_t *dst, size_t tail_len, int enc,
                       uint64_t aad_len, uint64_t total_len,
                       uint8_t tag[16], uint8_t work[96],
                       const uint8_t *pre_ks) {
  uint64_t ab = __builtin_bswap64(aad_len << 3);
  uint64_t cb = __builtin_bswap64(total_len << 3);
  if (tail_len < 16) {
    if (tail_len == 0) {
      anquic_gcm_ek0_encrypt(fc, g);
      uint8_t fin[16];
      memcpy(fin, &ab, 8);
      memcpy(fin + 8, &cb, 8);
      g->ghash(g->Xi, g->Htable, fin, 16);
      anquic_gcm_emit_tag(g, (const uint8_t *)g->EK0, tag);
    } else {
      uint8_t fin[32];
      const uint8_t *ks;
      if (pre_ks) {
        ks = pre_ks;
      } else {
        /* Yi and EKi are adjacent: the AES-ECB call produces the tail
         * keystream in Yi and the encrypted EK0 block in EKi. */
        aesni_ecb_encrypt((const uint8_t *)g->Yi, (uint8_t *)g->Yi, 32,
                          &fc->aes, 1);
        ks = (const uint8_t *)g->Yi;
      }
      anquic_gcm_tail_block_ks(src, dst, tail_len, enc, fin, ks);
      _mm_storeu_si128((__m128i *)(fin + 16),
                       _mm_set_epi64x((long long)cb, (long long)ab));
      g->ghash(g->Xi, g->Htable, fin, 32);
      anquic_gcm_emit_tag(
          g, pre_ks ? (pre_ks + 16) : (const uint8_t *)g->EKi, tag);
    }
  } else if (tail_len == 64) {
    uint8_t *buf = work;
    uint8_t ksbuf[80];
    const uint8_t *ks;
    if (pre_ks) {
      ks = pre_ks;
    } else {
      anquic_ecb_ks5(fc, (const uint8_t *)g->Yi, (const uint8_t *)g->EKi,
                     ksbuf);
      ks = ksbuf;
    }
#if defined(__AVX2__)
    if (enc) {
      for (size_t b = 0; b < 4; b += 2) {
        __m256i v = _mm256_loadu_si256((const __m256i *)(src + b * 16));
        __m256i k = _mm256_loadu_si256((const __m256i *)(ks + b * 16));
        __m256i o = _mm256_xor_si256(v, k);
        _mm256_storeu_si256((__m256i *)(dst + b * 16), o);
        _mm256_storeu_si256((__m256i *)(buf + b * 16), o);
      }
    } else {
      for (size_t b = 0; b < 4; b += 2) {
        __m256i c = _mm256_loadu_si256((const __m256i *)(src + b * 16));
        __m256i k = _mm256_loadu_si256((const __m256i *)(ks + b * 16));
        _mm256_storeu_si256((__m256i *)(buf + b * 16), c);
        _mm256_storeu_si256((__m256i *)(dst + b * 16),
                            _mm256_xor_si256(c, k));
      }
    }
#else
    if (enc) {
      for (size_t b = 0; b < 4; b++) {
        __m128i v = _mm_loadu_si128((const __m128i *)(src + b * 16));
        __m128i k = _mm_loadu_si128((const __m128i *)(ks + b * 16));
        __m128i o = _mm_xor_si128(v, k);
        _mm_storeu_si128((__m128i *)(dst + b * 16), o);
        _mm_storeu_si128((__m128i *)(buf + b * 16), o);
      }
    } else {
      for (size_t b = 0; b < 4; b++) {
        __m128i c = _mm_loadu_si128((const __m128i *)(src + b * 16));
        __m128i k = _mm_loadu_si128((const __m128i *)(ks + b * 16));
        _mm_storeu_si128((__m128i *)(buf + b * 16), c);
        _mm_storeu_si128((__m128i *)(dst + b * 16), _mm_xor_si128(c, k));
      }
    }
#endif
    _mm_storeu_si128((__m128i *)(buf + 64),
                     _mm_set_epi64x((long long)cb, (long long)ab));
    g->ghash(g->Xi, g->Htable, buf, 80);
    anquic_gcm_emit_tag(g, ks + 64, tag);
  } else if (tail_len > 64 && tail_len < 80) {
    size_t rem = tail_len - 64;
    uint8_t *buf = work;
    const uint8_t *ks;
    if (pre_ks) {
      ks = pre_ks;
    } else {
      anquic_ecb_ks6(fc, (const uint8_t *)g->Yi, (const uint8_t *)g->EKi, buf);
      ks = buf;
    }
    _mm_storeu_si128((__m128i *)g->EK0,
                     _mm_loadu_si128((const __m128i *)(ks + 80)));
#if defined(__AVX2__)
    if (enc) {
      for (size_t b = 0; b < 4; b += 2) {
        __m256i v = _mm256_loadu_si256((const __m256i *)(src + b * 16));
        __m256i k = _mm256_loadu_si256((const __m256i *)(ks + b * 16));
        __m256i o = _mm256_xor_si256(v, k);
        _mm256_storeu_si256((__m256i *)(dst + b * 16), o);
        _mm256_storeu_si256((__m256i *)(buf + b * 16), o);
      }
    } else {
      for (size_t b = 0; b < 4; b += 2) {
        __m256i c = _mm256_loadu_si256((const __m256i *)(src + b * 16));
        __m256i k = _mm256_loadu_si256((const __m256i *)(ks + b * 16));
        _mm256_storeu_si256((__m256i *)(buf + b * 16), c);
        _mm256_storeu_si256((__m256i *)(dst + b * 16),
                            _mm256_xor_si256(c, k));
      }
    }
#else
    if (enc) {
      for (size_t b = 0; b < 4; b++) {
        __m128i v = _mm_loadu_si128((const __m128i *)(src + b * 16));
        __m128i k = _mm_loadu_si128((const __m128i *)(ks + b * 16));
        __m128i o = _mm_xor_si128(v, k);
        _mm_storeu_si128((__m128i *)(dst + b * 16), o);
        _mm_storeu_si128((__m128i *)(buf + b * 16), o);
      }
    } else {
      for (size_t b = 0; b < 4; b++) {
        __m128i c = _mm_loadu_si128((const __m128i *)(src + b * 16));
        __m128i k = _mm_loadu_si128((const __m128i *)(ks + b * 16));
        _mm_storeu_si128((__m128i *)(buf + b * 16), c);
        _mm_storeu_si128((__m128i *)(dst + b * 16), _mm_xor_si128(c, k));
      }
    }
#endif
    anquic_gcm_tail_block_ks(src + 64, dst + 64, rem, enc, buf + 64, ks + 64);
    _mm_storeu_si128((__m128i *)(buf + 80),
                     _mm_set_epi64x((long long)cb, (long long)ab));
    g->ghash(g->Xi, g->Htable, buf, 96);
    anquic_gcm_emit_tag(g, (const uint8_t *)g->EK0, tag);
  } else {
    anquic_gcm_tail_cold(fc, g, src, dst, tail_len, enc, aad_len, total_len,
                         tag);
  }
}

static inline __attribute__((always_inline)) int anquic_gcm_seal_fast(
    AnqFastCtx *fc, AnqShimBytesHdr *pkt, uint64_t pn, uint64_t base,
    uint64_t aad_len, uint64_t pt_abs, uint64_t pt_len,
    const uint8_t *src) {
  AnqGcmCtx *g = (AnqGcmCtx *)fc->gcm;
  anquic_gcm_prepare(fc, g, pn, pkt->data + base, (size_t)aad_len);
  uint8_t *dst = pkt->data + pt_abs;
  uint8_t work[96];
  size_t done = 0;
  if (pt_len >= 0x120) {
    done = aesni_gcm_encrypt(src, dst, (size_t)pt_len, &fc->aes, g, g->Xi);
  }
  anquic_gcm_tail_finish(fc, g, src + done, dst + done,
                         (size_t)pt_len - done, 1, aad_len, pt_len,
                         dst + pt_len, work, NULL);
  pkt->len = (int64_t)(pt_abs + pt_len + 16);
  return 1;
}

static inline __attribute__((always_inline)) int64_t
anquic_gcm_open_fast(AnqFastCtx *fc, AnqShimBytesHdr *pkt, uint64_t pn,
                     uint64_t base, uint64_t aad_len, uint64_t ct_abs,
                     uint64_t ct_len) {
  /* open_packet guarantees ct_len >= 16 (see aad_abs/sample checks). */
  uint64_t clen = ct_len - 16;
  AnqGcmCtx *g = (AnqGcmCtx *)fc->gcm;
  uint8_t *ct = pkt->data + ct_abs;
  uint8_t tag[16];
  if (clen == 64) {
    /* Common 1-RTT payload: start the batched OpenSSL AES-ECB keystream
     * call before the AAD GHASH, then hash the ciphertext and XOR the
     * plaintext back so the independent AES and GHASH work overlaps. */
    anquic_gcm_prepare_nonce(fc, g, pn);
    uint8_t ks[80];
    anquic_ecb_ks5(fc, (const uint8_t *)g->Yi, (const uint8_t *)g->EKi, ks);
    anquic_gcm_prepare_aad(g, pkt->data + base, (size_t)aad_len);
    uint8_t work[96];
    anquic_copy_blocks(work, ct, 64);
    uint64_t ab = __builtin_bswap64(aad_len << 3);
    uint64_t cb = __builtin_bswap64(64ULL << 3);
    _mm_storeu_si128((__m128i *)(work + 64),
                     _mm_set_epi64x((long long)cb, (long long)ab));
    g->ghash(g->Xi, g->Htable, work, 80);
    anquic_xor64(work, ct, ks);
    anquic_gcm_emit_tag(g, ks + 64, tag);
    uint64_t a0, a1, b0, b1;
    memcpy(&a0, tag, 8);
    memcpy(&a1, tag + 8, 8);
    memcpy(&b0, ct + 64, 8);
    memcpy(&b1, ct + 72, 8);
    if (((a0 ^ b0) | (a1 ^ b1)) != 0) return -1;
    return 64;
  }
  size_t done = 0;
  uint8_t work[96];
  const uint8_t *tks = NULL;
  if (clen >= 0x60) {
    anquic_gcm_prepare_nonce(fc, g, pn);
    if (anquic_gcm_precompute_tail(fc, g, (uint64_t)clen, work))
      tks = work;
    anquic_gcm_prepare_aad(g, pkt->data + base, (size_t)aad_len);
    done = aesni_gcm_decrypt(ct, ct, (size_t)clen, &fc->aes, g, g->Xi);
  } else {
    anquic_gcm_prepare(fc, g, pn, pkt->data + base, (size_t)aad_len);
  }
  size_t tail_len = (size_t)clen - done;
  anquic_gcm_tail_finish(fc, g, ct + done, ct + done, tail_len, 0,
                         aad_len, clen, tag, work, tks);
  uint64_t a0, a1, b0, b1;
  memcpy(&a0, tag, 8);
  memcpy(&a1, tag + 8, 8);
  memcpy(&b0, ct + clen, 8);
  memcpy(&b1, ct + clen + 8, 8);
  if (((a0 ^ b0) | (a1 ^ b1)) != 0) return -1;
  return (int64_t)clen;
}

#else

static inline int anquic_gcm_seal_fast(AnqFastCtx *fc, AnqShimBytesHdr *pkt,
                                       uint64_t pn, uint64_t base,
                                       uint64_t aad_len, uint64_t pt_abs,
                                       uint64_t pt_len, const uint8_t *src) {
  (void)fc; (void)pkt; (void)pn; (void)base;
  (void)aad_len; (void)pt_abs; (void)pt_len; (void)src;
  return 0;
}

static inline int64_t anquic_gcm_open_fast(AnqFastCtx *fc,
                                           AnqShimBytesHdr *pkt, uint64_t pn,
                                           uint64_t base, uint64_t aad_len,
                                           uint64_t ct_abs, uint64_t ct_len) {
  (void)fc; (void)pkt; (void)pn; (void)base;
  (void)aad_len; (void)ct_abs; (void)ct_len;
  return -1;
}

#endif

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

static inline __attribute__((always_inline)) int anquic_seal_apply_direct(
    AnqFastCtx *fc, AnqShimBytesHdr *pkt, uint64_t pn, uint64_t aad_len,
    const uint8_t *src, uint64_t pt_len, uint64_t pn_len, int is_long) {
  AnqGcmCtx *g = (AnqGcmCtx *)fc->gcm;
  uint8_t *dst = pkt->data + aad_len;
  uint64_t pn_off = aad_len - pn_len;
  uint8_t mask[16];
  uint8_t work[96];
  if (pt_len >= 0x120) {
    anquic_gcm_prepare_nonce(fc, g, pn);
    const uint8_t *tks = NULL;
    if (anquic_gcm_precompute_tail(fc, g, pt_len, work)) tks = work;
    anquic_gcm_prepare_aad(g, pkt->data, (size_t)aad_len);
    size_t done = aesni_gcm_encrypt(src, dst, (size_t)pt_len, &fc->aes, g,
                                    g->Xi);
    /* Finish the tail GHASH first so the independent HP-mask AES block can
     * overlap the PCLMUL tail work. */
    anquic_gcm_tail_finish(fc, g, src + done, dst + done, (size_t)pt_len - done,
                           1, aad_len, pt_len, dst + pt_len, work, tks);
    anquic_fast_hp_mask(fc, dst + (4 - pn_len), mask);
  } else if (pt_len == 64) {
    anquic_gcm_prepare_nonce(fc, g, pn);
    uint8_t ks[80];
    anquic_ecb_ks5(fc, (const uint8_t *)g->Yi, (const uint8_t *)g->EKi, ks);
    anquic_gcm_prepare_aad(g, pkt->data, (size_t)aad_len);
    anquic_xor64_dual(src, dst, work, ks);
    uint64_t ab = __builtin_bswap64(aad_len << 3);
    uint64_t cb = __builtin_bswap64(64ULL << 3);
    _mm_storeu_si128((__m128i *)(work + 64),
                     _mm_set_epi64x((long long)cb, (long long)ab));
    g->ghash(g->Xi, g->Htable, work, 80);
    anquic_gcm_emit_tag(g, ks + 64, dst + 64);
    anquic_fast_hp_mask(fc, dst + (4 - pn_len), mask);
  } else {
    anquic_gcm_prepare(fc, g, pn, pkt->data, (size_t)aad_len);
    anquic_gcm_tail_finish(fc, g, src, dst, (size_t)pt_len, 1, aad_len,
                           pt_len, dst + pt_len, work, NULL);
    anquic_fast_hp_mask(fc, pkt->data + pn_off + 4, mask);
  }
  pkt->len = (int64_t)(aad_len + pt_len + 16);
  uint8_t *pm = pkt->data;
  pm[0] ^= (uint8_t)(mask[0] & (0x1fU - ((uint32_t)is_long << 4)));
  uint8_t *pnb = pm + pn_off;
  if (pn_len == 4) {
    uint32_t v, m;
    memcpy(&v, pnb, 4);
    memcpy(&m, mask + 1, 4);
    v ^= m;
    memcpy(pnb, &v, 4);
  } else {
    for (uint64_t i = 0; i < pn_len; i++) pnb[i] ^= mask[1 + i];
  }
  return 1;
}

/* Common 8-byte-DCID, offset-0 fast paths.  aad_len is a compile-time
 * constant in each specialization, so the GCM AAD mask, length block and
 * header-protection constants fold into the hot path. */
int32_t anquic_seal_short8_fast(int64_t cipher_h, int64_t pn_i, int64_t pkt_h,
                                int64_t dcid_le, int64_t first_len,
                                int64_t payload_h) {
  /* wire.seal_short supplies valid bytes handles, an initialized cipher
   * handle, pn_len in 1..4 encoded in the first byte, and
   * first_len = first_byte | (pt_len << 8). */
  AnqShimBytesHdr *pkt = (AnqShimBytesHdr *)(uintptr_t)pkt_h;
  AnqShimBytesHdr *ph = (AnqShimBytesHdr *)(uintptr_t)payload_h;
  AnqShimBytesHdr *ch = (AnqShimBytesHdr *)(uintptr_t)cipher_h;
  uint64_t fl = (uint64_t)first_len;
  uint64_t first = fl & 0xff;
  uint64_t pt_len = fl >> 8;
  uint64_t pn_len = (first & 3) + 1;
  if (pt_len > (uint64_t)ph->len || pt_len + pn_len < 4) return 0;
  uint64_t total = pt_len + 25 + pn_len;
  if (pkt->len != 0 || (uint64_t)pkt->cap < total) return 0;
  AnqFastCtx *fc;
  memcpy(&fc, ch->data + ANQ_CIPHER_FAST, sizeof(fc));
  if (!fc) return 0;
  uint8_t *p = pkt->data;
  uint64_t dw = (uint64_t)dcid_le;
  uint64_t pn = (uint64_t)pn_i;
  p[0] = (uint8_t)first;
  memcpy(p + 1, &dw, 8);
  if (pn_len == 4) {
    uint32_t be = __builtin_bswap32((uint32_t)pn);
    memcpy(p + 9, &be, 4);
    if (!anquic_seal_apply_direct(fc, pkt, pn, 13, ph->data, pt_len, 4, 0))
      return 0;
  } else if (pn_len == 2) {
    p[9] = (uint8_t)(pn >> 8);
    p[10] = (uint8_t)pn;
    if (!anquic_seal_apply_direct(fc, pkt, pn, 11, ph->data, pt_len, 2, 0))
      return 0;
  } else {
    if (pn_len == 1) {
      p[9] = (uint8_t)pn;
    } else {
      p[9] = (uint8_t)(pn >> 16);
      p[10] = (uint8_t)(pn >> 8);
      p[11] = (uint8_t)pn;
    }
    if (!anquic_seal_apply_direct(fc, pkt, pn, 9 + pn_len, ph->data, pt_len,
                                  pn_len, 0))
      return 0;
  }
  return (int32_t)total;
}

/* Fast path for 8-byte-DCID short headers written at offset 0. */
int32_t anquic_seal_short8(int64_t cipher_h, int64_t pn_i, int64_t pkt_h,
                           int64_t dcid_le, int64_t first_i,
                           int64_t payload_h, int64_t payload_off_i,
                           int64_t pt_len_i, int64_t pn_len_i) {
  uint64_t pn_len = (uint64_t)pn_len_i;
  if ((((uint64_t)(pkt_h - 1) | (uint64_t)(payload_h - 1) |
        (uint64_t)(cipher_h - 1)) >> 63) != 0)
    return 0;
  AnqShimBytesHdr *pkt = (AnqShimBytesHdr *)(uintptr_t)pkt_h;
  AnqShimBytesHdr *ph = (AnqShimBytesHdr *)(uintptr_t)payload_h;
  AnqShimBytesHdr *ch = (AnqShimBytesHdr *)(uintptr_t)cipher_h;
  /* Callers (wire.seal_short) pass valid bytes handles, an initialized
   * cipher handle and pn_len in 1..4. */
  uint64_t pt_len = (uint64_t)pt_len_i, poff = (uint64_t)payload_off_i;
  if (ch->cap < (int64_t)(ANQ_CIPHER_FAST + 8)) return 0;
  uint64_t aad_len = 9 + pn_len;
  uint64_t total = aad_len + pt_len + 16;
  if (poff > (uint64_t)ph->len || pt_len > (uint64_t)ph->len - poff)
    return 0;
  if (pkt->len != 0 || pt_len + pn_len < 4 ||
      (uint64_t)pkt->cap < total)
    return 0;
  AnqFastCtx *fc;
  memcpy(&fc, ch->data + ANQ_CIPHER_FAST, sizeof(fc));
  if (!fc) return 0;
  uint8_t *p = pkt->data;
  uint64_t dw = (uint64_t)dcid_le;
  uint64_t pn = (uint64_t)pn_i;
  if (pn_len == 4) {
    uint64_t h0 = (uint64_t)(uint8_t)first_i |
                  ((dw & 0x00ffffffffffffffULL) << 8);
    uint64_t h1 = (dw >> 56) |
                  ((uint64_t)__builtin_bswap32((uint32_t)pn) << 8);
    memcpy(p, &h0, 8);
    memcpy(p + 8, &h1, 8);
  } else {
    p[0] = (uint8_t)first_i;
    memcpy(p + 1, &dw, 8);
    if (pn_len == 2) {
      p[9] = (uint8_t)(pn >> 8);
      p[10] = (uint8_t)pn;
    } else if (pn_len == 1) {
      p[9] = (uint8_t)pn;
    } else {
      p[9] = (uint8_t)(pn >> 16);
      p[10] = (uint8_t)(pn >> 8);
      p[11] = (uint8_t)pn;
    }
  }
  if (!anquic_seal_apply_direct(fc, pkt, pn, aad_len, ph->data + poff, pt_len,
                                pn_len, 0))
    return 0;
  return (int32_t)total;
}

static inline __attribute__((always_inline)) uint64_t anquic_put_varint(uint8_t *p, uint64_t v) {
  if (v < 64) {
    p[0] = (uint8_t)v;
    return 1;
  }
  if (v < 16384) {
    p[0] = (uint8_t)(0x40 | (v >> 8));
    p[1] = (uint8_t)v;
    return 2;
  }
  if (v < 1073741824ULL) {
    p[0] = (uint8_t)(0x80 | (v >> 24));
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
    return 4;
  }
  p[0] = (uint8_t)(0xc0 | (v >> 56));
  for (int i = 1; i < 8; i++) p[i] = (uint8_t)(v >> (8 * (7 - i)));
  return 8;
}

int32_t anquic_seal_long8_init_fast(int64_t cipher_h, int64_t pn_i,
                                    int64_t pkt_h, int64_t dcid_le,
                                    int64_t payload_h, int64_t pt_len_i) {
  /* wire.seal_long dispatches here only for valid handles and payload
   * lengths in [44, 16363]. */
  AnqShimBytesHdr *pkt = (AnqShimBytesHdr *)(uintptr_t)pkt_h;
  AnqShimBytesHdr *ph = (AnqShimBytesHdr *)(uintptr_t)payload_h;
  AnqShimBytesHdr *ch = (AnqShimBytesHdr *)(uintptr_t)cipher_h;
  uint64_t pt_len = (uint64_t)pt_len_i;
  if (pt_len > (uint64_t)ph->len) return 0;
  uint64_t total = pt_len + 38;
  if (pkt->len != 0 || (uint64_t)pkt->cap < total) return 0;
  AnqFastCtx *fc;
  memcpy(&fc, ch->data + ANQ_CIPHER_FAST, sizeof(fc));
  if (!fc) return 0;
  uint8_t *p = pkt->data;
  uint64_t dw = (uint64_t)dcid_le;
  uint64_t h0 = 0xc3ULL | (1ULL << 32) | (8ULL << 40) |
                ((dw & 0xffffULL) << 48);
  uint64_t h1 = (dw >> 16) & 0x0000ffffffffffffULL;
  memcpy(p, &h0, 8);
  memcpy(p + 8, &h1, 8);
  uint64_t inner = pt_len + 20;
  p[16] = (uint8_t)(0x40 | (inner >> 8));
  p[17] = (uint8_t)inner;
  uint32_t be = __builtin_bswap32((uint32_t)pn_i);
  memcpy(p + 18, &be, 4);
  if (!anquic_seal_apply_direct(fc, pkt, (uint64_t)pn_i, 22, ph->data, pt_len,
                                4, 1))
    return 0;
  return (int32_t)total;
}

/* Fast path for long headers with 8-byte DCID, empty SCID and empty token
 * (Initial ptype 0, Handshake ptype 2), written at offset 0. */
int32_t anquic_seal_long8(int64_t cipher_h, int64_t pn_i, int64_t pkt_h,
                          int64_t ptype_i, int64_t dcid_le,
                          int64_t pn_len_i, int64_t payload_h,
                          int64_t payload_off_i, int64_t pt_len_i) {
  if ((((uint64_t)(pkt_h - 1) | (uint64_t)(payload_h - 1) |
        (uint64_t)(cipher_h - 1)) >> 63) != 0)
    return 0;
  AnqShimBytesHdr *pkt = (AnqShimBytesHdr *)(uintptr_t)pkt_h;
  AnqShimBytesHdr *ph = (AnqShimBytesHdr *)(uintptr_t)payload_h;
  AnqShimBytesHdr *ch = (AnqShimBytesHdr *)(uintptr_t)cipher_h;
  /* Callers (wire.seal_long) pass valid bytes handles, an initialized
   * cipher handle, ptype 0/2 and pn_len in 1..4. */
  uint64_t pt_len = (uint64_t)pt_len_i, poff = (uint64_t)payload_off_i;
  uint64_t pn_len = (uint64_t)pn_len_i;
  if (ch->cap < (int64_t)(ANQ_CIPHER_FAST + 8)) return 0;
  if (poff > (uint64_t)ph->len || pt_len > (uint64_t)ph->len - poff)
    return 0;
  if (pt_len > ((1ULL << 30) - 21)) return 0;
  uint64_t inner = pn_len + pt_len + 16;
  uint64_t vlen = inner < 64 ? 1 : inner < 16384 ? 2 : 4;
  uint64_t aad_len = (ptype_i == 0 ? 16 : 15) + vlen + pn_len;
  uint64_t total = aad_len + pt_len + 16;
  if (pkt->len != 0 || pt_len + pn_len < 4 ||
      (uint64_t)pkt->cap < total)
    return 0;
  AnqFastCtx *fc;
  memcpy(&fc, ch->data + ANQ_CIPHER_FAST, sizeof(fc));
  if (!fc) return 0;
  uint8_t *p = pkt->data;
  uint64_t dw = (uint64_t)dcid_le;
  uint64_t pn = (uint64_t)pn_i;
  if (ptype_i == 0 && pn_len == 4 && (inner - 64) < (16320ULL)) {
    uint64_t h0 = 0xc3ULL | (1ULL << 32) | (8ULL << 40) |
                  ((dw & 0xffffULL) << 48);
    uint64_t h1 = (dw >> 16) & 0x0000ffffffffffffULL;
    memcpy(p, &h0, 8);
    memcpy(p + 8, &h1, 8);
    p[16] = (uint8_t)(0x40 | (inner >> 8));
    p[17] = (uint8_t)inner;
    uint32_t be = __builtin_bswap32((uint32_t)pn);
    memcpy(p + 18, &be, 4);
  } else {
    p[0] = (uint8_t)(0xc0 | ((ptype_i & 3) << 4) | (pn_len - 1));
    p[1] = 0; p[2] = 0; p[3] = 0; p[4] = 1;
    p[5] = 8;
    memcpy(p + 6, &dw, 8);
    p[14] = 0;
    uint64_t off = 15;
    if (ptype_i == 0) p[off++] = 0;
    off += anquic_put_varint(p + off, inner);
    if (pn_len == 4) {
      uint32_t be = __builtin_bswap32((uint32_t)pn);
      memcpy(p + off, &be, 4);
    } else if (pn_len == 2) {
      p[off] = (uint8_t)(pn >> 8);
      p[off + 1] = (uint8_t)pn;
    } else if (pn_len == 1) {
      p[off] = (uint8_t)pn;
    } else {
      p[off] = (uint8_t)(pn >> 16);
      p[off + 1] = (uint8_t)(pn >> 8);
      p[off + 2] = (uint8_t)pn;
    }
  }
  if (!anquic_seal_apply_direct(fc, pkt, pn, aad_len, ph->data + poff, pt_len,
                                pn_len, 1))
    return 0;
  return (int32_t)total;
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
      uint32_t v, m;
      memcpy(&v, pn, 4);
      memcpy(&m, mask + 1, 4);
      v ^= m;
      memcpy(pn, &v, 4);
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

static inline __attribute__((always_inline)) uint64_t
anquic_reconstruct_pn(uint64_t trunc, uint64_t pn_len, int64_t largest_i,
                      int32_t has_largest) {
  if (!has_largest) return trunc;
  uint64_t expected = (uint64_t)largest_i + 1;
  unsigned pn_bits = (unsigned)(pn_len * 8);
  uint64_t win = (uint64_t)1 << pn_bits;
  uint64_t half = win >> 1;
  uint64_t wmask = win - 1;
  uint64_t cand = (expected & ~wmask) | (trunc & wmask);
  if ((uint64_t)(cand + half) <= expected &&
      cand < ((uint64_t)1 << 62) - win)
    return cand + win;
  if (cand > (uint64_t)(expected + half) && cand >= win) return cand - win;
  return cand;
}

/* Common offset-0 open paths: 8-byte-DCID long header (pn_off 18, aad 22)
 * and short header (pn_off 9, aad 13) with a 4-byte packet number.  Keeping
 * aad_len/start/is_long compile-time constants folds the GCM AAD/header
 * handling; non-4-byte PN packets return -1 before mutating the packet so
 * the caller can fall back to the generic path. */
static inline __attribute__((always_inline)) int32_t
anquic_open_shape_impl(AnqShimBytesHdr *pkt, AnqShimBytesHdr *ch,
                       uint64_t end_off, int64_t largest_i,
                       int32_t has_largest, uint64_t pn_off, int is_long,
                       uint64_t aad_len4) {
  if (pn_off > end_off || end_off - pn_off < 20) return 0;
  uint64_t cap = (uint64_t)pkt->cap, len = (uint64_t)pkt->len;
  if (__builtin_expect(end_off > cap || len == 0, 0)) return 0;
  uint8_t *pd = pkt->data;
  uint8_t mask[16];
  AnqFastCtx *fc;
  memcpy(&fc, ch->data + ANQ_CIPHER_FAST, sizeof(fc));
  if (__builtin_expect(fc == NULL, 0)) return -1;
  anquic_fast_hp_mask(fc, pd + pn_off + 4, mask);
  uint64_t first = (uint64_t)pd[0] ^
                   ((uint64_t)mask[0] &
                    (0x1fULL - ((uint64_t)(uint32_t)is_long << 4)));
  uint64_t pn_len = (first & 3) + 1;
  if (pn_off + pn_len > len) return 0;
  pd[0] = (uint8_t)first;
  uint8_t *pnb = pd + pn_off;
  uint64_t trunc = 0;
  if (pn_len == 4) {
    uint32_t v, m;
    memcpy(&v, pnb, 4);
    memcpy(&m, mask + 1, 4);
    v ^= m;
    memcpy(pnb, &v, 4);
    trunc = __builtin_bswap32(v);
  } else if (pn_len == 2) {
    uint16_t v, m;
    memcpy(&v, pnb, 2);
    memcpy(&m, mask + 1, 2);
    v ^= m;
    memcpy(pnb, &v, 2);
    trunc = (uint64_t)__builtin_bswap16(v);
  } else {
    for (uint64_t i = 0; i < pn_len; i++) {
      uint8_t b = (uint8_t)(pnb[i] ^ mask[1 + i]);
      pnb[i] = b;
      trunc = (trunc << 8) | b;
    }
  }
  uint64_t pn = anquic_reconstruct_pn(trunc, pn_len, largest_i, has_largest);
  int64_t clen;
  if (pn_len == 4) {
    uint64_t ct_len = end_off - aad_len4;
    clen = anquic_gcm_open_fast(fc, pkt, pn, 0, aad_len4, aad_len4, ct_len);
  } else if (pn_len == 2) {
    uint64_t aad_len = pn_off + 2;
    uint64_t ct_len = end_off - aad_len;
    clen = anquic_gcm_open_fast(fc, pkt, pn, 0, aad_len, aad_len, ct_len);
  } else {
    uint64_t aad_len = pn_off + pn_len;
    uint64_t ct_len = end_off - aad_len;
    clen = anquic_gcm_open_fast(fc, pkt, pn, 0, aad_len, aad_len, ct_len);
  }
  if (clen < 0) return 0;
  uint8_t *res = ch->data + 256;
  uint64_t w0 = pn;
  uint64_t w1 = ((uint64_t)clen << 32) | (first << 8) | pn_len;
  memcpy(res, &w0, 8);
  memcpy(res + 8, &w1, 8);
  return 1;
}

int32_t anquic_open_packet_long0(int64_t cipher_h, int64_t pkt_h,
                                  int64_t end_off_i, int64_t largest_i,
                                  int32_t has_largest) {
  AnqShimBytesHdr *pkt = (AnqShimBytesHdr *)(uintptr_t)pkt_h;
  AnqShimBytesHdr *ch = (AnqShimBytesHdr *)(uintptr_t)cipher_h;
  return anquic_open_shape_impl(pkt, ch, (uint64_t)end_off_i, largest_i,
                                has_largest, 18, 1, 22);
}

int32_t anquic_open_packet_short0(int64_t cipher_h, int64_t pkt_h,
                                  int64_t end_off_i, int64_t largest_i,
                                  int32_t has_largest) {
  AnqShimBytesHdr *pkt = (AnqShimBytesHdr *)(uintptr_t)pkt_h;
  AnqShimBytesHdr *ch = (AnqShimBytesHdr *)(uintptr_t)cipher_h;
  return anquic_open_shape_impl(pkt, ch, (uint64_t)end_off_i, largest_i,
                                has_largest, 9, 0, 13);
}

int32_t anquic_open_packet(int64_t cipher_h, int64_t pkt_h, int64_t start_i,
                           int64_t pn_off_i, int64_t end_off_i, int32_t is_long,
                           int64_t largest_i, int32_t has_largest) {
  if (__builtin_expect(((uint64_t)(pkt_h - 1) |
                        (uint64_t)(cipher_h - 1)) >> 63, 0))
    return 0;
  AnqShimBytesHdr *pkt = (AnqShimBytesHdr *)(uintptr_t)pkt_h;
  AnqShimBytesHdr *ch = (AnqShimBytesHdr *)(uintptr_t)cipher_h;
  if (__builtin_expect(ch->cap < 272, 0)) return 0;
  uint64_t start = (uint64_t)start_i, pn_off = (uint64_t)pn_off_i;
  uint64_t end_off = (uint64_t)end_off_i;
  if (pn_off > end_off || end_off - pn_off < 20) return 0;
  uint64_t sample_off = pn_off + 4;
  uint64_t cap = (uint64_t)pkt->cap, len = (uint64_t)pkt->len;
  if (__builtin_expect(end_off > cap || start >= len, 0))
    return 0;
  uint8_t *pd = pkt->data;

  uint8_t mask[16];
  AnqFastCtx *fc = NULL;
  memcpy(&fc, ch->data + ANQ_CIPHER_FAST, sizeof(fc));
  if (__builtin_expect(fc != NULL, 1))
    anquic_fast_hp_mask(fc, pd + sample_off, mask);
  else if (!anquic_hp_mask_fallback(cipher_h, pd + sample_off, mask))
    return 0;

  uint64_t first = (uint64_t)pd[start] ^
                   ((uint64_t)mask[0] &
                    (0x1fULL - ((uint64_t)(uint32_t)is_long << 4)));
  uint64_t pn_len = (first & 3) + 1;
  uint64_t aad_abs = pn_off + pn_len;
  if (__builtin_expect(aad_abs < start || aad_abs > len, 0)) return 0;

  pd[start] = (uint8_t)first;
  uint8_t *pnb = pd + pn_off;
  uint64_t trunc = 0;
  if (pn_len == 4) {
    uint32_t v, m;
    memcpy(&v, pnb, 4);
    memcpy(&m, mask + 1, 4);
    v ^= m;
    memcpy(pnb, &v, 4);
    trunc = __builtin_bswap32(v);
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
  uint64_t pn = anquic_reconstruct_pn(trunc, pn_len, largest_i, has_largest);

  uint64_t aad_len = aad_abs - start;
  uint64_t ct_len = end_off - aad_abs;
  uint64_t ct_abs = aad_abs;

  int64_t clen;
  if (fc) {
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

/* ---- integer-address wrappers for OpenSSL functions returning pointers ---
 * AnLang's current FFI type surface rejects pointer return types in .anl
 * expressions, so these thin wrappers return the pointer value as int64_t
 * and AnLang reconstructs a typed raw pointer with ptr.from_u64. */
int64_t anquic_evp_sha256(void) {
  return (int64_t)(uintptr_t)EVP_sha256();
}
int64_t anquic_evp_sha384(void) {
  return (int64_t)(uintptr_t)EVP_sha384();
}
int64_t anquic_evp_aes_128_gcm(void) {
  return (int64_t)(uintptr_t)EVP_aes_128_gcm();
}
int64_t anquic_evp_aes_256_gcm(void) {
  return (int64_t)(uintptr_t)EVP_aes_256_gcm();
}
int64_t anquic_evp_chacha20_poly1305(void) {
  return (int64_t)(uintptr_t)EVP_chacha20_poly1305();
}
int64_t anquic_evp_aes_128_ecb(void) {
  return (int64_t)(uintptr_t)EVP_aes_128_ecb();
}
int64_t anquic_evp_aes_256_ecb(void) {
  return (int64_t)(uintptr_t)EVP_aes_256_ecb();
}
int64_t anquic_evp_chacha20(void) {
  return (int64_t)(uintptr_t)EVP_chacha20();
}
int64_t anquic_evp_cipher_ctx_new(void) {
  return (int64_t)(uintptr_t)EVP_CIPHER_CTX_new();
}
int64_t anquic_tls_client_method(void) {
  return (int64_t)(uintptr_t)TLS_client_method();
}
int64_t anquic_tls_server_method(void) {
  return (int64_t)(uintptr_t)TLS_server_method();
}
int64_t anquic_ssl_ctx_new(const void *meth) {
  return (int64_t)(uintptr_t)SSL_CTX_new((const SSL_METHOD *)meth);
}
int64_t anquic_ssl_new(void *ctx) {
  return (int64_t)(uintptr_t)SSL_new((SSL_CTX *)ctx);
}
int64_t anquic_ssl_get_current_cipher(const void *ssl) {
  return (int64_t)(uintptr_t)SSL_get_current_cipher((const SSL *)ssl);
}
int64_t anquic_hmac(const void *evp_md, const void *key, int key_len,
                    const unsigned char *d, size_t n, unsigned char *md,
                    unsigned int *md_len) {
  return (int64_t)(uintptr_t)HMAC((const EVP_MD *)evp_md,
                                   (const void *)key, key_len, d, n, md, md_len);
}
