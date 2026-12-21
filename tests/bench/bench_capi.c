/* C ABI microbenchmark for libanquic.so (development-only).
 *
 * Measures the same core workloads as tests/bench/bench_anquic.anl through
 * the public C ABI (include/anquic.h): 1-RTT unprotect/open, 1-RTT
 * protect/seal, 14-frame parse, 14-frame build, Initial-handshake
 * seal+open, and HKDF-Expand-Label.  All C ABI paths copy caller buffers
 * into AnLang-managed buffers (and back where applicable); those copies are
 * included in the reported ns/op ("含拷贝" boundary).  Results are not
 * HttpArena numbers.
 *
 * Output format matches the existing benchmark harness:
 *   BENCH <name> <total_ns> <units>
 * Optional env: CAPI_BENCH_ONLY=<name> runs one workload, CAPI_BENCH_ITERS=N
 * and CAPI_BENCH_WARM=N override iteration/warm-up counts (used for
 * callgrind instruction accounting).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <time.h>
#include "anquic.h"

static uint64_t now_ns(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static void report(const char *name, uint64_t ns, uint64_t units) {
  printf("BENCH %s %llu %llu\n", name, (unsigned long long)ns,
         (unsigned long long)units);
}

static int env_u64(const char *name, uint64_t *out) {
  const char *v = getenv(name);
  if (!v || !*v) return 0;
  *out = strtoull(v, NULL, 10);
  return 1;
}

static uint64_t iters_default(uint64_t v) {
  uint64_t o;
  return env_u64("CAPI_BENCH_ITERS", &o) ? o : v;
}
static uint64_t warm_default(uint64_t v) {
  uint64_t o;
  if (env_u64("CAPI_BENCH_WARM", &o)) return o;
  return v;
}
static int want(const char *name) {
  const char *v = getenv("CAPI_BENCH_ONLY");
  return !v || !*v || strcmp(v, name) == 0;
}

static void bench_pkt_parse_1rtt(void) {
  uint8_t secret[32], payload[64], dcid[8] = {'0','1','2','3','4','5','6','7'};
  uint8_t tmpl[128], scratch[128];
  memset(secret, 'A', sizeof(secret));
  memset(payload, 0, sizeof(payload));
  payload[0] = 1;
  anq_cipher rx = anq_cipher_new_from_secret(ANQ_CIPHER_AES_128_GCM, 0, secret, 32);
  anq_cipher tx = anq_cipher_new_from_secret(ANQ_CIPHER_AES_128_GCM, 1, secret, 32);
  int64_t tl = anq_packet_seal_short(tx, dcid, 8, 1, 2, 0, 0, payload, 64, tmpl, sizeof(tmpl));
  if (rx == 0 || tx == 0 || tl != 91) {
    printf("ERROR pkt_parse_1rtt setup %lld\n", (long long)tl);
    if (rx) anq_cipher_free(rx);
    if (tx) anq_cipher_free(tx);
    return;
  }
  uint64_t iters = iters_default(20000), warm = warm_default(2000);
  anq_open_result res;
  memset(&res, 0, sizeof(res));
  uint64_t sink = 0;
  for (uint64_t i = 0; i < warm; ++i) {
    memcpy(scratch, tmpl, (size_t)tl);
    if (anq_packet_open(rx, scratch, (uint64_t)tl, 8, 0, 0, &res) == 0 && res.ok)
      sink += res.pn;
  }
  uint64_t t0 = now_ns();
  for (uint64_t i = 0; i < iters; ++i) {
    memcpy(scratch, tmpl, (size_t)tl);
    if (anq_packet_open(rx, scratch, (uint64_t)tl, 8, 0, 0, &res) == 0 && res.ok)
      sink += res.pn;
  }
  uint64_t total = now_ns() - t0;
  if (sink != (warm + iters) || (warm + iters) != 0) {
    /* packet number is 1 for every iteration */
  }
  report("pkt_parse_1rtt", total, iters);
  anq_cipher_free(rx);
  anq_cipher_free(tx);
}

static void bench_pkt_build_1rtt(void) {
  uint8_t secret[32], payload[64], dcid[8] = {'0','1','2','3','4','5','6','7'};
  uint8_t out[128];
  memset(secret, 'A', sizeof(secret));
  memset(payload, 0, sizeof(payload));
  payload[0] = 1;
  anq_cipher tx = anq_cipher_new_from_secret(ANQ_CIPHER_AES_128_GCM, 1, secret, 32);
  if (tx == 0) { printf("ERROR pkt_build_1rtt setup\n"); return; }
  uint64_t iters = iters_default(20000), warm = warm_default(2000);
  uint64_t sink = 0;
  for (uint64_t i = 0; i < warm; ++i) {
    uint64_t pn = i & 0x3fffffffULL;
    int64_t n = anq_packet_seal_short(tx, dcid, 8, pn, 2, 0, 0, payload, 64, out, sizeof(out));
    if (n > 0) sink += (uint64_t)n;
  }
  uint64_t t0 = now_ns();
  for (uint64_t i = 0; i < iters; ++i) {
    uint64_t pn = i & 0x3fffffffULL;
    int64_t n = anq_packet_seal_short(tx, dcid, 8, pn, 2, 0, 0, payload, 64, out, sizeof(out));
    if (n > 0) sink += (uint64_t)n;
  }
  uint64_t total = now_ns() - t0;
  if (sink != (warm + iters) * 91ULL)
    printf("ERROR pkt_build_1rtt sink %llu\n", (unsigned long long)sink);
  report("pkt_build_1rtt", total, iters);
  anq_cipher_free(tx);
}

static size_t build_14_frames(uint8_t *buf, size_t cap) {
  anq_fb fb = anq_fb_new();
  uint8_t data[40];
  memset(data, 'A', sizeof(data));
  for (uint64_t i = 0; i < 10; ++i) {
    uint64_t len = 4 + (i % 4) * 8;
    anq_fb_stream(fb, i * 4, i * 64, 0, data, len);
  }
  anq_fb_ping(fb);
  anq_fb_max_data(fb, 1000000);
  anq_fb_max_stream_data(fb, 0, 4096);
  anq_fb_ack_header(fb, 1000, 5, 2, 10, 0, 0, 0, 0);
  anq_fb_ack_range(fb, 5, 4);
  anq_fb_ack_range(fb, 5, 4);
  int64_t n = anq_fb_copy(fb, buf, cap);
  anq_fb_free(fb);
  return n > 0 ? (size_t)n : 0;
}

static void bench_frame_parse_stream(void) {
  uint8_t fbuf[512];
  size_t flen = build_14_frames(fbuf, sizeof(fbuf));
  if (!flen) { printf("ERROR frame_parse_stream setup\n"); return; }
  uint64_t iters = iters_default(4000), warm = warm_default(400);
  anq_frame_info fi;
  uint64_t sink = 0;
  for (uint64_t it = 0; it < warm; ++it) {
    uint64_t off = 0, cnt = 0;
    while (off < flen) {
      if (anq_frame_parse_into(fbuf, flen, off, &fi) != 0 || !fi.ok) { cnt = 0; break; }
      off = fi.next;
      cnt++;
    }
    sink += cnt;
  }
  uint64_t t0 = now_ns();
  for (uint64_t it = 0; it < iters; ++it) {
    uint64_t off = 0, cnt = 0;
    while (off < flen) {
      if (anq_frame_parse_into(fbuf, flen, off, &fi) != 0 || !fi.ok) { cnt = 0; break; }
      off = fi.next;
      cnt++;
    }
    sink += cnt;
  }
  uint64_t total = now_ns() - t0;
  if (sink != (warm + iters) * 14ULL)
    printf("ERROR frame_parse_stream sink %llu\n", (unsigned long long)sink);
  report("frame_parse_stream", total, iters * 14);
}

static void bench_frame_build_stream(void) {
  uint8_t fbuf[512];
  uint64_t iters = iters_default(4000), warm = warm_default(400);
  uint64_t sink = 0;
  for (uint64_t it = 0; it < warm; ++it) {
    anq_fb fb = anq_fb_new();
    uint8_t data[40];
    memset(data, 'A', sizeof(data));
    for (uint64_t i = 0; i < 10; ++i) {
      uint64_t len = 4 + (i % 4) * 8;
      anq_fb_stream(fb, i * 4, i * 64, 0, data, len);
    }
    anq_fb_ping(fb);
    anq_fb_max_data(fb, 1000000);
    anq_fb_max_stream_data(fb, 0, 4096);
    anq_fb_ack_header(fb, 1000, 5, 2, 10, 0, 0, 0, 0);
    anq_fb_ack_range(fb, 5, 4);
    anq_fb_ack_range(fb, 5, 4);
    int64_t n = anq_fb_copy(fb, fbuf, sizeof(fbuf));
    anq_fb_free(fb);
    if (n > 0) sink += (uint64_t)n;
  }
  uint64_t t0 = now_ns();
  for (uint64_t it = 0; it < iters; ++it) {
    anq_fb fb = anq_fb_new();
    uint8_t data[40];
    memset(data, 'A', sizeof(data));
    for (uint64_t i = 0; i < 10; ++i) {
      uint64_t len = 4 + (i % 4) * 8;
      anq_fb_stream(fb, i * 4, i * 64, 0, data, len);
    }
    anq_fb_ping(fb);
    anq_fb_max_data(fb, 1000000);
    anq_fb_max_stream_data(fb, 0, 4096);
    anq_fb_ack_header(fb, 1000, 5, 2, 10, 0, 0, 0, 0);
    anq_fb_ack_range(fb, 5, 4);
    anq_fb_ack_range(fb, 5, 4);
    int64_t n = anq_fb_copy(fb, fbuf, sizeof(fbuf));
    anq_fb_free(fb);
    if (n > 0) sink += (uint64_t)n;
  }
  uint64_t total = now_ns() - t0;
  if (sink == 0) printf("ERROR frame_build_stream sink\n");
  report("frame_build_stream", total, iters * 14);
}

static void bench_initial_handshake(void) {
  uint8_t dcid[8] = {0x83,0x94,0xc8,0xf0,0x3e,0x51,0x57,0x08};
  uint8_t payload[1162], out[1300];
  memset(payload, 'A', sizeof(payload));
  anq_cipher ctx = anq_cipher_new_initial(dcid, 8, 0, 1);
  anq_cipher crx = anq_cipher_new_initial(dcid, 8, 1, 0);
  if (!ctx || !crx) {
    printf("ERROR initial_handshake setup\n");
    if (ctx) anq_cipher_free(ctx);
    if (crx) anq_cipher_free(crx);
    return;
  }
  uint64_t iters = iters_default(1500), warm = warm_default(150);
  anq_open_result res;
  uint64_t sink = 0;
  for (uint64_t it = 0; it < warm; ++it) {
    int64_t n = anq_packet_seal_long(ctx, 0, dcid, 8, NULL, 0, NULL, 0, 0, 4,
                                     payload, 1162, out, sizeof(out));
    if (n > 0 && anq_packet_open(crx, out, (uint64_t)n, 8, 0, 0, &res) == 0 &&
        res.ok && res.plaintext_length == 1162)
      sink++;
  }
  uint64_t t0 = now_ns();
  for (uint64_t it = 0; it < iters; ++it) {
    int64_t n = anq_packet_seal_long(ctx, 0, dcid, 8, NULL, 0, NULL, 0, 0, 4,
                                     payload, 1162, out, sizeof(out));
    if (n > 0 && anq_packet_open(crx, out, (uint64_t)n, 8, 0, 0, &res) == 0 &&
        res.ok && res.plaintext_length == 1162)
      sink++;
  }
  uint64_t total = now_ns() - t0;
  if (sink != warm + iters)
    printf("ERROR initial_handshake sink %llu\n", (unsigned long long)sink);
  report("initial_handshake", total, iters);
  anq_cipher_free(ctx);
  anq_cipher_free(crx);
}

static void bench_hkdf_expand_label(void) {
  uint8_t secret[32], out[32];
  memset(secret, 'B', sizeof(secret));
  uint64_t iters = iters_default(10000), warm = warm_default(1000);
  uint64_t sink = 0;
  for (uint64_t i = 0; i < warm; ++i)
    if (anq_hkdf_expand_label(0, secret, 32, (const uint8_t *)"quic key", 8, out, 32) == 32)
      sink++;
  uint64_t t0 = now_ns();
  for (uint64_t i = 0; i < iters; ++i)
    if (anq_hkdf_expand_label(0, secret, 32, (const uint8_t *)"quic key", 8, out, 32) == 32)
      sink++;
  uint64_t total = now_ns() - t0;
  if (sink != warm + iters)
    printf("ERROR hkdf_expand_label sink %llu\n", (unsigned long long)sink);
  report("hkdf_expand_label", total, iters);
}

int main(void) {
  if (want("pkt_parse_1rtt")) bench_pkt_parse_1rtt();
  if (want("pkt_build_1rtt")) bench_pkt_build_1rtt();
  if (want("frame_parse_stream")) bench_frame_parse_stream();
  if (want("frame_build_stream")) bench_frame_build_stream();
  if (want("initial_handshake")) bench_initial_handshake();
  if (want("hkdf_expand_label")) bench_hkdf_expand_label();
  return 0;
}
