/* Minimal real-UDP transport harness for anquic's C ABI.
 *
 * Three roles, one binary:
 *   udp_harness server <port> <cert_file> <key_file>
 *   udp_harness client <target_port> [expected_requests]
 *   udp_harness proxy  <listen_port> <server_port> <drop_every>
 *
 * The client connects over UDP loopback to the server (or through the lossy
 * UDP proxy), completes a real QUIC v1/TLS 1.3 handshake, sends concurrent
 * GET/POST-like application requests on multiple bidirectional streams, checks
 * the echoed responses, then closes the connection.  Everything uses the
 * public C ABI in include/anquic.h; sockets and timers live only in this test
 * harness, not in the library.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <errno.h>
#include <time.h>
#include <unistd.h>
#include <fcntl.h>
#include <poll.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include "anquic.h"

static uint64_t now_ns(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static int udp_socket(uint16_t port, int *out_port) {
  int fd = socket(AF_INET, SOCK_DGRAM, 0);
  if (fd < 0) return -1;
  struct sockaddr_in a;
  memset(&a, 0, sizeof(a));
  a.sin_family = AF_INET;
  a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  a.sin_port = htons(port);
  if (bind(fd, (struct sockaddr *)&a, sizeof(a)) != 0) {
    close(fd);
    return -1;
  }
  if (out_port) {
    socklen_t al = sizeof(a);
    getsockname(fd, (struct sockaddr *)&a, &al);
    *out_port = ntohs(a.sin_port);
  }
  int fl = fcntl(fd, F_GETFL, 0);
  fcntl(fd, F_SETFL, fl | O_NONBLOCK);
  return fd;
}

static void set_target(struct sockaddr_in *a, uint16_t port) {
  memset(a, 0, sizeof(*a));
  a->sin_family = AF_INET;
  a->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  a->sin_port = htons(port);
}

#define MAX_STREAMS 16
#define MAX_MSG 16384
typedef struct srec {
  uint64_t sid;
  int used;
  unsigned char buf[MAX_MSG];
  size_t len;
  int fin;
  int responded;
  int is_get;
} srec;

static srec *get_srec(srec *t, uint64_t sid) {
  for (int i = 0; i < MAX_STREAMS; ++i) {
    if (t[i].used && t[i].sid == sid) return &t[i];
    if (!t[i].used) {
      memset(&t[i], 0, sizeof(t[i]));
      t[i].used = 1;
      t[i].sid = sid;
      return &t[i];
    }
  }
  return NULL;
}

static int do_server(uint16_t port, const char *cert, const char *key) {
  int outport = 0;
  int fd = udp_socket(port, &outport);
  if (fd < 0) { perror("server bind"); return 1; }
  printf("READY %d\n", outport);
  fflush(stdout);
  uint64_t now = now_ns();
  anq_conn c = anq_conn_new_server_alpn(now, (const uint8_t *)cert,
      strlen(cert), (const uint8_t *)key, strlen(key), (const uint8_t *)"h3", 2);
  if (!c) { fprintf(stderr, "server conn_new failed\n"); return 1; }
  srec streams[MAX_STREAMS];
  memset(streams, 0, sizeof(streams));
  struct sockaddr_in peer;
  int have_peer = 0;
  uint8_t buf[65535];
  uint64_t deadline = now + 15000000000ULL;
  int done = 0, handshaken = 0, responses = 0;
  while (!done && now_ns() < deadline) {
    now = now_ns();
    if (have_peer) {
      for (;;) {
        int64_t n = anq_conn_send(c, now, buf, sizeof(buf));
        if (n <= 0) break;
        sendto(fd, buf, (size_t)n, 0, (struct sockaddr *)&peer, sizeof(peer));
      }
    }
    struct pollfd pf = { fd, POLLIN, 0 };
    int pr = poll(&pf, 1, 2);
    if (pr > 0 && (pf.revents & POLLIN)) {
      for (;;) {
        struct sockaddr_in from;
        socklen_t fl = sizeof(from);
        ssize_t n = recvfrom(fd, buf, sizeof(buf), 0, (struct sockaddr *)&from, &fl);
        if (n <= 0) break;
        peer = from; have_peer = 1;
        int64_t er = anq_conn_recv(c, buf, (uint64_t)n, now);
        if (er > 0) {
          fprintf(stderr, "server recv transport error %lld\n", (long long)er);
          done = 1;
          break;
        }
      }
    }
    anq_event ev;
    while (anq_conn_event_pop(c, &ev) > 0) {
      if (ev.kind == ANQ_EVENT_HANDSHAKE_COMPLETE && !handshaken) {
        handshaken = 1;
        printf("PASS udp_server_handshake\n");
        fflush(stdout);
      } else if (ev.kind == ANQ_EVENT_STREAM_DATA || ev.kind == ANQ_EVENT_STREAM_FIN) {
        srec *r = get_srec(streams, ev.stream_id);
        if (!r) continue;
        uint8_t tmp[4096];
        int64_t rn;
        while ((rn = anq_conn_stream_read(c, ev.stream_id, tmp, sizeof(tmp))) > 0) {
          if (r->len + (size_t)rn <= MAX_MSG) {
            memcpy(r->buf + r->len, tmp, (size_t)rn);
            r->len += (size_t)rn;
          }
        }
        if (anq_conn_stream_fin(c, ev.stream_id) == 1) r->fin = 1;
        if (r->fin && !r->responded) {
          char *out = malloc(r->len + 16);
          if (!out) continue;
          size_t ol = 0;
          int ispfx = (r->len >= 4 && memcmp(r->buf, "GET ", 4) == 0);
          int pfx = (r->len >= 5 && memcmp(r->buf, "POST ", 5) == 0);
          ol += (size_t)snprintf(out, 16, "R:");
          if (r->len) memcpy(out + ol, r->buf, r->len);
          ol += r->len;
          if (anq_conn_stream_write(c, ev.stream_id, (const uint8_t *)out, ol, 1) == 0) {
            r->responded = 1;
            r->is_get = ispfx || pfx;
            responses++;
            printf("PASS udp_server_response sid=%llu len=%zu kind=%s\n",
                   (unsigned long long)ev.stream_id, ol, ispfx ? "GET" : (pfx ? "POST" : "OTHER"));
            fflush(stdout);
          }
          free(out);
        }
      } else if (ev.kind == ANQ_EVENT_CLOSED) {
        printf("PASS udp_server_peer_closed\n");
        fflush(stdout);
        done = 1;
      }
    }
    if (anq_conn_is_closed(c)) done = 1;
  }
  anq_conn_free(c);
  close(fd);
  printf("SERVER_DONE responses=%d handshaken=%d\n", responses, handshaken);
  return (handshaken && responses >= 1) ? 0 : 1;
}

typedef struct crec {
  uint64_t sid;
  int used;
  unsigned char buf[MAX_MSG];
  size_t len;
  int fin;
  int ok;
} crec;

static crec *get_crec(crec *t, uint64_t sid) {
  for (int i = 0; i < MAX_STREAMS; ++i) {
    if (t[i].used && t[i].sid == sid) return &t[i];
    if (!t[i].used) {
      memset(&t[i], 0, sizeof(t[i]));
      t[i].used = 1;
      t[i].sid = sid;
      return &t[i];
    }
  }
  return NULL;
}

static int do_client(uint16_t port, int expected) {
  int fd = udp_socket(0, NULL);
  if (fd < 0) { perror("client socket"); return 1; }
  struct sockaddr_in target;
  set_target(&target, port);
  uint64_t now = now_ns();
  anq_conn c = anq_conn_new_client(now, (const uint8_t *)"h3", 2,
                                   NULL, 0, NULL, 0, 0);
  if (!c) { fprintf(stderr, "client conn_new failed\n"); return 1; }
  uint8_t buf[65535];
  int handshaken = 0, sent_requests = 0, completed = 0, close_started = 0;
  crec recs[MAX_STREAMS];
  memset(recs, 0, sizeof(recs));
  /* request payloads: GET, POST (4 KiB), and three concurrent streams */
  char post[4096];
  memset(post, 'P', sizeof(post));
  memcpy(post, "POST /echo ", 11);
  const char *gets[3] = { "GET /c/one", "GET /c/two", "GET /c/three" };
  uint64_t deadline = now + 15000000000ULL;
  while (now_ns() < deadline) {
    now = now_ns();
    for (;;) {
      int64_t n = anq_conn_send(c, now, buf, sizeof(buf));
      if (n <= 0) break;
      sendto(fd, buf, (size_t)n, 0, (struct sockaddr *)&target, sizeof(target));
    }
    struct pollfd pf = { fd, POLLIN, 0 };
    int pr = poll(&pf, 1, 2);
    if (pr > 0 && (pf.revents & POLLIN)) {
      for (;;) {
        ssize_t n = recvfrom(fd, buf, sizeof(buf), 0, NULL, NULL);
        if (n <= 0) break;
        int64_t er = anq_conn_recv(c, buf, (uint64_t)n, now);
        if (er > 0) {
          fprintf(stderr, "client recv transport error %lld\n", (long long)er);
          anq_conn_free(c);
          return 1;
        }
      }
    }
    anq_event ev;
    while (anq_conn_event_pop(c, &ev) > 0) {
      if (ev.kind == ANQ_EVENT_HANDSHAKE_COMPLETE && !handshaken) {
        handshaken = 1;
        printf("PASS udp_client_handshake\n");
        fflush(stdout);
      } else if (ev.kind == ANQ_EVENT_STREAM_DATA || ev.kind == ANQ_EVENT_STREAM_FIN) {
        crec *r = get_crec(recs, ev.stream_id);
        if (!r) continue;
        uint8_t tmp[4096];
        int64_t rn;
        while ((rn = anq_conn_stream_read(c, ev.stream_id, tmp, sizeof(tmp))) > 0) {
          if (r->len + (size_t)rn <= MAX_MSG) {
            memcpy(r->buf + r->len, tmp, (size_t)rn);
            r->len += (size_t)rn;
          }
        }
        if (anq_conn_stream_fin(c, ev.stream_id) == 1) r->fin = 1;
        if (r->fin && !r->ok) {
          /* response must start with R: and echo the request */
          int valid = (r->len >= 2 && r->buf[0] == 'R' && r->buf[1] == ':');
          if (ev.stream_id == 0)
            valid = valid && r->len == 12 && memcmp(r->buf + 2, "GET /hello", 10) == 0;
          if (ev.stream_id == 4)
            valid = valid && r->len == 4098 && memcmp(r->buf + 2, post, sizeof(post)) == 0;
          if (ev.stream_id == 8 || ev.stream_id == 12 || ev.stream_id == 16) {
            int gi = ev.stream_id == 8 ? 0 : (ev.stream_id == 12 ? 1 : 2);
            size_t gl = strlen(gets[gi]);
            valid = valid && r->len == gl + 2 && memcmp(r->buf + 2, gets[gi], gl) == 0;
          }
          r->ok = valid;
          completed++;
          printf("%s udp_client_response sid=%llu len=%zu valid=%d\n",
                 valid ? "PASS" : "FAIL", (unsigned long long)ev.stream_id, r->len, valid);
          fflush(stdout);
          if (!valid) {
            anq_conn_free(c);
            close(fd);
            return 1;
          }
        }
      } else if (ev.kind == ANQ_EVENT_CLOSED) {
        /* peer closed; exit once responses done */
      }
    }
    if (handshaken && !sent_requests) {
      int ok = 1;
      ok &= anq_conn_stream_write(c, 0, (const uint8_t *)"GET /hello", 10, 1) == 0;
      ok &= anq_conn_stream_write(c, 4, (const uint8_t *)post, sizeof(post), 1) == 0;
      for (int i = 0; i < 3; ++i) {
        uint64_t sid = (uint64_t)(8 + 4 * i);
        ok &= anq_conn_stream_write(c, sid, (const uint8_t *)gets[i],
                                    strlen(gets[i]), 1) == 0;
      }
      sent_requests = ok;
      printf("%s udp_client_requests_sent\n", ok ? "PASS" : "FAIL");
      fflush(stdout);
    }
    if (expected > 0 && completed >= expected && !close_started) {
      close_started = 1;
      anq_conn_close_app(c, 42);
      printf("PASS udp_client_close_app\n");
      fflush(stdout);
    }
    if (anq_conn_is_closed(c)) {
      if (close_started) {
        printf("PASS udp_client_closed\n");
        fflush(stdout);
        close_started = 2;
      }
      break;
    }
  }
  int all_ok = handshaken && sent_requests && completed >= expected;
  for (int i = 0; i < MAX_STREAMS; ++i)
    if (recs[i].used && !recs[i].ok) all_ok = 0;
  printf("%s udp_client_summary handshake=%d sent=%d completed=%d expected=%d\n",
         all_ok ? "PASS" : "FAIL", handshaken, sent_requests, completed, expected);
  anq_conn_free(c);
  close(fd);
  return all_ok ? 0 : 1;
}

static int do_proxy(uint16_t listen_port, uint16_t server_port, uint64_t drop_every) {
  int lfd = udp_socket(listen_port, NULL);
  int sfd = udp_socket(0, NULL);
  if (lfd < 0 || sfd < 0) { perror("proxy socket"); return 1; }
  struct sockaddr_in srv;
  set_target(&srv, server_port);
  struct sockaddr_in client;
  int have_client = 0;
  uint64_t packets = 0, dropped = 0;
  uint8_t buf[65535];
  uint64_t deadline = now_ns() + 15000000000ULL;
  while (now_ns() < deadline) {
    struct pollfd pf[2] = { { lfd, POLLIN, 0 }, { sfd, POLLIN, 0 } };
    int pr = poll(pf, 2, 5);
    if (pr <= 0) continue;
    if (pf[0].revents & POLLIN) {
      for (;;) {
        struct sockaddr_in from;
        socklen_t fl = sizeof(from);
        ssize_t n = recvfrom(lfd, buf, sizeof(buf), 0, (struct sockaddr *)&from, &fl);
        if (n <= 0) break;
        client = from; have_client = 1;
        packets++;
        if (drop_every && (packets % drop_every) == 0) { dropped++; continue; }
        sendto(sfd, buf, (size_t)n, 0, (struct sockaddr *)&srv, sizeof(srv));
      }
    }
    if (pf[1].revents & POLLIN) {
      for (;;) {
        ssize_t n = recvfrom(sfd, buf, sizeof(buf), 0, NULL, NULL);
        if (n <= 0) break;
        packets++;
        if (drop_every && (packets % drop_every) == 0) { dropped++; continue; }
        if (have_client)
          sendto(lfd, buf, (size_t)n, 0, (struct sockaddr *)&client, sizeof(client));
      }
    }
  }
  printf("PROXY_DONE packets=%llu dropped=%llu\n",
         (unsigned long long)packets, (unsigned long long)dropped);
  close(lfd);
  close(sfd);
  return 0;
}

int main(int argc, char **argv) {
  if (argc >= 5 && strcmp(argv[1], "server") == 0) {
    return do_server((uint16_t)atoi(argv[2]), argv[3], argv[4]);
  }
  if (argc >= 3 && strcmp(argv[1], "client") == 0) {
    int expected = argc >= 4 ? atoi(argv[3]) : 5;
    return do_client((uint16_t)atoi(argv[2]), expected);
  }
  if (argc >= 5 && strcmp(argv[1], "proxy") == 0) {
    return do_proxy((uint16_t)atoi(argv[2]), (uint16_t)atoi(argv[3]),
                    (uint64_t)strtoull(argv[4], NULL, 10));
  }
  fprintf(stderr, "usage: %s server <port> <cert> <key> | client <port> [n] | proxy <listen> <server> <drop_every>\n", argv[0]);
  return 2;
}
