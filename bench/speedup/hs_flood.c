/* SPDX-License-Identifier: Apache-2.0
 * Multi-threaded TLS handshake flood generator (S3 hs-c64 / hs-c256).
 * Uses OpenSSL 3 non-blocking sockets or per-conn threads to drive exact
 * concurrency with minimal generator CPU overhead.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static atomic_int g_stop = 0;
static atomic_uint_fast64_t g_ok = 0;
static atomic_uint_fast64_t g_err = 0;

struct cfg {
    const char *host;
    uint16_t    port;
    const char *sni;
    const char *groups;
    int         conns;
    int         threads;
    int         duration_s;
};

struct slot {
    int  fd;
    SSL *ssl;
    int  want_out;
};

static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static void close_slot(int ep, struct slot *s) {
    if (s->fd >= 0) {
        epoll_ctl(ep, EPOLL_CTL_DEL, s->fd, NULL);
        if (s->ssl) {
            SSL_free(s->ssl);
            s->ssl = NULL;
        }
        close(s->fd);
        s->fd = -1;
        s->want_out = 0;
    }
}

static int open_slot(int ep, SSL_CTX *ctx, const struct cfg *c,
                     const struct sockaddr_in *addr, struct slot *s, int idx) {
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    struct linger lg = { .l_onoff = 1, .l_linger = 0 };
    setsockopt(fd, SOL_SOCKET, SO_LINGER, &lg, sizeof(lg));

    int r = connect(fd, (const struct sockaddr *)addr, sizeof(*addr));
    if (r < 0 && errno != EINPROGRESS) {
        close(fd);
        return -1;
    }
    SSL *ssl = SSL_new(ctx);
    if (!ssl) {
        close(fd);
        return -1;
    }
    if (c->sni && c->sni[0]) {
        SSL_set_tlsext_host_name(ssl, c->sni);
    }
    SSL_set_fd(ssl, fd);
    SSL_set_connect_state(ssl);

    s->fd = fd;
    s->ssl = ssl;
    s->want_out = 1;
    struct epoll_event ev;
    ev.events = EPOLLIN | EPOLLOUT | EPOLLRDHUP;
    ev.data.u32 = (uint32_t)idx;
    if (epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev) < 0) {
        SSL_free(ssl);
        close(fd);
        s->fd = -1;
        s->ssl = NULL;
        return -1;
    }
    return 0;
}

static void mod_slot(int ep, struct slot *s, int idx, int want_out) {
    if (s->want_out == want_out) return;
    struct epoll_event ev;
    ev.events = EPOLLIN | EPOLLRDHUP | (want_out ? EPOLLOUT : 0);
    ev.data.u32 = (uint32_t)idx;
    epoll_ctl(ep, EPOLL_CTL_MOD, s->fd, &ev);
    s->want_out = want_out;
}

struct targ {
    const struct cfg *c;
    int               conns;
};

static void *worker(void *arg) {
    struct targ *ta = (struct targ *)arg;
    const struct cfg *c = ta->c;
    int nslots = ta->conns;

    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) return NULL;
    SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION);
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
    if (c->groups && c->groups[0]) {
        SSL_CTX_set1_groups_list(ctx, c->groups);
    }

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(c->port);
    inet_pton(AF_INET, c->host, &addr.sin_addr);

    int ep = epoll_create1(EPOLL_CLOEXEC);
    struct slot *slots = calloc((size_t)nslots, sizeof(struct slot));
    for (int i = 0; i < nslots; i++) {
        slots[i].fd = -1;
        if (open_slot(ep, ctx, c, &addr, &slots[i], i) < 0) {
            atomic_fetch_add_explicit(&g_err, 1, memory_order_relaxed);
        }
    }

    struct epoll_event events[256];
    while (!atomic_load_explicit(&g_stop, memory_order_relaxed)) {
        int nfds = epoll_wait(ep, events, 256, 50);
        if (nfds < 0) {
            if (errno == EINTR) continue;
            break;
        }
        for (int i = 0; i < nfds; i++) {
            int idx = (int)events[i].data.u32;
            uint32_t mask = events[i].events;
            struct slot *s = &slots[idx];
            if (s->fd < 0) continue;

            if (mask & (EPOLLERR | EPOLLHUP)) {
                atomic_fetch_add_explicit(&g_err, 1, memory_order_relaxed);
                close_slot(ep, s);
                if (!atomic_load_explicit(&g_stop, memory_order_relaxed)) {
                    open_slot(ep, ctx, c, &addr, s, idx);
                }
                continue;
            }

            int r = SSL_connect(s->ssl);
            if (r == 1) {
                atomic_fetch_add_explicit(&g_ok, 1, memory_order_relaxed);
                close_slot(ep, s);
                if (!atomic_load_explicit(&g_stop, memory_order_relaxed)) {
                    open_slot(ep, ctx, c, &addr, s, idx);
                }
            } else {
                int err = SSL_get_error(s->ssl, r);
                if (err == SSL_ERROR_WANT_READ) {
                    mod_slot(ep, s, idx, 0);
                } else if (err == SSL_ERROR_WANT_WRITE) {
                    mod_slot(ep, s, idx, 1);
                } else {
                    atomic_fetch_add_explicit(&g_err, 1, memory_order_relaxed);
                    close_slot(ep, s);
                    if (!atomic_load_explicit(&g_stop, memory_order_relaxed)) {
                        open_slot(ep, ctx, c, &addr, s, idx);
                    }
                }
            }
        }
    }

    for (int i = 0; i < nslots; i++) close_slot(ep, &slots[i]);
    free(slots);
    close(ep);
    SSL_CTX_free(ctx);
    return NULL;
}

int main(int argc, char **argv) {
    struct cfg c = {
        .host = "127.0.0.1",
        .port = 18443,
        .sni = "dev.example.com",
        .groups = "X25519",
        .conns = 64,
        .threads = 4,
        .duration_s = 10,
    };
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--host") == 0 && i + 1 < argc) c.host = argv[++i];
        else if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) c.port = (uint16_t)atoi(argv[++i]);
        else if (strcmp(argv[i], "--sni") == 0 && i + 1 < argc) c.sni = argv[++i];
        else if (strcmp(argv[i], "--groups") == 0 && i + 1 < argc) c.groups = argv[++i];
        else if (strcmp(argv[i], "-c") == 0 && i + 1 < argc) c.conns = atoi(argv[++i]);
        else if (strcmp(argv[i], "-t") == 0 && i + 1 < argc) c.threads = atoi(argv[++i]);
        else if (strcmp(argv[i], "-d") == 0 && i + 1 < argc) c.duration_s = atoi(argv[++i]);
    }
    if (c.threads < 1) c.threads = 1;
    if (c.threads > 16) c.threads = 16;
    if (c.conns < c.threads) c.threads = c.conns;

    signal(SIGPIPE, SIG_IGN);
    uint64_t t0 = now_ns();
    pthread_t tids[16];
    struct targ args[16];
    int base = c.conns / c.threads;
    int rem = c.conns % c.threads;
    for (int i = 0; i < c.threads; i++) {
        args[i].c = &c;
        args[i].conns = base + (i < rem ? 1 : 0);
        pthread_create(&tids[i], NULL, worker, &args[i]);
    }
    sleep((unsigned)c.duration_s);
    atomic_store(&g_stop, 1);
    for (int i = 0; i < c.threads; i++) pthread_join(tids[i], NULL);
    double elapsed = (double)(now_ns() - t0) / 1e9;
    uint64_t ok = atomic_load(&g_ok);
    uint64_t err = atomic_load(&g_err);
    printf("{\"ok\":%llu,\"err\":%llu,\"elapsed_s\":%.4f,\"hs_per_sec\":%.2f}\n",
           (unsigned long long)ok, (unsigned long long)err, elapsed,
           elapsed > 0 ? (double)ok / elapsed : 0.0);
    return 0;
}
