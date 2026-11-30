/* SPDX-License-Identifier: Apache-2.0
 * Minimal multi-threaded Linux epoll + SO_REUSEPORT HTTP/1.1 keep-alive origin
 * server for edge proxy benchmarking. Zero per-request allocations.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <unistd.h>

#define MAX_FD      65536
#define MAX_EVENTS  512
#define RX_CAP      8192
#define TX_CAP      4096

static char g_resp_small_ka[512];
static size_t g_resp_small_ka_len;
static char g_resp_small_cl[512];
static size_t g_resp_small_cl_len;

static char g_resp_json_ka[2048];
static size_t g_resp_json_ka_len;
static char g_resp_json_cl[2048];
static size_t g_resp_json_cl_len;

static char g_resp_health_ka[256];
static size_t g_resp_health_ka_len;
static char g_resp_health_cl[256];
static size_t g_resp_health_cl_len;

static void build_responses(void) {
    /* Exact 64-byte JSON body */
    const char *small_body =
        "{\"ok\":true,\"svc\":\"edge-bench\",\"tier\":\"small\",\"pad\":\"0123456789\"}";
    size_t small_len = strlen(small_body);

    g_resp_small_ka_len = (size_t)snprintf(
        g_resp_small_ka, sizeof(g_resp_small_ka),
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: application/json\r\n"
        "Content-Length: %zu\r\n"
        "Connection: keep-alive\r\n\r\n%s",
        small_len, small_body);
    g_resp_small_cl_len = (size_t)snprintf(
        g_resp_small_cl, sizeof(g_resp_small_cl),
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: application/json\r\n"
        "Content-Length: %zu\r\n"
        "Connection: close\r\n\r\n%s",
        small_len, small_body);

    /* Exact 1024-byte JSON body */
    char json_body[1025];
    const char *prefix = "{\"ok\":true,\"svc\":\"edge-bench\",\"tier\":\"json\",\"pad\":\"";
    const char *suffix = "\"}";
    size_t plen = strlen(prefix);
    size_t slen = strlen(suffix);
    memcpy(json_body, prefix, plen);
    for (size_t i = plen; i < 1024 - slen; i++) {
        json_body[i] = (char)('a' + (i % 26));
    }
    memcpy(json_body + 1024 - slen, suffix, slen);
    json_body[1024] = '\0';

    g_resp_json_ka_len = (size_t)snprintf(
        g_resp_json_ka, sizeof(g_resp_json_ka),
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: application/json\r\n"
        "Content-Length: 1024\r\n"
        "Connection: keep-alive\r\n\r\n%s",
        json_body);
    g_resp_json_cl_len = (size_t)snprintf(
        g_resp_json_cl, sizeof(g_resp_json_cl),
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: application/json\r\n"
        "Content-Length: 1024\r\n"
        "Connection: close\r\n\r\n%s",
        json_body);

    const char *health_body = "ok\n";
    g_resp_health_ka_len = (size_t)snprintf(
        g_resp_health_ka, sizeof(g_resp_health_ka),
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: text/plain\r\n"
        "Content-Length: 3\r\n"
        "Connection: keep-alive\r\n\r\n%s",
        health_body);
    g_resp_health_cl_len = (size_t)snprintf(
        g_resp_health_cl, sizeof(g_resp_health_cl),
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: text/plain\r\n"
        "Content-Length: 3\r\n"
        "Connection: close\r\n\r\n%s",
        health_body);
}

struct conn {
    uint16_t rx_len;
    uint16_t tx_off;
    uint16_t tx_len;
    uint8_t  close_after;
    uint8_t  want_out;
    char     rx[RX_CAP];
    char     tx[TX_CAP];
};

static int set_nonblocking(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) return -1;
    return fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

static int make_listener(uint16_t port) {
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        close(fd);
        return -1;
    }
    if (listen(fd, 4096) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int header_requests_close(const char *buf, size_t len) {
    for (size_t i = 0; i + 16 < len; i++) {
        if (buf[i] == '\n' &&
            (buf[i + 1] == 'C' || buf[i + 1] == 'c') &&
            strncasecmp(buf + i + 1, "connection:", 11) == 0) {
            const char *p = buf + i + 12;
            const char *end = buf + len;
            while (p < end && (*p == ' ' || *p == '\t')) p++;
            if ((size_t)(end - p) >= 5 && strncasecmp(p, "close", 5) == 0) {
                return 1;
            }
        }
    }
    return 0;
}

static const char *find_head_end(const char *buf, size_t len) {
    if (len < 4) return NULL;
    for (size_t i = 0; i + 3 < len; i++) {
        if (buf[i] == '\r' && buf[i + 1] == '\n' &&
            buf[i + 2] == '\r' && buf[i + 3] == '\n') {
            return buf + i + 4;
        }
    }
    return NULL;
}

static void close_conn(int ep, int fd, struct conn *conns) {
    epoll_ctl(ep, EPOLL_CTL_DEL, fd, NULL);
    close(fd);
    if (fd >= 0 && fd < MAX_FD) {
        conns[fd].rx_len = 0;
        conns[fd].tx_off = 0;
        conns[fd].tx_len = 0;
        conns[fd].close_after = 0;
        conns[fd].want_out = 0;
    }
}

static void set_epoll_out(int ep, int fd, struct conn *c, uint8_t want_out) {
    if (c->want_out == want_out) return;
    struct epoll_event ev;
    ev.events = EPOLLIN | EPOLLRDHUP | (want_out ? EPOLLOUT : 0);
    ev.data.fd = fd;
    epoll_ctl(ep, EPOLL_CTL_MOD, fd, &ev);
    c->want_out = want_out;
}

static int flush_tx(int ep, int fd, struct conn *c) {
    while (c->tx_off < c->tx_len) {
        ssize_t n = send(fd, c->tx + c->tx_off, c->tx_len - c->tx_off, MSG_NOSIGNAL);
        if (n > 0) {
            c->tx_off += (uint16_t)n;
        } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            set_epoll_out(ep, fd, c, 1);
            return 0;
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else {
            return -1;
        }
    }
    c->tx_off = 0;
    c->tx_len = 0;
    if (c->want_out) set_epoll_out(ep, fd, c, 0);
    return c->close_after ? -1 : 0;
}

static int handle_requests(int ep, int fd, struct conn *c) {
    while (c->rx_len > 0) {
        const char *end = find_head_end(c->rx, c->rx_len);
        if (!end) break;

        size_t req_len = (size_t)(end - c->rx);
        int is_close = header_requests_close(c->rx, req_len);

        /* Parse path from first line: METHOD <path> HTTP/... */
        const char *sp1 = memchr(c->rx, ' ', req_len);
        const char *path = sp1 ? sp1 + 1 : "/";
        size_t rem_after_sp1 = sp1 ? (req_len - (size_t)(path - c->rx)) : 1;

        const char *resp = g_resp_json_ka;
        size_t resp_len = g_resp_json_ka_len;
        if (rem_after_sp1 >= 6 && memcmp(path, "/small", 6) == 0 &&
            (path[6] == ' ' || path[6] == '?')) {
            resp = is_close ? g_resp_small_cl : g_resp_small_ka;
            resp_len = is_close ? g_resp_small_cl_len : g_resp_small_ka_len;
        } else if (rem_after_sp1 >= 8 && memcmp(path, "/healthz", 8) == 0 &&
                   (path[8] == ' ' || path[8] == '?')) {
            resp = is_close ? g_resp_health_cl : g_resp_health_ka;
            resp_len = is_close ? g_resp_health_cl_len : g_resp_health_ka_len;
        } else {
            resp = is_close ? g_resp_json_cl : g_resp_json_ka;
            resp_len = is_close ? g_resp_json_cl_len : g_resp_json_ka_len;
        }

        size_t leftover = c->rx_len - req_len;
        if (leftover > 0) memmove(c->rx, end, leftover);
        c->rx_len = (uint16_t)leftover;
        if (is_close) c->close_after = 1;

        /* Fast path: send directly if tx buffer empty */
        if (c->tx_len == 0) {
            ssize_t n = send(fd, resp, resp_len, MSG_NOSIGNAL);
            if (n == (ssize_t)resp_len) {
                if (c->close_after) return -1;
                continue;
            }
            if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
                return -1;
            }
            size_t sent = (n > 0) ? (size_t)n : 0;
            size_t rem = resp_len - sent;
            memcpy(c->tx, resp + sent, rem);
            c->tx_off = 0;
            c->tx_len = (uint16_t)rem;
            set_epoll_out(ep, fd, c, 1);
            break;
        } else {
            if (c->tx_len + resp_len > TX_CAP) return -1;
            memcpy(c->tx + c->tx_len, resp, resp_len);
            c->tx_len += (uint16_t)resp_len;
            if (flush_tx(ep, fd, c) < 0) return -1;
            if (c->tx_len > 0) break;
        }
    }
    return 0;
}

struct worker_arg {
    uint16_t port;
};

static void *worker_main(void *arg) {
    uint16_t port = ((struct worker_arg *)arg)->port;
    int lfd = make_listener(port);
    if (lfd < 0) {
        perror("make_listener");
        exit(1);
    }

    int ep = epoll_create1(EPOLL_CLOEXEC);
    if (ep < 0) {
        perror("epoll_create1");
        exit(1);
    }

    struct epoll_event ev;
    ev.events = EPOLLIN;
    ev.data.fd = lfd;
    epoll_ctl(ep, EPOLL_CTL_ADD, lfd, &ev);

    struct conn *conns = calloc(MAX_FD, sizeof(struct conn));
    if (!conns) {
        perror("calloc");
        exit(1);
    }

    struct epoll_event events[MAX_EVENTS];
    for (;;) {
        int nfds = epoll_wait(ep, events, MAX_EVENTS, 1000);
        if (nfds < 0) {
            if (errno == EINTR) continue;
            break;
        }
        for (int i = 0; i < nfds; i++) {
            int fd = events[i].data.fd;
            uint32_t mask = events[i].events;

            if (fd == lfd) {
                for (;;) {
                    int cfd = accept4(lfd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
                    if (cfd < 0) {
                        if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                        if (errno == EINTR) continue;
                        break;
                    }
                    if (cfd >= MAX_FD) {
                        close(cfd);
                        continue;
                    }
                    int one = 1;
                    setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
                    conns[cfd].rx_len = 0;
                    conns[cfd].tx_off = 0;
                    conns[cfd].tx_len = 0;
                    conns[cfd].close_after = 0;
                    conns[cfd].want_out = 0;
                    struct epoll_event cev;
                    cev.events = EPOLLIN | EPOLLRDHUP;
                    cev.data.fd = cfd;
                    epoll_ctl(ep, EPOLL_CTL_ADD, cfd, &cev);
                }
                continue;
            }

            if (mask & (EPOLLERR | EPOLLHUP)) {
                close_conn(ep, fd, conns);
                continue;
            }

            struct conn *c = &conns[fd];
            if ((mask & EPOLLOUT) && c->tx_len > 0) {
                if (flush_tx(ep, fd, c) < 0) {
                    close_conn(ep, fd, conns);
                    continue;
                }
            }

            if (mask & EPOLLIN) {
                int dead = 0;
                for (;;) {
                    if (c->rx_len >= RX_CAP) {
                        dead = 1;
                        break;
                    }
                    ssize_t n = recv(fd, c->rx + c->rx_len, RX_CAP - c->rx_len, 0);
                    if (n > 0) {
                        c->rx_len += (uint16_t)n;
                        if (handle_requests(ep, fd, c) < 0) {
                            dead = 1;
                            break;
                        }
                        if (c->tx_len > 0) break;
                    } else if (n == 0) {
                        dead = 1;
                        break;
                    } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
                        break;
                    } else if (errno == EINTR) {
                        continue;
                    } else {
                        dead = 1;
                        break;
                    }
                }
                if (dead) {
                    close_conn(ep, fd, conns);
                    continue;
                }
            }

            if ((mask & EPOLLRDHUP) && c->tx_len == 0) {
                close_conn(ep, fd, conns);
            }
        }
    }

    free(conns);
    close(ep);
    close(lfd);
    return NULL;
}

int main(int argc, char **argv) {
    uint16_t port = 18080;
    int threads = 2;
    if (argc >= 2) port = (uint16_t)atoi(argv[1]);
    if (argc >= 3) threads = atoi(argv[2]);
    if (threads < 1) threads = 1;
    if (threads > 16) threads = 16;

    signal(SIGPIPE, SIG_IGN);
    build_responses();

    struct worker_arg arg = { .port = port };
    pthread_t tids[16];
    for (int i = 0; i < threads; i++) {
        if (pthread_create(&tids[i], NULL, worker_main, &arg) != 0) {
            perror("pthread_create");
            return 1;
        }
    }
    fprintf(stderr, "upstream ready on 127.0.0.1:%u (%d threads)\n", port, threads);
    fflush(stderr);
    for (int i = 0; i < threads; i++) {
        pthread_join(tids[i], NULL);
    }
    return 0;
}
