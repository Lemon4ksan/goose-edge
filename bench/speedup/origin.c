/* SPDX-License-Identifier: Apache-2.0
 * Multi-threaded Linux epoll + SO_REUSEPORT HTTP/1.1 & HTTPS (OpenSSL 3)
 * keep-alive origin server for goose-edge speedup benchmarks and probes.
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
#include <strings.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <unistd.h>

#define MAX_FD       65536
#define MAX_EVENTS   512
#define RX_CAP       65536
#define TX_DYN_CAP   4096

static atomic_uint_fast64_t g_http_accepts = 0;
static atomic_uint_fast64_t g_http_requests = 0;
static atomic_uint_fast64_t g_https_accepts = 0;
static atomic_uint_fast64_t g_https_requests = 0;
static atomic_uint_fast64_t g_https_resumed = 0;

static char g_resp_small_ka[512];
static size_t g_resp_small_ka_len;
static char g_resp_small_cl[512];
static size_t g_resp_small_cl_len;

static char g_resp_json_ka[2048];
static size_t g_resp_json_ka_len;
static char g_resp_json_cl[2048];
static size_t g_resp_json_cl_len;

static char g_resp_big30k_ka[32768];
static size_t g_resp_big30k_ka_len;
static char g_resp_big30k_cl[32768];
static size_t g_resp_big30k_cl_len;

static char g_resp_health_ka[256];
static size_t g_resp_health_ka_len;
static char g_resp_health_cl[256];
static size_t g_resp_health_cl_len;

static SSL_CTX *g_ssl_ctx = NULL;

static void build_responses(void) {
    const char *small_body =
        "{\"ok\":true,\"svc\":\"edge-bench\",\"tier\":\"small\",\"pad\":\"0123456789\"}";
    size_t small_len = strlen(small_body);
    g_resp_small_ka_len = (size_t)snprintf(
        g_resp_small_ka, sizeof(g_resp_small_ka),
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
        "Content-Length: %zu\r\nConnection: keep-alive\r\n\r\n%s",
        small_len, small_body);
    g_resp_small_cl_len = (size_t)snprintf(
        g_resp_small_cl, sizeof(g_resp_small_cl),
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
        "Content-Length: %zu\r\nConnection: close\r\n\r\n%s",
        small_len, small_body);

    char json_body[1025];
    const char *prefix = "{\"ok\":true,\"svc\":\"edge-bench\",\"tier\":\"json\",\"pad\":\"";
    const char *suffix = "\"}";
    size_t plen = strlen(prefix), slen = strlen(suffix);
    memcpy(json_body, prefix, plen);
    for (size_t i = plen; i < 1024 - slen; i++) {
        json_body[i] = (char)('a' + (i % 26));
    }
    memcpy(json_body + 1024 - slen, suffix, slen);
    json_body[1024] = '\0';
    g_resp_json_ka_len = (size_t)snprintf(
        g_resp_json_ka, sizeof(g_resp_json_ka),
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
        "Content-Length: 1024\r\nConnection: keep-alive\r\n\r\n%s",
        json_body);
    g_resp_json_cl_len = (size_t)snprintf(
        g_resp_json_cl, sizeof(g_resp_json_cl),
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
        "Content-Length: 1024\r\nConnection: close\r\n\r\n%s",
        json_body);

    /* Exact 30,720-byte (30 KiB) JSON body */
    static char big_body[30721];
    const char *bpre = "{\"ok\":true,\"size\":30720,\"items\":[";
    size_t bp = strlen(bpre);
    memcpy(big_body, bpre, bp);
    const char *rec = "{\"id\":12345,\"name\":\"goose-edge-item\",\"status\":\"active\"},";
    size_t rlen = strlen(rec);
    size_t pos = bp;
    while (pos + rlen + 32 < 30720) {
        memcpy(big_body + pos, rec, rlen);
        pos += rlen;
    }
    const char *bmid = "\"";
    memcpy(big_body + pos, bmid, 1);
    pos += 1;
    while (pos + 3 < 30720) {
        big_body[pos++] = 'x';
    }
    memcpy(big_body + pos, "\"]}", 3);
    pos += 3;
    big_body[pos] = '\0';

    g_resp_big30k_ka_len = (size_t)snprintf(
        g_resp_big30k_ka, sizeof(g_resp_big30k_ka),
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
        "Content-Length: %zu\r\nConnection: keep-alive\r\n\r\n%s",
        pos, big_body);
    g_resp_big30k_cl_len = (size_t)snprintf(
        g_resp_big30k_cl, sizeof(g_resp_big30k_cl),
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
        "Content-Length: %zu\r\nConnection: close\r\n\r\n%s",
        pos, big_body);

    const char *health_body = "ok\n";
    g_resp_health_ka_len = (size_t)snprintf(
        g_resp_health_ka, sizeof(g_resp_health_ka),
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
        "Content-Length: 3\r\nConnection: keep-alive\r\n\r\n%s",
        health_body);
    g_resp_health_cl_len = (size_t)snprintf(
        g_resp_health_cl, sizeof(g_resp_health_cl),
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
        "Content-Length: 3\r\nConnection: close\r\n\r\n%s",
        health_body);
}

enum body_mode {
    BODY_NONE = 0,
    BODY_CL_SINK = 1,
    BODY_CL_EARLY = 2,
    BODY_CHUNKED_SINK = 3,
    BODY_CHUNKED_EARLY = 4
};

struct conn {
    SSL        *ssl;
    uint8_t     is_tls;
    uint8_t     tls_handshaked;
    uint8_t     close_after;
    uint8_t     want_out;
    uint8_t     body_mode;
    uint8_t     chunk_state; /* 0=size line, 1=data, 2=crlf, 3=trailers */
    uint64_t    body_rem;
    uint64_t    body_total;
    size_t      rx_len;
    const char *tx_ptr;
    size_t      tx_off;
    size_t      tx_len;
    char       *rx;
    char        tx_dyn[TX_DYN_CAP];
};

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

static void set_epoll(int ep, int fd, struct conn *c, uint8_t want_out) {
    if (c->want_out == want_out) return;
    struct epoll_event ev;
    ev.events = EPOLLIN | EPOLLRDHUP | (want_out ? EPOLLOUT : 0);
    ev.data.fd = fd;
    epoll_ctl(ep, EPOLL_CTL_MOD, fd, &ev);
    c->want_out = want_out;
}

static void close_conn(int ep, int fd, struct conn *conns) {
    epoll_ctl(ep, EPOLL_CTL_DEL, fd, NULL);
    struct conn *c = &conns[fd];
    if (c->ssl) {
        SSL_free(c->ssl);
        c->ssl = NULL;
    }
    if (c->rx) {
        free(c->rx);
        c->rx = NULL;
    }
    close(fd);
    memset(c, 0, sizeof(*c));
}

static ssize_t conn_read(struct conn *c, int fd, void *buf, size_t cap, int *want_write) {
    *want_write = 0;
    if (!c->is_tls) {
        ssize_t n = recv(fd, buf, cap, 0);
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return -2;
        if (n < 0 && errno == EINTR) return -2;
        return n;
    }
    int r = SSL_read(c->ssl, buf, (int)cap);
    if (r > 0) return r;
    int err = SSL_get_error(c->ssl, r);
    if (err == SSL_ERROR_WANT_READ) return -2;
    if (err == SSL_ERROR_WANT_WRITE) {
        *want_write = 1;
        return -2;
    }
    if (err == SSL_ERROR_ZERO_RETURN) return 0;
    return -1;
}

static ssize_t conn_write(struct conn *c, int fd, const void *buf, size_t len) {
    if (!c->is_tls) {
        ssize_t n = send(fd, buf, len, MSG_NOSIGNAL);
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) return -2;
        return n;
    }
    int r = SSL_write(c->ssl, buf, (int)len);
    if (r > 0) return r;
    int err = SSL_get_error(c->ssl, r);
    if (err == SSL_ERROR_WANT_WRITE || err == SSL_ERROR_WANT_READ) return -2;
    return -1;
}

static int flush_tx(int ep, int fd, struct conn *c) {
    while (c->tx_off < c->tx_len) {
        ssize_t n = conn_write(c, fd, c->tx_ptr + c->tx_off, c->tx_len - c->tx_off);
        if (n > 0) {
            c->tx_off += (size_t)n;
        } else if (n == -2) {
            set_epoll(ep, fd, c, 1);
            return 0;
        } else {
            return -1;
        }
    }
    c->tx_ptr = NULL;
    c->tx_off = 0;
    c->tx_len = 0;
    if (c->want_out) set_epoll(ep, fd, c, 0);
    return c->close_after ? -1 : 0;
}

static int queue_resp(int ep, int fd, struct conn *c, const char *ptr, size_t len) {
    c->tx_ptr = ptr;
    c->tx_off = 0;
    c->tx_len = len;
    return flush_tx(ep, fd, c);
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

static int find_header(const char *head, size_t hlen, const char *name,
                       const char **val_out, size_t *vlen_out) {
    size_t nlen = strlen(name);
    const char *p = head;
    const char *end = head + hlen;
    while (p < end) {
        const char *nl = memchr(p, '\n', (size_t)(end - p));
        const char *line_end = nl ? nl : end;
        size_t llen = (size_t)(line_end - p);
        if (llen > 0 && p[llen - 1] == '\r') llen--;
        if (llen > nlen + 1 && strncasecmp(p, name, nlen) == 0 && p[nlen] == ':') {
            const char *v = p + nlen + 1;
            const char *ve = p + llen;
            while (v < ve && (*v == ' ' || *v == '\t')) v++;
            while (ve > v && (ve[-1] == ' ' || ve[-1] == '\t')) ve--;
            *val_out = v;
            *vlen_out = (size_t)(ve - v);
            return 1;
        }
        if (!nl) break;
        p = nl + 1;
    }
    return 0;
}

static void json_escape_copy(char *dst, size_t dcap, const char *src, size_t slen) {
    size_t j = 0;
    for (size_t i = 0; i < slen && j + 2 < dcap; i++) {
        unsigned char ch = (unsigned char)src[i];
        if (ch == '"' || ch == '\\') {
            dst[j++] = '\\';
            dst[j++] = (char)ch;
        } else if (ch >= 0x20 && ch < 0x7f) {
            dst[j++] = (char)ch;
        }
    }
    dst[j] = '\0';
}

static int finish_sink_resp(int ep, int fd, struct conn *c) {
    char body[128];
    int blen = snprintf(body, sizeof(body), "{\"received\":%llu}",
                        (unsigned long long)c->body_total);
    int rlen = snprintf(
        c->tx_dyn, sizeof(c->tx_dyn),
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
        "Content-Length: %d\r\nConnection: %s\r\n\r\n%s",
        blen, c->close_after ? "close" : "keep-alive", body);
    c->body_mode = BODY_NONE;
    c->body_rem = 0;
    c->body_total = 0;
    return queue_resp(ep, fd, c, c->tx_dyn, (size_t)rlen);
}

static int consume_chunked(struct conn *c) {
    while (c->rx_len > 0) {
        if (c->chunk_state == 0) {
            char *cr = memchr(c->rx, '\n', c->rx_len);
            if (!cr) return 0;
            size_t line_len = (size_t)(cr - c->rx) + 1;
            unsigned long long sz = strtoull(c->rx, NULL, 16);
            size_t left = c->rx_len - line_len;
            if (left > 0) memmove(c->rx, c->rx + line_len, left);
            c->rx_len = left;
            if (sz == 0) {
                c->chunk_state = 3;
            } else {
                c->body_rem = sz;
                c->chunk_state = 1;
            }
        } else if (c->chunk_state == 1) {
            size_t take = c->rx_len < c->body_rem ? c->rx_len : (size_t)c->body_rem;
            c->body_total += take;
            c->body_rem -= take;
            size_t left = c->rx_len - take;
            if (left > 0) memmove(c->rx, c->rx + take, left);
            c->rx_len = left;
            if (c->body_rem == 0) c->chunk_state = 2;
        } else if (c->chunk_state == 2) {
            if (c->rx_len < 2) return 0;
            size_t left = c->rx_len - 2;
            if (left > 0) memmove(c->rx, c->rx + 2, left);
            c->rx_len = left;
            c->chunk_state = 0;
        } else {
            /* trailers: wait for \r\n (or empty line) */
            if (c->rx_len >= 2 && c->rx[0] == '\r' && c->rx[1] == '\n') {
                size_t left = c->rx_len - 2;
                if (left > 0) memmove(c->rx, c->rx + 2, left);
                c->rx_len = left;
                c->chunk_state = 0;
                return 1; /* done */
            }
            const char *end = find_head_end(c->rx, c->rx_len);
            if (!end) return 0;
            size_t used = (size_t)(end - c->rx);
            size_t left = c->rx_len - used;
            if (left > 0) memmove(c->rx, end, left);
            c->rx_len = left;
            c->chunk_state = 0;
            return 1;
        }
    }
    return 0;
}

static int handle_rx(int ep, int fd, struct conn *c) {
    for (;;) {
        if (c->tx_len > 0) return 0;

        if (c->body_mode == BODY_CL_SINK || c->body_mode == BODY_CL_EARLY) {
            if (c->rx_len == 0) return 0;
            size_t take = c->rx_len < c->body_rem ? c->rx_len : (size_t)c->body_rem;
            c->body_total += take;
            c->body_rem -= take;
            size_t left = c->rx_len - take;
            if (left > 0) memmove(c->rx, c->rx + take, left);
            c->rx_len = left;
            if (c->body_rem > 0) return 0;
            uint8_t mode = c->body_mode;
            c->body_mode = BODY_NONE;
            if (mode == BODY_CL_SINK) {
                if (finish_sink_resp(ep, fd, c) < 0) return -1;
            }
            continue;
        }
        if (c->body_mode == BODY_CHUNKED_SINK || c->body_mode == BODY_CHUNKED_EARLY) {
            int done = consume_chunked(c);
            if (!done) return 0;
            uint8_t mode = c->body_mode;
            c->body_mode = BODY_NONE;
            if (mode == BODY_CHUNKED_SINK) {
                if (finish_sink_resp(ep, fd, c) < 0) return -1;
            }
            continue;
        }

        if (c->rx_len == 0) return 0;
        const char *end = find_head_end(c->rx, c->rx_len);
        if (!end) return 0;

        size_t req_len = (size_t)(end - c->rx);
        const char *sp1 = memchr(c->rx, ' ', req_len);
        const char *path = sp1 ? sp1 + 1 : "/";
        const char *sp2 = sp1 ? memchr(path, ' ', req_len - (size_t)(path - c->rx)) : NULL;
        size_t path_len = sp2 ? (size_t)(sp2 - path) : 1;

        const char *v = NULL;
        size_t vl = 0;
        int is_close = 0;
        if (find_header(c->rx, req_len, "Connection", &v, &vl) &&
            vl >= 5 && strncasecmp(v, "close", 5) == 0) {
            is_close = 1;
        }
        uint64_t content_len = 0;
        int is_chunked = 0;
        if (find_header(c->rx, req_len, "Transfer-Encoding", &v, &vl)) {
            if (vl >= 7 && strncasecmp(v, "chunked", 7) == 0) is_chunked = 1;
        }
        if (!is_chunked && find_header(c->rx, req_len, "Content-Length", &v, &vl)) {
            content_len = strtoull(v, NULL, 10);
        }

        if (c->is_tls) {
            atomic_fetch_add_explicit(&g_https_requests, 1, memory_order_relaxed);
        } else {
            atomic_fetch_add_explicit(&g_http_requests, 1, memory_order_relaxed);
        }

        int is_sink = (path_len >= 5 && memcmp(path, "/sink", 5) == 0 &&
                       (path_len == 5 || path[5] == '?'));
        int is_early = (path_len >= 6 && memcmp(path, "/early", 6) == 0 &&
                        (path_len == 6 || path[6] == '?'));
        int is_echo = (path_len >= 5 && memcmp(path, "/echo", 5) == 0 &&
                       (path_len == 5 || path[5] == '?' || path[5] == '/'));
        int is_stats_reset = (path_len == 12 && memcmp(path, "/stats/reset", 12) == 0);
        int is_stats = (path_len == 6 && memcmp(path, "/stats", 6) == 0);
        int is_big30k = (path_len >= 7 && memcmp(path, "/big30k", 7) == 0 &&
                         (path_len == 7 || path[7] == '?'));
        int is_small = (path_len >= 6 && memcmp(path, "/small", 6) == 0 &&
                        (path_len == 6 || path[6] == '?'));
        int is_health = (path_len >= 8 && memcmp(path, "/healthz", 8) == 0 &&
                         (path_len == 8 || path[8] == '?'));

        /* Build echo body before shifting rx buffer */
        char echo_body[1024];
        int echo_len = 0;
        if (is_echo) {
            char host_esc[256] = "";
            char xff_esc[256] = "";
            char ae_esc[128] = "";
            size_t cookie_len = 0, xbig_len = 0;
            if (find_header(c->rx, req_len, "Host", &v, &vl))
                json_escape_copy(host_esc, sizeof(host_esc), v, vl);
            if (find_header(c->rx, req_len, "X-Forwarded-For", &v, &vl))
                json_escape_copy(xff_esc, sizeof(xff_esc), v, vl);
            if (find_header(c->rx, req_len, "Accept-Encoding", &v, &vl))
                json_escape_copy(ae_esc, sizeof(ae_esc), v, vl);
            if (find_header(c->rx, req_len, "Cookie", &v, &vl)) cookie_len = vl;
            if (find_header(c->rx, req_len, "X-Big", &v, &vl)) xbig_len = vl;
            echo_len = snprintf(
                echo_body, sizeof(echo_body),
                "{\"host\":\"%s\",\"xff\":\"%s\",\"uri_len\":%zu,"
                "\"cookie_len\":%zu,\"x_big_len\":%zu,\"accept_encoding\":\"%s\"}",
                host_esc, xff_esc, path_len, cookie_len, xbig_len, ae_esc);
        }

        size_t leftover = c->rx_len - req_len;
        if (leftover > 0) memmove(c->rx, end, leftover);
        c->rx_len = leftover;
        if (is_close) c->close_after = 1;

        if (is_sink) {
            c->body_total = 0;
            if (is_chunked) {
                c->body_mode = BODY_CHUNKED_SINK;
                c->chunk_state = 0;
                continue;
            }
            if (content_len > 0) {
                c->body_mode = BODY_CL_SINK;
                c->body_rem = content_len;
                continue;
            }
            if (finish_sink_resp(ep, fd, c) < 0) return -1;
            continue;
        }

        if (is_early) {
            /* Reply immediately, then drain remaining body if any */
            const char *eb = "{\"early\":true}";
            int rlen = snprintf(
                c->tx_dyn, sizeof(c->tx_dyn),
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                "Content-Length: %zu\r\nConnection: %s\r\n\r\n%s",
                strlen(eb), c->close_after ? "close" : "keep-alive", eb);
            if (is_chunked) {
                c->body_mode = BODY_CHUNKED_EARLY;
                c->chunk_state = 0;
            } else if (content_len > 0) {
                c->body_mode = BODY_CL_EARLY;
                c->body_rem = content_len;
            }
            if (queue_resp(ep, fd, c, c->tx_dyn, (size_t)rlen) < 0) return -1;
            continue;
        }

        if (is_stats_reset) {
            atomic_store(&g_http_accepts, 0);
            atomic_store(&g_http_requests, 0);
            atomic_store(&g_https_accepts, 0);
            atomic_store(&g_https_requests, 0);
            atomic_store(&g_https_resumed, 0);
            const char *sb = "{\"ok\":true}";
            int rlen = snprintf(
                c->tx_dyn, sizeof(c->tx_dyn),
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                "Content-Length: %zu\r\nConnection: %s\r\n\r\n%s",
                strlen(sb), c->close_after ? "close" : "keep-alive", sb);
            if (queue_resp(ep, fd, c, c->tx_dyn, (size_t)rlen) < 0) return -1;
            continue;
        }

        if (is_stats) {
            char sb[256];
            int sl = snprintf(
                sb, sizeof(sb),
                "{\"http_accepts\":%llu,\"http_requests\":%llu,"
                "\"https_accepts\":%llu,\"https_requests\":%llu,\"https_resumed\":%llu}",
                (unsigned long long)atomic_load(&g_http_accepts),
                (unsigned long long)atomic_load(&g_http_requests),
                (unsigned long long)atomic_load(&g_https_accepts),
                (unsigned long long)atomic_load(&g_https_requests),
                (unsigned long long)atomic_load(&g_https_resumed));
            int rlen = snprintf(
                c->tx_dyn, sizeof(c->tx_dyn),
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                "Content-Length: %d\r\nConnection: %s\r\n\r\n%s",
                sl, c->close_after ? "close" : "keep-alive", sb);
            if (queue_resp(ep, fd, c, c->tx_dyn, (size_t)rlen) < 0) return -1;
            continue;
        }

        if (is_echo) {
            int rlen = snprintf(
                c->tx_dyn, sizeof(c->tx_dyn),
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                "Content-Length: %d\r\nConnection: %s\r\n\r\n%s",
                echo_len, c->close_after ? "close" : "keep-alive", echo_body);
            if (queue_resp(ep, fd, c, c->tx_dyn, (size_t)rlen) < 0) return -1;
            continue;
        }

        const char *resp = g_resp_json_ka;
        size_t rlen = g_resp_json_ka_len;
        if (is_big30k) {
            resp = is_close ? g_resp_big30k_cl : g_resp_big30k_ka;
            rlen = is_close ? g_resp_big30k_cl_len : g_resp_big30k_ka_len;
        } else if (is_small) {
            resp = is_close ? g_resp_small_cl : g_resp_small_ka;
            rlen = is_close ? g_resp_small_cl_len : g_resp_small_ka_len;
        } else if (is_health) {
            resp = is_close ? g_resp_health_cl : g_resp_health_ka;
            rlen = is_close ? g_resp_health_cl_len : g_resp_health_ka_len;
        } else {
            resp = is_close ? g_resp_json_cl : g_resp_json_ka;
            rlen = is_close ? g_resp_json_cl_len : g_resp_json_ka_len;
        }
        if (queue_resp(ep, fd, c, resp, rlen) < 0) return -1;
    }
}

struct worker_arg {
    uint16_t http_port;
    uint16_t https_port;
};

static void *worker_main(void *arg) {
    struct worker_arg *wa = (struct worker_arg *)arg;
    int http_lfd = wa->http_port ? make_listener(wa->http_port) : -1;
    int https_lfd = (wa->https_port && g_ssl_ctx) ? make_listener(wa->https_port) : -1;
    if (wa->http_port && http_lfd < 0) {
        perror("make_listener http");
        exit(1);
    }
    if (wa->https_port && g_ssl_ctx && https_lfd < 0) {
        perror("make_listener https");
        exit(1);
    }

    int ep = epoll_create1(EPOLL_CLOEXEC);
    if (ep < 0) {
        perror("epoll_create1");
        exit(1);
    }
    struct epoll_event ev;
    if (http_lfd >= 0) {
        ev.events = EPOLLIN;
        ev.data.fd = http_lfd;
        epoll_ctl(ep, EPOLL_CTL_ADD, http_lfd, &ev);
    }
    if (https_lfd >= 0) {
        ev.events = EPOLLIN;
        ev.data.fd = https_lfd;
        epoll_ctl(ep, EPOLL_CTL_ADD, https_lfd, &ev);
    }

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

            if (fd == http_lfd || fd == https_lfd) {
                int is_tls = (fd == https_lfd);
                for (;;) {
                    int cfd = accept4(fd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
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
                    struct conn *c = &conns[cfd];
                    memset(c, 0, sizeof(*c));
                    c->rx = malloc(RX_CAP);
                    if (!c->rx) {
                        close(cfd);
                        continue;
                    }
                    c->is_tls = (uint8_t)is_tls;
                    if (is_tls) {
                        atomic_fetch_add_explicit(&g_https_accepts, 1, memory_order_relaxed);
                        c->ssl = SSL_new(g_ssl_ctx);
                        if (!c->ssl) {
                            free(c->rx);
                            c->rx = NULL;
                            close(cfd);
                            continue;
                        }
                        SSL_set_fd(c->ssl, cfd);
                        SSL_set_accept_state(c->ssl);
                    } else {
                        atomic_fetch_add_explicit(&g_http_accepts, 1, memory_order_relaxed);
                        c->tls_handshaked = 1;
                    }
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
            if (!c->rx) {
                close_conn(ep, fd, conns);
                continue;
            }

            if (c->is_tls && !c->tls_handshaked) {
                int r = SSL_accept(c->ssl);
                if (r == 1) {
                    c->tls_handshaked = 1;
                    if (SSL_session_reused(c->ssl)) {
                        atomic_fetch_add_explicit(&g_https_resumed, 1, memory_order_relaxed);
                    }
                    set_epoll(ep, fd, c, 0);
                } else {
                    int err = SSL_get_error(c->ssl, r);
                    if (err == SSL_ERROR_WANT_READ) {
                        set_epoll(ep, fd, c, 0);
                        continue;
                    } else if (err == SSL_ERROR_WANT_WRITE) {
                        set_epoll(ep, fd, c, 1);
                        continue;
                    } else {
                        close_conn(ep, fd, conns);
                        continue;
                    }
                }
            }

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
                    int want_w = 0;
                    ssize_t n = conn_read(c, fd, c->rx + c->rx_len, RX_CAP - c->rx_len, &want_w);
                    if (n > 0) {
                        c->rx_len += (size_t)n;
                        if (handle_rx(ep, fd, c) < 0) {
                            dead = 1;
                            break;
                        }
                        if (c->tx_len > 0) break;
                    } else if (n == 0) {
                        dead = 1;
                        break;
                    } else if (n == -2) {
                        if (want_w) set_epoll(ep, fd, c, 1);
                        break;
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
    if (http_lfd >= 0) close(http_lfd);
    if (https_lfd >= 0) close(https_lfd);
    return NULL;
}

int main(int argc, char **argv) {
    uint16_t http_port = 18080;
    uint16_t https_port = 0;
    int threads = 2;
    const char *cert_file = NULL;
    const char *key_file = NULL;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--http-port") == 0 && i + 1 < argc) {
            http_port = (uint16_t)atoi(argv[++i]);
        } else if (strcmp(argv[i], "--https-port") == 0 && i + 1 < argc) {
            https_port = (uint16_t)atoi(argv[++i]);
        } else if (strcmp(argv[i], "--threads") == 0 && i + 1 < argc) {
            threads = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--cert") == 0 && i + 1 < argc) {
            cert_file = argv[++i];
        } else if (strcmp(argv[i], "--key") == 0 && i + 1 < argc) {
            key_file = argv[++i];
        }
    }
    if (threads < 1) threads = 1;
    if (threads > 16) threads = 16;

    signal(SIGPIPE, SIG_IGN);
    build_responses();

    if (https_port && cert_file && key_file) {
        g_ssl_ctx = SSL_CTX_new(TLS_server_method());
        if (!g_ssl_ctx) {
            fprintf(stderr, "SSL_CTX_new failed\n");
            return 1;
        }
        SSL_CTX_set_min_proto_version(g_ssl_ctx, TLS1_2_VERSION);
        SSL_CTX_set_mode(g_ssl_ctx, SSL_MODE_RELEASE_BUFFERS | SSL_MODE_ENABLE_PARTIAL_WRITE);
        SSL_CTX_set_session_cache_mode(g_ssl_ctx, SSL_SESS_CACHE_SERVER);
        if (SSL_CTX_use_certificate_chain_file(g_ssl_ctx, cert_file) != 1 ||
            SSL_CTX_use_PrivateKey_file(g_ssl_ctx, key_file, SSL_FILETYPE_PEM) != 1) {
            ERR_print_errors_fp(stderr);
            return 1;
        }
    }

    struct worker_arg arg = { .http_port = http_port, .https_port = https_port };
    pthread_t tids[16];
    for (int i = 0; i < threads; i++) {
        if (pthread_create(&tids[i], NULL, worker_main, &arg) != 0) {
            perror("pthread_create");
            return 1;
        }
    }
    fprintf(stderr, "speedup_origin ready http=127.0.0.1:%u https=127.0.0.1:%u (%d threads)\n",
            http_port, https_port, threads);
    fflush(stderr);
    for (int i = 0; i < threads; i++) {
        pthread_join(tids[i], NULL);
    }
    return 0;
}
