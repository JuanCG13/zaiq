#include "http.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define HTTP_MAX_RESP_BYTES (16u * 1024u * 1024u)

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif

void http_resp_init(HttpResp *r) {
    r->status = 0;
    r->retry_after_sec = 0;
    buf_init(&r->body);
    r->err[0] = '\0';
}

void http_resp_free(HttpResp *r) {
    buf_free(&r->body);
    r->status = 0;
    r->retry_after_sec = 0;
    r->err[0] = '\0';
}

typedef struct {
    bool is_https;
    char host[256];
    char port[16];
    char path[1024];
} ParsedUrl;

static bool has_bad_header_chars(const char *s) {
    if (!s) return false;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        if (*p <= 0x20u || *p == 0x7Fu) return true;
    }
    return false;
}

static bool buf_append_curl_escaped(Buf *b, const char *s) {
    for (const char *p = s; *p; p++) {
        if (*p == '\\' || *p == '"') {
            if (!buf_append_ch(b, '\\')) return false;
        }
        if (!buf_append_ch(b, *p)) return false;
    }
    return true;
}

static const char *find_last_substr(const char *hay, size_t hay_len, const char *needle) {
    size_t nlen = strlen(needle);
    if (nlen == 0 || hay_len < nlen) return NULL;
    for (size_t i = hay_len - nlen + 1u; i > 0; i--) {
        if (memcmp(hay + i - 1u, needle, nlen) == 0) return hay + i - 1u;
    }
    return NULL;
}

static int parse_retry_after_val(const char *s) {
    if (!s) return 0;
    while (*s == ' ' || *s == '\t') s++;
    if (!isdigit((unsigned char)*s)) return 0;
    long v = strtol(s, NULL, 10);
    if (v <= 0) return 0;
    if (v > 300) v = 300;
    return (int)v;
}

static int header_retry_after(const char *hdrs, size_t hdr_len) {
    size_t pos = 0;
    while (pos < hdr_len) {
        size_t end = pos;
        while (end < hdr_len && hdrs[end] != '\n') end++;
        size_t llen = end - pos;
        if (llen >= 12 && strncasecmp(hdrs + pos, "Retry-After:", 12) == 0) {
            char line[64];
            size_t cl = llen - 12u;
            if (cl > 63u) cl = 63u;
            memcpy(line, hdrs + pos + 12u, cl);
            line[cl] = '\0';
            return parse_retry_after_val(line);
        }
        pos = (end < hdr_len) ? (end + 1u) : hdr_len;
    }
    return 0;
}

static bool parse_url(const char *url, ParsedUrl *u) {
    memset(u, 0, sizeof(*u));
    if (has_bad_header_chars(url)) return false;
    const char *p = NULL;
    if (strncmp(url, "http://", 7) == 0) {
        u->is_https = false;
        p = url + 7;
        strcpy(u->port, "80");
    } else if (strncmp(url, "https://", 8) == 0) {
        u->is_https = true;
        p = url + 8;
        strcpy(u->port, "443");
    } else {
        return false;
    }

    const char *slash = strchr(p, '/');
    const char *host_end = slash ? slash : (p + strlen(p));
    if (slash) {
        if (strlen(slash) >= sizeof(u->path)) return false;
        strcpy(u->path, slash);
    } else {
        strcpy(u->path, "/");
    }

    if (*p == '[') {
        const char *rb = memchr(p + 1, ']', (size_t)(host_end - (p + 1)));
        if (!rb) return false;
        size_t hlen = (size_t)(rb - (p + 1));
        if (hlen == 0 || hlen >= sizeof(u->host)) return false;
        memcpy(u->host, p + 1, hlen);
        u->host[hlen] = '\0';
        if (rb + 1 < host_end && rb[1] == ':') {
            size_t plen = (size_t)(host_end - (rb + 2));
            if (plen == 0 || plen >= sizeof(u->port)) return false;
            memcpy(u->port, rb + 2, plen);
            u->port[plen] = '\0';
        }
    } else {
        const char *colon = memchr(p, ':', (size_t)(host_end - p));
        if (colon) {
            size_t hlen = (size_t)(colon - p);
            size_t plen = (size_t)(host_end - (colon + 1));
            if (hlen == 0 || hlen >= sizeof(u->host) || plen == 0 || plen >= sizeof(u->port)) {
                return false;
            }
            memcpy(u->host, p, hlen);
            u->host[hlen] = '\0';
            memcpy(u->port, colon + 1, plen);
            u->port[plen] = '\0';
        } else {
            size_t hlen = (size_t)(host_end - p);
            if (hlen == 0 || hlen >= sizeof(u->host)) return false;
            memcpy(u->host, p, hlen);
            u->host[hlen] = '\0';
        }
    }
    return true;
}

static bool send_all_sock(int fd, const char *data, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = send(fd, data + off, len - off, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        off += (size_t)n;
    }
    return true;
}

static bool decode_chunked(const char *src, size_t len, Buf *out) {
    size_t pos = 0;
    while (pos < len) {
        const char *eol = (const char *)memmem(src + pos, len - pos, "\r\n", 2u);
        if (!eol) return false;
        size_t line_len = (size_t)(eol - (src + pos));
        if (line_len == 0) return false;

        /* Strict hex chunk size parser (rejects whitespace, sign, and 0x prefix). */
        uint64_t chunk_sz = 0;
        size_t digits = 0;
        for (size_t i = 0; i < line_len; i++) {
            unsigned char c = (unsigned char)src[pos + i];
            if (c == ';') break;
            uint64_t d;
            if (c >= '0' && c <= '9') d = (uint64_t)(c - '0');
            else if (c >= 'a' && c <= 'f') d = 10u + (uint64_t)(c - 'a');
            else if (c >= 'A' && c <= 'F') d = 10u + (uint64_t)(c - 'A');
            else return false;
            if (chunk_sz > (UINT64_MAX >> 4)) return false;
            chunk_sz = (chunk_sz << 4) | d;
            digits++;
        }
        if (digits == 0) return false;

        pos = (size_t)(eol - src) + 2u;
        if (chunk_sz == 0) return true;
        if (chunk_sz > (uint64_t)(len - pos)) return false;
        if (chunk_sz > (uint64_t)HTTP_MAX_RESP_BYTES ||
            out->len > HTTP_MAX_RESP_BYTES - (size_t)chunk_sz) {
            return false;
        }
        if (!buf_append(out, src + pos, (size_t)chunk_sz)) return false;
        pos += (size_t)chunk_sz;
        if (pos + 2u > len || src[pos] != '\r' || src[pos + 1u] != '\n') return false;
        pos += 2u;
    }
    return false;
}

static bool is_valid_header_name(const char *s) {
    if (!s || !s[0]) return false;
    if (strcasecmp(s, "Host") == 0 ||
        strcasecmp(s, "Content-Type") == 0 ||
        strcasecmp(s, "Content-Length") == 0 ||
        strcasecmp(s, "Transfer-Encoding") == 0 ||
        strcasecmp(s, "Connection") == 0) {
        return false;
    }
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        if (*p <= 0x20u || *p >= 0x7Fu || *p == ':' || *p == '"' || *p == '\\') return false;
    }
    return true;
}

static void http_wipe_free(Buf *b) {
    if (b->data && b->cap > 0) {
        volatile unsigned char *p = (volatile unsigned char *)b->data;
        for (size_t i = 0; i < b->cap; i++) p[i] = 0;
    }
    buf_free(b);
}

static bool is_valid_header_value(const char *s) {
    if (!s) return false;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        if (*p == '\r' || *p == '\n' || (*p < 0x20u && *p != '\t') || *p == 0x7Fu) return false;
    }
    return true;
}

static void header_extract_value(const char *hdrs, size_t hdr_len,
                                 const char *name, char *out, size_t out_cap) {
    if (!out || out_cap == 0) return;
    out[0] = '\0';
    size_t nlen = strlen(name);
    size_t pos = 0;
    while (pos < hdr_len) {
        size_t end = pos;
        while (end < hdr_len && hdrs[end] != '\n') end++;
        size_t llen = end - pos;
        if (llen > 0 && hdrs[pos + llen - 1u] == '\r') llen--;
        if (llen > nlen + 1u && strncasecmp(hdrs + pos, name, nlen) == 0 &&
            hdrs[pos + nlen] == ':') {
            const char *v = hdrs + pos + nlen + 1u;
            size_t vl = llen - nlen - 1u;
            while (vl > 0 && (*v == ' ' || *v == '\t')) { v++; vl--; }
            while (vl > 0 && (v[vl - 1u] == ' ' || v[vl - 1u] == '\t')) vl--;
            copy_single_line_utf8(out, out_cap, v, vl);
            return;
        }
        pos = (end < hdr_len) ? (end + 1u) : hdr_len;
    }
}

static bool header_is_chunked(const char *hdrs, size_t hdr_len) {
    size_t pos = 0;
    while (pos < hdr_len) {
        size_t end = pos;
        while (end < hdr_len && hdrs[end] != '\n') end++;
        size_t llen = end - pos;
        if (llen >= 18 && strncasecmp(hdrs + pos, "Transfer-Encoding:", 18) == 0) {
            char line[128];
            size_t cl = llen < 127u ? llen : 127u;
            memcpy(line, hdrs + pos, cl);
            line[cl] = '\0';
            if (str_contains_ci(line, "chunked")) return true;
        }
        pos = (end < hdr_len) ? (end + 1u) : hdr_len;
    }
    return false;
}

static bool post_http_posix_pinned(const ParsedUrl *u,
                                   const struct sockaddr_storage *pinned_sa, socklen_t pinned_len,
                                   const char *api_key,
                                   const HttpHeader *headers, size_t n_headers,
                                   const char *body, size_t body_len,
                                   int timeout_sec, volatile sig_atomic_t *cancel_flag,
                                   HttpResp *resp,
                                   char *mcp_session_out, size_t mcp_session_cap) {
    struct addrinfo *res = NULL;
    if (!pinned_sa) {
        struct addrinfo hints;
        memset(&hints, 0, sizeof(hints));
        hints.ai_socktype = SOCK_STREAM;
        int gai = getaddrinfo(u->host, u->port, &hints, &res);
        if (gai != 0) {
            snprintf(resp->err, sizeof(resp->err), "getaddrinfo failed: %s", gai_strerror(gai));
            return false;
        }
    }

    uint64_t deadline = now_mono_ns() + (uint64_t)timeout_sec * 1000000000ULL;
    int fd = -1;
    if (pinned_sa) {
        fd = socket(pinned_sa->ss_family, SOCK_STREAM, 0);
        if (fd >= 0) {
            (void)fcntl(fd, F_SETFD, FD_CLOEXEC);
            int fl = fcntl(fd, F_GETFL, 0);
            if (fl >= 0) (void)fcntl(fd, F_SETFL, fl | O_NONBLOCK);
            int rc = connect(fd, (const struct sockaddr *)pinned_sa, pinned_len);
            if (rc != 0) {
                bool connected = false;
                if (errno == EINPROGRESS) {
                    while (now_mono_ns() < deadline) {
                        if (cancel_flag && *cancel_flag) break;
                        struct pollfd pfd = { .fd = fd, .events = POLLOUT, .revents = 0 };
                        int pr = poll(&pfd, 1, 250);
                        if (pr > 0) {
                            int err = 0;
                            socklen_t elen = sizeof(err);
                            if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &elen) == 0 && err == 0) {
                                connected = true;
                            }
                            break;
                        }
                        if (pr < 0 && errno != EINTR) break;
                    }
                }
                if (!connected) { close(fd); fd = -1; }
            }
        }
    } else {
        for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
            if (cancel_flag && *cancel_flag) break;
            fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
            if (fd < 0) continue;
            (void)fcntl(fd, F_SETFD, FD_CLOEXEC);
            int fl = fcntl(fd, F_GETFL, 0);
            if (fl >= 0) (void)fcntl(fd, F_SETFL, fl | O_NONBLOCK);
            int rc = connect(fd, ai->ai_addr, ai->ai_addrlen);
            if (rc == 0) break;
            if (errno == EINPROGRESS) {
                bool connected = false;
                while (now_mono_ns() < deadline) {
                    if (cancel_flag && *cancel_flag) break;
                    struct pollfd pfd = { .fd = fd, .events = POLLOUT, .revents = 0 };
                    int pr = poll(&pfd, 1, 250);
                    if (pr > 0) {
                        int err = 0;
                        socklen_t elen = sizeof(err);
                        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &elen) == 0 && err == 0) {
                            connected = true;
                        }
                        break;
                    }
                    if (pr < 0 && errno != EINTR) break;
                }
                if (connected) break;
            }
            close(fd);
            fd = -1;
        }
        freeaddrinfo(res);
    }

    if (cancel_flag && *cancel_flag) {
        if (fd >= 0) close(fd);
        snprintf(resp->err, sizeof(resp->err), "cancelled");
        return false;
    }
    if (fd < 0) {
        snprintf(resp->err, sizeof(resp->err), "connect failed to %.180s:%.15s", u->host, u->port);
        return false;
    }

    struct timeval tv = { .tv_sec = timeout_sec, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) fcntl(fd, F_SETFL, flags & ~O_NONBLOCK);

    Buf req;
    buf_init(&req);
    bool ipv6 = (strchr(u->host, ':') != NULL);
    bool ok = buf_append_f(&req,
                           ipv6 ?
                           "POST %s HTTP/1.1\r\n"
                           "Host: [%s]:%s\r\n"
                           "Content-Type: application/json\r\n"
                           "Content-Length: %zu\r\n"
                           "Connection: close\r\n" :
                           "POST %s HTTP/1.1\r\n"
                           "Host: %s:%s\r\n"
                           "Content-Type: application/json\r\n"
                           "Content-Length: %zu\r\n"
                           "Connection: close\r\n",
                           u->path, u->host, u->port, body_len);
    if (ok && api_key && api_key[0]) {
        ok = buf_append_f(&req, "Authorization: Bearer %s\r\n", api_key);
    }
    for (size_t i = 0; ok && i < n_headers; i++) {
        if (headers[i].name && headers[i].value) {
            ok = buf_append_f(&req, "%s: %s\r\n", headers[i].name, headers[i].value);
        }
    }
    if (ok) ok = buf_append_str(&req, "\r\n");
    if (ok && body_len <= (1024u * 1024u)) {
        ok = buf_append(&req, body, body_len) && send_all_sock(fd, req.data, req.len);
    } else if (ok) {
        ok = send_all_sock(fd, req.data, req.len) && send_all_sock(fd, body, body_len);
    }
    http_wipe_free(&req);
    if (!ok) {
        snprintf(resp->err, sizeof(resp->err), "send failed");
        close(fd);
        return false;
    }

    Buf raw;
    buf_init(&raw);
    char chunk[16384];
    for (;;) {
        if (cancel_flag && *cancel_flag) {
            snprintf(resp->err, sizeof(resp->err), "cancelled");
            buf_free(&raw);
            close(fd);
            return false;
        }
        uint64_t now = now_mono_ns();
        if (now >= deadline) {
            snprintf(resp->err, sizeof(resp->err), "timeout after %ds", timeout_sec);
            buf_free(&raw);
            close(fd);
            return false;
        }
        int rem_ms = (int)((deadline - now) / 1000000ULL);
        if (rem_ms > 250) rem_ms = 250;

        struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
        int pr = poll(&pfd, 1, rem_ms);
        if (pr == 0) continue;
        if (pr < 0) {
            if (errno == EINTR) continue;
            snprintf(resp->err, sizeof(resp->err), "poll failed: %s", strerror(errno));
            buf_free(&raw);
            close(fd);
            return false;
        }

        ssize_t n = recv(fd, chunk, sizeof(chunk), 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            snprintf(resp->err, sizeof(resp->err), "recv failed: %s", strerror(errno));
            buf_free(&raw);
            close(fd);
            return false;
        }
        if (n == 0) break;
        if (raw.len + (size_t)n > HTTP_MAX_RESP_BYTES) {
            snprintf(resp->err, sizeof(resp->err), "response exceeded %u bytes", HTTP_MAX_RESP_BYTES);
            buf_free(&raw);
            close(fd);
            return false;
        }
        if (!buf_append(&raw, chunk, (size_t)n)) {
            snprintf(resp->err, sizeof(resp->err), "oom");
            buf_free(&raw);
            close(fd);
            return false;
        }
    }
    close(fd);

    const char *sep = raw.data ? strstr(raw.data, "\r\n\r\n") : NULL;
    if (!sep) {
        snprintf(resp->err, sizeof(resp->err), "invalid http response");
        buf_free(&raw);
        return false;
    }
    size_t hdr_len = (size_t)(sep - raw.data);
    int code = 0;
    if (sscanf(raw.data, "HTTP/%*d.%*d %d", &code) == 1) {
        resp->status = code;
    }
    resp->retry_after_sec = header_retry_after(raw.data, hdr_len);
    if (mcp_session_out && mcp_session_cap > 0) {
        header_extract_value(raw.data, hdr_len, "Mcp-Session-Id", mcp_session_out, mcp_session_cap);
    }
    const char *rbody = sep + 4;
    size_t rbody_len = raw.len - (size_t)(rbody - raw.data);

    if (header_is_chunked(raw.data, hdr_len)) {
        if (!decode_chunked(rbody, rbody_len, &resp->body)) {
            snprintf(resp->err, sizeof(resp->err), "invalid chunked body");
            buf_free(&raw);
            return false;
        }
    } else if (!buf_append(&resp->body, rbody, rbody_len)) {
        snprintf(resp->err, sizeof(resp->err), "oom");
        buf_free(&raw);
        return false;
    }
    buf_free(&raw);
    return true;
}

static bool post_https_curl_ex(const char *url, const char *api_key,
                               const HttpHeader *headers, size_t n_headers,
                               const char *body, size_t body_len,
                               int timeout_sec,
                               const char *pin_host, const char *pin_port, const char *pin_ip,
                               bool block_proxy,
                               volatile sig_atomic_t *cancel_flag,
                               HttpResp *resp,
                               char *mcp_session_out, size_t mcp_session_cap) {
    Buf cfg;
    buf_init(&cfg);
    /* Pre-reserve 16 KiB so secrets never leave unwiped copies on realloc. */
    if (!buf_reserve(&cfg, 16384u)) {
        snprintf(resp->err, sizeof(resp->err), "oom");
        return false;
    }
    bool cok = buf_append_str(&cfg, "globoff\nno-location\nproto = \"=https\"\n");
    if (cok && block_proxy) {
        cok = buf_append_str(&cfg, "noproxy = \"*\"\n");
    }
    if (cok && pin_host && pin_host[0] && pin_port && pin_port[0] && pin_ip && pin_ip[0]) {
        bool ipv6 = (strchr(pin_ip, ':') != NULL);
        cok = buf_append_f(&cfg, ipv6 ? "resolve = \"%s:%s:[%s]\"\n" : "resolve = \"%s:%s:%s\"\n",
                           pin_host, pin_port, pin_ip);
    }
    if (cok) {
        cok = buf_append_str(&cfg, "url = \"") &&
              buf_append_curl_escaped(&cfg, url) &&
              buf_append_str(&cfg, "\"\nheader = \"Content-Type: application/json\"\n");
    }
    if (cok && api_key && api_key[0]) {
        cok = buf_append_str(&cfg, "header = \"Authorization: Bearer ") &&
              buf_append_curl_escaped(&cfg, api_key) &&
              buf_append_str(&cfg, "\"\n");
    }
    for (size_t i = 0; cok && i < n_headers; i++) {
        if (headers[i].name && headers[i].value) {
            cok = buf_append_str(&cfg, "header = \"") &&
                  buf_append_curl_escaped(&cfg, headers[i].name) &&
                  buf_append_str(&cfg, ": ") &&
                  buf_append_curl_escaped(&cfg, headers[i].value) &&
                  buf_append_str(&cfg, "\"\n");
        }
    }
    /* Keep cfg <= 16 KiB so pre-fork pipe write never blocks on macOS PIPE_SIZE (16 KiB). */
    if (!cok || cfg.len > 16384u) {
        http_wipe_free(&cfg);
        snprintf(resp->err, sizeof(resp->err), "curl config too large or oom");
        return false;
    }

    /* Pass curl URL + headers over an anonymous kernel pipe fd (/dev/fd/<N>) — never disk or argv. */
    int cfg_pipe[2] = { -1, -1 }, in_pipe[2] = { -1, -1 }, out_pipe[2] = { -1, -1 };
    if (!pipe_cloexec(cfg_pipe, false)) {
        http_wipe_free(&cfg);
        snprintf(resp->err, sizeof(resp->err), "cfg pipe failed");
        return false;
    }
    if (!write_all_fd(cfg_pipe[1], cfg.data, cfg.len)) {
        close(cfg_pipe[0]); close(cfg_pipe[1]);
        http_wipe_free(&cfg);
        snprintf(resp->err, sizeof(resp->err), "failed writing curl config pipe");
        return false;
    }
    close(cfg_pipe[1]);
    http_wipe_free(&cfg);

    if (!pipe_cloexec(in_pipe, false) || !pipe_cloexec(out_pipe, false)) {
        close(cfg_pipe[0]);
        if (in_pipe[0] >= 0)  { close(in_pipe[0]);  close(in_pipe[1]);  }
        if (out_pipe[0] >= 0) { close(out_pipe[0]); close(out_pipe[1]); }
        snprintf(resp->err, sizeof(resp->err), "pipe failed");
        return false;
    }

    /* Lift child-used pipe FDs above stdio (0..2) so dup2 can never clobber them. */
    int *lift_fds[3] = { &cfg_pipe[0], &in_pipe[0], &out_pipe[1] };
    for (int li = 0; li < 3; li++) {
        if (*lift_fds[li] <= 2) {
            int nfd = fcntl(*lift_fds[li], F_DUPFD_CLOEXEC, 3);
            close(*lift_fds[li]);
            if (nfd < 0) {
                if (li != 0) close(cfg_pipe[0]);
                if (li != 1) close(in_pipe[0]);
                close(in_pipe[1]);
                close(out_pipe[0]);
                if (li != 2) close(out_pipe[1]);
                snprintf(resp->err, sizeof(resp->err), "pipe fd lift failed");
                return false;
            }
            *lift_fds[li] = nfd;
        }
    }

    char to_buf[16];
    snprintf(to_buf, sizeof(to_buf), "%d", timeout_sec);

    pid_t pid = fork();
    if (pid < 0) {
        close(cfg_pipe[0]);
        close(in_pipe[0]); close(in_pipe[1]);
        close(out_pipe[0]); close(out_pipe[1]);
        snprintf(resp->err, sizeof(resp->err), "fork failed");
        return false;
    }
    if (pid == 0) {
        (void)setpgid(0, 0);
        if (in_pipe[0] != STDIN_FILENO) (void)dup2(in_pipe[0], STDIN_FILENO);
        if (out_pipe[1] != STDOUT_FILENO) (void)dup2(out_pipe[1], STDOUT_FILENO);
        int dn = open("/dev/null", O_WRONLY);
        if (dn >= 0) {
            if (dn != STDERR_FILENO) (void)dup2(dn, STDERR_FILENO);
            if (dn > 2 && dn != cfg_pipe[0]) close(dn);
        }
        (void)fcntl(STDIN_FILENO, F_SETFD, 0);
        (void)fcntl(STDOUT_FILENO, F_SETFD, 0);
        (void)fcntl(STDERR_FILENO, F_SETFD, 0);
        /* Keep cfg_pipe[0] open across execvp for -K /dev/fd/<N>; close all other inherited FDs. */
        (void)fcntl(cfg_pipe[0], F_SETFD, 0);
        long max_fd = sysconf(_SC_OPEN_MAX);
        if (max_fd < 0 || max_fd > 4096) max_fd = 4096;
        for (int fd = 3; fd < (int)max_fd; fd++) {
            if (fd != cfg_pipe[0]) close(fd);
        }
        char cfg_fd_path[32];
        snprintf(cfg_fd_path, sizeof(cfg_fd_path), "/dev/fd/%d", cfg_pipe[0]);
        char *argv[] = {
            "curl", "-q", "-s", "--max-time", to_buf,
            "-X", "POST", "-K", cfg_fd_path,
            "--data-binary", "@-",
            "-w", "\n__ZAIQ_HTTP_META:%{http_code}|%header{retry-after}|%header{mcp-session-id}",
            NULL
        };
        execvp("curl", argv);
        _exit(127);
    }

    (void)setpgid(pid, pid);
    close(cfg_pipe[0]);
    close(in_pipe[0]);
    close(out_pipe[1]);

    /* Write body and read stdout without deadlocking; kill child on timeout or cancel. */
    fcntl(in_pipe[1], F_SETFL, O_NONBLOCK);
    fcntl(out_pipe[0], F_SETFL, O_NONBLOCK);
    size_t woff = 0;
    bool wopen = true, ropen = true, timed_out = false, cancelled = false;
    uint64_t deadline = now_mono_ns() + (uint64_t)(timeout_sec + 5) * 1000000000ULL;
    Buf raw;
    buf_init(&raw);
    char chunk[16384];

    while (wopen || ropen) {
        if (cancel_flag && *cancel_flag) {
            cancelled = true;
            (void)kill(-pid, SIGKILL);
            break;
        }
        uint64_t now = now_mono_ns();
        if (now >= deadline) {
            timed_out = true;
            (void)kill(-pid, SIGKILL);
            break;
        }
        int rem_ms = (int)((deadline - now) / 1000000ULL);
        if (rem_ms > 250) rem_ms = 250;

        struct pollfd pfds[2];
        int nfds = 0;
        if (wopen) {
            pfds[nfds].fd = in_pipe[1];
            pfds[nfds].events = POLLOUT;
            pfds[nfds].revents = 0;
            nfds++;
        }
        if (ropen) {
            pfds[nfds].fd = out_pipe[0];
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            nfds++;
        }
        int pr = poll(pfds, (nfds_t)nfds, rem_ms);
        if (pr < 0) {
            if (errno == EINTR) continue;
            timed_out = true;
            (void)kill(-pid, SIGKILL);
            break;
        }
        if (pr == 0) continue;

        int idx = 0;
        if (wopen) {
            if (pfds[idx].revents & (POLLOUT | POLLERR | POLLHUP)) {
                if (woff < body_len) {
                    ssize_t w = write(in_pipe[1], body + woff, body_len - woff);
                    if (w > 0) woff += (size_t)w;
                    else if (w < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
                        close(in_pipe[1]);
                        wopen = false;
                    }
                }
                if (wopen && woff >= body_len) {
                    close(in_pipe[1]);
                    wopen = false;
                }
            }
            idx++;
        }
        if (ropen) {
            if (pfds[idx].revents & (POLLIN | POLLHUP | POLLERR)) {
                ssize_t r = read(out_pipe[0], chunk, sizeof(chunk));
                if (r > 0) {
                    if (raw.len + (size_t)r <= HTTP_MAX_RESP_BYTES) {
                        buf_append(&raw, chunk, (size_t)r);
                    }
                } else if (r == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
                    close(out_pipe[0]);
                    ropen = false;
                }
            }
        }
    }
    if (wopen) close(in_pipe[1]);
    if (ropen) close(out_pipe[0]);

    int status = 0;
    pid_t wr;
    do {
        wr = waitpid(pid, &status, 0);
        if (wr < 0 && errno == EINTR && cancel_flag && *cancel_flag) {
            cancelled = true;
            (void)kill(-pid, SIGKILL);
        }
    } while (wr < 0 && errno == EINTR);
    (void)kill(-pid, SIGKILL);

    if (cancelled) {
        snprintf(resp->err, sizeof(resp->err), "cancelled");
        buf_free(&raw);
        return false;
    }
    if (timed_out) {
        snprintf(resp->err, sizeof(resp->err), "curl timed out after %ds", timeout_sec);
        buf_free(&raw);
        return false;
    }
    if (wr != pid || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        snprintf(resp->err, sizeof(resp->err), "curl exited %d",
                 WIFEXITED(status) ? WEXITSTATUS(status) : -1);
        buf_free(&raw);
        return false;
    }

    const char *marker = "\n__ZAIQ_HTTP_META:";
    const char *found = raw.data ? find_last_substr(raw.data, raw.len, marker) : NULL;
    if (found) {
        const char *meta = found + strlen(marker);
        resp->status = atoi(meta);
        const char *bar = strchr(meta, '|');
        if (bar) {
            resp->retry_after_sec = parse_retry_after_val(bar + 1);
            const char *bar2 = strchr(bar + 1, '|');
            if (bar2 && mcp_session_out && mcp_session_cap > 0) {
                const char *sv = bar2 + 1;
                size_t sl = strlen(sv);
                while (sl > 0 && (sv[sl - 1u] == '\r' || sv[sl - 1u] == '\n' || sv[sl - 1u] == ' ')) sl--;
                copy_single_line_utf8(mcp_session_out, mcp_session_cap, sv, sl);
            }
        }
        buf_append(&resp->body, raw.data, (size_t)(found - raw.data));
    } else {
        buf_append(&resp->body, raw.data ? raw.data : "", raw.len);
    }
    buf_free(&raw);
    return true;
}

static bool is_retryable_status(int status) {
    return status == 429 || status == 500 || status == 502 ||
           status == 503 || status == 504;
}

static bool sleep_interruptible_ms(int ms, volatile sig_atomic_t *cancel_flag) {
    int rem = ms;
    while (rem > 0) {
        if (cancel_flag && *cancel_flag) return false;
        int step = rem > 100 ? 100 : rem;
        struct timespec ts = { .tv_sec = 0, .tv_nsec = (long)step * 1000000L };
        nanosleep(&ts, NULL);
        rem -= step;
    }
    return !(cancel_flag && *cancel_flag);
}

bool http_post_json_ex(const char *url, const char *api_key,
                       const HttpHeader *headers, size_t n_headers,
                       const char *body, size_t body_len,
                       int timeout_sec, volatile sig_atomic_t *cancel_flag,
                       HttpResp *resp,
                       char *mcp_session_out, size_t mcp_session_cap) {
    if (mcp_session_out && mcp_session_cap > 0) mcp_session_out[0] = '\0';
    if (!url || !resp) return false;
    if (timeout_sec <= 0) timeout_sec = 30;
    if (timeout_sec > 3600) timeout_sec = 3600;
    if (has_bad_header_chars(api_key)) {
        snprintf(resp->err, sizeof(resp->err), "invalid control character or whitespace in api key");
        return false;
    }
    if (n_headers > 0 && !headers) {
        snprintf(resp->err, sizeof(resp->err), "null headers array");
        return false;
    }
    for (size_t i = 0; i < n_headers; i++) {
        if (!is_valid_header_name(headers[i].name) || !is_valid_header_value(headers[i].value)) {
            snprintf(resp->err, sizeof(resp->err), "invalid or forbidden HTTP header");
            return false;
        }
    }
    ParsedUrl u;
    if (!parse_url(url, &u)) {
        snprintf(resp->err, sizeof(resp->err), "unsupported or invalid url: %.128s", url);
        return false;
    }
    http_resp_free(resp);
    http_resp_init(resp);
    return u.is_https
        ? post_https_curl_ex(url, api_key, headers, n_headers, body, body_len,
                             timeout_sec, NULL, NULL, NULL, false,
                             cancel_flag, resp, mcp_session_out, mcp_session_cap)
        : post_http_posix_pinned(&u, NULL, 0, api_key, headers, n_headers, body, body_len,
                                 timeout_sec, cancel_flag, resp, mcp_session_out, mcp_session_cap);
}

bool http_post_json_retry(const char *url, const char *api_key,
                          const char *body, size_t body_len,
                          int timeout_sec, int max_retries,
                          volatile sig_atomic_t *cancel_flag,
                          HttpResp *resp) {
    if (!url || !resp) return false;
    if (timeout_sec <= 0) timeout_sec = 60;
    if (timeout_sec > 3600) timeout_sec = 3600;
    if (max_retries < 0) max_retries = 0;
    if (max_retries > 8) max_retries = 8;

    if (has_bad_header_chars(api_key)) {
        snprintf(resp->err, sizeof(resp->err), "invalid control character or whitespace in api key");
        return false;
    }
    ParsedUrl u;
    if (!parse_url(url, &u)) {
        snprintf(resp->err, sizeof(resp->err), "unsupported or invalid url: %.128s", url);
        return false;
    }

    for (int attempt = 0; attempt <= max_retries; attempt++) {
        http_resp_free(resp);
        http_resp_init(resp);
        bool ok = u.is_https
            ? post_https_curl_ex(url, api_key, NULL, 0, body, body_len, timeout_sec,
                                 NULL, NULL, NULL, false, cancel_flag, resp, NULL, 0)
            : post_http_posix_pinned(&u, NULL, 0, api_key, NULL, 0, body, body_len,
                                     timeout_sec, cancel_flag, resp, NULL, 0);

        if (cancel_flag && *cancel_flag) return false;
        if (ok && !is_retryable_status(resp->status)) return true;
        if (attempt == max_retries) return ok;

        int delay_ms = 0;
        if (ok && resp->retry_after_sec > 0) {
            delay_ms = resp->retry_after_sec * 1000;
            if (delay_ms > 60000) delay_ms = 60000;
        } else {
            int base = (1 << (attempt < 5 ? attempt : 5)) * 1000;
            if (base > 30000) base = 30000;
            delay_ms = base + (int)(now_mono_ns() % 500u);
        }

        fprintf(stderr, "%s[zaiq] retry %d/%d after %s (status=%d) in %dms\n",
                isatty(STDERR_FILENO) ? "\r\x1b[2K" : "",
                attempt + 1, max_retries, ok ? "http" : resp->err, resp->status, delay_ms);
        if (!sleep_interruptible_ms(delay_ms, cancel_flag)) {
            snprintf(resp->err, sizeof(resp->err), "cancelled");
            return false;
        }
    }
    return false;
}

bool http_post_json(const char *url, const char *api_key,
                    const char *body, size_t body_len,
                    int timeout_sec, HttpResp *resp) {
    return http_post_json_retry(url, api_key, body, body_len, timeout_sec, 0, NULL, resp);
}

/* ============================================================================
 * Hardened Web GET transport (SSRF guard, DNS IP pinning, manual redirects)
 * ============================================================================ */

#define HTTP_GET_DEFAULT_MAX_BYTES (2u * 1024u * 1024u)
#define HTTP_GET_HARD_MAX_BYTES    (4u * 1024u * 1024u)
#define HTTP_GET_MAX_HDR_BYTES     (64u * 1024u)
#define HTTP_GET_DEFAULT_UA        "ZaiQ-Research/1.4 (+https://github.com/JuanCG13/zaiq)"

void http_get_opts_init(HttpGetOpts *opts) {
    if (!opts) return;
    memset(opts, 0, sizeof(*opts));
    opts->user_agent = HTTP_GET_DEFAULT_UA;
    opts->max_bytes = HTTP_GET_DEFAULT_MAX_BYTES;
    opts->timeout_sec = 15;
    opts->max_redirects = 5;
    opts->allow_private_net = false;
    opts->reject_binary = true;
}

void http_get_resp_init(HttpGetResp *r) {
    if (!r) return;
    memset(r, 0, sizeof(*r));
    buf_init(&r->body);
}

void http_get_resp_free(HttpGetResp *r) {
    if (!r) return;
    buf_free(&r->body);
    memset(r, 0, sizeof(*r));
}

bool http_url_encode(const char *src, size_t len, Buf *out) {
    if (!out) return false;
    if (!src || len == 0) return true;
    static const char HEX[] = "0123456789ABCDEF";
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)src[i];
        if (isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~') {
            if (!buf_append_ch(out, (char)c)) return false;
        } else if (c == ' ') {
            if (!buf_append_ch(out, '+')) return false;
        } else {
            char enc[3] = { '%', HEX[(c >> 4) & 0xFu], HEX[c & 0xFu] };
            if (!buf_append(out, enc, 3u)) return false;
        }
    }
    return true;
}

typedef struct {
    bool is_https;
    char host[256];
    char port[16];
    char path[1792];
    bool is_ip_literal;
} WebParsedUrl;

static bool parse_web_url(const char *url, WebParsedUrl *u) {
    memset(u, 0, sizeof(*u));
    if (!url || !url[0] || has_bad_header_chars(url)) return false;
    const char *p = NULL;
    if (strncasecmp(url, "http://", 7u) == 0) {
        u->is_https = false;
        p = url + 7;
        strcpy(u->port, "80");
    } else if (strncasecmp(url, "https://", 8u) == 0) {
        u->is_https = true;
        p = url + 8;
        strcpy(u->port, "443");
    } else {
        return false;
    }

    const char *hash = strchr(p, '#');
    size_t tail_len = hash ? (size_t)(hash - p) : strlen(p);
    const char *slash = (const char *)memchr(p, '/', tail_len);
    const char *qmark = (const char *)memchr(p, '?', tail_len);
    const char *auth_end = p + tail_len;
    if (slash && slash < auth_end) auth_end = slash;
    if (qmark && qmark < auth_end) auth_end = qmark;
    if (auth_end <= p) return false;

    /* Reject userinfo (@) to prevent authority confusion / credentialed SSRF. */
    if (memchr(p, '@', (size_t)(auth_end - p)) != NULL) return false;

    if (auth_end < p + tail_len) {
        size_t plen = (size_t)((p + tail_len) - auth_end);
        if (*auth_end == '?') {
            if (plen + 2u >= sizeof(u->path)) return false;
            u->path[0] = '/';
            memcpy(u->path + 1u, auth_end, plen);
            u->path[plen + 1u] = '\0';
        } else {
            if (plen >= sizeof(u->path)) return false;
            memcpy(u->path, auth_end, plen);
            u->path[plen] = '\0';
        }
    } else {
        strcpy(u->path, "/");
    }

    if (*p == '[') {
        const char *rb = (const char *)memchr(p + 1, ']', (size_t)(auth_end - (p + 1)));
        if (!rb) return false;
        size_t hlen = (size_t)(rb - (p + 1));
        if (hlen == 0 || hlen >= sizeof(u->host)) return false;
        memcpy(u->host, p + 1, hlen);
        u->host[hlen] = '\0';
        if (rb + 1 < auth_end) {
            if (rb[1] != ':') return false;
            size_t plen = (size_t)(auth_end - (rb + 2));
            if (plen == 0 || plen >= sizeof(u->port)) return false;
            memcpy(u->port, rb + 2, plen);
            u->port[plen] = '\0';
        }
    } else {
        const char *colon = (const char *)memchr(p, ':', (size_t)(auth_end - p));
        if (colon) {
            size_t hlen = (size_t)(colon - p);
            size_t plen = (size_t)(auth_end - (colon + 1));
            if (hlen == 0 || hlen >= sizeof(u->host) || plen == 0 || plen >= sizeof(u->port)) return false;
            memcpy(u->host, p, hlen);
            u->host[hlen] = '\0';
            memcpy(u->port, colon + 1, plen);
            u->port[plen] = '\0';
        } else {
            size_t hlen = (size_t)(auth_end - p);
            if (hlen == 0 || hlen >= sizeof(u->host)) return false;
            memcpy(u->host, p, hlen);
            u->host[hlen] = '\0';
        }
    }

    /* Validate host characters and port numeric bounds (1..65535). */
    for (const unsigned char *h = (const unsigned char *)u->host; *h; h++) {
        if (!(isalnum(*h) || *h == '.' || *h == '-' || *h == ':')) return false;
    }
    if (u->host[0] == '-' || u->host[0] == '.') return false;

    long pv = 0;
    for (const unsigned char *q = (const unsigned char *)u->port; *q; q++) {
        if (!isdigit(*q)) return false;
        pv = pv * 10 + (*q - '0');
        if (pv > 65535) return false;
    }
    if (pv < 1) return false;

    struct in_addr a4;
    struct in6_addr a6;
    u->is_ip_literal = (inet_pton(AF_INET, u->host, &a4) == 1) ||
                       (inet_pton(AF_INET6, u->host, &a6) == 1);
    return true;
}

static bool is_blocked_ipv4_host_order(uint32_t ip) {
    uint32_t o1 = (ip >> 24) & 0xFFu;
    uint32_t o2 = (ip >> 16) & 0xFFu;
    if (o1 == 0u || o1 == 10u || o1 == 127u) return true;
    if ((ip & 0xFFC00000u) == 0x64400000u) return true; /* 100.64.0.0/10 CGNAT / Tailscale */
    if (o1 == 169u && o2 == 254u) return true;          /* 169.254.0.0/16 Link-local / Cloud IMDS */
    if ((ip & 0xFFF00000u) == 0xAC100000u) return true; /* 172.16.0.0/12 RFC1918 */
    if ((ip & 0xFFFFFF00u) == 0xC0000000u) return true; /* 192.0.0.0/24 */
    if ((ip & 0xFFFFFF00u) == 0xC0000200u) return true; /* 192.0.2.0/24 TEST-NET-1 */
    if (o1 == 192u && o2 == 168u) return true;          /* 192.168.0.0/16 RFC1918 */
    if ((ip & 0xFFFE0000u) == 0xC6120000u) return true; /* 198.18.0.0/15 */
    if ((ip & 0xFFFFFF00u) == 0xC6336400u) return true; /* 198.51.100.0/24 TEST-NET-2 */
    if ((ip & 0xFFFFFF00u) == 0xCB007100u) return true; /* 203.0.113.0/24 TEST-NET-3 */
    if (o1 >= 224u) return true;                        /* Multicast + reserved + broadcast */
    return false;
}

static bool is_blocked_ipv6(const struct in6_addr *a6) {
    const uint8_t *b = a6->s6_addr;
    /* ::/96 (covers ::, ::1, and deprecated IPv4-compatible ::a.b.c.d). */
    bool z12 = true;
    for (int i = 0; i < 12; i++) {
        if (b[i] != 0) { z12 = false; break; }
    }
    if (z12) return true;
    /* IPv4-mapped ::ffff:a.b.c.d */
    static const uint8_t V4MAP[12] = {0,0,0,0,0,0,0,0,0,0,0xFF,0xFF};
    if (memcmp(b, V4MAP, 12u) == 0) {
        uint32_t ip = ((uint32_t)b[12] << 24) | ((uint32_t)b[13] << 16) |
                      ((uint32_t)b[14] << 8)  | (uint32_t)b[15];
        return is_blocked_ipv4_host_order(ip);
    }
    /* IPv4-translated ::ffff:0:0/96 (RFC 2765 SIIT) */
    static const uint8_t V4TRANS[12] = {0,0,0,0,0,0,0,0,0xFF,0xFF,0,0};
    if (memcmp(b, V4TRANS, 12u) == 0) return true;
    /* NAT64 well-known prefix 64:ff9b::/96 */
    static const uint8_t NAT64[12] = {0,0x64,0xFF,0x9B,0,0,0,0,0,0,0,0};
    if (memcmp(b, NAT64, 12u) == 0) {
        uint32_t ip = ((uint32_t)b[12] << 24) | ((uint32_t)b[13] << 16) |
                      ((uint32_t)b[14] << 8)  | (uint32_t)b[15];
        return is_blocked_ipv4_host_order(ip);
    }
    /* Local-use NAT64 64:ff9b:1::/48 (RFC 8215) */
    static const uint8_t NAT64_LOC[6] = {0,0x64,0xFF,0x9B,0,1};
    if (memcmp(b, NAT64_LOC, 6u) == 0) return true;
    /* Discard-only 100::/64 (RFC 6666) */
    static const uint8_t DISCARD6[8] = {1,0,0,0,0,0,0,0};
    if (memcmp(b, DISCARD6, 8u) == 0) return true;
    /* Teredo 2001::/32 (RFC 4380) and Documentation 2001:db8::/32 (RFC 3849) */
    if (b[0] == 0x20u && b[1] == 0x01u) {
        if (b[2] == 0x00u && b[3] == 0x00u) return true;
        if (b[2] == 0x0Du && b[3] == 0xB8u) return true;
        if (b[2] == 0x00u && b[3] == 0x02u && b[4] == 0x00u && b[5] == 0x00u) return true; /* 2001:2::/48 */
    }
    /* 6to4 2002::/16 (RFC 3056 / deprecated RFC 7526 — embeds arbitrary IPv4 in bytes 2..5) */
    if (b[0] == 0x20u && b[1] == 0x02u) return true;
    if ((b[0] & 0xFEu) == 0xFCu) return true;                  /* fc00::/7 ULA */
    if (b[0] == 0xFEu && (b[1] & 0xC0u) == 0x80u) return true; /* fe80::/10 link-local */
    if (b[0] == 0xFEu && (b[1] & 0xC0u) == 0xC0u) return true; /* fec0::/10 site-local */
    if (b[0] == 0xFFu) return true;                            /* ff00::/8 multicast */
    return false;
}

static bool is_blocked_sockaddr(const struct sockaddr *sa) {
    if (!sa) return true;
    if (sa->sa_family == AF_INET) {
        const struct sockaddr_in *sin = (const struct sockaddr_in *)sa;
        return is_blocked_ipv4_host_order(ntohl(sin->sin_addr.s_addr));
    }
    if (sa->sa_family == AF_INET6) {
        const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)sa;
        return is_blocked_ipv6(&sin6->sin6_addr);
    }
    return true;
}

bool http_is_private_ip_literal(const char *ip) {
    if (!ip || !ip[0]) return true;
    struct in_addr a4;
    if (inet_pton(AF_INET, ip, &a4) == 1) {
        return is_blocked_ipv4_host_order(ntohl(a4.s_addr));
    }
    struct in6_addr a6;
    if (inet_pton(AF_INET6, ip, &a6) == 1) {
        return is_blocked_ipv6(&a6);
    }
    return false;
}

static bool is_blocked_local_hostname(const char *host) {
    if (!host || !host[0]) return true;
    char clean[256];
    size_t hl = strlen(host);
    if (hl >= sizeof(clean)) return true;
    memcpy(clean, host, hl + 1u);
    while (hl > 0 && clean[hl - 1u] == '.') clean[--hl] = '\0';
    if (hl == 0) return true;
    if (strcasecmp(clean, "localhost") == 0) return true;
    if (hl > 10u && strcasecmp(clean + hl - 10u, ".localhost") == 0) return true;
    if (hl > 6u  && strcasecmp(clean + hl - 6u,  ".local") == 0) return true;
    if (hl > 9u  && strcasecmp(clean + hl - 9u,  ".internal") == 0) return true;
    return false;
}

bool http_url_is_blocked_local(const char *url) {
    WebParsedUrl u;
    if (!parse_web_url(url, &u)) return false;
    if (is_blocked_local_hostname(u.host)) return true;
    if (u.is_ip_literal && http_is_private_ip_literal(u.host)) return true;
    return false;
}

static bool resolve_and_validate_host(const WebParsedUrl *u, bool allow_private_net,
                                      struct sockaddr_storage *chosen_sa, socklen_t *chosen_len,
                                      char *ip_str_out, size_t ip_str_cap,
                                      bool *blocked_ssrf_out, char *err_out, size_t err_cap);

bool http_is_valid_web_url(const char *url) {
    WebParsedUrl u;
    return parse_web_url(url, &u);
}

bool http_validate_public_url(const char *url, bool allow_private_net,
                              bool *blocked_ssrf_out, char *err_out, size_t err_cap) {
    if (blocked_ssrf_out) *blocked_ssrf_out = false;
    if (err_out && err_cap > 0) err_out[0] = '\0';
    WebParsedUrl u;
    if (!parse_web_url(url, &u)) {
        if (err_out && err_cap > 0) {
            snprintf(err_out, err_cap, "invalid or unsupported url (http/https only): %.120s",
                     url ? url : "");
        }
        return false;
    }
    struct sockaddr_storage sa;
    socklen_t sa_len = 0;
    char ip_str[INET6_ADDRSTRLEN];
    char lerr[256];
    lerr[0] = '\0';
    bool ok = resolve_and_validate_host(&u, allow_private_net, &sa, &sa_len,
                                        ip_str, sizeof(ip_str),
                                        blocked_ssrf_out, lerr, sizeof(lerr));
    if (!ok && err_out && err_cap > 0) {
        snprintf(err_out, err_cap, "%s", lerr);
    }
    return ok;
}

static bool resolve_and_validate_host(const WebParsedUrl *u, bool allow_private_net,
                                      struct sockaddr_storage *chosen_sa, socklen_t *chosen_len,
                                      char *ip_str_out, size_t ip_str_cap,
                                      bool *blocked_ssrf_out, char *err_out, size_t err_cap) {
    if (blocked_ssrf_out) *blocked_ssrf_out = false;
    if (ip_str_out && ip_str_cap > 0) ip_str_out[0] = '\0';

    if (!allow_private_net) {
        if (is_blocked_local_hostname(u->host)) {
            if (blocked_ssrf_out) *blocked_ssrf_out = true;
            snprintf(err_out, err_cap, "blocked private/local host '%.120s' (SSRF guard)", u->host);
            return false;
        }
    }

    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_family = AF_UNSPEC;
    int gai = getaddrinfo(u->host, u->port, &hints, &res);
    if (gai != 0 || !res) {
        snprintf(err_out, err_cap, "DNS resolution failed for %.120s: %s",
                 u->host, gai != 0 ? gai_strerror(gai) : "no addresses");
        return false;
    }

    const struct addrinfo *picked = NULL;
    for (const struct addrinfo *ai = res; ai; ai = ai->ai_next) {
        if (ai->ai_family != AF_INET && ai->ai_family != AF_INET6) continue;
        if (!allow_private_net && is_blocked_sockaddr(ai->ai_addr)) {
            freeaddrinfo(res);
            if (blocked_ssrf_out) *blocked_ssrf_out = true;
            snprintf(err_out, err_cap, "blocked private/reserved IP for host '%.120s' (SSRF guard)", u->host);
            return false;
        }
        /* Prefer IPv4 when both exist for broadest outbound reliability. */
        if (!picked || (picked->ai_family == AF_INET6 && ai->ai_family == AF_INET)) {
            picked = ai;
        }
    }
    if (!picked || picked->ai_addrlen > sizeof(*chosen_sa)) {
        freeaddrinfo(res);
        snprintf(err_out, err_cap, "no usable IP address for %.120s", u->host);
        return false;
    }

    memcpy(chosen_sa, picked->ai_addr, picked->ai_addrlen);
    *chosen_len = picked->ai_addrlen;
    if (ip_str_out && ip_str_cap > 0) {
        if (picked->ai_family == AF_INET) {
            const struct sockaddr_in *sin = (const struct sockaddr_in *)picked->ai_addr;
            (void)inet_ntop(AF_INET, &sin->sin_addr, ip_str_out, (socklen_t)ip_str_cap);
        } else {
            const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)picked->ai_addr;
            (void)inet_ntop(AF_INET6, &sin6->sin6_addr, ip_str_out, (socklen_t)ip_str_cap);
        }
    }
    freeaddrinfo(res);
    return true;
}

static bool content_type_is_text_like(const char *ct) {
    if (!ct || !ct[0]) return true; /* Missing Content-Type treated leniently */
    if (strncasecmp(ct, "text/", 5u) == 0) return true;
    if (str_contains_ci(ct, "json") || str_contains_ci(ct, "xml") ||
        str_contains_ci(ct, "xhtml") || str_contains_ci(ct, "javascript") ||
        str_contains_ci(ct, "ecmascript") || str_contains_ci(ct, "rss") ||
        str_contains_ci(ct, "atom")) {
        return true;
    }
    return false;
}

static void format_origin(const WebParsedUrl *u, char *out, size_t cap) {
    const char *sch = u->is_https ? "https" : "http";
    bool def_port = (u->is_https && strcmp(u->port, "443") == 0) ||
                    (!u->is_https && strcmp(u->port, "80") == 0);
    bool ipv6 = (strchr(u->host, ':') != NULL);
    if (def_port) {
        snprintf(out, cap, ipv6 ? "%s://[%s]" : "%s://%s", sch, u->host);
    } else {
        snprintf(out, cap, ipv6 ? "%s://[%s]:%s" : "%s://%s:%s", sch, u->host, u->port);
    }
}

bool http_resolve_relative_url(const char *base_url, const char *rel,
                               char *out, size_t out_cap) {
    if (!base_url || !rel || !out || out_cap < 16u) return false;
    while (*rel == ' ' || *rel == '\t') rel++;
    size_t rlen = strlen(rel);
    while (rlen > 0 && (rel[rlen - 1u] == ' ' || rel[rlen - 1u] == '\t' ||
                        rel[rlen - 1u] == '\r' || rel[rlen - 1u] == '\n')) rlen--;
    if (rlen == 0) return false;

    /* Strip fragment. */
    const char *hash = (const char *)memchr(rel, '#', rlen);
    if (hash) rlen = (size_t)(hash - rel);
    if (rlen == 0) return false;

    WebParsedUrl bu;
    if (!parse_web_url(base_url, &bu)) return false;

    if ((rlen > 7u && strncasecmp(rel, "http://", 7u) == 0) ||
        (rlen > 8u && strncasecmp(rel, "https://", 8u) == 0)) {
        if (rlen >= out_cap) return false;
        memcpy(out, rel, rlen);
        out[rlen] = '\0';
        WebParsedUrl chk;
        return parse_web_url(out, &chk);
    }
    /* Reject non-http(s) schemes like javascript:, mailto:, data:, file:. */
    for (size_t i = 0; i < rlen; i++) {
        if (rel[i] == ':') {
            if (i > 0) return false;
            break;
        }
        if (rel[i] == '/' || rel[i] == '?' || rel[i] == '#') break;
    }

    if (rlen >= 2u && rel[0] == '/' && rel[1] == '/') {
        int w = snprintf(out, out_cap, "%s:%.*s", bu.is_https ? "https" : "http", (int)rlen, rel);
        if (w <= 0 || (size_t)w >= out_cap) return false;
        WebParsedUrl chk;
        return parse_web_url(out, &chk);
    }

    char origin[320];
    format_origin(&bu, origin, sizeof(origin));

    if (rel[0] == '/') {
        int w = snprintf(out, out_cap, "%s%.*s", origin, (int)rlen, rel);
        if (w <= 0 || (size_t)w >= out_cap) return false;
        WebParsedUrl chk;
        return parse_web_url(out, &chk);
    }
    if (rel[0] == '?') {
        const char *bq = strchr(bu.path, '?');
        size_t pbase = bq ? (size_t)(bq - bu.path) : strlen(bu.path);
        int w = snprintf(out, out_cap, "%s%.*s%.*s", origin, (int)pbase, bu.path, (int)rlen, rel);
        if (w <= 0 || (size_t)w >= out_cap) return false;
        WebParsedUrl chk;
        return parse_web_url(out, &chk);
    }

    /* Relative path against directory of base path. */
    const char *bq = strchr(bu.path, '?');
    size_t pbase = bq ? (size_t)(bq - bu.path) : strlen(bu.path);
    while (pbase > 0 && bu.path[pbase - 1u] != '/') pbase--;
    if (pbase == 0) pbase = 1u; /* "/" */
    int w = snprintf(out, out_cap, "%s%.*s%.*s", origin, (int)pbase, bu.path, (int)rlen, rel);
    if (w <= 0 || (size_t)w >= out_cap) return false;
    WebParsedUrl chk;
    return parse_web_url(out, &chk);
}

/* Parse final HTTP header block (skipping any 1xx interim blocks like 100 Continue). */
static bool parse_http_wire_headers(const char *raw, size_t raw_len,
                                    int *status_out, int *retry_after_out,
                                    char *ct_out, size_t ct_cap,
                                    char *loc_out, size_t loc_cap,
                                    bool *chunked_out, size_t *body_off_out) {
    if (!raw || raw_len == 0) return false;
    size_t pos = 0;
    for (int rounds = 0; rounds < 4; rounds++) {
        if (pos >= raw_len) return false;
        const char *sep = (const char *)memmem(raw + pos, raw_len - pos, "\r\n\r\n", 4u);
        size_t sep_len = 4u;
        if (!sep) {
            sep = (const char *)memmem(raw + pos, raw_len - pos, "\n\n", 2u);
            sep_len = 2u;
        }
        if (!sep) return false;
        size_t hdr_len = (size_t)(sep - (raw + pos));
        int code = 0;
        if (sscanf(raw + pos, "HTTP/%*d.%*d %d", &code) != 1 &&
            sscanf(raw + pos, "HTTP/%*d %d", &code) != 1) {
            return false;
        }
        size_t next_off = (size_t)(sep - raw) + sep_len;
        if (code >= 100 && code < 200) {
            pos = next_off;
            continue;
        }
        *status_out = code;
        *retry_after_out = header_retry_after(raw + pos, hdr_len);
        header_extract_value(raw + pos, hdr_len, "Content-Type", ct_out, ct_cap);
        header_extract_value(raw + pos, hdr_len, "Location", loc_out, loc_cap);
        *chunked_out = header_is_chunked(raw + pos, hdr_len);
        *body_off_out = next_off;
        return true;
    }
    return false;
}

static bool get_http_posix_once(const WebParsedUrl *u,
                                const struct sockaddr_storage *sa, socklen_t sa_len,
                                const HttpGetOpts *opts,
                                volatile sig_atomic_t *cancel_flag,
                                HttpGetResp *resp, char *loc_out, size_t loc_cap) {
    if (loc_out && loc_cap > 0) loc_out[0] = '\0';
    int timeout_sec = opts->timeout_sec;
    uint64_t deadline = now_mono_ns() + (uint64_t)timeout_sec * 1000000000ULL;

    int fd = socket(sa->ss_family, SOCK_STREAM, 0);
    if (fd < 0) {
        snprintf(resp->err, sizeof(resp->err), "socket failed (errno=%d)", errno);
        return false;
    }
    (void)fcntl(fd, F_SETFD, FD_CLOEXEC);
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) (void)fcntl(fd, F_SETFL, fl | O_NONBLOCK);

    int rc = connect(fd, (const struct sockaddr *)sa, sa_len);
    bool connected = (rc == 0);
    if (!connected && errno == EINPROGRESS) {
        while (now_mono_ns() < deadline) {
            if (cancel_flag && *cancel_flag) break;
            struct pollfd pfd = { .fd = fd, .events = POLLOUT, .revents = 0 };
            int pr = poll(&pfd, 1, 200);
            if (pr > 0) {
                int err = 0;
                socklen_t elen = sizeof(err);
                if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &elen) == 0 && err == 0) {
                    connected = true;
                }
                break;
            }
            if (pr < 0 && errno != EINTR) break;
        }
    }
    if (cancel_flag && *cancel_flag) {
        close(fd);
        snprintf(resp->err, sizeof(resp->err), "cancelled");
        return false;
    }
    if (!connected) {
        close(fd);
        snprintf(resp->err, sizeof(resp->err), "connect failed to %.160s:%.15s", u->host, u->port);
        return false;
    }

    struct timeval tv = { .tv_sec = timeout_sec, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) (void)fcntl(fd, F_SETFL, fl & ~O_NONBLOCK);

    Buf req;
    buf_init(&req);
    bool ipv6 = (strchr(u->host, ':') != NULL);
    bool def_p = (strcmp(u->port, "80") == 0);
    const char *ua = (opts->user_agent && opts->user_agent[0]) ? opts->user_agent : HTTP_GET_DEFAULT_UA;
    bool ok = buf_append_f(&req, "GET %s HTTP/1.1\r\n", u->path);
    if (ok) {
        if (def_p) ok = buf_append_f(&req, ipv6 ? "Host: [%s]\r\n" : "Host: %s\r\n", u->host);
        else ok = buf_append_f(&req, ipv6 ? "Host: [%s]:%s\r\n" : "Host: %s:%s\r\n", u->host, u->port);
    }
    bool has_accept = false;
    for (size_t i = 0; i < opts->n_headers; i++) {
        if (opts->headers[i].name && strcasecmp(opts->headers[i].name, "Accept") == 0) {
            has_accept = true;
            break;
        }
    }
    if (ok) {
        ok = buf_append_f(&req,
                          "User-Agent: %s\r\n"
                          "%s"
                          "Accept-Encoding: identity\r\n"
                          "Connection: close\r\n",
                          ua,
                          has_accept ? "" : "Accept: text/html,application/xhtml+xml,application/json,text/plain;q=0.9,*/*;q=0.5\r\n");
    }
    for (size_t i = 0; ok && i < opts->n_headers; i++) {
        if (opts->headers[i].name && opts->headers[i].value) {
            ok = buf_append_f(&req, "%s: %s\r\n", opts->headers[i].name, opts->headers[i].value);
        }
    }
    if (ok) ok = buf_append_str(&req, "\r\n") && send_all_sock(fd, req.data, req.len);
    http_wipe_free(&req);
    if (!ok) {
        close(fd);
        snprintf(resp->err, sizeof(resp->err), "send failed");
        return false;
    }

    Buf raw;
    buf_init(&raw);
    char chunk[16384];
    bool hdr_parsed = false;
    bool chunked = false;
    size_t body_off = 0;
    size_t max_raw = opts->max_bytes + HTTP_GET_MAX_HDR_BYTES;

    for (;;) {
        if (cancel_flag && *cancel_flag) {
            snprintf(resp->err, sizeof(resp->err), "cancelled");
            buf_free(&raw);
            close(fd);
            return false;
        }
        uint64_t now = now_mono_ns();
        if (now >= deadline) {
            snprintf(resp->err, sizeof(resp->err), "timeout after %ds", timeout_sec);
            buf_free(&raw);
            close(fd);
            return false;
        }
        int rem_ms = (int)((deadline - now) / 1000000ULL);
        if (rem_ms > 200) rem_ms = 200;
        struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
        int pr = poll(&pfd, 1, rem_ms);
        if (pr == 0) continue;
        if (pr < 0) {
            if (errno == EINTR) continue;
            snprintf(resp->err, sizeof(resp->err), "poll failed (errno=%d)", errno);
            buf_free(&raw);
            close(fd);
            return false;
        }
        ssize_t n = recv(fd, chunk, sizeof(chunk), 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            snprintf(resp->err, sizeof(resp->err), "recv failed (errno=%d)", errno);
            buf_free(&raw);
            close(fd);
            return false;
        }
        if (n == 0) break;

        size_t take = (size_t)n;
        if (raw.len + take > max_raw) {
            take = max_raw > raw.len ? (max_raw - raw.len) : 0u;
            resp->truncated = true;
        }
        if (take > 0 && !buf_append(&raw, chunk, take)) {
            snprintf(resp->err, sizeof(resp->err), "oom");
            buf_free(&raw);
            close(fd);
            return false;
        }
        if (!hdr_parsed) {
            if (parse_http_wire_headers(raw.data, raw.len, &resp->status, &resp->retry_after_sec,
                                        resp->content_type, sizeof(resp->content_type),
                                        loc_out, loc_cap, &chunked, &body_off)) {
                hdr_parsed = true;
                if (opts->reject_binary && resp->status >= 200 && resp->status < 300 &&
                    !content_type_is_text_like(resp->content_type)) {
                    snprintf(resp->err, sizeof(resp->err), "unsupported binary Content-Type: %.80s",
                             resp->content_type);
                    buf_free(&raw);
                    close(fd);
                    return false;
                }
            } else if (raw.len > HTTP_GET_MAX_HDR_BYTES) {
                snprintf(resp->err, sizeof(resp->err), "HTTP headers exceeded 64 KiB");
                buf_free(&raw);
                close(fd);
                return false;
            }
        }
        if (resp->truncated) break;
    }
    close(fd);

    if (!hdr_parsed) {
        snprintf(resp->err, sizeof(resp->err), "invalid HTTP response");
        buf_free(&raw);
        return false;
    }
    const char *rbody = raw.data + body_off;
    size_t rbody_len = raw.len > body_off ? (raw.len - body_off) : 0u;
    if (chunked && !resp->truncated) {
        if (!decode_chunked(rbody, rbody_len, &resp->body)) {
            snprintf(resp->err, sizeof(resp->err), "invalid chunked body");
            buf_free(&raw);
            return false;
        }
    } else {
        size_t copy_len = rbody_len > opts->max_bytes ? opts->max_bytes : rbody_len;
        if (copy_len < rbody_len) resp->truncated = true;
        if (copy_len > 0 && !buf_append(&resp->body, rbody, copy_len)) {
            snprintf(resp->err, sizeof(resp->err), "oom");
            buf_free(&raw);
            return false;
        }
    }
    buf_free(&raw);
    return true;
}

static bool get_https_curl_once(const WebParsedUrl *u, const char *url,
                                const char *pinned_ip,
                                const HttpGetOpts *opts,
                                volatile sig_atomic_t *cancel_flag,
                                HttpGetResp *resp, char *loc_out, size_t loc_cap) {
    if (loc_out && loc_cap > 0) loc_out[0] = '\0';
    const char *ua = (opts->user_agent && opts->user_agent[0]) ? opts->user_agent : HTTP_GET_DEFAULT_UA;

    bool has_accept = false;
    for (size_t i = 0; i < opts->n_headers; i++) {
        if (opts->headers[i].name && strcasecmp(opts->headers[i].name, "Accept") == 0) {
            has_accept = true;
            break;
        }
    }
    Buf cfg;
    buf_init(&cfg);
    bool cok = buf_append_str(&cfg, "globoff\nno-location\nproto = \"=https\"\ncompressed\ninclude\n");
    if (cok && !opts->allow_private_net) {
        cok = buf_append_str(&cfg, "noproxy = \"*\"\n");
    }
    if (cok) {
        cok = buf_append_str(&cfg, "url = \"") &&
              buf_append_curl_escaped(&cfg, url) &&
              buf_append_str(&cfg, "\"\nuser-agent = \"") &&
              buf_append_curl_escaped(&cfg, ua) &&
              buf_append_str(&cfg, "\"\n");
    }
    if (cok && !has_accept) {
        cok = buf_append_str(&cfg, "header = \"Accept: text/html,application/xhtml+xml,application/json,text/plain;q=0.9,*/*;q=0.5\"\n");
    }
    if (cok && !u->is_ip_literal && pinned_ip && pinned_ip[0]) {
        bool ipv6 = (strchr(pinned_ip, ':') != NULL);
        cok = buf_append_f(&cfg, ipv6 ? "resolve = \"%s:%s:[%s]\"\n" : "resolve = \"%s:%s:%s\"\n",
                           u->host, u->port, pinned_ip);
    }
    for (size_t i = 0; cok && i < opts->n_headers; i++) {
        if (opts->headers[i].name && opts->headers[i].value) {
            cok = buf_append_str(&cfg, "header = \"") &&
                  buf_append_curl_escaped(&cfg, opts->headers[i].name) &&
                  buf_append_str(&cfg, ": ") &&
                  buf_append_curl_escaped(&cfg, opts->headers[i].value) &&
                  buf_append_str(&cfg, "\"\n");
        }
    }
    if (!cok || cfg.len > 16384u) {
        http_wipe_free(&cfg);
        snprintf(resp->err, sizeof(resp->err), "curl config too large or oom");
        return false;
    }

    int cfg_pipe[2] = { -1, -1 }, out_pipe[2] = { -1, -1 };
    if (!pipe_cloexec(cfg_pipe, false)) {
        http_wipe_free(&cfg);
        snprintf(resp->err, sizeof(resp->err), "cfg pipe failed");
        return false;
    }
    if (!write_all_fd(cfg_pipe[1], cfg.data, cfg.len)) {
        close(cfg_pipe[0]); close(cfg_pipe[1]);
        http_wipe_free(&cfg);
        snprintf(resp->err, sizeof(resp->err), "failed writing curl config pipe");
        return false;
    }
    close(cfg_pipe[1]);
    http_wipe_free(&cfg);

    if (!pipe_cloexec(out_pipe, false)) {
        close(cfg_pipe[0]);
        snprintf(resp->err, sizeof(resp->err), "out pipe failed");
        return false;
    }
    /* Lift pipe FDs above stdio (0..2) so child dup2 can never clobber cfg_pipe[0] or out_pipe[1]. */
    if (cfg_pipe[0] <= 2) {
        int nfd = fcntl(cfg_pipe[0], F_DUPFD_CLOEXEC, 3);
        close(cfg_pipe[0]);
        if (nfd < 0) {
            close(out_pipe[0]); close(out_pipe[1]);
            snprintf(resp->err, sizeof(resp->err), "cfg fd lift failed");
            return false;
        }
        cfg_pipe[0] = nfd;
    }
    if (out_pipe[1] <= 2) {
        int nfd = fcntl(out_pipe[1], F_DUPFD_CLOEXEC, 3);
        close(out_pipe[1]);
        if (nfd < 0) {
            close(cfg_pipe[0]); close(out_pipe[0]);
            snprintf(resp->err, sizeof(resp->err), "out fd lift failed");
            return false;
        }
        out_pipe[1] = nfd;
    }

    char to_buf[16];
    snprintf(to_buf, sizeof(to_buf), "%d", opts->timeout_sec);
    char cfg_fd_path[32];
    snprintf(cfg_fd_path, sizeof(cfg_fd_path), "/dev/fd/%d", cfg_pipe[0]);

    pid_t pid = fork();
    if (pid < 0) {
        close(cfg_pipe[0]);
        close(out_pipe[0]); close(out_pipe[1]);
        snprintf(resp->err, sizeof(resp->err), "fork failed");
        return false;
    }
    if (pid == 0) {
        (void)setpgid(0, 0);
        int rdn = open("/dev/null", O_RDONLY);
        if (rdn >= 0) {
            if (rdn != STDIN_FILENO) (void)dup2(rdn, STDIN_FILENO);
            if (rdn > 2 && rdn != cfg_pipe[0]) close(rdn);
        }
        int wdn = open("/dev/null", O_WRONLY);
        if (wdn >= 0) {
            if (wdn != STDERR_FILENO) (void)dup2(wdn, STDERR_FILENO);
            if (wdn > 2 && wdn != cfg_pipe[0]) close(wdn);
        }
        if (out_pipe[1] != STDOUT_FILENO) (void)dup2(out_pipe[1], STDOUT_FILENO);
        (void)fcntl(STDIN_FILENO, F_SETFD, 0);
        (void)fcntl(STDOUT_FILENO, F_SETFD, 0);
        (void)fcntl(STDERR_FILENO, F_SETFD, 0);
        (void)fcntl(cfg_pipe[0], F_SETFD, 0);
        long max_fd = sysconf(_SC_OPEN_MAX);
        if (max_fd < 0 || max_fd > 4096) max_fd = 4096;
        for (int fd = 3; fd < (int)max_fd; fd++) {
            if (fd != cfg_pipe[0]) close(fd);
        }
        char *argv[] = {
            "curl", "-q", "-s", "--max-time", to_buf,
            "-K", cfg_fd_path,
            NULL
        };
        execvp("curl", argv);
        _exit(127);
    }

    (void)setpgid(pid, pid);
    close(cfg_pipe[0]);
    close(out_pipe[1]);
    int ofl = fcntl(out_pipe[0], F_GETFL, 0);
    if (ofl >= 0) (void)fcntl(out_pipe[0], F_SETFL, ofl | O_NONBLOCK);

    Buf raw;
    buf_init(&raw);
    char chunk[16384];
    bool hdr_parsed = false, chunked = false, timed_out = false, cancelled = false, early_abort = false;
    size_t body_off = 0;
    size_t max_raw = opts->max_bytes + HTTP_GET_MAX_HDR_BYTES;
    uint64_t deadline = now_mono_ns() + (uint64_t)(opts->timeout_sec + 3) * 1000000000ULL;

    for (;;) {
        if (cancel_flag && *cancel_flag) {
            cancelled = true;
            if (kill(-pid, SIGKILL) != 0 && errno == ESRCH) (void)kill(pid, SIGKILL);
            break;
        }
        uint64_t now = now_mono_ns();
        if (now >= deadline) {
            timed_out = true;
            if (kill(-pid, SIGKILL) != 0 && errno == ESRCH) (void)kill(pid, SIGKILL);
            break;
        }
        int rem_ms = (int)((deadline - now) / 1000000ULL);
        if (rem_ms > 200) rem_ms = 200;

        struct pollfd pfd = { .fd = out_pipe[0], .events = POLLIN, .revents = 0 };
        int pr = poll(&pfd, 1, rem_ms);
        if (pr == 0) continue;
        if (pr < 0) {
            if (errno == EINTR) continue;
            timed_out = true;
            if (kill(-pid, SIGKILL) != 0 && errno == ESRCH) (void)kill(pid, SIGKILL);
            break;
        }
        ssize_t r = read(out_pipe[0], chunk, sizeof(chunk));
        if (r > 0) {
            size_t take = (size_t)r;
            if (raw.len + take > max_raw) {
                take = max_raw > raw.len ? (max_raw - raw.len) : 0u;
                resp->truncated = true;
            }
            if (take > 0 && !buf_append(&raw, chunk, take)) {
                early_abort = true;
                snprintf(resp->err, sizeof(resp->err), "oom");
                if (kill(-pid, SIGKILL) != 0 && errno == ESRCH) (void)kill(pid, SIGKILL);
                break;
            }
            if (!hdr_parsed) {
                if (parse_http_wire_headers(raw.data, raw.len, &resp->status, &resp->retry_after_sec,
                                            resp->content_type, sizeof(resp->content_type),
                                            loc_out, loc_cap, &chunked, &body_off)) {
                    hdr_parsed = true;
                    if (opts->reject_binary && resp->status >= 200 && resp->status < 300 &&
                        !content_type_is_text_like(resp->content_type)) {
                        early_abort = true;
                        snprintf(resp->err, sizeof(resp->err), "unsupported binary Content-Type: %.80s",
                                 resp->content_type);
                        if (kill(-pid, SIGKILL) != 0 && errno == ESRCH) (void)kill(pid, SIGKILL);
                        break;
                    }
                } else if (raw.len > HTTP_GET_MAX_HDR_BYTES) {
                    early_abort = true;
                    snprintf(resp->err, sizeof(resp->err), "HTTP headers exceeded 64 KiB");
                    if (kill(-pid, SIGKILL) != 0 && errno == ESRCH) (void)kill(pid, SIGKILL);
                    break;
                }
            }
            if (resp->truncated) {
                if (kill(-pid, SIGKILL) != 0 && errno == ESRCH) (void)kill(pid, SIGKILL);
                break;
            }
        } else if (r == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
            break;
        }
    }
    close(out_pipe[0]);

    int st = 0;
    bool reaped = false;
    if (cancelled || timed_out || early_abort || resp->truncated) {
        if (kill(-pid, SIGKILL) != 0 && errno == ESRCH) (void)kill(pid, SIGKILL);
        while (waitpid(pid, &st, 0) < 0) {
            if (errno != EINTR) break;
        }
        reaped = true;
    } else {
        for (;;) {
            pid_t w = waitpid(pid, &st, WNOHANG);
            if (w == pid) { reaped = true; break; }
            if (w < 0 && errno != EINTR) break;
            if ((cancel_flag && *cancel_flag) || now_mono_ns() >= deadline) {
                if (cancel_flag && *cancel_flag) cancelled = true;
                else timed_out = true;
                if (kill(-pid, SIGKILL) != 0 && errno == ESRCH) (void)kill(pid, SIGKILL);
                while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
                reaped = true;
                break;
            }
            struct timespec ts = { .tv_sec = 0, .tv_nsec = 20000000L };
            nanosleep(&ts, NULL);
        }
        if (kill(-pid, SIGKILL) != 0 && errno == ESRCH && !reaped) (void)kill(pid, SIGKILL);
    }

    if (cancelled) {
        snprintf(resp->err, sizeof(resp->err), "cancelled");
        buf_free(&raw);
        return false;
    }
    if (early_abort) {
        buf_free(&raw);
        return false;
    }
    if (timed_out) {
        snprintf(resp->err, sizeof(resp->err), "https fetch timed out after %ds", opts->timeout_sec);
        buf_free(&raw);
        return false;
    }
    if (!resp->truncated && (!reaped || !WIFEXITED(st) || WEXITSTATUS(st) != 0)) {
        snprintf(resp->err, sizeof(resp->err), "curl exited %d",
                 WIFEXITED(st) ? WEXITSTATUS(st) : -1);
        buf_free(&raw);
        return false;
    }
    if (!hdr_parsed) {
        snprintf(resp->err, sizeof(resp->err), "invalid HTTP response from curl");
        buf_free(&raw);
        return false;
    }
    const char *rbody = raw.data + body_off;
    size_t rbody_len = raw.len > body_off ? (raw.len - body_off) : 0u;
    size_t copy_len = rbody_len > opts->max_bytes ? opts->max_bytes : rbody_len;
    if (copy_len < rbody_len) resp->truncated = true;
    if (copy_len > 0 && !buf_append(&resp->body, rbody, copy_len)) {
        snprintf(resp->err, sizeof(resp->err), "oom");
        buf_free(&raw);
        return false;
    }
    buf_free(&raw);
    return true;
}

bool http_get_ex(const char *url, const HttpGetOpts *opts_in,
                 volatile sig_atomic_t *cancel_flag, HttpGetResp *resp) {
    if (!url || !resp) return false;
    http_get_resp_free(resp);
    http_get_resp_init(resp);

    HttpGetOpts opts;
    if (opts_in) opts = *opts_in;
    else http_get_opts_init(&opts);
    if (opts.max_bytes == 0) opts.max_bytes = HTTP_GET_DEFAULT_MAX_BYTES;
    if (opts.max_bytes > HTTP_GET_HARD_MAX_BYTES) opts.max_bytes = HTTP_GET_HARD_MAX_BYTES;
    if (opts.timeout_sec <= 0) opts.timeout_sec = 15;
    if (opts.timeout_sec > 60) opts.timeout_sec = 60;
    if (opts.max_redirects < 0) opts.max_redirects = 0;
    if (opts.max_redirects > 8) opts.max_redirects = 8;

    if (opts.n_headers > 0 && !opts.headers) {
        snprintf(resp->err, sizeof(resp->err), "null headers array");
        return false;
    }
    for (size_t i = 0; i < opts.n_headers; i++) {
        if (!is_valid_header_name(opts.headers[i].name) ||
            !is_valid_header_value(opts.headers[i].value)) {
            snprintf(resp->err, sizeof(resp->err), "invalid or forbidden HTTP header");
            return false;
        }
    }
    if (opts.user_agent && !is_valid_header_value(opts.user_agent)) {
        snprintf(resp->err, sizeof(resp->err), "invalid User-Agent header");
        return false;
    }

    char cur_url[2048];
    if (strlen(url) >= sizeof(cur_url)) {
        snprintf(resp->err, sizeof(resp->err), "url too long");
        return false;
    }
    strcpy(cur_url, url);

    char init_origin[320];
    init_origin[0] = '\0';

    for (int hop = 0; hop <= opts.max_redirects; hop++) {
        if (cancel_flag && *cancel_flag) {
            snprintf(resp->err, sizeof(resp->err), "cancelled");
            return false;
        }
        WebParsedUrl u;
        if (!parse_web_url(cur_url, &u)) {
            snprintf(resp->err, sizeof(resp->err), "unsupported or invalid url: %.128s", cur_url);
            return false;
        }
        char cur_origin[320];
        format_origin(&u, cur_origin, sizeof(cur_origin));
        if (hop == 0) {
            strcpy(init_origin, cur_origin);
        } else if (strcasecmp(init_origin, cur_origin) != 0) {
            /* Strip caller-provided auth/custom headers across cross-origin redirects. */
            opts.headers = NULL;
            opts.n_headers = 0;
        }

        struct sockaddr_storage sa;
        socklen_t sa_len = 0;
        char pinned_ip[INET6_ADDRSTRLEN];
        if (!resolve_and_validate_host(&u, opts.allow_private_net,
                                       &sa, &sa_len, pinned_ip, sizeof(pinned_ip),
                                       &resp->blocked_ssrf, resp->err, sizeof(resp->err))) {
            buf_clear(&resp->body);
            resp->status = 0;
            return false;
        }

        http_get_resp_free(resp);
        http_get_resp_init(resp);
        copy_single_line_utf8(resp->final_url, sizeof(resp->final_url), cur_url, strlen(cur_url));

        char loc[2048];
        loc[0] = '\0';
        bool ok = u.is_https
            ? get_https_curl_once(&u, cur_url, pinned_ip, &opts, cancel_flag, resp, loc, sizeof(loc))
            : get_http_posix_once(&u, &sa, sa_len, &opts, cancel_flag, resp, loc, sizeof(loc));
        if (!ok) return false;

        bool is_redir = (resp->status == 301 || resp->status == 302 ||
                         resp->status == 303 || resp->status == 307 || resp->status == 308);
        if (is_redir && loc[0]) {
            if (hop >= opts.max_redirects) {
                buf_clear(&resp->body);
                snprintf(resp->err, sizeof(resp->err), "too many redirects");
                return false;
            }
            char next_url[2048];
            if (!http_resolve_relative_url(cur_url, loc, next_url, sizeof(next_url))) {
                buf_clear(&resp->body);
                snprintf(resp->err, sizeof(resp->err), "invalid redirect Location: %.128s", loc);
                return false;
            }
            strcpy(cur_url, next_url);
            continue;
        }
        return true;
    }

    buf_clear(&resp->body);
    snprintf(resp->err, sizeof(resp->err), "too many redirects");
    return false;
}

bool http_post_json_safe(const char *url, const char *api_key,
                         const HttpHeader *headers, size_t n_headers,
                         const char *body, size_t body_len,
                         int timeout_sec, bool allow_private_net,
                         volatile sig_atomic_t *cancel_flag,
                         HttpResp *resp,
                         char *mcp_session_out, size_t mcp_session_cap) {
    if (mcp_session_out && mcp_session_cap > 0) mcp_session_out[0] = '\0';
    if (!url || !resp) return false;
    if (timeout_sec <= 0) timeout_sec = 30;
    if (timeout_sec > 3600) timeout_sec = 3600;
    if (has_bad_header_chars(api_key)) {
        snprintf(resp->err, sizeof(resp->err), "invalid control character or whitespace in api key");
        return false;
    }
    if (n_headers > 0 && !headers) {
        snprintf(resp->err, sizeof(resp->err), "null headers array");
        return false;
    }
    for (size_t i = 0; i < n_headers; i++) {
        if (!is_valid_header_name(headers[i].name) || !is_valid_header_value(headers[i].value)) {
            snprintf(resp->err, sizeof(resp->err), "invalid or forbidden HTTP header");
            return false;
        }
    }
    WebParsedUrl wu;
    if (!parse_web_url(url, &wu)) {
        snprintf(resp->err, sizeof(resp->err), "unsupported or invalid url: %.128s", url);
        return false;
    }
    struct sockaddr_storage sa;
    socklen_t sa_len = 0;
    char pinned_ip[INET6_ADDRSTRLEN];
    bool blocked = false;
    if (!resolve_and_validate_host(&wu, allow_private_net, &sa, &sa_len,
                                   pinned_ip, sizeof(pinned_ip),
                                   &blocked, resp->err, sizeof(resp->err))) {
        return false;
    }
    http_resp_free(resp);
    http_resp_init(resp);
    if (wu.is_https) {
        return post_https_curl_ex(url, api_key, headers, n_headers, body, body_len, timeout_sec,
                                  wu.is_ip_literal ? NULL : wu.host, wu.port, pinned_ip,
                                  !allow_private_net,
                                  cancel_flag, resp, mcp_session_out, mcp_session_cap);
    }
    ParsedUrl pu;
    memset(&pu, 0, sizeof(pu));
    pu.is_https = wu.is_https;
    size_t hlen = strlen(wu.host), ptlen = strlen(wu.port), palen = strlen(wu.path);
    if (hlen >= sizeof(pu.host) || ptlen >= sizeof(pu.port) || palen >= sizeof(pu.path)) {
        snprintf(resp->err, sizeof(resp->err), "url component too long");
        return false;
    }
    memcpy(pu.host, wu.host, hlen + 1u);
    memcpy(pu.port, wu.port, ptlen + 1u);
    memcpy(pu.path, wu.path, palen + 1u);
    return post_http_posix_pinned(&pu, &sa, sa_len, api_key, headers, n_headers, body, body_len,
                                  timeout_sec, cancel_flag, resp, mcp_session_out, mcp_session_cap);
}
