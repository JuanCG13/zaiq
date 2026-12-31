#include "http.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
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

static bool post_http_posix(const ParsedUrl *u, const char *api_key,
                            const HttpHeader *headers, size_t n_headers,
                            const char *body, size_t body_len,
                            int timeout_sec, volatile sig_atomic_t *cancel_flag,
                            HttpResp *resp,
                            char *mcp_session_out, size_t mcp_session_cap) {
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_socktype = SOCK_STREAM;
    int gai = getaddrinfo(u->host, u->port, &hints, &res);
    if (gai != 0) {
        snprintf(resp->err, sizeof(resp->err), "getaddrinfo failed: %s", gai_strerror(gai));
        return false;
    }

    uint64_t deadline = now_mono_ns() + (uint64_t)timeout_sec * 1000000000ULL;
    int fd = -1;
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

static bool post_https_curl(const char *url, const char *api_key,
                            const HttpHeader *headers, size_t n_headers,
                            const char *body, size_t body_len,
                            int timeout_sec, volatile sig_atomic_t *cancel_flag,
                            HttpResp *resp,
                            char *mcp_session_out, size_t mcp_session_cap) {
    Buf cfg;
    buf_init(&cfg);
    bool cok = buf_append_str(&cfg, "globoff\nurl = \"") &&
               buf_append_curl_escaped(&cfg, url) &&
               buf_append_str(&cfg, "\"\nheader = \"Content-Type: application/json\"\n");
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
        dup2(in_pipe[0], STDIN_FILENO);
        dup2(out_pipe[1], STDOUT_FILENO);
        int dn = open("/dev/null", O_WRONLY);
        if (dn >= 0) {
            dup2(dn, STDERR_FILENO);
            if (dn > 2) close(dn);
        }
        /* Keep cfg_pipe[0] open across execvp for -K /dev/fd/<N>. */
        (void)fcntl(cfg_pipe[0], F_SETFD, 0);
        close(in_pipe[0]); close(in_pipe[1]);
        close(out_pipe[0]); close(out_pipe[1]);
        char cfg_fd_path[32];
        snprintf(cfg_fd_path, sizeof(cfg_fd_path), "/dev/fd/%d", cfg_pipe[0]);
        char *argv[] = {
            "curl", "-s", "--max-time", to_buf,
            "-X", "POST", "-K", cfg_fd_path,
            "--data-binary", "@-",
            "-w", "\n__ZAIQ_HTTP_META:%{http_code}|%header{retry-after}|%header{mcp-session-id}",
            NULL
        };
        execvp("curl", argv);
        _exit(127);
    }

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
            kill(pid, SIGKILL);
            break;
        }
        uint64_t now = now_mono_ns();
        if (now >= deadline) {
            timed_out = true;
            kill(pid, SIGKILL);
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
            kill(pid, SIGKILL);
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
            kill(pid, SIGKILL);
        }
    } while (wr < 0 && errno == EINTR);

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
        ? post_https_curl(url, api_key, headers, n_headers, body, body_len,
                          timeout_sec, cancel_flag, resp, mcp_session_out, mcp_session_cap)
        : post_http_posix(&u, api_key, headers, n_headers, body, body_len,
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
            ? post_https_curl(url, api_key, NULL, 0, body, body_len, timeout_sec, cancel_flag, resp, NULL, 0)
            : post_http_posix(&u, api_key, NULL, 0, body, body_len, timeout_sec, cancel_flag, resp, NULL, 0);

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
