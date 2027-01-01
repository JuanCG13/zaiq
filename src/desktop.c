#include "desktop.h"
#include "codegraph.h"
#include "compact.h"
#include "cron.h"
#include "desktop_assets.h"
#include "ext.h"
#include "image.h"
#include "json.h"
#include "mcp.h"
#include "migrate.h"
#include "odd.h"
#include "projects.h"
#include "session.h"
#include "store.h"
#include "subagent.h"
#include "ui.h"
#include "web.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

#ifdef __APPLE__
#include <mach-o/dyld.h>
#endif

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif

extern char **environ;

#define DESKTOP_MAX_HDR_BYTES    (16u * 1024u)
#define DESKTOP_MAX_BODY_BYTES   (2u * 1024u * 1024u)
#define DESKTOP_HDR_TIMEOUT_NS   (5000000000ULL)  /* 5s total header wall deadline (anti-Slowloris) */
#define DESKTOP_BODY_TIMEOUT_NS  (15000000000ULL) /* 15s total body wall deadline */
#define DESKTOP_SSE_QUEUE_MAX    (256u * 1024u)
#define DESKTOP_LAUNCH_TTL_SEC   120ULL

typedef struct {
    bool      active;
    bool      finished;
    int       fd;
    pthread_t tid;
    DesktopServer *srv;
} ConnSlot;

/* Owning connection thread is the SOLE writer/closer of client fd; broadcasters only append to pending + wake! */
typedef struct {
    bool active;
    int  wake_fd[2];
    Buf  pending;
} SseSub;

struct DesktopServer {
    int                   listen_fd;
    uint16_t              port;
    char                  auth_token[65];   /* Permanent 256-bit CSPRNG Bearer token (never placed in browser argv!) */
    char                  launch_code[65];  /* Single-use 256-bit bootstrap code (120s TTL, burned on /api/auth/exchange) */
    uint64_t              launch_expires;
    bool                  launch_used;

    char                  cwd[4096];
    char                  store_dir[4096];
    char                  home_dir[4096];
    char                  self_exe[4096];
    char                  project_id[64];
    char                  active_proj_id[40];
    bool                  read_only;

    int                   wake_pipe[2];
    _Atomic int           stop;
    volatile sig_atomic_t stop_sig;
    pthread_t             accept_tid;
    bool                  accept_started;

    pthread_mutex_t       mu;
    pthread_mutex_t       proc_mu;          /* Serializes kill_pgid_safe() vs waitpid() reaping (zero PID-recycle window!) */
    char                  active_chat[64];
    char                  provider[32];
    char                  model[256];
    char                  effort[24];

    /* Active background chat turn & workspace-switch serialization */
    bool                  running;
    bool                  switching_ws;
    bool                  worker_started;
    pthread_t             worker_tid;
    pid_t                 child_pgid;
    _Atomic int           run_cancel;
    _Atomic int           pick_busy;
    char                  steer_chat_id[64];
    char                  steer_store_dir[4096];

    ConnSlot              conns[DESKTOP_MAX_CONNS];
    SseSub                subs[DESKTOP_MAX_SSE];
};

static bool send_all_sock_safe(int fd, const char *data, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t w = send(fd, data + off, len - off, MSG_NOSIGNAL);
        if (w < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (w == 0) return false;
        off += (size_t)w;
    }
    return true;
}

static void kill_pgid_safe(pid_t pg) {
    if (pg <= 0) return;
    if (kill(-pg, SIGKILL) != 0 && errno == ESRCH) {
        (void)kill(pg, SIGKILL);
    }
}

/* Safe leaf-O_NOFOLLOW directory opener (allows macOS ancestor symlinks like /tmp -> /private/tmp). */
static int desk_open_leaf_dir_nofollow(const char *path, bool create, mode_t mode) {
    if (!path || !path[0]) return -1;
    size_t len = strlen(path);
    while (len > 1u && path[len - 1u] == '/') len--;
    if (len == 0 || len >= PATH_MAX) return -1;
    char clean[PATH_MAX];
    memcpy(clean, path, len);
    clean[len] = '\0';

    if (clean[0] == '/') {
        const char *sl = strrchr(clean, '/');
        if (!sl || !sl[1]) return -1;
        const char *leaf = sl + 1;
        if (strcmp(leaf, ".") == 0 || strcmp(leaf, "..") == 0) return -1;
        char par[PATH_MAX];
        size_t plen = (sl == clean) ? 1u : (size_t)(sl - clean);
        memcpy(par, clean, plen);
        par[plen] = '\0';
        int pfd = open(par, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (pfd < 0 && errno == ENOENT && create) {
            if (!mkdir_p(par)) return -1;
            pfd = open(par, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        }
        if (pfd < 0) return -1;
        int dfd = openat(pfd, leaf, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (dfd < 0 && errno == ENOENT && create) {
            if (mkdirat(pfd, leaf, mode) != 0 && errno != EEXIST) { close(pfd); return -1; }
            dfd = openat(pfd, leaf, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        }
        close(pfd);
        return dfd;
    }

    int cur = open(".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (cur < 0) return -1;
    const char *p = clean;
    while (*p) {
        while (*p == '/') p++;
        if (!*p) break;
        const char *sl = strchr(p, '/');
        size_t cl = sl ? (size_t)(sl - p) : strlen(p);
        if (cl == 0 || cl >= 256u) { close(cur); return -1; }
        char comp[256];
        memcpy(comp, p, cl);
        comp[cl] = '\0';
        if (strcmp(comp, ".") == 0) {
            if (!sl) break;
            p = sl + 1;
            continue;
        }
        if (strcmp(comp, "..") == 0) { close(cur); return -1; }
        int next = openat(cur, comp, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (next < 0 && errno == ENOENT && create) {
            if (mkdirat(cur, comp, mode) != 0 && errno != EEXIST) { close(cur); return -1; }
            next = openat(cur, comp, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        }
        close(cur);
        if (next < 0) return -1;
        cur = next;
        if (!sl) break;
        p = sl + 1;
    }
    return cur;
}

static int desk_open_store_subdir_nofollow(const char *store_dir, const char *sub, bool create, mode_t mode) {
    int sfd = desk_open_leaf_dir_nofollow(store_dir, create, 0755);
    if (sfd < 0) return -1;
    int dfd = openat(sfd, sub, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dfd < 0 && errno == ENOENT && create) {
        if (mkdirat(sfd, sub, mode) == 0 || errno == EEXIST) {
            dfd = openat(sfd, sub, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        }
    }
    close(sfd);
    if (dfd >= 0) {
        struct stat st;
        if (fstat(dfd, &st) != 0 || !S_ISDIR(st.st_mode) || st.st_uid != geteuid()) {
            close(dfd);
            return -1;
        }
    }
    return dfd;
}

/* Thread-safe SSE broadcast: NEVER writes to client sockets directly (zero FD-reuse UAF or interleaving)! */
static void sse_broadcast(DesktopServer *srv, const char *event_name, const char *json_data) {
    if (!srv || !event_name || !json_data) return;
    Buf frame;
    buf_init(&frame);
    buf_append_f(&frame, "event: %s\ndata: %s\n\n", event_name, json_data);

    pthread_mutex_lock(&srv->mu);
    for (int i = 0; i < DESKTOP_MAX_SSE; i++) {
        SseSub *sub = &srv->subs[i];
        if (!sub->active || sub->wake_fd[1] < 0) continue;
        if (sub->pending.len + frame.len <= DESKTOP_SSE_QUEUE_MAX) {
            (void)buf_append(&sub->pending, frame.data, frame.len);
        }
        char b = 'e';
        ssize_t w = write(sub->wake_fd[1], &b, 1u);
        (void)w;
    }
    pthread_mutex_unlock(&srv->mu);
    buf_free(&frame);
}

static void sse_broadcast_text(DesktopServer *srv, const char *event_name, const char *text) {
    Buf j;
    buf_init(&j);
    buf_append_str(&j, "{\"text\":");
    buf_append_json_str(&j, text ? text : "", text ? strlen(text) : 0u);
    buf_append_ch(&j, '}');
    sse_broadcast(srv, event_name, j.data ? j.data : "{}");
    buf_free(&j);
}

/* ---- Strict RFC 9110 HTTP/1.1 Request Parser & Security Perimeter ---- */

typedef struct {
    char   method[16];
    char   path[512];
    char   query[1024];
    char   host[128];
    char   origin[128];
    char   sec_fetch_site[32];
    char   auth[128];
    bool   has_host;
    bool   dup_host;
    bool   has_origin;
    bool   dup_origin;
    bool   has_sec_fetch;
    bool   dup_sec_fetch;
    bool   has_auth;
    bool   dup_auth;
    bool   has_te;
    bool   bad_cl;
    bool   too_large;
    size_t content_len;
    Buf    body;
} HttpReq;

static void http_req_free(HttpReq *r) {
    buf_free(&r->body);
    memset(r, 0, sizeof(*r));
}

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

static bool is_rfc_tchar(unsigned char c) {
    if (isalnum(c)) return true;
    switch (c) {
        case '!': case '#': case '$': case '%': case '&': case '\'': case '*':
        case '+': case '-': case '.': case '^': case '_': case '`': case '|': case '~':
            return true;
        default: return false;
    }
}

/* Returns: 1 = found and validly decoded, 0 = not present, -1 = malformed encoding or NUL injection (%00)! */
static int query_get_param_strict(const char *query, const char *key, char *out, size_t cap) {
    if (!out || cap == 0) return -1;
    out[0] = '\0';
    if (!query || !query[0] || !key || !key[0]) return 0;
    size_t klen = strlen(key);
    const char *p = query;
    while (*p) {
        const char *amp = strchr(p, '&');
        size_t plen = amp ? (size_t)(amp - p) : strlen(p);
        const char *eq = (const char *)memchr(p, '=', plen);
        if (eq && (size_t)(eq - p) == klen && memcmp(p, key, klen) == 0) {
            const char *src = eq + 1;
            size_t slen = plen - klen - 1u;
            size_t o = 0;
            for (size_t i = 0; i < slen; i++) {
                if (o + 1u >= cap) { out[0] = '\0'; return -1; }
                if (src[i] == '+') {
                    out[o++] = ' ';
                } else if (src[i] == '%') {
                    if (i + 2u >= slen) { out[0] = '\0'; return -1; }
                    int hi = hex_val(src[i + 1u]), lo = hex_val(src[i + 2u]);
                    if (hi < 0 || lo < 0) { out[0] = '\0'; return -1; }
                    unsigned char ch = (unsigned char)((hi << 4) | lo);
                    if (ch == 0) { out[0] = '\0'; return -1; }
                    out[o++] = (char)ch;
                    i += 2u;
                } else {
                    out[o++] = src[i];
                }
            }
            out[o] = '\0';
            return 1;
        }
        if (!amp) break;
        p = amp + 1;
    }
    return 0;
}

static bool parse_strict_size(const char *s, size_t *out, bool *too_large_out) {
    *too_large_out = false;
    if (!s || !s[0]) return false;
    uint64_t v = 0;
    for (const char *p = s; *p; p++) {
        if (*p < '0' || *p > '9') return false;
        if (v > (uint64_t)DESKTOP_MAX_BODY_BYTES) { *too_large_out = true; return false; }
        v = v * 10ULL + (uint64_t)(*p - '0');
    }
    if (v > (uint64_t)DESKTOP_MAX_BODY_BYTES) { *too_large_out = true; return false; }
    *out = (size_t)v;
    return true;
}

static ssize_t poll_recv_deadline(DesktopServer *srv, int fd, char *buf, size_t cap,
                                  uint64_t deadline_ns, bool *timed_out_out) {
    for (;;) {
        if (atomic_load(&srv->stop)) return -1;
        uint64_t now = now_mono_ns();
        if (now >= deadline_ns) { *timed_out_out = true; return -1; }
        int rem_ms = (int)((deadline_ns - now) / 1000000ULL);
        if (rem_ms > 250) rem_ms = 250;
        if (rem_ms < 1) rem_ms = 1;
        struct pollfd pfds[2] = {
            { .fd = fd,                .events = POLLIN },
            { .fd = srv->wake_pipe[0], .events = POLLIN }
        };
        int pr = poll(pfds, 2, rem_ms);
        if (atomic_load(&srv->stop)) return -1;
        if (pr == 0) continue;
        if (pr < 0) { if (errno == EINTR) continue; return -1; }
        if (pfds[0].revents & (POLLIN | POLLHUP | POLLERR)) {
            ssize_t r = recv(fd, buf, cap, 0);
            if (r < 0 && errno == EINTR) continue;
            return r;
        }
    }
}

static const char *find_bytes(const char *hay, size_t hay_len, const char *ndl, size_t ndl_len) {
    if (!hay || !ndl || ndl_len == 0 || hay_len < ndl_len) return NULL;
    for (size_t i = 0; i + ndl_len <= hay_len; i++) {
        if (hay[i] == ndl[0] && memcmp(hay + i, ndl, ndl_len) == 0) return hay + i;
    }
    return NULL;
}

static bool read_http_request(DesktopServer *srv, int fd, HttpReq *req, int *err_status) {
    memset(req, 0, sizeof(*req));
    buf_init(&req->body);
    *err_status = 400;

    Buf raw;
    buf_init(&raw);
    char chunk[4096];
    const char *hdr_end = NULL;
    size_t hdr_bytes = 0;
    uint64_t hdr_deadline = now_mono_ns() + DESKTOP_HDR_TIMEOUT_NS;

    while (!hdr_end) {
        bool to = false;
        ssize_t n = poll_recv_deadline(srv, fd, chunk, sizeof(chunk), hdr_deadline, &to);
        if (to) { *err_status = 408; buf_free(&raw); return false; }
        if (n <= 0) { buf_free(&raw); return false; }
        if (raw.len + (size_t)n > DESKTOP_MAX_HDR_BYTES + DESKTOP_MAX_BODY_BYTES) {
            *err_status = 413;
            buf_free(&raw);
            return false;
        }
        if (!buf_append(&raw, chunk, (size_t)n)) { buf_free(&raw); return false; }
        hdr_end = find_bytes(raw.data, raw.len, "\r\n\r\n", 4u);
        if (!hdr_end && raw.len > DESKTOP_MAX_HDR_BYTES) {
            *err_status = 431;
            buf_free(&raw);
            return false;
        }
    }
    hdr_bytes = (size_t)(hdr_end - raw.data);
    if (hdr_bytes > DESKTOP_MAX_HDR_BYTES) {
        *err_status = 431;
        buf_free(&raw);
        return false;
    }

    /* Reject embedded NUL bytes anywhere in header block! */
    if (memchr(raw.data, '\0', hdr_bytes) != NULL) {
        *err_status = 400;
        buf_free(&raw);
        return false;
    }
    /* Reject bare LF (without preceding CR) or bare CR inside header block (anti-smuggling)! */
    for (size_t i = 0; i < hdr_bytes; i++) {
        if (raw.data[i] == '\n' && (i == 0 || raw.data[i - 1u] != '\r')) {
            *err_status = 400;
            buf_free(&raw);
            return false;
        }
        if (raw.data[i] == '\r' && (i + 1u >= hdr_bytes || raw.data[i + 1u] != '\n')) {
            *err_status = 400;
            buf_free(&raw);
            return false;
        }
    }

    /* Parse request line strictly: METHOD SP TARGET SP HTTP/1.(0|1) */
    const char *rl_end = find_bytes(raw.data, hdr_bytes, "\r\n", 2u);
    size_t rl_len = rl_end ? (size_t)(rl_end - raw.data) : hdr_bytes;
    const char *sp1 = (const char *)memchr(raw.data, ' ', rl_len);
    if (!sp1) { buf_free(&raw); return false; }
    size_t mlen = (size_t)(sp1 - raw.data);
    if (mlen == 0 || mlen >= sizeof(req->method)) { buf_free(&raw); return false; }
    memcpy(req->method, raw.data, mlen);
    req->method[mlen] = '\0';

    const char *t0 = sp1 + 1;
    const char *sp2 = (const char *)memchr(t0, ' ', rl_len - mlen - 1u);
    if (!sp2) { buf_free(&raw); return false; }
    size_t tlen = (size_t)(sp2 - t0);
    if (tlen == 0 || t0[0] != '/') { buf_free(&raw); return false; }

    const char *ver = sp2 + 1;
    size_t vlen_rl = rl_len - (size_t)(ver - raw.data);
    if (vlen_rl != 8u || (memcmp(ver, "HTTP/1.1", 8u) != 0 && memcmp(ver, "HTTP/1.0", 8u) != 0)) {
        *err_status = 400;
        buf_free(&raw);
        return false;
    }

    const char *qmark = (const char *)memchr(t0, '?', tlen);
    size_t plen = qmark ? (size_t)(qmark - t0) : tlen;
    if (plen >= sizeof(req->path)) { *err_status = 414; buf_free(&raw); return false; }
    memcpy(req->path, t0, plen);
    req->path[plen] = '\0';
    if (qmark) {
        size_t qlen = tlen - plen - 1u;
        if (qlen >= sizeof(req->query)) { *err_status = 414; buf_free(&raw); return false; }
        memcpy(req->query, qmark + 1, qlen);
        req->query[qlen] = '\0';
    }

    /* Strict RFC 9110 header parser: validate every header name token, reject duplicate/oversized security headers & TE! */
    bool seen_cl = false;
    const char *cur = rl_end ? (rl_end + 2) : (raw.data + hdr_bytes);
    const char *end = raw.data + hdr_bytes;
    while (cur < end) {
        const char *nl = find_bytes(cur, (size_t)(end - cur), "\r\n", 2u);
        size_t llen = nl ? (size_t)(nl - cur) : (size_t)(end - cur);
        const char *colon = (const char *)memchr(cur, ':', llen);
        if (!colon || colon == cur) { *err_status = 400; buf_free(&raw); return false; }
        size_t klen = (size_t)(colon - cur);
        /* Reject whitespace or non-token bytes in header name (prevents `Transfer-Encoding :` / `Origin :` smuggling!). */
        for (size_t ki = 0; ki < klen; ki++) {
            if (!is_rfc_tchar((unsigned char)cur[ki])) { *err_status = 400; buf_free(&raw); return false; }
        }
        const char *v = colon + 1;
        size_t vlen = llen - klen - 1u;
        while (vlen > 0 && (*v == ' ' || *v == '\t')) { v++; vlen--; }
        while (vlen > 0 && (v[vlen - 1u] == ' ' || v[vlen - 1u] == '\t')) vlen--;

        if (klen == 4u && strncasecmp(cur, "Host", 4u) == 0) {
            if (req->has_host) req->dup_host = true;
            if (vlen >= sizeof(req->host)) { *err_status = 431; buf_free(&raw); return false; }
            req->has_host = true;
            memcpy(req->host, v, vlen); req->host[vlen] = '\0';
        } else if (klen == 6u && strncasecmp(cur, "Origin", 6u) == 0) {
            if (req->has_origin) req->dup_origin = true;
            if (vlen >= sizeof(req->origin)) { *err_status = 431; buf_free(&raw); return false; }
            req->has_origin = true;
            memcpy(req->origin, v, vlen); req->origin[vlen] = '\0';
        } else if (klen == 14u && strncasecmp(cur, "Sec-Fetch-Site", 14u) == 0) {
            if (req->has_sec_fetch) req->dup_sec_fetch = true;
            if (vlen >= sizeof(req->sec_fetch_site)) { *err_status = 431; buf_free(&raw); return false; }
            req->has_sec_fetch = true;
            memcpy(req->sec_fetch_site, v, vlen); req->sec_fetch_site[vlen] = '\0';
        } else if (klen == 13u && strncasecmp(cur, "Authorization", 13u) == 0) {
            if (req->has_auth) req->dup_auth = true;
            if (vlen >= sizeof(req->auth)) { *err_status = 431; buf_free(&raw); return false; }
            req->has_auth = true;
            memcpy(req->auth, v, vlen); req->auth[vlen] = '\0';
        } else if (klen == 17u && strncasecmp(cur, "Transfer-Encoding", 17u) == 0) {
            req->has_te = true;
        } else if (klen == 14u && strncasecmp(cur, "Content-Length", 14u) == 0) {
            char clbuf[32];
            if (seen_cl || vlen == 0 || vlen >= sizeof(clbuf)) { req->bad_cl = true; }
            else {
                seen_cl = true;
                memcpy(clbuf, v, vlen); clbuf[vlen] = '\0';
                bool tl = false;
                if (!parse_strict_size(clbuf, &req->content_len, &tl)) {
                    if (tl) req->too_large = true;
                    else req->bad_cl = true;
                }
            }
        }
        if (!nl) break;
        cur = nl + 2;
    }

    if (req->too_large) { *err_status = 413; buf_free(&raw); return false; }
    if (req->has_te || req->bad_cl || req->dup_origin || req->dup_sec_fetch || req->dup_auth) {
        *err_status = 400;
        buf_free(&raw);
        return false;
    }

    size_t body_off = hdr_bytes + 4u;
    size_t have = raw.len > body_off ? (raw.len - body_off) : 0u;
    if (have > 0) {
        size_t take = have > req->content_len ? req->content_len : have;
        if (take > 0 && !buf_append(&req->body, raw.data + body_off, take)) {
            buf_free(&raw);
            buf_free(&req->body);
            return false;
        }
    }
    buf_free(&raw);

    uint64_t body_deadline = now_mono_ns() + DESKTOP_BODY_TIMEOUT_NS;
    while (req->body.len < req->content_len) {
        size_t need = req->content_len - req->body.len;
        if (need > sizeof(chunk)) need = sizeof(chunk);
        bool to = false;
        ssize_t n = poll_recv_deadline(srv, fd, chunk, need, body_deadline, &to);
        if (to) { *err_status = 408; buf_free(&req->body); return false; }
        if (n <= 0) { buf_free(&req->body); return false; }
        if (!buf_append(&req->body, chunk, (size_t)n)) { buf_free(&req->body); return false; }
    }
    return true;
}

static bool valid_loopback_host(const HttpReq *req, uint16_t port) {
    if (!req->has_host || req->dup_host) return false;
    char h1[64], h2[64];
    snprintf(h1, sizeof(h1), "127.0.0.1:%u", (unsigned)port);
    snprintf(h2, sizeof(h2), "localhost:%u", (unsigned)port);
    return strcmp(req->host, h1) == 0 || strcasecmp(req->host, h2) == 0;
}

static bool valid_loopback_origin(const HttpReq *req, uint16_t port) {
    if (req->dup_origin || req->dup_sec_fetch) return false;
    if (req->has_sec_fetch) {
        if (strcasecmp(req->sec_fetch_site, "same-origin") != 0 &&
            strcasecmp(req->sec_fetch_site, "none") != 0) {
            return false;
        }
    }
    if (!req->has_origin) return true;
    char o1[64], o2[64];
    snprintf(o1, sizeof(o1), "http://127.0.0.1:%u", (unsigned)port);
    snprintf(o2, sizeof(o2), "http://localhost:%u", (unsigned)port);
    return strcmp(req->origin, o1) == 0 || strcasecmp(req->origin, o2) == 0;
}

static bool valid_bearer_auth(const DesktopServer *srv, const HttpReq *req) {
    if (!req->has_auth || req->dup_auth) return false;
    if (strncasecmp(req->auth, "Bearer ", 7u) != 0) return false;
    const char *tok = req->auth + 7;
    if (strlen(tok) != 64u) return false;
    return const_time_eq(tok, srv->auth_token, 64u);
}

static void send_json_resp(int fd, int status, const char *reason, const char *body, size_t len) {
    Buf h;
    buf_init(&h);
    buf_append_f(&h,
                 "HTTP/1.1 %d %s\r\n"
                 "Content-Type: application/json; charset=utf-8\r\n"
                 "Content-Length: %zu\r\n"
                 "Cache-Control: no-store\r\n"
                 "X-Content-Type-Options: nosniff\r\n"
                 "X-Frame-Options: DENY\r\n"
                 "Referrer-Policy: no-referrer\r\n"
                 "Connection: close\r\n\r\n",
                 status, reason, len);
    (void)send_all_sock_safe(fd, h.data, h.len);
    if (body && len > 0) (void)send_all_sock_safe(fd, body, len);
    buf_free(&h);
}

static void send_err_json(int fd, int status, const char *reason, const char *msg) {
    Buf b;
    buf_init(&b);
    buf_append_str(&b, "{\"error\":");
    buf_append_json_str(&b, msg ? msg : reason, strlen(msg ? msg : reason));
    buf_append_ch(&b, '}');
    send_json_resp(fd, status, reason, b.data, b.len);
    buf_free(&b);
}

static void send_method_not_allowed(int fd, const char *allow) {
    Buf h;
    buf_init(&h);
    const char *b = "{\"error\":\"method not allowed\"}";
    buf_append_f(&h,
                 "HTTP/1.1 405 Method Not Allowed\r\n"
                 "Allow: %s\r\n"
                 "Content-Type: application/json\r\n"
                 "Content-Length: %zu\r\n"
                 "Cache-Control: no-store\r\n"
                 "Connection: close\r\n\r\n%s",
                 allow, strlen(b), b);
    (void)send_all_sock_safe(fd, h.data, h.len);
    buf_free(&h);
}

static void send_desktop_html(int fd) {
    Buf h;
    buf_init(&h);
    /* Compile-time SHA-256 script CSP: zero 'unsafe-inline' for scripts! */
    buf_append_f(&h,
                 "HTTP/1.1 200 OK\r\n"
                 "Content-Type: text/html; charset=utf-8\r\n"
                 "Content-Encoding: gzip\r\n"
                 "Content-Length: %zu\r\n"
                 "Cache-Control: no-store\r\n"
                 "Content-Security-Policy: default-src 'self'; script-src '%s'; style-src 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'\r\n"
                 "X-Frame-Options: DENY\r\n"
                 "X-Content-Type-Options: nosniff\r\n"
                 "Referrer-Policy: no-referrer\r\n"
                 "Connection: close\r\n\r\n",
                 ZAIQ_DESKTOP_HTML_GZ_LEN, ZAIQ_DESKTOP_SCRIPT_SHA256);
    (void)send_all_sock_safe(fd, h.data, h.len);
    (void)send_all_sock_safe(fd, (const char *)ZAIQ_DESKTOP_HTML_GZ, ZAIQ_DESKTOP_HTML_GZ_LEN);
    buf_free(&h);
}

/* ---- Safe Child envp Builder (Zero post-fork heap allocation!) & Image Persistence ---- */

static char **desk_build_envp(const char *steer_kv, const char *home_kv) {
    size_t cnt = 0;
    if (environ) {
        while (environ[cnt]) cnt++;
    }
    char **envp = (char **)calloc(cnt + 4u, sizeof(char *));
    if (!envp) return NULL;
    size_t out = 0;
    for (size_t i = 0; i < cnt; i++) {
        if (strncmp(environ[i], "NO_COLOR=", 9u) == 0) continue;
        if (strncmp(environ[i], "ZAIQ_STEER_FILE=", 16u) == 0) continue;
        if (home_kv && home_kv[0] && strncmp(environ[i], "ZAIQ_HOME=", 10u) == 0) continue;
        envp[out++] = environ[i];
    }
    envp[out++] = "NO_COLOR=1";
    if (steer_kv && steer_kv[0]) envp[out++] = (char *)steer_kv;
    if (home_kv && home_kv[0]) envp[out++] = (char *)home_kv;
    envp[out] = NULL;
    return envp;
}

static bool safe_cli_arg(const char *s) {
    if (!s || !s[0] || s[0] == '-') return false;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        if (*p < 0x20u || *p == 0x7fu) return false;
    }
    return true;
}

static int b64_dec_val(unsigned char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return 26 + (c - 'a');
    if (c >= '0' && c <= '9') return 52 + (c - '0');
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

/* Strictly O_NOFOLLOW-confined image persistence inside <store_dir>/images/ (0600, atomic renameat). */
static bool save_pasted_data_url(const char *store_dir, const char *data_url,
                                 char *path_out, size_t path_cap) {
    if (!store_dir || !data_url || strncmp(data_url, "data:image/", 11u) != 0) return false;
    const char *comma = strstr(data_url, ";base64,");
    if (!comma) return false;
    const char *b64 = comma + 8;
    size_t blen = strlen(b64);
    if (blen < 16u || blen > 2u * 1024u * 1024u) return false;

    unsigned char *raw = (unsigned char *)malloc((blen * 3u) / 4u + 4u);
    if (!raw) return false;
    size_t rlen = 0;
    uint32_t acc = 0;
    int bits = 0;
    for (size_t i = 0; i < blen; i++) {
        unsigned char c = (unsigned char)b64[i];
        if (c == '=' || c == '\r' || c == '\n' || c == ' ') continue;
        int v = b64_dec_val(c);
        if (v < 0) { free(raw); return false; }
        acc = (acc << 6) | (uint32_t)v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            raw[rlen++] = (unsigned char)((acc >> bits) & 0xFFu);
        }
    }
    char fmt[8], mime[32], ext[8], ierr[128];
    uint32_t w = 0, h = 0;
    if (!image_inspect_bytes(raw, rlen, fmt, sizeof(fmt), mime, sizeof(mime),
                             ext, sizeof(ext), &w, &h, ierr, sizeof(ierr))) {
        free(raw);
        return false;
    }

    int img_dfd = desk_open_store_subdir_nofollow(store_dir, "images", true, 0700);
    if (img_dfd < 0) { free(raw); return false; }

    char rnd[17], fname[64], tmpn[64];
    if (!random_hex_token(rnd, 6u)) { close(img_dfd); free(raw); return false; }
    snprintf(fname, sizeof(fname), "desk_%s.%s", rnd, ext);
    snprintf(tmpn, sizeof(tmpn), ".tmp_img_%s", rnd);

    int fd = openat(img_dfd, tmpn, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) { close(img_dfd); free(raw); return false; }
    bool ok = (fchmod(fd, 0600) == 0);
    size_t off = 0;
    while (ok && off < rlen) {
        ssize_t nw = write(fd, raw + off, rlen - off);
        if (nw < 0) { if (errno == EINTR) continue; ok = false; break; }
        off += (size_t)nw;
    }
    free(raw);
    if (ok && fsync(fd) == 0) {
        close(fd);
        if (renameat(img_dfd, tmpn, img_dfd, fname) != 0) {
            (void)unlinkat(img_dfd, tmpn, 0);
            ok = false;
        }
    } else {
        close(fd);
        (void)unlinkat(img_dfd, tmpn, 0);
        ok = false;
    }
    close(img_dfd);
    if (!ok) return false;

    char idir[4096];
    return path_join(idir, sizeof(idir), store_dir, "images") &&
           path_join(path_out, path_cap, idir, fname);
}

static const char *provider_pick_model(const ExtUserPrefs *p, const char *prov) {
    if (!prov || strcmp(prov, "agy") == 0) return p->agy_model[0] ? p->agy_model : "gemini-4-neon-medium";
    if (strcmp(prov, "openai") == 0)       return p->openai_model[0] ? p->openai_model : "gpt-5";
    if (strcmp(prov, "codex") == 0)        return p->codex_model[0] ? p->codex_model : "gpt-5.3-codex";
    if (strcmp(prov, "custom") == 0)       return p->custom_model[0] ? p->custom_model : "qwen2.5-coder:14b";
    return p->openrouter_model[0] ? p->openrouter_model : "deepseek/deepseek-v4.1-flash-1214";
}

static bool parse_strict_prefixed_id(const char *s, char want_prefix, uint64_t *id_out) {
    if (!s || !s[0] || !id_out) return false;
    const char *p = s;
    if (want_prefix && (p[0] == want_prefix || p[0] == (char)tolower((unsigned char)want_prefix))) {
        p++;
    } else if (!want_prefix && (p[0] == 'M' || p[0] == 'm' || p[0] == 'G' || p[0] == 'g')) {
        p++;
    }
    if (!isdigit((unsigned char)p[0])) return false;
    char *end = NULL;
    errno = 0;
    unsigned long long v = strtoull(p, &end, 10);
    if (errno != 0 || !end || *end != '\0' || v == 0) return false;
    *id_out = (uint64_t)v;
    return true;
}

/* ---- Background Chat Turn Runner (Zero post-fork malloc/setenv, O_NOFOLLOW steer, UTF-8 carry) ---- */

typedef struct {
    char cwd[4096];
    char store_dir[4096];
    char project_id[64];
    char active_proj_id[40];
    char active_chat[64];
} DeskWsSnap;

static void desk_ws_snap(DesktopServer *srv, DeskWsSnap *out) {
    memset(out, 0, sizeof(*out));
    pthread_mutex_lock(&srv->mu);
    snprintf(out->cwd, sizeof(out->cwd), "%s", srv->cwd);
    snprintf(out->store_dir, sizeof(out->store_dir), "%s", srv->store_dir);
    snprintf(out->project_id, sizeof(out->project_id), "%s", srv->project_id);
    snprintf(out->active_proj_id, sizeof(out->active_proj_id), "%s", srv->active_proj_id);
    snprintf(out->active_chat, sizeof(out->active_chat), "%s", srv->active_chat);
    pthread_mutex_unlock(&srv->mu);
}

static bool desk_is_existing_dir(const char *path) {
    if (!path || path[0] != '/') return false;
    struct stat st;
    return stat(path, &st) == 0 && S_ISDIR(st.st_mode);
}

static bool desk_is_home_or_root(const char *path, const char *home_dir) {
    if (!path || !path[0] || strcmp(path, "/") == 0) return true;
    if (home_dir && home_dir[0]) {
        char hrp[PATH_MAX];
        if (strcmp(path, home_dir) == 0) return true;
        if (realpath(home_dir, hrp) && strcmp(path, hrp) == 0) return true;
    }
    return false;
}

static void desk_resolve_rec_store(const SessionMetaRec *mrec, const char *fallback_store,
                                   char *out, size_t cap) {
    snprintf(out, cap, "%s", fallback_store ? fallback_store : "");
    if (!mrec) return;
    if (mrec->store_dir[0] == '/') {
        snprintf(out, cap, "%s", mrec->store_dir);
    } else if (mrec->store_dir[0] && mrec->cwd[0] == '/') {
        (void)path_join(out, cap, mrec->cwd, mrec->store_dir);
    }
}

static void desk_resolve_chat_store(const char *home_dir, const char *fallback_store,
                                    const char *chat_id, char *out, size_t cap) {
    snprintf(out, cap, "%s", fallback_store ? fallback_store : "");
    if (!home_dir || !chat_id || !chat_id[0] || strcmp(chat_id, "default") == 0) return;
    if (!session_valid_id(chat_id)) return;
    SessionMetaRec mrec;
    if (session_reg_get(home_dir, chat_id, &mrec)) {
        desk_resolve_rec_store(&mrec, fallback_store, out, cap);
    }
}

static bool desk_proj_in_store(const ProjStore *ps, const char *pid) {
    if (!ps || !pid || !pid[0]) return false;
    for (size_t i = 0; i < ps->n; i++) {
        if (strcmp(ps->items[i].id, pid) == 0) return true;
    }
    return false;
}

static bool desk_str_contains_ci(const char *hay, const char *ndl) {
    if (!ndl || !ndl[0]) return true;
    if (!hay || !hay[0]) return false;
    size_t nlen = strlen(ndl);
    for (const char *p = hay; *p; p++) {
        size_t j = 0;
        while (j < nlen && p[j] &&
               tolower((unsigned char)p[j]) == tolower((unsigned char)ndl[j])) j++;
        if (j == nlen) return true;
    }
    return false;
}

static bool desk_proj_has_cwd(const ProjRec *pr, const char *cwd) {
    if (!pr || !cwd || !cwd[0]) return false;
    for (size_t f = 0; f < pr->n_folders; f++) {
        if (strcmp(pr->folders[f].path, cwd) == 0) return true;
    }
    return false;
}

static bool desk_proj_id_exists(const char *home_dir, const char *pid) {
    if (!proj_valid_id(pid)) return false;
    ProjStore *ps = (ProjStore *)calloc(1u, sizeof(ProjStore));
    if (!ps) return false;
    bool found = false;
    if (projects_load(home_dir, ps)) {
        for (size_t i = 0; i < ps->n; i++) {
            if (strcmp(ps->items[i].id, pid) == 0) { found = true; break; }
        }
    }
    free(ps);
    return found;
}

static void desk_emit_proj_json(Buf *b, const ProjRec *r, const char *active_proj_id,
                                const char *active_cwd, uint32_t chat_count) {
    bool is_act = (active_proj_id && active_proj_id[0] && strcmp(r->id, active_proj_id) == 0);
    buf_append_str(b, "{\"id\":");
    buf_append_json_str(b, r->id, strlen(r->id));
    buf_append_str(b, ",\"name\":");
    buf_append_json_str(b, r->name, strlen(r->name));
    buf_append_str(b, ",\"color\":");
    buf_append_json_str(b, r->color, strlen(r->color));
    buf_append_str(b, ",\"source\":");
    buf_append_json_str(b, r->source, strlen(r->source));
    buf_append_f(b, ",\"pinned\":%s,\"active\":%s,\"active_folder\":%zu,\"updated_at\":%llu,\"chat_count\":%u,\"folders\":[",
                 r->pinned ? "true" : "false", is_act ? "true" : "false",
                 r->active_folder, (unsigned long long)r->updated_at, chat_count);
    for (size_t f = 0; f < r->n_folders; f++) {
        if (f > 0) buf_append_ch(b, ',');
        bool exists = desk_is_existing_dir(r->folders[f].path);
        char gb[128] = {0};
        if (exists) ui_detect_git_branch(r->folders[f].path, gb, sizeof(gb));
        bool fact = is_act && active_cwd && strcmp(r->folders[f].path, active_cwd) == 0;
        buf_append_str(b, "{\"path\":");
        buf_append_json_str(b, r->folders[f].path, strlen(r->folders[f].path));
        buf_append_str(b, ",\"label\":");
        buf_append_json_str(b, r->folders[f].label, strlen(r->folders[f].label));
        buf_append_str(b, ",\"git_branch\":");
        buf_append_json_str(b, gb, strlen(gb));
        buf_append_f(b, ",\"exists\":%s,\"active\":%s}",
                     exists ? "true" : "false", fact ? "true" : "false");
    }
    buf_append_str(b, "]}");
}

#ifndef __APPLE__
/* Walk relative path components under base_fd strictly with O_NOFOLLOW + owner check (zero symlink traversal). */
static int desk_open_rel_chain_nofollow(int base_fd, const char *rel, bool create, mode_t mode) {
    if (base_fd < 0 || !rel || !rel[0] || rel[0] == '/') return -1;
    int cur = fcntl(base_fd, F_DUPFD_CLOEXEC, 0);
    if (cur < 0) return -1;
    const char *p = rel;
    while (*p) {
        while (*p == '/') p++;
        if (!*p) break;
        const char *e = p;
        while (*e && *e != '/') e++;
        size_t slen = (size_t)(e - p);
        if (slen == 0 || slen >= NAME_MAX) { close(cur); return -1; }
        char seg[NAME_MAX + 1];
        memcpy(seg, p, slen);
        seg[slen] = '\0';
        if (strcmp(seg, ".") == 0 || strcmp(seg, "..") == 0) { close(cur); return -1; }
        int next = openat(cur, seg, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (next < 0 && errno == ENOENT && create) {
            if (mkdirat(cur, seg, mode) != 0 && errno != EEXIST) { close(cur); return -1; }
            next = openat(cur, seg, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        }
        close(cur);
        if (next < 0) return -1;
        struct stat st;
        if (fstat(next, &st) != 0 || !S_ISDIR(st.st_mode) || st.st_uid != geteuid()) {
            close(next);
            return -1;
        }
        cur = next;
        p = e;
    }
    return cur;
}
#endif

/* Dirfd-anchored atomic file write with O_NOFOLLOW + symlink leaf refusal + owner check + fsync. */
static bool desk_atomic_write_dirfd(int dfd, const char *filename, const void *data, size_t len, mode_t mode) {
    if (dfd < 0 || !filename || !filename[0] || strchr(filename, '/') != NULL) return false;
    struct stat st;
    if (fstatat(dfd, filename, &st, AT_SYMLINK_NOFOLLOW) == 0) {
        if (!S_ISREG(st.st_mode) || st.st_uid != geteuid()) return false;
    } else if (errno != ENOENT) {
        return false;
    }

    static _Atomic uint64_t s_tmp_seq = 0;
    char tmp[128];
    int tfd = -1;
    for (int attempt = 0; attempt < 16 && tfd < 0; attempt++) {
        uint64_t seq = atomic_fetch_add(&s_tmp_seq, 1u) + 1u;
        snprintf(tmp, sizeof(tmp), ".zaiq_tmp_%ld_%llu", (long)getpid(), (unsigned long long)seq);
        tfd = openat(dfd, tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode);
        if (tfd < 0 && errno != EEXIST) return false;
    }
    if (tfd < 0) return false;

    bool ok = (fchmod(tfd, mode) == 0) &&
              (len == 0 || write_all_fd(tfd, data, len)) &&
              (fsync(tfd) == 0);
    if (close(tfd) != 0) ok = false;

    if (ok) {
        /* Re-verify destination right before renameat so a concurrent symlink replacement fails closed. */
        if (fstatat(dfd, filename, &st, AT_SYMLINK_NOFOLLOW) == 0) {
            if (!S_ISREG(st.st_mode) || st.st_uid != geteuid()) ok = false;
        } else if (errno != ENOENT) {
            ok = false;
        }
    }
    if (ok && renameat(dfd, tmp, dfd, filename) != 0) ok = false;
    if (!ok) {
        (void)unlinkat(dfd, tmp, 0);
        return false;
    }
    (void)fsync(dfd);
    return true;
}

static size_t desk_ws_load_recent_dirfd(int zfd, char out[][4096], size_t max_out) {
    if (zfd < 0 || !out || max_out == 0) return 0;
    int fd = openat(zfd, "workspaces.json", O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return 0;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != geteuid() ||
        st.st_size <= 0 || st.st_size > 131072) {
        close(fd);
        return 0;
    }
    char *raw = (char *)malloc((size_t)st.st_size + 1u);
    if (!raw) { close(fd); return 0; }
    ssize_t got = pread_all_fd(fd, raw, (size_t)st.st_size, 0);
    close(fd);
    if (got <= 0) { free(raw); return 0; }
    raw[got] = '\0';

    size_t n = 0;
    Arena a;
    arena_init(&a, 16384u);
    const JsonVal *root = json_parse(raw, (size_t)got, &a, NULL);
    const JsonVal *arr = (root && root->type == JSON_OBJ) ? json_get(root, "recent") : NULL;
    size_t alen = json_arr_len(arr);
    for (size_t i = 0; i < alen && n < max_out; i++) {
        const JsonVal *it = json_arr_get(arr, i);
        if (!it || it->type != JSON_STR || !it->u.str.ptr || it->u.str.ptr[0] != '/') continue;
        char rp[PATH_MAX];
        if (!realpath(it->u.str.ptr, rp) || !desk_is_existing_dir(rp)) continue;
        bool dup = false;
        for (size_t j = 0; j < n; j++) {
            if (strcmp(out[j], rp) == 0) { dup = true; break; }
        }
        if (!dup) snprintf(out[n++], 4096u, "%s", rp);
    }
    arena_free(&a);
    free(raw);
    return n;
}

static size_t desk_ws_load_recent(const char *home_dir, char out[][4096], size_t max_out) {
    if (!home_dir || !home_dir[0] || !out || max_out == 0) return 0;
    char zdir[4096];
    if (!path_join(zdir, sizeof(zdir), home_dir, ".zaiq")) return 0;
    int zfd = desk_open_leaf_dir_nofollow(zdir, false, 0700);
    if (zfd < 0) return 0;
    struct stat zst;
    if (fstat(zfd, &zst) != 0 || !S_ISDIR(zst.st_mode) || zst.st_uid != geteuid()) {
        close(zfd);
        return 0;
    }
    if (flock(zfd, LOCK_SH) != 0) { close(zfd); return 0; }
    size_t n = desk_ws_load_recent_dirfd(zfd, out, max_out);
    (void)flock(zfd, LOCK_UN);
    close(zfd);
    return n;
}

static void desk_ws_record_recent(const char *home_dir, const char *cwd_abs) {
    if (!home_dir || !home_dir[0] || !cwd_abs || cwd_abs[0] != '/') return;
    char rp[PATH_MAX];
    if (!realpath(cwd_abs, rp) || !desk_is_existing_dir(rp)) return;
    char zdir[4096];
    if (!path_join(zdir, sizeof(zdir), home_dir, ".zaiq")) return;
    int zfd = desk_open_leaf_dir_nofollow(zdir, true, 0700);
    if (zfd < 0) return;
    struct stat zst;
    if (fstat(zfd, &zst) != 0 || !S_ISDIR(zst.st_mode) || zst.st_uid != geteuid()) {
        close(zfd);
        return;
    }
    if (flock(zfd, LOCK_EX) != 0) { close(zfd); return; }

    char (*list)[4096] = calloc(16u, sizeof(*list));
    char (*prev)[4096] = calloc(16u, sizeof(*prev));
    if (list && prev) {
        size_t n = 0;
        snprintf(list[n++], sizeof(list[0]), "%s", rp);
        size_t pn = desk_ws_load_recent_dirfd(zfd, prev, 16u);
        for (size_t i = 0; i < pn && n < 16u; i++) {
            if (strcmp(prev[i], rp) == 0) continue;
            memcpy(list[n++], prev[i], sizeof(list[0]));
        }
        Buf b; buf_init(&b);
        buf_append_str(&b, "{\"recent\":[");
        for (size_t i = 0; i < n; i++) {
            if (i > 0) buf_append_ch(&b, ',');
            buf_append_json_str(&b, list[i], strlen(list[i]));
        }
        buf_append_str(&b, "]}\n");
        (void)desk_atomic_write_dirfd(zfd, "workspaces.json", b.data, b.len, 0600);
        buf_free(&b);
    }
    free(prev);
    free(list);
    (void)flock(zfd, LOCK_UN);
    close(zfd);
}

static int desk_pick_folder_native(const char *initial_cwd, volatile sig_atomic_t *stop_sig,
                                   char *out_path, size_t out_cap) {
    /* Returns: 1=picked, 0=cancelled, -1=unsupported/no dialog binary */
    if (!out_path || out_cap < 2u) return -1;
    out_path[0] = '\0';

    char exe[4096] = {0};
    char *argv[8];
    int ac = 0;
#ifdef __APPLE__
    if (!core_resolve_exec("/usr/bin/osascript", exe, sizeof(exe)) &&
        !core_resolve_exec("osascript", exe, sizeof(exe))) {
        return -1;
    }
    argv[ac++] = exe;
    argv[ac++] = "-e";
    argv[ac++] = "tell current application to activate";
    argv[ac++] = "-e";
    argv[ac++] = "POSIX path of (choose folder with prompt \"Open ZaiQ Workspace\")";
    argv[ac] = NULL;
#else
    if (core_resolve_exec("zenity", exe, sizeof(exe))) {
        argv[ac++] = exe;
        argv[ac++] = "--file-selection";
        argv[ac++] = "--directory";
        argv[ac++] = "--title=Open ZaiQ Workspace";
        argv[ac] = NULL;
    } else if (core_resolve_exec("kdialog", exe, sizeof(exe))) {
        argv[ac++] = exe;
        argv[ac++] = "--getexistingdirectory";
        argv[ac++] = (initial_cwd && initial_cwd[0] == '/') ? (char *)initial_cwd : "/";
        argv[ac++] = "--title";
        argv[ac++] = "Open ZaiQ Workspace";
        argv[ac] = NULL;
    } else {
        return -1;
    }
#endif
    (void)initial_cwd;

    int out_p[2] = { -1, -1 };
    if (!pipe_cloexec(out_p, true)) return -1;

    pid_t pid = fork();
    if (pid < 0) { close(out_p[0]); close(out_p[1]); return -1; }
    if (pid == 0) {
        (void)setpgid(0, 0);
        int dn = open("/dev/null", O_RDWR);
        if (dn >= 0) {
            if (dn != STDIN_FILENO) (void)dup2(dn, STDIN_FILENO);
            if (dn != STDERR_FILENO) (void)dup2(dn, STDERR_FILENO);
            if (dn > 2) close(dn);
        }
        if (out_p[1] != STDOUT_FILENO) (void)dup2(out_p[1], STDOUT_FILENO);
        (void)fcntl(STDOUT_FILENO, F_SETFD, 0);
        long max_fd = sysconf(_SC_OPEN_MAX);
        if (max_fd < 0 || max_fd > 4096) max_fd = 4096;
        for (int fd = 3; fd < (int)max_fd; fd++) close(fd);
        execv(exe, argv);
        _exit(127);
    }
    (void)setpgid(pid, pid);
    close(out_p[1]);

    Buf raw; buf_init(&raw);
    uint64_t deadline = now_mono_ns() + 120ULL * 1000000000ULL;
    bool eof = false;
    while (!eof) {
        if (cancel_flag_is_set(stop_sig) || now_mono_ns() > deadline) {
            kill_pgid_safe(pid);
            break;
        }
        struct pollfd pfd = { .fd = out_p[0], .events = POLLIN };
        int pr = poll(&pfd, 1, 150);
        if (pr <= 0) continue;
        char tmp[1024];
        ssize_t r = read(out_p[0], tmp, sizeof(tmp));
        if (r > 0) {
            if (raw.len + (size_t)r < 8192u) (void)buf_append(&raw, tmp, (size_t)r);
        } else if (r == 0 || (r < 0 && errno != EAGAIN && errno != EINTR)) {
            eof = true;
        }
    }
    close(out_p[0]);
    int st = 0;
    bool reaped = false;
    uint64_t reap_deadline = now_mono_ns() + 3000000000ULL;
    while (!reaped) {
        pid_t wr = waitpid(pid, &st, WNOHANG);
        if (wr == pid || (wr < 0 && errno != EINTR)) {
            reaped = true;
            break;
        }
        if (cancel_flag_is_set(stop_sig) || now_mono_ns() > reap_deadline) {
            kill_pgid_safe(pid);
            while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
            reaped = true;
            break;
        }
        struct pollfd dummy = { .fd = -1, .events = 0 };
        (void)poll(&dummy, 0, 25);
    }

    if (!WIFEXITED(st) || WEXITSTATUS(st) != 0 || raw.len == 0) {
        buf_free(&raw);
        return 0;
    }
    while (raw.len > 0 && (raw.data[raw.len - 1u] == '\n' || raw.data[raw.len - 1u] == '\r')) {
        raw.data[--raw.len] = '\0';
    }
    while (raw.len > 1u && raw.data[raw.len - 1u] == '/') {
        raw.data[--raw.len] = '\0';
    }
    char rp[PATH_MAX];
    int res = 0;
    if (raw.len > 0 && raw.data[0] == '/' && realpath(raw.data, rp) && desk_is_existing_dir(rp)) {
        snprintf(out_path, out_cap, "%s", rp);
        res = 1;
    }
    buf_free(&raw);
    return res;
}

typedef struct {
    DesktopServer *srv;
    char           chat_id[64];
    char           cwd[4096];
    char           store_dir[4096];
    bool           keep_reg_cwd;
    char           prompt[16384];
    char           image_path[4096];
} ChatRunArgs;

static void unlink_desk_temp_image(const char *store_dir, const char *img_path) {
    if (!store_dir || !img_path || !img_path[0]) return;
    const char *bn = strrchr(img_path, '/');
    if (!bn || strncmp(bn + 1, "desk_", 5u) != 0) return;
    int idfd = desk_open_store_subdir_nofollow(store_dir, "images", false, 0700);
    if (idfd >= 0) {
        (void)unlinkat(idfd, bn + 1, 0);
        close(idfd);
    }
}

static void *chat_worker_thread(void *arg) {
    ChatRunArgs *ca = (ChatRunArgs *)arg;
    DesktopServer *srv = ca->srv;

    char prov[32], mod[256], eff[24];
    pthread_mutex_lock(&srv->mu);
    snprintf(prov, sizeof(prov), "%s", srv->provider);
    snprintf(mod, sizeof(mod), "%s", srv->model);
    snprintf(eff, sizeof(eff), "%s", srv->effort);
    if (!srv->read_only) {
        snprintf(srv->steer_chat_id, sizeof(srv->steer_chat_id), "%s", ca->chat_id);
        snprintf(srv->steer_store_dir, sizeof(srv->steer_store_dir), "%s", ca->store_dir);
    } else {
        srv->steer_chat_id[0] = '\0';
        srv->steer_store_dir[0] = '\0';
    }
    pthread_mutex_unlock(&srv->mu);

    char steer_kv[4200] = {0};
    char home_kv[4200]  = {0};
    char sfname[80];
    snprintf(sfname, sizeof(sfname), ".steer_%s", ca->chat_id);

    if (!srv->read_only) {
        int sdfd = desk_open_store_subdir_nofollow(ca->store_dir, "sessions", true, 0700);
        if (sdfd >= 0) {
            (void)unlinkat(sdfd, sfname, 0);
            close(sdfd);
            char sdir[4096], sfull[4096];
            if (path_join(sdir, sizeof(sdir), ca->store_dir, "sessions") &&
                path_join(sfull, sizeof(sfull), sdir, sfname)) {
                snprintf(steer_kv, sizeof(steer_kv), "ZAIQ_STEER_FILE=%s", sfull);
            }
        }
    }
    if (srv->home_dir[0]) snprintf(home_kv, sizeof(home_kv), "ZAIQ_HOME=%s", srv->home_dir);

    char **child_envp = desk_build_envp(steer_kv[0] ? steer_kv : NULL, home_kv[0] ? home_kv : NULL);
    if (!child_envp) {
        sse_broadcast_text(srv, "error", "oom building child envp");
        goto cleanup;
    }

    int out_p[2] = { -1, -1 }, err_p[2] = { -1, -1 };
    if (!pipe_cloexec(out_p, true) || !pipe_cloexec(err_p, true)) {
        if (out_p[0] >= 0) { close(out_p[0]); close(out_p[1]); }
        if (err_p[0] >= 0) { close(err_p[0]); close(err_p[1]); }
        free(child_envp);
        sse_broadcast_text(srv, "error", "failed creating pipes for chat worker");
        goto cleanup;
    }

    char *argv[28];
    int ac = 0;
    argv[ac++] = srv->self_exe;
    argv[ac++] = "chat";
    argv[ac++] = "--dir";      argv[ac++] = ca->store_dir;
    argv[ac++] = "--session";  argv[ac++] = ca->chat_id;
    if (safe_cli_arg(prov)) { argv[ac++] = "--provider"; argv[ac++] = prov; }
    if (safe_cli_arg(mod))  { argv[ac++] = "--model";    argv[ac++] = mod; }
    if (safe_cli_arg(eff))  { argv[ac++] = "--effort";   argv[ac++] = eff; }
    if (ca->image_path[0])  { argv[ac++] = "--image";    argv[ac++] = ca->image_path; }
    if (srv->read_only)     { argv[ac++] = "--ro"; }
    argv[ac++] = "--resume";
    argv[ac++] = "-p";
    argv[ac++] = ca->prompt;
    argv[ac] = NULL;

    pid_t pid = fork();
    if (pid < 0) {
        free(child_envp);
        close(out_p[0]); close(out_p[1]);
        close(err_p[0]); close(err_p[1]);
        sse_broadcast_text(srv, "error", "fork failed");
        goto cleanup;
    }
    if (pid == 0) {
        (void)setpgid(0, 0);
        if (ca->cwd[0] && chdir(ca->cwd) != 0) _exit(126);
        int dn = open("/dev/null", O_RDONLY);
        if (dn >= 0) { if (dn != STDIN_FILENO) (void)dup2(dn, STDIN_FILENO); if (dn > 2) close(dn); }
        if (out_p[1] != STDOUT_FILENO) (void)dup2(out_p[1], STDOUT_FILENO);
        if (err_p[1] != STDERR_FILENO) (void)dup2(err_p[1], STDERR_FILENO);
        (void)fcntl(STDIN_FILENO, F_SETFD, 0);
        (void)fcntl(STDOUT_FILENO, F_SETFD, 0);
        (void)fcntl(STDERR_FILENO, F_SETFD, 0);
        long max_fd = sysconf(_SC_OPEN_MAX);
        if (max_fd < 0 || max_fd > 4096) max_fd = 4096;
        for (int fd = 3; fd < (int)max_fd; fd++) close(fd);
        execve(srv->self_exe, argv, child_envp);
        _exit(127);
    }

    (void)setpgid(pid, pid);
    free(child_envp);
    pthread_mutex_lock(&srv->proc_mu);
    srv->child_pgid = pid;
    pthread_mutex_unlock(&srv->proc_mu);

    close(out_p[1]);
    close(err_p[1]);

    bool o_open = true, e_open = true;
    Buf ebuf, obuf;
    buf_init(&ebuf);
    buf_init(&obuf);
    char tmp[4096];
    while (o_open || e_open) {
        if (atomic_load(&srv->stop) || atomic_load(&srv->run_cancel)) {
            kill_pgid_safe(pid);
            break;
        }
        struct pollfd pfds[3];
        int nf = 0;
        if (o_open) pfds[nf++] = (struct pollfd){ .fd = out_p[0], .events = POLLIN };
        if (e_open) pfds[nf++] = (struct pollfd){ .fd = err_p[0], .events = POLLIN };
        pfds[nf++] = (struct pollfd){ .fd = srv->wake_pipe[0], .events = POLLIN };
        int pr = poll(pfds, (nfds_t)nf, 150);
        if (pr <= 0) continue;
        int idx = 0;
        if (o_open) {
            if (pfds[idx].revents & (POLLIN | POLLHUP | POLLERR)) {
                ssize_t r = read(out_p[0], tmp, sizeof(tmp));
                if (r > 0) {
                    buf_append(&obuf, tmp, (size_t)r);
                    /* Carry incomplete trailing UTF-8 multibyte sequence across chunks! */
                    size_t emit = obuf.len;
                    size_t back = 0;
                    while (emit > 0 && back < 4u && (((unsigned char)obuf.data[emit - 1u] & 0xC0u) == 0x80u)) {
                        emit--; back++;
                    }
                    if (emit > 0 && ((unsigned char)obuf.data[emit - 1u] >= 0xC0u)) {
                        unsigned char lead = (unsigned char)obuf.data[emit - 1u];
                        size_t need = (lead >= 0xF0u) ? 4u : (lead >= 0xE0u ? 3u : 2u);
                        if (back + 1u < need) emit--;
                        else emit = obuf.len;
                    } else {
                        emit = obuf.len;
                    }
                    if (emit > 0) {
                        char saved = obuf.data[emit];
                        obuf.data[emit] = '\0';
                        sse_broadcast_text(srv, "delta", obuf.data);
                        obuf.data[emit] = saved;
                        size_t rem = obuf.len - emit;
                        if (rem > 0) memmove(obuf.data, obuf.data + emit, rem);
                        obuf.len = rem;
                        obuf.data[rem] = '\0';
                    }
                } else if (r == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
                    if (obuf.len > 0) { sse_broadcast_text(srv, "delta", obuf.data); buf_clear(&obuf); }
                    close(out_p[0]);
                    o_open = false;
                }
            }
            idx++;
        }
        if (e_open) {
            if (pfds[idx].revents & (POLLIN | POLLHUP | POLLERR)) {
                ssize_t r = read(err_p[0], tmp, sizeof(tmp));
                if (r > 0) {
                    /* Cap ebuf at 64 KiB to prevent unbounded RAM growth on newline-free stderr. */
                    if (ebuf.len + (size_t)r > 65536u) buf_clear(&ebuf);
                    buf_append(&ebuf, tmp, (size_t)r);
                    char *nl;
                    while (ebuf.data && (nl = (char *)memchr(ebuf.data, '\n', ebuf.len)) != NULL) {
                        size_t ll = (size_t)(nl - ebuf.data);
                        char line[512];
                        web_sanitize_line(ebuf.data, ll, line, sizeof(line));
                        if (line[0]) sse_broadcast_text(srv, "log", line);
                        size_t rem = ebuf.len - ll - 1u;
                        memmove(ebuf.data, nl + 1, rem);
                        ebuf.len = rem;
                        ebuf.data[rem] = '\0';
                    }
                } else if (r == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
                    close(err_p[0]);
                    e_open = false;
                }
            }
        }
    }
    if (o_open) close(out_p[0]);
    if (e_open) close(err_p[0]);
    buf_free(&ebuf);
    buf_free(&obuf);

    /* S38-R2-B3(b): Wait until child exits WITHOUT reaping (WNOWAIT), kill any stray descendants
     * in PGID while pid is still a zombie (OS cannot recycle PGID!), clear child_pgid under proc_mu,
     * and ONLY THEN reap pid via waitpid()! Zero PID-recycling window. */
    if (atomic_load(&srv->stop) || atomic_load(&srv->run_cancel)) {
        pthread_mutex_lock(&srv->proc_mu);
        kill_pgid_safe(srv->child_pgid);
        pthread_mutex_unlock(&srv->proc_mu);
    }
    siginfo_t si;
    memset(&si, 0, sizeof(si));
    while (waitid(P_PID, (id_t)pid, &si, WEXITED | WNOWAIT) < 0 && errno == EINTR) {}

    pthread_mutex_lock(&srv->proc_mu);
    kill_pgid_safe(srv->child_pgid);
    srv->child_pgid = 0;
    pthread_mutex_unlock(&srv->proc_mu);

    int status = 0;
    pid_t wr;
    do { wr = waitpid(pid, &status, 0); } while (wr < 0 && errno == EINTR);

    pthread_mutex_lock(&srv->mu);
    srv->steer_chat_id[0] = '\0';
    srv->steer_store_dir[0] = '\0';
    pthread_mutex_unlock(&srv->mu);

    /* A6: Clean up temporary desk_* image copy after child finishes ingesting it. */
    unlink_desk_temp_image(ca->store_dir, ca->image_path);

    if (!srv->read_only) {
        int sdfd = desk_open_store_subdir_nofollow(ca->store_dir, "sessions", false, 0700);
        if (sdfd >= 0) {
            (void)unlinkat(sdfd, sfname, 0);
            close(sdfd);
        }
        char title_hint[80];
        web_sanitize_line(ca->prompt, strlen(ca->prompt), title_hint, sizeof(title_hint));
        SessionMetaRec existing;
        const char *t_upd = NULL;
        if (session_reg_get(srv->home_dir, ca->chat_id, &existing) &&
            strcmp(existing.title, "New Chat") == 0 && title_hint[0]) {
            t_upd = title_hint;
        }
        (void)session_reg_touch(srv->home_dir, ca->chat_id,
                                ca->keep_reg_cwd ? NULL : ca->cwd,
                                ca->store_dir, t_upd, prov, mod, 2u);
    }

    if (atomic_load(&srv->run_cancel)) sse_broadcast_text(srv, "done", "cancelled");
    else if (WIFEXITED(status) && WEXITSTATUS(status) == 0) sse_broadcast_text(srv, "done", "ok");
    else sse_broadcast_text(srv, "error", "agent exited with non-zero status");

cleanup:
    unlink_desk_temp_image(ca->store_dir, ca->image_path);
    pthread_mutex_lock(&srv->mu);
    srv->running = false;
    srv->steer_chat_id[0] = '\0';
    srv->steer_store_dir[0] = '\0';
    pthread_mutex_unlock(&srv->mu);
    free(ca);
    return NULL;
}

/* ---- API Handlers ---- */

static void desk_compute_telemetry(const char *home_dir, const DeskWsSnap *ws, const char *chat_id,
                                   const char *safe_odd_path,
                                   uint32_t *mem_cnt_out, uint32_t *blob_cnt_out,
                                   size_t *wm_tok_out, size_t *ctx_tok_out,
                                   uint64_t *in_tok_out, uint64_t *out_tok_out) {
    *mem_cnt_out = 0;
    *blob_cnt_out = 0;
    *wm_tok_out = 0;
    *ctx_tok_out = 0;
    *in_tok_out = 0;
    *out_tok_out = 0;

    TokenCalib calib;
    calib_init(&calib);
    TurnList tl;
    turns_init(&tl);
    char objective[512] = {0};
    uint64_t in_tok = 0, out_tok = 0;

    bool is_legacy = (!chat_id || !chat_id[0] || strcmp(chat_id, "default") == 0);
    if (is_legacy || session_valid_id(chat_id)) {
        char chat_sdir[4096];
        desk_resolve_chat_store(home_dir, ws->store_dir, chat_id, chat_sdir, sizeof(chat_sdir));
        int dfd = desk_open_leaf_dir_nofollow(chat_sdir, false, 0755);
        if (dfd >= 0) {
            int sfd_file = -1;
            if (is_legacy) {
                sfd_file = openat(dfd, "session.jsonl", O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
            } else {
                int dirfd = openat(dfd, "sessions", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
                if (dirfd >= 0) {
                    char fn[80];
                    snprintf(fn, sizeof(fn), "%s.jsonl", chat_id);
                    sfd_file = openat(dirfd, fn, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
                    close(dirfd);
                }
            }
            close(dfd);
            if (sfd_file >= 0) {
                struct stat st_sess;
                if (fstat(sfd_file, &st_sess) == 0 && S_ISREG(st_sess.st_mode)) {
                    Session sess;
                    memset(&sess, 0, sizeof(sess));
                    sess.fd = sfd_file;
                    sess.size = (uint64_t)st_sess.st_size;
                    (void)session_load(&sess, &tl, objective, sizeof(objective),
                                       NULL, 0, &calib,
                                       &in_tok, &out_tok, NULL);
                }
                close(sfd_file);
            }
        }
    }

    Store st;
    size_t wm_tok = 0;
    if (store_open_ro(&st, ws->store_dir)) {
        if (store_read_lock(&st)) {
            *mem_cnt_out = store_mem_count(&st);
            *blob_cnt_out = store_blob_count(&st);
            CompactCfg ccfg;
            compact_cfg_init(&ccfg);
            if (safe_odd_path && safe_odd_path[0]) ccfg.odd_path = safe_odd_path;
            Buf wm;
            buf_init(&wm);
            if (compact_build_workmem(&st, &ccfg, &calib, &tl, objective, &wm)) {
                wm_tok = calib_est_tokens(&calib, wm.len);
                if (wm_tok > HARN_MAX_WORKMEM_CEIL) wm_tok = HARN_MAX_WORKMEM_CEIL;
            }
            buf_free(&wm);
            store_read_unlock(&st);
        }
        store_close(&st);
    }

    size_t turns_bytes = 0;
    for (size_t i = 0; i < tl.len; i++) {
        if (tl.items[i].content) turns_bytes += strlen(tl.items[i].content);
        if (tl.items[i].tool_calls_json) turns_bytes += strlen(tl.items[i].tool_calls_json);
        turns_bytes += 24u;
    }
    size_t ctx_tok = wm_tok + calib_est_tokens(&calib, turns_bytes);
    if (ctx_tok > HARN_MAX_CONTEXT_CEIL) ctx_tok = HARN_MAX_CONTEXT_CEIL;

    *wm_tok_out = wm_tok;
    *ctx_tok_out = ctx_tok;
    *in_tok_out = in_tok;
    *out_tok_out = out_tok;
    turns_free(&tl);
}

static void handle_api_state(DesktopServer *srv, const DeskWsSnap *ws, int fd) {
    OddEngine odd;
    (void)odd_load_in_repo(&odd, ws->store_dir, ws->cwd);

    char prov[32], mod[256], eff[24], achat[64];
    bool running;
    pthread_mutex_lock(&srv->mu);
    snprintf(prov, sizeof(prov), "%s", srv->provider);
    snprintf(mod, sizeof(mod), "%s", srv->model);
    snprintf(eff, sizeof(eff), "%s", srv->effort);
    snprintf(achat, sizeof(achat), "%s", srv->active_chat);
    running = srv->running;
    pthread_mutex_unlock(&srv->mu);

    const char *base = strrchr(ws->cwd, '/');
    const char *cwd_short = (base && base[1]) ? (base + 1) : ws->cwd;
    char git_branch[128] = {0};
    ui_detect_git_branch(ws->cwd, git_branch, sizeof(git_branch));

    uint32_t mem_cnt = 0, blob_cnt = 0;
    size_t wm_tok = 0, ctx_tok = 0;
    uint64_t in_tok = 0, out_tok = 0;
    desk_compute_telemetry(srv->home_dir, ws, achat, odd.doc_path[0] ? odd.doc_path : NULL,
                           &mem_cnt, &blob_cnt,
                           &wm_tok, &ctx_tok, &in_tok, &out_tok);

    char ap_name[80] = {0}, ap_color[16] = "sky";
    size_t ap_folder_idx = 0, proj_count = 0;
    ProjStore *pstore = (ProjStore *)calloc(1u, sizeof(ProjStore));
    if (pstore && projects_load(srv->home_dir, pstore)) {
        proj_count = pstore->n;
        for (size_t pi = 0; pi < pstore->n; pi++) {
            if (ws->active_proj_id[0] && strcmp(pstore->items[pi].id, ws->active_proj_id) == 0) {
                snprintf(ap_name, sizeof(ap_name), "%s", pstore->items[pi].name);
                snprintf(ap_color, sizeof(ap_color), "%s", pstore->items[pi].color);
                ap_folder_idx = pstore->items[pi].active_folder;
                break;
            }
        }
    }
    free(pstore);

    Buf b; buf_init(&b);
    buf_append_str(&b, "{\"version\":");
    buf_append_json_str(&b, ZAIQ_VERSION, strlen(ZAIQ_VERSION));
    buf_append_str(&b, ",\"cwd\":");
    buf_append_json_str(&b, ws->cwd, strlen(ws->cwd));
    buf_append_str(&b, ",\"cwd_short\":");
    buf_append_json_str(&b, cwd_short, strlen(cwd_short));
    buf_append_str(&b, ",\"git_branch\":");
    buf_append_json_str(&b, git_branch, strlen(git_branch));
    buf_append_str(&b, ",\"project\":");
    buf_append_json_str(&b, ws->project_id, strlen(ws->project_id));
    buf_append_str(&b, ",\"active_project_id\":");
    buf_append_json_str(&b, ws->active_proj_id, strlen(ws->active_proj_id));
    buf_append_str(&b, ",\"active_project_name\":");
    buf_append_json_str(&b, ap_name[0] ? ap_name : cwd_short, strlen(ap_name[0] ? ap_name : cwd_short));
    buf_append_str(&b, ",\"active_project_color\":");
    buf_append_json_str(&b, ap_color, strlen(ap_color));
    buf_append_f(&b, ",\"active_folder_index\":%zu,\"project_count\":%zu", ap_folder_idx, proj_count);
    buf_append_str(&b, ",\"provider\":");
    buf_append_json_str(&b, prov, strlen(prov));
    buf_append_str(&b, ",\"model\":");
    buf_append_json_str(&b, mod, strlen(mod));
    buf_append_str(&b, ",\"effort\":");
    buf_append_json_str(&b, eff, strlen(eff));
    buf_append_str(&b, ",\"odd_mode\":");
    const char *om = odd_mode_to_str(odd.mode);
    buf_append_json_str(&b, om, strlen(om));
    buf_append_str(&b, ",\"active_chat\":");
    buf_append_json_str(&b, achat, strlen(achat));
    buf_append_f(&b,
                 ",\"mem_count\":%u,\"blob_count\":%u"
                 ",\"wm_tokens\":%zu,\"wm_max_tokens\":%u"
                 ",\"ctx_tokens\":%zu,\"max_ctx_tokens\":%u"
                 ",\"in_tokens\":%llu,\"out_tokens\":%llu"
                 ",\"running\":%s,\"read_only\":%s}",
                 mem_cnt, blob_cnt,
                 wm_tok, (unsigned)HARN_MAX_WORKMEM_CEIL,
                 ctx_tok, (unsigned)HARN_MAX_CONTEXT_CEIL,
                 (unsigned long long)in_tok, (unsigned long long)out_tok,
                 running ? "true" : "false", srv->read_only ? "true" : "false");
    send_json_resp(fd, 200, "OK", b.data, b.len);
    buf_free(&b);
}

static void handle_api_workspaces(DesktopServer *srv, const DeskWsSnap *ws, int fd) {
    char (*paths)[4096] = calloc(24u, sizeof(*paths));
    char (*rec_paths)[4096] = calloc(16u, sizeof(*rec_paths));
    SessionMetaRec *recs = (SessionMetaRec *)calloc(64u, sizeof(*recs));
    if (!paths || !rec_paths || !recs) {
        free(paths); free(rec_paths); free(recs);
        send_err_json(fd, 500, "Internal Server Error", "oom");
        return;
    }
    size_t n = 0;
    if (ws->cwd[0] == '/' && desk_is_existing_dir(ws->cwd)) {
        snprintf(paths[n++], sizeof(paths[0]), "%s", ws->cwd);
    }
    size_t rn = desk_ws_load_recent(srv->home_dir, rec_paths, 16u);
    for (size_t i = 0; i < rn && n < 24u; i++) {
        bool dup = false;
        for (size_t j = 0; j < n; j++) if (strcmp(paths[j], rec_paths[i]) == 0) { dup = true; break; }
        if (!dup) memcpy(paths[n++], rec_paths[i], sizeof(paths[0]));
    }
    size_t cn = 0;
    if (session_reg_list(srv->home_dir, NULL, NULL, recs, 64u, &cn)) {
        for (size_t i = 0; i < cn && n < 24u; i++) {
            if (recs[i].cwd[0] != '/' || !desk_is_existing_dir(recs[i].cwd)) continue;
            bool dup = false;
            for (size_t j = 0; j < n; j++) if (strcmp(paths[j], recs[i].cwd) == 0) { dup = true; break; }
            if (!dup) snprintf(paths[n++], sizeof(paths[0]), "%s", recs[i].cwd);
        }
    }

    Buf b; buf_init(&b);
    buf_append_str(&b, "{\"current\":");
    buf_append_json_str(&b, ws->cwd, strlen(ws->cwd));
    buf_append_str(&b, ",\"workspaces\":[");
    for (size_t i = 0; i < n; i++) {
        const char *bn = strrchr(paths[i], '/');
        const char *name = (bn && bn[1]) ? (bn + 1) : paths[i];
        char gb[128] = {0};
        ui_detect_git_branch(paths[i], gb, sizeof(gb));
        if (i > 0) buf_append_ch(&b, ',');
        buf_append_str(&b, "{\"path\":");
        buf_append_json_str(&b, paths[i], strlen(paths[i]));
        buf_append_str(&b, ",\"name\":");
        buf_append_json_str(&b, name, strlen(name));
        buf_append_str(&b, ",\"git_branch\":");
        buf_append_json_str(&b, gb, strlen(gb));
        buf_append_f(&b, ",\"active\":%s}", strcmp(paths[i], ws->cwd) == 0 ? "true" : "false");
    }
    buf_append_str(&b, "]}");
    send_json_resp(fd, 200, "OK", b.data, b.len);
    buf_free(&b);
    free(recs);
    free(rec_paths);
    free(paths);
}

static void handle_api_projects(DesktopServer *srv, const DeskWsSnap *ws, int fd) {
    ProjStore *ps = (ProjStore *)calloc(1u, sizeof(ProjStore));
    SessionMetaRec *srecs = (SessionMetaRec *)calloc(256u, sizeof(SessionMetaRec));
    if (!ps || !srecs) {
        free(ps); free(srecs);
        send_err_json(fd, 500, "Internal Server Error", "oom");
        return;
    }
    (void)projects_load(srv->home_dir, ps);
    ChatOrgMap cmap = {0};
    (void)chat_org_load(srv->home_dir, &cmap);
    size_t sn = 0;
    (void)session_reg_list(srv->home_dir, NULL, NULL, srecs, 256u, &sn);

    size_t order[PROJ_MAX_PROJECTS];
    for (size_t i = 0; i < ps->n; i++) order[i] = i;
    for (size_t i = 0; i < ps->n; i++) {
        for (size_t j = i + 1u; j < ps->n; j++) {
            const ProjRec *a = &ps->items[order[i]];
            const ProjRec *c = &ps->items[order[j]];
            bool swap = false;
            if (a->pinned != c->pinned) swap = (!a->pinned && c->pinned);
            else if (c->updated_at > a->updated_at) swap = true;
            if (swap) { size_t t = order[i]; order[i] = order[j]; order[j] = t; }
        }
    }

    Buf b; buf_init(&b);
    buf_append_str(&b, "{\"active_project_id\":");
    buf_append_json_str(&b, ws->active_proj_id, strlen(ws->active_proj_id));
    buf_append_str(&b, ",\"projects\":[");
    for (size_t oi = 0; oi < ps->n; oi++) {
        const ProjRec *r = &ps->items[order[oi]];
        uint32_t ccnt = 0;
        for (size_t si = 0; si < sn; si++) {
            const ChatOrgRec *org = chat_org_find(&cmap, srecs[si].id);
            if (org && org->archived) continue;
            bool has_live_pid = (org && org->project_id[0] && desk_proj_in_store(ps, org->project_id));
            bool match = has_live_pid
                ? (strcmp(org->project_id, r->id) == 0)
                : desk_proj_has_cwd(r, srecs[si].cwd);
            if (match) ccnt++;
        }
        if (oi > 0) buf_append_ch(&b, ',');
        desk_emit_proj_json(&b, r, ws->active_proj_id, ws->cwd, ccnt);
    }
    buf_append_str(&b, "]}");
    send_json_resp(fd, 200, "OK", b.data, b.len);
    buf_free(&b);
    chat_org_free(&cmap);
    free(srecs);
    free(ps);
}

static void handle_api_projects_discover(DesktopServer *srv, int fd) {
    ProjDiscoverItem *items = (ProjDiscoverItem *)calloc(PROJ_MAX_DISCOVER, sizeof(ProjDiscoverItem));
    if (!items) {
        send_err_json(fd, 500, "Internal Server Error", "oom");
        return;
    }
    size_t n = projects_discover_external(srv->home_dir, items, PROJ_MAX_DISCOVER);
    Buf b; buf_init(&b);
    buf_append_str(&b, "{\"items\":[");
    for (size_t i = 0; i < n; i++) {
        if (i > 0) buf_append_ch(&b, ',');
        buf_append_str(&b, "{\"name\":");
        buf_append_json_str(&b, items[i].name, strlen(items[i].name));
        buf_append_str(&b, ",\"source\":");
        buf_append_json_str(&b, items[i].source, strlen(items[i].source));
        buf_append_str(&b, ",\"git_branch\":");
        buf_append_json_str(&b, items[i].git_branch, strlen(items[i].git_branch));
        buf_append_f(&b, ",\"already_imported\":%s,\"folders\":[",
                     items[i].already_imported ? "true" : "false");
        for (size_t f = 0; f < items[i].n_folders; f++) {
            if (f > 0) buf_append_ch(&b, ',');
            buf_append_str(&b, "{\"path\":");
            buf_append_json_str(&b, items[i].folders[f].path, strlen(items[i].folders[f].path));
            buf_append_str(&b, ",\"label\":");
            buf_append_json_str(&b, items[i].folders[f].label, strlen(items[i].folders[f].label));
            buf_append_ch(&b, '}');
        }
        buf_append_str(&b, "]}");
    }
    buf_append_str(&b, "]}");
    send_json_resp(fd, 200, "OK", b.data, b.len);
    buf_free(&b);
    free(items);
}

static void handle_api_chats(DesktopServer *srv, const DeskWsSnap *ws, const HttpReq *req, int fd) {
    char q[128] = {0}, proj_q[48] = {0}, all_q[8] = {0}, tag_q[32] = {0}, grp_q[64] = {0}, arch_q[8] = {0};
    if (query_get_param_strict(req->query, "q", q, sizeof(q)) < 0 ||
        query_get_param_strict(req->query, "project", proj_q, sizeof(proj_q)) < 0 ||
        query_get_param_strict(req->query, "all", all_q, sizeof(all_q)) < 0 ||
        query_get_param_strict(req->query, "tag", tag_q, sizeof(tag_q)) < 0 ||
        query_get_param_strict(req->query, "group", grp_q, sizeof(grp_q)) < 0 ||
        query_get_param_strict(req->query, "archived", arch_q, sizeof(arch_q)) < 0) {
        send_err_json(fd, 400, "Bad Request", "invalid query parameter");
        return;
    }
    bool want_all  = (strcmp(all_q, "1") == 0);
    bool want_arch = (strcmp(arch_q, "1") == 0);
    char norm_tag_f[28] = {0};
    if (tag_q[0]) (void)proj_norm_tag(tag_q, norm_tag_f, sizeof(norm_tag_f));

    SessionMetaRec *recs = (SessionMetaRec *)calloc(256u, sizeof(SessionMetaRec));
    ProjStore *ps = (ProjStore *)calloc(1u, sizeof(ProjStore));
    if (!recs || !ps) {
        free(recs); free(ps);
        send_err_json(fd, 500, "Internal Server Error", "oom");
        return;
    }
    size_t n = 0;
    if (!session_reg_list(srv->home_dir, NULL, NULL, recs, 256u, &n)) {
        free(recs); free(ps);
        send_err_json(fd, 500, "Internal Server Error", "failed reading chat registry");
        return;
    }
    (void)projects_load(srv->home_dir, ps);
    ChatOrgMap cmap = {0};
    (void)chat_org_load(srv->home_dir, &cmap);

    const char *scope_pid = proj_q[0] ? proj_q : ws->active_proj_id;
    const ProjRec *scope_proj = NULL;
    if (!want_all && scope_pid[0]) {
        for (size_t pi = 0; pi < ps->n; pi++) {
            if (strcmp(ps->items[pi].id, scope_pid) == 0) { scope_proj = &ps->items[pi]; break; }
        }
    }

    char groups[32][48];
    size_t n_groups = 0;
    char tags[48][28];
    size_t n_tags = 0;

    Buf b; buf_init(&b);
    buf_append_str(&b, "{\"chats\":[");
    size_t emitted = 0;
    for (size_t i = 0; i < n; i++) {
        const ChatOrgRec *org = chat_org_find(&cmap, recs[i].id);
        bool has_live_pid = (org && org->project_id[0] && desk_proj_in_store(ps, org->project_id));
        const char *eff_pid = has_live_pid ? org->project_id : "";
        char inferred_pid[40] = {0};
        if (!eff_pid[0] && projects_match_cwd(ps, recs[i].cwd, inferred_pid, sizeof(inferred_pid), NULL)) {
            eff_pid = inferred_pid;
        }

        if (!want_all) {
            if (scope_proj) {
                bool in_p = has_live_pid
                    ? (strcmp(org->project_id, scope_proj->id) == 0)
                    : desk_proj_has_cwd(scope_proj, recs[i].cwd);
                if (!in_p) continue;
            } else if (strcmp(recs[i].cwd, ws->cwd) != 0) {
                continue;
            }
        }

        bool is_arch = org ? org->archived : false;
        /* Collect groups & tags for filter strip across non-archived chats in project scope */
        if (!is_arch && org) {
            if (org->group[0] && n_groups < 32u) {
                bool gd = false;
                for (size_t g = 0; g < n_groups; g++) if (strcmp(groups[g], org->group) == 0) { gd = true; break; }
                if (!gd) snprintf(groups[n_groups++], sizeof(groups[0]), "%s", org->group);
            }
            for (size_t t = 0; t < org->n_tags && n_tags < 48u; t++) {
                bool td = false;
                for (size_t u = 0; u < n_tags; u++) if (strcmp(tags[u], org->tags[t]) == 0) { td = true; break; }
                if (!td) snprintf(tags[n_tags++], sizeof(tags[0]), "%s", org->tags[t]);
            }
        }

        if (want_arch ? !is_arch : is_arch) continue;
        if (grp_q[0] && (!org || strcmp(org->group, grp_q) != 0)) continue;
        if (norm_tag_f[0]) {
            bool ht = false;
            if (org) {
                for (size_t t = 0; t < org->n_tags; t++) {
                    if (strcmp(org->tags[t], norm_tag_f) == 0) { ht = true; break; }
                }
            }
            if (!ht) continue;
        }
        if (q[0]) {
            const char *qs = (q[0] == '#' && q[1]) ? (q + 1) : q;
            bool mq = desk_str_contains_ci(recs[i].title, qs) ||
                      (org && desk_str_contains_ci(org->group, qs));
            if (!mq && org) {
                for (size_t t = 0; t < org->n_tags; t++) {
                    if (desk_str_contains_ci(org->tags[t], qs)) { mq = true; break; }
                }
            }
            if (!mq) continue;
        }

        if (emitted > 0) buf_append_ch(&b, ',');
        emitted++;
        buf_append_str(&b, "{\"id\":");
        buf_append_json_str(&b, recs[i].id, strlen(recs[i].id));
        buf_append_str(&b, ",\"title\":");
        buf_append_json_str(&b, recs[i].title, strlen(recs[i].title));
        buf_append_str(&b, ",\"cwd\":");
        buf_append_json_str(&b, recs[i].cwd, strlen(recs[i].cwd));
        buf_append_str(&b, ",\"project_id\":");
        buf_append_json_str(&b, eff_pid, strlen(eff_pid));
        buf_append_str(&b, ",\"group\":");
        const char *gr = org ? org->group : "";
        buf_append_json_str(&b, gr, strlen(gr));
        buf_append_str(&b, ",\"tags\":[");
        if (org) {
            for (size_t t = 0; t < org->n_tags; t++) {
                if (t > 0) buf_append_ch(&b, ',');
                buf_append_json_str(&b, org->tags[t], strlen(org->tags[t]));
            }
        }
        buf_append_f(&b, "],\"archived\":%s,\"pinned\":%s,\"msg_count\":%u,\"updated_ts\":%llu}",
                     is_arch ? "true" : "false",
                     (recs[i].flags & SESS_FLAG_PINNED) ? "true" : "false",
                     recs[i].msg_count, (unsigned long long)recs[i].updated_ts);
    }
    buf_append_str(&b, "],\"groups\":[");
    for (size_t g = 0; g < n_groups; g++) {
        if (g > 0) buf_append_ch(&b, ',');
        buf_append_json_str(&b, groups[g], strlen(groups[g]));
    }
    buf_append_str(&b, "],\"tags\":[");
    for (size_t t = 0; t < n_tags; t++) {
        if (t > 0) buf_append_ch(&b, ',');
        buf_append_json_str(&b, tags[t], strlen(tags[t]));
    }
    buf_append_str(&b, "]}");
    send_json_resp(fd, 200, "OK", b.data, b.len);
    buf_free(&b);
    chat_org_free(&cmap);
    free(ps);
    free(recs);
}

static void handle_api_memory(DesktopServer *srv, const DeskWsSnap *ws, const HttpReq *req, int fd) {
    char q[256] = {0}, scope[32] = {0}, ap[8] = {0};
    if (query_get_param_strict(req->query, "q", q, sizeof(q)) < 0 ||
        query_get_param_strict(req->query, "scope", scope, sizeof(scope)) < 0 ||
        query_get_param_strict(req->query, "all_projects", ap, sizeof(ap)) < 0) {
        send_err_json(fd, 400, "Bad Request", "invalid query parameter");
        return;
    }
    bool is_global = (strcmp(scope, "global") == 0);
    bool all_proj  = (strcmp(ap, "1") == 0);

    Buf b; buf_init(&b);
    buf_append_str(&b, "{\"items\":[");
    Store st;
    bool opened = srv->read_only
        ? (is_global ? store_open_global_ro(&st, srv->home_dir) : store_open_ro(&st, ws->store_dir))
        : (is_global ? store_open_global(&st, srv->home_dir)    : store_open(&st, ws->store_dir));
    if (opened) {
        uint64_t ids[40];
        size_t found = store_mem_find_ex(&st, q,
                                         (is_global && !all_proj) ? ws->project_id : NULL,
                                         -1, false, ids, 40u);
        size_t emitted = 0;
        for (size_t i = 0; i < found; i++) {
            MemIdxEntry e;
            if (!store_mem_read_entry(&st, ids[i], &e)) continue;
            if (emitted > 0) buf_append_ch(&b, ',');
            buf_append_f(&b, "{\"ref\":\"%c%llu\",\"id\":%llu,\"title\":",
                         is_global ? 'G' : 'M', (unsigned long long)e.id, (unsigned long long)e.id);
            buf_append_json_str(&b, e.title, strlen(e.title));
            buf_append_str(&b, ",\"key\":");
            buf_append_json_str(&b, e.key, strlen(e.key));
            buf_append_str(&b, ",\"kind\":");
            const char *ks = mem_kind_to_str(e.kind);
            buf_append_json_str(&b, ks, strlen(ks));
            buf_append_str(&b, ",\"project\":");
            buf_append_json_str(&b, e.project, strlen(e.project));
            buf_append_f(&b, ",\"tokens\":%u,\"pinned\":%s,\"needs_review\":%s}",
                         e.body_tokens,
                         (e.flags & MEM_FLAG_PINNED) ? "true" : "false",
                         (e.flags & MEM_FLAG_NEEDS_REVIEW) ? "true" : "false");
            emitted++;
        }
        store_close(&st);
    }
    buf_append_str(&b, "]}");
    send_json_resp(fd, 200, "OK", b.data, b.len);
    buf_free(&b);
}

static void handle_api_odd_get(const DeskWsSnap *ws, int fd) {
    OddEngine odd;
    (void)odd_load_in_repo(&odd, ws->store_dir, ws->cwd);
    char rbuf[160];
    odd_risk_format(odd.risk_mask, rbuf, sizeof(rbuf));

    Buf b; buf_init(&b);
    buf_append_str(&b, "{\"mode\":");
    const char *ms = odd_mode_to_str(odd.mode);
    buf_append_json_str(&b, ms, strlen(ms));
    buf_append_str(&b, ",\"phase\":");
    const char *ps = odd_phase_to_str(odd.phase);
    buf_append_json_str(&b, ps, strlen(ps));
    buf_append_str(&b, ",\"risk\":");
    buf_append_json_str(&b, rbuf, strlen(rbuf));
    buf_append_str(&b, ",\"spec_file\":");
    buf_append_json_str(&b, odd.doc_path, strlen(odd.doc_path));
    buf_append_str(&b, ",\"tasks\":[");

    if (odd.doc_path[0]) {
        int dfd = open(odd.doc_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        if (dfd >= 0) {
            struct stat st;
            if (fstat(dfd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 0 && st.st_size <= 512 * 1024) {
                char *raw = (char *)malloc((size_t)st.st_size + 1u);
                if (raw) {
                    ssize_t got = pread_all_fd(dfd, raw, (size_t)st.st_size, 0);
                    if (got > 0) {
                        raw[got] = '\0';
                        size_t emitted = 0;
                        const char *p = raw;
                        while (*p && emitted < 40u) {
                            const char *nl = strchr(p, '\n');
                            size_t ll = nl ? (size_t)(nl - p) : strlen(p);
                            if (ll > 4u && strncmp(p, "- T", 3u) == 0 && isdigit((unsigned char)p[3])) {
                                char line[220];
                                copy_single_line_utf8(line, sizeof(line), p + 2, ll - 2u);
                                /* Strict done marker match (avoid false positive on "not done"). */
                                bool done = (strstr(line, "— done") != NULL || strstr(line, "-- done") != NULL);
                                if (emitted > 0) buf_append_ch(&b, ',');
                                buf_append_f(&b, "{\"done\":%s,\"text\":", done ? "true" : "false");
                                buf_append_json_str(&b, line, strlen(line));
                                buf_append_ch(&b, '}');
                                emitted++;
                            }
                            if (!nl) break;
                            p = nl + 1;
                        }
                    }
                    free(raw);
                }
            }
            close(dfd);
        }
    }
    buf_append_str(&b, "]}");
    send_json_resp(fd, 200, "OK", b.data, b.len);
    buf_free(&b);
}

static void handle_api_extensions(DesktopServer *srv, const DeskWsSnap *ws, int fd) {
    ExtRegistry ext;
    ext_init(&ext);
    if (srv->home_dir[0]) snprintf(ext.home_dir, sizeof(ext.home_dir), "%s", srv->home_dir);
    (void)ext_discover(&ext, ws->cwd);
    McpPool mcp;
    mcp_init(&mcp);
    (void)mcp_load_from_ext(&mcp, &ext, ws->store_dir);

    Buf b; buf_init(&b);
    buf_append_f(&b, "{\"skills_count\":%zu,\"plugins_count\":%zu,\"mcp_count\":%zu,\"plugins\":[",
                 ext.skill_len, ext.plugin_len, mcp.len);
    for (size_t i = 0; i < ext.plugin_len && i < 64u; i++) {
        if (i > 0) buf_append_ch(&b, ',');
        buf_append_str(&b, "{\"name\":");
        buf_append_json_str(&b, ext.plugins[i].name, strlen(ext.plugins[i].name));
        buf_append_str(&b, ",\"ecosystem\":");
        buf_append_json_str(&b, ext.plugins[i].ecosystem, strlen(ext.plugins[i].ecosystem));
        buf_append_f(&b, ",\"enabled\":%s}", ext.plugins[i].enabled ? "true" : "false");
    }
    buf_append_str(&b, "],\"mcp\":[");
    for (size_t i = 0; i < mcp.len && i < 64u; i++) {
        if (i > 0) buf_append_ch(&b, ',');
        buf_append_str(&b, "{\"name\":");
        buf_append_json_str(&b, mcp.servers[i].name, strlen(mcp.servers[i].name));
        buf_append_str(&b, ",\"transport\":");
        const char *tr = (mcp.servers[i].transport == MCP_TRANS_HTTP) ? "http" : "stdio";
        buf_append_json_str(&b, tr, strlen(tr));
        buf_append_f(&b, ",\"trusted\":%s}", mcp.servers[i].trusted ? "true" : "false");
    }
    buf_append_str(&b, "]}");
    send_json_resp(fd, 200, "OK", b.data, b.len);
    buf_free(&b);
    mcp_free(&mcp);
    ext_free(&ext);
}

static void handle_api_chats_merge(DesktopServer *srv, const DeskWsSnap *ws, const JsonVal *v, int fd) {
    if (srv->read_only) { send_err_json(fd, 403, "Forbidden", "read-only mode"); return; }
    const JsonVal *iarr = json_get(v, "ids");
    size_t il = json_arr_len(iarr);
    if (!iarr || iarr->type != JSON_ARR || il < 2u || il > 16u) {
        send_err_json(fd, 400, "Bad Request", "merge requires 2..16 chat ids");
        return;
    }
    SessionMetaRec *src_recs = (SessionMetaRec *)calloc(16u, sizeof(SessionMetaRec));
    if (!src_recs) { send_err_json(fd, 500, "Internal Server Error", "oom"); return; }

    size_t n_src = 0;
    bool merge_bad = false;
    for (size_t i = 0; i < il; i++) {
        const JsonVal *ie = json_arr_get(iarr, i);
        const char *cid_i = (ie && ie->type == JSON_STR) ? ie->u.str.ptr : "";
        if (!session_valid_id(cid_i)) { merge_bad = true; break; }
        for (size_t d = 0; d < n_src; d++) {
            if (strcmp(src_recs[d].id, cid_i) == 0) { merge_bad = true; break; }
        }
        if (merge_bad || !session_reg_get(srv->home_dir, cid_i, &src_recs[n_src])) {
            merge_bad = true;
            break;
        }
        n_src++;
    }
    if (merge_bad || n_src < 2u) {
        free(src_recs);
        send_err_json(fd, 400, "Bad Request", "all merge ids must be unique existing chats");
        return;
    }

    const char *raw_title = json_get_str(v, "title", "");
    char mtitle[128] = {0};
    proj_sanitize_text(raw_title, mtitle, sizeof(mtitle));
    if (!mtitle[0]) {
        snprintf(mtitle, sizeof(mtitle), "Merged: %.48s + %zu more",
                 src_recs[0].title[0] ? src_recs[0].title : src_recs[0].id, n_src - 1u);
    }
    const JsonVal *gv = json_get(v, "group");
    const JsonVal *tv = json_get(v, "tags");
    const char *grp_opt = (gv && gv->type == JSON_STR) ? gv->u.str.ptr : NULL;
    const char *tptrs[PROJ_MAX_TAGS];
    int n_tags = -1;
    if (tv && tv->type == JSON_ARR) {
        n_tags = 0;
        size_t tl = json_arr_len(tv);
        for (size_t ti = 0; ti < tl && n_tags < (int)PROJ_MAX_TAGS; ti++) {
            const JsonVal *te = json_arr_get(tv, ti);
            if (te && te->type == JSON_STR && te->u.str.ptr) tptrs[n_tags++] = te->u.str.ptr;
        }
    }

    char prov[32], mod[256];
    pthread_mutex_lock(&srv->mu);
    snprintf(prov, sizeof(prov), "%s", srv->provider);
    snprintf(mod, sizeof(mod), "%s", srv->model);
    pthread_mutex_unlock(&srv->mu);

    SessionMetaRec new_rec;
    if (!session_reg_create(srv->home_dir, ws->cwd, ws->store_dir, mtitle, prov, mod, &new_rec)) {
        free(src_recs);
        send_err_json(fd, 500, "Internal Server Error", "failed creating merged chat");
        return;
    }

    Session *dst = (Session *)calloc(1u, sizeof(Session));
    Session *ss  = (Session *)calloc(1u, sizeof(Session));
    char *sdir   = (char *)calloc(1u, 4096u);
    uint32_t next_tid = 1u;
    bool wrote_ok = false;
    if (dst && ss && sdir) {
        dst->fd = -1;
        ss->fd = -1;
        wrote_ok = session_open_chat(dst, ws->store_dir, new_rec.id);
        if (wrote_ok) {
            Buf hdr; buf_init(&hdr);
            buf_append_f(&hdr, "Merged %zu chats into one combined thread (original chats preserved):\n", n_src);
            for (size_t s = 0; s < n_src; s++) {
                buf_append_f(&hdr, "- %s (%s)\n",
                             src_recs[s].title[0] ? src_recs[s].title : src_recs[s].id,
                             src_recs[s].id);
            }
            TurnMsg hm;
            memset(&hm, 0, sizeof(hm));
            hm.turn_id = next_tid++;
            hm.role = TURN_USER;
            hm.content = hdr.data ? hdr.data : "";
            (void)session_append_turn(dst, &hm);
            buf_free(&hdr);

            const uint32_t MAX_MERGED_TURNS = 300u;
            for (size_t s = 0; s < n_src && next_tid <= MAX_MERGED_TURNS; s++) {
                desk_resolve_rec_store(&src_recs[s], ws->store_dir, sdir, 4096u);
                memset(ss, 0, sizeof(*ss));
                ss->fd = -1;
                if (!session_open_chat_ro(ss, sdir, src_recs[s].id)) continue;
                TurnList tl; turns_init(&tl);
                (void)session_load(ss, &tl, NULL, 0, NULL, 0, NULL, NULL, NULL, NULL);
                session_close(ss);
                for (size_t ti = 0; ti < tl.len && next_tid <= MAX_MERGED_TURNS; ti++) {
                    TurnMsg *tm = &tl.items[ti];
                    if (tm->role != TURN_USER && tm->role != TURN_ASSISTANT) continue;
                    if (!tm->content || !tm->content[0]) continue;
                    size_t clen = strlen(tm->content);
                    char *clip = NULL;
                    if (clen > 32768u) {
                        clip = (char *)malloc(32784u);
                        if (clip) {
                            memcpy(clip, tm->content, 32768u);
                            strcpy(clip + 32768u, "\n...(truncated)");
                        }
                    }
                    TurnMsg copy = *tm;
                    copy.turn_id = next_tid++;
                    copy.blob_id = 0u;
                    copy.tool_calls_json = NULL;
                    copy.tool_call_id = NULL;
                    copy.tool_name = NULL;
                    if (clip) copy.content = clip;
                    (void)session_append_turn(dst, &copy);
                    free(clip);
                }
                turns_free(&tl);
            }
            session_close(dst);
        }
    }
    free(sdir);
    free(ss);
    free(dst);
    free(src_recs);

    pthread_mutex_lock(&srv->mu);
    bool ws_same = (strcmp(srv->store_dir, ws->store_dir) == 0);
    if (wrote_ok && ws_same) snprintf(srv->active_chat, sizeof(srv->active_chat), "%s", new_rec.id);
    pthread_mutex_unlock(&srv->mu);

    if (!wrote_ok || !ws_same) {
        (void)session_reg_delete(srv->home_dir, new_rec.id, ws->store_dir);
        send_err_json(fd, ws_same ? 500 : 409,
                      ws_same ? "Internal Server Error" : "Conflict",
                      ws_same ? "failed writing merged chat" : "workspace switched mid-merge; retry");
    } else {
        uint32_t mturns = next_tid > 1u ? (next_tid - 1u) : 0u;
        (void)session_reg_touch(srv->home_dir, new_rec.id, ws->cwd, ws->store_dir,
                                NULL, prov, mod, mturns);
        if (ws->active_proj_id[0] || grp_opt || n_tags >= 0) {
            (void)chat_org_set(srv->home_dir, new_rec.id,
                               ws->active_proj_id[0] ? ws->active_proj_id : NULL,
                               grp_opt, n_tags >= 0 ? tptrs : NULL, n_tags, 0);
        }
        Buf b; buf_init(&b);
        buf_append_str(&b, "{\"id\":");
        buf_append_json_str(&b, new_rec.id, strlen(new_rec.id));
        buf_append_str(&b, ",\"title\":");
        buf_append_json_str(&b, new_rec.title, strlen(new_rec.title));
        buf_append_f(&b, ",\"merged_chats\":%zu,\"merged_turns\":%u}", n_src, mturns);
        send_json_resp(fd, 200, "OK", b.data, b.len);
        buf_free(&b);
    }
}

static bool is_mutation_path(const char *path) {
    static const char *const MUT[] = {
        "/api/auth/exchange",
        "/api/workspace/select", "/api/workspace/pick",
        "/api/projects/create", "/api/projects/update", "/api/projects/select",
        "/api/projects/folder/add", "/api/projects/folder/remove",
        "/api/projects/folder/reorder",
        "/api/projects/delete", "/api/projects/import",
        "/api/chats/new", "/api/chats/select", "/api/chats/rename",
        "/api/chats/pin", "/api/chats/delete", "/api/chats/organize",
        "/api/chats/batch", "/api/chats/group/rename", "/api/chats/merge",
        "/api/chat/send", "/api/chat/steer", "/api/chat/cancel", "/api/config",
        "/api/subagents/run", "/api/memory/review", "/api/graph/build",
        "/api/crons/add", "/api/crons/toggle", "/api/crons/run",
        "/api/crons/rm", "/api/odd/mode", "/api/odd/init",
        "/api/odd/classify", "/api/migrate/run", NULL
    };
    for (int i = 0; MUT[i]; i++) {
        if (strcmp(path, MUT[i]) == 0) return true;
    }
    return false;
}

/* Owning connection thread sends HTTP 200 header FIRST, then registers private wake_fd + queue! */
static void handle_sse_stream(DesktopServer *srv, int fd) {
    int wp[2] = { -1, -1 };
    if (!pipe_cloexec(wp, true)) {
        send_err_json(fd, 500, "Internal Server Error", "SSE pipe failed");
        return;
    }

    const char *hdr =
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: text/event-stream\r\n"
        "Cache-Control: no-cache, no-store\r\n"
        "X-Content-Type-Options: nosniff\r\n"
        "Connection: keep-alive\r\n\r\n"
        "event: ready\ndata: {\"ok\":true}\n\n";

    /* Reserve slot BEFORE writing header ONLY to check capacity, without activating broadcast until after header! */
    int slot = -1;
    pthread_mutex_lock(&srv->mu);
    for (int i = 0; i < DESKTOP_MAX_SSE; i++) {
        if (!srv->subs[i].active && srv->subs[i].wake_fd[0] < 0) {
            srv->subs[i].wake_fd[0] = wp[0];
            srv->subs[i].wake_fd[1] = wp[1];
            buf_init(&srv->subs[i].pending);
            slot = i;
            break;
        }
    }
    pthread_mutex_unlock(&srv->mu);

    if (slot < 0) {
        close(wp[0]); close(wp[1]);
        send_err_json(fd, 503, "Service Unavailable", "too many SSE subscribers");
        return;
    }

    if (!send_all_sock_safe(fd, hdr, strlen(hdr))) goto cleanup;

    /* Now safe to receive broadcasts (header already delivered on wire!). */
    pthread_mutex_lock(&srv->mu);
    srv->subs[slot].active = true;
    pthread_mutex_unlock(&srv->mu);

    Buf local;
    buf_init(&local);
    while (!atomic_load(&srv->stop)) {
        struct pollfd pfds[3] = {
            { .fd = fd,                .events = POLLIN | POLLHUP | POLLERR },
            { .fd = wp[0],             .events = POLLIN },
            { .fd = srv->wake_pipe[0], .events = POLLIN }
        };
        int pr = poll(pfds, 3, 10000);
        if (atomic_load(&srv->stop)) break;
        if (pr == 0) {
            if (!send_all_sock_safe(fd, ": ping\n\n", 8u)) break;
            continue;
        }
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (pfds[1].revents & POLLIN) {
            char drain[64];
            while (read(wp[0], drain, sizeof(drain)) > 0) {}
            pthread_mutex_lock(&srv->mu);
            if (srv->subs[slot].pending.len > 0) {
                buf_append(&local, srv->subs[slot].pending.data, srv->subs[slot].pending.len);
                buf_clear(&srv->subs[slot].pending);
            }
            pthread_mutex_unlock(&srv->mu);
            if (local.len > 0) {
                bool ok = send_all_sock_safe(fd, local.data, local.len);
                buf_clear(&local);
                if (!ok) break;
            }
        }
        if (pfds[0].revents & (POLLIN | POLLHUP | POLLERR)) {
            char drain[64];
            ssize_t r = recv(fd, drain, sizeof(drain), MSG_DONTWAIT);
            if (r <= 0) break;
        }
    }
    buf_free(&local);

cleanup:
    pthread_mutex_lock(&srv->mu);
    srv->subs[slot].active = false;
    buf_free(&srv->subs[slot].pending);
    int rfd = srv->subs[slot].wake_fd[0];
    int wfd = srv->subs[slot].wake_fd[1];
    srv->subs[slot].wake_fd[0] = -1;
    srv->subs[slot].wake_fd[1] = -1;
    pthread_mutex_unlock(&srv->mu);
    if (rfd >= 0) close(rfd);
    if (wfd >= 0) close(wfd);
}

static void handle_client_request(DesktopServer *srv, int fd) {
    struct timeval stv = { .tv_sec = 10, .tv_usec = 0 };
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &stv, sizeof(stv));
#ifdef SO_NOSIGPIPE
    int one = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif

    HttpReq req;
    int err_st = 400;
    if (!read_http_request(srv, fd, &req, &err_st)) {
        const char *rsn = (err_st == 413) ? "Payload Too Large"
                        : (err_st == 431 ? "Request Header Fields Too Large"
                        : (err_st == 408 ? "Request Timeout"
                        : (err_st == 414 ? "URI Too Long" : "Bad Request")));
        send_err_json(fd, err_st, rsn, "malformed or timed-out HTTP request");
        http_req_free(&req);
        return;
    }

    /* 1. Strict Host header validation on EVERY route (blocks DNS rebinding!). */
    if (!valid_loopback_host(&req, srv->port)) {
        send_err_json(fd, 403, "Forbidden", "invalid Host header (DNS rebinding guard)");
        http_req_free(&req);
        return;
    }

    /* 2. Static embedded UI shell (GET / only, contains zero user data). */
    if (strcmp(req.path, "/") == 0) {
        if (strcmp(req.method, "GET") != 0) send_method_not_allowed(fd, "GET");
        else send_desktop_html(fd);
        http_req_free(&req);
        return;
    }

    /* 3. All /api/ routes enforce Origin/Sec-Fetch-Site anti-CSRF! */
    if (strncmp(req.path, "/api/", 5u) != 0) {
        send_err_json(fd, 404, "Not Found", "route not found");
        http_req_free(&req);
        return;
    }
    if (!valid_loopback_origin(&req, srv->port)) {
        send_err_json(fd, 403, "Forbidden", "invalid Origin or Sec-Fetch-Site (CSRF guard)");
        http_req_free(&req);
        return;
    }

    bool is_get  = (strcmp(req.method, "GET") == 0);
    bool is_post = (strcmp(req.method, "POST") == 0);
    if (is_mutation_path(req.path) && !is_post) {
        send_method_not_allowed(fd, "POST");
        http_req_free(&req);
        return;
    }

    /* 3b. Single-use 120s bootstrap code -> permanent Bearer token exchange (keeps Bearer token out of ps aux!). */
    if (strcmp(req.path, "/api/auth/exchange") == 0) {
        Arena ea; arena_init(&ea, 4096u);
        const char *jtxt = (req.body.data && req.body.len > 0) ? req.body.data : "{}";
        size_t jlen = (req.body.data && req.body.len > 0) ? req.body.len : 2u;
        const JsonVal *ev = json_parse(jtxt, jlen, &ea, NULL);
        const char *code = (ev && ev->type == JSON_OBJ) ? json_get_str(ev, "code", "") : "";
        bool ok = false;
        char tok_copy[65] = {0};
        pthread_mutex_lock(&srv->mu);
        uint64_t now = now_mono_ns();
        if (!srv->launch_used && now <= srv->launch_expires &&
            strlen(code) == 64u && const_time_eq(code, srv->launch_code, 64u)) {
            srv->launch_used = true;
            wipe_bytes(srv->launch_code, sizeof(srv->launch_code));
            memcpy(tok_copy, srv->auth_token, 65u);
            ok = true;
        }
        pthread_mutex_unlock(&srv->mu);
        arena_free(&ea);
        if (!ok) {
            send_err_json(fd, 401, "Unauthorized", "invalid, expired, or already-used launch code");
        } else {
            Buf b; buf_init(&b);
            buf_append_str(&b, "{\"token\":");
            buf_append_json_str(&b, tok_copy, 64u);
            buf_append_ch(&b, '}');
            send_json_resp(fd, 200, "OK", b.data, b.len);
            wipe_bytes(tok_copy, sizeof(tok_copy));
            if (b.data) wipe_bytes(b.data, b.cap);
            buf_free(&b);
        }
        http_req_free(&req);
        return;
    }

    /* 4. Every other /api/ route strictly enforces 256-bit Bearer token! */
    if (!valid_bearer_auth(srv, &req)) {
        send_err_json(fd, 401, "Unauthorized", "missing or invalid Bearer token");
        http_req_free(&req);
        return;
    }

    /* 5. Read-only GET endpoints (snapshot workspace atomically under srv->mu!) */
    DeskWsSnap ws;
    desk_ws_snap(srv, &ws);
    if (strcmp(req.path, "/api/events") == 0) {
        if (!is_get) send_method_not_allowed(fd, "GET");
        else handle_sse_stream(srv, fd);
        http_req_free(&req);
        return;
    }
    if (strcmp(req.path, "/api/state") == 0) {
        if (!is_get) send_method_not_allowed(fd, "GET");
        else handle_api_state(srv, &ws, fd);
        http_req_free(&req);
        return;
    }
    if (strcmp(req.path, "/api/workspaces") == 0) {
        if (!is_get) send_method_not_allowed(fd, "GET");
        else handle_api_workspaces(srv, &ws, fd);
        http_req_free(&req);
        return;
    }
    if (strcmp(req.path, "/api/projects") == 0) {
        if (!is_get) send_method_not_allowed(fd, "GET");
        else handle_api_projects(srv, &ws, fd);
        http_req_free(&req);
        return;
    }
    if (strcmp(req.path, "/api/projects/discover") == 0) {
        if (!is_get) send_method_not_allowed(fd, "GET");
        else handle_api_projects_discover(srv, fd);
        http_req_free(&req);
        return;
    }
    if (strcmp(req.path, "/api/chats") == 0) {
        if (!is_get) send_method_not_allowed(fd, "GET");
        else handle_api_chats(srv, &ws, &req, fd);
        http_req_free(&req);
        return;
    }
    if (strcmp(req.path, "/api/chats/messages") == 0) {
        if (!is_get) { send_method_not_allowed(fd, "GET"); http_req_free(&req); return; }
        char cid[64] = {0};
        if (query_get_param_strict(req.query, "id", cid, sizeof(cid)) < 0 ||
            (cid[0] && strcmp(cid, "default") != 0 && !session_valid_id(cid))) {
            send_err_json(fd, 400, "Bad Request", "invalid chat id");
            http_req_free(&req);
            return;
        }
        char chat_sdir[4096];
        desk_resolve_chat_store(srv->home_dir, ws.store_dir, cid[0] ? cid : "default",
                                chat_sdir, sizeof(chat_sdir));
        Buf b; buf_init(&b);
        buf_append_str(&b, "{\"messages\":");
        (void)session_export_messages_json(chat_sdir, cid[0] ? cid : "default", 200u, &b);
        buf_append_ch(&b, '}');
        send_json_resp(fd, 200, "OK", b.data, b.len);
        buf_free(&b);
        http_req_free(&req);
        return;
    }
    if (strcmp(req.path, "/api/memory") == 0) {
        if (!is_get) send_method_not_allowed(fd, "GET");
        else handle_api_memory(srv, &ws, &req, fd);
        http_req_free(&req);
        return;
    }
    if (strcmp(req.path, "/api/memory/item") == 0) {
        if (!is_get) { send_method_not_allowed(fd, "GET"); http_req_free(&req); return; }
        char ref[32] = {0};
        if (query_get_param_strict(req.query, "id", ref, sizeof(ref)) <= 0) {
            send_err_json(fd, 400, "Bad Request", "invalid memory id");
            http_req_free(&req);
            return;
        }
        bool is_g = (ref[0] == 'G' || ref[0] == 'g');
        uint64_t mid = 0;
        if (!parse_strict_prefixed_id(ref, 0, &mid)) {
            send_err_json(fd, 400, "Bad Request", "invalid memory id format");
            http_req_free(&req);
            return;
        }
        Buf raw; buf_init(&raw);
        bool ok = false;
        Store st;
        bool op = srv->read_only
            ? (is_g ? store_open_global_ro(&st, srv->home_dir) : store_open_ro(&st, ws.store_dir))
            : (is_g ? store_open_global(&st, srv->home_dir)    : store_open(&st, ws.store_dir));
        if (op) {
            ok = store_mem_get_raw_safe(&st, mid, NULL, &raw);
            store_close(&st);
        }
        if (!ok) {
            send_err_json(fd, 404, "Not Found", "memory item not found");
        } else {
            Buf b; buf_init(&b);
            buf_append_str(&b, "{\"ref\":");
            buf_append_json_str(&b, ref, strlen(ref));
            buf_append_str(&b, ",\"raw\":");
            buf_append_json_str(&b, raw.data ? raw.data : "", raw.len);
            buf_append_ch(&b, '}');
            send_json_resp(fd, 200, "OK", b.data, b.len);
            buf_free(&b);
        }
        buf_free(&raw);
        http_req_free(&req);
        return;
    }
    if (strcmp(req.path, "/api/graph") == 0) {
        if (!is_get) { send_method_not_allowed(fd, "GET"); http_req_free(&req); return; }
        char dirf[160] = {0};
        if (query_get_param_strict(req.query, "dir", dirf, sizeof(dirf)) < 0) {
            send_err_json(fd, 400, "Bad Request", "invalid dir parameter");
            http_req_free(&req);
            return;
        }
        CodeGraph cg; codegraph_init(&cg);
        Buf b; buf_init(&b);
        if (codegraph_ensure(&cg, ws.cwd, ws.store_dir, srv->read_only, &srv->stop_sig, NULL, 0) &&
            codegraph_export_canvas_json(&cg, dirf, 48u, &b)) {
            send_json_resp(fd, 200, "OK", b.data, b.len);
        } else {
            send_json_resp(fd, 200, "OK", "{\"files\":0,\"symbols\":0,\"edges_total\":0,\"nodes\":[],\"edges\":[]}", 63u);
        }
        codegraph_close(&cg);
        buf_free(&b);
        http_req_free(&req);
        return;
    }
    if (strcmp(req.path, "/api/graph/find") == 0) {
        if (!is_get) { send_method_not_allowed(fd, "GET"); http_req_free(&req); return; }
        char q[128] = {0};
        if (query_get_param_strict(req.query, "q", q, sizeof(q)) < 0) {
            send_err_json(fd, 400, "Bad Request", "invalid q parameter");
            http_req_free(&req);
            return;
        }
        CodeGraph cg; codegraph_init(&cg);
        Buf b; buf_init(&b);
        if (codegraph_ensure(&cg, ws.cwd, ws.store_dir, srv->read_only, &srv->stop_sig, NULL, 0) &&
            codegraph_find(&cg, q, NULL, 30u, true, &b)) {
            send_json_resp(fd, 200, "OK", b.data, b.len);
        } else {
            send_json_resp(fd, 200, "OK", "[]", 2u);
        }
        codegraph_close(&cg);
        buf_free(&b);
        http_req_free(&req);
        return;
    }
    if (strcmp(req.path, "/api/graph/refs") == 0) {
        if (!is_get) { send_method_not_allowed(fd, "GET"); http_req_free(&req); return; }
        char sym[128] = {0}, dep[16] = {0};
        if (query_get_param_strict(req.query, "sym", sym, sizeof(sym)) < 0 ||
            query_get_param_strict(req.query, "depth", dep, sizeof(dep)) < 0) {
            send_err_json(fd, 400, "Bad Request", "invalid query parameter");
            http_req_free(&req);
            return;
        }
        int depth = dep[0] ? atoi(dep) : 2;
        CodeGraph cg; codegraph_init(&cg);
        Buf b; buf_init(&b);
        if (sym[0] && codegraph_ensure(&cg, ws.cwd, ws.store_dir, srv->read_only, &srv->stop_sig, NULL, 0) &&
            codegraph_refs(&cg, sym, depth, true, &b)) {
            send_json_resp(fd, 200, "OK", b.data, b.len);
        } else {
            send_json_resp(fd, 200, "OK", "{\"found\":false}", 15u);
        }
        codegraph_close(&cg);
        buf_free(&b);
        http_req_free(&req);
        return;
    }
    if (strcmp(req.path, "/api/crons") == 0) {
        if (!is_get) { send_method_not_allowed(fd, "GET"); http_req_free(&req); return; }
        CronList cl;
        Buf b; buf_init(&b);
        if (cron_load_all(srv->home_dir, &cl, NULL, 0)) {
            cron_format_list(&cl, true, &b);
            send_json_resp(fd, 200, "OK", b.data, b.len);
        } else {
            send_json_resp(fd, 200, "OK", "[]", 2u);
        }
        buf_free(&b);
        http_req_free(&req);
        return;
    }
    if (strcmp(req.path, "/api/crons/logs") == 0) {
        if (!is_get) { send_method_not_allowed(fd, "GET"); http_req_free(&req); return; }
        char cid[64] = {0};
        if (query_get_param_strict(req.query, "id", cid, sizeof(cid)) < 0) {
            send_err_json(fd, 400, "Bad Request", "invalid cron id");
            http_req_free(&req);
            return;
        }
        Buf b; buf_init(&b);
        if (cid[0] && cron_read_logs(srv->home_dir, cid, 15u, true, &b, NULL, 0)) {
            send_json_resp(fd, 200, "OK", b.data, b.len);
        } else {
            send_json_resp(fd, 200, "OK", "[]", 2u);
        }
        buf_free(&b);
        http_req_free(&req);
        return;
    }
    if (strcmp(req.path, "/api/odd") == 0) {
        if (!is_get) send_method_not_allowed(fd, "GET");
        else handle_api_odd_get(&ws, fd);
        http_req_free(&req);
        return;
    }
    if (strcmp(req.path, "/api/extensions") == 0) {
        if (!is_get) send_method_not_allowed(fd, "GET");
        else handle_api_extensions(srv, &ws, fd);
        http_req_free(&req);
        return;
    }

    /* ---- POST JSON Mutations ---- */
    if (!is_post) {
        send_err_json(fd, 404, "Not Found", "route not found");
        http_req_free(&req);
        return;
    }

    Arena a;
    arena_init(&a, 32768u);
    const char *jtxt = (req.body.data && req.body.len > 0) ? req.body.data : "{}";
    size_t jlen = (req.body.data && req.body.len > 0) ? req.body.len : 2u;
    const JsonVal *v = json_parse(jtxt, jlen, &a, NULL);
    if (!v || v->type != JSON_OBJ) {
        send_err_json(fd, 400, "Bad Request", "invalid JSON payload");
        arena_free(&a);
        http_req_free(&req);
        return;
    }

    if (strcmp(req.path, "/api/workspace/select") == 0) {
        const char *p = json_get_str(v, "path", "");
        bool bad = (!p || p[0] != '/');
        if (!bad) {
            for (const char *q = p; *q; q++) {
                if ((unsigned char)*q < 0x20u || *q == 0x7fu) { bad = true; break; }
            }
        }
        char rp[PATH_MAX];
        if (bad || !realpath(p, rp) || !desk_is_existing_dir(rp)) {
            send_err_json(fd, 400, "Bad Request", "path must be an existing absolute directory");
        } else {
            char new_sd[4096], new_proj[64] = {0};
            if (!path_join(new_sd, sizeof(new_sd), rp, ".zaiq")) {
                send_err_json(fd, 400, "Bad Request", "workspace path too long");
            } else {
                (void)store_detect_project_id(rp, new_proj, sizeof(new_proj));
                pthread_mutex_lock(&srv->mu);
                if (srv->running || srv->switching_ws) {
                    pthread_mutex_unlock(&srv->mu);
                    send_err_json(fd, 409, "Conflict", "cannot switch workspace while agent is running or switching");
                } else {
                    srv->switching_ws = true;
                    snprintf(srv->cwd, sizeof(srv->cwd), "%s", rp);
                    snprintf(srv->store_dir, sizeof(srv->store_dir), "%s", new_sd);
                    snprintf(srv->project_id, sizeof(srv->project_id), "%s", new_proj);
                    srv->active_proj_id[0] = '\0';
                    srv->active_chat[0] = '\0';
                    pthread_mutex_unlock(&srv->mu);
                    char matched_pid[40] = {0};
                    if (!srv->read_only) {
                        desk_ws_record_recent(srv->home_dir, rp);
                        if (!desk_is_home_or_root(rp, srv->home_dir)) {
                            ProjRec *prec = (ProjRec *)calloc(1u, sizeof(ProjRec));
                            if (prec && projects_ensure_folder(srv->home_dir, rp, "manual", true, prec)) {
                                snprintf(matched_pid, sizeof(matched_pid), "%s", prec->id);
                            }
                            free(prec);
                        }
                    } else {
                        ProjStore *ps = (ProjStore *)calloc(1u, sizeof(ProjStore));
                        if (ps && projects_load(srv->home_dir, ps)) {
                            (void)projects_match_cwd(ps, rp, matched_pid, sizeof(matched_pid), NULL);
                        }
                        free(ps);
                    }
                    pthread_mutex_lock(&srv->mu);
                    if (matched_pid[0] && strcmp(srv->cwd, rp) == 0) {
                        snprintf(srv->active_proj_id, sizeof(srv->active_proj_id), "%s", matched_pid);
                    }
                    srv->switching_ws = false;
                    pthread_mutex_unlock(&srv->mu);
                    const char *bn = strrchr(rp, '/');
                    const char *short_n = (bn && bn[1]) ? (bn + 1) : rp;
                    char gb[128] = {0};
                    ui_detect_git_branch(rp, gb, sizeof(gb));
                    Buf b; buf_init(&b);
                    buf_append_str(&b, "{\"ok\":true,\"cwd\":");
                    buf_append_json_str(&b, rp, strlen(rp));
                    buf_append_str(&b, ",\"cwd_short\":");
                    buf_append_json_str(&b, short_n, strlen(short_n));
                    buf_append_str(&b, ",\"git_branch\":");
                    buf_append_json_str(&b, gb, strlen(gb));
                    buf_append_str(&b, ",\"project\":");
                    buf_append_json_str(&b, new_proj, strlen(new_proj));
                    buf_append_str(&b, ",\"active_project_id\":");
                    buf_append_json_str(&b, matched_pid, strlen(matched_pid));
                    buf_append_ch(&b, '}');
                    send_json_resp(fd, 200, "OK", b.data, b.len);
                    buf_free(&b);
                }
            }
        }
    } else if (strcmp(req.path, "/api/workspace/pick") == 0) {
        if (atomic_exchange(&srv->pick_busy, 1) != 0) {
            send_err_json(fd, 409, "Conflict", "folder picker already open");
        } else {
            char picked[4096] = {0};
            int pr = desk_pick_folder_native(ws.cwd, &srv->stop_sig, picked, sizeof(picked));
            atomic_store(&srv->pick_busy, 0);
            Buf b; buf_init(&b);
            buf_append_f(&b, "{\"supported\":%s,\"cancelled\":%s,\"path\":",
                         pr < 0 ? "false" : "true", pr == 1 ? "false" : "true");
            buf_append_json_str(&b, picked, strlen(picked));
            buf_append_ch(&b, '}');
            send_json_resp(fd, 200, "OK", b.data, b.len);
            buf_free(&b);
        }
    } else if (strcmp(req.path, "/api/projects/create") == 0) {
        if (srv->read_only) { send_err_json(fd, 403, "Forbidden", "read-only mode"); }
        else {
            const char *pname = json_get_str(v, "name", "");
            const char *pcolor = json_get_str(v, "color", "");
            const char *psrc = json_get_str(v, "source", "manual");
            bool do_sel = json_get_bool(v, "select", true);
            const char *fptrs[PROJ_MAX_FOLDERS];
            size_t nf = 0;
            const JsonVal *farr = json_get(v, "folders");
            if (farr && farr->type == JSON_ARR) {
                size_t fl = json_arr_len(farr);
                for (size_t fi = 0; fi < fl && nf < PROJ_MAX_FOLDERS; fi++) {
                    const JsonVal *fj = json_arr_get(farr, fi);
                    const char *fp = NULL;
                    if (fj && fj->type == JSON_STR) fp = fj->u.str.ptr;
                    else if (fj && fj->type == JSON_OBJ) fp = json_get_str(fj, "path", "");
                    if (fp && fp[0] == '/') fptrs[nf++] = fp;
                }
            }
            const char *sp = json_get_str(v, "path", "");
            if (nf == 0 && sp[0] == '/') fptrs[nf++] = sp;

            bool busy_sel = false;
            if (do_sel) {
                pthread_mutex_lock(&srv->mu);
                if (srv->running || srv->switching_ws) busy_sel = true;
                else srv->switching_ws = true;
                pthread_mutex_unlock(&srv->mu);
            }
            if (busy_sel) {
                send_err_json(fd, 409, "Conflict", "cannot switch to new project while agent is running");
            } else {
                ProjRec *prec = (ProjRec *)calloc(1u, sizeof(ProjRec));
                char perr[256] = {0};
                if (!prec) {
                    if (do_sel) { pthread_mutex_lock(&srv->mu); srv->switching_ws = false; pthread_mutex_unlock(&srv->mu); }
                    send_err_json(fd, 500, "Internal Server Error", "oom");
                } else if (!projects_create(srv->home_dir, pname, pcolor, psrc, fptrs, nf, do_sel, prec, perr, sizeof(perr))) {
                    if (do_sel) { pthread_mutex_lock(&srv->mu); srv->switching_ws = false; pthread_mutex_unlock(&srv->mu); }
                    free(prec);
                    send_err_json(fd, 400, "Bad Request", perr[0] ? perr : "failed creating project");
                } else {
                    const char *fcwd = prec->folders[0].path;
                    if (do_sel) {
                        char nsd[4096], npid[64] = {0};
                        if (path_join(nsd, sizeof(nsd), fcwd, ".zaiq")) {
                            (void)store_detect_project_id(fcwd, npid, sizeof(npid));
                            pthread_mutex_lock(&srv->mu);
                            snprintf(srv->cwd, sizeof(srv->cwd), "%s", fcwd);
                            snprintf(srv->store_dir, sizeof(srv->store_dir), "%s", nsd);
                            snprintf(srv->project_id, sizeof(srv->project_id), "%s", npid);
                            snprintf(srv->active_proj_id, sizeof(srv->active_proj_id), "%s", prec->id);
                            srv->active_chat[0] = '\0';
                            srv->switching_ws = false;
                            pthread_mutex_unlock(&srv->mu);
                            desk_ws_record_recent(srv->home_dir, fcwd);
                        } else {
                            pthread_mutex_lock(&srv->mu);
                            srv->switching_ws = false;
                            pthread_mutex_unlock(&srv->mu);
                        }
                    }
                    DeskWsSnap cur;
                    desk_ws_snap(srv, &cur);
                    Buf b; buf_init(&b);
                    buf_append_str(&b, "{\"ok\":true,\"project\":");
                    desk_emit_proj_json(&b, prec, cur.active_proj_id, cur.cwd, 0u);
                    buf_append_ch(&b, '}');
                    send_json_resp(fd, 200, "OK", b.data, b.len);
                    buf_free(&b);
                    free(prec);
                }
            }
        }
    } else if (strcmp(req.path, "/api/projects/update") == 0) {
        if (srv->read_only) { send_err_json(fd, 403, "Forbidden", "read-only mode"); }
        else {
            const char *pid = json_get_str(v, "id", "");
            const JsonVal *nv = json_get(v, "name");
            const JsonVal *cv = json_get(v, "color");
            const JsonVal *pv = json_get(v, "pinned");
            const char *name_opt = (nv && nv->type == JSON_STR) ? nv->u.str.ptr : NULL;
            const char *color_opt = (cv && cv->type == JSON_STR) ? cv->u.str.ptr : NULL;
            int pin_opt = (pv && pv->type == JSON_BOOL) ? (pv->u.b ? 1 : 0) : -1;
            ProjRec *prec = (ProjRec *)calloc(1u, sizeof(ProjRec));
            char perr[256] = {0};
            if (!prec) {
                send_err_json(fd, 500, "Internal Server Error", "oom");
            } else if (!projects_update(srv->home_dir, pid, name_opt, color_opt, pin_opt, prec, perr, sizeof(perr))) {
                free(prec);
                send_err_json(fd, 400, "Bad Request", perr[0] ? perr : "failed updating project");
            } else {
                Buf b; buf_init(&b);
                buf_append_str(&b, "{\"ok\":true,\"project\":");
                desk_emit_proj_json(&b, prec, ws.active_proj_id, ws.cwd, 0u);
                buf_append_ch(&b, '}');
                send_json_resp(fd, 200, "OK", b.data, b.len);
                buf_free(&b);
                free(prec);
            }
        }
    } else if (strcmp(req.path, "/api/projects/select") == 0) {
        if (srv->read_only) { send_err_json(fd, 403, "Forbidden", "read-only mode"); }
        else {
            const char *pid = json_get_str(v, "id", "");
            const JsonVal *fiv = json_get(v, "folder_index");
            int fidx = -1;
            bool bad_fi = false;
            if (fiv) {
                if (fiv->type != JSON_NUM || fiv->u.num < 0 || fiv->u.num >= (double)PROJ_MAX_FOLDERS) bad_fi = true;
                else fidx = (int)fiv->u.num;
            }
            if (bad_fi || !proj_valid_id(pid)) {
                send_err_json(fd, 400, "Bad Request", "invalid project id or folder_index");
            } else {
                pthread_mutex_lock(&srv->mu);
                bool busy = (srv->running || srv->switching_ws);
                if (!busy) srv->switching_ws = true;
                pthread_mutex_unlock(&srv->mu);
                if (busy) {
                    send_err_json(fd, 409, "Conflict", "cannot switch project while agent is running");
                } else {
                    ProjRec *prec = (ProjRec *)calloc(1u, sizeof(ProjRec));
                    char perr[256] = {0};
                    if (!prec) {
                        pthread_mutex_lock(&srv->mu); srv->switching_ws = false; pthread_mutex_unlock(&srv->mu);
                        send_err_json(fd, 500, "Internal Server Error", "oom");
                    } else if (!projects_select(srv->home_dir, pid, fidx, prec, perr, sizeof(perr))) {
                        pthread_mutex_lock(&srv->mu); srv->switching_ws = false; pthread_mutex_unlock(&srv->mu);
                        free(prec);
                        send_err_json(fd, 400, "Bad Request", perr[0] ? perr : "failed selecting project");
                    } else {
                        const char *tcwd = prec->folders[prec->active_folder].path;
                        char nsd[4096], npid[64] = {0};
                        if (!path_join(nsd, sizeof(nsd), tcwd, ".zaiq")) {
                            pthread_mutex_lock(&srv->mu); srv->switching_ws = false; pthread_mutex_unlock(&srv->mu);
                            free(prec);
                            send_err_json(fd, 400, "Bad Request", "project folder path too long");
                        } else {
                            (void)store_detect_project_id(tcwd, npid, sizeof(npid));
                            pthread_mutex_lock(&srv->mu);
                            snprintf(srv->cwd, sizeof(srv->cwd), "%s", tcwd);
                            snprintf(srv->store_dir, sizeof(srv->store_dir), "%s", nsd);
                            snprintf(srv->project_id, sizeof(srv->project_id), "%s", npid);
                            snprintf(srv->active_proj_id, sizeof(srv->active_proj_id), "%s", prec->id);
                            srv->active_chat[0] = '\0';
                            srv->switching_ws = false;
                            pthread_mutex_unlock(&srv->mu);
                            desk_ws_record_recent(srv->home_dir, tcwd);
                            const char *bn = strrchr(tcwd, '/');
                            const char *sn = (bn && bn[1]) ? (bn + 1) : tcwd;
                            char gb[128] = {0};
                            ui_detect_git_branch(tcwd, gb, sizeof(gb));
                            Buf b; buf_init(&b);
                            buf_append_str(&b, "{\"ok\":true,\"cwd\":");
                            buf_append_json_str(&b, tcwd, strlen(tcwd));
                            buf_append_str(&b, ",\"cwd_short\":");
                            buf_append_json_str(&b, sn, strlen(sn));
                            buf_append_str(&b, ",\"git_branch\":");
                            buf_append_json_str(&b, gb, strlen(gb));
                            buf_append_str(&b, ",\"project\":");
                            buf_append_json_str(&b, npid, strlen(npid));
                            buf_append_str(&b, ",\"active_project_id\":");
                            buf_append_json_str(&b, prec->id, strlen(prec->id));
                            buf_append_f(&b, ",\"active_folder\":%zu}", prec->active_folder);
                            send_json_resp(fd, 200, "OK", b.data, b.len);
                            buf_free(&b);
                            free(prec);
                        }
                    }
                }
            }
        }
    } else if (strcmp(req.path, "/api/projects/folder/add") == 0) {
        if (srv->read_only) { send_err_json(fd, 403, "Forbidden", "read-only mode"); }
        else {
            const char *pid = json_get_str(v, "id", "");
            const char *fp  = json_get_str(v, "path", "");
            const char *lbl = json_get_str(v, "label", "");
            ProjRec *prec = (ProjRec *)calloc(1u, sizeof(ProjRec));
            char perr[256] = {0};
            if (!prec) {
                send_err_json(fd, 500, "Internal Server Error", "oom");
            } else if (!projects_add_folder(srv->home_dir, pid, fp, lbl[0] ? lbl : NULL, prec, perr, sizeof(perr))) {
                free(prec);
                send_err_json(fd, 400, "Bad Request", perr[0] ? perr : "failed adding folder");
            } else {
                Buf b; buf_init(&b);
                buf_append_str(&b, "{\"ok\":true,\"project\":");
                desk_emit_proj_json(&b, prec, ws.active_proj_id, ws.cwd, 0u);
                buf_append_ch(&b, '}');
                send_json_resp(fd, 200, "OK", b.data, b.len);
                buf_free(&b);
                free(prec);
            }
        }
    } else if (strcmp(req.path, "/api/projects/folder/remove") == 0) {
        if (srv->read_only) { send_err_json(fd, 403, "Forbidden", "read-only mode"); }
        else {
            const char *pid = json_get_str(v, "id", "");
            const char *fp  = json_get_str(v, "path", "");
            pthread_mutex_lock(&srv->mu);
            bool busy_here = (srv->switching_ws || (srv->running && (strcmp(srv->cwd, fp) == 0 || strcmp(srv->active_proj_id, pid) == 0)));
            if (!busy_here) srv->switching_ws = true;
            pthread_mutex_unlock(&srv->mu);
            if (busy_here) {
                send_err_json(fd, 409, "Conflict", "cannot remove active folder while agent is running");
            } else {
                ProjRec *prec = (ProjRec *)calloc(1u, sizeof(ProjRec));
                char perr[256] = {0};
                if (!prec) {
                    pthread_mutex_lock(&srv->mu); srv->switching_ws = false; pthread_mutex_unlock(&srv->mu);
                    send_err_json(fd, 500, "Internal Server Error", "oom");
                } else if (!projects_remove_folder(srv->home_dir, pid, fp, prec, perr, sizeof(perr))) {
                    pthread_mutex_lock(&srv->mu); srv->switching_ws = false; pthread_mutex_unlock(&srv->mu);
                    free(prec);
                    send_err_json(fd, 400, "Bad Request", perr[0] ? perr : "failed removing folder");
                } else {
                    const char *ncwd = prec->folders[prec->active_folder].path;
                    if (strcmp(ws.active_proj_id, pid) == 0 && strcmp(ws.cwd, ncwd) != 0 && desk_is_existing_dir(ncwd)) {
                        char nsd[4096], npid[64] = {0};
                        if (path_join(nsd, sizeof(nsd), ncwd, ".zaiq")) {
                            (void)store_detect_project_id(ncwd, npid, sizeof(npid));
                            pthread_mutex_lock(&srv->mu);
                            if (strcmp(srv->active_proj_id, pid) == 0) {
                                snprintf(srv->cwd, sizeof(srv->cwd), "%s", ncwd);
                                snprintf(srv->store_dir, sizeof(srv->store_dir), "%s", nsd);
                                snprintf(srv->project_id, sizeof(srv->project_id), "%s", npid);
                                srv->active_chat[0] = '\0';
                            }
                            srv->switching_ws = false;
                            pthread_mutex_unlock(&srv->mu);
                        } else {
                            pthread_mutex_lock(&srv->mu); srv->switching_ws = false; pthread_mutex_unlock(&srv->mu);
                        }
                    } else {
                        pthread_mutex_lock(&srv->mu); srv->switching_ws = false; pthread_mutex_unlock(&srv->mu);
                    }
                    DeskWsSnap cur;
                    desk_ws_snap(srv, &cur);
                    Buf b; buf_init(&b);
                    buf_append_str(&b, "{\"ok\":true,\"project\":");
                    desk_emit_proj_json(&b, prec, cur.active_proj_id, cur.cwd, 0u);
                    buf_append_ch(&b, '}');
                    send_json_resp(fd, 200, "OK", b.data, b.len);
                    buf_free(&b);
                    free(prec);
                }
            }
        }
    } else if (strcmp(req.path, "/api/projects/folder/reorder") == 0) {
        if (srv->read_only) { send_err_json(fd, 403, "Forbidden", "read-only mode"); }
        else {
            const char *pid = json_get_str(v, "id", "");
            const JsonVal *fv = json_get(v, "from_index");
            const JsonVal *tv = json_get(v, "to_index");
            bool bad_idx = (!fv || fv->type != JSON_NUM || !tv || tv->type != JSON_NUM ||
                            !(fv->u.num >= 0.0 && fv->u.num < (double)PROJ_MAX_FOLDERS) ||
                            !(tv->u.num >= 0.0 && tv->u.num < (double)PROJ_MAX_FOLDERS) ||
                            (double)(size_t)fv->u.num != fv->u.num ||
                            (double)(size_t)tv->u.num != tv->u.num);
            if (!proj_valid_id(pid) || bad_idx) {
                send_err_json(fd, 400, "Bad Request", "valid project id and integer from_index/to_index required");
            } else {
                pthread_mutex_lock(&srv->mu);
                bool busy = srv->switching_ws;
                if (!busy) srv->switching_ws = true;
                pthread_mutex_unlock(&srv->mu);
                if (busy) {
                    send_err_json(fd, 409, "Conflict", "workspace switch in progress");
                } else {
                    ProjRec *prec = (ProjRec *)calloc(1u, sizeof(ProjRec));
                    char perr[256] = {0};
                    if (!prec) {
                        pthread_mutex_lock(&srv->mu); srv->switching_ws = false; pthread_mutex_unlock(&srv->mu);
                        send_err_json(fd, 500, "Internal Server Error", "oom");
                    } else if (!projects_reorder_folder(srv->home_dir, pid,
                                                        (size_t)fv->u.num, (size_t)tv->u.num,
                                                        prec, perr, sizeof(perr))) {
                        pthread_mutex_lock(&srv->mu); srv->switching_ws = false; pthread_mutex_unlock(&srv->mu);
                        free(prec);
                        send_err_json(fd, 400, "Bad Request", perr[0] ? perr : "failed reordering folders");
                    } else {
                        pthread_mutex_lock(&srv->mu); srv->switching_ws = false; pthread_mutex_unlock(&srv->mu);
                        DeskWsSnap cur;
                        desk_ws_snap(srv, &cur);
                        Buf b; buf_init(&b);
                        buf_append_str(&b, "{\"ok\":true,\"project\":");
                        desk_emit_proj_json(&b, prec, cur.active_proj_id, cur.cwd, 0u);
                        buf_append_ch(&b, '}');
                        send_json_resp(fd, 200, "OK", b.data, b.len);
                        buf_free(&b);
                        free(prec);
                    }
                }
            }
        }
    } else if (strcmp(req.path, "/api/projects/delete") == 0) {
        if (srv->read_only) { send_err_json(fd, 403, "Forbidden", "read-only mode"); }
        else {
            const char *pid = json_get_str(v, "id", "");
            pthread_mutex_lock(&srv->mu);
            bool busy_act = (srv->switching_ws || (srv->running && strcmp(srv->active_proj_id, pid) == 0));
            if (!busy_act) srv->switching_ws = true;
            pthread_mutex_unlock(&srv->mu);
            if (busy_act) {
                send_err_json(fd, 409, "Conflict", "cannot delete active project while agent is running");
            } else {
                char perr[256] = {0};
                if (!projects_delete(srv->home_dir, pid, perr, sizeof(perr))) {
                    pthread_mutex_lock(&srv->mu); srv->switching_ws = false; pthread_mutex_unlock(&srv->mu);
                    send_err_json(fd, 400, "Bad Request", perr[0] ? perr : "failed deleting project");
                } else {
                    if (strcmp(ws.active_proj_id, pid) == 0) {
                        ProjStore *ps = (ProjStore *)calloc(1u, sizeof(ProjStore));
                        char next_pid[40] = {0}, next_cwd[4096] = {0}, next_sd[4096] = {0}, next_gpid[64] = {0};
                        if (ps && projects_load(srv->home_dir, ps) && ps->n > 0) {
                            const ProjRec *np = &ps->items[0];
                            for (size_t pi = 0; pi < ps->n; pi++) {
                                if (strcmp(ps->items[pi].id, ps->active_id) == 0) { np = &ps->items[pi]; break; }
                            }
                            const char *fc = np->folders[np->active_folder < np->n_folders ? np->active_folder : 0].path;
                            if (desk_is_existing_dir(fc) && path_join(next_sd, sizeof(next_sd), fc, ".zaiq")) {
                                snprintf(next_pid, sizeof(next_pid), "%s", np->id);
                                snprintf(next_cwd, sizeof(next_cwd), "%s", fc);
                                (void)store_detect_project_id(fc, next_gpid, sizeof(next_gpid));
                            }
                        }
                        free(ps);
                        pthread_mutex_lock(&srv->mu);
                        if (strcmp(srv->active_proj_id, pid) == 0) {
                            if (next_pid[0]) {
                                snprintf(srv->active_proj_id, sizeof(srv->active_proj_id), "%s", next_pid);
                                snprintf(srv->cwd, sizeof(srv->cwd), "%s", next_cwd);
                                snprintf(srv->store_dir, sizeof(srv->store_dir), "%s", next_sd);
                                snprintf(srv->project_id, sizeof(srv->project_id), "%s", next_gpid);
                                srv->active_chat[0] = '\0';
                            } else {
                                srv->active_proj_id[0] = '\0';
                            }
                        }
                        srv->switching_ws = false;
                        pthread_mutex_unlock(&srv->mu);
                    } else {
                        pthread_mutex_lock(&srv->mu); srv->switching_ws = false; pthread_mutex_unlock(&srv->mu);
                    }
                    send_json_resp(fd, 200, "OK", "{\"ok\":true}", 11u);
                }
            }
        }
    } else if (strcmp(req.path, "/api/projects/import") == 0) {
        if (srv->read_only) { send_err_json(fd, 403, "Forbidden", "read-only mode"); }
        else {
            const JsonVal *arr = json_get(v, "items");
            size_t al = json_arr_len(arr);
            if (!arr || arr->type != JSON_ARR || al == 0) {
                send_err_json(fd, 400, "Bad Request", "items array required");
            } else {
                if (al > PROJ_MAX_DISCOVER) al = PROJ_MAX_DISCOVER;
                ProjDiscoverItem *imp = (ProjDiscoverItem *)calloc(al, sizeof(ProjDiscoverItem));
                if (!imp) {
                    send_err_json(fd, 500, "Internal Server Error", "oom");
                } else {
                    size_t valid_n = 0;
                    for (size_t i = 0; i < al; i++) {
                        const JsonVal *it = json_arr_get(arr, i);
                        if (!it || it->type != JSON_OBJ) continue;
                        ProjDiscoverItem *dst = &imp[valid_n];
                        proj_sanitize_text(json_get_str(it, "name", ""), dst->name, sizeof(dst->name));
                        snprintf(dst->source, sizeof(dst->source), "%s", json_get_str(it, "source", "manual"));
                        const JsonVal *farr = json_get(it, "folders");
                        size_t fl = json_arr_len(farr);
                        for (size_t fi = 0; fi < fl && dst->n_folders < PROJ_MAX_FOLDERS; fi++) {
                            const JsonVal *fj = json_arr_get(farr, fi);
                            const char *fp = NULL, *flbl = "";
                            if (fj && fj->type == JSON_STR) fp = fj->u.str.ptr;
                            else if (fj && fj->type == JSON_OBJ) {
                                fp = json_get_str(fj, "path", "");
                                flbl = json_get_str(fj, "label", "");
                            }
                            if (!fp || fp[0] != '/') continue;
                            snprintf(dst->folders[dst->n_folders].path, sizeof(dst->folders[0].path), "%s", fp);
                            proj_sanitize_text(flbl, dst->folders[dst->n_folders].label, sizeof(dst->folders[0].label));
                            dst->n_folders++;
                        }
                        if (dst->n_folders > 0) valid_n++;
                    }
                    size_t imported = projects_import_batch(srv->home_dir, imp, valid_n);
                    free(imp);
                    if (imported > 0 && !ws.active_proj_id[0] && desk_is_home_or_root(ws.cwd, srv->home_dir)) {
                        ProjStore *ps = (ProjStore *)calloc(1u, sizeof(ProjStore));
                        if (ps && projects_load(srv->home_dir, ps) && ps->n > 0) {
                            const ProjRec *ap = &ps->items[0];
                            for (size_t pi = 0; pi < ps->n; pi++) {
                                if (strcmp(ps->items[pi].id, ps->active_id) == 0) { ap = &ps->items[pi]; break; }
                            }
                            const char *fc = ap->folders[ap->active_folder < ap->n_folders ? ap->active_folder : 0].path;
                            char nsd[4096], npid[64] = {0};
                            if (desk_is_existing_dir(fc) && path_join(nsd, sizeof(nsd), fc, ".zaiq")) {
                                (void)store_detect_project_id(fc, npid, sizeof(npid));
                                pthread_mutex_lock(&srv->mu);
                                if (!srv->running && !srv->switching_ws && !srv->active_proj_id[0]) {
                                    snprintf(srv->active_proj_id, sizeof(srv->active_proj_id), "%s", ap->id);
                                    snprintf(srv->cwd, sizeof(srv->cwd), "%s", fc);
                                    snprintf(srv->store_dir, sizeof(srv->store_dir), "%s", nsd);
                                    snprintf(srv->project_id, sizeof(srv->project_id), "%s", npid);
                                    srv->active_chat[0] = '\0';
                                }
                                pthread_mutex_unlock(&srv->mu);
                                desk_ws_record_recent(srv->home_dir, fc);
                            }
                        }
                        free(ps);
                    }
                    Buf b; buf_init(&b);
                    buf_append_f(&b, "{\"ok\":true,\"imported\":%zu}", imported);
                    send_json_resp(fd, 200, "OK", b.data, b.len);
                    buf_free(&b);
                }
            }
        }
    } else if (strcmp(req.path, "/api/chats/new") == 0) {
        if (srv->read_only) { send_err_json(fd, 403, "Forbidden", "read-only mode"); }
        else {
            const char *title = json_get_str(v, "title", "New Chat");
            const JsonVal *gv = json_get(v, "group");
            const JsonVal *tv = json_get(v, "tags");
            const char *grp_opt = (gv && gv->type == JSON_STR) ? gv->u.str.ptr : NULL;
            const char *tptrs[PROJ_MAX_TAGS];
            int n_tags = -1;
            if (tv && tv->type == JSON_ARR) {
                n_tags = 0;
                size_t tl = json_arr_len(tv);
                for (size_t ti = 0; ti < tl && n_tags < (int)PROJ_MAX_TAGS; ti++) {
                    const JsonVal *te = json_arr_get(tv, ti);
                    if (te && te->type == JSON_STR && te->u.str.ptr) tptrs[n_tags++] = te->u.str.ptr;
                }
            }
            SessionMetaRec rec;
            char prov[32], mod[256];
            pthread_mutex_lock(&srv->mu);
            snprintf(prov, sizeof(prov), "%s", srv->provider);
            snprintf(mod, sizeof(mod), "%s", srv->model);
            pthread_mutex_unlock(&srv->mu);
            if (!session_reg_create(srv->home_dir, ws.cwd, ws.store_dir, title, prov, mod, &rec)) {
                send_err_json(fd, 500, "Internal Server Error", "failed creating chat");
            } else {
                pthread_mutex_lock(&srv->mu);
                bool ws_same = (strcmp(srv->store_dir, ws.store_dir) == 0);
                if (ws_same) snprintf(srv->active_chat, sizeof(srv->active_chat), "%s", rec.id);
                pthread_mutex_unlock(&srv->mu);
                if (!ws_same) {
                    (void)session_reg_delete(srv->home_dir, rec.id, ws.store_dir);
                    send_err_json(fd, 409, "Conflict", "workspace switched mid-request; retry");
                } else {
                    if (ws.active_proj_id[0] || grp_opt || n_tags >= 0) {
                        (void)chat_org_set(srv->home_dir, rec.id,
                                           ws.active_proj_id[0] ? ws.active_proj_id : NULL,
                                           grp_opt, n_tags >= 0 ? tptrs : NULL, n_tags, 0);
                    }
                    Buf b; buf_init(&b);
                    buf_append_str(&b, "{\"id\":");
                    buf_append_json_str(&b, rec.id, strlen(rec.id));
                    buf_append_str(&b, ",\"title\":");
                    buf_append_json_str(&b, rec.title, strlen(rec.title));
                    buf_append_ch(&b, '}');
                    send_json_resp(fd, 200, "OK", b.data, b.len);
                    buf_free(&b);
                }
            }
        }
    } else if (strcmp(req.path, "/api/chats/select") == 0) {
        const char *id = json_get_str(v, "id", "");
        if (!session_valid_id(id) && strcmp(id, "default") != 0) {
            send_err_json(fd, 400, "Bad Request", "invalid chat id");
        } else {
            pthread_mutex_lock(&srv->mu);
            snprintf(srv->active_chat, sizeof(srv->active_chat), "%s", id);
            pthread_mutex_unlock(&srv->mu);
            send_json_resp(fd, 200, "OK", "{\"ok\":true}", 11u);
        }
    } else if (strcmp(req.path, "/api/chats/rename") == 0) {
        if (srv->read_only) { send_err_json(fd, 403, "Forbidden", "read-only mode"); }
        else {
            const char *id = json_get_str(v, "id", "");
            const char *nt = json_get_str(v, "title", "");
            if (!session_reg_rename(srv->home_dir, id, nt)) send_err_json(fd, 400, "Bad Request", "failed renaming chat");
            else send_json_resp(fd, 200, "OK", "{\"ok\":true}", 11u);
        }
    } else if (strcmp(req.path, "/api/chats/pin") == 0) {
        if (srv->read_only) { send_err_json(fd, 403, "Forbidden", "read-only mode"); }
        else {
            const char *id = json_get_str(v, "id", "");
            bool pin = json_get_bool(v, "pinned", true);
            if (!session_reg_pin(srv->home_dir, id, pin)) send_err_json(fd, 400, "Bad Request", "failed updating pin");
            else send_json_resp(fd, 200, "OK", "{\"ok\":true}", 11u);
        }
    } else if (strcmp(req.path, "/api/chats/delete") == 0) {
        if (srv->read_only) { send_err_json(fd, 403, "Forbidden", "read-only mode"); }
        else {
            const char *id = json_get_str(v, "id", "");
            char chat_sdir[4096];
            desk_resolve_chat_store(srv->home_dir, ws.store_dir, id, chat_sdir, sizeof(chat_sdir));
            if (!session_reg_delete(srv->home_dir, id, chat_sdir)) {
                send_err_json(fd, 400, "Bad Request", "failed deleting chat");
            } else {
                (void)chat_org_delete(srv->home_dir, id);
                pthread_mutex_lock(&srv->mu);
                if (strcmp(srv->active_chat, id) == 0) srv->active_chat[0] = '\0';
                pthread_mutex_unlock(&srv->mu);
                send_json_resp(fd, 200, "OK", "{\"ok\":true}", 11u);
            }
        }
    } else if (strcmp(req.path, "/api/chats/organize") == 0) {
        if (srv->read_only) { send_err_json(fd, 403, "Forbidden", "read-only mode"); }
        else {
            const char *id = json_get_str(v, "id", "");
            if (!id[0] || (strcmp(id, "default") != 0 && !session_valid_id(id))) {
                send_err_json(fd, 400, "Bad Request", "invalid chat id");
            } else {
                const JsonVal *pv = json_get(v, "project_id");
                const JsonVal *gv = json_get(v, "group");
                const JsonVal *tv = json_get(v, "tags");
                const JsonVal *av = json_get(v, "archived");
                const char *pid_opt = (pv && pv->type == JSON_STR) ? pv->u.str.ptr : NULL;
                const char *grp_opt = (gv && gv->type == JSON_STR) ? gv->u.str.ptr : NULL;
                int arch_opt = (av && av->type == JSON_BOOL) ? (av->u.b ? 1 : 0) : -1;
                if (pid_opt && pid_opt[0] && !desk_proj_id_exists(srv->home_dir, pid_opt)) {
                    send_err_json(fd, 400, "Bad Request", "target project_id not found");
                } else {
                    bool active_run_conflict = false;
                    if ((pid_opt && pid_opt[0]) || arch_opt == 1) {
                        pthread_mutex_lock(&srv->mu);
                        bool leaves = (arch_opt == 1) ||
                                      (pid_opt && pid_opt[0] && strcmp(pid_opt, srv->active_proj_id) != 0);
                        if (leaves && srv->running && strcmp(srv->active_chat, id) == 0) {
                            active_run_conflict = true;
                        }
                        pthread_mutex_unlock(&srv->mu);
                    }
                    if (active_run_conflict) {
                        send_err_json(fd, 409, "Conflict", "cannot move or archive active chat while agent is running");
                    } else {
                        const char *tptrs[PROJ_MAX_TAGS];
                        int n_tags = -1;
                        if (tv && tv->type == JSON_ARR) {
                            n_tags = 0;
                            size_t tl = json_arr_len(tv);
                            for (size_t ti = 0; ti < tl && n_tags < (int)PROJ_MAX_TAGS; ti++) {
                                const JsonVal *te = json_arr_get(tv, ti);
                                if (te && te->type == JSON_STR && te->u.str.ptr) tptrs[n_tags++] = te->u.str.ptr;
                            }
                        }
                        /* Preserve or attach active project_id so group renames remain strictly project-scoped */
                        const char *eff_pid = pid_opt;
                        if (!eff_pid && ws.active_proj_id[0]) {
                            ChatOrgMap cm = {0};
                            (void)chat_org_load(srv->home_dir, &cm);
                            const ChatOrgRec *ex = chat_org_find(&cm, id);
                            if (!ex || !ex->project_id[0]) eff_pid = ws.active_proj_id;
                            chat_org_free(&cm);
                        }
                        if (!chat_org_set(srv->home_dir, id, eff_pid, grp_opt,
                                          n_tags >= 0 ? tptrs : NULL, n_tags, arch_opt)) {
                            send_err_json(fd, 400, "Bad Request", "failed organizing chat");
                        } else {
                            if ((pid_opt && pid_opt[0]) || arch_opt == 1) {
                                pthread_mutex_lock(&srv->mu);
                                bool leaves = (arch_opt == 1) ||
                                              (pid_opt && pid_opt[0] && strcmp(pid_opt, srv->active_proj_id) != 0);
                                if (leaves && !srv->running && strcmp(srv->active_chat, id) == 0) {
                                    srv->active_chat[0] = '\0';
                                }
                                pthread_mutex_unlock(&srv->mu);
                            }
                            send_json_resp(fd, 200, "OK", "{\"ok\":true}", 11u);
                        }
                    }
                }
            }
        }
    } else if (strcmp(req.path, "/api/chats/batch") == 0) {
        if (srv->read_only) { send_err_json(fd, 403, "Forbidden", "read-only mode"); }
        else {
            const JsonVal *iarr = json_get(v, "ids");
            size_t il = json_arr_len(iarr);
            if (!iarr || iarr->type != JSON_ARR || il == 0 || il > 64u) {
                send_err_json(fd, 400, "Bad Request", "ids array (1..64) required");
            } else {
                const char *id_ptrs[64];
                size_t ni = 0;
                for (size_t i = 0; i < il && ni < 64u; i++) {
                    const JsonVal *ie = json_arr_get(iarr, i);
                    if (ie && ie->type == JSON_STR && ie->u.str.ptr && ie->u.str.ptr[0]) {
                        id_ptrs[ni++] = ie->u.str.ptr;
                    }
                }
                const JsonVal *pv = json_get(v, "project_id");
                const JsonVal *gv = json_get(v, "group");
                const JsonVal *tv = json_get(v, "add_tag");
                const JsonVal *tarr = json_get(v, "add_tags");
                const JsonVal *av = json_get(v, "archived");
                const char *pid_opt = (pv && pv->type == JSON_STR) ? pv->u.str.ptr : NULL;
                const char *grp_opt = (gv && gv->type == JSON_STR) ? gv->u.str.ptr : NULL;
                const char *tag_opt = (tv && tv->type == JSON_STR) ? tv->u.str.ptr : NULL;
                int arch_opt = (av && av->type == JSON_BOOL) ? (av->u.b ? 1 : 0) : -1;
                if (pid_opt && pid_opt[0] && !desk_proj_id_exists(srv->home_dir, pid_opt)) {
                    send_err_json(fd, 400, "Bad Request", "target project_id not found");
                } else {
                    bool active_run_conflict = false;
                    if ((pid_opt && pid_opt[0]) || arch_opt == 1) {
                        pthread_mutex_lock(&srv->mu);
                        bool leaves = (arch_opt == 1) ||
                                      (pid_opt && pid_opt[0] && strcmp(pid_opt, srv->active_proj_id) != 0);
                        if (leaves && srv->running && srv->active_chat[0]) {
                            for (size_t i = 0; i < ni; i++) {
                                if (strcmp(srv->active_chat, id_ptrs[i]) == 0) {
                                    active_run_conflict = true;
                                    break;
                                }
                            }
                        }
                        pthread_mutex_unlock(&srv->mu);
                    }
                    if (active_run_conflict) {
                        send_err_json(fd, 409, "Conflict", "cannot move or archive active chat while agent is running");
                    } else {
                        /* Preserve each chat's existing project_id when project_id is omitted (NOTE-5). */
                        const char *add_list[PROJ_MAX_TAGS];
                        size_t n_add = 0;
                        if (tag_opt && tag_opt[0]) add_list[n_add++] = tag_opt;
                        if (tarr && tarr->type == JSON_ARR) {
                            size_t tl = json_arr_len(tarr);
                            for (size_t ti = 0; ti < tl && n_add < PROJ_MAX_TAGS; ti++) {
                                const JsonVal *te = json_arr_get(tarr, ti);
                                if (te && te->type == JSON_STR && te->u.str.ptr && te->u.str.ptr[0]) {
                                    add_list[n_add++] = te->u.str.ptr;
                                }
                            }
                        }
                        bool bok = false;
                        if (n_add == 0) {
                            bok = chat_org_batch(srv->home_dir, id_ptrs, ni, pid_opt, grp_opt, NULL, arch_opt);
                        } else {
                            bok = true;
                            for (size_t ti = 0; ti < n_add && bok; ti++) {
                                bok = chat_org_batch(srv->home_dir, id_ptrs, ni,
                                                     ti == 0 ? pid_opt : NULL,
                                                     ti == 0 ? grp_opt : NULL,
                                                     add_list[ti],
                                                     ti == 0 ? arch_opt : -1);
                            }
                        }
                        if (!bok) {
                            send_err_json(fd, 400, "Bad Request", "failed batch organizing chats");
                        } else {
                            if ((pid_opt && pid_opt[0]) || arch_opt == 1) {
                                pthread_mutex_lock(&srv->mu);
                                bool leaves = (arch_opt == 1) ||
                                              (pid_opt && pid_opt[0] && strcmp(pid_opt, srv->active_proj_id) != 0);
                                if (leaves && !srv->running && srv->active_chat[0]) {
                                    for (size_t i = 0; i < ni; i++) {
                                        if (strcmp(srv->active_chat, id_ptrs[i]) == 0) {
                                            srv->active_chat[0] = '\0';
                                            break;
                                        }
                                    }
                                }
                                pthread_mutex_unlock(&srv->mu);
                            }
                            send_json_resp(fd, 200, "OK", "{\"ok\":true}", 11u);
                        }
                    }
                }
            }
        }
    } else if (strcmp(req.path, "/api/chats/group/rename") == 0) {
        if (srv->read_only) { send_err_json(fd, 403, "Forbidden", "read-only mode"); }
        else {
            const char *og = json_get_str(v, "old_group", "");
            const char *ng = json_get_str(v, "new_group", "");
            const char *pid = json_get_str(v, "project_id", "");
            const char *scope_p = pid[0] ? pid : ws.active_proj_id;
            if (!og[0] || !chat_org_rename_group(srv->home_dir, scope_p[0] ? scope_p : NULL, og, ng)) {
                send_err_json(fd, 400, "Bad Request", "failed renaming chat group");
            } else {
                send_json_resp(fd, 200, "OK", "{\"ok\":true}", 11u);
            }
        }
    } else if (strcmp(req.path, "/api/chats/merge") == 0) {
        handle_api_chats_merge(srv, &ws, v, fd);
    } else if (strcmp(req.path, "/api/chat/send") == 0) {
        if (srv->read_only) {
            send_err_json(fd, 403, "Forbidden", "chat execution disabled in read-only mode");
        } else {
            const char *cid = json_get_str(v, "chat_id", "");
            const char *prompt = json_get_str(v, "prompt", "");
            const char *img_url = json_get_str(v, "image_data_url", "");
            if (!prompt[0] && !img_url[0]) {
                send_err_json(fd, 400, "Bad Request", "prompt required");
            } else if (cid[0] && strcmp(cid, "default") != 0 && !session_valid_id(cid)) {
                send_err_json(fd, 400, "Bad Request", "invalid chat_id");
            } else {
                /* Resolve target chat's store BEFORE acquiring srv->mu (zero blocking flock under mutex, zero cross-folder image leak!). */
                char target_cid[64];
                snprintf(target_cid, sizeof(target_cid), "%s",
                         cid[0] ? cid : (ws.active_chat[0] ? ws.active_chat : "default"));
                char target_sdir[4096];
                desk_resolve_chat_store(srv->home_dir, ws.store_dir, target_cid, target_sdir, sizeof(target_sdir));

                char saved_img[4096] = {0};
                if (img_url[0] && !save_pasted_data_url(target_sdir, img_url, saved_img, sizeof(saved_img))) {
                    send_err_json(fd, 400, "Bad Request", "invalid or unsafe pasted image data URL");
                } else {
                    pthread_mutex_lock(&srv->mu);
                    /* S38-R2-B3(a): Loop until any completed worker is joined so concurrent requests never leak worker_tid! */
                    while (!srv->running && srv->worker_started) {
                        pthread_t old_t = srv->worker_tid;
                        srv->worker_started = false;
                        pthread_mutex_unlock(&srv->mu);
                        pthread_join(old_t, NULL);
                        pthread_mutex_lock(&srv->mu);
                    }
                    if (srv->switching_ws || strcmp(srv->store_dir, ws.store_dir) != 0 ||
                        (!cid[0] && strcmp(srv->active_chat, ws.active_chat) != 0)) {
                        pthread_mutex_unlock(&srv->mu);
                        unlink_desk_temp_image(target_sdir, saved_img);
                        send_err_json(fd, 409, "Conflict", "workspace or active chat switched mid-request; retry");
                    } else if (srv->running) {
                        pthread_mutex_unlock(&srv->mu);
                        unlink_desk_temp_image(target_sdir, saved_img);
                        send_err_json(fd, 409, "Conflict", "agent already running (use /api/chat/steer or /api/chat/cancel)");
                    } else {
                        ChatRunArgs *ca = (ChatRunArgs *)calloc(1u, sizeof(ChatRunArgs));
                        if (!ca) {
                            pthread_mutex_unlock(&srv->mu);
                            unlink_desk_temp_image(target_sdir, saved_img);
                            send_err_json(fd, 500, "Internal Server Error", "oom");
                        } else {
                            ca->srv = srv;
                            snprintf(ca->cwd, sizeof(ca->cwd), "%s", srv->cwd);
                            snprintf(ca->chat_id, sizeof(ca->chat_id), "%s", target_cid);
                            snprintf(ca->store_dir, sizeof(ca->store_dir), "%s", target_sdir);
                            ca->keep_reg_cwd = (strcmp(target_sdir, srv->store_dir) != 0);
                            snprintf(ca->prompt, sizeof(ca->prompt), "%s",
                                     prompt[0] ? prompt : "Inspect attached image.");
                            if (saved_img[0]) snprintf(ca->image_path, sizeof(ca->image_path), "%s", saved_img);
                            srv->running = true;
                            atomic_store(&srv->run_cancel, 0);
                            if (core_thread_create(&srv->worker_tid, chat_worker_thread, ca) == 0) {
                                srv->worker_started = true;
                                pthread_mutex_unlock(&srv->mu);
                                send_json_resp(fd, 200, "OK", "{\"started\":true}", 16u);
                            } else {
                                srv->running = false;
                                pthread_mutex_unlock(&srv->mu);
                                unlink_desk_temp_image(target_sdir, saved_img);
                                free(ca);
                                send_err_json(fd, 500, "Internal Server Error", "failed starting worker thread");
                            }
                        }
                    }
                }
            }
        }
    } else if (strcmp(req.path, "/api/chat/steer") == 0) {
        if (srv->read_only) { send_err_json(fd, 403, "Forbidden", "read-only mode"); }
        else {
            const char *msg = json_get_str(v, "message", "");
            char line[1024];
            web_sanitize_line(msg, strlen(msg), line, sizeof(line));
            char scid[64] = {0};
            char steer_sdir[4096] = {0};
            pthread_mutex_lock(&srv->mu);
            bool running = srv->running;
            if (srv->steer_chat_id[0]) snprintf(scid, sizeof(scid), "%s", srv->steer_chat_id);
            snprintf(steer_sdir, sizeof(steer_sdir), "%s",
                     srv->steer_store_dir[0] ? srv->steer_store_dir : srv->store_dir);
            pthread_mutex_unlock(&srv->mu);
            if (!running || !line[0] || !scid[0]) {
                send_err_json(fd, 400, "Bad Request", "no active run or empty steer message");
            } else {
                int sdfd = desk_open_store_subdir_nofollow(steer_sdir, "sessions", true, 0700);
                if (sdfd < 0) {
                    send_err_json(fd, 500, "Internal Server Error", "unsafe sessions directory");
                } else {
                    char sfname[80];
                    snprintf(sfname, sizeof(sfname), ".steer_%s", scid);
                    int sfd = openat(sdfd, sfname, O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW | O_CLOEXEC, 0600);
                    close(sdfd);
                    if (sfd >= 0) {
                        struct stat st;
                        bool safe = (fstat(sfd, &st) == 0 && S_ISREG(st.st_mode) &&
                                     st.st_uid == geteuid() && (st.st_mode & 0077u) == 0);
                        if (safe && flock(sfd, LOCK_EX) == 0) {
                            Buf out; buf_init(&out);
                            buf_append_f(&out, "%s\n", line);
                            bool wok = write_all_fd(sfd, out.data, out.len);
                            (void)flock(sfd, LOCK_UN);
                            buf_free(&out);
                            close(sfd);
                            if (wok) {
                                sse_broadcast_text(srv, "steer", line);
                                send_json_resp(fd, 200, "OK", "{\"queued\":true}", 15u);
                            } else {
                                send_err_json(fd, 500, "Internal Server Error", "failed writing steer queue");
                            }
                        } else {
                            close(sfd);
                            send_err_json(fd, 500, "Internal Server Error", "unsafe steer queue file");
                        }
                    } else {
                        send_err_json(fd, 500, "Internal Server Error", "failed writing steer queue");
                    }
                }
            }
        }
    } else if (strcmp(req.path, "/api/chat/cancel") == 0) {
        atomic_store(&srv->run_cancel, 1);
        pthread_mutex_lock(&srv->proc_mu);
        kill_pgid_safe(srv->child_pgid);
        pthread_mutex_unlock(&srv->proc_mu);
        send_json_resp(fd, 200, "OK", "{\"cancelled\":true}", 18u);
    } else if (strcmp(req.path, "/api/config") == 0) {
        if (srv->read_only) { send_err_json(fd, 403, "Forbidden", "read-only mode"); }
        else {
            const char *prov = json_get_str(v, "provider", "");
            const char *mod  = json_get_str(v, "model", "");
            const char *eff  = json_get_str(v, "effort", "");
            if (prov[0] && strcmp(prov, "agy") != 0 && strcmp(prov, "openai") != 0 &&
                strcmp(prov, "openrouter") != 0 && strcmp(prov, "custom") != 0 && strcmp(prov, "codex") != 0) {
                send_err_json(fd, 400, "Bad Request", "invalid provider");
            } else if (mod[0] && !safe_cli_arg(mod)) {
                send_err_json(fd, 400, "Bad Request", "invalid model name");
            } else if (eff[0] && !safe_cli_arg(eff)) {
                send_err_json(fd, 400, "Bad Request", "invalid effort");
            } else {
                /* A3: Serialize load-modify-save under srv->mu to avoid lost updates on concurrent POST /api/config. */
                pthread_mutex_lock(&srv->mu);
                ExtUserPrefs pr;
                (void)ext_prefs_load(srv->home_dir, &pr);
                if (prov[0]) {
                    snprintf(srv->provider, sizeof(srv->provider), "%s", prov);
                    copy_single_line_utf8(pr.provider, sizeof(pr.provider), prov, strlen(prov));
                    if (!mod[0]) {
                        const char *pm = provider_pick_model(&pr, prov);
                        copy_single_line_utf8(srv->model, sizeof(srv->model), pm, strlen(pm));
                    }
                }
                if (mod[0]) {
                    snprintf(srv->model, sizeof(srv->model), "%s", mod);
                    if (strcmp(srv->provider, "agy") == 0) copy_single_line_utf8(pr.agy_model, sizeof(pr.agy_model), mod, strlen(mod));
                    else if (strcmp(srv->provider, "openai") == 0) copy_single_line_utf8(pr.openai_model, sizeof(pr.openai_model), mod, strlen(mod));
                    else if (strcmp(srv->provider, "custom") == 0) copy_single_line_utf8(pr.custom_model, sizeof(pr.custom_model), mod, strlen(mod));
                    else if (strcmp(srv->provider, "codex") == 0) copy_single_line_utf8(pr.codex_model, sizeof(pr.codex_model), mod, strlen(mod));
                    else copy_single_line_utf8(pr.openrouter_model, sizeof(pr.openrouter_model), mod, strlen(mod));
                }
                if (eff[0]) { snprintf(srv->effort, sizeof(srv->effort), "%s", eff); copy_single_line_utf8(pr.effort, sizeof(pr.effort), eff, strlen(eff)); }
                (void)ext_prefs_save(srv->home_dir, &pr, NULL, 0);
                pthread_mutex_unlock(&srv->mu);
                send_json_resp(fd, 200, "OK", "{\"ok\":true}", 11u);
            }
        }
    } else if (strcmp(req.path, "/api/subagents/run") == 0) {
        if (srv->read_only) { send_err_json(fd, 403, "Forbidden", "subagent pool disabled in read-only mode"); }
        else {
            const JsonVal *tarr = json_get(v, "tasks");
            size_t nt = json_arr_len(tarr);
            if (nt == 0 || nt > 4u) {
                send_err_json(fd, 400, "Bad Request", "tasks array must have 1..4 workers");
            } else {
                SubagentSpec specs[4];
                memset(specs, 0, sizeof(specs));
                size_t valid_n = 0;
                for (size_t i = 0; i < nt; i++) {
                    const JsonVal *it = json_arr_get(tarr, i);
                    const char *rl = it ? json_get_str(it, "role", "worker") : "worker";
                    const char *pr = it ? json_get_str(it, "prompt", "") : "";
                    if (!pr[0]) continue;
                    copy_single_line_utf8(specs[valid_n].name, sizeof(specs[valid_n].name), rl, strlen(rl));
                    snprintf(specs[valid_n].prompt, sizeof(specs[valid_n].prompt), "%s", pr);
                    specs[valid_n].read_only = json_get_bool(it, "ro", true);
                    valid_n++;
                }
                if (valid_n == 0) {
                    send_err_json(fd, 400, "Bad Request", "at least one non-empty worker prompt required");
                } else {
                    char s_prov[32], s_mod[256], s_eff[24];
                    pthread_mutex_lock(&srv->mu);
                    snprintf(s_prov, sizeof(s_prov), "%s", srv->provider);
                    snprintf(s_mod, sizeof(s_mod), "%s", srv->model);
                    snprintf(s_eff, sizeof(s_eff), "%s", srv->effort);
                    pthread_mutex_unlock(&srv->mu);
                    SubagentCfg scfg;
                    memset(&scfg, 0, sizeof(scfg));
                    scfg.zaiq_bin = srv->self_exe;
                    scfg.provider = s_prov;
                    scfg.model = s_mod;
                    scfg.effort = s_eff;
                    scfg.store_dir = ws.store_dir;
                    scfg.home_dir = srv->home_dir;
                    scfg.cwd = ws.cwd;
                    scfg.max_parallel = valid_n;
                    scfg.timeout_sec = 120;
                    SubagentResult res[4];
                    subagent_results_init(res, valid_n);
                    Store pst;
                    bool has_pst = store_open(&pst, ws.store_dir);
                    CompactCfg ccfg; compact_cfg_init(&ccfg);
                    char serr[256] = {0};
                    (void)subagent_run_batch(&scfg, specs, valid_n, has_pst ? &pst : NULL, &ccfg,
                                             &srv->stop_sig, NULL, NULL, res, serr, sizeof(serr));
                    if (has_pst) store_close(&pst);
                    Buf b; buf_init(&b);
                    buf_append_str(&b, "{\"workers\":[");
                    for (size_t i = 0; i < valid_n; i++) {
                        if (i > 0) buf_append_ch(&b, ',');
                        buf_append_str(&b, "{\"role\":");
                        buf_append_json_str(&b, res[i].name, strlen(res[i].name));
                        buf_append_f(&b, ",\"ok\":%s,\"dt_ms\":%llu,\"output\":",
                                     res[i].ok ? "true" : "false", (unsigned long long)res[i].dt_ms);
                        buf_append_json_str(&b, res[i].output.data ? res[i].output.data : "", res[i].output.len);
                        buf_append_str(&b, ",\"err\":");
                        buf_append_json_str(&b, res[i].err, strlen(res[i].err));
                        buf_append_ch(&b, '}');
                    }
                    buf_append_str(&b, "]}");
                    sse_broadcast(srv, "subagent", b.data);
                    send_json_resp(fd, 200, "OK", b.data, b.len);
                    buf_free(&b);
                    subagent_results_free(res, valid_n);
                }
            }
        }
    } else if (strcmp(req.path, "/api/memory/review") == 0) {
        if (srv->read_only) { send_err_json(fd, 403, "Forbidden", "read-only mode"); }
        else {
            const char *ref = json_get_str(v, "id", "");
            uint64_t mid = 0;
            if (!parse_strict_prefixed_id(ref, 'G', &mid)) {
                send_err_json(fd, 400, "Bad Request", "invalid global memory id");
            } else {
                Store gs;
                bool ok = store_open_global(&gs, srv->home_dir);
                if (ok) { ok = store_mem_mark_reviewed(&gs, mid); store_close(&gs); }
                if (ok) send_json_resp(fd, 200, "OK", "{\"ok\":true}", 11u);
                else send_err_json(fd, 404, "Not Found", "global memory not found");
            }
        }
    } else if (strcmp(req.path, "/api/graph/build") == 0) {
        CodeGraph cg; codegraph_init(&cg);
        CgBuildStats st;
        char gerr[256] = {0};
        if (!codegraph_build(&cg, ws.cwd, ws.store_dir, srv->read_only, &srv->stop_sig, &st, gerr, sizeof(gerr))) {
            send_err_json(fd, 500, "Internal Server Error", gerr[0] ? gerr : "build failed");
        } else {
            Buf b; buf_init(&b);
            buf_append_f(&b, "{\"files\":%u,\"reused\":%u,\"parsed\":%u,\"symbols\":%u,\"edges\":%u,\"dt_ms\":%llu}",
                         st.files_scanned, st.files_reused, st.files_parsed,
                         st.sym_count, st.edge_count, (unsigned long long)st.dt_ms);
            send_json_resp(fd, 200, "OK", b.data, b.len);
            buf_free(&b);
        }
        codegraph_close(&cg);
    } else if (strcmp(req.path, "/api/crons/add") == 0) {
        if (srv->read_only) { send_err_json(fd, 403, "Forbidden", "read-only mode"); }
        else {
            CronJob j; memset(&j, 0, sizeof(j));
            const char *id = json_get_str(v, "id", "");
            const char *ex = json_get_str(v, "expr", "");
            const char *pr = json_get_str(v, "prompt", "");
            copy_single_line_utf8(j.id, sizeof(j.id), id, strlen(id));
            copy_single_line_utf8(j.expr, sizeof(j.expr), ex, strlen(ex));
            copy_single_line_utf8(j.prompt, sizeof(j.prompt), pr, strlen(pr));
            copy_single_line_utf8(j.cwd, sizeof(j.cwd), ws.cwd, strlen(ws.cwd));
            snprintf(j.mode, sizeof(j.mode), "chat");
            j.read_only = json_get_bool(v, "read_only", true);
            j.enabled = true;
            j.timeout_sec = CRON_DEFAULT_TO;
            j.max_tokens = CRON_DEFAULT_TOK;
            char cerr[256] = {0};
            if (!cron_add(srv->home_dir, &j, cerr, sizeof(cerr))) {
                send_err_json(fd, 400, "Bad Request", cerr[0] ? cerr : "invalid cron job");
            } else {
                send_json_resp(fd, 200, "OK", "{\"ok\":true}", 11u);
            }
        }
    } else if (strcmp(req.path, "/api/crons/toggle") == 0) {
        if (srv->read_only) { send_err_json(fd, 403, "Forbidden", "read-only mode"); }
        else {
            const char *id = json_get_str(v, "id", "");
            bool en = json_get_bool(v, "enabled", true);
            char cerr[256] = {0};
            if (!cron_set_enabled(srv->home_dir, id, en, cerr, sizeof(cerr))) send_err_json(fd, 400, "Bad Request", cerr[0] ? cerr : "toggle failed");
            else send_json_resp(fd, 200, "OK", "{\"ok\":true}", 11u);
        }
    } else if (strcmp(req.path, "/api/crons/run") == 0) {
        if (srv->read_only) { send_err_json(fd, 403, "Forbidden", "cron execution disabled in read-only mode"); }
        else {
            const char *id = json_get_str(v, "id", "");
            Buf out; buf_init(&out);
            char cerr[256] = {0};
            bool ok = cron_run_job(srv->home_dir, id, srv->self_exe, &srv->stop_sig, &out, cerr, sizeof(cerr));
            if (!ok) {
                send_err_json(fd, 400, "Bad Request", cerr[0] ? cerr : "cron run failed");
            } else {
                Buf b; buf_init(&b);
                buf_append_str(&b, "{\"ok\":true,\"output\":");
                buf_append_json_str(&b, out.data ? out.data : "", out.len);
                buf_append_ch(&b, '}');
                send_json_resp(fd, 200, "OK", b.data, b.len);
                buf_free(&b);
            }
            buf_free(&out);
        }
    } else if (strcmp(req.path, "/api/crons/rm") == 0) {
        if (srv->read_only) { send_err_json(fd, 403, "Forbidden", "read-only mode"); }
        else {
            const char *id = json_get_str(v, "id", "");
            char cerr[256] = {0};
            if (!cron_remove(srv->home_dir, id, cerr, sizeof(cerr))) send_err_json(fd, 400, "Bad Request", cerr[0] ? cerr : "remove failed");
            else send_json_resp(fd, 200, "OK", "{\"ok\":true}", 11u);
        }
    } else if (strcmp(req.path, "/api/odd/mode") == 0) {
        if (srv->read_only) { send_err_json(fd, 403, "Forbidden", "read-only mode"); }
        else {
            const char *ms = json_get_str(v, "mode", "");
            OddMode m = ODD_MODE_AUTO;
            if (!odd_mode_from_str(ms, &m)) {
                send_err_json(fd, 400, "Bad Request", "mode must be fast, auto, or strict");
            } else {
                OddEngine odd;
                (void)odd_load_in_repo(&odd, ws.store_dir, ws.cwd);
                (void)odd_set_mode(&odd, m);
                send_json_resp(fd, 200, "OK", "{\"ok\":true}", 11u);
            }
        }
    } else if (strcmp(req.path, "/api/odd/init") == 0) {
        if (srv->read_only) { send_err_json(fd, 403, "Forbidden", "read-only mode"); }
        else {
            const char *slug = json_get_str(v, "slug", "");
            const char *title = json_get_str(v, "title", "");
            OddEngine odd;
            (void)odd_load_in_repo(&odd, ws.store_dir, ws.cwd);
            char oerr[256] = {0};
            if (!odd_feature_init(&odd, ws.cwd, slug, title, title, oerr, sizeof(oerr))) {
                send_err_json(fd, 400, "Bad Request", oerr[0] ? oerr : "failed initializing ODD feature");
            } else {
                send_json_resp(fd, 200, "OK", "{\"ok\":true}", 11u);
            }
        }
    } else if (strcmp(req.path, "/api/odd/classify") == 0) {
        OddEngine odd;
        (void)odd_load_in_repo(&odd, ws.store_dir, ws.cwd);
        uint32_t mask = srv->read_only
            ? odd_classify_git_diff_ro(ws.cwd, &srv->stop_sig, odd.risk_reason, sizeof(odd.risk_reason), NULL)
            : odd_classify_git_diff(&odd, ws.cwd, &srv->stop_sig);
        char rbuf[160];
        odd_risk_format(mask, rbuf, sizeof(rbuf));
        Buf b; buf_init(&b);
        buf_append_str(&b, "{\"risk\":");
        buf_append_json_str(&b, rbuf, strlen(rbuf));
        buf_append_ch(&b, '}');
        send_json_resp(fd, 200, "OK", b.data, b.len);
        buf_free(&b);
    } else if (strcmp(req.path, "/api/migrate/run") == 0) {
        const char *src_s = json_get_str(v, "source", "all");
        bool apply = json_get_bool(v, "apply", false);
        if (apply && srv->read_only) {
            send_err_json(fd, 403, "Forbidden", "migration apply disabled in read-only mode");
        } else {
            MigrateSource msrc = MIG_SRC_ALL;
            if (!migrate_parse_source(src_s, &msrc)) {
                send_err_json(fd, 400, "Bad Request", "invalid migration source");
            } else {
                MigrateOpts mopts;
                migrate_opts_init(&mopts);
                mopts.dry_run = !apply;
                mopts.home_dir = srv->home_dir;
                MigrateReport rep;
                memset(&rep, 0, sizeof(rep));
                Buf mlog; buf_init(&mlog);
                bool ok = migrate_run(msrc, &mopts, &srv->stop_sig, &rep, &mlog);
                Buf b; buf_init(&b);
                buf_append_f(&b, "{\"ok\":%s,\"dry_run\":%s,\"skills\":%zu,\"rules\":%zu,\"mcps\":%zu,\"memories\":%zu,\"dt_ms\":%llu,\"report\":",
                             ok ? "true" : "false", apply ? "false" : "true",
                             rep.skills_imported, rep.rules_imported, rep.mcps_imported,
                             rep.engram_imported, (unsigned long long)rep.dt_ms);
                buf_append_json_str(&b, mlog.data ? mlog.data : "", mlog.len);
                buf_append_ch(&b, '}');
                send_json_resp(fd, 200, "OK", b.data, b.len);
                buf_free(&b);
                buf_free(&mlog);
            }
        }
    } else {
        send_err_json(fd, 404, "Not Found", "route not found");
    }

    arena_free(&a);
    http_req_free(&req);
}

/* ---- Bounded Connection Pool & Accept Thread (Zero FD-reuse close/shutdown races!) ---- */

static void *conn_thread_fn(void *arg) {
    ConnSlot *slot = (ConnSlot *)arg;
    DesktopServer *srv = slot->srv;
    int fd = slot->fd;
    handle_client_request(srv, fd);

    /* Clear slot->fd under srv->mu BEFORE close(fd) so stop() can never shutdown() a recycled FD! */
    pthread_mutex_lock(&srv->mu);
    slot->fd = -1;
    slot->finished = true;
    pthread_mutex_unlock(&srv->mu);
    close(fd);
    return NULL;
}

static void reap_finished_conns(DesktopServer *srv) {
    for (int i = 0; i < DESKTOP_MAX_CONNS; i++) {
        pthread_t tid;
        bool need_join = false;
        pthread_mutex_lock(&srv->mu);
        if (srv->conns[i].active && srv->conns[i].finished) {
            tid = srv->conns[i].tid;
            srv->conns[i].active = false;
            srv->conns[i].finished = false;
            need_join = true;
        }
        pthread_mutex_unlock(&srv->mu);
        if (need_join) pthread_join(tid, NULL);
    }
}

static void *accept_thread_fn(void *arg) {
    DesktopServer *srv = (DesktopServer *)arg;
    while (!atomic_load(&srv->stop)) {
        reap_finished_conns(srv);
        struct pollfd pfds[2] = {
            { .fd = srv->listen_fd,    .events = POLLIN },
            { .fd = srv->wake_pipe[0], .events = POLLIN }
        };
        int pr = poll(pfds, 2, 250);
        if (atomic_load(&srv->stop)) break;
        if (pr <= 0) continue;
        if (!(pfds[0].revents & POLLIN)) continue;

        struct sockaddr_in caddr;
        socklen_t clen = sizeof(caddr);
        int cfd = accept(srv->listen_fd, (struct sockaddr *)&caddr, &clen);
        if (cfd < 0) continue;
        (void)fcntl(cfd, F_SETFD, FD_CLOEXEC);

        if (caddr.sin_family != AF_INET || caddr.sin_addr.s_addr != htonl(INADDR_LOOPBACK)) {
            close(cfd);
            continue;
        }

        int free_i = -1;
        for (int attempt = 0; attempt < 2 && free_i < 0; attempt++) {
            if (attempt == 1) reap_finished_conns(srv);
            pthread_mutex_lock(&srv->mu);
            if (!atomic_load(&srv->stop)) {
                for (int i = 0; i < DESKTOP_MAX_CONNS; i++) {
                    if (!srv->conns[i].active) {
                        srv->conns[i].active = true;
                        srv->conns[i].finished = false;
                        srv->conns[i].fd = cfd;
                        srv->conns[i].srv = srv;
                        free_i = i;
                        break;
                    }
                }
            }
            pthread_mutex_unlock(&srv->mu);
        }

        if (free_i < 0) {
            if (!atomic_load(&srv->stop)) {
                struct timeval tv1 = { .tv_sec = 1, .tv_usec = 0 };
                (void)setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &tv1, sizeof(tv1));
#ifdef SO_NOSIGPIPE
                int one = 1;
                (void)setsockopt(cfd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
                send_err_json(cfd, 503, "Service Unavailable", "too many concurrent connections");
            }
            close(cfd);
            continue;
        }
        if (core_thread_create(&srv->conns[free_i].tid, conn_thread_fn, &srv->conns[free_i]) != 0) {
            pthread_mutex_lock(&srv->mu);
            srv->conns[free_i].active = false;
            srv->conns[free_i].fd = -1;
            pthread_mutex_unlock(&srv->mu);
            close(cfd);
        }
    }
    return NULL;
}

static void resolve_self_exe_path(const char *override_exe, char *out, size_t cap) {
    out[0] = '\0';
    if (override_exe && override_exe[0] && core_resolve_exec(override_exe, out, cap)) {
        return;
    }
    char raw[PATH_MAX];
    raw[0] = '\0';
#ifdef __APPLE__
    uint32_t sz = (uint32_t)sizeof(raw);
    if (_NSGetExecutablePath(raw, &sz) != 0) raw[0] = '\0';
#else
    ssize_t n = readlink("/proc/self/exe", raw, sizeof(raw) - 1u);
    if (n > 0) raw[n] = '\0';
#endif
    const char *src = raw[0] ? raw : ((override_exe && override_exe[0]) ? override_exe : "zaiq");
    if (!core_resolve_exec(src, out, cap)) {
        snprintf(out, cap, "%s", src);
    }
}

/* ---- Public Server Lifecycle & Frameless OS Window Launcher ---- */

DesktopServer *desktop_server_start(const DesktopCfg *cfg, char *err_out, size_t err_cap) {
    if (err_out && err_cap) err_out[0] = '\0';
    DesktopServer *srv = (DesktopServer *)calloc(1u, sizeof(DesktopServer));
    if (!srv) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "oom");
        return NULL;
    }
    srv->listen_fd = -1;
    srv->wake_pipe[0] = -1;
    srv->wake_pipe[1] = -1;
    for (int i = 0; i < DESKTOP_MAX_CONNS; i++) srv->conns[i].fd = -1;
    for (int i = 0; i < DESKTOP_MAX_SSE; i++) {
        srv->subs[i].wake_fd[0] = -1;
        srv->subs[i].wake_fd[1] = -1;
    }

    /* Fail-closed 256-bit CSPRNG permanent token + separate single-use 120s launch code! */
    if (!random_hex_token(srv->auth_token, 32u) || strlen(srv->auth_token) != 64u ||
        !random_hex_token(srv->launch_code, 32u) || strlen(srv->launch_code) != 64u) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "CSPRNG failed generating 256-bit auth secrets");
        wipe_bytes(srv->auth_token, sizeof(srv->auth_token));
        wipe_bytes(srv->launch_code, sizeof(srv->launch_code));
        free(srv);
        return NULL;
    }
    srv->launch_expires = now_mono_ns() + DESKTOP_LAUNCH_TTL_SEC * 1000000000ULL;
    srv->launch_used = false;

    if (cfg && cfg->home_dir && cfg->home_dir[0]) snprintf(srv->home_dir, sizeof(srv->home_dir), "%s", cfg->home_dir);
    else {
        const char *zh = getenv("ZAIQ_HOME");
        const char *eh = getenv("HOME");
        snprintf(srv->home_dir, sizeof(srv->home_dir), "%s", (zh && zh[0]) ? zh : (eh ? eh : ""));
    }

    bool explicit_cwd = (cfg && cfg->cwd && cfg->cwd[0]);
    if (explicit_cwd) {
        char crp[PATH_MAX];
        if (realpath(cfg->cwd, crp)) snprintf(srv->cwd, sizeof(srv->cwd), "%s", crp);
        else snprintf(srv->cwd, sizeof(srv->cwd), "%s", cfg->cwd);
    } else if (!getcwd(srv->cwd, sizeof(srv->cwd))) {
        snprintf(srv->cwd, sizeof(srv->cwd), ".");
    }

    srv->read_only = cfg ? cfg->read_only : false;
    const char *sd = (cfg && cfg->store_dir && cfg->store_dir[0]) ? cfg->store_dir : ".zaiq";
    bool explicit_abs_store = (sd[0] == '/');

    /* Global desktop-icon launch (cwd is $HOME or / without --cwd): auto-restore active project! */
    if (!explicit_cwd && desk_is_home_or_root(srv->cwd, srv->home_dir)) {
        ProjStore *ps = (ProjStore *)calloc(1u, sizeof(ProjStore));
        if (ps && projects_load(srv->home_dir, ps) && ps->n > 0) {
            const ProjRec *ap = &ps->items[0];
            for (size_t pi = 0; pi < ps->n; pi++) {
                if (ps->active_id[0] && strcmp(ps->items[pi].id, ps->active_id) == 0) {
                    ap = &ps->items[pi];
                    break;
                }
            }
            size_t af = ap->active_folder < ap->n_folders ? ap->active_folder : 0u;
            if (desk_is_existing_dir(ap->folders[af].path)) {
                snprintf(srv->cwd, sizeof(srv->cwd), "%s", ap->folders[af].path);
                snprintf(srv->active_proj_id, sizeof(srv->active_proj_id), "%s", ap->id);
            }
        }
        free(ps);
    } else if (srv->cwd[0] == '/' && !desk_is_home_or_root(srv->cwd, srv->home_dir)) {
        if (!srv->read_only) {
            ProjRec *prec = (ProjRec *)calloc(1u, sizeof(ProjRec));
            if (prec && projects_ensure_folder(srv->home_dir, srv->cwd, "manual", true, prec)) {
                snprintf(srv->active_proj_id, sizeof(srv->active_proj_id), "%s", prec->id);
            }
            free(prec);
        } else {
            ProjStore *ps = (ProjStore *)calloc(1u, sizeof(ProjStore));
            if (ps && projects_load(srv->home_dir, ps)) {
                (void)projects_match_cwd(ps, srv->cwd, srv->active_proj_id, sizeof(srv->active_proj_id), NULL);
            }
            free(ps);
        }
    }

    if (explicit_abs_store) snprintf(srv->store_dir, sizeof(srv->store_dir), "%s", sd);
    else (void)path_join(srv->store_dir, sizeof(srv->store_dir), srv->cwd, sd);

    resolve_self_exe_path(cfg ? cfg->self_exe : NULL, srv->self_exe, sizeof(srv->self_exe));
    (void)store_detect_project_id(srv->cwd, srv->project_id, sizeof(srv->project_id));
    if (!srv->read_only && srv->cwd[0] == '/' && !desk_is_home_or_root(srv->cwd, srv->home_dir)) {
        desk_ws_record_recent(srv->home_dir, srv->cwd);
    }

    ExtUserPrefs prefs;
    (void)ext_prefs_load(srv->home_dir, &prefs);
    const char *p0 = (prefs.provider[0] && safe_cli_arg(prefs.provider)) ? prefs.provider : "agy";
    copy_single_line_utf8(srv->provider, sizeof(srv->provider), p0, strlen(p0));
    const char *m0 = provider_pick_model(&prefs, srv->provider);
    if (!safe_cli_arg(m0)) m0 = "gemini-4-neon-medium";
    copy_single_line_utf8(srv->model, sizeof(srv->model), m0, strlen(m0));
    if (prefs.effort[0] && safe_cli_arg(prefs.effort)) {
        copy_single_line_utf8(srv->effort, sizeof(srv->effort), prefs.effort, strlen(prefs.effort));
    }

    if (!pipe_cloexec(srv->wake_pipe, true)) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "wake pipe failed");
        wipe_bytes(srv->auth_token, sizeof(srv->auth_token));
        wipe_bytes(srv->launch_code, sizeof(srv->launch_code));
        free(srv);
        return NULL;
    }

    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    if (lfd < 0) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "socket failed: %s", strerror(errno));
        close(srv->wake_pipe[0]); close(srv->wake_pipe[1]);
        wipe_bytes(srv->auth_token, sizeof(srv->auth_token));
        wipe_bytes(srv->launch_code, sizeof(srv->launch_code));
        free(srv);
        return NULL;
    }
    (void)fcntl(lfd, F_SETFD, FD_CLOEXEC);
    int opt = 1;
    (void)setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(cfg ? cfg->port : 0);

    if (bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(lfd, 64) != 0) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "bind/listen 127.0.0.1 failed: %s", strerror(errno));
        close(lfd);
        close(srv->wake_pipe[0]); close(srv->wake_pipe[1]);
        wipe_bytes(srv->auth_token, sizeof(srv->auth_token));
        wipe_bytes(srv->launch_code, sizeof(srv->launch_code));
        free(srv);
        return NULL;
    }
    socklen_t alen = sizeof(addr);
    if (getsockname(lfd, (struct sockaddr *)&addr, &alen) != 0) {
        close(lfd);
        close(srv->wake_pipe[0]); close(srv->wake_pipe[1]);
        wipe_bytes(srv->auth_token, sizeof(srv->auth_token));
        wipe_bytes(srv->launch_code, sizeof(srv->launch_code));
        free(srv);
        return NULL;
    }
    srv->listen_fd = lfd;
    srv->port = ntohs(addr.sin_port);
    pthread_mutex_init(&srv->mu, NULL);
    pthread_mutex_init(&srv->proc_mu, NULL);

    if (core_thread_create(&srv->accept_tid, accept_thread_fn, srv) != 0) {
        pthread_mutex_destroy(&srv->proc_mu);
        pthread_mutex_destroy(&srv->mu);
        close(lfd);
        close(srv->wake_pipe[0]); close(srv->wake_pipe[1]);
        wipe_bytes(srv->auth_token, sizeof(srv->auth_token));
        wipe_bytes(srv->launch_code, sizeof(srv->launch_code));
        free(srv);
        return NULL;
    }
    srv->accept_started = true;
    return srv;
}

uint16_t desktop_server_port(const DesktopServer *srv) {
    return srv ? srv->port : 0;
}

const char *desktop_server_token(const DesktopServer *srv) {
    return srv ? srv->auth_token : "";
}

bool desktop_server_copy_launch_code(DesktopServer *srv, char *out, size_t cap) {
    if (!srv || !out || cap < 65u) return false;
    out[0] = '\0';
    bool ok = false;
    pthread_mutex_lock(&srv->mu);
    if (!srv->launch_used && strlen(srv->launch_code) == 64u) {
        memcpy(out, srv->launch_code, 65u);
        ok = true;
    }
    pthread_mutex_unlock(&srv->mu);
    return ok;
}

static bool find_native_window_helper(const char *self_exe, char *out, size_t cap) {
    out[0] = '\0';
    char resolved_self[4096] = {0};
    resolve_self_exe_path(self_exe, resolved_self, sizeof(resolved_self));

#ifdef __APPLE__
    const char *sl = strrchr(resolved_self, '/');
    if (sl && (size_t)(sl - resolved_self) < 3900u) {
        char cand[4096];
        snprintf(cand, sizeof(cand), "%.*s/ZaiQ", (int)(sl - resolved_self), resolved_self);
        /* strcasecmp avoids self-collision on case-insensitive macOS APFS (zaiq vs ZaiQ) */
        if (strcasecmp(cand, resolved_self) != 0 && core_resolve_exec(cand, out, cap)) return true;
    }
    if (core_resolve_exec("/Applications/ZaiQ.app/Contents/MacOS/ZaiQ", out, cap)) return true;
    const char *home = getenv("HOME");
    if (home && home[0]) {
        char uapp[4096];
        if (path_join(uapp, sizeof(uapp), home, "Applications/ZaiQ.app/Contents/MacOS/ZaiQ") &&
            core_resolve_exec(uapp, out, cap)) return true;
    }
    return false;
#else
    const char *sl = strrchr(resolved_self, '/');
    if (sl && (size_t)(sl - resolved_self) < 3900u) {
        char cand[4096];
        snprintf(cand, sizeof(cand), "%.*s/zaiq-window", (int)(sl - resolved_self), resolved_self);
        if (core_resolve_exec(cand, out, cap)) return true;
    }
    const char *home = getenv("HOME");
    if (home && home[0]) {
        char ubin[4096];
        if (path_join(ubin, sizeof(ubin), home, ".local/bin/zaiq-window") &&
            core_resolve_exec(ubin, out, cap)) return true;
    }
    if (core_resolve_exec("zaiq-window", out, cap)) return true;
    if (core_resolve_exec("/usr/lib/zaiq/zaiq-window", out, cap)) return true;
    return false;
#endif
}

/* Spawn native thin window shell passing one-time URL via stdin pipe (zero ps aux exposure!) with 350ms probe for exit-42 fallback. */
static bool try_launch_native_window(const char *win_exe, const char *url, pid_t *out_win_pid) {
    if (out_win_pid) *out_win_pid = -1;
    if (!win_exe || !win_exe[0] || !url || !url[0]) return false;
    int url_p[2] = { -1, -1 };
    if (!pipe_cloexec(url_p, false)) return false;

    char line[256];
    int n = snprintf(line, sizeof(line), "%s\n", url);
    bool wrote = (n > 0 && (size_t)n < sizeof(line) && write_all_fd(url_p[1], line, (size_t)n));
    wipe_bytes(line, sizeof(line));
    close(url_p[1]);
    if (!wrote) {
        close(url_p[0]);
        return false;
    }

    if (out_win_pid) {
        /* Tracked direct child: closing the native window terminates `zaiq app` cleanly (zero orphan daemon). */
        pid_t pid = fork();
        if (pid < 0) { close(url_p[0]); return false; }
        if (pid == 0) {
            if (url_p[0] != STDIN_FILENO) (void)dup2(url_p[0], STDIN_FILENO);
            if (url_p[0] > 2) close(url_p[0]);
            (void)fcntl(STDIN_FILENO, F_SETFD, 0);
            int wdn = open("/dev/null", O_WRONLY);
            if (wdn >= 0) {
                if (wdn != STDOUT_FILENO) (void)dup2(wdn, STDOUT_FILENO);
                if (wdn != STDERR_FILENO) (void)dup2(wdn, STDERR_FILENO);
                if (wdn > 2) close(wdn);
            }
            long max_fd = sysconf(_SC_OPEN_MAX);
            if (max_fd < 0 || max_fd > 4096) max_fd = 4096;
            for (int fd = 3; fd < (int)max_fd; fd++) close(fd);
            char *argv[] = { (char *)win_exe, "--url-stdin", NULL };
            execv(win_exe, argv);
            _exit(127);
        }
        close(url_p[0]);
        for (int ms = 0; ms < 350; ms += 25) {
            int wst = 0;
            pid_t w = waitpid(pid, &wst, WNOHANG);
            if (w == pid) {
                return WIFEXITED(wst) && WEXITSTATUS(wst) == 0;
            }
            struct pollfd dummy = { .fd = -1, .events = 0 };
            (void)poll(&dummy, 0, 25);
        }
        *out_win_pid = pid;
        return true;
    }

    /* Detached double-fork fallback when caller does not track window lifecycle. */
    pid_t p1 = fork();
    if (p1 < 0) { close(url_p[0]); return false; }
    if (p1 == 0) {
        (void)setsid();
        pid_t p2 = fork();
        if (p2 < 0) _exit(127);
        if (p2 == 0) {
            if (url_p[0] != STDIN_FILENO) (void)dup2(url_p[0], STDIN_FILENO);
            if (url_p[0] > 2) close(url_p[0]);
            (void)fcntl(STDIN_FILENO, F_SETFD, 0);
            int wdn = open("/dev/null", O_WRONLY);
            if (wdn >= 0) {
                if (wdn != STDOUT_FILENO) (void)dup2(wdn, STDOUT_FILENO);
                if (wdn != STDERR_FILENO) (void)dup2(wdn, STDERR_FILENO);
                if (wdn > 2) close(wdn);
            }
            long max_fd = sysconf(_SC_OPEN_MAX);
            if (max_fd < 0 || max_fd > 4096) max_fd = 4096;
            for (int fd = 3; fd < (int)max_fd; fd++) close(fd);
            char *argv[] = { (char *)win_exe, "--url-stdin", NULL };
            execv(win_exe, argv);
            _exit(127);
        }
        close(url_p[0]);
        for (int ms = 0; ms < 350; ms += 25) {
            int wst = 0;
            pid_t w = waitpid(p2, &wst, WNOHANG);
            if (w == p2) {
                if (WIFEXITED(wst) && WEXITSTATUS(wst) == 0) _exit(0);
                _exit(42);
            }
            struct pollfd dummy = { .fd = -1, .events = 0 };
            (void)poll(&dummy, 0, 25);
        }
        _exit(0);
    }
    close(url_p[0]);
    int st = 0;
    while (waitpid(p1, &st, 0) < 0 && errno == EINTR) {}
    return WIFEXITED(st) && WEXITSTATUS(st) == 0;
}

/* Uses ONLY the single-use 120s launch code (/#code=...) — native WebView shell via stdin pipe first, then Chromium --app, then OS open! */
bool desktop_launch_window_tracked(uint16_t port, const char *launch_code, const char *self_exe,
                                   pid_t *out_win_pid) {
    if (out_win_pid) *out_win_pid = -1;
    if (port == 0 || !launch_code || strlen(launch_code) != 64u) return false;
    char url[160], app_arg[180];
    snprintf(url, sizeof(url), "http://127.0.0.1:%u/#code=%s", (unsigned)port, launch_code);
    snprintf(app_arg, sizeof(app_arg), "--app=%s", url);

    char win_exe[4096] = {0};
    if (find_native_window_helper(self_exe, win_exe, sizeof(win_exe)) &&
        try_launch_native_window(win_exe, url, out_win_pid)) {
        wipe_bytes(url, sizeof(url));
        wipe_bytes(app_arg, sizeof(app_arg));
        return true;
    }

    static const char *const BROWSERS[] = {
#ifdef __APPLE__
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
        "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
        "/Applications/Chromium.app/Contents/MacOS/Chromium",
#else
        "google-chrome", "google-chrome-stable", "chromium",
        "chromium-browser", "brave-browser", "microsoft-edge",
#endif
        NULL
    };
    char browser_exe[4096] = {0};
    for (int i = 0; BROWSERS[i]; i++) {
        if (core_resolve_exec(BROWSERS[i], browser_exe, sizeof(browser_exe))) break;
    }
    char fb_exe[4096] = {0};
#ifdef __APPLE__
    (void)core_resolve_exec("open", fb_exe, sizeof(fb_exe));
#else
    (void)core_resolve_exec("xdg-open", fb_exe, sizeof(fb_exe));
#endif
    if (!browser_exe[0] && !fb_exe[0]) {
        wipe_bytes(url, sizeof(url));
        wipe_bytes(app_arg, sizeof(app_arg));
        return false;
    }

#ifndef __APPLE__
    char profile_arg[4200] = {0};
    /* Avoid Snap-confined Chromium refusing custom --user-data-dir outside ~/snap */
    if (browser_exe[0] && strstr(browser_exe, "/snap/") == NULL) {
        const char *xdg_cache = getenv("XDG_CACHE_HOME");
        const char *home = getenv("HOME");
        char pdir[4096] = {0};
        if (xdg_cache && xdg_cache[0] == '/') {
            (void)path_join(pdir, sizeof(pdir), xdg_cache, "zaiq/app-profile");
        } else if (home && home[0] == '/') {
            (void)path_join(pdir, sizeof(pdir), home, ".cache/zaiq/app-profile");
        }
        if (pdir[0]) snprintf(profile_arg, sizeof(profile_arg), "--user-data-dir=%s", pdir);
    }
#endif

    pid_t p1 = fork();
    if (p1 < 0) {
        wipe_bytes(url, sizeof(url));
        wipe_bytes(app_arg, sizeof(app_arg));
        return false;
    }
    if (p1 == 0) {
        (void)setsid();
        pid_t p2 = fork();
        if (p2 == 0) {
            int rdn = open("/dev/null", O_RDONLY);
            int wdn = open("/dev/null", O_WRONLY);
            if (rdn >= 0) { if (rdn != 0) (void)dup2(rdn, 0); if (rdn > 2) close(rdn); }
            if (wdn >= 0) { if (wdn != 1) (void)dup2(wdn, 1); if (wdn != 2) (void)dup2(wdn, 2); if (wdn > 2) close(wdn); }
            long max_fd = sysconf(_SC_OPEN_MAX);
            if (max_fd < 0 || max_fd > 4096) max_fd = 4096;
            for (int fd = 3; fd < (int)max_fd; fd++) close(fd);
            if (browser_exe[0]) {
                char *argv[8];
                int ac = 0;
                argv[ac++] = browser_exe;
                argv[ac++] = app_arg;
                argv[ac++] = "--window-size=1360,860";
#ifndef __APPLE__
                argv[ac++] = "--class=zaiq-desktop";
                if (profile_arg[0]) argv[ac++] = profile_arg;
#endif
                argv[ac] = NULL;
                execv(browser_exe, argv);
            }
            if (fb_exe[0]) {
                char *fb[] = { fb_exe, url, NULL };
                execv(fb_exe, fb);
            }
            _exit(127);
        }
        _exit(0);
    }
    int st = 0;
    while (waitpid(p1, &st, 0) < 0 && errno == EINTR) {}
    wipe_bytes(url, sizeof(url));
    wipe_bytes(app_arg, sizeof(app_arg));
    return true;
}

bool desktop_launch_window_ex(uint16_t port, const char *launch_code, const char *self_exe) {
    return desktop_launch_window_tracked(port, launch_code, self_exe, NULL);
}

bool desktop_launch_window(uint16_t port, const char *launch_code) {
    return desktop_launch_window_tracked(port, launch_code, NULL, NULL);
}

#ifndef __APPLE__
static void run_quiet_helper(const char *bin_name, const char *arg1, const char *arg2, const char *arg3) {
    char exe[4096] = {0};
    if (!core_resolve_exec(bin_name, exe, sizeof(exe))) return;
    pid_t pid = fork();
    if (pid < 0) return;
    if (pid == 0) {
        int dn = open("/dev/null", O_RDWR);
        if (dn >= 0) {
            if (dn != 0) (void)dup2(dn, 0);
            if (dn != 1) (void)dup2(dn, 1);
            if (dn != 2) (void)dup2(dn, 2);
            if (dn > 2) close(dn);
        }
        long max_fd = sysconf(_SC_OPEN_MAX);
        if (max_fd < 0 || max_fd > 4096) max_fd = 4096;
        for (int fd = 3; fd < (int)max_fd; fd++) close(fd);
        char *argv[6];
        int ac = 0;
        argv[ac++] = exe;
        if (arg1) argv[ac++] = (char *)arg1;
        if (arg2) argv[ac++] = (char *)arg2;
        if (arg3) argv[ac++] = (char *)arg3;
        argv[ac] = NULL;
        execv(exe, argv);
        _exit(127);
    }
    int st = 0;
    while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
}

/* Open user XDG data root safely: honors absolute XDG_DATA_HOME when home_dir == NULL, else <home>/.local/share. */
static int desk_open_xdg_share_dir(const char *home_dir, bool create, char *share_path_out, size_t cap) {
    if (share_path_out && cap) share_path_out[0] = '\0';
    if (!home_dir || !home_dir[0]) {
        const char *xdg = getenv("XDG_DATA_HOME");
        if (xdg && xdg[0] == '/') {
            int sfd = desk_open_leaf_dir_nofollow(xdg, create, 0755);
            if (sfd < 0) return -1;
            struct stat st;
            if (fstat(sfd, &st) != 0 || !S_ISDIR(st.st_mode) || st.st_uid != geteuid()) {
                close(sfd);
                return -1;
            }
            if (share_path_out && cap) snprintf(share_path_out, cap, "%s", xdg);
            return sfd;
        }
    }
    const char *h = (home_dir && home_dir[0]) ? home_dir : getenv("HOME");
    if (!h || h[0] != '/') return -1;
    int hfd = open(h, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (hfd < 0) return -1;
    int sfd = desk_open_rel_chain_nofollow(hfd, ".local/share", create, 0755);
    close(hfd);
    if (sfd >= 0 && share_path_out && cap) {
        (void)path_join(share_path_out, cap, h, ".local/share");
    }
    return sfd;
}
#endif

bool desktop_install_os_entry(const char *home_dir, const char *self_exe,
                              char *msg_out, size_t msg_cap) {
    if (msg_out && msg_cap) msg_out[0] = '\0';
#ifdef __APPLE__
    const char *h = (home_dir && home_dir[0]) ? home_dir : getenv("HOME");
    if (!h || h[0] != '/') {
        if (msg_out && msg_cap) snprintf(msg_out, msg_cap, "HOME directory is not set");
        return false;
    }
    (void)self_exe;
    struct stat st;
    char uapp[4096] = {0};
    (void)path_join(uapp, sizeof(uapp), h, "Applications/ZaiQ.app");
    if (stat("/Applications/ZaiQ.app", &st) == 0 && S_ISDIR(st.st_mode)) {
        if (msg_out && msg_cap) snprintf(msg_out, msg_cap, "macOS app bundle ready at /Applications/ZaiQ.app");
        return true;
    }
    if (uapp[0] && stat(uapp, &st) == 0 && S_ISDIR(st.st_mode)) {
        if (msg_out && msg_cap) snprintf(msg_out, msg_cap, "macOS app bundle ready at %s", uapp);
        return true;
    }
    if (msg_out && msg_cap) {
        snprintf(msg_out, msg_cap,
                 "Install ZaiQ.app via ZaiQ-universal.dmg or `curl -fsSL https://raw.githubusercontent.com/JuanCG13/zaiq/main/install.sh | sh`");
    }
    return false;
#else
    if (self_exe && self_exe[0]) {
        for (const unsigned char *p = (const unsigned char *)self_exe; *p; p++) {
            if (*p < 0x20u || *p == 0x7fu || *p == '"' || *p == '`' || *p == '$' || *p == '\\' || *p == '%') {
                if (msg_out && msg_cap) snprintf(msg_out, msg_cap, "unsafe characters in executable path");
                return false;
            }
        }
    }
    char exe[4096] = {0};
    resolve_self_exe_path(self_exe, exe, sizeof(exe));
    if (!exe[0] || exe[0] != '/') {
        if (msg_out && msg_cap) snprintf(msg_out, msg_cap, "could not resolve absolute path to zaiq binary");
        return false;
    }
    for (const unsigned char *p = (const unsigned char *)exe; *p; p++) {
        if (*p < 0x20u || *p == 0x7fu || *p == '"' || *p == '`' || *p == '$' || *p == '\\' || *p == '%') {
            if (msg_out && msg_cap) snprintf(msg_out, msg_cap, "unsafe characters in executable path");
            return false;
        }
    }

    char share_dir[4096], apps_dir[4096], icons_base[4096], desktop_path[4096], icon_path[4096];
    int share_fd = desk_open_xdg_share_dir(home_dir, true, share_dir, sizeof(share_dir));
    if (share_fd < 0) {
        if (msg_out && msg_cap) snprintf(msg_out, msg_cap, "XDG data directory is unavailable or unsafe");
        return false;
    }
    int apps_fd = desk_open_rel_chain_nofollow(share_fd, "applications", true, 0755);
    int icons_fd = desk_open_rel_chain_nofollow(share_fd, "icons/hicolor/scalable/apps", true, 0755);
    close(share_fd);
    if (apps_fd < 0 || icons_fd < 0) {
        if (apps_fd >= 0) close(apps_fd);
        if (icons_fd >= 0) close(icons_fd);
        if (msg_out && msg_cap) snprintf(msg_out, msg_cap, "refusing to use symlinked or unsafe XDG directories under %s", share_dir);
        return false;
    }

    if (!desk_atomic_write_dirfd(icons_fd, "zaiq.svg", ZAIQ_ICON_SVG, strlen(ZAIQ_ICON_SVG), 0644)) {
        close(apps_fd);
        close(icons_fd);
        if (msg_out && msg_cap) snprintf(msg_out, msg_cap, "refused or failed writing zaiq.svg in %s", share_dir);
        return false;
    }

    Buf ent; buf_init(&ent);
    buf_append_f(&ent,
                 "[Desktop Entry]\n"
                 "Version=1.0\n"
                 "Type=Application\n"
                 "Name=ZaiQ\n"
                 "GenericName=AI Agent Workbench\n"
                 "Comment=Zero-dependency native C11 AI agent harness\n"
                 "Exec=\"%s\" app\n"
                 "Icon=zaiq\n"
                 "Terminal=false\n"
                 "Categories=Development;IDE;Utility;\n"
                 "Keywords=ai;agent;code;terminal;zaiq;\n"
                 "StartupNotify=true\n"
                 "StartupWMClass=zaiq-desktop\n",
                 exe);
    bool wok = desk_atomic_write_dirfd(apps_fd, "zaiq.desktop", ent.data, ent.len, 0644);
    buf_free(&ent);
    close(apps_fd);
    close(icons_fd);
    if (!wok) {
        if (msg_out && msg_cap) snprintf(msg_out, msg_cap, "refused or failed writing zaiq.desktop in %s", share_dir);
        return false;
    }

    if (path_join(apps_dir, sizeof(apps_dir), share_dir, "applications")) {
        run_quiet_helper("update-desktop-database", apps_dir, NULL, NULL);
    }
    if (path_join(icons_base, sizeof(icons_base), share_dir, "icons/hicolor")) {
        run_quiet_helper("gtk-update-icon-cache", "-f", "-t", icons_base);
    }
    (void)path_join(desktop_path, sizeof(desktop_path), share_dir, "applications/zaiq.desktop");
    (void)path_join(icon_path, sizeof(icon_path), share_dir, "icons/hicolor/scalable/apps/zaiq.svg");
    if (msg_out && msg_cap) {
        snprintf(msg_out, msg_cap, "installed %s and %s", desktop_path, icon_path);
    }
    return true;
#endif
}

bool desktop_uninstall_os_entry(const char *home_dir, char *msg_out, size_t msg_cap) {
    if (msg_out && msg_cap) msg_out[0] = '\0';
#ifdef __APPLE__
    const char *h = (home_dir && home_dir[0]) ? home_dir : getenv("HOME");
    if (!h || h[0] != '/') {
        if (msg_out && msg_cap) snprintf(msg_out, msg_cap, "HOME directory is not set");
        return false;
    }
    if (msg_out && msg_cap) {
        snprintf(msg_out, msg_cap, "Remove /Applications/ZaiQ.app (or ~/Applications/ZaiQ.app) to uninstall macOS bundle");
    }
    return true;
#else
    char share_dir[4096], apps_dir[4096], desktop_path[4096], icon_path[4096];
    int share_fd = desk_open_xdg_share_dir(home_dir, false, share_dir, sizeof(share_dir));
    if (share_fd < 0) {
        if (msg_out && msg_cap) snprintf(msg_out, msg_cap, "XDG desktop entry not present");
        return true;
    }
    int apps_fd = desk_open_rel_chain_nofollow(share_fd, "applications", false, 0755);
    if (apps_fd >= 0) {
        (void)unlinkat(apps_fd, "zaiq.desktop", 0);
        close(apps_fd);
    }
    int icons_fd = desk_open_rel_chain_nofollow(share_fd, "icons/hicolor/scalable/apps", false, 0755);
    if (icons_fd >= 0) {
        (void)unlinkat(icons_fd, "zaiq.svg", 0);
        close(icons_fd);
    }
    close(share_fd);
    if (path_join(apps_dir, sizeof(apps_dir), share_dir, "applications")) {
        run_quiet_helper("update-desktop-database", apps_dir, NULL, NULL);
    }
    (void)path_join(desktop_path, sizeof(desktop_path), share_dir, "applications/zaiq.desktop");
    (void)path_join(icon_path, sizeof(icon_path), share_dir, "icons/hicolor/scalable/apps/zaiq.svg");
    if (msg_out && msg_cap) {
        snprintf(msg_out, msg_cap, "removed %s and %s", desktop_path, icon_path);
    }
    return true;
#endif
}

void desktop_server_wait_window(DesktopServer *srv, volatile sig_atomic_t *cancel_flag, pid_t win_pid) {
    if (!srv) return;
    while (!atomic_load(&srv->stop) && !cancel_flag_is_set(cancel_flag)) {
        if (win_pid > 0) {
            int wst = 0;
            pid_t wr = waitpid(win_pid, &wst, WNOHANG);
            if (wr == win_pid || (wr < 0 && errno == ECHILD)) {
                win_pid = -1;
                break; /* user closed native window -> cleanly shut down loopback daemon */
            }
        }
        struct pollfd pfd = { .fd = srv->wake_pipe[0], .events = POLLIN };
        int pr = poll(&pfd, 1, 150);
        if (pr < 0 && errno == EINTR) continue;
    }
    if (win_pid > 0) {
        (void)kill(win_pid, SIGTERM);
        for (int i = 0; i < 40; i++) {
            int wst = 0;
            pid_t wr = waitpid(win_pid, &wst, WNOHANG);
            if (wr == win_pid || (wr < 0 && errno == ECHILD)) {
                win_pid = -1;
                break;
            }
            struct pollfd dummy = { .fd = -1, .events = 0 };
            (void)poll(&dummy, 0, 25);
        }
        if (win_pid > 0) {
            (void)kill(win_pid, SIGKILL);
            int wst = 0;
            while (waitpid(win_pid, &wst, 0) < 0 && errno == EINTR) {}
        }
    }
}

void desktop_server_wait(DesktopServer *srv, volatile sig_atomic_t *cancel_flag) {
    desktop_server_wait_window(srv, cancel_flag, -1);
}

void desktop_server_stop(DesktopServer *srv) {
    if (!srv) return;
    pthread_mutex_lock(&srv->mu);
    atomic_store(&srv->stop, 1);
    cancel_flag_set(&srv->stop_sig);
    atomic_store(&srv->run_cancel, 1);
    pthread_mutex_unlock(&srv->mu);

    char b = 'q';
    if (srv->wake_pipe[1] >= 0) { ssize_t w = write(srv->wake_pipe[1], &b, 1u); (void)w; }
    if (srv->listen_fd >= 0) (void)shutdown(srv->listen_fd, SHUT_RDWR);

    pthread_mutex_lock(&srv->proc_mu);
    kill_pgid_safe(srv->child_pgid);
    pthread_mutex_unlock(&srv->proc_mu);

    /* Join accept thread FIRST so no new connections can be added after our shutdown sweep! */
    if (srv->accept_started) {
        pthread_join(srv->accept_tid, NULL);
        srv->accept_started = false;
    }

    /* Safely shutdown still-open connection FDs under srv->mu (zero FD-reuse race!). */
    pthread_mutex_lock(&srv->mu);
    for (int i = 0; i < DESKTOP_MAX_CONNS; i++) {
        if (srv->conns[i].active && srv->conns[i].fd >= 0) {
            (void)shutdown(srv->conns[i].fd, SHUT_RDWR);
        }
    }
    pthread_mutex_unlock(&srv->mu);

    for (int i = 0; i < DESKTOP_MAX_CONNS; i++) {
        pthread_t tid;
        bool active = false;
        pthread_mutex_lock(&srv->mu);
        if (srv->conns[i].active) {
            tid = srv->conns[i].tid;
            srv->conns[i].active = false;
            active = true;
        }
        pthread_mutex_unlock(&srv->mu);
        if (active) pthread_join(tid, NULL);
    }
    if (srv->worker_started) {
        pthread_join(srv->worker_tid, NULL);
        srv->worker_started = false;
    }

    if (srv->listen_fd >= 0) close(srv->listen_fd);
    if (srv->wake_pipe[0] >= 0) close(srv->wake_pipe[0]);
    if (srv->wake_pipe[1] >= 0) close(srv->wake_pipe[1]);
    pthread_mutex_destroy(&srv->proc_mu);
    pthread_mutex_destroy(&srv->mu);
    wipe_bytes(srv->auth_token, sizeof(srv->auth_token));
    wipe_bytes(srv->launch_code, sizeof(srv->launch_code));
    free(srv);
}
