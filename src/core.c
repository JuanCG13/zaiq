#include "core.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

/* ---- Arena ---- */

static size_t align_up(size_t n, size_t align) {
    return (n + (align - 1u)) & ~(align - 1u);
}

static ArenaChunk *chunk_new(size_t cap) {
    ArenaChunk *c = (ArenaChunk *)malloc(sizeof(ArenaChunk) + cap);
    if (!c) return NULL;
    c->next = NULL;
    c->cap  = cap;
    c->used = 0;
    return c;
}

void arena_init(Arena *a, size_t default_chunk) {
    a->head = NULL;
    a->default_chunk = default_chunk ? default_chunk : 65536u;
}

void *arena_alloc(Arena *a, size_t size, size_t align) {
    if (align == 0) align = sizeof(void *);
    size_t want = size ? size : 1u;

    if (a->head) {
        size_t off = align_up(a->head->used, align);
        if (off <= a->head->cap && want <= a->head->cap - off) {
            void *p = a->head->data + off;
            a->head->used = off + want;
            return p;
        }
    }

    size_t cap = a->default_chunk;
    size_t need = want + align;
    if (need > cap) cap = need;

    ArenaChunk *c = chunk_new(cap);
    if (!c) return NULL;
    c->next = a->head;
    a->head = c;

    size_t off = align_up(0, align);
    c->used = off + want;
    return c->data + off;
}

char *arena_strndup(Arena *a, const char *s, size_t len) {
    char *p = (char *)arena_alloc(a, len + 1u, 1u);
    if (!p) return NULL;
    if (len) memcpy(p, s, len);
    p[len] = '\0';
    return p;
}

char *arena_strdup(Arena *a, const char *s) {
    return s ? arena_strndup(a, s, strlen(s)) : NULL;
}

void arena_reset(Arena *a) {
    if (!a->head) return;
    ArenaChunk *keep = a->head;
    ArenaChunk *c = keep->next;
    while (c) {
        ArenaChunk *next = c->next;
        free(c);
        c = next;
    }
    keep->next = NULL;
    keep->used = 0;
}

void arena_free(Arena *a) {
    ArenaChunk *c = a->head;
    while (c) {
        ArenaChunk *next = c->next;
        free(c);
        c = next;
    }
    a->head = NULL;
}

void arena_wipe_free(Arena *a) {
    ArenaChunk *c = a->head;
    while (c) {
        ArenaChunk *next = c->next;
        volatile unsigned char *p = (volatile unsigned char *)c->data;
        for (size_t i = 0; i < c->cap; i++) p[i] = 0;
        free(c);
        c = next;
    }
    a->head = NULL;
}

/* ---- Buf ---- */

void buf_init(Buf *b) {
    b->data = NULL;
    b->len  = 0;
    b->cap  = 0;
}

bool buf_reserve(Buf *b, size_t extra) {
    if (extra > SIZE_MAX - b->len - 1u) return false;
    size_t need = b->len + extra + 1u;
    if (need <= b->cap) return true;
    size_t new_cap = b->cap ? b->cap : 256u;
    while (new_cap < need) {
        if (new_cap > SIZE_MAX / 2u) {
            new_cap = need;
            break;
        }
        new_cap *= 2u;
    }
    char *p = (char *)realloc(b->data, new_cap);
    if (!p) return false;
    b->data = p;
    b->cap  = new_cap;
    return true;
}

bool buf_append(Buf *b, const void *src, size_t len) {
    if (!buf_reserve(b, len)) return false;
    if (len) memcpy(b->data + b->len, src, len);
    b->len += len;
    b->data[b->len] = '\0';
    return true;
}

bool buf_append_str(Buf *b, const char *s) {
    return s ? buf_append(b, s, strlen(s)) : true;
}

bool buf_append_ch(Buf *b, char c) {
    return buf_append(b, &c, 1u);
}

bool buf_append_f(Buf *b, const char *fmt, ...) {
    va_list ap, ap2;
    va_start(ap, fmt);
    va_copy(ap2, ap);
    int n = vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);
    if (n < 0) {
        va_end(ap2);
        return false;
    }
    if (!buf_reserve(b, (size_t)n)) {
        va_end(ap2);
        return false;
    }
    vsnprintf(b->data + b->len, (size_t)n + 1u, fmt, ap2);
    va_end(ap2);
    b->len += (size_t)n;
    return true;
}

bool buf_append_json_str(Buf *b, const char *s, size_t len) {
    static const char hex[] = "0123456789abcdef";
    if (!buf_append_ch(b, '"')) return false;
    size_t start = 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        const char *esc = NULL;
        char ubuf[7];
        if (c == '"')       esc = "\\\"";
        else if (c == '\\') esc = "\\\\";
        else if (c == '\b') esc = "\\b";
        else if (c == '\f') esc = "\\f";
        else if (c == '\n') esc = "\\n";
        else if (c == '\r') esc = "\\r";
        else if (c == '\t') esc = "\\t";
        else if (c < 0x20u) {
            ubuf[0] = '\\'; ubuf[1] = 'u'; ubuf[2] = '0'; ubuf[3] = '0';
            ubuf[4] = hex[(c >> 4) & 0x0Fu];
            ubuf[5] = hex[c & 0x0Fu];
            ubuf[6] = '\0';
            esc = ubuf;
        }
        if (esc) {
            if (i > start && !buf_append(b, s + start, i - start)) return false;
            if (!buf_append_str(b, esc)) return false;
            start = i + 1u;
        }
    }
    if (len > start && !buf_append(b, s + start, len - start)) return false;
    return buf_append_ch(b, '"');
}

void buf_clear(Buf *b) {
    b->len = 0;
    if (b->data) b->data[0] = '\0';
}

void buf_free(Buf *b) {
    free(b->data);
    b->data = NULL;
    b->len  = 0;
    b->cap  = 0;
}

/* ---- Hashing & string helpers ---- */

uint64_t fnv1a64(const void *data, size_t len) {
    const unsigned char *p = (const unsigned char *)data;
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0; i < len; i++) {
        h ^= (uint64_t)p[i];
        h *= 1099511628211ULL;
    }
    return h;
}

size_t est_tokens_conservative(size_t bytes) {
    return (bytes + 2u) / 3u;
}

bool str_contains_ci(const char *haystack, const char *needle) {
    if (!needle || needle[0] == '\0') return true;
    if (!haystack) return false;
    size_t nlen = strlen(needle);
    for (const char *h = haystack; *h; h++) {
        size_t i = 0;
        while (i < nlen && h[i] &&
               tolower((unsigned char)h[i]) == tolower((unsigned char)needle[i])) {
            i++;
        }
        if (i == nlen) return true;
    }
    return false;
}

size_t copy_single_line_utf8(char *dst, size_t dst_cap, const char *src, size_t src_len) {
    if (!dst || dst_cap == 0) return 0;
    if (!src || src_len == 0) {
        dst[0] = '\0';
        return 0;
    }
    size_t n = src_len < (dst_cap - 1u) ? src_len : (dst_cap - 1u);
    /* Avoid splitting a trailing UTF-8 multibyte character. */
    if (n < src_len && n > 0 && ((unsigned char)src[n] & 0xC0u) == 0x80u) {
        while (n > 0 && ((unsigned char)src[n - 1u] & 0xC0u) == 0x80u) n--;
        if (n > 0) n--;
    }
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)src[i];
        dst[i] = (c == '\n' || c == '\r' || c == '\t' || c < 0x20u) ? ' ' : (char)c;
    }
    dst[n] = '\0';
    return n;
}

uint64_t now_unix_sec(void) {
    return (uint64_t)time(NULL);
}

uint64_t now_mono_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

/* ---- Low-level POSIX I/O ---- */

bool write_all_fd(int fd, const void *data, size_t len) {
    const unsigned char *p = (const unsigned char *)data;
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, p + off, len - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        off += (size_t)n;
    }
    return true;
}

ssize_t pread_all_fd(int fd, void *buf, size_t len, uint64_t off) {
    unsigned char *p = (unsigned char *)buf;
    size_t got = 0;
    while (got < len) {
        ssize_t n = pread(fd, p + got, len - got, (off_t)(off + got));
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) break;
        got += (size_t)n;
    }
    return (ssize_t)got;
}

bool pipe_cloexec(int fds[2], bool nonblock) {
#ifdef __linux__
    int fl = O_CLOEXEC | (nonblock ? O_NONBLOCK : 0);
    return pipe2(fds, fl) == 0;
#else
    if (pipe(fds) != 0) return false;
    for (int i = 0; i < 2; i++) {
        if (fcntl(fds[i], F_SETFD, FD_CLOEXEC) != 0) {
            close(fds[0]);
            close(fds[1]);
            fds[0] = fds[1] = -1;
            return false;
        }
        if (nonblock) {
            int fl = fcntl(fds[i], F_GETFL, 0);
            if (fl >= 0) (void)fcntl(fds[i], F_SETFL, fl | O_NONBLOCK);
        }
    }
    return true;
#endif
}

bool mkdir_p(const char *path) {
    if (!path || !path[0]) return false;
    size_t len = strlen(path);
    if (len >= 4096) return false;
    char tmp[4096];
    memcpy(tmp, path, len + 1u);
    if (len > 1u && tmp[len - 1u] == '/') tmp[len - 1u] = '\0';

    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(tmp, 0755) != 0 && errno != EEXIST) return false;
            *p = '/';
        }
    }
    if (mkdir(tmp, 0755) != 0 && errno != EEXIST) return false;
    return true;
}

bool path_join(char *dst, size_t dst_cap, const char *dir, const char *name) {
    size_t dlen = strlen(dir);
    bool need_slash = (dlen > 0 && dir[dlen - 1u] != '/');
    int n = snprintf(dst, dst_cap, need_slash ? "%s/%s" : "%s%s", dir, name);
    return n > 0 && (size_t)n < dst_cap;
}

bool atomic_write_file_mode(const char *path, const void *data, size_t len, mode_t mode) {
    if (!path || !path[0]) return false;
    const char *slash = strrchr(path, '/');
    char dir[4096];
    if (slash) {
        size_t dlen = (slash == path) ? 1u : (size_t)(slash - path);
        if (dlen >= sizeof(dir)) return false;
        memcpy(dir, path, dlen);
        dir[dlen] = '\0';
        if (!mkdir_p(dir)) return false;
    } else {
        memcpy(dir, ".", 2u);
    }

    char tmpl[4096];
    int n = snprintf(tmpl, sizeof(tmpl), "%s/.zaiq_tmp_XXXXXX", dir);
    if (n <= 0 || (size_t)n >= sizeof(tmpl)) return false;

    int fd = mkstemp(tmpl);
    if (fd < 0) return false;
    (void)fcntl(fd, F_SETFD, FD_CLOEXEC);

    bool ok = fchmod(fd, mode & 0777u) == 0 &&
              write_all_fd(fd, data, len) &&
              fsync(fd) == 0;
    if (close(fd) != 0) ok = false;
    if (!ok) {
        unlink(tmpl);
        return false;
    }
    if (rename(tmpl, path) != 0) {
        unlink(tmpl);
        return false;
    }
    return true;
}

bool atomic_write_file(const char *path, const void *data, size_t len) {
    if (!path || !path[0]) return false;
    mode_t mode = 0644;
    struct stat st;
    if (stat(path, &st) == 0 && S_ISREG(st.st_mode)) {
        mode = st.st_mode & 0777u;
    }
    return atomic_write_file_mode(path, data, len, mode);
}

bool read_file_all(const char *path, Buf *out, size_t max_bytes, bool *truncated_out) {
    if (truncated_out) *truncated_out = false;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;

    char chunk[16384];
    size_t total = 0;
    bool ok = true;
    for (;;) {
        size_t want = sizeof(chunk);
        if (max_bytes > 0 && total + want > max_bytes) {
            want = max_bytes - total;
        }
        if (max_bytes > 0 && want == 0) {
            char probe;
            ssize_t p = read(fd, &probe, 1u);
            if (p > 0 && truncated_out) *truncated_out = true;
            break;
        }
        ssize_t n = read(fd, chunk, want);
        if (n < 0) {
            if (errno == EINTR) continue;
            int saved = errno;
            close(fd);
            errno = saved;
            return false;
        }
        if (n == 0) break;
        if (!buf_append(out, chunk, (size_t)n)) {
            ok = false;
            break;
        }
        total += (size_t)n;
    }
    close(fd);
    if (!ok) errno = EIO;
    return ok;
}

bool read_file_range(const char *path, int start_line, int end_line, Buf *out, int *total_lines_out) {
    if (start_line < 1) start_line = 1;
    if (end_line > 0 && end_line < start_line) end_line = start_line;

    Buf raw;
    buf_init(&raw);
    if (!read_file_all(path, &raw, 8u * 1024u * 1024u, NULL)) {
        buf_free(&raw);
        return false;
    }

    int line = 1;
    size_t pos = 0;
    while (pos < raw.len) {
        size_t nl = pos;
        while (nl < raw.len && raw.data[nl] != '\n') nl++;
        bool in_range = (line >= start_line && (end_line <= 0 || line <= end_line));
        if (in_range) {
            size_t llen = nl - pos;
            if (llen > 0 && raw.data[nl - 1u] == '\r') llen--;
            if (!buf_append_f(out, "%d: ", line) ||
                !buf_append(out, raw.data + pos, llen) ||
                !buf_append_ch(out, '\n')) {
                buf_free(&raw);
                return false;
            }
        }
        pos = (nl < raw.len) ? (nl + 1u) : raw.len;
        line++;
    }
    if (total_lines_out) *total_lines_out = line - 1;
    buf_free(&raw);
    return true;
}
