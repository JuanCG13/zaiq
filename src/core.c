#include "core.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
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
        } else if (c >= 0x80u) {
            /* Validate RFC 3629 UTF-8; replace invalid/overlong/surrogate bytes with \ufffd
               so binary tool outputs (SQLite/ELF/WAL) never trigger HTTP 400 UTF-8 decode errors. */
            size_t seq = 0;
            if (c >= 0xC2u && c <= 0xDFu) {
                if (i + 1u < len && ((unsigned char)s[i + 1u] & 0xC0u) == 0x80u) seq = 2u;
            } else if (c >= 0xE0u && c <= 0xEFu) {
                if (i + 2u < len) {
                    unsigned char b1 = (unsigned char)s[i + 1u];
                    unsigned char b2 = (unsigned char)s[i + 2u];
                    bool ok1 = (c == 0xE0u) ? (b1 >= 0xA0u && b1 <= 0xBFu)
                             : (c == 0xEDu) ? (b1 >= 0x80u && b1 <= 0x9Fu)
                             : ((b1 & 0xC0u) == 0x80u);
                    if (ok1 && (b2 & 0xC0u) == 0x80u) seq = 3u;
                }
            } else if (c >= 0xF0u && c <= 0xF4u) {
                if (i + 3u < len) {
                    unsigned char b1 = (unsigned char)s[i + 1u];
                    unsigned char b2 = (unsigned char)s[i + 2u];
                    unsigned char b3 = (unsigned char)s[i + 3u];
                    bool ok1 = (c == 0xF0u) ? (b1 >= 0x90u && b1 <= 0xBFu)
                             : (c == 0xF4u) ? (b1 >= 0x80u && b1 <= 0x8Fu)
                             : ((b1 & 0xC0u) == 0x80u);
                    if (ok1 && (b2 & 0xC0u) == 0x80u && (b3 & 0xC0u) == 0x80u) seq = 4u;
                }
            }
            if (seq > 0) {
                i += seq - 1u;
                continue;
            }
            esc = "\\ufffd";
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

/* ---- Hashing, CSPRNG & constant-time helpers ---- */

static inline uint32_t core_rotr32(uint32_t x, unsigned n) {
    return (x >> n) | (x << (32u - n));
}

static void sha256_transform(Sha256Ctx *ctx, const uint8_t block[64]) {
    static const uint32_t K[64] = {
        0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
        0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
        0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
        0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
        0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
        0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
        0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
        0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
    };
    uint32_t w[64];
    for (int i = 0; i < 16; i++) {
        w[i] = ((uint32_t)block[i * 4] << 24) | ((uint32_t)block[i * 4 + 1] << 16) |
               ((uint32_t)block[i * 4 + 2] << 8) | (uint32_t)block[i * 4 + 3];
    }
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = core_rotr32(w[i - 15], 7) ^ core_rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = core_rotr32(w[i - 2], 17) ^ core_rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = ctx->state[0], b = ctx->state[1], c = ctx->state[2], d = ctx->state[3];
    uint32_t e = ctx->state[4], f = ctx->state[5], g = ctx->state[6], h = ctx->state[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = core_rotr32(e, 6) ^ core_rotr32(e, 11) ^ core_rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + K[i] + w[i];
        uint32_t S0 = core_rotr32(a, 2) ^ core_rotr32(a, 13) ^ core_rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    ctx->state[0] += a; ctx->state[1] += b; ctx->state[2] += c; ctx->state[3] += d;
    ctx->state[4] += e; ctx->state[5] += f; ctx->state[6] += g; ctx->state[7] += h;
}

void sha256_init(Sha256Ctx *ctx) {
    ctx->state[0] = 0x6a09e667u; ctx->state[1] = 0xbb67ae85u;
    ctx->state[2] = 0x3c6ef372u; ctx->state[3] = 0xa54ff53au;
    ctx->state[4] = 0x510e527fu; ctx->state[5] = 0x9b05688cu;
    ctx->state[6] = 0x1f83d9abu; ctx->state[7] = 0x5be0cd19u;
    ctx->bitcount = 0;
    ctx->buflen = 0;
}

void sha256_update(Sha256Ctx *ctx, const void *data, size_t len) {
    const uint8_t *p = (const uint8_t *)data;
    ctx->bitcount += (uint64_t)len * 8ULL;
    while (len > 0) {
        size_t take = 64u - ctx->buflen;
        if (take > len) take = len;
        memcpy(ctx->buf + ctx->buflen, p, take);
        ctx->buflen += take;
        p += take;
        len -= take;
        if (ctx->buflen == 64u) {
            sha256_transform(ctx, ctx->buf);
            ctx->buflen = 0;
        }
    }
}

void sha256_final_hex(Sha256Ctx *ctx, char hex_out[65]) {
    uint64_t bits = ctx->bitcount;
    uint8_t pad = 0x80u;
    sha256_update(ctx, &pad, 1u);
    uint8_t zero = 0;
    while (ctx->buflen != 56u) sha256_update(ctx, &zero, 1u);
    uint8_t len_be[8];
    for (int i = 0; i < 8; i++) len_be[i] = (uint8_t)(bits >> (56 - i * 8));
    sha256_update(ctx, len_be, 8u);
    static const char hx[] = "0123456789abcdef";
    for (int i = 0; i < 8; i++) {
        uint32_t v = ctx->state[i];
        for (int b = 0; b < 4; b++) {
            uint8_t byte = (uint8_t)(v >> (24 - b * 8));
            hex_out[i * 8 + b * 2]     = hx[(byte >> 4) & 0xFu];
            hex_out[i * 8 + b * 2 + 1] = hx[byte & 0xFu];
        }
    }
    hex_out[64] = '\0';
}

void sha256_hex(const void *data, size_t len, char hex_out[65]) {
    Sha256Ctx ctx;
    sha256_init(&ctx);
    if (data && len > 0) sha256_update(&ctx, data, len);
    sha256_final_hex(&ctx, hex_out);
}

bool random_bytes_secure(uint8_t *dst, size_t n) {
    if (!dst || n == 0) return false;
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    size_t got = 0;
    while (got < n) {
        ssize_t r = read(fd, dst + got, n - got);
        if (r < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return false;
        }
        if (r == 0) {
            close(fd);
            return false;
        }
        got += (size_t)r;
    }
    close(fd);
    return true;
}

bool random_hex_token(char *hex_out, size_t nbytes) {
    if (!hex_out || nbytes == 0 || nbytes > 64u) return false;
    uint8_t raw[64];
    if (!random_bytes_secure(raw, nbytes)) return false;
    static const char hx[] = "0123456789abcdef";
    for (size_t i = 0; i < nbytes; i++) {
        hex_out[i * 2u]      = hx[(raw[i] >> 4) & 0xFu];
        hex_out[i * 2u + 1u] = hx[raw[i] & 0xFu];
    }
    hex_out[nbytes * 2u] = '\0';
    wipe_bytes(raw, sizeof(raw));
    return true;
}

bool const_time_eq(const void *a, const void *b, size_t len) {
    if (!a || !b) return false;
    const volatile uint8_t *pa = (const volatile uint8_t *)a;
    const volatile uint8_t *pb = (const volatile uint8_t *)b;
    uint8_t diff = 0;
    for (size_t i = 0; i < len; i++) diff |= (uint8_t)(pa[i] ^ pb[i]);
    return diff == 0;
}

void wipe_bytes(void *ptr, size_t n) {
    if (!ptr || n == 0) return;
    volatile unsigned char *p = (volatile unsigned char *)ptr;
    while (n--) *p++ = 0;
}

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

static bool is_exec_regular_file(const char *p) {
    if (!p || !p[0]) return false;
    struct stat st;
    return stat(p, &st) == 0 && S_ISREG(st.st_mode) && access(p, X_OK) == 0;
}

bool core_resolve_exec(const char *cmd, char *out, size_t cap) {
    if (!cmd || !cmd[0] || !out || cap < 2u) return false;
    out[0] = '\0';
    if (strchr(cmd, '/') != NULL) {
        if (!is_exec_regular_file(cmd)) return false;
        char rp[4096];
        const char *src = realpath(cmd, rp) ? rp : cmd;
        size_t sl = strlen(src);
        if (sl >= cap) return false;
        memcpy(out, src, sl + 1u);
        return true;
    }
    const char *path = getenv("PATH");
    if (!path || !path[0]) return false;
    size_t clen = strlen(cmd);
    const char *p = path;
    while (*p) {
        const char *col = strchr(p, ':');
        size_t dl = col ? (size_t)(col - p) : strlen(p);
        char cand[4096];
        if (dl == 0) {
            if (clen + 3u <= sizeof(cand)) {
                cand[0] = '.';
                cand[1] = '/';
                memcpy(cand + 2u, cmd, clen + 1u);
                if (is_exec_regular_file(cand)) {
                    char rp[4096];
                    const char *src = realpath(cand, rp) ? rp : cand;
                    size_t sl = strlen(src);
                    if (sl < cap) { memcpy(out, src, sl + 1u); return true; }
                }
            }
        } else if (dl + 1u + clen + 1u <= sizeof(cand)) {
            memcpy(cand, p, dl);
            cand[dl] = '/';
            memcpy(cand + dl + 1u, cmd, clen + 1u);
            if (is_exec_regular_file(cand)) {
                char rp[4096];
                const char *src = realpath(cand, rp) ? rp : cand;
                size_t sl = strlen(src);
                if (sl < cap) { memcpy(out, src, sl + 1u); return true; }
            }
        }
        if (!col) break;
        p = col + 1;
    }
    return false;
}

int core_thread_create(pthread_t *tid, void *(*fn)(void *), void *arg) {
    if (!tid || !fn) return EINVAL;
    pthread_attr_t attr;
    int rc = pthread_attr_init(&attr);
    if (rc != 0) return rc;
    size_t want = 2u * 1024u * 1024u;
#ifdef PTHREAD_STACK_MIN
    long pmin = (long)PTHREAD_STACK_MIN;
    if (pmin > 0 && want < (size_t)pmin) want = (size_t)pmin;
#endif
    long ps = sysconf(_SC_PAGESIZE);
    if (ps > 0) {
        size_t psz = (size_t)ps;
        size_t rem = want % psz;
        if (rem != 0) {
            size_t add = psz - rem;
            if (want <= SIZE_MAX - add) want += add;
        }
    }
    rc = pthread_attr_setstacksize(&attr, want);
    if (rc != 0) {
        pthread_attr_destroy(&attr);
        return rc;
    }
    rc = pthread_create(tid, &attr, fn, arg);
    pthread_attr_destroy(&attr);
    return rc;
}
