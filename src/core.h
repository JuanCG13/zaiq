#ifndef HARN_CORE_H
#define HARN_CORE_H

#define ZAIQ_VERSION "1.11.0"

#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

/* Thread-safe atomic cancel_flag helpers (avoid C11 cross-thread data races under TSan). */
static inline bool cancel_flag_is_set(volatile sig_atomic_t *flag) {
    if (!flag) return false;
    return __atomic_load_n(flag, __ATOMIC_ACQUIRE) != 0;
}

static inline void cancel_flag_set(volatile sig_atomic_t *flag) {
    if (flag) __atomic_store_n(flag, 1, __ATOMIC_RELEASE);
}

/* ---- Arena bump allocator (per-turn/per-parse scratch) ---- */

typedef struct ArenaChunk {
    struct ArenaChunk *next;
    size_t cap;
    size_t used;
    unsigned char data[];
} ArenaChunk;

typedef struct {
    ArenaChunk *head;
    size_t default_chunk;
} Arena;

void  arena_init(Arena *a, size_t default_chunk);
void *arena_alloc(Arena *a, size_t size, size_t align);
char *arena_strndup(Arena *a, const char *s, size_t len);
char *arena_strdup(Arena *a, const char *s);
void  arena_reset(Arena *a);
void  arena_free(Arena *a);
void  arena_wipe_free(Arena *a);

/* ---- Growable byte buffer ---- */

typedef struct {
    char  *data;
    size_t len;
    size_t cap;
} Buf;

void buf_init(Buf *b);
bool buf_reserve(Buf *b, size_t extra);
bool buf_append(Buf *b, const void *src, size_t len);
bool buf_append_str(Buf *b, const char *s);
bool buf_append_ch(Buf *b, char c);
bool buf_append_f(Buf *b, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
bool buf_append_json_str(Buf *b, const char *s, size_t len);
void buf_clear(Buf *b);
void buf_free(Buf *b);

/* ---- Hashing, CSPRNG & constant-time helpers ---- */

typedef struct {
    uint32_t state[8];
    uint64_t bitcount;
    uint8_t  buf[64];
    size_t   buflen;
} Sha256Ctx;

void     sha256_init(Sha256Ctx *ctx);
void     sha256_update(Sha256Ctx *ctx, const void *data, size_t len);
void     sha256_final_hex(Sha256Ctx *ctx, char hex_out[65]);
void     sha256_hex(const void *data, size_t len, char hex_out[65]);
bool     random_bytes_secure(uint8_t *dst, size_t n);
bool     random_hex_token(char *hex_out, size_t nbytes);
bool     const_time_eq(const void *a, const void *b, size_t len);
void     wipe_bytes(void *ptr, size_t n);

uint64_t fnv1a64(const void *data, size_t len);
size_t   est_tokens_conservative(size_t bytes);
bool     str_contains_ci(const char *haystack, const char *needle);
size_t   copy_single_line_utf8(char *dst, size_t dst_cap, const char *src, size_t src_len);
uint64_t now_unix_sec(void);
uint64_t now_mono_ns(void);

/* ---- Low-level POSIX I/O helpers ---- */

bool    write_all_fd(int fd, const void *data, size_t len);
ssize_t pread_all_fd(int fd, void *buf, size_t len, uint64_t off);
bool    pipe_cloexec(int fds[2], bool nonblock);
bool    mkdir_p(const char *path);
bool    path_join(char *dst, size_t dst_cap, const char *dir, const char *name);
bool    atomic_write_file(const char *path, const void *data, size_t len);
bool    atomic_write_file_mode(const char *path, const void *data, size_t len, mode_t mode);
bool    read_file_all(const char *path, Buf *out, size_t max_bytes, bool *truncated_out);
bool    read_file_range(const char *path, int start_line, int end_line, Buf *out, int *total_lines_out);

/* Resolve an executable regular file (S_ISREG + X_OK) pre-fork() so multi-threaded children call execv/execve. */
bool    core_resolve_exec(const char *cmd, char *out, size_t cap);

/* Portable thread creation with an explicit 2 MiB stack (safe on musl 128 KiB and macOS 512 KiB defaults). */
int     core_thread_create(pthread_t *tid, void *(*fn)(void *), void *arg);

#endif
