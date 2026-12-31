#include "store.h"
#include "json.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#define INITIAL_MAP_CAP 64u

uint8_t mem_kind_from_str(const char *s) {
    if (!s) return MEM_KIND_NOTE;
    if (strcasecmp(s, "decision") == 0)     return MEM_KIND_DECISION;
    if (strcasecmp(s, "architecture") == 0) return MEM_KIND_DECISION;
    if (strcasecmp(s, "bugfix") == 0)       return MEM_KIND_BUGFIX;
    if (strcasecmp(s, "discovery") == 0)    return MEM_KIND_DISCOVERY;
    if (strcasecmp(s, "pattern") == 0)      return MEM_KIND_DISCOVERY;
    if (strcasecmp(s, "spec") == 0)         return MEM_KIND_SPEC;
    if (strcasecmp(s, "config") == 0)       return MEM_KIND_FACT;
    if (strcasecmp(s, "preference") == 0)   return MEM_KIND_FACT;
    if (strcasecmp(s, "fact") == 0)         return MEM_KIND_FACT;
    return MEM_KIND_NOTE;
}

const char *mem_kind_to_str(uint8_t kind) {
    switch (kind) {
        case MEM_KIND_DECISION:  return "decision";
        case MEM_KIND_BUGFIX:    return "bugfix";
        case MEM_KIND_DISCOVERY: return "discovery";
        case MEM_KIND_SPEC:      return "spec";
        case MEM_KIND_FACT:      return "fact";
        default:                 return "note";
    }
}

uint8_t mem_scope_from_str(const char *s) {
    if (!s || !s[0]) return MEM_SCOPE_PROJECT;
    if (strcasecmp(s, "personal") == 0) return MEM_SCOPE_PERSONAL;
    if (strcasecmp(s, "global") == 0)   return MEM_SCOPE_GLOBAL;
    return MEM_SCOPE_PROJECT;
}

const char *mem_scope_to_str(uint8_t scope) {
    switch (scope) {
        case MEM_SCOPE_PERSONAL: return "personal";
        case MEM_SCOPE_GLOBAL:   return "global";
        default:                 return "project";
    }
}

/* Canonical lowercase single-line project key (max 47 chars) so hashes match case-insensitively (B4). */
static void canonical_project_key(const char *raw, char out[48]) {
    out[0] = '\0';
    if (!raw || !raw[0]) return;
    while (*raw && isspace((unsigned char)*raw)) raw++;
    size_t slen = strlen(raw);
    while (slen > 0 && isspace((unsigned char)raw[slen - 1u])) slen--;
    size_t n = copy_single_line_utf8(out, 48u, raw, slen);
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)out[i];
        if (c >= 'A' && c <= 'Z') out[i] = (char)(c + ('a' - 'A'));
    }
}

/* ---- Canonical Project ID Detection ---- */

static void normalize_project_name(const char *raw, char *out, size_t cap) {
    if (!out || cap < 2u) return;
    out[0] = '\0';
    if (!raw) return;
    while (*raw && isspace((unsigned char)*raw)) raw++;
    size_t len = strlen(raw);
    while (len > 0 && (isspace((unsigned char)raw[len - 1u]) || raw[len - 1u] == '/')) len--;
    if (len >= 4u && strncasecmp(raw + len - 4u, ".git", 4u) == 0) len -= 4u;

    const char *start = raw;
    const char *end = raw + len;
    const char *scheme = (const char *)memmem(raw, len, "://", 3u);
    if (scheme) {
        const char *slash = (const char *)memchr(scheme + 3, '/', (size_t)(end - (scheme + 3)));
        if (slash && slash + 1 < end) start = slash + 1;
    } else {
        const char *at = (const char *)memchr(raw, '@', len);
        const char *col = at ? (const char *)memchr(at, ':', (size_t)(end - at)) : NULL;
        if (col && col + 1 < end) start = col + 1;
    }
    while (start < end && *start == '/') start++;

    size_t pos = 0;
    for (const char *p = start; p < end && pos + 1u < cap; p++) {
        unsigned char c = (unsigned char)*p;
        if (isalnum(c) || c == '-' || c == '_' || c == '.' || c == '/') {
            out[pos++] = (char)tolower(c);
        }
    }
    while (pos > 0 && (out[pos - 1u] == '/' || out[pos - 1u] == '.')) pos--;
    out[pos] = '\0';
}

static bool parse_git_origin_url(const char *git_cfg_path, char *out, size_t cap) {
    Buf raw;
    buf_init(&raw);
    if (!read_file_all(git_cfg_path, &raw, 128u * 1024u, NULL) || !raw.data) {
        buf_free(&raw);
        return false;
    }
    bool in_origin = false;
    bool found = false;
    const char *p = raw.data;
    const char *end = raw.data + raw.len;
    while (p < end) {
        const char *nl = (const char *)memchr(p, '\n', (size_t)(end - p));
        size_t ll = nl ? (size_t)(nl - p) : (size_t)(end - p);
        while (ll > 0 && (p[ll - 1u] == '\r' || isspace((unsigned char)p[ll - 1u]))) ll--;
        const char *s = p;
        while (ll > 0 && isspace((unsigned char)*s)) { s++; ll--; }
        if (ll > 0 && *s == '[') {
            /* A4: Check exact 17-byte section header length before strncasecmp. */
            in_origin = (ll == 17u && strncasecmp(s, "[remote \"origin\"]", 17u) == 0);
        } else if (in_origin && ll > 4u && strncasecmp(s, "url", 3u) == 0 &&
                   (s[3] == '=' || isspace((unsigned char)s[3]))) {
            const char *eq = (const char *)memchr(s + 3, '=', ll - 3u);
            if (eq) {
                const char *v = eq + 1;
                size_t vl = (size_t)((s + ll) - v);
                while (vl > 0 && isspace((unsigned char)*v)) { v++; vl--; }
                char tmp[512];
                size_t cp = vl < sizeof(tmp) - 1u ? vl : sizeof(tmp) - 1u;
                memcpy(tmp, v, cp);
                tmp[cp] = '\0';
                normalize_project_name(tmp, out, cap);
                if (out[0]) { found = true; break; }
            }
        }
        p = nl ? (nl + 1) : end;
    }
    buf_free(&raw);
    return found;
}

bool store_detect_project_id(const char *cwd, char *out, size_t cap) {
    if (!out || cap < 4u) return false;
    out[0] = '\0';
    char cur[4096];
    if (cwd && cwd[0]) {
        if (!realpath(cwd, cur)) {
            snprintf(cur, sizeof(cur), "%s", cwd);
        }
    } else {
        if (!getcwd(cur, sizeof(cur))) return false;
    }

    char scan[4096];
    snprintf(scan, sizeof(scan), "%s", cur);
    for (int depth = 0; depth < 32; depth++) {
        char gp[4096];
        if (!path_join(gp, sizeof(gp), scan, ".git")) break;
        struct stat st;
        if (lstat(gp, &st) == 0) {
            if (S_ISDIR(st.st_mode)) {
                char cfg[4096];
                if (path_join(cfg, sizeof(cfg), gp, "config") &&
                    parse_git_origin_url(cfg, out, cap)) {
                    return true;
                }
            } else if (S_ISREG(st.st_mode)) {
                Buf gf;
                buf_init(&gf);
                if (read_file_all(gp, &gf, 4096u, NULL) && gf.data && strncmp(gf.data, "gitdir:", 7u) == 0) {
                    char *gd = gf.data + 7;
                    while (*gd == ' ' || *gd == '\t') gd++;
                    size_t gl = strlen(gd);
                    while (gl > 0 && (gd[gl - 1u] == '\n' || gd[gl - 1u] == '\r' || gd[gl - 1u] == ' ')) gd[--gl] = '\0';
                    char gpath[4096];
                    if (gd[0] == '/') snprintf(gpath, sizeof(gpath), "%s", gd);
                    else (void)path_join(gpath, sizeof(gpath), scan, gd);
                    char cfg[4096];
                    if (path_join(cfg, sizeof(cfg), gpath, "config") &&
                        parse_git_origin_url(cfg, out, cap)) {
                        buf_free(&gf);
                        return true;
                    }
                    if (path_join(cfg, sizeof(cfg), gpath, "../../config") &&
                        parse_git_origin_url(cfg, out, cap)) {
                        buf_free(&gf);
                        return true;
                    }
                }
                buf_free(&gf);
            }
            const char *base = strrchr(scan, '/');
            normalize_project_name((base && base[1]) ? (base + 1) : scan, out, cap);
            return out[0] != '\0';
        }
        char *sl = strrchr(scan, '/');
        if (!sl || sl == scan) break;
        *sl = '\0';
    }

    const char *base = strrchr(cur, '/');
    normalize_project_name((base && base[1]) ? (base + 1) : cur, out, cap);
    return out[0] != '\0';
}

/* ---- Low-level Locking & Bounds-Safe mmap Helpers ---- */

static uint64_t file_size_fd(int fd) {
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size < 0) return 0;
    return (uint64_t)st.st_size;
}

static bool store_lock(Store *s, int op) {
    if (!s || s->lock_fd < 0) return true;
    while (flock(s->lock_fd, op) < 0) {
        if (errno == EINTR) continue;
        return false;
    }
    return true;
}

static void store_unlock(Store *s) {
    if (!s || s->lock_fd < 0) return;
    while (flock(s->lock_fd, LOCK_UN) < 0 && errno == EINTR) {}
}

static void unmap_mem(Store *s) {
    if (s->mem_map && s->mem_map != MAP_FAILED) {
        munmap(s->mem_map, s->mem_map_bytes);
    }
    s->mem_map = NULL;
    s->mem_map_bytes = 0;
    s->mem_map_cap = 0;
}

static void unmap_blob(Store *s) {
    if (s->blob_map && s->blob_map != MAP_FAILED) {
        munmap(s->blob_map, s->blob_map_bytes);
    }
    s->blob_map = NULL;
    s->blob_map_bytes = 0;
    s->blob_map_cap = 0;
}

static void mem_tri_unmap(Store *s) {
    if (s->tri_map && s->tri_map != MAP_FAILED) {
        munmap(s->tri_map, s->tri_map_bytes);
    }
    s->tri_map = NULL;
    s->tri_map_bytes = 0;
    s->tri_gen = 0;
    s->tri_dev = 0;
    s->tri_ino = 0;
    s->tri_mtime = 0;
    s->tri_indexed_count = 0;
    s->tri_post_count = 0;
    s->tri_off = NULL;
    s->tri_post = NULL;
    free(s->tri_bucket_ok);
    s->tri_bucket_ok = NULL;
}

static void mem_tri_unlink_safe(const Store *s) {
    if (!s || !s->dir[0]) return;
    int dfd = open(s->dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dfd < 0) return;
    (void)unlinkat(dfd, "mem.tri", 0);
    close(dfd);
}

/* ---- Compact Inverted Trigram Sidecar (mem.tri) Helpers ---- */

_Static_assert(sizeof(((MemIdxEntry *)0)->key) +
               sizeof(((MemIdxEntry *)0)->title) +
               sizeof(((MemIdxEntry *)0)->project) <= 256u,
               "MemIdxEntry text fields exceed trigram bound");
_Static_assert(sizeof(((MemIdxEntry *)0)->title) <= 128u,
               "MemIdxEntry.title exceeds query trigram bound");

static inline unsigned char mem_ascii_lower(unsigned char c) {
    return (c >= 'A' && c <= 'Z') ? (unsigned char)(c + ('a' - 'A')) : c;
}

static inline unsigned char mem_ascii_upper(unsigned char c) {
    return (c >= 'a' && c <= 'z') ? (unsigned char)(c - ('a' - 'A')) : c;
}

static int mem_ascii_strcasecmp(const char *a, const char *b) {
    for (;;) {
        unsigned char ca = mem_ascii_lower((unsigned char)*a++);
        unsigned char cb = mem_ascii_lower((unsigned char)*b++);
        if (ca != cb || ca == 0u) return (int)ca - (int)cb;
    }
}

static inline uint32_t mem_tri_code(unsigned char c) {
    if (c >= 'a' && c <= 'z') return (uint32_t)(c - 'a' + 1u);
    if (c >= 'A' && c <= 'Z') return (uint32_t)(c - 'A' + 1u);
    if (c >= '0' && c <= '9') return (uint32_t)(c - '0' + 27u);
    if (c == '_') return 37u;
    return 0u;
}

static void mem_tri_extract_append(const char *str, size_t len,
                                   uint16_t *out, size_t *io_n, size_t cap) {
    if (!str || len < 3u || !out || !io_n) return;
    size_t n = *io_n;
    for (size_t i = 0; i + 2u < len; i++) {
        uint32_t c0 = mem_tri_code((unsigned char)str[i]);
        uint32_t c1 = mem_tri_code((unsigned char)str[i + 1u]);
        uint32_t c2 = mem_tri_code((unsigned char)str[i + 2u]);
        uint16_t tid = (uint16_t)((c0 * MEM_TRI_ALPHA + c1) * MEM_TRI_ALPHA + c2);
        bool dup = false;
        for (size_t k = 0; k < n; k++) {
            if (out[k] == tid) { dup = true; break; }
        }
        if (!dup && n < cap) out[n++] = tid;
    }
    *io_n = n;
}

static inline void mem_tri_count_field(const char *fld, size_t max_cap, uint32_t stamp,
                                       uint32_t *seen, uint32_t *counts, uint64_t *total_p) {
    if (!fld || !fld[0]) return;
    size_t len = strnlen(fld, max_cap);
    if (len < 3u) return;
    for (size_t i = 0; i + 2u < len; i++) {
        uint32_t c0 = mem_tri_code((unsigned char)fld[i]);
        uint32_t c1 = mem_tri_code((unsigned char)fld[i + 1u]);
        uint32_t c2 = mem_tri_code((unsigned char)fld[i + 2u]);
        uint32_t tid = (c0 * MEM_TRI_ALPHA + c1) * MEM_TRI_ALPHA + c2;
        if (seen[tid] != stamp) {
            seen[tid] = stamp;
            counts[tid]++;
            (*total_p)++;
        }
    }
}

static inline bool mem_tri_fill_field(const char *fld, size_t max_cap, uint32_t entry_idx,
                                      uint32_t stamp, uint32_t b_lo, uint32_t b_hi,
                                      uint32_t *seen, uint32_t *cursor,
                                      uint32_t *stripe_buf, uint32_t stripe_n) {
    if (!fld || !fld[0]) return true;
    size_t len = strnlen(fld, max_cap);
    if (len < 3u) return true;
    for (size_t i = 0; i + 2u < len; i++) {
        uint32_t c0 = mem_tri_code((unsigned char)fld[i]);
        uint32_t c1 = mem_tri_code((unsigned char)fld[i + 1u]);
        uint32_t c2 = mem_tri_code((unsigned char)fld[i + 2u]);
        uint32_t tid = (c0 * MEM_TRI_ALPHA + c1) * MEM_TRI_ALPHA + c2;
        if (tid >= b_lo && tid < b_hi && seen[tid] != stamp) {
            seen[tid] = stamp;
            if (cursor[tid] >= stripe_n) return false;
            stripe_buf[cursor[tid]++] = entry_idx;
        }
    }
    return true;
}

typedef enum {
    TRI_SYNC_OK = 0,
    TRI_SYNC_FALLBACK = 1,
    TRI_SYNC_FATAL = 2
} MemTriSyncRes;

static bool mem_tri_try_attach_locked(Store *s);
static bool mem_tri_build_locked(Store *s);
static MemTriSyncRes mem_tri_sync_and_maybe_build_locked(Store *s, bool *holds_ex_inout, bool *lock_held_inout);

static bool map_mem_idx(Store *s, uint32_t min_cap, bool allow_grow) {
    uint64_t fsz = file_size_fd(s->mem_idx_fd);
    uint64_t need = sizeof(MemIdxHeader) + (uint64_t)min_cap * sizeof(MemIdxEntry);
    if (fsz < need) {
        if (!allow_grow || s->read_only) return false;
        if (ftruncate(s->mem_idx_fd, (off_t)need) != 0) return false;
        fsz = need;
    }
    unmap_mem(s);
    int prot = s->read_only ? PROT_READ : (PROT_READ | PROT_WRITE);
    int flags = s->read_only ? MAP_PRIVATE : MAP_SHARED;
    void *m = mmap(NULL, (size_t)fsz, prot, flags, s->mem_idx_fd, 0);
    if (m == MAP_FAILED) return false;
    s->mem_map = m;
    s->mem_map_bytes = (size_t)fsz;
    s->mem_map_cap = (uint32_t)((fsz - sizeof(MemIdxHeader)) / sizeof(MemIdxEntry));
    return true;
}

static bool map_blob_idx_ro(Store *s, uint32_t min_cap) {
    uint64_t fsz = file_size_fd(s->blob_idx_fd);
    uint64_t need = sizeof(BlobIdxHeader) + (uint64_t)min_cap * sizeof(BlobIdxEntry);
    if (fsz < need || fsz > (1024ULL * 1024ULL * 1024ULL)) return false;
    unmap_blob(s);
    void *m = mmap(NULL, (size_t)fsz, PROT_READ, MAP_PRIVATE, s->blob_idx_fd, 0);
    if (m == MAP_FAILED) return false;
    s->blob_map = m;
    s->blob_map_bytes = (size_t)fsz;
    s->blob_map_cap = (uint32_t)((fsz - sizeof(BlobIdxHeader)) / sizeof(BlobIdxEntry));
    return true;
}

static bool map_blob_idx(Store *s, uint32_t min_cap) {
    uint64_t fsz = file_size_fd(s->blob_idx_fd);
    uint64_t need = sizeof(BlobIdxHeader) + (uint64_t)min_cap * sizeof(BlobIdxEntry);
    if (fsz < need) {
        if (ftruncate(s->blob_idx_fd, (off_t)need) != 0) return false;
        fsz = need;
    }
    unmap_blob(s);
    void *m = mmap(NULL, (size_t)fsz, PROT_READ | PROT_WRITE, MAP_SHARED, s->blob_idx_fd, 0);
    if (m == MAP_FAILED) return false;
    s->blob_map = m;
    s->blob_map_bytes = (size_t)fsz;
    s->blob_map_cap = (uint32_t)((fsz - sizeof(BlobIdxHeader)) / sizeof(BlobIdxEntry));
    return true;
}

static MemIdxHeader *mem_hdr(const Store *s) {
    return (MemIdxHeader *)s->mem_map;
}

static MemIdxEntry *mem_entries(const Store *s) {
    return (MemIdxEntry *)((unsigned char *)s->mem_map + sizeof(MemIdxHeader));
}

static uint32_t safe_mem_count(const Store *s) {
    if (!s || !s->mem_map || s->mem_map_bytes < sizeof(MemIdxHeader)) return 0;
    uint32_t c = mem_hdr(s)->count;
    return c <= s->mem_map_cap ? c : s->mem_map_cap;
}

static BlobIdxHeader *blob_hdr(const Store *s) {
    return (BlobIdxHeader *)s->blob_map;
}

static BlobIdxEntry *blob_entries(const Store *s) {
    return (BlobIdxEntry *)((unsigned char *)s->blob_map + sizeof(BlobIdxHeader));
}

static uint32_t safe_blob_count(const Store *s) {
    if (!s || !s->blob_map || s->blob_map_bytes < sizeof(BlobIdxHeader)) return 0;
    uint32_t c = blob_hdr(s)->count;
    return c <= s->blob_map_cap ? c : s->blob_map_cap;
}

static bool mem_idx_grow_if_needed(Store *s) {
    MemIdxHeader *h = mem_hdr(s);
    if (h->count < s->mem_map_cap) return true;
    uint32_t new_cap = s->mem_map_cap ? (s->mem_map_cap * 2u) : INITIAL_MAP_CAP;
    if (new_cap <= h->count) new_cap = h->count + INITIAL_MAP_CAP;
    return map_mem_idx(s, new_cap, true);
}

static bool blob_idx_grow_if_needed(Store *s) {
    BlobIdxHeader *h = blob_hdr(s);
    if (h->count < s->blob_map_cap) return true;
    uint32_t new_cap = s->blob_map_cap ? (s->blob_map_cap * 2u) : INITIAL_MAP_CAP;
    if (new_cap <= h->count) new_cap = h->count + INITIAL_MAP_CAP;
    return map_blob_idx(s, new_cap);
}

static bool mem_entry_invariants_ok(const MemIdxEntry *e, uint64_t next_id, uint64_t log_sz) {
    if (!e || e->id == 0 || e->id >= next_id) return false;
    if (e->offset > log_sz || (uint64_t)e->len > log_sz - e->offset) return false;
    if (e->project[sizeof(e->project) - 1u] != '\0' ||
        e->key[sizeof(e->key) - 1u] != '\0' ||
        e->title[sizeof(e->title) - 1u] != '\0') return false;
    return true;
}

static bool mem_idx_validate_range(Store *s, const MemIdxHeader *h,
                                   uint32_t start_idx, uint64_t prev_id,
                                   uint64_t *last_id_out) {
    uint64_t cur_prev = prev_id;
    if (start_idx < h->count) {
        MemIdxEntry buf[64];
        uint32_t idx = start_idx;
        while (idx < h->count) {
            uint32_t take = h->count - idx;
            if (take > 64u) take = 64u;
            size_t bytes = (size_t)take * sizeof(MemIdxEntry);
            uint64_t off = sizeof(MemIdxHeader) + (uint64_t)idx * sizeof(MemIdxEntry);
            if (pread_all_fd(s->mem_idx_fd, buf, bytes, off) != (ssize_t)bytes) return false;
            for (uint32_t j = 0; j < take; j++) {
                const MemIdxEntry *e = &buf[j];
                if (e->id <= cur_prev || !mem_entry_invariants_ok(e, h->next_id, s->mem_log_size)) {
                    return false;
                }
                cur_prev = e->id;
            }
            idx += take;
        }
    }
    if (last_id_out) *last_id_out = cur_prev;
    return true;
}

/* B2: Validate header, count bounds, monotonic IDs, payload offsets, and NUL terminators. */
static bool mem_idx_is_valid(Store *s) {
    s->mem_validated_count = 0;
    s->mem_validated_last_id = 0;
    uint64_t fsz = file_size_fd(s->mem_idx_fd);
    if (fsz < sizeof(MemIdxHeader)) return false;
    MemIdxHeader h;
    if (pread_all_fd(s->mem_idx_fd, &h, sizeof(h), 0) != (ssize_t)sizeof(h)) return false;
    if (h.magic != HARN_MEM_IDX_MAGIC || h.version != HARN_IDX_VERSION) return false;
    if (h.source_size != s->mem_log_size || h.next_id < 1u) return false;
    uint64_t max_entries = (fsz - sizeof(MemIdxHeader)) / sizeof(MemIdxEntry);
    if ((uint64_t)h.count > max_entries) return false;
    uint64_t last_id = 0;
    if (!mem_idx_validate_range(s, &h, 0u, 0u, &last_id)) return false;
    s->mem_validated_count = h.count;
    s->mem_validated_last_id = last_id;
    s->mem_validated_gen = h.reserved[0];
    return true;
}

static bool blob_idx_is_valid(Store *s) {
    uint64_t fsz = file_size_fd(s->blob_idx_fd);
    if (fsz < sizeof(BlobIdxHeader)) return false;
    BlobIdxHeader h;
    if (pread_all_fd(s->blob_idx_fd, &h, sizeof(h), 0) != (ssize_t)sizeof(h)) return false;
    if (h.magic != HARN_BLOB_IDX_MAGIC || h.version != HARN_IDX_VERSION) return false;
    if (h.source_size != s->blob_log_size || h.next_id < 1u) return false;
    uint64_t max_entries = (fsz - sizeof(BlobIdxHeader)) / sizeof(BlobIdxEntry);
    return (uint64_t)h.count <= max_entries;
}

static uint64_t mem_key_ht_hash(uint64_t proj_hash, uint64_t key_hash) {
    uint64_t x = (proj_hash * 0x9E3779B97F4A7C15ULL) ^ key_hash;
    x ^= x >> 33;
    x *= 0xFF51AFD7ED558CCDULL;
    x ^= x >> 33;
    return x;
}

static void mem_key_ht_free(Store *s) {
    free(s->mem_key_ht);
    s->mem_key_ht = NULL;
    s->mem_key_ht_cap = 0;
    s->mem_key_ht_used = 0;
    s->mem_key_ht_cnt = 0;
    s->mem_key_ht_gen = 0;
}

static void mem_key_ht_clear(Store *s, uint64_t gen) {
    if (s->mem_key_ht && s->mem_key_ht_cap > 0) {
        memset(s->mem_key_ht, 0, (size_t)s->mem_key_ht_cap * sizeof(uint32_t));
    }
    s->mem_key_ht_used = 0;
    s->mem_key_ht_cnt = 0;
    s->mem_key_ht_gen = gen;
}

static bool mem_key_ht_ensure(Store *s, uint32_t min_slots) {
    if (s->mem_key_ht && s->mem_key_ht_cap >= min_slots &&
        (uint64_t)s->mem_key_ht_used * 2u < (uint64_t)s->mem_key_ht_cap) {
        return true;
    }
    uint32_t new_cap = s->mem_key_ht_cap ? s->mem_key_ht_cap : 256u;
    while (new_cap < min_slots || (uint64_t)s->mem_key_ht_used * 2u >= (uint64_t)new_cap) {
        if (new_cap > (1u << 29)) return false;
        new_cap <<= 1u;
    }
    uint32_t *nt = (uint32_t *)calloc(new_cap, sizeof(uint32_t));
    if (!nt) return false;
    uint32_t mask = new_cap - 1u;
    const MemIdxEntry *es = s->mem_map ? mem_entries(s) : NULL;
    uint32_t cnt = safe_mem_count(s);
    if (s->mem_key_ht && es) {
        for (uint32_t i = 0; i < s->mem_key_ht_cap; i++) {
            uint32_t v = s->mem_key_ht[i];
            if (v == 0 || v > cnt) continue;
            const MemIdxEntry *e = &es[v - 1u];
            uint32_t sl = (uint32_t)mem_key_ht_hash(e->project_hash, e->key_hash) & mask;
            while (nt[sl] != 0) sl = (sl + 1u) & mask;
            nt[sl] = v;
        }
    }
    free(s->mem_key_ht);
    s->mem_key_ht = nt;
    s->mem_key_ht_cap = new_cap;
    return true;
}

static bool mem_key_ht_upsert_idx(Store *s, uint32_t entry_idx) {
    if (!s->mem_map) return false;
    const MemIdxEntry *es = mem_entries(s);
    const MemIdxEntry *ne = &es[entry_idx];
    if (!ne->key[0]) return true;
    if (!mem_key_ht_ensure(s, 256u)) return false;
    uint32_t mask = s->mem_key_ht_cap - 1u;
    uint32_t sl = (uint32_t)mem_key_ht_hash(ne->project_hash, ne->key_hash) & mask;
    while (s->mem_key_ht[sl] != 0) {
        uint32_t ex = s->mem_key_ht[sl] - 1u;
        const MemIdxEntry *oe = &es[ex];
        if (oe->project_hash == ne->project_hash &&
            oe->key_hash == ne->key_hash &&
            strcmp(oe->project, ne->project) == 0 &&
            strcmp(oe->key, ne->key) == 0) {
            s->mem_key_ht[sl] = entry_idx + 1u;
            return true;
        }
        sl = (sl + 1u) & mask;
    }
    s->mem_key_ht[sl] = entry_idx + 1u;
    s->mem_key_ht_used++;
    return true;
}

static bool mem_key_ht_sync(Store *s) {
    if (!s || !s->mem_map) return false;
    uint32_t cnt = safe_mem_count(s);
    uint64_t gen = mem_hdr(s)->reserved[0];
    if (!s->mem_key_ht || s->mem_key_ht_gen != gen || cnt < s->mem_key_ht_cnt) {
        uint64_t target = (uint64_t)cnt * 2ULL;
        uint32_t want = 256u;
        while ((uint64_t)want < target && want < (1u << 29)) want <<= 1u;
        mem_key_ht_clear(s, gen);
        if (!mem_key_ht_ensure(s, want)) {
            mem_key_ht_free(s);
            return false;
        }
    }
    if (s->mem_key_ht_cnt < cnt) {
        const MemIdxEntry *es = mem_entries(s);
        for (uint32_t i = s->mem_key_ht_cnt; i < cnt; i++) {
            const MemIdxEntry *e = &es[i];
            if ((e->flags & MEM_FLAG_STALE) == 0 && e->key[0]) {
                if (!mem_key_ht_upsert_idx(s, i)) {
                    mem_key_ht_free(s);
                    return false;
                }
            }
        }
        s->mem_key_ht_cnt = cnt;
    }
    return true;
}

static void mark_superseded_key(Store *s, uint64_t proj_hash, const char *project,
                                uint64_t key_hash, const char *key) {
    if (!key || !key[0]) return;
    const char *pr = project ? project : "";
    uint32_t cnt = safe_mem_count(s);
    if (cnt == 0) return;
    MemIdxEntry *es = mem_entries(s);

    if (mem_key_ht_sync(s) && s->mem_key_ht && s->mem_key_ht_cap > 0) {
        uint32_t mask = s->mem_key_ht_cap - 1u;
        uint32_t sl = (uint32_t)mem_key_ht_hash(proj_hash, key_hash) & mask;
        while (s->mem_key_ht[sl] != 0) {
            uint32_t idx = s->mem_key_ht[sl] - 1u;
            if (idx < cnt) {
                MemIdxEntry *e = &es[idx];
                if (e->project_hash == proj_hash &&
                    e->key_hash == key_hash &&
                    strcmp(e->project, pr) == 0 &&
                    strcmp(e->key, key) == 0) {
                    e->flags |= MEM_FLAG_STALE;
                    return;
                }
            }
            sl = (sl + 1u) & mask;
        }
        return;
    }

    for (uint32_t i = cnt; i > 0; i--) {
        MemIdxEntry *e = &es[i - 1u];
        if ((e->flags & MEM_FLAG_STALE) == 0 &&
            e->project_hash == proj_hash &&
            e->key_hash == key_hash &&
            strcmp(e->project, pr) == 0 &&
            strcmp(e->key, key) == 0) {
            e->flags |= MEM_FLAG_STALE;
            break;
        }
    }
}

static MemIdxEntry *find_entry_mut_unlocked(Store *s, uint64_t id) {
    uint32_t cnt = safe_mem_count(s);
    if (cnt == 0 || id == 0) return NULL;
    MemIdxEntry *es = mem_entries(s);
    if (id <= cnt && es[id - 1u].id == id) return &es[id - 1u];
    uint32_t lo = 0, hi = cnt;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2u;
        if (es[mid].id < id) lo = mid + 1u;
        else if (es[mid].id > id) hi = mid;
        else return &es[mid];
    }
    return NULL;
}

/* Must be called ONLY under LOCK_EX! */
static bool store_mem_rebuild_unlocked(Store *s) {
    struct stat lst;
    if (fstat(s->mem_log_fd, &lst) != 0 || lst.st_size < 0) {
        unmap_mem(s);
        return false;
    }
    uint64_t log_sz = (uint64_t)lst.st_size;
    uint64_t prev_gen = s->mem_validated_gen;
    {
        MemIdxHeader old_h;
        if (pread_all_fd(s->mem_idx_fd, &old_h, sizeof(old_h), 0) == (ssize_t)sizeof(old_h) &&
            old_h.magic == HARN_MEM_IDX_MAGIC && old_h.version == HARN_IDX_VERSION &&
            old_h.reserved[0] != 0) {
            prev_gen = old_h.reserved[0];
        }
    }
    s->mem_validated_count = 0;
    s->mem_validated_last_id = 0;
    mem_tri_unmap(s);
    s->tri_corrupt_seen = false;
    s->tri_cap_exceeded_gen = 0;
    mem_tri_unlink_safe(s);
    unmap_mem(s);
    if (ftruncate(s->mem_idx_fd, 0) != 0) return false;
    if (!map_mem_idx(s, INITIAL_MAP_CAP, true)) return false;

    uint64_t new_gen = 0;
    if (!random_bytes_secure((uint8_t *)&new_gen, sizeof(new_gen)) || new_gen == 0 || new_gen == prev_gen) {
        new_gen = (prev_gen ^ now_mono_ns() ^ 0x9E3779B97F4A7C15ULL) + 1u;
        if (new_gen == 0 || new_gen == prev_gen) new_gen = prev_gen + 1u;
        if (new_gen == 0) new_gen = 1u;
    }

    MemIdxHeader *h = mem_hdr(s);
    memset(h, 0, sizeof(*h));
    h->magic = HARN_MEM_IDX_MAGIC;
    h->version = HARN_IDX_VERSION;
    h->next_id = 1;
    h->reserved[0] = new_gen;

    s->mem_log_size = log_sz;
    mem_key_ht_clear(s, new_gen);
    if (log_sz == 0) {
        h->source_size = 0;
        s->mem_validated_count = 0;
        s->mem_validated_last_id = 0;
        s->mem_validated_gen = new_gen;
        return true;
    }

    /* B2/S41-B1: Fail-closed torn-tail truncation (never wipe mem.jsonl on read error or ignore ftruncate failure). */
    {
        char last_ch = 0;
        if (pread_all_fd(s->mem_log_fd, &last_ch, 1u, log_sz - 1u) != 1) { unmap_mem(s); return false; }
        if (last_ch != '\n') {
            uint64_t scan = log_sz;
            char tbuf[4096];
            uint64_t valid_end = 0;
            while (scan > 0) {
                size_t step = scan > sizeof(tbuf) ? sizeof(tbuf) : (size_t)scan;
                uint64_t off = scan - step;
                if (pread_all_fd(s->mem_log_fd, tbuf, step, off) != (ssize_t)step) { unmap_mem(s); return false; }
                for (size_t k = step; k > 0; k--) {
                    if (tbuf[k - 1u] == '\n') { valid_end = off + (uint64_t)k; goto torn_done; }
                }
                scan = off;
            }
        torn_done:
            if (ftruncate(s->mem_log_fd, (off_t)valid_end) != 0) { unmap_mem(s); return false; }
            log_sz = valid_end;
            s->mem_log_size = log_sz;
        }
    }
    if (log_sz == 0) {
        h->source_size = 0;
        s->mem_validated_count = 0;
        s->mem_validated_last_id = 0;
        s->mem_validated_gen = new_gen;
        return true;
    }

    /* Stream mem.jsonl in fixed 64 KiB chunks (O(1) RAM even on multi-GB logs) with O(1) key_ht supersede! */
    enum { REB_CHUNK = 65536 };
    char *chunk = (char *)malloc(REB_CHUNK);
    if (!chunk) { unmap_mem(s); return false; }
    Buf lbuf;
    buf_init(&lbuf);
    Arena a;
    arena_init(&a, 16384u);

    uint64_t off = 0;
    uint64_t line_start_off = 0;
    bool ok = true;
    while (off < log_sz) {
        size_t want = (size_t)((log_sz - off) > (uint64_t)REB_CHUNK ? (uint64_t)REB_CHUNK : (log_sz - off));
        ssize_t got = pread_all_fd(s->mem_log_fd, chunk, want, off);
        if (got <= 0) { ok = false; break; }
        uint64_t chunk_base = off;
        off += (uint64_t)got;

        size_t p = 0;
        while (p < (size_t)got) {
            const char *nl = (const char *)memchr(chunk + p, '\n', (size_t)got - p);
            size_t seg = nl ? (size_t)(nl - (chunk + p)) : ((size_t)got - p);
            if (lbuf.len == 0) line_start_off = chunk_base + (uint64_t)p;
            if (seg > 0 && !buf_append(&lbuf, chunk + p, seg)) { ok = false; break; }
            if (nl) {
                size_t line_len = lbuf.len;
                if (line_len > 0) {
                    arena_reset(&a);
                    const JsonVal *v = json_parse(lbuf.data, line_len, &a, NULL);
                    if (v && v->type == JSON_OBJ) {
                        const char *op = json_get_str(v, "op", "");
                        if (strcmp(op, "review") == 0) {
                            int64_t tid = json_get_i64(v, "target_id", 0);
                            if (tid > 0) {
                                MemIdxEntry *te = find_entry_mut_unlocked(s, (uint64_t)tid);
                                if (te) te->flags &= ~MEM_FLAG_NEEDS_REVIEW;
                            }
                        } else {
                            h = mem_hdr(s);
                            int64_t id_i = json_get_i64(v, "id", 0);
                            uint64_t id = id_i > 0 ? (uint64_t)id_i : h->next_id;
                            if (id >= h->next_id) h->next_id = id + 1u;

                            size_t klen = 0, tlen = 0, blen = 0, plen = 0;
                            const char *key     = json_get_str_len(v, "key", &klen);
                            const char *title   = json_get_str_len(v, "title", &tlen);
                            const char *body    = json_get_str_len(v, "body", &blen);
                            const char *proj    = json_get_str_len(v, "project", &plen);
                            (void)body;
                            const char *kind_s  = json_get_str(v, "kind", "note");
                            const char *scope_s = json_get_str(v, "scope", "project");
                            bool pinned = json_get_bool(v, "pinned", false) || (json_get_i64(v, "pinned", 0) != 0);
                            bool needs_rev = json_get_bool(v, "needs_review", false);
                            uint64_t ts = (uint64_t)json_get_i64(v, "ts", 0);

                            if (line_len > UINT32_MAX || !mem_idx_grow_if_needed(s)) { ok = false; break; }
                            h = mem_hdr(s);
                            MemIdxEntry e;
                            memset(&e, 0, sizeof(e));
                            e.id = id;
                            e.offset = line_start_off;
                            e.len = (uint32_t)line_len;
                            e.flags = (pinned ? MEM_FLAG_PINNED : 0u) | (needs_rev ? MEM_FLAG_NEEDS_REVIEW : 0u);
                            e.ts = ts;
                            e.kind = mem_kind_from_str(kind_s);
                            e.scope = mem_scope_from_str(scope_s);
                            e.body_tokens = (uint32_t)est_tokens_conservative(blen);
                            if (proj && plen > 0) {
                                char ptmp[256];
                                size_t cp = plen < sizeof(ptmp) - 1u ? plen : sizeof(ptmp) - 1u;
                                memcpy(ptmp, proj, cp);
                                ptmp[cp] = '\0';
                                canonical_project_key(ptmp, e.project);
                                if (e.project[0]) e.project_hash = fnv1a64(e.project, strlen(e.project));
                            }
                            if (key && klen > 0) {
                                copy_single_line_utf8(e.key, sizeof(e.key), key, klen);
                                e.key_hash = fnv1a64(e.key, strlen(e.key));
                                mark_superseded_key(s, e.project_hash, e.project, e.key_hash, e.key);
                            }
                            if (title && tlen > 0) {
                                copy_single_line_utf8(e.title, sizeof(e.title), title, tlen);
                            }
                            uint32_t new_idx = h->count;
                            mem_entries(s)[new_idx] = e;
                            h->count = new_idx + 1u;
                            if (s->mem_key_ht && s->mem_key_ht_gen == h->reserved[0] && s->mem_key_ht_cnt == new_idx) {
                                if (!e.key[0] || mem_key_ht_upsert_idx(s, new_idx)) s->mem_key_ht_cnt = h->count;
                                else mem_key_ht_free(s);
                            }
                        }
                    }
                    buf_clear(&lbuf);
                }
                p += seg + 1u;
            } else {
                p += seg;
            }
        }
        if (!ok) break;
    }

    arena_free(&a);
    buf_free(&lbuf);
    free(chunk);
    if (!ok) { unmap_mem(s); return false; }
    mem_hdr(s)->source_size = log_sz;
    uint32_t final_cnt = mem_hdr(s)->count;
    s->mem_validated_count = final_cnt;
    s->mem_validated_last_id = (final_cnt > 0) ? mem_entries(s)[final_cnt - 1u].id : 0u;
    s->mem_validated_gen = mem_hdr(s)->reserved[0];
    return true;
}

bool store_mem_rebuild(Store *s) {
    if (!s || s->read_only || s->mem_idx_fd < 0) return false;
    bool need_lock = !s->batch_locked;
    if (need_lock && !store_lock(s, LOCK_EX)) return false;
    bool ok = store_mem_rebuild_unlocked(s);
    if (need_lock) store_unlock(s);
    return ok;
}

/* B1/S43-B1: Never dereference truncated mmap; track lock ownership accurately across LOCK_SH -> LOCK_EX upgrades! */
static bool store_mem_sync_locked(Store *s, bool *holds_ex_inout, bool *lock_held_inout) {
    if (!s || s->mem_log_fd < 0 || s->mem_idx_fd < 0) return false;
    struct stat lst, ist;
    if (fstat(s->mem_log_fd, &lst) != 0 || lst.st_size < 0 ||
        fstat(s->mem_idx_fd, &ist) != 0 || ist.st_size < 0) {
        unmap_mem(s);
        return false;
    }
    uint64_t cur_log_sz = (uint64_t)lst.st_size;
    uint64_t cur_idx_sz = (uint64_t)ist.st_size;

    bool size_mismatch = (!s->mem_map) ||
                         (cur_idx_sz < sizeof(MemIdxHeader)) ||
                         (cur_idx_sz != s->mem_map_bytes) ||
                         (cur_log_sz != s->mem_log_size);
    bool stale = size_mismatch;
    if (!stale) {
        /* Safe to read mem_hdr(s) because cur_idx_sz == s->mem_map_bytes >= sizeof(MemIdxHeader). */
        const MemIdxHeader *h = mem_hdr(s);
        if (h->magic != HARN_MEM_IDX_MAGIC || h->version != HARN_IDX_VERSION ||
            h->source_size != cur_log_sz || h->count > s->mem_map_cap ||
            h->reserved[0] != s->mem_validated_gen) {
            stale = true;
        }
    }
    if (!stale) return true;

    uint64_t prev_log_sz = s->mem_log_size;
    s->mem_log_size = cur_log_sz;
    /* Enterprise O(delta) fast path (S39-B1 hardened): requires non-shrinking log, matching
     * 64-bit rebuild_gen (reserved[0]), exact validated anchor (pe.id == mem_validated_last_id
     * + offset/len/NUL invariants), and validates only newly appended entries [mem_validated_count..h.count). */
    if (cur_log_sz >= prev_log_sz && cur_idx_sz >= sizeof(MemIdxHeader)) {
        MemIdxHeader h;
        if (pread_all_fd(s->mem_idx_fd, &h, sizeof(h), 0) == (ssize_t)sizeof(h) &&
            h.magic == HARN_MEM_IDX_MAGIC && h.version == HARN_IDX_VERSION &&
            h.source_size == cur_log_sz && h.next_id >= 1u &&
            h.reserved[0] == s->mem_validated_gen) {
            uint64_t max_entries = (cur_idx_sz - sizeof(MemIdxHeader)) / sizeof(MemIdxEntry);
            if ((uint64_t)h.count <= max_entries && h.count >= s->mem_validated_count) {
                uint64_t prev_id = 0;
                bool prev_ok = true;
                if (s->mem_validated_count > 0) {
                    MemIdxEntry pe;
                    uint64_t poff = sizeof(MemIdxHeader) + (uint64_t)(s->mem_validated_count - 1u) * sizeof(MemIdxEntry);
                    if (pread_all_fd(s->mem_idx_fd, &pe, sizeof(pe), poff) == (ssize_t)sizeof(pe) &&
                        pe.id == s->mem_validated_last_id &&
                        mem_entry_invariants_ok(&pe, h.next_id, cur_log_sz)) {
                        prev_id = pe.id;
                    } else {
                        prev_ok = false;
                    }
                }
                uint64_t new_last_id = prev_id;
                if (prev_ok && mem_idx_validate_range(s, &h, s->mem_validated_count, prev_id, &new_last_id)) {
                    if (s->mem_map && !s->read_only && cur_idx_sz == s->mem_map_bytes) {
                        s->mem_validated_count = h.count;
                        s->mem_validated_last_id = new_last_id;
                        return true;
                    }
                    if (map_mem_idx(s, h.count, false)) {
                        s->mem_validated_count = h.count;
                        s->mem_validated_last_id = new_last_id;
                        return true;
                    }
                    s->mem_validated_count = 0;
                    s->mem_validated_last_id = 0;
                    return false;
                }
            }
        }
    }

    s->mem_validated_count = 0;
    s->mem_validated_last_id = 0;
    if (mem_idx_is_valid(s)) {
        MemIdxHeader h;
        if (pread_all_fd(s->mem_idx_fd, &h, sizeof(h), 0) == (ssize_t)sizeof(h)) {
            if (map_mem_idx(s, h.count, false)) return true;
            s->mem_validated_count = 0;
            s->mem_validated_last_id = 0;
            return false;
        }
    }
    if (s->read_only) return false;

    /* Rebuild requires LOCK_EX; if caller only held LOCK_SH, upgrade safely and re-check. */
    if (!(*holds_ex_inout)) {
        if (lock_held_inout) *lock_held_inout = false;
        store_unlock(s);
        if (!store_lock(s, LOCK_EX)) return false;
        if (lock_held_inout) *lock_held_inout = true;
        *holds_ex_inout = true;
        s->mem_log_size = file_size_fd(s->mem_log_fd);
        if (mem_idx_is_valid(s)) {
            MemIdxHeader h;
            if (pread_all_fd(s->mem_idx_fd, &h, sizeof(h), 0) == (ssize_t)sizeof(h)) {
                if (map_mem_idx(s, h.count, false)) return true;
                s->mem_validated_count = 0;
                s->mem_validated_last_id = 0;
                return false;
            }
        }
    }
    return store_mem_rebuild_unlocked(s);
}

bool store_mem_sync_now(Store *s) {
    if (!s) return false;
    bool need_lock = !s->batch_locked;
    bool holds_ex = s->batch_locked;
    bool lock_held = s->batch_locked;
    if (need_lock) {
        if (!store_lock(s, LOCK_SH)) return false;
        lock_held = true;
    }
    bool ok = store_mem_sync_locked(s, &holds_ex, &lock_held);
    if (need_lock && lock_held) store_unlock(s);
    return ok;
}

bool store_mem_batch_begin(Store *s) {
    if (!s || s->read_only || s->batch_locked) return false;
    if (!store_lock(s, LOCK_EX)) return false;
    bool holds_ex = true;
    bool lock_held = true;
    if (!store_mem_sync_locked(s, &holds_ex, &lock_held)) {
        if (lock_held) store_unlock(s);
        return false;
    }
    s->batch_locked = true;
    return true;
}

void store_mem_batch_end(Store *s) {
    if (!s || !s->batch_locked) return;
    if (s->mem_map && s->mem_map != MAP_FAILED) {
        msync(s->mem_map, s->mem_map_bytes, MS_ASYNC);
    }
    s->batch_locked = false;
    store_unlock(s);
}

static bool store_blob_rebuild_unlocked(Store *s) {
    unmap_blob(s);
    if (ftruncate(s->blob_idx_fd, 0) != 0) return false;
    if (!map_blob_idx(s, INITIAL_MAP_CAP)) return false;

    BlobIdxHeader *h = blob_hdr(s);
    memset(h, 0, sizeof(*h));
    h->magic = HARN_BLOB_IDX_MAGIC;
    h->version = HARN_IDX_VERSION;
    h->next_id = 1;

    uint64_t log_sz = file_size_fd(s->blob_log_fd);
    s->blob_log_size = log_sz;
    uint64_t pos = 0;

    while (pos < log_sz) {
        char hdr_line[256];
        size_t want = sizeof(hdr_line) - 1u;
        if (pos + want > log_sz) want = (size_t)(log_sz - pos);
        ssize_t got = pread_all_fd(s->blob_log_fd, hdr_line, want, pos);
        if (got <= 0) break;
        hdr_line[got] = '\0';

        char *nl = strchr(hdr_line, '\n');
        if (!nl || hdr_line[0] != '@' || hdr_line[1] != 'B') break;
        *nl = '\0';

        unsigned long long id = 0, blen = 0, hash = 0, ts = 0;
        char label[88];
        label[0] = '\0';
        int scanned = sscanf(hdr_line + 2, "%llu %llu %llx %llu %87[^\n]",
                             &id, &blen, &hash, &ts, label);
        if (scanned < 4) break;

        uint64_t payload_off = pos + (uint64_t)(nl - hdr_line) + 1u;
        if (payload_off > log_sz || blen > UINT32_MAX || blen > log_sz - payload_off) break;

        if (!blob_idx_grow_if_needed(s)) return false;
        h = blob_hdr(s);
        BlobIdxEntry e;
        memset(&e, 0, sizeof(e));
        e.id = (uint64_t)id;
        e.offset = payload_off;
        e.len = (uint32_t)blen;
        e.hash = (uint64_t)hash;
        e.ts = (uint64_t)ts;
        copy_single_line_utf8(e.label, sizeof(e.label), label, strlen(label));
        blob_entries(s)[h->count++] = e;
        if (e.id >= h->next_id) h->next_id = e.id + 1u;

        pos = payload_off + blen;
        if (pos < log_sz) {
            char sep = 0;
            if (pread_all_fd(s->blob_log_fd, &sep, 1u, pos) == 1 && sep == '\n') pos++;
        }
    }

    blob_hdr(s)->source_size = log_sz;
    return true;
}

bool store_blob_rebuild(Store *s) {
    if (!s || s->read_only || s->blob_idx_fd < 0) return false;
    bool need_lock = !s->batch_locked;
    if (need_lock && !store_lock(s, LOCK_EX)) return false;
    bool ok = store_blob_rebuild_unlocked(s);
    if (need_lock) store_unlock(s);
    return ok;
}

static bool store_open_dirfd(Store *s, int dfd, const char *dir_label, bool is_global) {
    memset(s, 0, sizeof(*s));
    s->lock_fd = -1;
    s->mem_log_fd = -1;
    s->mem_idx_fd = -1;
    s->blob_log_fd = -1;
    s->blob_idx_fd = -1;
    s->is_global = is_global;

    if (!dir_label || !dir_label[0] || strlen(dir_label) >= sizeof(s->dir)) return false;
    strcpy(s->dir, dir_label);

    if (!path_join(s->mem_log_path, sizeof(s->mem_log_path), dir_label, "mem.jsonl") ||
        !path_join(s->mem_idx_path, sizeof(s->mem_idx_path), dir_label, "mem.idx") ||
        !path_join(s->mem_tri_path, sizeof(s->mem_tri_path), dir_label, "mem.tri") ||
        !path_join(s->blob_log_path, sizeof(s->blob_log_path), dir_label, "blobs.log") ||
        !path_join(s->blob_idx_path, sizeof(s->blob_idx_path), dir_label, "blobs.idx") ||
        !path_join(s->lock_path, sizeof(s->lock_path), dir_label, ".store.lock")) {
        return false;
    }

    mode_t fmode = is_global ? 0600 : 0644;
    s->lock_fd     = openat(dfd, ".store.lock", O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
    s->mem_log_fd  = openat(dfd, "mem.jsonl",   O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, fmode);
    s->mem_idx_fd  = openat(dfd, "mem.idx",     O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, fmode);
    s->blob_log_fd = openat(dfd, "blobs.log",   O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, fmode);
    s->blob_idx_fd = openat(dfd, "blobs.idx",   O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, fmode);
    if (s->lock_fd < 0 || s->mem_log_fd < 0 || s->mem_idx_fd < 0 ||
        s->blob_log_fd < 0 || s->blob_idx_fd < 0) {
        store_close(s);
        return false;
    }
    if (is_global) {
        /* A5: Enforce 0600 on pre-existing files too. */
        (void)fchmod(s->lock_fd, 0600);
        (void)fchmod(s->mem_log_fd, 0600);
        (void)fchmod(s->mem_idx_fd, 0600);
        (void)fchmod(s->blob_log_fd, 0600);
        (void)fchmod(s->blob_idx_fd, 0600);
    }

    if (!store_lock(s, LOCK_EX)) {
        store_close(s);
        return false;
    }

    s->mem_log_size = file_size_fd(s->mem_log_fd);
    s->blob_log_size = file_size_fd(s->blob_log_fd);

    bool ok = true;
    if (mem_idx_is_valid(s)) {
        MemIdxHeader h;
        uint32_t cap = INITIAL_MAP_CAP;
        if (pread_all_fd(s->mem_idx_fd, &h, sizeof(h), 0) == (ssize_t)sizeof(h) && h.count > cap) {
            cap = h.count;
        }
        ok = map_mem_idx(s, cap, true);
    } else {
        ok = store_mem_rebuild_unlocked(s);
    }

    if (ok) {
        if (blob_idx_is_valid(s)) {
            ok = map_blob_idx(s, INITIAL_MAP_CAP);
        } else {
            ok = store_blob_rebuild_unlocked(s);
        }
    }
    if (ok) {
        (void)mem_tri_try_attach_locked(s);
    }

    store_unlock(s);
    if (!ok) {
        store_close(s);
        return false;
    }
    return true;
}

bool store_open(Store *s, const char *dir) {
    if (!s || !dir || !dir[0]) return false;
    if (!mkdir_p(dir)) return false;
    int dfd = open(dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dfd < 0) return false;
    bool ok = store_open_dirfd(s, dfd, dir, false);
    close(dfd);
    return ok;
}

/* B5: Strict O_NOFOLLOW on BOTH ~/.zaiq and ~/.zaiq/global_mem via openat + fchmod(0700). */
bool store_open_global(Store *s, const char *home_dir) {
    const char *h = (home_dir && home_dir[0]) ? home_dir : getenv("ZAIQ_HOME");
    if (!h || !h[0]) h = getenv("HOME");
    if (!h || !h[0]) return false;
    char zdir[4096], gdir[4096];
    if (!path_join(zdir, sizeof(zdir), h, ".zaiq") ||
        !path_join(gdir, sizeof(gdir), zdir, "global_mem")) {
        return false;
    }
    if (mkdir(zdir, 0700) != 0 && errno != EEXIST) {
        if (!mkdir_p(zdir)) return false;
    }
    int zfd = open(zdir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (zfd < 0) return false;
    (void)fchmod(zfd, 0700);

    if (mkdirat(zfd, "global_mem", 0700) != 0 && errno != EEXIST) {
        close(zfd);
        return false;
    }
    int gfd = openat(zfd, "global_mem", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    close(zfd);
    if (gfd < 0) return false;
    (void)fchmod(gfd, 0700);

    bool ok = store_open_dirfd(s, gfd, gdir, true);
    close(gfd);
    return ok;
}

static bool store_open_ro_dirfd(Store *s, int dfd, const char *dir_label, bool is_global) {
    memset(s, 0, sizeof(*s));
    s->lock_fd = -1;
    s->mem_log_fd = -1;
    s->mem_idx_fd = -1;
    s->blob_log_fd = -1;
    s->blob_idx_fd = -1;
    s->is_global = is_global;
    s->read_only = true;
    if (!dir_label || !dir_label[0] || strlen(dir_label) >= sizeof(s->dir)) return false;
    strcpy(s->dir, dir_label);
    (void)path_join(s->mem_tri_path, sizeof(s->mem_tri_path), dir_label, "mem.tri");

    s->lock_fd     = openat(dfd, ".store.lock", O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    s->mem_log_fd  = openat(dfd, "mem.jsonl",   O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    s->mem_idx_fd  = openat(dfd, "mem.idx",     O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (s->mem_log_fd < 0 || s->mem_idx_fd < 0) {
        store_close(s);
        return false;
    }
    struct stat st1, st2;
    if (fstat(s->mem_log_fd, &st1) != 0 || !S_ISREG(st1.st_mode) ||
        fstat(s->mem_idx_fd, &st2) != 0 || !S_ISREG(st2.st_mode)) {
        store_close(s);
        return false;
    }
    int bl_fd = openat(dfd, "blobs.log", O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    int bi_fd = openat(dfd, "blobs.idx", O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (bl_fd >= 0 && bi_fd >= 0) {
        struct stat sb1, sb2;
        if (fstat(bl_fd, &sb1) == 0 && S_ISREG(sb1.st_mode) &&
            fstat(bi_fd, &sb2) == 0 && S_ISREG(sb2.st_mode)) {
            s->blob_log_fd = bl_fd;
            s->blob_idx_fd = bi_fd;
        } else {
            close(bl_fd);
            close(bi_fd);
        }
    } else {
        if (bl_fd >= 0) close(bl_fd);
        if (bi_fd >= 0) close(bi_fd);
    }
    if (!store_lock(s, LOCK_SH)) { store_close(s); return false; }
    s->mem_log_size = file_size_fd(s->mem_log_fd);
    bool ok = false;
    if (mem_idx_is_valid(s)) {
        MemIdxHeader h;
        if (pread_all_fd(s->mem_idx_fd, &h, sizeof(h), 0) == (ssize_t)sizeof(h)) {
            ok = map_mem_idx(s, h.count, false);
            if (ok) (void)mem_tri_try_attach_locked(s);
        }
    }
    if (ok && s->blob_log_fd >= 0 && s->blob_idx_fd >= 0) {
        s->blob_log_size = file_size_fd(s->blob_log_fd);
        if (blob_idx_is_valid(s)) {
            BlobIdxHeader bh;
            if (pread_all_fd(s->blob_idx_fd, &bh, sizeof(bh), 0) == (ssize_t)sizeof(bh)) {
                (void)map_blob_idx_ro(s, bh.count);
            }
        }
    }
    store_unlock(s);
    if (!ok) { store_close(s); return false; }
    return true;
}

bool store_read_lock(Store *s) {
    if (!s || s->mem_log_fd < 0 || s->mem_idx_fd < 0) return false;
    if (!store_lock(s, LOCK_SH)) return false;
    bool holds_ex = false;
    bool lock_held = true;
    if (!store_mem_sync_locked(s, &holds_ex, &lock_held)) {
        if (lock_held) store_unlock(s);
        return false;
    }
    if (!lock_held) {
        if (!store_lock(s, LOCK_SH)) return false;
    } else if (holds_ex) {
        if (!store_lock(s, LOCK_SH)) { store_unlock(s); return false; }
    }
    if (s->read_only && s->blob_log_fd >= 0 && s->blob_idx_fd >= 0) {
        uint64_t bsz = file_size_fd(s->blob_log_fd);
        if (bsz != s->blob_log_size || !s->blob_map) {
            s->blob_log_size = bsz;
            if (blob_idx_is_valid(s)) {
                BlobIdxHeader bh;
                if (pread_all_fd(s->blob_idx_fd, &bh, sizeof(bh), 0) == (ssize_t)sizeof(bh)) {
                    (void)map_blob_idx_ro(s, bh.count);
                }
            } else {
                unmap_blob(s);
            }
        }
    }
    return true;
}

void store_read_unlock(Store *s) {
    if (!s) return;
    store_unlock(s);
}

bool store_open_ro(Store *s, const char *dir) {
    if (!s || !dir || !dir[0]) return false;
    int dfd = open(dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dfd < 0) return false;
    bool ok = store_open_ro_dirfd(s, dfd, dir, false);
    close(dfd);
    return ok;
}

bool store_open_global_ro(Store *s, const char *home_dir) {
    const char *h = (home_dir && home_dir[0]) ? home_dir : getenv("ZAIQ_HOME");
    if (!h || !h[0]) h = getenv("HOME");
    if (!h || !h[0]) return false;
    char zdir[4096], gdir[4096];
    if (!path_join(zdir, sizeof(zdir), h, ".zaiq") ||
        !path_join(gdir, sizeof(gdir), zdir, "global_mem")) return false;
    int zfd = open(zdir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (zfd < 0) return false;
    int gfd = openat(zfd, "global_mem", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    close(zfd);
    if (gfd < 0) return false;
    bool ok = store_open_ro_dirfd(s, gfd, gdir, true);
    close(gfd);
    return ok;
}

void store_close(Store *s) {
    if (s->batch_locked) store_mem_batch_end(s);
    if (!s->read_only) {
        if (s->mem_map && s->mem_map != MAP_FAILED) {
            msync(s->mem_map, s->mem_map_bytes, MS_ASYNC);
        }
        if (s->blob_map && s->blob_map != MAP_FAILED) {
            msync(s->blob_map, s->blob_map_bytes, MS_ASYNC);
        }
    }
    mem_key_ht_free(s);
    mem_tri_unmap(s);
    unmap_mem(s);
    unmap_blob(s);
    if (s->mem_log_fd >= 0)  close(s->mem_log_fd);
    if (s->mem_idx_fd >= 0)  close(s->mem_idx_fd);
    if (s->blob_log_fd >= 0) close(s->blob_log_fd);
    if (s->blob_idx_fd >= 0) close(s->blob_idx_fd);
    if (s->lock_fd >= 0)     close(s->lock_fd);
    s->lock_fd = s->mem_log_fd = s->mem_idx_fd = s->blob_log_fd = s->blob_idx_fd = -1;
}

uint64_t store_mem_put_ex(Store *s, uint8_t kind, const char *key, const char *title,
                          const char *body, const char *ref,
                          const char *project, uint8_t scope, uint32_t flags,
                          uint64_t ts_override) {
    if (!s || s->read_only || s->mem_log_fd < 0) return 0;

    bool need_lock = !s->batch_locked;
    bool holds_ex = true;
    bool lock_held = s->batch_locked;
    if (need_lock) {
        if (!store_lock(s, LOCK_EX)) return 0;
        lock_held = true;
        if (!store_mem_sync_locked(s, &holds_ex, &lock_held)) {
            if (lock_held) store_unlock(s);
            return 0;
        }
    }

    if (!s->mem_map || !mem_idx_grow_if_needed(s)) {
        if (need_lock) store_unlock(s);
        return 0;
    }

    MemIdxHeader *h = mem_hdr(s);
    uint64_t id = h->next_id >= 1u ? h->next_id : 1u;
    uint64_t ts = ts_override > 0 ? ts_override : now_unix_sec();
    const char *k = key ? key : "";
    const char *t = title ? title : "";
    const char *b = body ? body : "";
    const char *r = ref ? ref : "";
    char clean_proj[48];
    canonical_project_key(project, clean_proj);
    size_t blen = strlen(b);
    bool pinned = (flags & MEM_FLAG_PINNED) != 0;
    bool needs_rev = (flags & MEM_FLAG_NEEDS_REVIEW) != 0;

    Buf line;
    buf_init(&line);
    bool ok = buf_append_f(&line, "{\"id\":%llu,\"ts\":%llu,\"kind\":",
                           (unsigned long long)id, (unsigned long long)ts) &&
              buf_append_json_str(&line, mem_kind_to_str(kind), strlen(mem_kind_to_str(kind))) &&
              buf_append_f(&line, ",\"pinned\":%d", pinned ? 1 : 0);
    if (ok && needs_rev) ok = buf_append_str(&line, ",\"needs_review\":true");
    if (ok && scope != MEM_SCOPE_PROJECT) {
        const char *ss = mem_scope_to_str(scope);
        ok = buf_append_str(&line, ",\"scope\":") && buf_append_json_str(&line, ss, strlen(ss));
    }
    if (ok && clean_proj[0]) {
        ok = buf_append_str(&line, ",\"project\":") &&
             buf_append_json_str(&line, clean_proj, strlen(clean_proj));
    }
    ok = ok &&
         buf_append_str(&line, ",\"key\":") &&
         buf_append_json_str(&line, k, strlen(k)) &&
         buf_append_str(&line, ",\"title\":") &&
         buf_append_json_str(&line, t, strlen(t)) &&
         buf_append_str(&line, ",\"body\":") &&
         buf_append_json_str(&line, b, blen) &&
         buf_append_str(&line, ",\"ref\":") &&
         buf_append_json_str(&line, r, strlen(r)) &&
         buf_append_str(&line, "}\n");
    if (!ok || line.len == 0 || line.len - 1u > UINT32_MAX) {
        buf_free(&line);
        if (need_lock) store_unlock(s);
        return 0;
    }

    uint64_t off = s->mem_log_size;
    size_t done = 0;
    while (done < line.len) {
        ssize_t w = pwrite(s->mem_log_fd, line.data + done, line.len - done, (off_t)(off + done));
        if (w < 0) {
            if (errno == EINTR) continue;
            buf_free(&line);
            if (need_lock) store_unlock(s);
            return 0;
        }
        done += (size_t)w;
    }

    size_t json_len = line.len - 1u;
    s->mem_log_size = off + line.len;
    buf_free(&line);

    MemIdxEntry e;
    memset(&e, 0, sizeof(e));
    e.id = id;
    e.offset = off;
    e.len = (uint32_t)json_len;
    e.flags = flags & (MEM_FLAG_PINNED | MEM_FLAG_NEEDS_REVIEW);
    e.ts = ts;
    e.kind = kind;
    e.scope = scope;
    e.body_tokens = (uint32_t)est_tokens_conservative(blen);
    if (clean_proj[0]) {
        snprintf(e.project, sizeof(e.project), "%s", clean_proj);
        e.project_hash = fnv1a64(e.project, strlen(e.project));
    }
    if (k[0]) {
        copy_single_line_utf8(e.key, sizeof(e.key), k, strlen(k));
        e.key_hash = fnv1a64(e.key, strlen(e.key));
        mark_superseded_key(s, e.project_hash, e.project, e.key_hash, e.key);
    }
    if (t[0]) {
        copy_single_line_utf8(e.title, sizeof(e.title), t, strlen(t));
    }

    h = mem_hdr(s);
    uint32_t new_idx = h->count;
    mem_entries(s)[new_idx] = e;
    h->count = new_idx + 1u;
    h->next_id = id + 1u;
    h->source_size = s->mem_log_size;
    if (s->mem_key_ht && s->mem_key_ht_gen == h->reserved[0] && s->mem_key_ht_cnt == new_idx) {
        if (!e.key[0] || mem_key_ht_upsert_idx(s, new_idx)) s->mem_key_ht_cnt = h->count;
        else mem_key_ht_free(s);
    }
    s->mem_validated_count = h->count;
    s->mem_validated_last_id = id;
    s->mem_validated_gen = h->reserved[0];
    if (need_lock) store_unlock(s);
    return id;
}

uint64_t store_mem_put(Store *s, uint8_t kind, const char *key, const char *title,
                       const char *body, const char *ref, bool pinned) {
    return store_mem_put_ex(s, kind, key, title, body, ref, "",
                            MEM_SCOPE_PROJECT, pinned ? MEM_FLAG_PINNED : 0u, 0u);
}

const MemIdxEntry *store_mem_entry(const Store *s, uint64_t id) {
    uint32_t cnt = safe_mem_count(s);
    if (cnt == 0 || id == 0) return NULL;
    const MemIdxEntry *es = mem_entries(s);
    if (id <= cnt && es[id - 1u].id == id) return &es[id - 1u];

    uint32_t lo = 0, hi = cnt;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2u;
        if (es[mid].id < id) lo = mid + 1u;
        else if (es[mid].id > id) hi = mid;
        else return &es[mid];
    }
    return NULL;
}

bool store_mem_read_entry(Store *s, uint64_t id, MemIdxEntry *out_copy) {
    if (!s || id == 0 || !out_copy) return false;
    bool need_lock = !s->batch_locked;
    bool holds_ex = s->batch_locked;
    bool lock_held = s->batch_locked;
    if (need_lock) {
        if (!store_lock(s, LOCK_SH)) return false;
        lock_held = true;
    }
    if (!store_mem_sync_locked(s, &holds_ex, &lock_held)) {
        if (need_lock && lock_held) store_unlock(s);
        return false;
    }
    const MemIdxEntry *e = store_mem_entry(s, id);
    bool ok = false;
    if (e) {
        *out_copy = *e;
        ok = true;
    }
    if (need_lock && lock_held) store_unlock(s);
    return ok;
}

bool store_mem_get_raw_safe(Store *s, uint64_t id, MemIdxEntry *meta_out, Buf *out) {
    if (!s || id == 0 || !out) return false;
    bool need_lock = !s->batch_locked;
    bool holds_ex = s->batch_locked;
    bool lock_held = s->batch_locked;
    if (need_lock) {
        if (!store_lock(s, LOCK_SH)) return false;
        lock_held = true;
    }
    if (!store_mem_sync_locked(s, &holds_ex, &lock_held)) {
        if (need_lock && lock_held) store_unlock(s);
        return false;
    }
    const MemIdxEntry *e = store_mem_entry(s, id);
    bool ok = false;
    if (e && e->offset <= s->mem_log_size && (uint64_t)e->len <= s->mem_log_size - e->offset) {
        if (meta_out) *meta_out = *e;
        if (buf_reserve(out, e->len)) {
            ssize_t got = pread_all_fd(s->mem_log_fd, out->data + out->len, e->len, e->offset);
            if (got == (ssize_t)e->len) {
                out->len += e->len;
                out->data[out->len] = '\0';
                ok = true;
            }
        }
    }
    if (need_lock && lock_held) store_unlock(s);
    return ok;
}

uint32_t store_mem_count(const Store *s) {
    return safe_mem_count(s);
}

const MemIdxEntry *store_mem_at(const Store *s, uint32_t idx) {
    uint32_t cnt = safe_mem_count(s);
    if (idx >= cnt) return NULL;
    return &mem_entries(s)[idx];
}

bool store_mem_get_raw(const Store *s, uint64_t id, Buf *out) {
    const MemIdxEntry *e = store_mem_entry(s, id);
    if (!e) return false;
    if (e->offset > s->mem_log_size || (uint64_t)e->len > s->mem_log_size - e->offset) return false;
    if (!buf_reserve(out, e->len)) return false;
    ssize_t got = pread_all_fd(s->mem_log_fd, out->data + out->len, e->len, e->offset);
    if (got != (ssize_t)e->len) return false;
    out->len += e->len;
    out->data[out->len] = '\0';
    return true;
}

static bool mem_tri_try_attach_locked(Store *s) {
    if (!s || !s->mem_map || !s->dir[0]) return false;
    uint32_t cnt = safe_mem_count(s);
    uint64_t exp_gen = mem_hdr(s)->reserved[0];

    int dfd = open(s->dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dfd < 0) return false;

    struct stat st;
    if (fstatat(dfd, "mem.tri", &st, AT_SYMLINK_NOFOLLOW) != 0 || !S_ISREG(st.st_mode)) {
        close(dfd);
        mem_tri_unmap(s);
        s->tri_corrupt_seen = false;
        return false;
    }

    if (s->tri_map &&
        (uint64_t)st.st_dev == s->tri_dev &&
        (uint64_t)st.st_ino == s->tri_ino &&
        (uint64_t)st.st_size == (uint64_t)s->tri_map_bytes &&
        s->tri_gen == exp_gen &&
        s->tri_indexed_count <= cnt &&
        !s->tri_corrupt_seen) {
        close(dfd);
        return true;
    }

    if (s->tri_corrupt_seen &&
        (uint64_t)st.st_dev == s->tri_dev &&
        (uint64_t)st.st_ino == s->tri_ino &&
        (uint64_t)st.st_size == (uint64_t)s->tri_map_bytes &&
        (int64_t)st.st_mtime == s->tri_mtime) {
        close(dfd);
        return false;
    }

    int tfd = openat(dfd, "mem.tri", O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    close(dfd);
    if (tfd < 0) {
        mem_tri_unmap(s);
        return false;
    }

    struct stat fst;
    if (fstat(tfd, &fst) != 0 || !S_ISREG(fst.st_mode) || fst.st_size < 0) {
        close(tfd);
        mem_tri_unmap(s);
        return false;
    }

    const uint64_t hdr_dir_bytes = sizeof(MemTriHeader) + (uint64_t)(MEM_TRI_BUCKETS + 1u) * sizeof(uint32_t);
    const uint64_t max_bytes = hdr_dir_bytes + (uint64_t)MEM_TRI_MAX_POSTINGS * sizeof(uint32_t);
    uint64_t fsz = (uint64_t)fst.st_size;
    if (fsz < hdr_dir_bytes || fsz > max_bytes || fsz > (uint64_t)SIZE_MAX) {
        close(tfd);
        mem_tri_unmap(s);
        s->tri_dev = (uint64_t)fst.st_dev;
        s->tri_ino = (uint64_t)fst.st_ino;
        s->tri_mtime = (int64_t)fst.st_mtime;
        s->tri_map_bytes = (size_t)fsz;
        s->tri_corrupt_seen = true;
        return false;
    }

    void *m = mmap(NULL, (size_t)fsz, PROT_READ, MAP_PRIVATE, tfd, 0);
    close(tfd);
    if (m == MAP_FAILED) {
        mem_tri_unmap(s);
        return false;
    }

    const MemTriHeader *th = (const MemTriHeader *)m;
    bool valid = (th->magic == HARN_MEM_TRI_MAGIC &&
                  th->version == HARN_MEM_TRI_VERSION &&
                  th->flags == 0u &&
                  th->idx_gen == exp_gen &&
                  th->indexed_count <= cnt &&
                  th->post_count <= MEM_TRI_MAX_POSTINGS &&
                  !(th->indexed_count == 0u && th->post_count > 0u) &&
                  fsz == hdr_dir_bytes + (uint64_t)th->post_count * sizeof(uint32_t));

    const uint32_t *toff = (const uint32_t *)((const uint8_t *)m + sizeof(MemTriHeader));
    if (valid) {
        if (toff[0] != 0u || toff[MEM_TRI_BUCKETS] != th->post_count) {
            valid = false;
        } else {
            for (uint32_t b = 0; b < MEM_TRI_BUCKETS; b++) {
                if (toff[b] > toff[b + 1u]) { valid = false; break; }
            }
        }
    }

    if (!valid) {
        munmap(m, (size_t)fsz);
        mem_tri_unmap(s);
        s->tri_dev = (uint64_t)fst.st_dev;
        s->tri_ino = (uint64_t)fst.st_ino;
        s->tri_mtime = (int64_t)fst.st_mtime;
        s->tri_map_bytes = (size_t)fsz;
        s->tri_corrupt_seen = true;
        return false;
    }

    uint8_t *bok = (uint8_t *)calloc((MEM_TRI_BUCKETS + 7u) / 8u, 1u);
    if (!bok) {
        munmap(m, (size_t)fsz);
        return false;
    }

    uint32_t icnt = th->indexed_count;
    uint32_t pcnt = th->post_count;
    mem_tri_unmap(s);
    s->tri_map = m;
    s->tri_map_bytes = (size_t)fsz;
    s->tri_gen = exp_gen;
    s->tri_dev = (uint64_t)fst.st_dev;
    s->tri_ino = (uint64_t)fst.st_ino;
    s->tri_mtime = (int64_t)fst.st_mtime;
    s->tri_indexed_count = icnt;
    s->tri_post_count = pcnt;
    s->tri_off = toff;
    s->tri_post = (pcnt > 0) ? (const uint32_t *)((const uint8_t *)m + hdr_dir_bytes) : NULL;
    s->tri_bucket_ok = bok;
    s->tri_corrupt_seen = false;
    return true;
}

static bool mem_tri_should_build(const Store *s, uint32_t cnt) {
    if (!s || s->read_only || !s->mem_map || cnt < MEM_TRI_MIN_ENTRIES) return false;
    if (s->tri_cap_exceeded_gen == mem_hdr(s)->reserved[0] && s->tri_cap_exceeded_gen != 0) return false;
    if (!s->tri_map || s->tri_corrupt_seen || s->tri_gen != mem_hdr(s)->reserved[0]) return true;
    if (s->tri_indexed_count > cnt) return true;
    uint32_t delta = cnt - s->tri_indexed_count;
    uint32_t thresh = s->tri_indexed_count / 4u;
    if (thresh < 2048u) thresh = 2048u;
    if (thresh > 32768u) thresh = 32768u;
    return delta >= thresh;
}

/* Must be called ONLY under LOCK_EX with valid s->mem_map and !s->read_only! */
static bool mem_tri_build_locked(Store *s) {
    if (!s || s->read_only || !s->mem_map || !s->dir[0]) return false;
    uint32_t cnt = safe_mem_count(s);
    if (cnt == 0u || cnt >= UINT32_MAX - 1u) return false;
    uint64_t gen = mem_hdr(s)->reserved[0];
    const MemIdxEntry *es = mem_entries(s);

    uint32_t *tri_off = (uint32_t *)calloc(MEM_TRI_BUCKETS + 1u, sizeof(uint32_t));
    uint32_t *seen    = (uint32_t *)calloc(MEM_TRI_BUCKETS, sizeof(uint32_t));
    if (!tri_off || !seen) {
        free(tri_off);
        free(seen);
        return false;
    }

    uint64_t total_p = 0;
    for (uint32_t i = 0; i < cnt; i++) {
        uint32_t stamp = i + 1u;
        mem_tri_count_field(es[i].key, sizeof(es[i].key), stamp, seen, tri_off, &total_p);
        mem_tri_count_field(es[i].title, sizeof(es[i].title), stamp, seen, tri_off, &total_p);
        mem_tri_count_field(es[i].project, sizeof(es[i].project), stamp, seen, tri_off, &total_p);
    }

    if (total_p > (uint64_t)MEM_TRI_MAX_POSTINGS) {
        free(tri_off);
        free(seen);
        mem_tri_unmap(s);
        s->tri_cap_exceeded_gen = gen;
        mem_tri_unlink_safe(s);
        return false;
    }

    /* Convert bucket counts -> prefix offsets tri_off[0..MEM_TRI_BUCKETS] */
    uint32_t acc = 0;
    for (uint32_t b = 0; b < MEM_TRI_BUCKETS; b++) {
        uint32_t c = tri_off[b];
        tri_off[b] = acc;
        acc += c;
    }
    tri_off[MEM_TRI_BUCKETS] = acc;

    int dfd = open(s->dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dfd < 0) {
        free(tri_off);
        free(seen);
        return false;
    }

    uint64_t rnd = 0;
    if (!random_bytes_secure((uint8_t *)&rnd, sizeof(rnd))) rnd = now_mono_ns();
    char tmp_name[96];
    snprintf(tmp_name, sizeof(tmp_name), ".mem.tri.tmp.%ld.%llx",
             (long)getpid(), (unsigned long long)rnd);
    mode_t fmode = s->is_global ? 0600 : 0644;
    int tfd = openat(dfd, tmp_name, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, fmode);
    if (tfd < 0) {
        close(dfd);
        free(tri_off);
        free(seen);
        return false;
    }
    /* S43-B3: Project stores respect process umask (matching mem.jsonl/mem.idx); global vaults fail-closed enforce 0600. */
    if (s->is_global && fchmod(tfd, 0600) != 0) {
        close(tfd);
        (void)unlinkat(dfd, tmp_name, 0);
        close(dfd);
        free(tri_off);
        free(seen);
        return false;
    }

    MemTriHeader th;
    memset(&th, 0, sizeof(th));
    th.magic = HARN_MEM_TRI_MAGIC;
    th.version = HARN_MEM_TRI_VERSION;
    th.flags = 0u;
    th.idx_gen = gen;
    th.indexed_count = cnt;
    th.post_count = (uint32_t)total_p;

    bool ok = write_all_fd(tfd, &th, sizeof(th)) &&
              write_all_fd(tfd, tri_off, (size_t)(MEM_TRI_BUCKETS + 1u) * sizeof(uint32_t));

    if (ok && total_p > 0) {
        uint32_t *cursor = (uint32_t *)malloc(MEM_TRI_BUCKETS * sizeof(uint32_t));
        uint32_t max_b = 0;
        for (uint32_t b = 0; b < MEM_TRI_BUCKETS; b++) {
            uint32_t bl = tri_off[b + 1u] - tri_off[b];
            if (bl > max_b) max_b = bl;
        }
        uint32_t stripe_cap = (total_p <= 33554432ULL) ? (uint32_t)total_p : 33554432u; /* <= 128 MiB */
        if (stripe_cap < max_b) stripe_cap = max_b;
        uint32_t *stripe_buf = cursor ? (uint32_t *)malloc((size_t)stripe_cap * sizeof(uint32_t)) : NULL;
        while (!stripe_buf && cursor && stripe_cap > max_b && stripe_cap > 2097152u) {
            stripe_cap /= 2u;
            if (stripe_cap < max_b) stripe_cap = max_b;
            stripe_buf = (uint32_t *)malloc((size_t)stripe_cap * sizeof(uint32_t));
        }
        if (!cursor || !stripe_buf) {
            ok = false;
        } else {
            uint32_t b_lo = 0;
            while (b_lo < MEM_TRI_BUCKETS && ok) {
                uint32_t base_off = tri_off[b_lo];
                uint32_t b_hi = b_lo;
                while (b_hi < MEM_TRI_BUCKETS &&
                       (tri_off[b_hi + 1u] - base_off) <= stripe_cap) {
                    b_hi++;
                }
                if (b_hi == b_lo) { ok = false; break; }
                uint32_t stripe_n = tri_off[b_hi] - base_off;
                if (stripe_n > 0) {
                    for (uint32_t b = b_lo; b < b_hi; b++) cursor[b] = tri_off[b] - base_off;
                    memset(seen + b_lo, 0, (size_t)(b_hi - b_lo) * sizeof(uint32_t));
                    for (uint32_t i = 0; i < cnt && ok; i++) {
                        uint32_t stamp = i + 1u;
                        if (!mem_tri_fill_field(es[i].key, sizeof(es[i].key), i, stamp,
                                                b_lo, b_hi, seen, cursor, stripe_buf, stripe_n) ||
                            !mem_tri_fill_field(es[i].title, sizeof(es[i].title), i, stamp,
                                                b_lo, b_hi, seen, cursor, stripe_buf, stripe_n) ||
                            !mem_tri_fill_field(es[i].project, sizeof(es[i].project), i, stamp,
                                                b_lo, b_hi, seen, cursor, stripe_buf, stripe_n)) {
                            ok = false;
                            break;
                        }
                    }
                    if (ok) {
                        for (uint32_t b = b_lo; b < b_hi; b++) {
                            if (cursor[b] != tri_off[b + 1u] - base_off) { ok = false; break; }
                        }
                    }
                    if (ok && !write_all_fd(tfd, stripe_buf, (size_t)stripe_n * sizeof(uint32_t))) ok = false;
                }
                b_lo = b_hi;
            }
        }
        free(stripe_buf);
        free(cursor);
    }

    if (close(tfd) != 0) ok = false;
    if (ok && renameat(dfd, tmp_name, dfd, "mem.tri") != 0) ok = false;
    if (!ok) (void)unlinkat(dfd, tmp_name, 0);
    close(dfd);
    free(tri_off);
    free(seen);

    if (!ok) return false;
    s->tri_corrupt_seen = false;
    return mem_tri_try_attach_locked(s);
}

static MemTriSyncRes mem_tri_sync_and_maybe_build_locked(Store *s, bool *holds_ex_inout, bool *lock_held_inout) {
    if (!s || !s->mem_map) return TRI_SYNC_FATAL;
    uint32_t cnt = safe_mem_count(s);
    (void)mem_tri_try_attach_locked(s);
    if (!mem_tri_should_build(s, cnt)) return s->tri_map ? TRI_SYNC_OK : TRI_SYNC_FALLBACK;

    if (!(*holds_ex_inout)) {
        if (lock_held_inout) *lock_held_inout = false;
        store_unlock(s);
        if (!store_lock(s, LOCK_EX)) return TRI_SYNC_FATAL;
        if (lock_held_inout) *lock_held_inout = true;
        *holds_ex_inout = true;
        if (!store_mem_sync_locked(s, holds_ex_inout, lock_held_inout)) return TRI_SYNC_FATAL;
        cnt = safe_mem_count(s);
        (void)mem_tri_try_attach_locked(s);
        if (!mem_tri_should_build(s, cnt)) return s->tri_map ? TRI_SYNC_OK : TRI_SYNC_FALLBACK;
    }
    return mem_tri_build_locked(s) ? TRI_SYNC_OK : TRI_SYNC_FALLBACK;
}

bool store_mem_tri_ensure(Store *s) {
    if (!s) return false;
    bool need_lock = !s->batch_locked;
    bool holds_ex = s->batch_locked;
    bool lock_held = s->batch_locked;
    if (need_lock) {
        if (!store_lock(s, LOCK_SH)) return false;
        lock_held = true;
    }
    bool ok = store_mem_sync_locked(s, &holds_ex, &lock_held);
    if (ok) {
        MemTriSyncRes tr = mem_tri_sync_and_maybe_build_locked(s, &holds_ex, &lock_held);
        ok = (tr == TRI_SYNC_OK && s->tri_map != NULL);
    }
    if (need_lock && lock_held) store_unlock(s);
    return ok;
}

static bool mem_tri_bucket_valid(const Store *s, uint8_t *bucket_ok_mut, uint32_t b) {
    if (!s || !s->tri_off || b >= MEM_TRI_BUCKETS) return false;
    if (bucket_ok_mut && (bucket_ok_mut[b >> 3u] & (uint8_t)(1u << (b & 7u)))) return true;
    uint32_t st = s->tri_off[b];
    uint32_t en = s->tri_off[b + 1u];
    if (st > en || en > s->tri_post_count) return false;
    if (st < en && !s->tri_post) return false;
    uint32_t icnt = s->tri_indexed_count;
    for (uint32_t p = st; p < en; p++) {
        uint32_t id = s->tri_post[p];
        if (id >= icnt) return false;
        if (p > st && id <= s->tri_post[p - 1u]) return false;
    }
    if (bucket_ok_mut) bucket_ok_mut[b >> 3u] |= (uint8_t)(1u << (b & 7u));
    return true;
}

static size_t mem_intersect_sorted_u32(uint32_t *a, size_t na, const uint32_t *b, size_t nb) {
    if (na == 0 || nb == 0) return 0u;
    size_t n = 0;
    if (nb > na * 8u) {
        size_t lo = 0;
        for (size_t i = 0; i < na && lo < nb; i++) {
            uint32_t target = a[i];
            size_t step = 1u;
            size_t hi = lo;
            while (hi < nb && b[hi] < target) {
                lo = hi + 1u;
                hi = lo + step;
                if (hi > nb) hi = nb;
                step <<= 1u;
            }
            size_t l = lo, r = (hi < nb) ? (hi + 1u) : nb;
            while (l < r) {
                size_t mid = l + (r - l) / 2u;
                if (b[mid] < target) l = mid + 1u;
                else r = mid;
            }
            lo = l;
            if (lo < nb && b[lo] == target) {
                a[n++] = target;
                lo++;
            }
        }
        return n;
    }
    size_t ia = 0, ib = 0;
    while (ia < na && ib < nb) {
        uint32_t va = a[ia], vb = b[ib];
        if (va == vb) { a[n++] = va; ia++; ib++; }
        else if (va < vb) ia++;
        else ib++;
    }
    return n;
}

static bool mem_union_sorted_u32(const uint32_t *a, size_t na,
                                 const uint32_t *b, size_t nb,
                                 uint32_t **out_buf, size_t *out_n) {
    if (na == 0 && nb == 0) { *out_buf = NULL; *out_n = 0; return true; }
    if (nb > SIZE_MAX / sizeof(uint32_t) || na > SIZE_MAX / sizeof(uint32_t) - nb) return false;
    uint32_t *res = (uint32_t *)malloc((na + nb) * sizeof(uint32_t));
    if (!res) return false;
    size_t ia = 0, ib = 0, n = 0;
    while (ia < na && ib < nb) {
        uint32_t va = a[ia], vb = b[ib];
        if (va < vb) { res[n++] = va; ia++; }
        else if (vb < va) { res[n++] = vb; ib++; }
        else { res[n++] = va; ia++; ib++; }
    }
    while (ia < na) res[n++] = a[ia++];
    while (ib < nb) res[n++] = b[ib++];
    *out_buf = res;
    *out_n = n;
    return true;
}

/* Intersect trigram buckets with selectivity early-stop (strict superset, zero false negatives).
 * Returns false on corrupt bucket or OOM (sets *corrupt_out=true on corruption). */
static bool mem_tri_intersect_buckets(const Store *s, uint8_t *bucket_ok_mut,
                                      const uint16_t *tids, size_t nt,
                                      const uint32_t **direct_out, uint32_t **alloc_out,
                                      size_t *ncands_out, bool *corrupt_out) {
    *direct_out = NULL;
    *alloc_out = NULL;
    *ncands_out = 0;
    if (corrupt_out) *corrupt_out = false;
    if (!s || !s->tri_map || !s->tri_off || nt == 0) return false;
    if (nt > 128u) nt = 128u;

    uint16_t ord[128];
    uint32_t blen[128];
    for (size_t i = 0; i < nt; i++) {
        uint16_t tid = tids[i];
        if (tid >= MEM_TRI_BUCKETS) {
            if (corrupt_out) *corrupt_out = true;
            return false;
        }
        uint32_t st = s->tri_off[tid], en = s->tri_off[tid + 1u];
        if (st > en || en > s->tri_post_count) {
            if (corrupt_out) *corrupt_out = true;
            return false;
        }
        ord[i] = tid;
        blen[i] = en - st;
    }

    for (size_t i = 1u; i < nt; i++) {
        uint16_t kt = ord[i];
        uint32_t kl = blen[i];
        size_t j = i;
        while (j > 0 && blen[j - 1u] > kl) {
            ord[j] = ord[j - 1u];
            blen[j] = blen[j - 1u];
            j--;
        }
        ord[j] = kt;
        blen[j] = kl;
    }

    if (blen[0] == 0u) return true;
    /* If even the rarest trigram covers >= half the vault, linear scan avoids heap copy. */
    if (s->tri_indexed_count >= 512u && blen[0] >= s->tri_indexed_count / 2u) return false;

    if (!mem_tri_bucket_valid(s, bucket_ok_mut, ord[0])) {
        if (corrupt_out) *corrupt_out = true;
        return false;
    }

    const uint32_t *b0 = s->tri_post + s->tri_off[ord[0]];
    size_t n = blen[0];
    if (nt == 1u || n <= 64u || ((uint64_t)blen[1] > (uint64_t)n * 32ULL && blen[1] > 65536u)) {
        *direct_out = b0;
        *ncands_out = n;
        return true;
    }

    uint32_t *cand = (uint32_t *)malloc(n * sizeof(uint32_t));
    if (!cand) return false;
    memcpy(cand, b0, n * sizeof(uint32_t));

    for (size_t i = 1u; i < nt && n > 64u; i++) {
        if ((uint64_t)blen[i] > (uint64_t)n * 32ULL && blen[i] > 65536u) break;
        if (!mem_tri_bucket_valid(s, bucket_ok_mut, ord[i])) {
            free(cand);
            if (corrupt_out) *corrupt_out = true;
            return false;
        }
        const uint32_t *bi = s->tri_post + s->tri_off[ord[i]];
        n = mem_intersect_sorted_u32(cand, n, bi, blen[i]);
        if (n == 0u) break;
    }

    if (n == 0u) {
        free(cand);
        return true;
    }
    *alloc_out = cand;
    *ncands_out = n;
    return true;
}

static inline bool fast_ci_has(const char *hay, const char *ndl_lo, size_t nlen,
                               unsigned char c0l, unsigned char c0u) {
    if (nlen == 0) return true;
    for (const unsigned char *p = (const unsigned char *)hay; *p; p++) {
        if (*p == c0l || *p == c0u) {
            size_t j = 1u;
            while (j < nlen && p[j]) {
                unsigned char ch = p[j];
                if (ch >= 'A' && ch <= 'Z') ch = (unsigned char)(ch + 32u);
                if (ch != (unsigned char)ndl_lo[j]) break;
                j++;
            }
            if (j == nlen) return true;
        }
    }
    return false;
}

static bool mem_term_could_match_kind(const char *lo, size_t len) {
    if (len == 0 || len > 9u) return false;
    unsigned char c0l = (unsigned char)lo[0];
    unsigned char c0u = mem_ascii_upper(c0l);
    return fast_ci_has("decision",  lo, len, c0l, c0u) ||
           fast_ci_has("bugfix",    lo, len, c0l, c0u) ||
           fast_ci_has("discovery", lo, len, c0l, c0u) ||
           fast_ci_has("spec",      lo, len, c0l, c0u) ||
           fast_ci_has("note",      lo, len, c0l, c0u) ||
           fast_ci_has("fact",      lo, len, c0l, c0u);
}

size_t store_mem_find(const Store *s, const char *query, bool include_stale,
                      uint64_t *out_ids, size_t max_out) {
    if (!s || !s->mem_map || !out_ids || max_out == 0) return 0;
    uint32_t cnt = safe_mem_count(s);
    if (cnt == 0) return 0;
    const MemIdxEntry *es = mem_entries(s);
    size_t found = 0;

    if (!query || !query[0]) {
        for (uint32_t i = cnt; i > 0 && found < max_out; i--) {
            const MemIdxEntry *e = &es[i - 1u];
            if (!include_stale && (e->flags & MEM_FLAG_STALE)) continue;
            out_ids[found++] = e->id;
        }
        return found;
    }

    size_t qlen = strlen(query);
    if (qlen >= sizeof(es[0].title)) return 0; /* exceeds max(key[56], title[96], kind[9]) */
    char qlo[128];
    for (size_t i = 0; i < qlen; i++) qlo[i] = (char)mem_ascii_lower((unsigned char)query[i]);
    qlo[qlen] = '\0';
    unsigned char c0l = (unsigned char)qlo[0];
    unsigned char c0u = mem_ascii_upper(c0l);
    bool could_kind = mem_term_could_match_kind(qlo, qlen);

    if (qlen >= 3u && !could_kind &&
        s->tri_map && !s->tri_corrupt_seen &&
        s->tri_gen == mem_hdr(s)->reserved[0] &&
        s->tri_indexed_count <= cnt) {
        uint16_t tids[128];
        size_t nt = 0;
        mem_tri_extract_append(qlo, qlen, tids, &nt, 128u);
        const uint32_t *direct = NULL;
        uint32_t *alloc = NULL;
        size_t ncands = 0;
        bool corrupt = false;
        if (nt > 0 && mem_tri_intersect_buckets(s, NULL, tids, nt, &direct, &alloc, &ncands, &corrupt)) {
            /* Hot delta [tri_indexed_count .. cnt) in reverse chronological order */
            for (uint32_t i = cnt; i > s->tri_indexed_count && found < max_out; i--) {
                const MemIdxEntry *e = &es[i - 1u];
                if (!include_stale && (e->flags & MEM_FLAG_STALE)) continue;
                if ((e->key[0] && fast_ci_has(e->key, qlo, qlen, c0l, c0u)) ||
                    (e->title[0] && fast_ci_has(e->title, qlo, qlen, c0l, c0u))) {
                    out_ids[found++] = e->id;
                }
            }
            const uint32_t *cands = direct ? direct : alloc;
            for (size_t c = ncands; c > 0 && found < max_out; c--) {
                const MemIdxEntry *e = &es[cands[c - 1u]];
                if (!include_stale && (e->flags & MEM_FLAG_STALE)) continue;
                if ((e->key[0] && fast_ci_has(e->key, qlo, qlen, c0l, c0u)) ||
                    (e->title[0] && fast_ci_has(e->title, qlo, qlen, c0l, c0u))) {
                    out_ids[found++] = e->id;
                }
            }
            free(alloc);
            return found;
        }
        free(alloc);
    }

    for (uint32_t i = cnt; i > 0 && found < max_out; i--) {
        const MemIdxEntry *e = &es[i - 1u];
        if (!include_stale && (e->flags & MEM_FLAG_STALE)) continue;
        if ((e->key[0] && fast_ci_has(e->key, qlo, qlen, c0l, c0u)) ||
            (e->title[0] && fast_ci_has(e->title, qlo, qlen, c0l, c0u)) ||
            (could_kind && fast_ci_has(mem_kind_to_str(e->kind), qlo, qlen, c0l, c0u))) {
            out_ids[found++] = e->id;
        }
    }
    return found;
}

static inline void mem_find_ex_consider(const MemIdxEntry *e,
                                        const char *query, unsigned char q0l, unsigned char q0u,
                                        char terms[8][48], const size_t tlens[8],
                                        const unsigned char tc0l[8], const unsigned char tc0u[8],
                                        const bool t_could_kind[8], size_t nterms,
                                        bool filter_proj, const char *pf_canon, uint64_t pf_hash,
                                        int scope_filter, bool include_stale,
                                        uint64_t best_id[64], int best_sc[64],
                                        size_t *nbest_io, size_t max_out) {
    if (!include_stale && (e->flags & MEM_FLAG_STALE)) return;
    if (scope_filter >= 0 && (int)e->scope != scope_filter) return;
    if (filter_proj) {
        if (!pf_canon[0]) {
            if (e->project[0] != '\0') return;
        } else {
            if (e->project_hash != pf_hash || strcmp(e->project, pf_canon) != 0) return;
        }
    }

    int score = 1;
    if (nterms > 0) {
        size_t matched = 0;
        score = 0;
        if (q0l && ((unsigned char)e->key[0] == q0l || (unsigned char)e->key[0] == q0u) &&
            mem_ascii_strcasecmp(e->key, query) == 0) {
            score += 100;
        }
        for (size_t t = 0; t < nterms; t++) {
            bool hit = false;
            if (e->key[0] && fast_ci_has(e->key, terms[t], tlens[t], tc0l[t], tc0u[t]))         { score += 30; hit = true; }
            if (e->title[0] && fast_ci_has(e->title, terms[t], tlens[t], tc0l[t], tc0u[t]))     { score += 20; hit = true; }
            if (e->project[0] && fast_ci_has(e->project, terms[t], tlens[t], tc0l[t], tc0u[t])) { score += 15; hit = true; }
            if (t_could_kind[t] && fast_ci_has(mem_kind_to_str(e->kind), terms[t], tlens[t], tc0l[t], tc0u[t])) { score += 10; hit = true; }
            if (hit) matched++;
        }
        if (matched == 0) return;
        if (matched == nterms) score += 40;
    }
    if (e->flags & MEM_FLAG_PINNED) score += 5;
    if (e->flags & MEM_FLAG_NEEDS_REVIEW) score -= 5;

    size_t nbest = *nbest_io;
    if (nbest < max_out) {
        size_t pos = nbest++;
        while (pos > 0 && best_sc[pos - 1u] < score) {
            best_sc[pos] = best_sc[pos - 1u];
            best_id[pos] = best_id[pos - 1u];
            pos--;
        }
        best_sc[pos] = score;
        best_id[pos] = e->id;
        *nbest_io = nbest;
    } else if (score > best_sc[nbest - 1u]) {
        size_t pos = nbest - 1u;
        while (pos > 0 && best_sc[pos - 1u] < score) {
            best_sc[pos] = best_sc[pos - 1u];
            best_id[pos] = best_id[pos - 1u];
            pos--;
        }
        best_sc[pos] = score;
        best_id[pos] = e->id;
    }
}

size_t store_mem_find_ex(Store *s, const char *query,
                         const char *project_filter, int scope_filter,
                         bool include_stale, uint64_t *out_ids, size_t max_out) {
    if (!s || !out_ids || max_out == 0) return 0;
    if (max_out > 64u) max_out = 64u;

    bool need_lock = !s->batch_locked;
    bool holds_ex = s->batch_locked;
    bool lock_held = s->batch_locked;
    if (need_lock) {
        if (!store_lock(s, LOCK_SH)) return 0;
        lock_held = true;
        if (!store_mem_sync_locked(s, &holds_ex, &lock_held)) {
            if (lock_held) store_unlock(s);
            return 0;
        }
    }

    uint32_t cnt = safe_mem_count(s);
    if (cnt == 0) {
        if (need_lock && lock_held) store_unlock(s);
        return 0;
    }

    char terms[8][48];
    size_t tlens[8];
    unsigned char tc0l[8], tc0u[8];
    bool t_could_kind[8];
    size_t nterms = 0;
    bool all_terms_tri = true;
    if (query && query[0]) {
        const char *p = query;
        while (*p && nterms < 8u) {
            while (*p && (isspace((unsigned char)*p) || *p == ',' || *p == ';')) p++;
            if (!*p) break;
            size_t tl = 0;
            while (*p && !isspace((unsigned char)*p) && *p != ',' && *p != ';' && tl + 1u < sizeof(terms[0])) {
                terms[nterms][tl++] = (char)mem_ascii_lower((unsigned char)*p);
                p++;
            }
            terms[nterms][tl] = '\0';
            if (tl > 0) {
                tlens[nterms] = tl;
                tc0l[nterms] = (unsigned char)terms[nterms][0];
                tc0u[nterms] = mem_ascii_upper(tc0l[nterms]);
                t_could_kind[nterms] = mem_term_could_match_kind(terms[nterms], tl);
                if (tl < 3u || t_could_kind[nterms]) all_terms_tri = false;
                nterms++;
            }
        }
    }
    unsigned char q0l = (query && query[0]) ? mem_ascii_lower((unsigned char)query[0]) : 0u;
    unsigned char q0u = q0l ? mem_ascii_upper(q0l) : 0u;

    bool filter_proj = (project_filter != NULL);
    char pf_canon[48];
    pf_canon[0] = '\0';
    size_t pf_len = 0;
    uint64_t pf_hash = 0u;
    if (filter_proj && project_filter[0]) {
        canonical_project_key(project_filter, pf_canon);
        pf_len = strlen(pf_canon);
        if (pf_len > 0) pf_hash = fnv1a64(pf_canon, pf_len);
    }

    bool proj_can_tri = (filter_proj && pf_len >= 3u);
    bool query_can_tri = ((nterms > 0 && all_terms_tri) || proj_can_tri);

    if (query_can_tri && cnt >= MEM_TRI_MIN_ENTRIES) {
        if (mem_tri_sync_and_maybe_build_locked(s, &holds_ex, &lock_held) == TRI_SYNC_FATAL || !s->mem_map) {
            if (need_lock && lock_held) store_unlock(s);
            return 0;
        }
        cnt = safe_mem_count(s);
    } else if (query_can_tri && !s->tri_map && !s->tri_corrupt_seen) {
        (void)mem_tri_try_attach_locked(s);
    }

    const MemIdxEntry *es = mem_entries(s);
    uint64_t best_id[64];
    int      best_sc[64];
    size_t   nbest = 0;

    bool used_tri = false;
    if (query_can_tri && s->tri_map && !s->tri_corrupt_seen &&
        s->tri_gen == mem_hdr(s)->reserved[0] &&
        s->tri_indexed_count <= cnt) {
        const uint32_t *final_direct = NULL;
        uint32_t *final_alloc = NULL;
        size_t final_n = 0;
        bool tri_ok = true;
        bool corrupt = false;

        if (nterms > 0 && all_terms_tri) {
            for (size_t t = 0; t < nterms && tri_ok; t++) {
                uint16_t tids[128];
                size_t nt = 0;
                mem_tri_extract_append(terms[t], tlens[t], tids, &nt, 128u);
                if (proj_can_tri) mem_tri_extract_append(pf_canon, pf_len, tids, &nt, 128u);
                const uint32_t *td = NULL;
                uint32_t *ta = NULL;
                size_t tn = 0;
                if (nt == 0 || !mem_tri_intersect_buckets(s, s->tri_bucket_ok, tids, nt,
                                                          &td, &ta, &tn, &corrupt)) {
                    free(ta);
                    tri_ok = false;
                    break;
                }
                if (t == 0) {
                    final_direct = td;
                    final_alloc = ta;
                    final_n = tn;
                } else if (tn > 0) {
                    const uint32_t *cur = final_direct ? final_direct : final_alloc;
                    const uint32_t *add = td ? td : ta;
                    if (final_n == 0) {
                        free(final_alloc);
                        final_direct = td;
                        final_alloc = ta;
                        final_n = tn;
                    } else {
                        uint32_t *merged = NULL;
                        size_t mn = 0;
                        bool uok = mem_union_sorted_u32(cur, final_n, add, tn, &merged, &mn);
                        free(final_alloc);
                        free(ta);
                        if (!uok) {
                            final_direct = NULL;
                            final_alloc = NULL;
                            final_n = 0;
                            tri_ok = false;
                            break;
                        }
                        final_direct = NULL;
                        final_alloc = merged;
                        final_n = mn;
                    }
                } else {
                    free(ta);
                }
            }
        } else if (proj_can_tri) {
            uint16_t tids[128];
            size_t nt = 0;
            mem_tri_extract_append(pf_canon, pf_len, tids, &nt, 128u);
            if (nt == 0 || !mem_tri_intersect_buckets(s, s->tri_bucket_ok, tids, nt,
                                                      &final_direct, &final_alloc, &final_n, &corrupt)) {
                tri_ok = false;
            }
        } else {
            tri_ok = false;
        }

        if (corrupt) {
            uint64_t cdev = s->tri_dev, cino = s->tri_ino;
            int64_t cmtime = s->tri_mtime;
            size_t csz = s->tri_map_bytes;
            mem_tri_unmap(s);
            s->tri_dev = cdev;
            s->tri_ino = cino;
            s->tri_mtime = cmtime;
            s->tri_map_bytes = csz;
            s->tri_corrupt_seen = true;

            /* S43-B2: Self-heal lazily-corrupted mem.tri on writable handles under LOCK_EX. */
            if (!s->read_only) {
                if (!holds_ex) {
                    lock_held = false;
                    store_unlock(s);
                    if (!store_lock(s, LOCK_EX)) {
                        free(final_alloc);
                        return 0;
                    }
                    lock_held = true;
                    holds_ex = true;
                    if (!store_mem_sync_locked(s, &holds_ex, &lock_held) || !s->mem_map) {
                        free(final_alloc);
                        if (need_lock && lock_held) store_unlock(s);
                        return 0;
                    }
                    cnt = safe_mem_count(s);
                    es = mem_entries(s);
                }
                int dfd = open(s->dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
                if (dfd >= 0) {
                    struct stat hst;
                    bool same_corrupt = (fstatat(dfd, "mem.tri", &hst, AT_SYMLINK_NOFOLLOW) == 0 &&
                                         S_ISREG(hst.st_mode) &&
                                         (uint64_t)hst.st_dev == cdev &&
                                         (uint64_t)hst.st_ino == cino);
                    if (same_corrupt) {
                        if (cnt >= MEM_TRI_MIN_ENTRIES) (void)mem_tri_build_locked(s);
                        else (void)unlinkat(dfd, "mem.tri", 0);
                    } else {
                        (void)mem_tri_try_attach_locked(s);
                    }
                    close(dfd);
                }
            }
        }

        if (tri_ok) {
            used_tri = true;
            /* 1) Hot delta [tri_indexed_count .. cnt) in reverse chronological order */
            for (uint32_t i = cnt; i > s->tri_indexed_count; i--) {
                mem_find_ex_consider(&es[i - 1u], query, q0l, q0u, terms, tlens, tc0l, tc0u,
                                     t_could_kind, nterms, filter_proj, pf_canon, pf_hash,
                                     scope_filter, include_stale, best_id, best_sc, &nbest, max_out);
            }
            /* 2) Trigram candidates (strictly ascending < tri_indexed_count) visited in reverse */
            const uint32_t *cands = final_direct ? final_direct : final_alloc;
            for (size_t c = final_n; c > 0; c--) {
                mem_find_ex_consider(&es[cands[c - 1u]], query, q0l, q0u, terms, tlens, tc0l, tc0u,
                                     t_could_kind, nterms, filter_proj, pf_canon, pf_hash,
                                     scope_filter, include_stale, best_id, best_sc, &nbest, max_out);
            }
        }
        free(final_alloc);
    }

    if (!used_tri) {
        for (uint32_t i = cnt; i > 0; i--) {
            mem_find_ex_consider(&es[i - 1u], query, q0l, q0u, terms, tlens, tc0l, tc0u,
                                 t_could_kind, nterms, filter_proj, pf_canon, pf_hash,
                                 scope_filter, include_stale, best_id, best_sc, &nbest, max_out);
        }
    }

    for (size_t i = 0; i < nbest; i++) out_ids[i] = best_id[i];
    if (need_lock && lock_held) store_unlock(s);
    return nbest;
}

bool store_mem_catalog_ex(Store *s, const char *project_filter, int scope_filter,
                          const char *prefix, Buf *out, size_t max_tokens, bool pinned_only) {
    if (!s || !out) return false;
    bool need_lock = !s->batch_locked;
    bool holds_ex = s->batch_locked;
    bool lock_held = s->batch_locked;
    if (need_lock) {
        if (!store_lock(s, LOCK_SH)) return false;
        lock_held = true;
        if (!store_mem_sync_locked(s, &holds_ex, &lock_held)) {
            if (lock_held) store_unlock(s);
            return false;
        }
    }
    uint32_t cnt = safe_mem_count(s);
    if (!s->mem_map) {
        if (need_lock && lock_held) store_unlock(s);
        return false;
    }

    const char *pfx = (prefix && prefix[0]) ? prefix : "M";
    bool filter_proj = (project_filter != NULL);
    char pf_canon[48];
    pf_canon[0] = '\0';
    uint64_t pf_hash = 0u;
    if (filter_proj && project_filter[0]) {
        canonical_project_key(project_filter, pf_canon);
        if (pf_canon[0]) pf_hash = fnv1a64(pf_canon, strlen(pf_canon));
    }

    const MemIdxEntry *es = mem_entries(s);
    size_t used_tok = 0;
    bool ok = true;

    for (int pass = 0; pass < (pinned_only ? 1 : 2) && ok; pass++) {
        for (uint32_t i = cnt; i > 0; i--) {
            const MemIdxEntry *e = &es[i - 1u];
            if (e->flags & MEM_FLAG_STALE) continue;
            if (pass == 0 && !(e->flags & MEM_FLAG_PINNED)) continue;
            if (pass == 1 && (e->flags & MEM_FLAG_PINNED)) continue;
            if (scope_filter >= 0 && (int)e->scope != scope_filter) continue;
            if (filter_proj) {
                if (!pf_canon[0]) {
                    if (e->project[0] != '\0') continue;
                } else {
                    if (e->project_hash != pf_hash || strcmp(e->project, pf_canon) != 0) continue;
                }
            }
            char line[320];
            const char *rev = (e->flags & MEM_FLAG_NEEDS_REVIEW) ? " [needs_review]" : "";
            int n;
            if (e->project[0] && !filter_proj) {
                n = snprintf(line, sizeof(line), "[%s%llu%s] %s | %s | %s | %ut%s — %s\n",
                             pfx, (unsigned long long)e->id,
                             (e->flags & MEM_FLAG_PINNED) ? "*" : "",
                             e->project, mem_kind_to_str(e->kind),
                             e->key[0] ? e->key : "-",
                             e->body_tokens, rev,
                             e->title[0] ? e->title : "(untitled)");
            } else {
                n = snprintf(line, sizeof(line), "[%s%llu%s] %s | %s | %ut%s — %s\n",
                             pfx, (unsigned long long)e->id,
                             (e->flags & MEM_FLAG_PINNED) ? "*" : "",
                             mem_kind_to_str(e->kind),
                             e->key[0] ? e->key : "-",
                             e->body_tokens, rev,
                             e->title[0] ? e->title : "(untitled)");
            }
            if (n <= 0) continue;
            size_t len = (size_t)n < sizeof(line) ? (size_t)n : (sizeof(line) - 1u);
            size_t ltok = est_tokens_conservative(len);
            if (max_tokens > 0 && used_tok + ltok > max_tokens) break;
            if (!buf_append(out, line, len)) { ok = false; break; }
            used_tok += ltok;
        }
    }

    if (need_lock && lock_held) store_unlock(s);
    return ok;
}

bool store_mem_catalog(const Store *s, Buf *out, size_t max_tokens, bool pinned_only) {
    if (!s || !s->mem_map) return false;
    uint32_t cnt = safe_mem_count(s);
    const MemIdxEntry *es = mem_entries(s);
    size_t used_tok = 0;

    for (uint32_t i = cnt; i > 0; i--) {
        const MemIdxEntry *e = &es[i - 1u];
        if (e->flags & MEM_FLAG_STALE) continue;
        if (!(e->flags & MEM_FLAG_PINNED)) continue;
        char line[288];
        int n = snprintf(line, sizeof(line), "[M%llu*] %s | %s | %ut — %s\n",
                         (unsigned long long)e->id,
                         mem_kind_to_str(e->kind),
                         e->key[0] ? e->key : "-",
                         e->body_tokens,
                         e->title[0] ? e->title : "(untitled)");
        if (n <= 0) continue;
        size_t len = (size_t)n < sizeof(line) ? (size_t)n : (sizeof(line) - 1u);
        size_t ltok = est_tokens_conservative(len);
        if (max_tokens > 0 && used_tok + ltok > max_tokens) break;
        if (!buf_append(out, line, len)) return false;
        used_tok += ltok;
    }

    if (pinned_only) return true;

    for (uint32_t i = cnt; i > 0; i--) {
        const MemIdxEntry *e = &es[i - 1u];
        if (e->flags & (MEM_FLAG_STALE | MEM_FLAG_PINNED)) continue;
        char line[288];
        int n = snprintf(line, sizeof(line), "[M%llu] %s | %s | %ut — %s\n",
                         (unsigned long long)e->id,
                         mem_kind_to_str(e->kind),
                         e->key[0] ? e->key : "-",
                         e->body_tokens,
                         e->title[0] ? e->title : "(untitled)");
        if (n <= 0) continue;
        size_t len = (size_t)n < sizeof(line) ? (size_t)n : (sizeof(line) - 1u);
        size_t ltok = est_tokens_conservative(len);
        if (max_tokens > 0 && used_tok + ltok > max_tokens) break;
        if (!buf_append(out, line, len)) return false;
        used_tok += ltok;
    }
    return true;
}

/* B3: Persist durable review event into mem.jsonl so clearance survives store_mem_rebuild! */
bool store_mem_mark_reviewed(Store *s, uint64_t id) {
    if (!s || s->read_only || id == 0 || s->mem_log_fd < 0) return false;
    bool need_lock = !s->batch_locked;
    bool holds_ex = true;
    bool lock_held = s->batch_locked;
    if (need_lock) {
        if (!store_lock(s, LOCK_EX)) return false;
        lock_held = true;
        if (!store_mem_sync_locked(s, &holds_ex, &lock_held)) {
            if (lock_held) store_unlock(s);
            return false;
        }
    }
    MemIdxEntry *e = find_entry_mut_unlocked(s, id);
    bool ok = false;
    if (e) {
        char ev[128];
        int n = snprintf(ev, sizeof(ev), "{\"op\":\"review\",\"target_id\":%llu,\"ts\":%llu}\n",
                         (unsigned long long)id, (unsigned long long)now_unix_sec());
        if (n > 0 && (size_t)n < sizeof(ev)) {
            uint64_t off = s->mem_log_size;
            size_t done = 0;
            bool wok = true;
            while (done < (size_t)n) {
                ssize_t w = pwrite(s->mem_log_fd, ev + done, (size_t)n - done, (off_t)(off + done));
                if (w < 0) { if (errno == EINTR) continue; wok = false; break; }
                done += (size_t)w;
            }
            if (wok) {
                s->mem_log_size = off + (uint64_t)n;
                e->flags &= ~MEM_FLAG_NEEDS_REVIEW;
                mem_hdr(s)->source_size = s->mem_log_size;
                ok = true;
            }
        }
    }
    if (need_lock) store_unlock(s);
    return ok;
}

bool store_mem_has_key(const Store *s, const char *project, const char *key) {
    if (!s || !s->mem_map || !key || !key[0]) return false;
    char cp[48], ck[56];
    canonical_project_key(project, cp);
    copy_single_line_utf8(ck, sizeof(ck), key, strlen(key));
    uint64_t ph = cp[0] ? fnv1a64(cp, strlen(cp)) : 0u;
    uint64_t kh = fnv1a64(ck, strlen(ck));
    uint32_t cnt = safe_mem_count(s);
    const MemIdxEntry *es = mem_entries(s);
    for (uint32_t i = cnt; i > 0; i--) {
        const MemIdxEntry *e = &es[i - 1u];
        if ((e->flags & MEM_FLAG_STALE) == 0 &&
            e->project_hash == ph && e->key_hash == kh &&
            strcmp(e->project, cp) == 0 && strcmp(e->key, ck) == 0) {
            return true;
        }
    }
    return false;
}

bool store_mem_list_projects(Store *s, Buf *out) {
    if (!s || !out) return false;
    bool need_lock = !s->batch_locked;
    bool holds_ex = s->batch_locked;
    bool lock_held = s->batch_locked;
    if (need_lock) {
        if (!store_lock(s, LOCK_SH)) return false;
        lock_held = true;
        if (!store_mem_sync_locked(s, &holds_ex, &lock_held)) {
            if (lock_held) store_unlock(s);
            return false;
        }
    }
    uint32_t cnt = safe_mem_count(s);
    if (!s->mem_map) {
        if (need_lock && lock_held) store_unlock(s);
        return false;
    }

    typedef struct { char name[48]; uint64_t hash; uint32_t active; uint32_t pinned; } ProjCnt;
    size_t cap = 128u, len = 0;
    ProjCnt *arr = (ProjCnt *)calloc(cap, sizeof(ProjCnt));
    if (!arr) { if (need_lock && lock_held) store_unlock(s); return false; }

    const MemIdxEntry *es = mem_entries(s);
    for (uint32_t i = 0; i < cnt; i++) {
        const MemIdxEntry *e = &es[i];
        if (e->flags & MEM_FLAG_STALE) continue;
        const char *pn = e->project[0] ? e->project : "(unscoped)";
        uint64_t ph = e->project[0] ? e->project_hash : 1u;
        size_t idx = len;
        for (size_t j = 0; j < len; j++) {
            if (arr[j].hash == ph && strcmp(arr[j].name, pn) == 0) { idx = j; break; }
        }
        if (idx == len) {
            if (len == cap) {
                size_t nc = cap * 2u;
                ProjCnt *na = (ProjCnt *)realloc(arr, nc * sizeof(ProjCnt));
                if (!na) break;
                arr = na;
                cap = nc;
            }
            memset(&arr[len], 0, sizeof(arr[len]));
            snprintf(arr[len].name, sizeof(arr[len].name), "%s", pn);
            arr[len].hash = ph;
            idx = len++;
        }
        arr[idx].active++;
        if (e->flags & MEM_FLAG_PINNED) arr[idx].pinned++;
    }

    for (size_t i = 1; i < len; i++) {
        ProjCnt key = arr[i];
        size_t j = i;
        while (j > 0 && arr[j - 1u].active < key.active) {
            arr[j] = arr[j - 1u];
            j--;
        }
        arr[j] = key;
    }

    buf_append_f(out, "projects: %zu (total indexed entries: %u)\n", len, cnt);
    for (size_t i = 0; i < len; i++) {
        buf_append_f(out, "  %-40s %u active (%u pinned)\n",
                     arr[i].name, arr[i].active, arr[i].pinned);
    }
    free(arr);
    if (need_lock && lock_held) store_unlock(s);
    return true;
}

uint64_t store_blob_put(Store *s, const char *label, const void *data, size_t len) {
    if (!s || s->read_only || !s->blob_map || len > UINT32_MAX) return 0;
    bool need_lock = !s->batch_locked;
    if (need_lock && !store_lock(s, LOCK_EX)) return 0;

    if (!blob_idx_grow_if_needed(s)) {
        if (need_lock) store_unlock(s);
        return 0;
    }

    BlobIdxHeader *h = blob_hdr(s);
    uint64_t id = h->next_id >= 1u ? h->next_id : 1u;
    uint64_t ts = now_unix_sec();
    uint64_t hash = fnv1a64(data, len);
    char clean_label[88];
    copy_single_line_utf8(clean_label, sizeof(clean_label),
                          label ? label : "blob", label ? strlen(label) : 4u);
    if (!clean_label[0]) strcpy(clean_label, "blob");

    char hdr_line[256];
    int hlen = snprintf(hdr_line, sizeof(hdr_line), "@B%llu %zu %016llx %llu %s\n",
                        (unsigned long long)id, len, (unsigned long long)hash,
                        (unsigned long long)ts, clean_label);
    if (hlen <= 0 || (size_t)hlen >= sizeof(hdr_line)) {
        if (need_lock) store_unlock(s);
        return 0;
    }

    uint64_t base = s->blob_log_size;
    uint64_t payload_off = base + (uint64_t)hlen;

    if (pwrite(s->blob_log_fd, hdr_line, (size_t)hlen, (off_t)base) != (ssize_t)hlen) {
        if (need_lock) store_unlock(s);
        return 0;
    }
    size_t done = 0;
    const unsigned char *p = (const unsigned char *)data;
    while (done < len) {
        ssize_t w = pwrite(s->blob_log_fd, p + done, len - done, (off_t)(payload_off + done));
        if (w < 0) {
            if (errno == EINTR) continue;
            if (need_lock) store_unlock(s);
            return 0;
        }
        done += (size_t)w;
    }
    char nl = '\n';
    if (pwrite(s->blob_log_fd, &nl, 1u, (off_t)(payload_off + len)) != 1) {
        if (need_lock) store_unlock(s);
        return 0;
    }

    s->blob_log_size = payload_off + len + 1u;

    BlobIdxEntry e;
    memset(&e, 0, sizeof(e));
    e.id = id;
    e.offset = payload_off;
    e.len = (uint32_t)len;
    e.hash = hash;
    e.ts = ts;
    memcpy(e.label, clean_label, sizeof(e.label));

    h = blob_hdr(s);
    blob_entries(s)[h->count++] = e;
    h->next_id = id + 1u;
    h->source_size = s->blob_log_size;
    if (need_lock) store_unlock(s);
    return id;
}

const BlobIdxEntry *store_blob_entry(const Store *s, uint64_t id) {
    uint32_t cnt = safe_blob_count(s);
    if (cnt == 0 || id == 0) return NULL;
    const BlobIdxEntry *es = blob_entries(s);
    if (id <= cnt && es[id - 1u].id == id) return &es[id - 1u];

    uint32_t lo = 0, hi = cnt;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2u;
        if (es[mid].id < id) lo = mid + 1u;
        else if (es[mid].id > id) hi = mid;
        else return &es[mid];
    }
    return NULL;
}

uint32_t store_blob_count(const Store *s) {
    return safe_blob_count(s);
}

bool store_blob_get(const Store *s, uint64_t id, uint64_t rel_off, size_t max_bytes,
                    Buf *out, uint64_t *total_len_out) {
    const BlobIdxEntry *e = store_blob_entry(s, id);
    if (!e) return false;
    if (total_len_out) *total_len_out = e->len;
    if (rel_off >= e->len) return true;
    size_t avail = (size_t)(e->len - rel_off);
    size_t want = (max_bytes > 0 && max_bytes < avail) ? max_bytes : avail;
    if (!buf_reserve(out, want)) return false;
    ssize_t got = pread_all_fd(s->blob_log_fd, out->data + out->len, want, e->offset + rel_off);
    if (got != (ssize_t)want) return false;
    out->len += want;
    out->data[out->len] = '\0';
    return true;
}
