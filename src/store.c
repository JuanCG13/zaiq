#include "store.h"
#include "json.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#define INITIAL_MAP_CAP 64u

uint8_t mem_kind_from_str(const char *s) {
    if (!s) return MEM_KIND_NOTE;
    if (strcasecmp(s, "decision") == 0)  return MEM_KIND_DECISION;
    if (strcasecmp(s, "bugfix") == 0)    return MEM_KIND_BUGFIX;
    if (strcasecmp(s, "discovery") == 0) return MEM_KIND_DISCOVERY;
    if (strcasecmp(s, "spec") == 0)      return MEM_KIND_SPEC;
    if (strcasecmp(s, "fact") == 0)      return MEM_KIND_FACT;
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

static uint64_t file_size_fd(int fd) {
    struct stat st;
    if (fstat(fd, &st) != 0) return 0;
    return (uint64_t)st.st_size;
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

static bool map_mem_idx(Store *s, uint32_t min_cap) {
    uint64_t fsz = file_size_fd(s->mem_idx_fd);
    uint64_t need = sizeof(MemIdxHeader) + (uint64_t)min_cap * sizeof(MemIdxEntry);
    if (fsz < need) {
        if (ftruncate(s->mem_idx_fd, (off_t)need) != 0) return false;
        fsz = need;
    }
    unmap_mem(s);
    void *m = mmap(NULL, (size_t)fsz, PROT_READ | PROT_WRITE, MAP_SHARED, s->mem_idx_fd, 0);
    if (m == MAP_FAILED) return false;
    s->mem_map = m;
    s->mem_map_bytes = (size_t)fsz;
    s->mem_map_cap = (uint32_t)((fsz - sizeof(MemIdxHeader)) / sizeof(MemIdxEntry));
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

static BlobIdxHeader *blob_hdr(const Store *s) {
    return (BlobIdxHeader *)s->blob_map;
}

static BlobIdxEntry *blob_entries(const Store *s) {
    return (BlobIdxEntry *)((unsigned char *)s->blob_map + sizeof(BlobIdxHeader));
}

static bool mem_idx_grow_if_needed(Store *s) {
    MemIdxHeader *h = mem_hdr(s);
    if (h->count < s->mem_map_cap) return true;
    uint32_t new_cap = s->mem_map_cap ? (s->mem_map_cap * 2u) : INITIAL_MAP_CAP;
    if (new_cap <= h->count) new_cap = h->count + INITIAL_MAP_CAP;
    return map_mem_idx(s, new_cap);
}

static bool blob_idx_grow_if_needed(Store *s) {
    BlobIdxHeader *h = blob_hdr(s);
    if (h->count < s->blob_map_cap) return true;
    uint32_t new_cap = s->blob_map_cap ? (s->blob_map_cap * 2u) : INITIAL_MAP_CAP;
    if (new_cap <= h->count) new_cap = h->count + INITIAL_MAP_CAP;
    return map_blob_idx(s, new_cap);
}

static bool mem_idx_is_valid(Store *s) {
    uint64_t fsz = file_size_fd(s->mem_idx_fd);
    if (fsz < sizeof(MemIdxHeader)) return false;
    MemIdxHeader h;
    if (pread_all_fd(s->mem_idx_fd, &h, sizeof(h), 0) != (ssize_t)sizeof(h)) return false;
    if (h.magic != HARN_MEM_IDX_MAGIC || h.version != HARN_IDX_VERSION) return false;
    if (h.source_size != s->mem_log_size) return false;
    uint64_t need = sizeof(MemIdxHeader) + (uint64_t)h.count * sizeof(MemIdxEntry);
    return fsz >= need;
}

static bool blob_idx_is_valid(Store *s) {
    uint64_t fsz = file_size_fd(s->blob_idx_fd);
    if (fsz < sizeof(BlobIdxHeader)) return false;
    BlobIdxHeader h;
    if (pread_all_fd(s->blob_idx_fd, &h, sizeof(h), 0) != (ssize_t)sizeof(h)) return false;
    if (h.magic != HARN_BLOB_IDX_MAGIC || h.version != HARN_IDX_VERSION) return false;
    if (h.source_size != s->blob_log_size) return false;
    uint64_t need = sizeof(BlobIdxHeader) + (uint64_t)h.count * sizeof(BlobIdxEntry);
    return fsz >= need;
}

static void mark_superseded_key(Store *s, uint64_t key_hash, const char *key) {
    if (!key || !key[0]) return;
    MemIdxHeader *h = mem_hdr(s);
    MemIdxEntry *es = mem_entries(s);
    for (uint32_t i = h->count; i > 0; i--) {
        MemIdxEntry *e = &es[i - 1u];
        if ((e->flags & MEM_FLAG_STALE) == 0 &&
            e->key_hash == key_hash &&
            strcmp(e->key, key) == 0) {
            e->flags |= MEM_FLAG_STALE;
        }
    }
}

bool store_mem_rebuild(Store *s) {
    unmap_mem(s);
    if (ftruncate(s->mem_idx_fd, 0) != 0) return false;
    if (!map_mem_idx(s, INITIAL_MAP_CAP)) return false;

    MemIdxHeader *h = mem_hdr(s);
    memset(h, 0, sizeof(*h));
    h->magic = HARN_MEM_IDX_MAGIC;
    h->version = HARN_IDX_VERSION;
    h->next_id = 1;

    uint64_t log_sz = file_size_fd(s->mem_log_fd);
    s->mem_log_size = log_sz;
    if (log_sz == 0) {
        h->source_size = 0;
        return true;
    }

    char *raw = (char *)malloc((size_t)log_sz + 1u);
    if (!raw) return false;
    ssize_t got = pread_all_fd(s->mem_log_fd, raw, (size_t)log_sz, 0);
    if (got != (ssize_t)log_sz) {
        free(raw);
        return false;
    }
    raw[log_sz] = '\0';

    Arena a;
    arena_init(&a, 16384u);
    size_t pos = 0;
    while (pos < (size_t)log_sz) {
        size_t nl = pos;
        while (nl < (size_t)log_sz && raw[nl] != '\n') nl++;
        size_t line_len = nl - pos;
        if (line_len > 0) {
            arena_reset(&a);
            const JsonVal *v = json_parse(raw + pos, line_len, &a, NULL);
            if (v && v->type == JSON_OBJ) {
                int64_t id_i = json_get_i64(v, "id", 0);
                uint64_t id = id_i > 0 ? (uint64_t)id_i : h->next_id;
                if (id >= h->next_id) h->next_id = id + 1u;

                size_t klen = 0, tlen = 0, blen = 0;
                const char *key   = json_get_str_len(v, "key", &klen);
                const char *title = json_get_str_len(v, "title", &tlen);
                const char *body  = json_get_str_len(v, "body", &blen);
                (void)body;
                const char *kind_s = json_get_str(v, "kind", "note");
                bool pinned = json_get_bool(v, "pinned", false);
                uint64_t ts = (uint64_t)json_get_i64(v, "ts", 0);

                if (!mem_idx_grow_if_needed(s)) {
                    arena_free(&a);
                    free(raw);
                    return false;
                }
                h = mem_hdr(s);
                MemIdxEntry e;
                memset(&e, 0, sizeof(e));
                e.id = id;
                e.offset = (uint64_t)pos;
                e.len = (uint32_t)line_len;
                e.flags = pinned ? MEM_FLAG_PINNED : 0u;
                e.ts = ts;
                e.kind = mem_kind_from_str(kind_s);
                e.body_tokens = (uint32_t)est_tokens_conservative(blen);
                if (key && klen > 0) {
                    e.key_hash = fnv1a64(key, klen);
                    copy_single_line_utf8(e.key, sizeof(e.key), key, klen);
                    mark_superseded_key(s, e.key_hash, e.key);
                }
                if (title && tlen > 0) {
                    copy_single_line_utf8(e.title, sizeof(e.title), title, tlen);
                }
                mem_entries(s)[h->count++] = e;
            }
        }
        pos = (nl < (size_t)log_sz) ? (nl + 1u) : (size_t)log_sz;
    }

    arena_free(&a);
    free(raw);
    mem_hdr(s)->source_size = log_sz;
    return true;
}

bool store_blob_rebuild(Store *s) {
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

bool store_open(Store *s, const char *dir) {
    memset(s, 0, sizeof(*s));
    s->mem_log_fd = -1;
    s->mem_idx_fd = -1;
    s->blob_log_fd = -1;
    s->blob_idx_fd = -1;

    if (!dir || !dir[0] || strlen(dir) >= sizeof(s->dir)) return false;
    strcpy(s->dir, dir);
    if (!mkdir_p(dir)) return false;

    if (!path_join(s->mem_log_path, sizeof(s->mem_log_path), dir, "mem.jsonl") ||
        !path_join(s->mem_idx_path, sizeof(s->mem_idx_path), dir, "mem.idx") ||
        !path_join(s->blob_log_path, sizeof(s->blob_log_path), dir, "blobs.log") ||
        !path_join(s->blob_idx_path, sizeof(s->blob_idx_path), dir, "blobs.idx")) {
        return false;
    }

    s->mem_log_fd  = open(s->mem_log_path,  O_RDWR | O_CREAT | O_CLOEXEC, 0644);
    s->mem_idx_fd  = open(s->mem_idx_path,  O_RDWR | O_CREAT | O_CLOEXEC, 0644);
    s->blob_log_fd = open(s->blob_log_path, O_RDWR | O_CREAT | O_CLOEXEC, 0644);
    s->blob_idx_fd = open(s->blob_idx_path, O_RDWR | O_CREAT | O_CLOEXEC, 0644);
    if (s->mem_log_fd < 0 || s->mem_idx_fd < 0 ||
        s->blob_log_fd < 0 || s->blob_idx_fd < 0) {
        store_close(s);
        return false;
    }

    s->mem_log_size = file_size_fd(s->mem_log_fd);
    s->blob_log_size = file_size_fd(s->blob_log_fd);

    if (mem_idx_is_valid(s)) {
        if (!map_mem_idx(s, INITIAL_MAP_CAP)) {
            store_close(s);
            return false;
        }
    } else if (!store_mem_rebuild(s)) {
        store_close(s);
        return false;
    }

    if (blob_idx_is_valid(s)) {
        if (!map_blob_idx(s, INITIAL_MAP_CAP)) {
            store_close(s);
            return false;
        }
    } else if (!store_blob_rebuild(s)) {
        store_close(s);
        return false;
    }

    return true;
}

void store_close(Store *s) {
    if (s->mem_map && s->mem_map != MAP_FAILED) {
        msync(s->mem_map, s->mem_map_bytes, MS_ASYNC);
    }
    if (s->blob_map && s->blob_map != MAP_FAILED) {
        msync(s->blob_map, s->blob_map_bytes, MS_ASYNC);
    }
    unmap_mem(s);
    unmap_blob(s);
    if (s->mem_log_fd >= 0)  close(s->mem_log_fd);
    if (s->mem_idx_fd >= 0)  close(s->mem_idx_fd);
    if (s->blob_log_fd >= 0) close(s->blob_log_fd);
    if (s->blob_idx_fd >= 0) close(s->blob_idx_fd);
    s->mem_log_fd = s->mem_idx_fd = s->blob_log_fd = s->blob_idx_fd = -1;
}

uint64_t store_mem_put(Store *s, uint8_t kind, const char *key, const char *title,
                       const char *body, const char *ref, bool pinned) {
    if (!s || !s->mem_map) return 0;
    if (!mem_idx_grow_if_needed(s)) return 0;

    MemIdxHeader *h = mem_hdr(s);
    uint64_t id = h->next_id;
    uint64_t ts = now_unix_sec();
    const char *k = key ? key : "";
    const char *t = title ? title : "";
    const char *b = body ? body : "";
    const char *r = ref ? ref : "";
    size_t blen = strlen(b);

    Buf line;
    buf_init(&line);
    bool ok = buf_append_f(&line, "{\"id\":%llu,\"ts\":%llu,\"kind\":",
                           (unsigned long long)id, (unsigned long long)ts) &&
              buf_append_json_str(&line, mem_kind_to_str(kind), strlen(mem_kind_to_str(kind))) &&
              buf_append_f(&line, ",\"pinned\":%d,\"key\":", pinned ? 1 : 0) &&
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
        return 0;
    }

    uint64_t off = s->mem_log_size;
    ssize_t wrote = pwrite(s->mem_log_fd, line.data, line.len, (off_t)off);
    if (wrote != (ssize_t)line.len) {
        /* Fallback loop for partial writes */
        size_t done = wrote > 0 ? (size_t)wrote : 0;
        while (done < line.len) {
            ssize_t w = pwrite(s->mem_log_fd, line.data + done, line.len - done, (off_t)(off + done));
            if (w < 0) {
                if (errno == EINTR) continue;
                buf_free(&line);
                return 0;
            }
            done += (size_t)w;
        }
    }

    size_t json_len = line.len - 1u; /* excluding trailing '\n' */
    s->mem_log_size = off + line.len;
    buf_free(&line);

    MemIdxEntry e;
    memset(&e, 0, sizeof(e));
    e.id = id;
    e.offset = off;
    e.len = (uint32_t)json_len;
    e.flags = pinned ? MEM_FLAG_PINNED : 0u;
    e.ts = ts;
    e.kind = kind;
    e.body_tokens = (uint32_t)est_tokens_conservative(blen);
    if (k[0]) {
        e.key_hash = fnv1a64(k, strlen(k));
        copy_single_line_utf8(e.key, sizeof(e.key), k, strlen(k));
        mark_superseded_key(s, e.key_hash, e.key);
    }
    if (t[0]) {
        copy_single_line_utf8(e.title, sizeof(e.title), t, strlen(t));
    }

    mem_entries(s)[h->count++] = e;
    h->next_id = id + 1u;
    h->source_size = s->mem_log_size;
    return id;
}

const MemIdxEntry *store_mem_entry(const Store *s, uint64_t id) {
    if (!s || !s->mem_map || id == 0) return NULL;
    const MemIdxHeader *h = mem_hdr(s);
    const MemIdxEntry *es = mem_entries(s);
    if (h->count == 0) return NULL;

    /* O(1) fast path when IDs are contiguous 1..N */
    if (id <= h->count && es[id - 1u].id == id) {
        return &es[id - 1u];
    }
    /* Binary search fallback (IDs are strictly increasing) */
    uint32_t lo = 0, hi = h->count;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2u;
        if (es[mid].id < id) lo = mid + 1u;
        else if (es[mid].id > id) hi = mid;
        else return &es[mid];
    }
    return NULL;
}

uint32_t store_mem_count(const Store *s) {
    return (s && s->mem_map) ? mem_hdr(s)->count : 0;
}

const MemIdxEntry *store_mem_at(const Store *s, uint32_t idx) {
    if (!s || !s->mem_map) return NULL;
    const MemIdxHeader *h = mem_hdr(s);
    if (idx >= h->count) return NULL;
    return &mem_entries(s)[idx];
}

bool store_mem_get_raw(const Store *s, uint64_t id, Buf *out) {
    const MemIdxEntry *e = store_mem_entry(s, id);
    if (!e) return false;
    if (!buf_reserve(out, e->len)) return false;
    ssize_t got = pread_all_fd(s->mem_log_fd, out->data + out->len, e->len, e->offset);
    if (got != (ssize_t)e->len) return false;
    out->len += e->len;
    out->data[out->len] = '\0';
    return true;
}

size_t store_mem_find(const Store *s, const char *query, bool include_stale,
                      uint64_t *out_ids, size_t max_out) {
    if (!s || !s->mem_map || !out_ids || max_out == 0) return 0;
    const MemIdxHeader *h = mem_hdr(s);
    const MemIdxEntry *es = mem_entries(s);
    size_t found = 0;
    /* Most recent first so the model sees fresh facts before older ones. */
    for (uint32_t i = h->count; i > 0 && found < max_out; i--) {
        const MemIdxEntry *e = &es[i - 1u];
        if (!include_stale && (e->flags & MEM_FLAG_STALE)) continue;
        if (!query || !query[0] ||
            str_contains_ci(e->key, query) ||
            str_contains_ci(e->title, query) ||
            str_contains_ci(mem_kind_to_str(e->kind), query)) {
            out_ids[found++] = e->id;
        }
    }
    return found;
}

bool store_mem_catalog(const Store *s, Buf *out, size_t max_tokens, bool pinned_only) {
    if (!s || !s->mem_map) return false;
    const MemIdxHeader *h = mem_hdr(s);
    const MemIdxEntry *es = mem_entries(s);
    size_t used_tok = 0;

    /* Pass 1: pinned entries (most recent first) */
    for (uint32_t i = h->count; i > 0; i--) {
        const MemIdxEntry *e = &es[i - 1u];
        if (e->flags & MEM_FLAG_STALE) continue;
        if (!(e->flags & MEM_FLAG_PINNED)) continue;
        char line[256];
        int n = snprintf(line, sizeof(line), "[M%llu*] %s | %s | %ut — %s\n",
                         (unsigned long long)e->id,
                         mem_kind_to_str(e->kind),
                         e->key[0] ? e->key : "-",
                         e->body_tokens,
                         e->title[0] ? e->title : "(untitled)");
        if (n <= 0) continue;
        size_t ltok = est_tokens_conservative((size_t)n);
        if (max_tokens > 0 && used_tok + ltok > max_tokens) break;
        if (!buf_append(out, line, (size_t)n)) return false;
        used_tok += ltok;
    }

    if (pinned_only) return true;

    /* Pass 2: non-pinned active entries (most recent first) */
    for (uint32_t i = h->count; i > 0; i--) {
        const MemIdxEntry *e = &es[i - 1u];
        if (e->flags & (MEM_FLAG_STALE | MEM_FLAG_PINNED)) continue;
        char line[256];
        int n = snprintf(line, sizeof(line), "[M%llu] %s | %s | %ut — %s\n",
                         (unsigned long long)e->id,
                         mem_kind_to_str(e->kind),
                         e->key[0] ? e->key : "-",
                         e->body_tokens,
                         e->title[0] ? e->title : "(untitled)");
        if (n <= 0) continue;
        size_t ltok = est_tokens_conservative((size_t)n);
        if (max_tokens > 0 && used_tok + ltok > max_tokens) break;
        if (!buf_append(out, line, (size_t)n)) return false;
        used_tok += ltok;
    }
    return true;
}

uint64_t store_blob_put(Store *s, const char *label, const void *data, size_t len) {
    if (!s || !s->blob_map || len > UINT32_MAX) return 0;
    if (!blob_idx_grow_if_needed(s)) return 0;

    BlobIdxHeader *h = blob_hdr(s);
    uint64_t id = h->next_id;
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
    if (hlen <= 0 || (size_t)hlen >= sizeof(hdr_line)) return 0;

    uint64_t base = s->blob_log_size;
    uint64_t payload_off = base + (uint64_t)hlen;

    if (pwrite(s->blob_log_fd, hdr_line, (size_t)hlen, (off_t)base) != (ssize_t)hlen) return 0;
    size_t done = 0;
    const unsigned char *p = (const unsigned char *)data;
    while (done < len) {
        ssize_t w = pwrite(s->blob_log_fd, p + done, len - done, (off_t)(payload_off + done));
        if (w < 0) {
            if (errno == EINTR) continue;
            return 0;
        }
        done += (size_t)w;
    }
    char nl = '\n';
    if (pwrite(s->blob_log_fd, &nl, 1u, (off_t)(payload_off + len)) != 1) return 0;

    s->blob_log_size = payload_off + len + 1u;

    BlobIdxEntry e;
    memset(&e, 0, sizeof(e));
    e.id = id;
    e.offset = payload_off;
    e.len = (uint32_t)len;
    e.hash = hash;
    e.ts = ts;
    memcpy(e.label, clean_label, sizeof(e.label));

    blob_entries(s)[h->count++] = e;
    h->next_id = id + 1u;
    h->source_size = s->blob_log_size;
    return id;
}

const BlobIdxEntry *store_blob_entry(const Store *s, uint64_t id) {
    if (!s || !s->blob_map || id == 0) return NULL;
    const BlobIdxHeader *h = blob_hdr(s);
    const BlobIdxEntry *es = blob_entries(s);
    if (h->count == 0) return NULL;
    if (id <= h->count && es[id - 1u].id == id) return &es[id - 1u];

    uint32_t lo = 0, hi = h->count;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2u;
        if (es[mid].id < id) lo = mid + 1u;
        else if (es[mid].id > id) hi = mid;
        else return &es[mid];
    }
    return NULL;
}

uint32_t store_blob_count(const Store *s) {
    return (s && s->blob_map) ? blob_hdr(s)->count : 0;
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
