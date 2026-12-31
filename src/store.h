#ifndef HARN_STORE_H
#define HARN_STORE_H

#include "core.h"

#define HARN_MEM_IDX_MAGIC  0x315844494D454D48ULL /* "HMEMIDX1" LE */
#define HARN_MEM_TRI_MAGIC  0x314952544D454D48ULL /* "HMEMTRI1" LE */
#define HARN_BLOB_IDX_MAGIC 0x31584449424C4248ULL /* "HBLBIDX1" LE */
#define HARN_IDX_VERSION    2u
#define HARN_MEM_TRI_VERSION 1u

#define MEM_TRI_ALPHA        38u
#define MEM_TRI_BUCKETS      (MEM_TRI_ALPHA * MEM_TRI_ALPHA * MEM_TRI_ALPHA) /* 54,872 */
#define MEM_TRI_MAX_POSTINGS 167772160u /* 160M postings (~640 MiB max) */
#define MEM_TRI_MIN_ENTRIES  256u

#define MEM_FLAG_PINNED       (1u << 0)
#define MEM_FLAG_STALE        (1u << 1)
#define MEM_FLAG_NEEDS_REVIEW (1u << 2)

enum {
    MEM_KIND_DECISION  = 1,
    MEM_KIND_BUGFIX    = 2,
    MEM_KIND_DISCOVERY = 3,
    MEM_KIND_SPEC      = 4,
    MEM_KIND_NOTE      = 5,
    MEM_KIND_FACT      = 6
};

enum {
    MEM_SCOPE_PROJECT  = 0,
    MEM_SCOPE_PERSONAL = 1,
    MEM_SCOPE_GLOBAL   = 2
};

typedef struct {
    uint64_t magic;
    uint32_t version;
    uint32_t count;
    uint64_t source_size;
    uint64_t next_id;
    uint64_t reserved[4];
} MemIdxHeader;
_Static_assert(sizeof(MemIdxHeader) == 64, "MemIdxHeader must be 64 bytes");

typedef struct {
    uint64_t id;
    uint64_t offset;
    uint32_t len;
    uint32_t flags;
    uint64_t key_hash;
    uint64_t ts;
    uint64_t project_hash;
    uint8_t  kind;
    uint8_t  scope;
    uint8_t  pad[2];
    uint32_t body_tokens;
    char     project[48];
    char     key[56];
    char     title[96];
} MemIdxEntry;
_Static_assert(sizeof(MemIdxEntry) == 256, "MemIdxEntry must be 256 bytes");

typedef struct {
    uint64_t magic;
    uint32_t version;
    uint32_t flags;
    uint64_t idx_gen;
    uint32_t indexed_count;
    uint32_t post_count;
    uint64_t reserved[4];
} MemTriHeader;
_Static_assert(sizeof(MemTriHeader) == 64, "MemTriHeader must be 64 bytes");

typedef struct {
    uint64_t magic;
    uint32_t version;
    uint32_t count;
    uint64_t source_size;
    uint64_t next_id;
    uint64_t reserved[4];
} BlobIdxHeader;
_Static_assert(sizeof(BlobIdxHeader) == 64, "BlobIdxHeader must be 64 bytes");

typedef struct {
    uint64_t id;
    uint64_t offset;     /* raw payload byte offset inside blobs.log */
    uint32_t len;        /* raw payload length */
    uint32_t flags;
    uint64_t hash;
    uint64_t ts;
    char     label[88];
} BlobIdxEntry;
_Static_assert(sizeof(BlobIdxEntry) == 128, "BlobIdxEntry must be 128 bytes");

typedef struct {
    char     dir[4096];
    char     mem_log_path[4096];
    char     mem_idx_path[4096];
    char     mem_tri_path[4096];
    char     blob_log_path[4096];
    char     blob_idx_path[4096];
    char     lock_path[4096];

    int      lock_fd;
    int      mem_log_fd;
    int      mem_idx_fd;
    void    *mem_map;
    size_t   mem_map_bytes;
    uint32_t mem_map_cap;
    uint32_t mem_validated_count;
    uint64_t mem_validated_last_id;
    uint64_t mem_validated_gen;
    uint64_t mem_log_size;

    /* In-memory O(1) open-addressing (project, key) -> latest 1-based entry index cache */
    uint32_t *mem_key_ht;
    uint32_t  mem_key_ht_cap;
    uint32_t  mem_key_ht_used;
    uint32_t  mem_key_ht_cnt;
    uint64_t  mem_key_ht_gen;

    /* Persistent mmap sidecar mem.tri compact inverted trigram index (FD closed after mmap) */
    void           *tri_map;
    size_t          tri_map_bytes;
    uint64_t        tri_gen;
    uint64_t        tri_dev;
    uint64_t        tri_ino;
    int64_t         tri_mtime;
    uint64_t        tri_cap_exceeded_gen;
    uint32_t        tri_indexed_count;
    uint32_t        tri_post_count;
    const uint32_t *tri_off;
    const uint32_t *tri_post;
    uint8_t        *tri_bucket_ok;
    bool            tri_corrupt_seen;

    int      blob_log_fd;
    int      blob_idx_fd;
    void    *blob_map;
    size_t   blob_map_bytes;
    uint32_t blob_map_cap;
    uint64_t blob_log_size;

    bool     is_global;
    bool     batch_locked;
    bool     read_only;
} Store;

uint8_t     mem_kind_from_str(const char *s);
const char *mem_kind_to_str(uint8_t kind);
uint8_t     mem_scope_from_str(const char *s);
const char *mem_scope_to_str(uint8_t scope);

/* Detect canonical project key for cwd (git origin owner/repo -> repo root basename -> cwd basename). */
bool store_detect_project_id(const char *cwd, char *out, size_t cap);

bool store_open(Store *s, const char *dir);
/* Zero-write read-only open (never creates dirs, locks, or index files; returns false if absent/invalid). */
bool store_open_ro(Store *s, const char *dir);
/* Open private 0700/0600 global vault at <home_dir>/.zaiq/global_mem. */
bool store_open_global(Store *s, const char *home_dir);
bool store_open_global_ro(Store *s, const char *home_dir);
void store_close(Store *s);

/* Synchronize mmap view against concurrent writers in other ZaiQ processes. */
bool store_mem_sync_now(Store *s);

/* Batch lock helpers for bulk imports (e.g. Engram migration). */
bool store_mem_batch_begin(Store *s);
void store_mem_batch_end(Store *s);

/* Memory operations */
uint64_t store_mem_put(Store *s, uint8_t kind, const char *key, const char *title,
                       const char *body, const char *ref, bool pinned);
uint64_t store_mem_put_ex(Store *s, uint8_t kind, const char *key, const char *title,
                          const char *body, const char *ref,
                          const char *project, uint8_t scope, uint32_t flags,
                          uint64_t ts_override);
/* Lock-safe value-copy helpers (never expose unlocked MAP_SHARED pointers across processes). */
bool     store_mem_read_entry(Store *s, uint64_t id, MemIdxEntry *out_copy);
bool     store_mem_get_raw_safe(Store *s, uint64_t id, MemIdxEntry *meta_out, Buf *out);
const MemIdxEntry *store_mem_entry(const Store *s, uint64_t id);
uint32_t store_mem_count(const Store *s);
const MemIdxEntry *store_mem_at(const Store *s, uint32_t idx);
bool     store_mem_get_raw(const Store *s, uint64_t id, Buf *out);
size_t   store_mem_find(const Store *s, const char *query, bool include_stale,
                        uint64_t *out_ids, size_t max_out);
/* Multi-token ranked search with explicit project/scope filtering (project_filter=NULL searches all). */
size_t   store_mem_find_ex(Store *s, const char *query,
                           const char *project_filter, int scope_filter,
                           bool include_stale, uint64_t *out_ids, size_t max_out);
bool     store_mem_catalog(const Store *s, Buf *out, size_t max_tokens, bool pinned_only);
bool     store_mem_catalog_ex(Store *s, const char *project_filter, int scope_filter,
                              const char *prefix, Buf *out, size_t max_tokens, bool pinned_only);
bool     store_mem_mark_reviewed(Store *s, uint64_t id);
bool     store_mem_has_key(const Store *s, const char *project, const char *key);
bool     store_mem_list_projects(Store *s, Buf *out);
bool     store_mem_rebuild(Store *s);
/* Ensure persistent mem.tri trigram index is attached (and built/refreshed if writable & due). */
bool     store_mem_tri_ensure(Store *s);

/* Shared read-lock helpers for multi-process safe read-only mmap scans (e.g. compact_build_workmem). */
bool     store_read_lock(Store *s);
void     store_read_unlock(Store *s);

/* Blob operations */
uint64_t store_blob_put(Store *s, const char *label, const void *data, size_t len);
const BlobIdxEntry *store_blob_entry(const Store *s, uint64_t id);
uint32_t store_blob_count(const Store *s);
bool     store_blob_get(const Store *s, uint64_t id, uint64_t rel_off, size_t max_bytes,
                        Buf *out, uint64_t *total_len_out);
bool     store_blob_rebuild(Store *s);

#endif
