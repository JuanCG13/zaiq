#ifndef HARN_STORE_H
#define HARN_STORE_H

#include "core.h"

#define HARN_MEM_IDX_MAGIC  0x315844494D454D48ULL /* "HMEMIDX1" LE */
#define HARN_BLOB_IDX_MAGIC 0x31584449424C4248ULL /* "HBLBIDX1" LE */
#define HARN_IDX_VERSION    1u

#define MEM_FLAG_PINNED     (1u << 0)
#define MEM_FLAG_STALE      (1u << 1)

enum {
    MEM_KIND_DECISION  = 1,
    MEM_KIND_BUGFIX    = 2,
    MEM_KIND_DISCOVERY = 3,
    MEM_KIND_SPEC      = 4,
    MEM_KIND_NOTE      = 5,
    MEM_KIND_FACT      = 6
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
    uint8_t  kind;
    uint8_t  pad[3];
    uint32_t body_tokens;
    char     key[48];
    char     title[96];
} MemIdxEntry;
_Static_assert(sizeof(MemIdxEntry) == 192, "MemIdxEntry must be 192 bytes");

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
    char     blob_log_path[4096];
    char     blob_idx_path[4096];

    int      mem_log_fd;
    int      mem_idx_fd;
    void    *mem_map;
    size_t   mem_map_bytes;
    uint32_t mem_map_cap;
    uint64_t mem_log_size;

    int      blob_log_fd;
    int      blob_idx_fd;
    void    *blob_map;
    size_t   blob_map_bytes;
    uint32_t blob_map_cap;
    uint64_t blob_log_size;
} Store;

uint8_t     mem_kind_from_str(const char *s);
const char *mem_kind_to_str(uint8_t kind);

bool store_open(Store *s, const char *dir);
void store_close(Store *s);

/* Memory operations */
uint64_t store_mem_put(Store *s, uint8_t kind, const char *key, const char *title,
                       const char *body, const char *ref, bool pinned);
const MemIdxEntry *store_mem_entry(const Store *s, uint64_t id);
uint32_t store_mem_count(const Store *s);
const MemIdxEntry *store_mem_at(const Store *s, uint32_t idx);
bool     store_mem_get_raw(const Store *s, uint64_t id, Buf *out);
size_t   store_mem_find(const Store *s, const char *query, bool include_stale,
                        uint64_t *out_ids, size_t max_out);
bool     store_mem_catalog(const Store *s, Buf *out, size_t max_tokens, bool pinned_only);
bool     store_mem_rebuild(Store *s);

/* Blob operations */
uint64_t store_blob_put(Store *s, const char *label, const void *data, size_t len);
const BlobIdxEntry *store_blob_entry(const Store *s, uint64_t id);
uint32_t store_blob_count(const Store *s);
bool     store_blob_get(const Store *s, uint64_t id, uint64_t rel_off, size_t max_bytes,
                        Buf *out, uint64_t *total_len_out);
bool     store_blob_rebuild(Store *s);

#endif
