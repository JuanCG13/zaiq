#ifndef HARN_CODEGRAPH_H
#define HARN_CODEGRAPH_H

#include "compact.h"
#include "core.h"
#include "store.h"

#include <signal.h>

#define CG_IDX_MAGIC        0x3158444947435A51ULL /* "QZCGIDX1" LE */
#define CG_IDX_VERSION      2u
#define CG_MAX_FILES        131072u
#define CG_MAX_SYMS         4194304u
#define CG_MAX_EDGES        8388608u
#define CG_MAX_FILE_BYTES   (1024u * 1024u) /* Skip files > 1 MB */
#define CG_HDR_FLAG_TRUNCATED (1u << 0)
#define CG_TRI_ALPHA        38u
#define CG_TRI_BUCKETS      (CG_TRI_ALPHA * CG_TRI_ALPHA * CG_TRI_ALPHA) /* 54,872 direct buckets (~220 KB) */
#define CG_MAX_TRI_POSTINGS 67108864u /* 64M postings max (256 MiB) */

enum {
    CG_LANG_UNKNOWN = 0,
    CG_LANG_C       = 1,
    CG_LANG_TS      = 2,
    CG_LANG_PY      = 3,
    CG_LANG_GO      = 4,
    CG_LANG_RUST    = 5
};

enum {
    CG_SYM_FN     = 1,
    CG_SYM_CLASS  = 2,
    CG_SYM_STRUCT = 3,
    CG_SYM_TYPE   = 4,
    CG_SYM_METHOD = 5,
    CG_SYM_CONST  = 6,
    CG_SYM_IMPORT = 7
};

enum {
    CG_EDGE_CALLS      = 1,
    CG_EDGE_IMPORTS    = 2,
    CG_EDGE_IMPLEMENTS = 3,
    CG_EDGE_DEFINES    = 4
};

typedef struct {
    uint64_t magic;
    uint32_t version;
    uint32_t file_count;
    uint32_t sym_count;
    uint32_t edge_count;
    uint32_t flags;
    uint32_t tri_post_count; /* v2: count of uint32_t postings in inverted trigram index (0 = none) */
    uint64_t files_off;
    uint64_t syms_off;
    uint64_t edges_off;
    uint64_t built_ts;
} CgHeader;
_Static_assert(sizeof(CgHeader) == 64, "CgHeader must be 64 bytes");

typedef struct {
    uint64_t path_hash;
    uint64_t content_hash;
    int64_t  mtime_sec;
    uint32_t size_bytes;
    uint32_t line_count;
    uint32_t sym_start;
    uint32_t sym_count;
    uint8_t  lang;
    uint8_t  pad[7];
    char     path[144];
} CgFileRec;
_Static_assert(sizeof(CgFileRec) == 192, "CgFileRec must be 192 bytes");

typedef struct {
    uint64_t name_hash;   /* lowercase FNV-1a64 for O(1) case-insensitive match */
    uint32_t file_idx;
    uint32_t line_start;
    uint32_t line_end;
    uint32_t edge_start;  /* CSR start offset into CgEdgeRec[] */
    uint32_t edge_count;  /* outgoing edge count */
    uint32_t fan_in;      /* precomputed incoming edge count */
    uint8_t  kind;
    uint8_t  pad[3];
    char     name[64];
    char     scope[28];
} CgSymRec;
_Static_assert(sizeof(CgSymRec) == 128, "CgSymRec must be 128 bytes");

typedef struct {
    uint32_t from_sym;
    uint32_t to_sym;      /* resolved symbol index or UINT32_MAX */
    uint64_t to_hash;     /* lowercase FNV-1a64 of target name (enables warm incremental reuse) */
    uint32_t line;
    uint8_t  kind;
    uint8_t  pad[3];
} CgEdgeRec;
_Static_assert(sizeof(CgEdgeRec) == 24, "CgEdgeRec must be 24 bytes");

typedef struct {
    /* Either mmap-backed (map_ptr != NULL) or heap-backed (heap_buf != NULL, e.g. --ro in-memory build). */
    void            *map_ptr;
    size_t           map_bytes;
    int              fd;
    uint8_t         *heap_buf;
    size_t           heap_bytes;

    const CgHeader  *hdr;
    const CgFileRec *files;
    const CgSymRec  *syms;
    const CgEdgeRec *edges;
    const uint32_t  *tri_off;  /* CG_TRI_BUCKETS + 1 offsets, or NULL */
    const uint32_t  *tri_post; /* hdr->tri_post_count sorted sym indices, or NULL */
} CodeGraph;

typedef struct {
    uint32_t files_scanned;
    uint32_t files_reused;
    uint32_t files_parsed;
    uint32_t files_skipped;
    uint32_t sym_count;
    uint32_t edge_count;
    uint64_t dt_ms;
    bool     incremental;
    bool     truncated;
} CgBuildStats;

const char *cg_sym_kind_str(uint8_t kind);
uint8_t     cg_sym_kind_from_str(const char *s);
const char *cg_lang_str(uint8_t lang);

void codegraph_init(CodeGraph *cg);
void codegraph_close(CodeGraph *cg);

/* Open and strictly validate an existing .zaiq/graph.idx via mmap (O_NOFOLLOW). */
bool codegraph_open(CodeGraph *cg, const char *store_dir);

/* Build or incrementally update .zaiq/graph.idx for repo_dir.
   If read_only is true, builds purely in RAM (cg->heap_buf) without writing any file on disk. */
bool codegraph_build(CodeGraph *cg, const char *repo_dir, const char *store_dir,
                     bool read_only, volatile sig_atomic_t *cancel_flag,
                     CgBuildStats *stats_out, char *err_out, size_t err_cap);

/* Ensure graph is loaded (opens existing valid index, or builds on demand). */
bool codegraph_ensure(CodeGraph *cg, const char *repo_dir, const char *store_dir,
                      bool read_only, volatile sig_atomic_t *cancel_flag,
                      char *err_out, size_t err_cap);

/* Query APIs (human text or JSON). */
bool codegraph_find(const CodeGraph *cg, const char *symbol, const char *kind_filter,
                    size_t limit, bool as_json, Buf *out);
bool codegraph_refs(const CodeGraph *cg, const char *symbol, int depth,
                    bool as_json, Buf *out);
bool codegraph_map(const CodeGraph *cg, const char *dir_filter, size_t budget_tokens,
                   bool as_json, Buf *out);

/* Export top hub nodes + edges as JSON for Desktop interactive <canvas> view. */
bool codegraph_export_canvas_json(const CodeGraph *cg, const char *dir_filter,
                                  size_t max_nodes, Buf *out);

/* Agent tool dispatchers (graph_find, graph_refs, graph_map — all --ro safe). */
void codegraph_tool_execute(const char *repo_dir, const char *store_dir,
                            bool read_only, const char *tool_name,
                            const char *args_json, size_t args_len,
                            Store *store, const CompactCfg *ccfg,
                            volatile sig_atomic_t *cancel_flag,
                            Buf *out, uint64_t *blob_id_out, bool *is_err_out);

#endif
