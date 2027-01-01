#ifndef HARN_RLM_H
#define HARN_RLM_H

#include "compact.h"
#include "core.h"
#include "store.h"
#include "subagent.h"

#include <signal.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#define RLM_DEFAULT_TIMEOUT_SEC 120
#define RLM_MAX_TIMEOUT_SEC     600
#define RLM_MAX_SPAWNS_PER_CELL 4u
#define RLM_MAX_MSG_BYTES       (4u * 1024u * 1024u)
#define RLM_MAX_BLOB_READ       (2u * 1024u * 1024u)

/* Optional host callback bridging rlm.spawn() / rlm.map() directly into ZaiQ's C11 subagent pool. */
typedef bool (*RlmSpawnFn)(void *ctx,
                           const SubagentSpec *specs, size_t n,
                           int timeout_sec,
                           SubagentResult *results_out,
                           char *err_out, size_t err_cap);

typedef struct {
    Store                  *store;
    const CompactCfg       *compact_cfg;
    const char             *cwd;
    bool                    read_only;
    volatile sig_atomic_t  *cancel_flag;
    RlmSpawnFn              spawn_fn;
    void                   *spawn_ctx;
} RlmHost;

typedef struct {
    pid_t     pid;
    int       req_w;       /* parent -> child fd 3 (NDJSON) */
    int       resp_r;      /* child fd 4 -> parent (NDJSON) */
    bool      alive;
    bool      read_only;
    uint32_t  cells_run;
    uint32_t  spawns_run;
    char      last_vars[768];
    char      cwd[4096];
} RlmSession;

typedef struct {
    bool      ok;
    bool      timed_out;
    bool      cancelled;
    bool      final_set;
    uint64_t  dt_ms;
    uint64_t  blob_id;
    Buf       output;      /* Compact formatted tool observation (stdout/stderr + VARS manifest) */
    Buf       final_text;  /* Populated when Python called FINAL(...) or FINAL_VAR(...) */
    char      vars_line[768];
    char      err[256];
} RlmExecResult;

void rlm_init(RlmSession *rlm);
void rlm_close(RlmSession *rlm);
bool rlm_is_alive(const RlmSession *rlm);

/* Spawn (or reuse) the persistent stdlib Python3 REPL worker with isolated fd 3/4 NDJSON pipes. */
bool rlm_ensure_open(RlmSession *rlm, const char *cwd, bool read_only,
                     volatile sig_atomic_t *cancel_flag, bool *cancelled_out,
                     char *err_out, size_t err_cap);

void rlm_result_init(RlmExecResult *r);
void rlm_result_free(RlmExecResult *r);

/* Execute Python code inside the persistent REPL, servicing zaiq.* and rlm.* host RPCs inline. */
bool rlm_exec(RlmSession *rlm, const RlmHost *host,
              const char *code, int timeout_sec,
              RlmExecResult *out);

/* Append the concise RLM system-prompt operating contract when --rlm mode is enabled. */
void rlm_append_system_block(Buf *out, bool read_only);

#endif
