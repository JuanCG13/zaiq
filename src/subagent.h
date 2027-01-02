#ifndef HARN_SUBAGENT_H
#define HARN_SUBAGENT_H

#include "compact.h"
#include "core.h"
#include "store.h"

#include <signal.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define SUBAGENT_MAX_WORKERS      6u
#define SUBAGENT_DEFAULT_PARALLEL 4u
#define SUBAGENT_MAX_DEPTH        2
#define SUBAGENT_DEFAULT_TIMEOUT  300
#define SUBAGENT_DEFAULT_STEPS        25
#define SUBAGENT_MAX_OUT_BYTES        (1024u * 1024u)
#define SUBAGENT_HANDOFF_PREVIEW_MAX  1200u

typedef enum {
    SUB_STATE_QUEUED = 0,
    SUB_STATE_RUNNING,
    SUB_STATE_OK,
    SUB_STATE_ERR,
    SUB_STATE_TIMEOUT,
    SUB_STATE_CANCELLED
} SubagentState;

typedef struct {
    char name[48];
    char prompt[4096];
    char model[256]; /* Optional per-worker override; empty uses parent model. */
    bool read_only;
} SubagentSpec;

typedef struct {
    const char *zaiq_bin;     /* Optional override; NULL resolves ZAIQ_BIN -> self executable -> "zaiq". */
    const char *provider;     /* "agy" or "openrouter" */
    const char *model;        /* Default worker model */
    const char *effort;       /* Optional agy effort */
    const char *url;          /* OpenRouter URL if applicable */
    const char *key_env;      /* API key env var name */
    const char *store_dir;    /* Parent store dir (temp worker dirs created under <store_dir>/subagents/) */
    const char *home_dir;     /* Optional ZAIQ_HOME override propagated pre-fork() to child workers */
    const char *cwd;          /* Optional child working directory */
    const char *odd_path;     /* Optional ODD path */
    const char *odd_mode;     /* Optional --odd-mode override ("fast"|"auto"|"strict") */
    size_t      max_ctx;
    size_t      max_workmem;
    size_t      reserve_out;  /* Optional --reserve-out cap (0 = default) */
    size_t      max_parallel; /* Clamped to 1..SUBAGENT_MAX_WORKERS */
    int         max_steps;    /* Per-worker step cap (<=0 uses SUBAGENT_DEFAULT_STEPS) */
    uint64_t    max_tokens;   /* Per-worker token budget (0 = unlimited) */
    int         timeout_sec;  /* Per-worker wall timeout (<=0 uses SUBAGENT_DEFAULT_TIMEOUT; -1 = off) */
    bool        harness_ro;   /* Propagate --harness-ro anti-leakage freeze to child workers */
} SubagentCfg;

typedef struct {
    char          name[48];
    char          model[256];
    SubagentState state;
    bool          ok;
    bool          cancelled;
    bool          timed_out;
    int           exit_code;
    uint64_t      dt_ms;
    uint64_t      blob_id;
    uint64_t      mem_id;
    Buf           output;
    char          err[256];
} SubagentResult;

typedef struct {
    const char   *name;
    SubagentState state;
    uint64_t      elapsed_ms;
} SubagentSnap;

typedef void (*SubagentProgressCb)(void *ctx, const SubagentSnap *snaps, size_t n, uint64_t batch_ms);

/* Current nesting depth from ZAIQ_SUBAGENT_DEPTH (0 at top level). */
int subagent_current_depth(void);

/* Initialize/free result array safely. */
void subagent_results_init(SubagentResult *res, size_t n);
void subagent_results_free(SubagentResult *res, size_t n);

/* Parse user '/agents [@model] [--ro] task1 | task2 | ...' into specs (returns count, 0 on error). */
size_t subagent_parse_pipe_tasks(const char *arg, bool *ro_out,
                                 char *model_out, size_t model_cap,
                                 SubagentSpec *specs_out, size_t max_specs);

/* Run 1..SUBAGENT_MAX_WORKERS isolated subagent child processes via one POSIX poll() loop.
 * Ingests outputs into parent_store (blobs + subagent/<name> memories) from parent single-writer.
 * Returns false only on pre-launch errors (e.g. invalid args or max recursion depth exceeded). */
bool subagent_run_batch(const SubagentCfg *cfg,
                        const SubagentSpec *specs, size_t n,
                        Store *parent_store, const CompactCfg *compact_cfg,
                        volatile sig_atomic_t *cancel_flag,
                        SubagentProgressCb progress_cb, void *cb_ctx,
                        SubagentResult *results_out,
                        char *err_out, size_t err_cap);

#endif
