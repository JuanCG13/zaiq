#ifndef HARN_REFINE_H
#define HARN_REFINE_H

#include "core.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define REFINE_MAX_PLAYBOOKS       24u
#define REFINE_MAX_PLAYBOOK_BYTES  1000u /* <= 250 tokens */
#define REFINE_MAX_PLAYBOOK_TOK    250u
#define REFINE_MAX_PATTERNS        128u
#define REFINE_MAX_TEMPLATES       24u
#define REFINE_MAX_TEMPLATE_BYTES  600u
#define REFINE_MAX_SNAPSHOTS       32u
#define REFINE_PROMPT_MAX_BYTES    1600u /* <= 400 tokens progressive disclosure cap */
#define REFINE_PROPOSAL_MAX_TOK    180u
#define REFINE_MAX_EVAL_TASKS      128u

typedef struct {
    char     slug[52];
    char     keywords[256];
    char     origin[128];
    char     body[REFINE_MAX_PLAYBOOK_BYTES + 1u];
    uint32_t version;
    uint64_t updated_ts;
} RefinePlaybook;

typedef struct {
    char     id[48];
    char     domain[48];
    char     pattern[256];
    char     cause[256];
    char     remedy[384];
    uint32_t wins;
    uint32_t fails;
    bool     retired;
    uint64_t ts;
} RefinePattern;

typedef struct {
    char     id[48];
    char     name[64];
    char     domain[48];
    char     keywords[256];
    char     snippet[REFINE_MAX_TEMPLATE_BYTES + 1u];
    uint32_t wins;
    uint32_t fails;
} RefineTemplate;

typedef struct {
    char     state_dir[4096];
    char     active_snap[64];
    size_t   playbook_count;
    size_t   pattern_count;
    size_t   template_count;
    size_t   snapshot_count;
    size_t   total_bytes;
    bool     frozen;
    bool     exists;
} RefineStatus;

typedef enum {
    REFINE_PROP_NONE = 0,
    REFINE_PROP_PLAYBOOK,
    REFINE_PROP_PATTERN,
    REFINE_PROP_TEMPLATE
} RefinePropKind;

typedef struct {
    RefinePropKind kind;
    char           slug[52];
    char           name[64];
    char           domain[48];
    char           keywords[256];
    char           pattern[256];
    char           cause[256];
    char           remedy[384];
    char           body[REFINE_MAX_PLAYBOOK_BYTES + 1u];
    char           rationale[256];
} RefineProposal;

typedef struct {
    char id[64];
    char prompt[2048];
    char setup_cmd[1024];
    char verify_cmd[1024];
    int  timeout_sec;
    int  max_iters;
    int  max_steps;
} RefineEvalTask;

typedef struct {
    char     id[64];
    bool     passed;
    bool     timed_out;
    uint32_t iters;
    uint32_t rlm_cells;
    uint32_t verify_rejects;
    uint64_t total_tokens;
    uint64_t wall_ms;
    char     summary[256];
} RefineEvalTaskRes;

typedef struct {
    char               run_id[64];
    char               suite[128];
    char               mode[64];
    char               snap_id[64];
    uint64_t           ts;
    size_t             passed;
    size_t             total;
    uint64_t           total_tokens;
    uint64_t           total_wall_ms;
    uint32_t           total_verify_rejects;
    RefineEvalTaskRes *tasks;
    size_t             task_len;
} RefineEvalReport;

void refine_eval_report_init(RefineEvalReport *rep);
void refine_eval_report_free(RefineEvalReport *rep);

/* Validators & environment policy. */
bool refine_is_frozen(bool cli_harness_ro, bool cli_read_only);
bool refine_valid_slug(const char *slug);
bool refine_valid_snap_id(const char *snap_id);
bool refine_resolve_state_dir(const char *home_dir, char *out, size_t out_cap);

/* Read-only status, listing, and bounded progressive disclosure (zero writes). */
bool refine_load_status(const char *home_dir, bool frozen, RefineStatus *out);
void refine_append_system_block(const char *home_dir, const char *task_text,
                                bool rlm_mode, Buf *out);
bool refine_list(const char *home_dir, const char *section, bool as_json, Buf *out);

/* Atomic 0600 mutations (all fail closed when frozen=true). */
bool refine_upsert_playbook(const char *home_dir, bool frozen,
                            const char *slug, const char *keywords,
                            const char *origin, const char *body,
                            char *err_out, size_t err_cap);
bool refine_upsert_pattern(const char *home_dir, bool frozen,
                           const char *domain, const char *pattern,
                           const char *cause, const char *remedy,
                           char *err_out, size_t err_cap);
bool refine_upsert_template(const char *home_dir, bool frozen,
                            const char *name, const char *domain,
                            const char *keywords, const char *snippet,
                            char *err_out, size_t err_cap);

/* SHA-256 verified snapshots & instant rollback (fail closed when frozen=true). */
bool refine_snapshot_create(const char *home_dir, bool frozen, const char *note,
                            char *snap_id_out, size_t snap_cap,
                            char *err_out, size_t err_cap);
bool refine_snapshot_rollback(const char *home_dir, bool frozen,
                              const char *snap_id_or_latest,
                              char *restored_id_out, size_t restored_cap,
                              char *err_out, size_t err_cap);

/* Deterministic trace analyzer + proposal parser/applicator + verifiable gate. */
bool refine_analyze_traces(const char *trace_path, Buf *digest_out,
                           char *err_out, size_t err_cap);
bool refine_parse_proposal_json(const char *llm_text, RefineProposal *out,
                                char *err_out, size_t err_cap);
bool refine_apply_proposal(const char *home_dir, bool frozen,
                           const RefineProposal *prop,
                           char *err_out, size_t err_cap);
bool refine_gate_should_promote(const RefineEvalReport *before,
                                const RefineEvalReport *after,
                                size_t *regressions_out,
                                char *reason_out, size_t reason_cap);

/* Native /eval suite & report I/O + comparison. */
bool refine_eval_load_suite(const char *path, RefineEvalTask **tasks_out,
                            size_t *ntasks_out, char *err_out, size_t err_cap);
bool refine_eval_save_report(const char *path, const RefineEvalReport *rep,
                             char *err_out, size_t err_cap);
bool refine_eval_load_report(const char *path, RefineEvalReport *rep_out,
                             char *err_out, size_t err_cap);
bool refine_eval_append_ledger(const char *home_dir, bool frozen,
                               const RefineEvalReport *rep,
                               char *err_out, size_t err_cap);
void refine_eval_format_compare(const RefineEvalReport *a,
                                const RefineEvalReport *b, Buf *out);

/* Contamination-free verified trajectory exporter (for RML2-Terminal / prime-rl SFT). */
bool refine_export_sft(const char *trace_path, const char *out_jsonl_path,
                       size_t *exported_out, char *err_out, size_t err_cap);

#endif
