#ifndef HARN_ODD_H
#define HARN_ODD_H

#include "core.h"
#include "store.h"

#include <signal.h>

typedef enum {
    ODD_MODE_FAST = 0,
    ODD_MODE_AUTO,
    ODD_MODE_STRICT
} OddMode;

typedef enum {
    ODD_PHASE_IDLE = 0,
    ODD_PHASE_EXPLORE,
    ODD_PHASE_SPEC,
    ODD_PHASE_IMPLEMENT,
    ODD_PHASE_VERIFY,
    ODD_PHASE_DONE
} OddPhase;

enum {
    ODD_RISK_NONE        = 0u,
    ODD_RISK_DATA        = (1u << 0),
    ODD_RISK_SECURITY    = (1u << 1),
    ODD_RISK_CONTRACT    = (1u << 2),
    ODD_RISK_CONCURRENCY = (1u << 3),
    ODD_RISK_DELIVERY    = (1u << 4),
    ODD_RISK_UNTESTED    = (1u << 5)
};

#define ODD_MAX_PROMPT_BYTES 740u /* Strictly < 250 tokens even under conservative 3.0 B/tok */

typedef struct {
    OddMode  mode;
    OddPhase phase;
    uint32_t risk_mask;
    bool     verified;
    uint32_t spec_count;
    uint32_t task_count;
    uint32_t task_done;
    uint64_t updated_ts;
    char     slug[64];
    char     title[160];
    char     doc_path[512];
    char     risk_reason[256];
    char     store_dir[512];
    char     repo_dir[512];
} OddEngine;

const char *odd_mode_to_str(OddMode m);
bool        odd_mode_from_str(const char *s, OddMode *out);
const char *odd_phase_to_str(OddPhase p);
bool        odd_phase_from_str(const char *s, OddPhase *out);
void        odd_risk_format(uint32_t mask, char *out, size_t cap);

void odd_init(OddEngine *o, const char *store_dir);
bool odd_load(OddEngine *o, const char *store_dir);
bool odd_load_in_repo(OddEngine *o, const char *store_dir, const char *repo_dir);
bool odd_save(const OddEngine *o);

/* Validate safe slug (lowercase alnum, '-', '_', 1..56 chars, no '..' or '/'). */
bool odd_valid_slug(const char *slug);

/* Create or attach odd/tasks/<slug>.md safely (O_NOFOLLOW, confined to repo_dir). */
bool odd_feature_init(OddEngine *o, const char *repo_dir, const char *slug,
                      const char *title, const char *verbatim_req,
                      char *err_out, size_t err_cap);
bool odd_attach_doc(OddEngine *o, const char *doc_path, char *err_out, size_t err_cap);
bool odd_attach_doc_in_repo(OddEngine *o, const char *repo_dir, const char *doc_path,
                            char *err_out, size_t err_cap);

/* Append numbered Spec (S#), Task (T#), mark Task done, or append Log (L#). */
bool odd_add_spec(OddEngine *o, const char *spec_text, char *err_out, size_t err_cap);
bool odd_add_task(OddEngine *o, const char *task_text, char *err_out, size_t err_cap);
bool odd_mark_task_done(OddEngine *o, uint32_t task_num, const char *commit_ref,
                        char *err_out, size_t err_cap);
bool odd_append_log(OddEngine *o, const char *entry, char *err_out, size_t err_cap);

/* Deterministic FSM transition with strict-mode gate enforcement. */
bool odd_transition(OddEngine *o, OddPhase next_phase, char *err_out, size_t err_cap);
bool odd_set_mode(OddEngine *o, OddMode mode);

/* Deterministic risk classification over a list of paths or `git status --porcelain -z`. */
uint32_t odd_classify_paths(const char *const *paths, size_t npaths,
                            char *reason_out, size_t reason_cap);
uint32_t odd_classify_git_diff(OddEngine *o, const char *repo_dir,
                               volatile sig_atomic_t *cancel_flag);
uint32_t odd_classify_git_diff_ro(const char *repo_dir, volatile sig_atomic_t *cancel_flag,
                                  char *reason_out, size_t reason_cap, bool *git_ok_out);
bool     odd_needs_verifier(const OddEngine *o);

/* Mirror compact ODD checkpoint to global ~/.zaiq/global_mem/ vault. */
uint64_t odd_mirror_to_vault(const OddEngine *o, Store *gstore, const char *project_id);

/* Build compact active-phase system prompt block (strictly < 250 tokens). */
void odd_build_prompt_block(const OddEngine *o, Buf *out);

/* Render human status or JSON (used by CLI, REPL, Desktop API, and `odd_state` tool). */
void odd_format_status(const OddEngine *o, bool as_json, Buf *out);

/* Strict full-line verifier verdict check (rejects embedded NULs and inline spoofing). */
bool odd_verdict_is_pass(const char *text, size_t len);

/* Execute `odd_state` agent tool (honors read_only fail-closed; forbids agent mode downgrade). */
void odd_tool_execute(OddEngine *o, const char *repo_dir, Store *gstore,
                      const char *project_id, const char *args_json, size_t args_len,
                      bool read_only, volatile sig_atomic_t *cancel_flag,
                      Buf *out, bool *is_err_out);

#endif
