#ifndef HARN_UI_H
#define HARN_UI_H

#include "core.h"

#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
    const char *cmd;
    const char *usage;
    const char *desc;
    bool        takes_arg;
} UiCmd;

typedef struct {
    bool color_out;
    bool color_err;
    bool tty_in;
    bool tty_err;
    int  width;
    char cwd[512];
    char git_branch[64];
} UiState;

typedef struct {
    size_t   ctx_used;
    size_t   max_ctx;
    size_t   wm_used;
    size_t   max_wm;
    size_t   dropped_turns;
    int      step;
    int      max_steps;
    int      tools;
    uint32_t mem_count;
    uint32_t blob_count;
    uint64_t tok_tot;
    uint64_t last_llm_ms;
    bool     has_stats;
} UiLiveStats;

#define UI_STEER_CAP     16u
#define UI_STEER_MSG_MAX 1024u

typedef struct {
    pthread_mutex_t mu;
    char   queue[UI_STEER_CAP][UI_STEER_MSG_MAX];
    size_t head;
    size_t count;
    char   draft[512];
    size_t draft_len;
} UiSteer;

typedef struct {
    const UiState *ui;
    UiSteer       *steer;
    volatile int   running;
    pthread_t      thr;
    bool           active;
    bool           is_tool;
    bool           owns_raw;
    int            wake_fd[2];
    char           name[32];
    char           label[96];
    int            step;
    int            max_steps;
    uint64_t       t0_ns;
    UiLiveStats    stats;
} UiSpinner;

void ui_init(UiState *ui);
void ui_enter_fullscreen(UiState *ui);
void ui_leave_fullscreen(UiState *ui);

void ui_fmt_tok(uint64_t tok, char *dst, size_t dst_cap);
void ui_fmt_dur(uint64_t ms, char *dst, size_t dst_cap);

size_t ui_filter_cmds(const char *prefix, size_t *out_idx, size_t max_out);
const UiCmd *ui_cmd_at(size_t idx);

void ui_steer_init(UiSteer *st);
void ui_steer_destroy(UiSteer *st);
bool ui_steer_push(UiSteer *st, const char *msg);
bool ui_steer_pop(UiSteer *st, char *dst, size_t dst_cap);
size_t ui_steer_count(UiSteer *st);
size_t ui_steer_take_draft(UiSteer *st, char *dst, size_t dst_cap);

#define UI_READ_PASTE_IMG   (-3)
#define UI_READ_PASTED_PATH (-4)

typedef struct {
    char     id[24];
    char     format[8];
    char     name[128];
    char     source[24];
    char     path[512];
    uint32_t width;
    uint32_t height;
    size_t   bytes;
} UiImageLine;

/* Interactive line editor with history, live '/' dropdown, Ctrl+V & bracketed paste. */
int ui_readline_ex(const UiState *ui, char *out, size_t out_cap,
                   const char *initial,
                   char *paste_out, size_t paste_cap,
                   char hist[][512], size_t *hist_len,
                   volatile sig_atomic_t *cancel_flag);
int ui_readline(const UiState *ui, char *out, size_t out_cap,
                const char *initial,
                char hist[][512], size_t *hist_len,
                volatile sig_atomic_t *cancel_flag);

/* Interactive arrow-key selector menu (returns chosen index, -1 cancel, -2 SIGINT). */
int ui_select_menu(const UiState *ui, const char *title,
                   const char *const *labels, const char *const *descs,
                   size_t count, size_t initial_idx,
                   volatile sig_atomic_t *cancel_flag);

/* Read a secret (API key) with echo disabled (masked '*' on TTY, single line on stdin). */
bool ui_read_secret(const UiState *ui, const char *prompt, char *out, size_t out_cap,
                    volatile sig_atomic_t *cancel_flag);

/* Read active git branch or short detached HEAD directly from .git/HEAD (no subprocess). */
void ui_detect_git_branch(const char *cwd, char *dst, size_t dst_cap);

/* Lightweight background spinner with pastel shimmer + live telemetry + optional stdin steering (no-op when non-TTY). */
void ui_spinner_start(UiSpinner *sp, const UiState *ui, UiSteer *steer, bool is_tool,
                      const char *name, const char *label, int step, int max_steps,
                      const UiLiveStats *stats);
void ui_spinner_stop(UiSpinner *sp);
void ui_queued_line(const UiState *ui, const char *msg);
void ui_step_line(const UiState *ui, int step, int max_steps, uint64_t llm_ms,
                  int64_t in_tok, int64_t out_tok, size_t n_tc,
                  size_t ctx_used, size_t max_ctx, size_t dropped_turns);
void ui_agy_step_meta(const UiState *ui, uint64_t llm_ms, uint64_t in_tok,
                      uint64_t out_tok, uint64_t think_tok,
                      size_t ctx_used, size_t max_ctx);
void ui_images_card(const UiState *ui, const UiImageLine *items, size_t count,
                    const char *model_label, int vision_state,
                    const char *vision_reason, bool interactive);

/* Extract a concise cwd-relative preview (path/command/key/query/id) from tool args JSON. */
void ui_tool_arg_preview(const UiState *ui, const char *tool_name,
                         const char *args_json, size_t args_len,
                         char *dst, size_t dst_cap);

void ui_banner(const UiState *ui, const char *provider, const char *model,
               const char *store_dir, size_t max_ctx, size_t max_wm,
               int max_steps, const char *odd_path, bool has_prior_session);

void ui_help(const UiState *ui);

void ui_prompt_status_ex(const UiState *ui, const char *provider,
                         const char *model, const char *effort,
                         size_t ctx_used, size_t max_ctx,
                         size_t wm_used, size_t max_wm, uint32_t mem_cnt,
                         uint64_t tok_tot);
void ui_prompt_status(const UiState *ui, size_t ctx_used, size_t max_ctx,
                      size_t wm_used, size_t max_wm, uint32_t mem_cnt,
                      uint64_t tok_tot);

void ui_subagent_progress(const UiState *ui, const char *const *names,
                          const int *states, const uint64_t *elapsed_ms,
                          size_t n, uint64_t batch_ms, size_t frame);
void ui_subagent_clear_progress(const UiState *ui);
void ui_subagent_card(const UiState *ui, const char *name, const char *model,
                      int state, uint64_t dt_ms, uint64_t mem_id, uint64_t blob_id,
                      const char *preview, const char *err);

void ui_clear_line(const UiState *ui);

void ui_thinking_block(const UiState *ui, const char *reasoning, bool full);
void ui_commentary(const UiState *ui, const char *text);

void ui_tool_line(const UiState *ui, const char *name, const char *preview,
                  bool is_err, uint64_t us, uint64_t blob_id);
void ui_tool_detail(const UiState *ui, const char *tool_name,
                    const char *tool_out, bool is_err);

void ui_turn_footer_ex(const UiState *ui, uint64_t dt_ms, uint64_t in_tok,
                       uint64_t out_tok, uint64_t think_tok, int tool_count,
                       size_t ctx_used, size_t max_ctx, bool is_warn);
void ui_turn_footer(const UiState *ui, uint64_t dt_ms, uint64_t in_tok,
                    uint64_t out_tok, int tool_count,
                    size_t ctx_used, size_t max_ctx, bool is_warn);

void ui_step_limit_card(const UiState *ui, int steps, uint64_t dt_ms,
                        uint64_t in_tok, uint64_t out_tok, int tool_count,
                        uint32_t blobs, const char *last_tool);

void ui_render_markdown(const UiState *ui, const char *text, Buf *out);
void ui_print_assistant(const UiState *ui, const char *text);

void ui_info(const UiState *ui, const char *msg);
void ui_warn(const UiState *ui, const char *msg);
void ui_err(const UiState *ui, const char *msg);

#endif
