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
} UiState;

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

/* Interactive line editor with history and live '/' dropdown (falls back to getline when non-TTY). */
int ui_readline(const UiState *ui, char *out, size_t out_cap,
                const char *initial,
                char hist[][512], size_t *hist_len,
                volatile sig_atomic_t *cancel_flag);

/* Lightweight background spinner with pastel shimmer + optional live stdin steering (no-op when non-TTY). */
void ui_spinner_start(UiSpinner *sp, const UiState *ui, UiSteer *steer, bool is_tool,
                      const char *name, const char *label, int step, int max_steps);
void ui_spinner_stop(UiSpinner *sp);
void ui_queued_line(const UiState *ui, const char *msg);

/* Extract a concise cwd-relative preview (path/command/key/query/id) from tool args JSON. */
void ui_tool_arg_preview(const UiState *ui, const char *tool_name,
                         const char *args_json, size_t args_len,
                         char *dst, size_t dst_cap);

void ui_banner(const UiState *ui, const char *model, const char *store_dir,
               size_t max_ctx, size_t max_wm, int max_steps,
               const char *odd_path, bool has_prior_session);

void ui_help(const UiState *ui);

void ui_prompt_status(const UiState *ui, size_t ctx_used, size_t max_ctx,
                      size_t wm_used, size_t max_wm, uint32_t mem_cnt,
                      uint64_t tok_tot);

void ui_clear_line(const UiState *ui);

void ui_thinking_block(const UiState *ui, const char *reasoning, bool full);
void ui_commentary(const UiState *ui, const char *text);

void ui_tool_line(const UiState *ui, const char *name, const char *preview,
                  bool is_err, uint64_t us, uint64_t blob_id);
void ui_tool_detail(const UiState *ui, const char *tool_name,
                    const char *tool_out, bool is_err);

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
