#ifndef HARN_AGY_H
#define HARN_AGY_H

#include "core.h"

#include <signal.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#define AGY_DEFAULT_MODEL "gemini-4-neon-medium"

typedef struct {
    pid_t    pid;
    int      in_fd;
    int      out_fd;
    int      err_fd;
    char     bin[256];
    char     model[256];
    char     effort[16];
    char     cwd[512];
    char     conv_id[128];
    bool     seeded;
    uint64_t prev_in_tok;
    uint64_t prev_out_tok;
    uint64_t prev_cache_tok;
    uint64_t prev_think_tok;
    size_t   last_ctx_used;
    Buf      line_buf;
    char     err_tail[512];
    size_t   err_len;
} AgySession;

typedef struct {
    bool     ok;
    bool     cancelled;
    bool     timed_out;
    bool     rolled_midturn;
    uint64_t in_tok;
    uint64_t out_tok;
    uint64_t cache_tok;
    uint64_t think_tok;
    uint64_t step_in_sum;
    uint64_t step_out_sum;
    uint64_t step_think_sum;
    uint64_t dt_ms;
    size_t   ctx_used;
    int      tool_count;
    char     status[32];
    char     err[512];
} AgyTurnResult;

typedef struct {
    void *ctx;
    void (*on_text_delta)(void *ctx, const char *delta, size_t len);
    void (*on_agent_step_done)(void *ctx, uint64_t llm_ms, uint64_t in_tok,
                               uint64_t out_tok, uint64_t think_tok, size_t ctx_used);
    void (*on_tool_start)(void *ctx, const char *name, const char *preview);
    void (*on_tool_done)(void *ctx, const char *name, const char *preview,
                         bool is_err, uint64_t us, const char *out);
    bool (*on_ctx_update)(void *ctx, size_t ctx_used, uint64_t llm_ms, bool is_tool_done);
} AgyCallbacks;

void agy_init(AgySession *as);
void agy_close(AgySession *as);
bool agy_is_alive(const AgySession *as);
bool agy_ensure_started(AgySession *as, const char *model, const char *effort,
                        const char *cwd, char *err_out, size_t err_cap);
bool agy_send_turn(AgySession *as, const char *prompt, int timeout_sec,
                   volatile sig_atomic_t *cancel_flag,
                   const AgyCallbacks *cb, AgyTurnResult *out, Buf *resp_out);

#endif
