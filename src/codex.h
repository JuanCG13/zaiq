#ifndef HARN_CODEX_H
#define HARN_CODEX_H

#include "core.h"

#include <signal.h>

#define CODEX_DEFAULT_MODEL "gpt-5.3-codex"

typedef struct {
    char thread_id[128];
    char model[256];
    char cwd[4096];
    bool seeded;
    size_t last_ctx_used;
} CodexSession;

typedef struct {
    void (*on_tool_start)(void *ctx, const char *tool_name, const char *preview);
    void (*on_tool_done)(void *ctx, const char *tool_name, const char *preview,
                         bool is_err, uint64_t dt_us, const char *detail);
    void (*on_reasoning)(void *ctx, const char *text);
    void (*on_commentary)(void *ctx, const char *text);
    void *ctx;
} CodexCallbacks;

typedef struct {
    uint64_t in_tok;
    uint64_t out_tok;
    uint64_t cache_tok;
    size_t   ctx_used;
    uint64_t dt_ms;
    int      tool_count;
    bool     cancelled;
    bool     timed_out;
    char     err[256];
} CodexTurnResult;

void codex_init(CodexSession *cs);
void codex_reset(CodexSession *cs);

/* Resolve official codex binary (ZAIQ_CODEX_BIN override -> "codex"). */
const char *codex_bin_name(void);

/* Run official `codex login --device-auth` interactively (inherits TTY, zero credential scraping). */
bool codex_run_device_login(char *err_out, size_t err_cap);

/* Send one turn via `codex exec --json` (or `codex exec resume <thread_id> --json`) with stdin prompt. */
bool codex_send_turn(CodexSession *cs, const char *model, const char *cwd,
                     bool read_only, const char *prompt,
                     int timeout_sec, volatile sig_atomic_t *cancel_flag,
                     const CodexCallbacks *cb, CodexTurnResult *res_out, Buf *resp_out);

#endif
