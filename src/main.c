#include "agy.h"
#include "compact.h"
#include "core.h"
#include "ext.h"
#include "http.h"
#include "image.h"
#include "json.h"
#include "mcp.h"
#include "session.h"
#include "store.h"
#include "subagent.h"
#include "tools.h"
#include "ui.h"

#include <ctype.h>
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static volatile sig_atomic_t g_cancel = 0;

static void on_sigint(int sig) {
    (void)sig;
    g_cancel = 1;
}

static void install_sigint_handler(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_sigint;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0; /* Do not restart blocking reads/polls on Ctrl+C. */
    sigaction(SIGINT, &sa, NULL);
}

static const char *DEFAULT_SYSTEM =
    "You are a concise, disciplined coding agent running inside the C11 ZaiQ harness.\n"
    "Rules:\n"
    "- Memory is pointer-indexed: do not ask for dumps. Use mem_find / mem_get(id) for details.\n"
    "- Large tool outputs are externalized to B<id>; use blob_get(id, offset, max_bytes) to inspect slices.\n"
    "- Record key decisions, bug root causes, and discoveries with mem_put (pin invariants).\n"
    "- Record durable milestones in the repo ODD file using odd_log or write_atomic.\n"
    "- Prefer read_range over reading huge files whole.";

#define OPENROUTER_DEFAULT_MODEL     "deepseek/deepseek-v4.1-flash-1214"
#define OPENROUTER_DEFAULT_URL       "https://openrouter.ai/api/v1/chat/completions"
#define AGY_DEFAULT_IDLE_TIMEOUT_SEC 600

typedef enum {
    PROVIDER_AGY = 0,
    PROVIDER_OPENROUTER
} ProviderKind;

static const char *provider_name(ProviderKind p) {
    return p == PROVIDER_OPENROUTER ? "openrouter" : "agy";
}

static bool parse_provider(const char *s, ProviderKind *out) {
    if (!s || !s[0]) return false;
    if (strcmp(s, "agy") == 0 || strcmp(s, "antigravity") == 0) {
        *out = PROVIDER_AGY;
        return true;
    }
    if (strcmp(s, "openrouter") == 0 || strcmp(s, "openai") == 0 || strcmp(s, "http") == 0) {
        *out = PROVIDER_OPENROUTER;
        return true;
    }
    return false;
}

static const char *provider_default_model(ProviderKind p) {
    return p == PROVIDER_OPENROUTER ? OPENROUTER_DEFAULT_MODEL : AGY_DEFAULT_MODEL;
}

static const char *const AGY_MODEL_IDS[] = {
    "gemini-4-neon-low",
    "gemini-4-neon-medium",
    "gemini-4-neon-high",
    "gemini-4-neon-xhigh",
    "gemini-4-carbon-low",
    "gemini-4-carbon-medium",
    "gemini-4-carbon-high",
    "gemini-helium-low",
    "gemini-helium-medium",
    "gemini-helium-high",
    "gemini-helium-xhigh",
    "gemini-4-hydrogen-low",
    "gemini-4-hydrogen-medium",
    "gemini-4-hydrogen-high",
    "gemini-4-hydrogen-xhigh",
    "gemini-pro-orchestrator-neon",
    "gemini-pro-orchestrator",
    "claude-sonnet-5-5-low",
    "claude-sonnet-5-5-medium",
    "claude-sonnet-5-5-high",
    "claude-opus-5-5-low",
    "claude-opus-5-5-medium",
    "claude-opus-5-5-high",
};
static const char *const AGY_MODEL_DESCS[] = {
    "Gemini Neon (Low)",
    "Gemini Neon (Medium, default)",
    "Gemini Neon (High)",
    "Gemini Neon (XHigh)",
    "Gemini Carbon (Low)",
    "Gemini Carbon (Medium)",
    "Gemini Carbon (High)",
    "Gemini Helium (Low, fastest)",
    "Gemini Helium (Medium)",
    "Gemini Helium (High)",
    "Gemini Helium (XHigh)",
    "Gemini Hydrogen (Low)",
    "Gemini Hydrogen (Medium)",
    "Gemini Hydrogen (High)",
    "Gemini Hydrogen (XHigh)",
    "Orchestrator (Neon)",
    "Orchestrator (Carbon)",
    "Claude Sonnet 5.5 (Low)",
    "Claude Sonnet 5.5 (Medium)",
    "Claude Sonnet 5.5 (High)",
    "Claude Opus 5.5 (Low)",
    "Claude Opus 5.5 (Medium)",
    "Claude Opus 5.5 (High)",
};
static const char *const OR_MODEL_IDS[] = {
    "deepseek/deepseek-v4.1-flash-1214",
    "google/gemini-2.5-pro",
    "google/gemini-2.5-flash",
    "anthropic/claude-sonnet-4.5",
    "openai/gpt-5",
};
static const char *const OR_MODEL_DESCS[] = {
    "DeepSeek V4.1 Flash (default)",
    "Google Gemini 2.5 Pro",
    "Google Gemini 2.5 Flash",
    "Anthropic Claude Sonnet 4.5",
    "OpenAI GPT-5",
};
static const char *const EFFORT_IDS[] = {
    "default", "none", "low", "medium", "high", "xhigh", "max",
};
static const char *const EFFORT_DESCS[] = {
    "Use model built-in thinking level",
    "Disable reasoning effort",
    "Light thinking",
    "Balanced thinking",
    "Deep thinking",
    "Extra-high thinking",
    "Maximum thinking",
};

static bool valid_effort(const char *s) {
    if (!s || !s[0]) return true;
    return strcmp(s, "none") == 0 || strcmp(s, "low") == 0 ||
           strcmp(s, "medium") == 0 || strcmp(s, "high") == 0 ||
           strcmp(s, "xhigh") == 0 || strcmp(s, "max") == 0;
}

typedef struct {
    ProviderKind provider;
    bool         provider_explicit;
    bool         url_explicit;
    bool         model_explicit;
    bool         timeout_explicit;
    const char  *url;
    const char  *model;
    const char  *effort;
    char         saved_model_buf[256];
    char         saved_effort_buf[16];
    const char  *key_env;
    const char  *dir;
    const char  *odd_path;
    const char  *prompt;
    const char  *verify_cmd;
    size_t       max_ctx;
    size_t       max_workmem;
    size_t       reserve_out;
    size_t       blob_thresh;
    uint64_t     max_tokens;
    int          max_steps;
    int          max_iters;
    int          max_retries;
    int          timeout_sec;
    bool         resume;
    bool         thinking;
    bool         verbose;
    bool         read_only;
} CliOpts;

typedef struct {
    Store        store;
    Session      sess;
    AgySession   agy;
    ProviderKind provider;
    UiState      ui;
    UiSteer      steer;
    CompactCfg   cfg;
    TokenCalib   calib;
    TurnList     turns;
    CompactStats last_stats;
    char         objective[512];
    char         odd_buf[4096];
    char         model_buf[256];
    char         effort_buf[16];
    uint64_t     total_in_tok;
    uint64_t     total_out_tok;
    uint32_t     goal_iters;
    bool         thinking;
    bool         dirty_session;
    bool         recovered_interrupted;
    HarnImageList images;
    ExtRegistry  ext;
    McpPool      mcp;
} RuntimeState;

typedef enum {
    PROMPT_OK = 0,
    PROMPT_ERR,
    PROMPT_CANCELLED,
    PROMPT_BUDGET,
    PROMPT_GOAL_DONE,
    PROMPT_GOAL_BLOCKED
} PromptOutcome;

static bool bin_in_path(const char *bin) {
    if (!bin || !bin[0]) return false;
    if (strchr(bin, '/') != NULL) return access(bin, X_OK) == 0;
    const char *path = getenv("PATH");
    if (!path || !path[0]) return false;
    size_t blen = strlen(bin);
    const char *p = path;
    while (*p) {
        const char *sep = strchr(p, ':');
        size_t dlen = sep ? (size_t)(sep - p) : strlen(p);
        char cand[4096];
        if (dlen == 0) {
            if (blen + 2u < sizeof(cand)) {
                snprintf(cand, sizeof(cand), "./%s", bin);
                if (access(cand, X_OK) == 0) return true;
            }
        } else if (dlen + 1u + blen < sizeof(cand)) {
            memcpy(cand, p, dlen);
            cand[dlen] = '/';
            memcpy(cand + dlen + 1u, bin, blen + 1u);
            if (access(cand, X_OK) == 0) return true;
        }
        if (!sep) break;
        p = sep + 1;
    }
    return false;
}

static void opts_init(CliOpts *o) {
    memset(o, 0, sizeof(*o));
    const char *env_prov = getenv("ZAIQ_PROVIDER");
    const char *env_url  = getenv("ZAIQ_URL");
    const char *env_mod  = getenv("ZAIQ_MODEL");
    const char *zaiq_key = getenv("ZAIQ_API_KEY");
    const char *or_key   = getenv("OPENROUTER_API_KEY");
    const char *env_agy  = getenv("ZAIQ_AGY_BIN");
    const char *agy_bin  = (env_agy && env_agy[0]) ? env_agy : "agy";
    o->provider = PROVIDER_OPENROUTER;
    ExtUserPrefs prefs;
    memset(&prefs, 0, sizeof(prefs));
    (void)ext_prefs_load(NULL, &prefs);
    if (env_prov && env_prov[0]) {
        ProviderKind pk;
        if (!parse_provider(env_prov, &pk)) {
            fprintf(stderr, "error: invalid ZAIQ_PROVIDER '%s' (use agy or openrouter)\n", env_prov);
            exit(2);
        }
        o->provider = pk;
        o->provider_explicit = true;
    } else if (env_url && env_url[0]) {
        o->provider = PROVIDER_OPENROUTER;
    } else if (prefs.provider[0]) {
        ProviderKind pk;
        if (parse_provider(prefs.provider, &pk)) {
            if (pk == PROVIDER_AGY && !bin_in_path(agy_bin)) o->provider = PROVIDER_OPENROUTER;
            else o->provider = pk;
        } else if (bin_in_path(agy_bin)) {
            o->provider = PROVIDER_AGY;
        }
    } else if (bin_in_path(agy_bin)) {
        o->provider = PROVIDER_AGY;
    }
    o->url         = (env_url && env_url[0]) ? env_url : OPENROUTER_DEFAULT_URL;
    o->model       = (env_mod && env_mod[0]) ? env_mod : NULL;
    o->key_env     = (zaiq_key && zaiq_key[0]) ? "ZAIQ_API_KEY"
                   : (or_key && or_key[0])     ? "OPENROUTER_API_KEY"
                                               : "ZAIQ_API_KEY";
    o->dir         = ".zaiq";
    o->max_ctx     = HARN_MAX_CONTEXT_CEIL;
    o->max_workmem = HARN_MAX_WORKMEM_CEIL;
    o->reserve_out = HARN_DEFAULT_RESERVE_OUT;
    o->blob_thresh = HARN_DEFAULT_BLOB_THRESHOLD;
    o->max_tokens  = 0;
    o->max_steps   = 0; /* 0 = unlimited (bounded by ctx<=128K, wm<=5K, Ctrl+C, or --max-steps) */
    o->max_iters   = 25;
    o->max_retries = 4;
    o->timeout_sec = 120;
}

static void opts_finalize(CliOpts *o) {
    if (o->url_explicit && !o->provider_explicit) {
        o->provider = PROVIDER_OPENROUTER;
    }
    ExtUserPrefs prefs;
    memset(&prefs, 0, sizeof(prefs));
    (void)ext_prefs_load(NULL, &prefs);
    if (!o->model || !o->model[0]) {
        const char *saved = (o->provider == PROVIDER_AGY) ? prefs.agy_model : prefs.openrouter_model;
        if (saved && saved[0]) {
            copy_single_line_utf8(o->saved_model_buf, sizeof(o->saved_model_buf), saved, strlen(saved));
            o->model = o->saved_model_buf;
        } else {
            o->model = provider_default_model(o->provider);
        }
    }
    if ((!o->effort || !o->effort[0]) && o->provider == PROVIDER_AGY &&
        prefs.effort[0] && valid_effort(prefs.effort)) {
        copy_single_line_utf8(o->saved_effort_buf, sizeof(o->saved_effort_buf), prefs.effort, strlen(prefs.effort));
        o->effort = o->saved_effort_buf;
    }
}

static void save_runtime_prefs(const RuntimeState *rt) {
    if (!rt) return;
    ExtUserPrefs prefs;
    (void)ext_prefs_load(rt->ext.home_dir, &prefs);
    const char *pname = provider_name(rt->provider);
    copy_single_line_utf8(prefs.provider, sizeof(prefs.provider), pname, strlen(pname));
    if (rt->provider == PROVIDER_AGY) {
        copy_single_line_utf8(prefs.agy_model, sizeof(prefs.agy_model),
                              rt->model_buf, strlen(rt->model_buf));
        copy_single_line_utf8(prefs.effort, sizeof(prefs.effort),
                              rt->effort_buf, strlen(rt->effort_buf));
    } else {
        copy_single_line_utf8(prefs.openrouter_model, sizeof(prefs.openrouter_model),
                              rt->model_buf, strlen(rt->model_buf));
    }
    (void)ext_prefs_save(rt->ext.home_dir, &prefs, NULL, 0);
}

static void format_banner_model(const RuntimeState *rt, char *dst, size_t cap) {
    if (rt->provider == PROVIDER_AGY && rt->effort_buf[0]) {
        snprintf(dst, cap, "%.200s · effort %.16s", rt->model_buf, rt->effort_buf);
    } else {
        copy_single_line_utf8(dst, cap, rt->model_buf, strlen(rt->model_buf));
    }
}

static void refresh_repl_header(RuntimeState *rt, const CliOpts *opts, bool had_prior) {
    char bmod[256];
    format_banner_model(rt, bmod, sizeof(bmod));
    if (rt->turns.len == 0 && rt->ui.tty_err) {
        ui_enter_fullscreen(&rt->ui);
    }
    ui_banner(&rt->ui, provider_name(rt->provider), bmod, opts->dir,
              rt->cfg.max_ctx_tokens, rt->cfg.max_workmem_tokens, opts->max_steps,
              rt->odd_buf, had_prior);
}

static void print_usage(void) {
    puts(
        "ZaiQ (zaiq) — zero-dependency C11 agent harness (v" ZAIQ_VERSION ")\n"
        "\n"
        "Usage:\n"
        "  zaiq [chat] [options]                  Interactive REPL or one-shot (-p)\n"
        "  zaiq goal <objective> [options]        Autonomous loop with <=5K rolls\n"
        "  zaiq subagent run --task T [options]   Run up to 6 isolated parallel workers\n"
        "  zaiq skills [list|find Q|read NAME]    Inspect installed SKILL.md skills\n"
        "  zaiq plugin [list|enable|disable|install URL]  Manage compatible plugins\n"
        "  zaiq mcp [list|tools|call|trust|refresh]       Manage/call MCP servers\n"
        "  zaiq mem put --title T --body B [opts] Save a pointer-indexed memory\n"
        "  zaiq mem get <id|M#> [--dir D]         O(1) pread lookup of M<id>\n"
        "  zaiq mem find <query> [--limit N] [--all] [--dir D]\n"
        "  zaiq mem list [--dir D]                List active memory pointers\n"
        "  zaiq mem catalog [--max-tokens N] [--pinned] [--dir D]\n"
        "  zaiq mem rebuild [--dir D]             Rebuild mem.idx and blobs.idx\n"
        "  zaiq blob get <id|B#> [--offset N] [--len N] [--dir D]\n"
        "  zaiq compact [--dir D] [--odd F] [--objective T] [--max-workmem N]\n"
        "  zaiq bench [--n 10000]                 Measure store/index/compact latency\n"
        "  zaiq --version | -V                    Print ZaiQ version\n"
        "\n"
        "Chat / goal options:\n"
        "  -p, --prompt <text>     Run one prompt and exit (chat mode)\n"
        "  --provider <name>       agy (default, env: ZAIQ_PROVIDER) or openrouter\n"
        "  --url <url>             OpenAI-compatible URL (implies openrouter if no --provider)\n"
        "  --model <name>          Model name (env: ZAIQ_MODEL; default depends on provider)\n"
        "  --effort <level>        agy reasoning effort: none|low|medium|high|xhigh|max\n"
        "  --key-env <VAR>         Env var with API key (default: ZAIQ_API_KEY, fallback: OPENROUTER_API_KEY)\n"
        "  --dir <path>            Store directory (default: .zaiq)\n"
        "  --odd <path>            Active ODD feature markdown file\n"
        "  --resume                Load prior session.jsonl (after latest roll)\n"
        "  --thinking              Request and expand model reasoning blocks\n"
        "  --max-ctx <tokens>      Context cap (hard-clamped <= 131072)\n"
        "  --max-workmem <tokens>  Working memory cap (hard-clamped <= 5000)\n"
        "  --reserve-out <tokens>  Output token reserve (default: 32768)\n"
        "  --blob-thresh <bytes>   Externalize tool outputs > bytes (default: 2048)\n"
        "  --max-tokens <N>        Cumulative in+out token budget (0 = unlimited)\n"
        "  --max-steps <N>         Max tool-call steps per prompt/iter (default: 0 = unlimited)\n"
        "  --max-iters <N>         Max goal iterations (default: 25, 0 = unlimited)\n"
        "  --max-retries <N>       Retries on 429/5xx/transient errors (default: 4)\n"
        "  --verify-cmd <cmd>      Must exit 0 before goal_done is accepted\n"
        "  --timeout <sec>         HTTP timeout (120s); agy idle (0=off in chat, 600s in goal/-p)\n"
        "  --ro, --read-only       Block mutating tools (for safe read-only workers)\n"
        "  --verbose               Log token budget, retries, and tool timings to stderr"
    );
}

static bool rt_open(RuntimeState *rt, const CliOpts *opts) {
    memset(rt, 0, sizeof(*rt));
    compact_cfg_init(&rt->cfg);
    rt->cfg.max_ctx_tokens = opts->max_ctx;
    rt->cfg.max_workmem_tokens = opts->max_workmem;
    rt->cfg.reserve_out_tokens = opts->reserve_out;
    rt->cfg.blob_threshold_bytes = opts->blob_thresh;
    compact_cfg_clamp(&rt->cfg);

    calib_init(&rt->calib);
    turns_init(&rt->turns);
    agy_init(&rt->agy);
    rt->provider = opts->provider;
    ui_init(&rt->ui);
    ui_steer_init(&rt->steer);
    image_list_init(&rt->images);
    ext_init(&rt->ext);
    (void)ext_discover(&rt->ext, rt->ui.cwd);
    mcp_init(&rt->mcp);
    (void)mcp_load_from_ext(&rt->mcp, &rt->ext, opts->dir);
    rt->thinking = opts->thinking;
    copy_single_line_utf8(rt->model_buf, sizeof(rt->model_buf), opts->model, strlen(opts->model));
    if (opts->effort && opts->effort[0]) {
        copy_single_line_utf8(rt->effort_buf, sizeof(rt->effort_buf), opts->effort, strlen(opts->effort));
    }
    if (opts->odd_path && opts->odd_path[0]) {
        copy_single_line_utf8(rt->odd_buf, sizeof(rt->odd_buf), opts->odd_path, strlen(opts->odd_path));
        rt->cfg.odd_path = rt->odd_buf;
    }

    if (!store_open(&rt->store, opts->dir)) {
        fprintf(stderr, "error: cannot open store dir '%s'\n", opts->dir);
        mcp_free(&rt->mcp);
        ext_free(&rt->ext);
        ui_steer_destroy(&rt->steer);
        return false;
    }
    if (!session_open(&rt->sess, opts->dir)) {
        fprintf(stderr, "error: cannot open session file in '%s'\n", opts->dir);
        store_close(&rt->store);
        mcp_free(&rt->mcp);
        ext_free(&rt->ext);
        ui_steer_destroy(&rt->steer);
        return false;
    }

    if (opts->resume) {
        if (!session_load(&rt->sess, &rt->turns,
                          rt->objective, sizeof(rt->objective),
                          rt->odd_buf, sizeof(rt->odd_buf),
                          &rt->calib,
                          &rt->total_in_tok, &rt->total_out_tok,
                          &rt->goal_iters)) {
            fprintf(stderr, "warning: failed loading session.jsonl; starting clean\n");
        } else {
            if (opts->odd_path && opts->odd_path[0]) {
                copy_single_line_utf8(rt->odd_buf, sizeof(rt->odd_buf), opts->odd_path, strlen(opts->odd_path));
            }
            if (rt->odd_buf[0]) rt->cfg.odd_path = rt->odd_buf;
            fprintf(stderr, "[zaiq] resumed session: turns=%zu tok=%llu/%llu iters=%u\n",
                    rt->turns.len,
                    (unsigned long long)rt->total_in_tok,
                    (unsigned long long)rt->total_out_tok,
                    rt->goal_iters);
        }
    } else if (!opts->prompt) {
        char prev_user[440];
        if (session_last_unanswered_user(&rt->sess, prev_user, sizeof(prev_user))) {
            snprintf(rt->objective, sizeof(rt->objective),
                     "[Interrupted prior request] %s", prev_user);
            rt->recovered_interrupted = true;
        }
    }
    return true;
}

static void rt_close(RuntimeState *rt) {
    if (rt->dirty_session) {
        session_append_meta(&rt->sess, rt->objective, rt->odd_buf, rt->calib.bytes_per_tok,
                            rt->total_in_tok, rt->total_out_tok, rt->goal_iters);
    }
    agy_close(&rt->agy);
    mcp_free(&rt->mcp);
    ext_free(&rt->ext);
    image_list_clear(&rt->images);
    turns_free(&rt->turns);
    ui_steer_destroy(&rt->steer);
    session_close(&rt->sess);
    store_close(&rt->store);
}

static void rt_push_turn(RuntimeState *rt, TurnRole role, const char *content,
                         const char *summary, bool pinned, uint64_t blob_id,
                         const char *tool_call_id, const char *tool_name,
                         const char *tool_calls_json) {
    if (turns_push(&rt->turns, role, content, summary, pinned, blob_id,
                   tool_call_id, tool_name, tool_calls_json)) {
        rt->dirty_session = true;
        session_append_turn(&rt->sess, &rt->turns.items[rt->turns.len - 1u]);
    }
}

static size_t drain_steer(RuntimeState *rt) {
    char msg[UI_STEER_MSG_MAX];
    size_t n = 0;
    while (ui_steer_pop(&rt->steer, msg, sizeof(msg))) {
        char ssum[180], sshort[120];
        copy_single_line_utf8(sshort, sizeof(sshort), msg, strlen(msg));
        snprintf(ssum, sizeof(ssum), "[T%u] user (steer): %s", rt->turns.next_id, sshort);
        rt_push_turn(rt, TURN_USER, msg, ssum, false, 0, NULL, NULL, NULL);
        ui_queued_line(&rt->ui, msg);
        n++;
    }
    return n;
}

static size_t drain_steer_to_feedback(RuntimeState *rt, Buf *feedback) {
    char msg[UI_STEER_MSG_MAX];
    size_t n = 0;
    while (ui_steer_pop(&rt->steer, msg, sizeof(msg))) {
        if (feedback->len > 0) buf_append_ch(feedback, '\n');
        buf_append_f(feedback, "[USER STEER] %s", msg);
        ui_queued_line(&rt->ui, msg);
        n++;
    }
    return n;
}

static bool turns_has_droppable_for_roll(const TurnList *tl, size_t max_recent_turns) {
    if (!tl || tl->len == 0) return false;
    if (max_recent_turns == 0) {
        for (size_t i = 0; i < tl->len; i++) {
            if (!tl->items[i].pinned) return true;
        }
        return false;
    }
    size_t keep_from = tl->len;
    size_t kept_recent = 0;
    size_t i = tl->len;
    while (i > 0) {
        size_t grp_end = i;
        size_t grp_start = i - 1u;
        if (tl->items[grp_start].role == TURN_TOOL) {
            while (grp_start > 0 && tl->items[grp_start - 1u].role == TURN_TOOL) grp_start--;
            if (grp_start > 0 && tl->items[grp_start - 1u].role == TURN_ASSISTANT &&
                tl->items[grp_start - 1u].tool_calls_json) {
                grp_start--;
            }
        }
        size_t grp_len = grp_end - grp_start;
        if (kept_recent + grp_len <= max_recent_turns || keep_from == tl->len) {
            keep_from = grp_start;
            kept_recent += grp_len;
            i = grp_start;
            if (kept_recent >= max_recent_turns) break;
        } else {
            break;
        }
    }
    for (size_t k = 0; k < keep_from; k++) {
        if (!tl->items[k].pinned) return true;
    }
    return false;
}

static bool rt_roll_keep_recent(RuntimeState *rt, uint32_t iter_num, const char *summary,
                                size_t max_recent_turns, size_t *kept_recent_out,
                                bool force_roll) {
    if (kept_recent_out) *kept_recent_out = 0;
    if (!force_roll && !turns_has_droppable_for_roll(&rt->turns, max_recent_turns)) {
        return false;
    }
    agy_close(&rt->agy); /* Next prompt starts a fresh warm agy seeded with <=5K working memory. */
    size_t kept_n = 0;
    turns_roll_keep_recent(&rt->turns, max_recent_turns, &kept_n);

    /* Partition as [pinned...] [summary?] [non-pinned bridge...] to match session_load() exactly. */
    bool has_sum = (summary && summary[0]);
    size_t orig_len = rt->turns.len;
    if (has_sum) {
        if (!turns_push(&rt->turns, TURN_USER, summary, summary, false, 0, NULL, NULL, NULL)) {
            has_sum = false;
        }
    }
    size_t sum_idx = has_sum ? orig_len : rt->turns.len;
    size_t total = rt->turns.len;
    size_t bridge_start = 0;
    TurnMsg *tmp = total > 0 ? (TurnMsg *)malloc(total * sizeof(TurnMsg)) : NULL;
    if (tmp) {
        size_t w = 0;
        for (size_t i = 0; i < orig_len; i++) {
            if (rt->turns.items[i].pinned) tmp[w++] = rt->turns.items[i];
        }
        if (has_sum) tmp[w++] = rt->turns.items[sum_idx];
        bridge_start = w;
        for (size_t i = 0; i < orig_len; i++) {
            if (!rt->turns.items[i].pinned) tmp[w++] = rt->turns.items[i];
        }
        memcpy(rt->turns.items, tmp, total * sizeof(TurnMsg));
        free(tmp);
    } else {
        bridge_start = has_sum ? (orig_len + 1u) : orig_len;
    }

    rt->dirty_session = true;
    session_append_roll(&rt->sess, iter_num, summary);
    for (size_t i = bridge_start; i < rt->turns.len; i++) {
        session_append_turn(&rt->sess, &rt->turns.items[i]);
    }
    rt->last_stats.total_tokens = 0;
    rt->last_stats.dropped_turns = 0;
    session_append_meta(&rt->sess, rt->objective, rt->odd_buf, rt->calib.bytes_per_tok,
                        rt->total_in_tok, rt->total_out_tok, rt->goal_iters);
    if (kept_recent_out) *kept_recent_out = kept_n;
    return true;
}

static void rt_roll(RuntimeState *rt, uint32_t iter_num, const char *summary) {
    (void)rt_roll_keep_recent(rt, iter_num, summary, 0u, NULL, true);
}

static void print_stats(const RuntimeState *rt, const CliOpts *opts) {
    uint64_t tot = rt->total_in_tok + rt->total_out_tok;
    printf("ctx=%zu/%zu sys=%zu wm=%zu cat=%zu turns=%zu res=%zu kept=%zu dropped=%zu "
           "mem=%u blobs=%u tok_in=%llu tok_out=%llu tok_tot=%llu",
           rt->last_stats.total_tokens, rt->cfg.max_ctx_tokens,
           rt->last_stats.sys_tokens, rt->last_stats.workmem_tokens,
           rt->last_stats.catalog_tokens, rt->last_stats.turns_tokens,
           rt->last_stats.reserve_tokens, rt->last_stats.kept_turns,
           rt->last_stats.dropped_turns, store_mem_count(&rt->store),
           store_blob_count(&rt->store),
           (unsigned long long)rt->total_in_tok,
           (unsigned long long)rt->total_out_tok,
           (unsigned long long)tot);
    if (opts->max_tokens > 0) printf("/%llu", (unsigned long long)opts->max_tokens);
    const char *cwd_bn = strrchr(rt->ui.cwd, '/');
    cwd_bn = (cwd_bn && cwd_bn[1]) ? cwd_bn + 1 : (rt->ui.cwd[0] ? rt->ui.cwd : ".");
    printf(" iters=%u bpt=%.2f provider=%s model=%s effort=%s skills=%zu plugins=%zu mcp=%zu cwd=%s git=%s odd=%s\n",
           rt->goal_iters, rt->calib.bytes_per_tok, provider_name(rt->provider), rt->model_buf,
           rt->effort_buf[0] ? rt->effort_buf : "-",
           rt->ext.skill_len, rt->ext.plugin_len, rt->mcp.len,
           cwd_bn, rt->ui.git_branch[0] ? rt->ui.git_branch : "-",
           rt->odd_buf[0] ? rt->odd_buf : "-");
}

static uint64_t parse_prefixed_id(const char *s, char prefix) {
    if (!s || !s[0]) return 0;
    if ((s[0] == prefix || s[0] == (char)tolower((unsigned char)prefix)) && s[1]) {
        s++;
    }
    if (!isdigit((unsigned char)s[0])) return 0;
    char *end = NULL;
    errno = 0;
    unsigned long long v = strtoull(s, &end, 10);
    if (errno != 0 || !end || *end != '\0') return 0;
    return (uint64_t)v;
}

typedef struct {
    const UiState *ui;
    size_t         frame;
} SubagentUiState;

static void on_subagent_progress(void *ctx, const SubagentSnap *snaps, size_t n, uint64_t batch_ms) {
    SubagentUiState *su = (SubagentUiState *)ctx;
    if (!su || !su->ui) return;
    const char *names[SUBAGENT_MAX_WORKERS];
    int states[SUBAGENT_MAX_WORKERS];
    uint64_t elapsed[SUBAGENT_MAX_WORKERS];
    size_t lim = n > SUBAGENT_MAX_WORKERS ? SUBAGENT_MAX_WORKERS : n;
    for (size_t i = 0; i < lim; i++) {
        names[i] = snaps[i].name;
        states[i] = (int)snaps[i].state;
        elapsed[i] = snaps[i].elapsed_ms;
    }
    ui_subagent_progress(su->ui, names, states, elapsed, lim, batch_ms, su->frame++);
}

static void build_subagent_cfg(const RuntimeState *rt, const CliOpts *opts,
                               int timeout_override, SubagentCfg *cfg) {
    memset(cfg, 0, sizeof(*cfg));
    cfg->provider     = provider_name(rt->provider);
    cfg->model        = rt->model_buf;
    cfg->effort       = rt->effort_buf[0] ? rt->effort_buf : NULL;
    cfg->url          = opts->url;
    cfg->key_env      = opts->key_env;
    cfg->store_dir    = opts->dir;
    cfg->odd_path     = rt->odd_buf[0] ? rt->odd_buf : NULL;
    cfg->max_ctx      = rt->cfg.max_ctx_tokens;
    cfg->max_workmem  = rt->cfg.max_workmem_tokens;
    cfg->max_parallel = SUBAGENT_DEFAULT_PARALLEL;
    cfg->max_steps    = opts->max_steps > 0 ? opts->max_steps : SUBAGENT_DEFAULT_STEPS;
    cfg->max_tokens   = opts->max_tokens;
    cfg->timeout_sec  = (timeout_override < 0) ? -1
                      : (timeout_override > 0 ? timeout_override : SUBAGENT_DEFAULT_TIMEOUT);
}

static void format_subagent_handoff(const SubagentResult *res, size_t n, Buf *out) {
    size_t ok_n = 0;
    for (size_t i = 0; i < n; i++) {
        if (res[i].ok) ok_n++;
    }
    buf_append_f(out, "[SUBAGENT BATCH: %zu/%zu succeeded]\n", ok_n, n);
    for (size_t i = 0; i < n; i++) {
        const SubagentResult *r = &res[i];
        const char *st = r->ok ? "ok" : (r->timed_out ? "timeout" : (r->cancelled ? "cancelled" : "err"));
        buf_append_f(out, "\n### %s (%s, %llums", r->name, st, (unsigned long long)r->dt_ms);
        if (r->mem_id > 0) buf_append_f(out, ", M%llu", (unsigned long long)r->mem_id);
        if (r->blob_id > 0) buf_append_f(out, ", B%llu", (unsigned long long)r->blob_id);
        buf_append_str(out, ")\n");
        if (!r->ok && r->err[0]) {
            buf_append_f(out, "error: %s\n", r->err);
        }
        if (r->output.len > 0) {
            size_t take = r->output.len;
            if (r->blob_id > 0 && take > SUBAGENT_HANDOFF_PREVIEW_MAX) {
                take = SUBAGENT_HANDOFF_PREVIEW_MAX;
                while (take > 0 && take < r->output.len &&
                       ((unsigned char)r->output.data[take] & 0xC0u) == 0x80u) {
                    take--;
                }
            }
            buf_append(out, r->output.data, take);
            if (take < r->output.len && r->blob_id > 0) {
                buf_append_f(out, "\n...(truncated, read full output via B%llu)",
                             (unsigned long long)r->blob_id);
            }
            buf_append_ch(out, '\n');
        } else if (r->ok) {
            buf_append_str(out, "(empty output)\n");
        }
    }
}

static bool exec_spawn_subagents_tool(RuntimeState *rt, const CliOpts *opts,
                                      const char *args_json, size_t args_len,
                                      Buf *out, uint64_t *blob_id_out, bool *is_err_out) {
    *is_err_out = false;
    *blob_id_out = 0;
    Arena a;
    arena_init(&a, 16384u);
    const char *jerr = NULL;
    const JsonVal *args = json_parse(args_json && args_len ? args_json : "{}",
                                     args_json && args_len ? args_len : 2u, &a, &jerr);
    if (!args || args->type != JSON_OBJ) {
        buf_append_f(out, "error: invalid spawn_subagents JSON (%s)", jerr ? jerr : "expected object");
        *is_err_out = true;
        arena_free(&a);
        return true;
    }
    const JsonVal *tasks = json_get(args, "tasks");
    size_t n = json_arr_len(tasks);
    if (n == 0 || n > SUBAGENT_MAX_WORKERS) {
        buf_append_f(out, "error: tasks array must contain 1..%u items (got %zu)",
                     (unsigned)SUBAGENT_MAX_WORKERS, n);
        *is_err_out = true;
        arena_free(&a);
        return true;
    }
    bool batch_ro = json_get_bool(args, "read_only", false);
    int to_sec = (int)json_get_i64(args, "timeout_sec", SUBAGENT_DEFAULT_TIMEOUT);
    if (to_sec < 10) to_sec = SUBAGENT_DEFAULT_TIMEOUT;

    SubagentSpec specs[SUBAGENT_MAX_WORKERS];
    memset(specs, 0, sizeof(specs));
    for (size_t i = 0; i < n; i++) {
        const JsonVal *t = json_arr_get(tasks, i);
        const char *nm = json_get_str(t, "name", "");
        const char *pr = json_get_str(t, "prompt", "");
        const char *md = json_get_str(t, "model", "");
        bool ro = json_get_bool(t, "read_only", batch_ro) || opts->read_only;
        if (!pr[0]) {
            buf_append_f(out, "error: task[%zu] missing prompt", i);
            *is_err_out = true;
            arena_free(&a);
            return true;
        }
        if (nm[0]) copy_single_line_utf8(specs[i].name, sizeof(specs[i].name), nm, strlen(nm));
        else snprintf(specs[i].name, sizeof(specs[i].name), "w%zu", i + 1u);
        size_t plen = strlen(pr);
        if (plen >= sizeof(specs[i].prompt)) plen = sizeof(specs[i].prompt) - 1u;
        memcpy(specs[i].prompt, pr, plen);
        specs[i].prompt[plen] = '\0';
        if (md[0]) copy_single_line_utf8(specs[i].model, sizeof(specs[i].model), md, strlen(md));
        specs[i].read_only = ro;
    }
    arena_free(&a);

    SubagentCfg scfg;
    build_subagent_cfg(rt, opts, to_sec, &scfg);
    SubagentResult res[SUBAGENT_MAX_WORKERS];
    subagent_results_init(res, n);
    SubagentUiState su = { .ui = &rt->ui, .frame = 0u };
    char berr[256];
    berr[0] = '\0';
    bool ran = subagent_run_batch(&scfg, specs, n, &rt->store, &rt->cfg,
                                  &g_cancel, on_subagent_progress, &su, res, berr, sizeof(berr));
    ui_subagent_clear_progress(&rt->ui);
    if (!ran) {
        buf_append_f(out, "error: %s", berr[0] ? berr : "subagent batch failed");
        *is_err_out = true;
        subagent_results_free(res, n);
        return true;
    }
    size_t ok_n = 0;
    for (size_t i = 0; i < n; i++) {
        if (res[i].ok) ok_n++;
        ui_subagent_card(&rt->ui, res[i].name, res[i].model, (int)res[i].state,
                         res[i].dt_ms, res[i].mem_id, res[i].blob_id,
                         res[i].output.data, res[i].err);
    }
    Buf full;
    buf_init(&full);
    format_subagent_handoff(res, n, &full);
    compact_externalize(&rt->store, rt->cfg.blob_threshold_bytes, "spawn_subagents",
                        full.data ? full.data : "", full.len, blob_id_out, out);
    buf_free(&full);
    if (ok_n == 0) *is_err_out = true;
    subagent_results_free(res, n);
    return true;
}

static bool text_is_blank(const char *s) {
    if (!s) return true;
    for (const char *p = s; *p; p++) {
        if (*p != ' ' && *p != '\t' && *p != '\n' && *p != '\r') return false;
    }
    return true;
}

static void serialize_tool_calls(const JsonVal *tc_arr, Buf *out) {
    buf_append_ch(out, '[');
    size_t n = json_arr_len(tc_arr);
    for (size_t i = 0; i < n; i++) {
        if (i > 0) buf_append_ch(out, ',');
        const JsonVal *tc = json_arr_get(tc_arr, i);
        const char *id = json_get_str(tc, "id", "");
        const JsonVal *fn = json_get(tc, "function");
        const char *name = json_get_str(fn, "name", "");
        size_t alen = 0;
        const char *args = json_get_str_len(fn, "arguments", &alen);
        if (!args) { args = "{}"; alen = 2; }
        buf_append_str(out, "{\"id\":");
        buf_append_json_str(out, id, strlen(id));
        buf_append_str(out, ",\"type\":\"function\",\"function\":{\"name\":");
        buf_append_json_str(out, name, strlen(name));
        buf_append_str(out, ",\"arguments\":");
        buf_append_json_str(out, args, alen);
        buf_append_str(out, "}}");
    }
    buf_append_ch(out, ']');
}

typedef struct {
    RuntimeState *rt;
    UiSteer      *live_steer;
    UiSpinner     llm_sp;
    UiSpinner     tool_sp;
    UiLiveStats   live;
    bool          llm_active;
    bool          tool_active;
    bool          warned_ctx85;
    int           tool_count;
    size_t        roll_ctx;
    char          recent_tools[8][120];
    int           recent_n;
    int           recent_head;
    Buf           step_text;
    Buf           pending_text;
    Buf           streamed_commentary;
    bool          has_pending_meta;
    bool          printed_commentary;
    uint64_t      pending_ms;
    uint64_t      pending_in;
    uint64_t      pending_out;
    uint64_t      pending_think;
    size_t        pending_ctx;
} AgyUiCtx;

static void agy_cb_stop_spinners(AgyUiCtx *c) {
    if (c->tool_active) { ui_spinner_stop(&c->tool_sp); c->tool_active = false; }
    if (c->llm_active)  { ui_spinner_stop(&c->llm_sp);  c->llm_active = false;  }
}

static void agy_flush_pending_commentary(AgyUiCtx *c) {
    if (c->pending_text.data && !text_is_blank(c->pending_text.data)) {
        ui_commentary(&c->rt->ui, c->pending_text.data);
        (void)buf_append(&c->streamed_commentary, c->pending_text.data, c->pending_text.len);
        c->printed_commentary = true;
        buf_clear(&c->pending_text);
    }
    if (c->has_pending_meta && (c->pending_think > 0 || c->pending_ms > 0)) {
        ui_agy_step_meta(&c->rt->ui, c->pending_ms, c->pending_in, c->pending_out,
                         c->pending_think, c->pending_ctx, c->live.max_ctx);
        c->has_pending_meta = false;
    }
}

static void agy_cb_text_delta(void *ctx, const char *delta, size_t len) {
    AgyUiCtx *c = (AgyUiCtx *)ctx;
    if (delta && len > 0) (void)buf_append(&c->step_text, delta, len);
}

static void agy_cb_agent_step_done(void *ctx, uint64_t llm_ms, uint64_t in_tok,
                                   uint64_t out_tok, uint64_t think_tok, size_t ctx_used) {
    AgyUiCtx *c = (AgyUiCtx *)ctx;
    buf_clear(&c->pending_text);
    if (c->step_text.len > 0) {
        (void)buf_append(&c->pending_text, c->step_text.data, c->step_text.len);
        buf_clear(&c->step_text);
    }
    c->pending_ms = llm_ms;
    c->pending_in = in_tok;
    c->pending_out = out_tok;
    c->pending_think = think_tok;
    c->pending_ctx = ctx_used;
    c->has_pending_meta = true;
}

static void agy_cb_start_llm(AgyUiCtx *c) {
    agy_cb_stop_spinners(c);
    c->live.tools = c->tool_count;
    c->live.mem_count = store_mem_count(&c->rt->store);
    c->live.blob_count = store_blob_count(&c->rt->store);
    c->live.tok_tot = c->rt->total_in_tok + c->rt->total_out_tok;
    ui_spinner_start(&c->llm_sp, &c->rt->ui, c->live_steer, false, NULL, "thinking…",
                     c->live.step, c->live.max_steps, &c->live);
    c->llm_active = true;
}

static void agy_cb_tool_start(void *ctx, const char *name, const char *preview) {
    AgyUiCtx *c = (AgyUiCtx *)ctx;
    agy_cb_stop_spinners(c);
    agy_flush_pending_commentary(c);
    c->live.tools = c->tool_count;
    c->live.mem_count = store_mem_count(&c->rt->store);
    c->live.blob_count = store_blob_count(&c->rt->store);
    c->live.tok_tot = c->rt->total_in_tok + c->rt->total_out_tok;
    ui_spinner_start(&c->tool_sp, &c->rt->ui, c->live_steer, true, name, preview, 0, 0, &c->live);
    c->tool_active = true;
}

static void agy_cb_tool_done(void *ctx, const char *name, const char *preview,
                             bool is_err, uint64_t us, const char *out) {
    AgyUiCtx *c = (AgyUiCtx *)ctx;
    agy_cb_stop_spinners(c);
    ui_tool_line(&c->rt->ui, name, preview, is_err, us, 0u);
    ui_tool_detail(&c->rt->ui, name, out ? out : "", is_err);
    char rec[120];
    snprintf(rec, sizeof(rec), "- %s %s (%s)",
             name ? name : "tool", preview ? preview : "", is_err ? "err" : "ok");
    if (c->recent_n < 8) {
        strcpy(c->recent_tools[c->recent_n++], rec);
    } else {
        strcpy(c->recent_tools[c->recent_head], rec);
        c->recent_head = (c->recent_head + 1) % 8;
    }
    c->tool_count++;
    agy_cb_start_llm(c);
}

static bool agy_cb_ctx_update(void *ctx, size_t ctx_used, uint64_t llm_ms, bool is_tool_done) {
    AgyUiCtx *c = (AgyUiCtx *)ctx;
    if (ctx_used > 0) c->live.ctx_used = ctx_used;
    if (llm_ms > 0) c->live.last_llm_ms = llm_ms;
    if (!is_tool_done && c->roll_ctx > 0 && c->live.ctx_used >= c->roll_ctx) {
        agy_cb_stop_spinners(c);
        agy_flush_pending_commentary(c);
        return true; /* Trigger immediate mid-turn auto-roll. */
    }
    if (!is_tool_done && !c->warned_ctx85 && c->live.max_ctx > 0 &&
        (c->live.ctx_used * 100u) / c->live.max_ctx >= 85u) {
        agy_cb_stop_spinners(c);
        char cu[16], cm[16], wmsg[160];
        ui_fmt_tok(c->live.ctx_used, cu, sizeof(cu));
        ui_fmt_tok(c->live.max_ctx, cm, sizeof(cm));
        snprintf(wmsg, sizeof(wmsg),
                 "context at %zu%% (%s/%s) — auto-roll triggers at %u%%",
                 (c->live.ctx_used * 100u) / c->live.max_ctx, cu, cm,
                 (unsigned)HARN_AUTO_ROLL_PCT);
        ui_warn(&c->rt->ui, wmsg);
        c->warned_ctx85 = true;
        agy_cb_start_llm(c);
    }
    return false;
}

static void build_ui_image_lines(const RuntimeState *rt, UiImageLine *out, size_t max_out) {
    size_t clen = rt->ui.cwd[0] ? strlen(rt->ui.cwd) : 0u;
    size_t n = rt->images.count < max_out ? rt->images.count : max_out;
    for (size_t i = 0; i < n; i++) {
        const HarnImage *src = &rt->images.items[i];
        UiImageLine *dst = &out[i];
        memset(dst, 0, sizeof(*dst));
        copy_single_line_utf8(dst->id, sizeof(dst->id), src->id, strlen(src->id));
        copy_single_line_utf8(dst->format, sizeof(dst->format), src->format, strlen(src->format));
        copy_single_line_utf8(dst->name, sizeof(dst->name), src->name, strlen(src->name));
        copy_single_line_utf8(dst->source, sizeof(dst->source), src->source, strlen(src->source));
        const char *p = src->path;
        size_t plen = strlen(p);
        if (clen > 0 && plen > clen && strncmp(p, rt->ui.cwd, clen) == 0 && p[clen] == '/') {
            p += clen + 1u;
            plen -= clen + 1u;
        }
        copy_single_line_utf8(dst->path, sizeof(dst->path), p, plen);
        dst->width = src->width;
        dst->height = src->height;
        dst->bytes = src->bytes;
    }
}

static void agy_save_checkpoint(RuntimeState *rt, const AgyUiCtx *actx,
                                const char *user_prompt, const char *label,
                                int tool_count, size_t pct) {
    if (tool_count <= 0) return;
    char ctitle[96], req_short[200];
    copy_single_line_utf8(req_short, sizeof(req_short), user_prompt, strlen(user_prompt));
    snprintf(ctitle, sizeof(ctitle), "%s (%d tools, %zu%%)", label, tool_count, pct);
    Buf cbody;
    buf_init(&cbody);
    buf_append_f(&cbody, "Request: %s", req_short);
    if (actx->recent_n > 0) {
        buf_append_str(&cbody, "\nTools:");
        int rstart = (actx->recent_n < 8) ? 0 : actx->recent_head;
        for (int i = 0; i < actx->recent_n; i++) {
            buf_append_f(&cbody, "\n%s", actx->recent_tools[(rstart + i) % 8]);
        }
    }
    (void)store_mem_put(&rt->store, MEM_KIND_FACT, "roll/checkpoint",
                        ctitle, cbody.data ? cbody.data : "", rt->odd_buf, false);
    buf_free(&cbody);
}

static VisionCap show_image_card(const RuntimeState *rt, const char *store_dir, bool interactive) {
    if (rt->images.count == 0) return VISION_UNKNOWN;
    char reason[128];
    reason[0] = '\0';
    VisionCap vc = image_check_vision(store_dir, rt->provider == PROVIDER_AGY,
                                      rt->model_buf, reason, sizeof(reason));
    UiImageLine lines[HARN_IMG_MAX_ATTACH];
    build_ui_image_lines(rt, lines, HARN_IMG_MAX_ATTACH);
    char mlabel[300];
    snprintf(mlabel, sizeof(mlabel), "%s/%s", provider_name(rt->provider), rt->model_buf);
    ui_images_card(&rt->ui, lines, rt->images.count, mlabel, (int)vc, reason, interactive);
    return vc;
}

static PromptOutcome run_agy_prompt(RuntimeState *rt, const CliOpts *opts,
                                    const char *user_prompt, const HarnImageList *imgs,
                                    bool goal_mode,
                                    Buf *sig_text_out, Buf *last_assistant_out) {
    if (g_cancel) return PROMPT_CANCELLED;
    if (opts->max_tokens > 0 && (rt->total_in_tok + rt->total_out_tok) >= opts->max_tokens) {
        return PROMPT_BUDGET;
    }

    Buf stored_prompt;
    buf_init(&stored_prompt);
    buf_append_str(&stored_prompt, user_prompt);
    if (imgs && imgs->count > 0) {
        buf_append_str(&stored_prompt, "\n\n");
        image_append_metadata_text(imgs, true, &stored_prompt);
    }
    const char *eff_prompt = stored_prompt.data ? stored_prompt.data : user_prompt;

    char usum[180], ushort[120];
    copy_single_line_utf8(ushort, sizeof(ushort), eff_prompt, strlen(eff_prompt));
    snprintf(usum, sizeof(usum), "[T%u] user: %s", rt->turns.next_id, ushort);
    rt_push_turn(rt, TURN_USER, eff_prompt, usum, false, 0, NULL, NULL, NULL);

    PromptOutcome outcome = PROMPT_OK;
    int turn_idx = 0;
    int midturn_rolls = 0;
    Buf cur_prompt;
    buf_init(&cur_prompt);
    buf_append_str(&cur_prompt, eff_prompt);

    for (;;) {
        if (g_cancel) { outcome = PROMPT_CANCELLED; break; }
        if (opts->max_tokens > 0 && (rt->total_in_tok + rt->total_out_tok) >= opts->max_tokens) {
            outcome = PROMPT_BUDGET;
            break;
        }
        turn_idx++;

        char start_err[256];
        start_err[0] = '\0';
        if (!agy_ensure_started(&rt->agy, rt->model_buf, rt->effort_buf, rt->ui.cwd,
                                start_err, sizeof(start_err))) {
            ui_err(&rt->ui, start_err[0] ? start_err : "failed to start agy");
            outcome = PROMPT_ERR;
            break;
        }

        Buf wire;
        buf_init(&wire);
        if (!rt->agy.seeded) {
            Buf wm;
            buf_init(&wm);
            compact_build_workmem(&rt->store, &rt->cfg, &rt->calib, &rt->turns, rt->objective, &wm);
            rt->last_stats.workmem_tokens = calib_est_tokens(&rt->calib, wm.len);
            buf_append_f(&wire,
                         "[ZAIQ MEMORY CONTRACT]\n"
                         "Store dir: %s (pointer-indexed via `zaiq mem` / `zaiq blob`).\n"
                         "On status questions, check `zaiq mem list --dir %s` and `zaiq mem get <id|M#> --dir %s` first.\n"
                         "Before finishing any non-trivial fix/feature or decision, save a short pointer:\n"
                         "  zaiq mem put --kind fact --key <topic> --title \"<short>\" --body \"<1-2 lines>\" --dir %s\n"
                         "For parallel isolated fan-out workers (<=6), you may run:\n"
                         "  zaiq subagent run --ro --task \"role:brief\" --task \"role2:brief2\" --dir %s\n"
                         "Working memory (<=5K deterministic):\n%s\n",
                         opts->dir, opts->dir, opts->dir, opts->dir, opts->dir, wm.data ? wm.data : "");
            if (opts->read_only) {
                buf_append_str(&wire,
                               "Constraint: READ-ONLY MODE. Inspect only; do NOT modify files or run mutating commands.\n");
            }
            if (goal_mode) {
                buf_append_str(&wire,
                               "Goal mode: end your final line with `[GOAL_DONE] <summary>` once verified, "
                               "or `[GOAL_BLOCKED] <reason>` if stuck.\n");
            }
            ext_append_system_block(&rt->ext, &rt->calib, true, &wire);
            buf_append_str(&wire, "\n[USER]\n");
            buf_free(&wm);
            rt->agy.seeded = true;
        } else if (goal_mode) {
            buf_append_str(&wire,
                           "[Goal mode: end your final line with `[GOAL_DONE] <summary>` once verified, "
                           "or `[GOAL_BLOCKED] <reason>` if stuck.]\n");
        }
        buf_append(&wire, cur_prompt.data ? cur_prompt.data : "", cur_prompt.len);

        AgyUiCtx actx;
        memset(&actx, 0, sizeof(actx));
        actx.rt = rt;
        actx.live_steer = (rt->ui.tty_in && rt->ui.tty_err) ? &rt->steer : NULL;
        actx.live.ctx_used = rt->agy.last_ctx_used;
        actx.live.max_ctx = rt->cfg.max_ctx_tokens;
        actx.live.wm_used = rt->last_stats.workmem_tokens;
        actx.live.max_wm = rt->cfg.max_workmem_tokens;
        actx.live.step = turn_idx;
        actx.live.max_steps = opts->max_steps;
        actx.live.has_stats = true;
        actx.roll_ctx = (rt->cfg.max_ctx_tokens * HARN_AUTO_ROLL_PCT) / 100u;
        buf_init(&actx.step_text);
        buf_init(&actx.pending_text);
        buf_init(&actx.streamed_commentary);

        AgyCallbacks cbs = {
            .ctx = &actx,
            .on_text_delta = agy_cb_text_delta,
            .on_agent_step_done = agy_cb_agent_step_done,
            .on_tool_start = agy_cb_tool_start,
            .on_tool_done = agy_cb_tool_done,
            .on_ctx_update = agy_cb_ctx_update,
        };

        Buf resp;
        buf_init(&resp);
        AgyTurnResult res;
        agy_cb_start_llm(&actx);
        /* Interactive agy has no artificial idle cap (Ctrl+C cancels instantly); goal/-p keep 600s safety cap. */
        bool interactive_agy = (!goal_mode && !opts->prompt && rt->ui.tty_in);
        int agy_timeout = opts->timeout_explicit
            ? opts->timeout_sec
            : (interactive_agy ? 0 : AGY_DEFAULT_IDLE_TIMEOUT_SEC);
        bool ok = agy_send_turn(&rt->agy, wire.data, agy_timeout, &g_cancel, &cbs, &res, &resp);
        agy_cb_stop_spinners(&actx);
        buf_free(&wire);

        if (res.cancelled || g_cancel) {
            if (actx.tool_count > 0) {
                size_t cur_ctx = actx.live.ctx_used ? actx.live.ctx_used : rt->last_stats.total_tokens;
                size_t pct = rt->cfg.max_ctx_tokens > 0
                    ? (cur_ctx * 100u) / rt->cfg.max_ctx_tokens : 0u;
                agy_save_checkpoint(rt, &actx, user_prompt, "Cancelled checkpoint",
                                    actx.tool_count, pct);
            }
            rt->last_stats.total_tokens = 0;
            buf_free(&actx.step_text);
            buf_free(&actx.pending_text);
            buf_free(&actx.streamed_commentary);
            buf_free(&resp);
            outcome = PROMPT_CANCELLED;
            break;
        }

        rt->total_in_tok += res.in_tok;
        rt->total_out_tok += res.out_tok;
        if (res.ctx_used > 0) rt->last_stats.total_tokens = res.ctx_used;

        if (!ok) {
            if (res.timed_out && actx.tool_count > 0) {
                size_t pct = rt->cfg.max_ctx_tokens > 0
                    ? (rt->last_stats.total_tokens * 100u) / rt->cfg.max_ctx_tokens : 0u;
                agy_save_checkpoint(rt, &actx, user_prompt, "Idle-timeout checkpoint",
                                    actx.tool_count, pct);
            }
            ui_err(&rt->ui, res.err[0] ? res.err : "agy turn failed");
            buf_free(&actx.step_text);
            buf_free(&actx.pending_text);
            buf_free(&actx.streamed_commentary);
            buf_free(&resp);
            outcome = PROMPT_ERR;
            break;
        }

        if (res.rolled_midturn) {
            buf_free(&actx.step_text);
            buf_free(&actx.pending_text);
            buf_free(&actx.streamed_commentary);
            buf_free(&resp);
            size_t pct = rt->cfg.max_ctx_tokens > 0
                ? (res.ctx_used * 100u) / rt->cfg.max_ctx_tokens : 0u;
            uint64_t rt0 = now_mono_ns();
            /* Save a deterministic superseding checkpoint pointer before rolling so mem.jsonl stays current. */
            agy_save_checkpoint(rt, &actx, user_prompt, "Auto-roll checkpoint",
                                res.tool_count, pct);
            size_t kept_n = 0;
            char rsum[180], imsg[220];
            snprintf(rsum, sizeof(rsum),
                     "[AUTO-ROLL] agy mid-turn hit %zu%% (%d tools) — continuing fresh <=5K",
                     pct, res.tool_count);
            rt_roll_keep_recent(rt, rt->goal_iters, rsum, 3u, &kept_n, true);
            uint64_t rus = (now_mono_ns() - rt0) / 1000ULL;
            snprintf(imsg, sizeof(imsg),
                     "mid-turn auto-roll (%zu%% → <=5K wm + %zu recent · %d tools · %lluµs) — continuing",
                     pct, kept_n, res.tool_count, (unsigned long long)rus);
            ui_info(&rt->ui, imsg);

            if (midturn_rolls >= 16 || (res.tool_count == 0 && midturn_rolls >= 2)) {
                ui_warn(&rt->ui, "stopped mid-turn auto-roll loop (no tool progress before 90% ctx)");
                break;
            }
            midturn_rolls++;

            Buf cont;
            buf_init(&cont);
            buf_append_f(&cont,
                         "Auto-rolled mid-turn at %zu%% context to stay within %zu tokens. "
                         "Continue and finish the task concisely without repeating completed work.\n"
                         "Original request: %s\n",
                         pct, rt->cfg.max_ctx_tokens, eff_prompt);
            if (actx.recent_n > 0) {
                buf_append_str(&cont, "Recent completed tool actions before roll:\n");
                int start = (actx.recent_n < 8) ? 0 : actx.recent_head;
                for (int i = 0; i < actx.recent_n; i++) {
                    buf_append_f(&cont, "%s\n", actx.recent_tools[(start + i) % 8]);
                }
            }
            if (!goal_mode) {
                char smsg[UI_STEER_MSG_MAX];
                while (ui_steer_pop(&rt->steer, smsg, sizeof(smsg))) {
                    char ssum[180], sshort[120];
                    copy_single_line_utf8(sshort, sizeof(sshort), smsg, strlen(smsg));
                    snprintf(ssum, sizeof(ssum), "[T%u] user (steer): %s", rt->turns.next_id, sshort);
                    rt_push_turn(rt, TURN_USER, smsg, ssum, false, 0, NULL, NULL, NULL);
                    ui_queued_line(&rt->ui, smsg);
                    buf_append_f(&cont, "\n[USER STEER] %s\n", smsg);
                }
            }
            buf_clear(&cur_prompt);
            buf_append(&cur_prompt, cont.data, cont.len);
            buf_free(&cont);
            continue;
        }
        midturn_rolls = 0;

        /* Trim trailing newlines from buffered step text when commentary was already streamed live. */
        while (actx.pending_text.len > 0 &&
               (actx.pending_text.data[actx.pending_text.len - 1u] == '\n' ||
                actx.pending_text.data[actx.pending_text.len - 1u] == '\r')) {
            actx.pending_text.data[--actx.pending_text.len] = '\0';
        }
        while (actx.step_text.len > 0 &&
               (actx.step_text.data[actx.step_text.len - 1u] == '\n' ||
                actx.step_text.data[actx.step_text.len - 1u] == '\r')) {
            actx.step_text.data[--actx.step_text.len] = '\0';
        }
        const char *content = resp.data ? resp.data : "";
        const char *display_content = content;
        if (actx.printed_commentary) {
            if (actx.pending_text.data && !text_is_blank(actx.pending_text.data)) {
                display_content = actx.pending_text.data;
            } else if (actx.step_text.data && !text_is_blank(actx.step_text.data)) {
                display_content = actx.step_text.data;
            } else if (actx.streamed_commentary.len > 0 &&
                       strncmp(content, actx.streamed_commentary.data, actx.streamed_commentary.len) == 0) {
                const char *rem = content + actx.streamed_commentary.len;
                while (*rem == '\r' || *rem == '\n') rem++;
                display_content = text_is_blank(rem) ? "" : rem;
            } else {
                display_content = content;
            }
        }
        if (!text_is_blank(content)) {
            char asum[180], ashort[120];
            copy_single_line_utf8(ashort, sizeof(ashort), content, strlen(content));
            snprintf(asum, sizeof(asum), "[T%u] assistant: %s", rt->turns.next_id, ashort);
            rt_push_turn(rt, TURN_ASSISTANT, content, asum, false, 0, NULL, NULL, NULL);
            if (last_assistant_out) {
                buf_clear(last_assistant_out);
                buf_append_str(last_assistant_out, content);
            }
            if (!text_is_blank(display_content)) {
                ui_print_assistant(&rt->ui, display_content);
            }
        } else {
            ui_warn(&rt->ui, "agy returned empty response");
        }
        buf_free(&actx.step_text);
        buf_free(&actx.pending_text);
        buf_free(&actx.streamed_commentary);

        ui_turn_footer_ex(&rt->ui, res.dt_ms, res.in_tok, res.out_tok, res.think_tok, res.tool_count,
                          rt->last_stats.total_tokens, rt->cfg.max_ctx_tokens,
                          text_is_blank(content));
        if (opts->verbose) {
            fprintf(stderr, "[zaiq] agy conv=%s in=%llu out=%llu think=%llu cache=%llu ctx=%zu/%zu tools=%d dt=%llums\n",
                    rt->agy.conv_id[0] ? rt->agy.conv_id : "-",
                    (unsigned long long)res.in_tok,
                    (unsigned long long)res.out_tok,
                    (unsigned long long)res.think_tok,
                    (unsigned long long)res.cache_tok,
                    res.ctx_used, rt->cfg.max_ctx_tokens,
                    res.tool_count, (unsigned long long)res.dt_ms);
        }

        if (goal_mode) {
            /* Match [GOAL_DONE] / [GOAL_BLOCKED] only at the start of the final non-blank line. */
            const char *end = content + strlen(content);
            while (end > content && (end[-1] == '\n' || end[-1] == '\r' || end[-1] == ' ' || end[-1] == '\t')) {
                end--;
            }
            const char *lstart = end;
            while (lstart > content && lstart[-1] != '\n') lstart--;
            while (lstart < end && (*lstart == ' ' || *lstart == '\t')) lstart++;
            size_t llen = (size_t)(end - lstart);
            if (llen >= 11u && strncmp(lstart, "[GOAL_DONE]", 11u) == 0 &&
                (llen == 11u || lstart[11] == ' ' || lstart[11] == ':')) {
                const char *s = lstart + 11;
                while (s < end && (*s == ' ' || *s == ':')) s++;
                if (sig_text_out) {
                    buf_clear(sig_text_out);
                    buf_append(sig_text_out, s, (size_t)(end - s));
                }
                buf_free(&resp);
                outcome = PROMPT_GOAL_DONE;
                break;
            }
            if (llen >= 14u && strncmp(lstart, "[GOAL_BLOCKED]", 14u) == 0 &&
                (llen == 14u || lstart[14] == ' ' || lstart[14] == ':')) {
                const char *s = lstart + 14;
                while (s < end && (*s == ' ' || *s == ':')) s++;
                if (sig_text_out) {
                    buf_clear(sig_text_out);
                    buf_append(sig_text_out, s, (size_t)(end - s));
                }
                buf_free(&resp);
                outcome = PROMPT_GOAL_BLOCKED;
                break;
            }
        }
        buf_free(&resp);

        if (res.ctx_used > 0 && rt->cfg.max_ctx_tokens > 0 &&
            (res.ctx_used * 100u) / rt->cfg.max_ctx_tokens >= HARN_AUTO_ROLL_PCT) {
            size_t pct = (res.ctx_used * 100u) / rt->cfg.max_ctx_tokens;
            uint64_t rt0 = now_mono_ns();
            /* Save a deterministic superseding checkpoint pointer before rolling so mem.jsonl stays current. */
            if (res.tool_count > 0) {
                char ctitle[80], req_short[200];
                copy_single_line_utf8(req_short, sizeof(req_short), user_prompt, strlen(user_prompt));
                snprintf(ctitle, sizeof(ctitle), "Auto-roll checkpoint (%d tools, %zu%%)", res.tool_count, pct);
                Buf cbody;
                buf_init(&cbody);
                buf_append_f(&cbody, "Request: %s", req_short);
                if (actx.recent_n > 0) {
                    buf_append_str(&cbody, "\nTools:");
                    int rstart = (actx.recent_n < 8) ? 0 : actx.recent_head;
                    for (int i = 0; i < actx.recent_n; i++) {
                        buf_append_f(&cbody, "\n%s", actx.recent_tools[(rstart + i) % 8]);
                    }
                }
                (void)store_mem_put(&rt->store, MEM_KIND_FACT, "roll/checkpoint",
                                    ctitle, cbody.data ? cbody.data : "", rt->odd_buf, false);
                buf_free(&cbody);
            }
            size_t kept_n = 0;
            char rsum[160], imsg[200];
            snprintf(rsum, sizeof(rsum), "[AUTO-ROLL] agy context hit %zu%% — rolled to <=5K wm", pct);
            rt_roll_keep_recent(rt, rt->goal_iters, rsum, 3u, &kept_n, true);
            uint64_t rus = (now_mono_ns() - rt0) / 1000ULL;
            snprintf(imsg, sizeof(imsg),
                     "auto-rolled agy context (%zu%% → <=5K wm + %zu recent turn%s · %lluµs)",
                     pct, kept_n, kept_n == 1u ? "" : "s", (unsigned long long)rus);
            ui_info(&rt->ui, imsg);
        }

        if (!goal_mode) {
            char smsg[UI_STEER_MSG_MAX];
            buf_clear(&cur_prompt);
            size_t st_n = 0;
            while (ui_steer_pop(&rt->steer, smsg, sizeof(smsg))) {
                char ssum[180], sshort[120];
                copy_single_line_utf8(sshort, sizeof(sshort), smsg, strlen(smsg));
                snprintf(ssum, sizeof(ssum), "[T%u] user (steer): %s", rt->turns.next_id, sshort);
                rt_push_turn(rt, TURN_USER, smsg, ssum, false, 0, NULL, NULL, NULL);
                ui_queued_line(&rt->ui, smsg);
                if (cur_prompt.len > 0) buf_append_ch(&cur_prompt, '\n');
                buf_append_str(&cur_prompt, smsg);
                st_n++;
            }
            if (st_n > 0) continue;
        }
        break;
    }

    buf_free(&cur_prompt);
    buf_free(&stored_prompt);
    session_append_meta(&rt->sess, rt->objective, rt->odd_buf, rt->calib.bytes_per_tok,
                        rt->total_in_tok, rt->total_out_tok, rt->goal_iters);
    return outcome;
}

static PromptOutcome run_agent_prompt_ex(RuntimeState *rt, const CliOpts *opts,
                                         const char *user_prompt, const HarnImageList *imgs,
                                         bool goal_mode,
                                         Buf *sig_text_out, Buf *last_assistant_out) {
    if (rt->provider == PROVIDER_AGY) {
        return run_agy_prompt(rt, opts, user_prompt, imgs, goal_mode, sig_text_out, last_assistant_out);
    }
    if (g_cancel) return PROMPT_CANCELLED;
    if (opts->max_tokens > 0 && (rt->total_in_tok + rt->total_out_tok) >= opts->max_tokens) {
        return PROMPT_BUDGET;
    }

    Buf stored_prompt;
    buf_init(&stored_prompt);
    buf_append_str(&stored_prompt, user_prompt);
    if (imgs && imgs->count > 0) {
        image_append_metadata_text(imgs, false, &stored_prompt);
    }
    const char *eff_prompt = stored_prompt.data ? stored_prompt.data : user_prompt;

    char usum[180], ushort[120];
    copy_single_line_utf8(ushort, sizeof(ushort), eff_prompt, strlen(eff_prompt));
    snprintf(usum, sizeof(usum), "[T%u] user: %s", rt->turns.next_id, ushort);
    rt_push_turn(rt, TURN_USER, eff_prompt, usum, false, 0, NULL, NULL, NULL);

    const char *api_key = (opts->key_env && opts->key_env[0]) ? getenv(opts->key_env) : NULL;
    Buf sys_buf;
    buf_init(&sys_buf);
    buf_append_str(&sys_buf, DEFAULT_SYSTEM);
    ext_append_system_block(&rt->ext, &rt->calib, false, &sys_buf);
    mcp_append_system_block(&rt->mcp, false, &sys_buf);
    const char *sys_text = sys_buf.data ? sys_buf.data : DEFAULT_SYSTEM;

    Buf tools_json;
    buf_init(&tools_json);
    tools_schema_json_ext(&tools_json, goal_mode,
                          !opts->read_only && subagent_current_depth() < SUBAGENT_MAX_DEPTH,
                          rt->ext.skill_len > 0,
                          mcp_active_server_count(&rt->mcp, false) > 0,
                          opts->read_only);

    uint64_t last_tc_hash = 0;
    int tc_repeat = 0;
    int length_retries = 0;
    uint64_t turn_t0 = now_mono_ns();
    uint64_t turn_in_tok = 0, turn_out_tok = 0, last_llm_ms = 0;
    int turn_tool_count = 0;
    bool warned_drop = false, warned_ctx85 = false;
    char last_tool[96];
    last_tool[0] = '\0';
    PromptOutcome outcome = PROMPT_OK;

    for (int step = 0; opts->max_steps <= 0 || step < opts->max_steps; step++) {
        if (g_cancel) { outcome = PROMPT_CANCELLED; break; }
        if (opts->max_tokens > 0 && (rt->total_in_tok + rt->total_out_tok) >= opts->max_tokens) {
            outcome = PROMPT_BUDGET;
            break;
        }

        Buf msgs_json, req_body;
        buf_init(&msgs_json);
        buf_init(&req_body);
        size_t prompt_bytes = 0;
        size_t tools_tok = calib_est_tokens(&rt->calib, tools_json.len);
        bool mm_step = (step == 0 && imgs && imgs->count > 0);
        size_t img_est_tok = mm_step ? (imgs->count * HARN_IMG_EST_TOKENS) : 0u;
        size_t saved_turns_len = rt->turns.len;
        if (mm_step && rt->turns.len > 0) rt->turns.len--;
        CompactStats st;
        bool asm_ok = compact_assemble_messages_ex(&rt->store, &rt->cfg, &rt->calib, &rt->turns,
                                                   rt->objective, sys_text, tools_tok + img_est_tok,
                                                   &msgs_json, &prompt_bytes, &st);
        rt->turns.len = saved_turns_len;
        if (!asm_ok) {
            ui_err(&rt->ui, "context cannot fit inside max_ctx");
            buf_free(&msgs_json);
            buf_free(&req_body);
            outcome = PROMPT_ERR;
            break;
        }
        /* Deterministic auto-roll at >=90% real budget (keeps <=5K wm + intact recent bridge). */
        if (st.max_ctx_tokens > 0 &&
            (st.total_tokens * 100u) / st.max_ctx_tokens >= HARN_AUTO_ROLL_PCT &&
            rt->turns.len > 6u) {
            size_t before_pct = (st.total_tokens * 100u) / st.max_ctx_tokens;
            uint64_t rt0 = now_mono_ns();
            size_t kept_n = 0;
            char rsum[160];
            snprintf(rsum, sizeof(rsum),
                     "[AUTO-ROLL] context hit %zu%% — rolled to <=5K wm + recent bridge", before_pct);
            if (rt_roll_keep_recent(rt, rt->goal_iters, rsum, 6u, &kept_n, false)) {
                buf_clear(&msgs_json);
                prompt_bytes = 0;
                saved_turns_len = rt->turns.len;
                if (mm_step && rt->turns.len > 0) rt->turns.len--;
                asm_ok = compact_assemble_messages_ex(&rt->store, &rt->cfg, &rt->calib, &rt->turns,
                                                      rt->objective, sys_text, tools_tok + img_est_tok,
                                                      &msgs_json, &prompt_bytes, &st);
                rt->turns.len = saved_turns_len;
                if (!asm_ok) {
                    ui_err(&rt->ui, "context cannot fit inside max_ctx after auto-roll");
                    buf_free(&msgs_json);
                    buf_free(&req_body);
                    outcome = PROMPT_ERR;
                    break;
                }
                uint64_t rus = (now_mono_ns() - rt0) / 1000ULL;
                size_t after_pct = st.max_ctx_tokens > 0 ? (st.total_tokens * 100u) / st.max_ctx_tokens : 0u;
                char imsg[200];
                snprintf(imsg, sizeof(imsg),
                         "auto-rolled context (%zu%% → %zu%% · <=5K wm + %zu recent turn%s · %lluµs)",
                         before_pct, after_pct, kept_n, kept_n == 1u ? "" : "s",
                         (unsigned long long)rus);
                ui_info(&rt->ui, imsg);
                warned_drop = false;
                warned_ctx85 = false;
            }
        }
        if (mm_step) {
            Buf mm_parts;
            buf_init(&mm_parts);
            char img_err[256];
            img_err[0] = '\0';
            if (!image_build_openrouter_parts(imgs, eff_prompt, &mm_parts, img_err, sizeof(img_err)) ||
                msgs_json.len == 0 || msgs_json.data[msgs_json.len - 1u] != ']') {
                ui_err(&rt->ui, img_err[0] ? img_err : "failed building multimodal payload");
                buf_free(&mm_parts);
                buf_free(&msgs_json);
                buf_free(&req_body);
                outcome = PROMPT_ERR;
                break;
            }
            msgs_json.data[--msgs_json.len] = '\0';
            buf_append_str(&msgs_json, ",{\"role\":\"user\",\"content\":");
            buf_append(&msgs_json, mm_parts.data, mm_parts.len);
            buf_append_str(&msgs_json, "}]");
            buf_free(&mm_parts);
        }
        rt->last_stats = st;

        if (!warned_drop && st.dropped_turns > 0) {
            char wmsg[160];
            snprintf(wmsg, sizeof(wmsg),
                     "context pruning active: dropped %zu oldest turn(s) — older facts stay in mem/blobs",
                     st.dropped_turns);
            ui_warn(&rt->ui, wmsg);
            warned_drop = true;
        }
        if (!warned_ctx85 && st.max_ctx_tokens > 0 &&
            (st.total_tokens * 100u) / st.max_ctx_tokens >= 85u) {
            char cu[16], cm[16], wmsg[160];
            ui_fmt_tok(st.total_tokens, cu, sizeof(cu));
            ui_fmt_tok(st.max_ctx_tokens, cm, sizeof(cm));
            snprintf(wmsg, sizeof(wmsg),
                     "context at %zu%% (%s/%s) — consider /compact or /pin key constraints",
                     (st.total_tokens * 100u) / st.max_ctx_tokens, cu, cm);
            ui_warn(&rt->ui, wmsg);
            warned_ctx85 = true;
        }

        if (opts->verbose) {
            if (opts->max_steps > 0) {
                fprintf(stderr,
                        "[zaiq] step=%d/%d ctx=%zu/%zu (sys=%zu wm=%zu cat=%zu tools=%zu turns=%zu res=%zu) "
                        "kept=%zu dropped=%zu mem=%u blobs=%u tok=%llu bpt=%.2f\n",
                        step + 1, opts->max_steps, st.total_tokens, st.max_ctx_tokens,
                        st.sys_tokens, st.workmem_tokens, st.catalog_tokens, tools_tok,
                        st.turns_tokens, st.reserve_tokens,
                        st.kept_turns, st.dropped_turns, st.mem_count, st.blob_count,
                        (unsigned long long)(rt->total_in_tok + rt->total_out_tok),
                        rt->calib.bytes_per_tok);
            } else {
                fprintf(stderr,
                        "[zaiq] step=%d ctx=%zu/%zu (sys=%zu wm=%zu cat=%zu tools=%zu turns=%zu res=%zu) "
                        "kept=%zu dropped=%zu mem=%u blobs=%u tok=%llu bpt=%.2f\n",
                        step + 1, st.total_tokens, st.max_ctx_tokens,
                        st.sys_tokens, st.workmem_tokens, st.catalog_tokens, tools_tok,
                        st.turns_tokens, st.reserve_tokens,
                        st.kept_turns, st.dropped_turns, st.mem_count, st.blob_count,
                        (unsigned long long)(rt->total_in_tok + rt->total_out_tok),
                        rt->calib.bytes_per_tok);
            }
        }

        buf_append_str(&req_body, "{\"model\":");
        buf_append_json_str(&req_body, rt->model_buf, strlen(rt->model_buf));
        buf_append_str(&req_body, ",\"messages\":");
        buf_append(&req_body, msgs_json.data, msgs_json.len);
        buf_append_str(&req_body, ",\"tools\":");
        buf_append(&req_body, tools_json.data, tools_json.len);
        buf_append_f(&req_body, ",\"tool_choice\":\"auto\",\"max_tokens\":%zu",
                     rt->cfg.reserve_out_tokens);
        if (rt->thinking) buf_append_str(&req_body, ",\"include_reasoning\":true");
        buf_append_ch(&req_body, '}');
        buf_free(&msgs_json);

        HttpResp resp;
        http_resp_init(&resp);
        UiSteer *live_steer = (rt->ui.tty_in && rt->ui.tty_err) ? &rt->steer : NULL;
        UiLiveStats live = {
            .ctx_used      = st.total_tokens,
            .max_ctx       = st.max_ctx_tokens,
            .wm_used       = st.workmem_tokens,
            .max_wm        = rt->cfg.max_workmem_tokens,
            .dropped_turns = st.dropped_turns,
            .step          = step + 1,
            .max_steps     = opts->max_steps,
            .tools         = turn_tool_count,
            .mem_count     = store_mem_count(&rt->store),
            .blob_count    = store_blob_count(&rt->store),
            .tok_tot       = rt->total_in_tok + rt->total_out_tok,
            .last_llm_ms   = last_llm_ms,
            .has_stats     = true,
        };
        UiSpinner llm_sp;
        ui_spinner_start(&llm_sp, &rt->ui, live_steer, false, NULL, "thinking…",
                         step + 1, opts->max_steps, &live);
        uint64_t t0 = now_mono_ns();
        bool hok = http_post_json_retry(opts->url, api_key, req_body.data, req_body.len,
                                        opts->timeout_sec, opts->max_retries, &g_cancel, &resp);
        uint64_t dt_ms = (now_mono_ns() - t0) / 1000000ULL;
        last_llm_ms = dt_ms;
        ui_spinner_stop(&llm_sp);
        buf_free(&req_body);

        if (g_cancel) {
            http_resp_free(&resp);
            outcome = PROMPT_CANCELLED;
            break;
        }
        if (!hok) {
            char emsg[320];
            snprintf(emsg, sizeof(emsg), "http failed: %.280s", resp.err);
            ui_err(&rt->ui, emsg);
            http_resp_free(&resp);
            outcome = PROMPT_ERR;
            break;
        }
        if (resp.status < 200 || resp.status >= 300) {
            char emsg[640];
            snprintf(emsg, sizeof(emsg), "http %d: %.500s",
                     resp.status, resp.body.data ? resp.body.data : "");
            ui_err(&rt->ui, emsg);
            http_resp_free(&resp);
            outcome = PROMPT_ERR;
            break;
        }

        Arena a;
        arena_init(&a, 32768u);
        const char *jerr = NULL;
        const JsonVal *root = json_parse(resp.body.data ? resp.body.data : "", resp.body.len, &a, &jerr);
        if (!root) {
            char emsg[256];
            snprintf(emsg, sizeof(emsg), "bad JSON response (%s)", jerr ? jerr : "unknown");
            ui_err(&rt->ui, emsg);
            arena_free(&a);
            http_resp_free(&resp);
            outcome = PROMPT_ERR;
            break;
        }

        const JsonVal *usage = json_get(root, "usage");
        int64_t ptok = json_get_i64(usage, "prompt_tokens", 0);
        int64_t ctok = json_get_i64(usage, "completion_tokens", 0);
        if (ptok > 0) {
            rt->total_in_tok += (uint64_t)ptok;
            turn_in_tok += (uint64_t)ptok;
            if (!mm_step) {
                calib_update(&rt->calib, prompt_bytes + tools_json.len, (size_t)ptok);
            }
        }
        if (ctok > 0) {
            rt->total_out_tok += (uint64_t)ctok;
            turn_out_tok += (uint64_t)ctok;
        }

        const JsonVal *c0 = json_arr_get(json_get(root, "choices"), 0);
        const JsonVal *msg = json_get(c0, "message");
        if (!msg) {
            ui_err(&rt->ui, "response missing choices[0].message");
            arena_free(&a);
            http_resp_free(&resp);
            outcome = PROMPT_ERR;
            break;
        }

        const char *content = json_get_str(msg, "content", "");
        const char *reasoning = json_get_str(msg, "reasoning", NULL);
        if (!reasoning || text_is_blank(reasoning)) {
            reasoning = json_get_str(msg, "reasoning_content", NULL);
        }
        const char *finish_reason = json_get_str(c0, "finish_reason", "");
        const JsonVal *err_obj = json_get(c0, "error");
        if (!err_obj) err_obj = json_get(root, "error");
        const char *err_msg = err_obj ? json_get_str(err_obj, "message", NULL) : NULL;

        const JsonVal *tc_arr = json_get(msg, "tool_calls");
        size_t n_tc = json_arr_len(tc_arr);

        if (opts->verbose) {
            fprintf(stderr, "[zaiq] llm=%llums in=%lld out=%lld finish=%s tool_calls=%zu\n",
                    (unsigned long long)dt_ms, (long long)ptok, (long long)ctok,
                    finish_reason[0] ? finish_reason : "-", n_tc);
        }

        /* Show reasoning block if returned by the provider (never stored in <=5K workmem). */
        if (reasoning && !text_is_blank(reasoning)) {
            ui_thinking_block(&rt->ui, reasoning, rt->thinking);
        }

        if (n_tc == 0) {
            bool blank = text_is_blank(content);
            bool truncated = (strcmp(finish_reason, "length") == 0);
            bool bad_finish = (strcmp(finish_reason, "error") == 0 ||
                               strcmp(finish_reason, "content_filter") == 0 ||
                               err_obj != NULL);

            if (!blank) {
                char asum[180], ashort[120];
                copy_single_line_utf8(ashort, sizeof(ashort), content, strlen(content));
                snprintf(asum, sizeof(asum), "[T%u] assistant: %s", rt->turns.next_id, ashort);
                rt_push_turn(rt, TURN_ASSISTANT, content, asum, false, 0, NULL, NULL, NULL);
                if (last_assistant_out) {
                    buf_clear(last_assistant_out);
                    buf_append_str(last_assistant_out, content);
                }
                ui_print_assistant(&rt->ui, content);
            }

            if (bad_finish) {
                char emsg[320];
                snprintf(emsg, sizeof(emsg), "stopped (finish_reason=%s)%s%.200s",
                         finish_reason[0] ? finish_reason : "error",
                         err_msg ? ": " : "",
                         err_msg ? err_msg : "");
                ui_err(&rt->ui, emsg);
                outcome = PROMPT_ERR;
            } else if (truncated && blank && length_retries < 2 &&
                       (opts->max_steps <= 0 || step + 1 < opts->max_steps)) {
                if (drain_steer(rt) == 0) {
                    length_retries++;
                    char wmsg[220];
                    snprintf(wmsg, sizeof(wmsg),
                             "thinking hit max_tokens (%zu) — nudging concise next step (%d/2)",
                             rt->cfg.reserve_out_tokens, length_retries);
                    ui_warn(&rt->ui, wmsg);
                    const char *nudge = "[ZAIQ] Previous turn hit max_tokens during reasoning before emitting a reply or tool call. Keep thinking brief and emit the next tool call or answer directly.";
                    rt_push_turn(rt, TURN_USER, nudge, "[ZAIQ] length auto-nudge", false, 0, NULL, NULL, NULL);
                } else {
                    length_retries = 0;
                }
                arena_free(&a);
                http_resp_free(&resp);
                continue;
            } else if (truncated) {
                char wmsg[220];
                snprintf(wmsg, sizeof(wmsg),
                         "output hit max_tokens (%zu) — type /continue to resume",
                         rt->cfg.reserve_out_tokens);
                ui_warn(&rt->ui, wmsg);
            } else if (blank) {
                ui_warn(&rt->ui, "model returned empty response (no text, no tool calls) — type /continue to nudge");
            }

            ui_turn_footer(&rt->ui, (now_mono_ns() - turn_t0) / 1000000ULL,
                           turn_in_tok, turn_out_tok, turn_tool_count,
                           rt->last_stats.total_tokens, rt->cfg.max_ctx_tokens,
                           bad_finish || truncated || blank);
            arena_free(&a);
            http_resp_free(&resp);
            if (!goal_mode) {
                size_t st_n = drain_steer(rt);
                if (st_n > 0 && !bad_finish) {
                    if (opts->max_steps <= 0 || step + 1 < opts->max_steps) {
                        turn_t0 = now_mono_ns();
                        turn_in_tok = 0;
                        turn_out_tok = 0;
                        turn_tool_count = 0;
                        continue;
                    }
                    ui_step_limit_card(&rt->ui, opts->max_steps,
                                       (now_mono_ns() - turn_t0) / 1000000ULL,
                                       turn_in_tok, turn_out_tok, turn_tool_count,
                                       store_blob_count(&rt->store), last_tool);
                }
            }
            break;
        }

        /* Reset length retry counter once the model makes real tool progress. */
        length_retries = 0;

        ui_step_line(&rt->ui, step + 1, opts->max_steps, dt_ms, ptok, ctok, n_tc,
                     st.total_tokens, st.max_ctx_tokens, st.dropped_turns);

        /* Show mid-task model commentary right above the tool calls it issued. */
        if (!text_is_blank(content)) {
            ui_commentary(&rt->ui, content);
        }

        Buf tc_json;
        buf_init(&tc_json);
        serialize_tool_calls(tc_arr, &tc_json);
        char asum[180];
        snprintf(asum, sizeof(asum), "[T%u] assistant called %zu tool(s)", rt->turns.next_id, n_tc);
        rt_push_turn(rt, TURN_ASSISTANT, content, asum, false, 0, NULL, NULL, tc_json.data);
        buf_free(&tc_json);

        GoalSignal gsig = GOAL_SIG_NONE;
        bool stalled = false;
        for (size_t i = 0; i < n_tc; i++) {
            const JsonVal *tc = json_arr_get(tc_arr, i);
            const char *call_id = json_get_str(tc, "id", "call_0");
            const JsonVal *fn = json_get(tc, "function");
            const char *tname = json_get_str(fn, "name", "");
            size_t alen = 0;
            const char *args = json_get_str_len(fn, "arguments", &alen);

            uint64_t tc_h = fnv1a64(tname, strlen(tname)) ^
                            (fnv1a64(args ? args : "", alen) * 0x9E3779B97F4A7C15ULL);
            if (tc_h == last_tc_hash) tc_repeat++;
            else { last_tc_hash = tc_h; tc_repeat = 1; }

            char preview[80];
            ui_tool_arg_preview(&rt->ui, tname, args, alen, preview, sizeof(preview));

            Buf tout, sbuf;
            buf_init(&tout);
            buf_init(&sbuf);
            uint64_t bid = 0;
            bool is_err = false;
            GoalSignal step_sig = GOAL_SIG_NONE;
            live.tools      = turn_tool_count;
            live.mem_count  = store_mem_count(&rt->store);
            live.blob_count = store_blob_count(&rt->store);
            live.tok_tot    = rt->total_in_tok + rt->total_out_tok;
            live.last_llm_ms = last_llm_ms;
            UiSpinner tool_sp;
            ui_spinner_start(&tool_sp, &rt->ui, live_steer, true, tname, preview, 0, 0, &live);
            uint64_t tt0 = now_mono_ns();
            if (opts->read_only && tools_is_mutating(tname)) {
                ui_spinner_stop(&tool_sp);
                buf_append_f(&tout, "error: tool '%s' is blocked in read-only (--ro) mode", tname);
                is_err = true;
            } else if (strcmp(tname, "spawn_subagents") == 0) {
                ui_spinner_stop(&tool_sp);
                exec_spawn_subagents_tool(rt, opts, args, alen, &tout, &bid, &is_err);
            } else if (strcmp(tname, "skill_find") == 0 || strcmp(tname, "skill_read") == 0) {
                Arena ea;
                arena_init(&ea, 2048u);
                const JsonVal *av = json_parse(args ? args : "{}", alen, &ea, NULL);
                if (strcmp(tname, "skill_find") == 0) {
                    const char *q = av ? json_get_str(av, "query", "") : "";
                    int lim = av ? (int)json_get_i64(av, "limit", 15) : 15;
                    ext_tool_find(&rt->ext, q, lim, &tout);
                } else {
                    const char *sname = av ? json_get_str(av, "name", "") : "";
                    ext_tool_read(&rt->ext, sname, &rt->store, &rt->cfg, &tout, &bid, &is_err);
                }
                arena_free(&ea);
                ui_spinner_stop(&tool_sp);
            } else if (strcmp(tname, "mcp_list") == 0) {
                Arena ea;
                arena_init(&ea, 2048u);
                const JsonVal *av = json_parse(args ? args : "{}", alen, &ea, NULL);
                const char *sv = av ? json_get_str(av, "server", "") : "";
                const char *q  = av ? json_get_str(av, "query", "") : "";
                mcp_tool_list(&rt->mcp, sv[0] ? sv : NULL, q[0] ? q : NULL, false, &g_cancel, &tout, &is_err);
                arena_free(&ea);
                ui_spinner_stop(&tool_sp);
            } else if (strcmp(tname, "mcp_call") == 0) {
                mcp_tool_call_json(&rt->mcp, args, alen, opts->read_only, false,
                                   &rt->store, &rt->cfg, &g_cancel, &tout, &bid, &is_err);
                ui_spinner_stop(&tool_sp);
            } else {
                tools_execute_ex(&rt->store, &rt->cfg, tname, args, alen, &tout, &bid, &is_err,
                                 &step_sig, &sbuf, &g_cancel);
                ui_spinner_stop(&tool_sp);
            }
            uint64_t tus = (now_mono_ns() - tt0) / 1000ULL;

            ui_tool_line(&rt->ui, tname, preview, is_err, tus, bid);
            ui_tool_detail(&rt->ui, tname, tout.data ? tout.data : "", is_err);
            snprintf(last_tool, sizeof(last_tool), "%s%s%s", tname, preview[0] ? " " : "", preview);
            turn_tool_count++;

            char tsum[200];
            if (bid > 0) {
                snprintf(tsum, sizeof(tsum), "[T%u] %s %s -> B%llu (%lluus)",
                         rt->turns.next_id, tname, is_err ? "err" : "ok",
                         (unsigned long long)bid, (unsigned long long)tus);
            } else {
                snprintf(tsum, sizeof(tsum), "[T%u] %s %s (%zuB, %lluus)",
                         rt->turns.next_id, tname, is_err ? "err" : "ok",
                         tout.len, (unsigned long long)tus);
            }
            if (opts->verbose) fprintf(stderr, "[zaiq] tool %s\n", tsum);

            rt_push_turn(rt, TURN_TOOL, tout.data ? tout.data : "", tsum,
                         false, bid, call_id, tname, NULL);

            if (goal_mode && step_sig != GOAL_SIG_NONE && gsig == GOAL_SIG_NONE) {
                gsig = step_sig;
                if (sig_text_out) {
                    buf_clear(sig_text_out);
                    buf_append(sig_text_out, sbuf.data ? sbuf.data : "", sbuf.len);
                }
            }
            buf_free(&tout);
            buf_free(&sbuf);
        }

        arena_free(&a);
        http_resp_free(&resp);

        /* Defer goal_done if the user queued a steer redirect; on final step let run_goal_loop carry it across roll. */
        size_t waiting_steer = ui_steer_count(&rt->steer);
        if (goal_mode && waiting_steer > 0 && gsig == GOAL_SIG_DONE) gsig = GOAL_SIG_NONE;
        if ((opts->max_steps <= 0 || step + 1 < opts->max_steps) &&
            (!goal_mode || gsig == GOAL_SIG_NONE)) {
            (void)drain_steer(rt);
        }

        if (gsig == GOAL_SIG_DONE)    { outcome = PROMPT_GOAL_DONE; break; }
        if (gsig == GOAL_SIG_BLOCKED) { outcome = PROMPT_GOAL_BLOCKED; break; }

        if (goal_mode) {
            if (tc_repeat >= 5) {
                if (sig_text_out) {
                    buf_clear(sig_text_out);
                    buf_append_str(sig_text_out, "stalled: repeated identical tool call 5 times");
                }
                stalled = true;
            } else if (tc_repeat == 3) {
                ui_warn(&rt->ui, "stall guard: repeated identical tool call 3x — nudging strategy change");
                const char *nudge = "[ZAIQ GUARD] Repeated identical tool call 3x. Change strategy or call goal_blocked with the exact blocker.";
                rt_push_turn(rt, TURN_USER, nudge, "[ZAIQ GUARD] stall nudge 3x", false, 0, NULL, NULL, NULL);
            } else if (tc_repeat == 2) {
                ui_warn(&rt->ui, "stall guard: repeated identical tool call 2/3");
            }
        }
        if (stalled) { outcome = PROMPT_GOAL_BLOCKED; break; }

        if (opts->max_steps > 0 && step + 1 == opts->max_steps) {
            ui_step_limit_card(&rt->ui, opts->max_steps,
                               (now_mono_ns() - turn_t0) / 1000000ULL,
                               turn_in_tok, turn_out_tok, turn_tool_count,
                               store_blob_count(&rt->store), last_tool);
        }
    }

    session_append_meta(&rt->sess, rt->objective, rt->odd_buf, rt->calib.bytes_per_tok,
                        rt->total_in_tok, rt->total_out_tok, rt->goal_iters);
    buf_free(&stored_prompt);
    buf_free(&tools_json);
    buf_free(&sys_buf);
    return outcome;
}

static PromptOutcome run_agent_prompt(RuntimeState *rt, const CliOpts *opts,
                                      const char *user_prompt, bool goal_mode,
                                      Buf *sig_text_out, Buf *last_assistant_out) {
    return run_agent_prompt_ex(rt, opts, user_prompt, NULL, goal_mode, sig_text_out, last_assistant_out);
}

static bool run_verify_cmd(RuntimeState *rt, const char *cmd, Buf *out, uint64_t *bid_out) {
    Buf args;
    buf_init(&args);
    buf_append_str(&args, "{\"command\":");
    buf_append_json_str(&args, cmd, strlen(cmd));
    buf_append_str(&args, ",\"timeout_sec\":120}");
    bool is_err = false;
    tools_execute_ex(&rt->store, &rt->cfg, "shell_exec", args.data, args.len, out, bid_out, &is_err, NULL, NULL, &g_cancel);
    buf_free(&args);
    return !is_err;
}

static int run_goal_loop(RuntimeState *rt, const CliOpts *opts, const char *objective) {
    g_cancel = 0;
    if (objective && objective[0]) {
        copy_single_line_utf8(rt->objective, sizeof(rt->objective), objective, strlen(objective));
    }
    if (!rt->objective[0]) {
        fprintf(stderr, "error: goal requires an objective\n");
        return 2;
    }

    fprintf(stderr, "[zaiq goal] start max_iters=%d max_tokens=%llu verify=%s odd=%s\n",
            opts->max_iters, (unsigned long long)opts->max_tokens,
            opts->verify_cmd ? opts->verify_cmd : "-",
            rt->odd_buf[0] ? rt->odd_buf : "-");

    Buf feedback;
    buf_init(&feedback);
    int rc = 0;
    uint32_t done_iters = 0;

    for (;;) {
        if (g_cancel) {
            fprintf(stderr, "\n[zaiq goal] paused by Ctrl+C (saved to %s)\n", rt->sess.path);
            if (rt->odd_buf[0]) tools_append_odd_log(rt->odd_buf, "zaiq goal paused by Ctrl+C (resumable via --resume)");
            rc = 130;
            break;
        }
        if (opts->max_iters > 0 && (int)done_iters >= opts->max_iters) {
            fprintf(stderr, "[zaiq goal] stopped: reached max_iters=%d\n", opts->max_iters);
            rc = 3;
            break;
        }
        if (opts->max_tokens > 0 && (rt->total_in_tok + rt->total_out_tok) >= opts->max_tokens) {
            fprintf(stderr, "[zaiq goal] stopped: reached max_tokens=%llu\n", (unsigned long long)opts->max_tokens);
            rc = 4;
            break;
        }

        rt->goal_iters++;
        done_iters++;
        fprintf(stderr, "[zaiq goal] --- iter %u (tok=%llu) ---\n",
                rt->goal_iters, (unsigned long long)(rt->total_in_tok + rt->total_out_tok));

        Buf prompt, sig_text, last_msg;
        buf_init(&prompt);
        buf_init(&sig_text);
        buf_init(&last_msg);
        buf_append_f(&prompt,
                     "[GOAL ITER %u] Objective: %s\n"
                     "Work strictly toward completion using pointer memories (mem_find/mem_get/mem_put) "
                     "and repo ODD docs. Call goal_done(summary) once verified, or goal_blocked(reason) if stuck.",
                     rt->goal_iters, rt->objective);
        if (feedback.len > 0) {
            buf_append_f(&prompt, "\n\nPrevious feedback:\n%s", feedback.data);
            buf_clear(&feedback);
        }

        PromptOutcome out = run_agent_prompt(rt, opts, prompt.data, true, &sig_text, &last_msg);
        buf_free(&prompt);

        if (out == PROMPT_GOAL_DONE) {
            if (opts->verify_cmd && opts->verify_cmd[0]) {
                Buf vout;
                buf_init(&vout);
                uint64_t vbid = 0;
                fprintf(stderr, "[zaiq goal] running --verify-cmd: %s\n", opts->verify_cmd);
                bool vpass = run_verify_cmd(rt, opts->verify_cmd, &vout, &vbid);
                if (g_cancel) {
                    fprintf(stderr, "\n[zaiq goal] cancelled during --verify-cmd (resumable via --resume)\n");
                    if (rt->odd_buf[0]) tools_append_odd_log(rt->odd_buf, "zaiq goal cancelled during --verify-cmd");
                    buf_free(&vout);
                    buf_free(&sig_text);
                    buf_free(&last_msg);
                    rc = 130;
                    break;
                }
                if (!vpass) {
                    fprintf(stderr, "[zaiq goal] verify FAILED (blob=%llu); continuing loop\n",
                            (unsigned long long)vbid);
                    buf_append_f(&feedback, "goal_done REJECTED — verify-cmd '%s' failed:\n%s",
                                 opts->verify_cmd, vout.data ? vout.data : "");
                    char rsum[240];
                    snprintf(rsum, sizeof(rsum), "[ITER %u] verify failed (B%llu)",
                             rt->goal_iters, (unsigned long long)vbid);
                    rt_roll(rt, rt->goal_iters, rsum);
                    buf_free(&vout);
                    buf_free(&sig_text);
                    buf_free(&last_msg);
                    continue;
                }
                buf_free(&vout);
            }
            const char *sum = sig_text.data && sig_text.data[0] ? sig_text.data : "completed";
            printf("[GOAL DONE] %s\n", sum);
            if (rt->odd_buf[0]) {
                Buf loge;
                buf_init(&loge);
                buf_append_f(&loge, "zaiq goal DONE (iter %u): %s", rt->goal_iters, sum);
                tools_append_odd_log(rt->odd_buf, loge.data);
                buf_free(&loge);
            }
            char rsum[240];
            copy_single_line_utf8(rsum, sizeof(rsum), sum, strlen(sum));
            rt_roll(rt, rt->goal_iters, rsum);
            buf_free(&sig_text);
            buf_free(&last_msg);
            rc = 0;
            break;
        }

        if (out == PROMPT_GOAL_BLOCKED) {
            const char *rsn = sig_text.data && sig_text.data[0] ? sig_text.data : "blocked";
            fprintf(stderr, "[GOAL BLOCKED] %s\n", rsn);
            if (rt->odd_buf[0]) {
                Buf loge;
                buf_init(&loge);
                buf_append_f(&loge, "zaiq goal BLOCKED (iter %u): %s", rt->goal_iters, rsn);
                tools_append_odd_log(rt->odd_buf, loge.data);
                buf_free(&loge);
            }
            char rsum[240];
            copy_single_line_utf8(rsum, sizeof(rsum), rsn, strlen(rsn));
            rt_roll(rt, rt->goal_iters, rsum);
            buf_free(&sig_text);
            buf_free(&last_msg);
            rc = 2;
            break;
        }

        if (out == PROMPT_CANCELLED) {
            fprintf(stderr, "\n[zaiq goal] cancelled (resumable via --resume)\n");
            buf_free(&sig_text);
            buf_free(&last_msg);
            rc = 130;
            break;
        }

        if (out == PROMPT_BUDGET) {
            fprintf(stderr, "[zaiq goal] stopped: token budget reached (%llu/%llu)\n",
                    (unsigned long long)(rt->total_in_tok + rt->total_out_tok),
                    (unsigned long long)opts->max_tokens);
            buf_free(&sig_text);
            buf_free(&last_msg);
            rc = 4;
            break;
        }

        if (out == PROMPT_ERR) {
            fprintf(stderr, "[zaiq goal] stopped on error (resumable via --resume)\n");
            buf_free(&sig_text);
            buf_free(&last_msg);
            rc = 1;
            break;
        }

        /* Clean <=5K roll between iterations so iter 500 stays as sharp as iter 1. */
        char snippet[160], rsum[240];
        if (last_msg.data && last_msg.data[0]) {
            copy_single_line_utf8(snippet, sizeof(snippet), last_msg.data, last_msg.len);
        } else {
            strcpy(snippet, "step window exhausted");
        }
        snprintf(rsum, sizeof(rsum), "[ITER %u] %s", rt->goal_iters, snippet);
        rt_roll(rt, rt->goal_iters, rsum);
        /* Carry any queued steer messages into the next iteration's feedback AFTER rolling. */
        (void)drain_steer_to_feedback(rt, &feedback);
        buf_free(&sig_text);
        buf_free(&last_msg);
    }

    buf_free(&feedback);
    return rc;
}

static bool parse_common_opt(int argc, char **argv, int *i, CliOpts *opts) {
    const char *a = argv[*i];
    if ((strcmp(a, "-p") == 0 || strcmp(a, "--prompt") == 0) && *i + 1 < argc) {
        opts->prompt = argv[++(*i)]; return true;
    }
    if (strcmp(a, "--provider") == 0 && *i + 1 < argc) {
        const char *pv = argv[++(*i)];
        if (!parse_provider(pv, &opts->provider)) {
            fprintf(stderr, "error: invalid --provider '%s' (use agy or openrouter)\n", pv);
            exit(2);
        }
        opts->provider_explicit = true;
        return true;
    }
    if (strcmp(a, "--url") == 0 && *i + 1 < argc)        { opts->url = argv[++(*i)]; opts->url_explicit = true; return true; }
    if (strcmp(a, "--model") == 0 && *i + 1 < argc)      { opts->model = argv[++(*i)]; opts->model_explicit = true; return true; }
    if (strcmp(a, "--effort") == 0 && *i + 1 < argc) {
        const char *ev = argv[++(*i)];
        if (strcmp(ev, "default") == 0) {
            opts->effort = NULL;
        } else if (!valid_effort(ev)) {
            fprintf(stderr, "error: invalid --effort '%s' (use none|low|medium|high|xhigh|max)\n", ev);
            exit(2);
        } else {
            opts->effort = ev;
        }
        return true;
    }
    if (strcmp(a, "--key-env") == 0 && *i + 1 < argc)    { opts->key_env = argv[++(*i)]; return true; }
    if (strcmp(a, "--dir") == 0 && *i + 1 < argc)        { opts->dir = argv[++(*i)]; return true; }
    if (strcmp(a, "--odd") == 0 && *i + 1 < argc)        { opts->odd_path = argv[++(*i)]; return true; }
    if (strcmp(a, "--verify-cmd") == 0 && *i + 1 < argc) { opts->verify_cmd = argv[++(*i)]; return true; }
    if (strcmp(a, "--max-ctx") == 0 && *i + 1 < argc)    { opts->max_ctx = (size_t)strtoull(argv[++(*i)], NULL, 10); return true; }
    if (strcmp(a, "--max-workmem") == 0 && *i + 1 < argc){ opts->max_workmem = (size_t)strtoull(argv[++(*i)], NULL, 10); return true; }
    if (strcmp(a, "--reserve-out") == 0 && *i + 1 < argc){ opts->reserve_out = (size_t)strtoull(argv[++(*i)], NULL, 10); return true; }
    if (strcmp(a, "--blob-thresh") == 0 && *i + 1 < argc){ opts->blob_thresh = (size_t)strtoull(argv[++(*i)], NULL, 10); return true; }
    if (strcmp(a, "--max-tokens") == 0 && *i + 1 < argc) { opts->max_tokens = strtoull(argv[++(*i)], NULL, 10); return true; }
    if (strcmp(a, "--max-steps") == 0 && *i + 1 < argc)  { opts->max_steps = atoi(argv[++(*i)]); return true; }
    if (strcmp(a, "--max-iters") == 0 && *i + 1 < argc)  { opts->max_iters = atoi(argv[++(*i)]); return true; }
    if (strcmp(a, "--max-retries") == 0 && *i + 1 < argc){ opts->max_retries = atoi(argv[++(*i)]); return true; }
    if (strcmp(a, "--timeout") == 0 && *i + 1 < argc)    { opts->timeout_sec = atoi(argv[++(*i)]); opts->timeout_explicit = true; return true; }
    if (strcmp(a, "--ro") == 0 || strcmp(a, "--read-only") == 0) { opts->read_only = true; return true; }
    if (strcmp(a, "--resume") == 0)                      { opts->resume = true; return true; }
    if (strcmp(a, "--thinking") == 0)                    { opts->thinking = true; return true; }
    if (strcmp(a, "--verbose") == 0)                     { opts->verbose = true; return true; }
    return false;
}

static int cmd_goal(int argc, char **argv) {
    CliOpts opts;
    opts_init(&opts);
    const char *objective = NULL;
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            print_usage();
            return 0;
        }
        if (parse_common_opt(argc, argv, &i, &opts)) continue;
        if (!objective && argv[i][0] != '-') objective = argv[i];
        else {
            fprintf(stderr, "error: unknown option '%s'\n", argv[i]);
            return 2;
        }
    }

    opts_finalize(&opts);
    RuntimeState rt;
    if (!rt_open(&rt, &opts)) return 1;
    int rc = run_goal_loop(&rt, &opts, objective);
    rt_close(&rt);
    return rc;
}

static bool is_trivial_objective(const char *s) {
    if (!s || !s[0]) return true;
    if (strncmp(s, "[Interrupted prior request]", 27u) == 0) return true;
    size_t len = strlen(s);
    if (len < 12u) return true;
    if (len < 40u) {
        if (s[len - 1u] == '?') return true;
        if (str_contains_ci(s, "donde te qued") || str_contains_ci(s, "en que nos qued") ||
            str_contains_ci(s, "hola") || str_contains_ci(s, "buenas") ||
            str_contains_ci(s, "status") || str_contains_ci(s, "estado")) {
            return true;
        }
    }
    return false;
}

static int cmd_chat(int argc, char **argv) {
    CliOpts opts;
    opts_init(&opts);
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            print_usage();
            return 0;
        }
        if (!parse_common_opt(argc, argv, &i, &opts)) {
            fprintf(stderr, "error: unknown option '%s'\n", argv[i]);
            return 2;
        }
    }
    opts_finalize(&opts);

    bool had_prior = !opts.resume && session_exists(opts.dir);
    RuntimeState rt;
    if (!rt_open(&rt, &opts)) return 1;

    int rc = 0;
    if (opts.prompt) {
        g_cancel = 0;
        copy_single_line_utf8(rt.objective, sizeof(rt.objective), opts.prompt, strlen(opts.prompt));
        PromptOutcome po = run_agent_prompt(&rt, &opts, opts.prompt, false, NULL, NULL);
        rc = (po == PROMPT_OK) ? 0 : (po == PROMPT_CANCELLED ? 130 : 1);
    } else {
        ui_enter_fullscreen(&rt.ui);
        {
            char bmod[256];
            format_banner_model(&rt, bmod, sizeof(bmod));
            ui_banner(&rt.ui, provider_name(rt.provider), bmod, opts.dir,
                      rt.cfg.max_ctx_tokens, rt.cfg.max_workmem_tokens, opts.max_steps,
                      rt.odd_buf, had_prior);
        }
        if (rt.provider == PROVIDER_OPENROUTER &&
            strcmp(opts.url, OPENROUTER_DEFAULT_URL) == 0) {
            const char *k = (opts.key_env && opts.key_env[0]) ? getenv(opts.key_env) : NULL;
            if (!k || !k[0]) {
                ui_warn(&rt.ui,
                        "no API key detected (export OPENROUTER_API_KEY=... or ZAIQ_API_KEY=..., "
                        "pass --url <local-endpoint>, or install 'agy')");
            }
        }
        if (rt.recovered_interrupted && rt.objective[0]) {
            char imsg[240];
            copy_single_line_utf8(imsg, sizeof(imsg), rt.objective, strlen(rt.objective));
            ui_info(&rt.ui, imsg);
        }

        char line[4096];
        char next_draft[4096];
        char paste_buf[4096];
        next_draft[0] = '\0';
        char hist[64][512];
        size_t hist_len = 0;
        for (;;) {
            g_cancel = 0;
            char draft[4096];
            if (next_draft[0]) {
                copy_single_line_utf8(draft, sizeof(draft), next_draft, strlen(next_draft));
                next_draft[0] = '\0';
            } else {
                ui_steer_take_draft(&rt.steer, draft, sizeof(draft));
            }
            if (rt.images.count > 0) {
                (void)show_image_card(&rt, opts.dir, true);
            }
            ui_prompt_status_ex(&rt.ui, provider_name(rt.provider), rt.model_buf, rt.effort_buf,
                                rt.last_stats.total_tokens, rt.cfg.max_ctx_tokens,
                                rt.last_stats.workmem_tokens, rt.cfg.max_workmem_tokens,
                                store_mem_count(&rt.store), rt.total_in_tok + rt.total_out_tok);
            int n = ui_readline_ex(&rt.ui, line, sizeof(line), draft,
                                   paste_buf, sizeof(paste_buf), hist, &hist_len, &g_cancel);
            if (n == UI_READ_PASTE_IMG) {
                char ierr[256];
                ierr[0] = '\0';
                if (!image_attach_clipboard(&rt.images, opts.dir, ierr, sizeof(ierr))) {
                    ui_err(&rt.ui, ierr[0] ? ierr : "no image in clipboard");
                }
                copy_single_line_utf8(next_draft, sizeof(next_draft), line, strlen(line));
                continue;
            }
            if (n == UI_READ_PASTED_PATH) {
                char ierr[256];
                ierr[0] = '\0';
                if (image_looks_like_path_or_uri(paste_buf) &&
                    image_attach_file(&rt.images, opts.dir, paste_buf, "paste", ierr, sizeof(ierr))) {
                    copy_single_line_utf8(next_draft, sizeof(next_draft), line, strlen(line));
                    continue;
                }
                /* Not a valid image path: append pasted text cleanly onto current draft. */
                size_t llen = strlen(line);
                if (llen < sizeof(next_draft) - 1u) {
                    memcpy(next_draft, line, llen);
                } else {
                    llen = sizeof(next_draft) - 1u;
                    memcpy(next_draft, line, llen);
                }
                size_t di = llen;
                for (size_t pi = 0; paste_buf[pi] && di + 1u < sizeof(next_draft); pi++) {
                    char pch = (paste_buf[pi] == '\r' || paste_buf[pi] == '\n') ? ' ' : paste_buf[pi];
                    if ((unsigned char)pch >= 0x20u) next_draft[di++] = pch;
                }
                next_draft[di] = '\0';
                continue;
            }
            if (n == -2) {
                fputc('\n', stderr);
                continue;
            }
            if (n < 0) break;
            if (n == 0 && rt.images.count == 0) continue;
            if (strcmp(line, "/quit") == 0 || strcmp(line, "/exit") == 0) {
                ui_info(&rt.ui, "session saved. bye.");
                break;
            }
            if (strcmp(line, "/help") == 0 || strcmp(line, "/?") == 0) {
                ui_help(&rt.ui);
                continue;
            }
            if (strcmp(line, "/wm") == 0) {
                Buf wm;
                buf_init(&wm);
                compact_build_workmem(&rt.store, &rt.cfg, &rt.calib, &rt.turns, rt.objective, &wm);
                printf("%s\n[est=%zu/%zu tokens]\n",
                       wm.data ? wm.data : "", calib_est_tokens(&rt.calib, wm.len), rt.cfg.max_workmem_tokens);
                buf_free(&wm);
                continue;
            }
            if (strcmp(line, "/stats") == 0) {
                print_stats(&rt, &opts);
                continue;
            }
            if (strcmp(line, "/compact") == 0) {
                rt_roll(&rt, rt.goal_iters, "[ROLL] manual /compact to <=5K working memory");
                ui_info(&rt.ui, "rolled working memory to <=5K (pinned constraints preserved).");
                continue;
            }
            if (strcmp(line, "/thinking") == 0) {
                rt.thinking = !rt.thinking;
                ui_info(&rt.ui, rt.thinking
                    ? "thinking: ON (requesting & expanding reasoning blocks)"
                    : "thinking: OFF (compact preview only if provider returns reasoning)");
                continue;
            }
            if (strcmp(line, "/resume") == 0) {
                agy_close(&rt.agy);
                turns_free(&rt.turns);
                turns_init(&rt.turns);
                if (session_load(&rt.sess, &rt.turns,
                                 rt.objective, sizeof(rt.objective),
                                 rt.odd_buf, sizeof(rt.odd_buf),
                                 &rt.calib, &rt.total_in_tok, &rt.total_out_tok, &rt.goal_iters)) {
                    if (rt.odd_buf[0]) rt.cfg.odd_path = rt.odd_buf;
                    char msg[320];
                    snprintf(msg, sizeof(msg), "resumed · turns=%zu tok=%llu iters=%u model=%s",
                             rt.turns.len, (unsigned long long)(rt.total_in_tok + rt.total_out_tok),
                             rt.goal_iters, rt.model_buf);
                    ui_info(&rt.ui, msg);
                } else {
                    ui_err(&rt.ui, "failed to load session.jsonl");
                }
                continue;
            }
            if (strcmp(line, "/image") == 0 || strcmp(line, "/img") == 0 ||
                strcmp(line, "/image paste") == 0 || strcmp(line, "/img paste") == 0) {
                char ierr[256];
                ierr[0] = '\0';
                if (!image_attach_clipboard(&rt.images, opts.dir, ierr, sizeof(ierr))) {
                    ui_err(&rt.ui, ierr[0] ? ierr : "no image in clipboard");
                }
                continue;
            }
            if (strcmp(line, "/image list") == 0 || strcmp(line, "/img list") == 0) {
                if (rt.images.count == 0) ui_info(&rt.ui, "no images attached (press Ctrl+V or use /image <path>)");
                continue;
            }
            if (strcmp(line, "/image clear") == 0 || strcmp(line, "/img clear") == 0) {
                image_list_clear(&rt.images);
                ui_info(&rt.ui, "cleared attached images");
                continue;
            }
            if (strncmp(line, "/image rm ", 10) == 0 || strncmp(line, "/img rm ", 8) == 0) {
                const char *arg = (line[2] == 'm' && line[3] == 'a') ? (line + 10) : (line + 8);
                int idx = atoi(arg);
                if (idx > 0 && image_list_remove(&rt.images, (size_t)idx)) {
                    char msg[64];
                    snprintf(msg, sizeof(msg), "removed image I%d", idx);
                    ui_info(&rt.ui, msg);
                } else {
                    ui_err(&rt.ui, "usage: /image rm <1..N>");
                }
                continue;
            }
            if (strncmp(line, "/image ", 7) == 0 || strncmp(line, "/img ", 5) == 0) {
                const char *arg = (line[2] == 'm' && line[3] == 'a') ? (line + 7) : (line + 5);
                char ierr[256];
                ierr[0] = '\0';
                if (!image_attach_file(&rt.images, opts.dir, arg, "command", ierr, sizeof(ierr))) {
                    ui_err(&rt.ui, ierr[0] ? ierr : "failed attaching image");
                }
                continue;
            }
            if (strcmp(line, "/odd") == 0) { ui_info(&rt.ui, "usage: /odd <path>"); continue; }
            if (strcmp(line, "/model") == 0) {
                const char *const *ids = (rt.provider == PROVIDER_AGY) ? AGY_MODEL_IDS : OR_MODEL_IDS;
                const char *const *descs = (rt.provider == PROVIDER_AGY) ? AGY_MODEL_DESCS : OR_MODEL_DESCS;
                size_t cnt = (rt.provider == PROVIDER_AGY)
                    ? (sizeof(AGY_MODEL_IDS) / sizeof(AGY_MODEL_IDS[0]))
                    : (sizeof(OR_MODEL_IDS) / sizeof(OR_MODEL_IDS[0]));
                size_t cur = 0;
                for (size_t k = 0; k < cnt; k++) {
                    if (strcmp(ids[k], rt.model_buf) == 0) { cur = k; break; }
                }
                if (rt.ui.tty_in && rt.ui.tty_err) {
                    char title[64];
                    snprintf(title, sizeof(title), "Model (%s)", provider_name(rt.provider));
                    int pick = ui_select_menu(&rt.ui, title, ids, descs, cnt, cur, &g_cancel);
                    if (pick >= 0 && (size_t)pick < cnt) {
                        bool changed = (strcmp(rt.model_buf, ids[pick]) != 0);
                        copy_single_line_utf8(rt.model_buf, sizeof(rt.model_buf), ids[pick], strlen(ids[pick]));
                        save_runtime_prefs(&rt);
                        bool restarted = false;
                        if (changed && rt.provider == PROVIDER_AGY && agy_is_alive(&rt.agy)) {
                            agy_close(&rt.agy);
                            rt.last_stats.total_tokens = 0;
                            restarted = true;
                        }
                        if (changed) refresh_repl_header(&rt, &opts, had_prior);
                        char msg[360];
                        snprintf(msg, sizeof(msg), "model = %s%s (saved as default)", rt.model_buf,
                                 restarted ? " · fresh agy session on next turn" : "");
                        ui_info(&rt.ui, msg);
                    }
                } else {
                    for (size_t k = 0; k < cnt; k++) {
                        printf("  %s%s  %s\n", (k == cur) ? "* " : "  ", ids[k], descs[k]);
                    }
                }
                continue;
            }
            if (strcmp(line, "/effort") == 0) {
                size_t cnt = sizeof(EFFORT_IDS) / sizeof(EFFORT_IDS[0]);
                size_t cur = 0;
                for (size_t k = 1; k < cnt; k++) {
                    if (strcmp(EFFORT_IDS[k], rt.effort_buf) == 0) { cur = k; break; }
                }
                if (rt.ui.tty_in && rt.ui.tty_err) {
                    int pick = ui_select_menu(&rt.ui, "Thinking effort (agy)",
                                              EFFORT_IDS, EFFORT_DESCS, cnt, cur, &g_cancel);
                    if (pick >= 0 && (size_t)pick < cnt) {
                        const char *ne = (pick == 0) ? "" : EFFORT_IDS[pick];
                        bool changed = (strcmp(rt.effort_buf, ne) != 0);
                        if (pick == 0) rt.effort_buf[0] = '\0';
                        else copy_single_line_utf8(rt.effort_buf, sizeof(rt.effort_buf), ne, strlen(ne));
                        save_runtime_prefs(&rt);
                        bool restarted = false;
                        if (changed && rt.provider == PROVIDER_AGY && agy_is_alive(&rt.agy)) {
                            agy_close(&rt.agy);
                            rt.last_stats.total_tokens = 0;
                            restarted = true;
                        }
                        if (changed) refresh_repl_header(&rt, &opts, had_prior);
                        char msg[180];
                        snprintf(msg, sizeof(msg), "effort = %s%s (saved)",
                                 rt.effort_buf[0] ? rt.effort_buf : "default",
                                 restarted ? " · fresh agy session on next turn" : "");
                        ui_info(&rt.ui, msg);
                    }
                } else {
                    ui_info(&rt.ui, "usage: /effort <default|none|low|medium|high|xhigh|max>");
                }
                continue;
            }
            if (strncmp(line, "/effort ", 8) == 0) {
                const char *ev = line + 8;
                if (strcmp(ev, "default") == 0 || strcmp(ev, "auto") == 0) {
                    bool changed = (rt.effort_buf[0] != '\0');
                    rt.effort_buf[0] = '\0';
                    save_runtime_prefs(&rt);
                    if (changed && rt.provider == PROVIDER_AGY && agy_is_alive(&rt.agy)) {
                        agy_close(&rt.agy);
                        rt.last_stats.total_tokens = 0;
                    }
                    if (changed) refresh_repl_header(&rt, &opts, had_prior);
                    ui_info(&rt.ui, "effort = default (saved)");
                } else if (!valid_effort(ev)) {
                    ui_err(&rt.ui, "usage: /effort <default|none|low|medium|high|xhigh|max>");
                } else {
                    bool changed = (strcmp(rt.effort_buf, ev) != 0);
                    copy_single_line_utf8(rt.effort_buf, sizeof(rt.effort_buf), ev, strlen(ev));
                    save_runtime_prefs(&rt);
                    bool restarted = false;
                    if (changed && rt.provider == PROVIDER_AGY && agy_is_alive(&rt.agy)) {
                        agy_close(&rt.agy);
                        rt.last_stats.total_tokens = 0;
                        restarted = true;
                    }
                    if (changed) refresh_repl_header(&rt, &opts, had_prior);
                    char msg[180];
                    snprintf(msg, sizeof(msg), "effort = %s%s (saved)", rt.effort_buf,
                             restarted ? " · fresh agy session on next turn" : "");
                    ui_info(&rt.ui, msg);
                }
                continue;
            }
            if (strcmp(line, "/provider") == 0) {
                char msg[384];
                snprintf(msg, sizeof(msg), "provider = %s (model = %s) · usage: /provider <agy|openrouter>",
                         provider_name(rt.provider), rt.model_buf);
                ui_info(&rt.ui, msg);
                continue;
            }
            if (strcmp(line, "/mem") == 0) { ui_info(&rt.ui, "usage: /mem <query>"); continue; }
            if (strcmp(line, "/pin") == 0) { ui_info(&rt.ui, "usage: /pin <constraint>"); continue; }
            if (strcmp(line, "/goal") == 0) { ui_info(&rt.ui, "usage: /goal <objective>"); continue; }
            if (strcmp(line, "/continue") == 0 || strcmp(line, "/c") == 0) {
                PromptOutcome po = run_agent_prompt(&rt, &opts,
                    "Continue from where you stopped and finish the pending task concisely.",
                    false, NULL, NULL);
                if (po == PROMPT_CANCELLED) ui_warn(&rt.ui, "cancelled (state saved)");
                else if (po == PROMPT_BUDGET) ui_warn(&rt.ui, "token budget reached");
                continue;
            }
            if (strncmp(line, "/odd ", 5) == 0) {
                copy_single_line_utf8(rt.odd_buf, sizeof(rt.odd_buf), line + 5, strlen(line + 5));
                rt.cfg.odd_path = rt.odd_buf[0] ? rt.odd_buf : NULL;
                session_append_meta(&rt.sess, rt.objective, rt.odd_buf, rt.calib.bytes_per_tok,
                                    rt.total_in_tok, rt.total_out_tok, rt.goal_iters);
                char msg[256];
                snprintf(msg, sizeof(msg), "odd = %.200s", rt.odd_buf[0] ? rt.odd_buf : "-");
                ui_info(&rt.ui, msg);
                continue;
            }
            if (strcmp(line, "/agents") == 0 || strcmp(line, "/sub") == 0 || strcmp(line, "/swarm") == 0) {
                ui_info(&rt.ui, "usage: /agents [@model] [--ro] <task1> | <task2> ...  (or /agents list)");
                continue;
            }
            if (strcmp(line, "/agents list") == 0 || strcmp(line, "/sub list") == 0 || strcmp(line, "/swarm list") == 0) {
                uint64_t ids[16];
                size_t found = store_mem_find(&rt.store, "subagent/", false, ids, 16);
                for (size_t i = 0; i < found; i++) {
                    const MemIdxEntry *e = store_mem_entry(&rt.store, ids[i]);
                    if (e) {
                        printf("  [M%llu] %s | %ut — %s\n",
                               (unsigned long long)e->id, e->key, e->body_tokens, e->title);
                    }
                }
                if (found == 0) ui_info(&rt.ui, "no subagent results saved yet");
                continue;
            }
            if (strncmp(line, "/agents ", 8) == 0 || strncmp(line, "/sub ", 5) == 0 ||
                strncmp(line, "/swarm ", 7) == 0) {
                const char *arg = (line[1] == 'a') ? (line + 8)
                                : (line[2] == 'w') ? (line + 7) : (line + 5);
                SubagentSpec specs[SUBAGENT_MAX_WORKERS];
                bool batch_ro = false;
                char wmodel[256];
                size_t ntasks = subagent_parse_pipe_tasks(arg, &batch_ro, wmodel, sizeof(wmodel),
                                                          specs, SUBAGENT_MAX_WORKERS);
                if (ntasks == 0) {
                    ui_err(&rt.ui, "usage: /agents [@model] [--ro] [role:]task1 | [role2:]task2 ...");
                    continue;
                }
                if (opts.read_only) {
                    for (size_t i = 0; i < ntasks; i++) specs[i].read_only = true;
                }
                SubagentCfg scfg;
                int sto = opts.timeout_explicit ? (opts.timeout_sec == 0 ? -1 : opts.timeout_sec)
                                                : SUBAGENT_DEFAULT_TIMEOUT;
                build_subagent_cfg(&rt, &opts, sto, &scfg);
                SubagentResult sres[SUBAGENT_MAX_WORKERS];
                subagent_results_init(sres, ntasks);
                SubagentUiState su = { .ui = &rt.ui, .frame = 0u };
                char berr[256];
                berr[0] = '\0';
                bool ran = subagent_run_batch(&scfg, specs, ntasks, &rt.store, &rt.cfg,
                                              &g_cancel, on_subagent_progress, &su, sres,
                                              berr, sizeof(berr));
                ui_subagent_clear_progress(&rt.ui);
                if (!ran) {
                    ui_err(&rt.ui, berr[0] ? berr : "subagent batch failed");
                    subagent_results_free(sres, ntasks);
                    continue;
                }
                for (size_t i = 0; i < ntasks; i++) {
                    ui_subagent_card(&rt.ui, sres[i].name, sres[i].model, (int)sres[i].state,
                                     sres[i].dt_ms, sres[i].mem_id, sres[i].blob_id,
                                     sres[i].output.data, sres[i].err);
                }
                Buf handoff;
                buf_init(&handoff);
                format_subagent_handoff(sres, ntasks, &handoff);
                if (handoff.len > 0) {
                    ui_print_assistant(&rt.ui, handoff.data);
                    char hsum[180];
                    snprintf(hsum, sizeof(hsum), "[T%u] subagent batch (%zu workers)",
                             rt.turns.next_id, ntasks);
                    rt_push_turn(&rt, TURN_USER, handoff.data, hsum, false, 0, NULL, NULL, NULL);
                    if (rt.provider == PROVIDER_AGY && agy_is_alive(&rt.agy)) {
                        /* Re-seed warm agy with fresh <=5K working memory containing new M#/B# pointers. */
                        agy_close(&rt.agy);
                        rt.last_stats.total_tokens = 0;
                    }
                }
                buf_free(&handoff);
                subagent_results_free(sres, ntasks);
                continue;
            }
            if (strncmp(line, "/model ", 7) == 0) {
                bool changed = (strcmp(rt.model_buf, line + 7) != 0);
                copy_single_line_utf8(rt.model_buf, sizeof(rt.model_buf), line + 7, strlen(line + 7));
                save_runtime_prefs(&rt);
                bool restarted = false;
                if (changed && rt.provider == PROVIDER_AGY && agy_is_alive(&rt.agy)) {
                    agy_close(&rt.agy);
                    rt.last_stats.total_tokens = 0;
                    restarted = true;
                }
                if (changed) refresh_repl_header(&rt, &opts, had_prior);
                char msg[360];
                snprintf(msg, sizeof(msg), "model = %.250s%s (saved as default)", rt.model_buf,
                         restarted ? " · fresh agy session on next turn" : "");
                ui_info(&rt.ui, msg);
                continue;
            }
            if (strncmp(line, "/provider ", 10) == 0) {
                ProviderKind np;
                if (!parse_provider(line + 10, &np)) {
                    ui_err(&rt.ui, "usage: /provider <agy|openrouter>");
                    continue;
                }
                agy_close(&rt.agy);
                rt.last_stats.total_tokens = 0;
                rt.provider = np;
                ExtUserPrefs sprefs;
                (void)ext_prefs_load(rt.ext.home_dir, &sprefs);
                if (np == PROVIDER_AGY) {
                    const char *dm = sprefs.agy_model[0] ? sprefs.agy_model : provider_default_model(np);
                    copy_single_line_utf8(rt.model_buf, sizeof(rt.model_buf), dm, strlen(dm));
                    if (sprefs.effort[0] && valid_effort(sprefs.effort)) {
                        copy_single_line_utf8(rt.effort_buf, sizeof(rt.effort_buf),
                                              sprefs.effort, strlen(sprefs.effort));
                    } else {
                        rt.effort_buf[0] = '\0';
                    }
                } else {
                    rt.effort_buf[0] = '\0';
                    const char *dm = sprefs.openrouter_model[0] ? sprefs.openrouter_model : provider_default_model(np);
                    copy_single_line_utf8(rt.model_buf, sizeof(rt.model_buf), dm, strlen(dm));
                }
                save_runtime_prefs(&rt);
                refresh_repl_header(&rt, &opts, had_prior);
                char msg[384];
                snprintf(msg, sizeof(msg), "provider = %s · model = %s (saved as default)",
                         provider_name(np), rt.model_buf);
                ui_info(&rt.ui, msg);
                continue;
            }
            if (strncmp(line, "/mem ", 5) == 0) {
                uint64_t ids[16];
                size_t found = store_mem_find(&rt.store, line + 5, false, ids, 16);
                for (size_t i = 0; i < found; i++) {
                    const MemIdxEntry *e = store_mem_entry(&rt.store, ids[i]);
                    if (e) {
                        printf("[M%llu%s] %s | %s | %ut — %s\n",
                               (unsigned long long)e->id,
                               (e->flags & MEM_FLAG_PINNED) ? "*" : "",
                               mem_kind_to_str(e->kind),
                               e->key[0] ? e->key : "-",
                               e->body_tokens, e->title);
                    }
                }
                if (found == 0) ui_info(&rt.ui, "no matching memories");
                continue;
            }
            if (strncmp(line, "/pin ", 5) == 0) {
                char psum[180];
                snprintf(psum, sizeof(psum), "[T%u] PIN: %.120s", rt.turns.next_id, line + 5);
                rt_push_turn(&rt, TURN_USER, line + 5, psum, true, 0, NULL, NULL, NULL);
                ui_info(&rt.ui, "pinned constraint across rolls and resumes");
                continue;
            }
            if (strcmp(line, "/skills") == 0 || strncmp(line, "/skills ", 8) == 0) {
                const char *q = (line[7] == ' ') ? (line + 8) : "";
                while (*q == ' ' || *q == '\t') q++;
                if (strcmp(q, "reload") == 0) {
                    (void)ext_discover(&rt.ext, rt.ui.cwd);
                    (void)mcp_load_from_ext(&rt.mcp, &rt.ext, opts.dir);
                    char msg[160];
                    snprintf(msg, sizeof(msg), "reloaded %zu skills, %zu plugins, %zu mcp",
                             rt.ext.skill_len, rt.ext.plugin_len, rt.mcp.len);
                    ui_info(&rt.ui, msg);
                    continue;
                }
                Buf sb;
                buf_init(&sb);
                ext_tool_find(&rt.ext, q, 30, &sb);
                printf("%s\n", sb.data ? sb.data : "no skills installed");
                buf_free(&sb);
                continue;
            }
            if (strcmp(line, "/plugins") == 0 || strncmp(line, "/plugins ", 9) == 0) {
                const char *arg = (line[8] == ' ') ? (line + 9) : "list";
                while (*arg == ' ' || *arg == '\t') arg++;
                if (strcmp(arg, "list") == 0 || !arg[0]) {
                    if (rt.ext.plugin_len == 0) {
                        ui_info(&rt.ui, "no plugins discovered (checked .zaiq/.agents/.claude and ~/.zaiq/~/.claude/~/.gemini/config)");
                    } else {
                        for (size_t i = 0; i < rt.ext.plugin_len; i++) {
                            const ExtPlugin *pl = &rt.ext.plugins[i];
                            printf("  %-24s %-8s [%s/%s]%s%s%s\n",
                                   pl->name, pl->enabled ? "enabled" : "disabled",
                                   pl->scope == EXT_SCOPE_PROJECT ? "proj" : "glob",
                                   pl->ecosystem,
                                   pl->has_skills ? " skills" : "",
                                   pl->has_mcp ? " mcp" : "",
                                   pl->has_rules ? " rules" : "");
                        }
                    }
                } else if (strcmp(arg, "reload") == 0) {
                    (void)ext_discover(&rt.ext, rt.ui.cwd);
                    (void)mcp_load_from_ext(&rt.mcp, &rt.ext, opts.dir);
                    char msg[160];
                    snprintf(msg, sizeof(msg), "reloaded %zu plugins, %zu skills, %zu mcp",
                             rt.ext.plugin_len, rt.ext.skill_len, rt.mcp.len);
                    ui_info(&rt.ui, msg);
                } else if (strncmp(arg, "enable ", 7) == 0 || strncmp(arg, "disable ", 8) == 0) {
                    bool en = (arg[0] == 'e');
                    const char *pn = en ? (arg + 7) : (arg + 8);
                    while (*pn == ' ' || *pn == '\t') pn++;
                    char perr[256];
                    if (ext_plugin_set_enabled(&rt.ext, pn, en, perr, sizeof(perr))) {
                        (void)ext_discover(&rt.ext, rt.ui.cwd);
                        (void)mcp_load_from_ext(&rt.mcp, &rt.ext, opts.dir);
                        char msg[200];
                        snprintf(msg, sizeof(msg), "plugin '%s' %s (%zu skills, %zu mcp active)",
                                 pn, en ? "enabled" : "disabled", rt.ext.skill_len, rt.mcp.len);
                        ui_info(&rt.ui, msg);
                    } else {
                        ui_err(&rt.ui, perr[0] ? perr : "failed updating plugin state");
                    }
                } else if (strncmp(arg, "install ", 8) == 0) {
                    const char *url = arg + 8;
                    while (*url == ' ' || *url == '\t') url++;
                    char pname[96], perr[256];
                    if (ext_plugin_install_git(&rt.ext, url, pname, sizeof(pname), perr, sizeof(perr))) {
                        (void)ext_discover(&rt.ext, rt.ui.cwd);
                        (void)mcp_load_from_ext(&rt.mcp, &rt.ext, opts.dir);
                        char msg[280];
                        snprintf(msg, sizeof(msg), "installed plugin '%s' into ~/.zaiq/plugins/%s",
                                 pname, pname);
                        ui_info(&rt.ui, msg);
                    } else {
                        ui_err(&rt.ui, perr[0] ? perr : "plugin install failed");
                    }
                } else {
                    ui_info(&rt.ui, "usage: /plugins [list | enable <name> | disable <name> | install <git-url> | reload]");
                }
                continue;
            }
            if (strcmp(line, "/mcp") == 0 || strncmp(line, "/mcp ", 5) == 0) {
                const char *arg = (line[4] == ' ') ? (line + 5) : "list";
                while (*arg == ' ' || *arg == '\t') arg++;
                bool is_agy_p = (rt.provider == PROVIDER_AGY);
                if (strcmp(arg, "list") == 0 || !arg[0]) {
                    Buf mb;
                    buf_init(&mb);
                    bool merr = false;
                    mcp_tool_list(&rt.mcp, NULL, NULL, is_agy_p, &g_cancel, &mb, &merr);
                    printf("%s\n", mb.data ? mb.data : "no MCP servers configured");
                    buf_free(&mb);
                } else if (strcmp(arg, "tools") == 0 || strncmp(arg, "tools ", 6) == 0) {
                    const char *sv = (arg[5] == ' ') ? (arg + 6) : "";
                    while (*sv == ' ' || *sv == '\t') sv++;
                    Buf mb;
                    buf_init(&mb);
                    bool merr = false;
                    mcp_tool_list(&rt.mcp, sv[0] ? sv : NULL, sv[0] ? NULL : "",
                                  is_agy_p, &g_cancel, &mb, &merr);
                    printf("%s\n", mb.data ? mb.data : "");
                    buf_free(&mb);
                } else if (strcmp(arg, "trust") == 0 || strncmp(arg, "trust ", 6) == 0) {
                    const char *sv = (arg[5] == ' ') ? (arg + 6) : NULL;
                    if (sv) { while (*sv == ' ' || *sv == '\t') sv++; if (!sv[0]) sv = NULL; }
                    char merr[256];
                    if (mcp_trust_project(&rt.mcp, sv, merr, sizeof(merr))) {
                        ui_info(&rt.ui, sv ? "trusted project MCP server" : "trusted project MCP servers for current repo");
                    } else {
                        ui_err(&rt.ui, merr[0] ? merr : "failed trusting project MCP server");
                    }
                } else if (strcmp(arg, "refresh") == 0 || strncmp(arg, "refresh ", 8) == 0) {
                    const char *sv = (arg[7] == ' ') ? (arg + 8) : NULL;
                    if (sv) { while (*sv == ' ' || *sv == '\t') sv++; if (!sv[0]) sv = NULL; }
                    size_t ok_n = 0;
                    for (size_t i = 0; i < rt.mcp.len; i++) {
                        McpServer *s = &rt.mcp.servers[i];
                        if (sv && strcasecmp(s->name, sv) != 0) continue;
                        if (!sv && (s->disabled || !s->trusted || (is_agy_p && s->agy_native))) continue;
                        char merr[256];
                        if (mcp_refresh_server(&rt.mcp, s, &g_cancel, merr, sizeof(merr))) {
                            ok_n++;
                        } else {
                            ui_err(&rt.ui, merr);
                        }
                    }
                    char msg[128];
                    snprintf(msg, sizeof(msg), "refreshed %zu MCP server(s)", ok_n);
                    ui_info(&rt.ui, msg);
                } else if (strcmp(arg, "restart") == 0 || strncmp(arg, "restart ", 8) == 0) {
                    const char *sv = (arg[7] == ' ') ? (arg + 8) : NULL;
                    if (sv) { while (*sv == ' ' || *sv == '\t') sv++; if (!sv[0]) sv = NULL; }
                    mcp_restart(&rt.mcp, sv);
                    ui_info(&rt.ui, sv ? "restarted MCP server (will lazy-boot on next call)"
                                       : "restarted all active MCP servers");
                } else {
                    ui_info(&rt.ui, "usage: /mcp [list | tools [server] | trust [server] | refresh [server] | restart [server]]");
                }
                continue;
            }
            if (strncmp(line, "/goal ", 6) == 0) {
                (void)run_goal_loop(&rt, &opts, line + 6);
                (void)drain_steer(&rt);
                continue;
            }
            /* Explicit /<skill-name> [optional task] activation (works for both openrouter & agy). */
            Buf skill_expanded;
            buf_init(&skill_expanded);
            if (line[0] == '/' && line[1] != '\0') {
                const char *sp = line + 1;
                size_t slen = 0;
                while (sp[slen] && sp[slen] != ' ' && sp[slen] != '\t') slen++;
                if (slen > 0 && slen < 96u) {
                    char sname[96];
                    memcpy(sname, sp, slen);
                    sname[slen] = '\0';
                    const ExtSkill *sk = ext_find_skill(&rt.ext, sname);
                    if (sk) {
                        const char *rest = sp + slen;
                        while (*rest == ' ' || *rest == '\t') rest++;
                        char serr[256];
                        uint64_t sbid = 0;
                        Buf sbody;
                        buf_init(&sbody);
                        if (ext_read_skill_body(sk, &rt.store, &rt.cfg, &sbody, &sbid, serr, sizeof(serr))) {
                            buf_append(&skill_expanded, sbody.data, sbody.len);
                            buf_append_str(&skill_expanded, "\n\n[USER REQUEST]\n");
                            buf_append_str(&skill_expanded,
                                           rest[0] ? rest : "Apply this skill to the current task.");
                            char smsg[280];
                            snprintf(smsg, sizeof(smsg), "loaded skill '%s' (%s)", sk->name, sk->source);
                            ui_info(&rt.ui, smsg);
                        } else {
                            ui_err(&rt.ui, serr[0] ? serr : "failed loading skill");
                            buf_free(&sbody);
                            buf_free(&skill_expanded);
                            continue;
                        }
                        buf_free(&sbody);
                    }
                }
            }
            if (rt.images.count > 0) {
                char vreason[128];
                vreason[0] = '\0';
                VisionCap vc = image_check_vision(opts.dir, rt.provider == PROVIDER_AGY,
                                                  rt.model_buf, vreason, sizeof(vreason));
                if (vc == VISION_NO) {
                    char emsg[512];
                    snprintf(emsg, sizeof(emsg),
                             "model '%s' does not support images (%s) — switch via /model or run /image clear",
                             rt.model_buf, vreason[0] ? vreason : "text-only");
                    ui_err(&rt.ui, emsg);
                    copy_single_line_utf8(next_draft, sizeof(next_draft), line, strlen(line));
                    buf_free(&skill_expanded);
                    continue;
                }
                if (vc == VISION_UNKNOWN) {
                    char wmsg[480];
                    snprintf(wmsg, sizeof(wmsg),
                             "vision capability unverified for '%s' (%s) — attempting send",
                             rt.model_buf, vreason[0] ? vreason : "unknown");
                    ui_warn(&rt.ui, wmsg);
                }
                (void)show_image_card(&rt, opts.dir, false);
            }
            if (rt.objective[0] == '\0' ||
                (is_trivial_objective(rt.objective) && !is_trivial_objective(line))) {
                if (n > 0) {
                    copy_single_line_utf8(rt.objective, sizeof(rt.objective), line, (size_t)n);
                    rt.recovered_interrupted = false;
                }
            }
            const char *send_text = (skill_expanded.len > 0) ? skill_expanded.data
                                  : ((n > 0) ? line : "Please analyze the attached image(s).");
            PromptOutcome po = run_agent_prompt_ex(&rt, &opts, send_text,
                                                   rt.images.count > 0 ? &rt.images : NULL,
                                                   false, NULL, NULL);
            buf_free(&skill_expanded);
            image_list_clear(&rt.images);
            if (po == PROMPT_CANCELLED) ui_warn(&rt.ui, "cancelled (state saved)");
            else if (po == PROMPT_BUDGET) ui_warn(&rt.ui, "token budget reached");
        }
        ui_leave_fullscreen(&rt.ui);
    }

    rt_close(&rt);
    return rc;
}

static int cmd_mem(int argc, char **argv) {
    if (argc < 1) {
        fprintf(stderr, "error: missing mem subcommand (put|get|find|list|catalog|rebuild)\n");
        return 2;
    }
    const char *sub = argv[0];
    const char *dir = ".zaiq";
    const char *kind_s = "note", *key = "", *title = "", *body = "", *ref = "";
    bool pinned = false, include_stale = false, pinned_only = false;
    size_t limit = 20, max_tok = 2000;
    uint64_t id = 0;
    const char *query = "";

    int pos_arg = 0;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--dir") == 0 && i + 1 < argc) dir = argv[++i];
        else if (strcmp(argv[i], "--kind") == 0 && i + 1 < argc) kind_s = argv[++i];
        else if (strcmp(argv[i], "--key") == 0 && i + 1 < argc) key = argv[++i];
        else if (strcmp(argv[i], "--title") == 0 && i + 1 < argc) title = argv[++i];
        else if (strcmp(argv[i], "--body") == 0 && i + 1 < argc) body = argv[++i];
        else if (strcmp(argv[i], "--ref") == 0 && i + 1 < argc) ref = argv[++i];
        else if (strcmp(argv[i], "--pinned") == 0) { pinned = true; pinned_only = true; }
        else if (strcmp(argv[i], "--all") == 0) include_stale = true;
        else if (strcmp(argv[i], "--limit") == 0 && i + 1 < argc) limit = (size_t)strtoull(argv[++i], NULL, 10);
        else if (strcmp(argv[i], "--max-tokens") == 0 && i + 1 < argc) max_tok = (size_t)strtoull(argv[++i], NULL, 10);
        else if (pos_arg == 0) {
            if (strcmp(sub, "get") == 0) id = parse_prefixed_id(argv[i], 'M');
            else query = argv[i];
            pos_arg++;
        } else {
            fprintf(stderr, "error: unexpected arg '%s'\n", argv[i]);
            return 2;
        }
    }

    Store s;
    if (!store_open(&s, dir)) {
        fprintf(stderr, "error: cannot open store '%s'\n", dir);
        return 1;
    }

    int rc = 0;
    if (strcmp(sub, "put") == 0) {
        if (!title[0] || !body[0]) {
            fprintf(stderr, "error: --title and --body are required\n");
            rc = 2;
        } else {
            uint64_t nid = store_mem_put(&s, mem_kind_from_str(kind_s), key, title, body, ref, pinned);
            if (nid == 0) rc = 1;
            else printf("M%llu\n", (unsigned long long)nid);
        }
    } else if (strcmp(sub, "get") == 0) {
        Buf raw;
        buf_init(&raw);
        if (id == 0 || !store_mem_get_raw(&s, id, &raw)) {
            fprintf(stderr, "error: M%llu not found\n", (unsigned long long)id);
            rc = 1;
        } else {
            puts(raw.data);
        }
        buf_free(&raw);
    } else if (strcmp(sub, "find") == 0 || strcmp(sub, "list") == 0) {
        uint64_t *ids = (uint64_t *)malloc((limit ? limit : 1u) * sizeof(uint64_t));
        size_t n = store_mem_find(&s, strcmp(sub, "list") == 0 ? "" : query,
                                  include_stale, ids, limit ? limit : 1u);
        for (size_t i = 0; i < n; i++) {
            const MemIdxEntry *e = store_mem_entry(&s, ids[i]);
            if (!e) continue;
            printf("[M%llu%s%s] %s | %s | %ut — %s\n",
                   (unsigned long long)e->id,
                   (e->flags & MEM_FLAG_PINNED) ? "*" : "",
                   (e->flags & MEM_FLAG_STALE) ? ":stale" : "",
                   mem_kind_to_str(e->kind),
                   e->key[0] ? e->key : "-",
                   e->body_tokens,
                   e->title);
        }
        free(ids);
    } else if (strcmp(sub, "catalog") == 0) {
        Buf cat;
        buf_init(&cat);
        store_mem_catalog(&s, &cat, max_tok, pinned_only);
        if (cat.data) fputs(cat.data, stdout);
        buf_free(&cat);
    } else if (strcmp(sub, "rebuild") == 0) {
        if (!store_mem_rebuild(&s) || !store_blob_rebuild(&s)) {
            fprintf(stderr, "error: rebuild failed\n");
            rc = 1;
        } else {
            printf("rebuilt: mem=%u blobs=%u\n", store_mem_count(&s), store_blob_count(&s));
        }
    } else {
        fprintf(stderr, "error: unknown mem subcommand '%s'\n", sub);
        rc = 2;
    }

    store_close(&s);
    return rc;
}

static int cmd_blob(int argc, char **argv) {
    if (argc < 2 || strcmp(argv[0], "get") != 0) {
        fprintf(stderr, "usage: zaiq blob get <id|B#> [--offset N] [--len N] [--dir D]\n");
        return 2;
    }
    uint64_t id = parse_prefixed_id(argv[1], 'B');
    uint64_t off = 0;
    size_t max_b = 2048;
    const char *dir = ".zaiq";
    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--offset") == 0 && i + 1 < argc) off = strtoull(argv[++i], NULL, 10);
        else if (strcmp(argv[i], "--len") == 0 && i + 1 < argc) max_b = (size_t)strtoull(argv[++i], NULL, 10);
        else if (strcmp(argv[i], "--dir") == 0 && i + 1 < argc) dir = argv[++i];
    }

    Store s;
    if (!store_open(&s, dir)) {
        fprintf(stderr, "error: cannot open store '%s'\n", dir);
        return 1;
    }
    Buf raw;
    buf_init(&raw);
    uint64_t total = 0;
    int rc = 0;
    if (!store_blob_get(&s, id, off, max_b, &raw, &total)) {
        fprintf(stderr, "error: B%llu not found\n", (unsigned long long)id);
        rc = 1;
    } else {
        printf("[B%llu offset=%llu len=%zu total=%llu]\n",
               (unsigned long long)id, (unsigned long long)off, raw.len, (unsigned long long)total);
        if (raw.data) fwrite(raw.data, 1, raw.len, stdout);
    }
    buf_free(&raw);
    store_close(&s);
    return rc;
}

static int cmd_subagent(int argc, char **argv) {
    if (argc < 1 || strcmp(argv[0], "run") != 0) {
        fprintf(stderr,
                "usage: zaiq subagent run --task \"[role:]prompt\" [--task ...] "
                "[--provider P] [--model M] [--effort E] [--dir D] [--parallel N] "
                "[--max-steps N] [--max-tokens N] [--timeout S] [--ro]\n");
        return 2;
    }
    CliOpts opts;
    opts_init(&opts);
    SubagentSpec specs[SUBAGENT_MAX_WORKERS];
    memset(specs, 0, sizeof(specs));
    size_t ntasks = 0;
    size_t max_par = SUBAGENT_DEFAULT_PARALLEL;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            print_usage();
            return 0;
        }
        if (strcmp(argv[i], "--task") == 0 && i + 1 < argc) {
            if (ntasks >= SUBAGENT_MAX_WORKERS) {
                fprintf(stderr, "error: max %u --task workers supported\n", (unsigned)SUBAGENT_MAX_WORKERS);
                return 2;
            }
            const char *raw = argv[++i];
            while (*raw == ' ' || *raw == '\t') raw++;
            if (!*raw) {
                fprintf(stderr, "error: empty --task\n");
                return 2;
            }
            SubagentSpec *sp = &specs[ntasks];
            memset(sp, 0, sizeof(*sp));
            size_t rlen_all = strlen(raw);
            const char *colon = (const char *)memchr(raw, ':', rlen_all < 26u ? rlen_all : 26u);
            bool has_role = false;
            if (colon && colon > raw) {
                has_role = true;
                for (const char *c = raw; c < colon; c++) {
                    if (!(isalnum((unsigned char)*c) || *c == '-' || *c == '_')) {
                        has_role = false;
                        break;
                    }
                }
            }
            if (has_role) {
                size_t nl = (size_t)(colon - raw);
                if (nl >= sizeof(sp->name)) nl = sizeof(sp->name) - 1u;
                memcpy(sp->name, raw, nl);
                sp->name[nl] = '\0';
                const char *ps = colon + 1;
                while (*ps == ' ' || *ps == '\t') ps++;
                size_t pl = strlen(ps);
                if (pl >= sizeof(sp->prompt)) pl = sizeof(sp->prompt) - 1u;
                memcpy(sp->prompt, ps, pl);
                sp->prompt[pl] = '\0';
            } else {
                snprintf(sp->name, sizeof(sp->name), "w%zu", ntasks + 1u);
                size_t pl = rlen_all < sizeof(sp->prompt) - 1u ? rlen_all : sizeof(sp->prompt) - 1u;
                memcpy(sp->prompt, raw, pl);
                sp->prompt[pl] = '\0';
            }
            if (!sp->prompt[0]) {
                fprintf(stderr, "error: empty --task prompt\n");
                return 2;
            }
            ntasks++;
            continue;
        }
        if (strcmp(argv[i], "--parallel") == 0 && i + 1 < argc) {
            max_par = (size_t)strtoull(argv[++i], NULL, 10);
            continue;
        }
        if (parse_common_opt(argc, argv, &i, &opts)) continue;
        fprintf(stderr, "error: unknown subagent option '%s'\n", argv[i]);
        return 2;
    }
    if (ntasks == 0) {
        fprintf(stderr, "error: at least one --task is required\n");
        return 2;
    }
    opts_finalize(&opts);
    for (size_t i = 0; i < ntasks; i++) {
        specs[i].read_only = specs[i].read_only || opts.read_only;
    }

    Store s;
    if (!store_open(&s, opts.dir)) {
        fprintf(stderr, "error: cannot open store '%s'\n", opts.dir);
        return 1;
    }
    CompactCfg ccfg;
    compact_cfg_init(&ccfg);
    ccfg.max_ctx_tokens = opts.max_ctx;
    ccfg.max_workmem_tokens = opts.max_workmem;
    ccfg.blob_threshold_bytes = opts.blob_thresh;
    compact_cfg_clamp(&ccfg);

    UiState ui;
    ui_init(&ui);
    SubagentCfg scfg;
    memset(&scfg, 0, sizeof(scfg));
    scfg.provider     = provider_name(opts.provider);
    scfg.model        = opts.model;
    scfg.effort       = opts.effort;
    scfg.url          = opts.url;
    scfg.key_env      = opts.key_env;
    scfg.store_dir    = opts.dir;
    scfg.odd_path     = opts.odd_path;
    scfg.max_ctx      = ccfg.max_ctx_tokens;
    scfg.max_workmem  = ccfg.max_workmem_tokens;
    scfg.max_parallel = max_par;
    scfg.max_steps    = opts.max_steps > 0 ? opts.max_steps : SUBAGENT_DEFAULT_STEPS;
    scfg.max_tokens   = opts.max_tokens;
    scfg.timeout_sec  = opts.timeout_explicit ? (opts.timeout_sec == 0 ? -1 : opts.timeout_sec)
                                              : SUBAGENT_DEFAULT_TIMEOUT;

    SubagentResult res[SUBAGENT_MAX_WORKERS];
    subagent_results_init(res, ntasks);
    SubagentUiState su = { .ui = &ui, .frame = 0u };
    char berr[256];
    berr[0] = '\0';
    g_cancel = 0;
    bool ran = subagent_run_batch(&scfg, specs, ntasks, &s, &ccfg, &g_cancel,
                                  ui.tty_err ? on_subagent_progress : NULL, &su,
                                  res, berr, sizeof(berr));
    ui_subagent_clear_progress(&ui);
    if (!ran) {
        fprintf(stderr, "error: %s\n", berr[0] ? berr : "subagent batch failed");
        subagent_results_free(res, ntasks);
        store_close(&s);
        return 1;
    }

    size_t ok_n = 0;
    bool any_cancel = false;
    for (size_t i = 0; i < ntasks; i++) {
        if (res[i].ok) ok_n++;
        if (res[i].cancelled) any_cancel = true;
        if (ui.tty_err) {
            ui_subagent_card(&ui, res[i].name, res[i].model, (int)res[i].state,
                             res[i].dt_ms, res[i].mem_id, res[i].blob_id,
                             res[i].output.data, res[i].err);
        }
    }
    Buf handoff;
    buf_init(&handoff);
    format_subagent_handoff(res, ntasks, &handoff);
    if (handoff.data) fputs(handoff.data, stdout);
    buf_free(&handoff);
    subagent_results_free(res, ntasks);
    store_close(&s);
    if (any_cancel || g_cancel) return 130;
    return (ok_n == ntasks) ? 0 : 1;
}

static int cmd_compact(int argc, char **argv) {
    const char *dir = ".zaiq";
    const char *odd_path = NULL;
    const char *objective = "";
    size_t max_wm = HARN_MAX_WORKMEM_CEIL;
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--dir") == 0 && i + 1 < argc) dir = argv[++i];
        else if (strcmp(argv[i], "--odd") == 0 && i + 1 < argc) odd_path = argv[++i];
        else if (strcmp(argv[i], "--objective") == 0 && i + 1 < argc) objective = argv[++i];
        else if (strcmp(argv[i], "--max-workmem") == 0 && i + 1 < argc) max_wm = (size_t)strtoull(argv[++i], NULL, 10);
    }

    Store s;
    if (!store_open(&s, dir)) {
        fprintf(stderr, "error: cannot open store '%s'\n", dir);
        return 1;
    }
    CompactCfg cfg;
    compact_cfg_init(&cfg);
    cfg.max_workmem_tokens = max_wm;
    cfg.odd_path = odd_path;
    compact_cfg_clamp(&cfg);

    TokenCalib calib;
    calib_init(&calib);
    Buf wm;
    buf_init(&wm);
    compact_build_workmem(&s, &cfg, &calib, NULL, objective, &wm);
    if (wm.data) fputs(wm.data, stdout);
    fprintf(stderr, "[compact] bytes=%zu est_tokens=%zu/%zu\n",
            wm.len, calib_est_tokens(&calib, wm.len), cfg.max_workmem_tokens);
    buf_free(&wm);
    store_close(&s);
    return 0;
}

static int cmp_u64(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a;
    uint64_t y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

static void print_lat(const char *label, uint64_t *ns, size_t n, uint64_t total_ns) {
    qsort(ns, n, sizeof(uint64_t), cmp_u64);
    double p50_us = (double)ns[n / 2u] / 1000.0;
    double p99_us = (double)ns[(n * 99u) / 100u] / 1000.0;
    double ops_s  = (double)n / ((double)total_ns / 1e9);
    printf("  %-18s n=%-6zu total=%6.2f ms  p50=%6.2f us  p99=%7.2f us  rate=%9.0f ops/s\n",
           label, n, (double)total_ns / 1e6, p50_us, p99_us, ops_s);
}

static int cmd_bench(int argc, char **argv) {
    size_t n = 10000;
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--n") == 0 && i + 1 < argc) n = (size_t)strtoull(argv[++i], NULL, 10);
    }
    if (n < 10) n = 10;
    if (n > 200000) n = 200000;

    char tmpdir[] = "/tmp/zaiq_bench_XXXXXX";
    if (!mkdtemp(tmpdir)) {
        fprintf(stderr, "error: mkdtemp failed\n");
        return 1;
    }

    Store s;
    if (!store_open(&s, tmpdir)) {
        fprintf(stderr, "error: store_open failed\n");
        return 1;
    }

    uint64_t *lats = (uint64_t *)malloc(n * sizeof(uint64_t));
    uint64_t *ids  = (uint64_t *)malloc(n * sizeof(uint64_t));
    printf("zaiq bench (tmpdir=%s, n=%zu)\n", tmpdir, n);

    uint64_t tot0 = now_mono_ns();
    for (size_t i = 0; i < n; i++) {
        char key[32], title[64], body[160];
        snprintf(key, sizeof(key), "k-%zu", i);
        snprintf(title, sizeof(title), "Decision record %zu for hot index", i);
        snprintf(body, sizeof(body), "Pointer-indexed payload %zu validating O(1) pread lookup latency and deterministic compaction.", i);
        uint64_t t0 = now_mono_ns();
        ids[i] = store_mem_put(&s, MEM_KIND_DECISION, key, title, body, "odd/tasks/bench.md", (i % 50u) == 0u);
        lats[i] = now_mono_ns() - t0;
    }
    print_lat("mem_put", lats, n, now_mono_ns() - tot0);

    Buf raw;
    buf_init(&raw);
    tot0 = now_mono_ns();
    for (size_t i = 0; i < n; i++) {
        uint64_t idx = (i * 2654435761u) % n;
        buf_clear(&raw);
        uint64_t t0 = now_mono_ns();
        store_mem_get_raw(&s, ids[idx], &raw);
        lats[i] = now_mono_ns() - t0;
    }
    print_lat("mem_get (pread)", lats, n, now_mono_ns() - tot0);
    buf_free(&raw);

    size_t find_n = 200;
    uint64_t hits[16];
    tot0 = now_mono_ns();
    for (size_t i = 0; i < find_n; i++) {
        uint64_t t0 = now_mono_ns();
        store_mem_find(&s, "999", false, hits, 16);
        lats[i] = now_mono_ns() - t0;
    }
    print_lat("mem_find (mmap)", lats, find_n, now_mono_ns() - tot0);

    uint64_t rb0 = now_mono_ns();
    store_mem_rebuild(&s);
    uint64_t rb_ns = now_mono_ns() - rb0;
    printf("  %-18s n=%-6zu total=%6.2f ms\n", "mem_rebuild", n, (double)rb_ns / 1e6);

    CompactCfg cfg;
    compact_cfg_init(&cfg);
    TokenCalib calib;
    calib_init(&calib);
    TurnList turns;
    turns_init(&turns);
    for (size_t i = 0; i < 120; i++) {
        char sum[64];
        snprintf(sum, sizeof(sum), "[T%zu] shell_exec ok -> B%zu", i + 1, i + 1);
        turns_push(&turns, TURN_TOOL, "sample", sum, (i == 0), i + 1, "c1", "shell_exec", NULL);
    }

    size_t cn = 500;
    Buf wm;
    buf_init(&wm);
    tot0 = now_mono_ns();
    for (size_t i = 0; i < cn; i++) {
        buf_clear(&wm);
        uint64_t t0 = now_mono_ns();
        compact_build_workmem(&s, &cfg, &calib, &turns, "benchmark deterministic <=5K compaction", &wm);
        lats[i] = now_mono_ns() - t0;
    }
    print_lat("compact_workmem", lats, cn, now_mono_ns() - tot0);
    printf("  workmem_bytes=%zu est_tokens=%zu/%zu\n",
           wm.len, calib_est_tokens(&calib, wm.len), cfg.max_workmem_tokens);

    buf_free(&wm);
    turns_free(&turns);
    store_close(&s);
    free(lats);
    free(ids);

    char p[4096];
    const char *files[] = { "mem.jsonl", "mem.idx", "blobs.log", "blobs.idx" };
    for (size_t i = 0; i < 4; i++) {
        if (path_join(p, sizeof(p), tmpdir, files[i])) unlink(p);
    }
    rmdir(tmpdir);
    return 0;
}

static int cmd_skills(int argc, char **argv) {
    ExtRegistry reg;
    ext_init(&reg);
    (void)ext_discover(&reg, NULL);

    const char *sub = (argc >= 1) ? argv[0] : "list";
    if (strcmp(sub, "list") == 0 || strcmp(sub, "find") == 0) {
        const char *q = (strcmp(sub, "find") == 0 && argc >= 2) ? argv[1] : "";
        Buf out;
        buf_init(&out);
        ext_tool_find(&reg, q, 50, &out);
        printf("%s\n", out.data ? out.data : "");
        buf_free(&out);
        ext_free(&reg);
        return 0;
    }
    if (strcmp(sub, "read") == 0) {
        if (argc < 2) {
            fprintf(stderr, "usage: zaiq skills read <name>\n");
            ext_free(&reg);
            return 2;
        }
        const ExtSkill *sk = ext_find_skill(&reg, argv[1]);
        if (!sk) {
            fprintf(stderr, "error: skill '%s' not found\n", argv[1]);
            ext_free(&reg);
            return 1;
        }
        Buf out;
        buf_init(&out);
        char err[256];
        bool ok = ext_read_skill_body(sk, NULL, NULL, &out, NULL, err, sizeof(err));
        if (ok) printf("%s\n", out.data ? out.data : "");
        else fprintf(stderr, "error: %s\n", err);
        buf_free(&out);
        ext_free(&reg);
        return ok ? 0 : 1;
    }
    fprintf(stderr, "usage: zaiq skills [list | find <query> | read <name>]\n");
    ext_free(&reg);
    return 2;
}

static int cmd_plugin(int argc, char **argv) {
    ExtRegistry reg;
    ext_init(&reg);
    (void)ext_discover(&reg, NULL);

    const char *sub = (argc >= 1) ? argv[0] : "list";
    if (strcmp(sub, "list") == 0) {
        if (reg.plugin_len == 0) {
            puts("no plugins discovered");
        } else {
            for (size_t i = 0; i < reg.plugin_len; i++) {
                const ExtPlugin *pl = &reg.plugins[i];
                printf("%-24s %-8s [%s/%s]%s%s%s  %s\n",
                       pl->name, pl->enabled ? "enabled" : "disabled",
                       pl->scope == EXT_SCOPE_PROJECT ? "proj" : "glob",
                       pl->ecosystem,
                       pl->has_skills ? " skills" : "",
                       pl->has_mcp ? " mcp" : "",
                       pl->has_rules ? " rules" : "",
                       pl->dir_path);
            }
        }
        ext_free(&reg);
        return 0;
    }
    if (strcmp(sub, "enable") == 0 || strcmp(sub, "disable") == 0) {
        if (argc < 2) {
            fprintf(stderr, "usage: zaiq plugin %s <name>\n", sub);
            ext_free(&reg);
            return 2;
        }
        char err[256];
        bool en = (sub[0] == 'e');
        bool ok = ext_plugin_set_enabled(&reg, argv[1], en, err, sizeof(err));
        if (ok) printf("plugin '%s' %s\n", argv[1], en ? "enabled" : "disabled");
        else fprintf(stderr, "error: %s\n", err);
        ext_free(&reg);
        return ok ? 0 : 1;
    }
    if (strcmp(sub, "install") == 0) {
        if (argc < 2) {
            fprintf(stderr, "usage: zaiq plugin install <git-url>\n");
            ext_free(&reg);
            return 2;
        }
        char name[96], err[256];
        bool ok = ext_plugin_install_git(&reg, argv[1], name, sizeof(name), err, sizeof(err));
        if (ok) printf("installed plugin '%s' into ~/.zaiq/plugins/%s\n", name, name);
        else fprintf(stderr, "error: %s\n", err);
        ext_free(&reg);
        return ok ? 0 : 1;
    }
    fprintf(stderr, "usage: zaiq plugin [list | enable <name> | disable <name> | install <git-url>]\n");
    ext_free(&reg);
    return 2;
}

static int cmd_mcp(int argc, char **argv) {
    const char *dir = ".zaiq";
    const char *pos[8];
    size_t npos = 0;
    bool read_only = false;
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--dir") == 0 && i + 1 < argc) {
            dir = argv[++i];
        } else if (strcmp(argv[i], "--ro") == 0 || strcmp(argv[i], "--read-only") == 0) {
            read_only = true;
        } else if (npos < 8u) {
            pos[npos++] = argv[i];
        }
    }
    const char *sub = npos > 0 ? pos[0] : "list";

    ExtRegistry reg;
    ext_init(&reg);
    (void)ext_discover(&reg, NULL);
    McpPool pool;
    mcp_init(&pool);
    (void)mcp_load_from_ext(&pool, &reg, dir);

    int rc = 0;
    if (strcmp(sub, "list") == 0) {
        Buf out;
        buf_init(&out);
        bool err = false;
        mcp_tool_list(&pool, NULL, NULL, false, &g_cancel, &out, &err);
        printf("%s\n", out.data ? out.data : "");
        buf_free(&out);
    } else if (strcmp(sub, "tools") == 0) {
        const char *sv = npos > 1 ? pos[1] : NULL;
        const char *q  = npos > 2 ? pos[2] : NULL;
        Buf out;
        buf_init(&out);
        bool err = false;
        mcp_tool_list(&pool, sv, q ? q : (sv ? NULL : ""), false, &g_cancel, &out, &err);
        printf("%s\n", out.data ? out.data : "");
        buf_free(&out);
        rc = err ? 1 : 0;
    } else if (strcmp(sub, "trust") == 0) {
        const char *sv = npos > 1 ? pos[1] : NULL;
        char err[256];
        if (mcp_trust_project(&pool, sv, err, sizeof(err))) {
            printf("trusted project MCP %s\n", sv ? sv : "servers");
        } else {
            fprintf(stderr, "error: %s\n", err);
            rc = 1;
        }
    } else if (strcmp(sub, "refresh") == 0) {
        const char *sv = npos > 1 ? pos[1] : NULL;
        size_t ok_n = 0;
        for (size_t i = 0; i < pool.len; i++) {
            McpServer *s = &pool.servers[i];
            if (sv && strcasecmp(s->name, sv) != 0) continue;
            if (!sv && (s->disabled || !s->trusted)) continue;
            char err[256];
            if (mcp_refresh_server(&pool, s, &g_cancel, err, sizeof(err))) ok_n++;
            else { fprintf(stderr, "error: %s\n", err); rc = 1; }
        }
        printf("refreshed %zu MCP server(s)\n", ok_n);
    } else if (strcmp(sub, "call") == 0) {
        if (npos < 3) {
            fprintf(stderr, "usage: zaiq mcp call <server> <tool> [json-args] [--ro] [--dir D]\n");
            rc = 2;
        } else {
            Store st;
            CompactCfg ccfg;
            compact_cfg_init(&ccfg);
            bool has_st = store_open(&st, dir);
            Buf out;
            buf_init(&out);
            uint64_t bid = 0;
            bool is_err = false;
            mcp_tool_call(&pool, pos[1], pos[2], npos > 3 ? pos[3] : NULL,
                          read_only, false, has_st ? &st : NULL, &ccfg,
                          &g_cancel, &out, &bid, &is_err);
            printf("%s\n", out.data ? out.data : "");
            buf_free(&out);
            if (has_st) store_close(&st);
            rc = is_err ? 1 : 0;
        }
    } else {
        fprintf(stderr, "usage: zaiq mcp [list | tools [server] [query] | call <server> <tool> [json] | trust [server] | refresh [server]]\n");
        rc = 2;
    }

    mcp_free(&pool);
    ext_free(&reg);
    return rc;
}

int main(int argc, char **argv) {
    signal(SIGPIPE, SIG_IGN);
    install_sigint_handler();
    if (argc < 2) return cmd_chat(0, NULL);
    const char *cmd = argv[1];
    if (strcmp(cmd, "--help") == 0 || strcmp(cmd, "-h") == 0 || strcmp(cmd, "help") == 0) {
        print_usage();
        return 0;
    }
    if (strcmp(cmd, "--version") == 0 || strcmp(cmd, "-V") == 0 || strcmp(cmd, "version") == 0) {
        printf("zaiq %s\n", ZAIQ_VERSION);
        return 0;
    }
    if (strcmp(cmd, "chat") == 0)     return cmd_chat(argc - 2, argv + 2);
    if (strcmp(cmd, "goal") == 0)     return cmd_goal(argc - 2, argv + 2);
    if (strcmp(cmd, "subagent") == 0 || strcmp(cmd, "agents") == 0) return cmd_subagent(argc - 2, argv + 2);
    if (strcmp(cmd, "skills") == 0 || strcmp(cmd, "skill") == 0) return cmd_skills(argc - 2, argv + 2);
    if (strcmp(cmd, "plugin") == 0 || strcmp(cmd, "plugins") == 0) return cmd_plugin(argc - 2, argv + 2);
    if (strcmp(cmd, "mcp") == 0)      return cmd_mcp(argc - 2, argv + 2);
    if (strcmp(cmd, "mem") == 0)      return cmd_mem(argc - 2, argv + 2);
    if (strcmp(cmd, "blob") == 0)    return cmd_blob(argc - 2, argv + 2);
    if (strcmp(cmd, "compact") == 0) return cmd_compact(argc - 2, argv + 2);
    if (strcmp(cmd, "bench") == 0)   return cmd_bench(argc - 2, argv + 2);
    if (cmd[0] == '-') return cmd_chat(argc - 1, argv + 1);
    fprintf(stderr, "error: unknown command '%s' (try zaiq --help)\n", cmd);
    return 2;
}
