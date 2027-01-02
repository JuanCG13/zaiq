#include "agy.h"
#include "browser.h"
#include "codex.h"
#include "compact.h"
#include "core.h"
#include "ext.h"
#include "http.h"
#include "image.h"
#include "json.h"
#include "mcp.h"
#include "migrate.h"
#include "odd.h"
#include "cron.h"
#include "codegraph.h"
#include "desktop.h"
#include "docs.h"
#include "refine.h"
#include "rlm.h"
#include "session.h"
#include "store.h"
#include "subagent.h"
#include "tools.h"
#include "ui.h"
#include "web.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/wait.h>
#ifdef __linux__
#include <sys/syscall.h>
#endif
#include <unistd.h>

extern char **environ;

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

static const char *DEFAULT_SYSTEM_FAST =
    "You are a concise, disciplined coding agent running inside the C11 ZaiQ harness.\n"
    "Rules:\n"
    "- Memory is pointer-indexed: do not ask for dumps. Use mem_find / mem_get(id) for details.\n"
    "- Large tool outputs are externalized to B<id>; use blob_get(id, offset, max_bytes) to inspect slices.\n"
    "- Record key decisions, bug root causes, and discoveries with mem_put (pin invariants).\n"
    "- Prefer read_range over reading huge files whole.\n"
    "- Never create untracked workflow notes or modify unrelated repository files.";

#define OPENAI_DEFAULT_MODEL         "gpt-5"
#define OPENAI_DEFAULT_URL           "https://api.openai.com/v1/chat/completions"
#define OPENROUTER_DEFAULT_MODEL     "deepseek/deepseek-v4.1-flash-1214"
#define OPENROUTER_DEFAULT_URL       "https://openrouter.ai/api/v1/chat/completions"
#define CUSTOM_DEFAULT_URL           "http://127.0.0.1:11434/v1/chat/completions"
#define CUSTOM_DEFAULT_MODEL         "qwen2.5-coder:14b"
#define AGY_DEFAULT_IDLE_TIMEOUT_SEC 600

typedef enum {
    PROVIDER_AGY = 0,
    PROVIDER_CODEX,
    PROVIDER_OPENAI,
    PROVIDER_OPENROUTER,
    PROVIDER_CUSTOM
} ProviderKind;

typedef struct {
    const char *name;
    const char *url;
    const char *model;
    const char *key_env;
    const char *desc;
} OpenAiPreset;

static const OpenAiPreset OPENAI_PRESETS[] = {
    { "groq",      "https://api.groq.com/openai/v1/chat/completions",        "llama-3.3-70b-versatile",               "GROQ_API_KEY",      "Groq LPU OpenAI-compatible API" },
    { "deepseek",  "https://api.deepseek.com/v1/chat/completions",           "deepseek-chat",                         "DEEPSEEK_API_KEY",  "DeepSeek direct API" },
    { "together",  "https://api.together.xyz/v1/chat/completions",           "meta-llama/Llama-3.3-70B-Instruct-Turbo", "TOGETHER_API_KEY", "Together AI" },
    { "fireworks", "https://api.fireworks.ai/inference/v1/chat/completions", "accounts/fireworks/models/deepseek-v3p1", "FIREWORKS_API_KEY", "Fireworks AI" },
    { "xai",       "https://api.x.ai/v1/chat/completions",                   "grok-3",                                "XAI_API_KEY",       "xAI Grok API" },
    { "mistral",   "https://api.mistral.ai/v1/chat/completions",             "mistral-large-latest",                  "MISTRAL_API_KEY",   "Mistral AI" },
    { "ollama",    "http://127.0.0.1:11434/v1/chat/completions",             "qwen2.5-coder:14b",                     "",                  "Local Ollama server (no API key needed)" },
    { "strata",    "http://127.0.0.1:8004/v1/chat/completions",              "qwen4-fable5-strata",                   "STRATA_API_KEY",    "Local Colab L4 Strata Qwen4-35B proxy (127.0.0.1:8004)" },
};
#define OPENAI_PRESET_COUNT (sizeof(OPENAI_PRESETS) / sizeof(OPENAI_PRESETS[0]))

static const OpenAiPreset *find_openai_preset(const char *name) {
    if (!name || !name[0]) return NULL;
    for (size_t i = 0; i < OPENAI_PRESET_COUNT; i++) {
        if (strcasecmp(OPENAI_PRESETS[i].name, name) == 0) return &OPENAI_PRESETS[i];
    }
    return NULL;
}

static bool provider_is_http(ProviderKind p) {
    return p == PROVIDER_OPENAI || p == PROVIDER_OPENROUTER || p == PROVIDER_CUSTOM;
}

static const char *provider_name(ProviderKind p) {
    switch (p) {
        case PROVIDER_CODEX:      return "codex";
        case PROVIDER_OPENAI:     return "openai";
        case PROVIDER_OPENROUTER: return "openrouter";
        case PROVIDER_CUSTOM:     return "custom";
        case PROVIDER_AGY:
        default:                  return "agy";
    }
}

static bool parse_provider(const char *s, ProviderKind *out) {
    if (!s || !s[0]) return false;
    if (strcasecmp(s, "agy") == 0 || strcasecmp(s, "antigravity") == 0) {
        *out = PROVIDER_AGY;
        return true;
    }
    if (strcasecmp(s, "codex") == 0 || strcasecmp(s, "openai-device") == 0 ||
        strcasecmp(s, "openai-codex") == 0 || strcasecmp(s, "chatgpt") == 0) {
        *out = PROVIDER_CODEX;
        return true;
    }
    if (strcasecmp(s, "openai") == 0) {
        *out = PROVIDER_OPENAI;
        return true;
    }
    if (strcasecmp(s, "openrouter") == 0 || strcasecmp(s, "or") == 0) {
        *out = PROVIDER_OPENROUTER;
        return true;
    }
    if (strcasecmp(s, "custom") == 0 || strcasecmp(s, "openai-compatible") == 0 ||
        strcasecmp(s, "compat") == 0 || strcasecmp(s, "http") == 0 || strcasecmp(s, "local") == 0) {
        *out = PROVIDER_CUSTOM;
        return true;
    }
    return false;
}

static const char *provider_default_model(ProviderKind p) {
    switch (p) {
        case PROVIDER_CODEX:      return CODEX_DEFAULT_MODEL;
        case PROVIDER_OPENAI:     return OPENAI_DEFAULT_MODEL;
        case PROVIDER_OPENROUTER: return OPENROUTER_DEFAULT_MODEL;
        case PROVIDER_CUSTOM:     return CUSTOM_DEFAULT_MODEL;
        case PROVIDER_AGY:
        default:                  return AGY_DEFAULT_MODEL;
    }
}

static const char *provider_default_url(ProviderKind p) {
    switch (p) {
        case PROVIDER_OPENAI:     return OPENAI_DEFAULT_URL;
        case PROVIDER_OPENROUTER: return OPENROUTER_DEFAULT_URL;
        case PROVIDER_CUSTOM:     return CUSTOM_DEFAULT_URL;
        case PROVIDER_CODEX:
        case PROVIDER_AGY:
        default:                  return "";
    }
}

static void zero_secret_buf(char *buf, size_t len) {
    volatile unsigned char *p = (volatile unsigned char *)buf;
    while (len--) *p++ = 0;
}

static bool valid_env_var_name(const char *s) {
    if (!s || !s[0]) return false;
    size_t len = strlen(s);
    if (len >= 128u) return false;
    if (!(isalpha((unsigned char)s[0]) || s[0] == '_')) return false;
    for (size_t i = 1; i < len; i++) {
        if (!(isalnum((unsigned char)s[i]) || s[i] == '_')) return false;
    }
    return true;
}

static bool is_loopback_http_url(const char *url) {
    if (!url) return false;
    return strncmp(url, "http://127.0.0.1:", 17u) == 0 ||
           strncmp(url, "http://127.0.0.1/", 17u) == 0 ||
           strncmp(url, "http://localhost:", 17u) == 0 ||
           strncmp(url, "http://localhost/", 17u) == 0 ||
           strncmp(url, "http://[::1]:", 13u) == 0 ||
           strncmp(url, "http://[::1]/", 13u) == 0;
}

static bool https_host_equals(const char *url, const char *host) {
    if (!url || !host || strncmp(url, "https://", 8u) != 0) return false;
    const char *h = url + 8;
    size_t hlen = strlen(host);
    if (strncasecmp(h, host, hlen) != 0) return false;
    const char *after = h + hlen;
    if (*after == '/' || *after == '\0') return true;
    if (strncmp(after, ":443", 4u) == 0 && (after[4] == '/' || after[4] == '\0')) return true;
    return false;
}

static ProviderKind infer_provider_from_url(const char *url) {
    if (https_host_equals(url, "api.openai.com")) return PROVIDER_OPENAI;
    if (https_host_equals(url, "openrouter.ai"))  return PROVIDER_OPENROUTER;
    return PROVIDER_CUSTOM;
}

static bool resolve_provider_api_key(const char *home_dir, ProviderKind p,
                                     const char *active_url, const char *saved_custom_url,
                                     const char *key_env, bool key_env_explicit,
                                     char *out, size_t out_cap,
                                     char *src_out, size_t src_cap) {
    if (out && out_cap > 0) out[0] = '\0';
    if (src_out && src_cap > 0) copy_single_line_utf8(src_out, src_cap, "none", 4u);
    if (!provider_is_http(p)) return false;

    const char *env_val = NULL;
    const char *env_name = NULL;
    bool loopback = is_loopback_http_url(active_url);
    bool custom_url_matches = (p != PROVIDER_CUSTOM) || !active_url || !active_url[0] ||
                              (saved_custom_url && saved_custom_url[0] && strcmp(active_url, saved_custom_url) == 0);

    if (key_env_explicit && key_env && key_env[0]) {
        env_val = getenv(key_env);
        if (env_val && env_val[0]) env_name = key_env;
    } else {
        if (p == PROVIDER_CUSTOM && key_env && key_env[0] && custom_url_matches) {
            env_val = getenv(key_env);
            if (env_val && env_val[0]) env_name = key_env;
        }
        if (!env_name && !loopback) {
            const char *cands[3] = { NULL, NULL, NULL };
            if (p == PROVIDER_OPENAI) {
                cands[0] = "OPENAI_API_KEY";
                cands[1] = "ZAIQ_API_KEY";
            } else if (p == PROVIDER_OPENROUTER) {
                cands[0] = "OPENROUTER_API_KEY";
                cands[1] = "ZAIQ_API_KEY";
            } else {
                cands[0] = "ZAIQ_API_KEY";
            }
            for (int i = 0; cands[i]; i++) {
                const char *v = getenv(cands[i]);
                if (v && v[0]) { env_val = v; env_name = cands[i]; break; }
            }
        }
    }

    if (env_name && env_val && env_val[0]) {
        size_t len = strlen(env_val);
        if (out && out_cap > 0) {
            if (len >= out_cap) return false;
            memcpy(out, env_val, len + 1u);
        }
        if (src_out && src_cap > 0) snprintf(src_out, src_cap, "env:%s", env_name);
        return true;
    }

    /* Do not send saved custom secrets to unrelated ad-hoc --url targets or default localhost Ollama. */
    if (!key_env_explicit && custom_url_matches) {
        if (ext_secret_get(home_dir, provider_name(p), out, out_cap)) {
            if (src_out && src_cap > 0) copy_single_line_utf8(src_out, src_cap, "~/.zaiq/secrets.json", 20u);
            return true;
        }
    }
    return false;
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
static const char *const OPENAI_MODEL_IDS[] = {
    "gpt-5",
    "gpt-5-mini",
    "o3",
    "o4-mini",
    "gpt-4.1",
    "gpt-4.1-mini",
};
static const char *const OPENAI_MODEL_DESCS[] = {
    "OpenAI GPT-5 (default, flagship reasoning + coding)",
    "OpenAI GPT-5 Mini (fast, cost-efficient)",
    "OpenAI o3 (deep reasoning)",
    "OpenAI o4-mini (fast reasoning)",
    "OpenAI GPT-4.1 (1M-trained coding workhorse)",
    "OpenAI GPT-4.1 Mini (lightweight)",
};
static const char *const CODEX_MODEL_IDS[] = {
    "gpt-5.3-codex",
    "gpt-5.2-codex",
    "gpt-5.1-codex-max",
    "gpt-5.1-codex-mini",
    "gpt-5",
};
static const char *const CODEX_MODEL_DESCS[] = {
    "GPT-5.3 Codex (default, agentic coding)",
    "GPT-5.2 Codex",
    "GPT-5.1 Codex Max (long-horizon)",
    "GPT-5.1 Codex Mini (fastest)",
    "OpenAI GPT-5",
};
static const char *const PROVIDER_IDS[] = {
    "openai",
    "openrouter",
    "custom",
    "codex",
    "agy",
};
static const char *const PROVIDER_DESCS[] = {
    "OpenAI API (api.openai.com · OPENAI_API_KEY or /auth)",
    "OpenRouter API (openrouter.ai · OPENROUTER_API_KEY or /auth)",
    "Any OpenAI-compatible API (Groq, DeepSeek, Ollama, vLLM, --url)",
    "OpenAI Codex Device Code (codex login --device-auth)",
    "Local Antigravity CLI adapter (agy)",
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

typedef enum {
    RLM_VERIFY_MODE_OFF = 0,
    RLM_VERIFY_MODE_ALWAYS = 1,
    RLM_VERIFY_MODE_AUTO = 2
} RlmVerifyMode;

static const char *rlm_verify_mode_str(RlmVerifyMode m) {
    switch (m) {
        case RLM_VERIFY_MODE_ALWAYS: return "always";
        case RLM_VERIFY_MODE_AUTO:   return "auto";
        default:                     return "off";
    }
}

static bool parse_rlm_verify_mode(const char *s, RlmVerifyMode *out) {
    if (!s || !out) return false;
    if (strcasecmp(s, "always") == 0 || strcasecmp(s, "on") == 0 ||
        strcasecmp(s, "true") == 0 || strcmp(s, "1") == 0) {
        *out = RLM_VERIFY_MODE_ALWAYS;
        return true;
    }
    if (strcasecmp(s, "auto") == 0 || strcasecmp(s, "adaptive") == 0) {
        *out = RLM_VERIFY_MODE_AUTO;
        return true;
    }
    if (strcasecmp(s, "off") == 0 || strcasecmp(s, "none") == 0 ||
        strcasecmp(s, "false") == 0 || strcmp(s, "0") == 0) {
        *out = RLM_VERIFY_MODE_OFF;
        return true;
    }
    return false;
}

typedef struct {
    ProviderKind provider;
    bool         provider_explicit;
    bool         url_explicit;
    bool         model_explicit;
    bool         key_env_explicit;
    bool         timeout_explicit;
    const char  *url;
    char         url_norm_buf[512];
    const char  *model;
    const char  *effort;
    char         saved_model_buf[256];
    char         saved_effort_buf[16];
    char         saved_key_env_buf[128];
    const char  *key_env;
    const char  *dir;
    const char  *session_id;
    const char  *image_path;
    const char  *odd_path;
    OddMode      odd_mode;
    bool         odd_mode_explicit;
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
    int          max_wall_sec;
    bool         resume;
    bool         thinking;
    bool         verbose;
    bool         read_only;
    bool         rlm_mode;
    RlmVerifyMode rlm_verify_mode;
    bool         rlm_verify_explicit;
    bool         harness_ro;
} CliOpts;

typedef struct {
    Store        store;
    Store        gstore;
    bool         has_gstore;
    char         project_id[48];
    Session      sess;
    AgySession   agy;
    CodexSession codex;
    ProviderKind provider;
    UiState      ui;
    UiSteer      steer;
    CompactCfg   cfg;
    TokenCalib   calib;
    TurnList     turns;
    CompactStats last_stats;
    char         objective[512];
    char         odd_buf[4096];
    char         url_buf[512];
    char         key_env_buf[128];
    bool         key_env_explicit;
    char         model_buf[256];
    char         effort_buf[16];
    uint64_t     total_in_tok;
    uint64_t     total_out_tok;
    uint32_t     goal_iters;
    uint32_t     goal_steps;
    uint32_t     goal_rlm_calls;
    uint32_t     goal_mut_tools;
    uint32_t     goal_tool_errs;
    uint64_t     goal_t0_ns;
    bool         wall_warn_65;
    bool         wall_warn_85;
    bool         thinking;
    bool         dirty_session;
    bool         recovered_interrupted;
    HarnImageList images;
    ExtRegistry    ext;
    McpPool        mcp;
    BrowserSession browser;
    OddEngine      odd;
    RlmSession     rlm;
    bool           rlm_mode;
    RlmVerifyMode  rlm_verify_mode;
    bool           harness_ro;
} RuntimeState;

typedef struct {
    ExtUserPrefs prefs;
    char         brave_key[1024];
    char         tavily_key[1024];
} WebRuntimeSecrets;

static void web_cfg_populate(const char *home_dir, const char *store_dir,
                             WebRuntimeSecrets *sec, WebCfg *wcfg) {
    memset(sec, 0, sizeof(*sec));
    web_cfg_init(wcfg, store_dir);
    (void)ext_prefs_load(home_dir, &sec->prefs);
    if (sec->prefs.searxng_url[0]) wcfg->searxng_url = sec->prefs.searxng_url;
    if (sec->prefs.browser_prefer[0]) wcfg->browser_prefer = sec->prefs.browser_prefer;
    if (ext_secret_get(home_dir, "brave", sec->brave_key, sizeof(sec->brave_key))) {
        wcfg->brave_key = sec->brave_key;
    }
    if (ext_secret_get(home_dir, "tavily", sec->tavily_key, sizeof(sec->tavily_key))) {
        wcfg->tavily_key = sec->tavily_key;
    }
}

static void web_secrets_wipe(WebRuntimeSecrets *sec) {
    zero_secret_buf(sec->brave_key, sizeof(sec->brave_key));
    zero_secret_buf(sec->tavily_key, sizeof(sec->tavily_key));
}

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

static int parse_nonneg_int_clamped(const char *s, int max_val) {
    if (!s || !s[0]) return 0;
    errno = 0;
    char *end = NULL;
    long long v = strtoll(s, &end, 10);
    if (errno == ERANGE || end == s || v <= 0) return (v > 0 && errno == ERANGE) ? max_val : 0;
    if (v > (long long)max_val) return max_val;
    return (int)v;
}

static void opts_init(CliOpts *o) {
    memset(o, 0, sizeof(*o));
    const char *env_prov = getenv("ZAIQ_PROVIDER");
    const char *env_url  = getenv("ZAIQ_URL");
    const char *env_mod  = getenv("ZAIQ_MODEL");
    const char *oa_key   = getenv("OPENAI_API_KEY");
    const char *or_key   = getenv("OPENROUTER_API_KEY");
    const char *env_agy  = getenv("ZAIQ_AGY_BIN");
    const char *agy_bin  = (env_agy && env_agy[0]) ? env_agy : "agy";
    const char *codex_bin = codex_bin_name();
    o->provider = PROVIDER_OPENROUTER;
    ExtUserPrefs prefs;
    memset(&prefs, 0, sizeof(prefs));
    (void)ext_prefs_load(NULL, &prefs);
    if (env_prov && env_prov[0]) {
        ProviderKind pk;
        if (!parse_provider(env_prov, &pk)) {
            fprintf(stderr, "error: invalid ZAIQ_PROVIDER '%s' (use openai|openrouter|custom|codex|agy)\n", env_prov);
            exit(2);
        }
        o->provider = pk;
        o->provider_explicit = true;
    } else if (env_url && env_url[0]) {
        o->provider = PROVIDER_CUSTOM;
        o->url_explicit = true;
    } else if (prefs.provider[0]) {
        ProviderKind pk;
        if (parse_provider(prefs.provider, &pk)) {
            if (pk == PROVIDER_AGY && !bin_in_path(agy_bin)) {
                o->provider = (oa_key && oa_key[0]) ? PROVIDER_OPENAI : PROVIDER_OPENROUTER;
            } else if (pk == PROVIDER_CODEX && !bin_in_path(codex_bin)) {
                o->provider = (oa_key && oa_key[0]) ? PROVIDER_OPENAI : PROVIDER_OPENROUTER;
            } else {
                o->provider = pk;
            }
        } else if (bin_in_path(agy_bin)) {
            o->provider = PROVIDER_AGY;
        }
    } else if (bin_in_path(agy_bin)) {
        o->provider = PROVIDER_AGY;
    } else if ((oa_key && oa_key[0]) || ext_secret_get(NULL, "openai", NULL, 0)) {
        o->provider = PROVIDER_OPENAI;
    } else if ((or_key && or_key[0]) || ext_secret_get(NULL, "openrouter", NULL, 0)) {
        o->provider = PROVIDER_OPENROUTER;
    } else if (bin_in_path(codex_bin)) {
        o->provider = PROVIDER_CODEX;
    }
    o->url         = (env_url && env_url[0]) ? env_url : NULL;
    o->model       = (env_mod && env_mod[0]) ? env_mod : NULL;
    o->key_env     = NULL;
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
    const char *env_wall = getenv("ZAIQ_MAX_WALL_SEC");
    o->max_wall_sec = parse_nonneg_int_clamped(env_wall, 86400 * 7);
}

static void opts_finalize(CliOpts *o) {
    ExtUserPrefs prefs;
    memset(&prefs, 0, sizeof(prefs));
    (void)ext_prefs_load(NULL, &prefs);

    char saved_custom_norm[512];
    saved_custom_norm[0] = '\0';
    if (prefs.custom_url[0]) {
        (void)ext_normalize_chat_url(prefs.custom_url, saved_custom_norm, sizeof(saved_custom_norm));
    }

    if (o->url && o->url[0]) {
        if (!ext_normalize_chat_url(o->url, o->url_norm_buf, sizeof(o->url_norm_buf))) {
            fprintf(stderr, "error: invalid --url '%s' (expected http:// or https:// URL)\n", o->url);
            exit(2);
        }
        o->url = o->url_norm_buf;
        if (!o->provider_explicit) {
            o->provider = infer_provider_from_url(o->url);
        }
    } else if (o->provider == PROVIDER_CUSTOM) {
        if (saved_custom_norm[0]) {
            copy_single_line_utf8(o->url_norm_buf, sizeof(o->url_norm_buf),
                                  saved_custom_norm, strlen(saved_custom_norm));
            o->url = o->url_norm_buf;
        } else {
            o->url = CUSTOM_DEFAULT_URL;
        }
    } else {
        o->url = provider_default_url(o->provider);
    }

    bool inherit_custom_env = (!o->url_explicit) ||
                              (saved_custom_norm[0] && o->url && strcmp(o->url, saved_custom_norm) == 0);
    if (!o->key_env_explicit && o->provider == PROVIDER_CUSTOM && inherit_custom_env &&
        prefs.custom_key_env[0] && valid_env_var_name(prefs.custom_key_env)) {
        copy_single_line_utf8(o->saved_key_env_buf, sizeof(o->saved_key_env_buf),
                              prefs.custom_key_env, strlen(prefs.custom_key_env));
        o->key_env = o->saved_key_env_buf;
    }

    if (!o->model || !o->model[0]) {
        const char *saved = NULL;
        switch (o->provider) {
            case PROVIDER_AGY:        saved = prefs.agy_model; break;
            case PROVIDER_CODEX:      saved = prefs.codex_model; break;
            case PROVIDER_OPENAI:     saved = prefs.openai_model; break;
            case PROVIDER_OPENROUTER: saved = prefs.openrouter_model; break;
            case PROVIDER_CUSTOM:     saved = prefs.custom_model; break;
        }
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
    switch (rt->provider) {
        case PROVIDER_AGY:
            copy_single_line_utf8(prefs.agy_model, sizeof(prefs.agy_model),
                                  rt->model_buf, strlen(rt->model_buf));
            copy_single_line_utf8(prefs.effort, sizeof(prefs.effort),
                                  rt->effort_buf, strlen(rt->effort_buf));
            break;
        case PROVIDER_CODEX:
            copy_single_line_utf8(prefs.codex_model, sizeof(prefs.codex_model),
                                  rt->model_buf, strlen(rt->model_buf));
            break;
        case PROVIDER_OPENAI:
            copy_single_line_utf8(prefs.openai_model, sizeof(prefs.openai_model),
                                  rt->model_buf, strlen(rt->model_buf));
            break;
        case PROVIDER_OPENROUTER:
            copy_single_line_utf8(prefs.openrouter_model, sizeof(prefs.openrouter_model),
                                  rt->model_buf, strlen(rt->model_buf));
            break;
        case PROVIDER_CUSTOM: {
            char old_norm[512], new_norm[512];
            old_norm[0] = '\0';
            new_norm[0] = '\0';
            if (prefs.custom_url[0]) {
                (void)ext_normalize_chat_url(prefs.custom_url, old_norm, sizeof(old_norm));
            }
            if (rt->url_buf[0]) {
                (void)ext_normalize_chat_url(rt->url_buf, new_norm, sizeof(new_norm));
            }
            if (new_norm[0] && old_norm[0] && strcmp(old_norm, new_norm) != 0) {
                (void)ext_secret_clear(rt->ext.home_dir, "custom", NULL, 0);
            }
            copy_single_line_utf8(prefs.custom_model, sizeof(prefs.custom_model),
                                  rt->model_buf, strlen(rt->model_buf));
            if (rt->url_buf[0]) {
                copy_single_line_utf8(prefs.custom_url, sizeof(prefs.custom_url),
                                      rt->url_buf, strlen(rt->url_buf));
            }
            copy_single_line_utf8(prefs.custom_key_env, sizeof(prefs.custom_key_env),
                                  rt->key_env_buf, strlen(rt->key_env_buf));
            break;
        }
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
        "  zaiq app [--port P] [--no-open] [--cwd D] [--dir D] [--ro] [--install-desktop|--uninstall-desktop]\n"
        "  zaiq goal <objective> [options]        Autonomous loop with <=5K rolls\n"
        "  zaiq subagent run --task T [options]   Run up to 6 isolated parallel workers\n"
        "  zaiq auth [status|set|search|clear|openai-device] Configure API keys, search keys, or OpenAI login\n"
        "  zaiq search <query> [--engine E] [--limit N]   Native zero-key federated C11 search + llms.txt\n"
        "  zaiq scrape <url> [--selector S] [--render]    SSRF-safe Markdown scrape (auto JS SPA escalation)\n"
        "  zaiq research <query> [--sources N] [--archive] Parallel multi-source grounded web research\n"
        "  zaiq browser [status|install|open URL|close]   Native C11 CDP micro-browser (Lightpanda/Chrome)\n"
        "  zaiq sources [list|render|reset] [--dir D]     Inspect or render grounded [S#] citation ledger\n"
        "  zaiq skills [list|find Q|read NAME]    Inspect installed SKILL.md skills\n"
        "  zaiq plugin [list|enable|disable|install URL]  Manage compatible plugins\n"
        "  zaiq mcp [list|tools|call|trust|refresh]       Manage/call MCP servers\n"
        "  zaiq migrate <all|engram|claude|codex|antigravity|list|rollback> [--dry-run|--apply]\n"
        "  zaiq odd [status|mode M|init SLUG TITLE|phase P|classify|verify] [--json]\n"
        "  zaiq refine <status|list|snapshot|rollback|add-playbook|add-pattern|add-template|analyze|propose|export-sft>\n"
        "  zaiq eval <--suite S [--rlm] [--harness-ro] [--out F] | compare A B>\n"
        "  zaiq cron <add|list|run|pause|resume|logs|rm|sync|tick> [opts]\n"
        "  zaiq graph [build|find SYM|refs SYM|map [DIR]] [--repo R] [--dir D] [--ro] [--json]\n"
        "  zaiq docs <library> <query> [--version V] [--no-cache] [--ro] [--json]\n"
        "  zaiq mem put --title T --body B [--global] [--project P] [--scope S]\n"
        "  zaiq mem get <id|M#|G#> [--global] [--dir D]   O(1) pread lookup of M#/G#\n"
        "  zaiq mem find <query> [--global] [--project P|--all-projects] [--limit N] [--all]\n"
        "  zaiq mem list [--global] [--project P|--all-projects] [--dir D]\n"
        "  zaiq mem catalog [--global] [--project P|--all-projects] [--max-tokens N] [--pinned]\n"
        "  zaiq mem projects | review <G#> | rebuild [--global] [--dir D]\n"
        "  zaiq blob get <id|B#> [--offset N] [--len N] [--dir D]\n"
        "  zaiq compact [--dir D] [--odd F] [--objective T] [--max-workmem N]\n"
        "  zaiq bench [--n 10000]                 Measure store/index/compact latency\n"
        "  zaiq --version | -V                    Print ZaiQ version\n"
    );
    puts(
        "Chat / goal options:\n"
        "  -p, --prompt <text>     Run one prompt and exit (chat mode)\n"
        "  --provider <name>       openai|openrouter|custom|codex|agy (env: ZAIQ_PROVIDER)\n"
        "  --url <url>             Any OpenAI-compatible URL (auto-normalizes /chat/completions)\n"
        "  --model <name>          Model name (env: ZAIQ_MODEL; default depends on provider)\n"
        "  --effort <level>        agy reasoning effort: none|low|medium|high|xhigh|max\n"
        "  --key-env <VAR>         Env var with API key (overrides provider default and ~/.zaiq/secrets.json)\n"
        "  --dir <path>            Store directory (default: .zaiq)\n"
        "  --session <id>          Multi-chat session ID (.zaiq/sessions/<id>.jsonl)\n"
        "  --image <path>          Attach local image to initial prompt\n"
        "  --odd <path>            Active ODD feature markdown file\n"
        "  --odd-mode <mode>       ODD workflow mode: auto|fast|strict\n"
        "  --resume                Load prior session.jsonl (after latest roll)\n"
        "  --thinking              Request and expand model reasoning blocks\n"
        "  --max-ctx <tokens>      Context cap (hard-clamped <= 131072)\n"
        "  --max-workmem <tokens>  Working memory cap (hard-clamped <= 5000)\n"
        "  --reserve-out <tokens>  Output token reserve (default: 32768)\n"
        "  --blob-thresh <bytes>   Externalize tool outputs > bytes (default: 2048)\n"
        "  --max-tokens <N>        Cumulative in+out token budget (0 = unlimited)\n"
        "  --max-steps <N>         Max tool-call steps per prompt/iter (default: 0 = unlimited)\n"
        "  --max-iters <N>         Max goal iterations (default: 25, 0 = unlimited)\n"
        "  --max-wall <sec>        Total goal wall-clock budget for pacing/deadline awareness (0 = unlimited)\n"
        "  --max-retries <N>       Retries on 429/5xx/transient errors (default: 4)\n"
        "  --verify-cmd <cmd>      Must exit 0 before goal_done is accepted\n"
        "  --rlm                   Enable persistent Python RLM workbench (rlm_exec + rlm.spawn/map)\n"
        "  --rlm-verify [mode]     Blind --ro verifier mode: always|auto|off (bare flag = always; auto skips trivial <=5-step runs)\n"
        "  --no-rlm-verify         Disable automatic blind --ro verifier in --rlm goal runs\n"
        "  --harness-ro            Freeze ~/.zaiq/harness_state read-only (anti-leakage; env: ZAIQ_HARNESS_RO=1)\n"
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
    codex_init(&rt->codex);
    browser_session_init(&rt->browser);
    rlm_init(&rt->rlm);
    char py_probe[4096];
    bool has_py3 = core_resolve_exec("python3", py_probe, sizeof(py_probe));
    rt->rlm_mode = opts->rlm_mode && !opts->read_only && has_py3;
    rt->rlm_verify_mode = opts->rlm_verify_explicit
        ? opts->rlm_verify_mode
        : ((opts->rlm_mode && !opts->read_only) ? RLM_VERIFY_MODE_ALWAYS : RLM_VERIFY_MODE_OFF);
    rt->harness_ro = refine_is_frozen(opts->harness_ro, opts->read_only);
    rt->provider = opts->provider;
    if (opts->url && opts->url[0]) {
        copy_single_line_utf8(rt->url_buf, sizeof(rt->url_buf), opts->url, strlen(opts->url));
    }
    if (opts->key_env && opts->key_env[0]) {
        copy_single_line_utf8(rt->key_env_buf, sizeof(rt->key_env_buf), opts->key_env, strlen(opts->key_env));
    }
    rt->key_env_explicit = opts->key_env_explicit;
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
    rt->has_gstore = store_open_global(&rt->gstore, rt->ext.home_dir);
    (void)store_detect_project_id(rt->ui.cwd, rt->project_id, sizeof(rt->project_id));
    (void)odd_load_in_repo(&rt->odd, opts->dir, rt->ui.cwd);
    if (opts->odd_mode_explicit) {
        rt->odd.mode = opts->odd_mode;
    }
    if (opts->odd_path && opts->odd_path[0]) {
        (void)odd_attach_doc_in_repo(&rt->odd, rt->ui.cwd, opts->odd_path, NULL, 0);
    } else if (!rt->odd_buf[0] && rt->odd.doc_path[0]) {
        copy_single_line_utf8(rt->odd_buf, sizeof(rt->odd_buf), rt->odd.doc_path, strlen(rt->odd.doc_path));
        rt->cfg.odd_path = rt->odd_buf;
    }
    if (!session_open_chat(&rt->sess, opts->dir, opts->session_id)) {
        fprintf(stderr, "error: cannot open session file in '%s'\n", opts->dir);
        if (rt->has_gstore) { store_close(&rt->gstore); rt->has_gstore = false; }
        store_close(&rt->store);
        mcp_free(&rt->mcp);
        ext_free(&rt->ext);
        ui_steer_destroy(&rt->steer);
        return false;
    }
    if (opts->image_path && opts->image_path[0]) {
        char ierr[256];
        if (!image_attach_file(&rt->images, opts->dir, opts->image_path, "cli", ierr, sizeof(ierr))) {
            fprintf(stderr, "warning: could not attach image '%s': %s\n", opts->image_path, ierr);
        }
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
    codex_reset(&rt->codex);
    rlm_close(&rt->rlm);
    browser_session_close(&rt->browser);
    mcp_free(&rt->mcp);
    ext_free(&rt->ext);
    image_list_clear(&rt->images);
    turns_free(&rt->turns);
    ui_steer_destroy(&rt->steer);
    session_close(&rt->sess);
    if (rt->has_gstore) { store_close(&rt->gstore); rt->has_gstore = false; }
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

static size_t drain_steer_file(RuntimeState *rt, Buf *append_out, bool add_prefix) {
    const char *sf = getenv("ZAIQ_STEER_FILE");
    if (!sf || !sf[0]) return 0;
    int sfd = open(sf, O_RDWR | O_NOFOLLOW | O_CLOEXEC);
    if (sfd < 0) return 0;
    size_t n = 0;
    if (flock(sfd, LOCK_EX) == 0) {
        struct stat st;
        if (fstat(sfd, &st) == 0 && S_ISREG(st.st_mode) &&
            st.st_uid == geteuid() && (st.st_mode & 0077u) == 0 &&
            st.st_size > 0) {
            size_t to_read = (st.st_size > 16384) ? 16384u : (size_t)st.st_size;
            char buf[16385];
            ssize_t r = pread_all_fd(sfd, buf, to_read, 0);
            if (ftruncate(sfd, 0) != 0) { /* ignore */ }
            if (r > 0) {
                buf[r] = '\0';
                const char *p = buf;
                while (*p) {
                    const char *nl = strchr(p, '\n');
                    size_t ll = nl ? (size_t)(nl - p) : strlen(p);
                    char line[UI_STEER_MSG_MAX];
                    copy_single_line_utf8(line, sizeof(line), p, ll);
                    if (line[0]) {
                        char ssum[180], sshort[120];
                        copy_single_line_utf8(sshort, sizeof(sshort), line, strlen(line));
                        snprintf(ssum, sizeof(ssum), "[T%u] user (steer): %s", rt->turns.next_id, sshort);
                        rt_push_turn(rt, TURN_USER, line, ssum, false, 0, NULL, NULL, NULL);
                        ui_queued_line(&rt->ui, line);
                        if (append_out) {
                            if (add_prefix) {
                                buf_append_f(append_out, "\n[USER STEER] %s\n", line);
                            } else {
                                if (append_out->len > 0) buf_append_ch(append_out, '\n');
                                buf_append_str(append_out, line);
                            }
                        }
                        n++;
                    }
                    if (!nl) break;
                    p = nl + 1;
                }
            }
        }
        (void)flock(sfd, LOCK_UN);
    }
    close(sfd);
    return n;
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
    n += drain_steer_file(rt, NULL, false);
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
    n += drain_steer_file(rt, feedback, true);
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
    codex_reset(&rt->codex);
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
    cfg->url          = rt->url_buf[0] ? rt->url_buf : NULL;
    cfg->key_env      = (rt->key_env_explicit && rt->key_env_buf[0])
                        ? rt->key_env_buf : NULL;
    cfg->store_dir    = opts->dir;
    cfg->odd_path     = rt->odd_buf[0] ? rt->odd_buf : NULL;
    cfg->max_ctx      = rt->cfg.max_ctx_tokens;
    cfg->max_workmem  = rt->cfg.max_workmem_tokens;
    cfg->max_parallel = SUBAGENT_DEFAULT_PARALLEL;
    cfg->max_steps    = opts->max_steps > 0 ? opts->max_steps : SUBAGENT_DEFAULT_STEPS;
    cfg->max_tokens   = opts->max_tokens;
    cfg->timeout_sec  = (timeout_override < 0) ? -1
                      : (timeout_override > 0 ? timeout_override : SUBAGENT_DEFAULT_TIMEOUT);
    cfg->harness_ro   = rt->harness_ro;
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

typedef struct {
    RuntimeState  *rt;
    const CliOpts *opts;
} RlmSpawnBridgeCtx;

static bool rlm_spawn_bridge_cb(void *ctx, const SubagentSpec *specs, size_t n,
                                int timeout_sec, SubagentResult *results_out,
                                char *err_out, size_t err_cap) {
    RlmSpawnBridgeCtx *bc = (RlmSpawnBridgeCtx *)ctx;
    if (!bc || !bc->rt || !bc->opts) return false;
    SubagentCfg scfg;
    build_subagent_cfg(bc->rt, bc->opts, timeout_sec, &scfg);
    SubagentUiState su = { .ui = &bc->rt->ui, .frame = 0u };
    bool ran = subagent_run_batch(&scfg, specs, n, &bc->rt->store, &bc->rt->cfg,
                                  &g_cancel, on_subagent_progress, &su,
                                  results_out, err_out, err_cap);
    ui_subagent_clear_progress(&bc->rt->ui);
    if (ran) {
        for (size_t i = 0; i < n; i++) {
            ui_subagent_card(&bc->rt->ui, results_out[i].name, results_out[i].model,
                             (int)results_out[i].state, results_out[i].dt_ms,
                             results_out[i].mem_id, results_out[i].blob_id,
                             results_out[i].output.data, results_out[i].err);
        }
    }
    return ran;
}

static bool exec_rlm_tool(RuntimeState *rt, const CliOpts *opts,
                          const char *args_json, size_t args_len,
                          Buf *out, uint64_t *blob_id_out, bool *is_err_out,
                          GoalSignal *sig_out, Buf *sig_text_out) {
    *is_err_out = false;
    *blob_id_out = 0;
    if (opts->read_only || !rt->rlm_mode) {
        buf_append_str(out, opts->read_only
                       ? "error: rlm_exec is disabled in read-only (--ro) mode"
                       : "error: RLM mode is disabled (enable with --rlm or /rlm on)");
        *is_err_out = true;
        return true;
    }
    Arena a;
    arena_init(&a, 16384u);
    const char *jerr = NULL;
    const JsonVal *args = json_parse(args_json && args_len ? args_json : "{}",
                                     args_json && args_len ? args_len : 2u, &a, &jerr);
    if (!args || args->type != JSON_OBJ) {
        buf_append_f(out, "error: invalid rlm_exec JSON (%s)", jerr ? jerr : "expected object");
        *is_err_out = true;
        arena_free(&a);
        return true;
    }
    const char *code = json_get_str(args, "code", "");
    bool reset = json_get_bool(args, "reset", false);
    int to_sec = (int)json_get_i64(args, "timeout_sec", RLM_DEFAULT_TIMEOUT_SEC);
    if (!code[0]) {
        buf_append_str(out, "error: rlm_exec requires non-empty 'code'");
        *is_err_out = true;
        arena_free(&a);
        return true;
    }
    if (reset) rlm_close(&rt->rlm);
    RlmSpawnBridgeCtx sctx = { .rt = rt, .opts = opts };
    RlmHost host;
    memset(&host, 0, sizeof(host));
    host.store       = &rt->store;
    host.compact_cfg = &rt->cfg;
    host.cwd         = rt->ui.cwd;
    host.read_only   = opts->read_only;
    host.cancel_flag = &g_cancel;
    host.spawn_fn    = rlm_spawn_bridge_cb;
    host.spawn_ctx   = &sctx;

    RlmExecResult rres;
    rlm_result_init(&rres);
    bool ok = rlm_exec(&rt->rlm, &host, code, to_sec, &rres);
    arena_free(&a);

    if (rres.output.len > 0) buf_append(out, rres.output.data, rres.output.len);
    else if (!ok) buf_append_f(out, "error: %s", rres.err[0] ? rres.err : "rlm_exec failed");
    *blob_id_out = rres.blob_id;
    *is_err_out = !ok;
    if (ok && rres.final_set && sig_out) {
        *sig_out = GOAL_SIG_DONE;
        if (sig_text_out) {
            buf_clear(sig_text_out);
            buf_append(sig_text_out,
                       rres.final_text.data ? rres.final_text.data : "completed",
                       rres.final_text.len ? rres.final_text.len : 9u);
        }
    }
    rlm_result_free(&rres);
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
    bool local_cli = (rt->provider == PROVIDER_AGY || rt->provider == PROVIDER_CODEX);
    const char *vstore = (rt->provider == PROVIDER_OPENROUTER) ? store_dir : NULL;
    VisionCap vc = image_check_vision(vstore, local_cli, rt->model_buf, reason, sizeof(reason));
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
                         "For fast native zero-key web search, scraping, or JS micro-browser with grounded [S#] citations:\n"
                         "  zaiq research \"<query>\" --sources 4 --dir %s  |  zaiq scrape \"<url>\" --dir %s  |  zaiq browser open \"<url>\" --dir %s\n"
                         "Working memory (<=5K deterministic):\n%s\n",
                         opts->dir, opts->dir, opts->dir, opts->dir, opts->dir, opts->dir, opts->dir, opts->dir, wm.data ? wm.data : "");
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
            refine_append_system_block(rt->ext.home_dir, eff_prompt, rt->rlm_mode, &wire);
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
                (void)drain_steer_file(rt, &cont, true);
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
            st_n += drain_steer_file(rt, &cur_prompt, false);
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

typedef struct {
    RuntimeState *rt;
    UiSteer      *live_steer;
    UiSpinner     llm_sp;
    UiSpinner     tool_sp;
    UiLiveStats   live;
    bool          llm_active;
    bool          tool_active;
    int           tool_count;
    char          recent_tools[8][120];
    int           recent_n;
    int           recent_head;
} CodexUiCtx;

static void codex_cb_stop_spinners(CodexUiCtx *c) {
    if (c->tool_active) { ui_spinner_stop(&c->tool_sp); c->tool_active = false; }
    if (c->llm_active)  { ui_spinner_stop(&c->llm_sp);  c->llm_active = false;  }
}

static void codex_cb_start_llm(CodexUiCtx *c) {
    codex_cb_stop_spinners(c);
    c->live.tools = c->tool_count;
    c->live.mem_count = store_mem_count(&c->rt->store);
    c->live.blob_count = store_blob_count(&c->rt->store);
    c->live.tok_tot = c->rt->total_in_tok + c->rt->total_out_tok;
    ui_spinner_start(&c->llm_sp, &c->rt->ui, c->live_steer, false, NULL, "thinking…",
                     c->live.step, c->live.max_steps, &c->live);
    c->llm_active = true;
}

static void codex_cb_tool_start(void *ctx, const char *name, const char *preview) {
    CodexUiCtx *c = (CodexUiCtx *)ctx;
    codex_cb_stop_spinners(c);
    c->live.tools = c->tool_count;
    c->live.mem_count = store_mem_count(&c->rt->store);
    c->live.blob_count = store_blob_count(&c->rt->store);
    c->live.tok_tot = c->rt->total_in_tok + c->rt->total_out_tok;
    ui_spinner_start(&c->tool_sp, &c->rt->ui, c->live_steer, true, name, preview, 0, 0, &c->live);
    c->tool_active = true;
}

static void codex_cb_tool_done(void *ctx, const char *name, const char *preview,
                               bool is_err, uint64_t us, const char *detail) {
    CodexUiCtx *c = (CodexUiCtx *)ctx;
    codex_cb_stop_spinners(c);
    ui_tool_line(&c->rt->ui, name, preview, is_err, us, 0u);
    ui_tool_detail(&c->rt->ui, name, detail ? detail : "", is_err);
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
    codex_cb_start_llm(c);
}

static void codex_cb_reasoning(void *ctx, const char *text) {
    CodexUiCtx *c = (CodexUiCtx *)ctx;
    if (!text || text_is_blank(text)) return;
    codex_cb_stop_spinners(c);
    ui_thinking_block(&c->rt->ui, text, c->rt->thinking);
    codex_cb_start_llm(c);
}

static void codex_cb_commentary(void *ctx, const char *text) {
    CodexUiCtx *c = (CodexUiCtx *)ctx;
    if (!text || text_is_blank(text)) return;
    codex_cb_stop_spinners(c);
    ui_commentary(&c->rt->ui, text);
    codex_cb_start_llm(c);
}

static PromptOutcome run_codex_prompt(RuntimeState *rt, const CliOpts *opts,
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

        Buf wire;
        buf_init(&wire);
        if (!rt->codex.seeded) {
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
                         "For fast native zero-key web search, scraping, or JS micro-browser with grounded [S#] citations:\n"
                         "  zaiq research \"<query>\" --sources 4 --dir %s  |  zaiq scrape \"<url>\" --dir %s  |  zaiq browser open \"<url>\" --dir %s\n"
                         "Working memory (<=5K deterministic):\n%s\n",
                         opts->dir, opts->dir, opts->dir, opts->dir, opts->dir, opts->dir, opts->dir, opts->dir, wm.data ? wm.data : "");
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
            refine_append_system_block(rt->ext.home_dir, eff_prompt, rt->rlm_mode, &wire);
            buf_append_str(&wire, "\n[USER]\n");
            buf_free(&wm);
        } else if (goal_mode) {
            buf_append_str(&wire,
                           "[Goal mode: end your final line with `[GOAL_DONE] <summary>` once verified, "
                           "or `[GOAL_BLOCKED] <reason>` if stuck.]\n");
        }
        buf_append(&wire, cur_prompt.data ? cur_prompt.data : "", cur_prompt.len);

        CodexUiCtx cctx;
        memset(&cctx, 0, sizeof(cctx));
        cctx.rt = rt;
        cctx.live_steer = (rt->ui.tty_in && rt->ui.tty_err) ? &rt->steer : NULL;
        cctx.live.ctx_used = rt->codex.last_ctx_used;
        cctx.live.max_ctx = rt->cfg.max_ctx_tokens;
        cctx.live.wm_used = rt->last_stats.workmem_tokens;
        cctx.live.max_wm = rt->cfg.max_workmem_tokens;
        cctx.live.step = turn_idx;
        cctx.live.max_steps = opts->max_steps;
        cctx.live.has_stats = true;

        CodexCallbacks cbs = {
            .on_tool_start = codex_cb_tool_start,
            .on_tool_done = codex_cb_tool_done,
            .on_reasoning = codex_cb_reasoning,
            .on_commentary = codex_cb_commentary,
            .ctx = &cctx,
        };

        Buf resp;
        buf_init(&resp);
        CodexTurnResult res;
        codex_cb_start_llm(&cctx);
        bool interactive_cx = (!goal_mode && !opts->prompt && rt->ui.tty_in);
        int cx_timeout = opts->timeout_explicit
            ? opts->timeout_sec
            : (interactive_cx ? 0 : AGY_DEFAULT_IDLE_TIMEOUT_SEC);
        bool ok = codex_send_turn(&rt->codex, rt->model_buf, rt->ui.cwd, opts->read_only,
                                  wire.data, cx_timeout, &g_cancel, &cbs, &res, &resp);
        codex_cb_stop_spinners(&cctx);
        buf_free(&wire);

        if (res.cancelled || g_cancel) {
            rt->last_stats.total_tokens = 0;
            buf_free(&resp);
            outcome = PROMPT_CANCELLED;
            break;
        }

        rt->total_in_tok += res.in_tok;
        rt->total_out_tok += res.out_tok;
        if (res.ctx_used > 0) rt->last_stats.total_tokens = res.ctx_used;

        if (!ok) {
            ui_err(&rt->ui, res.err[0] ? res.err : "codex turn failed");
            buf_free(&resp);
            outcome = PROMPT_ERR;
            break;
        }
        if (rt->codex.thread_id[0]) rt->codex.seeded = true;

        const char *content = resp.data ? resp.data : "";
        if (!text_is_blank(content)) {
            char asum[180], ashort[120];
            copy_single_line_utf8(ashort, sizeof(ashort), content, strlen(content));
            snprintf(asum, sizeof(asum), "[T%u] assistant: %s", rt->turns.next_id, ashort);
            rt_push_turn(rt, TURN_ASSISTANT, content, asum, false, 0, NULL, NULL, NULL);
            if (last_assistant_out) {
                buf_clear(last_assistant_out);
                buf_append_str(last_assistant_out, content);
            }
            ui_print_assistant(&rt->ui, content);
        } else {
            ui_warn(&rt->ui, "codex returned empty response");
        }

        ui_turn_footer(&rt->ui, res.dt_ms, res.in_tok, res.out_tok, res.tool_count,
                       rt->last_stats.total_tokens, rt->cfg.max_ctx_tokens,
                       text_is_blank(content));
        if (opts->verbose) {
            fprintf(stderr, "[zaiq] codex thread=%s in=%llu out=%llu cache=%llu ctx=%zu/%zu tools=%d dt=%llums\n",
                    rt->codex.thread_id[0] ? rt->codex.thread_id : "-",
                    (unsigned long long)res.in_tok,
                    (unsigned long long)res.out_tok,
                    (unsigned long long)res.cache_tok,
                    res.ctx_used, rt->cfg.max_ctx_tokens,
                    res.tool_count, (unsigned long long)res.dt_ms);
        }

        if (goal_mode) {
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
            if (cctx.tool_count > 0) {
                char ctitle[80], req_short[200];
                copy_single_line_utf8(req_short, sizeof(req_short), user_prompt, strlen(user_prompt));
                snprintf(ctitle, sizeof(ctitle), "Auto-roll checkpoint (%d tools, %zu%%)", cctx.tool_count, pct);
                Buf cbody;
                buf_init(&cbody);
                buf_append_f(&cbody, "Request: %s", req_short);
                if (cctx.recent_n > 0) {
                    buf_append_str(&cbody, "\nTools:");
                    int rstart = (cctx.recent_n < 8) ? 0 : cctx.recent_head;
                    for (int i = 0; i < cctx.recent_n; i++) {
                        buf_append_f(&cbody, "\n%s", cctx.recent_tools[(rstart + i) % 8]);
                    }
                }
                (void)store_mem_put(&rt->store, MEM_KIND_FACT, "roll/checkpoint",
                                    ctitle, cbody.data ? cbody.data : "", rt->odd_buf, false);
                buf_free(&cbody);
            }
            size_t kept_n = 0;
            char rsum[160], imsg[200];
            snprintf(rsum, sizeof(rsum), "[AUTO-ROLL] codex context hit %zu%% — rolled to <=5K wm", pct);
            rt_roll_keep_recent(rt, rt->goal_iters, rsum, 3u, &kept_n, true);
            uint64_t rus = (now_mono_ns() - rt0) / 1000ULL;
            snprintf(imsg, sizeof(imsg),
                     "auto-rolled codex context (%zu%% → <=5K wm + %zu recent turn%s · %lluµs)",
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
            st_n += drain_steer_file(rt, &cur_prompt, false);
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
    if (rt->provider == PROVIDER_CODEX) {
        return run_codex_prompt(rt, opts, user_prompt, imgs, goal_mode, sig_text_out, last_assistant_out);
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

    char api_key_buf[1024];
    api_key_buf[0] = '\0';
    const char *active_url = rt->url_buf[0] ? rt->url_buf : provider_default_url(rt->provider);
    ExtUserPrefs kprefs;
    memset(&kprefs, 0, sizeof(kprefs));
    char saved_custom_norm[512];
    saved_custom_norm[0] = '\0';
    if (rt->provider == PROVIDER_CUSTOM) {
        (void)ext_prefs_load(rt->ext.home_dir, &kprefs);
        if (kprefs.custom_url[0]) {
            (void)ext_normalize_chat_url(kprefs.custom_url, saved_custom_norm, sizeof(saved_custom_norm));
        }
    }
    bool has_key = resolve_provider_api_key(rt->ext.home_dir, rt->provider,
                                            active_url, saved_custom_norm,
                                            rt->key_env_buf, rt->key_env_explicit,
                                            api_key_buf, sizeof(api_key_buf), NULL, 0);
    const char *api_key = has_key ? api_key_buf : NULL;
    bool include_odd = (rt->odd.mode != ODD_MODE_FAST || rt->odd_buf[0] != '\0');
    Buf sys_buf;
    buf_init(&sys_buf);
    buf_append_str(&sys_buf, include_odd ? DEFAULT_SYSTEM : DEFAULT_SYSTEM_FAST);
    if (include_odd) odd_build_prompt_block(&rt->odd, &sys_buf);
    if (rt->rlm_mode && !opts->read_only) rlm_append_system_block(&sys_buf, opts->read_only);
    {
        Buf hctx;
        buf_init(&hctx);
        if (rt->objective[0]) { buf_append_str(&hctx, rt->objective); buf_append_ch(&hctx, '\n'); }
        if (eff_prompt && eff_prompt[0]) buf_append_str(&hctx, eff_prompt);
        if (hctx.len > 0) refine_append_system_block(rt->ext.home_dir, hctx.data, rt->rlm_mode, &sys_buf);
        buf_free(&hctx);
    }
    ext_append_system_block(&rt->ext, &rt->calib, false, &sys_buf);
    mcp_append_system_block(&rt->mcp, false, &sys_buf);
    const char *sys_text = sys_buf.data ? sys_buf.data : (include_odd ? DEFAULT_SYSTEM : DEFAULT_SYSTEM_FAST);

    Buf tools_json;
    buf_init(&tools_json);
    tools_schema_json_v2(&tools_json, goal_mode,
                         !opts->read_only && subagent_current_depth() < SUBAGENT_MAX_DEPTH,
                         rt->ext.skill_len > 0,
                         mcp_active_server_count(&rt->mcp, false) > 0,
                         rt->rlm_mode && !opts->read_only,
                         include_odd,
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
        if (goal_mode) rt->goal_steps++;

        bool force_final_text = (!goal_mode && opts->max_steps > 0 && step + 1 == opts->max_steps && step > 0);
        if (force_final_text) {
            const char *fnudge =
                "[ZAIQ FINAL STEP] Tool budget reached. Do NOT call any tools; output your concise final answer "
                "(or exact VERDICT: PASS / VERDICT: FAIL line) directly now.";
            rt_push_turn(rt, TURN_USER, fnudge, "[ZAIQ] final synthesis step", false, 0, NULL, NULL, NULL);
        }

        if (goal_mode && (step == 12 || step == 22 || step == 32)) {
            uint64_t el_s = (now_mono_ns() - (rt->goal_t0_ns ? rt->goal_t0_ns : turn_t0)) / 1000000000ULL;
            char pmsg[320];
            if (step == 12) {
                snprintf(pmsg, sizeof(pmsg),
                         "[ZAIQ PACE] Step 12 (%llus elapsed). Focus on writing the exact required output file(s) now, "
                         "run one concise verification check, and call goal_done(summary) once passing—avoid rabbit holes or unnecessary rewrites.",
                         (unsigned long long)el_s);
            } else if (step == 22) {
                snprintf(pmsg, sizeof(pmsg),
                         "[ZAIQ PACE] Step 22 (%llus elapsed). Finalize and write your best verified solution to the required output path(s) NOW, "
                         "run one quick end-to-end check, and call goal_done(summary).",
                         (unsigned long long)el_s);
            } else {
                snprintf(pmsg, sizeof(pmsg),
                         "[ZAIQ PACE] Step 32 (%llus elapsed). Stop open-ended exploration: materialize your best candidate solution to the required output path(s) immediately, verify, and call goal_done(summary).",
                         (unsigned long long)el_s);
            }
            rt_push_turn(rt, TURN_USER, pmsg, "[ZAIQ] pace checkpoint", false, 0, NULL, NULL, NULL);
        }
        if (goal_mode && opts->max_wall_sec > 0 && rt->goal_t0_ns > 0) {
            uint64_t el_s = (now_mono_ns() - rt->goal_t0_ns) / 1000000000ULL;
            uint64_t lim_s = (uint64_t)opts->max_wall_sec;
            uint64_t rem_s = (el_s < lim_s) ? (lim_s - el_s) : 0ULL;
            if (!rt->wall_warn_85 && el_s * 100ULL >= lim_s * 85ULL) {
                rt->wall_warn_85 = true;
                rt->wall_warn_65 = true;
                char wmsg[320];
                snprintf(wmsg, sizeof(wmsg),
                         "[ZAIQ PACE] URGENT: %llus/%llus wall-clock elapsed (~%llus left). Write your best candidate output to the target path(s) IMMEDIATELY, run one fast sanity check, and call goal_done(summary) before timeout.",
                         (unsigned long long)el_s, (unsigned long long)lim_s, (unsigned long long)rem_s);
                rt_push_turn(rt, TURN_USER, wmsg, "[ZAIQ] wall 85% urgent", false, 0, NULL, NULL, NULL);
            } else if (!rt->wall_warn_65 && el_s * 100ULL >= lim_s * 65ULL) {
                rt->wall_warn_65 = true;
                char wmsg[320];
                snprintf(wmsg, sizeof(wmsg),
                         "[ZAIQ PACE] Wall-clock notice: %llus/%llus elapsed (~%llus left). Converge on writing the required output file(s) and verifying end-to-end.",
                         (unsigned long long)el_s, (unsigned long long)lim_s, (unsigned long long)rem_s);
                rt_push_turn(rt, TURN_USER, wmsg, "[ZAIQ] wall 65% notice", false, 0, NULL, NULL, NULL);
            }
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
        const char *tc_mode = force_final_text ? "none" : "auto";
        if (rt->provider == PROVIDER_OPENAI) {
            buf_append_f(&req_body, ",\"tool_choice\":\"%s\",\"max_completion_tokens\":%zu",
                         tc_mode, rt->cfg.reserve_out_tokens);
        } else {
            buf_append_f(&req_body, ",\"tool_choice\":\"%s\",\"max_tokens\":%zu",
                         tc_mode, rt->cfg.reserve_out_tokens);
        }
        if (rt->thinking && rt->provider == PROVIDER_OPENROUTER) {
            buf_append_str(&req_body, ",\"include_reasoning\":true");
        }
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
        bool hok = http_post_json_retry(active_url, api_key, req_body.data, req_body.len,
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
        } else if (!rt->ui.tty_err && goal_mode) {
            fprintf(stderr, "[zaiq] iter=%u step=%d in=%lld out=%lld tot_tok=%llu tc=%zu dt=%llums\n",
                    rt->goal_iters, step + 1, (long long)ptok, (long long)ctok,
                    (unsigned long long)(rt->total_in_tok + rt->total_out_tok),
                    n_tc, (unsigned long long)dt_ms);
            fflush(stderr);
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
            } else if (strcmp(tname, "rlm_exec") == 0) {
                ui_spinner_stop(&tool_sp);
                exec_rlm_tool(rt, opts, args, alen, &tout, &bid, &is_err, &step_sig, &sbuf);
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
            } else if (strcmp(tname, "web_search") == 0 ||
                       strcmp(tname, "web_scrape") == 0 ||
                       strcmp(tname, "web_research") == 0 ||
                       strcmp(tname, "web_open") == 0 ||
                       strcmp(tname, "web_act") == 0) {
                Arena wa;
                arena_init(&wa, 4096u);
                const JsonVal *av = json_parse(args ? args : "{}", alen, &wa, NULL);
                if (strcmp(tname, "web_open") == 0) {
                    const char *u = av ? json_get_str(av, "url", "") : "";
                    int wms = av ? (int)json_get_i64(av, "wait_ms", 500) : 500;
                    browser_tool_open(&rt->browser, opts->dir, u, wms, false,
                                      &rt->store, &rt->cfg, &g_cancel, &tout, &bid, &is_err);
                } else if (strcmp(tname, "web_act") == 0) {
                    if (opts->read_only) {
                        buf_append_str(&tout, "error: web_act is disabled in read-only mode (--ro)");
                        is_err = true;
                    } else {
                        const char *ac = av ? json_get_str(av, "action", "") : "";
                        const char *rf = av ? json_get_str(av, "ref", NULL) : NULL;
                        const char *tx = av ? json_get_str(av, "text", NULL) : NULL;
                        const char *u  = av ? json_get_str(av, "url", NULL) : NULL;
                        int wms = av ? (int)json_get_i64(av, "wait_ms", 350) : 350;
                        browser_tool_act(&rt->browser, opts->dir, ac, rf, tx, u, wms, false,
                                         &rt->store, &rt->cfg, &g_cancel, &tout, &bid, &is_err);
                    }
                } else {
                    WebRuntimeSecrets wsec;
                    WebCfg wcfg;
                    web_cfg_populate(rt->ext.home_dir, opts->dir, &wsec, &wcfg);
                    if (strcmp(tname, "web_search") == 0) {
                        const char *q = av ? json_get_str(av, "query", "") : "";
                        const char *eng = av ? json_get_str(av, "engine", "auto") : "auto";
                        int lim = av ? (int)json_get_i64(av, "limit", 8) : 8;
                        bool nc = av ? json_get_bool(av, "no_cache", false) : false;
                        web_tool_search(&wcfg, q, eng, lim > 0 ? (size_t)lim : 8u, nc, false,
                                        &rt->store, &rt->cfg, &g_cancel, &tout, &bid, &is_err);
                    } else if (strcmp(tname, "web_scrape") == 0) {
                        const char *u = av ? json_get_str(av, "url", "") : "";
                        const char *sel = av ? json_get_str(av, "selector", NULL) : NULL;
                        bool lnk = av ? json_get_bool(av, "include_links", false) : false;
                        bool arc = av ? json_get_bool(av, "allow_archive", false) : false;
                        bool rnd = av ? json_get_bool(av, "render", false) : false;
                        bool nc = av ? json_get_bool(av, "no_cache", false) : false;
                        wcfg.force_render = rnd;
                        web_tool_scrape(&wcfg, u, sel, lnk, arc, nc, false,
                                        &rt->store, &rt->cfg, &g_cancel, &tout, &bid, &is_err);
                    } else {
                        const char *q = av ? json_get_str(av, "query", "") : "";
                        const char *eng = av ? json_get_str(av, "engine", "auto") : "auto";
                        int ms = av ? (int)json_get_i64(av, "max_sources", 4) : 4;
                        bool arc = av ? json_get_bool(av, "allow_archive", false) : false;
                        bool nc = av ? json_get_bool(av, "no_cache", false) : false;
                        web_tool_research(&wcfg, q, eng, ms > 0 ? (size_t)ms : 4u, arc, nc,
                                          &rt->store, &rt->cfg, &g_cancel, &tout, &bid, &is_err);
                    }
                    web_secrets_wipe(&wsec);
                }
                arena_free(&wa);
                ui_spinner_stop(&tool_sp);
            } else if (strcmp(tname, "mem_find_global") == 0 ||
                       strcmp(tname, "mem_put") == 0 ||
                       strcmp(tname, "mem_get") == 0) {
                Arena ma;
                arena_init(&ma, 8192u);
                const JsonVal *mv = json_parse(args && alen ? args : "{}",
                                               args && alen ? alen : 2u, &ma, NULL);
                bool handled = false;
                if (strcmp(tname, "mem_find_global") == 0) {
                    handled = true;
                    if (!rt->has_gstore) {
                        buf_append_str(&tout, "error: global memory vault (~/.zaiq/global_mem) unavailable");
                        is_err = true;
                    } else {
                        const char *q = mv ? json_get_str(mv, "query", "") : "";
                        const char *pf = mv ? json_get_str(mv, "project", NULL) : NULL;
                        const char *sf = mv ? json_get_str(mv, "scope", "all") : "all";
                        int lim = mv ? (int)json_get_i64(mv, "limit", 12) : 12;
                        if (lim < 1) lim = 12;
                        if (lim > 64) lim = 64;
                        if (pf && (!pf[0] || strcmp(pf, "*") == 0)) pf = NULL;
                        int scope_f = (sf && strcasecmp(sf, "all") != 0 && sf[0])
                                      ? (int)mem_scope_from_str(sf) : -1;
                        uint64_t ids[64];
                        size_t n = store_mem_find_ex(&rt->gstore, q, pf, scope_f, false, ids, (size_t)lim);
                        if (n == 0) {
                            buf_append_str(&tout, "(no matching global memories)");
                        } else {
                            for (size_t mi = 0; mi < n; mi++) {
                                MemIdxEntry e;
                                if (!store_mem_read_entry(&rt->gstore, ids[mi], &e)) continue;
                                buf_append_f(&tout, "[G%llu%s] %s | %s | %s | %ut%s — %s\n",
                                             (unsigned long long)e.id,
                                             (e.flags & MEM_FLAG_PINNED) ? "*" : "",
                                             e.project[0] ? e.project : "-",
                                             mem_kind_to_str(e.kind),
                                             e.key[0] ? e.key : "-",
                                             e.body_tokens,
                                             (e.flags & MEM_FLAG_NEEDS_REVIEW) ? " [needs_review]" : "",
                                             e.title[0] ? e.title : "(untitled)");
                            }
                        }
                    }
                } else if (strcmp(tname, "mem_put") == 0 && mv) {
                    const char *sc = json_get_str(mv, "scope", "project");
                    if (strcasecmp(sc, "global") == 0 || strcasecmp(sc, "personal") == 0) {
                        handled = true;
                        const char *kind_s = json_get_str(mv, "kind", "note");
                        const char *key    = json_get_str(mv, "key", "");
                        const char *title  = json_get_str(mv, "title", NULL);
                        const char *body   = json_get_str(mv, "body", NULL);
                        const char *ref    = json_get_str(mv, "ref", "");
                        bool pinned        = json_get_bool(mv, "pinned", false);
                        if (opts->read_only) {
                            buf_append_str(&tout, "error: global/personal mem_put is disabled in read-only mode (--ro)");
                            is_err = true;
                        } else if (!rt->has_gstore) {
                            buf_append_str(&tout, "error: global memory vault unavailable");
                            is_err = true;
                        } else if (!title || !body) {
                            buf_append_str(&tout, "error: missing title or body");
                            is_err = true;
                        } else {
                            uint64_t gid = store_mem_put_ex(&rt->gstore, mem_kind_from_str(kind_s),
                                                            key, title, body, ref, rt->project_id,
                                                            mem_scope_from_str(sc),
                                                            pinned ? MEM_FLAG_PINNED : 0u, 0u);
                            if (gid == 0) {
                                buf_append_str(&tout, "error: global mem_put failed");
                                is_err = true;
                            } else {
                                buf_append_f(&tout, "ok: stored [G%llu%s] (%s/%s) %s | %s",
                                             (unsigned long long)gid, pinned ? "*" : "",
                                             rt->project_id[0] ? rt->project_id : "global", sc,
                                             kind_s, key[0] ? key : title);
                            }
                        }
                    }
                } else if (strcmp(tname, "mem_get") == 0 && mv) {
                    const char *sc = json_get_str(mv, "scope", "");
                    const char *id_s = json_get_str(mv, "id", "");
                    bool want_global = (strcasecmp(sc, "global") == 0) ||
                                       (id_s[0] == 'G' || id_s[0] == 'g');
                    if (want_global) {
                        handled = true;
                        int64_t gid = json_get_i64(mv, "id", 0);
                        if (gid <= 0 && id_s[0]) {
                            const char *p = (id_s[0] == 'G' || id_s[0] == 'g') ? (id_s + 1) : id_s;
                            char *ep = NULL;
                            long long v = strtoll(p, &ep, 10);
                            if (ep && ep != p && *ep == '\0' && v > 0) gid = (int64_t)v;
                        }
                        if (!rt->has_gstore || gid <= 0) {
                            buf_append_f(&tout, "error: global memory G%lld not found", (long long)gid);
                            is_err = true;
                        } else {
                            MemIdxEntry ge;
                            Buf raw;
                            buf_init(&raw);
                            if (!store_mem_get_raw_safe(&rt->gstore, (uint64_t)gid, &ge, &raw)) {
                                buf_append_f(&tout, "error: global memory G%lld not found", (long long)gid);
                                is_err = true;
                            } else {
                                Buf pref;
                                buf_init(&pref);
                                if (ge.flags & MEM_FLAG_NEEDS_REVIEW) {
                                    buf_append_str(&pref, "[STALE / NEEDS REVIEW — verify against current code]\n");
                                }
                                buf_append(&pref, raw.data, raw.len);
                                compact_externalize(&rt->store, rt->cfg.blob_threshold_bytes,
                                                    "mem_get_global", pref.data, pref.len, &bid, &tout);
                                buf_free(&pref);
                            }
                            buf_free(&raw);
                        }
                    }
                }
                arena_free(&ma);
                if (!handled) {
                    tools_execute_ex(&rt->store, &rt->cfg, tname, args, alen, &tout, &bid, &is_err,
                                     &step_sig, &sbuf, &g_cancel);
                }
                ui_spinner_stop(&tool_sp);
            } else if (strcmp(tname, "odd_state") == 0) {
                odd_tool_execute(&rt->odd, rt->ui.cwd, rt->has_gstore ? &rt->gstore : NULL,
                                 rt->project_id, args, alen, opts->read_only, &g_cancel,
                                 &tout, &is_err);
                if (rt->odd.doc_path[0] && strcmp(rt->odd_buf, rt->odd.doc_path) != 0) {
                    copy_single_line_utf8(rt->odd_buf, sizeof(rt->odd_buf),
                                          rt->odd.doc_path, strlen(rt->odd.doc_path));
                    rt->cfg.odd_path = rt->odd_buf;
                }
                ui_spinner_stop(&tool_sp);
            } else if (strcmp(tname, "graph_find") == 0 ||
                       strcmp(tname, "graph_refs") == 0 ||
                       strcmp(tname, "graph_map") == 0) {
                codegraph_tool_execute(rt->ui.cwd, opts->dir, opts->read_only,
                                       tname, args, alen, &rt->store, &rt->cfg,
                                       &g_cancel, &tout, &bid, &is_err);
                ui_spinner_stop(&tool_sp);
            } else if (strcmp(tname, "docs_lookup") == 0) {
                Arena da;
                arena_init(&da, 8192u);
                const JsonVal *dv = json_parse(args && alen ? args : "{}",
                                               args && alen ? alen : 2u, &da, NULL);
                const char *lib = dv ? json_get_str(dv, "library", "") : "";
                const char *dq  = dv ? json_get_str(dv, "query", "") : "";
                const char *ver = dv ? json_get_str(dv, "version", NULL) : NULL;
                bool nc = dv ? json_get_bool(dv, "no_cache", false) : false;
                DocsCfg dcfg;
                docs_cfg_init(&dcfg, opts->dir, rt->ext.home_dir);
                dcfg.read_only = opts->read_only;
                WebRuntimeSecrets wsec;
                WebCfg wcfg;
                web_cfg_populate(rt->ext.home_dir, opts->dir, &wsec, &wcfg);
                docs_tool_lookup(&dcfg, &wcfg, lib, dq, ver, nc, false,
                                 &rt->store, &rt->cfg, &g_cancel, &tout, &bid, &is_err);
                web_secrets_wipe(&wsec);
                arena_free(&da);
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
            if (goal_mode) {
                if (strcmp(tname, "rlm_exec") == 0) rt->goal_rlm_calls++;
                if (tools_is_mutating(tname)) rt->goal_mut_tools++;
                if (is_err) rt->goal_tool_errs++;
            }
            /* S33-B2: Any mutating tool execution invalidates prior ODD verification! */
            if (!is_err && tools_is_mutating(tname) && rt->odd.verified) {
                rt->odd.verified = false;
                rt->odd.updated_ts = now_unix_sec();
                (void)odd_save(&rt->odd);
            }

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
    zero_secret_buf(api_key_buf, sizeof(api_key_buf));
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

static bool run_odd_verifier(RuntimeState *rt, const CliOpts *opts, Buf *report_out) {
    if (report_out) buf_clear(report_out);
    (void)odd_classify_git_diff(&rt->odd, rt->ui.cwd, &g_cancel);
    if (subagent_current_depth() >= SUBAGENT_MAX_DEPTH) {
        if (report_out) buf_append_str(report_out, "error: max subagent depth reached for ODD verifier");
        return false;
    }
    SubagentSpec sp;
    memset(&sp, 0, sizeof(sp));
    snprintf(sp.name, sizeof(sp.name), "odd-verifier");
    sp.read_only = true;
    char rbuf[128];
    odd_risk_format(rt->odd.risk_mask, rbuf, sizeof(rbuf));
    snprintf(sp.prompt, sizeof(sp.prompt),
             "Independent READ-ONLY adversarial verifier for ODD feature '%s' (doc: %s, risk: %s). "
             "Inspect modified files, check every spec S# and edge/security/concurrency risk, "
             "and end your final line with EXACTLY 'VERDICT: PASS' or 'VERDICT: FAIL: <blockers>'.",
             rt->odd.slug[0] ? rt->odd.slug : "active",
             rt->odd.doc_path[0] ? rt->odd.doc_path : "(none)", rbuf);

    SubagentCfg scfg;
    int sto = opts->timeout_explicit ? (opts->timeout_sec == 0 ? -1 : opts->timeout_sec)
                                     : SUBAGENT_DEFAULT_TIMEOUT;
    build_subagent_cfg(rt, opts, sto, &scfg);
    SubagentResult sres;
    subagent_results_init(&sres, 1u);
    SubagentUiState su = { .ui = &rt->ui, .frame = 0u };
    char berr[256];
    berr[0] = '\0';
    bool ran = subagent_run_batch(&scfg, &sp, 1u, &rt->store, &rt->cfg,
                                  &g_cancel, on_subagent_progress, &su, &sres,
                                  berr, sizeof(berr));
    ui_subagent_clear_progress(&rt->ui);
    if (!ran || !sres.ok) {
        if (report_out) {
            buf_append_str(report_out, sres.err[0] ? sres.err : (berr[0] ? berr : "verifier subagent failed"));
        }
        subagent_results_free(&sres, 1u);
        return false;
    }
    const char *txt = sres.output.data ? sres.output.data : "";
    if (report_out) buf_append(report_out, txt, sres.output.len);
    /* S33-B4: Strict full-line final verdict check (rejects embedded NULs & inline prose spoofing). */
    bool passed = odd_verdict_is_pass(txt, sres.output.len);
    rt->odd.verified = passed;
    rt->odd.phase = passed ? ODD_PHASE_VERIFY : ODD_PHASE_IMPLEMENT;
    rt->odd.updated_ts = now_unix_sec();
    (void)odd_save(&rt->odd);
    if (rt->odd.doc_path[0]) {
        char logm[320];
        snprintf(logm, sizeof(logm), "Independent --ro verifier %s (risk=%s, M%llu)",
                 passed ? "PASS" : "FAIL", rbuf, (unsigned long long)sres.mem_id);
        (void)odd_append_log(&rt->odd, logm, NULL, 0);
    }
    if (rt->has_gstore) (void)odd_mirror_to_vault(&rt->odd, &rt->gstore, rt->project_id);
    subagent_results_free(&sres, 1u);
    return passed;
}

typedef enum {
    RLM_VERIFY_FAIL = 0,
    RLM_VERIFY_PASS = 1,
    RLM_VERIFY_SKIPPED_WALL = 2
} RlmVerifyStatus;

/* Blind --ro adversarial verifier gate for --rlm goal runs (prevents premature FINAL/goal_done). */
static RlmVerifyStatus run_rlm_verifier(RuntimeState *rt, const CliOpts *opts,
                                        const char *full_objective,
                                        const char *claimed_summary, Buf *report_out) {
    if (report_out) buf_clear(report_out);
    if (subagent_current_depth() >= SUBAGENT_MAX_DEPTH) {
        if (report_out) buf_append_str(report_out, "error: max subagent depth reached for RLM verifier");
        return RLM_VERIFY_FAIL;
    }
    const char *obj_txt = (full_objective && full_objective[0]) ? full_objective : rt->objective;
    SubagentSpec sp;
    memset(&sp, 0, sizeof(sp));
    snprintf(sp.name, sizeof(sp.name), "rlm-verifier");
    sp.read_only = true;
    snprintf(sp.prompt, sizeof(sp.prompt),
             "Blind READ-ONLY adversarial verifier. Independently check whether the workspace satisfies "
             "every requirement of the objective below—never trust the summary blindly.\n"
             "IMPORTANT: You are in READ-ONLY mode (shell_exec/rlm_exec are intentionally disabled) with a tight budget (<= 8 tool calls). "
             "Be fast and surgical: inspect ONLY the required output files, exact paths mentioned in the objective/summary, code logic, formats, and key edge cases via "
             "read_range/mem_find/mem_get/blob_get/graph_find/graph_map—do NOT waste calls searching for nonexistent tools or reading huge raw input files. "
             "Do NOT fail merely because you cannot run shell commands or list directories. Fail ONLY on a concrete missing/wrong output file, wrong format/value, syntax/logic bug, or unmet requirement.\n\n"
             "Objective:\n%.2200s\n\n"
             "Claimed summary:\n%.650s\n\n"
             "End your final line with EXACTLY 'VERDICT: PASS' or 'VERDICT: FAIL: <concrete blockers>'.",
             obj_txt, (claimed_summary && claimed_summary[0]) ? claimed_summary : "(none)");

    SubagentCfg scfg;
    int sto = opts->timeout_explicit ? (opts->timeout_sec == 0 ? 90 : opts->timeout_sec)
                                     : 90;
    if (sto <= 0 || sto > 90) sto = 90;
    if (opts->max_wall_sec > 0 && rt->goal_t0_ns > 0) {
        uint64_t el_s = (now_mono_ns() - rt->goal_t0_ns) / 1000000000ULL;
        int rem_s = (el_s < (uint64_t)opts->max_wall_sec) ? (int)((uint64_t)opts->max_wall_sec - el_s) : 0;
        if (rem_s < 25) {
            fprintf(stderr, "[zaiq goal] skipping blind verifier (%ds wall budget remaining; omitting goal_verified)\n", rem_s);
            return RLM_VERIFY_SKIPPED_WALL;
        }
        int cap_sto = rem_s - 10;
        if (cap_sto < 20) cap_sto = 20;
        if (sto > cap_sto) sto = cap_sto;
    }
    build_subagent_cfg(rt, opts, sto, &scfg);
    scfg.max_steps = 9;
    scfg.reserve_out = (opts->reserve_out > 0 && opts->reserve_out < 4096u) ? opts->reserve_out : 4096u;
    scfg.odd_mode = "fast";
    SubagentResult sres;
    subagent_results_init(&sres, 1u);
    SubagentUiState su = { .ui = &rt->ui, .frame = 0u };
    char berr[256] = {0};
    bool ran = subagent_run_batch(&scfg, &sp, 1u, &rt->store, &rt->cfg,
                                  &g_cancel, on_subagent_progress, &su, &sres,
                                  berr, sizeof(berr));
    ui_subagent_clear_progress(&rt->ui);
    if (!ran || !sres.ok) {
        if (report_out) {
            buf_append_str(report_out, sres.err[0] ? sres.err : (berr[0] ? berr : "RLM verifier subagent failed"));
        }
        subagent_results_free(&sres, 1u);
        return RLM_VERIFY_FAIL;
    }
    const char *txt = sres.output.data ? sres.output.data : "";
    if (report_out) {
        if (sres.output.len > 0) buf_append(report_out, txt, sres.output.len);
        else buf_append_str(report_out, "RLM verifier produced empty output (no verdict)");
    }
    bool passed = odd_verdict_is_pass(txt, sres.output.len);
    subagent_results_free(&sres, 1u);
    return passed ? RLM_VERIFY_PASS : RLM_VERIFY_FAIL;
}

static int run_goal_loop(RuntimeState *rt, const CliOpts *opts, const char *objective) {
    g_cancel = 0;
    if (objective && objective[0]) {
        copy_single_line_utf8(rt->objective, sizeof(rt->objective), objective, strlen(objective));
    }
    const char *full_obj = (objective && objective[0]) ? objective : rt->objective;
    if (!full_obj[0]) {
        fprintf(stderr, "error: goal requires an objective\n");
        return 2;
    }

    rt->goal_steps = 0;
    rt->goal_rlm_calls = 0;
    rt->goal_mut_tools = 0;
    rt->goal_tool_errs = 0;
    rt->goal_t0_ns = now_mono_ns();
    rt->wall_warn_65 = false;
    rt->wall_warn_85 = false;
    fprintf(stderr, "[zaiq goal] start max_iters=%d max_tokens=%llu max_wall=%d rlm_verify=%s verify=%s odd=%s\n",
            opts->max_iters, (unsigned long long)opts->max_tokens, opts->max_wall_sec,
            rlm_verify_mode_str(rt->rlm_verify_mode),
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
        if (!rt->odd_buf[0] && rt->odd.mode == ODD_MODE_FAST) {
            buf_append_f(&prompt,
                         "[GOAL ITER %u] Objective:\n%s\n\n"
                         "Keep thinking concise and action-oriented. Batch related shell checks; when rlm_exec is available, "
                         "keep parsed files, binary buffers, and test suites in persistent Python variables instead of repeating "
                         "one-shot python heredocs. Verify every requirement and edge case directly, then immediately stop tinkering "
                         "and call goal_done(summary) (or FINAL(summary) in rlm_exec) listing exact output/modified file paths and observed verification results. Call goal_blocked(reason) only if impossible.",
                         rt->goal_iters, full_obj);
        } else {
            buf_append_f(&prompt,
                         "[GOAL ITER %u] Objective:\n%s\n\n"
                         "Work strictly toward completion using pointer memories (mem_find/mem_get/mem_put) "
                         "and repo ODD docs. Call goal_done(summary) once verified, or goal_blocked(reason) if stuck.",
                         rt->goal_iters, full_obj);
        }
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
            /* Native ODD automatic --ro verifier gate on high-risk diffs or strict mode (S33). */
            (void)odd_classify_git_diff(&rt->odd, rt->ui.cwd, &g_cancel);
            if (!opts->read_only && odd_needs_verifier(&rt->odd) && !rt->odd.verified &&
                subagent_current_depth() < SUBAGENT_MAX_DEPTH) {
                Buf ov_out;
                buf_init(&ov_out);
                fprintf(stderr, "[zaiq goal] ODD gate triggered (%s) — running independent --ro verifier\n",
                        rt->odd.risk_reason[0] ? rt->odd.risk_reason : odd_mode_to_str(rt->odd.mode));
                bool ov_pass = run_odd_verifier(rt, opts, &ov_out);
                if (g_cancel) {
                    fprintf(stderr, "\n[zaiq goal] cancelled during ODD verifier\n");
                    buf_free(&ov_out);
                    buf_free(&sig_text);
                    buf_free(&last_msg);
                    rc = 130;
                    break;
                }
                if (!ov_pass) {
                    fprintf(stderr, "[zaiq goal] ODD verifier FAILED; continuing loop\n");
                    buf_append_f(&feedback, "goal_done REJECTED — ODD --ro verifier reported blockers:\n%s",
                                 ov_out.data ? ov_out.data : "(no details)");
                    rt_roll(rt, rt->goal_iters, "[ITER] ODD verifier blockers");
                    buf_free(&ov_out);
                    buf_free(&sig_text);
                    buf_free(&last_msg);
                    continue;
                }
                buf_free(&ov_out);
            }
            /* Blind --ro RLM verifier gate when --rlm-verify (always|auto) is active (S49/S51, fail-closed at max depth). */
            bool goal_verified = true;
            bool run_blind_v = false;
            if (!opts->read_only && rt->rlm_verify_mode == RLM_VERIFY_MODE_ALWAYS) {
                run_blind_v = true;
            } else if (!opts->read_only && rt->rlm_verify_mode == RLM_VERIFY_MODE_AUTO) {
                bool multi_iter = (done_iters > 1u) || (opts->resume && rt->goal_iters > 1u);
                bool complex_or_suspicious = (rt->goal_rlm_calls > 0u ||
                                              rt->goal_steps >= 6u ||
                                              rt->goal_mut_tools >= 3u ||
                                              rt->goal_mut_tools == 0u ||
                                              rt->goal_tool_errs > 0u ||
                                              multi_iter);
                if (complex_or_suspicious) {
                    run_blind_v = true;
                } else {
                    fprintf(stderr,
                            "[zaiq goal] RLM verifier auto-skipped (fast deterministic task: steps=%u mut=%u rlm=%u err=%u)\n",
                            rt->goal_steps, rt->goal_mut_tools, rt->goal_rlm_calls, rt->goal_tool_errs);
                }
            }
            if (run_blind_v) {
                Buf rv_out;
                buf_init(&rv_out);
                fprintf(stderr, "[zaiq goal] RLM verifier gate — running blind --ro verifier\n");
                RlmVerifyStatus rv_st = run_rlm_verifier(rt, opts, full_obj,
                                                         sig_text.data && sig_text.data[0] ? sig_text.data : "",
                                                         &rv_out);
                if (g_cancel) {
                    fprintf(stderr, "\n[zaiq goal] cancelled during RLM verifier\n");
                    buf_free(&rv_out);
                    buf_free(&sig_text);
                    buf_free(&last_msg);
                    rc = 130;
                    break;
                }
                if (rv_st == RLM_VERIFY_FAIL) {
                    char rprev[180];
                    copy_single_line_utf8(rprev, sizeof(rprev),
                                          rv_out.data ? rv_out.data : "", rv_out.len);
                    fprintf(stderr, "[zaiq goal] RLM verifier FAILED; continuing loop (%s)\n",
                            rprev[0] ? rprev : "no details");
                    buf_append_f(&feedback, "goal_done REJECTED — RLM blind --ro verifier reported blockers:\n%s",
                                 (rv_out.data && rv_out.data[0]) ? rv_out.data : "(no details)");
                    (void)rt_roll_keep_recent(rt, rt->goal_iters, "[ITER] RLM verifier blockers", 4u, NULL, true);
                    buf_free(&rv_out);
                    buf_free(&sig_text);
                    buf_free(&last_msg);
                    continue;
                }
                if (rv_st == RLM_VERIFY_SKIPPED_WALL) {
                    /* S50-B7: Never emit goal_verified into session.jsonl when blind verifier was skipped. */
                    goal_verified = false;
                }
                buf_free(&rv_out);
            }
            const char *sum = sig_text.data && sig_text.data[0] ? sig_text.data : "completed";
            printf("[GOAL DONE] %s\n", sum);
            if (goal_verified) {
                (void)session_append_goal_verified(&rt->sess, rt->goal_iters, sum);
            }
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
        (void)rt_roll_keep_recent(rt, rt->goal_iters, rsum, 4u, NULL, true);
        if (out == PROMPT_OK) {
            buf_append_str(&feedback,
                           "Previous iteration ended with a text reply instead of calling goal_done(summary) or goal_blocked(reason). "
                           "Run direct verification checks to confirm every requirement is satisfied, then call goal_done(summary).");
        }
        /* Carry any queued steer messages into the next iteration's feedback AFTER rolling. */
        (void)drain_steer_to_feedback(rt, &feedback);
        buf_free(&sig_text);
        buf_free(&last_msg);
    }

    fprintf(stderr, "[zaiq goal] finish rc=%d iters=%u (tok=%llu)\n",
            rc, rt->goal_iters, (unsigned long long)(rt->total_in_tok + rt->total_out_tok));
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
            fprintf(stderr, "error: invalid --provider '%s' (use openai|openrouter|custom|codex|agy)\n", pv);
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
    if (strcmp(a, "--key-env") == 0 && *i + 1 < argc)    { opts->key_env = argv[++(*i)]; opts->key_env_explicit = true; return true; }
    if (strcmp(a, "--dir") == 0 && *i + 1 < argc)        { opts->dir = argv[++(*i)]; return true; }
    if ((strcmp(a, "--session") == 0 || strcmp(a, "--chat") == 0) && *i + 1 < argc) {
        opts->session_id = argv[++(*i)]; return true;
    }
    if (strcmp(a, "--image") == 0 && *i + 1 < argc)      { opts->image_path = argv[++(*i)]; return true; }
    if (strcmp(a, "--odd") == 0 && *i + 1 < argc)        { opts->odd_path = argv[++(*i)]; return true; }
    if (strcmp(a, "--odd-mode") == 0 && *i + 1 < argc) {
        const char *om = argv[++(*i)];
        if (!odd_mode_from_str(om, &opts->odd_mode)) {
            fprintf(stderr, "error: invalid --odd-mode '%s' (use auto|fast|strict)\n", om);
            exit(2);
        }
        opts->odd_mode_explicit = true;
        return true;
    }
    if (strcmp(a, "--verify-cmd") == 0 && *i + 1 < argc) { opts->verify_cmd = argv[++(*i)]; return true; }
    if (strcmp(a, "--max-ctx") == 0 && *i + 1 < argc)    { opts->max_ctx = (size_t)strtoull(argv[++(*i)], NULL, 10); return true; }
    if (strcmp(a, "--max-workmem") == 0 && *i + 1 < argc){ opts->max_workmem = (size_t)strtoull(argv[++(*i)], NULL, 10); return true; }
    if (strcmp(a, "--reserve-out") == 0 && *i + 1 < argc){ opts->reserve_out = (size_t)strtoull(argv[++(*i)], NULL, 10); return true; }
    if (strcmp(a, "--blob-thresh") == 0 && *i + 1 < argc){ opts->blob_thresh = (size_t)strtoull(argv[++(*i)], NULL, 10); return true; }
    if (strcmp(a, "--max-tokens") == 0 && *i + 1 < argc) { opts->max_tokens = strtoull(argv[++(*i)], NULL, 10); return true; }
    if (strcmp(a, "--max-steps") == 0 && *i + 1 < argc)  { opts->max_steps = atoi(argv[++(*i)]); return true; }
    if (strcmp(a, "--max-iters") == 0 && *i + 1 < argc)  { opts->max_iters = atoi(argv[++(*i)]); return true; }
    if (strcmp(a, "--max-wall") == 0 && *i + 1 < argc)   { opts->max_wall_sec = parse_nonneg_int_clamped(argv[++(*i)], 86400 * 7); return true; }
    if (strcmp(a, "--max-retries") == 0 && *i + 1 < argc){ opts->max_retries = atoi(argv[++(*i)]); return true; }
    if (strcmp(a, "--timeout") == 0 && *i + 1 < argc)    { opts->timeout_sec = atoi(argv[++(*i)]); opts->timeout_explicit = true; return true; }
    if (strcmp(a, "--ro") == 0 || strcmp(a, "--read-only") == 0) { opts->read_only = true; return true; }
    if (strcmp(a, "--rlm") == 0)                         { opts->rlm_mode = true; return true; }
    if (strcmp(a, "--rlm-verify") == 0) {
        opts->rlm_verify_mode = RLM_VERIFY_MODE_ALWAYS;
        opts->rlm_verify_explicit = true;
        if (*i + 1 < argc) {
            RlmVerifyMode pm;
            if (parse_rlm_verify_mode(argv[*i + 1], &pm)) {
                opts->rlm_verify_mode = pm;
                (*i)++;
            }
        }
        return true;
    }
    if (strncmp(a, "--rlm-verify=", 13u) == 0) {
        RlmVerifyMode pm;
        if (!parse_rlm_verify_mode(a + 13, &pm)) {
            fprintf(stderr, "error: invalid --rlm-verify mode '%s' (use always|auto|off)\n", a + 13);
            exit(2);
        }
        opts->rlm_verify_mode = pm;
        opts->rlm_verify_explicit = true;
        return true;
    }
    if (strcmp(a, "--no-rlm-verify") == 0) {
        opts->rlm_verify_mode = RLM_VERIFY_MODE_OFF;
        opts->rlm_verify_explicit = true;
        return true;
    }
    if (strcmp(a, "--harness-ro") == 0)                  { opts->harness_ro = true; return true; }
    if (strcmp(a, "--resume") == 0)                      { opts->resume = true; return true; }
    if (strcmp(a, "--thinking") == 0)                    { opts->thinking = true; return true; }
    if (strcmp(a, "--verbose") == 0)                     { opts->verbose = true; return true; }
    return false;
}

static int cmd_goal(int argc, char **argv) {
    CliOpts opts;
    opts_init(&opts);
    const char *objective = NULL;
    bool end_opts = false;
    for (int i = 0; i < argc; i++) {
        if (!end_opts && strcmp(argv[i], "--") == 0) {
            end_opts = true;
            continue;
        }
        if (!end_opts && (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0)) {
            print_usage();
            return 0;
        }
        if (!end_opts && parse_common_opt(argc, argv, &i, &opts)) continue;
        if (!objective && (end_opts || argv[i][0] != '-')) objective = argv[i];
        else {
            fprintf(stderr, "error: unknown option '%s'\n", argv[i]);
            return 2;
        }
    }

    opts_finalize(&opts);
    if (refine_is_frozen(opts.harness_ro, opts.read_only)) (void)setenv("ZAIQ_HARNESS_RO", "1", 1);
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

static void apply_provider_switch_ex(RuntimeState *rt, const CliOpts *opts,
                                     ProviderKind np, const OpenAiPreset *preset,
                                     const char *override_url, const char *override_model,
                                     bool had_prior) {
    agy_close(&rt->agy);
    codex_reset(&rt->codex);
    rlm_close(&rt->rlm);
    browser_session_close(&rt->browser);
    rt->last_stats.total_tokens = 0;
    rt->provider = np;
    rt->key_env_explicit = false;
    rt->key_env_buf[0] = '\0';

    ExtUserPrefs sprefs;
    memset(&sprefs, 0, sizeof(sprefs));
    (void)ext_prefs_load(rt->ext.home_dir, &sprefs);

    char old_custom_norm[512];
    old_custom_norm[0] = '\0';
    if (sprefs.custom_url[0]) {
        (void)ext_normalize_chat_url(sprefs.custom_url, old_custom_norm, sizeof(old_custom_norm));
    }

    if (preset) {
        rt->provider = PROVIDER_CUSTOM;
        rt->effort_buf[0] = '\0';
        copy_single_line_utf8(rt->url_buf, sizeof(rt->url_buf), preset->url, strlen(preset->url));
        copy_single_line_utf8(rt->model_buf, sizeof(rt->model_buf), preset->model, strlen(preset->model));
        if (preset->key_env && preset->key_env[0]) {
            copy_single_line_utf8(rt->key_env_buf, sizeof(rt->key_env_buf),
                                  preset->key_env, strlen(preset->key_env));
        } else {
            (void)ext_secret_clear(rt->ext.home_dir, "custom", NULL, 0);
        }
    } else if (np == PROVIDER_AGY) {
        rt->url_buf[0] = '\0';
        const char *dm = sprefs.agy_model[0] ? sprefs.agy_model : provider_default_model(np);
        copy_single_line_utf8(rt->model_buf, sizeof(rt->model_buf), dm, strlen(dm));
        if (sprefs.effort[0] && valid_effort(sprefs.effort)) {
            copy_single_line_utf8(rt->effort_buf, sizeof(rt->effort_buf),
                                  sprefs.effort, strlen(sprefs.effort));
        } else {
            rt->effort_buf[0] = '\0';
        }
    } else if (np == PROVIDER_CODEX) {
        rt->url_buf[0] = '\0';
        rt->effort_buf[0] = '\0';
        const char *dm = sprefs.codex_model[0] ? sprefs.codex_model : provider_default_model(np);
        copy_single_line_utf8(rt->model_buf, sizeof(rt->model_buf), dm, strlen(dm));
    } else if (np == PROVIDER_OPENAI) {
        rt->effort_buf[0] = '\0';
        copy_single_line_utf8(rt->url_buf, sizeof(rt->url_buf), OPENAI_DEFAULT_URL, strlen(OPENAI_DEFAULT_URL));
        const char *dm = sprefs.openai_model[0] ? sprefs.openai_model : provider_default_model(np);
        copy_single_line_utf8(rt->model_buf, sizeof(rt->model_buf), dm, strlen(dm));
    } else if (np == PROVIDER_OPENROUTER) {
        rt->effort_buf[0] = '\0';
        copy_single_line_utf8(rt->url_buf, sizeof(rt->url_buf), OPENROUTER_DEFAULT_URL, strlen(OPENROUTER_DEFAULT_URL));
        const char *dm = sprefs.openrouter_model[0] ? sprefs.openrouter_model : provider_default_model(np);
        copy_single_line_utf8(rt->model_buf, sizeof(rt->model_buf), dm, strlen(dm));
    } else {
        rt->effort_buf[0] = '\0';
        if (override_url && override_url[0]) {
            copy_single_line_utf8(rt->url_buf, sizeof(rt->url_buf), override_url, strlen(override_url));
        } else if (old_custom_norm[0]) {
            copy_single_line_utf8(rt->url_buf, sizeof(rt->url_buf), old_custom_norm, strlen(old_custom_norm));
        } else {
            copy_single_line_utf8(rt->url_buf, sizeof(rt->url_buf), CUSTOM_DEFAULT_URL, strlen(CUSTOM_DEFAULT_URL));
        }
        bool same_custom_url = (!override_url || !override_url[0]) ||
                               (old_custom_norm[0] && strcmp(override_url, old_custom_norm) == 0);
        if (same_custom_url && sprefs.custom_key_env[0] && valid_env_var_name(sprefs.custom_key_env)) {
            copy_single_line_utf8(rt->key_env_buf, sizeof(rt->key_env_buf),
                                  sprefs.custom_key_env, strlen(sprefs.custom_key_env));
        } else if (!same_custom_url) {
            (void)ext_secret_clear(rt->ext.home_dir, "custom", NULL, 0);
        }
        const char *dm = sprefs.custom_model[0] ? sprefs.custom_model : provider_default_model(PROVIDER_CUSTOM);
        copy_single_line_utf8(rt->model_buf, sizeof(rt->model_buf), dm, strlen(dm));
    }
    if (override_url && override_url[0] && provider_is_http(rt->provider)) {
        copy_single_line_utf8(rt->url_buf, sizeof(rt->url_buf), override_url, strlen(override_url));
    }
    if (override_model && override_model[0]) {
        copy_single_line_utf8(rt->model_buf, sizeof(rt->model_buf), override_model, strlen(override_model));
    }
    save_runtime_prefs(rt);
    refresh_repl_header(rt, opts, had_prior);
}

static void apply_provider_switch(RuntimeState *rt, const CliOpts *opts,
                                  ProviderKind np, const OpenAiPreset *preset,
                                  bool had_prior) {
    apply_provider_switch_ex(rt, opts, np, preset, NULL, NULL, had_prior);
}

static void print_auth_status(const char *home_dir, ProviderKind active_prov,
                              const char *active_url, const char *active_model,
                              const char *key_env, bool key_env_explicit) {
    ExtUserPrefs prefs;
    memset(&prefs, 0, sizeof(prefs));
    (void)ext_prefs_load(home_dir, &prefs);

    printf("Active backend: %s · model=%s", provider_name(active_prov),
           (active_model && active_model[0]) ? active_model : provider_default_model(active_prov));
    if (provider_is_http(active_prov) && active_url && active_url[0]) {
        printf(" · url=%s", active_url);
    }
    putchar('\n');

    char saved_custom_norm[512];
    saved_custom_norm[0] = '\0';
    if (prefs.custom_url[0]) {
        (void)ext_normalize_chat_url(prefs.custom_url, saved_custom_norm, sizeof(saved_custom_norm));
    }

    static const ProviderKind HTTP_PROVS[] = { PROVIDER_OPENAI, PROVIDER_OPENROUTER, PROVIDER_CUSTOM };
    for (size_t i = 0; i < 3; i++) {
        ProviderKind pk = HTTP_PROVS[i];
        char key[1024], src[64], mask[32];
        key[0] = '\0';
        const char *url = (pk == PROVIDER_OPENAI) ? OPENAI_DEFAULT_URL
                        : (pk == PROVIDER_OPENROUTER) ? OPENROUTER_DEFAULT_URL
                        : (saved_custom_norm[0] ? saved_custom_norm : CUSTOM_DEFAULT_URL);
        const char *ke = (pk == active_prov && key_env_explicit) ? key_env
                       : (pk == PROVIDER_CUSTOM ? (prefs.custom_key_env[0] ? prefs.custom_key_env : key_env) : NULL);
        bool ex = (pk == active_prov) ? key_env_explicit : false;
        bool ok = resolve_provider_api_key(home_dir, pk, url, saved_custom_norm,
                                           ke, ex, key, sizeof(key), src, sizeof(src));
        if (ok) ext_secret_mask(key, mask, sizeof(mask));
        else strcpy(mask, "(not set)");
        zero_secret_buf(key, sizeof(key));
        printf("  %-11s %-12s %-22s %s\n", provider_name(pk), mask, src, url);
    }
    const char *cbin = codex_bin_name();
    const char *env_agy = getenv("ZAIQ_AGY_BIN");
    const char *abin = (env_agy && env_agy[0]) ? env_agy : "agy";
    printf("  %-11s %-12s %s\n", "codex",
           bin_in_path(cbin) ? "installed" : "not found",
           "OpenAI Device Code (zaiq auth openai-device)");
    printf("  %-11s %-12s %s\n", "agy",
           bin_in_path(abin) ? "installed" : "not found",
           "Local CLI adapter");
    /* Advisory 5: Display optional search API keys & SearXNG URL (masked). */
    {
        char skey[1024], smask[32];
        const char *ebr = getenv("BRAVE_API_KEY");
        bool has_br = (ebr && ebr[0]);
        if (has_br) ext_secret_mask(ebr, smask, sizeof(smask));
        else if (ext_secret_get(home_dir, "brave", skey, sizeof(skey))) {
            has_br = true;
            ext_secret_mask(skey, smask, sizeof(smask));
            zero_secret_buf(skey, sizeof(skey));
        } else strcpy(smask, "(not set)");
        printf("  %-11s %-12s %-22s %s\n", "brave", smask,
               (ebr && ebr[0]) ? "env:BRAVE_API_KEY" : (has_br ? "~/.zaiq/secrets.json" : "optional search"),
               "zaiq auth search brave");

        const char *etv = getenv("TAVILY_API_KEY");
        bool has_tv = (etv && etv[0]);
        if (has_tv) ext_secret_mask(etv, smask, sizeof(smask));
        else if (ext_secret_get(home_dir, "tavily", skey, sizeof(skey))) {
            has_tv = true;
            ext_secret_mask(skey, smask, sizeof(smask));
            zero_secret_buf(skey, sizeof(skey));
        } else strcpy(smask, "(not set)");
        printf("  %-11s %-12s %-22s %s\n", "tavily", smask,
               (etv && etv[0]) ? "env:TAVILY_API_KEY" : (has_tv ? "~/.zaiq/secrets.json" : "optional search"),
               "zaiq auth search tavily");

        const char *esx = getenv("SEARXNG_URL");
        const char *sx_val = (esx && esx[0]) ? esx : prefs.searxng_url;
        printf("  %-11s %-12s %-22s %s\n", "searxng",
               (sx_val && sx_val[0]) ? "configured" : "(not set)",
               (esx && esx[0]) ? "env:SEARXNG_URL" : (prefs.searxng_url[0] ? "~/.zaiq/config.json" : "optional search"),
               (sx_val && sx_val[0]) ? sx_val : "zaiq auth search searxng <url>");

        const char *ec7 = getenv("CONTEXT7_API_KEY");
        bool has_c7 = (ec7 && ec7[0]);
        if (has_c7) ext_secret_mask(ec7, smask, sizeof(smask));
        else if (ext_secret_get(home_dir, "context7", skey, sizeof(skey))) {
            has_c7 = true;
            ext_secret_mask(skey, smask, sizeof(smask));
            zero_secret_buf(skey, sizeof(skey));
        } else strcpy(smask, "(not set)");
        printf("  %-11s %-12s %-22s %s\n", "context7", smask,
               (ec7 && ec7[0]) ? "env:CONTEXT7_API_KEY" : (has_c7 ? "~/.zaiq/secrets.json" : "optional docs"),
               "zaiq auth search context7");
    }
    printf("Presets: groq, deepseek, together, fireworks, xai, mistral, ollama, strata\n");
    printf("Search:  zero-key native federation enabled by default (/auth search <brave|tavily|context7|searxng>)\n");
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
    if (refine_is_frozen(opts.harness_ro, opts.read_only)) (void)setenv("ZAIQ_HARNESS_RO", "1", 1);

    bool had_prior = !opts.resume && session_exists_chat(opts.dir, opts.session_id);
    RuntimeState rt;
    if (!rt_open(&rt, &opts)) return 1;

    int rc = 0;
    if (opts.prompt) {
        g_cancel = 0;
        copy_single_line_utf8(rt.objective, sizeof(rt.objective), opts.prompt, strlen(opts.prompt));
        PromptOutcome po = run_agent_prompt_ex(&rt, &opts, opts.prompt,
                                               rt.images.count > 0 ? &rt.images : NULL,
                                               false, NULL, NULL);
        if (!opts.read_only && rt.sess.chat_id[0] && strcmp(rt.sess.chat_id, "default") != 0) {
            (void)session_reg_touch(rt.ext.home_dir, rt.sess.chat_id, rt.ui.cwd, opts.dir,
                                    NULL, provider_name(rt.provider), rt.model_buf, 2u);
        }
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
        if (provider_is_http(rt.provider) && !is_loopback_http_url(rt.url_buf)) {
            char tmp_key[1024];
            ExtUserPrefs cp;
            memset(&cp, 0, sizeof(cp));
            char saved_cn[512];
            saved_cn[0] = '\0';
            if (rt.provider == PROVIDER_CUSTOM) {
                (void)ext_prefs_load(rt.ext.home_dir, &cp);
                if (cp.custom_url[0]) (void)ext_normalize_chat_url(cp.custom_url, saved_cn, sizeof(saved_cn));
            }
            bool has_k = resolve_provider_api_key(rt.ext.home_dir, rt.provider,
                                                  rt.url_buf, saved_cn,
                                                  rt.key_env_buf, rt.key_env_explicit,
                                                  tmp_key, sizeof(tmp_key), NULL, 0);
            zero_secret_buf(tmp_key, sizeof(tmp_key));
            if (!has_k) {
                char wmsg[300];
                snprintf(wmsg, sizeof(wmsg),
                         "no API key configured for %s — run /auth set %s (saved 0600) or /auth openai-device",
                         provider_name(rt.provider), provider_name(rt.provider));
                ui_warn(&rt.ui, wmsg);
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
                codex_reset(&rt.codex);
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
                if (rt.provider == PROVIDER_CUSTOM) {
                    char msg[960];
                    snprintf(msg, sizeof(msg),
                             "custom model = %s (url = %s) · set any model id via: /model <model-id>",
                             rt.model_buf, rt.url_buf);
                    ui_info(&rt.ui, msg);
                    continue;
                }
                const char *const *ids = OR_MODEL_IDS;
                const char *const *descs = OR_MODEL_DESCS;
                size_t cnt = sizeof(OR_MODEL_IDS) / sizeof(OR_MODEL_IDS[0]);
                if (rt.provider == PROVIDER_AGY) {
                    ids = AGY_MODEL_IDS; descs = AGY_MODEL_DESCS;
                    cnt = sizeof(AGY_MODEL_IDS) / sizeof(AGY_MODEL_IDS[0]);
                } else if (rt.provider == PROVIDER_OPENAI) {
                    ids = OPENAI_MODEL_IDS; descs = OPENAI_MODEL_DESCS;
                    cnt = sizeof(OPENAI_MODEL_IDS) / sizeof(OPENAI_MODEL_IDS[0]);
                } else if (rt.provider == PROVIDER_CODEX) {
                    ids = CODEX_MODEL_IDS; descs = CODEX_MODEL_DESCS;
                    cnt = sizeof(CODEX_MODEL_IDS) / sizeof(CODEX_MODEL_IDS[0]);
                }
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
                        } else if (changed && rt.provider == PROVIDER_CODEX && rt.codex.thread_id[0]) {
                            codex_reset(&rt.codex);
                            rt.last_stats.total_tokens = 0;
                            restarted = true;
                        }
                        if (changed) refresh_repl_header(&rt, &opts, had_prior);
                        char msg[360];
                        snprintf(msg, sizeof(msg), "model = %s%s (saved as default)", rt.model_buf,
                                 restarted ? " · fresh session on next turn" : "");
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
                size_t cnt = sizeof(PROVIDER_IDS) / sizeof(PROVIDER_IDS[0]);
                size_t cur = 0;
                const char *cur_name = provider_name(rt.provider);
                for (size_t k = 0; k < cnt; k++) {
                    if (strcmp(PROVIDER_IDS[k], cur_name) == 0) { cur = k; break; }
                }
                if (rt.ui.tty_in && rt.ui.tty_err) {
                    int pick = ui_select_menu(&rt.ui, "Backend provider",
                                              PROVIDER_IDS, PROVIDER_DESCS, cnt, cur, &g_cancel);
                    if (pick >= 0 && (size_t)pick < cnt) {
                        ProviderKind np;
                        if (parse_provider(PROVIDER_IDS[pick], &np)) {
                            apply_provider_switch(&rt, &opts, np, NULL, had_prior);
                            char msg[384];
                            snprintf(msg, sizeof(msg), "provider = %s · model = %s (saved as default)",
                                     provider_name(rt.provider), rt.model_buf);
                            ui_info(&rt.ui, msg);
                        }
                    }
                } else {
                    char msg[384];
                    snprintf(msg, sizeof(msg),
                             "provider = %s (model = %s) · usage: /provider <openai|openrouter|custom|codex|agy|groq|deepseek|ollama|strata>",
                             provider_name(rt.provider), rt.model_buf);
                    ui_info(&rt.ui, msg);
                }
                continue;
            }
            if (strcmp(line, "/auth") == 0 || strcmp(line, "/key") == 0 ||
                strncmp(line, "/auth ", 6) == 0 || strncmp(line, "/key ", 5) == 0) {
                const char *arg = (line[1] == 'a')
                    ? ((line[5] == ' ') ? (line + 6) : "status")
                    : ((line[4] == ' ') ? (line + 5) : "status");
                while (*arg == ' ' || *arg == '\t') arg++;
                if (!arg[0] || strcmp(arg, "status") == 0) {
                    print_auth_status(rt.ext.home_dir, rt.provider, rt.url_buf, rt.model_buf,
                                      rt.key_env_buf, rt.key_env_explicit);
                    ui_info(&rt.ui,
                            "commands: /auth set <openai|openrouter|custom|groq|deepseek|xai|mistral|ollama|strata> | "
                            "/auth url <url> [model] | /auth openai-device | /auth clear <provider>");
                } else if (strcmp(arg, "openai-device") == 0 || strcmp(arg, "login") == 0 ||
                           strcmp(arg, "codex") == 0) {
                    char derr[256];
                    derr[0] = '\0';
                    ui_info(&rt.ui, "launching official OpenAI Codex Device Code login (`codex login --device-auth`)…");
                    if (codex_run_device_login(derr, sizeof(derr))) {
                        apply_provider_switch(&rt, &opts, PROVIDER_CODEX, NULL, had_prior);
                        ui_info(&rt.ui, "OpenAI Device Code login succeeded · switched to provider = codex");
                    } else {
                        ui_err(&rt.ui, derr[0] ? derr : "OpenAI device login failed");
                    }
                } else if (strncmp(arg, "url ", 4) == 0) {
                    const char *u = arg + 4;
                    while (*u == ' ' || *u == '\t') u++;
                    char raw_url[512], mod[256];
                    raw_url[0] = '\0'; mod[0] = '\0';
                    size_t ui_len = 0;
                    while (u[ui_len] && u[ui_len] != ' ' && u[ui_len] != '\t') ui_len++;
                    if (ui_len > 0 && ui_len < sizeof(raw_url)) {
                        memcpy(raw_url, u, ui_len);
                        raw_url[ui_len] = '\0';
                    }
                    const char *mptr = u + ui_len;
                    while (*mptr == ' ' || *mptr == '\t') mptr++;
                    if (*mptr) copy_single_line_utf8(mod, sizeof(mod), mptr, strlen(mptr));
                    char norm[512];
                    if (!ext_normalize_chat_url(raw_url, norm, sizeof(norm))) {
                        ui_err(&rt.ui, "invalid URL (expected http:// or https://)");
                    } else {
                        ProviderKind np = infer_provider_from_url(norm);
                        apply_provider_switch_ex(&rt, &opts, np, NULL, norm, mod[0] ? mod : NULL, had_prior);
                        char msg[960];
                        snprintf(msg, sizeof(msg), "provider = %s · url = %s · model = %s (saved)",
                                 provider_name(rt.provider), rt.url_buf, rt.model_buf);
                        ui_info(&rt.ui, msg);
                    }
                } else if (strncmp(arg, "search ", 7) == 0) {
                    const char *sarg = arg + 7;
                    while (*sarg == ' ' || *sarg == '\t') sarg++;
                    char stype[32], sval[512];
                    stype[0] = '\0'; sval[0] = '\0';
                    size_t sl = 0;
                    while (sarg[sl] && sarg[sl] != ' ' && sarg[sl] != '\t') sl++;
                    if (sl > 0 && sl < sizeof(stype)) { memcpy(stype, sarg, sl); stype[sl] = '\0'; }
                    const char *sp = sarg + sl;
                    while (*sp == ' ' || *sp == '\t') sp++;
                    if (*sp) copy_single_line_utf8(sval, sizeof(sval), sp, strlen(sp));
                    if (strcasecmp(stype, "searxng") == 0) {
                        ExtUserPrefs pr;
                        (void)ext_prefs_load(rt.ext.home_dir, &pr);
                        if (!sval[0] || strcasecmp(sval, "clear") == 0) {
                            pr.searxng_url[0] = '\0';
                            (void)ext_prefs_save(rt.ext.home_dir, &pr, NULL, 0);
                            ui_info(&rt.ui, "cleared saved searxng_url (back to zero-key native search)");
                        } else if (!http_is_valid_web_url(sval)) {
                            ui_err(&rt.ui, "invalid searxng URL (expected valid http(s)://host[:port][/path] without userinfo)");
                        } else {
                            copy_single_line_utf8(pr.searxng_url, sizeof(pr.searxng_url), sval, strlen(sval));
                            char perr[256];
                            if (ext_prefs_save(rt.ext.home_dir, &pr, perr, sizeof(perr))) {
                                char msg[640];
                                snprintf(msg, sizeof(msg), "saved searxng_url = %s in ~/.zaiq/config.json", pr.searxng_url);
                                ui_info(&rt.ui, msg);
                            } else {
                                ui_err(&rt.ui, perr[0] ? perr : "failed saving searxng_url");
                            }
                        }
                    } else if (strcasecmp(stype, "brave") == 0 || strcasecmp(stype, "tavily") == 0 ||
                               strcasecmp(stype, "context7") == 0) {
                        const char *sk = (strcasecmp(stype, "brave") == 0) ? "brave"
                                       : (strcasecmp(stype, "tavily") == 0 ? "tavily" : "context7");
                        char secret[1024], prompt[96], serr[256];
                        secret[0] = '\0'; serr[0] = '\0';
                        snprintf(prompt, sizeof(prompt), "%s API key", sk);
                        if (ui_read_secret(&rt.ui, prompt, secret, sizeof(secret), &g_cancel)) {
                            if (ext_secret_set(rt.ext.home_dir, sk, secret, serr, sizeof(serr))) {
                                char mask[32], msg[160];
                                ext_secret_mask(secret, mask, sizeof(mask));
                                snprintf(msg, sizeof(msg), "saved %s key (%s) in ~/.zaiq/secrets.json (0600)", sk, mask);
                                ui_info(&rt.ui, msg);
                            } else {
                                ui_err(&rt.ui, serr[0] ? serr : "failed saving API key");
                            }
                        } else {
                            ui_info(&rt.ui, "cancelled");
                        }
                        zero_secret_buf(secret, sizeof(secret));
                    } else {
                        ui_info(&rt.ui, "usage: /auth search <brave | tavily | context7 | searxng <url|clear>>");
                    }
                } else if (strncmp(arg, "clear ", 6) == 0) {
                    const char *t = arg + 6;
                    while (*t == ' ' || *t == '\t') t++;
                    ProviderKind tp;
                    if (strcasecmp(t, "brave") == 0 || strcasecmp(t, "tavily") == 0 ||
                        strcasecmp(t, "context7") == 0) {
                        const char *sk = (strcasecmp(t, "brave") == 0) ? "brave"
                                       : (strcasecmp(t, "tavily") == 0 ? "tavily" : "context7");
                        char serr[256];
                        if (ext_secret_clear(rt.ext.home_dir, sk, serr, sizeof(serr))) {
                            char msg[128];
                            snprintf(msg, sizeof(msg), "cleared saved API key for %s", sk);
                            ui_info(&rt.ui, msg);
                        } else {
                            ui_err(&rt.ui, serr[0] ? serr : "failed clearing secret");
                        }
                    } else if (!parse_provider(t, &tp) || !provider_is_http(tp)) {
                        ui_err(&rt.ui, "usage: /auth clear <openai|openrouter|custom|brave|tavily|context7>");
                    } else {
                        char serr[256];
                        if (ext_secret_clear(rt.ext.home_dir, provider_name(tp), serr, sizeof(serr))) {
                            char msg[128];
                            snprintf(msg, sizeof(msg), "cleared saved API key for %s", provider_name(tp));
                            ui_info(&rt.ui, msg);
                        } else {
                            ui_err(&rt.ui, serr[0] ? serr : "failed clearing secret");
                        }
                    }
                } else if (strncmp(arg, "set ", 4) == 0 || strncmp(arg, "preset ", 7) == 0) {
                    const char *rest = (arg[0] == 'p') ? (arg + 7) : (arg + 4);
                    while (*rest == ' ' || *rest == '\t') rest++;
                    char target[64], opt2[160];
                    target[0] = '\0'; opt2[0] = '\0';
                    size_t tl = 0;
                    while (rest[tl] && rest[tl] != ' ' && rest[tl] != '\t') tl++;
                    if (tl > 0 && tl < sizeof(target)) { memcpy(target, rest, tl); target[tl] = '\0'; }
                    const char *r2 = rest + tl;
                    while (*r2 == ' ' || *r2 == '\t') r2++;
                    if (*r2) copy_single_line_utf8(opt2, sizeof(opt2), r2, strlen(r2));

                    const OpenAiPreset *pre = find_openai_preset(target);
                    ProviderKind tp = PROVIDER_CUSTOM;
                    if (!pre && (!parse_provider(target, &tp) || !provider_is_http(tp))) {
                        ui_err(&rt.ui, "usage: /auth set <openai|openrouter|custom|groq|deepseek|together|fireworks|xai|mistral|ollama|strata> [env:VAR]");
                    } else {
                        if (pre) {
                            apply_provider_switch(&rt, &opts, PROVIDER_CUSTOM, pre, had_prior);
                        } else {
                            apply_provider_switch(&rt, &opts, tp, NULL, had_prior);
                        }
                        if (strncmp(opt2, "env:", 4) == 0) {
                            const char *ev = opt2 + 4;
                            if (!valid_env_var_name(ev)) {
                                ui_err(&rt.ui, "invalid env var name (use ASCII [A-Za-z_][A-Za-z0-9_]*)");
                            } else {
                                copy_single_line_utf8(rt.key_env_buf, sizeof(rt.key_env_buf), ev, strlen(ev));
                                rt.key_env_explicit = true;
                                save_runtime_prefs(&rt);
                                char msg[256];
                                snprintf(msg, sizeof(msg), "configured %s to read API key from $%s",
                                         provider_name(rt.provider), rt.key_env_buf);
                                ui_info(&rt.ui, msg);
                            }
                        } else if (pre && (!pre->key_env || !pre->key_env[0])) {
                            (void)ext_secret_clear(rt.ext.home_dir, "custom", NULL, 0);
                            char msg[960];
                            snprintf(msg, sizeof(msg), "configured preset '%s' · url = %s · model = %s (no key required)",
                                     pre->name, rt.url_buf, rt.model_buf);
                            ui_info(&rt.ui, msg);
                        } else {
                            char prompt[160], secret[1024], serr[256];
                            secret[0] = '\0'; serr[0] = '\0';
                            snprintf(prompt, sizeof(prompt), "API key for %s (saved 0600 in ~/.zaiq/secrets.json, Enter to skip)",
                                     pre ? pre->name : provider_name(rt.provider));
                            if (ui_read_secret(&rt.ui, prompt, secret, sizeof(secret), &g_cancel)) {
                                if (ext_secret_set(rt.ext.home_dir, provider_name(rt.provider),
                                                   secret, serr, sizeof(serr))) {
                                    char mask[32], msg[256];
                                    ext_secret_mask(secret, mask, sizeof(mask));
                                    snprintf(msg, sizeof(msg), "saved %s API key (%s) with 0600 permissions",
                                             provider_name(rt.provider), mask);
                                    ui_info(&rt.ui, msg);
                                } else {
                                    ui_err(&rt.ui, serr[0] ? serr : "failed saving API key");
                                }
                            } else {
                                ui_info(&rt.ui, "skipped saving key (using environment variable if set)");
                            }
                            zero_secret_buf(secret, sizeof(secret));
                        }
                    }
                } else {
                    ui_info(&rt.ui,
                            "usage: /auth [status | set <provider|preset> [env:VAR] | url <url> [model] | openai-device | clear <provider>]");
                }
                continue;
            }
            if (strcmp(line, "/mem") == 0) {
                ui_info(&rt.ui, "usage: /mem <query> | /mem global <query> | /mem projects | /mem get <M#|G#>");
                continue;
            }
            if (strcmp(line, "/migrate") == 0 || strncmp(line, "/migrate ", 9) == 0) {
                const char *arg = (line[8] == ' ') ? (line + 9) : "all";
                while (*arg == ' ' || *arg == '\t') arg++;
                if (strcmp(arg, "list") == 0) {
                    Buf mb;
                    buf_init(&mb);
                    (void)migrate_list(rt.ext.home_dir, &mb);
                    printf("%s", mb.data ? mb.data : "");
                    buf_free(&mb);
                    continue;
                }
                if (strncmp(arg, "rollback", 8) == 0 &&
                    (arg[8] == '\0' || arg[8] == ' ' || arg[8] == '\t')) {
                    const char *mid = arg + 8;
                    while (*mid == ' ' || *mid == '\t') mid++;
                    Buf rb;
                    buf_init(&rb);
                    char rerr[256];
                    if (migrate_rollback(rt.ext.home_dir, mid[0] ? mid : "latest", &rb, rerr, sizeof(rerr))) {
                        ui_info(&rt.ui, rb.data ? rb.data : "rollback complete");
                    } else {
                        ui_err(&rt.ui, rerr[0] ? rerr : "rollback failed");
                    }
                    buf_free(&rb);
                    continue;
                }
                char src_tok[32] = "all";
                MigrateOpts mo;
                migrate_opts_init(&mo);
                mo.home_dir = rt.ext.home_dir;
                mo.dry_run = true;
                const char *p = arg;
                bool got_src = false;
                while (*p) {
                    while (*p == ' ' || *p == '\t') p++;
                    if (!*p) break;
                    const char *s = p;
                    while (*p && *p != ' ' && *p != '\t') p++;
                    size_t tl = (size_t)(p - s);
                    if (tl == 7u && strncmp(s, "--apply", 7u) == 0) mo.dry_run = false;
                    else if (tl == 9u && strncmp(s, "--dry-run", 9u) == 0) mo.dry_run = true;
                    else if (tl == 7u && strncmp(s, "--force", 7u) == 0) mo.force = true;
                    else if (!got_src && tl < sizeof(src_tok)) {
                        memcpy(src_tok, s, tl); src_tok[tl] = '\0'; got_src = true;
                    }
                }
                MigrateSource msrc;
                if (!migrate_parse_source(src_tok, &msrc)) {
                    ui_err(&rt.ui, "usage: /migrate [all|engram|claude|codex|antigravity|list|rollback] [--apply] [--force]");
                    continue;
                }
                MigrateReport rep;
                Buf mlog;
                buf_init(&mlog);
                bool mok = migrate_run(msrc, &mo, &g_cancel, &rep, &mlog);
                if (mlog.data && mlog.len > 0) fputs(mlog.data, stdout);
                if (mok) {
                    char msg[256];
                    snprintf(msg, sizeof(msg),
                             "%s (%llums): skills=%zu rules=%zu mcps=%zu secrets=%zu engram=%zu%s%s",
                             mo.dry_run ? "dry-run preview" : "migrated",
                             (unsigned long long)rep.dt_ms,
                             rep.skills_imported, rep.rules_imported, rep.mcps_imported,
                             rep.secrets_isolated, rep.engram_imported,
                             mo.dry_run ? " — re-run with --apply" : "",
                             rep.manifest_id[0] ? " (rollback ready)" : "");
                    ui_info(&rt.ui, msg);
                    if (!mo.dry_run) {
                        (void)ext_discover(&rt.ext, rt.ui.cwd);
                        (void)mcp_load_from_ext(&rt.mcp, &rt.ext, opts.dir);
                    }
                } else {
                    ui_err(&rt.ui, rep.err[0] ? rep.err : "migration failed");
                }
                buf_free(&mlog);
                continue;
            }
            if (strcmp(line, "/search") == 0) { ui_info(&rt.ui, "usage: /search <query>"); continue; }
            if (strcmp(line, "/scrape") == 0) { ui_info(&rt.ui, "usage: /scrape <url> [selector]"); continue; }
            if (strcmp(line, "/research") == 0) { ui_info(&rt.ui, "usage: /research <query>"); continue; }
            if (strcmp(line, "/sources") == 0 || strncmp(line, "/sources ", 9) == 0) {
                const char *arg = (line[8] == ' ') ? (line + 9) : "list";
                while (*arg == ' ' || *arg == '\t') arg++;
                if (strcmp(arg, "reset") == 0) {
                    if (web_ledger_reset(opts.dir)) ui_info(&rt.ui, "reset grounded web citation ledger");
                    else ui_err(&rt.ui, "failed resetting web citation ledger");
                } else {
                    Buf sb;
                    buf_init(&sb);
                    web_ledger_render(opts.dir, strcmp(arg, "render") == 0, &sb);
                    printf("%s\n", sb.data ? sb.data : "");
                    buf_free(&sb);
                }
                continue;
            }
            if (strcmp(line, "/browser") == 0 || strncmp(line, "/browser ", 9) == 0) {
                const char *arg = (line[8] == ' ') ? (line + 9) : "status";
                while (*arg == ' ' || *arg == '\t') arg++;
                if (!arg[0] || strcmp(arg, "status") == 0) {
                    BrowserInfo bi;
                    (void)browser_detect(&bi, NULL);
                    char msg[1200];
                    if (bi.backend != BROWSER_BACKEND_NONE) {
                        snprintf(msg, sizeof(msg), "micro-browser: %s (%.256s) · session: %s%s%.256s",
                                 bi.backend_name, bi.binary_path,
                                 rt.browser.active ? "active" : "idle",
                                 rt.browser.active && rt.browser.current_url[0] ? " · " : "",
                                 rt.browser.active && rt.browser.current_url[0] ? rt.browser.current_url : "");
                    } else {
                        snprintf(msg, sizeof(msg), "micro-browser: none installed (run /browser install for Lightpanda)");
                    }
                    ui_info(&rt.ui, msg);
                } else if (strcmp(arg, "install") == 0) {
                    char path[1024], berr[256];
                    UiSpinner wsp;
                    ui_spinner_start(&wsp, &rt.ui, NULL, true, "browser_install", "Lightpanda", 0, 0, NULL);
                    bool ok = browser_install_lightpanda(NULL, &g_cancel, path, sizeof(path), berr, sizeof(berr));
                    ui_spinner_stop(&wsp);
                    if (ok) {
                        char msg[1152];
                        snprintf(msg, sizeof(msg), "installed Lightpanda micro-browser -> %s", path);
                        ui_info(&rt.ui, msg);
                    } else {
                        ui_err(&rt.ui, berr[0] ? berr : "Lightpanda install failed");
                    }
                } else if (strcmp(arg, "close") == 0) {
                    browser_session_close(&rt.browser);
                    ui_info(&rt.ui, "micro-browser session closed");
                } else if (strncmp(arg, "open ", 5) == 0) {
                    const char *u = arg + 5;
                    while (*u == ' ' || *u == '\t') u++;
                    Buf bout;
                    buf_init(&bout);
                    uint64_t bid = 0;
                    bool berr = false;
                    UiSpinner wsp;
                    ui_spinner_start(&wsp, &rt.ui, NULL, true, "web_open", u, 0, 0, NULL);
                    browser_tool_open(&rt.browser, opts.dir, u, 500, false,
                                      &rt.store, &rt.cfg, &g_cancel, &bout, &bid, &berr);
                    ui_spinner_stop(&wsp);
                    if (berr) ui_err(&rt.ui, bout.data ? bout.data : "browser open failed");
                    else {
                        ui_print_assistant(&rt.ui, bout.data ? bout.data : "");
                        char hsum[180];
                        snprintf(hsum, sizeof(hsum), "[T%u] /browser open %.110s", rt.turns.next_id, u);
                        rt_push_turn(&rt, TURN_USER, bout.data ? bout.data : "", hsum, false, bid, NULL, NULL, NULL);
                    }
                    buf_free(&bout);
                } else {
                    ui_info(&rt.ui, "usage: /browser [status | install | open <url> | close]");
                }
                continue;
            }
            if (strncmp(line, "/search ", 8) == 0) {
                const char *q = line + 8;
                while (*q == ' ' || *q == '\t') q++;
                WebRuntimeSecrets wsec;
                WebCfg wcfg;
                web_cfg_populate(rt.ext.home_dir, opts.dir, &wsec, &wcfg);
                Buf wout;
                buf_init(&wout);
                uint64_t bid = 0;
                bool werr = false;
                UiSpinner wsp;
                ui_spinner_start(&wsp, &rt.ui, NULL, true, "web_search", q, 0, 0, NULL);
                web_tool_search(&wcfg, q, "auto", 8u, false, false, &rt.store, &rt.cfg,
                                &g_cancel, &wout, &bid, &werr);
                ui_spinner_stop(&wsp);
                web_secrets_wipe(&wsec);
                if (werr) ui_err(&rt.ui, wout.data ? wout.data : "search failed");
                else printf("%s\n", wout.data ? wout.data : "");
                buf_free(&wout);
                continue;
            }
            if (strncmp(line, "/scrape ", 8) == 0) {
                const char *arg = line + 8;
                while (*arg == ' ' || *arg == '\t') arg++;
                char u[1024], sel[128];
                u[0] = '\0'; sel[0] = '\0';
                size_t ul = 0;
                while (arg[ul] && arg[ul] != ' ' && arg[ul] != '\t') ul++;
                if (ul > 0 && ul < sizeof(u)) { memcpy(u, arg, ul); u[ul] = '\0'; }
                const char *sp = arg + ul;
                while (*sp == ' ' || *sp == '\t') sp++;
                if (*sp) copy_single_line_utf8(sel, sizeof(sel), sp, strlen(sp));
                WebRuntimeSecrets wsec;
                WebCfg wcfg;
                web_cfg_populate(rt.ext.home_dir, opts.dir, &wsec, &wcfg);
                Buf wout;
                buf_init(&wout);
                uint64_t bid = 0;
                bool werr = false;
                UiSpinner wsp;
                ui_spinner_start(&wsp, &rt.ui, NULL, true, "web_scrape", u, 0, 0, NULL);
                web_tool_scrape(&wcfg, u, sel[0] ? sel : NULL, false, true, false, false,
                                &rt.store, &rt.cfg, &g_cancel, &wout, &bid, &werr);
                ui_spinner_stop(&wsp);
                web_secrets_wipe(&wsec);
                if (werr) ui_err(&rt.ui, wout.data ? wout.data : "scrape failed");
                else {
                    ui_print_assistant(&rt.ui, wout.data ? wout.data : "");
                    char hsum[180];
                    snprintf(hsum, sizeof(hsum), "[T%u] /scrape %.120s%s", rt.turns.next_id, u,
                             bid > 0 ? " -> B#" : "");
                    rt_push_turn(&rt, TURN_USER, wout.data ? wout.data : "", hsum, false, bid, NULL, NULL, NULL);
                }
                buf_free(&wout);
                continue;
            }
            if (strncmp(line, "/research ", 10) == 0) {
                const char *q = line + 10;
                while (*q == ' ' || *q == '\t') q++;
                WebRuntimeSecrets wsec;
                WebCfg wcfg;
                web_cfg_populate(rt.ext.home_dir, opts.dir, &wsec, &wcfg);
                Buf wout;
                buf_init(&wout);
                uint64_t bid = 0;
                bool werr = false;
                UiSpinner wsp;
                ui_spinner_start(&wsp, &rt.ui, NULL, true, "web_research", q, 0, 0, NULL);
                web_tool_research(&wcfg, q, "auto", 4u, true, false, &rt.store, &rt.cfg,
                                  &g_cancel, &wout, &bid, &werr);
                ui_spinner_stop(&wsp);
                web_secrets_wipe(&wsec);
                if (werr) ui_err(&rt.ui, wout.data ? wout.data : "research failed");
                else {
                    ui_print_assistant(&rt.ui, wout.data ? wout.data : "");
                    char hsum[180];
                    snprintf(hsum, sizeof(hsum), "[T%u] /research %.120s", rt.turns.next_id, q);
                    rt_push_turn(&rt, TURN_USER, wout.data ? wout.data : "", hsum, false, bid, NULL, NULL, NULL);
                }
                buf_free(&wout);
                continue;
            }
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
            if (strcmp(line, "/rlm") == 0 || strncmp(line, "/rlm ", 5) == 0) {
                const char *arg = (line[4] == ' ') ? (line + 5) : "";
                while (*arg == ' ' || *arg == '\t') arg++;
                if (!arg[0] || strcmp(arg, "status") == 0) {
                    char rmsg[1024];
                    snprintf(rmsg, sizeof(rmsg),
                             "RLM = %s · worker = %s · cells = %u · spawns = %u · blind-verify = %s%s%s",
                             rt.rlm_mode ? "on" : "off",
                             rlm_is_alive(&rt.rlm) ? "alive" : "idle",
                             rt.rlm.cells_run, rt.rlm.spawns_run,
                             rlm_verify_mode_str(rt.rlm_verify_mode),
                             rt.rlm.last_vars[0] ? " · vars: " : "",
                             rt.rlm.last_vars);
                    ui_info(&rt.ui, rmsg);
                } else if (strcmp(arg, "on") == 0) {
                    if (opts.read_only) {
                        ui_err(&rt.ui, "RLM mode is disabled in --ro read-only mode");
                    } else {
                        rt.rlm_mode = true;
                        ui_info(&rt.ui, "RLM persistent Python workbench enabled (rlm_exec + rlm.spawn/map)");
                    }
                } else if (strcmp(arg, "off") == 0) {
                    rt.rlm_mode = false;
                    rlm_close(&rt.rlm);
                    ui_info(&rt.ui, "RLM mode disabled (worker closed)");
                } else if (strcmp(arg, "reset") == 0) {
                    rlm_close(&rt.rlm);
                    ui_info(&rt.ui, "RLM Python REPL worker reset");
                } else if (strcmp(arg, "vars") == 0) {
                    ui_info(&rt.ui, rt.rlm.last_vars[0] ? rt.rlm.last_vars : "(no live RLM variables yet)");
                } else if (strcmp(arg, "verify") == 0 || strncmp(arg, "verify ", 7u) == 0 || strncmp(arg, "verify\t", 7u) == 0) {
                    const char *vm = (arg[6] == ' ' || arg[6] == '\t') ? (arg + 7) : "";
                    while (*vm == ' ' || *vm == '\t') vm++;
                    char vbuf[32];
                    size_t vlen = strlen(vm);
                    while (vlen > 0 && (vm[vlen - 1] == ' ' || vm[vlen - 1] == '\t')) vlen--;
                    if (vlen > 0) {
                        if (vlen >= sizeof(vbuf)) vlen = sizeof(vbuf) - 1;
                        memcpy(vbuf, vm, vlen);
                        vbuf[vlen] = '\0';
                        RlmVerifyMode pm;
                        if (parse_rlm_verify_mode(vbuf, &pm)) {
                            rt.rlm_verify_mode = pm;
                        } else {
                            ui_err(&rt.ui, "usage: /rlm verify [always|auto|off]");
                            continue;
                        }
                    } else {
                        rt.rlm_verify_mode = (rt.rlm_verify_mode == RLM_VERIFY_MODE_OFF)
                            ? RLM_VERIFY_MODE_AUTO
                            : ((rt.rlm_verify_mode == RLM_VERIFY_MODE_AUTO)
                               ? RLM_VERIFY_MODE_ALWAYS
                               : RLM_VERIFY_MODE_OFF);
                    }
                    char vmsg[64];
                    snprintf(vmsg, sizeof(vmsg), "RLM blind --ro verifier = %s",
                             rlm_verify_mode_str(rt.rlm_verify_mode));
                    ui_info(&rt.ui, vmsg);
                } else {
                    ui_info(&rt.ui, "usage: /rlm [status|on|off|vars|reset|verify [always|auto|off]]");
                }
                continue;
            }
            if (strcmp(line, "/refine") == 0 || strncmp(line, "/refine ", 8) == 0) {
                const char *arg = (line[7] == ' ') ? (line + 8) : "status";
                while (*arg == ' ' || *arg == '\t') arg++;
                if (!arg[0] || strcmp(arg, "status") == 0) {
                    RefineStatus st;
                    if (refine_load_status(rt.ext.home_dir, rt.harness_ro, &st)) {
                        char msg[512];
                        snprintf(msg, sizeof(msg),
                                 "Harness H (%s) · playbooks=%zu · patterns=%zu · templates=%zu · snaps=%zu · snap=%s · %zu B",
                                 st.frozen ? "FROZEN --harness-ro" : "mutable",
                                 st.playbook_count, st.pattern_count, st.template_count,
                                 st.snapshot_count, st.active_snap[0] ? st.active_snap : "none", st.total_bytes);
                        ui_info(&rt.ui, msg);
                    }
                } else if (strcmp(arg, "list") == 0 || strncmp(arg, "list ", 5) == 0) {
                    const char *sec = (arg[4] == ' ') ? (arg + 5) : "all";
                    while (*sec == ' ' || *sec == '\t') sec++;
                    Buf lb; buf_init(&lb);
                    (void)refine_list(rt.ext.home_dir, sec, false, &lb);
                    printf("%s", lb.data ? lb.data : "");
                    buf_free(&lb);
                } else if (strcmp(arg, "snapshot") == 0 || strncmp(arg, "snapshot ", 9) == 0) {
                    const char *note = (arg[8] == ' ') ? (arg + 9) : "repl snapshot";
                    while (*note == ' ' || *note == '\t') note++;
                    char sid[64], rerr[256];
                    if (refine_snapshot_create(rt.ext.home_dir, rt.harness_ro, note, sid, sizeof(sid), rerr, sizeof(rerr))) {
                        char msg[160];
                        snprintf(msg, sizeof(msg), "created snapshot %s", sid);
                        ui_info(&rt.ui, msg);
                    } else {
                        ui_err(&rt.ui, rerr[0] ? rerr : "snapshot failed");
                    }
                } else if (strcmp(arg, "rollback") == 0 || strncmp(arg, "rollback ", 9) == 0) {
                    const char *sid = (arg[8] == ' ') ? (arg + 9) : "latest";
                    while (*sid == ' ' || *sid == '\t') sid++;
                    char rest[64], rerr[256];
                    if (refine_snapshot_rollback(rt.ext.home_dir, rt.harness_ro, sid, rest, sizeof(rest), rerr, sizeof(rerr))) {
                        char msg[160];
                        snprintf(msg, sizeof(msg), "rolled back harness state to %s", rest);
                        ui_info(&rt.ui, msg);
                    } else {
                        ui_err(&rt.ui, rerr[0] ? rerr : "rollback failed");
                    }
                } else {
                    ui_info(&rt.ui, "usage: /refine [status|list|snapshot [note]|rollback [id|latest]] (use `zaiq refine propose` for gated updates)");
                }
                continue;
            }
            if (strcmp(line, "/eval") == 0 || strncmp(line, "/eval ", 6) == 0) {
                const char *arg = (line[5] == ' ') ? (line + 6) : "";
                while (*arg == ' ' || *arg == '\t') arg++;
                if (strncmp(arg, "compare ", 8) == 0) {
                    const char *p = arg + 8;
                    while (*p == ' ' || *p == '\t') p++;
                    char fa[512], fb[512];
                    size_t i = 0;
                    while (p[i] && p[i] != ' ' && p[i] != '\t' && i + 1u < sizeof(fa)) { fa[i] = p[i]; i++; }
                    fa[i] = '\0';
                    const char *q = p + i;
                    while (*q == ' ' || *q == '\t') q++;
                    copy_single_line_utf8(fb, sizeof(fb), q, strlen(q));
                    RefineEvalReport ra, rb;
                    refine_eval_report_init(&ra);
                    refine_eval_report_init(&rb);
                    char eerr[256] = {0};
                    if (fa[0] && fb[0] &&
                        refine_eval_load_report(fa, &ra, eerr, sizeof(eerr)) &&
                        refine_eval_load_report(fb, &rb, eerr, sizeof(eerr))) {
                        Buf cmp; buf_init(&cmp);
                        refine_eval_format_compare(&ra, &rb, &cmp);
                        printf("%s", cmp.data ? cmp.data : "");
                        buf_free(&cmp);
                    } else {
                        ui_err(&rt.ui, eerr[0] ? eerr : "usage: /eval compare <reportA.json> <reportB.json>");
                    }
                    refine_eval_report_free(&ra);
                    refine_eval_report_free(&rb);
                } else {
                    ui_info(&rt.ui, "usage: /eval compare <A.json> <B.json>  (run full suites via `zaiq eval --suite <file.json>`)");
                }
                continue;
            }
            if (strcmp(line, "/odd") == 0 || strncmp(line, "/odd ", 5) == 0) {
                const char *arg = (line[4] == ' ') ? (line + 5) : "status";
                while (*arg == ' ' || *arg == '\t') arg++;
                if (!arg[0] || strcmp(arg, "status") == 0) {
                    Buf ob; buf_init(&ob);
                    odd_format_status(&rt.odd, false, &ob);
                    ui_info(&rt.ui, ob.data ? ob.data : "ODD idle");
                    buf_free(&ob);
                } else if (strcmp(arg, "classify") == 0) {
                    (void)odd_classify_git_diff(&rt.odd, rt.ui.cwd, &g_cancel);
                    Buf ob; buf_init(&ob);
                    odd_format_status(&rt.odd, false, &ob);
                    ui_info(&rt.ui, ob.data ? ob.data : "");
                    buf_free(&ob);
                } else if (strncmp(arg, "init ", 5) == 0) {
                    const char *sp = arg + 5;
                    while (*sp == ' ' || *sp == '\t') sp++;
                    char slug[64];
                    size_t sl = 0;
                    while (sp[sl] && sp[sl] != ' ' && sp[sl] != '\t' && sl + 1u < sizeof(slug)) {
                        slug[sl] = sp[sl]; sl++;
                    }
                    slug[sl] = '\0';
                    const char *tit = sp + sl;
                    while (*tit == ' ' || *tit == '\t') tit++;
                    char oerr[256];
                    if (odd_feature_init(&rt.odd, rt.ui.cwd, slug, tit[0] ? tit : slug, tit, oerr, sizeof(oerr))) {
                        copy_single_line_utf8(rt.odd_buf, sizeof(rt.odd_buf), rt.odd.doc_path, strlen(rt.odd.doc_path));
                        rt.cfg.odd_path = rt.odd_buf;
                        if (rt.has_gstore) (void)odd_mirror_to_vault(&rt.odd, &rt.gstore, rt.project_id);
                        Buf ob; buf_init(&ob);
                        odd_format_status(&rt.odd, false, &ob);
                        ui_info(&rt.ui, ob.data ? ob.data : "ODD initialized");
                        buf_free(&ob);
                    } else {
                        ui_err(&rt.ui, oerr[0] ? oerr : "failed initializing ODD feature");
                    }
                } else {
                    OddMode nm;
                    if (odd_mode_from_str(arg, &nm)) {
                        (void)odd_set_mode(&rt.odd, nm);
                        Buf ob; buf_init(&ob);
                        odd_format_status(&rt.odd, false, &ob);
                        ui_info(&rt.ui, ob.data ? ob.data : "");
                        buf_free(&ob);
                    } else {
                        char oerr[256];
                        if (odd_attach_doc_in_repo(&rt.odd, rt.ui.cwd, arg, oerr, sizeof(oerr))) {
                            copy_single_line_utf8(rt.odd_buf, sizeof(rt.odd_buf), rt.odd.doc_path, strlen(rt.odd.doc_path));
                            rt.cfg.odd_path = rt.odd_buf;
                            session_append_meta(&rt.sess, rt.objective, rt.odd_buf, rt.calib.bytes_per_tok,
                                                rt.total_in_tok, rt.total_out_tok, rt.goal_iters);
                            Buf ob; buf_init(&ob);
                            odd_format_status(&rt.odd, false, &ob);
                            ui_info(&rt.ui, ob.data ? ob.data : "");
                            buf_free(&ob);
                        } else {
                            ui_err(&rt.ui, oerr[0] ? oerr : "usage: /odd [fast|auto|strict|status|classify|init <slug> <title>|<path>]");
                        }
                    }
                }
                continue;
            }
            if (strcmp(line, "/plan") == 0) {
                ui_info(&rt.ui, "usage: /plan <feature request>");
                continue;
            }
            if (strncmp(line, "/plan ", 6) == 0) {
                const char *req = line + 6;
                while (*req == ' ' || *req == '\t') req++;
                (void)odd_transition(&rt.odd, ODD_PHASE_EXPLORE, NULL, 0);
                Buf pp; buf_init(&pp);
                buf_append_f(&pp,
                             "[ODD PLAN — READ-ONLY EXPLORE & SPEC]\n"
                             "Explore the relevant code first, then propose concise verbatim specs (S#) and ordered tasks (T#) "
                             "without editing implementation code.\nRequest: %s", req);
                CliOpts plan_opts = opts;
                plan_opts.read_only = true; /* Mechanically enforce read-only during /plan! */
                PromptOutcome po = run_agent_prompt(&rt, &plan_opts, pp.data, false, NULL, NULL);
                buf_free(&pp);
                if (po == PROMPT_CANCELLED) ui_warn(&rt.ui, "cancelled (state saved)");
                continue;
            }
            if (strcmp(line, "/verify") == 0) {
                Buf vrep; buf_init(&vrep);
                bool vp = run_odd_verifier(&rt, &opts, &vrep);
                if (vrep.len > 0) ui_print_assistant(&rt.ui, vrep.data);
                if (vp) ui_info(&rt.ui, "ODD independent --ro verification PASSED");
                else ui_warn(&rt.ui, "ODD independent --ro verification did NOT pass");
                buf_free(&vrep);
                continue;
            }
            if (strcmp(line, "/cron") == 0 || strncmp(line, "/cron ", 6) == 0) {
                const char *arg = (line[5] == ' ') ? (line + 6) : "list";
                while (*arg == ' ' || *arg == '\t') arg++;
                if (!arg[0] || strcmp(arg, "list") == 0) {
                    CronList cl; char cerr[256];
                    if (!cron_load_all(rt.ext.home_dir, &cl, cerr, sizeof(cerr))) {
                        ui_err(&rt.ui, cerr[0] ? cerr : "failed loading crons.json");
                    } else {
                        Buf cb; buf_init(&cb);
                        cron_format_list(&cl, false, &cb);
                        if (cb.data) fputs(cb.data, stdout);
                        buf_free(&cb);
                    }
                } else if (strcmp(arg, "sync") == 0) {
                    Buf rb; buf_init(&rb); char cerr[256];
                    if (cron_sync_os_timer(NULL, NULL, false, false, &rb, cerr, sizeof(cerr))) {
                        ui_info(&rt.ui, rb.data ? rb.data : "cron timer synced");
                    } else {
                        ui_err(&rt.ui, cerr[0] ? cerr : "cron sync failed");
                    }
                    buf_free(&rb);
                } else if (strncmp(arg, "run ", 4) == 0) {
                    const char *cid = arg + 4; while (*cid == ' ') cid++;
                    Buf co; buf_init(&co); char cerr[256];
                    if (cron_run_job(rt.ext.home_dir, cid, NULL, &g_cancel, &co, cerr, sizeof(cerr))) {
                        if (co.len > 0) puts(co.data);
                        ui_info(&rt.ui, "cron job finished OK");
                    } else {
                        ui_err(&rt.ui, cerr[0] ? cerr : "cron run failed");
                    }
                    buf_free(&co);
                } else if (strncmp(arg, "pause ", 6) == 0 || strncmp(arg, "resume ", 7) == 0) {
                    bool en = (arg[0] == 'r');
                    const char *cid = en ? (arg + 7) : (arg + 6); while (*cid == ' ') cid++;
                    char cerr[256];
                    if (cron_set_enabled(rt.ext.home_dir, cid, en, cerr, sizeof(cerr))) {
                        ui_info(&rt.ui, en ? "cron job resumed" : "cron job paused");
                    } else {
                        ui_err(&rt.ui, cerr[0] ? cerr : "failed updating cron job");
                    }
                } else if (strncmp(arg, "rm ", 3) == 0) {
                    const char *cid = arg + 3; while (*cid == ' ') cid++;
                    char cerr[256];
                    if (cron_remove(rt.ext.home_dir, cid, cerr, sizeof(cerr))) ui_info(&rt.ui, "cron job removed");
                    else ui_err(&rt.ui, cerr[0] ? cerr : "failed removing cron job");
                } else if (strncmp(arg, "logs ", 5) == 0) {
                    const char *cid = arg + 5; while (*cid == ' ') cid++;
                    Buf lb; buf_init(&lb); char cerr[256];
                    if (cron_read_logs(rt.ext.home_dir, cid, 10u, false, &lb, cerr, sizeof(cerr))) {
                        if (lb.data) fputs(lb.data, stdout);
                    } else {
                        ui_err(&rt.ui, cerr[0] ? cerr : "failed reading cron logs");
                    }
                    buf_free(&lb);
                } else {
                    ui_info(&rt.ui, "usage: /cron [list | run <id> | pause <id> | resume <id> | logs <id> | rm <id> | sync] (use 'zaiq cron add' to create)");
                }
                continue;
            }
            if (strcmp(line, "/graph") == 0 || strncmp(line, "/graph ", 7) == 0) {
                const char *arg = (line[6] == ' ') ? (line + 7) : "map";
                while (*arg == ' ' || *arg == '\t') arg++;
                CodeGraph cg;
                codegraph_init(&cg);
                char gerr[256];
                gerr[0] = '\0';
                if (strcmp(arg, "build") == 0) {
                    CgBuildStats st;
                    if (codegraph_build(&cg, rt.ui.cwd, opts.dir, opts.read_only, &g_cancel, &st, gerr, sizeof(gerr))) {
                        char msg[256];
                        snprintf(msg, sizeof(msg),
                                 "codegraph %s (%llums): %u files (%u reused, %u parsed) · %u symbols · %u edges",
                                 st.incremental ? "updated" : "built", (unsigned long long)st.dt_ms,
                                 st.files_scanned, st.files_reused, st.files_parsed,
                                 st.sym_count, st.edge_count);
                        ui_info(&rt.ui, msg);
                    } else {
                        ui_err(&rt.ui, gerr[0] ? gerr : "codegraph build failed");
                    }
                } else if (!codegraph_ensure(&cg, rt.ui.cwd, opts.dir, opts.read_only, &g_cancel, gerr, sizeof(gerr))) {
                    ui_err(&rt.ui, gerr[0] ? gerr : "codegraph unavailable");
                } else if (strncmp(arg, "find ", 5) == 0) {
                    const char *q = arg + 5; while (*q == ' ') q++;
                    Buf gb; buf_init(&gb);
                    (void)codegraph_find(&cg, q, NULL, 25u, false, &gb);
                    if (gb.data) fputs(gb.data, stdout);
                    buf_free(&gb);
                } else if (strncmp(arg, "refs ", 5) == 0) {
                    const char *q = arg + 5; while (*q == ' ') q++;
                    Buf gb; buf_init(&gb);
                    (void)codegraph_refs(&cg, q, 2, false, &gb);
                    if (gb.data) fputs(gb.data, stdout);
                    buf_free(&gb);
                } else {
                    const char *dirf = (strncmp(arg, "map ", 4) == 0) ? (arg + 4) : "";
                    while (*dirf == ' ') dirf++;
                    Buf gb; buf_init(&gb);
                    (void)codegraph_map(&cg, dirf, 1500u, false, &gb);
                    if (gb.data) fputs(gb.data, stdout);
                    buf_free(&gb);
                }
                codegraph_close(&cg);
                continue;
            }
            if (strcmp(line, "/docs") == 0) {
                ui_info(&rt.ui, "usage: /docs <library> <query>");
                continue;
            }
            if (strncmp(line, "/docs ", 6) == 0) {
                const char *p = line + 6;
                while (*p == ' ' || *p == '\t') p++;
                char lib[128];
                size_t ll = 0;
                while (p[ll] && p[ll] != ' ' && p[ll] != '\t' && ll + 1u < sizeof(lib)) {
                    lib[ll] = p[ll]; ll++;
                }
                lib[ll] = '\0';
                const char *q = p + ll;
                while (*q == ' ' || *q == '\t') q++;
                if (!lib[0] || !q[0]) {
                    ui_info(&rt.ui, "usage: /docs <library> <query>");
                    continue;
                }
                DocsCfg dcfg;
                docs_cfg_init(&dcfg, opts.dir, rt.ext.home_dir);
                dcfg.read_only = opts.read_only;
                WebRuntimeSecrets wsec;
                WebCfg wcfg;
                web_cfg_populate(rt.ext.home_dir, opts.dir, &wsec, &wcfg);
                Buf dout; buf_init(&dout);
                uint64_t bid = 0; bool derr = false;
                UiSpinner dsp;
                ui_spinner_start(&dsp, &rt.ui, NULL, true, "docs_lookup", lib, 0, 0, NULL);
                docs_tool_lookup(&dcfg, &wcfg, lib, q, NULL, false, false,
                                 &rt.store, &rt.cfg, &g_cancel, &dout, &bid, &derr);
                ui_spinner_stop(&dsp);
                web_secrets_wipe(&wsec);
                if (derr) ui_err(&rt.ui, dout.data ? dout.data : "docs lookup failed");
                else ui_print_assistant(&rt.ui, dout.data ? dout.data : "");
                buf_free(&dout);
                continue;
            }
            if (strcmp(line, "/chats") == 0 || strncmp(line, "/chats ", 7) == 0) {
                const char *arg = (line[6] == ' ') ? (line + 7) : "list";
                while (*arg == ' ' || *arg == '\t') arg++;
                if (strcmp(arg, "list") == 0 || !arg[0] || strncmp(arg, "search ", 7) == 0) {
                    const char *q = (strncmp(arg, "search ", 7) == 0) ? (arg + 7) : NULL;
                    if (q) while (*q == ' ' || *q == '\t') q++;
                    SessionMetaRec recs[32];
                    size_t nc = 0;
                    if (!session_reg_list(rt.ext.home_dir, rt.ui.cwd, (q && q[0]) ? q : NULL, recs, 32u, &nc)) {
                        ui_err(&rt.ui, "failed reading chat registry (~/.zaiq/sessions.idx)");
                    } else if (nc == 0) {
                        ui_info(&rt.ui, q ? "no matching chats in this workspace"
                                          : "no named chats yet (try /chats new <title> or zaiq app)");
                    } else {
                        for (size_t i = 0; i < nc; i++) {
                            printf("  %s%-16s  %-36s  (%u msgs)\n",
                                   (recs[i].flags & SESS_FLAG_PINNED) ? "* " : "  ",
                                   recs[i].id, recs[i].title, recs[i].msg_count);
                        }
                    }
                } else if (strncmp(arg, "new", 3) == 0 && (arg[3] == '\0' || arg[3] == ' ')) {
                    if (opts.read_only) {
                        ui_err(&rt.ui, "blocked in read-only mode (--ro)");
                        continue;
                    }
                    const char *t = (arg[3] == ' ') ? (arg + 4) : "New Chat";
                    while (*t == ' ' || *t == '\t') t++;
                    SessionMetaRec rec;
                    if (session_reg_create(rt.ext.home_dir, rt.ui.cwd, opts.dir,
                                           t[0] ? t : "New Chat", provider_name(rt.provider), rt.model_buf, &rec)) {
                        Session ns;
                        if (session_open_chat(&ns, opts.dir, rec.id)) {
                            if (rt.dirty_session) {
                                session_append_meta(&rt.sess, rt.objective, rt.odd_buf, rt.calib.bytes_per_tok,
                                                    rt.total_in_tok, rt.total_out_tok, rt.goal_iters);
                            }
                            session_close(&rt.sess);
                            rt.sess = ns;
                            turns_free(&rt.turns); turns_init(&rt.turns);
                            agy_close(&rt.agy); codex_reset(&rt.codex);
                            image_list_clear(&rt.images);
                            rt.objective[0] = '\0';
                            rt.odd_buf[0] = '\0';
                            rt.cfg.odd_path = NULL;
                            rt.total_in_tok = 0;
                            rt.total_out_tok = 0;
                            rt.goal_iters = 0;
                            memset(&rt.last_stats, 0, sizeof(rt.last_stats));
                            rt.dirty_session = false;
                            rt.recovered_interrupted = false;
                            char msg[256];
                            snprintf(msg, sizeof(msg), "switched to new chat %s (%s)", rec.id, rec.title);
                            ui_info(&rt.ui, msg);
                        } else {
                            (void)session_reg_delete(rt.ext.home_dir, rec.id, opts.dir);
                            ui_err(&rt.ui, "failed opening new chat session file");
                        }
                    } else {
                        ui_err(&rt.ui, "failed creating new chat session");
                    }
                } else if (strncmp(arg, "switch ", 7) == 0) {
                    const char *cid = arg + 7;
                    while (*cid == ' ' || *cid == '\t') cid++;
                    bool is_def = (strcmp(cid, "default") == 0);
                    SessionMetaRec mrec;
                    bool known = is_def || session_exists_chat(opts.dir, cid) ||
                                 session_reg_get(rt.ext.home_dir, cid, &mrec);
                    Session ns;
                    bool opened = false;
                    if (known) {
                        opened = opts.read_only
                            ? session_open_chat_ro(&ns, opts.dir, cid)
                            : session_open_chat(&ns, opts.dir, cid);
                    }
                    if (opened) {
                        if (!opts.read_only && rt.dirty_session) {
                            session_append_meta(&rt.sess, rt.objective, rt.odd_buf, rt.calib.bytes_per_tok,
                                                rt.total_in_tok, rt.total_out_tok, rt.goal_iters);
                        }
                        session_close(&rt.sess);
                        rt.sess = ns;
                        turns_free(&rt.turns); turns_init(&rt.turns);
                        agy_close(&rt.agy); codex_reset(&rt.codex);
                        image_list_clear(&rt.images);
                        rt.objective[0] = '\0';
                        rt.odd_buf[0] = '\0';
                        rt.cfg.odd_path = NULL;
                        rt.total_in_tok = 0;
                        rt.total_out_tok = 0;
                        rt.goal_iters = 0;
                        memset(&rt.last_stats, 0, sizeof(rt.last_stats));
                        rt.dirty_session = false;
                        rt.recovered_interrupted = false;
                        (void)session_load(&rt.sess, &rt.turns, rt.objective, sizeof(rt.objective),
                                           rt.odd_buf, sizeof(rt.odd_buf), &rt.calib,
                                           &rt.total_in_tok, &rt.total_out_tok, &rt.goal_iters);
                        if (rt.odd_buf[0]) rt.cfg.odd_path = rt.odd_buf;
                        char msg[160];
                        snprintf(msg, sizeof(msg), "switched to chat '%s' (%zu turns)", cid, rt.turns.len);
                        ui_info(&rt.ui, msg);
                    } else {
                        ui_err(&rt.ui, "chat id not found or inaccessible");
                    }
                } else if (strncmp(arg, "rename ", 7) == 0) {
                    if (opts.read_only) {
                        ui_err(&rt.ui, "blocked in read-only mode (--ro)");
                        continue;
                    }
                    const char *p = arg + 7;
                    while (*p == ' ' || *p == '\t') p++;
                    const char *sp = p;
                    while (*sp && *sp != ' ' && *sp != '\t') sp++;
                    char cid[64] = {0};
                    size_t clen = (size_t)(sp - p);
                    if (clen > 0 && clen < sizeof(cid)) {
                        memcpy(cid, p, clen);
                        cid[clen] = '\0';
                    }
                    while (*sp == ' ' || *sp == '\t') sp++;
                    if (!cid[0] || !sp[0]) {
                        ui_info(&rt.ui, "usage: /chats rename <id> <new title>");
                    } else if (session_reg_rename(rt.ext.home_dir, cid, sp)) {
                        ui_info(&rt.ui, "renamed chat session");
                    } else {
                        ui_err(&rt.ui, "chat id not found or rename failed");
                    }
                } else if (strncmp(arg, "pin ", 4) == 0 || strncmp(arg, "unpin ", 6) == 0) {
                    if (opts.read_only) {
                        ui_err(&rt.ui, "blocked in read-only mode (--ro)");
                        continue;
                    }
                    bool do_pin = (strncmp(arg, "pin ", 4) == 0);
                    const char *cid = arg + (do_pin ? 4 : 6);
                    while (*cid == ' ' || *cid == '\t') cid++;
                    if (session_reg_pin(rt.ext.home_dir, cid, do_pin)) {
                        ui_info(&rt.ui, do_pin ? "pinned chat session" : "unpinned chat session");
                    } else {
                        ui_err(&rt.ui, "chat id not found");
                    }
                } else if (strncmp(arg, "rm ", 3) == 0) {
                    if (opts.read_only) {
                        ui_err(&rt.ui, "blocked in read-only mode (--ro)");
                        continue;
                    }
                    const char *cid = arg + 3;
                    while (*cid == ' ' || *cid == '\t') cid++;
                    if (session_reg_delete(rt.ext.home_dir, cid, opts.dir)) ui_info(&rt.ui, "deleted chat session");
                    else ui_err(&rt.ui, "chat id not found");
                } else {
                    ui_info(&rt.ui, "usage: /chats [list | search <q> | new <title> | switch <id> | rename <id> <title> | pin <id> | unpin <id> | rm <id>]");
                }
                continue;
            }
            if (strcmp(line, "/agents") == 0 || strcmp(line, "/sub") == 0 || strcmp(line, "/swarm") == 0) {
                ui_info(&rt.ui, "usage: /agents [@model] [--ro] <task1> | <task2> ...  (or /agents list)");
                continue;
            }
            if (strcmp(line, "/agents list") == 0 || strcmp(line, "/sub list") == 0 || strcmp(line, "/swarm list") == 0) {
                uint64_t ids[16];
                (void)store_mem_tri_ensure(&rt.store);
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
                    } else if (rt.provider == PROVIDER_CODEX && rt.codex.thread_id[0]) {
                        codex_reset(&rt.codex);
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
                } else if (changed && rt.provider == PROVIDER_CODEX && rt.codex.thread_id[0]) {
                    codex_reset(&rt.codex);
                    rt.last_stats.total_tokens = 0;
                    restarted = true;
                }
                if (changed) refresh_repl_header(&rt, &opts, had_prior);
                char msg[360];
                snprintf(msg, sizeof(msg), "model = %.250s%s (saved as default)", rt.model_buf,
                         restarted ? " · fresh session on next turn" : "");
                ui_info(&rt.ui, msg);
                continue;
            }
            if (strncmp(line, "/provider ", 10) == 0) {
                const char *arg = line + 10;
                while (*arg == ' ' || *arg == '\t') arg++;
                const OpenAiPreset *pre = find_openai_preset(arg);
                ProviderKind np = PROVIDER_CUSTOM;
                if (!pre && !parse_provider(arg, &np)) {
                    ui_err(&rt.ui, "usage: /provider <openai|openrouter|custom|codex|agy|groq|deepseek|together|fireworks|xai|mistral|ollama|strata>");
                    continue;
                }
                apply_provider_switch(&rt, &opts, np, pre, had_prior);
                char msg[384];
                snprintf(msg, sizeof(msg), "provider = %s · model = %s (saved as default)",
                         provider_name(rt.provider), rt.model_buf);
                ui_info(&rt.ui, msg);
                continue;
            }
            if (strncmp(line, "/mem ", 5) == 0) {
                const char *marg = line + 5;
                while (*marg == ' ' || *marg == '\t') marg++;
                if (strcmp(marg, "projects") == 0) {
                    if (!rt.has_gstore) { ui_err(&rt.ui, "global memory vault unavailable"); continue; }
                    Buf pb;
                    buf_init(&pb);
                    if (store_mem_list_projects(&rt.gstore, &pb) && pb.data) fputs(pb.data, stdout);
                    buf_free(&pb);
                    continue;
                }
                if (strncmp(marg, "global", 6) == 0 && (marg[6] == '\0' || marg[6] == ' ')) {
                    if (!rt.has_gstore) { ui_err(&rt.ui, "global memory vault unavailable"); continue; }
                    const char *gq = marg + 6;
                    while (*gq == ' ' || *gq == '\t') gq++;
                    uint64_t ids[20];
                    size_t found = store_mem_find_ex(&rt.gstore, gq, NULL, -1, false, ids, 20);
                    for (size_t i = 0; i < found; i++) {
                        MemIdxEntry e;
                        if (store_mem_read_entry(&rt.gstore, ids[i], &e)) {
                            printf("[G%llu%s] %s | %s | %s | %ut%s — %s\n",
                                   (unsigned long long)e.id,
                                   (e.flags & MEM_FLAG_PINNED) ? "*" : "",
                                   e.project[0] ? e.project : "-",
                                   mem_kind_to_str(e.kind),
                                   e.key[0] ? e.key : "-",
                                   e.body_tokens,
                                   (e.flags & MEM_FLAG_NEEDS_REVIEW) ? " [needs_review]" : "",
                                   e.title);
                        }
                    }
                    if (found == 0) ui_info(&rt.ui, "no matching global memories");
                    continue;
                }
                if (strncmp(marg, "get ", 4) == 0) {
                    const char *idtok = marg + 4;
                    while (*idtok == ' ' || *idtok == '\t') idtok++;
                    bool is_g = (idtok[0] == 'G' || idtok[0] == 'g');
                    uint64_t mid = parse_prefixed_id(idtok, is_g ? 'G' : 'M');
                    Store *target = is_g ? (rt.has_gstore ? &rt.gstore : NULL) : &rt.store;
                    Buf raw;
                    buf_init(&raw);
                    bool got_ok = false;
                    if (target && mid > 0) {
                        got_ok = is_g ? store_mem_get_raw_safe(target, mid, NULL, &raw)
                                      : store_mem_get_raw(target, mid, &raw);
                    }
                    if (!got_ok) {
                        ui_err(&rt.ui, "memory entry not found");
                    } else {
                        puts(raw.data ? raw.data : "");
                    }
                    buf_free(&raw);
                    continue;
                }
                uint64_t ids[16];
                (void)store_mem_tri_ensure(&rt.store);
                size_t found = store_mem_find(&rt.store, marg, false, ids, 16);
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
                if (found == 0) ui_info(&rt.ui, "no matching memories (try /mem global <query>)");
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
                bool local_cli = (rt.provider == PROVIDER_AGY || rt.provider == PROVIDER_CODEX);
                const char *vstore = (rt.provider == PROVIDER_OPENROUTER) ? opts.dir : NULL;
                VisionCap vc = image_check_vision(vstore, local_cli, rt.model_buf,
                                                  vreason, sizeof(vreason));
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
            if (!opts.read_only && rt.sess.chat_id[0] && strcmp(rt.sess.chat_id, "default") != 0) {
                (void)session_reg_touch(rt.ext.home_dir, rt.sess.chat_id, rt.ui.cwd, opts.dir,
                                        NULL, provider_name(rt.provider), rt.model_buf, 2u);
            }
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
        fprintf(stderr, "error: missing mem subcommand (put|get|find|list|catalog|projects|review|rebuild)\n");
        return 2;
    }
    const char *sub = argv[0];
    const char *dir = ".zaiq";
    const char *kind_s = "note", *key = "", *title = "", *body = "", *ref = "";
    const char *proj_opt = NULL;
    const char *scope_opt = "project";
    bool use_global = false, all_projects = false;
    bool pinned = false, include_stale = false, pinned_only = false;
    size_t limit = 20, max_tok = 2000;
    uint64_t id = 0;
    const char *query = "";

    if (strcmp(sub, "projects") == 0) use_global = true;

    int pos_arg = 0;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--dir") == 0 && i + 1 < argc) dir = argv[++i];
        else if (strcmp(argv[i], "--global") == 0 || strcmp(argv[i], "-g") == 0) use_global = true;
        else if (strcmp(argv[i], "--all-projects") == 0) { use_global = true; all_projects = true; }
        else if (strcmp(argv[i], "--project") == 0 && i + 1 < argc) { proj_opt = argv[++i]; use_global = true; }
        else if (strcmp(argv[i], "--scope") == 0 && i + 1 < argc) scope_opt = argv[++i];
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
            if (strcmp(sub, "get") == 0 || strcmp(sub, "review") == 0) {
                if (argv[i][0] == 'G' || argv[i][0] == 'g') {
                    use_global = true;
                    id = parse_prefixed_id(argv[i], 'G');
                } else {
                    id = parse_prefixed_id(argv[i], 'M');
                }
            } else {
                query = argv[i];
            }
            pos_arg++;
        } else {
            fprintf(stderr, "error: unexpected arg '%s'\n", argv[i]);
            return 2;
        }
    }

    Store s;
    bool opened = use_global ? store_open_global(&s, NULL) : store_open(&s, dir);
    if (!opened) {
        fprintf(stderr, "error: cannot open %s store\n", use_global ? "global (~/.zaiq/global_mem)" : dir);
        return 1;
    }

    char cur_proj[48];
    cur_proj[0] = '\0';
    if (use_global) {
        if (proj_opt && proj_opt[0]) copy_single_line_utf8(cur_proj, sizeof(cur_proj), proj_opt, strlen(proj_opt));
        else (void)store_detect_project_id(NULL, cur_proj, sizeof(cur_proj));
    }

    const char *pfx = use_global ? "G" : "M";
    int rc = 0;
    if (strcmp(sub, "put") == 0) {
        if (!title[0] || !body[0]) {
            fprintf(stderr, "error: --title and --body are required\n");
            rc = 2;
        } else {
            uint64_t nid = use_global
                ? store_mem_put_ex(&s, mem_kind_from_str(kind_s), key, title, body, ref,
                                   cur_proj, mem_scope_from_str(scope_opt),
                                   pinned ? MEM_FLAG_PINNED : 0u, 0u)
                : store_mem_put(&s, mem_kind_from_str(kind_s), key, title, body, ref, pinned);
            if (nid == 0) rc = 1;
            else printf("%s%llu\n", pfx, (unsigned long long)nid);
        }
    } else if (strcmp(sub, "get") == 0) {
        Buf raw;
        buf_init(&raw);
        bool got_ok = false;
        if (id > 0) {
            got_ok = use_global ? store_mem_get_raw_safe(&s, id, NULL, &raw)
                                : store_mem_get_raw(&s, id, &raw);
        }
        if (!got_ok) {
            fprintf(stderr, "error: %s%llu not found\n", pfx, (unsigned long long)id);
            rc = 1;
        } else {
            puts(raw.data);
        }
        buf_free(&raw);
    } else if (strcmp(sub, "review") == 0) {
        if (id == 0 || !store_mem_mark_reviewed(&s, id)) {
            fprintf(stderr, "error: %s%llu not found\n", pfx, (unsigned long long)id);
            rc = 1;
        } else {
            printf("marked %s%llu as reviewed\n", pfx, (unsigned long long)id);
        }
    } else if (strcmp(sub, "projects") == 0) {
        Buf pb;
        buf_init(&pb);
        if (store_mem_list_projects(&s, &pb) && pb.data) fputs(pb.data, stdout);
        buf_free(&pb);
    } else if (strcmp(sub, "find") == 0 || strcmp(sub, "list") == 0) {
        if (use_global && !all_projects && !cur_proj[0]) {
            fprintf(stderr, "error: cannot detect current project; pass --project <name> or --all-projects\n");
            rc = 2;
        } else {
            size_t lim = limit ? limit : 1u;
            if (lim > 64u) lim = 64u;
            uint64_t ids[64];
            const char *q = (strcmp(sub, "list") == 0) ? "" : query;
            const char *pfilter = use_global ? (all_projects ? NULL : cur_proj) : NULL;
            if (!use_global && q && q[0]) (void)store_mem_tri_ensure(&s);
            size_t n = use_global
                ? store_mem_find_ex(&s, q, pfilter, -1, include_stale, ids, lim)
                : store_mem_find(&s, q, include_stale, ids, lim);
            for (size_t i = 0; i < n; i++) {
                MemIdxEntry e;
                if (use_global) {
                    if (!store_mem_read_entry(&s, ids[i], &e)) continue;
                } else {
                    const MemIdxEntry *ep = store_mem_entry(&s, ids[i]);
                    if (!ep) continue;
                    e = *ep;
                }
                if (use_global) {
                    printf("[G%llu%s%s] %s | %s | %s | %ut%s — %s\n",
                           (unsigned long long)e.id,
                           (e.flags & MEM_FLAG_PINNED) ? "*" : "",
                           (e.flags & MEM_FLAG_STALE) ? ":stale" : "",
                           e.project[0] ? e.project : "-",
                           mem_kind_to_str(e.kind),
                           e.key[0] ? e.key : "-",
                           e.body_tokens,
                           (e.flags & MEM_FLAG_NEEDS_REVIEW) ? " [needs_review]" : "",
                           e.title);
                } else {
                    printf("[M%llu%s%s] %s | %s | %ut — %s\n",
                           (unsigned long long)e.id,
                           (e.flags & MEM_FLAG_PINNED) ? "*" : "",
                           (e.flags & MEM_FLAG_STALE) ? ":stale" : "",
                           mem_kind_to_str(e.kind),
                           e.key[0] ? e.key : "-",
                           e.body_tokens,
                           e.title);
                }
            }
        }
    } else if (strcmp(sub, "catalog") == 0) {
        if (use_global && !all_projects && !cur_proj[0]) {
            fprintf(stderr, "error: cannot detect current project; pass --project <name> or --all-projects\n");
            rc = 2;
        } else {
            Buf cat;
            buf_init(&cat);
            if (use_global) {
                store_mem_catalog_ex(&s, all_projects ? NULL : cur_proj,
                                     -1, "G", &cat, max_tok, pinned_only);
            } else {
                store_mem_catalog(&s, &cat, max_tok, pinned_only);
            }
            if (cat.data) fputs(cat.data, stdout);
            buf_free(&cat);
        }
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
    if (refine_is_frozen(opts.harness_ro, opts.read_only)) (void)setenv("ZAIQ_HARNESS_RO", "1", 1);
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
    scfg.key_env      = (opts.key_env_explicit && opts.key_env && opts.key_env[0])
                        ? opts.key_env : NULL;
    scfg.store_dir    = opts.dir;
    scfg.odd_path     = opts.odd_path;
    scfg.max_ctx      = ccfg.max_ctx_tokens;
    scfg.max_workmem  = ccfg.max_workmem_tokens;
    scfg.max_parallel = max_par;
    scfg.max_steps    = opts.max_steps > 0 ? opts.max_steps : SUBAGENT_DEFAULT_STEPS;
    scfg.max_tokens   = opts.max_tokens;
    scfg.timeout_sec  = opts.timeout_explicit ? (opts.timeout_sec == 0 ? -1 : opts.timeout_sec)
                                              : SUBAGENT_DEFAULT_TIMEOUT;
    scfg.harness_ro   = refine_is_frozen(opts.harness_ro, opts.read_only);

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

    uint64_t tri0 = now_mono_ns();
    (void)store_mem_tri_ensure(&s);
    uint64_t tri_ns = now_mono_ns() - tri0;
    printf("  %-18s n=%-6zu total=%6.2f ms\n", "mem_tri_build", n, (double)tri_ns / 1e6);

    size_t find_n = 200;
    uint64_t hits[16];
    tot0 = now_mono_ns();
    for (size_t i = 0; i < find_n; i++) {
        uint64_t t0 = now_mono_ns();
        store_mem_find(&s, "999", false, hits, 16);
        lats[i] = now_mono_ns() - t0;
    }
    print_lat("mem_find (tri)", lats, find_n, now_mono_ns() - tot0);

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
    const char *files[] = { "mem.jsonl", "mem.idx", "mem.tri", "blobs.log", "blobs.idx", ".store.lock" };
    for (size_t i = 0; i < sizeof(files) / sizeof(files[0]); i++) {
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

static int cmd_auth(int argc, char **argv) {
    const char *sub = (argc >= 1) ? argv[0] : "status";
    char home[4096];
    if (!ext_resolve_home(home, sizeof(home))) {
        fprintf(stderr, "error: cannot resolve HOME directory\n");
        return 1;
    }

    if (strcmp(sub, "--help") == 0 || strcmp(sub, "-h") == 0 || strcmp(sub, "help") == 0) {
        puts(
            "Usage:\n"
            "  zaiq auth [status]                                     Show active backend and masked key status\n"
            "  zaiq auth openai-device                                Sign in via official `codex login --device-auth`\n"
            "  zaiq auth set <provider|preset> [options]              Configure API key (0600) and/or custom endpoint\n"
            "  zaiq auth clear <openai|openrouter|custom>             Remove saved API key from ~/.zaiq/secrets.json\n"
            "\n"
            "Providers: openai, openrouter, custom\n"
            "Presets:   groq, deepseek, together, fireworks, xai, mistral, ollama, strata\n"
            "\n"
            "Options for `zaiq auth set`:\n"
            "  --url <url>          OpenAI-compatible base or chat/completions URL\n"
            "  --model <id>         Default model ID to save for this provider\n"
            "  --key-env <VAR>      Environment variable name to read key from\n"
            "  --api-key-stdin      Read API key from stdin (safe for scripts; never pass keys in argv)\n"
            "  --no-key             Skip API key prompt (e.g. local Ollama / vLLM)"
        );
        return 0;
    }

    if (strcmp(sub, "status") == 0) {
        CliOpts o;
        opts_init(&o);
        opts_finalize(&o);
        print_auth_status(home, o.provider, o.url, o.model, o.key_env, o.key_env_explicit);
        return 0;
    }

    if (strcmp(sub, "openai-device") == 0 || strcmp(sub, "login") == 0 || strcmp(sub, "codex") == 0) {
        char err[256];
        err[0] = '\0';
        if (!codex_run_device_login(err, sizeof(err))) {
            fprintf(stderr, "error: %s\n", err[0] ? err : "OpenAI device login failed");
            return 1;
        }
        ExtUserPrefs prefs;
        memset(&prefs, 0, sizeof(prefs));
        (void)ext_prefs_load(home, &prefs);
        strcpy(prefs.provider, "codex");
        if (!prefs.codex_model[0]) strcpy(prefs.codex_model, CODEX_DEFAULT_MODEL);
        (void)ext_prefs_save(home, &prefs, NULL, 0);
        printf("OpenAI Device Code login complete. Default provider set to 'codex' (model=%s).\n",
               prefs.codex_model);
        return 0;
    }

    if (strcmp(sub, "search") == 0) {
        if (argc < 2) {
            fprintf(stderr, "usage: zaiq auth search <brave|tavily|context7|searxng> [url|clear|--api-key-stdin]\n");
            return 2;
        }
        const char *st = argv[1];
        if (strcasecmp(st, "searxng") == 0) {
            ExtUserPrefs prefs;
            (void)ext_prefs_load(home, &prefs);
            if (argc < 3 || strcasecmp(argv[2], "clear") == 0) {
                prefs.searxng_url[0] = '\0';
                (void)ext_prefs_save(home, &prefs, NULL, 0);
                puts("cleared saved searxng_url");
                return 0;
            }
            if (!http_is_valid_web_url(argv[2])) {
                fprintf(stderr, "error: invalid searxng URL (expected valid http(s)://host[:port][/path] without userinfo)\n");
                return 2;
            }
            copy_single_line_utf8(prefs.searxng_url, sizeof(prefs.searxng_url), argv[2], strlen(argv[2]));
            char perr[256];
            if (!ext_prefs_save(home, &prefs, perr, sizeof(perr))) {
                fprintf(stderr, "error: %s\n", perr[0] ? perr : "failed saving config.json");
                return 1;
            }
            printf("saved searxng_url = %s\n", prefs.searxng_url);
            return 0;
        }
        if (strcasecmp(st, "brave") != 0 && strcasecmp(st, "tavily") != 0 &&
            strcasecmp(st, "context7") != 0) {
            fprintf(stderr, "error: target must be brave, tavily, context7, or searxng\n");
            return 2;
        }
        const char *sk = (strcasecmp(st, "brave") == 0) ? "brave"
                       : (strcasecmp(st, "tavily") == 0 ? "tavily" : "context7");
        bool read_stdin = (argc >= 3 && strcmp(argv[2], "--api-key-stdin") == 0);
        UiState ui;
        ui_init(&ui);
        if (read_stdin) ui.tty_in = false;
        char secret[1024], prompt[96], serr[256];
        secret[0] = '\0'; serr[0] = '\0';
        snprintf(prompt, sizeof(prompt), "%s API key", sk);
        if (!ui_read_secret(&ui, prompt, secret, sizeof(secret), &g_cancel)) {
            zero_secret_buf(secret, sizeof(secret));
            fprintf(stderr, "error: empty or cancelled API key\n");
            return 1;
        }
        if (!ext_secret_set(home, sk, secret, serr, sizeof(serr))) {
            zero_secret_buf(secret, sizeof(secret));
            fprintf(stderr, "error: %s\n", serr[0] ? serr : "failed saving key");
            return 1;
        }
        char mask[32];
        ext_secret_mask(secret, mask, sizeof(mask));
        zero_secret_buf(secret, sizeof(secret));
        printf("saved %s key (%s) in ~/.zaiq/secrets.json (0600)\n", sk, mask);
        return 0;
    }

    if (strcmp(sub, "clear") == 0) {
        if (argc < 2) {
            fprintf(stderr, "usage: zaiq auth clear <openai|openrouter|custom|brave|tavily|context7>\n");
            return 2;
        }
        if (strcasecmp(argv[1], "brave") == 0 || strcasecmp(argv[1], "tavily") == 0 ||
            strcasecmp(argv[1], "context7") == 0) {
            const char *sk = (strcasecmp(argv[1], "brave") == 0) ? "brave"
                           : (strcasecmp(argv[1], "tavily") == 0 ? "tavily" : "context7");
            char err[256];
            if (!ext_secret_clear(home, sk, err, sizeof(err))) {
                fprintf(stderr, "error: %s\n", err[0] ? err : "failed clearing secret");
                return 1;
            }
            printf("cleared saved API key for %s\n", sk);
            return 0;
        }
        ProviderKind pk;
        if (!parse_provider(argv[1], &pk) || !provider_is_http(pk)) {
            fprintf(stderr, "error: provider must be openai, openrouter, custom, brave, tavily, or context7\n");
            return 2;
        }
        char err[256];
        if (!ext_secret_clear(home, provider_name(pk), err, sizeof(err))) {
            fprintf(stderr, "error: %s\n", err[0] ? err : "failed clearing secret");
            return 1;
        }
        printf("cleared saved API key for %s\n", provider_name(pk));
        return 0;
    }

    if (strcmp(sub, "set") == 0) {
        if (argc < 2) {
            fprintf(stderr, "usage: zaiq auth set <openai|openrouter|custom|context7|preset> [--url URL] [--model M] [--key-env VAR] [--api-key-stdin|--no-key]\n");
            return 2;
        }
        const char *target = argv[1];
        if (strcasecmp(target, "context7") == 0) {
            bool read_stdin = (argc >= 3 && strcmp(argv[2], "--api-key-stdin") == 0);
            UiState ui;
            ui_init(&ui);
            if (read_stdin) ui.tty_in = false;
            char secret[1024], serr[256];
            secret[0] = '\0'; serr[0] = '\0';
            if (!ui_read_secret(&ui, "context7 API key", secret, sizeof(secret), &g_cancel)) {
                zero_secret_buf(secret, sizeof(secret));
                fprintf(stderr, "error: empty or cancelled API key\n");
                return 1;
            }
            if (!ext_secret_set(home, "context7", secret, serr, sizeof(serr))) {
                zero_secret_buf(secret, sizeof(secret));
                fprintf(stderr, "error: %s\n", serr[0] ? serr : "failed saving key");
                return 1;
            }
            char mask[32];
            ext_secret_mask(secret, mask, sizeof(mask));
            zero_secret_buf(secret, sizeof(secret));
            printf("saved context7 key (%s) in ~/.zaiq/secrets.json (0600)\n", mask);
            return 0;
        }
        const OpenAiPreset *pre = find_openai_preset(target);
        ProviderKind pk = PROVIDER_CUSTOM;
        if (!pre && (!parse_provider(target, &pk) || !provider_is_http(pk))) {
            fprintf(stderr, "error: unknown provider/preset '%s' (use openai|openrouter|custom|groq|deepseek|together|fireworks|xai|mistral|ollama|strata)\n", target);
            return 2;
        }
        if (pre) pk = PROVIDER_CUSTOM;

        const char *opt_url = pre ? pre->url : NULL;
        const char *opt_model = pre ? pre->model : NULL;
        const char *opt_key_env = (pre && pre->key_env && pre->key_env[0]) ? pre->key_env : NULL;
        bool read_stdin = false;
        bool no_key = (pre && (!pre->key_env || !pre->key_env[0]));

        for (int i = 2; i < argc; i++) {
            if (strcmp(argv[i], "--url") == 0 && i + 1 < argc) opt_url = argv[++i];
            else if (strcmp(argv[i], "--model") == 0 && i + 1 < argc) opt_model = argv[++i];
            else if (strcmp(argv[i], "--key-env") == 0 && i + 1 < argc) { opt_key_env = argv[++i]; no_key = true; }
            else if (strcmp(argv[i], "--api-key-stdin") == 0) { read_stdin = true; no_key = false; }
            else if (strcmp(argv[i], "--no-key") == 0) { no_key = true; }
            else if (strncmp(argv[i], "--api-key", 9) == 0) {
                fprintf(stderr, "error: do not pass API keys in argv (visible in process list); use interactive prompt or --api-key-stdin\n");
                return 2;
            } else {
                fprintf(stderr, "error: unknown auth option '%s'\n", argv[i]);
                return 2;
            }
        }
        if (opt_key_env && pk != PROVIDER_CUSTOM) {
            fprintf(stderr, "error: --key-env persistence is only for custom/preset endpoints (%s already reads %s / ZAIQ_API_KEY)\n",
                    provider_name(pk), pk == PROVIDER_OPENAI ? "OPENAI_API_KEY" : "OPENROUTER_API_KEY");
            return 2;
        }

        char norm_url[512];
        norm_url[0] = '\0';
        if (opt_url && opt_url[0]) {
            if (!ext_normalize_chat_url(opt_url, norm_url, sizeof(norm_url))) {
                fprintf(stderr, "error: invalid --url '%s' (expected http:// or https:// URL)\n", opt_url);
                return 2;
            }
        }
        if (opt_key_env && !valid_env_var_name(opt_key_env)) {
            fprintf(stderr, "error: invalid --key-env '%s'\n", opt_key_env);
            return 2;
        }

        ExtUserPrefs prefs;
        memset(&prefs, 0, sizeof(prefs));
        (void)ext_prefs_load(home, &prefs);
        copy_single_line_utf8(prefs.provider, sizeof(prefs.provider), provider_name(pk), strlen(provider_name(pk)));
        bool custom_url_changed = false;
        if (pk == PROVIDER_OPENAI) {
            if (opt_model) copy_single_line_utf8(prefs.openai_model, sizeof(prefs.openai_model), opt_model, strlen(opt_model));
            else if (!prefs.openai_model[0]) strcpy(prefs.openai_model, OPENAI_DEFAULT_MODEL);
        } else if (pk == PROVIDER_OPENROUTER) {
            if (opt_model) copy_single_line_utf8(prefs.openrouter_model, sizeof(prefs.openrouter_model), opt_model, strlen(opt_model));
            else if (!prefs.openrouter_model[0]) strcpy(prefs.openrouter_model, OPENROUTER_DEFAULT_MODEL);
        } else {
            char old_norm[512];
            old_norm[0] = '\0';
            if (prefs.custom_url[0]) (void)ext_normalize_chat_url(prefs.custom_url, old_norm, sizeof(old_norm));
            if (norm_url[0]) {
                if (old_norm[0] && strcmp(old_norm, norm_url) != 0) custom_url_changed = true;
                copy_single_line_utf8(prefs.custom_url, sizeof(prefs.custom_url), norm_url, strlen(norm_url));
            } else if (!prefs.custom_url[0]) {
                strcpy(prefs.custom_url, CUSTOM_DEFAULT_URL);
            }
            if (opt_model) copy_single_line_utf8(prefs.custom_model, sizeof(prefs.custom_model), opt_model, strlen(opt_model));
            else if (!prefs.custom_model[0]) strcpy(prefs.custom_model, CUSTOM_DEFAULT_MODEL);
            if (opt_key_env) {
                copy_single_line_utf8(prefs.custom_key_env, sizeof(prefs.custom_key_env), opt_key_env, strlen(opt_key_env));
            } else if (pre || custom_url_changed) {
                prefs.custom_key_env[0] = '\0';
            }
        }
        char perr[256];
        if (!ext_prefs_save(home, &prefs, perr, sizeof(perr))) {
            fprintf(stderr, "error: %s\n", perr[0] ? perr : "failed saving config.json");
            return 1;
        }

        if (pk == PROVIDER_CUSTOM && (custom_url_changed || (no_key && !opt_key_env))) {
            (void)ext_secret_clear(home, "custom", NULL, 0);
        }
        if (!no_key) {
            UiState ui;
            ui_init(&ui);
            if (read_stdin) ui.tty_in = false;
            char secret[1024], prompt[160], serr[256];
            secret[0] = '\0'; serr[0] = '\0';
            snprintf(prompt, sizeof(prompt), "API key for %s", pre ? pre->name : provider_name(pk));
            if (ui_read_secret(&ui, prompt, secret, sizeof(secret), &g_cancel)) {
                if (!ext_secret_set(home, provider_name(pk), secret, serr, sizeof(serr))) {
                    zero_secret_buf(secret, sizeof(secret));
                    fprintf(stderr, "error: %s\n", serr[0] ? serr : "failed saving API key");
                    return 1;
                }
                char mask[32];
                ext_secret_mask(secret, mask, sizeof(mask));
                zero_secret_buf(secret, sizeof(secret));
                printf("saved %s API key (%s) in ~/.zaiq/secrets.json (0600)\n",
                       provider_name(pk), mask);
            } else {
                zero_secret_buf(secret, sizeof(secret));
                if (read_stdin) {
                    fprintf(stderr, "error: empty or invalid API key on stdin\n");
                    return 1;
                }
                printf("no key entered; kept config for %s\n", provider_name(pk));
            }
        }
        printf("active provider=%s", provider_name(pk));
        if (pk == PROVIDER_CUSTOM && prefs.custom_url[0]) printf(" url=%s", prefs.custom_url);
        const char *dm = (pk == PROVIDER_OPENAI) ? prefs.openai_model
                       : (pk == PROVIDER_OPENROUTER) ? prefs.openrouter_model
                                                     : prefs.custom_model;
        if (dm[0]) printf(" model=%s", dm);
        putchar('\n');
        return 0;
    }

    fprintf(stderr, "usage: zaiq auth [status | set <provider|preset> | clear <provider> | openai-device]\n");
    return 2;
}

static int cmd_search(int argc, char **argv) {
    const char *dir = ".zaiq";
    const char *engine = "auto";
    size_t limit = 8;
    bool no_cache = false, as_json = false;
    Buf qbuf;
    buf_init(&qbuf);
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            puts("usage: zaiq search <query> [--engine auto|searxng|brave|tavily|ddg] [--limit N] [--no-cache] [--json] [--dir D]");
            buf_free(&qbuf);
            return 0;
        }
        if (strcmp(argv[i], "--dir") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "error: --dir requires a value\n"); buf_free(&qbuf); return 2; }
            dir = argv[++i];
        } else if (strcmp(argv[i], "--engine") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "error: --engine requires a value\n"); buf_free(&qbuf); return 2; }
            engine = argv[++i];
        } else if (strcmp(argv[i], "--limit") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "error: --limit requires a value\n"); buf_free(&qbuf); return 2; }
            limit = (size_t)strtoull(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--no-cache") == 0) no_cache = true;
        else if (strcmp(argv[i], "--json") == 0) as_json = true;
        else {
            if (qbuf.len > 0) buf_append_ch(&qbuf, ' ');
            buf_append_str(&qbuf, argv[i]);
        }
    }
    if (qbuf.len == 0) {
        fprintf(stderr, "usage: zaiq search <query> [--engine auto|searxng|brave|tavily|ddg] [--limit N] [--no-cache] [--json] [--dir D]\n");
        buf_free(&qbuf);
        return 2;
    }
    WebRuntimeSecrets wsec;
    WebCfg wcfg;
    web_cfg_populate(NULL, dir, &wsec, &wcfg);
    Buf out;
    buf_init(&out);
    bool is_err = false;
    web_tool_search(&wcfg, qbuf.data, engine, limit, no_cache, as_json,
                    NULL, NULL, &g_cancel, &out, NULL, &is_err);
    web_secrets_wipe(&wsec);
    if (is_err) fprintf(stderr, "%s\n", out.data ? out.data : "search failed");
    else printf("%s\n", out.data ? out.data : "");
    buf_free(&out);
    buf_free(&qbuf);
    return is_err ? 1 : 0;
}

static int cmd_scrape(int argc, char **argv) {
    const char *dir = ".zaiq";
    const char *url = NULL;
    const char *selector = NULL;
    bool include_links = false, allow_archive = false, no_cache = false, as_json = false;
    bool force_render = false, no_browser = false;
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            puts("usage: zaiq scrape <url> [--selector SEL] [--links] [--archive] [--render] [--no-browser] [--no-cache] [--json] [--dir D]");
            return 0;
        }
        if (strcmp(argv[i], "--dir") == 0 && i + 1 < argc) dir = argv[++i];
        else if (strcmp(argv[i], "--selector") == 0 && i + 1 < argc) selector = argv[++i];
        else if (strcmp(argv[i], "--links") == 0) include_links = true;
        else if (strcmp(argv[i], "--archive") == 0) allow_archive = true;
        else if (strcmp(argv[i], "--render") == 0) force_render = true;
        else if (strcmp(argv[i], "--no-browser") == 0) no_browser = true;
        else if (strcmp(argv[i], "--no-cache") == 0) no_cache = true;
        else if (strcmp(argv[i], "--json") == 0) as_json = true;
        else if (!url && argv[i][0] != '-') url = argv[i];
        else {
            fprintf(stderr, "error: unknown scrape option '%s'\n", argv[i]);
            return 2;
        }
    }
    if (!url || !url[0]) {
        fprintf(stderr, "usage: zaiq scrape <url> [--selector SEL] [--links] [--archive] [--render] [--no-browser] [--no-cache] [--json] [--dir D]\n");
        return 2;
    }
    Store st;
    CompactCfg ccfg;
    compact_cfg_init(&ccfg);
    bool has_st = !as_json && store_open(&st, dir);
    WebRuntimeSecrets wsec;
    WebCfg wcfg;
    web_cfg_populate(NULL, dir, &wsec, &wcfg);
    wcfg.force_render = force_render;
    if (no_browser) wcfg.allow_browser = false;
    Buf out;
    buf_init(&out);
    uint64_t bid = 0;
    bool is_err = false;
    web_tool_scrape(&wcfg, url, selector, include_links, allow_archive, no_cache, as_json,
                    has_st ? &st : NULL, has_st ? &ccfg : NULL,
                    &g_cancel, &out, &bid, &is_err);
    web_secrets_wipe(&wsec);
    if (is_err) fprintf(stderr, "%s\n", out.data ? out.data : "scrape failed");
    else printf("%s\n", out.data ? out.data : "");
    buf_free(&out);
    if (has_st) store_close(&st);
    return is_err ? 1 : 0;
}

static int cmd_research(int argc, char **argv) {
    const char *dir = ".zaiq";
    const char *engine = "auto";
    size_t max_sources = 4;
    bool allow_archive = false, no_cache = false;
    Buf qbuf;
    buf_init(&qbuf);
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            puts("usage: zaiq research <query> [--sources N] [--engine auto|searxng|brave|tavily|ddg] [--archive] [--no-cache] [--dir D]");
            buf_free(&qbuf);
            return 0;
        }
        if (strcmp(argv[i], "--dir") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "error: --dir requires a value\n"); buf_free(&qbuf); return 2; }
            dir = argv[++i];
        } else if (strcmp(argv[i], "--engine") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "error: --engine requires a value\n"); buf_free(&qbuf); return 2; }
            engine = argv[++i];
        } else if (strcmp(argv[i], "--sources") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "error: --sources requires a value\n"); buf_free(&qbuf); return 2; }
            max_sources = (size_t)strtoull(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--archive") == 0) allow_archive = true;
        else if (strcmp(argv[i], "--no-cache") == 0) no_cache = true;
        else {
            if (qbuf.len > 0) buf_append_ch(&qbuf, ' ');
            buf_append_str(&qbuf, argv[i]);
        }
    }
    if (qbuf.len == 0) {
        fprintf(stderr, "usage: zaiq research <query> [--sources N] [--engine E] [--archive] [--no-cache] [--dir D]\n");
        buf_free(&qbuf);
        return 2;
    }
    Store st;
    CompactCfg ccfg;
    compact_cfg_init(&ccfg);
    bool has_st = store_open(&st, dir);
    WebRuntimeSecrets wsec;
    WebCfg wcfg;
    web_cfg_populate(NULL, dir, &wsec, &wcfg);
    Buf out;
    buf_init(&out);
    uint64_t bid = 0;
    bool is_err = false;
    web_tool_research(&wcfg, qbuf.data, engine, max_sources, allow_archive, no_cache,
                      has_st ? &st : NULL, has_st ? &ccfg : NULL,
                      &g_cancel, &out, &bid, &is_err);
    web_secrets_wipe(&wsec);
    if (is_err) fprintf(stderr, "%s\n", out.data ? out.data : "research failed");
    else printf("%s\n", out.data ? out.data : "");
    buf_free(&out);
    buf_free(&qbuf);
    if (has_st) store_close(&st);
    return is_err ? 1 : 0;
}

static int cmd_browser(int argc, char **argv) {
    const char *dir = ".zaiq";
    const char *sub = (argc > 0) ? argv[0] : "status";
    if (strcmp(sub, "--help") == 0 || strcmp(sub, "-h") == 0) {
        puts("usage:\n"
             "  zaiq browser status [--prefer auto|lightpanda|chrome]\n"
             "  zaiq browser install [--dest DIR]\n"
             "  zaiq browser open <url> [--wait MS] [--prefer auto|lightpanda|chrome] [--dir D]\n"
             "  zaiq browser close");
        return 0;
    }
    if (strcmp(sub, "close") == 0) {
        puts("micro-browser sessions are ephemeral per CLI invocation (already closed)");
        return 0;
    }
    if (strcmp(sub, "status") == 0) {
        const char *prefer = NULL;
        for (int i = 1; i < argc; i++) {
            if (strcmp(argv[i], "--prefer") == 0 && i + 1 < argc) prefer = argv[++i];
        }
        BrowserInfo bi;
        if (browser_detect(&bi, prefer)) {
            printf("backend=%s path=%s\n", bi.backend_name, bi.binary_path);
            return 0;
        }
        puts("backend=none (run 'zaiq browser install' to install Lightpanda, or install Chrome/Chromium)");
        return 1;
    }
    if (strcmp(sub, "install") == 0) {
        const char *dest = NULL;
        for (int i = 1; i < argc; i++) {
            if (strcmp(argv[i], "--dest") == 0 && i + 1 < argc) dest = argv[++i];
        }
        char installed[1024], err[256];
        fprintf(stderr, "[zaiq] downloading official Lightpanda micro-browser binary...\n");
        if (!browser_install_lightpanda(dest, &g_cancel, installed, sizeof(installed), err, sizeof(err))) {
            fprintf(stderr, "error: %s\n", err[0] ? err : "Lightpanda install failed");
            return 1;
        }
        printf("installed Lightpanda -> %s\n", installed);
        return 0;
    }
    if (strcmp(sub, "open") == 0) {
        const char *url = NULL;
        const char *prefer = NULL;
        int wait_ms = 500;
        for (int i = 1; i < argc; i++) {
            if (strcmp(argv[i], "--dir") == 0 && i + 1 < argc) dir = argv[++i];
            else if (strcmp(argv[i], "--prefer") == 0 && i + 1 < argc) prefer = argv[++i];
            else if (strcmp(argv[i], "--wait") == 0 && i + 1 < argc) wait_ms = atoi(argv[++i]);
            else if (!url && argv[i][0] != '-') url = argv[i];
            else {
                fprintf(stderr, "error: unknown browser open option '%s'\n", argv[i]);
                return 2;
            }
        }
        if (!url || !url[0]) {
            fprintf(stderr, "usage: zaiq browser open <url> [--wait MS] [--prefer auto|lightpanda|chrome] [--dir D]\n");
            return 2;
        }
        /* Advisory 6: Reject private/invalid URLs BEFORE spawning a headless browser process. */
        bool ssrf = false;
        char verr[256];
        if (!http_validate_public_url(url, false, &ssrf, verr, sizeof(verr))) {
            fprintf(stderr, "error: %s\n", verr[0] ? verr : "invalid/blocked URL");
            return 1;
        }
        Store st;
        CompactCfg ccfg;
        compact_cfg_init(&ccfg);
        bool has_st = store_open(&st, dir);
        BrowserSession bs;
        browser_session_init(&bs);
        char err[256];
        if (!browser_ensure_started(&bs, prefer, false, &g_cancel, err, sizeof(err))) {
            fprintf(stderr, "error: %s\n", err[0] ? err : "failed starting micro-browser");
            if (has_st) store_close(&st);
            return 1;
        }
        Buf out;
        buf_init(&out);
        uint64_t bid = 0;
        bool is_err = false;
        browser_tool_open(&bs, dir, url, wait_ms, false,
                          has_st ? &st : NULL, has_st ? &ccfg : NULL,
                          &g_cancel, &out, &bid, &is_err);
        browser_session_close(&bs);
        if (is_err) fprintf(stderr, "%s\n", out.data ? out.data : "browser open failed");
        else printf("%s\n", out.data ? out.data : "");
        buf_free(&out);
        if (has_st) store_close(&st);
        return is_err ? 1 : 0;
    }
    fprintf(stderr, "usage: zaiq browser [status | install | open <url> | close]\n");
    return 2;
}

static int cmd_migrate(int argc, char **argv) {
    if (argc < 1 || strcmp(argv[0], "--help") == 0 || strcmp(argv[0], "-h") == 0) {
        puts("usage:\n"
             "  zaiq migrate <all|engram|claude|codex|antigravity> [--dry-run|--apply] [--force] [--engram-db PATH]\n"
             "  zaiq migrate list\n"
             "  zaiq migrate rollback [<id>|latest]");
        return (argc >= 1) ? 0 : 2;
    }
    if (strcmp(argv[0], "list") == 0) {
        Buf out;
        buf_init(&out);
        (void)migrate_list(NULL, &out);
        if (out.data) fputs(out.data, stdout);
        buf_free(&out);
        return 0;
    }
    if (strcmp(argv[0], "rollback") == 0) {
        const char *mid = (argc >= 2) ? argv[1] : "latest";
        Buf out;
        buf_init(&out);
        char err[256];
        bool ok = migrate_rollback(NULL, mid, &out, err, sizeof(err));
        if (ok && out.data) fputs(out.data, stdout);
        if (!ok) fprintf(stderr, "error: %s\n", err[0] ? err : "rollback failed");
        buf_free(&out);
        return ok ? 0 : 1;
    }
    MigrateSource src;
    if (!migrate_parse_source(argv[0], &src)) {
        fprintf(stderr, "error: unknown migrate source '%s' (use all|engram|claude|codex|antigravity|list|rollback)\n", argv[0]);
        return 2;
    }
    MigrateOpts opts;
    migrate_opts_init(&opts);
    opts.dry_run = true;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--apply") == 0) opts.dry_run = false;
        else if (strcmp(argv[i], "--dry-run") == 0) opts.dry_run = true;
        else if (strcmp(argv[i], "--force") == 0) opts.force = true;
        else if (strcmp(argv[i], "--engram-db") == 0 && i + 1 < argc) opts.engram_db = argv[++i];
        else if (strcmp(argv[i], "--source-home") == 0 && i + 1 < argc) opts.source_home = argv[++i];
        else {
            fprintf(stderr, "error: unknown migrate option '%s'\n", argv[i]);
            return 2;
        }
    }
    MigrateReport rep;
    Buf log;
    buf_init(&log);
    bool ok = migrate_run(src, &opts, &g_cancel, &rep, &log);
    if (log.data && log.len > 0) fputs(log.data, stdout);
    if (!ok) {
        fprintf(stderr, "error: %s\n", rep.err[0] ? rep.err : "migration failed");
        buf_free(&log);
        return 1;
    }
    printf("summary (%s, %llums): skills=+%zu/%zu skip/%zu conflict · rules=+%zu/%zu skip · mcps=+%zu/%zu skip · secrets_isolated=%zu · engram=+%zu/%zu skip (%zu projects)\n",
           opts.dry_run ? "dry-run" : "applied", (unsigned long long)rep.dt_ms,
           rep.skills_imported, rep.skills_skipped, rep.skills_conflicts,
           rep.rules_imported, rep.rules_skipped,
           rep.mcps_imported, rep.mcps_skipped, rep.secrets_isolated,
           rep.engram_imported, rep.engram_skipped, rep.engram_projects);
    if (opts.dry_run) {
        puts("hint: re-run with --apply to commit changes (non-destructive, rollback manifest created)");
    } else if (rep.manifest_id[0]) {
        printf("manifest: %s (undo with: zaiq migrate rollback %s)\n", rep.manifest_id, rep.manifest_id);
    }
    buf_free(&log);
    return 0;
}

static int cmd_odd(int argc, char **argv) {
    const char *dir = ".zaiq";
    const char *sub = (argc > 0 && argv[0][0] != '-') ? argv[0] : "status";
    bool as_json = false;
    int start_i = (argc > 0 && argv[0][0] != '-') ? 1 : 0;
    if (strcmp(sub, "--help") == 0 || strcmp(sub, "-h") == 0 ||
        (argc > 0 && (strcmp(argv[0], "--help") == 0 || strcmp(argv[0], "-h") == 0))) {
        puts("usage:\n"
             "  zaiq odd [status] [--dir D] [--json]\n"
             "  zaiq odd mode <fast|auto|strict> [--dir D]\n"
             "  zaiq odd init <slug> <title> [--dir D]\n"
             "  zaiq odd phase <IDLE|EXPLORE|SPEC|IMPLEMENT|VERIFY|DONE> [--dir D]\n"
             "  zaiq odd spec <text> | task <text> | done <T#> [commit] | classify [--dir D] [--json]\n"
             "  zaiq odd verify [--dir D]");
        return 0;
    }

    const char *pos[4] = { NULL, NULL, NULL, NULL };
    int np = 0;
    for (int i = start_i; i < argc; i++) {
        if (strcmp(argv[i], "--dir") == 0 && i + 1 < argc) dir = argv[++i];
        else if (strcmp(argv[i], "--json") == 0) as_json = true;
        else if (np < 4) pos[np++] = argv[i];
    }

    char cwd[4096];
    if (!getcwd(cwd, sizeof(cwd))) snprintf(cwd, sizeof(cwd), ".");

    OddEngine odd;
    (void)odd_load_in_repo(&odd, dir, cwd);
    char err[256];
    err[0] = '\0';
    int rc = 0;

    if (strcmp(sub, "status") == 0) {
        Buf out; buf_init(&out);
        odd_format_status(&odd, as_json, &out);
        puts(out.data ? out.data : "");
        buf_free(&out);
    } else if (strcmp(sub, "mode") == 0) {
        OddMode nm;
        if (np < 1 || !odd_mode_from_str(pos[0], &nm)) {
            fprintf(stderr, "error: usage: zaiq odd mode <fast|auto|strict>\n");
            return 2;
        }
        (void)odd_set_mode(&odd, nm);
        Buf out; buf_init(&out);
        odd_format_status(&odd, as_json, &out);
        puts(out.data ? out.data : "");
        buf_free(&out);
    } else if (strcmp(sub, "init") == 0) {
        if (np < 1) { fprintf(stderr, "error: usage: zaiq odd init <slug> [title]\n"); return 2; }
        if (!odd_feature_init(&odd, cwd, pos[0], np >= 2 ? pos[1] : pos[0], np >= 2 ? pos[1] : "", err, sizeof(err))) {
            fprintf(stderr, "error: %s\n", err[0] ? err : "odd init failed");
            return 1;
        }
        Store gs;
        if (store_open_global(&gs, NULL)) {
            char pid_s[48];
            (void)store_detect_project_id(cwd, pid_s, sizeof(pid_s));
            (void)odd_mirror_to_vault(&odd, &gs, pid_s);
            store_close(&gs);
        }
        Buf out; buf_init(&out);
        odd_format_status(&odd, as_json, &out);
        puts(out.data ? out.data : "");
        buf_free(&out);
    } else if (strcmp(sub, "phase") == 0) {
        OddPhase ph;
        if (np < 1 || !odd_phase_from_str(pos[0], &ph)) {
            fprintf(stderr, "error: invalid phase (IDLE|EXPLORE|SPEC|IMPLEMENT|VERIFY|DONE)\n");
            return 2;
        }
        if (!odd_transition(&odd, ph, err, sizeof(err))) {
            fprintf(stderr, "error: %s\n", err[0] ? err : "transition blocked");
            return 1;
        }
        Buf out; buf_init(&out);
        odd_format_status(&odd, as_json, &out);
        puts(out.data ? out.data : "");
        buf_free(&out);
    } else if (strcmp(sub, "spec") == 0 || strcmp(sub, "task") == 0) {
        if (np < 1) { fprintf(stderr, "error: missing text\n"); return 2; }
        bool ok = (sub[0] == 's') ? odd_add_spec(&odd, pos[0], err, sizeof(err))
                                  : odd_add_task(&odd, pos[0], err, sizeof(err));
        if (!ok) { fprintf(stderr, "error: %s\n", err[0] ? err : "update failed"); return 1; }
        Buf out; buf_init(&out);
        odd_format_status(&odd, as_json, &out);
        puts(out.data ? out.data : "");
        buf_free(&out);
    } else if (strcmp(sub, "done") == 0) {
        if (np < 1) { fprintf(stderr, "error: usage: zaiq odd done <T#> [commit]\n"); return 2; }
        uint64_t tn = parse_prefixed_id(pos[0], 'T');
        if (tn == 0 || tn > UINT32_MAX ||
            !odd_mark_task_done(&odd, (uint32_t)tn, np >= 2 ? pos[1] : NULL, err, sizeof(err))) {
            fprintf(stderr, "error: %s\n", err[0] ? err : "failed marking task done");
            return 1;
        }
        Buf out; buf_init(&out);
        odd_format_status(&odd, as_json, &out);
        puts(out.data ? out.data : "");
        buf_free(&out);
    } else if (strcmp(sub, "classify") == 0) {
        (void)odd_classify_git_diff(&odd, cwd, &g_cancel);
        Buf out; buf_init(&out);
        odd_format_status(&odd, as_json, &out);
        puts(out.data ? out.data : "");
        buf_free(&out);
    } else if (strcmp(sub, "verify") == 0) {
        CliOpts copts;
        opts_init(&copts);
        copts.dir = dir;
        opts_finalize(&copts);
        RuntimeState rt;
        if (!rt_open(&rt, &copts)) return 1;
        Buf vrep; buf_init(&vrep);
        bool vp = run_odd_verifier(&rt, &copts, &vrep);
        if (vrep.data && vrep.len > 0) puts(vrep.data);
        buf_free(&vrep);
        rt_close(&rt);
        rc = vp ? 0 : 1;
    } else {
        fprintf(stderr, "error: unknown odd subcommand '%s' (try zaiq odd --help)\n", sub);
        rc = 2;
    }
    return rc;
}

static int cmd_cron(int argc, char **argv) {
    if (argc < 1 || strcmp(argv[0], "--help") == 0 || strcmp(argv[0], "-h") == 0) {
        puts("usage:\n"
             "  zaiq cron list [--json]\n"
             "  zaiq cron add <id> <expr> <prompt> [--name N] [--cwd DIR] [--mode chat|goal] [--ro|--rw] [--timeout SEC] [--max-tokens N] [--provider P] [--model M]\n"
             "  zaiq cron run <id>\n"
             "  zaiq cron pause <id> | resume <id> | rm <id>\n"
             "  zaiq cron logs <id> [--limit N] [--json]\n"
             "  zaiq cron sync [--uninstall] [--dry-run]\n"
             "  zaiq cron tick [--wait]");
        return (argc >= 1) ? 0 : 2;
    }
    const char *sub = argv[0];
    char err[256];
    err[0] = '\0';

    if (strcmp(sub, "list") == 0) {
        bool as_json = false;
        for (int i = 1; i < argc; i++) {
            if (strcmp(argv[i], "--json") == 0) as_json = true;
        }
        CronList cl;
        if (!cron_load_all(NULL, &cl, err, sizeof(err))) {
            fprintf(stderr, "error: %s\n", err[0] ? err : "failed reading crons.json");
            return 1;
        }
        Buf out; buf_init(&out);
        cron_format_list(&cl, as_json, &out);
        if (out.data) fputs(out.data, stdout);
        if (as_json) putchar('\n');
        buf_free(&out);
        return 0;
    }
    if (strcmp(sub, "add") == 0) {
        CronJob j;
        memset(&j, 0, sizeof(j));
        snprintf(j.mode, sizeof(j.mode), "chat");
        j.read_only = true;
        j.enabled = true;
        j.catch_up = false;
        j.max_tokens = CRON_DEFAULT_TOK;
        j.timeout_sec = CRON_DEFAULT_TO;
        if (!getcwd(j.cwd, sizeof(j.cwd))) snprintf(j.cwd, sizeof(j.cwd), ".");
        int pos = 0;
        for (int i = 1; i < argc; i++) {
            if (strcmp(argv[i], "--name") == 0 && i + 1 < argc) {
                const char *v = argv[++i];
                copy_single_line_utf8(j.name, sizeof(j.name), v, strlen(v));
            } else if (strcmp(argv[i], "--cwd") == 0 && i + 1 < argc) {
                const char *v = argv[++i];
                copy_single_line_utf8(j.cwd, sizeof(j.cwd), v, strlen(v));
            } else if (strcmp(argv[i], "--mode") == 0 && i + 1 < argc) {
                const char *v = argv[++i];
                copy_single_line_utf8(j.mode, sizeof(j.mode), v, strlen(v));
            } else if (strcmp(argv[i], "--provider") == 0 && i + 1 < argc) {
                const char *v = argv[++i];
                copy_single_line_utf8(j.provider, sizeof(j.provider), v, strlen(v));
            } else if (strcmp(argv[i], "--model") == 0 && i + 1 < argc) {
                const char *v = argv[++i];
                copy_single_line_utf8(j.model, sizeof(j.model), v, strlen(v));
            } else if (strcmp(argv[i], "--ro") == 0) {
                j.read_only = true;
            } else if (strcmp(argv[i], "--rw") == 0) {
                j.read_only = false;
            } else if (strcmp(argv[i], "--timeout") == 0 && i + 1 < argc) {
                j.timeout_sec = atoi(argv[++i]);
            } else if (strcmp(argv[i], "--max-tokens") == 0 && i + 1 < argc) {
                j.max_tokens = strtoull(argv[++i], NULL, 10);
            } else if (pos == 0) {
                copy_single_line_utf8(j.id, sizeof(j.id), argv[i], strlen(argv[i])); pos++;
            } else if (pos == 1) {
                copy_single_line_utf8(j.expr, sizeof(j.expr), argv[i], strlen(argv[i])); pos++;
            } else if (pos == 2) {
                copy_single_line_utf8(j.prompt, sizeof(j.prompt), argv[i], strlen(argv[i])); pos++;
            } else {
                fprintf(stderr, "error: unexpected arg '%s'\n", argv[i]);
                return 2;
            }
        }
        if (pos < 3) {
            fprintf(stderr, "usage: zaiq cron add <id> <expr> <prompt> [options]\n");
            return 2;
        }
        if (j.timeout_sec < CRON_MIN_TO) j.timeout_sec = CRON_DEFAULT_TO;
        if (j.timeout_sec > CRON_MAX_TO) j.timeout_sec = CRON_MAX_TO;
        if (!cron_add(NULL, &j, err, sizeof(err))) {
            fprintf(stderr, "error: %s\n", err[0] ? err : "failed adding cron job");
            return 1;
        }
        printf("saved cron job '%s' (%s, %s, timeout=%ds, max_tokens=%llu)\n",
               j.id, j.expr, j.read_only ? "ro" : "rw", j.timeout_sec, (unsigned long long)j.max_tokens);
        return 0;
    }
    if (strcmp(sub, "run") == 0) {
        if (argc < 2) { fprintf(stderr, "usage: zaiq cron run <id>\n"); return 2; }
        Buf out; buf_init(&out);
        bool ok = cron_run_job(NULL, argv[1], NULL, &g_cancel, &out, err, sizeof(err));
        if (out.data && out.len > 0) fputs(out.data, stdout);
        if (!ok) fprintf(stderr, "error: %s\n", err[0] ? err : "cron run failed");
        buf_free(&out);
        return ok ? 0 : 1;
    }
    if (strcmp(sub, "pause") == 0 || strcmp(sub, "resume") == 0) {
        if (argc < 2) { fprintf(stderr, "usage: zaiq cron %s <id>\n", sub); return 2; }
        bool en = (sub[0] == 'r');
        if (!cron_set_enabled(NULL, argv[1], en, err, sizeof(err))) {
            fprintf(stderr, "error: %s\n", err[0] ? err : "update failed");
            return 1;
        }
        printf("cron job '%s' %s\n", argv[1], en ? "resumed" : "paused");
        return 0;
    }
    if (strcmp(sub, "rm") == 0) {
        if (argc < 2) { fprintf(stderr, "usage: zaiq cron rm <id>\n"); return 2; }
        if (!cron_remove(NULL, argv[1], err, sizeof(err))) {
            fprintf(stderr, "error: %s\n", err[0] ? err : "remove failed");
            return 1;
        }
        printf("removed cron job '%s'\n", argv[1]);
        return 0;
    }
    if (strcmp(sub, "logs") == 0) {
        if (argc < 2) { fprintf(stderr, "usage: zaiq cron logs <id> [--limit N] [--json]\n"); return 2; }
        size_t lim = 10u;
        bool as_json = false;
        for (int i = 2; i < argc; i++) {
            if (strcmp(argv[i], "--limit") == 0 && i + 1 < argc) lim = (size_t)strtoull(argv[++i], NULL, 10);
            else if (strcmp(argv[i], "--json") == 0) as_json = true;
        }
        Buf out; buf_init(&out);
        bool ok = cron_read_logs(NULL, argv[1], lim, as_json, &out, err, sizeof(err));
        if (ok && out.data) { fputs(out.data, stdout); if (as_json) putchar('\n'); }
        if (!ok) fprintf(stderr, "error: %s\n", err[0] ? err : "failed reading logs");
        buf_free(&out);
        return ok ? 0 : 1;
    }
    if (strcmp(sub, "sync") == 0) {
        bool uninst = false, dry = false;
        for (int i = 1; i < argc; i++) {
            if (strcmp(argv[i], "--uninstall") == 0) uninst = true;
            else if (strcmp(argv[i], "--dry-run") == 0) dry = true;
        }
        Buf rep; buf_init(&rep);
        bool ok = cron_sync_os_timer(NULL, NULL, uninst, dry, &rep, err, sizeof(err));
        if (ok && rep.data) fputs(rep.data, stdout);
        if (!ok) fprintf(stderr, "error: %s\n", err[0] ? err : "cron sync failed");
        buf_free(&rep);
        return ok ? 0 : 1;
    }
    if (strcmp(sub, "tick") == 0) {
        bool wait_all = false;
        for (int i = 1; i < argc; i++) {
            if (strcmp(argv[i], "--wait") == 0) wait_all = true;
        }
        size_t started = 0, busy = 0;
        bool ok = cron_tick(NULL, 0, wait_all, NULL, &g_cancel, &started, &busy, err, sizeof(err));
        if (!ok) {
            fprintf(stderr, "error: %s\n", err[0] ? err : "cron tick failed");
            return 1;
        }
        if (started > 0 || busy > 0) {
            printf("tick: started=%zu skipped_busy=%zu\n", started, busy);
        }
        return 0;
    }
    fprintf(stderr, "error: unknown cron subcommand '%s' (try zaiq cron --help)\n", sub);
    return 2;
}

static int cmd_graph(int argc, char **argv) {
    const char *dir = ".zaiq";
    const char *repo_arg = NULL;
    const char *sub = (argc > 0 && argv[0][0] != '-') ? argv[0] : "map";
    bool as_json = false, read_only = false;
    int depth = 1;
    size_t limit = 25u, budget = 1500u;
    const char *kind = NULL;
    int start_i = (argc > 0 && argv[0][0] != '-') ? 1 : 0;
    if (strcmp(sub, "--help") == 0 || strcmp(sub, "-h") == 0 ||
        (argc > 0 && (strcmp(argv[0], "--help") == 0 || strcmp(argv[0], "-h") == 0))) {
        puts("usage:\n"
             "  zaiq graph build [--repo R] [--dir D] [--ro] [--json]\n"
             "  zaiq graph find <symbol> [--kind K] [--limit N] [--repo R] [--dir D] [--ro] [--json]\n"
             "  zaiq graph refs <symbol> [--depth 1|2] [--repo R] [--dir D] [--ro] [--json]\n"
             "  zaiq graph map [dir-prefix] [--budget N] [--repo R] [--dir D] [--ro] [--json]");
        return 0;
    }
    const char *pos = NULL;
    for (int i = start_i; i < argc; i++) {
        if (strcmp(argv[i], "--dir") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "error: --dir requires a value\n"); return 2; }
            dir = argv[++i];
        } else if (strcmp(argv[i], "--repo") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "error: --repo requires a value\n"); return 2; }
            repo_arg = argv[++i];
        } else if (strcmp(argv[i], "--kind") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "error: --kind requires a value\n"); return 2; }
            kind = argv[++i];
        } else if (strcmp(argv[i], "--depth") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "error: --depth requires a value\n"); return 2; }
            depth = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--limit") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "error: --limit requires a value\n"); return 2; }
            limit = (size_t)strtoull(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--budget") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "error: --budget requires a value\n"); return 2; }
            budget = (size_t)strtoull(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--ro") == 0 || strcmp(argv[i], "--read-only") == 0) {
            read_only = true;
        } else if (strcmp(argv[i], "--json") == 0) {
            as_json = true;
        } else if (argv[i][0] == '-') {
            fprintf(stderr, "error: unknown flag '%s' (try zaiq graph --help)\n", argv[i]);
            return 2;
        } else if (!pos) {
            pos = argv[i];
        }
    }

    char cwd[4096];
    if (repo_arg && repo_arg[0]) snprintf(cwd, sizeof(cwd), "%s", repo_arg);
    else if (!getcwd(cwd, sizeof(cwd))) snprintf(cwd, sizeof(cwd), ".");

    CodeGraph cg;
    codegraph_init(&cg);
    char err[256];
    err[0] = '\0';
    int rc = 0;

    if (strcmp(sub, "build") == 0) {
        CgBuildStats st;
        if (!codegraph_build(&cg, cwd, dir, read_only, &g_cancel, &st, err, sizeof(err))) {
            fprintf(stderr, "error: %s\n", err[0] ? err : "codegraph build failed");
            rc = 1;
        } else if (as_json) {
            printf("{\"files\":%u,\"reused\":%u,\"parsed\":%u,\"skipped\":%u,\"symbols\":%u,\"edges\":%u,\"dt_ms\":%llu,\"incremental\":%s}\n",
                   st.files_scanned, st.files_reused, st.files_parsed, st.files_skipped,
                   st.sym_count, st.edge_count, (unsigned long long)st.dt_ms,
                   st.incremental ? "true" : "false");
        } else {
            printf("codegraph %s in %llums: %u files (%u reused, %u parsed, %u skipped) · %u symbols · %u edges\n",
                   st.incremental ? "updated" : "built", (unsigned long long)st.dt_ms,
                   st.files_scanned, st.files_reused, st.files_parsed, st.files_skipped,
                   st.sym_count, st.edge_count);
        }
    } else if (!codegraph_ensure(&cg, cwd, dir, read_only, &g_cancel, err, sizeof(err))) {
        fprintf(stderr, "error: %s\n", err[0] ? err : "codegraph ensure failed");
        rc = 1;
    } else if (strcmp(sub, "find") == 0) {
        if (!pos) { fprintf(stderr, "usage: zaiq graph find <symbol>\n"); rc = 2; }
        else {
            Buf out; buf_init(&out);
            (void)codegraph_find(&cg, pos, kind, limit, as_json, &out);
            if (out.data) { fputs(out.data, stdout); if (as_json) putchar('\n'); }
            buf_free(&out);
        }
    } else if (strcmp(sub, "refs") == 0) {
        if (!pos) { fprintf(stderr, "usage: zaiq graph refs <symbol> [--depth 1|2]\n"); rc = 2; }
        else {
            Buf out; buf_init(&out);
            (void)codegraph_refs(&cg, pos, depth, as_json, &out);
            if (out.data) { fputs(out.data, stdout); if (as_json) putchar('\n'); }
            buf_free(&out);
        }
    } else if (strcmp(sub, "map") == 0 || strcmp(sub, "stats") == 0) {
        Buf out; buf_init(&out);
        (void)codegraph_map(&cg, pos ? pos : "", budget, as_json, &out);
        if (out.data) { fputs(out.data, stdout); if (as_json) putchar('\n'); }
        buf_free(&out);
    } else {
        fprintf(stderr, "error: unknown graph subcommand '%s' (try zaiq graph --help)\n", sub);
        rc = 2;
    }
    codegraph_close(&cg);
    return rc;
}

static int cmd_docs(int argc, char **argv) {
    if (argc < 2 || strcmp(argv[0], "--help") == 0 || strcmp(argv[0], "-h") == 0) {
        puts("usage: zaiq docs <library> <query...> [--version V] [--no-cache] [--ro] [--dir D] [--json]");
        return (argc >= 1 && (strcmp(argv[0], "--help") == 0 || strcmp(argv[0], "-h") == 0)) ? 0 : 2;
    }
    const char *dir = ".zaiq";
    const char *lib = NULL, *ver = NULL;
    bool no_cache = false, as_json = false, read_only = false;
    Buf qbuf;
    buf_init(&qbuf);
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--dir") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "error: --dir requires a value\n"); buf_free(&qbuf); return 2; }
            dir = argv[++i];
        } else if (strcmp(argv[i], "--version") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "error: --version requires a value\n"); buf_free(&qbuf); return 2; }
            ver = argv[++i];
        } else if (strcmp(argv[i], "--no-cache") == 0) {
            no_cache = true;
        } else if (strcmp(argv[i], "--ro") == 0 || strcmp(argv[i], "--read-only") == 0) {
            read_only = true;
        } else if (strcmp(argv[i], "--json") == 0) {
            as_json = true;
        } else if (argv[i][0] == '-') {
            fprintf(stderr, "error: unknown flag '%s' (try zaiq docs --help)\n", argv[i]);
            buf_free(&qbuf);
            return 2;
        } else if (!lib) {
            lib = argv[i];
        } else {
            if (qbuf.len > 0) buf_append_ch(&qbuf, ' ');
            buf_append_str(&qbuf, argv[i]);
        }
    }
    if (!lib || qbuf.len == 0) {
        fprintf(stderr, "usage: zaiq docs <library> <query...>\n");
        buf_free(&qbuf);
        return 2;
    }
    DocsCfg dcfg;
    docs_cfg_init(&dcfg, dir, NULL);
    dcfg.read_only = read_only;
    WebRuntimeSecrets wsec;
    WebCfg wcfg;
    web_cfg_populate(NULL, read_only ? NULL : dir, &wsec, &wcfg);
    Buf out; buf_init(&out);
    bool derr = false;
    docs_tool_lookup(&dcfg, &wcfg, lib, qbuf.data, ver, no_cache, as_json,
                     NULL, NULL, &g_cancel, &out, NULL, &derr);
    web_secrets_wipe(&wsec);
    if (derr) fprintf(stderr, "%s\n", out.data ? out.data : "docs lookup failed");
    else { fputs(out.data ? out.data : "", stdout); putchar('\n'); }
    buf_free(&out);
    buf_free(&qbuf);
    return derr ? 1 : 0;
}

static int cmd_sources(int argc, char **argv) {
    const char *dir = ".zaiq";
    const char *sub = "list";
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            puts("usage: zaiq sources [list|render|reset] [--dir D]");
            return 0;
        }
        if (strcmp(argv[i], "--dir") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "error: --dir requires a value\n"); return 2; }
            dir = argv[++i];
        } else if (strcmp(argv[i], "list") == 0 || strcmp(argv[i], "render") == 0 || strcmp(argv[i], "reset") == 0) {
            sub = argv[i];
        } else {
            fprintf(stderr, "usage: zaiq sources [list|render|reset] [--dir D]\n");
            return 2;
        }
    }
    if (strcmp(sub, "reset") == 0) {
        if (!web_ledger_reset(dir)) {
            fprintf(stderr, "error: failed resetting web citation ledger\n");
            return 1;
        }
        puts("web citation ledger reset");
        return 0;
    }
    Buf out;
    buf_init(&out);
    web_ledger_render(dir, strcmp(sub, "render") == 0, &out);
    printf("%s\n", out.data ? out.data : "");
    buf_free(&out);
    return 0;
}

/* ---- Phase 2: Native /eval sandbox runner & verifiable Continual Harness /refine ---- */

static void eval_rm_tree_fd(int dirfd, int depth) {
    /* Takes ownership of dirfd via fdopendir (1 FD per recursion level, depth-capped <= 64, Note 4). */
    if (dirfd < 0) return;
    if (depth > 64) { close(dirfd); return; }
    DIR *d = fdopendir(dirfd);
    if (!d) { close(dirfd); return; }
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        struct stat st;
        if (fstatat(dirfd, de->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0) continue;
        if (S_ISDIR(st.st_mode)) {
            int sub = openat(dirfd, de->d_name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            if (sub >= 0) eval_rm_tree_fd(sub, depth + 1);
            (void)unlinkat(dirfd, de->d_name, AT_REMOVEDIR);
        } else {
            (void)unlinkat(dirfd, de->d_name, 0);
        }
    }
    closedir(d);
}

static void eval_rm_tree(const char *path) {
    int fd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd >= 0) eval_rm_tree_fd(fd, 0);
    (void)rmdir(path);
}

static bool eval_resolve_self(const char *argv0, char *out, size_t cap) {
#ifdef __linux__
    ssize_t n = readlink("/proc/self/exe", out, cap - 1u);
    if (n > 0 && (size_t)n < cap) {
        out[n] = '\0';
        return true;
    }
#endif
    return core_resolve_exec(argv0 && argv0[0] ? argv0 : "zaiq", out, cap);
}

/* Pre-fork environment builder so child never calls async-signal-unsafe setenv() (B2). */
static char **eval_build_envp(bool set_harness_ro) {
    size_t n = 0;
    if (environ) {
        while (environ[n]) n++;
    }
    char **envp = (char **)calloc(n + 4u, sizeof(char *));
    if (!envp) return NULL;
    size_t out = 0;
    for (size_t i = 0; i < n; i++) {
        const char *e = environ[i];
        if (strncmp(e, "NO_COLOR=", 9u) == 0) continue;
        if (set_harness_ro && strncmp(e, "ZAIQ_HARNESS_RO=", 16u) == 0) continue;
        envp[out++] = (char *)e;
    }
    envp[out++] = (char *)"NO_COLOR=1";
    if (set_harness_ro) envp[out++] = (char *)"ZAIQ_HARNESS_RO=1";
    envp[out] = NULL;
    return envp;
}

static void eval_kill_pgrp(pid_t pid) {
    if (kill(-pid, SIGKILL) != 0 && errno == ESRCH) {
        (void)kill(pid, SIGKILL);
    }
}

static int eval_run_child(const char *exe, char *const argv_child[], const char *cwd,
                          bool set_harness_ro, int timeout_sec,
                          Buf *out_buf, bool *timed_out_out) {
    if (timed_out_out) *timed_out_out = false;
    if (out_buf) buf_clear(out_buf);
    /* Blocking pipe initially so child stdout/stderr NEVER inherit O_NONBLOCK (B2)! */
    int pfd[2] = { -1, -1 };
    if (!pipe_cloexec(pfd, false)) return -1;
    int rfl = fcntl(pfd[0], F_GETFL, 0);
    if (rfl < 0 || fcntl(pfd[0], F_SETFL, rfl | O_NONBLOCK) < 0) {
        close(pfd[0]); close(pfd[1]);
        return -1;
    }
    char **child_envp = eval_build_envp(set_harness_ro);
    if (!child_envp) {
        close(pfd[0]); close(pfd[1]);
        return -1;
    }

    pid_t pid = fork();
    if (pid < 0) {
        free(child_envp);
        close(pfd[0]); close(pfd[1]);
        return -1;
    }
    if (pid == 0) {
        (void)setpgid(0, 0);
        if (cwd && cwd[0] && chdir(cwd) != 0) _exit(126);
        int wfd = pfd[1];
        if (wfd <= STDERR_FILENO) {
            int lifted = fcntl(wfd, F_DUPFD_CLOEXEC, 3);
            if (lifted < 0) _exit(125);
            wfd = lifted;
        }
        int devnull = open("/dev/null", O_RDONLY);
        if (devnull < 0) _exit(125);
        if (dup2(devnull, STDIN_FILENO) < 0) _exit(125);
        if (dup2(wfd, STDOUT_FILENO) < 0 || dup2(wfd, STDERR_FILENO) < 0) _exit(125);
        (void)fcntl(STDIN_FILENO, F_SETFD, 0);
        (void)fcntl(STDOUT_FILENO, F_SETFD, 0);
        (void)fcntl(STDERR_FILENO, F_SETFD, 0);
#if defined(__linux__) && defined(SYS_close_range)
        if (syscall(SYS_close_range, 3u, ~0u, 0u) != 0)
#endif
        {
            long max_fd = sysconf(_SC_OPEN_MAX);
            if (max_fd < 1024) max_fd = 1024;
            if (max_fd > 65536) max_fd = 65536;
            for (int fd = 3; fd < (int)max_fd; fd++) close(fd);
        }
        execve(exe, argv_child, child_envp);
        _exit(127);
    }

    /* Race-free pgrp creation in parent too (B2). */
    (void)setpgid(pid, pid);
    free(child_envp);
    close(pfd[1]);

    uint64_t deadline = now_mono_ns() + (uint64_t)(timeout_sec > 0 ? timeout_sec : 120) * 1000000000ULL;
    bool eof = false, killed = false;
    while (!eof) {
        if (cancel_flag_is_set(&g_cancel)) {
            eval_kill_pgrp(pid);
            killed = true;
            break;
        }
        uint64_t now = now_mono_ns();
        if (now >= deadline) {
            if (timed_out_out) *timed_out_out = true;
            eval_kill_pgrp(pid);
            killed = true;
            break;
        }
        int wms = 50;
        uint64_t rem = (deadline - now) / 1000000ULL;
        if ((int)rem < wms) wms = (int)rem + 1;
        struct pollfd fds = { .fd = pfd[0], .events = POLLIN, .revents = 0 };
        int pr = poll(&fds, 1, wms);
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (pr == 0) continue;
        if (fds.revents & (POLLIN | POLLHUP)) {
            char chunk[8192];
            ssize_t r = read(pfd[0], chunk, sizeof(chunk));
            if (r > 0) {
                if (out_buf) {
                    /* Retain rolling 256 KiB tail if output exceeds 512 KiB so end telemetry is never lost (Note 5). */
                    if (out_buf->len + (size_t)r > 512u * 1024u) {
                        size_t keep = out_buf->len > 256u * 1024u ? 256u * 1024u : out_buf->len;
                        memmove(out_buf->data, out_buf->data + (out_buf->len - keep), keep);
                        out_buf->len = keep;
                        out_buf->data[keep] = '\0';
                    }
                    (void)buf_append(out_buf, chunk, (size_t)r);
                }
            } else if (r == 0) {
                eof = true;
            } else if (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK) {
                eof = true;
            }
        } else if (fds.revents & (POLLERR | POLLNVAL)) {
            eof = true;
        }
    }
    close(pfd[0]);

    /* Wait without reaping via waitid(WNOWAIT), kill entire pgrp before reaping to prevent PID-reuse/orphans (B2). */
    if (!killed) {
        for (;;) {
            siginfo_t si;
            memset(&si, 0, sizeof(si));
            int wr = waitid(P_PID, (id_t)pid, &si, WEXITED | WNOWAIT | WNOHANG);
            if (wr == 0 && si.si_pid == pid) break;
            if (wr < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (cancel_flag_is_set(&g_cancel) || now_mono_ns() >= deadline) {
                if (!cancel_flag_is_set(&g_cancel) && timed_out_out) *timed_out_out = true;
                killed = true;
                break;
            }
            struct pollfd dummy = { .fd = -1, .events = 0, .revents = 0 };
            (void)poll(&dummy, 1, 20);
        }
    }
    eval_kill_pgrp(pid);

    int status = 0;
    bool reaped = false;
    for (;;) {
        pid_t r = waitpid(pid, &status, 0);
        if (r == pid) { reaped = true; break; }
        if (r < 0 && errno == EINTR) continue;
        break;
    }
    if (!reaped) return -1;
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    return 128 + (WIFSIGNALED(status) ? WTERMSIG(status) : 1);
}

static void parse_eval_log_telemetry(const char *log, RefineEvalTaskRes *tr) {
    if (!log || !tr) return;
    const char *p = log;
    while ((p = strstr(p, "[zaiq goal] --- iter ")) != NULL) {
        p += 21;
        uint32_t it = (uint32_t)strtoul(p, NULL, 10);
        if (it > tr->iters) tr->iters = it;
        const char *tp = strstr(p, "(tok=");
        if (tp && tp - p < 32) {
            uint64_t tk = strtoull(tp + 5, NULL, 10);
            if (tk > tr->total_tokens) tr->total_tokens = tk;
        }
    }
    /* Parse final cumulative token line emitted at run_goal_loop exit (B6). */
    p = log;
    while ((p = strstr(p, "[zaiq goal] finish ")) != NULL) {
        p += 19;
        const char *ip = strstr(p, "iters=");
        if (ip && ip - p < 32) {
            uint32_t it = (uint32_t)strtoul(ip + 6, NULL, 10);
            if (it > tr->iters) tr->iters = it;
        }
        const char *tp = strstr(p, "(tok=");
        if (tp && tp - p < 64) {
            uint64_t tk = strtoull(tp + 5, NULL, 10);
            if (tk > tr->total_tokens) tr->total_tokens = tk;
        }
    }
    p = log;
    while ((p = strstr(p, "RLM verifier FAILED")) != NULL) { tr->verify_rejects++; p += 19; }
    p = log;
    while ((p = strstr(p, "goal_done REJECTED")) != NULL) { tr->verify_rejects++; p += 18; }
    p = log;
    while ((p = strstr(p, "rlm_exec")) != NULL) { tr->rlm_cells++; p += 8; }
    const char *done = strstr(log, "[GOAL DONE] ");
    if (done) {
        const char *nl = strchr(done + 12, '\n');
        size_t sl = nl ? (size_t)(nl - (done + 12)) : strlen(done + 12);
        copy_single_line_utf8(tr->summary, sizeof(tr->summary), done + 12, sl);
    }
}

static bool eval_run_suite_internal(const char *self_exe, const char *suite_path,
                                    const CliOpts *opts, bool freeze_harness,
                                    const char *mode_label, RefineEvalReport *rep_out,
                                    char *err_out, size_t err_cap) {
    refine_eval_report_init(rep_out);
    RefineEvalTask *tasks = NULL;
    size_t ntasks = 0;
    if (!refine_eval_load_suite(suite_path, &tasks, &ntasks, err_out, err_cap)) return false;

    char self_bin[4096];
    if (!eval_resolve_self(self_exe, self_bin, sizeof(self_bin))) {
        free(tasks);
        if (err_out && err_cap) snprintf(err_out, err_cap, "cannot resolve zaiq binary path");
        return false;
    }

    char hdir[4096] = {0};
    (void)ext_resolve_home(hdir, sizeof(hdir));
    RefineStatus rst;
    if (refine_load_status(hdir, freeze_harness, &rst) && rst.active_snap[0]) {
        copy_single_line_utf8(rep_out->snap_id, sizeof(rep_out->snap_id), rst.active_snap, strlen(rst.active_snap));
    }

    char rhex[9];
    if (!random_hex_token(rhex, 4u)) snprintf(rhex, sizeof(rhex), "%08x", (unsigned)(now_mono_ns() & 0xffffffffu));
    snprintf(rep_out->run_id, sizeof(rep_out->run_id), "eval_%llu_%s", (unsigned long long)now_unix_sec(), rhex);
    const char *sbase = strrchr(suite_path, '/');
    copy_single_line_utf8(rep_out->suite, sizeof(rep_out->suite), sbase ? sbase + 1 : suite_path,
                          strlen(sbase ? sbase + 1 : suite_path));
    copy_single_line_utf8(rep_out->mode, sizeof(rep_out->mode), mode_label ? mode_label : "eval",
                          strlen(mode_label ? mode_label : "eval"));
    rep_out->ts = now_unix_sec();
    rep_out->total = ntasks;
    rep_out->tasks = (RefineEvalTaskRes *)calloc(ntasks, sizeof(RefineEvalTaskRes));
    if (!rep_out->tasks) { free(tasks); return false; }
    rep_out->task_len = ntasks;

    Buf out_buf;
    buf_init(&out_buf);
    bool cancelled = false;
    for (size_t i = 0; i < ntasks; i++) {
        if (cancel_flag_is_set(&g_cancel)) { cancelled = true; break; }
        const RefineEvalTask *t = &tasks[i];
        RefineEvalTaskRes *tr = &rep_out->tasks[i];
        copy_single_line_utf8(tr->id, sizeof(tr->id), t->id, strlen(t->id));

        char sandbox[] = "/tmp/zaiq_eval_XXXXXX";
        if (!mkdtemp(sandbox)) {
            snprintf(tr->summary, sizeof(tr->summary), "mkdtemp failed");
            continue;
        }
        uint64_t t0 = now_mono_ns();

        /* 1. Optional deterministic task setup inside isolated sandbox (fail task if setup fails, Note 5). */
        if (t->setup_cmd[0]) {
            char *sh_argv[] = { (char *)"/bin/sh", (char *)"-c", (char *)t->setup_cmd, NULL };
            bool sto = false;
            int src = eval_run_child("/bin/sh", sh_argv, sandbox, false, 60, &out_buf, &sto);
            if (cancel_flag_is_set(&g_cancel)) {
                eval_rm_tree(sandbox);
                cancelled = true;
                break;
            }
            if (sto || src != 0) {
                tr->timed_out = sto;
                tr->passed = false;
                tr->wall_ms = (now_mono_ns() - t0) / 1000000ULL;
                snprintf(tr->summary, sizeof(tr->summary), "setup_cmd failed (rc=%d)", src);
                rep_out->total_wall_ms += tr->wall_ms;
                eval_rm_tree(sandbox);
                continue;
            }
        }

        /* 2. Run headless zaiq goal in sandbox (with ZAIQ_HARNESS_RO=1 when frozen) */
        char sdir[4096], it_s[24], st_s[24], to_s[24];
        snprintf(sdir, sizeof(sdir), "%s/.zaiq", sandbox);
        snprintf(it_s, sizeof(it_s), "%d", t->max_iters);
        snprintf(st_s, sizeof(st_s), "%d", t->max_steps);
        snprintf(to_s, sizeof(to_s), "%d", opts->timeout_sec > 0 ? opts->timeout_sec : 120);

        char *argv_z[36];
        int na = 0;
        argv_z[na++] = self_bin;
        argv_z[na++] = (char *)"goal";
        argv_z[na++] = (char *)"--dir";       argv_z[na++] = sdir;
        argv_z[na++] = (char *)"--provider";  argv_z[na++] = (char *)provider_name(opts->provider);
        if (opts->url && opts->url[0]) {
            argv_z[na++] = (char *)"--url";   argv_z[na++] = (char *)opts->url;
        }
        if (opts->model && opts->model[0]) {
            argv_z[na++] = (char *)"--model"; argv_z[na++] = (char *)opts->model;
        }
        if (opts->key_env_explicit && opts->key_env && opts->key_env[0]) {
            argv_z[na++] = (char *)"--key-env"; argv_z[na++] = (char *)opts->key_env;
        }
        argv_z[na++] = (char *)"--max-iters"; argv_z[na++] = it_s;
        argv_z[na++] = (char *)"--max-steps"; argv_z[na++] = st_s;
        argv_z[na++] = (char *)"--timeout";   argv_z[na++] = to_s;
        if (opts->rlm_mode) argv_z[na++] = (char *)"--rlm";
        if (opts->rlm_verify_explicit) {
            if (opts->rlm_verify_mode == RLM_VERIFY_MODE_OFF) {
                argv_z[na++] = (char *)"--no-rlm-verify";
            } else if (opts->rlm_verify_mode == RLM_VERIFY_MODE_AUTO) {
                argv_z[na++] = (char *)"--rlm-verify=auto";
            } else {
                argv_z[na++] = (char *)"--rlm-verify";
            }
        } else if (opts->rlm_mode) {
            argv_z[na++] = (char *)"--rlm-verify";
        }
        if (freeze_harness) argv_z[na++] = (char *)"--harness-ro";
        argv_z[na++] = (char *)"--";
        argv_z[na++] = (char *)t->prompt;
        argv_z[na] = NULL;

        bool ato = false;
        (void)eval_run_child(self_bin, argv_z, sandbox, freeze_harness, t->timeout_sec, &out_buf, &ato);
        if (cancel_flag_is_set(&g_cancel)) {
            eval_rm_tree(sandbox);
            cancelled = true;
            break;
        }
        tr->timed_out = ato;
        parse_eval_log_telemetry(out_buf.data ? out_buf.data : "", tr);

        /* 3. Run ground-truth deterministic verifier command inside sandbox */
        char *ver_argv[] = { (char *)"/bin/sh", (char *)"-c", (char *)t->verify_cmd, NULL };
        bool vto = false;
        int vrc = eval_run_child("/bin/sh", ver_argv, sandbox, false, 60, &out_buf, &vto);
        if (cancel_flag_is_set(&g_cancel)) {
            eval_rm_tree(sandbox);
            cancelled = true;
            break;
        }
        tr->passed = (!vto && vrc == 0);
        tr->wall_ms = (now_mono_ns() - t0) / 1000000ULL;
        if (!tr->summary[0]) {
            snprintf(tr->summary, sizeof(tr->summary), "%s",
                     tr->passed ? "verify_cmd passed" : (tr->timed_out ? "timed out" : "verify_cmd failed"));
        }

        if (tr->passed) rep_out->passed++;
        rep_out->total_tokens += tr->total_tokens;
        rep_out->total_wall_ms += tr->wall_ms;
        rep_out->total_verify_rejects += tr->verify_rejects;

        fprintf(stderr, "[zaiq eval] (%zu/%zu) %-24s %s  iters=%u rlm=%u tok=%llu %llums\n",
                i + 1u, ntasks, tr->id, tr->passed ? "PASS" : "FAIL",
                tr->iters, tr->rlm_cells, (unsigned long long)tr->total_tokens, (unsigned long long)tr->wall_ms);

        eval_rm_tree(sandbox);
    }
    buf_free(&out_buf);
    free(tasks);
    if (cancelled) {
        refine_eval_report_free(rep_out);
        if (err_out && err_cap) snprintf(err_out, err_cap, "evaluation cancelled by SIGINT");
        return false;
    }
    return true;
}

static int cmd_eval(int argc, char **argv, const char *self_exe) {
    if (argc < 1 || strcmp(argv[0], "--help") == 0 || strcmp(argv[0], "-h") == 0) {
        puts("usage:\n"
             "  zaiq eval --suite <suite.json> [--rlm] [--rlm-verify[=always|auto|off]|--no-rlm-verify] [--provider P --model M --url U --key-env E] [--out <report.json>] [--no-harness-ro]\n"
             "  zaiq eval compare <reportA.json> <reportB.json>");
        return argc < 1 ? 2 : 0;
    }
    if (strcmp(argv[0], "compare") == 0) {
        if (argc < 3) {
            fprintf(stderr, "usage: zaiq eval compare <reportA.json> <reportB.json>\n");
            return 2;
        }
        RefineEvalReport ra, rb;
        refine_eval_report_init(&ra);
        refine_eval_report_init(&rb);
        char err[256] = {0};
        if (!refine_eval_load_report(argv[1], &ra, err, sizeof(err)) ||
            !refine_eval_load_report(argv[2], &rb, err, sizeof(err))) {
            fprintf(stderr, "error: %s\n", err[0] ? err : "failed loading reports");
            refine_eval_report_free(&ra);
            refine_eval_report_free(&rb);
            return 1;
        }
        Buf cmp; buf_init(&cmp);
        refine_eval_format_compare(&ra, &rb, &cmp);
        printf("%s", cmp.data ? cmp.data : "");
        buf_free(&cmp);
        refine_eval_report_free(&ra);
        refine_eval_report_free(&rb);
        return 0;
    }

    CliOpts opts;
    opts_init(&opts);
    const char *suite_path = NULL;
    const char *out_path = NULL;
    bool freeze_harness = true; /* Default frozen anti-leakage for eval! */

    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--suite") == 0 && i + 1 < argc) { suite_path = argv[++i]; continue; }
        if (strcmp(argv[i], "--out") == 0 && i + 1 < argc) { out_path = argv[++i]; continue; }
        if (strcmp(argv[i], "--no-harness-ro") == 0) { freeze_harness = false; continue; }
        if (parse_common_opt(argc, argv, &i, &opts)) continue;
        fprintf(stderr, "error: unknown eval option '%s'\n", argv[i]);
        return 2;
    }
    if (!suite_path || !suite_path[0]) {
        fprintf(stderr, "error: --suite <suite.json> is required\n");
        return 2;
    }
    opts_finalize(&opts);
    if (refine_is_frozen(opts.harness_ro, opts.read_only)) freeze_harness = true;

    char mode[64];
    const char *vtag = "";
    RlmVerifyMode eff_vm = opts.rlm_verify_explicit
        ? opts.rlm_verify_mode
        : (opts.rlm_mode ? RLM_VERIFY_MODE_ALWAYS : RLM_VERIFY_MODE_OFF);
    if (eff_vm == RLM_VERIFY_MODE_ALWAYS) vtag = "+verify";
    else if (eff_vm == RLM_VERIFY_MODE_AUTO) vtag = "+vauto";
    snprintf(mode, sizeof(mode), "%s%s%s",
             opts.rlm_mode ? "rlm" : "base",
             vtag,
             freeze_harness ? "+ro" : "");

    RefineEvalReport rep;
    char err[256];
    if (!eval_run_suite_internal(self_exe, suite_path, &opts, freeze_harness, mode, &rep, err, sizeof(err))) {
        fprintf(stderr, "error: %s\n", err[0] ? err : "eval suite failed");
        return 1;
    }
    if (out_path && out_path[0]) {
        if (!refine_eval_save_report(out_path, &rep, err, sizeof(err))) {
            fprintf(stderr, "error: %s\n", err[0] ? err : "failed saving eval report");
            refine_eval_report_free(&rep);
            return 1;
        }
    }
    if (!freeze_harness) {
        (void)refine_eval_append_ledger(NULL, false, &rep, NULL, 0);
    }
    double pct = rep.total > 0 ? (100.0 * (double)rep.passed / (double)rep.total) : 0.0;
    printf("[EVAL %s] mode=%s passed=%zu/%zu (%.1f%%) tokens=%llu wall=%llums verify_rejects=%u%s%s\n",
           rep.run_id, rep.mode, rep.passed, rep.total, pct,
           (unsigned long long)rep.total_tokens, (unsigned long long)rep.total_wall_ms,
           rep.total_verify_rejects,
           out_path ? " out=" : "", out_path ? out_path : "");
    refine_eval_report_free(&rep);
    return 0;
}

static bool refine_llm_propose(const CliOpts *opts, const char *home_dir,
                               const char *trace_digest, RefineProposal *prop_out,
                               char *err_out, size_t err_cap) {
    if (err_out && err_cap) err_out[0] = '\0';
    if (!provider_is_http(opts->provider)) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "refine propose requires an HTTP OpenAI-compatible provider (custom|openai|openrouter)");
        return false;
    }
    char api_key_buf[1024] = {0};
    ExtUserPrefs kprefs;
    memset(&kprefs, 0, sizeof(kprefs));
    char saved_custom_norm[512] = {0};
    if (opts->provider == PROVIDER_CUSTOM) {
        (void)ext_prefs_load(home_dir, &kprefs);
        if (kprefs.custom_url[0]) {
            (void)ext_normalize_chat_url(kprefs.custom_url, saved_custom_norm, sizeof(saved_custom_norm));
        }
    }
    bool has_key = resolve_provider_api_key(home_dir, opts->provider,
                                            opts->url, saved_custom_norm,
                                            opts->key_env, opts->key_env_explicit,
                                            api_key_buf, sizeof(api_key_buf), NULL, 0);

    Buf cur_state;
    buf_init(&cur_state);
    (void)refine_list(home_dir, "all", true, &cur_state);

    const char *sys_prompt =
        "You are ZaiQ's Continual Harness Optimizer. Given verified failure traces from DISJOINT training tasks "
        "and the current mutable harness state H, propose ONE minimal, general, non-overfitted update (<=150 tokens) "
        "that fixes a recurring root cause without touching immutable core safety rules. "
        "Return ONLY one compact valid JSON object (keep body or pattern+cause+remedy combined <= 90 words / <= 500 chars) matching one of these exact schemas:\n"
        "1) {\"kind\":\"playbook\",\"slug\":\"lowercase-slug\",\"keywords\":\"k1,k2,k3\",\"body\":\"<=90 words concise actionable rule\",\"rationale\":\"1 short sentence\"}\n"
        "2) {\"kind\":\"pattern\",\"domain\":\"shell|python|build|git\",\"pattern\":\"2-5 trigger words\",\"cause\":\"<=25 words root cause\",\"remedy\":\"<=40 words concrete fix\",\"rationale\":\"1 short sentence\"}\n"
        "3) {\"kind\":\"template\",\"name\":\"short_name\",\"domain\":\"rlm\",\"keywords\":\"k1,k2\",\"snippet\":\"<=400 char compact python RLM recipe\",\"rationale\":\"1 short sentence\"}";

    Buf user_msg, req_body;
    buf_init(&user_msg);
    buf_init(&req_body);
    buf_append_f(&user_msg, "Current state H:\n%.*s\n\n%s\n\nEmit ONLY the single JSON proposal object.",
                 (int)(cur_state.len > 2048u ? 2048u : cur_state.len),
                 cur_state.data ? cur_state.data : "{}",
                 trace_digest ? trace_digest : "");
    buf_free(&cur_state);

    buf_append_str(&req_body, "{\"model\":");
    buf_append_json_str(&req_body, opts->model, strlen(opts->model));
    buf_append_str(&req_body, ",\"temperature\":0.2,\"max_tokens\":4096,\"messages\":[{\"role\":\"system\",\"content\":");
    buf_append_json_str(&req_body, sys_prompt, strlen(sys_prompt));
    buf_append_str(&req_body, "},{\"role\":\"user\",\"content\":");
    buf_append_json_str(&req_body, user_msg.data, user_msg.len);
    buf_append_str(&req_body, "}]}");
    buf_free(&user_msg);

    HttpResp hr;
    http_resp_init(&hr);
    int tmo = opts->timeout_sec > 0 ? opts->timeout_sec : 120;
    bool hok = http_post_json_retry(opts->url, has_key ? api_key_buf : NULL,
                                    req_body.data, req_body.len, tmo, 2, &g_cancel, &hr);
    zero_secret_buf(api_key_buf, sizeof(api_key_buf));
    buf_free(&req_body);
    if (!hok || hr.status < 200 || hr.status >= 300) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "LLM proposal request failed (status=%d %.180s)", hr.status, hr.err);
        http_resp_free(&hr);
        return false;
    }

    Arena a;
    arena_init(&a, 32768u);
    const JsonVal *root = json_parse(hr.body.data ? hr.body.data : "", hr.body.len, &a, NULL);
    const JsonVal *choices = root ? json_get(root, "choices") : NULL;
    const JsonVal *c0 = (choices && json_arr_len(choices) > 0) ? json_arr_get(choices, 0) : NULL;
    const JsonVal *msg = c0 ? json_get(c0, "message") : NULL;
    const char *content = msg ? json_get_str(msg, "content", "") : "";
    bool pok = refine_parse_proposal_json(content, prop_out, err_out, err_cap);
    arena_free(&a);
    http_resp_free(&hr);
    return pok;
}

static int cmd_refine(int argc, char **argv, const char *self_exe) {
    if (argc < 1 || strcmp(argv[0], "--help") == 0 || strcmp(argv[0], "-h") == 0) {
        puts("usage:\n"
             "  zaiq refine status [--json] [--harness-ro]\n"
             "  zaiq refine list [playbooks|patterns|templates|snapshots] [--json]\n"
             "  zaiq refine snapshot [--note TEXT]\n"
             "  zaiq refine rollback [snap_id|latest]\n"
             "  zaiq refine add-playbook --slug S [--keywords K] [--origin O] --body B\n"
             "  zaiq refine add-pattern [--domain D] --pattern P [--cause C] --remedy R\n"
             "  zaiq refine add-template --name N [--domain D] [--keywords K] --snippet S\n"
             "  zaiq refine analyze <trace_path>\n"
             "  zaiq refine propose --traces <path> [--apply] [--gate-suite <suite.json>] [--rlm] [--provider P --model M --url U --key-env E]\n"
             "  zaiq refine export-sft --traces <path> --out <out.jsonl>");
        return argc < 1 ? 2 : 0;
    }

    const char *sub = argv[0];
    char hdir[4096] = {0};
    (void)ext_resolve_home(hdir, sizeof(hdir));
    char err[256] = {0};

    if (strcmp(sub, "status") == 0) {
        bool as_json = false, cli_ro = false;
        for (int i = 1; i < argc; i++) {
            if (strcmp(argv[i], "--json") == 0) as_json = true;
            else if (strcmp(argv[i], "--harness-ro") == 0 || strcmp(argv[i], "--ro") == 0) cli_ro = true;
        }
        RefineStatus st;
        if (!refine_load_status(hdir, cli_ro, &st)) {
            fprintf(stderr, "error: failed loading harness state\n");
            return 1;
        }
        if (as_json) {
            Buf jb; buf_init(&jb);
            buf_append_str(&jb, "{\"state_dir\":");
            buf_append_json_str(&jb, st.state_dir, strlen(st.state_dir));
            buf_append_str(&jb, ",\"active_snap\":");
            buf_append_json_str(&jb, st.active_snap, strlen(st.active_snap));
            buf_append_f(&jb, ",\"frozen\":%s,\"playbooks\":%zu,\"patterns\":%zu,\"templates\":%zu,\"snapshots\":%zu,\"total_bytes\":%zu}\n",
                         st.frozen ? "true" : "false", st.playbook_count, st.pattern_count,
                         st.template_count, st.snapshot_count, st.total_bytes);
            fputs(jb.data, stdout);
            buf_free(&jb);
        } else {
            printf("Harness State H: %s (%s)\n  playbooks=%zu/%u · patterns=%zu/%u · templates=%zu/%u · snapshots=%zu · active=%s · bytes=%zu\n",
                   st.state_dir, st.frozen ? "FROZEN read-only" : "mutable",
                   st.playbook_count, (unsigned)REFINE_MAX_PLAYBOOKS,
                   st.pattern_count, (unsigned)REFINE_MAX_PATTERNS,
                   st.template_count, (unsigned)REFINE_MAX_TEMPLATES,
                   st.snapshot_count, st.active_snap[0] ? st.active_snap : "none", st.total_bytes);
        }
        return 0;
    }

    if (strcmp(sub, "list") == 0) {
        const char *sec = "all";
        bool as_json = false;
        for (int i = 1; i < argc; i++) {
            if (strcmp(argv[i], "--json") == 0) as_json = true;
            else if (argv[i][0] != '-') sec = argv[i];
        }
        Buf out; buf_init(&out);
        if (!refine_list(hdir, sec, as_json, &out)) { buf_free(&out); return 1; }
        fputs(out.data ? out.data : "", stdout);
        if (as_json) putchar('\n');
        buf_free(&out);
        return 0;
    }

    if (strcmp(sub, "snapshot") == 0) {
        const char *note = "manual snapshot";
        bool cli_ro = false;
        for (int i = 1; i < argc; i++) {
            if (strcmp(argv[i], "--note") == 0 && i + 1 < argc) note = argv[++i];
            else if (strcmp(argv[i], "--harness-ro") == 0 || strcmp(argv[i], "--ro") == 0) cli_ro = true;
        }
        char sid[64] = {0};
        if (!refine_snapshot_create(hdir, cli_ro, note, sid, sizeof(sid), err, sizeof(err))) {
            fprintf(stderr, "error: %s\n", err[0] ? err : "snapshot failed");
            return 1;
        }
        printf("snapshot created: %s\n", sid);
        return 0;
    }

    if (strcmp(sub, "rollback") == 0) {
        const char *target = "latest";
        bool cli_ro = false;
        for (int i = 1; i < argc; i++) {
            if (strcmp(argv[i], "--harness-ro") == 0 || strcmp(argv[i], "--ro") == 0) cli_ro = true;
            else if (argv[i][0] != '-') target = argv[i];
        }
        char rest[64] = {0};
        if (!refine_snapshot_rollback(hdir, cli_ro, target, rest, sizeof(rest), err, sizeof(err))) {
            fprintf(stderr, "error: %s\n", err[0] ? err : "rollback failed");
            return 1;
        }
        printf("rolled back harness state to: %s\n", rest);
        return 0;
    }

    if (strcmp(sub, "add-playbook") == 0) {
        const char *slug = NULL, *kw = NULL, *orig = "manual", *body = NULL;
        bool cli_ro = false;
        for (int i = 1; i < argc; i++) {
            if (strcmp(argv[i], "--slug") == 0 && i + 1 < argc) slug = argv[++i];
            else if (strcmp(argv[i], "--keywords") == 0 && i + 1 < argc) kw = argv[++i];
            else if (strcmp(argv[i], "--origin") == 0 && i + 1 < argc) orig = argv[++i];
            else if (strcmp(argv[i], "--body") == 0 && i + 1 < argc) body = argv[++i];
            else if (strcmp(argv[i], "--harness-ro") == 0 || strcmp(argv[i], "--ro") == 0) cli_ro = true;
        }
        if (!refine_upsert_playbook(hdir, cli_ro, slug, kw, orig, body, err, sizeof(err))) {
            fprintf(stderr, "error: %s\n", err[0] ? err : "add-playbook failed");
            return 1;
        }
        printf("playbook saved: %s\n", slug);
        return 0;
    }

    if (strcmp(sub, "add-pattern") == 0) {
        const char *dom = "general", *pat = NULL, *cau = "", *rem = NULL;
        bool cli_ro = false;
        for (int i = 1; i < argc; i++) {
            if (strcmp(argv[i], "--domain") == 0 && i + 1 < argc) dom = argv[++i];
            else if (strcmp(argv[i], "--pattern") == 0 && i + 1 < argc) pat = argv[++i];
            else if (strcmp(argv[i], "--cause") == 0 && i + 1 < argc) cau = argv[++i];
            else if (strcmp(argv[i], "--remedy") == 0 && i + 1 < argc) rem = argv[++i];
            else if (strcmp(argv[i], "--harness-ro") == 0 || strcmp(argv[i], "--ro") == 0) cli_ro = true;
        }
        if (!refine_upsert_pattern(hdir, cli_ro, dom, pat, cau, rem, err, sizeof(err))) {
            fprintf(stderr, "error: %s\n", err[0] ? err : "add-pattern failed");
            return 1;
        }
        printf("pattern saved: [%s] %s\n", dom, pat);
        return 0;
    }

    if (strcmp(sub, "add-template") == 0) {
        const char *name = NULL, *dom = "rlm", *kw = NULL, *snip = NULL;
        bool cli_ro = false;
        for (int i = 1; i < argc; i++) {
            if (strcmp(argv[i], "--name") == 0 && i + 1 < argc) name = argv[++i];
            else if (strcmp(argv[i], "--domain") == 0 && i + 1 < argc) dom = argv[++i];
            else if (strcmp(argv[i], "--keywords") == 0 && i + 1 < argc) kw = argv[++i];
            else if (strcmp(argv[i], "--snippet") == 0 && i + 1 < argc) snip = argv[++i];
            else if (strcmp(argv[i], "--harness-ro") == 0 || strcmp(argv[i], "--ro") == 0) cli_ro = true;
        }
        if (!refine_upsert_template(hdir, cli_ro, name, dom, kw, snip, err, sizeof(err))) {
            fprintf(stderr, "error: %s\n", err[0] ? err : "add-template failed");
            return 1;
        }
        printf("template saved: %s\n", name);
        return 0;
    }

    if (strcmp(sub, "analyze") == 0) {
        if (argc < 2) { fprintf(stderr, "usage: zaiq refine analyze <trace_path>\n"); return 2; }
        Buf dig; buf_init(&dig);
        if (!refine_analyze_traces(argv[1], &dig, err, sizeof(err))) {
            fprintf(stderr, "error: %s\n", err[0] ? err : "trace analysis failed");
            buf_free(&dig);
            return 1;
        }
        fputs(dig.data ? dig.data : "", stdout);
        buf_free(&dig);
        return 0;
    }

    if (strcmp(sub, "export-sft") == 0) {
        const char *traces = NULL, *out_p = NULL;
        for (int i = 1; i < argc; i++) {
            if (strcmp(argv[i], "--traces") == 0 && i + 1 < argc) traces = argv[++i];
            else if (strcmp(argv[i], "--out") == 0 && i + 1 < argc) out_p = argv[++i];
        }
        size_t cnt = 0;
        if (!refine_export_sft(traces, out_p, &cnt, err, sizeof(err))) {
            fprintf(stderr, "error: %s\n", err[0] ? err : "export-sft failed");
            return 1;
        }
        printf("exported %zu verified passing trajectories -> %s\n", cnt, out_p);
        return 0;
    }

    if (strcmp(sub, "propose") == 0) {
        CliOpts opts;
        opts_init(&opts);
        const char *traces = NULL;
        const char *gate_suite = NULL;
        bool do_apply = false;
        for (int i = 1; i < argc; i++) {
            if (strcmp(argv[i], "--traces") == 0 && i + 1 < argc) { traces = argv[++i]; continue; }
            if (strcmp(argv[i], "--gate-suite") == 0 && i + 1 < argc) { gate_suite = argv[++i]; continue; }
            if (strcmp(argv[i], "--apply") == 0) { do_apply = true; continue; }
            if (parse_common_opt(argc, argv, &i, &opts)) continue;
            fprintf(stderr, "error: unknown refine propose option '%s'\n", argv[i]);
            return 2;
        }
        if (!traces || !traces[0]) {
            fprintf(stderr, "error: --traces <path> is required\n");
            return 2;
        }
        opts_finalize(&opts);
        bool frozen = refine_is_frozen(opts.harness_ro, opts.read_only);
        if (do_apply && frozen) {
            fprintf(stderr, "error: harness state is frozen read-only (ZAIQ_HARNESS_RO=1 / --harness-ro)\n");
            return 1;
        }

        Buf dig; buf_init(&dig);
        if (!refine_analyze_traces(traces, &dig, err, sizeof(err))) {
            fprintf(stderr, "error: %s\n", err[0] ? err : "trace analysis failed");
            buf_free(&dig);
            return 1;
        }
        RefineProposal prop;
        if (!refine_llm_propose(&opts, hdir, dig.data ? dig.data : "", &prop, err, sizeof(err))) {
            fprintf(stderr, "error: %s\n", err[0] ? err : "proposal generation failed");
            buf_free(&dig);
            return 1;
        }
        buf_free(&dig);

        const char *kname = prop.kind == REFINE_PROP_PLAYBOOK ? "playbook"
                          : (prop.kind == REFINE_PROP_PATTERN ? "pattern" : "template");
        printf("[REFINE PROPOSAL] kind=%s target=%s rationale=%s\n",
               kname,
               prop.kind == REFINE_PROP_PLAYBOOK ? prop.slug : (prop.kind == REFINE_PROP_PATTERN ? prop.pattern : prop.name),
               prop.rationale);
        if (!do_apply) return 0;

        char snap_before[64] = {0};
        if (!refine_snapshot_create(hdir, false, "pre-refine-gate", snap_before, sizeof(snap_before), err, sizeof(err))) {
            fprintf(stderr, "error: %s\n", err[0] ? err : "failed creating pre-refine snapshot");
            return 1;
        }
        if (!gate_suite || !gate_suite[0]) {
            if (!refine_apply_proposal(hdir, false, &prop, err, sizeof(err))) {
                fprintf(stderr, "error: %s\n", err[0] ? err : "failed applying proposal");
                return 1;
            }
            char snap_after[64] = {0};
            (void)refine_snapshot_create(hdir, false, "refine-applied", snap_after, sizeof(snap_after), NULL, 0);
            printf("[REFINE APPLIED] pre=%s post=%s\n", snap_before, snap_after);
            return 0;
        }

        /* Full Verifiable Gate: eval H_{t-1} -> apply -> eval H_candidate -> promote OR auto-rollback! */
        RefineEvalReport before_rep, after_rep;
        if (!eval_run_suite_internal(self_exe, gate_suite, &opts, true, "gate-before", &before_rep, err, sizeof(err))) {
            fprintf(stderr, "error: baseline gate eval failed: %s\n", err);
            return 1;
        }
        if (!refine_apply_proposal(hdir, false, &prop, err, sizeof(err))) {
            fprintf(stderr, "error: %s\n", err[0] ? err : "failed applying candidate proposal");
            refine_eval_report_free(&before_rep);
            return 1;
        }
        if (!eval_run_suite_internal(self_exe, gate_suite, &opts, true, "gate-after", &after_rep, err, sizeof(err))) {
            fprintf(stderr, "error: candidate gate eval failed: %s — rolling back to %s\n", err, snap_before);
            char rb_err[256] = {0};
            if (!refine_snapshot_rollback(hdir, false, snap_before, NULL, 0, rb_err, sizeof(rb_err))) {
                fprintf(stderr, "error: auto-rollback FAILED (%s)\n", rb_err);
            }
            refine_eval_report_free(&before_rep);
            return 1;
        }

        size_t regs = 0;
        char reason[256] = {0};
        bool promote = refine_gate_should_promote(&before_rep, &after_rep, &regs, reason, sizeof(reason));
        Buf cmp; buf_init(&cmp);
        refine_eval_format_compare(&before_rep, &after_rep, &cmp);
        fputs(cmp.data ? cmp.data : "", stdout);
        buf_free(&cmp);

        int rc = 0;
        if (promote) {
            char snap_after[64] = {0};
            (void)refine_snapshot_create(hdir, false, "gate-promoted", snap_after, sizeof(snap_after), NULL, 0);
            copy_single_line_utf8(after_rep.snap_id, sizeof(after_rep.snap_id), snap_after, strlen(snap_after));
            (void)refine_eval_append_ledger(hdir, false, &after_rep, NULL, 0);
            printf("[REFINE GATE: PROMOTED] snap=%s (%s)\n", snap_after, reason);
        } else {
            char restored[64] = {0};
            if (!refine_snapshot_rollback(hdir, false, snap_before, restored, sizeof(restored), err, sizeof(err))) {
                fprintf(stderr, "error: auto-rollback FAILED (%s)\n", err);
            } else {
                printf("[REFINE GATE: AUTO-ROLLED BACK] restored=%s (%s)\n", restored, reason);
            }
            rc = 1;
        }
        refine_eval_report_free(&before_rep);
        refine_eval_report_free(&after_rep);
        return rc;
    }

    fprintf(stderr, "error: unknown refine subcommand '%s' (try zaiq refine --help)\n", sub);
    return 2;
}

static int cmd_app(int argc, char **argv, const char *self_exe) {
    DesktopCfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.store_dir = ".zaiq";
    cfg.self_exe = self_exe;
    bool do_install = false, do_uninstall = false;
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            puts("usage: zaiq app [--port P] [--no-open] [--dir D] [--cwd DIR] [--ro] [--install-desktop] [--uninstall-desktop]");
            return 0;
        }
        if (strcmp(argv[i], "--install-desktop") == 0) {
            do_install = true;
        } else if (strcmp(argv[i], "--uninstall-desktop") == 0) {
            do_uninstall = true;
        } else if (strcmp(argv[i], "--port") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "error: --port requires a value\n"); return 2; }
            int p = atoi(argv[++i]);
            if (p < 0 || p > 65535) { fprintf(stderr, "error: invalid port\n"); return 2; }
            cfg.port = (uint16_t)p;
        } else if (strcmp(argv[i], "--dir") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "error: --dir requires a value\n"); return 2; }
            cfg.store_dir = argv[++i];
        } else if (strcmp(argv[i], "--cwd") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "error: --cwd requires a value\n"); return 2; }
            cfg.cwd = argv[++i];
        } else if (strcmp(argv[i], "--no-open") == 0) {
            cfg.no_open = true;
        } else if (strcmp(argv[i], "--ro") == 0 || strcmp(argv[i], "--read-only") == 0) {
            cfg.read_only = true;
        } else {
            fprintf(stderr, "error: unknown flag '%s' (try zaiq app --help)\n", argv[i]);
            return 2;
        }
    }

    if (do_install || do_uninstall) {
        char msg[512] = {0};
        bool ok = do_install
            ? desktop_install_os_entry(NULL, self_exe, msg, sizeof(msg))
            : desktop_uninstall_os_entry(NULL, msg, sizeof(msg));
        if (msg[0]) fprintf(ok ? stdout : stderr, "%s\n", msg);
        return ok ? 0 : 1;
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_sigint;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGTERM, &sa, NULL);

    char err[256] = {0};
    DesktopServer *srv = desktop_server_start(&cfg, err, sizeof(err));
    if (!srv) {
        fprintf(stderr, "error: %s\n", err[0] ? err : "failed starting ZaiQ Desktop server");
        return 1;
    }
    uint16_t port = desktop_server_port(srv);
    char lcode[65] = {0};
    (void)desktop_server_copy_launch_code(srv, lcode, sizeof(lcode));
    printf("ZaiQ Desktop v%s listening on http://127.0.0.1:%u/\n", ZAIQ_VERSION, (unsigned)port);
    printf("Open: http://127.0.0.1:%u/#code=%s\n", (unsigned)port, lcode);
    printf("Security: loopback-only · one-time 256-bit launch code -> Bearer auth · strict Host/Origin guards · Ctrl+C to stop\n");
    fflush(stdout);

    pid_t win_pid = -1;
    if (!cfg.no_open && lcode[0]) {
        (void)desktop_launch_window_tracked(port, lcode, self_exe, &win_pid);
    }
    wipe_bytes(lcode, sizeof(lcode));

    desktop_server_wait_window(srv, &g_cancel, win_pid);
    desktop_server_stop(srv);
    return 0;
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
    if (strcmp(cmd, "app") == 0 || strcmp(cmd, "desktop") == 0) return cmd_app(argc - 2, argv + 2, argv[0]);
    if (strcmp(cmd, "chat") == 0)     return cmd_chat(argc - 2, argv + 2);
    if (strcmp(cmd, "goal") == 0)     return cmd_goal(argc - 2, argv + 2);
    if (strcmp(cmd, "subagent") == 0 || strcmp(cmd, "agents") == 0) return cmd_subagent(argc - 2, argv + 2);
    if (strcmp(cmd, "auth") == 0)     return cmd_auth(argc - 2, argv + 2);
    if (strcmp(cmd, "search") == 0)   return cmd_search(argc - 2, argv + 2);
    if (strcmp(cmd, "scrape") == 0)   return cmd_scrape(argc - 2, argv + 2);
    if (strcmp(cmd, "research") == 0) return cmd_research(argc - 2, argv + 2);
    if (strcmp(cmd, "browser") == 0)  return cmd_browser(argc - 2, argv + 2);
    if (strcmp(cmd, "migrate") == 0)  return cmd_migrate(argc - 2, argv + 2);
    if (strcmp(cmd, "odd") == 0)      return cmd_odd(argc - 2, argv + 2);
    if (strcmp(cmd, "refine") == 0)   return cmd_refine(argc - 2, argv + 2, argv[0]);
    if (strcmp(cmd, "eval") == 0)     return cmd_eval(argc - 2, argv + 2, argv[0]);
    if (strcmp(cmd, "cron") == 0)     return cmd_cron(argc - 2, argv + 2);
    if (strcmp(cmd, "graph") == 0)    return cmd_graph(argc - 2, argv + 2);
    if (strcmp(cmd, "docs") == 0)     return cmd_docs(argc - 2, argv + 2);
    if (strcmp(cmd, "sources") == 0)  return cmd_sources(argc - 2, argv + 2);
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
