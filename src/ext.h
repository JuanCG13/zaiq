#ifndef HARN_EXT_H
#define HARN_EXT_H

#include "compact.h"
#include "core.h"

#define EXT_SKILL_HEADER_BYTES 2048u
#define EXT_SKILL_MAX_READ     (64u * 1024u)
#define EXT_SKILL_INLINE_CAP   (16u * 1024u)
#define EXT_SKILLS_BUDGET_TOK  1000u
#define EXT_RULES_BUDGET_TOK   1500u
#define EXT_AGY_BRIDGE_TOK     400u

typedef enum {
    EXT_SCOPE_PROJECT = 0,
    EXT_SCOPE_GLOBAL
} ExtScope;

typedef struct {
    char     name[96];
    char     description[256];
    char     dir_path[4096];
    char     manifest_path[4096];
    char     mcp_config_path[4096];
    char     ecosystem[24]; /* "zaiq", "claude", "agy", "agents" */
    ExtScope scope;
    bool     enabled;
    bool     default_disabled;
    bool     has_skills;
    bool     has_rules;
    bool     has_mcp;
} ExtPlugin;

typedef struct {
    char     name[96];
    char     description[256];
    char     skill_md_path[4096];
    char     skill_dir[4096];
    char     source[128];   /* e.g. "project/.claude", "global/.agents", "plugin:foo" */
    ExtScope scope;
    bool     agy_native;    /* true when already auto-discovered by agy (.agents, ~/.gemini/config) */
} ExtSkill;

typedef struct {
    char     path[4096];
    char     label[160];
    ExtScope scope;
    bool     agy_native;
} ExtRule;

typedef struct {
    char     path[4096];
    char     origin[128];
    ExtScope scope;
    bool     agy_native;
} ExtMcpSource;

typedef struct {
    char          cwd[4096];
    char          repo_root[4096];
    char          home_dir[4096];
    ExtPlugin    *plugins;
    size_t        plugin_len;
    size_t        plugin_cap;
    ExtSkill     *skills;
    size_t        skill_len;
    size_t        skill_cap;
    ExtRule      *rules;
    size_t        rule_len;
    size_t        rule_cap;
    ExtMcpSource *mcp_sources;
    size_t        mcp_source_len;
    size_t        mcp_source_cap;
} ExtRegistry;

void ext_init(ExtRegistry *reg);
void ext_free(ExtRegistry *reg);

/* Scan project (walk-up to .git) + global roots ($ZAIQ_HOME or $HOME). Fast (<few ms). */
bool ext_discover(ExtRegistry *reg, const char *cwd);

/* Pure YAML frontmatter parser exposed for unit tests. */
bool ext_parse_frontmatter(const char *src, size_t len,
                           char *name_out, size_t name_cap,
                           char *desc_out, size_t desc_cap);

/* Lookups (case-insensitive on name). */
const ExtSkill  *ext_find_skill(const ExtRegistry *reg, const char *name);
const ExtPlugin *ext_find_plugin(const ExtRegistry *reg, const char *name);

/* Persist enable/disable override in $HOME/.zaiq/config.json (never mutates plugin dir). */
bool ext_plugin_set_enabled(const ExtRegistry *reg, const char *plugin_name, bool enabled,
                            char *err_out, size_t err_cap);

/* Persisted user defaults (last selected provider, per-provider model/URL, effort) in ~/.zaiq/config.json. */
typedef struct {
    char provider[32];
    char agy_model[256];
    char codex_model[256];
    char openai_model[256];
    char openrouter_model[256];
    char custom_url[512];
    char custom_model[256];
    char custom_key_env[128];
    char searxng_url[512];
    char browser_prefer[32];
    char effort[16];
} ExtUserPrefs;

bool ext_prefs_load(const char *home_dir, ExtUserPrefs *out);
bool ext_prefs_save(const char *home_dir, const ExtUserPrefs *prefs,
                    char *err_out, size_t err_cap);

/* Secure 0600-permissioned API key storage in $HOME/.zaiq/secrets.json (never repo-local). */
bool ext_secret_get(const char *home_dir, const char *provider_key, char *out, size_t out_cap);
bool ext_secret_set(const char *home_dir, const char *provider_key, const char *api_key,
                    char *err_out, size_t err_cap);
bool ext_secret_clear(const char *home_dir, const char *provider_key,
                      char *err_out, size_t err_cap);
void ext_secret_mask(const char *secret, char *out, size_t out_cap);

/* Normalize an OpenAI-compatible base URL (appends /v1/chat/completions or /chat/completions if needed). */
bool ext_normalize_chat_url(const char *raw, char *out, size_t out_cap);

/* Clone a plugin git repo into $HOME/.zaiq/plugins/<name> safely (no shell). */
bool ext_plugin_install_git(const ExtRegistry *reg, const char *git_url,
                            char *installed_name_out, size_t name_cap,
                            char *err_out, size_t err_cap);

/* Append bounded [PROJECT RULES] + progressive-disclosure [AVAILABLE SKILLS] into system prompt. */
void ext_append_system_block(const ExtRegistry *reg, const TokenCalib *calib,
                             bool is_agy_provider, Buf *out);

/* Read full SKILL.md body (inline up to EXT_SKILL_INLINE_CAP, externalized to B# if larger). */
bool ext_read_skill_body(const ExtSkill *sk, Store *store, const CompactCfg *cfg,
                         Buf *out, uint64_t *blob_id_out, char *err_out, size_t err_cap);

/* Native agent tools: skill_find and skill_read. */
void ext_tool_find(const ExtRegistry *reg, const char *query, int limit, Buf *out);
bool ext_tool_read(const ExtRegistry *reg, const char *name,
                   Store *store, const CompactCfg *cfg,
                   Buf *out, uint64_t *blob_id_out, bool *is_err_out);

/* Resolve active home directory ($ZAIQ_HOME override -> $HOME). */
bool ext_resolve_home(char *dst, size_t dst_cap);

#endif
