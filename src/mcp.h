#ifndef HARN_MCP_H
#define HARN_MCP_H

#include "compact.h"
#include "core.h"
#include "ext.h"

#include <signal.h>

#define MCP_MAX_SERVERS       64u
#define MCP_MAX_ARGS          64u
#define MCP_MAX_KVS           64u
#define MCP_MAX_TOOLS         256u
#define MCP_MAX_RESP_BYTES    (1024u * 1024u)
#define MCP_DEFAULT_TIMEOUT   30
#define MCP_CACHE_TTL_SEC     86400u
#define MCP_LIST_OUTPUT_CAP   (12u * 1024u)

typedef enum {
    MCP_TRANS_STDIO = 0,
    MCP_TRANS_HTTP
} McpTransport;

typedef struct {
    char key[128];
    char val[512];
} McpKv;

typedef struct {
    char  name[128];
    char  description[256];
    char *input_schema_json;
    bool  read_only_hint;
} McpToolInfo;

typedef struct {
    char         name[96];
    McpTransport transport;
    char         origin[128];
    char         source_path[4096];
    ExtScope     scope;
    bool         agy_native;
    bool         disabled;
    bool         trusted;
    char         config_hash[65]; /* SHA-256 lowercase hex over tagged config fields */

    /* Stdio config */
    char         command[512];
    char       **args;
    size_t       argc;
    McpKv       *env;
    size_t       env_len;

    /* Streamable HTTP config */
    char         url[1024];
    McpKv       *headers;
    size_t       header_len;
    char         session_id[256];

    /* Lazy stdio runtime state */
    pid_t        pid;
    int          in_fd;
    int          out_fd;
    int          err_fd;
    bool         initialized;
    uint64_t     next_rpc_id;
    Buf          read_buf;
    char         err_tail[512];

    /* Cached/discovered tools */
    McpToolInfo *tools;
    size_t       tool_len;
    bool         tools_loaded;
    bool         tools_verified_live; /* true only after live tools/list in-process (never disk cache) */
    uint64_t     cache_ts;
} McpServer;

typedef struct {
    char       home_dir[4096];
    char       repo_root[4096];
    char       store_dir[4096];
    McpServer *servers;
    size_t     len;
    size_t     cap;
    int        call_timeout_sec;
} McpPool;

void mcp_init(McpPool *pool);
void mcp_close_all(McpPool *pool); /* Kills all active stdio MCP subprocesses cleanly. */
void mcp_free(McpPool *pool);

/* Load mcpServers from ExtRegistry sources, apply trust gate & disk cache. Spawns 0 processes. */
bool mcp_load_from_ext(McpPool *pool, const ExtRegistry *reg, const char *store_dir);

/* Lookup server by exact name (case-sensitive, fallback case-insensitive). */
McpServer *mcp_find_server(McpPool *pool, const char *name);

/* Persist trust for one project server (or all project servers when server_name == NULL). */
bool mcp_trust_project(McpPool *pool, const char *server_name, char *err_out, size_t err_cap);

/* Lazily connect (if needed) and refresh tools/list for one server, updating mcp_cache.json. */
bool mcp_refresh_server(McpPool *pool, McpServer *sv, volatile sig_atomic_t *cancel_flag,
                        char *err_out, size_t err_cap);

/* Restart one server (or all active stdio servers when server_name == NULL). */
void mcp_restart(McpPool *pool, const char *server_name);

/* Append concise [MCP SERVERS] pointer list to system prompt (skipped for agy_native under agy). */
void mcp_append_system_block(const McpPool *pool, bool is_agy_provider, Buf *out);

/* Native agent meta-tools: mcp_list and mcp_call. */
bool mcp_tool_list(McpPool *pool, const char *server_filter, const char *query,
                   bool is_agy_provider, volatile sig_atomic_t *cancel_flag,
                   Buf *out, bool *is_err_out);

bool mcp_tool_call(McpPool *pool, const char *server_name, const char *tool_name,
                   const char *arguments_json, bool read_only, bool is_agy_provider,
                   Store *store, const CompactCfg *cfg,
                   volatile sig_atomic_t *cancel_flag,
                   Buf *out, uint64_t *blob_id_out, bool *is_err_out);

/* Parse outer OpenAI tool-call JSON {"server","tool","arguments":{...}} and dispatch mcp_tool_call. */
bool mcp_tool_call_json(McpPool *pool, const char *args_json, size_t args_len,
                        bool read_only, bool is_agy_provider,
                        Store *store, const CompactCfg *cfg,
                        volatile sig_atomic_t *cancel_flag,
                        Buf *out, uint64_t *blob_id_out, bool *is_err_out);

/* Count servers visible for the active provider. */
size_t mcp_active_server_count(const McpPool *pool, bool is_agy_provider);

/* Pure helper exposed for tests: expand ${ENV_VAR} templates without leaking to disk. */
void mcp_expand_env_template(const char *src, Buf *out);

#endif
