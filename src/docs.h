#ifndef HARN_DOCS_H
#define HARN_DOCS_H

#include "compact.h"
#include "core.h"
#include "store.h"
#include "web.h"

#include <signal.h>

#define DOCS_CACHE_TTL_SEC 86400u /* 24-hour TTL disk cache */

typedef struct {
    const char *store_dir;
    const char *home_dir;
    const char *context7_api_key;  /* optional; env CONTEXT7_API_KEY or ~/.zaiq/secrets.json */
    const char *context7_base_url; /* optional test override (honored ONLY when allow_private_net=true) */
    const char *context7_mcp_url;  /* optional MCP test override (honored ONLY when allow_private_net=true) */
    int         timeout_sec;       /* default 8s per upstream tier */
    bool        allow_private_net; /* false in production; true only in loopback unit tests */
    bool        read_only;         /* true = never write disk cache */
} DocsCfg;

typedef struct {
    char     library[128];
    char     query[256];
    char     resolved_id[256];
    char     provenance[64]; /* "context7", "cache (context7)", "fallback (llms.txt)", "fallback (github-docs)" */
    bool     from_cache;
    uint64_t dt_ms;
    Buf      markdown;
    char     err[256];
} DocsResult;

void docs_cfg_init(DocsCfg *cfg, const char *store_dir, const char *home_dir);
void docs_result_init(DocsResult *r);
void docs_result_free(DocsResult *r);

/* Tiered resilient docs lookup: 24h cache -> Context7 API/MCP -> zero-key /llms.txt & GitHub docs fallback. */
bool docs_lookup(const DocsCfg *cfg, const WebCfg *wcfg,
                 const char *library, const char *query, const char *version,
                 bool no_cache, volatile sig_atomic_t *cancel_flag,
                 DocsResult *res_out);

/* Agent tool & CLI/REPL entry point (untrusted-data framed, sanitized, auto-blob externalized). */
bool docs_tool_lookup(const DocsCfg *cfg, const WebCfg *wcfg,
                      const char *library, const char *query, const char *version,
                      bool no_cache, bool as_json,
                      Store *store, const CompactCfg *ccfg,
                      volatile sig_atomic_t *cancel_flag,
                      Buf *out, uint64_t *blob_id_out, bool *is_err_out);

#endif
