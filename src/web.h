#ifndef HARN_WEB_H
#define HARN_WEB_H

#include "compact.h"
#include "core.h"
#include "store.h"

#include <signal.h>

#define WEB_MAX_SEARCH_HITS      20u
#define WEB_MAX_LINKS            40u
#define WEB_MAX_RESEARCH_SOURCES 6u
#define WEB_MAX_CONCURRENCY      4u
#define WEB_DEFAULT_SEARCH_TTL   900u   /* 15 minutes */
#define WEB_DEFAULT_SCRAPE_TTL   3600u  /* 60 minutes */

typedef struct {
    const char *store_dir;         /* e.g. ".zaiq" (for web_cache/ and web_sources.jsonl) */
    const char *searxng_url;       /* optional override; else SEARXNG_URL / ZAIQ_SEARXNG_URL */
    const char *brave_key;         /* optional saved key; BRAVE_API_KEY env takes precedence */
    const char *tavily_key;        /* optional saved key; TAVILY_API_KEY env takes precedence */
    const char *browser_prefer;    /* optional: "auto"|"lightpanda"|"chrome"|"none" */
    int         timeout_sec;       /* default 15s (capped <= 45s) */
    uint32_t    search_ttl_sec;    /* default 900s */
    uint32_t    scrape_ttl_sec;    /* default 3600s */
    bool        allow_browser;     /* default true: auto-escalate JS-only SPA shells to Tier-1 CDP */
    bool        force_render;      /* default false: render directly in Tier-1 CDP micro-browser */
    bool        allow_private_net; /* false in production; true only in local loopback unit tests */
} WebCfg;

typedef struct {
    char   title[256];
    char   url[1024];
    char   canonical_url[1024];
    char   snippet[512];
    char   domain[128];
    char   engine[32];
    int    rank_score;
} WebSearchHit;

typedef struct {
    char         query[512];
    char         engine_used[32];
    bool         from_cache;
    uint64_t     dt_ms;
    size_t       hit_count;
    WebSearchHit hits[WEB_MAX_SEARCH_HITS];
    char         err[256];
} WebSearchResult;

typedef struct {
    char text[160];
    char url[1024];
} WebLink;

typedef struct {
    char     url[1024];
    char     final_url[1024];
    char     canonical_url[1024];
    char     title[256];
    char     description[384];
    char     content_type[128];
    char     provenance[64];     /* "live", "cache", "snapshot (YYYY-MM-DD)", "live (jina)" */
    char     archive_url[1024];
    int      status;
    bool     from_cache;
    bool     blocked;
    bool     blocked_ssrf;
    char     block_reason[160];
    bool     truncated;
    uint64_t dt_ms;
    size_t   raw_bytes;
    uint64_t content_hash;
    uint32_t source_id;          /* 1-based [S#] in web_sources.jsonl */
    uint64_t blob_id;            /* B# if externalized to Store */
    Buf      markdown;
    WebLink  links[WEB_MAX_LINKS];
    size_t   link_count;
    char     err[256];
} WebScrapeResult;

typedef struct {
    uint32_t id;
    char     url[1024];
    char     canonical_url[1024];
    char     title[256];
    char     provenance[64];
    char     archive_url[1024];
    int      status;
    uint64_t fetched_at;
    uint64_t content_hash;
    uint64_t blob_id;
    size_t   bytes;
} WebSourceEntry;

void web_cfg_init(WebCfg *cfg, const char *store_dir);
void web_scrape_result_init(WebScrapeResult *r);
void web_scrape_result_free(WebScrapeResult *r);

/* Pure helpers exposed for deterministic unit testing. */
void web_sanitize_text(const char *src, size_t len, Buf *out);
void web_sanitize_line(const char *src, size_t len, char *dst, size_t dst_cap);
bool web_canonicalize_url(const char *url, char *out, size_t out_cap);
void web_html_decode_entities(const char *src, size_t len, Buf *out);
bool web_html_to_markdown(const char *html, size_t html_len,
                          const char *base_url, const char *selector,
                          char *title_out, size_t title_cap,
                          char *desc_out, size_t desc_cap,
                          char *canonical_out, size_t canonical_cap,
                          WebLink *links_out, size_t max_links, size_t *link_cnt_out,
                          Buf *md_out);
bool web_detect_soft_block(int status, const char *title,
                           const char *raw_html, size_t raw_len,
                           const char *extracted_md, size_t md_len,
                           char *reason_out, size_t reason_cap);

/* Multi-backend search: engine = "auto"|"native"|"searxng"|"brave"|"tavily"|"ddg"|"github"|"wiki"|"hn"|"so"|"news"|"arxiv". */
bool web_search(const WebCfg *cfg, const char *query, const char *engine,
                size_t limit, bool no_cache,
                volatile sig_atomic_t *cancel_flag, WebSearchResult *res_out);

/* Hardened fetch + HTML-to-Markdown / JSON / RSS extraction + optional Wayback/Jina recovery. */
bool web_scrape(const WebCfg *cfg, const char *url, const char *selector,
                bool include_links, bool allow_archive, bool no_cache,
                volatile sig_atomic_t *cancel_flag, WebScrapeResult *res_out);

/* Grounded citation ledger (<store>/web_sources.jsonl). */
uint32_t web_ledger_upsert(const char *store_dir, const WebScrapeResult *sr);
bool     web_ledger_render(const char *store_dir, bool markdown_sources, Buf *out);
bool     web_ledger_reset(const char *store_dir);

/* Native agent tools & formatted CLI/REPL entry points (untrusted-data framed + B# externalized). */
bool web_tool_search(const WebCfg *cfg, const char *query, const char *engine,
                     size_t limit, bool no_cache, bool as_json,
                     Store *store, const CompactCfg *ccfg,
                     volatile sig_atomic_t *cancel_flag,
                     Buf *out, uint64_t *blob_id_out, bool *is_err_out);

bool web_tool_scrape(const WebCfg *cfg, const char *url, const char *selector,
                     bool include_links, bool allow_archive, bool no_cache, bool as_json,
                     Store *store, const CompactCfg *ccfg,
                     volatile sig_atomic_t *cancel_flag,
                     Buf *out, uint64_t *blob_id_out, bool *is_err_out);

bool web_tool_research(const WebCfg *cfg, const char *query, const char *engine,
                       size_t max_sources, bool allow_archive, bool no_cache,
                       Store *store, const CompactCfg *ccfg,
                       volatile sig_atomic_t *cancel_flag,
                       Buf *out, uint64_t *blob_id_out, bool *is_err_out);

#endif
