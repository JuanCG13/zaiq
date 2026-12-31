#ifndef HARN_HTTP_H
#define HARN_HTTP_H

#include "core.h"

#include <signal.h>

typedef struct {
    const char *name;
    const char *value;
} HttpHeader;

typedef struct {
    int  status;
    int  retry_after_sec;
    Buf  body;
    char err[256];
} HttpResp;

void http_resp_init(HttpResp *r);
void http_resp_free(HttpResp *r);

/* Fast direct POSIX TCP for http://, curl subprocess (config via pipe fd) for https://. */
bool http_post_json(const char *url, const char *api_key,
                    const char *body, size_t body_len,
                    int timeout_sec, HttpResp *resp);

/* Single-attempt POST with custom headers and optional Mcp-Session-Id header extraction. */
bool http_post_json_ex(const char *url, const char *api_key,
                       const HttpHeader *headers, size_t n_headers,
                       const char *body, size_t body_len,
                       int timeout_sec, volatile sig_atomic_t *cancel_flag,
                       HttpResp *resp,
                       char *mcp_session_out, size_t mcp_session_cap);

/* SSRF-hardened POST for external services: DNS IP pinning, curl -q, no-location, proto =https, noproxy. */
bool http_post_json_safe(const char *url, const char *api_key,
                         const HttpHeader *headers, size_t n_headers,
                         const char *body, size_t body_len,
                         int timeout_sec, bool allow_private_net,
                         volatile sig_atomic_t *cancel_flag,
                         HttpResp *resp,
                         char *mcp_session_out, size_t mcp_session_cap);

/* Same transport with Retry-After / exponential-backoff retries on 429, 5xx, and transient errors. */
bool http_post_json_retry(const char *url, const char *api_key,
                          const char *body, size_t body_len,
                          int timeout_sec, int max_retries,
                          volatile sig_atomic_t *cancel_flag,
                          HttpResp *resp);

/* ---- Hardened Web GET transport (SSRF protection, DNS IP pinning, manual redirects) ---- */

typedef struct {
    const HttpHeader *headers;
    size_t            n_headers;
    const char       *user_agent;
    size_t            max_bytes;         /* default 2 MiB (capped <= 4 MiB) */
    int               timeout_sec;       /* default 15s (capped <= 60s) */
    int               max_redirects;     /* default 5 (capped <= 8) */
    bool              allow_private_net; /* false = block loopback/RFC1918/link-local/IMDS/CGNAT */
    bool              reject_binary;     /* true = abort immediately on binary Content-Types */
} HttpGetOpts;

typedef struct {
    int  status;
    int  retry_after_sec;
    char final_url[2048];
    char content_type[128];
    Buf  body;
    bool truncated;
    bool blocked_ssrf;
    char err[256];
} HttpGetResp;

void http_get_opts_init(HttpGetOpts *opts);
void http_get_resp_init(HttpGetResp *r);
void http_get_resp_free(HttpGetResp *r);

bool http_get_ex(const char *url, const HttpGetOpts *opts,
                 volatile sig_atomic_t *cancel_flag, HttpGetResp *resp);

/* Percent-encode a query component (RFC 3986 unreserved chars preserved). */
bool http_url_encode(const char *src, size_t len, Buf *out);

/* Resolve a relative or protocol-relative href/Location against base_url (http/https only). */
bool http_resolve_relative_url(const char *base_url, const char *rel,
                               char *out, size_t out_cap);

/* Exposed for unit tests: returns true if IP literal resolves to private/loopback/link-local/reserved range. */
bool http_is_private_ip_literal(const char *ip);

/* Fast zero-DNS check: returns true if URL parses as a blocked local/private host or IP literal. */
bool http_url_is_blocked_local(const char *url);

/* Pure syntax check: http/https scheme, valid non-empty host, valid port, no userinfo/CRLF/whitespace. */
bool http_is_valid_web_url(const char *url);

/* Full SSRF validation (http/https scheme, no userinfo, local hostnames, and DNS resolution). */
bool http_validate_public_url(const char *url, bool allow_private_net,
                              bool *blocked_ssrf_out, char *err_out, size_t err_cap);

#endif
