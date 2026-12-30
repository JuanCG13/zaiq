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

/* Same transport with Retry-After / exponential-backoff retries on 429, 5xx, and transient errors. */
bool http_post_json_retry(const char *url, const char *api_key,
                          const char *body, size_t body_len,
                          int timeout_sec, int max_retries,
                          volatile sig_atomic_t *cancel_flag,
                          HttpResp *resp);

#endif
