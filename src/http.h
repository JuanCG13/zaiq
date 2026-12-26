#ifndef HARN_HTTP_H
#define HARN_HTTP_H

#include "core.h"

typedef struct {
    int  status;
    Buf  body;
    char err[256];
} HttpResp;

void http_resp_init(HttpResp *r);
void http_resp_free(HttpResp *r);

/* Fast direct POSIX TCP for http://, curl subprocess (config via pipe fd) for https://. */
bool http_post_json(const char *url, const char *api_key,
                    const char *body, size_t body_len,
                    int timeout_sec, HttpResp *resp);

#endif
