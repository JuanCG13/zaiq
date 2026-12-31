#ifndef HARN_BROWSER_H
#define HARN_BROWSER_H

#include "compact.h"
#include "core.h"
#include "store.h"

#include <signal.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#define BROWSER_MAX_ELEMS       80
#define BROWSER_HOST_CACHE_SIZE 32

typedef enum {
    BROWSER_BACKEND_NONE = 0,
    BROWSER_BACKEND_LIGHTPANDA,
    BROWSER_BACKEND_CHROME
} BrowserBackend;

typedef struct {
    BrowserBackend backend;
    char           binary_path[1024];
    char           backend_name[32]; /* "lightpanda" | "chrome" | "chromium" | "brave" | "edge" | "none" */
} BrowserInfo;

typedef struct {
    BrowserInfo info;
    pid_t       pid;
    int         ws_fd;
    int         port;
    char        profile_dir[512];
    char        target_id[128];
    char        session_id[128];
    uint32_t    next_id;
    bool        fetch_intercept;
    bool        allow_private_net;
    bool        active;
    char        current_url[2048];
    char        current_title[256];
    char        pub_hosts[BROWSER_HOST_CACHE_SIZE][256];
    uint64_t    pub_host_ts[BROWSER_HOST_CACHE_SIZE];
    size_t      pub_host_count;
} BrowserSession;

typedef struct {
    char ref[16];     /* "@e1", "@e2", ... */
    char role[32];    /* "link", "button", "textbox", "select", ... */
    char name[160];   /* accessible name/label */
    char value[160];  /* current input value if any */
    char href[512];   /* resolved http(s) URL for links */
} BrowserElem;

typedef struct {
    char        url[2048];
    char        title[256];
    char        description[384];
    char        backend_name[32];
    Buf         markdown;
    BrowserElem elems[BROWSER_MAX_ELEMS];
    size_t      elem_count;
    bool        blocked;
    char        block_reason[160];
    uint64_t    dt_ms;
    char        err[256];
} BrowserSnapshot;

void browser_session_init(BrowserSession *s);
void browser_session_close(BrowserSession *s);

void browser_snapshot_init(BrowserSnapshot *snap);
void browser_snapshot_free(BrowserSnapshot *snap);

/* Auto-detect available micro-browser backend ("auto" prefers Lightpanda, then system Chrome/Chromium/Brave/Edge). */
bool browser_detect(BrowserInfo *out, const char *prefer);

/* Lazily start the CDP micro-browser daemon and attach a page session. */
bool browser_ensure_started(BrowserSession *s, const char *prefer, bool allow_private_net,
                            volatile sig_atomic_t *cancel_flag, char *err_out, size_t err_cap);

/* Navigate to URL (SSRF-checked), wait for JS settle, and capture compact AXTree + Markdown snapshot. */
bool browser_open(BrowserSession *s, const char *url, int wait_ms,
                  volatile sig_atomic_t *cancel_flag, BrowserSnapshot *snap_out);

/* Capture compact semantic snapshot of the currently loaded page without reloading. */
bool browser_snapshot(BrowserSession *s, volatile sig_atomic_t *cancel_flag, BrowserSnapshot *snap_out);

/* Execute an interactive browser action: click | type | press | scroll | back | goto | snapshot | close. */
bool browser_act(BrowserSession *s, const char *action, const char *ref,
                 const char *text, const char *url, int wait_ms,
                 volatile sig_atomic_t *cancel_flag, BrowserSnapshot *snap_out);

/* One-shot JS-rendered fetch used by web_scrape Tier-0 -> Tier-1 SPA auto-escalation. */
bool browser_fetch_rendered(const char *url, const char *prefer, bool allow_private_net,
                            int wait_ms, volatile sig_atomic_t *cancel_flag,
                            BrowserSnapshot *snap_out);

/* Plug-and-play installer for official Lightpanda static binary (Linux/macOS, verified ELF/Mach-O). */
bool browser_install_lightpanda(const char *dest_dir, volatile sig_atomic_t *cancel_flag,
                                char *installed_path_out, size_t out_cap,
                                char *err_out, size_t err_cap);

/* Agent tool wrappers: format compact [UNTRUSTED WEB] output, update [S#] ledger, externalize to B#. */
bool browser_tool_open(BrowserSession *s, const char *store_dir, const char *url,
                       int wait_ms, bool allow_private_net,
                       Store *store, const CompactCfg *ccfg,
                       volatile sig_atomic_t *cancel_flag,
                       Buf *out, uint64_t *blob_id_out, bool *is_err_out);

bool browser_tool_act(BrowserSession *s, const char *store_dir,
                      const char *action, const char *ref, const char *text,
                      const char *url, int wait_ms, bool allow_private_net,
                      Store *store, const CompactCfg *ccfg,
                      volatile sig_atomic_t *cancel_flag,
                      Buf *out, uint64_t *blob_id_out, bool *is_err_out);

/* Exposed for unit/loopback tests. */
void browser_ws_accept_key(const char *client_key, char out[32]);
bool browser_connect_ws_for_test(BrowserSession *s, int port, const char *ws_path,
                                 bool allow_private_net, char *err_out, size_t err_cap);

#endif
