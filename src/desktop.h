#ifndef HARN_DESKTOP_H
#define HARN_DESKTOP_H

#include "core.h"

#include <pthread.h>
#include <signal.h>

#define DESKTOP_MAX_CONNS 32
#define DESKTOP_MAX_SSE   12

typedef struct {
    const char *cwd;          /* active workspace root (default getcwd) */
    const char *store_dir;    /* project store dir (default ".zaiq") */
    const char *home_dir;     /* NULL = resolve_home_dir() */
    const char *self_exe;     /* argv[0] or resolved binary path for spawning chat/subagent workers */
    uint16_t    port;         /* 0 = ephemeral OS port on 127.0.0.1 */
    bool        no_open;      /* true = do not launch browser window */
    bool        read_only;    /* true = block all mutations & disk writes (403) */
} DesktopCfg;

typedef struct DesktopServer DesktopServer;

/* Start the loopback-only (127.0.0.1:<port>) HTTP/1.1 + SSE server with fresh 256-bit CSPRNG token & one-time launch code. */
DesktopServer *desktop_server_start(const DesktopCfg *cfg, char *err_out, size_t err_cap);

/* Accessors for bound loopback port, permanent 256-bit Bearer token, and thread-safe copy of single-use 120s launch code. */
uint16_t    desktop_server_port(const DesktopServer *srv);
const char *desktop_server_token(const DesktopServer *srv);
bool        desktop_server_copy_launch_code(DesktopServer *srv, char *out, size_t cap);

/* Launch native frameless OS window using ONLY the single-use launch code (/#code=...) — never the permanent Bearer token! */
bool desktop_launch_window(uint16_t port, const char *launch_code);
bool desktop_launch_window_ex(uint16_t port, const char *launch_code, const char *self_exe);
bool desktop_launch_window_tracked(uint16_t port, const char *launch_code, const char *self_exe,
                                   pid_t *out_win_pid);

/* Install / uninstall OS desktop launcher + embedded Memory Ribbon Fold SVG icon (zero sudo, user XDG paths on Linux). */
bool desktop_install_os_entry(const char *home_dir, const char *self_exe,
                              char *msg_out, size_t msg_cap);
bool desktop_uninstall_os_entry(const char *home_dir, char *msg_out, size_t msg_cap);

/* Block until cancel_flag triggers, tracked native window exits, or server is stopped (used by `zaiq app`). */
void desktop_server_wait(DesktopServer *srv, volatile sig_atomic_t *cancel_flag);
void desktop_server_wait_window(DesktopServer *srv, volatile sig_atomic_t *cancel_flag, pid_t win_pid);

/* Cleanly stop server, reap active child process groups, join all threads, wipe auth secrets, free memory. */
void desktop_server_stop(DesktopServer *srv);

#endif
