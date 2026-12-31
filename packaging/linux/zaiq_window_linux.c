/*
 * zaiq-window (Linux) — Ultra-thin (~19 KB) native GTK3 + WebKitGTK shell for ZaiQ Desktop.
 *
 * Uses runtime dlopen() so zero -dev headers are required at build time and the core
 * `zaiq` CLI binary remains 100% static musl. Exits with code 42 if GTK3/WebKitGTK
 * or a GUI display is unavailable so `zaiq app` transparently falls back to Chromium --app.
 */
#define _POSIX_C_SOURCE 200809L

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#define EXIT_NO_GUI 42

typedef int           gboolean;
typedef unsigned int  guint;
typedef unsigned long gulong;
typedef void          GtkWidget;
typedef void          GtkWindow;
typedef void          GtkContainer;
typedef void          GtkSettings;
typedef void          WebKitWebView;
typedef void          WebKitNavigationPolicyDecision;
typedef void          WebKitNavigationAction;
typedef void          WebKitURIRequest;
typedef void          WebKitPolicyDecision;
typedef void        (*GCallback)(void);
typedef gboolean    (*GSourceFunc)(void *);

typedef struct {
    double red;
    double green;
    double blue;
    double alpha;
} GdkRGBA;

/* GTK3 / GLib / GObject / WebKitGTK function pointers resolved dynamically via dlopen(). */
static void          (*p_g_set_prgname)(const char *);
static void          (*p_g_set_application_name)(const char *);
static gulong        (*p_g_signal_connect_data)(void *, const char *, GCallback, void *, void *, int);
static void          (*p_g_object_set)(void *, const char *, ...);
static guint         (*p_g_timeout_add)(guint, GSourceFunc, void *);
static gboolean      (*p_gtk_init_check)(int *, char ***);
static GtkSettings  *(*p_gtk_settings_get_default)(void);
static GtkWidget    *(*p_gtk_window_new)(int);
static void          (*p_gtk_window_set_title)(GtkWindow *, const char *);
static void          (*p_gtk_window_set_default_size)(GtkWindow *, int, int);
static void          (*p_gtk_window_set_icon_name)(GtkWindow *, const char *);
static gboolean      (*p_gtk_window_set_icon_from_file)(GtkWindow *, const char *, void **);
static void          (*p_gtk_container_add)(GtkContainer *, GtkWidget *);
static void          (*p_gtk_widget_show_all)(GtkWidget *);
static void          (*p_gtk_main)(void);
static void          (*p_gtk_main_quit)(void);

static GtkWidget    *(*p_webkit_web_view_new)(void);
static void          (*p_webkit_web_view_load_uri)(WebKitWebView *, const char *);
static void          (*p_webkit_web_view_set_background_color)(WebKitWebView *, const GdkRGBA *);
static WebKitNavigationAction *(*p_webkit_navigation_policy_decision_get_navigation_action)(WebKitNavigationPolicyDecision *);
static WebKitURIRequest *(*p_webkit_navigation_action_get_request)(WebKitNavigationAction *);
static const char   *(*p_webkit_uri_request_get_uri)(WebKitURIRequest *);
static void          (*p_webkit_policy_decision_ignore)(WebKitPolicyDecision *);

static pid_t g_daemon_pid = -1;
static uint16_t g_launch_port = 0;
static volatile sig_atomic_t g_quit_req = 0;

static bool load_sym(void *lib, const char *name, void *dst) {
    void *sym = dlsym(lib, name);
    if (!sym) return false;
    memcpy(dst, &sym, sizeof(sym));
    return true;
}

static bool has_ctl_chars(const char *s) {
    if (!s) return true;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        if (*p < 0x20u || *p == 0x7fu) return true;
    }
    return false;
}

/* Strict RFC 3986 loopback HTTP parser: rejects userinfo (http://127.0.0.1:80@evil.com/) & control chars. */
static bool parse_loopback_http(const char *uri, uint16_t *port_out) {
    if (!uri || has_ctl_chars(uri)) return false;
    if (strncmp(uri, "http://127.0.0.1:", 17u) != 0) return false;
    const char *p = uri + 17u;
    if (*p < '1' || *p > '9') return false;
    unsigned long port = 0;
    size_t digits = 0;
    while (*p >= '0' && *p <= '9') {
        if (++digits > 5u) return false;
        port = port * 10u + (unsigned long)(*p - '0');
        p++;
    }
    if (port == 0u || port > 65535u) return false;
    if (*p != '\0' && *p != '/' && *p != '?' && *p != '#') return false;
    if (port_out) *port_out = (uint16_t)port;
    return true;
}

static bool is_allowed_inapp_uri(const char *uri) {
    uint16_t port = 0;
    if (!parse_loopback_http(uri, &port)) return false;
    return g_launch_port != 0 && port == g_launch_port;
}

static bool is_external_web(const char *uri) {
    if (!uri || has_ctl_chars(uri)) return false;
    if (parse_loopback_http(uri, NULL)) return false;
    return strncmp(uri, "https://", 8u) == 0 || strncmp(uri, "http://", 7u) == 0;
}

static void close_inherited_fds_from(int start_fd) {
    long max_fd = sysconf(_SC_OPEN_MAX);
    if (max_fd < 0 || max_fd > 4096) max_fd = 4096;
    for (int fd = start_fd; fd < (int)max_fd; fd++) close(fd);
}

static void open_external_url(const char *uri) {
    if (!is_external_web(uri)) return;
    pid_t p1 = fork();
    if (p1 < 0) return;
    if (p1 == 0) {
        (void)setsid();
        pid_t p2 = fork();
        if (p2 == 0) {
            int dn = open("/dev/null", O_RDWR);
            if (dn >= 0) {
                if (dn != 0) (void)dup2(dn, 0);
                if (dn != 1) (void)dup2(dn, 1);
                if (dn != 2) (void)dup2(dn, 2);
                if (dn > 2) close(dn);
            }
            close_inherited_fds_from(3);
            char *argv[] = { "xdg-open", (char *)uri, NULL };
            execvp("xdg-open", argv);
            _exit(127);
        }
        _exit(0);
    }
    int st = 0;
    while (waitpid(p1, &st, 0) < 0 && errno == EINTR) {}
}

static void on_window_destroy(GtkWidget *w, void *ud) {
    (void)w;
    (void)ud;
    if (p_gtk_main_quit) p_gtk_main_quit();
}

static gboolean on_quit_poll(void *ud) {
    (void)ud;
    if (g_quit_req) {
        if (p_gtk_main_quit) p_gtk_main_quit();
        return 0;
    }
    return 1;
}

static gboolean on_decide_policy(WebKitWebView *wv, WebKitPolicyDecision *dec,
                                 int type, void *ud) {
    (void)wv;
    (void)ud;
    /* WEBKIT_POLICY_DECISION_TYPE_NAVIGATION_ACTION = 0, NEW_WINDOW_ACTION = 1 */
    if ((type == 0 || type == 1) && dec) {
        WebKitNavigationAction *act = p_webkit_navigation_policy_decision_get_navigation_action(dec);
        WebKitURIRequest *req = act ? p_webkit_navigation_action_get_request(act) : NULL;
        const char *uri = req ? p_webkit_uri_request_get_uri(req) : NULL;
        if (uri && (is_allowed_inapp_uri(uri) || strcmp(uri, "about:blank") == 0)) {
            return 0; /* allow loopback same-port navigation */
        }
        if (uri && is_external_web(uri)) open_external_url(uri);
        p_webkit_policy_decision_ignore(dec);
        return 1;
    }
    return 0;
}

static GtkWidget *on_create_webview(WebKitWebView *wv, WebKitNavigationAction *act, void *ud) {
    (void)wv;
    (void)ud;
    if (act) {
        WebKitURIRequest *req = p_webkit_navigation_action_get_request(act);
        const char *uri = req ? p_webkit_uri_request_get_uri(req) : NULL;
        if (is_external_web(uri)) open_external_url(uri);
    }
    return NULL;
}

static void stop_owned_daemon(void) {
    if (g_daemon_pid > 0) {
        (void)kill(g_daemon_pid, SIGTERM);
        for (int i = 0; i < 40; i++) {
            int st = 0;
            if (waitpid(g_daemon_pid, &st, WNOHANG) == g_daemon_pid) {
                g_daemon_pid = -1;
                return;
            }
            struct pollfd dummy = { .fd = -1, .events = 0 };
            (void)poll(&dummy, 0, 25);
        }
        (void)kill(g_daemon_pid, SIGKILL);
        int st = 0;
        while (waitpid(g_daemon_pid, &st, 0) < 0 && errno == EINTR) {}
        g_daemon_pid = -1;
    }
}

/* Strictly async-signal-safe: only sets sig_atomic_t; GLib main loop polls g_quit_req. */
static void on_term_signal(int sig) {
    (void)sig;
    g_quit_req = 1;
}

static bool spawn_sibling_daemon(char *url_out, size_t url_cap) {
    char self_path[PATH_MAX];
    ssize_t n = readlink("/proc/self/exe", self_path, sizeof(self_path) - 1u);
    if (n <= 0) return false;
    self_path[n] = '\0';
    char *sl = strrchr(self_path, '/');
    if (!sl) return false;
    *sl = '\0';

    char zaiq_exe[PATH_MAX];
    int wn = snprintf(zaiq_exe, sizeof(zaiq_exe), "%s/zaiq", self_path);
    if (wn <= 0 || (size_t)wn >= sizeof(zaiq_exe) || access(zaiq_exe, X_OK) != 0) {
        snprintf(zaiq_exe, sizeof(zaiq_exe), "zaiq");
    }

    int p[2];
    if (pipe(p) != 0) return false;
    (void)fcntl(p[0], F_SETFD, FD_CLOEXEC);
    (void)fcntl(p[1], F_SETFD, FD_CLOEXEC);

    pid_t pid = fork();
    if (pid < 0) { close(p[0]); close(p[1]); return false; }
    if (pid == 0) {
        int rdn = open("/dev/null", O_RDONLY);
        if (rdn >= 0) {
            if (rdn != STDIN_FILENO) (void)dup2(rdn, STDIN_FILENO);
            if (rdn > 2) close(rdn);
        }
        if (p[1] != STDOUT_FILENO) {
            (void)dup2(p[1], STDOUT_FILENO);
            close(p[1]);
        }
        (void)fcntl(STDOUT_FILENO, F_SETFD, 0);
        if (p[0] != STDOUT_FILENO && p[0] != STDIN_FILENO) close(p[0]);
        close_inherited_fds_from(3);
        char *argv[] = { zaiq_exe, "app", "--no-open", NULL };
        execvp(zaiq_exe, argv);
        _exit(127);
    }
    close(p[1]);
    g_daemon_pid = pid;

    char buf[4096];
    size_t used = 0;
    bool found = false;
    for (int tries = 0; tries < 80 && !found; tries++) {
        struct pollfd pfd = { .fd = p[0], .events = POLLIN };
        int pr = poll(&pfd, 1, 100);
        if (pr <= 0) continue;
        ssize_t r = read(p[0], buf + used, sizeof(buf) - 1u - used);
        if (r <= 0) break;
        used += (size_t)r;
        buf[used] = '\0';
        const char *m = strstr(buf, "Open: http://127.0.0.1:");
        if (m) {
            m += 6; /* skip "Open: " */
            const char *nl = strpbrk(m, "\r\n");
            if (nl) {
                size_t len = (size_t)(nl - m);
                if (len > 17u && len < url_cap) {
                    memcpy(url_out, m, len);
                    url_out[len] = '\0';
                    uint16_t lp = 0;
                    if (parse_loopback_http(url_out, &lp)) {
                        g_launch_port = lp;
                        found = true;
                    }
                }
            }
        }
    }
    close(p[0]);
    if (!found) {
        stop_owned_daemon();
        return false;
    }
    return true;
}

static bool read_url_from_stdin(char *out, size_t cap) {
    if (!out || cap < 32u) return false;
    if (!fgets(out, (int)cap, stdin)) return false;
    size_t len = strlen(out);
    while (len > 0 && (out[len - 1u] == '\n' || out[len - 1u] == '\r' || out[len - 1u] == ' ')) {
        out[--len] = '\0';
    }
    uint16_t lp = 0;
    if (!parse_loopback_http(out, &lp)) return false;
    g_launch_port = lp;
    return true;
}

int main(int argc, char **argv) {
    bool url_stdin = false;
    bool probe_only = false;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--url-stdin") == 0) url_stdin = true;
        else if (strcmp(argv[i], "--probe") == 0) probe_only = true;
        else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            puts("usage: zaiq-window [--url-stdin] [--probe]");
            return 0;
        }
    }

    char url[512] = {0};
    if (url_stdin) {
        /* Validate URL strictly BEFORE touching GTK/display so invalid origins always fail fast with exit 2. */
        if (!read_url_from_stdin(url, sizeof(url))) return 2;
    }

    void *gtk_lib = dlopen("libgtk-3.so.0", RTLD_NOW | RTLD_GLOBAL);
    void *wk_lib = dlopen("libwebkit2gtk-4.1.so.0", RTLD_NOW | RTLD_GLOBAL);
    if (!wk_lib) wk_lib = dlopen("libwebkit2gtk-4.0.so.37", RTLD_NOW | RTLD_GLOBAL);
    if (!gtk_lib || !wk_lib) return EXIT_NO_GUI;

    /* Fail closed if ANY required GTK3, GLib timer, or WebKit navigation-policy symbol is missing. */
    bool ok =
        load_sym(gtk_lib, "g_set_prgname", &p_g_set_prgname) &&
        load_sym(gtk_lib, "g_set_application_name", &p_g_set_application_name) &&
        load_sym(gtk_lib, "g_signal_connect_data", &p_g_signal_connect_data) &&
        load_sym(gtk_lib, "g_object_set", &p_g_object_set) &&
        load_sym(gtk_lib, "g_timeout_add", &p_g_timeout_add) &&
        load_sym(gtk_lib, "gtk_init_check", &p_gtk_init_check) &&
        load_sym(gtk_lib, "gtk_settings_get_default", &p_gtk_settings_get_default) &&
        load_sym(gtk_lib, "gtk_window_new", &p_gtk_window_new) &&
        load_sym(gtk_lib, "gtk_window_set_title", &p_gtk_window_set_title) &&
        load_sym(gtk_lib, "gtk_window_set_default_size", &p_gtk_window_set_default_size) &&
        load_sym(gtk_lib, "gtk_window_set_icon_name", &p_gtk_window_set_icon_name) &&
        load_sym(gtk_lib, "gtk_container_add", &p_gtk_container_add) &&
        load_sym(gtk_lib, "gtk_widget_show_all", &p_gtk_widget_show_all) &&
        load_sym(gtk_lib, "gtk_main", &p_gtk_main) &&
        load_sym(gtk_lib, "gtk_main_quit", &p_gtk_main_quit) &&
        load_sym(wk_lib,  "webkit_web_view_new", &p_webkit_web_view_new) &&
        load_sym(wk_lib,  "webkit_web_view_load_uri", &p_webkit_web_view_load_uri) &&
        load_sym(wk_lib,  "webkit_navigation_policy_decision_get_navigation_action", &p_webkit_navigation_policy_decision_get_navigation_action) &&
        load_sym(wk_lib,  "webkit_navigation_action_get_request", &p_webkit_navigation_action_get_request) &&
        load_sym(wk_lib,  "webkit_uri_request_get_uri", &p_webkit_uri_request_get_uri) &&
        load_sym(wk_lib,  "webkit_policy_decision_ignore", &p_webkit_policy_decision_ignore);
    (void)load_sym(gtk_lib, "gtk_window_set_icon_from_file", &p_gtk_window_set_icon_from_file);
    (void)load_sym(wk_lib,  "webkit_web_view_set_background_color", &p_webkit_web_view_set_background_color);

    if (!ok) return EXIT_NO_GUI;
    if (probe_only) {
        puts("zaiq-window: GTK3 + WebKitGTK runtime available");
        return 0;
    }

    const char *disp = getenv("DISPLAY");
    const char *wdisp = getenv("WAYLAND_DISPLAY");
    if ((!disp || !disp[0]) && (!wdisp || !wdisp[0])) {
        return EXIT_NO_GUI;
    }

    /* Match StartupWMClass=zaiq-desktop in zaiq.desktop for Wayland/GNOME/KDE Dock icon grouping! */
    p_g_set_prgname("zaiq-desktop");
    p_g_set_application_name("ZaiQ");

    int gtk_argc = 1;
    char *gtk_argv_arr[] = { argv[0], NULL };
    char **gtk_argv = gtk_argv_arr;
    if (!p_gtk_init_check(&gtk_argc, &gtk_argv)) {
        return EXIT_NO_GUI;
    }

    if (!url_stdin) {
        if (!spawn_sibling_daemon(url, sizeof(url))) return 1;
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_term_signal;
    sigemptyset(&sa.sa_mask);
    (void)sigaction(SIGINT, &sa, NULL);
    (void)sigaction(SIGTERM, &sa, NULL);

    GtkSettings *settings = p_gtk_settings_get_default();
    if (settings) {
        p_g_object_set(settings, "gtk-application-prefer-dark-theme", 1, (void *)NULL);
    }

    GtkWidget *win = p_gtk_window_new(0 /* GTK_WINDOW_TOPLEVEL */);
    if (!win) { stop_owned_daemon(); return 1; }
    p_gtk_window_set_title(win, "ZaiQ Desktop");
    p_gtk_window_set_default_size(win, 1360, 860);
    p_gtk_window_set_icon_name(win, "zaiq");

    if (p_gtk_window_set_icon_from_file) {
        const char *home = getenv("HOME");
        if (home && home[0] == '/') {
            char ipath[PATH_MAX];
            int rn = snprintf(ipath, sizeof(ipath), "%s/.local/share/icons/hicolor/scalable/apps/zaiq.svg", home);
            if (rn > 0 && (size_t)rn < sizeof(ipath) && access(ipath, R_OK) == 0) {
                (void)p_gtk_window_set_icon_from_file(win, ipath, NULL);
            }
        }
    }

    GtkWidget *wv = p_webkit_web_view_new();
    if (!wv) { stop_owned_daemon(); return 1; }
    if (p_webkit_web_view_set_background_color) {
        /* Obsidian Precision #090A0C — prevents white flash during WebKit initialization. */
        GdkRGBA bg = { 9.0 / 255.0, 10.0 / 255.0, 12.0 / 255.0, 1.0 };
        p_webkit_web_view_set_background_color(wv, &bg);
    }

    GCallback cb_destroy = NULL, cb_policy = NULL, cb_create = NULL;
    void (*fn_destroy)(GtkWidget *, void *) = on_window_destroy;
    gboolean (*fn_policy)(WebKitWebView *, WebKitPolicyDecision *, int, void *) = on_decide_policy;
    GtkWidget *(*fn_create)(WebKitWebView *, WebKitNavigationAction *, void *) = on_create_webview;
    memcpy(&cb_destroy, &fn_destroy, sizeof(cb_destroy));
    memcpy(&cb_policy, &fn_policy, sizeof(cb_policy));
    memcpy(&cb_create, &fn_create, sizeof(cb_create));

    p_g_signal_connect_data(win, "destroy", cb_destroy, NULL, NULL, 0);
    p_g_signal_connect_data(wv, "decide-policy", cb_policy, NULL, NULL, 0);
    p_g_signal_connect_data(wv, "create", cb_create, NULL, NULL, 0);
    (void)p_g_timeout_add(50u, on_quit_poll, NULL);

    p_gtk_container_add(win, wv);
    p_webkit_web_view_load_uri(wv, url);
    p_gtk_widget_show_all(win);
    p_gtk_main();

    stop_owned_daemon();
    return 0;
}
