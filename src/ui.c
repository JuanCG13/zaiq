#include "ui.h"
#include "json.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/ioctl.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

/* Pastel blue primary palette (ANSI 256 — crisp on dark/plum/black terminals). */
#define C_RESET "\x1b[0m"
#define C_BOLD  "\x1b[1m"
#define C_DIM   "\x1b[2m"
#define C_BLUE  "\x1b[38;5;117m" /* pastel sky blue (primary accent) */
#define C_SOFT  "\x1b[38;5;110m" /* calm slate-blue (borders/rails) */
#define C_ICE   "\x1b[38;5;195m" /* ice white-blue (titles/bold) */
#define C_MUTED "\x1b[38;5;246m" /* soft cool gray (secondary meta) */
#define C_OK    "\x1b[38;5;151m" /* pastel mint */
#define C_WARN  "\x1b[38;5;222m" /* pastel amber */
#define C_ERR   "\x1b[38;5;210m" /* pastel coral */
#define C_SELBG "\x1b[48;5;24m"  /* muted deep pastel-blue selection highlight */

static const UiCmd ZAIQ_CMDS[] = {
    { "/goal",     "/goal <objective>", "Run autonomous loop with <=5K rolls",        true  },
    { "/agents",   "/agents <t1>|<t2>", "Run parallel isolated subagents (@m, --ro)", true  },
    { "/search",   "/search <query>",   "Zero-key federated C11 search + llms.txt",   true  },
    { "/scrape",   "/scrape <url> [sel]","Fetch Markdown (auto JS SPA escalation)",    true  },
    { "/research", "/research <query>", "Parallel multi-source web research + [S#]",  true  },
    { "/browser",  "/browser [cmd]",    "Native CDP micro-browser (status|install|open)", false },
    { "/sources",  "/sources [cmd]",    "Show or render grounded web citation ledger",false },
    { "/continue", "/continue",         "Continue from last step limit (/c)",         false },
    { "/compact",  "/compact",          "Roll history to fresh <=5K working memory",  false },
    { "/thinking", "/thinking",         "Toggle model reasoning display/request",     false },
    { "/wm",       "/wm",               "Inspect current working memory block",       false },
    { "/stats",    "/stats",            "Show context, tokens, memory, and model",    false },
    { "/mem",      "/mem [cmd|query]",  "Search project/global mmap memory (global|projects|get)", true  },
    { "/migrate",  "/migrate [src]",    "Migrate Engram/Claude/Codex/Antigravity into ZaiQ", false },
    { "/pin",      "/pin <constraint>", "Pin an invariant across rolls and resumes",  true  },
    { "/odd",      "/odd [mode|cmd]",   "Native ODD FSM (fast|auto|strict|status|init|<path>)", false },
    { "/rlm",      "/rlm [cmd]",        "Toggle persistent Python RLM REPL (on|off|vars|reset|verify)", false },
    { "/refine",   "/refine [cmd]",     "Continual Harness state (status|list|snapshot|rollback)", false },
    { "/eval",     "/eval [cmd]",       "Run or compare sandbox evaluation suites (compare A B)", false },
    { "/verify",   "/verify",           "Classify diff risk & run --ro independent verifier", false },
    { "/cron",     "/cron [cmd]",       "Manage zero-idle scheduled automations (list|add|run|logs|sync)", false },
    { "/chats",    "/chats [cmd]",      "Manage multi-chat sessions (list|new|switch|rename|pin|rm)", false },
    { "/graph",    "/graph [cmd]",      "Native CodeGraph index & queries (build|find|refs|map)", false },
    { "/docs",     "/docs <lib> <q>",   "Resilient Context7 + /llms.txt library documentation lookup", true  },
    { "/skills",   "/skills [query]",   "List or search installed SKILL.md skills",   false },
    { "/plugins",  "/plugins [cmd]",    "List, enable, disable, or install plugins",  false },
    { "/plan",     "/plan <request>",   "Start ODD explore+spec plan before implementing", true  },
    { "/mcp",      "/mcp [cmd]",        "List, trust, inspect, or restart MCP servers", false },
    { "/image",    "/image [path|cmd]", "Attach clipboard/file image (rm|clear|list)", false },
    { "/model",    "/model [id]",       "Pick model interactively or set by id",      false },
    { "/effort",   "/effort [level]",   "Set agy thinking effort (low..xhigh/max)",   false },
    { "/auth",     "/auth [cmd]",       "Configure API keys, custom URLs, or OpenAI login", false },
    { "/provider", "/provider [name]",  "Pick or switch backend (openai|openrouter|custom|codex|agy)", false },
    { "/resume",   "/resume",           "Reload .zaiq/session.jsonl",                 false },
    { "/help",     "/help",             "Show this command list",                     false },
    { "/quit",     "/quit",             "Save session metadata and exit",             false },
};
#define ZAIQ_CMD_COUNT (sizeof(ZAIQ_CMDS) / sizeof(ZAIQ_CMDS[0]))

static struct termios g_orig_termios;
static bool g_termios_saved = false;
static bool g_cursor_hidden = false;
static volatile sig_atomic_t g_bracket_paste = 0;
static bool g_atexit_reg    = false;
static bool g_termsig_reg   = false;

static const char *col(bool on, const char *code) {
    return on ? code : "";
}

static void ui_restore_all(void) {
    ssize_t w;
    if (g_bracket_paste) {
        w = write(STDERR_FILENO, "\x1b[?2004l", 8);
        (void)w;
        g_bracket_paste = false;
    }
    if (g_cursor_hidden) {
        w = write(STDERR_FILENO, "\x1b[?25h", 6);
        (void)w;
        g_cursor_hidden = false;
    }
    if (g_termios_saved) {
        tcsetattr(STDIN_FILENO, TCSADRAIN, &g_orig_termios);
        g_termios_saved = false;
    }
}

static void on_term_sig(int sig) {
    ui_restore_all();
    signal(sig, SIG_DFL);
    raise(sig);
}

static void ui_install_safety_hooks(void) {
    if (!g_atexit_reg) {
        atexit(ui_restore_all);
        g_atexit_reg = true;
    }
    if (!g_termsig_reg) {
        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = on_term_sig;
        sigemptyset(&sa.sa_mask);
        sigaction(SIGTERM, &sa, NULL);
        sigaction(SIGHUP,  &sa, NULL);
        sigaction(SIGTSTP, &sa, NULL);
        g_termsig_reg = true;
    }
}

void ui_init(UiState *ui) {
    memset(ui, 0, sizeof(*ui));
    const char *nc = getenv("NO_COLOR");
    bool no_color = (nc && nc[0] != '\0');
    ui->tty_in    = isatty(STDIN_FILENO) != 0;
    ui->tty_err   = isatty(STDERR_FILENO) != 0;
    ui->color_err = ui->tty_err && !no_color;
    ui->color_out = (isatty(STDOUT_FILENO) != 0) && !no_color;
    ui->width = 76;

    struct winsize ws;
    if (ioctl(STDERR_FILENO, TIOCGWINSZ, &ws) == 0 && ws.ws_col > 0) {
        int w = (int)ws.ws_col - 2;
        if (w < 54) w = 54;
        if (w > 88) w = 88;
        ui->width = w;
    }
    if (!getcwd(ui->cwd, sizeof(ui->cwd))) ui->cwd[0] = '\0';
    ui_detect_git_branch(ui->cwd, ui->git_branch, sizeof(ui->git_branch));
}

static size_t read_small_file(const char *path, char *buf, size_t cap) {
    if (!path || !buf || cap < 2u) return 0;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    ssize_t n = read(fd, buf, cap - 1u);
    close(fd);
    if (n <= 0) return 0;
    buf[n] = '\0';
    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r' || buf[n - 1] == ' ' || buf[n - 1] == '\t')) {
        buf[--n] = '\0';
    }
    return (size_t)n;
}

static size_t disp_cols(const char *s) {
    size_t cols = 0;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        if ((*p & 0xC0u) != 0x80u) cols++;
    }
    return cols;
}

static void append_seg_fit(char *buf, size_t cap, size_t *cols_io, size_t max_cols, const char *seg) {
    size_t sc = disp_cols(seg);
    size_t sep = (*cols_io > 0) ? 3u : 0u; /* " · " */
    if (*cols_io + sep + sc > max_cols) return;
    size_t cur = strlen(buf);
    if (sep > 0) {
        if (cur + 5u >= cap) return;
        memcpy(buf + cur, " · ", 4u);
        cur += 4u;
        buf[cur] = '\0';
        *cols_io += 3u;
    }
    size_t sl = strlen(seg);
    if (cur + sl >= cap) return;
    memcpy(buf + cur, seg, sl + 1u);
    *cols_io += sc;
}

void ui_detect_git_branch(const char *cwd, char *dst, size_t dst_cap) {
    if (!dst || dst_cap == 0) return;
    dst[0] = '\0';
    if (!cwd || !cwd[0]) return;

    char dir[512];
    size_t dl = strlen(cwd);
    if (dl >= sizeof(dir)) return;
    memcpy(dir, cwd, dl + 1u);

    for (int depth = 0; depth < 12; depth++) {
        char head_path[1024], git_entry[640], raw[256];
        int n = snprintf(head_path, sizeof(head_path), "%s/.git/HEAD", dir);
        size_t got = (n > 0 && (size_t)n < sizeof(head_path)) ? read_small_file(head_path, raw, sizeof(raw)) : 0;
        if (got == 0) {
            /* Worktree/submodule: .git is a text file containing "gitdir: <path>". */
            int gn = snprintf(git_entry, sizeof(git_entry), "%s/.git", dir);
            if (gn > 0 && (size_t)gn < sizeof(git_entry) &&
                read_small_file(git_entry, raw, sizeof(raw)) > 8u &&
                strncmp(raw, "gitdir: ", 8u) == 0) {
                const char *gd = raw + 8;
                int hn = (gd[0] == '/')
                    ? snprintf(head_path, sizeof(head_path), "%s/HEAD", gd)
                    : snprintf(head_path, sizeof(head_path), "%s/%s/HEAD", dir, gd);
                if (hn > 0 && (size_t)hn < sizeof(head_path)) {
                    got = read_small_file(head_path, raw, sizeof(raw));
                }
            }
        }
        if (got > 0) {
            const char *prefix = "ref: refs/heads/";
            size_t plen = strlen(prefix);
            if (strncmp(raw, prefix, plen) == 0 && raw[plen] != '\0') {
                copy_single_line_utf8(dst, dst_cap, raw + plen, strlen(raw + plen));
            } else if (strncmp(raw, "ref: ", 5u) == 0 && raw[5] != '\0') {
                const char *slash = strrchr(raw + 5, '/');
                const char *name = slash ? slash + 1 : raw + 5;
                copy_single_line_utf8(dst, dst_cap, name, strlen(name));
            } else {
                size_t hl = got < 7u ? got : 7u;
                copy_single_line_utf8(dst, dst_cap, raw, hl);
            }
            return;
        }
        if (strcmp(dir, "/") == 0) break;
        char *sl = strrchr(dir, '/');
        if (!sl) break;
        if (sl == dir) dir[1] = '\0';
        else *sl = '\0';
    }
}

static const char *cwd_basename(const char *cwd) {
    if (!cwd || !cwd[0]) return ".";
    const char *sl = strrchr(cwd, '/');
    if (sl && sl[1] != '\0') return sl + 1;
    return cwd;
}

static void render_live_stats_line(const UiState *ui, const UiLiveStats *st) {
    bool c = ui->color_err;
    char cu[16], cm[16], wu[16], wm[16], tt[16], lb[24];
    ui_fmt_tok(st->ctx_used, cu, sizeof(cu));
    ui_fmt_tok(st->max_ctx, cm, sizeof(cm));
    ui_fmt_tok(st->wm_used, wu, sizeof(wu));
    ui_fmt_tok(st->max_wm, wm, sizeof(wm));
    ui_fmt_tok(st->tok_tot, tt, sizeof(tt));

    size_t pct = (st->max_ctx > 0) ? (st->ctx_used * 100u) / st->max_ctx : 0u;
    if (pct > 100u) pct = 100u;
    const char *ctx_col = (pct >= 90u) ? C_ERR : (pct >= 75u ? C_WARN : C_MUTED);

    char ctx_seg[64];
    snprintf(ctx_seg, sizeof(ctx_seg), "ctx %s/%s (%zu%%)", cu, cm, pct);
    size_t max_cols = ui->width > 6 ? (size_t)(ui->width - 4) : 50u;
    size_t used_cols = disp_cols(ctx_seg);

    char rest[192];
    rest[0] = '\0';
    char seg[48];
    snprintf(seg, sizeof(seg), "wm %s/%s", wu, wm);
    append_seg_fit(rest, sizeof(rest), &used_cols, max_cols, seg);
    if (st->step > 0) {
        if (st->max_steps > 0) snprintf(seg, sizeof(seg), "step %d/%d", st->step, st->max_steps);
        else snprintf(seg, sizeof(seg), "step %d", st->step);
        append_seg_fit(rest, sizeof(rest), &used_cols, max_cols, seg);
    }
    snprintf(seg, sizeof(seg), "tools %d", st->tools);
    append_seg_fit(rest, sizeof(rest), &used_cols, max_cols, seg);
    snprintf(seg, sizeof(seg), "mem %u", st->mem_count);
    append_seg_fit(rest, sizeof(rest), &used_cols, max_cols, seg);
    if (st->blob_count > 0) {
        snprintf(seg, sizeof(seg), "B%u", st->blob_count);
        append_seg_fit(rest, sizeof(rest), &used_cols, max_cols, seg);
    }
    snprintf(seg, sizeof(seg), "tok %s", tt);
    append_seg_fit(rest, sizeof(rest), &used_cols, max_cols, seg);
    if (st->dropped_turns > 0) {
        snprintf(seg, sizeof(seg), "drop %zu", st->dropped_turns);
        append_seg_fit(rest, sizeof(rest), &used_cols, max_cols, seg);
    }
    if (st->last_llm_ms > 0) {
        ui_fmt_dur(st->last_llm_ms, lb, sizeof(lb));
        snprintf(seg, sizeof(seg), "llm %s", lb);
        append_seg_fit(rest, sizeof(rest), &used_cols, max_cols, seg);
    }

    fprintf(stderr, "\n  %s%s%s%s%s%s",
            col(c, ctx_col), ctx_seg, col(c, C_RESET),
            col(c, C_MUTED), rest, col(c, C_RESET));
}

void ui_enter_fullscreen(UiState *ui) {
    if (!ui->tty_in || !ui->tty_err || !isatty(STDOUT_FILENO)) return;
    ui_install_safety_hooks();
    /* Clear visible screen + scrollback on normal buffer so mouse-wheel scrolling stays native. */
    fputs("\x1b[2J\x1b[3J\x1b[H", stderr);
    fflush(stderr);
}

void ui_leave_fullscreen(UiState *ui) {
    (void)ui;
    if (g_cursor_hidden) {
        fputs("\x1b[?25h", stderr);
        fflush(stderr);
        g_cursor_hidden = false;
    }
}

void ui_fmt_tok(uint64_t tok, char *dst, size_t dst_cap) {
    if (tok >= 1000000u) {
        snprintf(dst, dst_cap, "%.1fM", (double)tok / 1000000.0);
    } else if (tok >= 10000u) {
        snprintf(dst, dst_cap, "%.0fk", (double)tok / 1000.0);
    } else if (tok >= 1000u) {
        snprintf(dst, dst_cap, "%.1fk", (double)tok / 1000.0);
    } else {
        snprintf(dst, dst_cap, "%llu", (unsigned long long)tok);
    }
}

void ui_fmt_dur(uint64_t ms, char *dst, size_t dst_cap) {
    if (ms >= 60000u) {
        snprintf(dst, dst_cap, "%llum%llus",
                 (unsigned long long)(ms / 60000u),
                 (unsigned long long)((ms % 60000u) / 1000u));
    } else if (ms >= 1000u) {
        snprintf(dst, dst_cap, "%.1fs", (double)ms / 1000.0);
    } else {
        snprintf(dst, dst_cap, "%llums", (unsigned long long)ms);
    }
}

size_t ui_filter_cmds(const char *prefix, size_t *out_idx, size_t max_out) {
    if (!prefix || prefix[0] != '/' || !out_idx || max_out == 0) return 0;
    /* Once user has started typing arguments (space present), close the dropdown. */
    if (strchr(prefix, ' ') != NULL) return 0;
    size_t plen = strlen(prefix);
    size_t n = 0;
    for (size_t i = 0; i < ZAIQ_CMD_COUNT && n < max_out; i++) {
        if (strncasecmp(ZAIQ_CMDS[i].cmd, prefix, plen) == 0) {
            out_idx[n++] = i;
        }
    }
    return n;
}

const UiCmd *ui_cmd_at(size_t idx) {
    return idx < ZAIQ_CMD_COUNT ? &ZAIQ_CMDS[idx] : NULL;
}

/* ---- Thread-safe mid-run steering queue (FIFO + live draft) ---- */

void ui_steer_init(UiSteer *st) {
    memset(st, 0, sizeof(*st));
    pthread_mutex_init(&st->mu, NULL);
}

void ui_steer_destroy(UiSteer *st) {
    pthread_mutex_destroy(&st->mu);
}

bool ui_steer_push(UiSteer *st, const char *msg) {
    if (!st || !msg || !msg[0]) return false;
    bool ok = false;
    pthread_mutex_lock(&st->mu);
    if (st->count < UI_STEER_CAP) {
        size_t slot = (st->head + st->count) % UI_STEER_CAP;
        copy_single_line_utf8(st->queue[slot], UI_STEER_MSG_MAX, msg, strlen(msg));
        if (st->queue[slot][0] != '\0') {
            st->count++;
            ok = true;
        }
    }
    pthread_mutex_unlock(&st->mu);
    return ok;
}

bool ui_steer_pop(UiSteer *st, char *dst, size_t dst_cap) {
    if (!st || !dst || dst_cap == 0) return false;
    bool ok = false;
    pthread_mutex_lock(&st->mu);
    if (st->count > 0) {
        copy_single_line_utf8(dst, dst_cap, st->queue[st->head], strlen(st->queue[st->head]));
        st->head = (st->head + 1u) % UI_STEER_CAP;
        st->count--;
        ok = true;
    }
    pthread_mutex_unlock(&st->mu);
    return ok;
}

size_t ui_steer_count(UiSteer *st) {
    if (!st) return 0;
    pthread_mutex_lock(&st->mu);
    size_t n = st->count;
    pthread_mutex_unlock(&st->mu);
    return n;
}

size_t ui_steer_take_draft(UiSteer *st, char *dst, size_t dst_cap) {
    if (!st || !dst || dst_cap == 0) return 0;
    pthread_mutex_lock(&st->mu);
    size_t n = st->draft_len;
    if (n >= dst_cap) n = dst_cap - 1u;
    if (n > 0) memcpy(dst, st->draft, n);
    dst[n] = '\0';
    st->draft[0] = '\0';
    st->draft_len = 0;
    pthread_mutex_unlock(&st->mu);
    return n;
}

/* Wait up to 80 ms on stdin (optional) and self-pipe wakeup fd so stop returns in microseconds. */
static bool wait_or_poll_stdin(UiSteer *st, bool poll_in, int wake_r, bool *stdin_alive_io) {
    struct pollfd pfds[2];
    int nfds = 0;
    int in_idx = -1, wake_idx = -1;
    if (poll_in && st) {
        in_idx = nfds;
        pfds[nfds].fd = STDIN_FILENO;
        pfds[nfds].events = POLLIN;
        pfds[nfds].revents = 0;
        nfds++;
    }
    if (wake_r >= 0) {
        wake_idx = nfds;
        pfds[nfds].fd = wake_r;
        pfds[nfds].events = POLLIN;
        pfds[nfds].revents = 0;
        nfds++;
    }
    if (nfds == 0) {
        struct timespec ts = { .tv_sec = 0, .tv_nsec = 80000000L };
        nanosleep(&ts, NULL);
        return false;
    }

    int pr = poll(pfds, (nfds_t)nfds, 80);
    if (pr <= 0) return false;
    if (wake_idx >= 0 && (pfds[wake_idx].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL))) {
        return true; /* woken up by ui_spinner_stop */
    }
    if (in_idx < 0) return false;

    short rev = pfds[in_idx].revents;
    if ((rev & (POLLHUP | POLLERR | POLLNVAL)) && !(rev & POLLIN)) {
        *stdin_alive_io = false;
        return false;
    }
    if (!(rev & POLLIN)) return false;

    unsigned char buf[64];
    ssize_t got = read(STDIN_FILENO, buf, sizeof(buf));
    if (got <= 0) {
        if (!(got < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK))) {
            *stdin_alive_io = false;
        }
        return false;
    }

    pthread_mutex_lock(&st->mu);
    for (ssize_t i = 0; i < got; i++) {
        unsigned char ch = buf[i];
        if (ch == '\r' || ch == '\n') {
            if (st->draft_len > 0 && st->count < UI_STEER_CAP) {
                size_t slot = (st->head + st->count) % UI_STEER_CAP;
                copy_single_line_utf8(st->queue[slot], UI_STEER_MSG_MAX, st->draft, st->draft_len);
                if (st->queue[slot][0] != '\0') st->count++;
                st->draft[0] = '\0';
                st->draft_len = 0;
            }
        } else if (ch == 127 || ch == 8) { /* Backspace (UTF-8 aware) */
            if (st->draft_len > 0) {
                size_t pos = st->draft_len - 1u;
                while (pos > 0 && ((unsigned char)st->draft[pos] & 0xC0u) == 0x80u) pos--;
                st->draft_len = pos;
                st->draft[pos] = '\0';
            }
        } else if (ch == 21) { /* Ctrl+U clears draft */
            st->draft[0] = '\0';
            st->draft_len = 0;
        } else if (ch == 27) {
            /* Skip ANSI escape sequences (arrows, etc.) so garbage never enters draft. */
            if (i + 1 < got && buf[i + 1] == '[') {
                i += 2;
                while (i < got && !(buf[i] >= '@' && buf[i] <= '~')) i++;
            }
        } else if (ch >= 0x20u) {
            if (st->draft_len + 1u < sizeof(st->draft)) {
                st->draft[st->draft_len++] = (char)ch;
                st->draft[st->draft_len] = '\0';
            }
        }
    }
    pthread_mutex_unlock(&st->mu);
    return false;
}

/* ---- Spinner thread (animated braille + shimmer + live steering input) ---- */

static void render_shimmer_label(const char *label, size_t phase, bool color_on) {
    static const char *wave[] = {
        "\x1b[38;5;110m", "\x1b[38;5;117m", "\x1b[38;5;159m", "\x1b[38;5;117m"
    };
    if (!color_on) {
        fputs(label, stderr);
        return;
    }
    size_t n = strlen(label);
    size_t char_idx = 0;
    for (size_t i = 0; i < n; ) {
        size_t adv = 1u;
        while (i + adv < n && ((unsigned char)label[i + adv] & 0xC0u) == 0x80u) adv++;
        size_t widx = (char_idx + phase) % 4u;
        fputs(wave[widx], stderr);
        fwrite(label + i, 1u, adv, stderr);
        i += adv;
        char_idx++;
    }
    fputs(C_RESET, stderr);
}

static void *spinner_thread(void *arg) {
    static const char *frames[] = { "⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏" };
    /* Keep SIGINT delivered to the main thread so Ctrl+C cancels promptly. */
    sigset_t sigset;
    sigemptyset(&sigset);
    sigaddset(&sigset, SIGINT);
    pthread_sigmask(SIG_BLOCK, &sigset, NULL);

    UiSpinner *sp = (UiSpinner *)arg;
    bool c = sp->ui->color_err;
    size_t f = 0;
    int prev_extra = 0;
    bool stdin_alive = (sp->owns_raw && sp->steer != NULL);
    while (__atomic_load_n(&sp->running, __ATOMIC_ACQUIRE)) {
        uint64_t el_ms = (now_mono_ns() - sp->t0_ns) / 1000000ULL;
        char tbuf[24];
        ui_fmt_dur(el_ms, tbuf, sizeof(tbuf));

        char draft_snap[512];
        size_t dlen = 0, qcnt = 0;
        if (sp->steer) {
            pthread_mutex_lock(&sp->steer->mu);
            qcnt = sp->steer->count;
            dlen = sp->steer->draft_len;
            if (dlen > 0) memcpy(draft_snap, sp->steer->draft, dlen);
            draft_snap[dlen] = '\0';
            pthread_mutex_unlock(&sp->steer->mu);
        }

        if (prev_extra > 0) fprintf(stderr, "\x1b[%dA", prev_extra);
        fputs("\r\x1b[2K", stderr);
        if (sp->is_tool) {
            char ptrim[44];
            copy_single_line_utf8(ptrim, sizeof(ptrim), sp->label, strlen(sp->label));
            fprintf(stderr, "  %s▸%s %s%s%s %s%-12s%s %s%-34s%s %s%s%s",
                    col(c, C_BLUE), col(c, C_RESET),
                    col(c, C_BLUE), frames[f], col(c, C_RESET),
                    col(c, C_ICE), sp->name, col(c, C_RESET),
                    col(c, C_MUTED), ptrim, col(c, C_RESET),
                    col(c, C_MUTED), tbuf, col(c, C_RESET));
        } else {
            fprintf(stderr, "  %s%s%s ", col(c, C_BLUE), frames[f], col(c, C_RESET));
            render_shimmer_label(sp->label, (size_t)(f / 2u), c);
            if (sp->step > 1) {
                if (sp->max_steps > 0) {
                    fprintf(stderr, " %s(%d/%d)  %s%s",
                            col(c, C_MUTED), sp->step, sp->max_steps, tbuf, col(c, C_RESET));
                } else {
                    fprintf(stderr, " %s(step %d)  %s%s",
                            col(c, C_MUTED), sp->step, tbuf, col(c, C_RESET));
                }
            } else {
                fprintf(stderr, "  %s%s%s", col(c, C_MUTED), tbuf, col(c, C_RESET));
            }
        }
        if (qcnt > 0) {
            fprintf(stderr, "  %s· %zu queued%s", col(c, C_BLUE), qcnt, col(c, C_RESET));
        }
        int extra = 0;
        if (sp->stats.has_stats) {
            render_live_stats_line(sp->ui, &sp->stats);
            extra++;
        }
        if (dlen > 0) {
            int max_show = sp->ui->width > 10 ? sp->ui->width - 8 : 48;
            const char *show = draft_snap;
            if ((int)dlen > max_show) {
                show = draft_snap + (dlen - (size_t)max_show);
                while (show < draft_snap + dlen && ((unsigned char)*show & 0xC0u) == 0x80u) show++;
            }
            fprintf(stderr, "\n  %s↳%s %s%s%s%s_%s\x1b[J",
                    col(c, C_BLUE), col(c, C_RESET),
                    col(c, C_ICE), show, col(c, C_RESET),
                    col(c, C_BLUE), col(c, C_RESET));
            extra++;
        } else if (sp->owns_raw && sp->steer) {
            fprintf(stderr, "\n  %s↳%s %stype to steer…%s\x1b[J",
                    col(c, C_SOFT), col(c, C_RESET),
                    col(c, C_MUTED), col(c, C_RESET));
            extra++;
        } else {
            fputs("\x1b[J", stderr);
        }
        prev_extra = extra;
        fflush(stderr);
        f = (f + 1u) % (sizeof(frames) / sizeof(frames[0]));

        if (wait_or_poll_stdin(sp->steer, stdin_alive, sp->wake_fd[0], &stdin_alive)) {
            break;
        }
    }
    if (prev_extra > 0) fprintf(stderr, "\x1b[%dA", prev_extra);
    return NULL;
}

void ui_spinner_start(UiSpinner *sp, const UiState *ui, UiSteer *steer, bool is_tool,
                      const char *name, const char *label, int step, int max_steps,
                      const UiLiveStats *stats) {
    memset(sp, 0, sizeof(*sp));
    sp->wake_fd[0] = -1;
    sp->wake_fd[1] = -1;
    if (!ui || !ui->tty_err) return;
    ui_install_safety_hooks();
    sp->ui = ui;
    sp->steer = steer;
    sp->is_tool = is_tool;
    if (stats) sp->stats = *stats;
    copy_single_line_utf8(sp->name, sizeof(sp->name), name ? name : "", name ? strlen(name) : 0u);
    copy_single_line_utf8(sp->label, sizeof(sp->label), label ? label : "thinking…",
                          label ? strlen(label) : strlen("thinking…"));
    sp->step = step;
    sp->max_steps = max_steps;
    sp->t0_ns = now_mono_ns();

    if (!pipe_cloexec(sp->wake_fd, true)) {
        sp->wake_fd[0] = -1;
        sp->wake_fd[1] = -1;
    }

    if (steer && ui->tty_in && !g_termios_saved && tcgetattr(STDIN_FILENO, &g_orig_termios) == 0) {
        g_termios_saved = true;
        struct termios raw = g_orig_termios;
        raw.c_lflag &= (tcflag_t)~(ICANON | ECHO | IEXTEN);
        raw.c_iflag &= (tcflag_t)~(IXON | ICRNL);
        raw.c_cc[VMIN]  = 1;
        raw.c_cc[VTIME] = 0;
        if (tcsetattr(STDIN_FILENO, TCSADRAIN, &raw) == 0) {
            sp->owns_raw = true;
        } else {
            g_termios_saved = false;
        }
    }

    __atomic_store_n(&sp->running, 1, __ATOMIC_RELEASE);
    fputs("\x1b[?25l", stderr);
    fflush(stderr);
    g_cursor_hidden = true;
    if (core_thread_create(&sp->thr, spinner_thread, sp) == 0) {
        sp->active = true;
    } else {
        fputs("\x1b[?25h", stderr);
        g_cursor_hidden = false;
        if (sp->wake_fd[0] >= 0) { close(sp->wake_fd[0]); sp->wake_fd[0] = -1; }
        if (sp->wake_fd[1] >= 0) { close(sp->wake_fd[1]); sp->wake_fd[1] = -1; }
        if (sp->owns_raw && g_termios_saved) {
            tcsetattr(STDIN_FILENO, TCSADRAIN, &g_orig_termios);
            g_termios_saved = false;
            sp->owns_raw = false;
        }
        __atomic_store_n(&sp->running, 0, __ATOMIC_RELEASE);
    }
}

void ui_spinner_stop(UiSpinner *sp) {
    if (!sp || !sp->active) return;
    __atomic_store_n(&sp->running, 0, __ATOMIC_RELEASE);
    if (sp->wake_fd[1] >= 0) {
        char b = 'x';
        ssize_t w = write(sp->wake_fd[1], &b, 1u);
        (void)w;
    }
    pthread_join(sp->thr, NULL);
    sp->active = false;
    if (sp->wake_fd[0] >= 0) { close(sp->wake_fd[0]); sp->wake_fd[0] = -1; }
    if (sp->wake_fd[1] >= 0) { close(sp->wake_fd[1]); sp->wake_fd[1] = -1; }
    if (sp->owns_raw && g_termios_saved) {
        tcsetattr(STDIN_FILENO, TCSADRAIN, &g_orig_termios);
        g_termios_saved = false;
        sp->owns_raw = false;
    }
    fputs("\r\x1b[2K\x1b[J\x1b[?25h", stderr);
    fflush(stderr);
    g_cursor_hidden = false;
}

void ui_queued_line(const UiState *ui, const char *msg) {
    if (!msg || !msg[0]) return;
    bool c = ui->color_err;
    char line[160];
    copy_single_line_utf8(line, sizeof(line), msg, strlen(msg));
    fprintf(stderr, "\n  %s↳ queued%s  %s%s%s\n",
            col(c, C_BLUE), col(c, C_RESET),
            col(c, C_ICE), line, col(c, C_RESET));
}

void ui_step_line(const UiState *ui, int step, int max_steps, uint64_t llm_ms,
                  int64_t in_tok, int64_t out_tok, size_t n_tc,
                  size_t ctx_used, size_t max_ctx, size_t dropped_turns) {
    if (!ui->tty_err) return;
    bool c = ui->color_err;
    char dbuf[24], ibuf[16], obuf[16], cu[16], cm[16], sbuf[24];
    ui_fmt_dur(llm_ms, dbuf, sizeof(dbuf));
    ui_fmt_tok(in_tok > 0 ? (uint64_t)in_tok : 0u, ibuf, sizeof(ibuf));
    ui_fmt_tok(out_tok > 0 ? (uint64_t)out_tok : 0u, obuf, sizeof(obuf));
    ui_fmt_tok(ctx_used, cu, sizeof(cu));
    ui_fmt_tok(max_ctx, cm, sizeof(cm));
    if (max_steps > 0) snprintf(sbuf, sizeof(sbuf), "%d/%d", step, max_steps);
    else snprintf(sbuf, sizeof(sbuf), "%d", step);
    size_t pct = (max_ctx > 0) ? (ctx_used * 100u) / max_ctx : 0u;
    if (pct > 100u) pct = 100u;
    const char *pcol = (pct >= 90u) ? C_ERR : (pct >= 75u ? C_WARN : C_MUTED);

    fprintf(stderr, "  %s·%s %sstep %s · llm %s · %s in / %s out · %zu tool%s · %s%sctx %s/%s (%zu%%)%s",
            col(c, C_SOFT), col(c, C_RESET),
            col(c, C_MUTED), sbuf, dbuf, ibuf, obuf,
            n_tc, n_tc == 1u ? "" : "s",
            col(c, C_RESET), col(c, pcol), cu, cm, pct, col(c, C_RESET));
    if (dropped_turns > 0) {
        fprintf(stderr, " %s· drop %zu%s", col(c, C_WARN), dropped_turns, col(c, C_RESET));
    }
    fputc('\n', stderr);
}

void ui_agy_step_meta(const UiState *ui, uint64_t llm_ms, uint64_t in_tok,
                      uint64_t out_tok, uint64_t think_tok,
                      size_t ctx_used, size_t max_ctx) {
    if (!ui->tty_err) return;
    bool c = ui->color_err;
    char dbuf[24], ibuf[16], obuf[16], tbuf[16], cu[16], cm[16];
    ui_fmt_dur(llm_ms, dbuf, sizeof(dbuf));
    ui_fmt_tok(in_tok, ibuf, sizeof(ibuf));
    ui_fmt_tok(out_tok, obuf, sizeof(obuf));
    ui_fmt_tok(think_tok, tbuf, sizeof(tbuf));
    ui_fmt_tok(ctx_used, cu, sizeof(cu));
    ui_fmt_tok(max_ctx, cm, sizeof(cm));
    size_t pct = (max_ctx > 0) ? (ctx_used * 100u) / max_ctx : 0u;
    if (pct > 100u) pct = 100u;
    const char *pcol = (pct >= 90u) ? C_ERR : (pct >= 75u ? C_WARN : C_MUTED);

    fprintf(stderr, "  %s·%s %sllm %s · %s in / %s out",
            col(c, C_SOFT), col(c, C_RESET),
            col(c, C_MUTED), dbuf, ibuf, obuf);
    if (think_tok > 0) {
        fprintf(stderr, " · %s%sthink %s%s%s",
                col(c, C_RESET), col(c, C_SOFT), tbuf, col(c, C_RESET), col(c, C_MUTED));
    }
    if (ctx_used > 0 && max_ctx > 0) {
        fprintf(stderr, " · %s%sctx %s/%s (%zu%%)%s",
                col(c, C_RESET), col(c, pcol), cu, cm, pct, col(c, C_RESET));
    } else {
        fputs(col(c, C_RESET), stderr);
    }
    fputc('\n', stderr);
}

static void fmt_img_bytes(size_t bytes, char *dst, size_t dst_cap) {
    if (bytes >= 1024u * 1024u) snprintf(dst, dst_cap, "%.1f MB", (double)bytes / (1024.0 * 1024.0));
    else if (bytes >= 1024u) snprintf(dst, dst_cap, "%.1f KB", (double)bytes / 1024.0);
    else snprintf(dst, dst_cap, "%zu B", bytes);
}

void ui_images_card(const UiState *ui, const UiImageLine *items, size_t count,
                    const char *model_label, int vision_state,
                    const char *vision_reason, bool interactive) {
    if (!items || count == 0) return;
    bool c = ui->color_err;
    const char *vmark = (vision_state == 1) ? "vision ✓" :
                        (vision_state == 2) ? "vision ✗" : "vision ?";
    const char *vcol = (vision_state == 1) ? C_OK :
                       (vision_state == 2) ? C_ERR : C_WARN;
    const char *bcol = (vision_state == 2) ? C_ERR : C_SOFT;
    char mtrim[64];
    copy_single_line_utf8(mtrim, sizeof(mtrim),
                          (model_label && model_label[0]) ? model_label : "?",
                          (model_label && model_label[0]) ? strlen(model_label) : 1u);

    fprintf(stderr, "  %s╭─%s %s%zu %s attached%s  %s·%s  %s%s%s %s(%s%s%s)%s\n",
            col(c, bcol), col(c, C_RESET),
            col(c, C_ICE), count, count == 1u ? "image" : "images", col(c, C_RESET),
            col(c, C_SOFT), col(c, C_RESET),
            col(c, vcol), vmark, col(c, C_RESET),
            col(c, C_MUTED), mtrim,
            (vision_reason && vision_reason[0]) ? " · " : "",
            (vision_reason && vision_reason[0]) ? vision_reason : "",
            col(c, C_RESET));

    for (size_t i = 0; i < count; i++) {
        const UiImageLine *it = &items[i];
        char sz[24], dims[32], ntrim[28], ptrim[52];
        fmt_img_bytes(it->bytes, sz, sizeof(sz));
        snprintf(dims, sizeof(dims), "%ux%u", it->width, it->height);
        copy_single_line_utf8(ntrim, sizeof(ntrim), it->name, strlen(it->name));
        size_t plen = strlen(it->path);
        if (plen > 48u) {
            const char *tail = it->path + (plen - 45u);
            while (*tail && ((unsigned char)*tail & 0xC0u) == 0x80u) tail++;
            snprintf(ptrim, sizeof(ptrim), "…%s", tail);
        } else {
            copy_single_line_utf8(ptrim, sizeof(ptrim), it->path, plen);
        }
        if (vision_state == 2) {
            fprintf(stderr, "  %s│%s  %s%-3s%s %s%-4s%s  %-10s  %-8s  %s%-20s%s  %s%s%s\n",
                    col(c, bcol), col(c, C_RESET),
                    col(c, C_ERR), it->id, col(c, C_RESET),
                    col(c, C_ICE), it->format, col(c, C_RESET),
                    dims, sz,
                    col(c, C_ICE), ntrim, col(c, C_RESET),
                    col(c, C_ERR), "unsupported by model", col(c, C_RESET));
        } else {
            fprintf(stderr, "  %s│%s  %s%-3s%s %s%-4s%s  %-10s  %-8s  %s%-20s%s  %s%s%s\n",
                    col(c, bcol), col(c, C_RESET),
                    col(c, C_BLUE), it->id, col(c, C_RESET),
                    col(c, C_ICE), it->format, col(c, C_RESET),
                    dims, sz,
                    col(c, C_ICE), ntrim, col(c, C_RESET),
                    col(c, C_MUTED), ptrim, col(c, C_RESET));
        }
    }
    if (interactive) {
        if (vision_state == 2) {
            fprintf(stderr, "  %s╰─%s %sswitch to a vision model (/model) or /image clear%s\n",
                    col(c, bcol), col(c, C_RESET), col(c, C_ERR), col(c, C_RESET));
        } else {
            fprintf(stderr, "  %s╰─%s %sCtrl+V paste · /image rm <n> · /image clear%s\n",
                    col(c, bcol), col(c, C_RESET), col(c, C_MUTED), col(c, C_RESET));
        }
    } else {
        fprintf(stderr, "  %s╰%s\n", col(c, bcol), col(c, C_RESET));
    }
}

/* ---- Interactive termios line editor with live '/' dropdown ---- */

static size_t utf8_cols(const char *s, size_t nbytes) {
    size_t cols = 0;
    for (size_t i = 0; i < nbytes; i++) {
        if (((unsigned char)s[i] & 0xC0u) != 0x80u) cols++;
    }
    return cols;
}

static size_t term_cols_now(const UiState *ui) {
    struct winsize ws;
    if (ioctl(STDERR_FILENO, TIOCGWINSZ, &ws) == 0 && ws.ws_col >= 16u) {
        return (size_t)ws.ws_col;
    }
    return (ui && ui->width >= 16) ? (size_t)ui->width : 80u;
}

static void draw_input_and_menu(const UiState *ui, const char *buf, size_t cursor,
                                bool menu_open, const size_t *matches, size_t nmatch,
                                size_t sel, size_t *prev_cur_row_io, size_t *prev_end_row_io) {
    bool c = ui->color_err;
    size_t cols = term_cols_now(ui);
    if (prev_cur_row_io && *prev_cur_row_io > 0) {
        fprintf(stderr, "\x1b[%zuA", *prev_cur_row_io);
    }
    /* Clear from prompt start row down through all previously wrapped lines and menu rows. */
    fprintf(stderr, "\r\x1b[J%s%szaiq%s %s❯%s %s",
            col(c, C_BOLD), col(c, C_BLUE), col(c, C_RESET),
            col(c, C_ICE), col(c, C_RESET), buf);

    const size_t prompt_cols = 7u; /* "zaiq ❯ " = 7 display columns */
    size_t total_cols = prompt_cols + utf8_cols(buf, strlen(buf));
    size_t end_row = (total_cols > 0u) ? ((total_cols - 1u) / cols) : 0u;
    size_t cur_abs = prompt_cols + utf8_cols(buf, cursor);
    size_t cur_row, cur_col;
    if (cur_abs > 0u && cur_abs == total_cols && (total_cols % cols) == 0u) {
        /* Exact right-margin deferred wrap keeps the cursor on end_row at the last column. */
        cur_row = end_row;
        cur_col = cols - 1u;
    } else {
        cur_row = cur_abs / cols;
        cur_col = cur_abs % cols;
    }

    size_t shown = 0;
    if (menu_open && nmatch > 0) {
        size_t max_show = nmatch > 8u ? 8u : nmatch;
        for (size_t i = 0; i < max_show; i++) {
            const UiCmd *cmd = &ZAIQ_CMDS[matches[i]];
            bool is_sel = (i == sel);
            fprintf(stderr, "\n%s  %s%-18s%s %s%s%s%s",
                    is_sel && c ? C_SELBG : "",
                    is_sel ? col(c, C_BOLD C_ICE) : col(c, C_BLUE),
                    cmd->usage,
                    col(c, C_RESET),
                    is_sel && c ? C_SELBG : "",
                    col(c, is_sel ? C_ICE : C_MUTED),
                    cmd->desc,
                    col(c, C_RESET));
            shown++;
        }
    }

    size_t up = shown + (end_row > cur_row ? (end_row - cur_row) : 0u);
    if (up > 0u) {
        fprintf(stderr, "\x1b[%zuA", up);
    }
    fputc('\r', stderr);
    if (cur_col > 0u) {
        fprintf(stderr, "\x1b[%zuC", cur_col);
    }
    fflush(stderr);
    if (prev_cur_row_io) *prev_cur_row_io = cur_row;
    if (prev_end_row_io) *prev_end_row_io = end_row;
}

static void set_buf_str(char *buf, size_t cap, const char *src, size_t *len, size_t *cursor) {
    size_t n = strlen(src);
    if (n >= cap) n = cap - 1u;
    memcpy(buf, src, n);
    buf[n] = '\0';
    *len = n;
    *cursor = n;
}

static int read_bracketed_paste(char *dst, size_t cap, volatile sig_atomic_t *cancel_flag) {
    if (dst && cap > 0) dst[0] = '\0';
    size_t len = 0;
    static const unsigned char END_SEQ[6] = { 0x1b, '[', '2', '0', '1', '~' };
    size_t matched = 0;
    uint64_t idle_deadline = now_mono_ns() + 2000000000ULL; /* 2s idle gap cap */
    int rc = 0;
    for (;;) {
        if (cancel_flag && *cancel_flag) { rc = -2; break; }
        uint64_t now = now_mono_ns();
        if (now >= idle_deadline) break;
        struct pollfd pfd = { .fd = STDIN_FILENO, .events = POLLIN, .revents = 0 };
        int pr = poll(&pfd, 1, 100);
        if (pr < 0) {
            if (errno == EINTR) {
                if (cancel_flag && *cancel_flag) { rc = -2; break; }
                continue;
            }
            break;
        }
        if (pr == 0) continue;
        unsigned char c = 0;
        ssize_t r = read(STDIN_FILENO, &c, 1);
        if (r < 0) {
            if (errno == EINTR) {
                if (cancel_flag && *cancel_flag) { rc = -2; break; }
                continue;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK) continue;
            break;
        }
        if (r == 0) break;
        idle_deadline = now_mono_ns() + 2000000000ULL;
        if (c == END_SEQ[matched]) {
            matched++;
            if (matched == 6u) { rc = 1; break; }
            continue;
        }
        if (matched > 0) {
            if (dst && cap > 0) {
                for (size_t i = 0; i < matched && len + 1u < cap; i++) {
                    dst[len++] = (char)END_SEQ[i];
                }
            }
            matched = (c == END_SEQ[0]) ? 1u : 0u;
            if (matched > 0) continue;
        }
        if (dst && len + 1u < cap) {
            dst[len++] = (char)c;
        }
    }
    if (dst && cap > 0) dst[len] = '\0';
    return rc;
}

int ui_readline_ex(const UiState *ui, char *out, size_t out_cap,
                   const char *initial,
                   char *paste_out, size_t paste_cap,
                   char hist[][512], size_t *hist_len,
                   volatile sig_atomic_t *cancel_flag) {
    if (!out || out_cap == 0) return -1;
    if (paste_out && paste_cap > 0) paste_out[0] = '\0';
    if (!ui->tty_in || !ui->tty_err) {
        fputs("zaiq> ", stderr);
        fflush(stderr);
        char *line = NULL;
        size_t cap = 0;
        ssize_t n = getline(&line, &cap, stdin);
        if (n < 0) {
            free(line);
            return (cancel_flag && *cancel_flag) ? -2 : -1;
        }
        while (n > 0 && (line[n - 1] == '\n' || line[n - 1] == '\r')) line[--n] = '\0';
        size_t cp = (size_t)n < out_cap - 1u ? (size_t)n : out_cap - 1u;
        memcpy(out, line, cp);
        out[cp] = '\0';
        free(line);
        return (int)cp;
    }

    if (tcgetattr(STDIN_FILENO, &g_orig_termios) != 0) return -1;
    g_termios_saved = true;
    ui_install_safety_hooks();
    struct termios raw = g_orig_termios;
    raw.c_lflag &= (tcflag_t)~(ICANON | ECHO | IEXTEN);
    raw.c_iflag &= (tcflag_t)~(IXON | ICRNL);
    raw.c_cc[VMIN]  = 1;
    raw.c_cc[VTIME] = 0;
    tcsetattr(STDIN_FILENO, TCSADRAIN, &raw);
    g_bracket_paste = 1;
    fputs("\x1b[?2004h", stderr);
    fflush(stderr);

    out[0] = '\0';
    size_t len = 0, cursor = 0;
    if (initial && initial[0]) {
        set_buf_str(out, out_cap, initial, &len, &cursor);
    }
    size_t h_idx = hist_len ? *hist_len : 0;
    bool menu_dismissed = false;
    size_t sel = 0;
    size_t prev_cur_row = 0, prev_end_row = 0;
    size_t matches[ZAIQ_CMD_COUNT] = {0};
    size_t nmatch = ui_filter_cmds(out, matches, ZAIQ_CMD_COUNT);
    int rc = 0;

    draw_input_and_menu(ui, out, cursor, nmatch > 0, matches, nmatch, sel,
                        &prev_cur_row, &prev_end_row);

    for (;;) {
        unsigned char ch = 0;
        ssize_t r = read(STDIN_FILENO, &ch, 1);
        if (r < 0) {
            if (errno == EINTR) {
                if (cancel_flag && *cancel_flag) { rc = -2; break; }
                continue;
            }
            rc = -1;
            break;
        }
        if (r == 0) { rc = -1; break; }

        if (ch == 3) { /* Ctrl+C */
            rc = -2;
            break;
        }
        if (ch == 4) { /* Ctrl+D */
            if (len == 0) { rc = -1; break; }
            continue;
        }
        if (ch == 22) { /* Ctrl+V: clipboard image paste */
            rc = UI_READ_PASTE_IMG;
            break;
        }
        if (ch == '\r' || ch == '\n') {
            if (!menu_dismissed && nmatch > 0) {
                const UiCmd *picked = &ZAIQ_CMDS[matches[sel]];
                bool exact = (strcasecmp(out, picked->cmd) == 0);
                if (!exact && picked->takes_arg) {
                    char tmp[64];
                    snprintf(tmp, sizeof(tmp), "%s ", picked->cmd);
                    set_buf_str(out, out_cap, tmp, &len, &cursor);
                    nmatch = 0;
                    draw_input_and_menu(ui, out, cursor, false, matches, 0, 0,
                                        &prev_cur_row, &prev_end_row);
                    continue;
                }
                if (!exact) {
                    set_buf_str(out, out_cap, picked->cmd, &len, &cursor);
                }
            }
            rc = (int)len;
            break;
        }
        if (ch == '\t') {
            if (!menu_dismissed && nmatch > 0) {
                const UiCmd *picked = &ZAIQ_CMDS[matches[sel]];
                char tmp[64];
                snprintf(tmp, sizeof(tmp), picked->takes_arg ? "%s " : "%s", picked->cmd);
                set_buf_str(out, out_cap, tmp, &len, &cursor);
                sel = 0;
            }
        } else if (ch == 127 || ch == 8) { /* Backspace (UTF-8 aware) */
            if (cursor > 0) {
                size_t start = cursor - 1u;
                while (start > 0 && ((unsigned char)out[start] & 0xC0u) == 0x80u) start--;
                memmove(out + start, out + cursor, len - cursor + 1u);
                len -= (cursor - start);
                cursor = start;
                menu_dismissed = false;
                sel = 0;
            }
        } else if (ch == 1) { /* Ctrl+A (Home) */
            cursor = 0;
        } else if (ch == 5) { /* Ctrl+E (End) */
            cursor = len;
        } else if (ch == 21) { /* Ctrl+U (clear line) */
            out[0] = '\0'; len = 0; cursor = 0;
            menu_dismissed = false; sel = 0;
        } else if (ch == 27) { /* Escape / ANSI arrow sequences */
            struct termios nb = raw;
            nb.c_cc[VMIN] = 0;
            nb.c_cc[VTIME] = 1; /* 100 ms distinguishing bare Esc vs sequence */
            tcsetattr(STDIN_FILENO, TCSANOW, &nb);
            unsigned char s1 = 0, s2 = 0;
            ssize_t r1 = read(STDIN_FILENO, &s1, 1);
            if (r1 < 0 && errno == EINTR && cancel_flag && *cancel_flag) {
                tcsetattr(STDIN_FILENO, TCSANOW, &raw);
                rc = -2;
                break;
            }
            if (r1 == 1 && s1 == '[') {
                ssize_t r2 = read(STDIN_FILENO, &s2, 1);
                if (r2 == 1) {
                    if (s2 == 'A') { /* Up */
                        if (!menu_dismissed && nmatch > 0) {
                            sel = (sel == 0) ? (nmatch > 8u ? 7u : nmatch - 1u) : (sel - 1u);
                        } else if (hist && hist_len && h_idx > 0) {
                            h_idx--;
                            set_buf_str(out, out_cap, hist[h_idx], &len, &cursor);
                        }
                    } else if (s2 == 'B') { /* Down */
                        if (!menu_dismissed && nmatch > 0) {
                            size_t cap_show = nmatch > 8u ? 8u : nmatch;
                            sel = (sel + 1u) % cap_show;
                        } else if (hist && hist_len && h_idx < *hist_len) {
                            h_idx++;
                            if (h_idx == *hist_len) {
                                out[0] = '\0'; len = 0; cursor = 0;
                            } else {
                                set_buf_str(out, out_cap, hist[h_idx], &len, &cursor);
                            }
                        }
                    } else if (s2 == 'C') { /* Right */
                        if (cursor < len) {
                            cursor++;
                            while (cursor < len && ((unsigned char)out[cursor] & 0xC0u) == 0x80u) cursor++;
                        }
                    } else if (s2 == 'D') { /* Left */
                        if (cursor > 0) {
                            cursor--;
                            while (cursor > 0 && ((unsigned char)out[cursor] & 0xC0u) == 0x80u) cursor--;
                        }
                    } else if (s2 == 'H') { cursor = 0; }
                    else if (s2 == 'F')   { cursor = len; }
                    else if (s2 == '3') { /* Delete (\x1b[3~) */
                        unsigned char tilde = 0;
                        if (read(STDIN_FILENO, &tilde, 1) == 1 && tilde == '~' && cursor < len) {
                            size_t end = cursor + 1u;
                            while (end < len && ((unsigned char)out[end] & 0xC0u) == 0x80u) end++;
                            memmove(out + cursor, out + end, len - end + 1u);
                            len -= (end - cursor);
                        }
                    } else if (s2 == '2') { /* Bracketed paste (\x1b[200~...\x1b[201~) */
                        unsigned char p0 = 0, p1 = 0, p2 = 0;
                        if (read(STDIN_FILENO, &p0, 1) == 1 && p0 == '0' &&
                            read(STDIN_FILENO, &p1, 1) == 1 && p1 == '0' &&
                            read(STDIN_FILENO, &p2, 1) == 1 && p2 == '~') {
                            char ptmp[4096];
                            char *pdst = (paste_out && paste_cap > 0) ? paste_out : ptmp;
                            size_t pcap = (paste_out && paste_cap > 0) ? paste_cap : sizeof(ptmp);
                            memset(pdst, 0, pcap);
                            int prc = read_bracketed_paste(pdst, pcap, cancel_flag);
                            if (prc == -2) {
                                tcsetattr(STDIN_FILENO, TCSANOW, &raw);
                                rc = -2;
                                break;
                            }
                            if (paste_out && paste_cap > 0) {
                                tcsetattr(STDIN_FILENO, TCSANOW, &raw);
                                rc = UI_READ_PASTED_PATH;
                                break;
                            }
                            for (size_t pi = 0; pdst[pi] && len + 1u < out_cap; pi++) {
                                char pch = (pdst[pi] == '\r' || pdst[pi] == '\n') ? ' ' : pdst[pi];
                                if ((unsigned char)pch >= 0x20u) {
                                    memmove(out + cursor + 1u, out + cursor, len - cursor + 1u);
                                    out[cursor++] = pch;
                                    len++;
                                }
                            }
                        }
                    }
                }
            } else {
                menu_dismissed = true;
            }
            tcsetattr(STDIN_FILENO, TCSANOW, &raw);
        } else if (ch >= 0x20u) {
            if (len + 1u < out_cap) {
                memmove(out + cursor + 1u, out + cursor, len - cursor + 1u);
                out[cursor++] = (char)ch;
                len++;
                menu_dismissed = false;
                sel = 0;
            }
        }

        nmatch = menu_dismissed ? 0 : ui_filter_cmds(out, matches, ZAIQ_CMD_COUNT);
        if (sel >= nmatch || sel >= 8u) sel = 0;
        draw_input_and_menu(ui, out, cursor, !menu_dismissed && nmatch > 0, matches, nmatch, sel,
                            &prev_cur_row, &prev_end_row);
    }

    /* Clear any open menu rows and advance cleanly unless returning to redraw paste. */
    if (g_bracket_paste) {
        fputs("\x1b[?2004l", stderr);
        g_bracket_paste = false;
    }
    if (rc == UI_READ_PASTE_IMG || rc == UI_READ_PASTED_PATH) {
        if (prev_cur_row > 0u) fprintf(stderr, "\x1b[%zuA", prev_cur_row);
        fputs("\r\x1b[J", stderr);
    } else {
        if (prev_end_row > prev_cur_row) {
            fprintf(stderr, "\x1b[%zuB", prev_end_row - prev_cur_row);
        }
        fputs("\r\n\x1b[J", stderr);
    }
    fflush(stderr);
    tcsetattr(STDIN_FILENO, TCSADRAIN, &g_orig_termios);
    g_termios_saved = false;

    if (rc > 0 && hist && hist_len) {
        if (*hist_len == 0 || strcmp(hist[*hist_len - 1u], out) != 0) {
            if (*hist_len < 64u) {
                copy_single_line_utf8(hist[*hist_len], 512u, out, len);
                (*hist_len)++;
            } else {
                memmove(hist[0], hist[1], 63u * 512u);
                copy_single_line_utf8(hist[63], 512u, out, len);
            }
        }
    }
    return rc;
}

int ui_readline(const UiState *ui, char *out, size_t out_cap,
                const char *initial,
                char hist[][512], size_t *hist_len,
                volatile sig_atomic_t *cancel_flag) {
    return ui_readline_ex(ui, out, out_cap, initial, NULL, 0u, hist, hist_len, cancel_flag);
}

static void draw_select_menu(const UiState *ui, const char *title,
                             const char *const *labels, const char *const *descs,
                             size_t count, size_t sel, size_t scroll, size_t vis) {
    bool c = ui->color_err;
    fputs("\r\x1b[J", stderr);
    fprintf(stderr, "  %s%s%s  %s(↑/↓ select · Enter apply · Esc cancel)%s\n",
            col(c, C_BLUE), title ? title : "Select", col(c, C_RESET),
            col(c, C_MUTED), col(c, C_RESET));
    for (size_t i = 0; i < vis; i++) {
        size_t idx = scroll + i;
        if (idx >= count) break;
        const char *lbl = labels[idx] ? labels[idx] : "";
        const char *dsc = (descs && descs[idx]) ? descs[idx] : "";
        if (idx == sel) {
            fprintf(stderr, "  %s%s▸ %-30s %s%s\n",
                    col(c, C_SELBG), col(c, C_ICE), lbl, dsc, col(c, C_RESET));
        } else {
            fprintf(stderr, "  %s  %-30s %s%s%s\n",
                    col(c, C_BLUE), lbl, col(c, C_MUTED), dsc, col(c, C_RESET));
        }
    }
    fprintf(stderr, "\x1b[%zuA", vis + 1u);
    fflush(stderr);
}

int ui_select_menu(const UiState *ui, const char *title,
                   const char *const *labels, const char *const *descs,
                   size_t count, size_t initial_idx,
                   volatile sig_atomic_t *cancel_flag) {
    if (!ui || !labels || count == 0 || !ui->tty_in || !ui->tty_err) return -1;
    ui_install_safety_hooks();
    if (!g_termios_saved && tcgetattr(STDIN_FILENO, &g_orig_termios) != 0) return -1;
    g_termios_saved = true;

    struct termios raw = g_orig_termios;
    raw.c_lflag &= (tcflag_t)~(ICANON | ECHO | IEXTEN);
    raw.c_iflag &= (tcflag_t)~(IXON | ICRNL);
    raw.c_cc[VMIN]  = 1;
    raw.c_cc[VTIME] = 0;
    if (tcsetattr(STDIN_FILENO, TCSADRAIN, &raw) != 0) {
        g_termios_saved = false;
        return -1;
    }

    size_t sel = (initial_idx < count) ? initial_idx : 0u;
    size_t vis = count < 10u ? count : 10u;
    size_t scroll = 0u;
    if (sel >= vis) scroll = sel - vis + 1u;

    fputs("\x1b[?25l", stderr);
    g_cursor_hidden = true;
    draw_select_menu(ui, title, labels, descs, count, sel, scroll, vis);

    int rc = -1;
    for (;;) {
        unsigned char ch = 0;
        ssize_t got = read(STDIN_FILENO, &ch, 1);
        if (got < 0) {
            if (errno == EINTR && cancel_flag && *cancel_flag) { rc = -2; break; }
            if (errno == EINTR) continue;
            rc = -1;
            break;
        }
        if (got == 0) { rc = -1; break; }
        if (ch == 3) { rc = -2; break; }
        if (ch == 'q' || ch == 'Q') { rc = -1; break; }
        if (ch == '\r' || ch == '\n') { rc = (int)sel; break; }
        if (ch == 'k' || ch == 'K') {
            sel = (sel == 0) ? (count - 1u) : (sel - 1u);
        } else if (ch == 'j' || ch == 'J') {
            sel = (sel + 1u) % count;
        } else if (ch == 27) {
            struct termios nb = raw;
            nb.c_cc[VMIN] = 0;
            nb.c_cc[VTIME] = 1;
            tcsetattr(STDIN_FILENO, TCSANOW, &nb);
            unsigned char s1 = 0, s2 = 0;
            ssize_t r1 = read(STDIN_FILENO, &s1, 1);
            if (r1 < 0 && errno == EINTR && cancel_flag && *cancel_flag) {
                tcsetattr(STDIN_FILENO, TCSANOW, &raw);
                rc = -2;
                break;
            }
            if (r1 == 1 && s1 == '[' && read(STDIN_FILENO, &s2, 1) == 1) {
                if (s2 == 'A') sel = (sel == 0) ? (count - 1u) : (sel - 1u);
                else if (s2 == 'B') sel = (sel + 1u) % count;
                else if (s2 == 'H') sel = 0u;
                else if (s2 == 'F') sel = count - 1u;
            } else {
                tcsetattr(STDIN_FILENO, TCSANOW, &raw);
                rc = -1;
                break;
            }
            tcsetattr(STDIN_FILENO, TCSANOW, &raw);
        }
        if (sel < scroll) scroll = sel;
        if (sel >= scroll + vis) scroll = sel - vis + 1u;
        draw_select_menu(ui, title, labels, descs, count, sel, scroll, vis);
    }

    fputs("\r\x1b[J\x1b[?25h", stderr);
    fflush(stderr);
    g_cursor_hidden = false;
    tcsetattr(STDIN_FILENO, TCSADRAIN, &g_orig_termios);
    g_termios_saved = false;
    return rc;
}

static void ui_zero_bytes(void *p, size_t n) {
    volatile unsigned char *vp = (volatile unsigned char *)p;
    while (n--) *vp++ = 0;
}

bool ui_read_secret(const UiState *ui, const char *prompt, char *out, size_t out_cap,
                    volatile sig_atomic_t *cancel_flag) {
    if (!out || out_cap < 2u) return false;
    out[0] = '\0';

    if (!ui || !ui->tty_in || !ui->tty_err) {
        char *line = NULL;
        size_t cap = 0;
        ssize_t n = getline(&line, &cap, stdin);
        if (n < 0) {
            if (line) { ui_zero_bytes(line, cap); free(line); }
            return false;
        }
        size_t s = 0, e = (size_t)n;
        while (e > s && (line[e - 1u] == '\n' || line[e - 1u] == '\r' ||
                         line[e - 1u] == ' '  || line[e - 1u] == '\t')) e--;
        while (s < e && (line[s] == ' ' || line[s] == '\t')) s++;
        size_t len = e - s;
        if (len >= out_cap) {
            ui_zero_bytes(line, cap);
            free(line);
            return false;
        }
        if (len > 0) memcpy(out, line + s, len);
        out[len] = '\0';
        ui_zero_bytes(line, cap);
        free(line);
        return len > 0;
    }

    ui_install_safety_hooks();
    if (!g_termios_saved && tcgetattr(STDIN_FILENO, &g_orig_termios) != 0) return false;
    g_termios_saved = true;

    struct termios raw = g_orig_termios;
    raw.c_lflag &= (tcflag_t)~(ICANON | ECHO | IEXTEN);
    raw.c_iflag &= (tcflag_t)~(IXON | ICRNL);
    raw.c_cc[VMIN]  = 1;
    raw.c_cc[VTIME] = 0;
    if (tcsetattr(STDIN_FILENO, TCSADRAIN, &raw) != 0) {
        g_termios_saved = false;
        return false;
    }

    bool c = ui->color_err;
    fprintf(stderr, "  %s%s%s: ", col(c, C_BLUE), prompt ? prompt : "API key", col(c, C_RESET));
    fflush(stderr);

    size_t len = 0;
    bool ok = false;
    bool overflow = false;
    for (;;) {
        if (cancel_flag && *cancel_flag) break;
        unsigned char ch = 0;
        ssize_t got = read(STDIN_FILENO, &ch, 1);
        if (got < 0) {
            if (errno == EINTR) {
                if (cancel_flag && *cancel_flag) break;
                continue;
            }
            break;
        }
        if (got == 0) break;
        if (ch == 3 || ch == 4) break; /* Ctrl+C / Ctrl+D */
        if (ch == '\r' || ch == '\n') { ok = !overflow; break; }
        if (ch == 127 || ch == 8) {
            if (len > 0) {
                out[--len] = '\0';
                fputs("\b \b", stderr);
                fflush(stderr);
            }
            continue;
        }
        if (ch == 21) { /* Ctrl+U clear */
            while (len > 0) {
                out[--len] = '\0';
                fputs("\b \b", stderr);
            }
            overflow = false;
            fflush(stderr);
            continue;
        }
        if (ch == 27) { /* Drain escape sequence (e.g. accidental arrow or bracketed paste) */
            struct termios nb = raw;
            nb.c_cc[VMIN] = 0;
            nb.c_cc[VTIME] = 1;
            tcsetattr(STDIN_FILENO, TCSANOW, &nb);
            unsigned char s1 = 0;
            ssize_t r1 = read(STDIN_FILENO, &s1, 1);
            if (r1 < 0 && errno == EINTR && cancel_flag && *cancel_flag) {
                tcsetattr(STDIN_FILENO, TCSANOW, &raw);
                break;
            }
            if (r1 == 1 && s1 == '[') {
                unsigned char seq = 0;
                for (int k = 0; k < 8 && read(STDIN_FILENO, &seq, 1) == 1; k++) {
                    if (seq >= 0x40u && seq <= 0x7eu) break;
                }
            }
            tcsetattr(STDIN_FILENO, TCSANOW, &raw);
            continue;
        }
        if (ch >= 0x20u && ch < 0x7fu) {
            if (len + 1u < out_cap) {
                out[len++] = (char)ch;
                out[len] = '\0';
                fputc('*', stderr);
                fflush(stderr);
            } else {
                overflow = true;
            }
        }
    }

    fputc('\n', stderr);
    fflush(stderr);
    tcsetattr(STDIN_FILENO, TCSADRAIN, &g_orig_termios);
    g_termios_saved = false;

    if (!ok) {
        ui_zero_bytes(out, out_cap);
        return false;
    }
    /* Trim surrounding spaces from accidental clipboard padding. */
    size_t s = 0, e = len;
    while (e > s && (out[e - 1u] == ' ' || out[e - 1u] == '\t')) e--;
    while (s < e && (out[s] == ' ' || out[s] == '\t')) s++;
    size_t trimmed = e - s;
    if (s > 0 && trimmed > 0) memmove(out, out + s, trimmed);
    out[trimmed] = '\0';
    if (trimmed < out_cap) ui_zero_bytes(out + trimmed + 1u, out_cap - trimmed - 1u);
    return trimmed > 0;
}

/* ---- Formatting & visual components ---- */

static const char *strip_cwd_path(const char *cwd, const char *p) {
    if (!cwd || !cwd[0] || !p) return p;
    size_t clen = strlen(cwd);
    if (strncmp(p, cwd, clen) == 0) {
        if (p[clen] == '/') return p + clen + 1u;
        if (p[clen] == '\0') return ".";
    }
    return p;
}

static const char *strip_cwd_cd(const char *cwd, const char *cmd) {
    if (!cwd || !cwd[0] || !cmd) return cmd;
    while (*cmd == ' ' || *cmd == '\t') cmd++;
    if (strncmp(cmd, "cd ", 3) != 0) return cmd;
    const char *p = cmd + 3;
    char q = 0;
    if (*p == '\'' || *p == '"') { q = *p; p++; }
    size_t clen = strlen(cwd);
    if (strncmp(p, cwd, clen) != 0) return cmd;
    p += clen;
    if (*p == '/') p++;
    if (q) {
        if (*p != q) return cmd;
        p++;
    }
    while (*p == ' ' || *p == '\t') p++;
    if (strncmp(p, "&&", 2) == 0) p += 2;
    else if (*p == ';') p += 1;
    else return cmd;
    while (*p == ' ' || *p == '\t') p++;
    return *p ? p : cmd;
}

void ui_tool_arg_preview(const UiState *ui, const char *tool_name,
                         const char *args_json, size_t args_len,
                         char *dst, size_t dst_cap) {
    if (!dst || dst_cap == 0) return;
    dst[0] = '\0';
    if (!args_json || args_len == 0) return;

    Arena a;
    arena_init(&a, 4096u);
    const JsonVal *v = json_parse(args_json, args_len, &a, NULL);
    if (!v || v->type != JSON_OBJ) {
        arena_free(&a);
        return;
    }

    const char *cwd = ui ? ui->cwd : "";
    char raw[256];
    raw[0] = '\0';
    if (strcmp(tool_name, "read_range") == 0) {
        const char *p = strip_cwd_path(cwd, json_get_str(v, "path", ""));
        int s = (int)json_get_i64(v, "start_line", 1);
        int e = (int)json_get_i64(v, "end_line", 0);
        if (e > 0) snprintf(raw, sizeof(raw), "%s (%d-%d)", p, s, e);
        else snprintf(raw, sizeof(raw), "%s", p);
    } else if (strcmp(tool_name, "write_atomic") == 0 || strcmp(tool_name, "odd_log") == 0) {
        snprintf(raw, sizeof(raw), "%s", strip_cwd_path(cwd, json_get_str(v, "path", "")));
    } else if (strcmp(tool_name, "shell_exec") == 0) {
        snprintf(raw, sizeof(raw), "%s", strip_cwd_cd(cwd, json_get_str(v, "command", "")));
    } else if (strcmp(tool_name, "mem_put") == 0) {
        const char *k = json_get_str(v, "key", "");
        const char *t = json_get_str(v, "title", "");
        snprintf(raw, sizeof(raw), "%s", k[0] ? k : t);
    } else if (strcmp(tool_name, "mem_find") == 0) {
        snprintf(raw, sizeof(raw), "\"%s\"", json_get_str(v, "query", ""));
    } else if (strcmp(tool_name, "mem_get") == 0) {
        snprintf(raw, sizeof(raw), "M%lld", (long long)json_get_i64(v, "id", 0));
    } else if (strcmp(tool_name, "blob_get") == 0) {
        snprintf(raw, sizeof(raw), "B%lld @%lld",
                 (long long)json_get_i64(v, "id", 0),
                 (long long)json_get_i64(v, "offset", 0));
    } else if (strcmp(tool_name, "goal_done") == 0) {
        snprintf(raw, sizeof(raw), "%s", json_get_str(v, "summary", ""));
    } else if (strcmp(tool_name, "goal_blocked") == 0) {
        snprintf(raw, sizeof(raw), "%s", json_get_str(v, "reason", ""));
    } else if (strcmp(tool_name, "skill_find") == 0) {
        snprintf(raw, sizeof(raw), "\"%s\"", json_get_str(v, "query", ""));
    } else if (strcmp(tool_name, "skill_read") == 0) {
        snprintf(raw, sizeof(raw), "%s", json_get_str(v, "name", ""));
    } else if (strcmp(tool_name, "mcp_list") == 0) {
        const char *sv = json_get_str(v, "server", "");
        const char *q  = json_get_str(v, "query", "");
        if (sv[0] && q[0]) snprintf(raw, sizeof(raw), "%s \"%s\"", sv, q);
        else if (sv[0]) snprintf(raw, sizeof(raw), "%s", sv);
        else if (q[0]) snprintf(raw, sizeof(raw), "\"%s\"", q);
    } else if (strcmp(tool_name, "mcp_call") == 0) {
        const char *sv = json_get_str(v, "server", "");
        const char *tl = json_get_str(v, "tool", "");
        snprintf(raw, sizeof(raw), "%s::%s", sv, tl);
    } else if (strcmp(tool_name, "web_search") == 0 || strcmp(tool_name, "web_research") == 0) {
        snprintf(raw, sizeof(raw), "\"%s\"", json_get_str(v, "query", ""));
    } else if (strcmp(tool_name, "web_scrape") == 0 || strcmp(tool_name, "web_open") == 0) {
        snprintf(raw, sizeof(raw), "%s", json_get_str(v, "url", ""));
    } else if (strcmp(tool_name, "web_act") == 0) {
        const char *ac = json_get_str(v, "action", "");
        const char *rf = json_get_str(v, "ref", "");
        const char *tx = json_get_str(v, "text", "");
        if (rf[0] && tx[0]) snprintf(raw, sizeof(raw), "%s %s \"%s\"", ac, rf, tx);
        else if (rf[0]) snprintf(raw, sizeof(raw), "%s %s", ac, rf);
        else snprintf(raw, sizeof(raw), "%s", ac);
    } else if (strcmp(tool_name, "graph_find") == 0 || strcmp(tool_name, "graph_refs") == 0) {
        snprintf(raw, sizeof(raw), "%s", json_get_str(v, "symbol", ""));
    } else if (strcmp(tool_name, "graph_map") == 0) {
        const char *d = json_get_str(v, "dir", "");
        snprintf(raw, sizeof(raw), "%s", d[0] ? d : ".");
    } else if (strcmp(tool_name, "docs_lookup") == 0) {
        const char *lb = json_get_str(v, "library", "");
        const char *q  = json_get_str(v, "query", "");
        snprintf(raw, sizeof(raw), "%s \"%s\"", lb, q);
    } else if (strcmp(tool_name, "odd_state") == 0) {
        snprintf(raw, sizeof(raw), "%s", json_get_str(v, "action", "status"));
    }

    size_t n = copy_single_line_utf8(dst, dst_cap, raw, strlen(raw));
    if (strlen(raw) > n && dst_cap > 4) {
        dst[dst_cap - 4u] = '.';
        dst[dst_cap - 3u] = '.';
        dst[dst_cap - 2u] = '.';
        dst[dst_cap - 1u] = '\0';
    }
    arena_free(&a);
}

static void print_rule(const UiState *ui, const char *left, const char *fill, const char *right) {
    bool c = ui->color_err;
    int inner = ui->width - 2;
    fputs(col(c, C_SOFT), stderr);
    fputs(left, stderr);
    for (int i = 0; i < inner; i++) fputs(fill, stderr);
    fputs(right, stderr);
    fputs(col(c, C_RESET), stderr);
    fputc('\n', stderr);
}

static void print_box_line(const UiState *ui, const char *text_visible, const char *text_styled) {
    bool c = ui->color_err;
    int inner = ui->width - 2;
    int cols = (int)utf8_cols(text_visible, strlen(text_visible));
    int pad = inner - cols;
    if (pad < 0) pad = 0;
    fprintf(stderr, "%s│%s%s%*s%s│%s\n",
            col(c, C_SOFT), col(c, C_RESET),
            text_styled, pad, "",
            col(c, C_SOFT), col(c, C_RESET));
}

void ui_banner(const UiState *ui, const char *provider, const char *model,
               const char *store_dir, size_t max_ctx, size_t max_wm,
               int max_steps, const char *odd_path, bool has_prior_session) {
    bool c = ui->color_err;
    char cbuf[16], wbuf[16];
    ui_fmt_tok(max_ctx, cbuf, sizeof(cbuf));
    ui_fmt_tok(max_wm, wbuf, sizeof(wbuf));

    const char *prov = (provider && provider[0]) ? provider : "agy";
    char l1_vis[128], l1_sty[256];
    snprintf(l1_vis, sizeof(l1_vis), "  ZaiQ · v" ZAIQ_VERSION "   %s · yolo · live steer", prov);
    snprintf(l1_sty, sizeof(l1_sty), "  %s%sZaiQ%s %s· v" ZAIQ_VERSION "%s   %s%s%s %s· yolo · live steer%s",
             col(c, C_BOLD), col(c, C_ICE), col(c, C_RESET),
             col(c, C_BLUE), col(c, C_RESET),
             col(c, C_ICE), prov, col(c, C_RESET),
             col(c, C_MUTED), col(c, C_RESET));

    char mtrim[52];
    copy_single_line_utf8(mtrim, sizeof(mtrim), model ? model : "?", model ? strlen(model) : 1u);
    char l2_vis[128], l2_sty[256];
    snprintf(l2_vis, sizeof(l2_vis), "  model   %s", mtrim);
    snprintf(l2_sty, sizeof(l2_sty), "  %smodel%s   %s%s%s",
             col(c, C_BLUE), col(c, C_RESET),
             col(c, C_ICE), mtrim, col(c, C_RESET));

    char strim[20];
    copy_single_line_utf8(strim, sizeof(strim), store_dir ? store_dir : ".zaiq",
                          store_dir ? strlen(store_dir) : 5u);
    char sbuf[16];
    if (max_steps > 0) snprintf(sbuf, sizeof(sbuf), "%d", max_steps);
    else strcpy(sbuf, "∞");
    char l3_vis[128], l3_sty[256];
    snprintf(l3_vis, sizeof(l3_vis), "  store   %s  ·  ctx ≤ %s  ·  wm ≤ %s  ·  steps %s",
             strim, cbuf, wbuf, sbuf);
    snprintf(l3_sty, sizeof(l3_sty),
             "  %sstore%s   %s%s%s  %s·%s  ctx ≤ %s%s%s  %s·%s  wm ≤ %s%s%s  %s·%s  steps %s%s%s",
             col(c, C_BLUE), col(c, C_RESET),
             col(c, C_MUTED), strim, col(c, C_RESET),
             col(c, C_SOFT), col(c, C_RESET),
             col(c, C_ICE), cbuf, col(c, C_RESET),
             col(c, C_SOFT), col(c, C_RESET),
             col(c, C_ICE), wbuf, col(c, C_RESET),
             col(c, C_SOFT), col(c, C_RESET),
             col(c, C_ICE), sbuf, col(c, C_RESET));

    print_rule(ui, "╭", "─", "╮");
    print_box_line(ui, l1_vis, l1_sty);
    print_box_line(ui, l2_vis, l2_sty);
    print_box_line(ui, l3_vis, l3_sty);
    {
        char dtrim[28], gtrim[28];
        const char *bn = cwd_basename(ui->cwd);
        copy_single_line_utf8(dtrim, sizeof(dtrim), bn, strlen(bn));
        char le_vis[128], le_sty[256];
        if (ui->git_branch[0]) {
            copy_single_line_utf8(gtrim, sizeof(gtrim), ui->git_branch, strlen(ui->git_branch));
            snprintf(le_vis, sizeof(le_vis), "  env     %s  ·  git %s", dtrim, gtrim);
            snprintf(le_sty, sizeof(le_sty), "  %senv%s     %s%s%s  %s·%s  git %s%s%s",
                     col(c, C_BLUE), col(c, C_RESET),
                     col(c, C_ICE), dtrim, col(c, C_RESET),
                     col(c, C_SOFT), col(c, C_RESET),
                     col(c, C_MUTED), gtrim, col(c, C_RESET));
        } else {
            snprintf(le_vis, sizeof(le_vis), "  env     %s", dtrim);
            snprintf(le_sty, sizeof(le_sty), "  %senv%s     %s%s%s",
                     col(c, C_BLUE), col(c, C_RESET),
                     col(c, C_ICE), dtrim, col(c, C_RESET));
        }
        print_box_line(ui, le_vis, le_sty);
    }
    if (odd_path && odd_path[0]) {
        char otrim[52];
        copy_single_line_utf8(otrim, sizeof(otrim), odd_path, strlen(odd_path));
        char l4_vis[128], l4_sty[256];
        snprintf(l4_vis, sizeof(l4_vis), "  odd     %s", otrim);
        snprintf(l4_sty, sizeof(l4_sty), "  %sodd%s     %s%s%s",
                 col(c, C_BLUE), col(c, C_RESET),
                 col(c, C_MUTED), otrim, col(c, C_RESET));
        print_box_line(ui, l4_vis, l4_sty);
    }
    print_rule(ui, "╰", "─", "╯");

    fprintf(stderr, "  %stype %s/%s%s for commands · Ctrl+V paste image · type mid-run to steer · Ctrl+C cancel%s\n",
            col(c, C_MUTED), col(c, C_BLUE), col(c, C_RESET),
            col(c, C_MUTED), col(c, C_RESET));
    if (has_prior_session) {
        fprintf(stderr, "  %s·%s %sprevious session found · type %s/resume%s%s to load it%s\n",
                col(c, C_BLUE), col(c, C_RESET),
                col(c, C_MUTED), col(c, C_ICE), col(c, C_RESET),
                col(c, C_MUTED), col(c, C_RESET));
    }
    fputc('\n', stderr);
}

void ui_help(const UiState *ui) {
    bool c = ui->color_out;
    fputc('\n', stdout);
    for (size_t i = 0; i < ZAIQ_CMD_COUNT; i++) {
        printf("  %s%-18s%s  %s%s%s\n",
               col(c, C_BLUE), ZAIQ_CMDS[i].usage, col(c, C_RESET),
               col(c, C_MUTED), ZAIQ_CMDS[i].desc, col(c, C_RESET));
    }
    fputc('\n', stdout);
}

void ui_prompt_status_ex(const UiState *ui, const char *provider,
                         const char *model, const char *effort,
                         size_t ctx_used, size_t max_ctx,
                         size_t wm_used, size_t max_wm, uint32_t mem_cnt,
                         uint64_t tok_tot) {
    if (!ui->tty_err) return;
    bool c = ui->color_err;
    char cu[16], cm[16], wu[16], wm[16], tt[16];
    ui_fmt_tok(ctx_used, cu, sizeof(cu));
    ui_fmt_tok(max_ctx, cm, sizeof(cm));
    ui_fmt_tok(wm_used, wu, sizeof(wu));
    ui_fmt_tok(max_wm, wm, sizeof(wm));
    ui_fmt_tok(tok_tot, tt, sizeof(tt));

    fprintf(stderr, "%s─%s ", col(c, C_SOFT), col(c, C_RESET));
    if (model && model[0]) {
        char mtrim[44];
        copy_single_line_utf8(mtrim, sizeof(mtrim), model, strlen(model));
        if (provider && provider[0] && strcmp(provider, "agy") != 0) {
            fprintf(stderr, "%s%s/%s%s", col(c, C_BLUE), provider, mtrim, col(c, C_RESET));
        } else {
            fprintf(stderr, "%s%s%s", col(c, C_BLUE), mtrim, col(c, C_RESET));
        }
        if (effort && effort[0]) {
            fprintf(stderr, " %s(%s)%s", col(c, C_SOFT), effort, col(c, C_RESET));
        }
        fprintf(stderr, " %s·%s ", col(c, C_SOFT), col(c, C_RESET));
    }
    fprintf(stderr, "%sctx %s/%s · wm %s/%s · mem %u · tok %s%s\n",
            col(c, C_MUTED), cu, cm, wu, wm, mem_cnt, tt, col(c, C_RESET));
    fflush(stderr);
}

void ui_prompt_status(const UiState *ui, size_t ctx_used, size_t max_ctx,
                      size_t wm_used, size_t max_wm, uint32_t mem_cnt,
                      uint64_t tok_tot) {
    ui_prompt_status_ex(ui, NULL, NULL, NULL, ctx_used, max_ctx, wm_used, max_wm, mem_cnt, tok_tot);
}

void ui_subagent_progress(const UiState *ui, const char *const *names,
                          const int *states, const uint64_t *elapsed_ms,
                          size_t n, uint64_t batch_ms, size_t frame) {
    if (!ui || !ui->tty_err || !names || !states || !elapsed_ms || n == 0) return;
    static const char *frames[] = { "⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏" };
    const char *sp = frames[frame % (sizeof(frames) / sizeof(frames[0]))];
    bool c = ui->color_err;
    size_t done = 0;
    for (size_t i = 0; i < n; i++) {
        if (states[i] >= 2) done++;
    }
    char bbuf[24];
    ui_fmt_dur(batch_ms, bbuf, sizeof(bbuf));
    char hdr[64];
    snprintf(hdr, sizeof(hdr), "  %s agents (%zu/%zu) %s", sp, done, n, bbuf);
    size_t max_cols = term_cols_now(ui);
    if (max_cols > 4u) max_cols -= 2u;
    size_t used_cols = disp_cols(hdr);
    fprintf(stderr, "\r\x1b[2K  %s%s%s %sagents (%zu/%zu)%s %s%s%s",
            col(c, C_BLUE), sp, col(c, C_RESET),
            col(c, C_ICE), done, n, col(c, C_RESET),
            col(c, C_MUTED), bbuf, col(c, C_RESET));

    size_t shown = 0;
    for (size_t i = 0; i < n; i++) {
        const char *ic = "·";
        const char *ic_col = C_MUTED;
        if (states[i] == 1)      { ic = sp;  ic_col = C_BLUE; }
        else if (states[i] == 2) { ic = "✓"; ic_col = C_OK; }
        else if (states[i] == 3) { ic = "✗"; ic_col = C_ERR; }
        else if (states[i] >= 4) { ic = "!"; ic_col = C_WARN; }
        char dbuf[20], ntrim[16], seg[64];
        ui_fmt_dur(elapsed_ms[i], dbuf, sizeof(dbuf));
        copy_single_line_utf8(ntrim, sizeof(ntrim), names[i] ? names[i] : "w",
                              names[i] ? strlen(names[i]) : 1u);
        snprintf(seg, sizeof(seg), " · %s %s %s", ic, ntrim, dbuf);
        size_t sc = disp_cols(seg);
        if (used_cols + sc + (i + 1u < n ? 5u : 0u) > max_cols) break;
        fprintf(stderr, " %s·%s %s%s%s %s%s%s %s%s%s",
                col(c, C_SOFT), col(c, C_RESET),
                col(c, ic_col), ic, col(c, C_RESET),
                col(c, C_ICE), ntrim, col(c, C_RESET),
                col(c, C_MUTED), dbuf, col(c, C_RESET));
        used_cols += sc;
        shown++;
    }
    if (n > shown) {
        fprintf(stderr, " %s+%zu%s", col(c, C_MUTED), n - shown, col(c, C_RESET));
    }
    fflush(stderr);
}

void ui_subagent_clear_progress(const UiState *ui) {
    if (!ui || !ui->tty_err) return;
    fputs("\r\x1b[2K", stderr);
    fflush(stderr);
}

void ui_subagent_card(const UiState *ui, const char *name, const char *model,
                      int state, uint64_t dt_ms, uint64_t mem_id, uint64_t blob_id,
                      const char *preview, const char *err) {
    if (!ui) return;
    bool c = ui->color_err;
    const char *mark = (state == 2) ? "✓" : (state >= 4 ? "!" : "✗");
    const char *mcol = (state == 2) ? C_OK : (state >= 4 ? C_WARN : C_ERR);
    char dbuf[24], ntrim[24], mtrim[36];
    ui_fmt_dur(dt_ms, dbuf, sizeof(dbuf));
    copy_single_line_utf8(ntrim, sizeof(ntrim), name ? name : "w", name ? strlen(name) : 1u);
    copy_single_line_utf8(mtrim, sizeof(mtrim), model ? model : "", model ? strlen(model) : 0u);

    fprintf(stderr, "  %s▸%s %s%-14s%s",
            col(c, C_BLUE), col(c, C_RESET),
            col(c, C_ICE), ntrim, col(c, C_RESET));
    if (mtrim[0]) {
        fprintf(stderr, " %s[%s]%s", col(c, C_MUTED), mtrim, col(c, C_RESET));
    }
    fprintf(stderr, "  %s%s%s %s%s%s",
            col(c, mcol), mark, col(c, C_RESET),
            col(c, C_MUTED), dbuf, col(c, C_RESET));
    if (mem_id > 0) {
        fprintf(stderr, " %s· M%llu%s", col(c, C_BLUE), (unsigned long long)mem_id, col(c, C_RESET));
    }
    if (blob_id > 0) {
        fprintf(stderr, " %s· B%llu%s", col(c, C_BLUE), (unsigned long long)blob_id, col(c, C_RESET));
    }
    fputc('\n', stderr);

    if (err && err[0]) {
        char etrim[140];
        copy_single_line_utf8(etrim, sizeof(etrim), err, strlen(err));
        fprintf(stderr, "    %s└%s %s%s%s\n",
                col(c, C_ERR), col(c, C_RESET),
                col(c, C_ERR), etrim, col(c, C_RESET));
    } else if (preview && preview[0]) {
        char ptrim[140];
        copy_single_line_utf8(ptrim, sizeof(ptrim), preview, strlen(preview));
        fprintf(stderr, "    %s└%s %s%s%s\n",
                col(c, C_SOFT), col(c, C_RESET),
                col(c, C_MUTED), ptrim, col(c, C_RESET));
    }
}

void ui_clear_line(const UiState *ui) {
    if (!ui->tty_err) return;
    fputs("\r\x1b[2K", stderr);
    fflush(stderr);
}

void ui_thinking_block(const UiState *ui, const char *reasoning, bool full) {
    if (!reasoning || !reasoning[0]) return;
    bool c = ui->color_err;
    size_t rlen = strlen(reasoning);
    size_t pos = 0;
    int total_lines = 0;
    int shown = 0;
    int max_lines = full ? 100000 : 3;

    /* Count non-empty lines for accurate '+N more' hint. */
    while (pos < rlen) {
        size_t nl = pos;
        while (nl < rlen && reasoning[nl] != '\n') nl++;
        size_t llen = nl - pos;
        bool has_text = false;
        for (size_t i = 0; i < llen; i++) {
            if (reasoning[pos + i] != ' ' && reasoning[pos + i] != '\t' && reasoning[pos + i] != '\r') {
                has_text = true;
                break;
            }
        }
        if (has_text) total_lines++;
        pos = (nl < rlen) ? (nl + 1u) : rlen;
    }
    if (total_lines == 0) return;

    fprintf(stderr, "\n  %s╭ thinking%s\n", col(c, C_SOFT), col(c, C_RESET));
    pos = 0;
    int line_cap = ui->width > 8 ? ui->width - 6 : 64;
    if (line_cap > 96) line_cap = 96;
    while (pos < rlen && shown < max_lines) {
        size_t nl = pos;
        while (nl < rlen && reasoning[nl] != '\n') nl++;
        size_t llen = nl - pos;
        if (llen > 0 && reasoning[nl - 1u] == '\r') llen--;
        bool has_text = false;
        for (size_t i = 0; i < llen; i++) {
            if (reasoning[pos + i] != ' ' && reasoning[pos + i] != '\t') {
                has_text = true;
                break;
            }
        }
        if (has_text) {
            char line[128];
            size_t cap = (size_t)line_cap < sizeof(line) ? (size_t)line_cap : sizeof(line);
            size_t n = 0;
            if (llen >= cap && cap > 4u) {
                n = copy_single_line_utf8(line, cap - 3u, reasoning + pos, llen);
                memcpy(line + n, "...", 4u);
            } else {
                n = copy_single_line_utf8(line, cap, reasoning + pos, llen);
            }
            fprintf(stderr, "  %s│%s %s%s%s\n",
                    col(c, C_SOFT), col(c, C_RESET),
                    col(c, C_MUTED), line, col(c, C_RESET));
            shown++;
        }
        pos = (nl < rlen) ? (nl + 1u) : rlen;
    }
    if (total_lines > shown) {
        fprintf(stderr, "  %s╰ … +%d more lines (/thinking to expand)%s\n",
                col(c, C_SOFT), total_lines - shown, col(c, C_RESET));
    } else {
        fprintf(stderr, "  %s╰%s\n", col(c, C_SOFT), col(c, C_RESET));
    }
}

void ui_commentary(const UiState *ui, const char *text) {
    if (!text || !text[0]) return;
    bool c = ui->color_err;
    size_t tlen = strlen(text);
    size_t pos = 0;
    bool first = true;
    int shown = 0;
    while (pos < tlen && shown < 4) {
        size_t nl = pos;
        while (nl < tlen && text[nl] != '\n') nl++;
        size_t llen = nl - pos;
        if (llen > 0 && text[nl - 1u] == '\r') llen--;
        bool has_text = false;
        for (size_t i = 0; i < llen; i++) {
            if (text[pos + i] != ' ' && text[pos + i] != '\t') {
                has_text = true;
                break;
            }
        }
        if (has_text) {
            char line[160];
            size_t n = 0;
            if (llen >= sizeof(line) && sizeof(line) > 4u) {
                n = copy_single_line_utf8(line, sizeof(line) - 3u, text + pos, llen);
                memcpy(line + n, "...", 4u);
            } else {
                n = copy_single_line_utf8(line, sizeof(line), text + pos, llen);
            }
            if (first) {
                fprintf(stderr, "\n  %s◆%s %s%s%s\n",
                        col(c, C_BLUE), col(c, C_RESET),
                        col(c, C_ICE), line, col(c, C_RESET));
                first = false;
            } else {
                fprintf(stderr, "    %s%s%s\n", col(c, C_MUTED), line, col(c, C_RESET));
            }
            shown++;
        }
        pos = (nl < tlen) ? (nl + 1u) : tlen;
    }
}

void ui_tool_line(const UiState *ui, const char *name, const char *preview,
                  bool is_err, uint64_t us, uint64_t blob_id) {
    bool c = ui->color_err;
    char dbuf[24];
    if (us >= 1000u) ui_fmt_dur(us / 1000u, dbuf, sizeof(dbuf));
    else snprintf(dbuf, sizeof(dbuf), "%lluµs", (unsigned long long)us);

    const char *mark = is_err ? "✗" : "✓";
    const char *mcol = is_err ? col(c, C_ERR) : col(c, C_OK);

    char ptrim[48];
    copy_single_line_utf8(ptrim, sizeof(ptrim), preview ? preview : "", preview ? strlen(preview) : 0u);

    fprintf(stderr, "  %s▸%s %s%-12s%s %s%-36s%s  %s%s%s %s%s%s",
            col(c, C_BLUE), col(c, C_RESET),
            col(c, C_ICE), name, col(c, C_RESET),
            col(c, C_MUTED), ptrim, col(c, C_RESET),
            mcol, mark, col(c, C_RESET),
            col(c, C_MUTED), dbuf, col(c, C_RESET));
    if (blob_id > 0) {
        fprintf(stderr, " %s· B%llu%s", col(c, C_BLUE), (unsigned long long)blob_id, col(c, C_RESET));
    }
    fputc('\n', stderr);
}

void ui_tool_detail(const UiState *ui, const char *tool_name,
                    const char *tool_out, bool is_err) {
    if (!tool_out || !tool_out[0]) return;
    bool show = is_err ||
                strcmp(tool_name, "write_atomic") == 0 ||
                strcmp(tool_name, "mem_put") == 0 ||
                strcmp(tool_name, "odd_log") == 0;
    if (!show) return;

    const char *p = tool_out;
    /* On shell errors, combine exit=N with the first non-empty meaningful line. */
    char exit_tag[32];
    exit_tag[0] = '\0';
    if (strncmp(p, "exit=", 5) == 0) {
        const char *nl = strchr(p, '\n');
        if (nl) {
            size_t el = (size_t)(nl - p);
            if (el < sizeof(exit_tag)) {
                memcpy(exit_tag, p, el);
                exit_tag[el] = '\0';
            }
            p = nl + 1;
        }
    }
    /* Skip leading blank lines and ok: prefix noise */
    while (*p == '\n' || *p == '\r' || *p == ' ') p++;
    if (!is_err && strncmp(p, "ok: ", 4) == 0) p += 4;
    if (strncmp(p, "error: ", 7) == 0) p += 7;

    const char *nl = strchr(p, '\n');
    size_t llen = nl ? (size_t)(nl - p) : strlen(p);
    char detail[80];
    char combined[120];
    if (exit_tag[0] && llen > 0) {
        snprintf(combined, sizeof(combined), "%s · %.*s", exit_tag, (int)(llen < 70 ? llen : 70), p);
    } else if (exit_tag[0]) {
        snprintf(combined, sizeof(combined), "%s", exit_tag);
    } else {
        snprintf(combined, sizeof(combined), "%.*s", (int)(llen < 90 ? llen : 90), p);
    }
    copy_single_line_utf8(detail, sizeof(detail), combined, strlen(combined));
    if (!detail[0]) return;

    bool c = ui->color_err;
    fprintf(stderr, "    %s└%s %s%s%s\n",
            col(c, is_err ? C_ERR : C_SOFT), col(c, C_RESET),
            col(c, is_err ? C_ERR : C_MUTED), detail, col(c, C_RESET));
}

void ui_turn_footer_ex(const UiState *ui, uint64_t dt_ms, uint64_t in_tok,
                       uint64_t out_tok, uint64_t think_tok, int tool_count,
                       size_t ctx_used, size_t max_ctx, bool is_warn) {
    if (!ui->tty_err) return;
    bool c = ui->color_err;
    char dbuf[24], ibuf[16], obuf[16], tbuf[16], cu[16], cm[16];
    ui_fmt_dur(dt_ms, dbuf, sizeof(dbuf));
    ui_fmt_tok(in_tok, ibuf, sizeof(ibuf));
    ui_fmt_tok(out_tok, obuf, sizeof(obuf));
    ui_fmt_tok(think_tok, tbuf, sizeof(tbuf));
    ui_fmt_tok(ctx_used, cu, sizeof(cu));
    ui_fmt_tok(max_ctx, cm, sizeof(cm));

    fprintf(stderr, "  %s%s%s %s%s · %s in / %s out",
            col(c, is_warn ? C_WARN : C_BLUE), is_warn ? "!" : "✓", col(c, C_RESET),
            col(c, C_MUTED), dbuf, ibuf, obuf);
    if (think_tok > 0) {
        fprintf(stderr, " · think %s", tbuf);
    }
    fprintf(stderr, " · %d %s · ctx %s/%s%s\n\n",
            tool_count, tool_count == 1 ? "tool" : "tools",
            cu, cm, col(c, C_RESET));
}

void ui_turn_footer(const UiState *ui, uint64_t dt_ms, uint64_t in_tok,
                    uint64_t out_tok, int tool_count,
                    size_t ctx_used, size_t max_ctx, bool is_warn) {
    ui_turn_footer_ex(ui, dt_ms, in_tok, out_tok, 0u, tool_count, ctx_used, max_ctx, is_warn);
}

void ui_step_limit_card(const UiState *ui, int steps, uint64_t dt_ms,
                        uint64_t in_tok, uint64_t out_tok, int tool_count,
                        uint32_t blobs, const char *last_tool) {
    bool c = ui->color_err;
    char dbuf[24], ibuf[16], obuf[16];
    ui_fmt_dur(dt_ms, dbuf, sizeof(dbuf));
    ui_fmt_tok(in_tok, ibuf, sizeof(ibuf));
    ui_fmt_tok(out_tok, obuf, sizeof(obuf));

    fputc('\n', stderr);
    fprintf(stderr, "  %s!%s %s%sPaused at step limit (%d/%d)%s\n",
            col(c, C_WARN), col(c, C_RESET),
            col(c, C_BOLD), col(c, C_WARN), steps, steps, col(c, C_RESET));
    fprintf(stderr, "    %s%s · %s in / %s out · %d %s · %u blobs · last: %s%s\n",
            col(c, C_MUTED), dbuf, ibuf, obuf, tool_count,
            tool_count == 1 ? "tool" : "tools", blobs,
            (last_tool && last_tool[0]) ? last_tool : "-", col(c, C_RESET));
    fprintf(stderr, "    %sNext:%s type %s/continue%s to keep going, %s/stats%s to inspect, or use %s--max-steps N%s.\n\n",
            col(c, C_MUTED), col(c, C_RESET),
            col(c, C_BLUE), col(c, C_RESET),
            col(c, C_BLUE), col(c, C_RESET),
            col(c, C_BLUE), col(c, C_RESET));
}

static void render_inline_md(const char *line, size_t len, bool is_table, Buf *out) {
    bool bold = false, code = false;
    size_t i = 0;
    while (i < len) {
        if (!code && i + 1u < len && line[i] == '*' && line[i + 1u] == '*') {
            bold = !bold;
            buf_append_str(out, bold ? C_BOLD C_ICE : C_RESET);
            i += 2u;
            continue;
        }
        if (line[i] == '`') {
            code = !code;
            buf_append_str(out, code ? C_BLUE : (bold ? C_RESET C_BOLD C_ICE : C_RESET));
            i++;
            continue;
        }
        if (is_table && !code && !bold && line[i] == '|') {
            buf_append_str(out, C_SOFT "│" C_RESET);
            i++;
            continue;
        }
        buf_append_ch(out, line[i]);
        i++;
    }
    if (bold || code) buf_append_str(out, C_RESET);
}

void ui_render_markdown(const UiState *ui, const char *text, Buf *out) {
    if (!text) return;
    size_t tlen = strlen(text);
    if (!ui->color_out) {
        buf_append(out, text, tlen);
        return;
    }

    bool in_fence = false;
    size_t pos = 0;
    while (pos < tlen) {
        size_t nl = pos;
        while (nl < tlen && text[nl] != '\n') nl++;
        const char *line = text + pos;
        size_t llen = nl - pos;
        if (llen > 0 && line[llen - 1u] == '\r') llen--;

        if (llen >= 3u && memcmp(line, "```", 3u) == 0) {
            in_fence = !in_fence;
            if (in_fence && llen > 3u) {
                buf_append_str(out, "  " C_SOFT "╭─ " C_MUTED);
                buf_append(out, line + 3u, llen - 3u);
                buf_append_str(out, C_RESET "\n");
            } else if (in_fence) {
                buf_append_str(out, "  " C_SOFT "╭─" C_RESET "\n");
            } else {
                buf_append_str(out, "  " C_SOFT "╰─" C_RESET "\n");
            }
        } else if (in_fence) {
            buf_append_str(out, "  " C_SOFT "│ " C_BLUE);
            buf_append(out, line, llen);
            buf_append_str(out, C_RESET "\n");
        } else if (llen >= 2u && line[0] == '#') {
            size_t h = 0;
            while (h < llen && line[h] == '#') h++;
            if (h < llen && line[h] == ' ') {
                buf_append_str(out, C_BOLD C_BLUE);
                buf_append(out, line + h + 1u, llen - h - 1u);
                buf_append_str(out, C_RESET "\n");
            } else {
                render_inline_md(line, llen, false, out);
                buf_append_ch(out, '\n');
            }
        } else if (llen >= 2u && (line[0] == '-' || line[0] == '*') && line[1] == ' ') {
            buf_append_str(out, "  " C_BLUE "• " C_RESET);
            render_inline_md(line + 2u, llen - 2u, false, out);
            buf_append_ch(out, '\n');
        } else {
            render_inline_md(line, llen, (llen > 0 && line[0] == '|'), out);
            buf_append_ch(out, '\n');
        }
        pos = (nl < tlen) ? (nl + 1u) : tlen;
    }
    if (in_fence) buf_append_str(out, C_RESET);
}

void ui_print_assistant(const UiState *ui, const char *text) {
    if (!text || !text[0]) return;
    if (!ui->color_out) {
        puts(text);
        fflush(stdout);
        return;
    }
    Buf rendered;
    buf_init(&rendered);
    ui_render_markdown(ui, text, &rendered);
    fputc('\n', stdout);
    if (rendered.data) fwrite(rendered.data, 1u, rendered.len, stdout);
    if (rendered.len > 0 && rendered.data[rendered.len - 1u] != '\n') fputc('\n', stdout);
    fflush(stdout);
    buf_free(&rendered);
}

void ui_info(const UiState *ui, const char *msg) {
    bool c = ui->color_err;
    fprintf(stderr, "  %s·%s %s%s%s\n", col(c, C_BLUE), col(c, C_RESET), col(c, C_MUTED), msg, col(c, C_RESET));
}

void ui_warn(const UiState *ui, const char *msg) {
    bool c = ui->color_err;
    fprintf(stderr, "  %s!%s %s%s%s\n", col(c, C_WARN), col(c, C_RESET), col(c, C_WARN), msg, col(c, C_RESET));
}

void ui_err(const UiState *ui, const char *msg) {
    bool c = ui->color_err;
    fprintf(stderr, "  %s✗%s %s%s%s\n", col(c, C_ERR), col(c, C_RESET), col(c, C_ERR), msg, col(c, C_RESET));
}
