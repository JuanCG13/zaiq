#include "subagent.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#ifdef __APPLE__
#include <mach-o/dyld.h>
#endif

extern char **environ;

static char **sub_build_envp(const char *depth_kv, const char *home_kv) {
    size_t cnt = 0;
    if (environ) {
        while (environ[cnt]) cnt++;
    }
    char **envp = (char **)calloc(cnt + 3u, sizeof(char *));
    if (!envp) return NULL;
    size_t out = 0;
    bool rep_d = false, rep_h = false;
    for (size_t i = 0; i < cnt; i++) {
        if (strncmp(environ[i], "ZAIQ_SUBAGENT_DEPTH=", 20u) == 0) {
            if (!rep_d) { envp[out++] = (char *)depth_kv; rep_d = true; }
            continue;
        }
        if (home_kv && home_kv[0] && strncmp(environ[i], "ZAIQ_HOME=", 10u) == 0) {
            if (!rep_h) { envp[out++] = (char *)home_kv; rep_h = true; }
            continue;
        }
        envp[out++] = environ[i];
    }
    if (!rep_d) envp[out++] = (char *)depth_kv;
    if (home_kv && home_kv[0] && !rep_h) envp[out++] = (char *)home_kv;
    envp[out] = NULL;
    return envp;
}

static bool sub_safe_arg(const char *s) {
    if (!s || !s[0] || s[0] == '-') return false;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        if (*p < 0x20u || *p == 0x7Fu) return false;
    }
    return true;
}

typedef struct {
    pid_t    pid;
    int      out_fd;
    int      err_fd;
    bool     out_open;
    bool     err_open;
    bool     exited;
    int      wait_status;
    uint64_t t0_ns;
    uint64_t deadline_ns;
    char     work_dir[4096];
    char     err_tail[512];
    size_t   err_len;
} WorkerProc;

int subagent_current_depth(void) {
    const char *e = getenv("ZAIQ_SUBAGENT_DEPTH");
    if (!e || !e[0]) return 0;
    int d = atoi(e);
    return d > 0 ? d : 0;
}

void subagent_results_init(SubagentResult *res, size_t n) {
    if (!res) return;
    memset(res, 0, n * sizeof(*res));
    for (size_t i = 0; i < n; i++) {
        buf_init(&res[i].output);
    }
}

void subagent_results_free(SubagentResult *res, size_t n) {
    if (!res) return;
    for (size_t i = 0; i < n; i++) {
        buf_free(&res[i].output);
    }
}

static void sanitize_worker_name(const char *raw, size_t idx, char *dst, size_t dst_cap) {
    size_t oi = 0;
    if (raw) {
        for (size_t i = 0; raw[i] && oi + 1u < dst_cap; i++) {
            unsigned char c = (unsigned char)raw[i];
            if (isalnum(c) || c == '-' || c == '_') dst[oi++] = (char)tolower(c);
            else if (c == ' ' || c == '/') dst[oi++] = '-';
        }
    }
    while (oi > 0 && (dst[oi - 1u] == '-' || dst[oi - 1u] == '_')) oi--;
    dst[oi] = '\0';
    if (oi == 0) snprintf(dst, dst_cap, "w%zu", idx + 1u);
}

static void append_err_tail(WorkerProc *w, const char *data, size_t len) {
    if (!data || len == 0) return;
    size_t cap = sizeof(w->err_tail) - 1u;
    if (len >= cap) {
        memcpy(w->err_tail, data + (len - cap), cap);
        w->err_len = cap;
        w->err_tail[cap] = '\0';
        return;
    }
    if (w->err_len + len > cap) {
        size_t drop = (w->err_len + len) - cap;
        memmove(w->err_tail, w->err_tail + drop, w->err_len - drop);
        w->err_len -= drop;
    }
    memcpy(w->err_tail + w->err_len, data, len);
    w->err_len += len;
    w->err_tail[w->err_len] = '\0';
}

static void kill_and_reap_worker(WorkerProc *w) {
    if (w->out_fd >= 0) { close(w->out_fd); w->out_fd = -1; }
    if (w->err_fd >= 0) { close(w->err_fd); w->err_fd = -1; }
    w->out_open = false;
    w->err_open = false;
    if (w->pid > 0) {
        /* Always kill entire process group, even if direct child already exited (catches grandchildren). */
        if (kill(-w->pid, SIGKILL) != 0 && errno == ESRCH && !w->exited) {
            (void)kill(w->pid, SIGKILL);
        }
        if (!w->exited) {
            int st = 0;
            while (waitpid(w->pid, &st, 0) < 0 && errno == EINTR) {}
            w->wait_status = st;
            w->exited = true;
        }
    }
    w->pid = -1;
}

/* Remove only known files inside an ephemeral worker store directory without ever following symlinks. */
static void cleanup_worker_dir(const char *dir) {
    if (!dir || !dir[0]) return;
    int dfd = open(dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dfd < 0) return;

    int ifd = openat(dfd, "images", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (ifd >= 0) {
        DIR *dp = fdopendir(ifd);
        if (dp) {
            struct dirent *de;
            while ((de = readdir(dp)) != NULL) {
                if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
                (void)unlinkat(dirfd(dp), de->d_name, 0);
            }
            closedir(dp);
        } else {
            close(ifd);
        }
        (void)unlinkat(dfd, "images", AT_REMOVEDIR);
    } else if (errno == ELOOP || errno == ENOTDIR) {
        (void)unlinkat(dfd, "images", 0);
    }

    if (unlinkat(dfd, "subagents", AT_REMOVEDIR) != 0 && (errno == ELOOP || errno == ENOTDIR)) {
        (void)unlinkat(dfd, "subagents", 0);
    }

    static const char *files[] = {
        "mem.jsonl", "mem.idx", "blobs.log", "blobs.idx", ".store.lock",
        "session.jsonl", "models_vision.cache", NULL
    };
    for (int i = 0; files[i]; i++) {
        (void)unlinkat(dfd, files[i], 0);
    }
    close(dfd);
    (void)rmdir(dir);
}

static void resolve_zaiq_bin(const SubagentCfg *cfg, char *dst, size_t dst_cap) {
    if (cfg && cfg->zaiq_bin && cfg->zaiq_bin[0]) {
        copy_single_line_utf8(dst, dst_cap, cfg->zaiq_bin, strlen(cfg->zaiq_bin));
        return;
    }
    const char *env_bin = getenv("ZAIQ_BIN");
    if (env_bin && env_bin[0]) {
        copy_single_line_utf8(dst, dst_cap, env_bin, strlen(env_bin));
        return;
    }
#ifdef __APPLE__
    char raw_exe[4096];
    uint32_t sz = (uint32_t)sizeof(raw_exe);
    if (_NSGetExecutablePath(raw_exe, &sz) == 0) {
        char resolved[4096];
        const char *src = realpath(raw_exe, resolved) ? resolved : raw_exe;
        copy_single_line_utf8(dst, dst_cap, src, strlen(src));
        return;
    }
#else
    ssize_t n = readlink("/proc/self/exe", dst, dst_cap - 1u);
    if (n > 0) {
        dst[n] = '\0';
        return;
    }
#endif
    copy_single_line_utf8(dst, dst_cap, "zaiq", 4u);
}

static void set_nonblock(int fd) {
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) (void)fcntl(fd, F_SETFL, fl | O_NONBLOCK);
}

static bool spawn_worker(const char *bin, int child_depth, const SubagentCfg *cfg,
                         const SubagentSpec *spec, const char *work_dir,
                         int timeout_sec, WorkerProc *w, SubagentResult *res) {
    memset(w, 0, sizeof(*w));
    w->pid = -1;
    w->out_fd = -1;
    w->err_fd = -1;
    copy_single_line_utf8(w->work_dir, sizeof(w->work_dir), work_dir, strlen(work_dir));

    if (!mkdir_p(work_dir)) {
        snprintf(res->err, sizeof(res->err), "cannot create worker store dir");
        res->state = SUB_STATE_ERR;
        return false;
    }

    const char *model = (spec->model[0]) ? spec->model
                      : (cfg->model && cfg->model[0] ? cfg->model : "");
    if ((model[0] && !sub_safe_arg(model)) ||
        (cfg->provider && cfg->provider[0] && !sub_safe_arg(cfg->provider)) ||
        (cfg->effort && cfg->effort[0] && !sub_safe_arg(cfg->effort))) {
        snprintf(res->err, sizeof(res->err), "invalid worker provider/model/effort");
        res->state = SUB_STATE_ERR;
        return false;
    }
    copy_single_line_utf8(res->model, sizeof(res->model), model, strlen(model));

    Buf brief;
    buf_init(&brief);
    buf_append_f(&brief,
                 "[ZAIQ SUBAGENT: %s (%s)]\n"
                 "Focus strictly on your assigned scope. Do not ask clarifying questions.\n",
                 res->name, spec->read_only ? "read-only" : "scoped");
    if (spec->read_only) {
        buf_append_str(&brief, "Constraint: READ-ONLY. Inspect files/data only; do NOT edit files or run mutating commands.\n");
    }
    buf_append_str(&brief,
                   "Return a concise structured handoff:\n"
                   "- Summary (1-3 crisp bullets)\n"
                   "- Paths / evidence or exact changes\n"
                   "- Risks or blockers (if any)\n\n"
                   "Task:\n");
    buf_append_str(&brief, spec->prompt);

    int out_p[2] = { -1, -1 };
    int err_p[2] = { -1, -1 };
    if (!pipe_cloexec(out_p, false) || !pipe_cloexec(err_p, false)) {
        buf_free(&brief);
        if (out_p[0] >= 0) { close(out_p[0]); close(out_p[1]); }
        if (err_p[0] >= 0) { close(err_p[0]); close(err_p[1]); }
        snprintf(res->err, sizeof(res->err), "pipe failed: %s", strerror(errno));
        res->state = SUB_STATE_ERR;
        return false;
    }

    char steps_s[24], ctx_s[24], wm_s[24], res_s[24], to_s[24], tok_s[32], depth_s[16];
    int steps = (cfg->max_steps > 0) ? cfg->max_steps : SUBAGENT_DEFAULT_STEPS;
    snprintf(steps_s, sizeof(steps_s), "%d", steps);
    snprintf(ctx_s, sizeof(ctx_s), "%zu", cfg->max_ctx ? cfg->max_ctx : HARN_MAX_CONTEXT_CEIL);
    snprintf(wm_s, sizeof(wm_s), "%zu", cfg->max_workmem ? cfg->max_workmem : HARN_MAX_WORKMEM_CEIL);
    snprintf(res_s, sizeof(res_s), "%zu", cfg->reserve_out);
    snprintf(to_s, sizeof(to_s), "%d", timeout_sec > 0 ? timeout_sec : 0);
    snprintf(tok_s, sizeof(tok_s), "%llu", (unsigned long long)cfg->max_tokens);
    snprintf(depth_s, sizeof(depth_s), "%d", child_depth);
    char depth_kv[48];
    snprintf(depth_kv, sizeof(depth_kv), "ZAIQ_SUBAGENT_DEPTH=%s", depth_s);

    char exec_bin[PATH_MAX];
    if (!core_resolve_exec(bin, exec_bin, sizeof(exec_bin))) {
        buf_free(&brief);
        close(out_p[0]); close(out_p[1]);
        close(err_p[0]); close(err_p[1]);
        snprintf(res->err, sizeof(res->err), "cannot resolve executable '%.200s'", bin);
        res->state = SUB_STATE_ERR;
        return false;
    }
    char home_kv[4120] = {0};
    if (cfg->home_dir && cfg->home_dir[0]) snprintf(home_kv, sizeof(home_kv), "ZAIQ_HOME=%s", cfg->home_dir);
    char **child_envp = sub_build_envp(depth_kv, home_kv[0] ? home_kv : NULL);
    if (!child_envp) {
        buf_free(&brief);
        close(out_p[0]); close(out_p[1]);
        close(err_p[0]); close(err_p[1]);
        snprintf(res->err, sizeof(res->err), "oom building child envp");
        res->state = SUB_STATE_ERR;
        return false;
    }

    char *argv[48];
    int ai = 0;
    argv[ai++] = exec_bin;
    argv[ai++] = "chat";
    argv[ai++] = "-p";
    argv[ai++] = brief.data ? brief.data : "";
    argv[ai++] = "--dir";
    argv[ai++] = (char *)work_dir;
    if (cfg->provider && cfg->provider[0]) {
        argv[ai++] = "--provider";
        argv[ai++] = (char *)cfg->provider;
    }
    if (model[0]) {
        argv[ai++] = "--model";
        argv[ai++] = (char *)model;
    }
    if (cfg->effort && cfg->effort[0]) {
        argv[ai++] = "--effort";
        argv[ai++] = (char *)cfg->effort;
    }
    if (cfg->url && cfg->url[0] && cfg->provider &&
        (strcmp(cfg->provider, "openrouter") == 0 ||
         strcmp(cfg->provider, "openai") == 0 ||
         strcmp(cfg->provider, "custom") == 0)) {
        argv[ai++] = "--url";
        argv[ai++] = (char *)cfg->url;
    }
    if (cfg->key_env && cfg->key_env[0]) {
        argv[ai++] = "--key-env";
        argv[ai++] = (char *)cfg->key_env;
    }
    if (cfg->odd_path && cfg->odd_path[0]) {
        argv[ai++] = "--odd";
        argv[ai++] = (char *)cfg->odd_path;
    }
    if (cfg->odd_mode && cfg->odd_mode[0]) {
        argv[ai++] = "--odd-mode";
        argv[ai++] = (char *)cfg->odd_mode;
    }
    argv[ai++] = "--max-ctx";
    argv[ai++] = ctx_s;
    argv[ai++] = "--max-workmem";
    argv[ai++] = wm_s;
    if (cfg->reserve_out > 0) {
        argv[ai++] = "--reserve-out";
        argv[ai++] = res_s;
    }
    argv[ai++] = "--max-steps";
    argv[ai++] = steps_s;
    argv[ai++] = "--timeout";
    argv[ai++] = to_s;
    if (cfg->max_tokens > 0) {
        argv[ai++] = "--max-tokens";
        argv[ai++] = tok_s;
    }
    if (spec->read_only) {
        argv[ai++] = "--ro";
    }
    if (cfg->harness_ro) {
        argv[ai++] = "--harness-ro";
    }
    argv[ai] = NULL;

    pid_t pid = fork();
    if (pid < 0) {
        free(child_envp);
        buf_free(&brief);
        close(out_p[0]); close(out_p[1]);
        close(err_p[0]); close(err_p[1]);
        snprintf(res->err, sizeof(res->err), "fork failed: %s", strerror(errno));
        res->state = SUB_STATE_ERR;
        return false;
    }
    if (pid == 0) {
        (void)setpgid(0, 0);
        if (cfg->cwd && cfg->cwd[0] && chdir(cfg->cwd) != 0) _exit(126);
        int devnull = open("/dev/null", O_RDONLY);
        if (devnull >= 0) {
            if (devnull != STDIN_FILENO) (void)dup2(devnull, STDIN_FILENO);
            if (devnull > STDERR_FILENO) close(devnull);
        }
        if (out_p[1] != STDOUT_FILENO) (void)dup2(out_p[1], STDOUT_FILENO);
        if (err_p[1] != STDERR_FILENO) (void)dup2(err_p[1], STDERR_FILENO);
        close(out_p[0]); if (out_p[1] != STDOUT_FILENO) close(out_p[1]);
        close(err_p[0]); if (err_p[1] != STDERR_FILENO) close(err_p[1]);
        long maxfd = sysconf(_SC_OPEN_MAX);
        if (maxfd < 0 || maxfd > 4096) maxfd = 4096;
        for (int fd = 3; fd < (int)maxfd; fd++) close(fd);
        execve(exec_bin, argv, child_envp);
        _exit(errno == ENOENT ? 127 : 126);
    }

    (void)setpgid(pid, pid);
    free(child_envp);
    buf_free(&brief);
    close(out_p[1]);
    close(err_p[1]);
    set_nonblock(out_p[0]);
    set_nonblock(err_p[0]);

    w->pid = pid;
    w->out_fd = out_p[0];
    w->err_fd = err_p[0];
    w->out_open = true;
    w->err_open = true;
    w->t0_ns = now_mono_ns();
    w->deadline_ns = (timeout_sec > 0)
        ? (w->t0_ns + (uint64_t)timeout_sec * 1000000000ULL)
        : 0u;
    res->state = SUB_STATE_RUNNING;
    return true;
}

static void trim_trailing_ws(Buf *b) {
    if (!b || !b->data) return;
    while (b->len > 0 && (b->data[b->len - 1u] == '\n' || b->data[b->len - 1u] == '\r' ||
                          b->data[b->len - 1u] == ' ' || b->data[b->len - 1u] == '\t')) {
        b->data[--b->len] = '\0';
    }
}

static void ingest_worker_result(Store *parent_store, const CompactCfg *compact_cfg,
                                 const char *odd_path, SubagentResult *r) {
    trim_trailing_ws(&r->output);
    if (!parent_store) return;
    size_t thresh = compact_cfg ? compact_cfg->blob_threshold_bytes : HARN_DEFAULT_BLOB_THRESHOLD;
    if (thresh > SUBAGENT_HANDOFF_PREVIEW_MAX) thresh = SUBAGENT_HANDOFF_PREVIEW_MAX;
    if (r->output.len > thresh) {
        r->blob_id = store_blob_put(parent_store, r->name, r->output.data, r->output.len);
    }
    char mkey[72], mtitle[96];
    snprintf(mkey, sizeof(mkey), "subagent/%s", r->name);
    snprintf(mtitle, sizeof(mtitle), "Subagent %s (%s, %llums)",
             r->name,
             r->ok ? "ok" : (r->timed_out ? "timeout" : (r->cancelled ? "cancelled" : "err")),
             (unsigned long long)r->dt_ms);
    Buf mbody;
    buf_init(&mbody);
    if (!r->ok && r->err[0]) {
        buf_append_f(&mbody, "error: %s\n", r->err);
    }
    if (r->blob_id > 0) {
        buf_append_f(&mbody, "[full output -> B%llu (%zuB)]\n",
                     (unsigned long long)r->blob_id, r->output.len);
    }
    if (r->output.len > 0) {
        size_t take = r->output.len < 420u ? r->output.len : 420u;
        while (take > 0 && take < r->output.len &&
               ((unsigned char)r->output.data[take] & 0xC0u) == 0x80u) {
            take--;
        }
        buf_append(&mbody, r->output.data, take);
        if (take < r->output.len) buf_append_str(&mbody, "…");
    } else if (r->ok) {
        buf_append_str(&mbody, "(empty output)");
    }
    r->mem_id = store_mem_put(parent_store, MEM_KIND_NOTE, mkey, mtitle,
                              mbody.data ? mbody.data : "", odd_path ? odd_path : "", false);
    buf_free(&mbody);
}

static void emit_progress(SubagentProgressCb cb, void *ctx,
                          const WorkerProc *procs, const SubagentResult *res,
                          size_t n, uint64_t batch_t0_ns) {
    if (!cb) return;
    uint64_t now = now_mono_ns();
    SubagentSnap snaps[SUBAGENT_MAX_WORKERS];
    for (size_t i = 0; i < n; i++) {
        snaps[i].name = res[i].name;
        snaps[i].state = res[i].state;
        if (res[i].state == SUB_STATE_RUNNING && procs[i].t0_ns > 0 && now >= procs[i].t0_ns) {
            snaps[i].elapsed_ms = (now - procs[i].t0_ns) / 1000000ULL;
        } else {
            snaps[i].elapsed_ms = res[i].dt_ms;
        }
    }
    cb(ctx, snaps, n, (now >= batch_t0_ns) ? ((now - batch_t0_ns) / 1000000ULL) : 0u);
}

size_t subagent_parse_pipe_tasks(const char *arg, bool *ro_out,
                                 char *model_out, size_t model_cap,
                                 SubagentSpec *specs_out, size_t max_specs) {
    if (ro_out) *ro_out = false;
    if (model_out && model_cap > 0) model_out[0] = '\0';
    if (!arg || !specs_out || max_specs == 0) return 0;

    const char *p = arg;
    for (;;) {
        while (*p == ' ' || *p == '\t') p++;
        if (strncmp(p, "--ro", 4u) == 0 && (p[4] == ' ' || p[4] == '\t' || p[4] == '\0')) {
            if (ro_out) *ro_out = true;
            p += 4;
            continue;
        }
        if (*p == '@' && p[1] && p[1] != ' ' && p[1] != '\t') {
            const char *s = p + 1;
            const char *e = s;
            while (*e && *e != ' ' && *e != '\t') e++;
            if (model_out && model_cap > 0) {
                copy_single_line_utf8(model_out, model_cap, s, (size_t)(e - s));
            }
            p = e;
            continue;
        }
        break;
    }
    if (!*p) return 0;

    size_t count = 0;
    while (*p && count < max_specs) {
        const char *bar = strchr(p, '|');
        size_t slen = bar ? (size_t)(bar - p) : strlen(p);
        const char *s = p;
        while (slen > 0 && (*s == ' ' || *s == '\t')) { s++; slen--; }
        while (slen > 0 && (s[slen - 1u] == ' ' || s[slen - 1u] == '\t')) slen--;

        if (slen > 0) {
            SubagentSpec *sp = &specs_out[count];
            memset(sp, 0, sizeof(*sp));
            /* Optional "role: prompt" prefix when role is a single short token (<=24 chars). */
            const char *colon = (const char *)memchr(s, ':', slen < 26u ? slen : 26u);
            bool has_role = false;
            if (colon && colon > s) {
                has_role = true;
                for (const char *c = s; c < colon; c++) {
                    if (!(isalnum((unsigned char)*c) || *c == '-' || *c == '_')) {
                        has_role = false;
                        break;
                    }
                }
            }
            if (has_role) {
                char rtmp[48];
                size_t rlen = (size_t)(colon - s);
                if (rlen >= sizeof(rtmp)) rlen = sizeof(rtmp) - 1u;
                memcpy(rtmp, s, rlen);
                rtmp[rlen] = '\0';
                sanitize_worker_name(rtmp, count, sp->name, sizeof(sp->name));
                const char *ps = colon + 1;
                size_t plen = slen - (size_t)(ps - s);
                while (plen > 0 && (*ps == ' ' || *ps == '\t')) { ps++; plen--; }
                if (plen >= sizeof(sp->prompt)) plen = sizeof(sp->prompt) - 1u;
                memcpy(sp->prompt, ps, plen);
                sp->prompt[plen] = '\0';
            } else {
                snprintf(sp->name, sizeof(sp->name), "w%zu", count + 1u);
                size_t plen = slen < sizeof(sp->prompt) - 1u ? slen : sizeof(sp->prompt) - 1u;
                memcpy(sp->prompt, s, plen);
                sp->prompt[plen] = '\0';
            }
            sp->read_only = ro_out ? *ro_out : false;
            if (model_out && model_out[0]) {
                copy_single_line_utf8(sp->model, sizeof(sp->model), model_out, strlen(model_out));
            }
            if (sp->prompt[0]) count++;
        }
        if (!bar) break;
        p = bar + 1;
    }
    return count;
}

bool subagent_run_batch(const SubagentCfg *cfg,
                        const SubagentSpec *specs, size_t n,
                        Store *parent_store, const CompactCfg *compact_cfg,
                        volatile sig_atomic_t *cancel_flag,
                        SubagentProgressCb progress_cb, void *cb_ctx,
                        SubagentResult *results_out,
                        char *err_out, size_t err_cap) {
    if (!cfg || !specs || !results_out || n == 0) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "no subagent tasks provided");
        return false;
    }
    if (n > SUBAGENT_MAX_WORKERS) {
        if (err_out && err_cap) {
            snprintf(err_out, err_cap, "too many subagents (%zu > max %u)",
                     n, (unsigned)SUBAGENT_MAX_WORKERS);
        }
        return false;
    }
    int cur_depth = subagent_current_depth();
    if (cur_depth >= SUBAGENT_MAX_DEPTH) {
        if (err_out && err_cap) {
            snprintf(err_out, err_cap, "subagent recursion depth limit reached (%d/%d)",
                     cur_depth, SUBAGENT_MAX_DEPTH);
        }
        return false;
    }

    size_t max_par = cfg->max_parallel ? cfg->max_parallel : SUBAGENT_DEFAULT_PARALLEL;
    if (max_par > SUBAGENT_MAX_WORKERS) max_par = SUBAGENT_MAX_WORKERS;
    if (max_par > n) max_par = n;

    int timeout_sec = (cfg->timeout_sec < 0) ? 0
                    : (cfg->timeout_sec == 0 ? SUBAGENT_DEFAULT_TIMEOUT : cfg->timeout_sec);

    char bin[4096];
    resolve_zaiq_bin(cfg, bin, sizeof(bin));

    const char *base_store = (cfg->store_dir && cfg->store_dir[0]) ? cfg->store_dir : ".zaiq";
    char sub_root[4096], run_dir[4096];
    if (!path_join(sub_root, sizeof(sub_root), base_store, "subagents") || !mkdir_p(sub_root)) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "cannot create subagents temp root");
        return false;
    }
    char run_tag[64];
    snprintf(run_tag, sizeof(run_tag), "run_%llu_%ld",
             (unsigned long long)(now_mono_ns() / 1000ULL), (long)getpid());
    if (!path_join(run_dir, sizeof(run_dir), sub_root, run_tag) || !mkdir_p(run_dir)) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "cannot create subagent run dir");
        return false;
    }

    WorkerProc procs[SUBAGENT_MAX_WORKERS];
    memset(procs, 0, sizeof(procs));
    for (size_t i = 0; i < n; i++) {
        procs[i].pid = -1;
        procs[i].out_fd = -1;
        procs[i].err_fd = -1;
        sanitize_worker_name(specs[i].name, i, results_out[i].name, sizeof(results_out[i].name));
        results_out[i].state = SUB_STATE_QUEUED;
    }

    uint64_t batch_t0 = now_mono_ns();
    uint64_t last_cb_ns = 0u;
    size_t next_idx = 0u;
    size_t active = 0u;

    while (next_idx < n || active > 0u) {
        if (cancel_flag_is_set(cancel_flag)) {
            for (size_t i = 0; i < n; i++) {
                if (results_out[i].state == SUB_STATE_RUNNING) {
                    kill_and_reap_worker(&procs[i]);
                    results_out[i].dt_ms = (now_mono_ns() - procs[i].t0_ns) / 1000000ULL;
                    results_out[i].cancelled = true;
                    results_out[i].state = SUB_STATE_CANCELLED;
                    snprintf(results_out[i].err, sizeof(results_out[i].err), "cancelled");
                    active--;
                } else if (results_out[i].state == SUB_STATE_QUEUED) {
                    results_out[i].cancelled = true;
                    results_out[i].state = SUB_STATE_CANCELLED;
                    snprintf(results_out[i].err, sizeof(results_out[i].err), "cancelled");
                }
            }
            next_idx = n;
            break;
        }

        while (next_idx < n && active < max_par) {
            char wtag[64], wdir[4096];
            snprintf(wtag, sizeof(wtag), "w%zu_%s", next_idx + 1u, results_out[next_idx].name);
            if (!path_join(wdir, sizeof(wdir), run_dir, wtag)) {
                snprintf(results_out[next_idx].err, sizeof(results_out[next_idx].err), "worker dir path too long");
                results_out[next_idx].state = SUB_STATE_ERR;
                next_idx++;
                continue;
            }
            if (spawn_worker(bin, cur_depth + 1, cfg, &specs[next_idx], wdir, timeout_sec,
                             &procs[next_idx], &results_out[next_idx])) {
                active++;
            }
            next_idx++;
            emit_progress(progress_cb, cb_ctx, procs, results_out, n, batch_t0);
            last_cb_ns = now_mono_ns();
        }
        if (active == 0u) break;

        uint64_t now = now_mono_ns();
        for (size_t i = 0; i < n; i++) {
            if (results_out[i].state != SUB_STATE_RUNNING) continue;
            if (procs[i].deadline_ns > 0 && now >= procs[i].deadline_ns) {
                kill_and_reap_worker(&procs[i]);
                results_out[i].dt_ms = (now - procs[i].t0_ns) / 1000000ULL;
                results_out[i].timed_out = true;
                results_out[i].state = SUB_STATE_TIMEOUT;
                snprintf(results_out[i].err, sizeof(results_out[i].err),
                         "timed out after %ds", timeout_sec);
                active--;
                emit_progress(progress_cb, cb_ctx, procs, results_out, n, batch_t0);
                last_cb_ns = now;
            }
        }
        if (active == 0u) continue;

        struct pollfd pfds[SUBAGENT_MAX_WORKERS * 2u];
        size_t pmap_idx[SUBAGENT_MAX_WORKERS * 2u];
        bool pmap_is_err[SUBAGENT_MAX_WORKERS * 2u];
        nfds_t npfds = 0;
        for (size_t i = 0; i < n; i++) {
            if (results_out[i].state != SUB_STATE_RUNNING) continue;
            if (procs[i].out_open && procs[i].out_fd >= 0) {
                pfds[npfds].fd = procs[i].out_fd;
                pfds[npfds].events = POLLIN;
                pfds[npfds].revents = 0;
                pmap_idx[npfds] = i;
                pmap_is_err[npfds] = false;
                npfds++;
            }
            if (procs[i].err_open && procs[i].err_fd >= 0) {
                pfds[npfds].fd = procs[i].err_fd;
                pfds[npfds].events = POLLIN;
                pfds[npfds].revents = 0;
                pmap_idx[npfds] = i;
                pmap_is_err[npfds] = true;
                npfds++;
            }
        }

        if (npfds > 0) {
            int pr = poll(pfds, npfds, 100);
            if (pr > 0) {
                for (nfds_t k = 0; k < npfds; k++) {
                    if (!(pfds[k].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL))) continue;
                    size_t wi = pmap_idx[k];
                    WorkerProc *w = &procs[wi];
                    SubagentResult *r = &results_out[wi];
                    if (r->state != SUB_STATE_RUNNING) continue;
                    char chunk[4096];
                    if (!pmap_is_err[k]) {
                        for (;;) {
                            ssize_t got = read(w->out_fd, chunk, sizeof(chunk));
                            if (got > 0) {
                                if (r->output.len + (size_t)got > SUBAGENT_MAX_OUT_BYTES) {
                                    kill_and_reap_worker(w);
                                    r->dt_ms = (now_mono_ns() - w->t0_ns) / 1000000ULL;
                                    r->state = SUB_STATE_ERR;
                                    snprintf(r->err, sizeof(r->err), "output exceeded %u bytes",
                                             (unsigned)SUBAGENT_MAX_OUT_BYTES);
                                    active--;
                                    break;
                                }
                                (void)buf_append(&r->output, chunk, (size_t)got);
                            } else if (got == 0) {
                                close(w->out_fd);
                                w->out_fd = -1;
                                w->out_open = false;
                                break;
                            } else {
                                if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                                if (errno == EINTR) continue;
                                close(w->out_fd);
                                w->out_fd = -1;
                                w->out_open = false;
                                break;
                            }
                        }
                    } else {
                        for (;;) {
                            ssize_t got = read(w->err_fd, chunk, sizeof(chunk));
                            if (got > 0) {
                                append_err_tail(w, chunk, (size_t)got);
                            } else if (got == 0) {
                                close(w->err_fd);
                                w->err_fd = -1;
                                w->err_open = false;
                                break;
                            } else {
                                if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                                if (errno == EINTR) continue;
                                close(w->err_fd);
                                w->err_fd = -1;
                                w->err_open = false;
                                break;
                            }
                        }
                    }
                }
            }
        } else {
            struct timespec ts = { .tv_sec = 0, .tv_nsec = 20000000L };
            nanosleep(&ts, NULL);
        }

        /* Reap completed workers once their pipes closed (or exited). */
        for (size_t i = 0; i < n; i++) {
            if (results_out[i].state != SUB_STATE_RUNNING) continue;
            WorkerProc *w = &procs[i];
            if (!w->exited && w->pid > 0) {
                int st = 0;
                pid_t wr = waitpid(w->pid, &st, WNOHANG);
                if (wr == w->pid) {
                    w->wait_status = st;
                    w->exited = true;
                }
            }
            if (w->exited && !w->out_open && !w->err_open) {
                SubagentResult *r = &results_out[i];
                r->dt_ms = (now_mono_ns() - w->t0_ns) / 1000000ULL;
                /* Clean up any detached grandchildren left in the worker's process group. */
                if (w->pid > 0) (void)kill(-w->pid, SIGKILL);
                w->pid = -1;
                if (WIFEXITED(w->wait_status)) {
                    r->exit_code = WEXITSTATUS(w->wait_status);
                } else if (WIFSIGNALED(w->wait_status)) {
                    r->exit_code = 128 + WTERMSIG(w->wait_status);
                } else {
                    r->exit_code = 1;
                }
                if (r->exit_code == 0) {
                    r->ok = true;
                    r->state = SUB_STATE_OK;
                } else {
                    r->ok = false;
                    r->state = SUB_STATE_ERR;
                    if (w->err_tail[0]) {
                        char trim[200];
                        copy_single_line_utf8(trim, sizeof(trim), w->err_tail, w->err_len);
                        snprintf(r->err, sizeof(r->err), "exit %d: %s", r->exit_code, trim);
                    } else {
                        snprintf(r->err, sizeof(r->err), "worker exited with code %d", r->exit_code);
                    }
                }
                active--;
                emit_progress(progress_cb, cb_ctx, procs, results_out, n, batch_t0);
                last_cb_ns = now_mono_ns();
            }
        }

        uint64_t tnow = now_mono_ns();
        if (progress_cb && (last_cb_ns == 0 || (tnow - last_cb_ns) >= 100000000ULL)) {
            emit_progress(progress_cb, cb_ctx, procs, results_out, n, batch_t0);
            last_cb_ns = tnow;
        }
    }

    /* Single-writer ingestion into parent Store + deterministic ephemeral cleanup. */
    for (size_t i = 0; i < n; i++) {
        ingest_worker_result(parent_store, compact_cfg, cfg->odd_path, &results_out[i]);
        cleanup_worker_dir(procs[i].work_dir);
    }
    (void)rmdir(run_dir);
    emit_progress(progress_cb, cb_ctx, procs, results_out, n, batch_t0);
    return true;
}
