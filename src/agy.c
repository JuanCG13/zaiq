#include "agy.h"
#include "json.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define AGY_MAX_LINE_BYTES (16u * 1024u * 1024u)

static void set_nonblock_cloexec(int fd) {
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) (void)fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    (void)fcntl(fd, F_SETFD, FD_CLOEXEC);
}

static void append_err_tail(AgySession *as, const char *data, size_t len) {
    if (!data || len == 0) return;
    size_t cap = sizeof(as->err_tail) - 1u;
    if (len >= cap) {
        memcpy(as->err_tail, data + (len - cap), cap);
        as->err_len = cap;
        as->err_tail[cap] = '\0';
        return;
    }
    if (as->err_len + len > cap) {
        size_t drop = (as->err_len + len) - cap;
        memmove(as->err_tail, as->err_tail + drop, as->err_len - drop);
        as->err_len -= drop;
    }
    memcpy(as->err_tail + as->err_len, data, len);
    as->err_len += len;
    as->err_tail[as->err_len] = '\0';
}

static double agy_json_num(const JsonVal *obj, const char *key, double fallback) {
    const JsonVal *v = json_get(obj, key);
    return (v && v->type == JSON_NUM) ? v->u.num : fallback;
}

static void extract_tool_preview(const char *cwd, const JsonVal *params, char *dst, size_t dst_cap) {
    if (!dst || dst_cap == 0) return;
    dst[0] = '\0';
    if (!params || params->type != JSON_OBJ) return;
    static const char *keys[] = {
        "CommandLine", "command", "TargetFile", "Path", "path",
        "SearchPath", "Query", "query", "Url", "url", "DirectoryPath", NULL
    };
    size_t clen = (cwd && cwd[0]) ? strlen(cwd) : 0u;
    for (int i = 0; keys[i]; i++) {
        size_t vlen = 0;
        const char *v = json_get_str_len(params, keys[i], &vlen);
        if (v && vlen > 0) {
            if (clen > 0 && vlen >= clen && strncmp(v, cwd, clen) == 0) {
                if (vlen == clen) {
                    copy_single_line_utf8(dst, dst_cap, ".", 1u);
                    return;
                }
                if (v[clen] == '/') {
                    v += clen + 1u;
                    vlen -= clen + 1u;
                }
            }
            copy_single_line_utf8(dst, dst_cap, v, vlen);
            return;
        }
    }
}

static bool tool_output_is_err(const char *state, const JsonVal *su, const char *out) {
    if (state && (strcmp(state, "ERROR") == 0 || strcmp(state, "FAILED") == 0)) return true;
    const JsonVal *err_v = json_get(su, "error");
    if (err_v && err_v->type != JSON_NULL &&
        !(err_v->type == JSON_STR && err_v->u.str.len == 0)) {
        return true;
    }
    if (out && strncmp(out, "Command exited with code ", 25u) == 0) {
        int code = atoi(out + 25);
        if (code != 0) return true;
    }
    return false;
}

static bool write_ndjson_cancel(int fd, const char *data, size_t len,
                                uint64_t idle_ns, volatile sig_atomic_t *cancel_flag,
                                bool *timed_out_io) {
    if (timed_out_io) *timed_out_io = false;
    uint64_t deadline_ns = idle_ns ? (now_mono_ns() + idle_ns) : 0u;
    size_t off = 0;
    while (off < len) {
        if (cancel_flag && *cancel_flag) return false;
        if (deadline_ns > 0 && now_mono_ns() >= deadline_ns) {
            if (timed_out_io) *timed_out_io = true;
            return false;
        }
        ssize_t n = write(fd, data + off, len - off);
        if (n > 0) {
            off += (size_t)n;
            if (idle_ns) deadline_ns = now_mono_ns() + idle_ns;
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            struct pollfd pfd = { .fd = fd, .events = POLLOUT, .revents = 0 };
            (void)poll(&pfd, 1, 80);
            continue;
        }
        return false;
    }
    return true;
}

static void drain_err_fd(AgySession *as, bool *err_open_io) {
    if (!err_open_io || !*err_open_io || as->err_fd < 0) return;
    char ebuf[1024];
    for (;;) {
        ssize_t en = read(as->err_fd, ebuf, sizeof(ebuf));
        if (en > 0) {
            append_err_tail(as, ebuf, (size_t)en);
            continue;
        }
        if (en == 0) {
            *err_open_io = false;
            return;
        }
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) return;
        *err_open_io = false;
        return;
    }
}

static void kill_and_reap(AgySession *as) {
    if (as->pid <= 0) return;
    if (kill(-as->pid, SIGKILL) != 0 && errno == ESRCH) {
        (void)kill(as->pid, SIGKILL);
    }
    int st = 0;
    while (waitpid(as->pid, &st, 0) < 0 && errno == EINTR) {}
    as->pid = -1;
}

void agy_init(AgySession *as) {
    memset(as, 0, sizeof(*as));
    as->pid = -1;
    as->in_fd = -1;
    as->out_fd = -1;
    as->err_fd = -1;
    const char *env_bin = getenv("ZAIQ_AGY_BIN");
    const char *bin = (env_bin && env_bin[0]) ? env_bin : "agy";
    copy_single_line_utf8(as->bin, sizeof(as->bin), bin, strlen(bin));
    buf_init(&as->line_buf);
}

bool agy_is_alive(const AgySession *as) {
    return as && as->pid > 0 && as->in_fd >= 0 && as->out_fd >= 0;
}

void agy_close(AgySession *as) {
    if (!as) return;
    if (as->in_fd >= 0) { close(as->in_fd); as->in_fd = -1; }
    if (as->pid > 0) {
        /* Give agy a brief window to exit cleanly on stdin EOF before SIGKILL. */
        bool reaped = false;
        for (int i = 0; i < 20; i++) {
            int st = 0;
            pid_t r = waitpid(as->pid, &st, WNOHANG);
            if (r == as->pid || (r < 0 && errno == ECHILD)) {
                reaped = true;
                as->pid = -1;
                break;
            }
            struct timespec ts = { .tv_sec = 0, .tv_nsec = 10000000L };
            nanosleep(&ts, NULL);
        }
        if (!reaped) kill_and_reap(as);
    }
    if (as->out_fd >= 0) { close(as->out_fd); as->out_fd = -1; }
    if (as->err_fd >= 0) { close(as->err_fd); as->err_fd = -1; }
    buf_free(&as->line_buf);
    buf_init(&as->line_buf);
    as->conv_id[0] = '\0';
    as->seeded = false;
    as->prev_in_tok = 0;
    as->prev_out_tok = 0;
    as->prev_cache_tok = 0;
    as->prev_think_tok = 0;
    as->last_ctx_used = 0;
    as->err_tail[0] = '\0';
    as->err_len = 0;
}

bool agy_ensure_started(AgySession *as, const char *model, const char *effort,
                        const char *cwd, char *err_out, size_t err_cap) {
    if (!as) return false;
    const char *m = (model && model[0]) ? model : AGY_DEFAULT_MODEL;
    const char *ef = (effort && effort[0]) ? effort : "";
    char real_cwd[4096];
    const char *c = (cwd && cwd[0]) ? (realpath(cwd, real_cwd) ? real_cwd : cwd) : "";

    if (agy_is_alive(as)) {
        int st = 0;
        pid_t r = waitpid(as->pid, &st, WNOHANG);
        if (r == 0 && strcmp(as->model, m) == 0 &&
            strcmp(as->effort, ef) == 0 && strcmp(as->cwd, c) == 0) {
            return true; /* Reuse warm persistent process. */
        }
        if (r == as->pid) as->pid = -1;
        agy_close(as);
    }

    int in_p[2] = { -1, -1 };
    int out_p[2] = { -1, -1 };
    int err_p[2] = { -1, -1 };
    if (pipe(in_p) != 0 || pipe(out_p) != 0 || pipe(err_p) != 0) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "pipe failed: %s", strerror(errno));
        if (in_p[0] >= 0) { close(in_p[0]); close(in_p[1]); }
        if (out_p[0] >= 0) { close(out_p[0]); close(out_p[1]); }
        if (err_p[0] >= 0) { close(err_p[0]); close(err_p[1]); }
        return false;
    }

    pid_t pid = fork();
    if (pid < 0) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "fork failed: %s", strerror(errno));
        close(in_p[0]); close(in_p[1]);
        close(out_p[0]); close(out_p[1]);
        close(err_p[0]); close(err_p[1]);
        return false;
    }
    if (pid == 0) {
        (void)setpgid(0, 0);
        if (dup2(in_p[0], STDIN_FILENO) < 0 ||
            dup2(out_p[1], STDOUT_FILENO) < 0 ||
            dup2(err_p[1], STDERR_FILENO) < 0) {
            _exit(126);
        }
        close(in_p[0]); close(in_p[1]);
        close(out_p[0]); close(out_p[1]);
        close(err_p[0]); close(err_p[1]);
        if (c[0] && chdir(c) != 0) _exit(126);
        char *argv[16];
        int ai = 0;
        argv[ai++] = as->bin;
        argv[ai++] = "--input-format";
        argv[ai++] = "stream-json";
        argv[ai++] = "--output-format";
        argv[ai++] = "stream-json";
        argv[ai++] = "--disable-slash-commands";
        argv[ai++] = "--dangerously-skip-permissions";
        argv[ai++] = "--model";
        argv[ai++] = (char *)m;
        if (ef[0]) {
            argv[ai++] = "--effort";
            argv[ai++] = (char *)ef;
        }
        argv[ai] = NULL;
        execvp(as->bin, argv);
        _exit(127);
    }

    close(in_p[0]);
    close(out_p[1]);
    close(err_p[1]);
    set_nonblock_cloexec(in_p[1]);
    set_nonblock_cloexec(out_p[0]);
    set_nonblock_cloexec(err_p[0]);

    as->pid = pid;
    as->in_fd = in_p[1];
    as->out_fd = out_p[0];
    as->err_fd = err_p[0];
    copy_single_line_utf8(as->model, sizeof(as->model), m, strlen(m));
    copy_single_line_utf8(as->effort, sizeof(as->effort), ef, strlen(ef));
    copy_single_line_utf8(as->cwd, sizeof(as->cwd), c, strlen(c));
    as->conv_id[0] = '\0';
    as->seeded = false;
    as->prev_in_tok = 0;
    as->prev_out_tok = 0;
    as->prev_cache_tok = 0;
    as->prev_think_tok = 0;
    as->last_ctx_used = 0;
    as->err_tail[0] = '\0';
    as->err_len = 0;
    buf_clear(&as->line_buf);
    return true;
}

static bool handle_agy_line(AgySession *as, const char *line, size_t len,
                            const AgyCallbacks *cb, AgyTurnResult *out, Buf *resp_out,
                            bool *done_io) {
    while (len > 0 && (line[len - 1] == '\r' || line[len - 1] == ' ')) len--;
    if (len == 0) return true;

    Arena a;
    arena_init(&a, 16384u);
    const char *jerr = NULL;
    const JsonVal *root = json_parse(line, len, &a, &jerr);
    if (!root || root->type != JSON_OBJ) {
        arena_free(&a);
        return true; /* Ignore stray non-JSON stdout banner lines if any. */
    }

    const char *ev = json_get_str(root, "event", "");
    if (strcmp(ev, "init") == 0) {
        const char *cid = json_get_str(root, "conversation_id", "");
        if (cid[0]) copy_single_line_utf8(as->conv_id, sizeof(as->conv_id), cid, strlen(cid));
    } else if (strcmp(ev, "step_update") == 0) {
        const JsonVal *su = json_get(root, "step_update");
        const char *st_type = json_get_str(su, "step_type", "");
        const char *state = json_get_str(su, "state", "");
        if (strcmp(st_type, "agent_response") == 0) {
            size_t dlen = 0;
            const char *delta = json_get_str_len(su, "text_delta", &dlen);
            if (delta && dlen > 0 && cb && cb->on_text_delta) {
                cb->on_text_delta(cb->ctx, delta, dlen);
            }
            if (strcmp(state, "DONE") == 0) {
                const JsonVal *u = json_get(su, "usage");
                int64_t ui = json_get_i64(u, "input_tokens", 0);
                int64_t uo = json_get_i64(u, "output_tokens", 0);
                int64_t uc = json_get_i64(u, "cache_read_tokens", 0);
                int64_t ut = json_get_i64(u, "thinking_tokens", 0);
                if (ui > 0) out->step_in_sum += (uint64_t)ui;
                if (uo > 0) out->step_out_sum += (uint64_t)uo;
                if (ut > 0) out->step_think_sum += (uint64_t)ut;
                double dur_s = agy_json_num(su, "duration_seconds", 0.0);
                size_t ctx = 0;
                if (ui > 0) ctx += (size_t)ui;
                if (uc > 0) ctx += (size_t)uc;
                if (ctx > 0) as->last_ctx_used = ctx;
                out->ctx_used = as->last_ctx_used;
                uint64_t llm_ms = dur_s > 0.0 ? (uint64_t)(dur_s * 1000.0) : 0u;
                if (cb && cb->on_agent_step_done) {
                    cb->on_agent_step_done(cb->ctx, llm_ms,
                                           ui > 0 ? (uint64_t)ui : 0u,
                                           uo > 0 ? (uint64_t)uo : 0u,
                                           ut > 0 ? (uint64_t)ut : 0u,
                                           as->last_ctx_used);
                }
                if (cb && cb->on_ctx_update &&
                    cb->on_ctx_update(cb->ctx, as->last_ctx_used, llm_ms, false)) {
                    out->rolled_midturn = true;
                    out->in_tok = out->step_in_sum;
                    out->out_tok = out->step_out_sum;
                    out->think_tok = out->step_think_sum;
                    *done_io = true;
                }
            }
        } else if (strcmp(st_type, "tool") == 0) {
            const char *tname = json_get_str(su, "tool_name", "tool");
            const JsonVal *tinfo = json_get(su, "tool_info");
            const JsonVal *params = json_get(tinfo, "parameters");
            char preview[80];
            extract_tool_preview(as->cwd, params, preview, sizeof(preview));
            if (strcmp(state, "ACTIVE") == 0) {
                if (cb && cb->on_tool_start) cb->on_tool_start(cb->ctx, tname, preview);
            } else if (strcmp(state, "DONE") == 0 || strcmp(state, "ERROR") == 0 || strcmp(state, "FAILED") == 0) {
                const char *tout = json_get_str(tinfo, "output", "");
                double dur_s = agy_json_num(su, "duration_seconds", 0.0);
                uint64_t tus = dur_s > 0.0 ? (uint64_t)(dur_s * 1000000.0) : 0u;
                bool is_err = tool_output_is_err(state, su, tout);
                out->tool_count++;
                if (cb && cb->on_tool_done) cb->on_tool_done(cb->ctx, tname, preview, is_err, tus, tout);
                if (cb && cb->on_ctx_update) (void)cb->on_ctx_update(cb->ctx, as->last_ctx_used, 0u, true);
            }
        }
    } else if (strcmp(ev, "result") == 0) {
        const JsonVal *res = json_get(root, "result");
        const char *status = json_get_str(res, "status", "");
        copy_single_line_utf8(out->status, sizeof(out->status), status, strlen(status));
        const char *cid = json_get_str(res, "conversation_id", "");
        if (cid[0]) copy_single_line_utf8(as->conv_id, sizeof(as->conv_id), cid, strlen(cid));

        size_t rlen = 0;
        const char *rtext = json_get_str_len(res, "response", &rlen);
        if (resp_out && rtext && rlen > 0) {
            buf_clear(resp_out);
            buf_append(resp_out, rtext, rlen);
            while (resp_out->len > 0 &&
                   (resp_out->data[resp_out->len - 1] == '\n' || resp_out->data[resp_out->len - 1] == '\r')) {
                resp_out->data[--resp_out->len] = '\0';
            }
        }

        const JsonVal *u = json_get(res, "usage");
        if (u && u->type == JSON_OBJ) {
            int64_t ci = json_get_i64(u, "input_tokens", 0);
            int64_t co = json_get_i64(u, "output_tokens", 0);
            int64_t cc = json_get_i64(u, "cache_read_tokens", 0);
            int64_t ct = json_get_i64(u, "thinking_tokens", 0);
            uint64_t uci = ci > 0 ? (uint64_t)ci : 0u;
            uint64_t uco = co > 0 ? (uint64_t)co : 0u;
            uint64_t ucc = cc > 0 ? (uint64_t)cc : 0u;
            uint64_t uct = ct > 0 ? (uint64_t)ct : 0u;

            out->in_tok    = (uci >= as->prev_in_tok)    ? (uci - as->prev_in_tok)    : uci;
            out->out_tok   = (uco >= as->prev_out_tok)   ? (uco - as->prev_out_tok)   : uco;
            out->cache_tok = (ucc >= as->prev_cache_tok) ? (ucc - as->prev_cache_tok) : ucc;
            if (json_get(u, "thinking_tokens")) {
                out->think_tok = (uct >= as->prev_think_tok) ? (uct - as->prev_think_tok) : uct;
                as->prev_think_tok = uct;
            } else if (out->step_think_sum > 0u) {
                out->think_tok = out->step_think_sum;
            }
            as->prev_in_tok    = uci;
            as->prev_out_tok   = uco;
            as->prev_cache_tok = ucc;
        } else if (out->step_think_sum > 0u) {
            out->think_tok = out->step_think_sum;
        }
        out->ctx_used = as->last_ctx_used;

        if (strcmp(status, "SUCCESS") == 0) {
            out->ok = true;
        } else {
            const char *emsg = json_get_str(res, "error", "");
            if (emsg[0]) {
                copy_single_line_utf8(out->err, sizeof(out->err), emsg, strlen(emsg));
            } else {
                snprintf(out->err, sizeof(out->err), "agy result status=%s",
                         status[0] ? status : "unknown");
            }
        }
        *done_io = true;
    }

    arena_free(&a);
    return true;
}

bool agy_send_turn(AgySession *as, const char *prompt, int timeout_sec,
                   volatile sig_atomic_t *cancel_flag,
                   const AgyCallbacks *cb, AgyTurnResult *out, Buf *resp_out) {
    memset(out, 0, sizeof(*out));
    if (resp_out) buf_clear(resp_out);
    if (!agy_is_alive(as) || !prompt) {
        snprintf(out->err, sizeof(out->err), "agy session not running");
        return false;
    }

    uint64_t t0 = now_mono_ns();
    uint64_t idle_ns = (timeout_sec > 0) ? ((uint64_t)timeout_sec * 1000000000ULL) : 0u;
    uint64_t deadline_ns = idle_ns ? (t0 + idle_ns) : 0u;

    Buf payload;
    buf_init(&payload);
    buf_append_str(&payload, "{\"event\":\"user\",\"message\":{\"content\":[{\"type\":\"text\",\"text\":");
    buf_append_json_str(&payload, prompt, strlen(prompt));
    buf_append_str(&payload, "}]}}\n");

    bool w_to = false;
    if (!write_ndjson_cancel(as->in_fd, payload.data, payload.len, idle_ns, cancel_flag, &w_to)) {
        buf_free(&payload);
        if (cancel_flag && *cancel_flag) {
            out->cancelled = true;
        } else if (w_to) {
            out->timed_out = true;
            snprintf(out->err, sizeof(out->err), "agy write timed out after %ds", timeout_sec);
        } else {
            snprintf(out->err, sizeof(out->err), "failed writing to agy pipe: %s", strerror(errno));
        }
        agy_close(as);
        out->dt_ms = (now_mono_ns() - t0) / 1000000ULL;
        return false;
    }
    buf_free(&payload);
    if (idle_ns) deadline_ns = now_mono_ns() + idle_ns;

    bool done = false;
    bool out_open = true;
    bool err_open = (as->err_fd >= 0);

    while (!done && out_open) {
        if (cancel_flag && *cancel_flag) {
            out->cancelled = true;
            kill_and_reap(as);
            agy_close(as);
            out->dt_ms = (now_mono_ns() - t0) / 1000000ULL;
            return false;
        }
        if (deadline_ns > 0 && now_mono_ns() >= deadline_ns) {
            out->timed_out = true;
            snprintf(out->err, sizeof(out->err),
                     "agy idle timed out after %ds (no stdout events — raise with --timeout N or 0 to disable, then /continue)",
                     timeout_sec);
            kill_and_reap(as);
            agy_close(as);
            out->dt_ms = (now_mono_ns() - t0) / 1000000ULL;
            return false;
        }

        struct pollfd pfds[2];
        pfds[0].fd = as->out_fd;
        pfds[0].events = POLLIN;
        pfds[0].revents = 0;
        pfds[1].fd = err_open ? as->err_fd : -1;
        pfds[1].events = POLLIN;
        pfds[1].revents = 0;

        int pr = poll(pfds, 2, 100);
        if (pr < 0) {
            if (errno == EINTR) continue;
            snprintf(out->err, sizeof(out->err), "poll agy failed: %s", strerror(errno));
            agy_close(as);
            out->dt_ms = (now_mono_ns() - t0) / 1000000ULL;
            return false;
        }

        if (err_open && (pfds[1].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL))) {
            drain_err_fd(as, &err_open);
        }

        if (pfds[0].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL)) {
            char rbuf[4096];
            for (;;) {
                ssize_t rn = read(as->out_fd, rbuf, sizeof(rbuf));
                if (rn > 0) {
                    /* Refresh idle deadline on every active stdout chunk so long tool chains never falsely time out. */
                    if (idle_ns) deadline_ns = now_mono_ns() + idle_ns;
                    if (as->line_buf.len + (size_t)rn > AGY_MAX_LINE_BYTES) {
                        snprintf(out->err, sizeof(out->err), "agy output line exceeded %u bytes",
                                 (unsigned)AGY_MAX_LINE_BYTES);
                        kill_and_reap(as);
                        agy_close(as);
                        out->dt_ms = (now_mono_ns() - t0) / 1000000ULL;
                        return false;
                    }
                    buf_append(&as->line_buf, rbuf, (size_t)rn);
                    for (;;) {
                        char *nl = (char *)memchr(as->line_buf.data, '\n', as->line_buf.len);
                        if (!nl) break;
                        size_t ll = (size_t)(nl - as->line_buf.data);
                        (void)handle_agy_line(as, as->line_buf.data, ll, cb, out, resp_out, &done);
                        size_t rem = as->line_buf.len - (ll + 1u);
                        if (rem > 0) memmove(as->line_buf.data, nl + 1, rem);
                        as->line_buf.len = rem;
                        as->line_buf.data[rem] = '\0';
                        if (done) break;
                    }
                    if (done) break;
                } else if (rn == 0) {
                    if (as->line_buf.len > 0 && !done) {
                        (void)handle_agy_line(as, as->line_buf.data, as->line_buf.len,
                                              cb, out, resp_out, &done);
                        buf_clear(&as->line_buf);
                    }
                    out_open = false;
                    break;
                } else {
                    if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                    if (errno == EINTR) continue;
                    out_open = false;
                    break;
                }
            }
        }
    }

    out->dt_ms = (now_mono_ns() - t0) / 1000000ULL;
    if (out->rolled_midturn) {
        kill_and_reap(as);
        agy_close(as);
        return true;
    }
    if (!done) {
        drain_err_fd(as, &err_open);
        if (as->err_tail[0]) {
            char trim[320];
            size_t tcap = sizeof(trim) - 1u;
            const char *src = as->err_tail;
            size_t slen = as->err_len;
            if (slen > tcap) {
                src += (slen - tcap);
                slen = tcap;
                while (slen > 0 && ((unsigned char)*src & 0xC0u) == 0x80u) {
                    src++;
                    slen--;
                }
            }
            copy_single_line_utf8(trim, sizeof(trim), src, slen);
            snprintf(out->err, sizeof(out->err), "agy exited before result: %s", trim);
        } else {
            snprintf(out->err, sizeof(out->err), "agy exited before result (EOF)");
        }
        agy_close(as);
        return false;
    }
    if (!out_open) {
        /* Final unterminated result arrived at stdout EOF: tear down dead session cleanly. */
        agy_close(as);
    }
    return out->ok;
}
