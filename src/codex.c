#include "codex.h"
#include "json.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CODEX_MAX_LINE_BYTES (2u * 1024u * 1024u)

const char *codex_bin_name(void) {
    const char *e = getenv("ZAIQ_CODEX_BIN");
    return (e && e[0]) ? e : "codex";
}

void codex_init(CodexSession *cs) {
    memset(cs, 0, sizeof(*cs));
}

void codex_reset(CodexSession *cs) {
    if (!cs) return;
    cs->thread_id[0] = '\0';
    cs->seeded = false;
    cs->last_ctx_used = 0;
}

static bool valid_thread_id(const char *s) {
    if (!s || !s[0] || s[0] == '-') return false;
    size_t n = 0;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++, n++) {
        if (n >= 120u) return false;
        if (!(isalnum(*p) || *p == '-' || *p == '_' || *p == '.')) return false;
    }
    return n > 0;
}

static void strip_cwd_prefix(const char *cwd, const char *in, char *out, size_t cap) {
    if (!in) { if (cap) out[0] = '\0'; return; }
    size_t clen = cwd ? strlen(cwd) : 0u;
    if (clen > 1u && strncmp(in, cwd, clen) == 0 && in[clen] == '/') {
        in += clen + 1u;
    }
    copy_single_line_utf8(out, cap, in, strlen(in));
}

static bool valid_model_name(const char *s) {
    if (!s || !s[0] || s[0] == '-') return false;
    size_t n = 0;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++, n++) {
        if (n >= 255u) return false;
        if (!(isalnum(*p) || *p == '.' || *p == '_' || *p == ':' || *p == '/' || *p == '@' || *p == '-')) {
            return false;
        }
    }
    return n > 0;
}

bool codex_run_device_login(char *err_out, size_t err_cap) {
    if (err_out && err_cap) err_out[0] = '\0';
    const char *bin = codex_bin_name();
    pid_t pid = fork();
    if (pid < 0) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "fork failed");
        return false;
    }
    if (pid == 0) {
        long max_fd = sysconf(_SC_OPEN_MAX);
        if (max_fd < 0 || max_fd > 4096) max_fd = 4096;
        for (int fd = 3; fd < (int)max_fd; fd++) close(fd);
        char *argv[] = { (char *)bin, "login", "--device-auth", NULL };
        execvp(bin, argv);
        _exit(127);
    }
    int st = 0;
    while (waitpid(pid, &st, 0) < 0) {
        if (errno != EINTR) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "waitpid failed");
            return false;
        }
    }
    if (WIFEXITED(st) && WEXITSTATUS(st) == 0) return true;
    if (WIFEXITED(st) && WEXITSTATUS(st) == 127) {
        if (err_out && err_cap) {
            snprintf(err_out, err_cap,
                     "'codex' CLI not found on PATH — install it first (e.g. `npm i -g @openai/codex`), "
                     "or use `--provider openai` with OPENAI_API_KEY");
        }
        return false;
    }
    if (err_out && err_cap) {
        snprintf(err_out, err_cap, "codex login --device-auth exited %d",
                 WIFEXITED(st) ? WEXITSTATUS(st) : -1);
    }
    return false;
}

static void append_tail(char *tail, size_t cap, const char *src, size_t n) {
    if (!src || n == 0 || cap < 2u) return;
    size_t lim = cap - 1u;
    size_t cur = strlen(tail);
    if (n >= lim) {
        memcpy(tail, src + (n - lim), lim);
        tail[lim] = '\0';
        return;
    }
    if (cur + n > lim) {
        size_t drop = (cur + n) - lim;
        memmove(tail, tail + drop, cur - drop);
        cur -= drop;
    }
    memcpy(tail + cur, src, n);
    tail[cur + n] = '\0';
}

static void kill_reap_group(pid_t pid) {
    if (pid <= 0) return;
    if (kill(-pid, SIGKILL) != 0 && errno == ESRCH) {
        (void)kill(pid, SIGKILL);
    }
    int st = 0;
    while (waitpid(pid, &st, 0) < 0) {
        if (errno != EINTR) break;
    }
}

static void process_codex_line(CodexSession *cs, const char *line, size_t len,
                               const CodexCallbacks *cb, CodexTurnResult *res,
                               Buf *last_msg, bool *had_turn_failed) {
    while (len > 0 && (line[len - 1u] == '\r' || line[len - 1u] == '\n')) len--;
    if (len == 0 || line[0] != '{') return;

    Arena a;
    arena_init(&a, 8192u);
    const JsonVal *root = json_parse(line, len, &a, NULL);
    if (!root || root->type != JSON_OBJ) {
        arena_free(&a);
        return;
    }
    const char *etype = json_get_str(root, "type", "");

    if (strcmp(etype, "thread.started") == 0) {
        const char *tid = json_get_str(root, "thread_id", NULL);
        if (valid_thread_id(tid)) {
            copy_single_line_utf8(cs->thread_id, sizeof(cs->thread_id), tid, strlen(tid));
        }
    } else if (strcmp(etype, "turn.completed") == 0) {
        const JsonVal *u = json_get(root, "usage");
        if (u && u->type == JSON_OBJ) {
            int64_t in_t  = json_get_i64(u, "input_tokens", 0);
            int64_t out_t = json_get_i64(u, "output_tokens", 0);
            int64_t ca_t  = json_get_i64(u, "cached_input_tokens", 0);
            if (in_t > 0)  res->in_tok += (uint64_t)in_t;
            if (out_t > 0) res->out_tok += (uint64_t)out_t;
            if (ca_t > 0)  res->cache_tok += (uint64_t)ca_t;
            if (in_t > 0) {
                res->ctx_used = (size_t)in_t;
                cs->last_ctx_used = (size_t)in_t;
            }
        }
    } else if (strcmp(etype, "turn.failed") == 0 || strcmp(etype, "error") == 0) {
        const JsonVal *ev = json_get(root, "error");
        const char *em = ev ? json_get_str(ev, "message", NULL) : json_get_str(root, "message", NULL);
        if (!em || !em[0]) em = "codex turn failed";
        copy_single_line_utf8(res->err, sizeof(res->err), em, strlen(em));
        *had_turn_failed = true;
    } else if (strcmp(etype, "item.started") == 0 || strcmp(etype, "item.completed") == 0) {
        bool completed = (strcmp(etype, "item.completed") == 0);
        const JsonVal *it = json_get(root, "item");
        if (it && it->type == JSON_OBJ) {
            const char *itype = json_get_str(it, "type", "");
            if (strcmp(itype, "agent_message") == 0 && completed) {
                size_t tl = 0;
                const char *txt = json_get_str_len(it, "text", &tl);
                if (txt && tl > 0) {
                    if (last_msg->len > 0 && cb && cb->on_commentary) {
                        cb->on_commentary(cb->ctx, last_msg->data);
                    }
                    buf_clear(last_msg);
                    buf_append(last_msg, txt, tl);
                }
            } else if (strcmp(itype, "reasoning") == 0 && completed) {
                const char *txt = json_get_str(it, "text", NULL);
                if (txt && txt[0] && cb && cb->on_reasoning) {
                    cb->on_reasoning(cb->ctx, txt);
                }
            } else if (strcmp(itype, "command_execution") == 0) {
                const char *cmd = json_get_str(it, "command", "");
                char prev[96];
                strip_cwd_prefix(cs->cwd, cmd, prev, sizeof(prev));
                if (!completed) {
                    if (cb && cb->on_tool_start) cb->on_tool_start(cb->ctx, "shell", prev);
                } else {
                    res->tool_count++;
                    int ec = (int)json_get_i64(it, "exit_code", 0);
                    const char *out = json_get_str(it, "aggregated_output", "");
                    if (cb && cb->on_tool_done) {
                        cb->on_tool_done(cb->ctx, "shell", prev, ec != 0, 0, out);
                    }
                }
            } else if (strcmp(itype, "mcp_tool_call") == 0) {
                const char *sv = json_get_str(it, "server", "");
                const char *tl = json_get_str(it, "tool", "");
                char prev[128];
                snprintf(prev, sizeof(prev), "%.50s%s%.60s", sv, (sv[0] && tl[0]) ? "::" : "", tl);
                if (!completed) {
                    if (cb && cb->on_tool_start) cb->on_tool_start(cb->ctx, "mcp", prev);
                } else {
                    res->tool_count++;
                    const char *st = json_get_str(it, "status", "completed");
                    const JsonVal *ev = json_get(it, "error");
                    bool has_err_val = ev && ev->type != JSON_NULL &&
                                       !(ev->type == JSON_STR && ev->u.str.len == 0);
                    bool is_e = (strcmp(st, "failed") == 0 || has_err_val);
                    if (cb && cb->on_tool_done) cb->on_tool_done(cb->ctx, "mcp", prev, is_e, 0, "");
                }
            } else if (strcmp(itype, "file_change") == 0 && completed) {
                res->tool_count++;
                const char *st = json_get_str(it, "status", "completed");
                bool is_e = (strcmp(st, "failed") == 0);
                if (cb && cb->on_tool_done) cb->on_tool_done(cb->ctx, "file_change", "", is_e, 0, "");
            }
        }
    }

    arena_free(&a);
}

bool codex_send_turn(CodexSession *cs, const char *model, const char *cwd,
                     bool read_only, const char *prompt,
                     int timeout_sec, volatile sig_atomic_t *cancel_flag,
                     const CodexCallbacks *cb, CodexTurnResult *res_out, Buf *resp_out) {
    if (res_out) memset(res_out, 0, sizeof(*res_out));
    if (resp_out) buf_clear(resp_out);
    if (!cs || !prompt) return false;

    const char *m = (model && model[0]) ? model : CODEX_DEFAULT_MODEL;
    if (!valid_model_name(m)) {
        if (res_out) snprintf(res_out->err, sizeof(res_out->err), "invalid codex model name");
        return false;
    }
    char real_cwd[4096];
    const char *c = (cwd && cwd[0]) ? (realpath(cwd, real_cwd) ? real_cwd : cwd) : "";

    /* Reset thread if model or cwd changed. */
    if ((cs->model[0] && strcmp(cs->model, m) != 0) ||
        (cs->cwd[0] && c[0] && strcmp(cs->cwd, c) != 0)) {
        codex_reset(cs);
    }
    copy_single_line_utf8(cs->model, sizeof(cs->model), m, strlen(m));
    copy_single_line_utf8(cs->cwd, sizeof(cs->cwd), c, strlen(c));

    int in_p[2] = { -1, -1 }, out_p[2] = { -1, -1 }, err_p[2] = { -1, -1 };
    if (!pipe_cloexec(in_p, false) || !pipe_cloexec(out_p, false) || !pipe_cloexec(err_p, false)) {
        if (in_p[0] >= 0)  { close(in_p[0]);  close(in_p[1]);  }
        if (out_p[0] >= 0) { close(out_p[0]); close(out_p[1]); }
        if (err_p[0] >= 0) { close(err_p[0]); close(err_p[1]); }
        if (res_out) snprintf(res_out->err, sizeof(res_out->err), "pipe failed");
        return false;
    }

    const char *bin = codex_bin_name();
    bool has_resume = valid_thread_id(cs->thread_id);
    const char *no_search = getenv("ZAIQ_CODEX_NO_SEARCH");
    bool enable_search = !(no_search && strcmp(no_search, "1") == 0);
    char *argv[18];
    size_t ai = 0;
    argv[ai++] = (char *)bin;
    if (enable_search) argv[ai++] = "--search";
    argv[ai++] = "exec";
    argv[ai++] = "--json";
    argv[ai++] = "--skip-git-repo-check";
    if (read_only) {
        argv[ai++] = "--sandbox";
        argv[ai++] = "read-only";
    } else {
        argv[ai++] = "--dangerously-bypass-approvals-and-sandbox";
    }
    argv[ai++] = "-m";
    argv[ai++] = cs->model;
    if (has_resume) {
        argv[ai++] = "resume";
        argv[ai++] = cs->thread_id;
    }
    argv[ai++] = "-";
    argv[ai] = NULL;

    uint64_t t0 = now_mono_ns();
    pid_t pid = fork();
    if (pid < 0) {
        close(in_p[0]);  close(in_p[1]);
        close(out_p[0]); close(out_p[1]);
        close(err_p[0]); close(err_p[1]);
        if (res_out) snprintf(res_out->err, sizeof(res_out->err), "fork failed");
        return false;
    }
    if (pid == 0) {
        (void)setpgid(0, 0);
        if (c[0] && chdir(c) != 0) _exit(125);
        if (dup2(in_p[0], STDIN_FILENO) < 0 ||
            dup2(out_p[1], STDOUT_FILENO) < 0 ||
            dup2(err_p[1], STDERR_FILENO) < 0) {
            _exit(126);
        }
        (void)fcntl(STDIN_FILENO, F_SETFD, 0);
        (void)fcntl(STDOUT_FILENO, F_SETFD, 0);
        (void)fcntl(STDERR_FILENO, F_SETFD, 0);
        long max_fd = sysconf(_SC_OPEN_MAX);
        if (max_fd < 0 || max_fd > 4096) max_fd = 4096;
        for (int fd = 3; fd < (int)max_fd; fd++) close(fd);
        execvp(bin, argv);
        _exit(127);
    }

    (void)setpgid(pid, pid);
    close(in_p[0]);
    close(out_p[1]);
    close(err_p[1]);

    int f1 = fcntl(in_p[1], F_GETFL, 0);
    if (f1 >= 0) (void)fcntl(in_p[1], F_SETFL, f1 | O_NONBLOCK);
    int f2 = fcntl(out_p[0], F_GETFL, 0);
    if (f2 >= 0) (void)fcntl(out_p[0], F_SETFL, f2 | O_NONBLOCK);
    int f3 = fcntl(err_p[0], F_GETFL, 0);
    if (f3 >= 0) (void)fcntl(err_p[0], F_SETFL, f3 | O_NONBLOCK);

    size_t plen = strlen(prompt);
    size_t woff = 0;
    bool wopen = true, ropen = true, eopen = true;
    uint64_t last_activity = now_mono_ns();

    Buf line_buf, last_msg;
    buf_init(&line_buf);
    buf_init(&last_msg);
    char err_tail[512];
    err_tail[0] = '\0';
    bool had_turn_failed = false;
    bool poll_err = false;
    bool drop_until_nl = false;
    CodexTurnResult local_res;
    memset(&local_res, 0, sizeof(local_res));
    char chunk[8192];

    while (wopen || ropen || eopen) {
        if (cancel_flag && *cancel_flag) {
            local_res.cancelled = true;
            snprintf(local_res.err, sizeof(local_res.err), "cancelled");
            break;
        }
        uint64_t now = now_mono_ns();
        if (timeout_sec > 0 && (now - last_activity) >= (uint64_t)timeout_sec * 1000000000ULL) {
            local_res.timed_out = true;
            snprintf(local_res.err, sizeof(local_res.err),
                     "codex idle timed out after %ds (override with --timeout N)", timeout_sec);
            break;
        }

        struct pollfd pfds[3];
        int nfds = 0;
        int wi = -1, oi = -1, ei = -1;
        if (wopen) { wi = nfds; pfds[nfds++] = (struct pollfd){ .fd = in_p[1],  .events = POLLOUT, .revents = 0 }; }
        if (ropen) { oi = nfds; pfds[nfds++] = (struct pollfd){ .fd = out_p[0], .events = POLLIN,  .revents = 0 }; }
        if (eopen) { ei = nfds; pfds[nfds++] = (struct pollfd){ .fd = err_p[0], .events = POLLIN,  .revents = 0 }; }

        int pr = poll(pfds, (nfds_t)nfds, 100);
        if (pr < 0) {
            if (errno == EINTR) continue;
            poll_err = true;
            snprintf(local_res.err, sizeof(local_res.err), "poll failed");
            break;
        }
        if (pr == 0) continue;

        if (wi >= 0 && (pfds[wi].revents & (POLLOUT | POLLERR | POLLHUP))) {
            if (woff < plen) {
                ssize_t w = write(in_p[1], prompt + woff, plen - woff);
                if (w > 0) { woff += (size_t)w; last_activity = now_mono_ns(); }
                else if (w < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
                    close(in_p[1]); in_p[1] = -1; wopen = false;
                }
            }
            if (wopen && woff >= plen) {
                close(in_p[1]); in_p[1] = -1; wopen = false;
            }
        }
        if (oi >= 0 && (pfds[oi].revents & (POLLIN | POLLHUP | POLLERR))) {
            ssize_t r = read(out_p[0], chunk, sizeof(chunk));
            if (r > 0) {
                last_activity = now_mono_ns();
                const char *src = chunk;
                size_t slen = (size_t)r;
                while (slen > 0) {
                    if (drop_until_nl) {
                        const char *nl = (const char *)memchr(src, '\n', slen);
                        if (!nl) break;
                        size_t skip = (size_t)(nl - src) + 1u;
                        src += skip;
                        slen -= skip;
                        drop_until_nl = false;
                        continue;
                    }
                    const char *nl = (const char *)memchr(src, '\n', slen);
                    size_t take = nl ? (size_t)(nl - src) : slen;
                    if (line_buf.len + take > CODEX_MAX_LINE_BYTES) {
                        buf_clear(&line_buf);
                        if (nl) {
                            src = nl + 1;
                            slen -= (take + 1u);
                        } else {
                            drop_until_nl = true;
                            break;
                        }
                        continue;
                    }
                    if (take > 0) (void)buf_append(&line_buf, src, take);
                    if (nl) {
                        process_codex_line(cs, line_buf.data ? line_buf.data : "", line_buf.len,
                                           cb, &local_res, &last_msg, &had_turn_failed);
                        buf_clear(&line_buf);
                        src = nl + 1;
                        slen -= (take + 1u);
                    } else {
                        break;
                    }
                }
            } else if (r == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
                close(out_p[0]); out_p[0] = -1; ropen = false;
            }
        }
        if (ei >= 0 && (pfds[ei].revents & (POLLIN | POLLHUP | POLLERR))) {
            ssize_t r = read(err_p[0], chunk, sizeof(chunk));
            if (r > 0) {
                last_activity = now_mono_ns();
                append_tail(err_tail, sizeof(err_tail), chunk, (size_t)r);
            } else if (r == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
                close(err_p[0]); err_p[0] = -1; eopen = false;
            }
        }
    }

    if (line_buf.len > 0 && !drop_until_nl && !local_res.cancelled && !local_res.timed_out && !poll_err) {
        process_codex_line(cs, line_buf.data, line_buf.len, cb, &local_res, &last_msg, &had_turn_failed);
    }
    if (in_p[1] >= 0) close(in_p[1]);
    if (out_p[0] >= 0) close(out_p[0]);
    if (err_p[0] >= 0) close(err_p[0]);

    int st = 0;
    bool reaped = false;
    if (local_res.cancelled || local_res.timed_out || poll_err) {
        kill_reap_group(pid);
        reaped = true;
    } else {
        for (;;) {
            pid_t w = waitpid(pid, &st, WNOHANG);
            if (w == pid) { reaped = true; break; }
            if (w < 0 && errno != EINTR) break;
            if (cancel_flag && *cancel_flag) {
                local_res.cancelled = true;
                snprintf(local_res.err, sizeof(local_res.err), "cancelled");
                kill_reap_group(pid);
                reaped = true;
                break;
            }
            if (timeout_sec > 0 &&
                (now_mono_ns() - last_activity) >= (uint64_t)timeout_sec * 1000000000ULL) {
                local_res.timed_out = true;
                snprintf(local_res.err, sizeof(local_res.err),
                         "codex idle timed out after %ds (override with --timeout N)", timeout_sec);
                kill_reap_group(pid);
                reaped = true;
                break;
            }
            struct timespec ts = { .tv_sec = 0, .tv_nsec = 20000000L };
            nanosleep(&ts, NULL);
        }
        /* Always kill any lingering grandchild in the worker's process group. */
        if (kill(-pid, SIGKILL) != 0 && errno == ESRCH && !reaped) {
            (void)kill(pid, SIGKILL);
        }
    }

    local_res.dt_ms = (now_mono_ns() - t0) / 1000000ULL;
    bool ok = !local_res.cancelled && !local_res.timed_out && !poll_err && !had_turn_failed &&
              reaped && WIFEXITED(st) && WEXITSTATUS(st) == 0;
    if (!ok && !local_res.err[0]) {
        if (WIFEXITED(st) && WEXITSTATUS(st) == 127) {
            snprintf(local_res.err, sizeof(local_res.err),
                     "'codex' CLI not found on PATH (install @openai/codex or switch via /provider openai)");
        } else {
            char tshort[180];
            copy_single_line_utf8(tshort, sizeof(tshort), err_tail, strlen(err_tail));
            if (tshort[0]) {
                snprintf(local_res.err, sizeof(local_res.err), "codex exited %d (%s)",
                         WIFEXITED(st) ? WEXITSTATUS(st) : -1, tshort);
            } else {
                snprintf(local_res.err, sizeof(local_res.err), "codex exited %d",
                         WIFEXITED(st) ? WEXITSTATUS(st) : -1);
            }
        }
    }
    if (ok && resp_out && last_msg.len > 0) {
        buf_append(resp_out, last_msg.data, last_msg.len);
    }
    if (res_out) *res_out = local_res;
    buf_free(&line_buf);
    buf_free(&last_msg);
    return ok;
}
