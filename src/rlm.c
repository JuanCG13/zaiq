#include "rlm.h"

#include "codegraph.h"
#include "json.h"
#include "tools.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#ifdef __linux__
#include <sys/syscall.h>
#endif
#include <sys/wait.h>
#include <unistd.h>

/* Thin stdlib-only persistent Python3 REPL worker communicating over dedicated fd 3 (in) & fd 4 (out).
 * Kept in short lines so ISO C11 -Wpedantic never hits -Woverlength-strings. */
static const char *const RLM_PY_LINES[] = {
    "import io, json, os, sys, traceback\n",
    "try:\n",
    "    _IN = os.fdopen(3, 'rb', buffering=0)\n",
    "    _OUT = os.fdopen(4, 'wb', buffering=0)\n",
    "except Exception:\n",
    "    sys.exit(97)\n",
    "sys.stdin = io.StringIO('')\n",
    "\n",
    "def _send(obj):\n",
    "    raw = (json.dumps(obj, ensure_ascii=False, separators=(',', ':')) + '\\n').encode('utf-8', errors='replace')\n",
    "    mv = memoryview(raw)\n",
    "    off = 0\n",
    "    while off < len(raw):\n",
    "        n = _OUT.write(mv[off:])\n",
    "        if not n:\n",
    "            raise BrokenPipeError('control pipe closed')\n",
    "        off += n\n",
    "\n",
    "_RX_BUF = bytearray()\n",
    "def _recv():\n",
    "    global _RX_BUF\n",
    "    while True:\n",
    "        nl = _RX_BUF.find(10)\n",
    "        if nl >= 0:\n",
    "            line = bytes(_RX_BUF[:nl])\n",
    "            del _RX_BUF[:nl + 1]\n",
    "            return json.loads(line.decode('utf-8', errors='replace'))\n",
    "        chunk = _IN.read(65536)\n",
    "        if not chunk:\n",
    "            return None\n",
    "        _RX_BUF.extend(chunk)\n",
    "\n",
    "def _rpc(op, **kw):\n",
    "    kw['op'] = op\n",
    "    _send(kw)\n",
    "    rep = _recv()\n",
    "    if rep is None:\n",
    "        raise RuntimeError('host closed RLM control pipe')\n",
    "    return rep\n",
    "\n",
    "def _cap_utf8(s, max_b=262144):\n",
    "    b = str(s).encode('utf-8', errors='replace')\n",
    "    if len(b) <= max_b:\n",
    "        return b.decode('utf-8', errors='replace')\n",
    "    return b[:max_b].decode('utf-8', errors='ignore') + '\\n...[capped at 256KB]'\n",
    "\n",
    "class _RlmFinalStop(BaseException):\n",
    "    def __init__(self, text):\n",
    "        self.text = _cap_utf8(text, 262144)\n",
    "\n",
    "class _CapIO(io.TextIOBase):\n",
    "    def __init__(self, cap=262144):\n",
    "        self._buf = []\n",
    "        self._n = 0\n",
    "        self._cap = cap\n",
    "        self.truncated = False\n",
    "    def write(self, s):\n",
    "        if not isinstance(s, str):\n",
    "            s = str(s)\n",
    "        b = s.encode('utf-8', errors='replace')\n",
    "        if self._n < self._cap:\n",
    "            rem = self._cap - self._n\n",
    "            if len(b) <= rem:\n",
    "                self._buf.append(b.decode('utf-8', errors='replace'))\n",
    "                self._n += len(b)\n",
    "            else:\n",
    "                self._buf.append(b[:rem].decode('utf-8', errors='ignore'))\n",
    "                self._n = self._cap\n",
    "                self.truncated = True\n",
    "        else:\n",
    "            self.truncated = True\n",
    "        return len(s)\n",
    "    def getvalue(self):\n",
    "        v = ''.join(self._buf)\n",
    "        return v + ('\\n...[output capped at 256KB]' if self.truncated else '')\n",
    "\n",
    "class _ZaiqBridge:\n",
    "    def blob(self, bid, offset=0, max_bytes=524288):\n",
    "        r = _rpc('blob', id=str(bid), offset=int(offset), max_bytes=int(max_bytes))\n",
    "        if not r.get('ok'):\n",
    "            raise RuntimeError(r.get('error', 'blob read failed'))\n",
    "        return r.get('data', '')\n",
    "    def mem(self, ref_or_query, limit=8):\n",
    "        if isinstance(ref_or_query, int) or (isinstance(ref_or_query, str) and (ref_or_query.isdigit() or (len(ref_or_query) > 1 and ref_or_query[0] in 'Mm' and ref_or_query[1:].isdigit()))):\n",
    "            r = _rpc('mem_get', id=str(ref_or_query))\n",
    "            if not r.get('ok'):\n",
    "                raise RuntimeError(r.get('error', 'mem_get failed'))\n",
    "            return r.get('item')\n",
    "        r = _rpc('mem_find', query=str(ref_or_query), limit=int(limit))\n",
    "        if not r.get('ok'):\n",
    "            raise RuntimeError(r.get('error', 'mem_find failed'))\n",
    "        return r.get('items', [])\n",
    "    def mem_put(self, key, title, body, kind='note', pinned=False):\n",
    "        r = _rpc('mem_put', key=str(key), title=str(title), body=str(body), kind=str(kind), pinned=bool(pinned))\n",
    "        if r.get('blocked'):\n",
    "            raise PermissionError(r.get('error', 'mem_put blocked in read-only mode'))\n",
    "        if not r.get('ok'):\n",
    "            raise RuntimeError(r.get('error', 'mem_put failed'))\n",
    "        return r.get('ref', '')\n",
    "    def read(self, path, start=1, end=200):\n",
    "        r = _rpc('read', path=str(path), start=int(start), end=int(end))\n",
    "        if not r.get('ok'):\n",
    "            raise RuntimeError(r.get('error', 'read failed'))\n",
    "        return r.get('output', '')\n",
    "    def graph(self, symbol, mode='find', depth=1, limit=12):\n",
    "        r = _rpc('graph', symbol=str(symbol), mode=str(mode), depth=int(depth), limit=int(limit))\n",
    "        if not r.get('ok'):\n",
    "            raise RuntimeError(r.get('error', 'graph query failed'))\n",
    "        return r.get('output', '')\n",
    "    def sh(self, cmd, timeout=60):\n",
    "        r = _rpc('sh', cmd=str(cmd), timeout=int(timeout))\n",
    "        if r.get('blocked'):\n",
    "            raise PermissionError(r.get('error', 'blocked in read-only mode'))\n",
    "        out = {'ok': bool(r.get('ok')), 'output': r.get('output', ''), 'blob_id': int(r.get('blob_id', 0))}\n",
    "        if r.get('error'):\n",
    "            out['error'] = str(r.get('error'))\n",
    "        return out\n",
    "\n",
    "class _RlmBridge:\n",
    "    def spawn(self, prompt, name='w1', ro=False, model='', timeout=180):\n",
    "        r = _rpc('spawn', tasks=[{'name': str(name), 'prompt': str(prompt), 'read_only': bool(ro), 'model': str(model)}], timeout=int(timeout))\n",
    "        if not r.get('ok'):\n",
    "            raise RuntimeError(r.get('error', 'rlm.spawn failed'))\n",
    "        res = r.get('results', [])\n",
    "        return res[0] if res else {'ok': False, 'error': 'empty result'}\n",
    "    def map(self, prompts, ro=True, model='', timeout=180):\n",
    "        tasks = []\n",
    "        for i, p in enumerate(prompts):\n",
    "            if isinstance(p, dict):\n",
    "                tasks.append({'name': str(p.get('name', f'w{i+1}')), 'prompt': str(p.get('prompt', '')), 'read_only': bool(p.get('read_only', ro)), 'model': str(p.get('model', model))})\n",
    "            else:\n",
    "                tasks.append({'name': f'w{i+1}', 'prompt': str(p), 'read_only': bool(ro), 'model': str(model)})\n",
    "        r = _rpc('spawn', tasks=tasks, timeout=int(timeout))\n",
    "        if not r.get('ok'):\n",
    "            raise RuntimeError(r.get('error', 'rlm.map failed'))\n",
    "        return r.get('results', [])\n",
    "\n",
    "_NS = {'__builtins__': __builtins__, 'zaiq': _ZaiqBridge(), 'rlm': _RlmBridge()}\n",
    "def FINAL(answer):\n",
    "    raise _RlmFinalStop(str(answer))\n",
    "def FINAL_VAR(var_name):\n",
    "    if var_name not in _NS:\n",
    "        raise KeyError(f'FINAL_VAR: unknown variable {var_name!r}')\n",
    "    raise _RlmFinalStop(str(_NS[var_name]))\n",
    "_NS['FINAL'] = FINAL\n",
    "_NS['FINAL_VAR'] = FINAL_VAR\n",
    "_SKIP = {'__builtins__', 'zaiq', 'rlm', 'FINAL', 'FINAL_VAR'}\n",
    "\n",
    "def _summarize_vars():\n",
    "    items = []\n",
    "    for k, v in _NS.items():\n",
    "        if k.startswith('_') or k in _SKIP or callable(v) or type(v).__name__ == 'module':\n",
    "            continue\n",
    "        tn = type(v).__name__\n",
    "        try:\n",
    "            if isinstance(v, (str, bytes, bytearray)):\n",
    "                s = f'{tn}({len(v)}B)'\n",
    "            elif isinstance(v, (list, tuple, set)):\n",
    "                s = f'{tn}({len(v)})'\n",
    "            elif isinstance(v, dict):\n",
    "                s = f'dict({len(v)})'\n",
    "            else:\n",
    "                r = repr(v)\n",
    "                s = r if len(r) <= 28 else (r[:25] + '...')\n",
    "        except Exception:\n",
    "            s = tn\n",
    "        items.append(f'{k}={s}')\n",
    "        if len(items) >= 24:\n",
    "            break\n",
    "    return ', '.join(items)[:640]\n",
    "\n",
    "_send({'op': 'ready'})\n",
    "while True:\n",
    "    msg = _recv()\n",
    "    if msg is None or msg.get('op') == 'quit':\n",
    "        break\n",
    "    if msg.get('op') != 'exec':\n",
    "        continue\n",
    "    code = msg.get('code', '')\n",
    "    cap_out = _CapIO()\n",
    "    cap_err = _CapIO()\n",
    "    old_out, old_err = sys.stdout, sys.stderr\n",
    "    sys.stdout, sys.stderr = cap_out, cap_err\n",
    "    ok = True\n",
    "    final_set = False\n",
    "    final_text = ''\n",
    "    try:\n",
    "        exec(compile(code, '<zaiq-rlm>', 'exec'), _NS, _NS)\n",
    "    except _RlmFinalStop as fs:\n",
    "        final_set = True\n",
    "        final_text = fs.text\n",
    "    except BaseException:\n",
    "        ok = False\n",
    "        traceback.print_exc(file=cap_err)\n",
    "    finally:\n",
    "        sys.stdout, sys.stderr = old_out, old_err\n",
    "    _send({'op': 'done', 'ok': ok, 'stdout': cap_out.getvalue(), 'stderr': cap_err.getvalue(), 'vars': _summarize_vars(), 'final_set': final_set, 'final_text': final_text})\n",
    NULL
};

static bool parse_prefixed_u64(const char *s, char prefix_lo, char prefix_hi, uint64_t *out) {
    if (!s || !s[0] || !out) return false;
    const char *p = s;
    if (*p == prefix_lo || *p == prefix_hi) p++;
    if (!isdigit((unsigned char)*p)) return false;
    errno = 0;
    char *end = NULL;
    unsigned long long v = strtoull(p, &end, 10);
    if (errno != 0 || !end || *end != '\0' || v == 0) return false;
    *out = (uint64_t)v;
    return true;
}

static bool set_nonblock(int fd) {
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl < 0) return false;
    return fcntl(fd, F_SETFL, fl | O_NONBLOCK) == 0;
}

/* Validate raw JSONL memory record before splicing into an NDJSON reply (B1). */
static bool rlm_valid_jsonl_record(const char *s, size_t len) {
    if (!s || len == 0) return false;
    if (memchr(s, '\n', len) != NULL || memchr(s, '\r', len) != NULL) return false;
    Arena va;
    arena_init(&va, 4096u);
    const JsonVal *v = json_parse(s, len, &va, NULL);
    bool ok = (v != NULL && v->type == JSON_OBJ);
    arena_free(&va);
    return ok;
}

/* Anti-PID-reuse & orphan-grandchild-free termination (B2):
 * Keep leader unreaped via waitid(WNOWAIT) while sending kill(-pid, SIGKILL) to the whole pgrp,
 * then reap the leader cleanly with EINTR-safe waitpid(). */
static void kill_pgrp_and_reap(pid_t pid, bool wait_graceful) {
    if (pid <= 0) return;
    if (wait_graceful) {
        for (int i = 0; i < 10; i++) {
            siginfo_t si;
            memset(&si, 0, sizeof(si));
            int wr = waitid(P_PID, (id_t)pid, &si, WEXITED | WNOWAIT | WNOHANG);
            if (wr < 0) {
                if (errno == EINTR) { i--; continue; }
                break;
            }
            if (si.si_pid == pid) break;
            struct timespec ts = { 0, 10000000L }; /* 10ms */
            nanosleep(&ts, NULL);
        }
    }
    /* Leader is still unreaped (or not yet reused), so killing -pid safely terminates all grandchildren. */
    if (kill(-pid, SIGKILL) != 0 && errno == ESRCH) (void)kill(pid, SIGKILL);
    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno == EINTR) continue;
        break;
    }
}

void rlm_init(RlmSession *rlm) {
    if (!rlm) return;
    memset(rlm, 0, sizeof(*rlm));
    rlm->pid = -1;
    rlm->req_w = -1;
    rlm->resp_r = -1;
}

static void rlm_close_ex(RlmSession *rlm, bool graceful) {
    if (!rlm) return;
    if (rlm->req_w >= 0) {
        if (graceful) {
            const char q[] = "{\"op\":\"quit\"}\n";
            ssize_t ign = write(rlm->req_w, q, sizeof(q) - 1u);
            (void)ign;
        }
        close(rlm->req_w);
        rlm->req_w = -1;
    }
    if (rlm->resp_r >= 0) {
        close(rlm->resp_r);
        rlm->resp_r = -1;
    }
    if (rlm->pid > 0) {
        kill_pgrp_and_reap(rlm->pid, graceful);
        rlm->pid = -1;
    }
    rlm->alive = false;
    rlm->last_vars[0] = '\0';
}

void rlm_close(RlmSession *rlm) {
    rlm_close_ex(rlm, true);
}

bool rlm_is_alive(const RlmSession *rlm) {
    return rlm && rlm->alive && rlm->pid > 0 && rlm->req_w >= 0 && rlm->resp_r >= 0;
}

void rlm_result_init(RlmExecResult *r) {
    if (!r) return;
    memset(r, 0, sizeof(*r));
    buf_init(&r->output);
    buf_init(&r->final_text);
}

void rlm_result_free(RlmExecResult *r) {
    if (!r) return;
    buf_free(&r->output);
    buf_free(&r->final_text);
    memset(r, 0, sizeof(*r));
}

/* Write a single NDJSON line to child fd 3 with poll() + deadline + atomic cancel checks. */
static bool rlm_write_line(RlmSession *rlm, const char *data, size_t len,
                           uint64_t deadline_ns, volatile sig_atomic_t *cancel_flag,
                           bool *timed_out_out, bool *cancelled_out) {
    size_t off = 0;
    while (off < len) {
        if (cancel_flag_is_set(cancel_flag)) {
            if (cancelled_out) *cancelled_out = true;
            return false;
        }
        uint64_t now = now_mono_ns();
        if (deadline_ns > 0 && now >= deadline_ns) {
            if (timed_out_out) *timed_out_out = true;
            return false;
        }
        ssize_t w = write(rlm->req_w, data + off, len - off);
        if (w > 0) {
            off += (size_t)w;
            continue;
        }
        if (w < 0 && errno == EINTR) continue;
        if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            int wait_ms = 50;
            if (deadline_ns > 0) {
                uint64_t rem_ms = (deadline_ns - now) / 1000000ULL;
                if ((int)rem_ms < wait_ms) wait_ms = (int)rem_ms + 1;
            }
            struct pollfd pfd = { .fd = rlm->req_w, .events = POLLOUT, .revents = 0 };
            int pr = poll(&pfd, 1, wait_ms);
            if (pr < 0 && errno == EINTR) continue;
            if (pr > 0 && (pfd.revents & (POLLERR | POLLHUP | POLLNVAL))) return false;
            continue;
        }
        return false;
    }
    return true;
}

/* Read one newline-delimited JSON message from child fd 4 with poll() + deadline + cancel + size cap. */
static bool rlm_read_line(RlmSession *rlm, Buf *rx_carry, Buf *line_out,
                          uint64_t deadline_ns, volatile sig_atomic_t *cancel_flag,
                          bool *timed_out_out, bool *cancelled_out,
                          char *err_out, size_t err_cap) {
    buf_clear(line_out);
    for (;;) {
        if (rx_carry->len > 0) {
            char *nl = (char *)memchr(rx_carry->data, '\n', rx_carry->len);
            if (nl) {
                size_t l = (size_t)(nl - rx_carry->data);
                if (l > RLM_MAX_MSG_BYTES) {
                    if (err_out && err_cap) snprintf(err_out, err_cap, "RLM message exceeded 4 MiB limit");
                    return false;
                }
                if (!buf_append(line_out, rx_carry->data, l)) return false;
                size_t rem = rx_carry->len - (l + 1u);
                if (rem > 0) memmove(rx_carry->data, nl + 1, rem);
                rx_carry->len = rem;
                if (rx_carry->data) rx_carry->data[rem] = '\0';
                return true;
            }
        }
        if (cancel_flag_is_set(cancel_flag)) {
            if (cancelled_out) *cancelled_out = true;
            return false;
        }
        uint64_t now = now_mono_ns();
        if (deadline_ns > 0 && now >= deadline_ns) {
            if (timed_out_out) *timed_out_out = true;
            return false;
        }
        int wait_ms = 50;
        if (deadline_ns > 0) {
            uint64_t rem_ms = (deadline_ns - now) / 1000000ULL;
            if ((int)rem_ms < wait_ms) wait_ms = (int)rem_ms + 1;
        }
        struct pollfd pfd = { .fd = rlm->resp_r, .events = POLLIN, .revents = 0 };
        int pr = poll(&pfd, 1, wait_ms);
        if (pr < 0) {
            if (errno == EINTR) continue;
            if (err_out && err_cap) snprintf(err_out, err_cap, "poll error (%s)", strerror(errno));
            return false;
        }
        if (pr == 0) continue;
        if (pfd.revents & (POLLIN | POLLHUP)) {
            char chunk[16384];
            ssize_t n = read(rlm->resp_r, chunk, sizeof(chunk));
            if (n > 0) {
                if (rx_carry->len + (size_t)n > RLM_MAX_MSG_BYTES + 1024u) {
                    if (err_out && err_cap) snprintf(err_out, err_cap, "RLM worker response exceeded 4 MiB cap");
                    return false;
                }
                if (!buf_append(rx_carry, chunk, (size_t)n)) return false;
                continue;
            }
            if (n == 0) {
                if (err_out && err_cap) snprintf(err_out, err_cap, "RLM Python worker exited unexpectedly");
                return false;
            }
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
            if (err_out && err_cap) snprintf(err_out, err_cap, "read error (%s)", strerror(errno));
            return false;
        }
        if (pfd.revents & (POLLERR | POLLNVAL)) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "RLM control pipe error");
            return false;
        }
    }
}

bool rlm_ensure_open(RlmSession *rlm, const char *cwd, bool read_only,
                     volatile sig_atomic_t *cancel_flag, bool *cancelled_out,
                     char *err_out, size_t err_cap) {
    if (err_out && err_cap) err_out[0] = '\0';
    if (cancelled_out) *cancelled_out = false;
    if (!rlm) return false;
    if (cancel_flag_is_set(cancel_flag)) {
        if (cancelled_out) *cancelled_out = true;
        if (err_out && err_cap) snprintf(err_out, err_cap, "cancelled");
        return false;
    }

    if (rlm_is_alive(rlm) && rlm->read_only == read_only &&
        (!cwd || !cwd[0] || strcmp(rlm->cwd, cwd) == 0)) {
        /* Non-reaping liveness check so pgrp grandchildren stay killable if leader exited (B2). */
        siginfo_t si;
        int wr = 0;
        do {
            memset(&si, 0, sizeof(si));
            wr = waitid(P_PID, (id_t)rlm->pid, &si, WEXITED | WNOWAIT | WNOHANG);
        } while (wr < 0 && errno == EINTR);
        if (wr == 0 && si.si_pid == 0) return true;
        rlm_close_ex(rlm, false);
    } else if (rlm_is_alive(rlm)) {
        rlm_close_ex(rlm, true);
    }

    /* Pre-resolve python3 before fork() so child uses async-signal-safe execv() (B4). */
    char py_bin[4096];
    if (!core_resolve_exec("python3", py_bin, sizeof(py_bin))) {
        if (err_out && err_cap) {
            snprintf(err_out, err_cap,
                     "python3 not found in PATH — use shell_exec directly (or install python3 if needed)");
        }
        return false;
    }

    Buf script;
    buf_init(&script);
    for (size_t i = 0; RLM_PY_LINES[i]; i++) {
        if (!buf_append_str(&script, RLM_PY_LINES[i])) {
            buf_free(&script);
            if (err_out && err_cap) snprintf(err_out, err_cap, "oom assembling RLM worker script");
            return false;
        }
    }

    int p_to[2] = { -1, -1 };
    int p_from[2] = { -1, -1 };
    if (!pipe_cloexec(p_to, false) || !pipe_cloexec(p_from, false)) {
        if (p_to[0] >= 0) { close(p_to[0]); close(p_to[1]); }
        if (p_from[0] >= 0) { close(p_from[0]); close(p_from[1]); }
        buf_free(&script);
        if (err_out && err_cap) snprintf(err_out, err_cap, "pipe creation failed");
        return false;
    }

    int devnull = open("/dev/null", O_RDWR | O_CLOEXEC);
    if (devnull < 0) {
        close(p_to[0]); close(p_to[1]);
        close(p_from[0]); close(p_from[1]);
        buf_free(&script);
        if (err_out && err_cap) snprintf(err_out, err_cap, "failed opening /dev/null");
        return false;
    }

    long max_fd_l = sysconf(_SC_OPEN_MAX);
    int max_fd = (max_fd_l < 1024) ? 1024 : (max_fd_l > 65536 ? 65536 : (int)max_fd_l);
    char *argv_exec[6];
    argv_exec[0] = py_bin;
    argv_exec[1] = "-u";
    argv_exec[2] = "-I";
    argv_exec[3] = "-c";
    argv_exec[4] = script.data;
    argv_exec[5] = NULL;

    pid_t pid = fork();
    if (pid < 0) {
        close(devnull);
        close(p_to[0]); close(p_to[1]);
        close(p_from[0]); close(p_from[1]);
        buf_free(&script);
        if (err_out && err_cap) snprintf(err_out, err_cap, "fork failed (%s)", strerror(errno));
        return false;
    }

    if (pid == 0) {
        /* Child: strictly async-signal-safe setup (zero malloc/stdio, B4). */
        (void)setpgid(0, 0);
        if (cwd && cwd[0]) {
            if (chdir(cwd) != 0) _exit(126);
        }
#ifdef __linux__
        struct rlimit rl;
        rl.rlim_cur = (rlim_t)(2ULL * 1024ULL * 1024ULL * 1024ULL);
        rl.rlim_max = (rlim_t)(2ULL * 1024ULL * 1024ULL * 1024ULL);
        (void)setrlimit(RLIMIT_AS, &rl);
#endif
        int rfd = p_to[0];
        int wfd = p_from[1];
        /* Move rfd/wfd/devnull out of 0..4 with F_DUPFD_CLOEXEC so no dup2 collision or FD leak occurs. */
        while (rfd <= 4) {
            int nr = fcntl(rfd, F_DUPFD_CLOEXEC, 5);
            if (nr < 0) _exit(125);
            rfd = nr;
        }
        while (wfd <= 4 || wfd == rfd) {
            int nw = fcntl(wfd, F_DUPFD_CLOEXEC, 5);
            if (nw < 0) _exit(125);
            wfd = nw;
        }
        while (devnull <= 4 || devnull == rfd || devnull == wfd) {
            int nd = fcntl(devnull, F_DUPFD_CLOEXEC, 5);
            if (nd < 0) _exit(125);
            devnull = nd;
        }
        if (dup2(devnull, 0) < 0 || dup2(devnull, 1) < 0 || dup2(devnull, 2) < 0) _exit(125);
        if (dup2(rfd, 3) < 0 || dup2(wfd, 4) < 0) _exit(125);
        (void)fcntl(0, F_SETFD, 0);
        (void)fcntl(1, F_SETFD, 0);
        (void)fcntl(2, F_SETFD, 0);
        (void)fcntl(3, F_SETFD, 0);
        (void)fcntl(4, F_SETFD, 0);
#if defined(__linux__) && defined(SYS_close_range)
        if (syscall(SYS_close_range, 5u, ~0u, 0u) != 0) {
            for (int fd = 5; fd < max_fd; fd++) close(fd);
        }
#else
        for (int fd = 5; fd < max_fd; fd++) close(fd);
#endif
        execv(py_bin, argv_exec);
        _exit(127);
    }

    /* Parent */
    close(devnull);
    close(p_to[0]);
    close(p_from[1]);
    buf_free(&script);
    (void)setpgid(pid, pid);

    if (!set_nonblock(p_to[1]) || !set_nonblock(p_from[0])) {
        close(p_to[1]);
        close(p_from[0]);
        kill_pgrp_and_reap(pid, false);
        if (err_out && err_cap) snprintf(err_out, err_cap, "failed setting non-blocking RLM pipes");
        return false;
    }

    rlm->pid = pid;
    rlm->req_w = p_to[1];
    rlm->resp_r = p_from[0];
    rlm->alive = true;
    rlm->read_only = read_only;
    snprintf(rlm->cwd, sizeof(rlm->cwd), "%s", (cwd && cwd[0]) ? cwd : ".");

    /* Wait up to 5s for {"op":"ready"} handshake, honoring cancel_flag (B4). */
    Buf carry, line;
    buf_init(&carry);
    buf_init(&line);
    bool to = false, ca = false;
    char rerr[256] = {0};
    uint64_t ready_dl = now_mono_ns() + 5000000000ULL;
    bool got = rlm_read_line(rlm, &carry, &line, ready_dl, cancel_flag, &to, &ca, rerr, sizeof(rerr));
    bool ready_ok = false;
    if (got) {
        Arena a;
        arena_init(&a, 4096u);
        const JsonVal *v = json_parse(line.data, line.len, &a, NULL);
        if (v && strcmp(json_get_str(v, "op", ""), "ready") == 0) ready_ok = true;
        arena_free(&a);
    }
    buf_free(&carry);
    buf_free(&line);
    if (!ready_ok) {
        rlm_close_ex(rlm, false);
        if (ca && cancelled_out) *cancelled_out = true;
        if (err_out && err_cap) {
            snprintf(err_out, err_cap, "%s",
                     ca ? "RLM startup cancelled by user" :
                     (to ? "python3 RLM worker startup timeout" :
                      (rerr[0] ? rerr : "python3 RLM worker handshake failed")));
        }
        return false;
    }
    return true;
}

static void rlm_rpc_err(Buf *rep, const char *msg, bool blocked) {
    buf_clear(rep);
    buf_append_str(rep, "{\"ok\":false");
    if (blocked) buf_append_str(rep, ",\"blocked\":true");
    buf_append_str(rep, ",\"error\":");
    buf_append_json_str(rep, msg ? msg : "error", msg ? strlen(msg) : 5u);
    buf_append_str(rep, "}\n");
}

/* Service one host RPC message emitted by Python over fd 4 and construct single-line JSON reply. */
static void rlm_handle_rpc(RlmSession *rlm, const RlmHost *host,
                           const JsonVal *msg, const char *op,
                           int rem_sec, int rem_hard_sec,
                           uint32_t *cell_spawns, Buf *rep, uint64_t *spawn_extra_ns) {
    buf_clear(rep);
    if (!host || !host->store) {
        rlm_rpc_err(rep, "host store unavailable", false);
        return;
    }

    if (strcmp(op, "blob") == 0) {
        const char *id_s = json_get_str(msg, "id", "");
        uint64_t bid = 0;
        if (!parse_prefixed_u64(id_s, 'b', 'B', &bid)) {
            rlm_rpc_err(rep, "invalid blob id", false);
            return;
        }
        int64_t off_i = json_get_i64(msg, "offset", 0);
        int64_t max_i = json_get_i64(msg, "max_bytes", 524288);
        if (off_i < 0) off_i = 0;
        if (max_i <= 0 || max_i > (int64_t)RLM_MAX_BLOB_READ) max_i = (int64_t)RLM_MAX_BLOB_READ;
        Buf data;
        buf_init(&data);
        uint64_t total_len = 0;
        if (!store_blob_get(host->store, bid, (uint64_t)off_i, (size_t)max_i, &data, &total_len)) {
            buf_free(&data);
            rlm_rpc_err(rep, "blob not found", false);
            return;
        }
        bool ok = buf_append_str(rep, "{\"ok\":true,\"data\":") &&
                  buf_append_json_str(rep, data.data ? data.data : "", data.len) &&
                  buf_append_f(rep, ",\"total_len\":%llu}\n", (unsigned long long)total_len);
        buf_free(&data);
        if (!ok) rlm_rpc_err(rep, "oom serializing blob", false);
        return;
    }

    if (strcmp(op, "mem_get") == 0) {
        const char *id_s = json_get_str(msg, "id", "");
        uint64_t mid = 0;
        if (!parse_prefixed_u64(id_s, 'm', 'M', &mid)) {
            rlm_rpc_err(rep, "invalid memory id", false);
            return;
        }
        Buf raw;
        buf_init(&raw);
        if (!store_mem_get_raw_safe(host->store, mid, NULL, &raw)) {
            buf_free(&raw);
            rlm_rpc_err(rep, "memory not found", false);
            return;
        }
        size_t rlen = raw.len;
        while (rlen > 0 && (raw.data[rlen - 1u] == '\n' || raw.data[rlen - 1u] == '\r')) rlen--;
        if (!rlm_valid_jsonl_record(raw.data, rlen)) {
            buf_free(&raw);
            rlm_rpc_err(rep, "corrupt memory record", false);
            return;
        }
        bool ok = buf_append_str(rep, "{\"ok\":true,\"item\":") &&
                  buf_append(rep, raw.data, rlen) &&
                  buf_append_str(rep, "}\n");
        buf_free(&raw);
        if (!ok) rlm_rpc_err(rep, "oom serializing memory", false);
        return;
    }

    if (strcmp(op, "mem_find") == 0) {
        const char *q = json_get_str(msg, "query", "");
        int64_t lim = json_get_i64(msg, "limit", 8);
        if (lim <= 0) lim = 8;
        if (lim > 32) lim = 32;
        if (!host->read_only && !rlm->read_only) (void)store_mem_tri_ensure(host->store);
        uint64_t ids[32];
        size_t n = store_mem_find(host->store, q, false, ids, (size_t)lim);
        bool ok = buf_append_str(rep, "{\"ok\":true,\"items\":[");
        bool first = true;
        size_t total_b = 0;
        Buf raw;
        buf_init(&raw);
        for (size_t i = 0; i < n && ok; i++) {
            buf_clear(&raw);
            if (store_mem_get_raw_safe(host->store, ids[i], NULL, &raw) && raw.len > 0) {
                size_t rlen = raw.len;
                while (rlen > 0 && (raw.data[rlen - 1u] == '\n' || raw.data[rlen - 1u] == '\r')) rlen--;
                if (!rlm_valid_jsonl_record(raw.data, rlen)) continue;
                if (total_b + rlen > RLM_MAX_BLOB_READ) break;
                if (!first) ok = buf_append_ch(rep, ',');
                first = false;
                ok = ok && buf_append(rep, raw.data, rlen);
                total_b += rlen;
            }
        }
        buf_free(&raw);
        ok = ok && buf_append_str(rep, "]}\n");
        if (!ok) rlm_rpc_err(rep, "oom serializing memory search", false);
        return;
    }

    if (strcmp(op, "mem_put") == 0) {
        if (host->read_only || rlm->read_only) {
            rlm_rpc_err(rep, "mem_put disabled in read-only mode", true);
            return;
        }
        const char *key = json_get_str(msg, "key", "");
        const char *title = json_get_str(msg, "title", "");
        const char *body = json_get_str(msg, "body", "");
        const char *kind_s = json_get_str(msg, "kind", "note");
        bool pinned = json_get_bool(msg, "pinned", false);
        if (!key[0] || !title[0]) {
            rlm_rpc_err(rep, "key and title are required", false);
            return;
        }
        uint64_t id = store_mem_put(host->store, mem_kind_from_str(kind_s), key, title, body, "", pinned);
        if (id == 0) {
            rlm_rpc_err(rep, "store_mem_put failed", false);
            return;
        }
        buf_append_f(rep, "{\"ok\":true,\"id\":%llu,\"ref\":\"M%llu\"}\n",
                     (unsigned long long)id, (unsigned long long)id);
        return;
    }

    if (strcmp(op, "read") == 0) {
        const char *path = json_get_str(msg, "path", "");
        int64_t sline = json_get_i64(msg, "start", 1);
        int64_t eline = json_get_i64(msg, "end", 200);
        if (!path[0]) {
            rlm_rpc_err(rep, "path is required", false);
            return;
        }
        char resolved_path[4096];
        const char *eff_path = path;
        if (path[0] != '/' && host->cwd && host->cwd[0]) {
            if (!path_join(resolved_path, sizeof(resolved_path), host->cwd, path)) {
                rlm_rpc_err(rep, "path too long", false);
                return;
            }
            eff_path = resolved_path;
        }
        Buf args, out;
        buf_init(&args);
        buf_init(&out);
        bool aok = buf_append_str(&args, "{\"path\":") &&
                   buf_append_json_str(&args, eff_path, strlen(eff_path)) &&
                   buf_append_f(&args, ",\"start_line\":%lld,\"end_line\":%lld}", (long long)sline, (long long)eline);
        if (!aok) {
            buf_free(&args); buf_free(&out);
            rlm_rpc_err(rep, "oom building read args", false);
            return;
        }
        CompactCfg tmp_cfg;
        if (host->compact_cfg) tmp_cfg = *host->compact_cfg;
        else compact_cfg_init(&tmp_cfg);
        tmp_cfg.blob_threshold_bytes = RLM_MAX_BLOB_READ;
        bool ro = (host->read_only || rlm->read_only);
        uint64_t bid = 0;
        bool is_err = false;
        /* Pass NULL store in read_only mode so large reads never write blobs to disk (B5). */
        tools_execute_ex(ro ? NULL : host->store, &tmp_cfg, "read_range", args.data, args.len,
                         &out, &bid, &is_err, NULL, NULL, host->cancel_flag);
        buf_free(&args);
        if (is_err) {
            rlm_rpc_err(rep, out.data ? out.data : "read failed", false);
        } else {
            size_t take = out.len;
            if (take > RLM_MAX_BLOB_READ) {
                take = RLM_MAX_BLOB_READ;
                while (take > 0 && ((unsigned char)out.data[take] & 0xC0u) == 0x80u) take--;
            }
            bool ok = buf_append_str(rep, "{\"ok\":true,\"output\":") &&
                      buf_append_json_str(rep, out.data ? out.data : "", take) &&
                      buf_append_str(rep, "}\n");
            if (!ok) rlm_rpc_err(rep, "oom serializing read output", false);
        }
        buf_free(&out);
        return;
    }

    if (strcmp(op, "graph") == 0) {
        const char *sym = json_get_str(msg, "symbol", "");
        const char *mode = json_get_str(msg, "mode", "find");
        int depth = (int)json_get_i64(msg, "depth", 1);
        int lim = (int)json_get_i64(msg, "limit", 12);
        if (!sym[0]) {
            rlm_rpc_err(rep, "symbol is required", false);
            return;
        }
        if (depth < 1) depth = 1;
        if (depth > 2) depth = 2;
        if (lim < 1) lim = 12;
        if (lim > 64) lim = 64;
        CodeGraph cg;
        codegraph_init(&cg);
        char gerr[256] = {0};
        const char *repo = (host->cwd && host->cwd[0]) ? host->cwd : ".";
        if (!codegraph_ensure(&cg, repo, host->store->dir, host->read_only || rlm->read_only,
                              host->cancel_flag, gerr, sizeof(gerr))) {
            codegraph_close(&cg);
            rlm_rpc_err(rep, gerr[0] ? gerr : "codegraph unavailable", false);
            return;
        }
        Buf gout;
        buf_init(&gout);
        bool gok = (strcmp(mode, "refs") == 0)
            ? codegraph_refs(&cg, sym, depth, false, &gout)
            : codegraph_find(&cg, sym, NULL, (size_t)lim, false, &gout);
        codegraph_close(&cg);
        if (!gok) {
            buf_free(&gout);
            rlm_rpc_err(rep, "codegraph query failed", false);
            return;
        }
        bool ok = buf_append_str(rep, "{\"ok\":true,\"output\":") &&
                  buf_append_json_str(rep, gout.data ? gout.data : "", gout.len) &&
                  buf_append_str(rep, "}\n");
        buf_free(&gout);
        if (!ok) rlm_rpc_err(rep, "oom serializing graph output", false);
        return;
    }

    if (strcmp(op, "sh") == 0) {
        if (host->read_only || rlm->read_only) {
            rlm_rpc_err(rep, "shell execution disabled in read-only mode", true);
            return;
        }
        const char *cmd = json_get_str(msg, "cmd", "");
        int64_t to_s = json_get_i64(msg, "timeout", 60);
        if (!cmd[0]) {
            rlm_rpc_err(rep, "cmd is required", false);
            return;
        }
        if (to_s < 1) to_s = 1;
        if (to_s > 120) to_s = 120;
        if (rem_sec > 0 && to_s > rem_sec) to_s = rem_sec;
        Buf eff_cmd, args, out;
        buf_init(&eff_cmd);
        buf_init(&args);
        buf_init(&out);
        char cur_cwd[4096] = {0};
        bool aok = true;
        if (host->cwd && host->cwd[0] &&
            (!getcwd(cur_cwd, sizeof(cur_cwd)) || strcmp(cur_cwd, host->cwd) != 0)) {
            aok = buf_append_str(&eff_cmd, "cd -- '");
            for (const char *p = host->cwd; *p && aok; p++) {
                if (*p == '\'') aok = buf_append_str(&eff_cmd, "'\\''");
                else aok = buf_append_ch(&eff_cmd, *p);
            }
            aok = aok && buf_append_str(&eff_cmd, "' && {\n") &&
                  buf_append_str(&eff_cmd, cmd) &&
                  buf_append_str(&eff_cmd, "\n}");
        } else {
            aok = buf_append_str(&eff_cmd, cmd);
        }
        aok = aok && buf_append_str(&args, "{\"command\":") &&
              buf_append_json_str(&args, eff_cmd.data ? eff_cmd.data : cmd, eff_cmd.len) &&
              buf_append_f(&args, ",\"timeout_sec\":%lld}", (long long)to_s);
        buf_free(&eff_cmd);
        if (!aok) {
            buf_free(&args); buf_free(&out);
            rlm_rpc_err(rep, "oom building shell args", false);
            return;
        }
        CompactCfg tmp_cfg;
        if (host->compact_cfg) tmp_cfg = *host->compact_cfg;
        else compact_cfg_init(&tmp_cfg);
        uint64_t bid = 0;
        bool is_err = false;
        tools_execute_ex(host->store, &tmp_cfg, "shell_exec", args.data, args.len,
                         &out, &bid, &is_err, NULL, NULL, host->cancel_flag);
        buf_free(&args);
        Buf py_out;
        buf_init(&py_out);
        if (bid > 0) {
            uint64_t tot = 0;
            if (!store_blob_get(host->store, bid, 0u, 262144u, &py_out, &tot)) {
                (void)buf_append(&py_out, out.data ? out.data : "", out.len);
            }
        } else {
            (void)buf_append(&py_out, out.data ? out.data : "", out.len);
        }
        buf_free(&out);
        bool ok = buf_append_f(rep, "{\"ok\":%s,\"blob_id\":%llu,\"output\":",
                               is_err ? "false" : "true", (unsigned long long)bid) &&
                  buf_append_json_str(rep, py_out.data ? py_out.data : "", py_out.len) &&
                  buf_append_str(rep, "}\n");
        buf_free(&py_out);
        if (!ok) rlm_rpc_err(rep, "oom serializing shell output", false);
        return;
    }

    if (strcmp(op, "spawn") == 0) {
        if (!host->spawn_fn) {
            rlm_rpc_err(rep, "rlm.spawn not configured in this runtime", false);
            return;
        }
        if (subagent_current_depth() >= SUBAGENT_MAX_DEPTH) {
            rlm_rpc_err(rep, "max recursive subagent depth reached", false);
            return;
        }
        if (cell_spawns && *cell_spawns >= RLM_MAX_SPAWNS_PER_CELL) {
            rlm_rpc_err(rep, "max rlm.spawn calls per cell exceeded", false);
            return;
        }
        if (rem_hard_sec <= 0) {
            rlm_rpc_err(rep, "cell wall-clock budget exhausted for rlm.spawn", false);
            return;
        }
        const JsonVal *tasks = json_get(msg, "tasks");
        size_t n = json_arr_len(tasks);
        if (n == 0 || n > SUBAGENT_MAX_WORKERS) {
            rlm_rpc_err(rep, "tasks must contain 1..6 items", false);
            return;
        }
        int to_s = (int)json_get_i64(msg, "timeout", 180);
        if (to_s < 1) to_s = 1;
        if (to_s > 300) to_s = 300;
        if (to_s > rem_hard_sec) to_s = rem_hard_sec;
        SubagentSpec *specs = (SubagentSpec *)calloc(n, sizeof(SubagentSpec));
        SubagentResult *res = (SubagentResult *)calloc(n, sizeof(SubagentResult));
        if (!specs || !res) {
            free(specs); free(res);
            rlm_rpc_err(rep, "oom allocating subagent batch", false);
            return;
        }
        subagent_results_init(res, n);
        bool bad = false;
        for (size_t i = 0; i < n; i++) {
            const JsonVal *t = json_arr_get(tasks, i);
            const char *nm = json_get_str(t, "name", "");
            const char *pr = json_get_str(t, "prompt", "");
            const char *md = json_get_str(t, "model", "");
            bool ro = json_get_bool(t, "read_only", false) || host->read_only || rlm->read_only;
            if (!pr[0]) { bad = true; break; }
            if (nm[0]) copy_single_line_utf8(specs[i].name, sizeof(specs[i].name), nm, strlen(nm));
            else snprintf(specs[i].name, sizeof(specs[i].name), "rlm%zu", i + 1u);
            size_t plen = strlen(pr);
            if (plen >= sizeof(specs[i].prompt)) plen = sizeof(specs[i].prompt) - 1u;
            memcpy(specs[i].prompt, pr, plen);
            specs[i].prompt[plen] = '\0';
            if (md[0]) copy_single_line_utf8(specs[i].model, sizeof(specs[i].model), md, strlen(md));
            specs[i].read_only = ro;
        }
        if (bad) {
            subagent_results_free(res, n);
            free(specs); free(res);
            rlm_rpc_err(rep, "each spawned task requires a non-empty prompt", false);
            return;
        }
        if (cell_spawns) (*cell_spawns)++;
        uint64_t sp_t0 = now_mono_ns();
        char berr[256] = {0};
        bool ran = host->spawn_fn(host->spawn_ctx, specs, n, to_s, res, berr, sizeof(berr));
        uint64_t sp_dt = now_mono_ns() - sp_t0;
        if (spawn_extra_ns) *spawn_extra_ns += sp_dt;
        rlm->spawns_run += (uint32_t)n;
        if (!ran) {
            subagent_results_free(res, n);
            free(specs); free(res);
            rlm_rpc_err(rep, berr[0] ? berr : "subagent batch failed", false);
            return;
        }
        bool ok = buf_append_str(rep, "{\"ok\":true,\"results\":[");
        for (size_t i = 0; i < n && ok; i++) {
            if (i > 0) ok = buf_append_ch(rep, ',');
            ok = ok && buf_append_str(rep, "{\"name\":") &&
                 buf_append_json_str(rep, res[i].name, strlen(res[i].name)) &&
                 buf_append_f(rep, ",\"ok\":%s,\"mem_id\":%llu,\"blob_id\":%llu,\"dt_ms\":%llu,\"output\":",
                              res[i].ok ? "true" : "false",
                              (unsigned long long)res[i].mem_id,
                              (unsigned long long)res[i].blob_id,
                              (unsigned long long)res[i].dt_ms);
            size_t cap_o = res[i].output.len > 65536u ? 65536u : res[i].output.len;
            ok = ok && buf_append_json_str(rep, res[i].output.data ? res[i].output.data : "", cap_o) &&
                 buf_append_str(rep, ",\"err\":") &&
                 buf_append_json_str(rep, res[i].err, strlen(res[i].err)) &&
                 buf_append_ch(rep, '}');
        }
        ok = ok && buf_append_str(rep, "]}\n");
        subagent_results_free(res, n);
        free(specs);
        free(res);
        if (!ok) rlm_rpc_err(rep, "oom serializing spawn results", false);
        return;
    }

    rlm_rpc_err(rep, "unknown RLM RPC op", false);
}

bool rlm_exec(RlmSession *rlm, const RlmHost *host,
              const char *code, int timeout_sec,
              RlmExecResult *out) {
    if (!rlm || !host || !out) return false;
    buf_clear(&out->output);
    buf_clear(&out->final_text);
    out->ok = false;
    out->timed_out = false;
    out->cancelled = false;
    out->final_set = false;
    out->blob_id = 0;
    out->vars_line[0] = '\0';
    out->err[0] = '\0';

    if (!code || !code[0]) {
        snprintf(out->err, sizeof(out->err), "code is required");
        buf_append_str(&out->output, "error: rlm_exec requires non-empty code");
        return false;
    }
    if (cancel_flag_is_set(host->cancel_flag)) {
        out->cancelled = true;
        snprintf(out->err, sizeof(out->err), "RLM cell cancelled by user");
        buf_append_f(&out->output, "error: %s", out->err);
        return false;
    }
    if (timeout_sec <= 0) timeout_sec = RLM_DEFAULT_TIMEOUT_SEC;
    if (timeout_sec > RLM_MAX_TIMEOUT_SEC) timeout_sec = RLM_MAX_TIMEOUT_SEC;

    char oerr[256] = {0};
    if (!rlm_ensure_open(rlm, host->cwd, host->read_only, host->cancel_flag,
                         &out->cancelled, oerr, sizeof(oerr))) {
        snprintf(out->err, sizeof(out->err), "%s", oerr[0] ? oerr : "RLM worker failed to start");
        buf_append_f(&out->output, "error: %s", out->err);
        return false;
    }

    uint64_t t0 = now_mono_ns();
    uint64_t cell_ns = (uint64_t)timeout_sec * 1000000000ULL;
    uint64_t deadline = t0 + cell_ns;
    /* Hard wall-clock cap prevents unbounded rlm.spawn extensions (B3): at most min(3*timeout, 600s). */
    uint64_t hard_cap_sec = (uint64_t)timeout_sec * 3ULL;
    if (hard_cap_sec > (uint64_t)RLM_MAX_TIMEOUT_SEC) hard_cap_sec = (uint64_t)RLM_MAX_TIMEOUT_SEC;
    if (hard_cap_sec < (uint64_t)timeout_sec) hard_cap_sec = (uint64_t)timeout_sec;
    uint64_t hard_deadline = t0 + hard_cap_sec * 1000000000ULL;
    uint32_t cell_spawns = 0;

    Buf req;
    buf_init(&req);
    bool rok = buf_append_str(&req, "{\"op\":\"exec\",\"code\":") &&
               buf_append_json_str(&req, code, strlen(code)) &&
               buf_append_str(&req, "}\n");
    if (!rok) {
        buf_free(&req);
        snprintf(out->err, sizeof(out->err), "oom building RLM exec payload");
        buf_append_f(&out->output, "error: %s", out->err);
        return false;
    }

    bool w_ok = rlm_write_line(rlm, req.data, req.len, deadline, host->cancel_flag,
                               &out->timed_out, &out->cancelled);
    buf_free(&req);
    if (!w_ok) {
        rlm_close_ex(rlm, false);
        out->dt_ms = (now_mono_ns() - t0) / 1000000ULL;
        snprintf(out->err, sizeof(out->err), "%s",
                 out->cancelled ? "RLM cell cancelled by user" :
                 (out->timed_out ? "RLM cell timed out" : "RLM pipe write failed"));
        buf_append_f(&out->output, "error: %s", out->err);
        return false;
    }

    Buf carry, line, rep;
    buf_init(&carry);
    buf_init(&line);
    buf_init(&rep);
    bool done = false;

    while (!done) {
        char rerr[256] = {0};
        if (!rlm_read_line(rlm, &carry, &line, deadline, host->cancel_flag,
                           &out->timed_out, &out->cancelled, rerr, sizeof(rerr))) {
            rlm_close_ex(rlm, false);
            snprintf(out->err, sizeof(out->err), "%s",
                     out->cancelled ? "RLM cell cancelled by user" :
                     (out->timed_out ? "RLM cell timed out (worker killed; next call starts fresh REPL)" :
                      (rerr[0] ? rerr : "RLM worker read failed")));
            buf_append_f(&out->output, "error: %s", out->err);
            break;
        }
        Arena a;
        arena_init(&a, 16384u);
        const JsonVal *v = json_parse(line.data, line.len, &a, NULL);
        if (!v || v->type != JSON_OBJ) {
            arena_free(&a);
            rlm_close_ex(rlm, false);
            snprintf(out->err, sizeof(out->err), "malformed JSON from RLM worker");
            buf_append_f(&out->output, "error: %s", out->err);
            break;
        }
        const char *op = json_get_str(v, "op", "");
        if (strcmp(op, "done") == 0) {
            done = true;
            rlm->cells_run++;
            out->ok = json_get_bool(v, "ok", false);
            out->final_set = json_get_bool(v, "final_set", false);
            const char *ft = json_get_str(v, "final_text", "");
            if (out->final_set && ft[0]) (void)buf_append_str(&out->final_text, ft);
            const char *so = json_get_str(v, "stdout", "");
            const char *se = json_get_str(v, "stderr", "");
            const char *vs = json_get_str(v, "vars", "");
            copy_single_line_utf8(out->vars_line, sizeof(out->vars_line), vs, strlen(vs));
            snprintf(rlm->last_vars, sizeof(rlm->last_vars), "%s", out->vars_line);

            Buf raw_obs;
            buf_init(&raw_obs);
            if (so[0]) {
                (void)buf_append_str(&raw_obs, so);
                if (so[strlen(so) - 1u] != '\n') (void)buf_append_ch(&raw_obs, '\n');
            }
            if (se[0]) {
                (void)buf_append_str(&raw_obs, "[stderr]\n");
                (void)buf_append_str(&raw_obs, se);
                if (se[strlen(se) - 1u] != '\n') (void)buf_append_ch(&raw_obs, '\n');
            }
            if (out->final_set) {
                (void)buf_append_f(&raw_obs, "[FINAL] %s\n", ft);
            } else if (!so[0] && !se[0] && out->ok) {
                (void)buf_append_str(&raw_obs, "(ok, no stdout)\n");
            }
            size_t thresh = (host->compact_cfg && host->compact_cfg->blob_threshold_bytes > 0)
                ? host->compact_cfg->blob_threshold_bytes : HARN_DEFAULT_BLOB_THRESHOLD;
            if (host->store && !host->read_only) {
                compact_externalize(host->store, thresh, "rlm_exec",
                                    raw_obs.data ? raw_obs.data : "", raw_obs.len,
                                    &out->blob_id, &out->output);
            } else {
                size_t take = raw_obs.len > thresh ? thresh : raw_obs.len;
                while (take > 0 && take < raw_obs.len &&
                       ((unsigned char)raw_obs.data[take] & 0xC0u) == 0x80u) take--;
                (void)buf_append(&out->output, raw_obs.data ? raw_obs.data : "", take);
                if (take < raw_obs.len) (void)buf_append_str(&out->output, "\n...(truncated in --ro mode)");
            }
            buf_free(&raw_obs);
            if (out->vars_line[0]) {
                if (out->output.len > 0 && out->output.data[out->output.len - 1u] != '\n') {
                    (void)buf_append_ch(&out->output, '\n');
                }
                (void)buf_append_f(&out->output, "VARS: %s", out->vars_line);
            }
            if (!out->ok && !out->err[0]) {
                snprintf(out->err, sizeof(out->err), "Python exception in RLM cell");
            }
            arena_free(&a);
            break;
        }

        /* Enforce cancel_flag and deadline BEFORE dispatching any host RPC (B3). */
        uint64_t now_rpc = now_mono_ns();
        if (cancel_flag_is_set(host->cancel_flag)) {
            arena_free(&a);
            out->cancelled = true;
            rlm_close_ex(rlm, false);
            snprintf(out->err, sizeof(out->err), "RLM cell cancelled by user");
            buf_append_f(&out->output, "error: %s", out->err);
            break;
        }
        if (now_rpc >= deadline || now_rpc >= hard_deadline) {
            arena_free(&a);
            out->timed_out = true;
            rlm_close_ex(rlm, false);
            snprintf(out->err, sizeof(out->err), "RLM cell timed out before RPC dispatch");
            buf_append_f(&out->output, "error: %s", out->err);
            break;
        }
        int rem_s = (int)((deadline - now_rpc) / 1000000000ULL);
        if (rem_s < 1) rem_s = 1;
        int rem_hard_s = (int)((hard_deadline - now_rpc) / 1000000000ULL);
        if (rem_hard_s < 1) rem_hard_s = 1;

        uint64_t extra_ns = 0;
        rlm_handle_rpc(rlm, host, v, op, rem_s, rem_hard_s, &cell_spawns, &rep, &extra_ns);
        if (extra_ns > 0) {
            deadline += extra_ns;
            if (deadline > hard_deadline) deadline = hard_deadline;
        }
        arena_free(&a);
        if (!rlm_write_line(rlm, rep.data, rep.len, deadline, host->cancel_flag,
                            &out->timed_out, &out->cancelled)) {
            rlm_close_ex(rlm, false);
            snprintf(out->err, sizeof(out->err), "%s",
                     out->cancelled ? "RLM cell cancelled by user" :
                     (out->timed_out ? "RLM cell timed out" : "failed writing RLM RPC response"));
            buf_append_f(&out->output, "error: %s", out->err);
            break;
        }
    }

    buf_free(&carry);
    buf_free(&line);
    buf_free(&rep);
    out->dt_ms = (now_mono_ns() - t0) / 1000000ULL;
    return done && out->ok;
}

void rlm_append_system_block(Buf *out, bool read_only) {
    if (!out) return;
    buf_append_str(out,
        "\n\n[ZAIQ RLM MODE — PERSISTENT PYTHON WORKBENCH]\n"
        "Use `rlm_exec(code)` to treat large logs, files, diffs, and search results as persistent Python variables "
        "instead of pasting raw blobs into chat context. Preloaded helpers:\n"
        "- zaiq.blob(id) / zaiq.mem(id_or_query) / zaiq.read(path, start, end) / zaiq.graph(sym, mode='find'|'refs')\n");
    if (!read_only) {
        buf_append_str(out,
            "- zaiq.sh(cmd, timeout=60) -> {'ok','output','blob_id'} | zaiq.mem_put(key, title, body)\n");
    }
    buf_append_str(out,
        "- rlm.spawn(prompt, name='w1', ro=True) / rlm.map([p1, p2, ...], ro=True) -> parallel recursive subagents\n"
        "- FINAL(summary) or FINAL_VAR('var_name') -> finish once every requirement is verified with real tests.\n"
        "Keep stdout concise (print summaries/counts; keep large data in variables shown under VARS:).\n");
}
