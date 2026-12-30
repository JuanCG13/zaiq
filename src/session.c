#include "session.h"
#include "json.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define SESSION_MAX_LOAD_BYTES (32u * 1024u * 1024u)

bool session_exists(const char *dir) {
    char p[4096];
    if (!dir || !path_join(p, sizeof(p), dir, "session.jsonl")) return false;
    struct stat st;
    return stat(p, &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 0;
}

static bool repair_torn_tail(Session *sess) {
    if (sess->size == 0) return true;
    char last = 0;
    if (pread_all_fd(sess->fd, &last, 1u, sess->size - 1u) != 1) return false;
    if (last == '\n') return true;

    /* Scan backward for the last complete newline and truncate torn trailing bytes. */
    uint64_t pos = sess->size;
    char buf[4096];
    uint64_t good_sz = 0;
    while (pos > 0) {
        size_t chunk = pos > sizeof(buf) ? sizeof(buf) : (size_t)pos;
        uint64_t off = pos - chunk;
        if (pread_all_fd(sess->fd, buf, chunk, off) != (ssize_t)chunk) return false;
        for (size_t i = chunk; i > 0; i--) {
            if (buf[i - 1u] == '\n') {
                good_sz = off + (uint64_t)i;
                goto done;
            }
        }
        pos = off;
    }
done:
    if (ftruncate(sess->fd, (off_t)good_sz) != 0) return false;
    sess->size = good_sz;
    return true;
}

bool session_open(Session *sess, const char *dir) {
    memset(sess, 0, sizeof(*sess));
    sess->fd = -1;
    if (!dir || !mkdir_p(dir)) return false;
    if (!path_join(sess->path, sizeof(sess->path), dir, "session.jsonl")) return false;
    sess->fd = open(sess->path, O_RDWR | O_CREAT | O_CLOEXEC, 0644);
    if (sess->fd < 0) return false;
    struct stat st;
    if (fstat(sess->fd, &st) != 0) {
        close(sess->fd);
        sess->fd = -1;
        return false;
    }
    sess->size = (uint64_t)st.st_size;
    if (!repair_torn_tail(sess)) {
        close(sess->fd);
        sess->fd = -1;
        return false;
    }
    return true;
}

void session_close(Session *sess) {
    if (sess && sess->fd >= 0) {
        close(sess->fd);
        sess->fd = -1;
    }
}

static bool session_write_line(Session *sess, const Buf *line) {
    if (!sess || sess->fd < 0 || !line || line->len == 0) return false;
    size_t done = 0;
    while (done < line->len) {
        ssize_t w = pwrite(sess->fd, line->data + done, line->len - done,
                           (off_t)(sess->size + done));
        if (w < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        done += (size_t)w;
    }
    sess->size += line->len;
    return true;
}

bool session_append_meta(Session *sess, const char *objective, const char *odd_path,
                         double bpt, uint64_t in_tok, uint64_t out_tok, uint32_t goal_iters) {
    if (!sess || sess->fd < 0) return false;
    const char *obj = objective ? objective : "";
    const char *odd = odd_path ? odd_path : "";
    Buf line;
    buf_init(&line);
    bool ok = buf_append_str(&line, "{\"type\":\"meta\",\"objective\":") &&
              buf_append_json_str(&line, obj, strlen(obj)) &&
              buf_append_str(&line, ",\"odd_path\":") &&
              buf_append_json_str(&line, odd, strlen(odd)) &&
              buf_append_f(&line, ",\"bpt\":%.4f,\"in_tok\":%llu,\"out_tok\":%llu,\"goal_iters\":%u}\n",
                           bpt, (unsigned long long)in_tok, (unsigned long long)out_tok, goal_iters) &&
              session_write_line(sess, &line);
    buf_free(&line);
    return ok;
}

bool session_append_turn(Session *sess, const TurnMsg *m) {
    if (!sess || sess->fd < 0 || !m) return false;
    const char *c = m->content ? m->content : "";
    const char *s = m->summary_ptr ? m->summary_ptr : "";
    const char *tcid = m->tool_call_id ? m->tool_call_id : "";
    const char *tn = m->tool_name ? m->tool_name : "";
    const char *tcs = m->tool_calls_json ? m->tool_calls_json : "";

    Buf line;
    buf_init(&line);
    bool ok = buf_append_f(&line, "{\"type\":\"turn\",\"turn_id\":%u,\"role\":%d,\"pinned\":%d,\"blob_id\":%llu,\"content\":",
                           m->turn_id, (int)m->role, m->pinned ? 1 : 0, (unsigned long long)m->blob_id) &&
              buf_append_json_str(&line, c, strlen(c)) &&
              buf_append_str(&line, ",\"summary\":") &&
              buf_append_json_str(&line, s, strlen(s)) &&
              buf_append_str(&line, ",\"tool_call_id\":") &&
              buf_append_json_str(&line, tcid, strlen(tcid)) &&
              buf_append_str(&line, ",\"tool_name\":") &&
              buf_append_json_str(&line, tn, strlen(tn)) &&
              buf_append_str(&line, ",\"tool_calls\":") &&
              buf_append_json_str(&line, tcs, strlen(tcs)) &&
              buf_append_str(&line, "}\n") &&
              session_write_line(sess, &line);
    buf_free(&line);
    return ok;
}

bool session_append_roll(Session *sess, uint32_t iter_num, const char *summary) {
    if (!sess || sess->fd < 0) return false;
    const char *s = summary ? summary : "";
    Buf line;
    buf_init(&line);
    bool ok = buf_append_f(&line, "{\"type\":\"roll\",\"iter\":%u,\"summary\":", iter_num) &&
              buf_append_json_str(&line, s, strlen(s)) &&
              buf_append_str(&line, "}\n") &&
              session_write_line(sess, &line);
    buf_free(&line);
    return ok;
}

bool session_load(const Session *sess, TurnList *turns,
                  char *objective, size_t obj_cap,
                  char *odd_path, size_t odd_cap,
                  TokenCalib *calib,
                  uint64_t *in_tok_out, uint64_t *out_tok_out,
                  uint32_t *goal_iters_out) {
    if (!sess || sess->fd < 0 || !turns) return false;
    if (sess->size == 0) return true;
    size_t load_sz = (size_t)(sess->size > SESSION_MAX_LOAD_BYTES ? SESSION_MAX_LOAD_BYTES : sess->size);
    uint64_t start_off = sess->size - load_sz;

    char *raw = (char *)malloc(load_sz + 1u);
    if (!raw) return false;
    ssize_t got = pread_all_fd(sess->fd, raw, load_sz, start_off);
    if (got < 0) {
        free(raw);
        return false;
    }
    raw[got] = '\0';

    Arena a;
    arena_init(&a, 16384u);
    size_t pos = 0;
    /* If tail-sliced past byte 0, skip the partial first line. */
    if (start_off > 0) {
        while (pos < (size_t)got && raw[pos] != '\n') pos++;
        if (pos < (size_t)got) pos++;
    }

    while (pos < (size_t)got) {
        size_t nl = pos;
        while (nl < (size_t)got && raw[nl] != '\n') nl++;
        size_t llen = nl - pos;
        if (llen > 0) {
            arena_reset(&a);
            const JsonVal *v = json_parse(raw + pos, llen, &a, NULL);
            if (v && v->type == JSON_OBJ) {
                const char *type = json_get_str(v, "type", "");
                if (strcmp(type, "meta") == 0) {
                    const char *obj = json_get_str(v, "objective", NULL);
                    const char *odd = json_get_str(v, "odd_path", NULL);
                    if (objective && obj_cap > 0 && obj && obj[0]) {
                        copy_single_line_utf8(objective, obj_cap, obj, strlen(obj));
                    }
                    if (odd_path && odd_cap > 0 && odd && odd[0]) {
                        copy_single_line_utf8(odd_path, odd_cap, odd, strlen(odd));
                    }
                    const JsonVal *bpt_v = json_get(v, "bpt");
                    if (calib && bpt_v && bpt_v->type == JSON_NUM) {
                        double b = bpt_v->u.num;
                        if (b >= 2.0 && b <= 5.0) calib->bytes_per_tok = b;
                    }
                    if (in_tok_out)     *in_tok_out = (uint64_t)json_get_i64(v, "in_tok", 0);
                    if (out_tok_out)    *out_tok_out = (uint64_t)json_get_i64(v, "out_tok", 0);
                    if (goal_iters_out) *goal_iters_out = (uint32_t)json_get_i64(v, "goal_iters", 0);
                } else if (strcmp(type, "turn") == 0) {
                    int64_t tid = json_get_i64(v, "turn_id", 0);
                    int64_t role_i = json_get_i64(v, "role", (int64_t)TURN_USER);
                    bool pinned = json_get_bool(v, "pinned", false);
                    uint64_t bid = (uint64_t)json_get_i64(v, "blob_id", 0);
                    const char *content = json_get_str(v, "content", "");
                    const char *summary = json_get_str(v, "summary", "");
                    const char *tcid = json_get_str(v, "tool_call_id", "");
                    const char *tname = json_get_str(v, "tool_name", "");
                    const char *tcs = json_get_str(v, "tool_calls", "");
                    TurnRole r = (role_i == TURN_ASSISTANT) ? TURN_ASSISTANT :
                                 (role_i == TURN_TOOL) ? TURN_TOOL : TURN_USER;
                    if (turns_push(turns, r, content, summary, pinned, bid,
                                   tcid[0] ? tcid : NULL,
                                   tname[0] ? tname : NULL,
                                   tcs[0] ? tcs : NULL) && tid > 0) {
                        turns->items[turns->len - 1u].turn_id = (uint32_t)tid;
                        if ((uint32_t)tid >= turns->next_id) turns->next_id = (uint32_t)tid + 1u;
                    }
                } else if (strcmp(type, "roll") == 0) {
                    turns_retain_pinned(turns);
                    const char *sum = json_get_str(v, "summary", "");
                    if (sum && sum[0]) {
                        turns_push(turns, TURN_USER, sum, sum, false, 0, NULL, NULL, NULL);
                    }
                }
            }
        }
        pos = (nl < (size_t)got) ? (nl + 1u) : (size_t)got;
    }

    arena_free(&a);
    free(raw);
    return true;
}

bool session_last_unanswered_user(const Session *sess, char *out, size_t out_cap) {
    if (!out || out_cap == 0) return false;
    out[0] = '\0';
    if (!sess || sess->fd < 0 || sess->size == 0) return false;

    const uint64_t max_tail = 65536u;
    size_t load_sz = (size_t)(sess->size > max_tail ? max_tail : sess->size);
    uint64_t start_off = sess->size - load_sz;
    char *raw = (char *)malloc(load_sz + 1u);
    if (!raw) return false;
    ssize_t got = pread_all_fd(sess->fd, raw, load_sz, start_off);
    if (got <= 0) {
        free(raw);
        return false;
    }
    raw[got] = '\0';

    Arena a;
    arena_init(&a, 8192u);
    size_t pos = 0;
    if (start_off > 0) {
        while (pos < (size_t)got && raw[pos] != '\n') pos++;
        if (pos < (size_t)got) pos++;
    }

    bool pending_user = false;
    while (pos < (size_t)got) {
        size_t nl = pos;
        while (nl < (size_t)got && raw[nl] != '\n') nl++;
        size_t llen = nl - pos;
        if (llen > 0) {
            arena_reset(&a);
            const JsonVal *v = json_parse(raw + pos, llen, &a, NULL);
            if (v && v->type == JSON_OBJ) {
                const char *type = json_get_str(v, "type", "");
                if (strcmp(type, "roll") == 0) {
                    pending_user = false;
                    out[0] = '\0';
                } else if (strcmp(type, "turn") == 0) {
                    int64_t role_i = json_get_i64(v, "role", 0);
                    if (role_i == TURN_USER) {
                        size_t clen = 0;
                        const char *c = json_get_str_len(v, "content", &clen);
                        if (c && clen > 0) {
                            copy_single_line_utf8(out, out_cap, c, clen);
                            pending_user = (out[0] != '\0');
                        }
                    } else if (role_i == TURN_ASSISTANT) {
                        const char *tcs = json_get_str(v, "tool_calls", "");
                        if (!tcs || !tcs[0]) {
                            pending_user = false;
                            out[0] = '\0';
                        }
                    }
                }
            }
        }
        pos = (nl < (size_t)got) ? (nl + 1u) : (size_t)got;
    }

    arena_free(&a);
    free(raw);
    return pending_user;
}
