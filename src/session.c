#include "session.h"
#include "ext.h"
#include "json.h"
#include "web.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

#define SESSION_MAX_LOAD_BYTES  (32u * 1024u * 1024u)
#define SESSION_PREFIX_MAX_LINE (4u * 1024u * 1024u)

static bool buf_contains_lit(const char *hay, size_t hlen, const char *lit, size_t llen) {
    if (!hay || !lit || llen == 0 || hlen < llen) return false;
    if (llen == 1u) return memchr(hay, lit[0], hlen) != NULL;
    char key = lit[1]; /* second char is rarer than leading '"' in JSON lines */
    const char *p = hay + 1u;
    const char *end = hay + hlen - (llen - 1u);
    while (p <= end) {
        const char *hit = (const char *)memchr(p, key, (size_t)(end - p + 1));
        if (!hit) return false;
        if (hit[-1] == lit[0] && memcmp(hit + 1, lit + 2, llen - 2u) == 0) return true;
        p = hit + 1;
    }
    return false;
}

static bool prefix_line_candidate(const char *ldata, size_t llen) {
    return buf_contains_lit(ldata, llen, "\"pinned\":1", 10u) ||
           buf_contains_lit(ldata, llen, "\"pinned\":true", 13u) ||
           buf_contains_lit(ldata, llen, "\"type\":\"meta\"", 13u) ||
           buf_contains_lit(ldata, llen, "\"pinned\": 1", 11u) ||
           buf_contains_lit(ldata, llen, "\"pinned\": true", 14u) ||
           buf_contains_lit(ldata, llen, "\"type\": \"meta\"", 14u);
}

bool session_valid_id(const char *id) {
    if (!id || !id[0]) return false;
    size_t len = strlen(id);
    if (len == 0 || len > 48u || id[0] == '-') return false;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)id[i];
        if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-') continue;
        return false;
    }
    return true;
}

static bool is_safe_utf8_field(const char *s, size_t max_bytes) {
    const void *nul = memchr(s, '\0', max_bytes);
    if (!nul) return false;
    size_t len = (size_t)((const char *)nul - s);
    size_t i = 0;
    while (i < len) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20u || c == 0x7Fu) return false;
        if (c < 0x80u) { i++; continue; }
        if (c >= 0xC2u && c <= 0xDFu) {
            if (i + 1u >= len) return false;
            unsigned char c1 = (unsigned char)s[i + 1u];
            if ((c1 & 0xC0u) != 0x80u) return false;
            if (c == 0xC2u && c1 >= 0x80u && c1 <= 0x9Fu) return false;
            i += 2u;
            continue;
        }
        if (c >= 0xE0u && c <= 0xEFu) {
            if (i + 2u >= len) return false;
            unsigned char c1 = (unsigned char)s[i + 1u];
            unsigned char c2 = (unsigned char)s[i + 2u];
            if ((c1 & 0xC0u) != 0x80u || (c2 & 0xC0u) != 0x80u) return false;
            if (c == 0xE0u && c1 < 0xA0u) return false;
            if (c == 0xEDu && c1 >= 0xA0u) return false;
            i += 3u;
            continue;
        }
        if (c >= 0xF0u && c <= 0xF4u) {
            if (i + 3u >= len) return false;
            unsigned char c1 = (unsigned char)s[i + 1u];
            unsigned char c2 = (unsigned char)s[i + 2u];
            unsigned char c3 = (unsigned char)s[i + 3u];
            if ((c1 & 0xC0u) != 0x80u || (c2 & 0xC0u) != 0x80u || (c3 & 0xC0u) != 0x80u) return false;
            if (c == 0xF0u && c1 < 0x90u) return false;
            if (c == 0xF4u && c1 > 0x8Fu) return false;
            i += 4u;
            continue;
        }
        return false;
    }
    return true;
}

static int open_leaf_dir_nofollow(const char *path, bool create, mode_t mode) {
    if (!path || !path[0]) return -1;
    size_t len = strlen(path);
    while (len > 1u && path[len - 1u] == '/') len--;
    if (len == 0 || len >= PATH_MAX) return -1;
    char clean[PATH_MAX];
    memcpy(clean, path, len);
    clean[len] = '\0';

    if (clean[0] == '/') {
        const char *sl = strrchr(clean, '/');
        if (!sl || !sl[1]) return -1;
        const char *leaf = sl + 1;
        if (strcmp(leaf, ".") == 0 || strcmp(leaf, "..") == 0) return -1;
        char par[PATH_MAX];
        size_t plen = (sl == clean) ? 1u : (size_t)(sl - clean);
        memcpy(par, clean, plen);
        par[plen] = '\0';
        int pfd = open(par, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (pfd < 0 && errno == ENOENT && create) {
            if (!mkdir_p(par)) return -1;
            pfd = open(par, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        }
        if (pfd < 0) return -1;
        int dfd = openat(pfd, leaf, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (dfd < 0 && errno == ENOENT && create) {
            if (mkdirat(pfd, leaf, mode) != 0 && errno != EEXIST) { close(pfd); return -1; }
            dfd = openat(pfd, leaf, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        }
        close(pfd);
        return dfd;
    }

    int cur = open(".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (cur < 0) return -1;
    const char *p = clean;
    while (*p) {
        while (*p == '/') p++;
        if (!*p) break;
        const char *sl = strchr(p, '/');
        size_t cl = sl ? (size_t)(sl - p) : strlen(p);
        if (cl == 0 || cl >= 256u) { close(cur); return -1; }
        char comp[256];
        memcpy(comp, p, cl);
        comp[cl] = '\0';
        if (strcmp(comp, ".") == 0) {
            if (!sl) break;
            p = sl + 1;
            continue;
        }
        if (strcmp(comp, "..") == 0) { close(cur); return -1; }
        int next = openat(cur, comp, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (next < 0 && errno == ENOENT && create) {
            if (mkdirat(cur, comp, mode) != 0 && errno != EEXIST) { close(cur); return -1; }
            next = openat(cur, comp, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        }
        close(cur);
        if (next < 0) return -1;
        cur = next;
        if (!sl) break;
        p = sl + 1;
    }
    return cur;
}

bool session_exists_chat(const char *dir, const char *chat_id) {
    if (!dir || !dir[0]) return false;
    bool is_legacy = (!chat_id || !chat_id[0] || strcmp(chat_id, "default") == 0);
    if (!is_legacy && !session_valid_id(chat_id)) return false;
    int dfd = open_leaf_dir_nofollow(dir, false, 0755);
    if (dfd < 0) return false;
    struct stat st;
    bool ok = false;
    if (is_legacy) {
        ok = (fstatat(dfd, "session.jsonl", &st, AT_SYMLINK_NOFOLLOW) == 0 &&
              S_ISREG(st.st_mode) && st.st_size > 0);
    } else {
        int sfd = openat(dfd, "sessions", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (sfd >= 0) {
            char fn[80];
            snprintf(fn, sizeof(fn), "%s.jsonl", chat_id);
            ok = (fstatat(sfd, fn, &st, AT_SYMLINK_NOFOLLOW) == 0 &&
                  S_ISREG(st.st_mode) && st.st_size > 0);
            close(sfd);
        }
    }
    close(dfd);
    return ok;
}

bool session_exists(const char *dir) {
    return session_exists_chat(dir, NULL);
}

static bool repair_torn_tail(Session *sess) {
    if (sess->size == 0) return true;
    char last = 0;
    if (pread_all_fd(sess->fd, &last, 1u, sess->size - 1u) != 1) return false;
    if (last == '\n') return true;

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

bool session_open_chat(Session *sess, const char *dir, const char *chat_id) {
    memset(sess, 0, sizeof(*sess));
    sess->fd = -1;
    if (!dir || !dir[0]) return false;

    bool is_legacy = (!chat_id || !chat_id[0] || strcmp(chat_id, "default") == 0);
    if (!is_legacy && !session_valid_id(chat_id)) return false;

    int dfd = open_leaf_dir_nofollow(dir, true, 0755);
    if (dfd < 0) return false;

    if (is_legacy) {
        if (!path_join(sess->path, sizeof(sess->path), dir, "session.jsonl")) {
            close(dfd);
            return false;
        }
        snprintf(sess->chat_id, sizeof(sess->chat_id), "default");
        sess->fd = openat(dfd, "session.jsonl", O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
        close(dfd);
    } else {
        int sfd = openat(dfd, "sessions", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (sfd < 0 && errno == ENOENT) {
            if (mkdirat(dfd, "sessions", 0700) == 0 || errno == EEXIST) {
                sfd = openat(dfd, "sessions", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            }
        }
        close(dfd);
        if (sfd < 0) return false;
        char fname[80];
        snprintf(fname, sizeof(fname), "%s.jsonl", chat_id);
        char sdir_tmp[4096];
        if (!path_join(sdir_tmp, sizeof(sdir_tmp), dir, "sessions") ||
            !path_join(sess->path, sizeof(sess->path), sdir_tmp, fname)) {
            close(sfd);
            return false;
        }
        snprintf(sess->chat_id, sizeof(sess->chat_id), "%s", chat_id);
        sess->fd = openat(sfd, fname, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
        close(sfd);
    }

    if (sess->fd < 0) return false;
    while (flock(sess->fd, LOCK_EX) != 0) {
        if (errno != EINTR) {
            close(sess->fd);
            sess->fd = -1;
            return false;
        }
    }
    struct stat st;
    if (fstat(sess->fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        (void)flock(sess->fd, LOCK_UN);
        close(sess->fd);
        sess->fd = -1;
        return false;
    }
    sess->size = (uint64_t)st.st_size;
    bool rep_ok = repair_torn_tail(sess);
    (void)flock(sess->fd, LOCK_UN);
    if (!rep_ok) {
        close(sess->fd);
        sess->fd = -1;
        return false;
    }
    return true;
}

bool session_open_chat_ro(Session *sess, const char *dir, const char *chat_id) {
    memset(sess, 0, sizeof(*sess));
    sess->fd = -1;
    sess->read_only = true;
    if (!dir || !dir[0]) return false;

    bool is_legacy = (!chat_id || !chat_id[0] || strcmp(chat_id, "default") == 0);
    if (!is_legacy && !session_valid_id(chat_id)) return false;

    int dfd = open_leaf_dir_nofollow(dir, false, 0755);
    if (dfd < 0) return false;

    if (is_legacy) {
        if (!path_join(sess->path, sizeof(sess->path), dir, "session.jsonl")) {
            close(dfd);
            return false;
        }
        snprintf(sess->chat_id, sizeof(sess->chat_id), "default");
        sess->fd = openat(dfd, "session.jsonl", O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        close(dfd);
    } else {
        int sfd = openat(dfd, "sessions", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        close(dfd);
        if (sfd < 0) return false;
        char fname[80];
        snprintf(fname, sizeof(fname), "%s.jsonl", chat_id);
        char sdir_tmp[4096];
        if (!path_join(sdir_tmp, sizeof(sdir_tmp), dir, "sessions") ||
            !path_join(sess->path, sizeof(sess->path), sdir_tmp, fname)) {
            close(sfd);
            return false;
        }
        snprintf(sess->chat_id, sizeof(sess->chat_id), "%s", chat_id);
        sess->fd = openat(sfd, fname, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        close(sfd);
    }
    if (sess->fd < 0) return false;
    struct stat st;
    if (fstat(sess->fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(sess->fd);
        sess->fd = -1;
        return false;
    }
    sess->size = (uint64_t)st.st_size;
    return true;
}

bool session_open(Session *sess, const char *dir) {
    return session_open_chat(sess, dir, NULL);
}

void session_close(Session *sess) {
    if (sess && sess->fd >= 0) {
        close(sess->fd);
        sess->fd = -1;
    }
}

static bool session_write_line(Session *sess, const Buf *line) {
    if (!sess || sess->read_only || sess->fd < 0 || !line || line->len == 0) return false;
    while (flock(sess->fd, LOCK_EX) != 0) {
        if (errno != EINTR) return false;
    }
    struct stat st;
    if (fstat(sess->fd, &st) == 0 && st.st_size >= 0) sess->size = (uint64_t)st.st_size;
    size_t done = 0;
    bool ok = true;
    while (done < line->len) {
        ssize_t w = pwrite(sess->fd, line->data + done, line->len - done,
                           (off_t)(sess->size + done));
        if (w < 0) {
            if (errno == EINTR) continue;
            ok = false;
            break;
        }
        done += (size_t)w;
    }
    if (ok) sess->size += line->len;
    (void)flock(sess->fd, LOCK_UN);
    return ok;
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

bool session_append_goal_verified(Session *sess, uint32_t iter_num, const char *summary) {
    if (!sess || sess->fd < 0) return false;
    const char *s = summary ? summary : "";
    Buf line;
    buf_init(&line);
    bool ok = buf_append_f(&line, "{\"type\":\"goal_verified\",\"iter\":%u,\"ts\":%llu,\"summary\":",
                           iter_num, (unsigned long long)now_unix_sec()) &&
              buf_append_json_str(&line, s, strlen(s)) &&
              buf_append_str(&line, "}\n") &&
              session_write_line(sess, &line);
    buf_free(&line);
    return ok;
}

static void session_load_apply_line(const char *ldata, size_t llen, Arena *a, TurnList *turns,
                                    char *objective, size_t obj_cap,
                                    char *odd_path, size_t odd_cap,
                                    TokenCalib *calib,
                                    uint64_t *in_tok_out, uint64_t *out_tok_out,
                                    uint32_t *goal_iters_out, bool prefix_only) {
    arena_reset(a);
    const JsonVal *v = json_parse(ldata, llen, a, NULL);
    if (!v || v->type != JSON_OBJ) return;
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
        bool pinned = json_get_bool(v, "pinned", false);
        if (prefix_only && !pinned) return;
        int64_t tid = json_get_i64(v, "turn_id", 0);
        int64_t role_i = json_get_i64(v, "role", (int64_t)TURN_USER);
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
    } else if (!prefix_only && strcmp(type, "roll") == 0) {
        turns_retain_pinned(turns);
        const char *sum = json_get_str(v, "summary", "");
        if (sum && sum[0]) {
            turns_push(turns, TURN_USER, sum, sum, false, 0, NULL, NULL, NULL);
        }
    }
}

bool session_load(const Session *sess, TurnList *turns,
                  char *objective, size_t obj_cap,
                  char *odd_path, size_t odd_cap,
                  TokenCalib *calib,
                  uint64_t *in_tok_out, uint64_t *out_tok_out,
                  uint32_t *goal_iters_out) {
    if (!sess || sess->fd < 0 || !turns) return false;
    while (flock(sess->fd, LOCK_SH) != 0) {
        if (errno != EINTR) return false;
    }
    struct stat st;
    uint64_t fsz = (fstat(sess->fd, &st) == 0 && st.st_size >= 0) ? (uint64_t)st.st_size : sess->size;
    if (fsz == 0) {
        (void)flock(sess->fd, LOCK_UN);
        return true;
    }
    size_t load_sz = (size_t)(fsz > SESSION_MAX_LOAD_BYTES ? SESSION_MAX_LOAD_BYTES : fsz);
    uint64_t start_off = fsz - load_sz;

    enum { CHUNK_SZ = 65536 };
    char *chunk = (char *)malloc(CHUNK_SZ);
    if (!chunk) {
        (void)flock(sess->fd, LOCK_UN);
        return false;
    }
    Buf line;
    buf_init(&line);
    Arena a;
    arena_init(&a, 16384u);

    bool read_ok = true;
    uint64_t tail_start = 0;

    /* Pass 1 (O(1) RAM): When session exceeds 32 MiB, stream the prefix [0..straddling line]
     * and preserve all pinned turns & latest meta before replaying the 32 MiB tail. */
    if (start_off > 0) {
        uint64_t off = 0;
        uint64_t line_start = 0;
        bool oversized = false;
        while (off < fsz && line_start < start_off) {
            uint64_t chunk_base = off;
            size_t want = (size_t)((fsz - off) > (uint64_t)CHUNK_SZ ? (uint64_t)CHUNK_SZ : (fsz - off));
            ssize_t got = pread_all_fd(sess->fd, chunk, want, off);
            if (got < 0) { read_ok = false; break; }
            if (got == 0) break;
            off += (uint64_t)got;

            size_t p = 0;
            while (p < (size_t)got) {
                const char *nl = (const char *)memchr(chunk + p, '\n', (size_t)got - p);
                size_t seg = nl ? (size_t)(nl - (chunk + p)) : ((size_t)got - p);
                if (!oversized && seg > 0) {
                    if (line.len + seg > SESSION_PREFIX_MAX_LINE) {
                        oversized = true;
                        buf_clear(&line);
                    } else if (!buf_append(&line, chunk + p, seg)) {
                        read_ok = false;
                        break;
                    }
                }
                if (nl) {
                    if (!oversized && line.len > 0 && prefix_line_candidate(line.data, line.len)) {
                        session_load_apply_line(line.data, line.len, &a, turns,
                                                objective, obj_cap, odd_path, odd_cap,
                                                calib, in_tok_out, out_tok_out, goal_iters_out,
                                                true);
                    }
                    buf_clear(&line);
                    oversized = false;
                    p += seg + 1u;
                    line_start = chunk_base + (uint64_t)p;
                    if (line_start >= start_off) break;
                } else {
                    p += seg;
                }
            }
            if (!read_ok) break;
        }
        if (read_ok && line_start < start_off) {
            if (!oversized && line.len > 0 && prefix_line_candidate(line.data, line.len)) {
                session_load_apply_line(line.data, line.len, &a, turns,
                                        objective, obj_cap, odd_path, odd_cap,
                                        calib, in_tok_out, out_tok_out, goal_iters_out,
                                        true);
            }
            tail_start = fsz;
        } else {
            tail_start = line_start;
        }
        buf_clear(&line);
    }

    /* Pass 2: Full replay of the bounded tail [tail_start .. fsz). */
    uint64_t off = tail_start;
    while (read_ok && off < fsz) {
        size_t want = (size_t)((fsz - off) > (uint64_t)CHUNK_SZ ? (uint64_t)CHUNK_SZ : (fsz - off));
        ssize_t got = pread_all_fd(sess->fd, chunk, want, off);
        if (got < 0) { read_ok = false; break; }
        if (got == 0) break;
        off += (uint64_t)got;

        size_t p = 0;
        while (p < (size_t)got) {
            const char *nl = (const char *)memchr(chunk + p, '\n', (size_t)got - p);
            size_t seg = nl ? (size_t)(nl - (chunk + p)) : ((size_t)got - p);
            if (seg > 0) {
                if (!buf_append(&line, chunk + p, seg)) { read_ok = false; break; }
            }
            if (nl) {
                if (line.len > 0) {
                    session_load_apply_line(line.data, line.len, &a, turns,
                                            objective, obj_cap, odd_path, odd_cap,
                                            calib, in_tok_out, out_tok_out, goal_iters_out,
                                            false);
                    buf_clear(&line);
                }
                p += seg + 1u;
            } else {
                p += seg;
            }
        }
    }
    if (read_ok && line.len > 0) {
        session_load_apply_line(line.data, line.len, &a, turns,
                                objective, obj_cap, odd_path, odd_cap,
                                calib, in_tok_out, out_tok_out, goal_iters_out,
                                false);
    }

    (void)flock(sess->fd, LOCK_UN);
    arena_free(&a);
    buf_free(&line);
    free(chunk);
    return read_ok;
}

bool session_last_unanswered_user(const Session *sess, char *out, size_t out_cap) {
    if (!out || out_cap == 0) return false;
    out[0] = '\0';
    if (!sess || sess->fd < 0) return false;
    while (flock(sess->fd, LOCK_SH) != 0) {
        if (errno != EINTR) return false;
    }
    struct stat st;
    uint64_t fsz = (fstat(sess->fd, &st) == 0 && st.st_size >= 0) ? (uint64_t)st.st_size : sess->size;
    if (fsz == 0) {
        (void)flock(sess->fd, LOCK_UN);
        return false;
    }
    const uint64_t max_tail = 65536u;
    size_t load_sz = (size_t)(fsz > max_tail ? max_tail : fsz);
    uint64_t start_off = fsz - load_sz;
    char *raw = (char *)malloc(load_sz + 1u);
    if (!raw) {
        (void)flock(sess->fd, LOCK_UN);
        return false;
    }
    ssize_t got = pread_all_fd(sess->fd, raw, load_sz, start_off);
    (void)flock(sess->fd, LOCK_UN);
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

/* ============================================================================
 * Global Multi-Chat Registry (~/.zaiq/sessions.idx, 0600, flock-safe, fail-closed)
 * ============================================================================ */

static int open_zaiq_home_dir(const char *home_dir, bool create, int *err_out) {
    if (err_out) *err_out = 0;
    char hbuf[4096];
    const char *h = (home_dir && home_dir[0]) ? home_dir : NULL;
    if (!h) {
        const char *zh = getenv("ZAIQ_HOME");
        if (zh && zh[0]) h = zh;
        else {
            const char *eh = getenv("HOME");
            if (!eh || !eh[0]) { if (err_out) *err_out = ENOENT; return -1; }
            snprintf(hbuf, sizeof(hbuf), "%s", eh);
            h = hbuf;
        }
    }
    char zdir[4096];
    if (!path_join(zdir, sizeof(zdir), h, ".zaiq")) {
        if (err_out) *err_out = ENAMETOOLONG;
        return -1;
    }
    errno = 0;
    int dfd = open_leaf_dir_nofollow(zdir, create, 0700);
    if (dfd < 0) {
        if (err_out) *err_out = errno ? errno : EIO;
        return -1;
    }
    struct stat st;
    if (fstat(dfd, &st) != 0 || !S_ISDIR(st.st_mode) || st.st_uid != geteuid()) {
        int e = (fstat(dfd, &st) != 0) ? errno : EACCES;
        close(dfd);
        if (err_out) *err_out = e ? e : EACCES;
        return -1;
    }
    if (create) (void)fchmod(dfd, 0700);
    return dfd;
}

static bool sess_rec_valid(const SessionMetaRec *r) {
    if (!memchr(r->id, '\0', sizeof(r->id)) || !session_valid_id(r->id)) return false;
    if (!is_safe_utf8_field(r->title, sizeof(r->title))) return false;
    if (!is_safe_utf8_field(r->cwd, sizeof(r->cwd))) return false;
    if (!is_safe_utf8_field(r->store_dir, sizeof(r->store_dir))) return false;
    if (!is_safe_utf8_field(r->provider, sizeof(r->provider))) return false;
    if (!is_safe_utf8_field(r->model, sizeof(r->model))) return false;
    return true;
}

/* Fail-closed read with exact-size allocation + single bulk pread (avoids 4 MB calloc & N syscalls). */
static bool reg_read_locked_alloc(int zfd, SessionMetaRec **recs_out, size_t *count_out, size_t extra_slots) {
    *recs_out = NULL;
    *count_out = 0;
    int fd = openat(zfd, "sessions.idx", O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        if (errno != ENOENT) return false;
        if (extra_slots > 0) {
            *recs_out = (SessionMetaRec *)calloc(extra_slots, sizeof(SessionMetaRec));
            if (!*recs_out) return false;
        }
        return true;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != geteuid() ||
        (st.st_mode & 0077u) != 0 || st.st_size < (off_t)sizeof(SessionIdxHeader)) {
        close(fd);
        return false;
    }
    SessionIdxHeader hdr;
    if (pread_all_fd(fd, &hdr, sizeof(hdr), 0) != (ssize_t)sizeof(hdr) ||
        hdr.magic != SESS_IDX_MAGIC || hdr.version != SESS_IDX_VERSION ||
        hdr.count > SESS_MAX_RECS) {
        close(fd);
        return false;
    }
    uint64_t need = (uint64_t)sizeof(hdr) + (uint64_t)hdr.count * (uint64_t)sizeof(SessionMetaRec);
    if ((uint64_t)st.st_size != need) {
        close(fd);
        return false;
    }
    size_t alloc_n = (size_t)hdr.count + extra_slots;
    if (alloc_n == 0) {
        close(fd);
        return true;
    }
    SessionMetaRec *recs = (SessionMetaRec *)calloc(alloc_n, sizeof(SessionMetaRec));
    if (!recs) {
        close(fd);
        return false;
    }
    if (hdr.count > 0) {
        size_t rbytes = (size_t)hdr.count * sizeof(SessionMetaRec);
        if (pread_all_fd(fd, recs, rbytes, sizeof(hdr)) != (ssize_t)rbytes) {
            free(recs);
            close(fd);
            return false;
        }
        /* S37-R2-B2: Fail closed on ANY invalid record (never silently drop/wipe on next write!). */
        for (uint32_t i = 0; i < hdr.count; i++) {
            if (!sess_rec_valid(&recs[i])) {
                free(recs);
                close(fd);
                return false;
            }
        }
    }
    close(fd);
    *recs_out = recs;
    *count_out = hdr.count;
    return true;
}

static void unlink_session_jsonl(const char *id, const char *store_dir_opt,
                                 const char *rec_store_dir, const char *rec_cwd) {
    if (!id || !session_valid_id(id) || strcmp(id, "default") == 0) return;
    char resolved_sd[1024] = {0};
    const char *del_sd = (store_dir_opt && store_dir_opt[0]) ? store_dir_opt : NULL;
    if (!del_sd && rec_store_dir && rec_store_dir[0]) {
        if (rec_store_dir[0] == '/') del_sd = rec_store_dir;
        else if (rec_cwd && rec_cwd[0] && path_join(resolved_sd, sizeof(resolved_sd), rec_cwd, rec_store_dir)) del_sd = resolved_sd;
        /* S41-B3: Never resolve a relative rec_store_dir (e.g. ".zaiq") against an unrelated process CWD when rec_cwd is empty. */
    }
    if (!del_sd) return;
    int dfd = open_leaf_dir_nofollow(del_sd, false, 0755);
    if (dfd < 0) return;
    int ssfd = openat(dfd, "sessions", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    close(dfd);
    if (ssfd < 0) return;
    char fn[80];
    snprintf(fn, sizeof(fn), "%s.jsonl", id);
    struct stat st;
    if (fstatat(ssfd, fn, &st, AT_SYMLINK_NOFOLLOW) == 0 && S_ISREG(st.st_mode)) {
        (void)unlinkat(ssfd, fn, 0);
    }
    close(ssfd);
}

static bool reg_write_locked(int zfd, const SessionMetaRec *recs, size_t count) {
    if (count > SESS_MAX_RECS) count = SESS_MAX_RECS;
    struct stat st;
    if (fstatat(zfd, "sessions.idx", &st, AT_SYMLINK_NOFOLLOW) == 0 && !S_ISREG(st.st_mode)) {
        return false;
    }
    char rnd[17];
    if (!random_hex_token(rnd, 6u)) snprintf(rnd, sizeof(rnd), "%lu", (unsigned long)getpid());
    char tmpn[64];
    snprintf(tmpn, sizeof(tmpn), ".tmp_sess_%s", rnd);

    int fd = openat(zfd, tmpn, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return false;
    bool ok = (fchmod(fd, 0600) == 0);
    SessionIdxHeader hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.magic = SESS_IDX_MAGIC;
    hdr.version = SESS_IDX_VERSION;
    hdr.count = (uint32_t)count;
    hdr.updated_ts = now_unix_sec();

    size_t tot = sizeof(hdr) + count * sizeof(SessionMetaRec);
    uint8_t *buf = ok ? (uint8_t *)malloc(tot) : NULL;
    if (!buf) { close(fd); (void)unlinkat(zfd, tmpn, 0); return false; }
    memcpy(buf, &hdr, sizeof(hdr));
    if (count) memcpy(buf + sizeof(hdr), recs, count * sizeof(SessionMetaRec));

    size_t off = 0;
    while (ok && off < tot) {
        ssize_t w = write(fd, buf + off, tot - off);
        if (w < 0) { if (errno == EINTR) continue; ok = false; break; }
        off += (size_t)w;
    }
    free(buf);
    if (ok && fsync(fd) == 0) {
        close(fd);
        if (renameat(zfd, tmpn, zfd, "sessions.idx") != 0) {
            (void)unlinkat(zfd, tmpn, 0);
            return false;
        }
        return true;
    }
    close(fd);
    (void)unlinkat(zfd, tmpn, 0);
    return false;
}

static int reg_lock_open(int zfd) {
    int lfd = openat(zfd, "sessions.lock", O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (lfd < 0) return -1;
    struct stat st;
    if (fstat(lfd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != geteuid()) {
        close(lfd);
        return -1;
    }
    (void)fchmod(lfd, 0600);
    while (flock(lfd, LOCK_EX) != 0) {
        if (errno != EINTR) { close(lfd); return -1; }
    }
    return lfd;
}

static int reg_lock_open_sh(int zfd) {
    int lfd = openat(zfd, "sessions.lock", O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (lfd < 0) return -1;
    struct stat st;
    if (fstat(lfd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != geteuid()) {
        close(lfd);
        return -1;
    }
    while (flock(lfd, LOCK_SH) != 0) {
        if (errno != EINTR) { close(lfd); return -1; }
    }
    return lfd;
}

static int cmp_sess_desc(const void *a, const void *b) {
    const SessionMetaRec *ra = (const SessionMetaRec *)a;
    const SessionMetaRec *rb = (const SessionMetaRec *)b;
    bool pa = (ra->flags & SESS_FLAG_PINNED) != 0;
    bool pb = (rb->flags & SESS_FLAG_PINNED) != 0;
    if (pa != pb) return pb ? 1 : -1;
    if (rb->updated_ts != ra->updated_ts) return (rb->updated_ts > ra->updated_ts) ? 1 : -1;
    return strcmp(ra->id, rb->id);
}

static bool ci_has(const char *hay, const char *ndl) {
    if (!ndl || !ndl[0]) return true;
    size_t nl = strlen(ndl);
    for (const char *p = hay; *p; p++) {
        if (strncasecmp(p, ndl, nl) == 0) return true;
    }
    return false;
}

bool session_reg_list(const char *home_dir, const char *cwd_filter, const char *query,
                      SessionMetaRec *out, size_t max_out, size_t *count_out) {
    if (count_out) *count_out = 0;
    if (!out || max_out == 0) return false;
    int zerr = 0;
    int zfd = open_zaiq_home_dir(home_dir, false, &zerr);
    if (zfd < 0) return (zerr == ENOENT);
    SessionMetaRec *all = NULL;
    int lfd = reg_lock_open_sh(zfd);
    size_t n = 0;
    bool ok = reg_read_locked_alloc(zfd, &all, &n, 0u);
    if (lfd >= 0) close(lfd);
    close(zfd);
    if (!ok) { free(all); return false; }
    if (n > 1u) qsort(all, n, sizeof(SessionMetaRec), cmp_sess_desc);

    size_t kept = 0;
    for (size_t i = 0; i < n && kept < max_out; i++) {
        if (cwd_filter && cwd_filter[0] && strcmp(all[i].cwd, cwd_filter) != 0) continue;
        if (query && query[0] && !ci_has(all[i].title, query) && !ci_has(all[i].id, query)) continue;
        out[kept++] = all[i];
    }
    free(all);
    if (count_out) *count_out = kept;
    return true;
}

bool session_reg_get(const char *home_dir, const char *id, SessionMetaRec *out) {
    if (!session_valid_id(id) || !out) return false;
    int zfd = open_zaiq_home_dir(home_dir, false, NULL);
    if (zfd < 0) return false;
    SessionMetaRec *all = NULL;
    int lfd = reg_lock_open_sh(zfd);
    size_t n = 0;
    bool ok = reg_read_locked_alloc(zfd, &all, &n, 0u);
    if (lfd >= 0) close(lfd);
    close(zfd);
    bool found = false;
    if (ok) {
        for (size_t i = 0; i < n; i++) {
            if (strcmp(all[i].id, id) == 0) {
                *out = all[i];
                found = true;
                break;
            }
        }
    }
    free(all);
    return found;
}

bool session_reg_create(const char *home_dir, const char *cwd, const char *store_dir,
                        const char *title, const char *provider, const char *model,
                        SessionMetaRec *out) {
    char hex[17];
    if (!random_hex_token(hex, 6u)) return false;
    char id[52];
    snprintf(id, sizeof(id), "c_%s", hex);

    int zfd = open_zaiq_home_dir(home_dir, true, NULL);
    if (zfd < 0) return false;
    int lfd = reg_lock_open(zfd);
    if (lfd < 0) { close(zfd); return false; }

    SessionMetaRec *all = NULL;
    size_t n = 0;
    if (!reg_read_locked_alloc(zfd, &all, &n, 1u)) {
        close(lfd);
        close(zfd);
        return false;
    }

    for (size_t i = 0; i < n; i++) {
        if (strcmp(all[i].id, id) == 0) {
            if (!random_hex_token(hex, 6u)) { free(all); close(lfd); close(zfd); return false; }
            snprintf(id, sizeof(id), "c_%s", hex);
            break;
        }
    }

    SessionMetaRec evicted;
    bool has_evicted = false;
    if (n >= SESS_MAX_RECS) {
        qsort(all, n, sizeof(SessionMetaRec), cmp_sess_desc);
        if ((all[n - 1u].flags & SESS_FLAG_PINNED) != 0) {
            free(all);
            close(lfd);
            close(zfd);
            return false;
        }
        evicted = all[n - 1u];
        has_evicted = true;
        n = SESS_MAX_RECS - 1u;
    }

    SessionMetaRec rec;
    memset(&rec, 0, sizeof(rec));
    snprintf(rec.id, sizeof(rec.id), "%s", id);
    const char *t = (title && title[0]) ? title : "New Chat";
    web_sanitize_line(t, strlen(t), rec.title, sizeof(rec.title));
    if (!rec.title[0]) snprintf(rec.title, sizeof(rec.title), "New Chat");
    if (cwd && cwd[0]) web_sanitize_line(cwd, strlen(cwd), rec.cwd, sizeof(rec.cwd));
    const char *sd = (store_dir && store_dir[0]) ? store_dir : ".zaiq";
    web_sanitize_line(sd, strlen(sd), rec.store_dir, sizeof(rec.store_dir));
    if (provider && provider[0]) web_sanitize_line(provider, strlen(provider), rec.provider, sizeof(rec.provider));
    if (model && model[0]) web_sanitize_line(model, strlen(model), rec.model, sizeof(rec.model));
    rec.created_ts = now_unix_sec();
    rec.updated_ts = rec.created_ts;
    rec.msg_count = 0;
    rec.flags = 0;
    if (!sess_rec_valid(&rec)) {
        free(all);
        close(lfd);
        close(zfd);
        return false;
    }

    all[n++] = rec;
    bool ok = reg_write_locked(zfd, all, n);
    free(all);
    if (ok && has_evicted) {
        /* S41-B3: Unlink evicted orphan while holding sessions.lock to prevent concurrent re-register TOCTOU. */
        unlink_session_jsonl(evicted.id, NULL, evicted.store_dir, evicted.cwd);
    }
    close(lfd);
    close(zfd);
    if (ok && out) *out = rec;
    return ok;
}

bool session_reg_touch(const char *home_dir, const char *id, const char *cwd_opt,
                       const char *store_dir_opt, const char *title_opt,
                       const char *provider_opt, const char *model_opt,
                       uint32_t msg_delta) {
    if (!session_valid_id(id)) return false;
    int zfd = open_zaiq_home_dir(home_dir, true, NULL);
    if (zfd < 0) return false;
    int lfd = reg_lock_open(zfd);
    if (lfd < 0) { close(zfd); return false; }

    SessionMetaRec *all = NULL;
    size_t n = 0;
    if (!reg_read_locked_alloc(zfd, &all, &n, 1u)) {
        close(lfd);
        close(zfd);
        return false;
    }

    SessionMetaRec evicted;
    bool has_evicted = false;
    size_t idx = n;
    for (size_t i = 0; i < n; i++) {
        if (strcmp(all[i].id, id) == 0) { idx = i; break; }
    }
    if (idx == n) {
        if (n >= SESS_MAX_RECS) {
            qsort(all, n, sizeof(SessionMetaRec), cmp_sess_desc);
            if ((all[n - 1u].flags & SESS_FLAG_PINNED) != 0) {
                free(all);
                close(lfd);
                close(zfd);
                return false;
            }
            evicted = all[n - 1u];
            has_evicted = true;
            n = SESS_MAX_RECS - 1u;
            idx = n;
        }
        memset(&all[idx], 0, sizeof(all[idx]));
        snprintf(all[idx].id, sizeof(all[idx].id), "%s", id);
        snprintf(all[idx].title, sizeof(all[idx].title), "Chat %s", id);
        snprintf(all[idx].store_dir, sizeof(all[idx].store_dir), ".zaiq");
        all[idx].created_ts = now_unix_sec();
        n++;
    }
    SessionMetaRec *r = &all[idx];
    r->updated_ts = now_unix_sec();
    r->msg_count += msg_delta;
    if (cwd_opt && cwd_opt[0]) web_sanitize_line(cwd_opt, strlen(cwd_opt), r->cwd, sizeof(r->cwd));
    if (store_dir_opt && store_dir_opt[0]) web_sanitize_line(store_dir_opt, strlen(store_dir_opt), r->store_dir, sizeof(r->store_dir));
    if (title_opt && title_opt[0]) web_sanitize_line(title_opt, strlen(title_opt), r->title, sizeof(r->title));
    if (provider_opt && provider_opt[0]) web_sanitize_line(provider_opt, strlen(provider_opt), r->provider, sizeof(r->provider));
    if (model_opt && model_opt[0]) web_sanitize_line(model_opt, strlen(model_opt), r->model, sizeof(r->model));

    bool ok = sess_rec_valid(r) && reg_write_locked(zfd, all, n);
    free(all);
    if (ok && has_evicted) {
        /* S41-B3: Unlink evicted orphan while holding sessions.lock to prevent concurrent re-register TOCTOU. */
        unlink_session_jsonl(evicted.id, NULL, evicted.store_dir, evicted.cwd);
    }
    close(lfd);
    close(zfd);
    return ok;
}

bool session_reg_rename(const char *home_dir, const char *id, const char *new_title) {
    if (!session_valid_id(id) || !new_title || !new_title[0]) return false;
    char clean_t[128];
    web_sanitize_line(new_title, strlen(new_title), clean_t, sizeof(clean_t));
    if (!clean_t[0]) return false;

    int zfd = open_zaiq_home_dir(home_dir, false, NULL);
    if (zfd < 0) return false;
    int lfd = reg_lock_open(zfd);
    if (lfd < 0) { close(zfd); return false; }

    SessionMetaRec *all = NULL;
    size_t n = 0;
    if (!reg_read_locked_alloc(zfd, &all, &n, 0u)) {
        close(lfd);
        close(zfd);
        return false;
    }
    bool found = false;
    for (size_t i = 0; i < n; i++) {
        if (strcmp(all[i].id, id) == 0) {
            snprintf(all[i].title, sizeof(all[i].title), "%s", clean_t);
            all[i].updated_ts = now_unix_sec();
            found = true;
            break;
        }
    }
    bool ok = found && is_safe_utf8_field(clean_t, sizeof(clean_t)) && reg_write_locked(zfd, all, n);
    free(all);
    close(lfd);
    close(zfd);
    return ok;
}

bool session_reg_pin(const char *home_dir, const char *id, bool pinned) {
    if (!session_valid_id(id)) return false;
    int zfd = open_zaiq_home_dir(home_dir, false, NULL);
    if (zfd < 0) return false;
    int lfd = reg_lock_open(zfd);
    if (lfd < 0) { close(zfd); return false; }

    SessionMetaRec *all = NULL;
    size_t n = 0;
    if (!reg_read_locked_alloc(zfd, &all, &n, 0u)) {
        close(lfd);
        close(zfd);
        return false;
    }
    bool found = false;
    for (size_t i = 0; i < n; i++) {
        if (strcmp(all[i].id, id) == 0) {
            if (pinned) all[i].flags |= SESS_FLAG_PINNED;
            else all[i].flags &= ~SESS_FLAG_PINNED;
            found = true;
            break;
        }
    }
    bool ok = found && reg_write_locked(zfd, all, n);
    free(all);
    close(lfd);
    close(zfd);
    return ok;
}

bool session_reg_delete(const char *home_dir, const char *id, const char *store_dir_opt) {
    if (!session_valid_id(id)) return false;
    int zfd = open_zaiq_home_dir(home_dir, false, NULL);
    if (zfd < 0) return false;
    int lfd = reg_lock_open(zfd);
    if (lfd < 0) { close(zfd); return false; }

    SessionMetaRec *all = NULL;
    size_t n = 0;
    if (!reg_read_locked_alloc(zfd, &all, &n, 0u)) {
        close(lfd);
        close(zfd);
        return false;
    }

    char sdir[256] = {0}, scwd[384] = {0};
    bool found = false;
    size_t out_n = 0;
    for (size_t i = 0; i < n; i++) {
        if (strcmp(all[i].id, id) == 0) {
            found = true;
            if (all[i].store_dir[0]) snprintf(sdir, sizeof(sdir), "%s", all[i].store_dir);
            if (all[i].cwd[0]) snprintf(scwd, sizeof(scwd), "%s", all[i].cwd);
            continue;
        }
        all[out_n++] = all[i];
    }
    bool ok = found && reg_write_locked(zfd, all, out_n);
    free(all);
    if (ok) unlink_session_jsonl(id, store_dir_opt, sdir, scwd);
    close(lfd);
    close(zfd);
    return ok;
}

bool session_export_messages_json(const char *store_dir, const char *chat_id,
                                  size_t max_msgs, Buf *out) {
    if (!store_dir || !out) return false;
    if (max_msgs == 0 || max_msgs > 500u) max_msgs = 200u;
    bool is_legacy = (!chat_id || !chat_id[0] || strcmp(chat_id, "default") == 0);
    if (!is_legacy && !session_valid_id(chat_id)) return false;

    int dfd = open_leaf_dir_nofollow(store_dir, false, 0755);
    if (dfd < 0) { buf_append_str(out, "[]"); return true; }
    int fd = -1;
    if (is_legacy) {
        fd = openat(dfd, "session.jsonl", O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    } else {
        int sfd = openat(dfd, "sessions", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (sfd >= 0) {
            char fn[80];
            snprintf(fn, sizeof(fn), "%s.jsonl", chat_id);
            fd = openat(sfd, fn, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
            close(sfd);
        }
    }
    close(dfd);
    if (fd < 0) { buf_append_str(out, "[]"); return true; }

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) { close(fd); buf_append_str(out, "[]"); return true; }

    Session s;
    memset(&s, 0, sizeof(s));
    s.fd = fd;
    s.size = (uint64_t)st.st_size;

    TurnList tl;
    turns_init(&tl);
    (void)session_load(&s, &tl, NULL, 0, NULL, 0, NULL, NULL, NULL, NULL);
    close(fd);

    size_t start = tl.len > max_msgs ? (tl.len - max_msgs) : 0u;
    buf_append_ch(out, '[');
    size_t emitted = 0;
    for (size_t i = start; i < tl.len; i++) {
        const TurnMsg *m = &tl.items[i];
        const char *role = (m->role == TURN_ASSISTANT) ? "assistant"
                         : (m->role == TURN_TOOL ? "tool" : "user");
        const char *body = m->content ? m->content : "";
        const char *tn = m->tool_name ? m->tool_name : "";
        if (emitted > 0) buf_append_ch(out, ',');
        buf_append_f(out, "{\"id\":%u,\"role\":\"%s\",\"pinned\":%s,\"tool_name\":",
                     m->turn_id, role, m->pinned ? "true" : "false");
        buf_append_json_str(out, tn, strlen(tn));
        buf_append_str(out, ",\"content\":");
        size_t clen = strlen(body);
        if (clen > 16384u) {
            clen = 16384u;
            while (clen > 0 && (((unsigned char)body[clen] & 0xC0u) == 0x80u)) clen--;
        }
        buf_append_json_str(out, body, clen);
        buf_append_ch(out, '}');
        emitted++;
    }
    buf_append_ch(out, ']');
    turns_free(&tl);
    return true;
}
