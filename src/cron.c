#include "cron.h"
#include "json.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#ifdef __APPLE__
#include <mach-o/dyld.h>
#endif

extern char **environ;

static char **cron_build_envp(const char *home_kv) {
    size_t cnt = 0;
    if (environ) {
        while (environ[cnt]) cnt++;
    }
    char **envp = (char **)calloc(cnt + 2u, sizeof(char *));
    if (!envp) return NULL;
    size_t out = 0;
    bool replaced = false;
    for (size_t i = 0; i < cnt; i++) {
        if (home_kv && home_kv[0] && strncmp(environ[i], "ZAIQ_HOME=", 10u) == 0) {
            if (!replaced) { envp[out++] = (char *)home_kv; replaced = true; }
            continue;
        }
        envp[out++] = environ[i];
    }
    if (home_kv && home_kv[0] && !replaced) envp[out++] = (char *)home_kv;
    envp[out] = NULL;
    return envp;
}

#define CRON_MAX_REG_BYTES   (512u * 1024u)
#define CRON_MAX_LOG_CAP     (64u * 1024u)
#define CRON_LOG_CLIP_RAW    8192u         /* UTF-8 safe raw clip; JSON-escaped stays well under 64 KiB */
#define CRON_RETAIN_LOG_FILES 200u         /* Automatic bounded per-job log retention */
#define CRON_LOG_NAME_MAX    128u
#define CRON_MAX_SAFE_EPOCH  4102444800LL  /* 2100-01-01T00:00:00Z — prevents signed time_t overflow UB */

/* Compare two "<unix_ts>_<hex>.jsonl" filenames in descending recency order (< 0 means a is newer than b). */
static int cmp_cron_log_name_desc(const char *a, const char *b) {
    uint64_t ta = 0, tb = 0;
    const char *pa = a;
    while (*pa >= '0' && *pa <= '9') {
        uint64_t d = (uint64_t)(*pa - '0');
        ta = (ta > (UINT64_MAX - d) / 10ULL) ? UINT64_MAX : (ta * 10ULL + d);
        pa++;
    }
    const char *pb = b;
    while (*pb >= '0' && *pb <= '9') {
        uint64_t d = (uint64_t)(*pb - '0');
        tb = (tb > (UINT64_MAX - d) / 10ULL) ? UINT64_MAX : (tb * 10ULL + d);
        pb++;
    }
    if (ta != tb) return (ta > tb) ? -1 : 1;
    return strcmp(b, a);
}

/* Insert filename into a descending sorted top-K array of fixed CRON_LOG_NAME_MAX slots. */
static void topk_insert_log_name(char (*top)[CRON_LOG_NAME_MAX], size_t *len_io, size_t k, const char *name) {
    if (k == 0) return;
    size_t len = *len_io;
    if (len == k && cmp_cron_log_name_desc(name, top[len - 1u]) >= 0) return;
    size_t pos = len;
    if (pos == k) pos = k - 1u;
    while (pos > 0 && cmp_cron_log_name_desc(name, top[pos - 1u]) < 0) {
        memcpy(top[pos], top[pos - 1u], CRON_LOG_NAME_MAX);
        pos--;
    }
    snprintf(top[pos], CRON_LOG_NAME_MAX, "%s", name);
    if (len < k) *len_io = len + 1u;
}

/* O(keep) RAM two-pass retention pruner: keeps the `keep` newest regular .jsonl files and unlinks older regular files. */
static void prune_old_cron_logs(int jfd, size_t keep) {
    if (jfd < 0 || keep == 0) return;
    int dupfd = fcntl(jfd, F_DUPFD_CLOEXEC, 3);
    DIR *dp = (dupfd >= 0) ? fdopendir(dupfd) : NULL;
    if (!dp) { if (dupfd >= 0) close(dupfd); return; }

    char (*top)[CRON_LOG_NAME_MAX] = (char (*)[CRON_LOG_NAME_MAX])calloc(keep, CRON_LOG_NAME_MAX);
    if (!top) { closedir(dp); return; }

    size_t top_len = 0, total = 0;
    struct dirent *de;
    while ((de = readdir(dp)) != NULL) {
        if (de->d_name[0] == '.') continue;
        size_t nl = strlen(de->d_name);
        if (nl < 7u || nl >= CRON_LOG_NAME_MAX || strcmp(de->d_name + nl - 6u, ".jsonl") != 0) continue;
        struct stat st;
        if (fstatat(jfd, de->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0 || !S_ISREG(st.st_mode)) continue;
        total++;
        topk_insert_log_name(top, &top_len, keep, de->d_name);
    }

    if (total > keep && top_len == keep) {
        char cutoff[CRON_LOG_NAME_MAX];
        memcpy(cutoff, top[keep - 1u], sizeof(cutoff));
        rewinddir(dp);
        while ((de = readdir(dp)) != NULL) {
            if (de->d_name[0] == '.') continue;
            size_t nl = strlen(de->d_name);
            if (nl < 7u || nl >= CRON_LOG_NAME_MAX || strcmp(de->d_name + nl - 6u, ".jsonl") != 0) continue;
            if (cmp_cron_log_name_desc(de->d_name, cutoff) > 0) {
                struct stat st;
                if (fstatat(jfd, de->d_name, &st, AT_SYMLINK_NOFOLLOW) == 0 && S_ISREG(st.st_mode)) {
                    (void)unlinkat(jfd, de->d_name, 0);
                }
            }
        }
    }

    free(top);
    closedir(dp);
}

/* ---- Strict Validation Helpers ---- */

bool cron_valid_id(const char *id) {
    if (!id || !id[0]) return false;
    size_t len = strlen(id);
    if (len == 0 || len > 44u) return false;
    if (id[0] == '.' || id[0] == '-') return false;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)id[i];
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_')) {
            return false;
        }
    }
    return true;
}

static bool safe_cli_token(const char *s, size_t max_len) {
    if (!s || !s[0]) return true;
    size_t len = strlen(s);
    if (len > max_len || s[0] == '-') return false;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x21u || c == 0x7fu) return false;
    }
    return true;
}

/* S34-B4: Reject whitespace, control chars, shell metachars, systemd '%' specifiers, and crontab '#*?' globs! */
static bool safe_exe_path(const char *p) {
    if (!p || p[0] != '/') return false;
    size_t len = strlen(p);
    if (len < 2u || len >= 1024u) return false;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)p[i];
        if (c < 0x21u || c == 0x7fu || c == '\'' || c == '"' || c == '`' ||
            c == '$' || c == ';' || c == '&' || c == '|' || c == '\\' ||
            c == '<' || c == '>' || c == '(' || c == ')' ||
            c == '%' || c == '#' || c == '*' || c == '?' ||
            c == '[' || c == ']' || c == '~' || c == '{' || c == '}') {
            return false;
        }
    }
    return true;
}

static bool cron_canonical_home(const char *home_dir, char out[4096]) {
    const char *raw = (home_dir && home_dir[0]) ? home_dir : getenv("ZAIQ_HOME");
    if (!raw || !raw[0]) raw = getenv("HOME");
    if (!raw || !raw[0]) return false;
    char *rp = realpath(raw, NULL);
    if (rp) {
        size_t rl = strlen(rp);
        bool ok = (rl > 0 && rl < 4096u);
        if (ok) memcpy(out, rp, rl + 1u);
        free(rp);
        return ok;
    }
    size_t rl = strlen(raw);
    if (rl == 0 || rl >= 4096u) return false;
    memcpy(out, raw, rl + 1u);
    return true;
}

/* S34-B5: Returns fd >= 0 on success; on failure sets *err_out = errno so callers distinguish ENOENT vs ELOOP! */
static int open_zaiq_dir_nofollow(const char *home_dir, bool create, mode_t mode, int *err_out) {
    if (err_out) *err_out = 0;
    char hbuf[4096];
    if (!cron_canonical_home(home_dir, hbuf)) {
        if (err_out) *err_out = ENOENT;
        return -1;
    }
    int hfd = open(hbuf, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (hfd < 0) {
        if (err_out) *err_out = errno;
        return -1;
    }
    if (create) {
        if (mkdirat(hfd, ".zaiq", mode) != 0 && errno != EEXIST) {
            if (err_out) *err_out = errno;
            close(hfd);
            return -1;
        }
    }
    int zfd = openat(hfd, ".zaiq", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (zfd < 0 && err_out) *err_out = errno;
    close(hfd);
    return zfd;
}

static int open_subdir_nofollow(int parent_fd, const char *name, bool create, mode_t mode) {
    if (parent_fd < 0 || !name || !name[0] || strchr(name, '/') || strcmp(name, "..") == 0) return -1;
    bool created = false;
    if (create) {
        if (mkdirat(parent_fd, name, mode) == 0) created = true;
        else if (errno != EEXIST) return -1;
    }
    int fd = openat(parent_fd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    /* S34-R1: Only chmod newly created dirs or when tightening to private 0700 (never widen 0700 ~/.config or ~/Library to 0755!). */
    if (fd >= 0 && (created || (create && (mode & 0077u) == 0))) {
        (void)fchmod(fd, mode);
    }
    return fd;
}

/* S34-B4: Walk a chain of directory components from root_fd strictly via O_DIRECTORY | O_NOFOLLOW. */
static int open_rel_chain_nofollow(int root_fd, const char *const *comps, size_t n,
                                   bool create, mode_t mode) {
    if (root_fd < 0) return -1;
    int cur = fcntl(root_fd, F_DUPFD_CLOEXEC, 3);
    if (cur < 0) return -1;
    for (size_t i = 0; i < n; i++) {
        int next = open_subdir_nofollow(cur, comps[i], create, mode);
        close(cur);
        if (next < 0) return -1;
        cur = next;
    }
    return cur;
}

static bool write_fd_atomic_mode(int dirfd, const char *name, const char *data, size_t len, mode_t mode) {
    if (dirfd < 0 || !name || !name[0] || strchr(name, '/')) return false;
    struct stat st;
    if (fstatat(dirfd, name, &st, AT_SYMLINK_NOFOLLOW) == 0 && !S_ISREG(st.st_mode)) return false;
    char rnd[17];
    if (!random_hex_token(rnd, 6u)) snprintf(rnd, sizeof(rnd), "%lu", (unsigned long)getpid());
    char tmp[128];
    snprintf(tmp, sizeof(tmp), ".tmp_cron_%s", rnd);
    int fd = openat(dirfd, tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode);
    if (fd < 0) return false;
    (void)fchmod(fd, mode);
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, data + off, len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            close(fd);
            (void)unlinkat(dirfd, tmp, 0);
            return false;
        }
        off += (size_t)w;
    }
    bool ok = (fsync(fd) == 0);
    close(fd);
    if (!ok || renameat(dirfd, tmp, dirfd, name) != 0) {
        (void)unlinkat(dirfd, tmp, 0);
        return false;
    }
    return true;
}

static bool write_fd_atomic_0600(int dirfd, const char *name, const char *data, size_t len) {
    return write_fd_atomic_mode(dirfd, name, data, len, 0600);
}

static bool read_fd_reg_strict(int dirfd, const char *name, bool require_0600,
                               Buf *out, size_t max_bytes, bool *exists_err_out) {
    if (exists_err_out) *exists_err_out = false;
    buf_clear(out);
    int fd = openat(dirfd, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        if (errno != ENOENT && exists_err_out) *exists_err_out = true;
        return false;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        (require_0600 && (st.st_mode & 0077u) != 0) ||
        (uint64_t)st.st_size > max_bytes) {
        close(fd);
        if (exists_err_out) *exists_err_out = true;
        return false;
    }
    char tmp[8192];
    for (;;) {
        ssize_t r = read(fd, tmp, sizeof(tmp));
        if (r < 0) {
            if (errno == EINTR) continue;
            close(fd);
            if (exists_err_out) *exists_err_out = true;
            return false;
        }
        if (r == 0) break;
        if (out->len + (size_t)r > max_bytes) {
            close(fd);
            if (exists_err_out) *exists_err_out = true;
            return false;
        }
        if (!buf_append(out, tmp, (size_t)r)) {
            close(fd);
            if (exists_err_out) *exists_err_out = true;
            return false;
        }
    }
    close(fd);
    return true;
}

static bool cron_resolve_self_exe(char out[1024]) {
    out[0] = '\0';
#ifdef __APPLE__
    uint32_t sz = 1024u;
    char raw[1024];
    if (_NSGetExecutablePath(raw, &sz) == 0) {
        char *rp = realpath(raw, NULL);
        if (rp) {
            bool ok = strlen(rp) < 1024u && safe_exe_path(rp);
            if (ok) snprintf(out, 1024u, "%s", rp);
            free(rp);
            return ok;
        }
    }
#else
    char raw[1024];
    ssize_t n = readlink("/proc/self/exe", raw, sizeof(raw) - 1u);
    if (n > 0) {
        raw[n] = '\0';
        char *rp = realpath(raw, NULL);
        if (rp) {
            bool ok = strlen(rp) < 1024u && safe_exe_path(rp);
            if (ok) snprintf(out, 1024u, "%s", rp);
            free(rp);
            return ok;
        }
    }
#endif
    return false;
}

/* ---- Pure-C11 5-Field Cron Expression Parser ---- */

static bool parse_uint_range(const char *s, size_t len, int min_v, int max_v, int *out) {
    if (len == 0 || len > 3u) return false;
    int val = 0;
    for (size_t i = 0; i < len; i++) {
        if (!isdigit((unsigned char)s[i])) return false;
        val = val * 10 + (s[i] - '0');
    }
    if (val < min_v || val > max_v) return false;
    *out = val;
    return true;
}

static bool parse_cron_field(const char *tok, int min_v, int max_v, bool allow_dow7,
                             uint64_t *mask_out, bool *is_star_out) {
    *mask_out = 0;
    if (is_star_out) *is_star_out = false;
    if (!tok || !tok[0]) return false;
    if (strcmp(tok, "*") == 0) {
        if (is_star_out) *is_star_out = true;
        for (int v = min_v; v <= max_v; v++) *mask_out |= (1ULL << v);
        return true;
    }

    const char *p = tok;
    while (*p) {
        const char *comma = strchr(p, ',');
        size_t plen = comma ? (size_t)(comma - p) : strlen(p);
        if (plen == 0) return false;

        int step = 1;
        const char *slash = (const char *)memchr(p, '/', plen);
        size_t base_len = slash ? (size_t)(slash - p) : plen;
        if (slash) {
            size_t slen = plen - base_len - 1u;
            if (!parse_uint_range(slash + 1, slen, 1, max_v - min_v + 1, &step)) return false;
        }
        if (base_len == 0) return false;

        int lo = min_v, hi = max_v;
        int eff_max = allow_dow7 ? 7 : max_v;
        if (base_len == 1u && p[0] == '*') {
            lo = min_v;
            hi = max_v;
            if (!slash && is_star_out) *is_star_out = true;
        } else {
            const char *dash = (const char *)memchr(p, '-', base_len);
            if (dash) {
                size_t l1 = (size_t)(dash - p);
                size_t l2 = base_len - l1 - 1u;
                if (!parse_uint_range(p, l1, min_v, eff_max, &lo) ||
                    !parse_uint_range(dash + 1, l2, min_v, eff_max, &hi)) {
                    return false;
                }
                if (lo > hi) return false;
            } else {
                if (!parse_uint_range(p, base_len, min_v, eff_max, &lo)) return false;
                if (allow_dow7 && lo == 7) lo = 0;
                hi = slash ? max_v : lo;
            }
        }
        for (int v = lo; v <= hi; v += step) {
            int bit = (allow_dow7 && v == 7) ? 0 : v;
            if (bit < min_v || bit > max_v) return false;
            *mask_out |= (1ULL << bit);
        }
        if (!comma) break;
        p = comma + 1;
        if (!*p) return false;
    }
    return *mask_out != 0;
}

bool cron_parse_expr(const char *expr, CronExpr *out, char *err_out, size_t err_cap) {
    if (!expr || !out) return false;
    memset(out, 0, sizeof(*out));
    while (*expr == ' ' || *expr == '\t') expr++;
    size_t elen = strlen(expr);
    while (elen > 0 && (expr[elen - 1u] == ' ' || expr[elen - 1u] == '\t')) elen--;
    if (elen == 0 || elen >= 96u) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "empty or oversized cron expression");
        return false;
    }
    char trimmed[96];
    memcpy(trimmed, expr, elen);
    trimmed[elen] = '\0';

    const char *norm = trimmed;
    if (strcasecmp(trimmed, "@yearly") == 0 || strcasecmp(trimmed, "@annually") == 0) norm = "0 0 1 1 *";
    else if (strcasecmp(trimmed, "@monthly") == 0) norm = "0 0 1 * *";
    else if (strcasecmp(trimmed, "@weekly") == 0)  norm = "0 0 * * 0";
    else if (strcasecmp(trimmed, "@daily") == 0 || strcasecmp(trimmed, "@midnight") == 0) norm = "0 0 * * *";
    else if (strcasecmp(trimmed, "@hourly") == 0)  norm = "0 * * * *";

    char fields[5][64];
    int nf = 0;
    const char *p = norm;
    while (*p) {
        while (*p == ' ' || *p == '\t') p++;
        if (!*p) break;
        if (nf >= 5) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "cron expression must have exactly 5 fields");
            return false;
        }
        const char *s = p;
        while (*p && *p != ' ' && *p != '\t') p++;
        size_t fl = (size_t)(p - s);
        if (fl == 0 || fl >= sizeof(fields[0])) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "cron field too long");
            return false;
        }
        memcpy(fields[nf], s, fl);
        fields[nf][fl] = '\0';
        nf++;
    }
    if (nf != 5) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "cron expression must have 5 fields (min hour dom mon dow)");
        return false;
    }

    uint64_t m_min = 0, m_hr = 0, m_dom = 0, m_mon = 0, m_dow = 0;
    bool dom_star = false, dow_star = false;
    if (!parse_cron_field(fields[0], 0, 59, false, &m_min, NULL) ||
        !parse_cron_field(fields[1], 0, 23, false, &m_hr,  NULL) ||
        !parse_cron_field(fields[2], 1, 31, false, &m_dom, &dom_star) ||
        !parse_cron_field(fields[3], 1, 12, false, &m_mon, NULL) ||
        !parse_cron_field(fields[4], 0,  6, true,  &m_dow, &dow_star)) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "invalid cron expression '%s'", trimmed);
        return false;
    }

    out->min_mask  = m_min;
    out->hour_mask = (uint32_t)m_hr;
    out->dom_mask  = (uint32_t)m_dom;
    out->mon_mask  = (uint16_t)m_mon;
    out->dow_mask  = (uint8_t)m_dow;
    out->dom_star  = dom_star;
    out->dow_star  = dow_star;
    return true;
}

bool cron_matches_tm(const CronExpr *e, const struct tm *t) {
    if (!e || !t) return false;
    if (t->tm_min < 0 || t->tm_min > 59 || t->tm_hour < 0 || t->tm_hour > 23 ||
        t->tm_mday < 1 || t->tm_mday > 31 || t->tm_mon < 0 || t->tm_mon > 11 ||
        t->tm_wday < 0 || t->tm_wday > 6) {
        return false;
    }
    if (!((e->min_mask  >> t->tm_min)  & 1ULL)) return false;
    if (!((e->hour_mask >> t->tm_hour) & 1u))   return false;
    if (!((e->mon_mask  >> (t->tm_mon + 1)) & 1u)) return false;

    bool dom_ok = ((e->dom_mask >> t->tm_mday) & 1u) != 0;
    bool dow_ok = ((e->dow_mask >> t->tm_wday) & 1u) != 0;
    if (!e->dom_star && !e->dow_star) return dom_ok || dow_ok;
    return dom_ok && dow_ok;
}

/* S34-B5: Overflow-safe 8-year horizon search (handles 2096-02-29 -> 2104-02-29 and never overflows signed time_t!). */
time_t cron_next_fire(const CronExpr *e, time_t after_ts) {
    if (!e) return (time_t)-1;
    int64_t ts64 = (int64_t)after_ts;
    if (ts64 < 0 || ts64 > CRON_MAX_SAFE_EPOCH) return (time_t)-1;

    int64_t cur64 = ((ts64 / 60LL) + 1LL) * 60LL;
    int64_t lim64 = cur64 + (8LL * 366LL * 86400LL);
    while (cur64 <= lim64) {
        time_t cur = (time_t)cur64;
        struct tm t;
        if (!localtime_r(&cur, &t)) return (time_t)-1;
        if (!((e->mon_mask >> (t.tm_mon + 1)) & 1u)) {
            t.tm_mon++;
            t.tm_mday = 1;
            t.tm_hour = 0;
            t.tm_min = 0;
            t.tm_sec = 0;
            t.tm_isdst = -1;
            time_t nxt = mktime(&t);
            if (nxt == (time_t)-1 || (int64_t)nxt <= cur64) cur64 += 86400LL;
            else cur64 = (int64_t)nxt;
            continue;
        }
        bool dom_ok = ((e->dom_mask >> t.tm_mday) & 1u) != 0;
        bool dow_ok = ((e->dow_mask >> t.tm_wday) & 1u) != 0;
        bool day_ok = (!e->dom_star && !e->dow_star) ? (dom_ok || dow_ok) : (dom_ok && dow_ok);
        if (!day_ok) {
            t.tm_mday++;
            t.tm_hour = 0;
            t.tm_min = 0;
            t.tm_sec = 0;
            t.tm_isdst = -1;
            time_t nxt = mktime(&t);
            if (nxt == (time_t)-1 || (int64_t)nxt <= cur64) cur64 += 86400LL;
            else cur64 = (int64_t)nxt;
            continue;
        }
        if (!((e->hour_mask >> t.tm_hour) & 1u)) {
            t.tm_hour++;
            t.tm_min = 0;
            t.tm_sec = 0;
            t.tm_isdst = -1;
            time_t nxt = mktime(&t);
            if (nxt == (time_t)-1 || (int64_t)nxt <= cur64) cur64 += 3600LL;
            else cur64 = (int64_t)nxt;
            continue;
        }
        if (!((e->min_mask >> t.tm_min) & 1ULL)) {
            cur64 += 60LL;
            continue;
        }
        return cur;
    }
    return (time_t)-1;
}

/* ---- Registry Locking & Persistence (~/.zaiq/crons.json, 0600) ---- */

static int cron_lock_registry(int zfd, int lock_op, bool create) {
    int ldfd = open_subdir_nofollow(zfd, "cron_locks", create, 0700);
    if (ldfd < 0) return -1;
    int lfd = create
        ? openat(ldfd, ".registry.lock", O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600)
        : openat(ldfd, ".registry.lock", O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    close(ldfd);
    if (lfd < 0) return -1;
    if (create) (void)fchmod(lfd, 0600);
    while (flock(lfd, lock_op) != 0) {
        if (errno == EINTR) continue;
        close(lfd);
        return -1;
    }
    return lfd;
}

/* S34-B1 + S34-B5: Fail closed on 0-byte existing file, missing/non-array "jobs", and revalidate provider/model/cwd. */
static bool cron_parse_list_json(const char *data, size_t len, CronList *out) {
    memset(out, 0, sizeof(*out));
    if (!data || len == 0) return false;
    Arena a;
    arena_init(&a, 32768u);
    const JsonVal *root = json_parse(data, len, &a, NULL);
    if (!root || root->type != JSON_OBJ) {
        arena_free(&a);
        return false;
    }
    const JsonVal *arr = json_get(root, "jobs");
    if (!arr || arr->type != JSON_ARR) {
        arena_free(&a);
        return false;
    }
    for (size_t i = 0; i < arr->u.arr.len && out->len < CRON_MAX_JOBS; i++) {
        const JsonVal *jv = &arr->u.arr.items[i];
        if (!jv || jv->type != JSON_OBJ) continue;
        const char *id = json_get_str(jv, "id", "");
        if (!cron_valid_id(id)) continue;
        const char *prov = json_get_str(jv, "provider", "");
        const char *mod  = json_get_str(jv, "model", "");
        if (!safe_cli_token(prov, 31u) || !safe_cli_token(mod, 127u)) continue;

        CronJob *j = &out->items[out->len++];
        memset(j, 0, sizeof(*j));
        snprintf(j->id, sizeof(j->id), "%s", id);
        const char *s;
        s = json_get_str(jv, "name", id);
        copy_single_line_utf8(j->name, sizeof(j->name), s, strlen(s));
        s = json_get_str(jv, "expr", "");
        copy_single_line_utf8(j->expr, sizeof(j->expr), s, strlen(s));
        s = json_get_str(jv, "cwd", "");
        copy_single_line_utf8(j->cwd, sizeof(j->cwd), s, strlen(s));
        s = json_get_str(jv, "prompt", "");
        copy_single_line_utf8(j->prompt, sizeof(j->prompt), s, strlen(s));
        s = json_get_str(jv, "mode", "chat");
        snprintf(j->mode, sizeof(j->mode), "%s", (strcmp(s, "goal") == 0) ? "goal" : "chat");
        copy_single_line_utf8(j->provider, sizeof(j->provider), prov, strlen(prov));
        copy_single_line_utf8(j->model, sizeof(j->model), mod, strlen(mod));
        j->read_only = json_get_bool(jv, "read_only", true);
        j->enabled = json_get_bool(jv, "enabled", true);
        j->catch_up = json_get_bool(jv, "catch_up", false);
        int64_t mt = json_get_i64(jv, "max_tokens", CRON_DEFAULT_TOK);
        j->max_tokens = (mt >= 0) ? (uint64_t)mt : CRON_DEFAULT_TOK;
        int64_t to = json_get_i64(jv, "timeout_sec", CRON_DEFAULT_TO);
        if (to < CRON_MIN_TO) to = CRON_DEFAULT_TO;
        if (to > CRON_MAX_TO) to = CRON_MAX_TO;
        j->timeout_sec = (int)to;
        j->last_slot_min = json_get_i64(jv, "last_slot_min", 0);
        j->last_run_ts = (uint64_t)json_get_i64(jv, "last_run_ts", 0);
        j->last_duration_ms = (uint64_t)json_get_i64(jv, "last_duration_ms", 0);
        s = json_get_str(jv, "last_status", "never");
        copy_single_line_utf8(j->last_status, sizeof(j->last_status), s, strlen(s));
    }
    arena_free(&a);
    return true;
}

static bool cron_write_list_locked(int zfd, const CronList *list) {
    Buf j;
    buf_init(&j);
    buf_append_str(&j, "{\"version\":1,\"jobs\":[\n");
    for (size_t i = 0; i < list->len; i++) {
        const CronJob *c = &list->items[i];
        buf_append_str(&j, "  {\"id\":");
        buf_append_json_str(&j, c->id, strlen(c->id));
        buf_append_str(&j, ",\"name\":");
        buf_append_json_str(&j, c->name, strlen(c->name));
        buf_append_str(&j, ",\"expr\":");
        buf_append_json_str(&j, c->expr, strlen(c->expr));
        buf_append_str(&j, ",\"cwd\":");
        buf_append_json_str(&j, c->cwd, strlen(c->cwd));
        buf_append_str(&j, ",\"prompt\":");
        buf_append_json_str(&j, c->prompt, strlen(c->prompt));
        buf_append_str(&j, ",\"mode\":");
        buf_append_json_str(&j, c->mode, strlen(c->mode));
        buf_append_str(&j, ",\"provider\":");
        buf_append_json_str(&j, c->provider, strlen(c->provider));
        buf_append_str(&j, ",\"model\":");
        buf_append_json_str(&j, c->model, strlen(c->model));
        buf_append_f(&j, ",\"read_only\":%s,\"enabled\":%s,\"catch_up\":%s,\"max_tokens\":%llu,\"timeout_sec\":%d,"
                         "\"last_slot_min\":%lld,\"last_run_ts\":%llu,\"last_duration_ms\":%llu,\"last_status\":",
                     c->read_only ? "true" : "false",
                     c->enabled ? "true" : "false",
                     c->catch_up ? "true" : "false",
                     (unsigned long long)c->max_tokens,
                     c->timeout_sec,
                     (long long)c->last_slot_min,
                     (unsigned long long)c->last_run_ts,
                     (unsigned long long)c->last_duration_ms);
        buf_append_json_str(&j, c->last_status[0] ? c->last_status : "never",
                            strlen(c->last_status[0] ? c->last_status : "never"));
        buf_append_str(&j, (i + 1u < list->len) ? "},\n" : "}\n");
    }
    buf_append_str(&j, "]}\n");
    bool ok = write_fd_atomic_0600(zfd, "crons.json", j.data ? j.data : "{}", j.len);
    buf_free(&j);
    return ok;
}

static bool cron_load_locked(int zfd, CronList *out, char *err_out, size_t err_cap) {
    memset(out, 0, sizeof(*out));
    Buf raw;
    buf_init(&raw);
    bool exist_err = false;
    bool got = read_fd_reg_strict(zfd, "crons.json", true, &raw, CRON_MAX_REG_BYTES, &exist_err);
    if (!got) {
        buf_free(&raw);
        if (exist_err) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "crons.json is unreadable, symlinked, or insecure (requires 0600)");
            return false;
        }
        return true; /* ENOENT -> empty list */
    }
    bool ok = cron_parse_list_json(raw.data, raw.len, out);
    buf_free(&raw);
    if (!ok && err_out && err_cap) snprintf(err_out, err_cap, "corrupt crons.json (refusing overwrite)");
    return ok;
}

bool cron_load_all(const char *home_dir, CronList *out, char *err_out, size_t err_cap) {
    memset(out, 0, sizeof(*out));
    int zerr = 0;
    int zfd = open_zaiq_dir_nofollow(home_dir, false, 0700, &zerr);
    if (zfd < 0) {
        if (zerr == ENOENT) return true; /* ~/.zaiq not created yet */
        if (err_out && err_cap) snprintf(err_out, err_cap, "~/.zaiq is inaccessible or a symlink (errno=%d)", zerr);
        return false; /* S34-B5: fail closed on ELOOP/EACCES/ENOTDIR! */
    }
    int lfd = cron_lock_registry(zfd, LOCK_SH, false);
    if (lfd < 0) {
        bool ok = cron_load_locked(zfd, out, err_out, err_cap);
        close(zfd);
        return ok;
    }
    bool ok = cron_load_locked(zfd, out, err_out, err_cap);
    (void)flock(lfd, LOCK_UN);
    close(lfd);
    close(zfd);
    return ok;
}

bool cron_add(const char *home_dir, const CronJob *job, char *err_out, size_t err_cap) {
    if (!job || !cron_valid_id(job->id)) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "invalid job id (lowercase a-z0-9-_ only)");
        return false;
    }
    CronExpr ce;
    if (!cron_parse_expr(job->expr, &ce, err_out, err_cap)) return false;
    if (!job->prompt[0]) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "cron job prompt is required");
        return false;
    }
    if (!safe_cli_token(job->provider, 31u) || !safe_cli_token(job->model, 127u)) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "invalid provider/model value");
        return false;
    }

    char abs_cwd[sizeof(job->cwd)];
    const char *raw_cwd = job->cwd[0] ? job->cwd : ".";
    char *rp = realpath(raw_cwd, NULL);
    if (!rp || strlen(rp) >= sizeof(abs_cwd)) {
        free(rp);
        if (err_out && err_cap) snprintf(err_out, err_cap, "invalid or non-existent cwd '%s'", raw_cwd);
        return false;
    }
    struct stat cst;
    if (stat(rp, &cst) != 0 || !S_ISDIR(cst.st_mode)) {
        free(rp);
        if (err_out && err_cap) snprintf(err_out, err_cap, "cwd '%s' is not a directory", raw_cwd);
        return false;
    }
    memcpy(abs_cwd, rp, strlen(rp) + 1u);
    free(rp);

    int zerr = 0;
    int zfd = open_zaiq_dir_nofollow(home_dir, true, 0700, &zerr);
    if (zfd < 0) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "cannot open ~/.zaiq safely (errno=%d)", zerr);
        return false;
    }
    int lfd = cron_lock_registry(zfd, LOCK_EX, true);
    if (lfd < 0) {
        close(zfd);
        if (err_out && err_cap) snprintf(err_out, err_cap, "cannot lock cron registry");
        return false;
    }
    CronList list;
    if (!cron_load_locked(zfd, &list, err_out, err_cap)) {
        (void)flock(lfd, LOCK_UN); close(lfd); close(zfd);
        return false;
    }

    CronJob clean = *job;
    snprintf(clean.cwd, sizeof(clean.cwd), "%s", abs_cwd);
    if (!clean.name[0]) snprintf(clean.name, sizeof(clean.name), "%s", clean.id);
    if (strcmp(clean.mode, "goal") != 0) snprintf(clean.mode, sizeof(clean.mode), "chat");
    if (clean.timeout_sec < CRON_MIN_TO) clean.timeout_sec = CRON_DEFAULT_TO;
    if (clean.timeout_sec > CRON_MAX_TO) clean.timeout_sec = CRON_MAX_TO;
    if (!clean.last_status[0]) snprintf(clean.last_status, sizeof(clean.last_status), "never");

    size_t idx = list.len;
    for (size_t i = 0; i < list.len; i++) {
        if (strcmp(list.items[i].id, clean.id) == 0) { idx = i; break; }
    }
    if (idx == list.len) {
        if (list.len >= CRON_MAX_JOBS) {
            (void)flock(lfd, LOCK_UN); close(lfd); close(zfd);
            if (err_out && err_cap) snprintf(err_out, err_cap, "max %u cron jobs reached", CRON_MAX_JOBS);
            return false;
        }
        list.len++;
    }
    list.items[idx] = clean;

    bool ok = cron_write_list_locked(zfd, &list);
    if (!ok && err_out && err_cap) snprintf(err_out, err_cap, "failed writing crons.json");
    (void)flock(lfd, LOCK_UN);
    close(lfd);
    close(zfd);
    return ok;
}

bool cron_remove(const char *home_dir, const char *id, char *err_out, size_t err_cap) {
    if (!cron_valid_id(id)) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "invalid cron job id");
        return false;
    }
    int zerr = 0;
    int zfd = open_zaiq_dir_nofollow(home_dir, false, 0700, &zerr);
    if (zfd < 0) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "cron job '%s' not found", id);
        return false;
    }
    int lfd = cron_lock_registry(zfd, LOCK_EX, true);
    if (lfd < 0) { close(zfd); return false; }
    CronList list;
    if (!cron_load_locked(zfd, &list, err_out, err_cap)) {
        (void)flock(lfd, LOCK_UN); close(lfd); close(zfd);
        return false;
    }
    bool found = false;
    for (size_t i = 0; i < list.len; i++) {
        if (strcmp(list.items[i].id, id) == 0) {
            memmove(&list.items[i], &list.items[i + 1u], (list.len - i - 1u) * sizeof(CronJob));
            list.len--;
            found = true;
            break;
        }
    }
    bool ok = found && cron_write_list_locked(zfd, &list);
    if (!found && err_out && err_cap) snprintf(err_out, err_cap, "cron job '%s' not found", id);
    (void)flock(lfd, LOCK_UN);
    close(lfd);
    close(zfd);
    return ok;
}

bool cron_set_enabled(const char *home_dir, const char *id, bool enabled,
                      char *err_out, size_t err_cap) {
    if (!cron_valid_id(id)) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "invalid cron job id");
        return false;
    }
    int zerr = 0;
    int zfd = open_zaiq_dir_nofollow(home_dir, false, 0700, &zerr);
    if (zfd < 0) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "cron job '%s' not found", id);
        return false;
    }
    int lfd = cron_lock_registry(zfd, LOCK_EX, true);
    if (lfd < 0) { close(zfd); return false; }
    CronList list;
    if (!cron_load_locked(zfd, &list, err_out, err_cap)) {
        (void)flock(lfd, LOCK_UN); close(lfd); close(zfd);
        return false;
    }
    bool found = false;
    for (size_t i = 0; i < list.len; i++) {
        if (strcmp(list.items[i].id, id) == 0) {
            list.items[i].enabled = enabled;
            found = true;
            break;
        }
    }
    bool ok = found && cron_write_list_locked(zfd, &list);
    if (!found && err_out && err_cap) snprintf(err_out, err_cap, "cron job '%s' not found", id);
    (void)flock(lfd, LOCK_UN);
    close(lfd);
    close(zfd);
    return ok;
}

static void cron_update_job_status(const char *home_dir, const char *id, int64_t slot_min,
                                   uint64_t run_ts, uint64_t dur_ms, const char *status) {
    int zfd = open_zaiq_dir_nofollow(home_dir, true, 0700, NULL);
    if (zfd < 0) return;
    int lfd = cron_lock_registry(zfd, LOCK_EX, true);
    if (lfd < 0) { close(zfd); return; }
    CronList list;
    if (cron_load_locked(zfd, &list, NULL, 0)) {
        for (size_t i = 0; i < list.len; i++) {
            if (strcmp(list.items[i].id, id) == 0) {
                if (slot_min > 0) list.items[i].last_slot_min = slot_min;
                if (run_ts > 0) list.items[i].last_run_ts = run_ts;
                list.items[i].last_duration_ms = dur_ms;
                if (status) copy_single_line_utf8(list.items[i].last_status,
                                                  sizeof(list.items[i].last_status), status, strlen(status));
                (void)cron_write_list_locked(zfd, &list);
                break;
            }
        }
    }
    (void)flock(lfd, LOCK_UN);
    close(lfd);
    close(zfd);
}

/* ---- Execution Engine with Per-Job flock() + Hard Timeout + Structured JSONL Logs ---- */

static int try_lock_job(int zfd, const char *id) {
    int ldfd = open_subdir_nofollow(zfd, "cron_locks", true, 0700);
    if (ldfd < 0) return -1;
    char lfn[64];
    snprintf(lfn, sizeof(lfn), "%s.lock", id);
    int fd = openat(ldfd, lfn, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
    close(ldfd);
    if (fd < 0) return -1;
    (void)fchmod(fd, 0600);
    if (flock(fd, LOCK_EX | LOCK_NB) != 0) {
        close(fd);
        return -2;
    }
    return fd;
}

static void write_cron_run_log(const char *home_dir, const CronJob *job,
                               uint64_t ts, uint64_t dur_ms, int exit_code,
                               const char *status, const char *output, size_t output_len) {
    int zfd = open_zaiq_dir_nofollow(home_dir, true, 0700, NULL);
    if (zfd < 0) return;
    int rfd = open_subdir_nofollow(zfd, "cron_runs", true, 0700);
    if (rfd < 0) { close(zfd); return; }
    int jfd = open_subdir_nofollow(rfd, job->id, true, 0700);
    close(rfd);
    close(zfd);
    if (jfd < 0) return;

    char rnd[9];
    if (!random_hex_token(rnd, 3u)) strcpy(rnd, "000000");
    char fn[64];
    snprintf(fn, sizeof(fn), "%llu_%s.jsonl", (unsigned long long)ts, rnd);

    /* UTF-8 safe raw clip <= 8192 B so JSON-escaped output ALWAYS stays well below 64 KiB read cap! */
    size_t clip = output_len > CRON_LOG_CLIP_RAW ? CRON_LOG_CLIP_RAW : output_len;
    if (output && clip < output_len) {
        while (clip > 0 && (((unsigned char)output[clip] & 0xC0u) == 0x80u)) clip--;
    }

    Buf log;
    buf_init(&log);
    buf_append_str(&log, "{\"id\":");
    buf_append_json_str(&log, job->id, strlen(job->id));
    buf_append_f(&log, ",\"ts\":%llu,\"duration_ms\":%llu,\"exit_code\":%d,\"status\":",
                 (unsigned long long)ts, (unsigned long long)dur_ms, exit_code);
    buf_append_json_str(&log, status, strlen(status));
    buf_append_str(&log, ",\"output\":");
    buf_append_json_str(&log, output ? output : "", clip);
    buf_append_str(&log, "}\n");
    (void)write_fd_atomic_0600(jfd, fn, log.data ? log.data : "", log.len);
    buf_free(&log);
    prune_old_cron_logs(jfd, CRON_RETAIN_LOG_FILES);
    close(jfd);
}

/* S34-B1 + S34-B2: Safe argv ordering (flags BEFORE '--' + prompt), revalidated fields,
   unconditional kill(-pid, SIGKILL) reaping any grandchild holding stdout/stderr open! */
static bool exec_locked_job(const char *home_dir, const CronJob *job, const char *exe_path,
                            int64_t slot_min, volatile sig_atomic_t *cancel_flag,
                            Buf *out_opt) {
    uint64_t ts = now_unix_sec();
    uint64_t t0 = now_mono_ns();
    if (!safe_cli_token(job->provider, 31u) || !safe_cli_token(job->model, 127u) ||
        (job->cwd[0] && job->cwd[0] != '/')) {
        cron_update_job_status(home_dir, job->id, slot_min, ts, 0, "error");
        return false;
    }
    cron_update_job_status(home_dir, job->id, slot_min, ts, 0, "running");

    int pfd[2];
    if (!pipe_cloexec(pfd, true)) {
        cron_update_job_status(home_dir, job->id, slot_min, ts, 0, "error");
        return false;
    }

    char to_str[32], tok_str[32];
    snprintf(to_str, sizeof(to_str), "%d", job->timeout_sec);
    snprintf(tok_str, sizeof(tok_str), "%llu", (unsigned long long)job->max_tokens);

    const char *argv[28];
    size_t ai = 0;
    bool is_goal = (strcmp(job->mode, "goal") == 0);
    argv[ai++] = exe_path;
    argv[ai++] = is_goal ? "goal" : "chat";
    argv[ai++] = "--timeout";
    argv[ai++] = to_str;
    if (job->max_tokens > 0) {
        argv[ai++] = "--max-tokens";
        argv[ai++] = tok_str;
    }
    if (job->read_only) argv[ai++] = "--ro";
    if (job->provider[0]) { argv[ai++] = "--provider"; argv[ai++] = job->provider; }
    if (job->model[0])    { argv[ai++] = "--model";    argv[ai++] = job->model; }
    if (is_goal) {
        /* S34-B1: Explicit '--' end-of-options delimiter prevents prompt starting with '-' from injecting flags! */
        argv[ai++] = "--";
        argv[ai++] = job->prompt;
    } else {
        argv[ai++] = "-p";
        argv[ai++] = job->prompt;
    }
    argv[ai] = NULL;

    char home_kv[4120] = {0};
    if (home_dir && home_dir[0]) snprintf(home_kv, sizeof(home_kv), "ZAIQ_HOME=%s", home_dir);
    char **child_envp = cron_build_envp(home_kv[0] ? home_kv : NULL);
    if (!child_envp) {
        close(pfd[0]); close(pfd[1]);
        cron_update_job_status(home_dir, job->id, slot_min, ts, 0, "error");
        return false;
    }

    pid_t pid = fork();
    if (pid < 0) {
        free(child_envp);
        close(pfd[0]); close(pfd[1]);
        cron_update_job_status(home_dir, job->id, slot_min, ts, 0, "error");
        return false;
    }
    if (pid == 0) {
        (void)setpgid(0, 0);
        if (job->cwd[0] && chdir(job->cwd) != 0) _exit(125);
        int dn = open("/dev/null", O_RDONLY);
        if (dn >= 0) {
            if (dn != STDIN_FILENO) (void)dup2(dn, STDIN_FILENO);
            if (dn > 2) close(dn);
        }
        (void)dup2(pfd[1], STDOUT_FILENO);
        (void)dup2(pfd[1], STDERR_FILENO);
        int sfl = fcntl(STDOUT_FILENO, F_GETFL, 0);
        if (sfl >= 0) (void)fcntl(STDOUT_FILENO, F_SETFL, sfl & ~O_NONBLOCK);
        close(pfd[0]); close(pfd[1]);
        long mfd = sysconf(_SC_OPEN_MAX);
        if (mfd < 0 || mfd > 4096) mfd = 4096;
        for (int fd = 3; fd < (int)mfd; fd++) close(fd);
        execve(exe_path, (char *const *)argv, child_envp);
        _exit(127);
    }
    free(child_envp);
    (void)setpgid(pid, pid);
    close(pfd[1]);

    Buf cap;
    buf_init(&cap);
    uint64_t dl = now_mono_ns() + (uint64_t)job->timeout_sec * 1000000000ULL;
    bool timed_out = false, cancelled = false, eof = false, cap_full = false;
    char tmp[4096];
    int status = 0;
    bool reaped = false;

    while (!eof || !reaped) {
        if (cancel_flag_is_set(cancel_flag)) { cancelled = true; break; }
        if (now_mono_ns() >= dl) { timed_out = true; break; }
        if (!eof) {
            struct pollfd fds = { .fd = pfd[0], .events = POLLIN, .revents = 0 };
            int pr = poll(&fds, 1, 100);
            if (pr > 0) {
                ssize_t r = read(pfd[0], tmp, sizeof(tmp));
                if (r > 0) {
                    if (!cap_full) {
                        size_t rem = CRON_MAX_LOG_CAP - cap.len;
                        size_t take = (size_t)r > rem ? rem : (size_t)r;
                        if (take > 0) buf_append(&cap, tmp, take);
                        if ((size_t)r > rem) cap_full = true;
                    }
                } else if (r == 0 || (errno != EINTR && errno != EAGAIN)) {
                    eof = true;
                }
            }
        } else {
            struct timespec ts_sl = { 0, 50000000L };
            nanosleep(&ts_sl, NULL);
        }
        if (!reaped) {
            pid_t wr = waitpid(pid, &status, WNOHANG);
            if (wr == pid) reaped = true;
            else if (wr < 0 && errno != EINTR) reaped = true;
        }
    }
    close(pfd[0]);
    /* S34-B2: Always kill the worker's entire process group (-pid) to reap lingering grandchildren! */
    (void)kill(-pid, SIGKILL);
    if (!reaped) {
        (void)kill(pid, SIGKILL);
        while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    }

    uint64_t dur_ms = (now_mono_ns() - t0) / 1000000ULL;
    int exit_code = timed_out ? 124 : (cancelled ? 130 : (WIFEXITED(status) ? WEXITSTATUS(status) : 1));
    const char *st_str = timed_out ? "timeout" : (cancelled ? "cancelled" : (exit_code == 0 ? "ok" : "error"));
    write_cron_run_log(home_dir, job, ts, dur_ms, exit_code, st_str, cap.data ? cap.data : "", cap.len);
    cron_update_job_status(home_dir, job->id, slot_min, ts, dur_ms, st_str);
    if (out_opt && cap.len > 0) buf_append(out_opt, cap.data, cap.len);
    buf_free(&cap);
    return exit_code == 0;
}

bool cron_run_job(const char *home_dir, const char *id, const char *zaiq_bin_override,
                  volatile sig_atomic_t *cancel_flag, Buf *out, char *err_out, size_t err_cap) {
    if (!cron_valid_id(id)) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "invalid cron job id");
        return false;
    }
    char exe[1024];
    if (zaiq_bin_override && zaiq_bin_override[0]) {
        if (!safe_exe_path(zaiq_bin_override)) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "invalid zaiq executable path");
            return false;
        }
        snprintf(exe, sizeof(exe), "%s", zaiq_bin_override);
    } else if (!cron_resolve_self_exe(exe)) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "cannot resolve zaiq executable path");
        return false;
    }

    CronList list;
    if (!cron_load_all(home_dir, &list, err_out, err_cap)) return false;
    const CronJob *target = NULL;
    for (size_t i = 0; i < list.len; i++) {
        if (strcmp(list.items[i].id, id) == 0) { target = &list.items[i]; break; }
    }
    if (!target) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "cron job '%s' not found", id);
        return false;
    }

    int zerr = 0;
    int zfd = open_zaiq_dir_nofollow(home_dir, true, 0700, &zerr);
    if (zfd < 0) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "cannot open ~/.zaiq safely (errno=%d)", zerr);
        return false;
    }
    int jlock = try_lock_job(zfd, target->id);
    close(zfd);
    if (jlock == -2) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "cron job '%s' is already running (flock held)", id);
        return false;
    }
    if (jlock < 0) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "failed acquiring job lock for '%s'", id);
        return false;
    }

    CronJob copy = *target;
    bool ok = exec_locked_job(home_dir, &copy, exe, 0, cancel_flag, out);
    (void)flock(jlock, LOCK_UN);
    close(jlock);
    if (!ok && err_out && err_cap) snprintf(err_out, err_cap, "cron job '%s' finished with non-zero status", id);
    return ok;
}

bool cron_tick(const char *home_dir, time_t now_ts, bool sync_wait,
               const char *zaiq_bin_override, volatile sig_atomic_t *cancel_flag,
               size_t *started_out, size_t *skipped_busy_out,
               char *err_out, size_t err_cap) {
    if (started_out) *started_out = 0;
    if (skipped_busy_out) *skipped_busy_out = 0;

    char exe[1024];
    if (zaiq_bin_override && zaiq_bin_override[0]) {
        if (!safe_exe_path(zaiq_bin_override)) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "invalid zaiq executable path");
            return false;
        }
        snprintf(exe, sizeof(exe), "%s", zaiq_bin_override);
    } else if (!cron_resolve_self_exe(exe)) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "cannot resolve zaiq executable path");
        return false;
    }

    if (now_ts <= 0) now_ts = time(NULL);
    struct tm tnow;
    if (!localtime_r(&now_ts, &tnow)) return false;
    int64_t slot_min = (int64_t)(now_ts / 60);

    int zerr = 0;
    int zfd = open_zaiq_dir_nofollow(home_dir, false, 0700, &zerr);
    if (zfd < 0) {
        if (zerr == ENOENT) return true; /* No ~/.zaiq yet */
        if (err_out && err_cap) snprintf(err_out, err_cap, "~/.zaiq is inaccessible or a symlink (errno=%d)", zerr);
        return false; /* S34-B5: fail closed on ELOOP! */
    }
    int rlock = cron_lock_registry(zfd, LOCK_EX, true);
    if (rlock < 0) { close(zfd); return false; }

    CronList list;
    if (!cron_load_locked(zfd, &list, err_out, err_cap)) {
        (void)flock(rlock, LOCK_UN); close(rlock); close(zfd);
        return false;
    }

    CronJob due[CRON_MAX_JOBS];
    int     due_locks[CRON_MAX_JOBS];
    size_t  ndue = 0;
    bool    dirty = false;

    for (size_t i = 0; i < list.len; i++) {
        CronJob *j = &list.items[i];
        if (!j->enabled) continue;
        if (j->last_slot_min >= slot_min) continue;
        CronExpr ce;
        if (!cron_parse_expr(j->expr, &ce, NULL, 0)) continue;
        if (!cron_matches_tm(&ce, &tnow)) continue;

        int jl = try_lock_job(zfd, j->id);
        if (jl == -2) {
            if (skipped_busy_out) (*skipped_busy_out)++;
            continue;
        }
        if (jl < 0) continue;

        j->last_slot_min = slot_min;
        snprintf(j->last_status, sizeof(j->last_status), "running");
        dirty = true;
        due[ndue] = *j;
        due_locks[ndue] = jl;
        ndue++;
    }
    if (dirty) (void)cron_write_list_locked(zfd, &list);
    (void)flock(rlock, LOCK_UN);
    close(rlock);
    close(zfd);

    char hbuf[4096];
    if (!cron_canonical_home(home_dir, hbuf)) {
        for (size_t i = 0; i < ndue; i++) { (void)flock(due_locks[i], LOCK_UN); close(due_locks[i]); }
        return false;
    }

    for (size_t i = 0; i < ndue; i++) {
        if (sync_wait) {
            if (started_out) (*started_out)++;
            (void)exec_locked_job(hbuf, &due[i], exe, slot_min, cancel_flag, NULL);
            (void)flock(due_locks[i], LOCK_UN);
            close(due_locks[i]);
            due_locks[i] = -1;
        } else {
            /* S34-B3: Double-fork detached runner closing ALL inherited FDs >= 3 except its own due_locks[i]! */
            int keep_fd = due_locks[i];
            pid_t p1 = fork();
            if (p1 < 0) {
                (void)flock(keep_fd, LOCK_UN);
                close(keep_fd);
                due_locks[i] = -1;
                cron_update_job_status(hbuf, due[i].id, slot_min, now_unix_sec(), 0, "error");
                continue;
            }
            if (p1 == 0) {
                (void)setsid();
                pid_t p2 = fork();
                if (p2 == 0) {
                    int dn = open("/dev/null", O_RDWR);
                    if (dn >= 0) {
                        (void)dup2(dn, STDIN_FILENO);
                        (void)dup2(dn, STDOUT_FILENO);
                        (void)dup2(dn, STDERR_FILENO);
                        if (dn > 2 && dn != keep_fd) close(dn);
                    }
                    long mfd = sysconf(_SC_OPEN_MAX);
                    if (mfd < 0 || mfd > 4096) mfd = 4096;
                    for (int fd = 3; fd < (int)mfd; fd++) {
                        if (fd != keep_fd) close(fd);
                    }
                    (void)exec_locked_job(hbuf, &due[i], exe, slot_min, NULL, NULL);
                    (void)flock(keep_fd, LOCK_UN);
                    close(keep_fd);
                    _exit(0);
                }
                _exit(0);
            }
            if (started_out) (*started_out)++;
            int st = 0;
            while (waitpid(p1, &st, 0) < 0 && errno == EINTR) {}
            close(keep_fd);
            due_locks[i] = -1;
        }
    }
    return true;
}

/* ---- Logs Reader & Formatters ---- */

bool cron_read_logs(const char *home_dir, const char *id, size_t limit, bool as_json,
                    Buf *out, char *err_out, size_t err_cap) {
    if (!cron_valid_id(id) || !out) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "invalid cron job id");
        return false;
    }
    if (limit == 0) limit = 10u;
    if (limit > 50u) limit = 50u;

    int zerr = 0;
    int zfd = open_zaiq_dir_nofollow(home_dir, false, 0700, &zerr);
    if (zfd < 0) {
        if (zerr == ENOENT) {
            buf_append_str(out, as_json ? "[]" : "(no run logs yet)\n");
            return true;
        }
        if (err_out && err_cap) snprintf(err_out, err_cap, "~/.zaiq is inaccessible or a symlink");
        return false;
    }
    int rfd = open_subdir_nofollow(zfd, "cron_runs", false, 0);
    int jfd = (rfd >= 0) ? open_subdir_nofollow(rfd, id, false, 0) : -1;
    if (rfd >= 0) close(rfd);
    close(zfd);

    if (jfd < 0) {
        buf_append_str(out, as_json ? "[]" : "(no run logs yet)\n");
        return true;
    }
    int dupfd = fcntl(jfd, F_DUPFD_CLOEXEC, 3);
    DIR *dp = (dupfd >= 0) ? fdopendir(dupfd) : NULL;
    if (!dp) {
        if (dupfd >= 0) close(dupfd);
        close(jfd);
        return false;
    }
    /* Stream ALL directory entries maintaining O(limit) top-K newest filenames (no 256-file early cutoff!). */
    const size_t kcap = limit + 16u;
    char (*top)[CRON_LOG_NAME_MAX] = (char (*)[CRON_LOG_NAME_MAX])calloc(kcap, CRON_LOG_NAME_MAX);
    if (!top) { closedir(dp); close(jfd); return false; }

    size_t len = 0;
    struct dirent *de;
    while ((de = readdir(dp)) != NULL) {
        if (de->d_name[0] == '.') continue;
        size_t nl = strlen(de->d_name);
        if (nl < 7u || nl >= CRON_LOG_NAME_MAX || strcmp(de->d_name + nl - 6u, ".jsonl") != 0) continue;
        topk_insert_log_name(top, &len, kcap, de->d_name);
    }
    closedir(dp);

    if (as_json) buf_append_ch(out, '[');
    size_t shown = 0;
    Buf raw;
    buf_init(&raw);
    for (size_t i = 0; i < len && shown < limit; i++) {
        if (!read_fd_reg_strict(jfd, top[i], false, &raw, 64u * 1024u, NULL)) continue;
        while (raw.len > 0 && (raw.data[raw.len - 1u] == '\n' || raw.data[raw.len - 1u] == '\r')) {
            raw.data[--raw.len] = '\0';
        }
        if (raw.len == 0) continue;
        Arena a;
        arena_init(&a, 16384u);
        const JsonVal *jv = json_parse(raw.data, raw.len, &a, NULL);
        if (jv && jv->type == JSON_OBJ) {
            if (as_json) {
                if (shown > 0) buf_append_ch(out, ',');
                buf_append(out, raw.data, raw.len);
            } else {
                time_t ts = (time_t)json_get_i64(jv, "ts", 0);
                struct tm g;
                char tbuf[32];
                if (!gmtime_r(&ts, &g) || strftime(tbuf, sizeof(tbuf), "%Y-%m-%d %H:%M:%SZ", &g) == 0) {
                    snprintf(tbuf, sizeof(tbuf), "1970-01-01 00:00:00Z");
                }
                const char *st = json_get_str(jv, "status", "?");
                int64_t dur = json_get_i64(jv, "duration_ms", 0);
                const char *txt = json_get_str(jv, "output", "");
                char prev[160];
                copy_single_line_utf8(prev, sizeof(prev), txt, strlen(txt));
                buf_append_f(out, "  %s  %-7s  %lldms  %s\n", tbuf, st, (long long)dur, prev);
            }
            shown++;
        }
        arena_free(&a);
    }
    if (as_json) buf_append_ch(out, ']');
    else if (shown == 0) buf_append_str(out, "(no run logs yet)\n");

    buf_free(&raw);
    free(top);
    close(jfd);
    return true;
}

void cron_format_list(const CronList *list, bool as_json, Buf *out) {
    if (!list || !out) return;
    time_t now = time(NULL);
    if (as_json) {
        buf_append_ch(out, '[');
        for (size_t i = 0; i < list->len; i++) {
            const CronJob *c = &list->items[i];
            CronExpr ce;
            time_t nf = cron_parse_expr(c->expr, &ce, NULL, 0) ? cron_next_fire(&ce, now) : (time_t)-1;
            if (i > 0) buf_append_ch(out, ',');
            buf_append_str(out, "{\"id\":");
            buf_append_json_str(out, c->id, strlen(c->id));
            buf_append_str(out, ",\"name\":");
            buf_append_json_str(out, c->name, strlen(c->name));
            buf_append_str(out, ",\"expr\":");
            buf_append_json_str(out, c->expr, strlen(c->expr));
            buf_append_str(out, ",\"cwd\":");
            buf_append_json_str(out, c->cwd, strlen(c->cwd));
            buf_append_str(out, ",\"prompt\":");
            buf_append_json_str(out, c->prompt, strlen(c->prompt));
            buf_append_str(out, ",\"mode\":");
            buf_append_json_str(out, c->mode, strlen(c->mode));
            buf_append_f(out, ",\"read_only\":%s,\"enabled\":%s,\"timeout_sec\":%d,\"max_tokens\":%llu,"
                              "\"last_run_ts\":%llu,\"last_duration_ms\":%llu,\"next_fire_ts\":%lld,\"last_status\":",
                         c->read_only ? "true" : "false", c->enabled ? "true" : "false",
                         c->timeout_sec, (unsigned long long)c->max_tokens,
                         (unsigned long long)c->last_run_ts, (unsigned long long)c->last_duration_ms,
                         (long long)nf);
            buf_append_json_str(out, c->last_status, strlen(c->last_status));
            buf_append_ch(out, '}');
        }
        buf_append_ch(out, ']');
        return;
    }
    if (list->len == 0) {
        buf_append_str(out, "(no cron jobs configured — use 'zaiq cron add <id> <expr> <prompt>')\n");
        return;
    }
    for (size_t i = 0; i < list->len; i++) {
        const CronJob *c = &list->items[i];
        CronExpr ce;
        char nbuf[32] = "-";
        if (c->enabled && cron_parse_expr(c->expr, &ce, NULL, 0)) {
            time_t nf = cron_next_fire(&ce, now);
            if (nf > 0) {
                struct tm lt;
                if (localtime_r(&nf, &lt)) {
                    snprintf(nbuf, sizeof(nbuf), "%02d-%02d %02d:%02d",
                             lt.tm_mon + 1, lt.tm_mday, lt.tm_hour, lt.tm_min);
                }
            }
        }
        buf_append_f(out, "  %-16s %-15s %-7s %-4s %-7s next=%-11s %s\n",
                     c->id, c->expr, c->enabled ? "active" : "paused",
                     c->read_only ? "[ro]" : "[rw]",
                     c->last_status[0] ? c->last_status : "never",
                     nbuf, c->name);
    }
}

/* ---- OS-Native 1-Minute Zero-Idle Timer Sync (systemd --user / launchd) ---- */

static bool run_cmd_quiet_timeout(char *const argv[], int timeout_sec) {
    pid_t pid = fork();
    if (pid < 0) return false;
    if (pid == 0) {
        (void)setpgid(0, 0);
        int dn = open("/dev/null", O_RDWR);
        if (dn >= 0) {
            (void)dup2(dn, STDIN_FILENO);
            (void)dup2(dn, STDOUT_FILENO);
            (void)dup2(dn, STDERR_FILENO);
            if (dn > 2) close(dn);
        }
        long mfd = sysconf(_SC_OPEN_MAX);
        if (mfd < 0 || mfd > 4096) mfd = 4096;
        for (int fd = 3; fd < (int)mfd; fd++) close(fd);
        execvp(argv[0], argv);
        _exit(127);
    }
    (void)setpgid(pid, pid);
    uint64_t dl = now_mono_ns() + (uint64_t)(timeout_sec > 0 ? timeout_sec : 5) * 1000000000ULL;
    int st = 0;
    while (now_mono_ns() < dl) {
        pid_t wr = waitpid(pid, &st, WNOHANG);
        if (wr == pid) return WIFEXITED(st) && WEXITSTATUS(st) == 0;
        if (wr < 0 && errno != EINTR) return false;
        struct timespec sl = { 0, 25000000L };
        nanosleep(&sl, NULL);
    }
    (void)kill(-pid, SIGKILL);
    while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
    return false;
}

bool cron_sync_os_timer(const char *home_dir, const char *zaiq_bin_override,
                        bool uninstall, bool dry_run, Buf *report_out,
                        char *err_out, size_t err_cap) {
    char hbuf[4096], exe[1024];
    if (!cron_canonical_home(home_dir, hbuf)) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "cannot resolve home directory");
        return false;
    }
    if (zaiq_bin_override && zaiq_bin_override[0]) {
        if (!safe_exe_path(zaiq_bin_override)) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "unsafe executable path for OS timer");
            return false;
        }
        snprintf(exe, sizeof(exe), "%s", zaiq_bin_override);
    } else if (!cron_resolve_self_exe(exe)) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "cannot resolve canonical zaiq executable path");
        return false;
    }

    /* S34-B4: Treat explicit home_dir, set ZAIQ_HOME, or ZAIQ_CRON_NO_OS_EXEC as isolated (never touch host bus). */
    const char *zh = getenv("ZAIQ_HOME");
    bool real_home = (!home_dir || !home_dir[0]) && (!zh || !zh[0]) && !getenv("ZAIQ_CRON_NO_OS_EXEC");

#ifdef __APPLE__
    char plist_path[4096];
    if (!path_join(plist_path, sizeof(plist_path), hbuf, "Library/LaunchAgents/dev.zaiq.cron.plist")) return false;
    static const char *const MAC_CHAIN[] = { "Library", "LaunchAgents" };
    if (uninstall) {
        if (!dry_run) {
            int hfd = open(hbuf, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
            if (hfd < 0) return false;
            int dfd = open_rel_chain_nofollow(hfd, MAC_CHAIN, 2u, false, 0755);
            close(hfd);
            if (dfd >= 0) {
                if (real_home) {
                    char *av[] = { "launchctl", "unload", plist_path, NULL };
                    (void)run_cmd_quiet_timeout(av, 5);
                }
                struct stat st;
                if (fstatat(dfd, "dev.zaiq.cron.plist", &st, AT_SYMLINK_NOFOLLOW) == 0 && S_ISREG(st.st_mode)) {
                    (void)unlinkat(dfd, "dev.zaiq.cron.plist", 0);
                }
                close(dfd);
            }
        }
        if (report_out) buf_append_f(report_out, "launchd timer %s: %s\n", dry_run ? "(dry-run) remove" : "removed", plist_path);
        return true;
    }
    Buf xml;
    buf_init(&xml);
    buf_append_f(&xml,
                 "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                 "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
                 "<plist version=\"1.0\"><dict>\n"
                 "  <key>Label</key><string>dev.zaiq.cron</string>\n"
                 "  <key>ProgramArguments</key><array><string>%s</string><string>cron</string><string>tick</string></array>\n"
                 "  <key>StartInterval</key><integer>60</integer>\n"
                 "  <key>RunAtLoad</key><false/>\n"
                 "</dict></plist>\n", exe);
    if (!dry_run) {
        int hfd = open(hbuf, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (hfd < 0) { buf_free(&xml); return false; }
        int dfd = open_rel_chain_nofollow(hfd, MAC_CHAIN, 2u, true, 0755);
        close(hfd);
        if (dfd < 0 || !write_fd_atomic_mode(dfd, "dev.zaiq.cron.plist", xml.data, xml.len, 0644)) {
            if (dfd >= 0) close(dfd);
            buf_free(&xml);
            if (err_out && err_cap) snprintf(err_out, err_cap, "failed writing %s safely (symlink check)", plist_path);
            return false;
        }
        close(dfd);
        if (real_home) {
            char *av1[] = { "launchctl", "unload", plist_path, NULL };
            char *av2[] = { "launchctl", "load", "-w", plist_path, NULL };
            (void)run_cmd_quiet_timeout(av1, 5);
            (void)run_cmd_quiet_timeout(av2, 5);
        }
    }
    if (report_out) buf_append_f(report_out, "launchd 1-min timer %s: %s\n", dry_run ? "(dry-run)" : "synced", plist_path);
    buf_free(&xml);
    return true;
#else
    char tmr_path[4096], svc_path[4096];
    if (!path_join(svc_path, sizeof(svc_path), hbuf, ".config/systemd/user/zaiq-cron.service") ||
        !path_join(tmr_path, sizeof(tmr_path), hbuf, ".config/systemd/user/zaiq-cron.timer")) {
        return false;
    }
    static const char *const LIN_CHAIN[] = { ".config", "systemd", "user" };
    if (uninstall) {
        if (!dry_run) {
            int hfd = open(hbuf, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
            if (hfd < 0) return false;
            int dfd = open_rel_chain_nofollow(hfd, LIN_CHAIN, 3u, false, 0755);
            close(hfd);
            if (dfd >= 0) {
                if (real_home) {
                    char *av1[] = { "systemctl", "--user", "disable", "--now", "zaiq-cron.timer", NULL };
                    (void)run_cmd_quiet_timeout(av1, 5);
                }
                struct stat st;
                if (fstatat(dfd, "zaiq-cron.timer", &st, AT_SYMLINK_NOFOLLOW) == 0 && S_ISREG(st.st_mode)) {
                    (void)unlinkat(dfd, "zaiq-cron.timer", 0);
                }
                if (fstatat(dfd, "zaiq-cron.service", &st, AT_SYMLINK_NOFOLLOW) == 0 && S_ISREG(st.st_mode)) {
                    (void)unlinkat(dfd, "zaiq-cron.service", 0);
                }
                close(dfd);
                if (real_home) {
                    char *av2[] = { "systemctl", "--user", "daemon-reload", NULL };
                    (void)run_cmd_quiet_timeout(av2, 5);
                }
            }
        }
        if (report_out) buf_append_f(report_out, "systemd --user timer %s: %s\n", dry_run ? "(dry-run) remove" : "removed", tmr_path);
        return true;
    }

    Buf svcb, tmrb;
    buf_init(&svcb);
    buf_init(&tmrb);
    buf_append_f(&svcb,
                 "[Unit]\nDescription=ZaiQ Zero-Idle Cron Tick\n\n"
                 "[Service]\nType=oneshot\nExecStart=%s cron tick\n", exe);
    buf_append_str(&tmrb,
                   "[Unit]\nDescription=ZaiQ 1-Minute Cron Schedule\n\n"
                   "[Timer]\nOnCalendar=*-*-* *:*:00\nAccuracySec=5s\nPersistent=false\n\n"
                   "[Install]\nWantedBy=timers.target\n");
    if (!dry_run) {
        int hfd = open(hbuf, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (hfd < 0) { buf_free(&svcb); buf_free(&tmrb); return false; }
        int dfd = open_rel_chain_nofollow(hfd, LIN_CHAIN, 3u, true, 0755);
        close(hfd);
        if (dfd < 0 ||
            !write_fd_atomic_mode(dfd, "zaiq-cron.service", svcb.data, svcb.len, 0644) ||
            !write_fd_atomic_mode(dfd, "zaiq-cron.timer", tmrb.data, tmrb.len, 0644)) {
            if (dfd >= 0) close(dfd);
            buf_free(&svcb);
            buf_free(&tmrb);
            if (err_out && err_cap) snprintf(err_out, err_cap, "failed writing systemd units safely (symlink or permission error)");
            return false;
        }
        close(dfd);
        bool sd_ok = false;
        if (real_home) {
            char *av1[] = { "systemctl", "--user", "daemon-reload", NULL };
            char *av2[] = { "systemctl", "--user", "enable", "--now", "zaiq-cron.timer", NULL };
            sd_ok = run_cmd_quiet_timeout(av1, 5) && run_cmd_quiet_timeout(av2, 5);
        }
        if (report_out) {
            if (sd_ok) {
                buf_append_f(report_out, "systemd --user 1-min timer enabled: %s (0 MB idle RAM)\n", tmr_path);
            } else {
                buf_append_f(report_out,
                             "wrote %s & %s (enable via systemctl --user or crontab: '* * * * * %s cron tick # ZAIQ_CRON_TICK')\n",
                             svc_path, tmr_path, exe);
            }
        }
    } else if (report_out) {
        buf_append_f(report_out, "[dry-run] systemd --user timer -> %s (ExecStart=%s cron tick)\n", tmr_path, exe);
    }
    buf_free(&svcb);
    buf_free(&tmrb);
    return true;
#endif
}
