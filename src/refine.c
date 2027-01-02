#include "refine.h"
#include "ext.h"
#include "json.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#define REFINE_MAX_FILE_BYTES (2u * 1024u * 1024u)

/* ---- Small safe I/O & validation primitives ---- */

static bool env_truthy(const char *v) {
    if (!v || !v[0]) return false;
    return strcmp(v, "1") == 0 || strcasecmp(v, "true") == 0 ||
           strcasecmp(v, "yes") == 0 || strcasecmp(v, "on") == 0;
}

bool refine_is_frozen(bool cli_harness_ro, bool cli_read_only) {
    if (cli_harness_ro || cli_read_only) return true;
    return env_truthy(getenv("ZAIQ_HARNESS_RO"));
}

bool refine_valid_slug(const char *s) {
    if (!s || !s[0]) return false;
    size_t n = strlen(s);
    if (n < 1u || n > 48u) return false;
    if (!(islower((unsigned char)s[0]) || isdigit((unsigned char)s[0]))) return false;
    for (size_t i = 1; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (!(islower(c) || isdigit(c) || c == '-' || c == '_')) return false;
    }
    return true;
}

bool refine_valid_snap_id(const char *s) {
    if (!s || strncmp(s, "snap_", 5u) != 0) return false;
    size_t n = strlen(s);
    if (n < 9u || n > 56u) return false;
    for (size_t i = 5; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (!(isalnum(c) || c == '_' || c == '-')) return false;
    }
    return true;
}

static bool safe_path_component(const char *p) {
    if (!p || !p[0]) return false;
    for (const char *c = p; *c; c++) {
        unsigned char u = (unsigned char)*c;
        if (u < 0x20u || u == 0x7fu) return false;
    }
    if (strstr(p, "/../") != NULL || strcmp(p, "..") == 0) return false;
    size_t n = strlen(p);
    if (n >= 3u && strcmp(p + n - 3u, "/..") == 0) return false;
    if (n >= 3u && strncmp(p, "../", 3u) == 0) return false;
    return true;
}

bool refine_resolve_state_dir(const char *home_dir, char *out, size_t out_cap) {
    if (!out || out_cap < 16u) return false;
    out[0] = '\0';
    const char *env_dir = getenv("ZAIQ_HARNESS_STATE");
    if (env_dir && env_dir[0]) {
        if (!safe_path_component(env_dir) || strlen(env_dir) >= out_cap) return false;
        memcpy(out, env_dir, strlen(env_dir) + 1u);
        return true;
    }
    char hbuf[4096];
    const char *h = home_dir;
    if (!h || !h[0]) {
        if (!ext_resolve_home(hbuf, sizeof(hbuf))) return false;
        h = hbuf;
    }
    char zdir[4096];
    if (!path_join(zdir, sizeof(zdir), h, ".zaiq")) return false;
    return path_join(out, out_cap, zdir, "harness_state");
}

static int open_dir_nofollow_ro(const char *path) {
    int fd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) != 0) {
        int saved = errno;
        close(fd);
        errno = saved;
        return -1;
    }
    if (!S_ISDIR(st.st_mode)) {
        close(fd);
        errno = ENOTDIR;
        return -1;
    }
    return fd;
}

static int open_dir_at_nofollow_ro(int parent_fd, const char *name) {
    int fd = openat(parent_fd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) != 0) {
        int saved = errno;
        close(fd);
        errno = saved;
        return -1;
    }
    if (!S_ISDIR(st.st_mode)) {
        close(fd);
        errno = ENOTDIR;
        return -1;
    }
    return fd;
}

/* Pin/create a private 0700 directory strictly owned by geteuid() with O_NOFOLLOW (B5). */
static int ensure_dir_at_0700(int parent_fd, const char *name, char *err_out, size_t err_cap) {
    if (mkdirat(parent_fd, name, 0700) != 0 && errno != EEXIST) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "mkdirat '%s' failed (%s)", name, strerror(errno));
        return -1;
    }
    int fd = openat(parent_fd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "refusing symlink/non-directory '%s'", name);
        return -1;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISDIR(st.st_mode) || st.st_uid != geteuid()) {
        close(fd);
        if (err_out && err_cap) snprintf(err_out, err_cap, "directory '%s' not owned by current user", name);
        return -1;
    }
    if ((st.st_mode & 0077u) != 0) (void)fchmod(fd, 0700);
    return fd;
}

/* Pin/create the harness state directory (securing parent ~/.zaiq at 0700 too when default). */
static int ensure_state_dir_fd(const char *home_dir, char *state_path_out, size_t state_cap,
                               char *err_out, size_t err_cap) {
    const char *env_dir = getenv("ZAIQ_HARNESS_STATE");
    if (env_dir && env_dir[0]) {
        if (!safe_path_component(env_dir)) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "invalid ZAIQ_HARNESS_STATE path");
            return -1;
        }
        if (state_path_out && state_cap) copy_single_line_utf8(state_path_out, state_cap, env_dir, strlen(env_dir));
        if (mkdir(env_dir, 0700) != 0 && errno != EEXIST) {
            if (!mkdir_p(env_dir)) {
                if (err_out && err_cap) snprintf(err_out, err_cap, "failed creating ZAIQ_HARNESS_STATE dir");
                return -1;
            }
        }
        int fd = open(env_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (fd < 0) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "refusing symlink/non-directory ZAIQ_HARNESS_STATE");
            return -1;
        }
        struct stat st;
        if (fstat(fd, &st) != 0 || !S_ISDIR(st.st_mode) || st.st_uid != geteuid()) {
            close(fd);
            if (err_out && err_cap) snprintf(err_out, err_cap, "ZAIQ_HARNESS_STATE not owned by current user");
            return -1;
        }
        (void)fchmod(fd, 0700);
        return fd;
    }

    char hbuf[4096];
    const char *h = home_dir;
    if (!h || !h[0]) {
        if (!ext_resolve_home(hbuf, sizeof(hbuf))) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "failed resolving home directory");
            return -1;
        }
        h = hbuf;
    }
    int hfd = open(h, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (hfd < 0) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "home directory unavailable");
        return -1;
    }
    int zfd = ensure_dir_at_0700(hfd, ".zaiq", err_out, err_cap);
    close(hfd);
    if (zfd < 0) return -1;
    int sfd = ensure_dir_at_0700(zfd, "harness_state", err_out, err_cap);
    close(zfd);
    if (sfd < 0) return -1;
    if (state_path_out && state_cap) {
        char zdir[4096];
        if (path_join(zdir, sizeof(zdir), h, ".zaiq")) {
            (void)path_join(state_path_out, state_cap, zdir, "harness_state");
        }
    }
    return sfd;
}

/* Read regular file relative to pinned dirfd (O_NOFOLLOW | O_NONBLOCK | S_ISREG | size cap). */
static int safe_read_reg_at(int dfd, const char *name, Buf *out, size_t max_bytes) {
    buf_clear(out);
    int fd = openat(dfd, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return (errno == ENOENT) ? 0 : -1;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -1;
    }
    if (st.st_size < 0 || (uint64_t)st.st_size > (uint64_t)max_bytes) {
        close(fd);
        return -1;
    }
    char chunk[8192];
    size_t total = 0;
    for (;;) {
        ssize_t n = read(fd, chunk, sizeof(chunk));
        if (n < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return -1;
        }
        if (n == 0) break;
        if (total + (size_t)n > max_bytes || !buf_append(out, chunk, (size_t)n)) {
            close(fd);
            return -1;
        }
        total += (size_t)n;
    }
    close(fd);
    return 1;
}

static bool safe_read_reg(const char *path, Buf *out, size_t max_bytes, bool *missing_out) {
    if (missing_out) *missing_out = false;
    buf_clear(out);
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        if (errno == ENOENT && missing_out) *missing_out = true;
        return false;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return false;
    }
    if (st.st_size < 0 || (uint64_t)st.st_size > (uint64_t)max_bytes) {
        close(fd);
        return false;
    }
    char chunk[8192];
    size_t total = 0;
    for (;;) {
        ssize_t n = read(fd, chunk, sizeof(chunk));
        if (n < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return false;
        }
        if (n == 0) break;
        if (total + (size_t)n > max_bytes || !buf_append(out, chunk, (size_t)n)) {
            close(fd);
            return false;
        }
        total += (size_t)n;
    }
    close(fd);
    return true;
}

/* Atomic dirfd-pinned 0600 write with O_EXCL|O_NOFOLLOW, owner check, fsync, renameat, and parent fsync (B5). */
static bool atomic_write_dirfd_0600(int dfd, const char *fname, const void *data, size_t len,
                                    char *err_out, size_t err_cap) {
    struct stat st;
    if (fstatat(dfd, fname, &st, AT_SYMLINK_NOFOLLOW) == 0) {
        if (!S_ISREG(st.st_mode) || st.st_uid != geteuid()) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "refusing symlink/non-regular/foreign target '%s'", fname);
            return false;
        }
    } else if (errno != ENOENT) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "fstatat '%s' failed (%s)", fname, strerror(errno));
        return false;
    }

    char tmp[96];
    int fd = -1;
    for (int tries = 0; tries < 16; tries++) {
        char rh[9];
        if (!random_hex_token(rh, 4u)) snprintf(rh, sizeof(rh), "%08x", (unsigned)((now_mono_ns() + (uint64_t)tries) & 0xffffffffu));
        snprintf(tmp, sizeof(tmp), ".zaiq_ref_%d_%s", (int)getpid(), rh);
        fd = openat(dfd, tmp, O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (fd >= 0) break;
        if (errno != EEXIST) break;
    }
    if (fd < 0) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "failed creating temp file for '%s' (%s)", fname, strerror(errno));
        return false;
    }
    (void)fchmod(fd, 0600);
    bool ok = (len == 0 || write_all_fd(fd, data, len)) && (fsync(fd) == 0);
    if (close(fd) != 0) ok = false;
    if (!ok) {
        (void)unlinkat(dfd, tmp, 0);
        if (err_out && err_cap) snprintf(err_out, err_cap, "write/fsync failed for '%s'", fname);
        return false;
    }
    if (renameat(dfd, tmp, dfd, fname) != 0) {
        (void)unlinkat(dfd, tmp, 0);
        if (err_out && err_cap) snprintf(err_out, err_cap, "renameat failed for '%s' (%s)", fname, strerror(errno));
        return false;
    }
    (void)fsync(dfd);
    return true;
}

static bool safe_write_path_0600(const char *path, const void *data, size_t len,
                                 char *err_out, size_t err_cap) {
    struct stat st;
    if (lstat(path, &st) == 0 && (!S_ISREG(st.st_mode) || st.st_uid != geteuid())) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "refusing symlink/non-regular file: %s", path);
        return false;
    }
    if (!atomic_write_file_mode(path, data, len, 0600)) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "atomic write failed: %s", path);
        return false;
    }
    return true;
}

typedef struct {
    int sdir_fd;
    int lock_fd;
} StateLock;

static bool state_lock_acquire(const char *home_dir, StateLock *lk, char *err_out, size_t err_cap) {
    lk->sdir_fd = -1;
    lk->lock_fd = -1;
    int sfd = ensure_state_dir_fd(home_dir, NULL, 0, err_out, err_cap);
    if (sfd < 0) return false;
    /* O_NONBLOCK prevents FIFO hang before fstat(S_ISREG) (B5). */
    int lfd = openat(sfd, "state.lock", O_CREAT | O_RDWR | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0600);
    if (lfd < 0) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "failed opening state.lock (%s)", strerror(errno));
        close(sfd);
        return false;
    }
    struct stat st;
    if (fstat(lfd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != geteuid()) {
        close(lfd);
        close(sfd);
        if (err_out && err_cap) snprintf(err_out, err_cap, "state.lock is not a user-owned regular file");
        return false;
    }
    (void)fchmod(lfd, 0600);
    int rc;
    do {
        rc = flock(lfd, LOCK_EX);
    } while (rc < 0 && errno == EINTR);
    if (rc < 0) {
        close(lfd);
        close(sfd);
        if (err_out && err_cap) snprintf(err_out, err_cap, "flock failed on state.lock");
        return false;
    }
    lk->sdir_fd = sfd;
    lk->lock_fd = lfd;
    return true;
}

static void state_lock_release(StateLock *lk) {
    if (lk->lock_fd >= 0) {
        (void)flock(lk->lock_fd, LOCK_UN);
        close(lk->lock_fd);
        lk->lock_fd = -1;
    }
    if (lk->sdir_fd >= 0) {
        close(lk->sdir_fd);
        lk->sdir_fd = -1;
    }
}

static void set_frozen_err(char *err_out, size_t err_cap) {
    if (err_out && err_cap) {
        snprintf(err_out, err_cap, "harness state is frozen read-only (ZAIQ_HARNESS_RO=1 / --harness-ro)");
    }
}

/* ---- Playbook, Pattern & Template loaders (strict + read-only) ---- */

static bool parse_playbook_buf(const char *slug, const char *data, size_t len, RefinePlaybook *pb) {
    memset(pb, 0, sizeof(*pb));
    copy_single_line_utf8(pb->slug, sizeof(pb->slug), slug, strlen(slug));
    pb->version = 1u;

    const char *body = data;
    size_t body_len = len;
    if (len >= 4u && strncmp(data, "---\n", 4u) == 0) {
        const char *end = strstr(data + 4, "\n---\n");
        if (end) {
            const char *p = data + 4;
            while (p < end) {
                const char *nl = (const char *)memchr(p, '\n', (size_t)(end - p));
                size_t ll = nl ? (size_t)(nl - p) : (size_t)(end - p);
                if (ll > 9u && strncasecmp(p, "keywords:", 9u) == 0) {
                    const char *v = p + 9;
                    size_t vl = ll - 9u;
                    while (vl > 0 && (*v == ' ' || *v == '\t')) { v++; vl--; }
                    copy_single_line_utf8(pb->keywords, sizeof(pb->keywords), v, vl);
                } else if (ll > 7u && strncasecmp(p, "origin:", 7u) == 0) {
                    const char *v = p + 7;
                    size_t vl = ll - 7u;
                    while (vl > 0 && (*v == ' ' || *v == '\t')) { v++; vl--; }
                    copy_single_line_utf8(pb->origin, sizeof(pb->origin), v, vl);
                } else if (ll > 8u && strncasecmp(p, "version:", 8u) == 0) {
                    pb->version = (uint32_t)strtoul(p + 8, NULL, 10);
                    if (pb->version == 0) pb->version = 1u;
                } else if (ll > 11u && strncasecmp(p, "updated_ts:", 11u) == 0) {
                    pb->updated_ts = (uint64_t)strtoull(p + 11, NULL, 10);
                }
                if (!nl) break;
                p = nl + 1;
            }
            body = end + 5;
            body_len = (size_t)((data + len) - body);
        }
    }
    while (body_len > 0 && (*body == '\n' || *body == '\r')) { body++; body_len--; }
    if (body_len > REFINE_MAX_PLAYBOOK_BYTES) {
        body_len = REFINE_MAX_PLAYBOOK_BYTES;
        while (body_len > 0 && ((unsigned char)body[body_len] & 0xC0u) == 0x80u) body_len--;
    }
    memcpy(pb->body, body, body_len);
    pb->body[body_len] = '\0';
    return true;
}

static size_t load_playbooks_at(int sdir_fd, RefinePlaybook *out, size_t max_out, size_t *bytes_out) {
    if (bytes_out) *bytes_out = 0;
    int pfd = open_dir_at_nofollow_ro(sdir_fd, "playbooks");
    if (pfd < 0) return 0;
    int dupfd = fcntl(pfd, F_DUPFD_CLOEXEC, 3);
    if (dupfd < 0) { close(pfd); return 0; }
    DIR *d = fdopendir(dupfd);
    if (!d) { close(dupfd); close(pfd); return 0; }

    size_t count = 0;
    Buf raw;
    buf_init(&raw);
    struct dirent *de;
    while ((de = readdir(d)) != NULL && count < max_out) {
        const char *nm = de->d_name;
        size_t nl = strlen(nm);
        if (nl < 4u || strcmp(nm + nl - 3u, ".md") != 0) continue;
        char slug[64];
        size_t sl = nl - 3u;
        if (sl >= sizeof(slug)) continue;
        memcpy(slug, nm, sl);
        slug[sl] = '\0';
        if (!refine_valid_slug(slug)) continue;
        if (safe_read_reg_at(pfd, nm, &raw, 8192u) != 1) continue;
        if (bytes_out) *bytes_out += raw.len;
        if (parse_playbook_buf(slug, raw.data ? raw.data : "", raw.len, &out[count])) {
            count++;
        }
    }
    buf_free(&raw);
    closedir(d);
    close(pfd);
    for (size_t i = 0; i < count; i++) {
        for (size_t j = i + 1; j < count; j++) {
            if (strcmp(out[j].slug, out[i].slug) < 0) {
                RefinePlaybook tmp = out[i];
                out[i] = out[j];
                out[j] = tmp;
            }
        }
    }
    return count;
}

/* Strict pattern loader: returns 1 (valid), 0 (missing), -1 (corrupt/symlink/I/O error) (B4). */
static int load_patterns_at(int sdir_fd, RefinePattern *out, size_t max_out,
                            size_t *count_out, size_t *bytes_out, bool strict) {
    if (count_out) *count_out = 0;
    if (bytes_out) *bytes_out = 0;
    Buf raw;
    buf_init(&raw);
    int r = safe_read_reg_at(sdir_fd, "failure_patterns.jsonl", &raw, REFINE_MAX_FILE_BYTES);
    if (r <= 0) {
        buf_free(&raw);
        return r;
    }
    if (bytes_out) *bytes_out = raw.len;
    size_t count = 0;
    Arena a;
    arena_init(&a, 16384u);
    const char *p = raw.data ? raw.data : "";
    const char *end = p + raw.len;
    while (p < end) {
        const char *nl = (const char *)memchr(p, '\n', (size_t)(end - p));
        size_t ll = nl ? (size_t)(nl - p) : (size_t)(end - p);
        size_t trim = ll;
        while (trim > 0 && (p[trim - 1u] == '\r' || p[trim - 1u] == ' ' || p[trim - 1u] == '\t')) trim--;
        if (trim > 0) {
            if (count >= max_out) {
                if (strict) { arena_free(&a); buf_free(&raw); return -1; }
                break;
            }
            arena_reset(&a);
            const JsonVal *v = json_parse(p, trim, &a, NULL);
            if (!v || v->type != JSON_OBJ) {
                if (strict) { arena_free(&a); buf_free(&raw); return -1; }
            } else {
                const char *id = json_get_str(v, "id", "");
                const char *dom = json_get_str(v, "domain", "general");
                const char *pat = json_get_str(v, "pattern", "");
                const char *cau = json_get_str(v, "cause", "");
                const char *rem = json_get_str(v, "remedy", "");
                if (!pat[0] || !rem[0]) {
                    if (strict) { arena_free(&a); buf_free(&raw); return -1; }
                } else {
                    RefinePattern *pt = &out[count++];
                    memset(pt, 0, sizeof(*pt));
                    copy_single_line_utf8(pt->id, sizeof(pt->id), id, strlen(id));
                    copy_single_line_utf8(pt->domain, sizeof(pt->domain), dom, strlen(dom));
                    copy_single_line_utf8(pt->pattern, sizeof(pt->pattern), pat, strlen(pat));
                    copy_single_line_utf8(pt->cause, sizeof(pt->cause), cau, strlen(cau));
                    copy_single_line_utf8(pt->remedy, sizeof(pt->remedy), rem, strlen(rem));
                    int64_t w = json_get_i64(v, "wins", 0);
                    int64_t f = json_get_i64(v, "fails", 0);
                    int64_t ts = json_get_i64(v, "ts", 0);
                    pt->wins = w > 0 ? (uint32_t)w : 0u;
                    pt->fails = f > 0 ? (uint32_t)f : 0u;
                    pt->retired = json_get_bool(v, "retired", false);
                    pt->ts = ts > 0 ? (uint64_t)ts : 0ULL;
                }
            }
        }
        if (!nl) break;
        p = nl + 1;
    }
    arena_free(&a);
    buf_free(&raw);
    if (count_out) *count_out = count;
    return 1;
}

/* Strict template loader: returns 1 (valid), 0 (missing), -1 (corrupt/symlink/I/O error) (B4). */
static int load_templates_at(int sdir_fd, RefineTemplate *out, size_t max_out,
                             size_t *count_out, size_t *bytes_out, bool strict) {
    if (count_out) *count_out = 0;
    if (bytes_out) *bytes_out = 0;
    Buf raw;
    buf_init(&raw);
    int r = safe_read_reg_at(sdir_fd, "rlm_templates.json", &raw, REFINE_MAX_FILE_BYTES);
    if (r <= 0) {
        buf_free(&raw);
        return r;
    }
    if (bytes_out) *bytes_out = raw.len;
    Arena a;
    arena_init(&a, 32768u);
    const JsonVal *root = json_parse(raw.data ? raw.data : "", raw.len, &a, NULL);
    const JsonVal *arr = (root && root->type == JSON_OBJ) ? json_get(root, "templates") : root;
    if (!arr || arr->type != JSON_ARR) {
        arena_free(&a);
        buf_free(&raw);
        return strict ? -1 : 0;
    }
    size_t n = json_arr_len(arr);
    if (strict && n > max_out) {
        arena_free(&a);
        buf_free(&raw);
        return -1;
    }
    size_t count = 0;
    for (size_t i = 0; i < n && count < max_out; i++) {
        const JsonVal *item = json_arr_get(arr, i);
        if (!item || item->type != JSON_OBJ) {
            if (strict) { arena_free(&a); buf_free(&raw); return -1; }
            continue;
        }
        const char *name = json_get_str(item, "name", "");
        const char *snip = json_get_str(item, "snippet", "");
        if (!name[0] || !snip[0]) {
            if (strict) { arena_free(&a); buf_free(&raw); return -1; }
            continue;
        }
        RefineTemplate *tp = &out[count++];
        memset(tp, 0, sizeof(*tp));
        const char *id = json_get_str(item, "id", "");
        const char *dom = json_get_str(item, "domain", "general");
        const char *kw = json_get_str(item, "keywords", "");
        copy_single_line_utf8(tp->id, sizeof(tp->id), id, strlen(id));
        copy_single_line_utf8(tp->name, sizeof(tp->name), name, strlen(name));
        copy_single_line_utf8(tp->domain, sizeof(tp->domain), dom, strlen(dom));
        copy_single_line_utf8(tp->keywords, sizeof(tp->keywords), kw, strlen(kw));
        size_t slen = strlen(snip);
        if (slen > REFINE_MAX_TEMPLATE_BYTES) slen = REFINE_MAX_TEMPLATE_BYTES;
        while (slen > 0 && ((unsigned char)snip[slen] & 0xC0u) == 0x80u) slen--;
        memcpy(tp->snippet, snip, slen);
        tp->snippet[slen] = '\0';
        int64_t w = json_get_i64(item, "wins", 0);
        int64_t f = json_get_i64(item, "fails", 0);
        tp->wins = w > 0 ? (uint32_t)w : 0u;
        tp->fails = f > 0 ? (uint32_t)f : 0u;
    }
    arena_free(&a);
    buf_free(&raw);
    if (count_out) *count_out = count;
    return 1;
}

static size_t count_snapshots_at(int sdir_fd, char *latest_out, size_t latest_cap) {
    if (latest_out && latest_cap) latest_out[0] = '\0';
    int snfd = open_dir_at_nofollow_ro(sdir_fd, "snapshots");
    if (snfd < 0) return 0;
    DIR *d = fdopendir(snfd);
    if (!d) { close(snfd); return 0; }
    size_t count = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (!refine_valid_snap_id(de->d_name)) continue;
        count++;
        if (latest_out && latest_cap &&
            (!latest_out[0] || strcmp(de->d_name, latest_out) > 0)) {
            copy_single_line_utf8(latest_out, latest_cap, de->d_name, strlen(de->d_name));
        }
    }
    closedir(d);
    return count;
}

static void read_active_snap_at(int sdir_fd, char *out, size_t cap) {
    if (!out || !cap) return;
    out[0] = '\0';
    Buf b;
    buf_init(&b);
    if (safe_read_reg_at(sdir_fd, "active_snapshot", &b, 128u) == 1 && b.len > 0) {
        copy_single_line_utf8(out, cap, b.data, b.len);
        if (!refine_valid_snap_id(out)) out[0] = '\0';
    }
    buf_free(&b);
}

/* ---- Token-overlap scoring for bounded progressive disclosure ---- */

static uint32_t score_keyword_overlap(const char *task_text, const char *keywords_or_pattern, const char *extra) {
    if (!task_text || !task_text[0]) return 0;
    uint32_t score = 0;
    const char *srcs[2] = { keywords_or_pattern, extra };
    for (int si = 0; si < 2; si++) {
        const char *s = srcs[si];
        if (!s || !s[0]) continue;
        const char *p = s;
        while (*p) {
            while (*p && !(isalnum((unsigned char)*p) || *p == '_' || *p == '-')) p++;
            if (!*p) break;
            const char *st = p;
            while (*p && (isalnum((unsigned char)*p) || *p == '_' || *p == '-')) p++;
            size_t tl = (size_t)(p - st);
            if (tl >= 3u && tl < 64u) {
                char tok[64];
                memcpy(tok, st, tl);
                tok[tl] = '\0';
                if (str_contains_ci(task_text, tok)) {
                    score += (si == 0) ? 3u : 1u;
                }
            }
        }
    }
    return score;
}

bool refine_load_status(const char *home_dir, bool frozen, RefineStatus *out) {
    if (!out) return false;
    memset(out, 0, sizeof(*out));
    out->frozen = refine_is_frozen(frozen, false);
    if (!refine_resolve_state_dir(home_dir, out->state_dir, sizeof(out->state_dir))) return false;
    int sfd = open_dir_nofollow_ro(out->state_dir);
    if (sfd < 0) return true;
    out->exists = true;

    RefinePlaybook *pbs = (RefinePlaybook *)calloc(REFINE_MAX_PLAYBOOKS, sizeof(RefinePlaybook));
    RefinePattern  *pts = (RefinePattern *)calloc(REFINE_MAX_PATTERNS, sizeof(RefinePattern));
    RefineTemplate *tps = (RefineTemplate *)calloc(REFINE_MAX_TEMPLATES, sizeof(RefineTemplate));
    if (!pbs || !pts || !tps) {
        free(pbs); free(pts); free(tps);
        close(sfd);
        return false;
    }
    size_t b1 = 0, b2 = 0, b3 = 0;
    out->playbook_count = load_playbooks_at(sfd, pbs, REFINE_MAX_PLAYBOOKS, &b1);
    (void)load_patterns_at(sfd, pts, REFINE_MAX_PATTERNS, &out->pattern_count, &b2, false);
    (void)load_templates_at(sfd, tps, REFINE_MAX_TEMPLATES, &out->template_count, &b3, false);
    out->total_bytes = b1 + b2 + b3;
    char latest[64] = {0};
    out->snapshot_count = count_snapshots_at(sfd, latest, sizeof(latest));
    read_active_snap_at(sfd, out->active_snap, sizeof(out->active_snap));
    if (!out->active_snap[0] && latest[0]) {
        copy_single_line_utf8(out->active_snap, sizeof(out->active_snap), latest, strlen(latest));
    }
    free(pbs); free(pts); free(tps);
    close(sfd);
    return true;
}

void refine_append_system_block(const char *home_dir, const char *task_text,
                                bool rlm_mode, Buf *out) {
    if (!out || !task_text || !task_text[0]) return;
    char sdir[4096];
    if (!refine_resolve_state_dir(home_dir, sdir, sizeof(sdir))) return;
    int sfd = open_dir_nofollow_ro(sdir);
    if (sfd < 0) return;

    RefinePlaybook *pbs = (RefinePlaybook *)calloc(REFINE_MAX_PLAYBOOKS, sizeof(RefinePlaybook));
    RefinePattern  *pts = (RefinePattern *)calloc(REFINE_MAX_PATTERNS, sizeof(RefinePattern));
    RefineTemplate *tps = (RefineTemplate *)calloc(REFINE_MAX_TEMPLATES, sizeof(RefineTemplate));
    if (!pbs || !pts || !tps) {
        free(pbs); free(pts); free(tps);
        close(sfd);
        return;
    }

    size_t npb = load_playbooks_at(sfd, pbs, REFINE_MAX_PLAYBOOKS, NULL);
    size_t npt = 0, ntp = 0;
    (void)load_patterns_at(sfd, pts, REFINE_MAX_PATTERNS, &npt, NULL, false);
    if (rlm_mode) (void)load_templates_at(sfd, tps, REFINE_MAX_TEMPLATES, &ntp, NULL, false);
    close(sfd);

    int pb_idx[2] = { -1, -1 };
    uint32_t pb_sc[2] = { 0, 0 };
    for (size_t i = 0; i < npb; i++) {
        uint32_t sc = score_keyword_overlap(task_text, pbs[i].keywords, pbs[i].slug);
        if (sc == 0 && str_contains_ci(pbs[i].keywords, "always")) sc = 1u;
        if (sc == 0) continue;
        if (sc > pb_sc[0]) {
            pb_sc[1] = pb_sc[0]; pb_idx[1] = pb_idx[0];
            pb_sc[0] = sc;       pb_idx[0] = (int)i;
        } else if (sc > pb_sc[1]) {
            pb_sc[1] = sc;       pb_idx[1] = (int)i;
        }
    }

    int pt_idx[3] = { -1, -1, -1 };
    uint32_t pt_sc[3] = { 0, 0, 0 };
    for (size_t i = 0; i < npt; i++) {
        if (pts[i].retired || pts[i].fails > pts[i].wins + 2u) continue;
        uint32_t sc = score_keyword_overlap(task_text, pts[i].pattern, pts[i].domain);
        if (sc == 0) continue;
        sc += (pts[i].wins > 0 ? 1u : 0u);
        for (int k = 0; k < 3; k++) {
            if (sc > pt_sc[k]) {
                for (int m = 2; m > k; m--) { pt_sc[m] = pt_sc[m - 1]; pt_idx[m] = pt_idx[m - 1]; }
                pt_sc[k] = sc; pt_idx[k] = (int)i;
                break;
            }
        }
    }

    int tp_idx = -1;
    uint32_t tp_sc = 0;
    for (size_t i = 0; i < ntp; i++) {
        uint32_t sc = score_keyword_overlap(task_text, tps[i].keywords, tps[i].domain);
        if (sc > tp_sc) { tp_sc = sc; tp_idx = (int)i; }
    }

    if (pb_idx[0] >= 0 || pt_idx[0] >= 0 || tp_idx >= 0) {
        Buf blk;
        buf_init(&blk);
        buf_append_str(&blk, "\n[HARNESS PLAYBOOKS (H) — verified operational guidance]\n");
        for (int k = 0; k < 2; k++) {
            if (pb_idx[k] < 0) continue;
            const RefinePlaybook *pb = &pbs[pb_idx[k]];
            Buf entry;
            buf_init(&entry);
            buf_append_f(&entry, "- Playbook [%s]: %s\n", pb->slug, pb->body);
            if (blk.len + entry.len <= REFINE_PROMPT_MAX_BYTES) buf_append(&blk, entry.data, entry.len);
            buf_free(&entry);
        }
        for (int k = 0; k < 3; k++) {
            if (pt_idx[k] < 0) continue;
            const RefinePattern *pt = &pts[pt_idx[k]];
            Buf entry;
            buf_init(&entry);
            buf_append_f(&entry, "- Avoid (%s): %s -> %s\n", pt->domain, pt->cause[0] ? pt->cause : pt->pattern, pt->remedy);
            if (blk.len + entry.len <= REFINE_PROMPT_MAX_BYTES) buf_append(&blk, entry.data, entry.len);
            buf_free(&entry);
        }
        if (tp_idx >= 0) {
            const RefineTemplate *tp = &tps[tp_idx];
            Buf entry;
            buf_init(&entry);
            buf_append_f(&entry, "- RLM template [%s]: %s\n", tp->name, tp->snippet);
            if (blk.len + entry.len <= REFINE_PROMPT_MAX_BYTES) buf_append(&blk, entry.data, entry.len);
            buf_free(&entry);
        }
        if (blk.len > 60u) buf_append(out, blk.data, blk.len);
        buf_free(&blk);
    }

    free(pbs); free(pts); free(tps);
}

bool refine_list(const char *home_dir, const char *section, bool as_json, Buf *out) {
    if (!out) return false;
    buf_clear(out);
    char sdir[4096];
    if (!refine_resolve_state_dir(home_dir, sdir, sizeof(sdir))) return false;
    const char *sec = (section && section[0]) ? section : "all";
    int sfd = open_dir_nofollow_ro(sdir);

    RefinePlaybook *pbs = (RefinePlaybook *)calloc(REFINE_MAX_PLAYBOOKS, sizeof(RefinePlaybook));
    RefinePattern  *pts = (RefinePattern *)calloc(REFINE_MAX_PATTERNS, sizeof(RefinePattern));
    RefineTemplate *tps = (RefineTemplate *)calloc(REFINE_MAX_TEMPLATES, sizeof(RefineTemplate));
    if (!pbs || !pts || !tps) {
        free(pbs); free(pts); free(tps);
        if (sfd >= 0) close(sfd);
        return false;
    }
    size_t npb = 0, npt = 0, ntp = 0;
    if (sfd >= 0) {
        npb = load_playbooks_at(sfd, pbs, REFINE_MAX_PLAYBOOKS, NULL);
        (void)load_patterns_at(sfd, pts, REFINE_MAX_PATTERNS, &npt, NULL, false);
        (void)load_templates_at(sfd, tps, REFINE_MAX_TEMPLATES, &ntp, NULL, false);
    }

    if (as_json) {
        buf_append_str(out, "{\"playbooks\":[");
        for (size_t i = 0; i < npb; i++) {
            if (i > 0) buf_append_ch(out, ',');
            buf_append_str(out, "{\"slug\":");
            buf_append_json_str(out, pbs[i].slug, strlen(pbs[i].slug));
            buf_append_str(out, ",\"keywords\":");
            buf_append_json_str(out, pbs[i].keywords, strlen(pbs[i].keywords));
            buf_append_f(out, ",\"version\":%u,\"bytes\":%zu}", pbs[i].version, strlen(pbs[i].body));
        }
        buf_append_str(out, "],\"patterns\":[");
        for (size_t i = 0; i < npt; i++) {
            if (i > 0) buf_append_ch(out, ',');
            buf_append_str(out, "{\"domain\":");
            buf_append_json_str(out, pts[i].domain, strlen(pts[i].domain));
            buf_append_str(out, ",\"pattern\":");
            buf_append_json_str(out, pts[i].pattern, strlen(pts[i].pattern));
            buf_append_str(out, ",\"remedy\":");
            buf_append_json_str(out, pts[i].remedy, strlen(pts[i].remedy));
            buf_append_f(out, ",\"wins\":%u,\"fails\":%u}", pts[i].wins, pts[i].fails);
        }
        buf_append_str(out, "],\"templates\":[");
        for (size_t i = 0; i < ntp; i++) {
            if (i > 0) buf_append_ch(out, ',');
            buf_append_str(out, "{\"name\":");
            buf_append_json_str(out, tps[i].name, strlen(tps[i].name));
            buf_append_str(out, ",\"domain\":");
            buf_append_json_str(out, tps[i].domain, strlen(tps[i].domain));
            buf_append_str(out, ",\"keywords\":");
            buf_append_json_str(out, tps[i].keywords, strlen(tps[i].keywords));
            buf_append_ch(out, '}');
        }
        buf_append_str(out, "]}");
    } else {
        if (strcmp(sec, "all") == 0 || strcmp(sec, "playbooks") == 0) {
            buf_append_f(out, "Playbooks (%zu/%u):\n", npb, (unsigned)REFINE_MAX_PLAYBOOKS);
            for (size_t i = 0; i < npb; i++) {
                buf_append_f(out, "  - %s (v%u, %zuB) [%s]\n",
                             pbs[i].slug, pbs[i].version, strlen(pbs[i].body), pbs[i].keywords);
            }
        }
        if (strcmp(sec, "all") == 0 || strcmp(sec, "patterns") == 0) {
            buf_append_f(out, "Failure Patterns (%zu/%u):\n", npt, (unsigned)REFINE_MAX_PATTERNS);
            for (size_t i = 0; i < npt; i++) {
                buf_append_f(out, "  - [%s] %s -> %s (w=%u f=%u%s)\n",
                             pts[i].domain, pts[i].pattern, pts[i].remedy,
                             pts[i].wins, pts[i].fails, pts[i].retired ? " retired" : "");
            }
        }
        if (strcmp(sec, "all") == 0 || strcmp(sec, "templates") == 0) {
            buf_append_f(out, "RLM Templates (%zu/%u):\n", ntp, (unsigned)REFINE_MAX_TEMPLATES);
            for (size_t i = 0; i < ntp; i++) {
                buf_append_f(out, "  - %s [%s] (%s)\n", tps[i].name, tps[i].domain, tps[i].keywords);
            }
        }
        if (strcmp(sec, "all") == 0 || strcmp(sec, "snapshots") == 0) {
            buf_append_str(out, "Snapshots:\n");
            if (sfd >= 0) {
                int snfd = open_dir_at_nofollow_ro(sfd, "snapshots");
                if (snfd >= 0) {
                    DIR *d = fdopendir(snfd);
                    if (d) {
                        struct dirent *de;
                        while ((de = readdir(d)) != NULL) {
                            if (refine_valid_snap_id(de->d_name)) buf_append_f(out, "  - %s\n", de->d_name);
                        }
                        closedir(d);
                    } else close(snfd);
                }
            }
        }
    }

    free(pbs); free(pts); free(tps);
    if (sfd >= 0) close(sfd);
    return true;
}

/* ---- Atomic dirfd-pinned mutations (fail-closed on corrupt files, B4 & B5) ---- */

bool refine_upsert_playbook(const char *home_dir, bool frozen,
                            const char *slug, const char *keywords,
                            const char *origin, const char *body,
                            char *err_out, size_t err_cap) {
    if (err_out && err_cap) err_out[0] = '\0';
    if (refine_is_frozen(frozen, false)) { set_frozen_err(err_out, err_cap); return false; }
    if (!refine_valid_slug(slug)) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "invalid playbook slug (use lowercase [a-z0-9_-], 1..48 chars)");
        return false;
    }
    if (!body || !body[0]) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "playbook body cannot be empty");
        return false;
    }
    size_t blen = strlen(body);
    if (blen > REFINE_MAX_PLAYBOOK_BYTES || est_tokens_conservative(blen) > REFINE_MAX_PLAYBOOK_TOK) {
        if (err_out && err_cap) {
            snprintf(err_out, err_cap, "playbook exceeds %u-byte / %u-token cap (got %zu bytes)",
                     (unsigned)REFINE_MAX_PLAYBOOK_BYTES, (unsigned)REFINE_MAX_PLAYBOOK_TOK, blen);
        }
        return false;
    }

    StateLock lk;
    if (!state_lock_acquire(home_dir, &lk, err_out, err_cap)) return false;

    int pfd = ensure_dir_at_0700(lk.sdir_fd, "playbooks", err_out, err_cap);
    if (pfd < 0) { state_lock_release(&lk); return false; }

    RefinePlaybook *existing = (RefinePlaybook *)calloc(REFINE_MAX_PLAYBOOKS, sizeof(RefinePlaybook));
    if (!existing) { close(pfd); state_lock_release(&lk); return false; }
    size_t n = load_playbooks_at(lk.sdir_fd, existing, REFINE_MAX_PLAYBOOKS, NULL);
    uint32_t next_ver = 1u;
    bool found = false;
    for (size_t i = 0; i < n; i++) {
        if (strcmp(existing[i].slug, slug) == 0) {
            found = true;
            next_ver = existing[i].version + 1u;
            break;
        }
    }
    free(existing);
    if (!found && n >= REFINE_MAX_PLAYBOOKS) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "max %u playbooks reached", (unsigned)REFINE_MAX_PLAYBOOKS);
        close(pfd);
        state_lock_release(&lk);
        return false;
    }

    char kw_clean[256], orig_clean[128], fname[64];
    copy_single_line_utf8(kw_clean, sizeof(kw_clean), keywords ? keywords : slug, keywords ? strlen(keywords) : strlen(slug));
    copy_single_line_utf8(orig_clean, sizeof(orig_clean), origin ? origin : "manual", origin ? strlen(origin) : 6u);
    snprintf(fname, sizeof(fname), "%.56s.md", slug);

    Buf doc;
    buf_init(&doc);
    buf_append_f(&doc, "---\nkeywords: %s\norigin: %s\nversion: %u\nupdated_ts: %llu\n---\n",
                 kw_clean, orig_clean, next_ver, (unsigned long long)now_unix_sec());
    buf_append(&doc, body, blen);
    if (doc.len == 0 || doc.data[doc.len - 1u] != '\n') buf_append_ch(&doc, '\n');

    bool ok = atomic_write_dirfd_0600(pfd, fname, doc.data, doc.len, err_out, err_cap);
    buf_free(&doc);
    close(pfd);
    state_lock_release(&lk);
    return ok;
}

static bool write_patterns_at(int sdir_fd, const RefinePattern *pts, size_t n,
                              char *err_out, size_t err_cap) {
    Buf out;
    buf_init(&out);
    for (size_t i = 0; i < n; i++) {
        buf_append_str(&out, "{\"id\":");
        buf_append_json_str(&out, pts[i].id, strlen(pts[i].id));
        buf_append_str(&out, ",\"domain\":");
        buf_append_json_str(&out, pts[i].domain, strlen(pts[i].domain));
        buf_append_str(&out, ",\"pattern\":");
        buf_append_json_str(&out, pts[i].pattern, strlen(pts[i].pattern));
        buf_append_str(&out, ",\"cause\":");
        buf_append_json_str(&out, pts[i].cause, strlen(pts[i].cause));
        buf_append_str(&out, ",\"remedy\":");
        buf_append_json_str(&out, pts[i].remedy, strlen(pts[i].remedy));
        buf_append_f(&out, ",\"wins\":%u,\"fails\":%u,\"retired\":%s,\"ts\":%llu}\n",
                     pts[i].wins, pts[i].fails, pts[i].retired ? "true" : "false",
                     (unsigned long long)pts[i].ts);
    }
    bool ok = atomic_write_dirfd_0600(sdir_fd, "failure_patterns.jsonl",
                                      out.data ? out.data : "", out.len, err_out, err_cap);
    buf_free(&out);
    return ok;
}

bool refine_upsert_pattern(const char *home_dir, bool frozen,
                           const char *domain, const char *pattern,
                           const char *cause, const char *remedy,
                           char *err_out, size_t err_cap) {
    if (err_out && err_cap) err_out[0] = '\0';
    if (refine_is_frozen(frozen, false)) { set_frozen_err(err_out, err_cap); return false; }
    if (!pattern || !pattern[0] || !remedy || !remedy[0]) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "pattern and remedy are required");
        return false;
    }

    StateLock lk;
    if (!state_lock_acquire(home_dir, &lk, err_out, err_cap)) return false;

    RefinePattern *pts = (RefinePattern *)calloc(REFINE_MAX_PATTERNS, sizeof(RefinePattern));
    if (!pts) { state_lock_release(&lk); return false; }
    size_t n = 0;
    /* Strict load fails closed on corrupt JSONL, symlinks, or unreadable file (B4). */
    int lr = load_patterns_at(lk.sdir_fd, pts, REFINE_MAX_PATTERNS, &n, NULL, true);
    if (lr < 0) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "refusing to overwrite corrupt or unreadable failure_patterns.jsonl");
        free(pts);
        state_lock_release(&lk);
        return false;
    }

    char dom_c[48], pat_c[256], cau_c[256], rem_c[384];
    copy_single_line_utf8(dom_c, sizeof(dom_c), domain && domain[0] ? domain : "general",
                          domain && domain[0] ? strlen(domain) : 7u);
    copy_single_line_utf8(pat_c, sizeof(pat_c), pattern, strlen(pattern));
    copy_single_line_utf8(cau_c, sizeof(cau_c), cause ? cause : "", cause ? strlen(cause) : 0u);
    copy_single_line_utf8(rem_c, sizeof(rem_c), remedy, strlen(remedy));

    bool updated = false;
    for (size_t i = 0; i < n; i++) {
        if (strcasecmp(pts[i].domain, dom_c) == 0 && strcasecmp(pts[i].pattern, pat_c) == 0) {
            copy_single_line_utf8(pts[i].cause, sizeof(pts[i].cause), cau_c, strlen(cau_c));
            copy_single_line_utf8(pts[i].remedy, sizeof(pts[i].remedy), rem_c, strlen(rem_c));
            pts[i].retired = false;
            pts[i].ts = now_unix_sec();
            updated = true;
            break;
        }
    }
    if (!updated) {
        if (n >= REFINE_MAX_PATTERNS) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "max %u failure patterns reached", (unsigned)REFINE_MAX_PATTERNS);
            free(pts);
            state_lock_release(&lk);
            return false;
        }
        RefinePattern *np = &pts[n++];
        memset(np, 0, sizeof(*np));
        uint64_t h = fnv1a64(pat_c, strlen(pat_c)) ^ fnv1a64(dom_c, strlen(dom_c));
        snprintf(np->id, sizeof(np->id), "pat_%016llx", (unsigned long long)h);
        memcpy(np->domain, dom_c, sizeof(np->domain));
        memcpy(np->pattern, pat_c, sizeof(np->pattern));
        memcpy(np->cause, cau_c, sizeof(np->cause));
        memcpy(np->remedy, rem_c, sizeof(np->remedy));
        np->ts = now_unix_sec();
    }

    bool ok = write_patterns_at(lk.sdir_fd, pts, n, err_out, err_cap);
    free(pts);
    state_lock_release(&lk);
    return ok;
}

static bool write_templates_at(int sdir_fd, const RefineTemplate *tps, size_t n,
                               char *err_out, size_t err_cap) {
    Buf out;
    buf_init(&out);
    buf_append_str(&out, "{\"templates\":[\n");
    for (size_t i = 0; i < n; i++) {
        if (i > 0) buf_append_str(&out, ",\n");
        buf_append_str(&out, "  {\"id\":");
        buf_append_json_str(&out, tps[i].id, strlen(tps[i].id));
        buf_append_str(&out, ",\"name\":");
        buf_append_json_str(&out, tps[i].name, strlen(tps[i].name));
        buf_append_str(&out, ",\"domain\":");
        buf_append_json_str(&out, tps[i].domain, strlen(tps[i].domain));
        buf_append_str(&out, ",\"keywords\":");
        buf_append_json_str(&out, tps[i].keywords, strlen(tps[i].keywords));
        buf_append_str(&out, ",\"snippet\":");
        buf_append_json_str(&out, tps[i].snippet, strlen(tps[i].snippet));
        buf_append_f(&out, ",\"wins\":%u,\"fails\":%u}", tps[i].wins, tps[i].fails);
    }
    buf_append_str(&out, "\n]}\n");
    bool ok = atomic_write_dirfd_0600(sdir_fd, "rlm_templates.json", out.data, out.len, err_out, err_cap);
    buf_free(&out);
    return ok;
}

bool refine_upsert_template(const char *home_dir, bool frozen,
                            const char *name, const char *domain,
                            const char *keywords, const char *snippet,
                            char *err_out, size_t err_cap) {
    if (err_out && err_cap) err_out[0] = '\0';
    if (refine_is_frozen(frozen, false)) { set_frozen_err(err_out, err_cap); return false; }
    if (!name || !name[0] || !snippet || !snippet[0]) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "template name and snippet are required");
        return false;
    }
    if (strlen(snippet) > REFINE_MAX_TEMPLATE_BYTES) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "template snippet exceeds %u bytes", (unsigned)REFINE_MAX_TEMPLATE_BYTES);
        return false;
    }

    StateLock lk;
    if (!state_lock_acquire(home_dir, &lk, err_out, err_cap)) return false;

    RefineTemplate *tps = (RefineTemplate *)calloc(REFINE_MAX_TEMPLATES, sizeof(RefineTemplate));
    if (!tps) { state_lock_release(&lk); return false; }
    size_t n = 0;
    /* Strict load fails closed on corrupt JSON, symlinks, or unreadable file (B4). */
    int lr = load_templates_at(lk.sdir_fd, tps, REFINE_MAX_TEMPLATES, &n, NULL, true);
    if (lr < 0) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "refusing to overwrite corrupt or unreadable rlm_templates.json");
        free(tps);
        state_lock_release(&lk);
        return false;
    }

    char nm_c[64], dom_c[48], kw_c[256];
    copy_single_line_utf8(nm_c, sizeof(nm_c), name, strlen(name));
    copy_single_line_utf8(dom_c, sizeof(dom_c), domain && domain[0] ? domain : "general",
                          domain && domain[0] ? strlen(domain) : 7u);
    copy_single_line_utf8(kw_c, sizeof(kw_c), keywords && keywords[0] ? keywords : nm_c,
                          keywords && keywords[0] ? strlen(keywords) : strlen(nm_c));

    bool updated = false;
    for (size_t i = 0; i < n; i++) {
        if (strcasecmp(tps[i].name, nm_c) == 0) {
            memcpy(tps[i].domain, dom_c, sizeof(tps[i].domain));
            memcpy(tps[i].keywords, kw_c, sizeof(tps[i].keywords));
            snprintf(tps[i].snippet, sizeof(tps[i].snippet), "%s", snippet);
            updated = true;
            break;
        }
    }
    if (!updated) {
        if (n >= REFINE_MAX_TEMPLATES) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "max %u RLM templates reached", (unsigned)REFINE_MAX_TEMPLATES);
            free(tps);
            state_lock_release(&lk);
            return false;
        }
        RefineTemplate *nt = &tps[n++];
        memset(nt, 0, sizeof(*nt));
        snprintf(nt->id, sizeof(nt->id), "tpl_%016llx", (unsigned long long)fnv1a64(nm_c, strlen(nm_c)));
        memcpy(nt->name, nm_c, sizeof(nt->name));
        memcpy(nt->domain, dom_c, sizeof(nt->domain));
        memcpy(nt->keywords, kw_c, sizeof(nt->keywords));
        snprintf(nt->snippet, sizeof(nt->snippet), "%s", snippet);
    }

    bool ok = write_templates_at(lk.sdir_fd, tps, n, err_out, err_cap);
    free(tps);
    state_lock_release(&lk);
    return ok;
}

/* ---- Dirfd-pinned SHA-256 verified snapshots & atomic rollback (B3, B5, Note 3) ---- */

static void safe_rm_snap_dir_at(int snaps_fd, const char *snap_name) {
    int sfd = open_dir_at_nofollow_ro(snaps_fd, snap_name);
    if (sfd < 0) return;
    int pfd = open_dir_at_nofollow_ro(sfd, "playbooks");
    if (pfd >= 0) {
        int dup_p = fcntl(pfd, F_DUPFD_CLOEXEC, 3);
        if (dup_p >= 0) {
            DIR *pd = fdopendir(dup_p);
            if (pd) {
                struct dirent *de;
                while ((de = readdir(pd)) != NULL) {
                    if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
                    (void)unlinkat(pfd, de->d_name, 0);
                }
                closedir(pd);
            } else close(dup_p);
        }
        close(pfd);
        (void)unlinkat(sfd, "playbooks", AT_REMOVEDIR);
    }
    int dup_s = fcntl(sfd, F_DUPFD_CLOEXEC, 3);
    if (dup_s >= 0) {
        DIR *d = fdopendir(dup_s);
        if (d) {
            struct dirent *de;
            while ((de = readdir(d)) != NULL) {
                if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
                (void)unlinkat(sfd, de->d_name, 0);
            }
            closedir(d);
        } else close(dup_s);
    }
    close(sfd);
    (void)unlinkat(snaps_fd, snap_name, AT_REMOVEDIR);
}

static void prune_old_snapshots_at(int snaps_fd, const char *active_snap) {
    int dup_sn = fcntl(snaps_fd, F_DUPFD_CLOEXEC, 3);
    if (dup_sn < 0) return;
    DIR *d = fdopendir(dup_sn);
    if (!d) { close(dup_sn); return; }

    size_t cap = 64u, n = 0;
    char (*names)[64] = (char (*)[64])calloc(cap, sizeof(*names));
    if (!names) { closedir(d); return; }

    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (!refine_valid_snap_id(de->d_name)) continue;
        if (n >= cap) {
            size_t ncap = cap * 2u;
            char (*grown)[64] = (char (*)[64])realloc(names, ncap * sizeof(*names));
            if (!grown) break;
            names = grown;
            cap = ncap;
        }
        copy_single_line_utf8(names[n], sizeof(names[n]), de->d_name, strlen(de->d_name));
        n++;
    }
    closedir(d);
    if (n <= REFINE_MAX_SNAPSHOTS) { free(names); return; }
    for (size_t i = 0; i < n; i++) {
        for (size_t j = i + 1; j < n; j++) {
            if (strcmp(names[j], names[i]) < 0) {
                char t[64];
                memcpy(t, names[i], sizeof(t));
                memcpy(names[i], names[j], sizeof(t));
                memcpy(names[j], t, sizeof(t));
            }
        }
    }
    size_t to_rm = n - REFINE_MAX_SNAPSHOTS;
    for (size_t i = 0; i < n && to_rm > 0; i++) {
        if (active_snap && active_snap[0] && strcmp(names[i], active_snap) == 0) continue;
        safe_rm_snap_dir_at(snaps_fd, names[i]);
        to_rm--;
    }
    free(names);
}

bool refine_snapshot_create(const char *home_dir, bool frozen, const char *note,
                            char *snap_id_out, size_t snap_cap,
                            char *err_out, size_t err_cap) {
    if (err_out && err_cap) err_out[0] = '\0';
    if (snap_id_out && snap_cap) snap_id_out[0] = '\0';
    if (refine_is_frozen(frozen, false)) { set_frozen_err(err_out, err_cap); return false; }

    StateLock lk;
    if (!state_lock_acquire(home_dir, &lk, err_out, err_cap)) return false;

    int snaps_fd = ensure_dir_at_0700(lk.sdir_fd, "snapshots", err_out, err_cap);
    if (snaps_fd < 0) { state_lock_release(&lk); return false; }

    /* Microsecond-monotonic lexicographically sortable snapshot ID (Note 3). */
    struct timeval tv;
    gettimeofday(&tv, NULL);
    struct tm tmv;
    gmtime_r(&tv.tv_sec, &tmv);
    char rand_hex[5];
    if (!random_hex_token(rand_hex, 2u)) snprintf(rand_hex, sizeof(rand_hex), "%04x", (unsigned)(now_mono_ns() & 0xffffu));
    char sid[64];
    snprintf(sid, sizeof(sid), "snap_%04d%02d%02d_%02d%02d%02d_%06ld_%s",
             tmv.tm_year + 1900, tmv.tm_mon + 1, tmv.tm_mday,
             tmv.tm_hour, tmv.tm_min, tmv.tm_sec, (long)tv.tv_usec, rand_hex);

    int snap_fd = ensure_dir_at_0700(snaps_fd, sid, err_out, err_cap);
    if (snap_fd < 0) { close(snaps_fd); state_lock_release(&lk); return false; }
    int snap_pb_fd = ensure_dir_at_0700(snap_fd, "playbooks", err_out, err_cap);
    if (snap_pb_fd < 0) { close(snap_fd); safe_rm_snap_dir_at(snaps_fd, sid); close(snaps_fd); state_lock_release(&lk); return false; }

    Buf manifest, raw;
    buf_init(&manifest);
    buf_init(&raw);
    char note_c[256];
    copy_single_line_utf8(note_c, sizeof(note_c), note ? note : "", note ? strlen(note) : 0u);
    buf_append_str(&manifest, "{\"id\":");
    buf_append_json_str(&manifest, sid, strlen(sid));
    buf_append_f(&manifest, ",\"ts\":%llu,\"note\":", (unsigned long long)now_unix_sec());
    buf_append_json_str(&manifest, note_c, strlen(note_c));
    buf_append_str(&manifest, ",\"files\":[");
    bool first = true;
    bool ok = true;

    const char *top_files[2] = { "failure_patterns.jsonl", "rlm_templates.json" };
    for (int i = 0; i < 2 && ok; i++) {
        int rr = safe_read_reg_at(lk.sdir_fd, top_files[i], &raw, REFINE_MAX_FILE_BYTES);
        if (rr == 1) {
            char hex[65];
            sha256_hex(raw.data ? raw.data : "", raw.len, hex);
            if (!atomic_write_dirfd_0600(snap_fd, top_files[i], raw.data ? raw.data : "", raw.len, err_out, err_cap)) {
                ok = false; break;
            }
            if (!first) buf_append_ch(&manifest, ',');
            first = false;
            buf_append_str(&manifest, "{\"rel\":");
            buf_append_json_str(&manifest, top_files[i], strlen(top_files[i]));
            buf_append_str(&manifest, ",\"sha256\":");
            buf_append_json_str(&manifest, hex, 64u);
            buf_append_f(&manifest, ",\"bytes\":%zu}", raw.len);
        } else if (rr < 0) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "failed reading %s for snapshot", top_files[i]);
            ok = false;
        }
    }

    /* Snapshot playbooks markdown files (B9: fail closed on symlink/non-dir/enum error, never leak FD) */
    if (ok) {
        errno = 0;
        int live_pb_fd = open_dir_at_nofollow_ro(lk.sdir_fd, "playbooks");
        if (live_pb_fd < 0) {
            if (errno != ENOENT) {
                if (err_out && err_cap) {
                    snprintf(err_out, err_cap, "refusing symlink/non-directory playbooks (%s)", strerror(errno));
                }
                ok = false;
            }
        } else {
            int dup_pb = fcntl(live_pb_fd, F_DUPFD_CLOEXEC, 3);
            DIR *pd = dup_pb >= 0 ? fdopendir(dup_pb) : NULL;
            if (!pd) {
                if (dup_pb >= 0) close(dup_pb);
                if (err_out && err_cap) snprintf(err_out, err_cap, "failed enumerating playbooks for snapshot");
                ok = false;
            } else {
                size_t pb_snapped = 0;
                struct dirent *de;
                while (ok && (de = readdir(pd)) != NULL) {
                    const char *nm = de->d_name;
                    size_t nl = strlen(nm);
                    if (nl < 4u || strcmp(nm + nl - 3u, ".md") != 0) continue;
                    char slug[64];
                    size_t sl = nl - 3u;
                    if (sl >= sizeof(slug)) continue;
                    memcpy(slug, nm, sl); slug[sl] = '\0';
                    if (!refine_valid_slug(slug)) continue;
                    if (pb_snapped >= REFINE_MAX_PLAYBOOKS) {
                        if (err_out && err_cap) snprintf(err_out, err_cap, "too many playbooks in state dir");
                        ok = false; break;
                    }
                    if (safe_read_reg_at(live_pb_fd, nm, &raw, 8192u) != 1) { ok = false; break; }
                    char hex[65], rel[128];
                    sha256_hex(raw.data ? raw.data : "", raw.len, hex);
                    snprintf(rel, sizeof(rel), "playbooks/%.60s.md", slug);
                    if (!atomic_write_dirfd_0600(snap_pb_fd, nm, raw.data ? raw.data : "", raw.len, err_out, err_cap)) {
                        ok = false; break;
                    }
                    if (!first) buf_append_ch(&manifest, ',');
                    first = false;
                    buf_append_str(&manifest, "{\"rel\":");
                    buf_append_json_str(&manifest, rel, strlen(rel));
                    buf_append_str(&manifest, ",\"sha256\":");
                    buf_append_json_str(&manifest, hex, 64u);
                    buf_append_f(&manifest, ",\"bytes\":%zu}", raw.len);
                    pb_snapped++;
                }
                closedir(pd);
            }
            close(live_pb_fd);
        }
    }

    buf_append_str(&manifest, "]}\n");
    if (ok && !atomic_write_dirfd_0600(snap_fd, "manifest.json", manifest.data, manifest.len, err_out, err_cap)) {
        ok = false;
    }
    close(snap_pb_fd);
    close(snap_fd);

    if (ok) {
        (void)atomic_write_dirfd_0600(lk.sdir_fd, "active_snapshot", sid, strlen(sid), NULL, 0);
        prune_old_snapshots_at(snaps_fd, sid);
        if (snap_id_out && snap_cap) copy_single_line_utf8(snap_id_out, snap_cap, sid, strlen(sid));
    } else {
        safe_rm_snap_dir_at(snaps_fd, sid);
    }

    close(snaps_fd);
    buf_free(&raw);
    buf_free(&manifest);
    state_lock_release(&lk);
    return ok;
}

static bool valid_snap_rel_path(const char *rel) {
    if (!rel || !rel[0]) return false;
    if (strcmp(rel, "failure_patterns.jsonl") == 0 || strcmp(rel, "rlm_templates.json") == 0) return true;
    if (strncmp(rel, "playbooks/", 10u) == 0) {
        const char *nm = rel + 10;
        size_t nl = strlen(nm);
        if (nl < 4u || strcmp(nm + nl - 3u, ".md") != 0 || strchr(nm, '/') != NULL) return false;
        char slug[64];
        size_t sl = nl - 3u;
        if (sl >= sizeof(slug)) return false;
        memcpy(slug, nm, sl); slug[sl] = '\0';
        return refine_valid_slug(slug);
    }
    return false;
}

typedef struct {
    char rel[128];
    bool is_playbook;
    char fname[64];
    Buf  data;
} SnapVerifiedFile;

bool refine_snapshot_rollback(const char *home_dir, bool frozen,
                              const char *snap_id_or_latest,
                              char *restored_id_out, size_t restored_cap,
                              char *err_out, size_t err_cap) {
    if (err_out && err_cap) err_out[0] = '\0';
    if (restored_id_out && restored_cap) restored_id_out[0] = '\0';
    if (refine_is_frozen(frozen, false)) { set_frozen_err(err_out, err_cap); return false; }

    StateLock lk;
    if (!state_lock_acquire(home_dir, &lk, err_out, err_cap)) return false;

    char target[64] = {0};
    if (!snap_id_or_latest || !snap_id_or_latest[0] || strcmp(snap_id_or_latest, "latest") == 0) {
        (void)count_snapshots_at(lk.sdir_fd, target, sizeof(target));
        if (!target[0]) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "no snapshots available for rollback");
            state_lock_release(&lk);
            return false;
        }
    } else {
        if (!refine_valid_snap_id(snap_id_or_latest)) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "invalid snapshot id: %s", snap_id_or_latest);
            state_lock_release(&lk);
            return false;
        }
        copy_single_line_utf8(target, sizeof(target), snap_id_or_latest, strlen(snap_id_or_latest));
    }

    int snaps_fd = open_dir_at_nofollow_ro(lk.sdir_fd, "snapshots");
    int snap_fd = snaps_fd >= 0 ? open_dir_at_nofollow_ro(snaps_fd, target) : -1;
    if (snaps_fd >= 0) close(snaps_fd);
    if (snap_fd < 0) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "snapshot '%s' not found", target);
        state_lock_release(&lk);
        return false;
    }

    Buf mbuf;
    buf_init(&mbuf);
    if (safe_read_reg_at(snap_fd, "manifest.json", &mbuf, REFINE_MAX_FILE_BYTES) != 1) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "cannot read snapshot manifest");
        buf_free(&mbuf); close(snap_fd); state_lock_release(&lk);
        return false;
    }
    Arena a;
    arena_init(&a, 32768u);
    const JsonVal *mv = json_parse(mbuf.data, mbuf.len, &a, NULL);
    const JsonVal *files = (mv && mv->type == JSON_OBJ) ? json_get(mv, "files") : NULL;
    size_t max_files = REFINE_MAX_PLAYBOOKS + 2u;
    if (!files || files->type != JSON_ARR || json_arr_len(files) > max_files) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "malformed or oversized snapshot manifest");
        arena_free(&a); buf_free(&mbuf); close(snap_fd); state_lock_release(&lk);
        return false;
    }

    size_t nf = json_arr_len(files);
    SnapVerifiedFile *vfiles = nf > 0 ? (SnapVerifiedFile *)calloc(nf, sizeof(SnapVerifiedFile)) : NULL;
    if (nf > 0 && !vfiles) {
        arena_free(&a); buf_free(&mbuf); close(snap_fd); state_lock_release(&lk);
        return false;
    }

    /* Phase 1: Buffer & SHA-256-verify EVERY snapshot file once in memory; reject duplicates (B3). */
    int snap_pb_fd = open_dir_at_nofollow_ro(snap_fd, "playbooks");
    bool has_pat = false, has_tpl = false;
    bool v_ok = true;
    for (size_t i = 0; i < nf; i++) {
        buf_init(&vfiles[i].data);
    }
    for (size_t i = 0; i < nf && v_ok; i++) {
        const JsonVal *fi = json_arr_get(files, i);
        const char *rel = json_get_str(fi, "rel", "");
        const char *exp_sha = json_get_str(fi, "sha256", "");
        if (!valid_snap_rel_path(rel) || strlen(exp_sha) != 64u) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "tampered snapshot manifest entry '%s'", rel);
            v_ok = false; break;
        }
        for (size_t j = 0; j < i; j++) {
            if (strcmp(vfiles[j].rel, rel) == 0) {
                if (err_out && err_cap) snprintf(err_out, err_cap, "duplicate snapshot manifest entry '%s'", rel);
                v_ok = false; break;
            }
        }
        if (!v_ok) break;
        copy_single_line_utf8(vfiles[i].rel, sizeof(vfiles[i].rel), rel, strlen(rel));
        if (strncmp(rel, "playbooks/", 10u) == 0) {
            vfiles[i].is_playbook = true;
            copy_single_line_utf8(vfiles[i].fname, sizeof(vfiles[i].fname), rel + 10, strlen(rel + 10));
            if (snap_pb_fd < 0 || safe_read_reg_at(snap_pb_fd, vfiles[i].fname, &vfiles[i].data, 8192u) != 1) {
                if (err_out && err_cap) snprintf(err_out, err_cap, "missing snapshot playbook '%s'", rel);
                v_ok = false; break;
            }
        } else {
            vfiles[i].is_playbook = false;
            copy_single_line_utf8(vfiles[i].fname, sizeof(vfiles[i].fname), rel, strlen(rel));
            if (safe_read_reg_at(snap_fd, vfiles[i].fname, &vfiles[i].data, REFINE_MAX_FILE_BYTES) != 1) {
                if (err_out && err_cap) snprintf(err_out, err_cap, "missing snapshot file '%s'", rel);
                v_ok = false; break;
            }
            if (strcmp(rel, "failure_patterns.jsonl") == 0) has_pat = true;
            if (strcmp(rel, "rlm_templates.json") == 0) has_tpl = true;
        }
        char got_sha[65];
        sha256_hex(vfiles[i].data.data ? vfiles[i].data.data : "", vfiles[i].data.len, got_sha);
        if (!const_time_eq(got_sha, exp_sha, 64u)) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "SHA-256 mismatch restoring '%s'", rel);
            v_ok = false; break;
        }
    }
    if (snap_pb_fd >= 0) close(snap_pb_fd);
    close(snap_fd);
    arena_free(&a);
    buf_free(&mbuf);

    if (!v_ok) {
        for (size_t i = 0; i < nf; i++) buf_free(&vfiles[i].data);
        free(vfiles);
        state_lock_release(&lk);
        return false;
    }

    /* Phase 2: Pre-validate ALL live destination targets BEFORE mutating anything (B3). */
    int live_pb_fd = ensure_dir_at_0700(lk.sdir_fd, "playbooks", err_out, err_cap);
    if (live_pb_fd < 0) {
        for (size_t i = 0; i < nf; i++) buf_free(&vfiles[i].data);
        free(vfiles);
        state_lock_release(&lk);
        return false;
    }
    for (size_t i = 0; i < nf && v_ok; i++) {
        int dfd = vfiles[i].is_playbook ? live_pb_fd : lk.sdir_fd;
        struct stat st;
        if (fstatat(dfd, vfiles[i].fname, &st, AT_SYMLINK_NOFOLLOW) == 0) {
            if (!S_ISREG(st.st_mode) || st.st_uid != geteuid()) {
                if (err_out && err_cap) snprintf(err_out, err_cap, "refusing symlink/non-regular destination '%s'", vfiles[i].rel);
                v_ok = false;
            }
        } else if (errno != ENOENT) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "destination check failed for '%s'", vfiles[i].rel);
            v_ok = false;
        }
    }

    /* Phase 3: Atomically write all SHA-256-verified in-memory buffers FIRST, then remove obsolete files (B3). */
    for (size_t i = 0; i < nf && v_ok; i++) {
        int dfd = vfiles[i].is_playbook ? live_pb_fd : lk.sdir_fd;
        if (!atomic_write_dirfd_0600(dfd, vfiles[i].fname,
                                     vfiles[i].data.data ? vfiles[i].data.data : "",
                                     vfiles[i].data.len, err_out, err_cap)) {
            v_ok = false;
        }
    }

    if (v_ok) {
        /* Remove only playbooks NOT present in the restored snapshot. */
        int dup_lpb = fcntl(live_pb_fd, F_DUPFD_CLOEXEC, 3);
        DIR *pd = dup_lpb >= 0 ? fdopendir(dup_lpb) : NULL;
        if (!pd && dup_lpb >= 0) close(dup_lpb);
        if (pd) {
            struct dirent *de;
            while ((de = readdir(pd)) != NULL) {
                size_t nl = strlen(de->d_name);
                if (nl < 4u || strcmp(de->d_name + nl - 3u, ".md") != 0) continue;
                bool keep = false;
                for (size_t i = 0; i < nf; i++) {
                    if (vfiles[i].is_playbook && strcmp(vfiles[i].fname, de->d_name) == 0) {
                        keep = true; break;
                    }
                }
                if (!keep) (void)unlinkat(live_pb_fd, de->d_name, 0);
            }
            closedir(pd);
        }
        if (!has_pat) (void)unlinkat(lk.sdir_fd, "failure_patterns.jsonl", 0);
        if (!has_tpl) (void)unlinkat(lk.sdir_fd, "rlm_templates.json", 0);
        (void)fsync(live_pb_fd);
        (void)atomic_write_dirfd_0600(lk.sdir_fd, "active_snapshot", target, strlen(target), NULL, 0);
        if (restored_id_out && restored_cap) copy_single_line_utf8(restored_id_out, restored_cap, target, strlen(target));
    }

    close(live_pb_fd);
    for (size_t i = 0; i < nf; i++) buf_free(&vfiles[i].data);
    free(vfiles);
    state_lock_release(&lk);
    return v_ok;
}

/* ---- Deterministic trace analyzer & proposal parser (dirfd-pinned, Note 7) ---- */

typedef struct {
    size_t files_scanned;
    size_t passed_n;
    size_t failed_n;
    size_t verify_rejects;
    size_t repl_errors;
    size_t timeouts;
    size_t shell_errors;
    Buf    fail_snippets;
} TraceStats;

static void scan_trace_text(const char *label, const char *data, size_t len, TraceStats *ts) {
    ts->files_scanned++;
    if (!data || !len) return;
    bool has_done = strstr(data, "[GOAL DONE]") != NULL || strstr(data, "\"type\":\"goal_verified\"") != NULL ||
                    strstr(data, "\"passed\":true") != NULL || strstr(data, "\"reward\": 1") != NULL ||
                    strstr(data, "\"reward\":1") != NULL;
    bool has_fail = strstr(data, "[GOAL BLOCKED]") != NULL || strstr(data, "\"passed\":false") != NULL ||
                    strstr(data, "\"reward\": 0") != NULL || strstr(data, "\"reward\":0") != NULL ||
                    strstr(data, "RLM verifier FAILED") != NULL || strstr(data, "goal_done REJECTED") != NULL;
    if (has_done && !strstr(data, "\"passed\":false") && !strstr(data, "\"reward\": 0") && !strstr(data, "\"reward\":0")) {
        ts->passed_n++;
    } else {
        ts->failed_n++;
        has_fail = true;
    }

    const char *p = data;
    while ((p = strstr(p, "RLM verifier FAILED")) != NULL) { ts->verify_rejects++; p += 19; }
    p = data;
    while ((p = strstr(p, "goal_done REJECTED")) != NULL) { ts->verify_rejects++; p += 18; }
    p = data;
    while ((p = strstr(p, "Traceback (most recent call last)")) != NULL) { ts->repl_errors++; p += 12; }
    p = data;
    while ((p = strstr(p, "timed out")) != NULL) { ts->timeouts++; p += 9; }
    p = data;
    while ((p = strstr(p, "exit=")) != NULL) {
        if (p[5] != '0' && isdigit((unsigned char)p[5])) ts->shell_errors++;
        p += 5;
    }

    if (has_fail && ts->fail_snippets.len < 3000u) {
        const char *hit = strstr(data, "goal_done REJECTED");
        if (!hit) hit = strstr(data, "Traceback");
        if (!hit) hit = strstr(data, "error:");
        if (!hit) hit = data;
        size_t avail = (size_t)((data + len) - hit);
        if (avail > 360u) avail = 360u;
        char snip[384];
        copy_single_line_utf8(snip, sizeof(snip), hit, avail);
        buf_append_f(&ts->fail_snippets, "- [%s] %s\n", label, snip);
    }
}

static void scan_trace_dirfd(int dfd, int depth, TraceStats *ts) {
    if (depth > 4 || ts->files_scanned >= 256u) return;
    int dupfd = fcntl(dfd, F_DUPFD_CLOEXEC, 3);
    if (dupfd < 0) return;
    DIR *d = fdopendir(dupfd);
    if (!d) { close(dupfd); return; }
    struct dirent *de;
    Buf b;
    buf_init(&b);
    while ((de = readdir(d)) != NULL && ts->files_scanned < 256u) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        struct stat st;
        if (fstatat(dfd, de->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0) continue;
        if (S_ISREG(st.st_mode)) {
            if (safe_read_reg_at(dfd, de->d_name, &b, REFINE_MAX_FILE_BYTES) == 1) {
                scan_trace_text(de->d_name, b.data ? b.data : "", b.len, ts);
            }
        } else if (S_ISDIR(st.st_mode)) {
            int sub = open_dir_at_nofollow_ro(dfd, de->d_name);
            if (sub >= 0) {
                scan_trace_dirfd(sub, depth + 1, ts);
                close(sub);
            }
        }
    }
    buf_free(&b);
    closedir(d);
}

bool refine_analyze_traces(const char *trace_path, Buf *digest_out,
                           char *err_out, size_t err_cap) {
    if (err_out && err_cap) err_out[0] = '\0';
    if (!trace_path || !trace_path[0] || !digest_out) return false;
    buf_clear(digest_out);
    struct stat st;
    if (lstat(trace_path, &st) != 0 || !(S_ISREG(st.st_mode) || S_ISDIR(st.st_mode))) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "trace path not found or symlink: %s", trace_path);
        return false;
    }
    TraceStats ts;
    memset(&ts, 0, sizeof(ts));
    buf_init(&ts.fail_snippets);
    if (S_ISREG(st.st_mode)) {
        Buf b; buf_init(&b);
        if (safe_read_reg(trace_path, &b, REFINE_MAX_FILE_BYTES, NULL)) {
            const char *base = strrchr(trace_path, '/');
            scan_trace_text(base ? base + 1 : trace_path, b.data ? b.data : "", b.len, &ts);
        }
        buf_free(&b);
    } else {
        int dfd = open_dir_nofollow_ro(trace_path);
        if (dfd >= 0) {
            scan_trace_dirfd(dfd, 0, &ts);
            close(dfd);
        }
    }
    if (ts.files_scanned == 0) {
        buf_free(&ts.fail_snippets);
        if (err_out && err_cap) snprintf(err_out, err_cap, "no readable trace files under %s", trace_path);
        return false;
    }
    buf_append_f(digest_out,
                 "[TRACE DIGEST]\n"
                 "files=%zu passed=%zu failed=%zu verify_rejects=%zu repl_errors=%zu shell_errors=%zu timeouts=%zu\n",
                 ts.files_scanned, ts.passed_n, ts.failed_n,
                 ts.verify_rejects, ts.repl_errors, ts.shell_errors, ts.timeouts);
    if (ts.fail_snippets.len > 0) {
        buf_append_str(digest_out, "Failure excerpts:\n");
        buf_append(digest_out, ts.fail_snippets.data, ts.fail_snippets.len);
    }
    buf_free(&ts.fail_snippets);
    return true;
}

bool refine_parse_proposal_json(const char *llm_text, RefineProposal *out,
                                char *err_out, size_t err_cap) {
    if (err_out && err_cap) err_out[0] = '\0';
    if (!llm_text || !out) return false;
    memset(out, 0, sizeof(*out));

    const char *start = strchr(llm_text, '{');
    const char *end = strrchr(llm_text, '}');
    if (!start || !end || end <= start) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "proposal response did not contain a JSON object");
        return false;
    }

    Arena a;
    arena_init(&a, 16384u);
    const char *jerr = NULL;
    const JsonVal *v = json_parse(start, (size_t)(end - start + 1), &a, &jerr);
    if (!v || v->type != JSON_OBJ) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "invalid proposal JSON (%s)", jerr ? jerr : "parse error");
        arena_free(&a);
        return false;
    }

    const char *kind = json_get_str(v, "kind", "");
    const char *rat  = json_get_str(v, "rationale", "");
    copy_single_line_utf8(out->rationale, sizeof(out->rationale), rat, strlen(rat));

    bool ok = false;
    if (strcmp(kind, "playbook") == 0) {
        const char *slug = json_get_str(v, "slug", "");
        const char *kw   = json_get_str(v, "keywords", "");
        const char *body = json_get_str(v, "body", "");
        if (!refine_valid_slug(slug) || !body[0]) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "playbook proposal requires valid slug and body");
        } else if (strlen(body) > REFINE_MAX_PLAYBOOK_BYTES ||
                   est_tokens_conservative(strlen(body)) > REFINE_PROPOSAL_MAX_TOK) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "proposed playbook exceeds %u-token minimal diff cap", (unsigned)REFINE_PROPOSAL_MAX_TOK);
        } else {
            out->kind = REFINE_PROP_PLAYBOOK;
            copy_single_line_utf8(out->slug, sizeof(out->slug), slug, strlen(slug));
            copy_single_line_utf8(out->keywords, sizeof(out->keywords), kw[0] ? kw : slug, kw[0] ? strlen(kw) : strlen(slug));
            snprintf(out->body, sizeof(out->body), "%s", body);
            ok = true;
        }
    } else if (strcmp(kind, "pattern") == 0) {
        const char *dom = json_get_str(v, "domain", "general");
        const char *pat = json_get_str(v, "pattern", "");
        const char *cau = json_get_str(v, "cause", "");
        const char *rem = json_get_str(v, "remedy", "");
        if (!pat[0] || !rem[0]) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "pattern proposal requires pattern and remedy");
        } else if (est_tokens_conservative(strlen(pat) + strlen(cau) + strlen(rem)) > REFINE_PROPOSAL_MAX_TOK) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "proposed pattern exceeds %u-token minimal diff cap", (unsigned)REFINE_PROPOSAL_MAX_TOK);
        } else {
            out->kind = REFINE_PROP_PATTERN;
            copy_single_line_utf8(out->domain, sizeof(out->domain), dom, strlen(dom));
            copy_single_line_utf8(out->pattern, sizeof(out->pattern), pat, strlen(pat));
            copy_single_line_utf8(out->cause, sizeof(out->cause), cau, strlen(cau));
            copy_single_line_utf8(out->remedy, sizeof(out->remedy), rem, strlen(rem));
            ok = true;
        }
    } else if (strcmp(kind, "template") == 0) {
        const char *nm   = json_get_str(v, "name", "");
        const char *dom  = json_get_str(v, "domain", "general");
        const char *kw   = json_get_str(v, "keywords", "");
        const char *snip = json_get_str(v, "snippet", "");
        if (!nm[0] || !snip[0]) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "template proposal requires name and snippet");
        } else if (strlen(snip) > REFINE_MAX_TEMPLATE_BYTES ||
                   est_tokens_conservative(strlen(snip)) > REFINE_PROPOSAL_MAX_TOK) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "proposed template exceeds %u-token minimal diff cap", (unsigned)REFINE_PROPOSAL_MAX_TOK);
        } else {
            out->kind = REFINE_PROP_TEMPLATE;
            copy_single_line_utf8(out->name, sizeof(out->name), nm, strlen(nm));
            copy_single_line_utf8(out->domain, sizeof(out->domain), dom, strlen(dom));
            copy_single_line_utf8(out->keywords, sizeof(out->keywords), kw[0] ? kw : nm, kw[0] ? strlen(kw) : strlen(nm));
            snprintf(out->body, sizeof(out->body), "%s", snip);
            ok = true;
        }
    } else {
        if (err_out && err_cap) snprintf(err_out, err_cap, "proposal kind must be playbook|pattern|template (got '%s')", kind);
    }

    arena_free(&a);
    return ok;
}

bool refine_apply_proposal(const char *home_dir, bool frozen,
                           const RefineProposal *prop,
                           char *err_out, size_t err_cap) {
    if (!prop) return false;
    switch (prop->kind) {
        case REFINE_PROP_PLAYBOOK:
            return refine_upsert_playbook(home_dir, frozen, prop->slug, prop->keywords,
                                          "refine", prop->body, err_out, err_cap);
        case REFINE_PROP_PATTERN:
            return refine_upsert_pattern(home_dir, frozen, prop->domain, prop->pattern,
                                         prop->cause, prop->remedy, err_out, err_cap);
        case REFINE_PROP_TEMPLATE:
            return refine_upsert_template(home_dir, frozen, prop->name, prop->domain,
                                          prop->keywords, prop->body, err_out, err_cap);
        default:
            if (err_out && err_cap) snprintf(err_out, err_cap, "empty proposal");
            return false;
    }
}

/* Verifiable promotion gate: strict suite parity, zero regressions, no 0/N token-cheat (B6). */
bool refine_gate_should_promote(const RefineEvalReport *before,
                                const RefineEvalReport *after,
                                size_t *regressions_out,
                                char *reason_out, size_t reason_cap) {
    size_t regs = 0;
    size_t wins = 0;
    if (regressions_out) *regressions_out = 0;
    if (!before || !after || before->total == 0 || after->total == 0 ||
        before->total != after->total ||
        before->task_len != before->total || after->task_len != after->total ||
        !before->tasks || !after->tasks) {
        if (reason_out && reason_cap) {
            snprintf(reason_out, reason_cap, "REJECTED: mismatched or incomplete evaluation report");
        }
        return false;
    }
    for (size_t i = 0; i < before->task_len; i++) {
        bool found = false;
        for (size_t j = 0; j < after->task_len; j++) {
            if (strcmp(before->tasks[i].id, after->tasks[j].id) == 0) {
                found = true;
                if (before->tasks[i].passed && !after->tasks[j].passed) regs++;
                else if (!before->tasks[i].passed && after->tasks[j].passed) wins++;
                break;
            }
        }
        if (!found && before->tasks[i].passed) regs++;
    }
    if (regressions_out) *regressions_out = regs;
    if (regs > 0) {
        if (reason_out && reason_cap) {
            snprintf(reason_out, reason_cap, "REJECTED: %zu regression(s) on previously passing tasks (wins=%zu)", regs, wins);
        }
        return false;
    }
    if (after->passed > before->passed) {
        if (reason_out && reason_cap) {
            snprintf(reason_out, reason_cap, "PROMOTED: pass rate improved %zu/%zu -> %zu/%zu (+%zu wins, 0 regressions)",
                     before->passed, before->total, after->passed, after->total, wins);
        }
        return true;
    }
    if (after->passed == before->passed && after->passed > 0 &&
        before->total_tokens > 0 && after->total_tokens > 0 &&
        after->total_tokens < before->total_tokens) {
        uint64_t saved = before->total_tokens - after->total_tokens;
        uint64_t need5 = (before->total_tokens + 19ULL) / 20ULL;
        if (saved >= need5) {
            if (reason_out && reason_cap) {
                snprintf(reason_out, reason_cap, "PROMOTED: equal pass rate (%zu/%zu, 0 regressions) with >=5%% fewer tokens (%llu -> %llu)",
                         after->passed, after->total,
                         (unsigned long long)before->total_tokens, (unsigned long long)after->total_tokens);
            }
            return true;
        }
    }
    if (reason_out && reason_cap) {
        snprintf(reason_out, reason_cap, "REJECTED: no verified improvement (%zu/%zu -> %zu/%zu, tokens %llu -> %llu)",
                 before->passed, before->total, after->passed, after->total,
                 (unsigned long long)before->total_tokens, (unsigned long long)after->total_tokens);
    }
    return false;
}

/* ---- Native /eval suite & report I/O (Note 6 hardened) ---- */

void refine_eval_report_init(RefineEvalReport *rep) {
    if (rep) memset(rep, 0, sizeof(*rep));
}

void refine_eval_report_free(RefineEvalReport *rep) {
    if (!rep) return;
    free(rep->tasks);
    memset(rep, 0, sizeof(*rep));
}

bool refine_eval_load_suite(const char *path, RefineEvalTask **tasks_out,
                            size_t *ntasks_out, char *err_out, size_t err_cap) {
    if (err_out && err_cap) err_out[0] = '\0';
    if (!path || !tasks_out || !ntasks_out) return false;
    *tasks_out = NULL;
    *ntasks_out = 0;

    Buf raw;
    buf_init(&raw);
    if (!safe_read_reg(path, &raw, REFINE_MAX_FILE_BYTES, NULL)) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "cannot read suite file: %s", path);
        buf_free(&raw);
        return false;
    }
    Arena a;
    arena_init(&a, 32768u);
    const char *jerr = NULL;
    const JsonVal *root = json_parse(raw.data ? raw.data : "", raw.len, &a, &jerr);
    const JsonVal *arr = (root && root->type == JSON_OBJ) ? json_get(root, "tasks") : root;
    if (!arr || arr->type != JSON_ARR || json_arr_len(arr) == 0) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "suite JSON must contain non-empty 'tasks' array (%s)", jerr ? jerr : "invalid");
        arena_free(&a); buf_free(&raw);
        return false;
    }
    size_t n = json_arr_len(arr);
    if (n > REFINE_MAX_EVAL_TASKS) n = REFINE_MAX_EVAL_TASKS;
    RefineEvalTask *tasks = (RefineEvalTask *)calloc(n, sizeof(RefineEvalTask));
    if (!tasks) { arena_free(&a); buf_free(&raw); return false; }

    size_t valid = 0;
    for (size_t i = 0; i < n; i++) {
        const JsonVal *it = json_arr_get(arr, i);
        if (!it || it->type != JSON_OBJ) continue;
        const char *id = json_get_str(it, "id", "");
        const char *pr = json_get_str(it, "prompt", "");
        const char *su = json_get_str(it, "setup_cmd", "");
        const char *vc = json_get_str(it, "verify_cmd", "");
        if (!id[0] || !pr[0] || !vc[0]) continue;
        /* Fail closed if prompt/setup_cmd/verify_cmd would silently truncate (Note 6). */
        if (strlen(pr) >= sizeof(tasks[0].prompt) ||
            strlen(su) >= sizeof(tasks[0].setup_cmd) ||
            strlen(vc) >= sizeof(tasks[0].verify_cmd)) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "task '%s' command/prompt exceeds buffer limit", id);
            free(tasks); arena_free(&a); buf_free(&raw);
            return false;
        }
        RefineEvalTask *t = &tasks[valid++];
        copy_single_line_utf8(t->id, sizeof(t->id), id, strlen(id));
        memcpy(t->prompt, pr, strlen(pr) + 1u);
        memcpy(t->setup_cmd, su, strlen(su) + 1u);
        memcpy(t->verify_cmd, vc, strlen(vc) + 1u);
        t->timeout_sec = (int)json_get_i64(it, "timeout_sec", 120);
        if (t->timeout_sec < 10) t->timeout_sec = 10;
        if (t->timeout_sec > 3600) t->timeout_sec = 3600;
        t->max_iters = (int)json_get_i64(it, "max_iters", 4);
        if (t->max_iters < 1) t->max_iters = 1;
        t->max_steps = (int)json_get_i64(it, "max_steps", 20);
        if (t->max_steps < 1) t->max_steps = 1;
    }
    arena_free(&a);
    buf_free(&raw);
    if (valid == 0) {
        free(tasks);
        if (err_out && err_cap) snprintf(err_out, err_cap, "no valid tasks (need id, prompt, verify_cmd)");
        return false;
    }
    *tasks_out = tasks;
    *ntasks_out = valid;
    return true;
}

static void serialize_eval_report(const RefineEvalReport *rep, Buf *out) {
    buf_append_str(out, "{\"run_id\":");
    buf_append_json_str(out, rep->run_id, strlen(rep->run_id));
    buf_append_str(out, ",\"suite\":");
    buf_append_json_str(out, rep->suite, strlen(rep->suite));
    buf_append_str(out, ",\"mode\":");
    buf_append_json_str(out, rep->mode, strlen(rep->mode));
    buf_append_str(out, ",\"snap_id\":");
    buf_append_json_str(out, rep->snap_id, strlen(rep->snap_id));
    double rate = rep->total > 0 ? (100.0 * (double)rep->passed / (double)rep->total) : 0.0;
    buf_append_f(out, ",\"ts\":%llu,\"passed\":%zu,\"total\":%zu,\"pass_rate\":%.2f,"
                      "\"total_tokens\":%llu,\"total_wall_ms\":%llu,\"verify_rejects\":%u,\"tasks\":[",
                 (unsigned long long)rep->ts, rep->passed, rep->total, rate,
                 (unsigned long long)rep->total_tokens, (unsigned long long)rep->total_wall_ms,
                 rep->total_verify_rejects);
    for (size_t i = 0; i < rep->task_len; i++) {
        const RefineEvalTaskRes *tr = &rep->tasks[i];
        if (i > 0) buf_append_ch(out, ',');
        buf_append_str(out, "{\"id\":");
        buf_append_json_str(out, tr->id, strlen(tr->id));
        buf_append_f(out, ",\"passed\":%s,\"timed_out\":%s,\"iters\":%u,\"rlm_cells\":%u,"
                          "\"verify_rejects\":%u,\"total_tokens\":%llu,\"wall_ms\":%llu,\"summary\":",
                     tr->passed ? "true" : "false", tr->timed_out ? "true" : "false",
                     tr->iters, tr->rlm_cells, tr->verify_rejects,
                     (unsigned long long)tr->total_tokens, (unsigned long long)tr->wall_ms);
        buf_append_json_str(out, tr->summary, strlen(tr->summary));
        buf_append_ch(out, '}');
    }
    buf_append_str(out, "]}");
}

bool refine_eval_save_report(const char *path, const RefineEvalReport *rep,
                             char *err_out, size_t err_cap) {
    if (!path || !rep) return false;
    Buf out;
    buf_init(&out);
    serialize_eval_report(rep, &out);
    buf_append_ch(&out, '\n');
    bool ok = safe_write_path_0600(path, out.data, out.len, err_out, err_cap);
    buf_free(&out);
    return ok;
}

bool refine_eval_load_report(const char *path, RefineEvalReport *rep_out,
                             char *err_out, size_t err_cap) {
    if (err_out && err_cap) err_out[0] = '\0';
    if (!path || !rep_out) return false;
    refine_eval_report_init(rep_out);
    Buf raw;
    buf_init(&raw);
    if (!safe_read_reg(path, &raw, REFINE_MAX_FILE_BYTES, NULL)) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "cannot read eval report: %s", path);
        buf_free(&raw);
        return false;
    }
    Arena a;
    arena_init(&a, 32768u);
    const JsonVal *v = json_parse(raw.data ? raw.data : "", raw.len, &a, NULL);
    if (!v || v->type != JSON_OBJ) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "invalid eval report JSON");
        arena_free(&a); buf_free(&raw);
        return false;
    }
    const char *rid = json_get_str(v, "run_id", "");
    const char *sui = json_get_str(v, "suite", "");
    const char *mod = json_get_str(v, "mode", "");
    const char *snp = json_get_str(v, "snap_id", "");
    copy_single_line_utf8(rep_out->run_id, sizeof(rep_out->run_id), rid, strlen(rid));
    copy_single_line_utf8(rep_out->suite, sizeof(rep_out->suite), sui, strlen(sui));
    copy_single_line_utf8(rep_out->mode, sizeof(rep_out->mode), mod, strlen(mod));
    copy_single_line_utf8(rep_out->snap_id, sizeof(rep_out->snap_id), snp, strlen(snp));
    int64_t ts = json_get_i64(v, "ts", 0);
    int64_t pa = json_get_i64(v, "passed", 0);
    int64_t to = json_get_i64(v, "total", 0);
    int64_t tk = json_get_i64(v, "total_tokens", 0);
    int64_t wm = json_get_i64(v, "total_wall_ms", 0);
    int64_t vr = json_get_i64(v, "verify_rejects", 0);
    if (ts < 0 || pa < 0 || to < 0 || tk < 0 || wm < 0 || vr < 0) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "negative metric in eval report");
        arena_free(&a); buf_free(&raw);
        return false;
    }
    rep_out->ts = (uint64_t)ts;
    rep_out->passed = (size_t)pa;
    rep_out->total = (size_t)to;
    rep_out->total_tokens = (uint64_t)tk;
    rep_out->total_wall_ms = (uint64_t)wm;
    rep_out->total_verify_rejects = (uint32_t)vr;
    const JsonVal *tarr = json_get(v, "tasks");
    if (tarr && tarr->type == JSON_ARR) {
        size_t n = json_arr_len(tarr);
        if (n > REFINE_MAX_EVAL_TASKS) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "eval report exceeds %u tasks", (unsigned)REFINE_MAX_EVAL_TASKS);
            arena_free(&a); buf_free(&raw);
            return false;
        }
        if (n > 0) {
            rep_out->tasks = (RefineEvalTaskRes *)calloc(n, sizeof(RefineEvalTaskRes));
            if (!rep_out->tasks) {
                if (err_out && err_cap) snprintf(err_out, err_cap, "oom loading eval report tasks");
                arena_free(&a); buf_free(&raw);
                return false;
            }
            for (size_t i = 0; i < n; i++) {
                const JsonVal *ti = json_arr_get(tarr, i);
                if (!ti || ti->type != JSON_OBJ) continue;
                RefineEvalTaskRes *tr = &rep_out->tasks[rep_out->task_len++];
                const char *tid = json_get_str(ti, "id", "");
                const char *tsm = json_get_str(ti, "summary", "");
                copy_single_line_utf8(tr->id, sizeof(tr->id), tid, strlen(tid));
                copy_single_line_utf8(tr->summary, sizeof(tr->summary), tsm, strlen(tsm));
                tr->passed = json_get_bool(ti, "passed", false);
                tr->timed_out = json_get_bool(ti, "timed_out", false);
                int64_t ti_it = json_get_i64(ti, "iters", 0);
                int64_t ti_rc = json_get_i64(ti, "rlm_cells", 0);
                int64_t ti_vr = json_get_i64(ti, "verify_rejects", 0);
                int64_t ti_tk = json_get_i64(ti, "total_tokens", 0);
                int64_t ti_wm = json_get_i64(ti, "wall_ms", 0);
                tr->iters = ti_it > 0 ? (uint32_t)ti_it : 0u;
                tr->rlm_cells = ti_rc > 0 ? (uint32_t)ti_rc : 0u;
                tr->verify_rejects = ti_vr > 0 ? (uint32_t)ti_vr : 0u;
                tr->total_tokens = ti_tk > 0 ? (uint64_t)ti_tk : 0ULL;
                tr->wall_ms = ti_wm > 0 ? (uint64_t)ti_wm : 0ULL;
            }
        }
    }
    arena_free(&a);
    buf_free(&raw);
    return true;
}

bool refine_eval_append_ledger(const char *home_dir, bool frozen,
                               const RefineEvalReport *rep,
                               char *err_out, size_t err_cap) {
    if (err_out && err_cap) err_out[0] = '\0';
    if (refine_is_frozen(frozen, false)) { set_frozen_err(err_out, err_cap); return false; }
    StateLock lk;
    if (!state_lock_acquire(home_dir, &lk, err_out, err_cap)) return false;

    bool ok = false;
    /* O_NONBLOCK prevents FIFO deadlock while holding state.lock (B5). */
    int fd = openat(lk.sdir_fd, "eval_runs.jsonl",
                    O_CREAT | O_WRONLY | O_APPEND | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0600);
    if (fd < 0) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "refusing symlink/FIFO/unwritable eval_runs.jsonl (%s)", strerror(errno));
    } else {
        struct stat st;
        if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != geteuid()) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "eval_runs.jsonl is not a user-owned regular file");
        } else {
            (void)fchmod(fd, 0600);
            Buf line;
            buf_init(&line);
            serialize_eval_report(rep, &line);
            buf_append_ch(&line, '\n');
            ok = write_all_fd(fd, line.data, line.len) && (fsync(fd) == 0);
            if (!ok && err_out && err_cap) snprintf(err_out, err_cap, "failed appending eval_runs.jsonl");
            buf_free(&line);
        }
        close(fd);
    }
    state_lock_release(&lk);
    return ok;
}

void refine_eval_format_compare(const RefineEvalReport *a,
                                const RefineEvalReport *b, Buf *out) {
    if (!a || !b || !out) return;
    double ra = a->total > 0 ? (100.0 * (double)a->passed / (double)a->total) : 0.0;
    double rb = b->total > 0 ? (100.0 * (double)b->passed / (double)b->total) : 0.0;
    size_t regs = 0;
    char greason[256] = {0};
    bool promote = refine_gate_should_promote(a, b, &regs, greason, sizeof(greason));
    buf_append_f(out,
                 "Eval Compare: %s (%s) -> %s (%s)\n"
                 "  Pass rate : %zu/%zu (%.1f%%) -> %zu/%zu (%.1f%%) [delta %+.1f pts]\n"
                 "  Tokens    : %llu -> %llu\n"
                 "  Wall time : %llu ms -> %llu ms\n"
                 "  Gate      : %s (%s)\n",
                 a->run_id[0] ? a->run_id : "A", a->mode,
                 b->run_id[0] ? b->run_id : "B", b->mode,
                 a->passed, a->total, ra, b->passed, b->total, rb, rb - ra,
                 (unsigned long long)a->total_tokens, (unsigned long long)b->total_tokens,
                 (unsigned long long)a->total_wall_ms, (unsigned long long)b->total_wall_ms,
                 promote ? "PROMOTE" : "REJECT", greason);
    for (size_t i = 0; i < b->task_len; i++) {
        const char *status = b->tasks[i].passed ? "PASS" : "FAIL";
        const char *delta = "";
        for (size_t j = 0; j < a->task_len; j++) {
            if (strcmp(a->tasks[j].id, b->tasks[i].id) == 0) {
                if (!a->tasks[j].passed && b->tasks[i].passed) delta = " [WIN]";
                else if (a->tasks[j].passed && !b->tasks[i].passed) delta = " [REGRESSION]";
                break;
            }
        }
        buf_append_f(out, "  - %-28s %s%s (iters=%u rlm=%u tok=%llu %llums)\n",
                     b->tasks[i].id, status, delta,
                     b->tasks[i].iters, b->tasks[i].rlm_cells,
                     (unsigned long long)b->tasks[i].total_tokens,
                     (unsigned long long)b->tasks[i].wall_ms);
    }
}

/* ---- Contamination-free verified trajectory exporter (structural goal_verified gate, B7) ---- */

static void export_session_buf(const char *label, const Buf *raw, Buf *out, size_t *count_out) {
    if (!raw || raw->len == 0) return;
    Buf rec;
    buf_init(&rec);
    buf_append_str(&rec, "{\"source\":");
    buf_append_json_str(&rec, label, strlen(label));
    buf_append_str(&rec, ",\"messages\":[");
    size_t nmsg = 0;
    bool saw_goal_verified = false;
    Arena a;
    arena_init(&a, 16384u);
    const char *p = raw->data;
    const char *end = p + raw->len;
    while (p < end) {
        const char *nl = (const char *)memchr(p, '\n', (size_t)(end - p));
        size_t ll = nl ? (size_t)(nl - p) : (size_t)(end - p);
        if (ll > 2u) {
            arena_reset(&a);
            const JsonVal *v = json_parse(p, ll, &a, NULL);
            if (v && v->type == JSON_OBJ) {
                const char *tp = json_get_str(v, "type", "");
                if (strcmp(tp, "goal_verified") == 0) {
                    saw_goal_verified = true;
                } else if (strcmp(tp, "turn") == 0) {
                    const char *role = NULL;
                    const JsonVal *rv = json_get(v, "role");
                    if (rv && rv->type == JSON_STR) {
                        const char *rs = rv->u.str.ptr;
                        if (strcmp(rs, "user") == 0 || strcmp(rs, "assistant") == 0 || strcmp(rs, "tool") == 0) role = rs;
                    } else if (rv && rv->type == JSON_NUM) {
                        int ri = (int)rv->u.num;
                        if (ri == TURN_USER) role = "user";
                        else if (ri == TURN_ASSISTANT) role = "assistant";
                        else if (ri == TURN_TOOL) role = "tool";
                    }
                    const char *content = json_get_str(v, "content", "");
                    const char *tcs = json_get_str(v, "tool_calls", "");
                    const char *tname = json_get_str(v, "tool_name", "");
                    /* Any new turn after goal_verified invalidates prior pass until re-verified. */
                    if (saw_goal_verified) saw_goal_verified = false;
                    if (role && (content[0] || tcs[0])) {
                        if (nmsg > 0) buf_append_ch(&rec, ',');
                        buf_append_str(&rec, "{\"role\":");
                        buf_append_json_str(&rec, role, strlen(role));
                        buf_append_str(&rec, ",\"content\":");
                        buf_append_json_str(&rec, content, strlen(content));
                        if (tname[0]) {
                            buf_append_str(&rec, ",\"tool_name\":");
                            buf_append_json_str(&rec, tname, strlen(tname));
                        }
                        if (tcs[0]) {
                            buf_append_str(&rec, ",\"tool_calls\":");
                            buf_append_json_str(&rec, tcs, strlen(tcs));
                        }
                        buf_append_ch(&rec, '}');
                        nmsg++;
                    }
                }
            }
        }
        if (!nl) break;
        p = nl + 1;
    }
    arena_free(&a);
    if (saw_goal_verified && nmsg >= 2u) {
        buf_append_str(&rec, "]}\n");
        buf_append(out, rec.data, rec.len);
        (*count_out)++;
    }
    buf_free(&rec);
}

static void export_sft_dirfd(int dfd, const char *prefix, int depth, Buf *out, size_t *count_out) {
    if (depth > 5) return;
    int dupfd = fcntl(dfd, F_DUPFD_CLOEXEC, 3);
    if (dupfd < 0) return;
    DIR *d = fdopendir(dupfd);
    if (!d) { close(dupfd); return; }
    Buf raw;
    buf_init(&raw);
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        struct stat st;
        if (fstatat(dfd, de->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0) continue;
        char lbl[4096];
        if (!path_join(lbl, sizeof(lbl), prefix, de->d_name)) continue;
        if (S_ISREG(st.st_mode)) {
            size_t nl = strlen(de->d_name);
            if (nl >= 6u && strcmp(de->d_name + nl - 6u, ".jsonl") == 0 &&
                safe_read_reg_at(dfd, de->d_name, &raw, REFINE_MAX_FILE_BYTES) == 1) {
                export_session_buf(lbl, &raw, out, count_out);
            }
        } else if (S_ISDIR(st.st_mode)) {
            int sub = open_dir_at_nofollow_ro(dfd, de->d_name);
            if (sub >= 0) {
                export_sft_dirfd(sub, lbl, depth + 1, out, count_out);
                close(sub);
            }
        }
    }
    buf_free(&raw);
    closedir(d);
}

bool refine_export_sft(const char *trace_path, const char *out_jsonl_path,
                       size_t *exported_out, char *err_out, size_t err_cap) {
    if (err_out && err_cap) err_out[0] = '\0';
    if (exported_out) *exported_out = 0;
    if (!trace_path || !trace_path[0] || !out_jsonl_path || !out_jsonl_path[0]) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "trace path and output path are required");
        return false;
    }
    struct stat st;
    if (lstat(trace_path, &st) != 0 || !(S_ISREG(st.st_mode) || S_ISDIR(st.st_mode))) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "trace path missing or symlink: %s", trace_path);
        return false;
    }
    Buf out;
    buf_init(&out);
    size_t cnt = 0;
    if (S_ISREG(st.st_mode)) {
        Buf raw; buf_init(&raw);
        if (!safe_read_reg(trace_path, &raw, REFINE_MAX_FILE_BYTES, NULL)) {
            buf_free(&raw); buf_free(&out);
            if (err_out && err_cap) snprintf(err_out, err_cap, "cannot read trace file: %s", trace_path);
            return false;
        }
        export_session_buf(trace_path, &raw, &out, &cnt);
        buf_free(&raw);
    } else {
        int dfd = open_dir_nofollow_ro(trace_path);
        if (dfd < 0) {
            buf_free(&out);
            if (err_out && err_cap) snprintf(err_out, err_cap, "cannot open trace directory: %s", trace_path);
            return false;
        }
        export_sft_dirfd(dfd, trace_path, 0, &out, &cnt);
        close(dfd);
    }
    bool ok = safe_write_path_0600(out_jsonl_path, out.data ? out.data : "", out.len, err_out, err_cap);
    buf_free(&out);
    if (ok && exported_out) *exported_out = cnt;
    return ok;
}
