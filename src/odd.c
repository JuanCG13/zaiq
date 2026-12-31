#include "odd.h"
#include "json.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define ODD_MAX_DOC_BYTES (512u * 1024u)

const char *odd_mode_to_str(OddMode m) {
    switch (m) {
        case ODD_MODE_FAST:   return "fast";
        case ODD_MODE_STRICT: return "strict";
        case ODD_MODE_AUTO:
        default:              return "auto";
    }
}

bool odd_mode_from_str(const char *s, OddMode *out) {
    if (!s || !out) return false;
    if (strcasecmp(s, "fast") == 0)   { *out = ODD_MODE_FAST;   return true; }
    if (strcasecmp(s, "auto") == 0)   { *out = ODD_MODE_AUTO;   return true; }
    if (strcasecmp(s, "strict") == 0) { *out = ODD_MODE_STRICT; return true; }
    return false;
}

const char *odd_phase_to_str(OddPhase p) {
    switch (p) {
        case ODD_PHASE_EXPLORE:   return "EXPLORE";
        case ODD_PHASE_SPEC:      return "SPEC";
        case ODD_PHASE_IMPLEMENT: return "IMPLEMENT";
        case ODD_PHASE_VERIFY:    return "VERIFY";
        case ODD_PHASE_DONE:      return "DONE";
        case ODD_PHASE_IDLE:
        default:                  return "IDLE";
    }
}

bool odd_phase_from_str(const char *s, OddPhase *out) {
    if (!s || !out) return false;
    if (strcasecmp(s, "idle") == 0)      { *out = ODD_PHASE_IDLE;      return true; }
    if (strcasecmp(s, "explore") == 0)   { *out = ODD_PHASE_EXPLORE;   return true; }
    if (strcasecmp(s, "spec") == 0)      { *out = ODD_PHASE_SPEC;      return true; }
    if (strcasecmp(s, "implement") == 0) { *out = ODD_PHASE_IMPLEMENT; return true; }
    if (strcasecmp(s, "verify") == 0)    { *out = ODD_PHASE_VERIFY;    return true; }
    if (strcasecmp(s, "done") == 0)      { *out = ODD_PHASE_DONE;      return true; }
    return false;
}

void odd_risk_format(uint32_t mask, char *out, size_t cap) {
    if (!out || cap == 0) return;
    if (mask == ODD_RISK_NONE) {
        snprintf(out, cap, "none");
        return;
    }
    static const struct { uint32_t bit; const char *name; } R[] = {
        { ODD_RISK_DATA,        "data" },
        { ODD_RISK_SECURITY,    "security" },
        { ODD_RISK_CONTRACT,    "contract" },
        { ODD_RISK_CONCURRENCY, "concurrency" },
        { ODD_RISK_DELIVERY,    "delivery" },
        { ODD_RISK_UNTESTED,    "untested" },
    };
    out[0] = '\0';
    size_t pos = 0;
    for (size_t i = 0; i < sizeof(R) / sizeof(R[0]); i++) {
        if (!(mask & R[i].bit)) continue;
        int n = snprintf(out + pos, cap - pos, "%s%s", pos ? "," : "", R[i].name);
        if (n < 0 || (size_t)n >= cap - pos) break;
        pos += (size_t)n;
    }
}

bool odd_valid_slug(const char *slug) {
    if (!slug || !slug[0]) return false;
    size_t len = strlen(slug);
    if (len == 0 || len > 56u) return false;
    if (slug[0] == '.' || slug[0] == '-') return false;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)slug[i];
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_')) {
            return false;
        }
    }
    return true;
}

/* ---- S33-B5: Strict O_NOFOLLOW Component Traversal & Repo Confinement ---- */

static bool odd_safe_comp(const char *c) {
    if (!c || !c[0] || strcmp(c, ".") == 0 || strcmp(c, "..") == 0) return false;
    if (strchr(c, '/') != NULL) return false;
    return true;
}

/* Walk relative path components under base_fd using O_DIRECTORY | O_NOFOLLOW (never follows symlinks). */
static int open_rel_dir_nofollow(int base_fd, const char *rel_dir, bool create, mode_t mode) {
    if (base_fd < 0) return -1;
    if (!rel_dir || !rel_dir[0] || strcmp(rel_dir, ".") == 0) {
        return fcntl(base_fd, F_DUPFD_CLOEXEC, 3);
    }
    if (rel_dir[0] == '/') return -1;
    int cur = fcntl(base_fd, F_DUPFD_CLOEXEC, 3);
    if (cur < 0) return -1;
    const char *p = rel_dir;
    while (*p) {
        while (*p == '/') p++;
        if (!*p) break;
        const char *sl = strchr(p, '/');
        size_t cl = sl ? (size_t)(sl - p) : strlen(p);
        if (cl == 0 || cl >= 255u) { close(cur); return -1; }
        char comp[256];
        memcpy(comp, p, cl);
        comp[cl] = '\0';
        if (!odd_safe_comp(comp)) { close(cur); return -1; }
        if (create) {
            if (mkdirat(cur, comp, mode) != 0 && errno != EEXIST) {
                close(cur);
                return -1;
            }
        }
        int next = openat(cur, comp, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        close(cur);
        if (next < 0) return -1;
        cur = next;
        if (!sl) break;
        p = sl + 1;
    }
    return cur;
}

/* Open a store_dir safely without following symlinks on its leaf or relative components. */
static int open_store_dir_nofollow(const char *store_dir, bool create) {
    const char *sd = (store_dir && store_dir[0]) ? store_dir : ".zaiq";
    if (sd[0] == '/') {
        /* Split absolute store_dir into parent + leaf; ensure parent exists & leaf is not a symlink. */
        const char *sl = strrchr(sd, '/');
        if (!sl || sl == sd || !sl[1]) return -1;
        size_t plen = (size_t)(sl - sd);
        char parent[512];
        if (plen >= sizeof(parent)) return -1;
        memcpy(parent, sd, plen);
        parent[plen] = '\0';
        const char *leaf = sl + 1;
        if (!odd_safe_comp(leaf)) return -1;
        int pfd = open(parent, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (pfd < 0) return -1;
        if (create && mkdirat(pfd, leaf, 0755) != 0 && errno != EEXIST) {
            close(pfd);
            return -1;
        }
        int dfd = openat(pfd, leaf, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        close(pfd);
        return dfd;
    }
    int cfd = open(".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (cfd < 0) return -1;
    int dfd = open_rel_dir_nofollow(cfd, sd, create, 0755);
    close(cfd);
    return dfd;
}

static bool write_fd_atomic_mode(int dirfd, const char *name, const char *data, size_t len, mode_t mode) {
    if (dirfd < 0 || !odd_safe_comp(name)) return false;
    struct stat st;
    if (fstatat(dirfd, name, &st, AT_SYMLINK_NOFOLLOW) == 0 && !S_ISREG(st.st_mode)) return false;
    char rnd[17];
    if (!random_hex_token(rnd, 6u)) snprintf(rnd, sizeof(rnd), "%lu", (unsigned long)getpid());
    char tmp[128];
    snprintf(tmp, sizeof(tmp), ".tmp_odd_%s", rnd);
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

static bool read_fd_reg_strict(int dirfd, const char *name, size_t max_bytes,
                               Buf *out, bool *truncated_out) {
    if (truncated_out) *truncated_out = false;
    buf_clear(out);
    if (dirfd < 0 || !odd_safe_comp(name)) return false;
    int fd = openat(dirfd, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return false;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return false;
    }
    if ((uint64_t)st.st_size > max_bytes) {
        close(fd);
        if (truncated_out) *truncated_out = true;
        return false;
    }
    char tmp[8192];
    for (;;) {
        ssize_t r = read(fd, tmp, sizeof(tmp));
        if (r < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return false;
        }
        if (r == 0) break;
        if (out->len + (size_t)r > max_bytes) {
            close(fd);
            if (truncated_out) *truncated_out = true;
            return false;
        }
        if (!buf_append(out, tmp, (size_t)r)) {
            close(fd);
            return false;
        }
    }
    close(fd);
    return true;
}

/* Confine candidate doc_path strictly inside repo_dir without following ANY intermediate or leaf symlink.
   Outputs canonical path in abs_out AND returns open parent dirfd + leaf name if requested! */
static bool odd_open_confined_doc(const char *repo_dir, const char *candidate,
                                  bool create_dirs, int *pfd_out, char leaf_out[256],
                                  char abs_out[512]) {
    if (pfd_out) *pfd_out = -1;
    if (leaf_out) leaf_out[0] = '\0';
    if (abs_out) abs_out[0] = '\0';
    if (!candidate || !candidate[0] || strstr(candidate, "..") != NULL) return false;

    const char *rdir = (repo_dir && repo_dir[0]) ? repo_dir : ".";
    char *repo_rp = realpath(rdir, NULL);
    if (!repo_rp) return false;
    size_t rlen = strlen(repo_rp);

    char rel[512];
    rel[0] = '\0';
    if (candidate[0] == '/') {
        if (strncmp(candidate, repo_rp, rlen) != 0 || candidate[rlen] != '/') {
            free(repo_rp);
            return false;
        }
        const char *sub = candidate + rlen + 1;
        if (!sub[0] || strlen(sub) >= sizeof(rel)) { free(repo_rp); return false; }
        snprintf(rel, sizeof(rel), "%s", sub);
    } else {
        const char *sub = candidate;
        if (strncmp(sub, "./", 2u) == 0) sub += 2;
        if (!sub[0] || sub[0] == '/' || strlen(sub) >= sizeof(rel)) { free(repo_rp); return false; }
        snprintf(rel, sizeof(rel), "%s", sub);
    }

    const char *sl = strrchr(rel, '/');
    char dir_part[512];
    const char *leaf = rel;
    if (sl) {
        size_t dl = (size_t)(sl - rel);
        if (dl == 0 || dl >= sizeof(dir_part)) { free(repo_rp); return false; }
        memcpy(dir_part, rel, dl);
        dir_part[dl] = '\0';
        leaf = sl + 1;
    } else {
        dir_part[0] = '\0';
    }
    size_t llen = strlen(leaf);
    if (!odd_safe_comp(leaf) || llen >= 255u) { free(repo_rp); return false; }

    int rfd = open(repo_rp, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (rfd < 0) { free(repo_rp); return false; }
    int pfd = open_rel_dir_nofollow(rfd, dir_part, create_dirs, 0755);
    close(rfd);
    if (pfd < 0) { free(repo_rp); return false; }

    /* If leaf already exists, confirm it is a regular file (never symlink/FIFO/dir). */
    struct stat lst;
    if (fstatat(pfd, leaf, &lst, AT_SYMLINK_NOFOLLOW) == 0 && !S_ISREG(lst.st_mode)) {
        close(pfd);
        free(repo_rp);
        return false;
    }

    if (abs_out) {
        int n = snprintf(abs_out, 512u, "%s/%s", repo_rp, rel);
        if (n < 0 || n >= 512) {
            close(pfd);
            free(repo_rp);
            return false;
        }
    }
    if (leaf_out) memcpy(leaf_out, leaf, llen + 1u);
    if (pfd_out) *pfd_out = pfd;
    else close(pfd);
    free(repo_rp);
    return true;
}

static void odd_infer_repo_dir(OddEngine *o, const char *repo_dir) {
    if (repo_dir && repo_dir[0]) {
        char *rp = realpath(repo_dir, NULL);
        if (rp && strlen(rp) < sizeof(o->repo_dir)) {
            snprintf(o->repo_dir, sizeof(o->repo_dir), "%s", rp);
            free(rp);
            return;
        }
        free(rp);
        copy_single_line_utf8(o->repo_dir, sizeof(o->repo_dir), repo_dir, strlen(repo_dir));
        return;
    }
    /* If store_dir ends with "/.zaiq", use its parent as repo_dir; else cwd. */
    size_t sl = strlen(o->store_dir);
    if (sl > 6u && strcmp(o->store_dir + sl - 6u, "/.zaiq") == 0) {
        char par[512];
        size_t pl = sl - 6u;
        if (pl < sizeof(par)) {
            memcpy(par, o->store_dir, pl);
            par[pl] = '\0';
            char *rp = realpath(par, NULL);
            if (rp && strlen(rp) < sizeof(o->repo_dir)) {
                snprintf(o->repo_dir, sizeof(o->repo_dir), "%s", rp);
                free(rp);
                return;
            }
            free(rp);
        }
    }
    char cwd[512];
    if (getcwd(cwd, sizeof(cwd))) snprintf(o->repo_dir, sizeof(o->repo_dir), "%s", cwd);
    else snprintf(o->repo_dir, sizeof(o->repo_dir), ".");
}

void odd_init(OddEngine *o, const char *store_dir) {
    memset(o, 0, sizeof(*o));
    o->mode = ODD_MODE_AUTO;
    o->phase = ODD_PHASE_IDLE;
    if (store_dir && store_dir[0]) {
        copy_single_line_utf8(o->store_dir, sizeof(o->store_dir), store_dir, strlen(store_dir));
    } else {
        snprintf(o->store_dir, sizeof(o->store_dir), ".zaiq");
    }
    odd_infer_repo_dir(o, NULL);
}

static bool line_has_done_marker(const char *p, size_t llen) {
    if (llen < 3u) return false;
    /* Scan full line without arbitrary 511B truncation. */
    for (size_t i = 0; i < llen; i++) {
        if (i + 7u <= llen && memcmp(p + i, "\xe2\x80\x94 done", 7u) == 0) return true; /* — done */
        if (i + 7u <= llen && memcmp(p + i, "-- done", 7u) == 0) return true;
        if (i + 6u <= llen && memcmp(p + i, "[done]", 6u) == 0) return true;
        if (i + 3u <= llen && (memcmp(p + i, "[x]", 3u) == 0 || memcmp(p + i, "[X]", 3u) == 0)) return true;
    }
    return false;
}

static void odd_rescan_doc_counts(OddEngine *o) {
    if (!o || !o->doc_path[0]) return;
    int pfd = -1;
    char leaf[256];
    if (!odd_open_confined_doc(o->repo_dir, o->doc_path, false, &pfd, leaf, NULL)) return;
    Buf raw;
    buf_init(&raw);
    bool trunc = false;
    bool ok = read_fd_reg_strict(pfd, leaf, ODD_MAX_DOC_BYTES, &raw, &trunc);
    close(pfd);
    if (!ok || trunc) {
        buf_free(&raw);
        return;
    }
    uint32_t specs = 0, tasks = 0, done = 0;
    const char *p = raw.data ? raw.data : "";
    int sec = 0; /* 1=specs, 2=tasks, 3=log */
    while (*p) {
        const char *nl = strchr(p, '\n');
        size_t llen = nl ? (size_t)(nl - p) : strlen(p);
        if (llen >= 8u && strncasecmp(p, "## Specs", 8u) == 0) sec = 1;
        else if (llen >= 8u && strncasecmp(p, "## Tasks", 8u) == 0) sec = 2;
        else if (llen >= 6u && strncasecmp(p, "## Log", 6u) == 0) sec = 3;
        else if (llen >= 4u && p[0] == '-' && p[1] == ' ') {
            if (sec == 1 && (p[2] == 'S' || p[2] == 's') && isdigit((unsigned char)p[3])) {
                specs++;
            } else if (sec == 2 && (p[2] == 'T' || p[2] == 't') && isdigit((unsigned char)p[3])) {
                tasks++;
                if (line_has_done_marker(p, llen)) done++;
            }
        }
        if (!nl) break;
        p = nl + 1;
    }
    o->spec_count = specs;
    o->task_count = tasks;
    o->task_done = done;
    buf_free(&raw);
}

bool odd_load_in_repo(OddEngine *o, const char *store_dir, const char *repo_dir) {
    odd_init(o, store_dir);
    if (repo_dir && repo_dir[0]) odd_infer_repo_dir(o, repo_dir);

    int sfd = open_store_dir_nofollow(o->store_dir, false);
    if (sfd < 0) return false;
    Buf raw;
    buf_init(&raw);
    bool trunc = false;
    bool got = read_fd_reg_strict(sfd, "odd_state.json", 65536u, &raw, &trunc);
    close(sfd);
    if (!got || trunc) {
        buf_free(&raw);
        return false;
    }
    Arena a;
    arena_init(&a, 8192u);
    const JsonVal *root = json_parse(raw.data ? raw.data : "", raw.len, &a, NULL);
    bool ok = false;
    if (root && root->type == JSON_OBJ) {
        OddMode m = ODD_MODE_AUTO;
        OddPhase ph = ODD_PHASE_IDLE;
        (void)odd_mode_from_str(json_get_str(root, "mode", "auto"), &m);
        (void)odd_phase_from_str(json_get_str(root, "phase", "IDLE"), &ph);
        o->mode = m;
        o->phase = ph;
        o->risk_mask = (uint32_t)json_get_i64(root, "risk_mask", 0);
        o->verified = json_get_bool(root, "verified", false);
        o->spec_count = (uint32_t)json_get_i64(root, "spec_count", 0);
        o->task_count = (uint32_t)json_get_i64(root, "task_count", 0);
        o->task_done = (uint32_t)json_get_i64(root, "task_done", 0);
        o->updated_ts = (uint64_t)json_get_i64(root, "updated_ts", 0);
        const char *sl = json_get_str(root, "slug", "");
        const char *ti = json_get_str(root, "title", "");
        const char *dp = json_get_str(root, "doc_path", "");
        const char *rr = json_get_str(root, "risk_reason", "");
        if (sl[0] && odd_valid_slug(sl)) copy_single_line_utf8(o->slug, sizeof(o->slug), sl, strlen(sl));
        if (ti[0]) copy_single_line_utf8(o->title, sizeof(o->title), ti, strlen(ti));
        if (rr[0]) copy_single_line_utf8(o->risk_reason, sizeof(o->risk_reason), rr, strlen(rr));
        /* S33-B5: Validate persisted doc_path strictly inside repo_dir (never trust raw odd_state.json). */
        if (dp[0]) {
            char safe_abs[512];
            if (odd_open_confined_doc(o->repo_dir, dp, false, NULL, NULL, safe_abs)) {
                snprintf(o->doc_path, sizeof(o->doc_path), "%s", safe_abs);
                odd_rescan_doc_counts(o);
            } else {
                o->doc_path[0] = '\0';
                o->verified = false;
            }
        }
        ok = true;
    }
    arena_free(&a);
    buf_free(&raw);
    return ok;
}

bool odd_load(OddEngine *o, const char *store_dir) {
    return odd_load_in_repo(o, store_dir, NULL);
}

bool odd_save(const OddEngine *o) {
    if (!o || !o->store_dir[0]) return false;
    int sfd = open_store_dir_nofollow(o->store_dir, true);
    if (sfd < 0) return false;

    Buf j;
    buf_init(&j);
    buf_append_str(&j, "{\"mode\":");
    const char *ms = odd_mode_to_str(o->mode);
    buf_append_json_str(&j, ms, strlen(ms));
    buf_append_str(&j, ",\"phase\":");
    const char *ps = odd_phase_to_str(o->phase);
    buf_append_json_str(&j, ps, strlen(ps));
    buf_append_f(&j, ",\"risk_mask\":%u,\"verified\":%s,\"spec_count\":%u,\"task_count\":%u,\"task_done\":%u,\"updated_ts\":%llu",
                 o->risk_mask, o->verified ? "true" : "false",
                 o->spec_count, o->task_count, o->task_done,
                 (unsigned long long)(o->updated_ts ? o->updated_ts : now_unix_sec()));
    buf_append_str(&j, ",\"slug\":");
    buf_append_json_str(&j, o->slug, strlen(o->slug));
    buf_append_str(&j, ",\"title\":");
    buf_append_json_str(&j, o->title, strlen(o->title));
    buf_append_str(&j, ",\"doc_path\":");
    buf_append_json_str(&j, o->doc_path, strlen(o->doc_path));
    buf_append_str(&j, ",\"risk_reason\":");
    buf_append_json_str(&j, o->risk_reason, strlen(o->risk_reason));
    buf_append_str(&j, "}\n");
    bool ok = write_fd_atomic_mode(sfd, "odd_state.json", j.data ? j.data : "{}", j.len, 0600);
    buf_free(&j);
    close(sfd);
    return ok;
}

static void utc_date_str(char out[32]) {
    time_t now = time(NULL);
    struct tm g;
    gmtime_r(&now, &g);
    if (strftime(out, 32u, "%Y-%m-%d", &g) == 0) snprintf(out, 32u, "1970-01-01");
}

bool odd_feature_init(OddEngine *o, const char *repo_dir, const char *slug,
                      const char *title, const char *verbatim_req,
                      char *err_out, size_t err_cap) {
    if (!o || !odd_valid_slug(slug)) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "invalid ODD slug (use lowercase a-z0-9-_ only)");
        return false;
    }
    if (repo_dir && repo_dir[0]) odd_infer_repo_dir(o, repo_dir);

    char rel_doc[128];
    snprintf(rel_doc, sizeof(rel_doc), "odd/tasks/%s.md", slug);
    int pfd = -1;
    char leaf[256], abs_doc[512];
    if (!odd_open_confined_doc(o->repo_dir, rel_doc, true, &pfd, leaf, abs_doc)) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "cannot safely open odd/tasks/ (symlink or permission error)");
        return false;
    }

    struct stat st;
    if (fstatat(pfd, leaf, &st, AT_SYMLINK_NOFOLLOW) != 0) {
        char dstr[32];
        utc_date_str(dstr);
        char clean_title[160], clean_req[1024];
        const char *rt = (title && title[0]) ? title : slug;
        copy_single_line_utf8(clean_title, sizeof(clean_title), rt, strlen(rt));
        clean_req[0] = '\0';
        if (verbatim_req && verbatim_req[0]) {
            copy_single_line_utf8(clean_req, sizeof(clean_req), verbatim_req, strlen(verbatim_req));
        }

        Buf doc;
        buf_init(&doc);
        buf_append_f(&doc, "# %s\n\nMode: `%s` | Created: %s\n\n## Specs\n\n",
                     clean_title, odd_mode_to_str(o->mode), dstr);
        if (clean_req[0]) {
            buf_append_f(&doc, "- S1: %s\n", clean_req);
        }
        buf_append_str(&doc, "\n## Tasks\n\n- T1 [S1] Implement and verify requested outcome — inline — pending\n\n## Log\n\n");
        if (clean_req[0]) {
            buf_append_f(&doc, "- L1 (%s): Original request verbatim: \"%s\"\n", dstr, clean_req);
        } else {
            buf_append_f(&doc, "- L1 (%s): Initialized ODD feature '%s'.\n", dstr, slug);
        }
        bool ok = write_fd_atomic_mode(pfd, leaf, doc.data ? doc.data : "", doc.len, 0644);
        buf_free(&doc);
        close(pfd);
        if (!ok) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "failed writing %s", abs_doc);
            return false;
        }
    } else {
        close(pfd);
        if (!S_ISREG(st.st_mode)) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "ODD doc path is not a regular file");
            return false;
        }
    }

    copy_single_line_utf8(o->slug, sizeof(o->slug), slug, strlen(slug));
    if (title && title[0]) copy_single_line_utf8(o->title, sizeof(o->title), title, strlen(title));
    else copy_single_line_utf8(o->title, sizeof(o->title), slug, strlen(slug));
    snprintf(o->doc_path, sizeof(o->doc_path), "%s", abs_doc);
    o->verified = false;
    o->updated_ts = now_unix_sec();
    odd_rescan_doc_counts(o);
    o->phase = (o->spec_count > 0) ? ODD_PHASE_SPEC : ODD_PHASE_EXPLORE;
    (void)odd_save(o);
    return true;
}

bool odd_attach_doc_in_repo(OddEngine *o, const char *repo_dir, const char *doc_path,
                            char *err_out, size_t err_cap) {
    if (!o || !doc_path || !doc_path[0]) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "missing ODD doc path");
        return false;
    }
    if (repo_dir && repo_dir[0]) odd_infer_repo_dir(o, repo_dir);
    int pfd = -1;
    char leaf[256], abs_doc[512];
    if (!odd_open_confined_doc(o->repo_dir, doc_path, false, &pfd, leaf, abs_doc)) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "ODD path must be a non-symlink regular file inside the repository");
        return false;
    }
    struct stat st;
    bool exists = (fstatat(pfd, leaf, &st, AT_SYMLINK_NOFOLLOW) == 0 && S_ISREG(st.st_mode));
    close(pfd);
    if (!exists) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "ODD file '%s' does not exist or is not a regular file", doc_path);
        return false;
    }

    snprintf(o->doc_path, sizeof(o->doc_path), "%s", abs_doc);
    char sbuf[64];
    size_t bl = strlen(leaf);
    if (bl > 3u && strcasecmp(leaf + bl - 3u, ".md") == 0) bl -= 3u;
    size_t pos = 0;
    for (size_t i = 0; i < bl && pos + 1u < sizeof(sbuf); i++) {
        unsigned char c = (unsigned char)leaf[i];
        if (isalnum(c)) sbuf[pos++] = (char)tolower(c);
        else if (c == '-' || c == '_') sbuf[pos++] = (char)c;
    }
    sbuf[pos] = '\0';
    if (sbuf[0] && odd_valid_slug(sbuf)) snprintf(o->slug, sizeof(o->slug), "%s", sbuf);
    o->verified = false; /* S33-B2: attaching a different doc always invalidates prior verification! */
    odd_rescan_doc_counts(o);
    if (o->phase == ODD_PHASE_IDLE) o->phase = (o->spec_count > 0) ? ODD_PHASE_IMPLEMENT : ODD_PHASE_EXPLORE;
    o->updated_ts = now_unix_sec();
    (void)odd_save(o);
    return true;
}

bool odd_attach_doc(OddEngine *o, const char *doc_path, char *err_out, size_t err_cap) {
    return odd_attach_doc_in_repo(o, o ? o->repo_dir : NULL, doc_path, err_out, err_cap);
}

/* Line-start header match so literal "## Tasks" inside prose never corrupts mid-line! */
static const char *find_section_header(const char *src, const char *hdr) {
    if (!src || !hdr || !hdr[0]) return NULL;
    size_t hlen = strlen(hdr);
    const char *p = src;
    while (*p) {
        const char *nl = strchr(p, '\n');
        size_t llen = nl ? (size_t)(nl - p) : strlen(p);
        if (llen >= hlen && strncmp(p, hdr, hlen) == 0 &&
            (llen == hlen || p[hlen] == ' ' || p[hlen] == '\t' || p[hlen] == '\r')) {
            return p;
        }
        if (!nl) break;
        p = nl + 1;
    }
    return NULL;
}

static bool insert_before_section(const OddEngine *o, const char *next_header, const char *line_to_add) {
    int pfd = -1;
    char leaf[256];
    if (!odd_open_confined_doc(o->repo_dir, o->doc_path, false, &pfd, leaf, NULL)) return false;
    Buf raw;
    buf_init(&raw);
    bool trunc = false;
    if (!read_fd_reg_strict(pfd, leaf, ODD_MAX_DOC_BYTES, &raw, &trunc) || trunc) {
        buf_free(&raw);
        close(pfd);
        return false; /* S33-B5: fail closed on >512 KiB doc rather than silently truncating! */
    }
    Buf out;
    buf_init(&out);
    const char *src = raw.data ? raw.data : "";
    const char *pos = next_header ? find_section_header(src, next_header) : NULL;
    if (pos) {
        size_t pre = (size_t)(pos - src);
        buf_append(&out, src, pre);
        if (out.len > 0 && out.data[out.len - 1u] != '\n') buf_append_ch(&out, '\n');
        buf_append_str(&out, line_to_add);
        if (line_to_add[strlen(line_to_add) - 1u] != '\n') buf_append_ch(&out, '\n');
        buf_append_ch(&out, '\n');
        buf_append(&out, pos, raw.len - pre);
    } else {
        buf_append(&out, src, raw.len);
        if (out.len > 0 && out.data[out.len - 1u] != '\n') buf_append_ch(&out, '\n');
        buf_append_str(&out, line_to_add);
        if (line_to_add[strlen(line_to_add) - 1u] != '\n') buf_append_ch(&out, '\n');
    }
    bool ok = write_fd_atomic_mode(pfd, leaf, out.data ? out.data : "", out.len, 0644);
    buf_free(&out);
    buf_free(&raw);
    close(pfd);
    return ok;
}

bool odd_add_spec(OddEngine *o, const char *spec_text, char *err_out, size_t err_cap) {
    if (!o || !o->doc_path[0] || !spec_text || !spec_text[0]) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "no active ODD feature document or empty spec");
        return false;
    }
    odd_rescan_doc_counts(o);
    char clean[512];
    copy_single_line_utf8(clean, sizeof(clean), spec_text, strlen(spec_text));
    Buf ln;
    buf_init(&ln);
    buf_append_f(&ln, "- S%u: %s\n", o->spec_count + 1u, clean);
    bool ok = insert_before_section(o, "## Tasks", ln.data);
    buf_free(&ln);
    if (!ok) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "failed updating %s (exceeds 512 KiB or confined check)", o->doc_path);
        return false;
    }
    odd_rescan_doc_counts(o);
    if (o->phase == ODD_PHASE_IDLE || o->phase == ODD_PHASE_EXPLORE) o->phase = ODD_PHASE_SPEC;
    o->updated_ts = now_unix_sec();
    (void)odd_save(o);
    return true;
}

bool odd_add_task(OddEngine *o, const char *task_text, char *err_out, size_t err_cap) {
    if (!o || !o->doc_path[0] || !task_text || !task_text[0]) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "no active ODD feature document or empty task");
        return false;
    }
    odd_rescan_doc_counts(o);
    char clean[512];
    copy_single_line_utf8(clean, sizeof(clean), task_text, strlen(task_text));
    Buf ln;
    buf_init(&ln);
    buf_append_f(&ln, "- T%u %s — inline — pending\n", o->task_count + 1u, clean);
    bool ok = insert_before_section(o, "## Log", ln.data);
    buf_free(&ln);
    if (!ok) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "failed updating %s", o->doc_path);
        return false;
    }
    odd_rescan_doc_counts(o);
    o->updated_ts = now_unix_sec();
    (void)odd_save(o);
    return true;
}

bool odd_mark_task_done(OddEngine *o, uint32_t task_num, const char *commit_ref,
                        char *err_out, size_t err_cap) {
    if (!o || !o->doc_path[0] || task_num == 0) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "no active ODD doc or invalid task number");
        return false;
    }
    int pfd = -1;
    char leaf[256];
    if (!odd_open_confined_doc(o->repo_dir, o->doc_path, false, &pfd, leaf, NULL)) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "cannot safely open %s", o->doc_path);
        return false;
    }
    Buf raw;
    buf_init(&raw);
    bool trunc = false;
    if (!read_fd_reg_strict(pfd, leaf, ODD_MAX_DOC_BYTES, &raw, &trunc) || trunc) {
        buf_free(&raw);
        close(pfd);
        if (err_out && err_cap) snprintf(err_out, err_cap, "cannot read %s (missing or > 512 KiB)", o->doc_path);
        return false;
    }
    char needle[32];
    snprintf(needle, sizeof(needle), "- T%u ", task_num);
    size_t nlen = strlen(needle);
    Buf out;
    buf_init(&out);
    bool found = false;
    int sec = 0; /* Only mutate matching T# inside ## Tasks section! */
    const char *p = raw.data ? raw.data : "";
    while (*p) {
        const char *nl = strchr(p, '\n');
        size_t llen = nl ? (size_t)(nl - p) : strlen(p);
        if (llen >= 8u && strncasecmp(p, "## Tasks", 8u) == 0) sec = 2;
        else if (llen >= 3u && p[0] == '#' && p[1] == '#' && p[2] == ' ') sec = 0;

        if (sec == 2 && !found && llen >= nlen && strncmp(p, needle, nlen) == 0) {
            found = true;
            /* Preserve arbitrary line length cleanly without truncation or duplicate '— done'. */
            size_t base_len = llen;
            while (base_len > 0 && p[base_len - 1u] == '\r') base_len--;
            for (size_t i = 0; i < base_len; i++) {
                if ((i + 10u <= base_len && memcmp(p + i, "\xe2\x80\x94 pending", 10u) == 0) ||
                    (i + 14u <= base_len && memcmp(p + i, "\xe2\x80\x94 in_progress", 14u) == 0) ||
                    (i + 7u  <= base_len && memcmp(p + i, "\xe2\x80\x94 done", 7u) == 0)) {
                    base_len = i;
                    break;
                }
            }
            while (base_len > 0 && p[base_len - 1u] == ' ') base_len--;
            buf_append(&out, p, base_len);
            if (commit_ref && commit_ref[0]) {
                char cref[64];
                copy_single_line_utf8(cref, sizeof(cref), commit_ref, strlen(commit_ref));
                buf_append_f(&out, " — done (`%s`)\n", cref);
            } else {
                buf_append_str(&out, " — done\n");
            }
        } else {
            buf_append(&out, p, llen);
            if (nl) buf_append_ch(&out, '\n');
        }
        if (!nl) break;
        p = nl + 1;
    }
    bool ok = found && write_fd_atomic_mode(pfd, leaf, out.data ? out.data : "", out.len, 0644);
    buf_free(&out);
    buf_free(&raw);
    close(pfd);
    if (!found) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "task T%u not found under ## Tasks in %s", task_num, o->doc_path);
        return false;
    }
    if (!ok) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "failed saving %s", o->doc_path);
        return false;
    }
    odd_rescan_doc_counts(o);
    o->updated_ts = now_unix_sec();
    (void)odd_save(o);
    return true;
}

bool odd_append_log(OddEngine *o, const char *entry, char *err_out, size_t err_cap) {
    if (!o || !o->doc_path[0] || !entry || !entry[0]) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "no active ODD feature document or empty log entry");
        return false;
    }
    char dstr[32], clean[1024];
    utc_date_str(dstr);
    copy_single_line_utf8(clean, sizeof(clean), entry, strlen(entry));
    Buf ln;
    buf_init(&ln);
    buf_append_f(&ln, "- L (%s): %s\n", dstr, clean);
    bool ok = insert_before_section(o, NULL, ln.data);
    buf_free(&ln);
    if (!ok) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "failed appending to %s", o->doc_path);
        return false;
    }
    o->updated_ts = now_unix_sec();
    (void)odd_save(o);
    return true;
}

bool odd_needs_verifier(const OddEngine *o) {
    if (!o) return false;
    if (o->mode == ODD_MODE_FAST) return false;
    if (o->mode == ODD_MODE_STRICT) return true;
    return o->risk_mask != ODD_RISK_NONE;
}

bool odd_transition(OddEngine *o, OddPhase next_phase, char *err_out, size_t err_cap) {
    if (!o) return false;
    /* S33-B2: Block IMPLEMENT in strict mode whenever spec_count == 0, regardless of prior phase! */
    if (o->mode == ODD_MODE_STRICT && next_phase == ODD_PHASE_IMPLEMENT && o->spec_count == 0) {
        if (err_out && err_cap) {
            snprintf(err_out, err_cap,
                     "strict ODD gate: record at least one S# spec before entering IMPLEMENT");
        }
        return false;
    }
    if (next_phase == ODD_PHASE_DONE && odd_needs_verifier(o) && !o->verified) {
        char rbuf[128];
        odd_risk_format(o->risk_mask, rbuf, sizeof(rbuf));
        if (err_out && err_cap) {
            snprintf(err_out, err_cap,
                     "ODD verification gate: run --ro verifier (/verify) before DONE (mode=%s, risk=%s)",
                     odd_mode_to_str(o->mode), rbuf);
        }
        return false;
    }
    if (next_phase == ODD_PHASE_IMPLEMENT) {
        o->verified = false;
    }
    o->phase = next_phase;
    o->updated_ts = now_unix_sec();
    (void)odd_save(o);
    return true;
}

bool odd_set_mode(OddEngine *o, OddMode mode) {
    if (!o) return false;
    o->mode = mode;
    o->updated_ts = now_unix_sec();
    return odd_save(o);
}

static bool ci_contains(const char *hay, const char *needle) {
    if (!hay || !needle || !needle[0]) return false;
    size_t nl = strlen(needle);
    for (const char *p = hay; *p; p++) {
        if (strncasecmp(p, needle, nl) == 0) return true;
    }
    return false;
}

static bool ends_with_ci(const char *s, const char *suf) {
    if (!s || !suf) return false;
    size_t sl = strlen(s), fl = strlen(suf);
    return sl >= fl && strcasecmp(s + sl - fl, suf) == 0;
}

static uint32_t classify_one_path(const char *p) {
    if (!p || !p[0]) return ODD_RISK_NONE;
    if (ends_with_ci(p, ".md") || ends_with_ci(p, ".txt") ||
        ci_contains(p, "tests/") || ci_contains(p, "_test.") || ci_contains(p, ".test.")) {
        return ODD_RISK_NONE;
    }
    uint32_t hit = ODD_RISK_NONE;
    if (ci_contains(p, "auth") || ci_contains(p, "secret") || ci_contains(p, "crypt") ||
        ci_contains(p, "token") || ci_contains(p, "perm") || ci_contains(p, "rbac") ||
        ci_contains(p, "security") || ci_contains(p, "guard") || ci_contains(p, ".env") ||
        ci_contains(p, "firestore.rules") || ends_with_ci(p, "http.c") ||
        ends_with_ci(p, "mcp.c") || ends_with_ci(p, "browser.c") ||
        ends_with_ci(p, "migrate.c") || ends_with_ci(p, "cron.c") ||
        ends_with_ci(p, "desktop.c")) {
        hit |= ODD_RISK_SECURITY;
    }
    if (ci_contains(p, "migration") || ci_contains(p, "schema") || ends_with_ci(p, ".sql") ||
        ends_with_ci(p, "store.c") || ends_with_ci(p, "store.h") || ends_with_ci(p, "session.c")) {
        hit |= ODD_RISK_DATA;
    }
    if (ci_contains(p, "lock") || ci_contains(p, "mutex") || ci_contains(p, "thread") ||
        ci_contains(p, "queue") || ci_contains(p, "worker") || ends_with_ci(p, "subagent.c")) {
        hit |= ODD_RISK_CONCURRENCY;
    }
    if (ci_contains(p, "Makefile") || ci_contains(p, "Dockerfile") ||
        ci_contains(p, ".github/workflows/") || ends_with_ci(p, "install.sh") ||
        ends_with_ci(p, "package.json") || ends_with_ci(p, "Cargo.toml") ||
        ends_with_ci(p, "go.mod")) {
        hit |= ODD_RISK_DELIVERY;
    }
    if (ends_with_ci(p, ".h") || ci_contains(p, "openapi") || ends_with_ci(p, ".proto")) {
        hit |= ODD_RISK_CONTRACT;
    }
    return hit;
}

uint32_t odd_classify_paths(const char *const *paths, size_t npaths,
                            char *reason_out, size_t reason_cap) {
    uint32_t mask = ODD_RISK_NONE;
    char sample[160];
    sample[0] = '\0';
    for (size_t i = 0; i < npaths; i++) {
        uint32_t hit = classify_one_path(paths[i]);
        if (hit) {
            mask |= hit;
            if (!sample[0] && paths[i]) copy_single_line_utf8(sample, sizeof(sample), paths[i], strlen(paths[i]));
        }
    }
    if (reason_out && reason_cap > 0) {
        if (mask == ODD_RISK_NONE) {
            snprintf(reason_out, reason_cap, "none");
        } else {
            char rb[128];
            odd_risk_format(mask, rb, sizeof(rb));
            snprintf(reason_out, reason_cap, "%s (e.g. %s)", rb, sample[0] ? sample : "diff");
        }
    }
    return mask;
}

/* S33-B3 + S33-B6: Read-only git status --porcelain -z classifier with zero 256-entry cap,
   exact unquoted filenames (handles spaces/UTF-8), and fail-closed git_ok_out! */
uint32_t odd_classify_git_diff_ro(const char *repo_dir, volatile sig_atomic_t *cancel_flag,
                                  char *reason_out, size_t reason_cap, bool *git_ok_out) {
    if (git_ok_out) *git_ok_out = false;
    if (reason_out && reason_cap > 0) reason_out[0] = '\0';
    const char *dir = (repo_dir && repo_dir[0]) ? repo_dir : ".";

    char git_exe[4096];
    if (!core_resolve_exec("git", git_exe, sizeof(git_exe))) return ODD_RISK_NONE;

    int pfd[2];
    if (!pipe_cloexec(pfd, true)) return ODD_RISK_NONE;

    pid_t pid = fork();
    if (pid < 0) {
        close(pfd[0]); close(pfd[1]);
        return ODD_RISK_NONE;
    }
    if (pid == 0) {
        (void)setpgid(0, 0);
        int dn = open("/dev/null", O_RDWR);
        if (dn >= 0) {
            if (dn != STDIN_FILENO) (void)dup2(dn, STDIN_FILENO);
            if (dn != STDERR_FILENO) (void)dup2(dn, STDERR_FILENO);
            if (dn > 2) close(dn);
        }
        (void)dup2(pfd[1], STDOUT_FILENO);
        int sfl = fcntl(STDOUT_FILENO, F_GETFL, 0);
        if (sfl >= 0) (void)fcntl(STDOUT_FILENO, F_SETFL, sfl & ~O_NONBLOCK);
        close(pfd[0]); close(pfd[1]);
        long mfd = sysconf(_SC_OPEN_MAX);
        if (mfd < 0 || mfd > 4096) mfd = 4096;
        for (int fd = 3; fd < (int)mfd; fd++) close(fd);
        char *argv[] = { git_exe, "-C", (char *)dir, "-c", "core.quotepath=false",
                         "status", "--porcelain", "-z", "-uall", NULL };
        execv(git_exe, argv);
        _exit(127);
    }
    (void)setpgid(pid, pid);
    close(pfd[1]);

    Buf out;
    buf_init(&out);
    uint64_t dl = now_mono_ns() + 5000000000ULL;
    char tmp[8192];
    bool truncated = false, timed_out = false, cancelled = false, eof = false;
    while (!eof) {
        if (cancel_flag_is_set(cancel_flag)) { cancelled = true; break; }
        if (now_mono_ns() >= dl) { timed_out = true; break; }
        struct pollfd fds = { .fd = pfd[0], .events = POLLIN, .revents = 0 };
        int pr = poll(&fds, 1, 100);
        if (pr == 0) continue;
        if (pr < 0) { if (errno == EINTR) continue; break; }
        ssize_t r = read(pfd[0], tmp, sizeof(tmp));
        if (r > 0) {
            if (!truncated) {
                if (out.len + (size_t)r <= 1024u * 1024u) {
                    buf_append(&out, tmp, (size_t)r);
                } else {
                    truncated = true;
                }
            }
        } else if (r == 0 || (errno != EINTR && errno != EAGAIN)) {
            eof = true;
        }
    }
    close(pfd[0]);
    int st = 0;
    bool reaped = false;
    if (!timed_out && !cancelled) {
        while (waitpid(pid, &st, 0) < 0) {
            if (errno == EINTR) continue;
            break;
        }
        reaped = true;
    }
    if (!reaped) {
        (void)kill(-pid, SIGKILL);
        while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
    }

    bool git_ok = !timed_out && !cancelled && !truncated &&
                  WIFEXITED(st) && WEXITSTATUS(st) == 0;
    if (git_ok_out) *git_ok_out = git_ok;

    /* Parse NUL-delimited records streamingly (ZERO 256-entry cap!). */
    uint32_t mask = ODD_RISK_NONE;
    char sample[160];
    sample[0] = '\0';
    size_t pos = 0;
    while (pos < out.len) {
        const char *nul = (const char *)memchr(out.data + pos, '\0', out.len - pos);
        size_t rlen = nul ? (size_t)(nul - (out.data + pos)) : (out.len - pos);
        if (rlen > 3u) {
            char xy0 = out.data[pos];
            char xy1 = out.data[pos + 1u];
            const char *fp = out.data + pos + 3u;
            uint32_t hit = classify_one_path(fp);
            if (hit) {
                mask |= hit;
                if (!sample[0]) copy_single_line_utf8(sample, sizeof(sample), fp, strlen(fp));
            }
            /* Renames/copies in `status -z` emit a second NUL-terminated orig path right after. */
            if (nul && (xy0 == 'R' || xy0 == 'C' || xy1 == 'R' || xy1 == 'C')) {
                size_t next_pos = pos + rlen + 1u;
                if (next_pos < out.len) {
                    const char *nul2 = (const char *)memchr(out.data + next_pos, '\0', out.len - next_pos);
                    size_t rlen2 = nul2 ? (size_t)(nul2 - (out.data + next_pos)) : (out.len - next_pos);
                    uint32_t hit2 = classify_one_path(out.data + next_pos);
                    if (hit2) {
                        mask |= hit2;
                        if (!sample[0]) copy_single_line_utf8(sample, sizeof(sample),
                                                              out.data + next_pos, strlen(out.data + next_pos));
                    }
                    pos = nul2 ? (next_pos + rlen2 + 1u) : out.len;
                    continue;
                }
            }
        }
        pos = nul ? (pos + rlen + 1u) : out.len;
    }
    buf_free(&out);

    if (reason_out && reason_cap > 0) {
        if (!git_ok) {
            snprintf(reason_out, reason_cap, "git status unavailable (preserving prior risk)");
        } else if (mask == ODD_RISK_NONE) {
            snprintf(reason_out, reason_cap, "none");
        } else {
            char rb[128];
            odd_risk_format(mask, rb, sizeof(rb));
            snprintf(reason_out, reason_cap, "%s (e.g. %s)", rb, sample[0] ? sample : "diff");
        }
    }
    return mask;
}

uint32_t odd_classify_git_diff(OddEngine *o, const char *repo_dir,
                               volatile sig_atomic_t *cancel_flag) {
    char reason[256];
    bool git_ok = false;
    uint32_t mask = odd_classify_git_diff_ro(repo_dir, cancel_flag, reason, sizeof(reason), &git_ok);
    if (o) {
        /* S33-B6: Never fail-open (never clear an existing risk_mask when git fails/times out!). */
        if (git_ok) {
            o->risk_mask = mask;
            snprintf(o->risk_reason, sizeof(o->risk_reason), "%s", reason);
            o->updated_ts = now_unix_sec();
            (void)odd_save(o);
        }
        return o->risk_mask;
    }
    return mask;
}

bool odd_verdict_is_pass(const char *text, size_t len) {
    if (!text || len == 0) return false;
    /* S33-B4: Reject embedded NUL bytes that could hide trailing FAIL text. */
    if (memchr(text, '\0', len) != NULL) return false;
    size_t end = len;
    while (end > 0 && (text[end - 1u] == '\n' || text[end - 1u] == '\r' ||
                       text[end - 1u] == ' '  || text[end - 1u] == '\t')) {
        end--;
    }
    if (end == 0) return false;
    size_t start = end;
    while (start > 0 && text[start - 1u] != '\n' && text[start - 1u] != '\r') {
        start--;
    }
    while (start < end && (text[start] == ' ' || text[start] == '\t')) start++;
    size_t llen = end - start;
    return llen == 13u && memcmp(text + start, "VERDICT: PASS", 13u) == 0;
}

uint64_t odd_mirror_to_vault(const OddEngine *o, Store *gstore, const char *project_id) {
    if (!o || !gstore || !o->slug[0]) return 0;
    char key[96], title[128], rbuf[128];
    snprintf(key, sizeof(key), "odd/%s", o->slug);
    snprintf(title, sizeof(title), "ODD %s [%s]", o->slug, odd_phase_to_str(o->phase));
    odd_risk_format(o->risk_mask, rbuf, sizeof(rbuf));
    Buf body;
    buf_init(&body);
    buf_append_f(&body, "doc=%s mode=%s phase=%s specs=%u tasks=%u/%u risk=%s verified=%s",
                 o->doc_path[0] ? o->doc_path : "-",
                 odd_mode_to_str(o->mode), odd_phase_to_str(o->phase),
                 o->spec_count, o->task_done, o->task_count,
                 rbuf, o->verified ? "yes" : "no");
    uint64_t gid = store_mem_put_ex(gstore, MEM_KIND_SPEC, key, title,
                                    body.data ? body.data : "", o->doc_path,
                                    project_id ? project_id : "", MEM_SCOPE_PROJECT,
                                    MEM_FLAG_PINNED, 0u);
    buf_free(&body);
    return gid;
}

void odd_build_prompt_block(const OddEngine *o, Buf *out) {
    if (!o || !out) return;
    if (o->mode == ODD_MODE_FAST && o->phase == ODD_PHASE_IDLE && !o->doc_path[0]) return;

    char rbuf[96];
    odd_risk_format(o->risk_mask, rbuf, sizeof(rbuf));
    const char *gate = "";
    switch (o->phase) {
        case ODD_PHASE_IDLE:
            gate = "Assess scope; call odd_state(init) for multi-step work.";
            break;
        case ODD_PHASE_EXPLORE:
            gate = "Explore read-only; record verbatim S# specs before writing.";
            break;
        case ODD_PHASE_SPEC:
            gate = "Finalize S#/T# in doc; transition to IMPLEMENT once clear.";
            break;
        case ODD_PHASE_IMPLEMENT:
            gate = odd_needs_verifier(o)
                   ? "Implement T# task-by-task with tests; high-risk diff requires --ro VERIFY."
                   : "Implement T# task-by-task with focused tests, then VERIFY.";
            break;
        case ODD_PHASE_VERIFY:
            gate = "Run checks + independent --ro verification; mark verified before DONE.";
            break;
        case ODD_PHASE_DONE:
            gate = "Feature verified and closed.";
            break;
    }

    Buf tmp;
    buf_init(&tmp);
    buf_append_f(&tmp,
                 "\n[ODD FSM] mode=%s phase=%s doc=%s specs=%u tasks=%u/%u risk=%s verified=%s\n"
                 "Gate: %s\n",
                 odd_mode_to_str(o->mode), odd_phase_to_str(o->phase),
                 o->doc_path[0] ? o->doc_path : "-",
                 o->spec_count, o->task_done, o->task_count,
                 rbuf, o->verified ? "yes" : "no", gate);
    size_t keep = tmp.len;
    if (keep > ODD_MAX_PROMPT_BYTES) {
        keep = ODD_MAX_PROMPT_BYTES;
        while (keep > 0 && (((unsigned char)tmp.data[keep] & 0xC0u) == 0x80u)) keep--;
    }
    buf_append(out, tmp.data, keep);
    buf_free(&tmp);
}

void odd_format_status(const OddEngine *o, bool as_json, Buf *out) {
    if (!o || !out) return;
    char rbuf[128];
    odd_risk_format(o->risk_mask, rbuf, sizeof(rbuf));
    if (as_json) {
        buf_append_str(out, "{\"mode\":");
        const char *ms = odd_mode_to_str(o->mode);
        buf_append_json_str(out, ms, strlen(ms));
        buf_append_str(out, ",\"phase\":");
        const char *ps = odd_phase_to_str(o->phase);
        buf_append_json_str(out, ps, strlen(ps));
        buf_append_str(out, ",\"slug\":");
        buf_append_json_str(out, o->slug, strlen(o->slug));
        buf_append_str(out, ",\"title\":");
        buf_append_json_str(out, o->title, strlen(o->title));
        buf_append_str(out, ",\"doc_path\":");
        buf_append_json_str(out, o->doc_path, strlen(o->doc_path));
        buf_append_str(out, ",\"risk\":");
        buf_append_json_str(out, rbuf, strlen(rbuf));
        buf_append_str(out, ",\"risk_reason\":");
        buf_append_json_str(out, o->risk_reason, strlen(o->risk_reason));
        buf_append_f(out, ",\"needs_verifier\":%s,\"verified\":%s,\"specs\":%u,\"tasks_done\":%u,\"tasks_total\":%u}",
                     odd_needs_verifier(o) ? "true" : "false",
                     o->verified ? "true" : "false",
                     o->spec_count, o->task_done, o->task_count);
    } else {
        buf_append_f(out,
                     "ODD: mode=%s · phase=%s · doc=%s · specs=%u · tasks=%u/%u · risk=%s%s · verified=%s",
                     odd_mode_to_str(o->mode), odd_phase_to_str(o->phase),
                     o->doc_path[0] ? o->doc_path : "-",
                     o->spec_count, o->task_done, o->task_count,
                     rbuf, odd_needs_verifier(o) ? " (verifier required)" : "",
                     o->verified ? "yes" : "no");
    }
}

void odd_tool_execute(OddEngine *o, const char *repo_dir, Store *gstore,
                      const char *project_id, const char *args_json, size_t args_len,
                      bool read_only, volatile sig_atomic_t *cancel_flag,
                      Buf *out, bool *is_err_out) {
    *is_err_out = false;
    Arena a;
    arena_init(&a, 8192u);
    const JsonVal *v = json_parse(args_json && args_len ? args_json : "{}",
                                  args_json && args_len ? args_len : 2u, &a, NULL);
    if (!v || v->type != JSON_OBJ) {
        buf_append_str(out, "error: invalid JSON arguments for odd_state");
        *is_err_out = true;
        arena_free(&a);
        return;
    }
    const char *act = json_get_str(v, "action", "status");
    char err[256];
    err[0] = '\0';

    /* S33-B1: Agents can NEVER change/downgrade ODD mode (only human CLI/REPL can). */
    if (strcmp(act, "mode") == 0) {
        buf_append_str(out, "error: ODD mode can only be changed by the user (/odd or zaiq odd mode)");
        *is_err_out = true;
        arena_free(&a);
        return;
    }

    bool is_ro_act = (strcmp(act, "status") == 0 || strcmp(act, "classify") == 0);
    if (read_only && !is_ro_act) {
        buf_append_f(out, "error: odd_state action '%s' is disabled in read-only mode (--ro)", act);
        *is_err_out = true;
        arena_free(&a);
        return;
    }

    if (strcmp(act, "status") == 0) {
        odd_rescan_doc_counts(o);
        odd_format_status(o, false, out);
    } else if (strcmp(act, "classify") == 0) {
        if (read_only) {
            /* S33-B3: Strictly zero filesystem writes in --ro mode! */
            OddEngine snap = *o;
            char rr[256];
            bool gok = false;
            uint32_t m = odd_classify_git_diff_ro(repo_dir, cancel_flag, rr, sizeof(rr), &gok);
            if (gok) {
                snap.risk_mask = m;
                snprintf(snap.risk_reason, sizeof(snap.risk_reason), "%s", rr);
            }
            odd_format_status(&snap, false, out);
        } else {
            (void)odd_classify_git_diff(o, repo_dir, cancel_flag);
            odd_format_status(o, false, out);
        }
    } else if (strcmp(act, "init") == 0) {
        const char *slug = json_get_str(v, "slug", "");
        const char *title = json_get_str(v, "title", slug);
        const char *req = json_get_str(v, "text", "");
        if (!odd_feature_init(o, repo_dir, slug, title, req, err, sizeof(err))) {
            buf_append_f(out, "error: %s", err[0] ? err : "odd init failed");
            *is_err_out = true;
        } else {
            (void)odd_mirror_to_vault(o, gstore, project_id);
            odd_format_status(o, false, out);
        }
    } else if (strcmp(act, "phase") == 0) {
        OddPhase np = ODD_PHASE_IDLE;
        if (!odd_phase_from_str(json_get_str(v, "phase", ""), &np)) {
            buf_append_str(out, "error: invalid phase (IDLE|EXPLORE|SPEC|IMPLEMENT|VERIFY|DONE)");
            *is_err_out = true;
        } else if (!odd_transition(o, np, err, sizeof(err))) {
            buf_append_f(out, "error: %s", err[0] ? err : "phase transition rejected");
            *is_err_out = true;
        } else {
            (void)odd_mirror_to_vault(o, gstore, project_id);
            odd_format_status(o, false, out);
        }
    } else if (strcmp(act, "spec") == 0) {
        if (!odd_add_spec(o, json_get_str(v, "text", ""), err, sizeof(err))) {
            buf_append_f(out, "error: %s", err[0] ? err : "odd add_spec failed");
            *is_err_out = true;
        } else {
            (void)odd_mirror_to_vault(o, gstore, project_id);
            odd_format_status(o, false, out);
        }
    } else if (strcmp(act, "task") == 0) {
        if (!odd_add_task(o, json_get_str(v, "text", ""), err, sizeof(err))) {
            buf_append_f(out, "error: %s", err[0] ? err : "odd add_task failed");
            *is_err_out = true;
        } else {
            (void)odd_mirror_to_vault(o, gstore, project_id);
            odd_format_status(o, false, out);
        }
    } else if (strcmp(act, "done_task") == 0) {
        int64_t tn = json_get_i64(v, "task_num", 0);
        const char *cref = json_get_str(v, "ref", "");
        if (tn <= 0 || tn > (int64_t)UINT32_MAX ||
            !odd_mark_task_done(o, (uint32_t)tn, cref, err, sizeof(err))) {
            buf_append_f(out, "error: %s", err[0] ? err : "odd mark_task_done failed");
            *is_err_out = true;
        } else {
            (void)odd_mirror_to_vault(o, gstore, project_id);
            odd_format_status(o, false, out);
        }
    } else if (strcmp(act, "log") == 0) {
        if (!odd_append_log(o, json_get_str(v, "text", ""), err, sizeof(err))) {
            buf_append_f(out, "error: %s", err[0] ? err : "odd log failed");
            *is_err_out = true;
        } else {
            odd_format_status(o, false, out);
        }
    } else {
        buf_append_f(out, "error: unknown odd_state action '%s'", act);
        *is_err_out = true;
    }
    arena_free(&a);
}
