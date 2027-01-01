#include "projects.h"
#include "json.h"
#include "session.h"
#include "ui.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

#define PROJ_MAX_JSON_BYTES    (2u * 1024u * 1024u)
#define PROJ_MAX_CLAUDE_BYTES  (8u * 1024u * 1024u)
#define PROJ_MAX_AG_DB_BYTES   (32u * 1024u * 1024u)

static const char *const ALLOWED_COLORS[] = {
    "sky", "emerald", "amber", "violet", "rose", "slate"
};

bool proj_valid_id(const char *id) {
    if (!id || !id[0]) return false;
    size_t n = strlen(id);
    if (n < 2u || n > 36u) return false;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)id[i];
        if (!(isalnum(c) || c == '_' || c == '-')) return false;
    }
    return true;
}

void proj_sanitize_text(const char *raw, char *out, size_t cap) {
    if (!out || cap == 0) return;
    out[0] = '\0';
    if (!raw) return;
    size_t o = 0;
    const unsigned char *p = (const unsigned char *)raw;
    while (*p && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')) p++;
    while (*p && o + 1u < cap) {
        if (*p == 0x1bu) { /* strip ANSI CSI/OSC sequences */
            p++;
            if (*p == '[') {
                p++;
                while (*p && !(*p >= 0x40u && *p <= 0x7eu)) p++;
                if (*p) p++;
            } else if (*p == ']') {
                p++;
                while (*p && *p != 0x07u && !(*p == 0x1bu && p[1] == '\\')) p++;
                if (*p == 0x07u) p++;
                else if (*p == 0x1bu && p[1] == '\\') p += 2;
            }
            continue;
        }
        if (*p == 0xc2u && p[1] >= 0x80u && p[1] <= 0x9fu) { p += 2; continue; }
        if (*p < 0x20u || *p == 0x7fu) { p++; continue; }
        out[o++] = (char)*p++;
    }
    while (o > 0 && (out[o - 1u] == ' ' || out[o - 1u] == '\t')) o--;
    out[o] = '\0';
}

bool proj_norm_tag(const char *raw, char *out, size_t cap) {
    if (!out || cap < 2u) return false;
    out[0] = '\0';
    if (!raw) return false;
    while (*raw == ' ' || *raw == '\t' || *raw == '#') raw++;
    size_t o = 0;
    for (const unsigned char *p = (const unsigned char *)raw; *p && o + 1u < cap && o < 24u; p++) {
        unsigned char c = *p;
        if (isupper(c)) c = (unsigned char)tolower(c);
        if (isalnum(c) || c == '-' || c == '_') {
            out[o++] = (char)c;
        } else if (c == ' ' || c == '/') {
            if (o > 0 && out[o - 1u] != '-') out[o++] = '-';
        }
    }
    while (o > 0 && (out[o - 1u] == '-' || out[o - 1u] == '_')) o--;
    out[o] = '\0';
    return o > 0;
}

static const char *norm_color(const char *c, size_t fallback_idx) {
    if (c && c[0]) {
        for (size_t i = 0; i < sizeof(ALLOWED_COLORS) / sizeof(ALLOWED_COLORS[0]); i++) {
            if (strcasecmp(c, ALLOWED_COLORS[i]) == 0) return ALLOWED_COLORS[i];
        }
    }
    return ALLOWED_COLORS[fallback_idx % (sizeof(ALLOWED_COLORS) / sizeof(ALLOWED_COLORS[0]))];
}

static const char *norm_source(const char *s) {
    if (!s || !s[0]) return "manual";
    if (strcasecmp(s, "claude") == 0) return "claude";
    if (strcasecmp(s, "codex") == 0) return "codex";
    if (strcasecmp(s, "antigravity") == 0 || strcasecmp(s, "agy") == 0) return "antigravity";
    return "manual";
}

static bool is_existing_abs_dir(const char *raw, char out_real[4096]) {
    if (!raw || raw[0] != '/') return false;
    for (const unsigned char *p = (const unsigned char *)raw; *p; p++) {
        if (*p < 0x20u || *p == 0x7fu) return false;
    }
    char rp[PATH_MAX];
    if (!realpath(raw, rp)) return false;
    struct stat st;
    if (stat(rp, &st) != 0 || !S_ISDIR(st.st_mode)) return false;
    if (strlen(rp) >= 4096u) return false;
    snprintf(out_real, 4096u, "%s", rp);
    return true;
}

static void proj_copy_str(char *dst, size_t cap, const char *src) {
    if (!dst || cap == 0) return;
    if (!src) { dst[0] = '\0'; return; }
    size_t n = strlen(src);
    if (n >= cap) n = cap - 1u;
    if (n > 0) memmove(dst, src, n);
    dst[n] = '\0';
}

static const char *path_basename_safe(const char *p) {
    if (!p || !p[0]) return "project";
    const char *sl = strrchr(p, '/');
    return (sl && sl[1]) ? (sl + 1) : p;
}

/* Safe leaf-O_NOFOLLOW ~/.zaiq opener (allows macOS /tmp -> /private/tmp ancestor symlinks). */
static int open_zaiq_home_dir(const char *home_dir, bool create) {
    if (!home_dir || home_dir[0] != '/') return -1;
    char zdir[4096];
    if (!path_join(zdir, sizeof(zdir), home_dir, ".zaiq")) return -1;
    int hfd = open(home_dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (hfd < 0 && errno == ENOENT && create) {
        if (!mkdir_p(home_dir)) return -1;
        hfd = open(home_dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    }
    if (hfd < 0) return -1;
    int zfd = openat(hfd, ".zaiq", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (zfd < 0 && errno == ENOENT && create) {
        if (mkdirat(hfd, ".zaiq", 0700) != 0 && errno != EEXIST) { close(hfd); return -1; }
        zfd = openat(hfd, ".zaiq", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    }
    close(hfd);
    if (zfd < 0) return -1;
    struct stat st;
    if (fstat(zfd, &st) != 0 || !S_ISDIR(st.st_mode) || st.st_uid != geteuid()) {
        close(zfd);
        return -1;
    }
    return zfd;
}

static int flock_retry(int fd, int op) {
    int r;
    do { r = flock(fd, op); } while (r < 0 && errno == EINTR);
    return r;
}

/* Returns: 1 = read regular file, 0 = ENOENT (absent), -1 = error/symlink/wrong-owner/oversized (fail-closed!) */
static int read_reg_dirfd(int dfd, const char *fname, Buf *out, size_t max_bytes) {
    buf_clear(out);
    int fd = openat(dfd, fname, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return (errno == ENOENT) ? 0 : -1;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != geteuid() ||
        st.st_size < 0 || (uint64_t)st.st_size > max_bytes) {
        close(fd);
        return -1;
    }
    if (st.st_size == 0) { close(fd); return 1; }
    char *raw = (char *)malloc((size_t)st.st_size + 1u);
    if (!raw) { close(fd); return -1; }
    ssize_t got = pread_all_fd(fd, raw, (size_t)st.st_size, 0);
    close(fd);
    if (got < 0) { free(raw); return -1; }
    bool ok = buf_append(out, raw, (size_t)got);
    free(raw);
    return ok ? 1 : -1;
}

static bool atomic_write_dirfd_0600(int dfd, const char *fname, const void *data, size_t len) {
    if (dfd < 0 || !fname || !fname[0] || strchr(fname, '/') != NULL) return false;
    struct stat st;
    if (fstatat(dfd, fname, &st, AT_SYMLINK_NOFOLLOW) == 0) {
        if (!S_ISREG(st.st_mode) || st.st_uid != geteuid()) return false;
    } else if (errno != ENOENT) {
        return false;
    }
    static _Atomic uint64_t s_seq = 0;
    char tmp[128];
    int tfd = -1;
    for (int i = 0; i < 16 && tfd < 0; i++) {
        uint64_t q = atomic_fetch_add(&s_seq, 1u) + 1u;
        snprintf(tmp, sizeof(tmp), ".zaiq_p_%ld_%llu", (long)getpid(), (unsigned long long)q);
        tfd = openat(dfd, tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (tfd < 0 && errno != EEXIST) return false;
    }
    if (tfd < 0) return false;
    bool ok = (fchmod(tfd, 0600) == 0) &&
              (len == 0 || write_all_fd(tfd, data, len)) &&
              (fsync(tfd) == 0);
    if (close(tfd) != 0) ok = false;
    if (ok) {
        if (fstatat(dfd, fname, &st, AT_SYMLINK_NOFOLLOW) == 0) {
            if (!S_ISREG(st.st_mode) || st.st_uid != geteuid()) ok = false;
        } else if (errno != ENOENT) {
            ok = false;
        }
    }
    if (ok && renameat(dfd, tmp, dfd, fname) != 0) ok = false;
    if (!ok) { (void)unlinkat(dfd, tmp, 0); return false; }
    (void)fsync(dfd);
    return true;
}

/* ---- projects.json Load / Save (Unlocked under caller's flock(zfd)) ---- */

/* Forward declarations for cross-file cleanup on project deletion under shared flock(zfd). */
static bool chat_org_parse_unlocked(int zfd, ChatOrgMap *out);
static bool chat_org_write_unlocked(int zfd, const ChatOrgMap *m);

/* Fail-closed parser: returns true on valid JSON object or absent file (ENOENT); false on I/O, symlink, or syntax error! */
static bool proj_store_parse_unlocked(int zfd, ProjStore *out) {
    memset(out, 0, sizeof(*out));
    Buf raw; buf_init(&raw);
    int rr = read_reg_dirfd(zfd, "projects.json", &raw, PROJ_MAX_JSON_BYTES);
    if (rr == 0) { buf_free(&raw); return true; }
    if (rr < 0 || raw.len == 0) { buf_free(&raw); return false; }
    Arena a; arena_init(&a, 32768u);
    const JsonVal *root = json_parse(raw.data, raw.len, &a, NULL);
    if (!root || root->type != JSON_OBJ) {
        arena_free(&a);
        buf_free(&raw);
        return false;
    }
    {
        const char *aid = json_get_str(root, "active_project_id", "");
        if (proj_valid_id(aid)) snprintf(out->active_id, sizeof(out->active_id), "%s", aid);
        const JsonVal *arr = json_get(root, "projects");
        size_t alen = json_arr_len(arr);
        for (size_t i = 0; i < alen && out->n < PROJ_MAX_PROJECTS; i++) {
            const JsonVal *it = json_arr_get(arr, i);
            if (!it || it->type != JSON_OBJ) continue;
            const char *id = json_get_str(it, "id", "");
            if (!proj_valid_id(id)) continue;
            bool dup_id = false;
            for (size_t j = 0; j < out->n; j++) {
                if (strcmp(out->items[j].id, id) == 0) { dup_id = true; break; }
            }
            if (dup_id) continue;

            ProjRec *r = &out->items[out->n];
            memset(r, 0, sizeof(*r));
            snprintf(r->id, sizeof(r->id), "%s", id);
            proj_sanitize_text(json_get_str(it, "name", ""), r->name, sizeof(r->name));
            snprintf(r->color, sizeof(r->color), "%s", norm_color(json_get_str(it, "color", ""), out->n));
            snprintf(r->source, sizeof(r->source), "%s", norm_source(json_get_str(it, "source", "")));
            r->pinned = json_get_bool(it, "pinned", false);
            int64_t af = json_get_i64(it, "active_folder", 0);
            r->active_folder = af > 0 ? (size_t)af : 0u;
            int64_t ua = json_get_i64(it, "updated_at", 0);
            r->updated_at = ua > 0 ? (uint64_t)ua : 0u;

            const JsonVal *farr = json_get(it, "folders");
            size_t flen = json_arr_len(farr);
            for (size_t fi = 0; fi < flen && r->n_folders < PROJ_MAX_FOLDERS; fi++) {
                const JsonVal *fj = json_arr_get(farr, fi);
                const char *fp = NULL;
                const char *fl = NULL;
                if (fj && fj->type == JSON_STR) {
                    fp = fj->u.str.ptr;
                } else if (fj && fj->type == JSON_OBJ) {
                    fp = json_get_str(fj, "path", "");
                    fl = json_get_str(fj, "label", "");
                }
                if (!fp || fp[0] != '/') continue;
                bool fdup = false;
                for (size_t k = 0; k < r->n_folders; k++) {
                    if (strcmp(r->folders[k].path, fp) == 0) { fdup = true; break; }
                }
                if (fdup) continue;
                snprintf(r->folders[r->n_folders].path, sizeof(r->folders[0].path), "%s", fp);
                proj_sanitize_text((fl && fl[0]) ? fl : path_basename_safe(fp),
                                   r->folders[r->n_folders].label, sizeof(r->folders[0].label));
                if (!r->folders[r->n_folders].label[0]) {
                    proj_copy_str(r->folders[r->n_folders].label, sizeof(r->folders[0].label),
                                  path_basename_safe(fp));
                }
                r->n_folders++;
            }
            if (r->n_folders == 0) continue;
            if (r->active_folder >= r->n_folders) r->active_folder = 0u;
            if (!r->name[0]) proj_copy_str(r->name, sizeof(r->name), r->folders[0].label);
            out->n++;
        }
    }
    arena_free(&a);
    buf_free(&raw);
    return true;
}

static bool proj_store_write_unlocked(int zfd, const ProjStore *st) {
    Buf b; buf_init(&b);
    buf_append_str(&b, "{\"version\":1,\"active_project_id\":");
    buf_append_json_str(&b, st->active_id, strlen(st->active_id));
    buf_append_str(&b, ",\"projects\":[");
    for (size_t i = 0; i < st->n; i++) {
        const ProjRec *r = &st->items[i];
        if (i > 0) buf_append_ch(&b, ',');
        buf_append_str(&b, "{\"id\":");
        buf_append_json_str(&b, r->id, strlen(r->id));
        buf_append_str(&b, ",\"name\":");
        buf_append_json_str(&b, r->name, strlen(r->name));
        buf_append_str(&b, ",\"color\":");
        buf_append_json_str(&b, r->color, strlen(r->color));
        buf_append_str(&b, ",\"source\":");
        buf_append_json_str(&b, r->source, strlen(r->source));
        buf_append_f(&b, ",\"pinned\":%s,\"active_folder\":%zu,\"updated_at\":%llu,\"folders\":[",
                     r->pinned ? "true" : "false", r->active_folder,
                     (unsigned long long)r->updated_at);
        for (size_t f = 0; f < r->n_folders; f++) {
            if (f > 0) buf_append_ch(&b, ',');
            buf_append_str(&b, "{\"path\":");
            buf_append_json_str(&b, r->folders[f].path, strlen(r->folders[f].path));
            buf_append_str(&b, ",\"label\":");
            buf_append_json_str(&b, r->folders[f].label, strlen(r->folders[f].label));
            buf_append_ch(&b, '}');
        }
        buf_append_str(&b, "]}");
    }
    buf_append_str(&b, "]}\n");
    bool ok = atomic_write_dirfd_0600(zfd, "projects.json", b.data, b.len);
    buf_free(&b);
    return ok;
}

static void proj_gen_id(const ProjStore *st, char out[40]) {
    for (int attempt = 0; attempt < 16; attempt++) {
        char hx[17];
        if (!random_hex_token(hx, 6u)) snprintf(hx, sizeof(hx), "%012llx", (unsigned long long)now_mono_ns());
        snprintf(out, 40u, "p_%s", hx);
        bool exists = false;
        for (size_t i = 0; i < st->n; i++) {
            if (strcmp(st->items[i].id, out) == 0) { exists = true; break; }
        }
        if (!exists) return;
    }
    snprintf(out, 40u, "p_%llu", (unsigned long long)now_mono_ns());
}

static int proj_find_by_id(const ProjStore *st, const char *id) {
    if (!st || !id || !id[0]) return -1;
    for (size_t i = 0; i < st->n; i++) {
        if (strcmp(st->items[i].id, id) == 0) return (int)i;
    }
    return -1;
}

bool projects_match_cwd(const ProjStore *st, const char *cwd_abs,
                        char *proj_id_out, size_t cap, size_t *folder_idx_out) {
    if (proj_id_out && cap) proj_id_out[0] = '\0';
    if (folder_idx_out) *folder_idx_out = 0;
    if (!st || !cwd_abs || cwd_abs[0] != '/') return false;
    char rp[4096];
    const char *target = is_existing_abs_dir(cwd_abs, rp) ? rp : cwd_abs;
    /* Exact folder match first (prefer active project if shared). */
    for (int pass = 0; pass < 2; pass++) {
        for (size_t i = 0; i < st->n; i++) {
            bool is_act = (strcmp(st->items[i].id, st->active_id) == 0);
            if ((pass == 0 && !is_act) || (pass == 1 && is_act)) continue;
            for (size_t f = 0; f < st->items[i].n_folders; f++) {
                if (strcmp(st->items[i].folders[f].path, target) == 0) {
                    if (proj_id_out && cap) snprintf(proj_id_out, cap, "%s", st->items[i].id);
                    if (folder_idx_out) *folder_idx_out = f;
                    return true;
                }
            }
        }
    }
    return false;
}

bool projects_load(const char *home_dir, ProjStore *out) {
    if (!out) return false;
    memset(out, 0, sizeof(*out));
    int zfd = open_zaiq_home_dir(home_dir, false);
    if (zfd < 0) return false;
    if (flock_retry(zfd, LOCK_SH) != 0) { close(zfd); return false; }
    bool ok = proj_store_parse_unlocked(zfd, out);
    (void)flock_retry(zfd, LOCK_UN);
    close(zfd);
    return ok;
}

bool projects_ensure_folder(const char *home_dir, const char *cwd_abs, const char *source,
                            bool make_active, ProjRec *out_rec) {
    char rp[4096];
    if (!is_existing_abs_dir(cwd_abs, rp)) return false;
    int zfd = open_zaiq_home_dir(home_dir, true);
    if (zfd < 0) return false;
    if (flock_retry(zfd, LOCK_EX) != 0) { close(zfd); return false; }
    ProjStore *st = (ProjStore *)calloc(1u, sizeof(ProjStore));
    if (!st) { (void)flock_retry(zfd, LOCK_UN); close(zfd); return false; }
    if (!proj_store_parse_unlocked(zfd, st)) {
        free(st); (void)flock_retry(zfd, LOCK_UN); close(zfd); return false;
    }

    char mid[40] = {0};
    size_t fidx = 0;
    bool ok = false;
    if (projects_match_cwd(st, rp, mid, sizeof(mid), &fidx)) {
        int idx = proj_find_by_id(st, mid);
        if (idx >= 0) {
            st->items[idx].active_folder = fidx;
            st->items[idx].updated_at = now_unix_sec();
            if (make_active) proj_copy_str(st->active_id, sizeof(st->active_id), st->items[idx].id);
            ok = proj_store_write_unlocked(zfd, st);
            if (ok && out_rec) *out_rec = st->items[idx];
        }
    } else if (st->n < PROJ_MAX_PROJECTS) {
        ProjRec *r = &st->items[st->n];
        memset(r, 0, sizeof(*r));
        proj_gen_id(st, r->id);
        proj_sanitize_text(path_basename_safe(rp), r->name, sizeof(r->name));
        if (!r->name[0]) strcpy(r->name, "Project");
        proj_copy_str(r->color, sizeof(r->color), norm_color(NULL, st->n));
        proj_copy_str(r->source, sizeof(r->source), norm_source(source));
        r->updated_at = now_unix_sec();
        r->n_folders = 1u;
        proj_copy_str(r->folders[0].path, sizeof(r->folders[0].path), rp);
        proj_copy_str(r->folders[0].label, sizeof(r->folders[0].label), r->name);
        if (make_active || !st->active_id[0]) proj_copy_str(st->active_id, sizeof(st->active_id), r->id);
        st->n++;
        ok = proj_store_write_unlocked(zfd, st);
        if (ok && out_rec) *out_rec = *r;
    }
    free(st);
    (void)flock_retry(zfd, LOCK_UN);
    close(zfd);
    return ok;
}

bool projects_create(const char *home_dir, const char *name, const char *color, const char *source,
                     const char **folder_paths, size_t n_folders, bool make_active,
                     ProjRec *out_rec, char *err, size_t err_cap) {
    if (err && err_cap) err[0] = '\0';
    if (!folder_paths || n_folders == 0) {
        if (err && err_cap) snprintf(err, err_cap, "at least one existing folder path is required");
        return false;
    }
    ProjFolder *valid = (ProjFolder *)calloc(PROJ_MAX_FOLDERS, sizeof(ProjFolder));
    if (!valid) return false;
    size_t nv = 0;
    for (size_t i = 0; i < n_folders && nv < PROJ_MAX_FOLDERS; i++) {
        char rp[4096];
        if (!is_existing_abs_dir(folder_paths[i], rp)) continue;
        bool dup = false;
        for (size_t j = 0; j < nv; j++) {
            if (strcmp(valid[j].path, rp) == 0) { dup = true; break; }
        }
        if (dup) continue;
        proj_copy_str(valid[nv].path, sizeof(valid[nv].path), rp);
        proj_sanitize_text(path_basename_safe(rp), valid[nv].label, sizeof(valid[nv].label));
        if (!valid[nv].label[0]) strcpy(valid[nv].label, "folder");
        nv++;
    }
    if (nv == 0) {
        free(valid);
        if (err && err_cap) snprintf(err, err_cap, "folder path must be an existing absolute directory");
        return false;
    }
    int zfd = open_zaiq_home_dir(home_dir, true);
    if (zfd < 0) {
        free(valid);
        if (err && err_cap) snprintf(err, err_cap, "unsafe or inaccessible ~/.zaiq directory");
        return false;
    }
    if (flock_retry(zfd, LOCK_EX) != 0) { free(valid); close(zfd); return false; }
    ProjStore *st = (ProjStore *)calloc(1u, sizeof(ProjStore));
    if (!st) { free(valid); (void)flock_retry(zfd, LOCK_UN); close(zfd); return false; }
    bool ok = false;
    if (!proj_store_parse_unlocked(zfd, st)) {
        if (err && err_cap) snprintf(err, err_cap, "refusing to overwrite unreadable or corrupt projects.json");
    } else if (st->n >= PROJ_MAX_PROJECTS) {
        if (err && err_cap) snprintf(err, err_cap, "project limit reached (%u)", (unsigned)PROJ_MAX_PROJECTS);
    } else {
        ProjRec *r = &st->items[st->n];
        memset(r, 0, sizeof(*r));
        proj_gen_id(st, r->id);
        proj_sanitize_text((name && name[0]) ? name : valid[0].label, r->name, sizeof(r->name));
        if (!r->name[0]) proj_copy_str(r->name, sizeof(r->name), valid[0].label);
        proj_copy_str(r->color, sizeof(r->color), norm_color(color, st->n));
        proj_copy_str(r->source, sizeof(r->source), norm_source(source));
        r->updated_at = now_unix_sec();
        r->n_folders = nv;
        memcpy(r->folders, valid, nv * sizeof(ProjFolder));
        if (make_active || !st->active_id[0]) proj_copy_str(st->active_id, sizeof(st->active_id), r->id);
        st->n++;
        ok = proj_store_write_unlocked(zfd, st);
        if (!ok && err && err_cap) snprintf(err, err_cap, "failed persisting projects.json");
        if (ok && out_rec) *out_rec = *r;
    }
    free(valid);
    free(st);
    (void)flock_retry(zfd, LOCK_UN);
    close(zfd);
    return ok;
}

bool projects_update(const char *home_dir, const char *id, const char *name_opt,
                     const char *color_opt, int pinned_opt, ProjRec *out_rec,
                     char *err, size_t err_cap) {
    if (err && err_cap) err[0] = '\0';
    if (!proj_valid_id(id)) {
        if (err && err_cap) snprintf(err, err_cap, "invalid project id");
        return false;
    }
    int zfd = open_zaiq_home_dir(home_dir, true);
    if (zfd < 0) return false;
    if (flock_retry(zfd, LOCK_EX) != 0) { close(zfd); return false; }
    ProjStore *st = (ProjStore *)calloc(1u, sizeof(ProjStore));
    if (!st) { (void)flock_retry(zfd, LOCK_UN); close(zfd); return false; }
    bool ok = false;
    if (!proj_store_parse_unlocked(zfd, st)) {
        if (err && err_cap) snprintf(err, err_cap, "refusing to overwrite unreadable or corrupt projects.json");
    } else {
        int idx = proj_find_by_id(st, id);
        if (idx < 0) {
            if (err && err_cap) snprintf(err, err_cap, "project not found");
        } else {
            ProjRec *r = &st->items[idx];
            if (name_opt && name_opt[0]) {
                char clean[80];
                proj_sanitize_text(name_opt, clean, sizeof(clean));
                if (clean[0]) proj_copy_str(r->name, sizeof(r->name), clean);
            }
            if (color_opt && color_opt[0]) {
                proj_copy_str(r->color, sizeof(r->color), norm_color(color_opt, (size_t)idx));
            }
            if (pinned_opt >= 0) r->pinned = (pinned_opt != 0);
            r->updated_at = now_unix_sec();
            ok = proj_store_write_unlocked(zfd, st);
            if (ok && out_rec) *out_rec = *r;
        }
    }
    free(st);
    (void)flock_retry(zfd, LOCK_UN);
    close(zfd);
    return ok;
}

bool projects_select(const char *home_dir, const char *id, int folder_idx_opt,
                     ProjRec *out_rec, char *err, size_t err_cap) {
    if (err && err_cap) err[0] = '\0';
    if (!proj_valid_id(id)) {
        if (err && err_cap) snprintf(err, err_cap, "invalid project id");
        return false;
    }
    int zfd = open_zaiq_home_dir(home_dir, true);
    if (zfd < 0) return false;
    if (flock_retry(zfd, LOCK_EX) != 0) { close(zfd); return false; }
    ProjStore *st = (ProjStore *)calloc(1u, sizeof(ProjStore));
    if (!st) { (void)flock_retry(zfd, LOCK_UN); close(zfd); return false; }
    bool ok = false;
    if (!proj_store_parse_unlocked(zfd, st)) {
        if (err && err_cap) snprintf(err, err_cap, "refusing to overwrite unreadable or corrupt projects.json");
    } else {
        int idx = proj_find_by_id(st, id);
        if (idx < 0) {
            if (err && err_cap) snprintf(err, err_cap, "project not found");
        } else {
            ProjRec *r = &st->items[idx];
            size_t fi = (folder_idx_opt >= 0 && (size_t)folder_idx_opt < r->n_folders)
                ? (size_t)folder_idx_opt : r->active_folder;
            if (fi >= r->n_folders) fi = 0u;
            char rp[4096];
            if (!is_existing_abs_dir(r->folders[fi].path, rp)) {
                if (err && err_cap) snprintf(err, err_cap, "selected project folder no longer exists on disk");
            } else {
                proj_copy_str(r->folders[fi].path, sizeof(r->folders[fi].path), rp);
                r->active_folder = fi;
                r->updated_at = now_unix_sec();
                proj_copy_str(st->active_id, sizeof(st->active_id), r->id);
                ok = proj_store_write_unlocked(zfd, st);
                if (ok && out_rec) *out_rec = *r;
            }
        }
    }
    free(st);
    (void)flock_retry(zfd, LOCK_UN);
    close(zfd);
    return ok;
}

bool projects_add_folder(const char *home_dir, const char *id, const char *path,
                         const char *label_opt, ProjRec *out_rec, char *err, size_t err_cap) {
    if (err && err_cap) err[0] = '\0';
    char rp[4096];
    if (!proj_valid_id(id) || !is_existing_abs_dir(path, rp)) {
        if (err && err_cap) snprintf(err, err_cap, "valid project id and existing absolute folder path required");
        return false;
    }
    int zfd = open_zaiq_home_dir(home_dir, true);
    if (zfd < 0) return false;
    if (flock_retry(zfd, LOCK_EX) != 0) { close(zfd); return false; }
    ProjStore *st = (ProjStore *)calloc(1u, sizeof(ProjStore));
    if (!st) { (void)flock_retry(zfd, LOCK_UN); close(zfd); return false; }
    bool ok = false;
    if (!proj_store_parse_unlocked(zfd, st)) {
        if (err && err_cap) snprintf(err, err_cap, "refusing to overwrite unreadable or corrupt projects.json");
    } else {
        int idx = proj_find_by_id(st, id);
        if (idx < 0) {
            if (err && err_cap) snprintf(err, err_cap, "project not found");
        } else {
            ProjRec *r = &st->items[idx];
            bool dup = false;
            for (size_t f = 0; f < r->n_folders; f++) {
                if (strcmp(r->folders[f].path, rp) == 0) { dup = true; break; }
            }
            if (dup) {
                ok = true;
                if (out_rec) *out_rec = *r;
            } else if (r->n_folders >= PROJ_MAX_FOLDERS) {
                if (err && err_cap) snprintf(err, err_cap, "maximum folders per project reached (%u)", (unsigned)PROJ_MAX_FOLDERS);
            } else {
                ProjFolder *nf = &r->folders[r->n_folders++];
                proj_copy_str(nf->path, sizeof(nf->path), rp);
                proj_sanitize_text((label_opt && label_opt[0]) ? label_opt : path_basename_safe(rp),
                                   nf->label, sizeof(nf->label));
                if (!nf->label[0]) proj_copy_str(nf->label, sizeof(nf->label), path_basename_safe(rp));
                r->updated_at = now_unix_sec();
                ok = proj_store_write_unlocked(zfd, st);
                if (ok && out_rec) *out_rec = *r;
            }
        }
    }
    free(st);
    (void)flock_retry(zfd, LOCK_UN);
    close(zfd);
    return ok;
}

bool projects_remove_folder(const char *home_dir, const char *id, const char *path,
                            ProjRec *out_rec, char *err, size_t err_cap) {
    if (err && err_cap) err[0] = '\0';
    if (!proj_valid_id(id) || !path || path[0] != '/') {
        if (err && err_cap) snprintf(err, err_cap, "valid project id and folder path required");
        return false;
    }
    int zfd = open_zaiq_home_dir(home_dir, true);
    if (zfd < 0) return false;
    if (flock_retry(zfd, LOCK_EX) != 0) { close(zfd); return false; }
    ProjStore *st = (ProjStore *)calloc(1u, sizeof(ProjStore));
    if (!st) { (void)flock_retry(zfd, LOCK_UN); close(zfd); return false; }
    bool ok = false;
    if (!proj_store_parse_unlocked(zfd, st)) {
        if (err && err_cap) snprintf(err, err_cap, "refusing to overwrite unreadable or corrupt projects.json");
    } else {
        int idx = proj_find_by_id(st, id);
        if (idx < 0) {
            if (err && err_cap) snprintf(err, err_cap, "project not found");
        } else {
            ProjRec *r = &st->items[idx];
            if (r->n_folders <= 1u) {
                if (err && err_cap) snprintf(err, err_cap, "a project must keep at least one folder");
            } else {
                char target_p[4096];
                if (!is_existing_abs_dir(path, target_p)) {
                    size_t pl = strlen(path);
                    while (pl > 1u && path[pl - 1u] == '/') pl--;
                    if (pl >= sizeof(target_p)) pl = sizeof(target_p) - 1u;
                    memcpy(target_p, path, pl);
                    target_p[pl] = '\0';
                }
                int rem = -1;
                for (size_t f = 0; f < r->n_folders; f++) {
                    if (strcmp(r->folders[f].path, target_p) == 0 ||
                        strcmp(r->folders[f].path, path) == 0) { rem = (int)f; break; }
                }
                if (rem < 0) {
                    if (err && err_cap) snprintf(err, err_cap, "folder not found in project");
                } else {
                    for (size_t f = (size_t)rem; f + 1u < r->n_folders; f++) {
                        r->folders[f] = r->folders[f + 1u];
                    }
                    r->n_folders--;
                    if ((size_t)rem < r->active_folder) r->active_folder--;
                    else if (r->active_folder >= r->n_folders) r->active_folder = 0u;
                    r->updated_at = now_unix_sec();
                    ok = proj_store_write_unlocked(zfd, st);
                    if (ok && out_rec) *out_rec = *r;
                }
            }
        }
    }
    free(st);
    (void)flock_retry(zfd, LOCK_UN);
    close(zfd);
    return ok;
}

bool projects_reorder_folder(const char *home_dir, const char *id,
                             size_t from_idx, size_t to_idx,
                             ProjRec *out_rec, char *err, size_t err_cap) {
    if (err && err_cap) err[0] = '\0';
    if (!proj_valid_id(id)) {
        if (err && err_cap) snprintf(err, err_cap, "invalid project id");
        return false;
    }
    int zfd = open_zaiq_home_dir(home_dir, true);
    if (zfd < 0) return false;
    if (flock_retry(zfd, LOCK_EX) != 0) { close(zfd); return false; }
    ProjStore *st = (ProjStore *)calloc(1u, sizeof(ProjStore));
    if (!st) { (void)flock_retry(zfd, LOCK_UN); close(zfd); return false; }
    bool ok = false;
    if (!proj_store_parse_unlocked(zfd, st)) {
        if (err && err_cap) snprintf(err, err_cap, "refusing to overwrite unreadable or corrupt projects.json");
    } else {
        int idx = proj_find_by_id(st, id);
        if (idx < 0) {
            if (err && err_cap) snprintf(err, err_cap, "project not found");
        } else {
            ProjRec *r = &st->items[idx];
            if (from_idx >= r->n_folders || to_idx >= r->n_folders) {
                if (err && err_cap) snprintf(err, err_cap, "folder index out of range");
            } else if (from_idx == to_idx) {
                ok = true;
                if (out_rec) *out_rec = *r;
            } else {
                ProjFolder *moved = (ProjFolder *)malloc(sizeof(ProjFolder));
                if (!moved) {
                    if (err && err_cap) snprintf(err, err_cap, "oom");
                } else {
                    *moved = r->folders[from_idx];
                    if (from_idx < to_idx) {
                        memmove(&r->folders[from_idx], &r->folders[from_idx + 1u],
                                (to_idx - from_idx) * sizeof(ProjFolder));
                        if (r->active_folder == from_idx) r->active_folder = to_idx;
                        else if (r->active_folder > from_idx && r->active_folder <= to_idx) r->active_folder--;
                    } else {
                        memmove(&r->folders[to_idx + 1u], &r->folders[to_idx],
                                (from_idx - to_idx) * sizeof(ProjFolder));
                        if (r->active_folder == from_idx) r->active_folder = to_idx;
                        else if (r->active_folder >= to_idx && r->active_folder < from_idx) r->active_folder++;
                    }
                    r->folders[to_idx] = *moved;
                    free(moved);
                    r->updated_at = now_unix_sec();
                    ok = proj_store_write_unlocked(zfd, st);
                    if (ok && out_rec) *out_rec = *r;
                }
            }
        }
    }
    free(st);
    (void)flock_retry(zfd, LOCK_UN);
    close(zfd);
    return ok;
}

bool projects_delete(const char *home_dir, const char *id, char *err, size_t err_cap) {
    if (err && err_cap) err[0] = '\0';
    if (!proj_valid_id(id)) {
        if (err && err_cap) snprintf(err, err_cap, "invalid project id");
        return false;
    }
    int zfd = open_zaiq_home_dir(home_dir, true);
    if (zfd < 0) return false;
    if (flock_retry(zfd, LOCK_EX) != 0) { close(zfd); return false; }
    ProjStore *st = (ProjStore *)calloc(1u, sizeof(ProjStore));
    if (!st) { (void)flock_retry(zfd, LOCK_UN); close(zfd); return false; }
    bool ok = false;
    if (!proj_store_parse_unlocked(zfd, st)) {
        if (err && err_cap) snprintf(err, err_cap, "refusing to overwrite unreadable or corrupt projects.json");
    } else {
        int idx = proj_find_by_id(st, id);
        if (idx < 0) {
            if (err && err_cap) snprintf(err, err_cap, "project not found");
        } else {
            for (size_t i = (size_t)idx; i + 1u < st->n; i++) st->items[i] = st->items[i + 1u];
            st->n--;
            if (strcmp(st->active_id, id) == 0) {
                if (st->n > 0) proj_copy_str(st->active_id, sizeof(st->active_id), st->items[0].id);
                else st->active_id[0] = '\0';
            }
            ok = proj_store_write_unlocked(zfd, st);
            if (ok) {
                /* Clear dangling project_id references in chat_org.json while preserving groups/tags/archive! */
                ChatOrgMap cm = {0};
                if (chat_org_parse_unlocked(zfd, &cm)) {
                    bool cm_changed = false;
                    for (size_t ci = 0; ci < cm.n; ci++) {
                        if (strcmp(cm.items[ci].project_id, id) == 0) {
                            cm.items[ci].project_id[0] = '\0';
                            cm_changed = true;
                        }
                    }
                    if (cm_changed) (void)chat_org_write_unlocked(zfd, &cm);
                }
                chat_org_free(&cm);
            }
        }
    }
    free(st);
    (void)flock_retry(zfd, LOCK_UN);
    close(zfd);
    return ok;
}

/* ---- External Project Discovery (Claude Code, OpenAI Codex, Antigravity) ---- */

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

static bool decode_file_uri_abs(const char *uri, size_t len, char out[4096]) {
    if (!uri || len < 8u || memcmp(uri, "file://", 7u) != 0) return false;
    const char *p = uri + 7u;
    size_t rem = len - 7u;
    if (rem >= 9u && strncasecmp(p, "localhost", 9u) == 0 && (rem == 9u || p[9] == '/')) {
        p += 9u;
        rem -= 9u;
    }
    if (rem == 0 || p[0] != '/') return false;
    size_t o = 0;
    for (size_t i = 0; i < rem; i++) {
        if (o + 1u >= 4096u) return false;
        unsigned char ch = (unsigned char)p[i];
        if (ch == '%') {
            if (i + 2u >= rem) return false;
            int hi = hex_nibble(p[i + 1u]), lo = hex_nibble(p[i + 2u]);
            if (hi < 0 || lo < 0) return false;
            unsigned char dec = (unsigned char)((hi << 4) | lo);
            if (dec < 0x20u || dec == 0x7fu) return false;
            out[o++] = (char)dec;
            i += 2u;
        } else {
            if (ch < 0x20u || ch == 0x7fu) return false;
            out[o++] = (char)ch;
        }
    }
    out[o] = '\0';
    if (strstr(out, "/../") != NULL || (o >= 3u && strcmp(out + o - 3u, "/..") == 0)) return false;
    return o > 1u;
}

static bool is_ephemeral_or_home_path(const char *rp, const char *home_real) {
    if (!rp || rp[0] != '/') return true;
    if (strcmp(rp, "/") == 0) return true;
    if (home_real && home_real[0] && strcmp(rp, home_real) == 0) return true;
    if (strstr(rp, "/.config/Claude/scratch-workspaces/") != NULL) return true;
    if (strstr(rp, "/Library/Application Support/Claude/") != NULL) return true;
    if (strstr(rp, "/.gemini/antigravity/scratch") != NULL) return true;
    bool under_home = false;
    if (home_real && home_real[0]) {
        size_t hl = strlen(home_real);
        if (hl > 1u && strncmp(rp, home_real, hl) == 0 && rp[hl] == '/') under_home = true;
    }
    if (!under_home) {
        if (strncmp(rp, "/tmp/", 5u) == 0 || strcmp(rp, "/tmp") == 0) return true;
        if (strncmp(rp, "/private/tmp/", 13u) == 0) return true;
    }
    return false;
}

static void add_discovered_candidate(ProjDiscoverItem *out, size_t *n_out, size_t max_out,
                                     const ProjStore *existing, const char *home_real,
                                     const char *source, const char **paths, size_t n_paths) {
    if (!out || !n_out || *n_out >= max_out || !paths || n_paths == 0) return;
    ProjFolder *valid = (ProjFolder *)calloc(PROJ_MAX_FOLDERS, sizeof(ProjFolder));
    if (!valid) return;
    size_t nv = 0;
    for (size_t i = 0; i < n_paths && nv < PROJ_MAX_FOLDERS; i++) {
        char rp[4096];
        if (!is_existing_abs_dir(paths[i], rp)) continue;
        if (is_ephemeral_or_home_path(rp, home_real)) continue;
        bool dup = false;
        for (size_t j = 0; j < nv; j++) {
            if (strcmp(valid[j].path, rp) == 0) { dup = true; break; }
        }
        if (dup) continue;
        proj_copy_str(valid[nv].path, sizeof(valid[nv].path), rp);
        proj_sanitize_text(path_basename_safe(rp), valid[nv].label, sizeof(valid[nv].label));
        if (!valid[nv].label[0]) strcpy(valid[nv].label, "folder");
        nv++;
    }
    if (nv == 0) { free(valid); return; }

    /* Deduplicate against already discovered candidates by primary folder path */
    for (size_t i = 0; i < *n_out; i++) {
        if (strcmp(out[i].folders[0].path, valid[0].path) == 0) {
            /* If a multi-folder discovery has more folders than an earlier 1-folder entry, enrich it! */
            if (nv > out[i].n_folders) {
                for (size_t k = 0; k < nv && out[i].n_folders < PROJ_MAX_FOLDERS; k++) {
                    bool fdup = false;
                    for (size_t e = 0; e < out[i].n_folders; e++) {
                        if (strcmp(out[i].folders[e].path, valid[k].path) == 0) { fdup = true; break; }
                    }
                    if (!fdup) out[i].folders[out[i].n_folders++] = valid[k];
                }
            }
            free(valid);
            return;
        }
    }

    ProjDiscoverItem *dst = &out[(*n_out)++];
    memset(dst, 0, sizeof(*dst));
    proj_copy_str(dst->name, sizeof(dst->name), valid[0].label);
    proj_copy_str(dst->source, sizeof(dst->source), norm_source(source));
    dst->n_folders = nv;
    memcpy(dst->folders, valid, nv * sizeof(ProjFolder));
    free(valid);
    ui_detect_git_branch(dst->folders[0].path, dst->git_branch, sizeof(dst->git_branch));
    if (existing) {
        for (size_t f = 0; f < nv; f++) {
            if (projects_match_cwd(existing, dst->folders[f].path, NULL, 0, NULL)) {
                dst->already_imported = true;
                break;
            }
        }
    }
}

static bool read_file_nofollow_capped(const char *path, Buf *out, size_t max_bytes) {
    buf_clear(out);
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return false;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != geteuid() ||
        st.st_size <= 0 || (uint64_t)st.st_size > max_bytes) {
        close(fd);
        return false;
    }
    char *buf = (char *)malloc((size_t)st.st_size + 1u);
    if (!buf) { close(fd); return false; }
    ssize_t got = pread_all_fd(fd, buf, (size_t)st.st_size, 0);
    close(fd);
    if (got <= 0) { free(buf); return false; }
    bool ok = buf_append(out, buf, (size_t)got);
    free(buf);
    return ok;
}

static void discover_claude_projects(const char *home_dir, const char *home_real,
                                     const ProjStore *existing,
                                     ProjDiscoverItem *out, size_t *n_out, size_t max_out) {
    char cpath[4096];
    if (!path_join(cpath, sizeof(cpath), home_dir, ".claude.json")) return;
    Buf raw; buf_init(&raw);
    if (!read_file_nofollow_capped(cpath, &raw, PROJ_MAX_CLAUDE_BYTES)) { buf_free(&raw); return; }
    Arena a; arena_init(&a, 65536u);
    const JsonVal *root = json_parse(raw.data, raw.len, &a, NULL);
    const JsonVal *projs = (root && root->type == JSON_OBJ) ? json_get(root, "projects") : NULL;
    if (projs && projs->type == JSON_OBJ) {
        for (size_t i = 0; i < projs->u.obj.len && *n_out < max_out; i++) {
            const char *k = projs->u.obj.pairs[i].key;
            if (!k || k[0] != '/') continue;
            const char *one[1] = { k };
            add_discovered_candidate(out, n_out, max_out, existing, home_real, "claude", one, 1u);
        }
    }
    arena_free(&a);
    buf_free(&raw);
}

static void discover_codex_projects(const char *home_dir, const char *home_real,
                                    const ProjStore *existing,
                                    ProjDiscoverItem *out, size_t *n_out, size_t max_out) {
    char tpath[4096];
    if (!path_join(tpath, sizeof(tpath), home_dir, ".codex/config.toml")) return;
    Buf raw; buf_init(&raw);
    if (!read_file_nofollow_capped(tpath, &raw, PROJ_MAX_JSON_BYTES)) { buf_free(&raw); return; }
    const char *p = raw.data;
    const char *end = raw.data + raw.len;
    while (p < end && *n_out < max_out) {
        const char *nl = (const char *)memchr(p, '\n', (size_t)(end - p));
        size_t llen = nl ? (size_t)(nl - p) : (size_t)(end - p);
        const char *s = p;
        while (llen > 0 && (*s == ' ' || *s == '\t')) { s++; llen--; }
        if (llen > 12u && strncmp(s, "[projects.", 10u) == 0) {
            const char *q = s + 10u;
            const char *le = s + llen;
            if (q < le && (*q == '"' || *q == '\'')) {
                char quote = *q++;
                char dec[4096];
                size_t o = 0;
                bool closed = false;
                while (q < le && o + 1u < sizeof(dec)) {
                    if (quote == '"' && *q == '\\' && q + 1 < le) {
                        q++;
                        dec[o++] = *q++;
                    } else if (*q == quote) {
                        closed = true;
                        break;
                    } else {
                        dec[o++] = *q++;
                    }
                }
                dec[o] = '\0';
                if (closed && dec[0] == '/') {
                    const char *one[1] = { dec };
                    add_discovered_candidate(out, n_out, max_out, existing, home_real, "codex", one, 1u);
                }
            }
        }
        if (!nl) break;
        p = nl + 1;
    }
    buf_free(&raw);
}

static void discover_antigravity_projects(const char *home_dir, const char *home_real,
                                          const ProjStore *existing,
                                          ProjDiscoverItem *out, size_t *n_out, size_t max_out) {
    /* 1. Scan ~/.gemini/antigravity/conversation_summaries.db read-only in pure C11 for ["file:///..."] arrays. */
    char dbp[4096];
    if (path_join(dbp, sizeof(dbp), home_dir, ".gemini/antigravity/conversation_summaries.db")) {
        Buf raw; buf_init(&raw);
        if (read_file_nofollow_capped(dbp, &raw, PROJ_MAX_AG_DB_BYTES) && raw.len > 16u) {
            const char *needle = "[\"file:///";
            size_t nlen = 10u;
            size_t pos = 0;
            while (pos + nlen < raw.len && *n_out < max_out) {
                const char *hit = (const char *)memchr(raw.data + pos, '[', raw.len - pos);
                if (!hit) break;
                pos = (size_t)(hit - raw.data);
                if (pos + nlen <= raw.len && memcmp(raw.data + pos, needle, nlen) == 0) {
                    /* Find matching closing ']' within 8 KiB without NUL/control chars */
                    size_t max_e = (pos + 8192u < raw.len) ? (pos + 8192u) : raw.len;
                    size_t end_i = pos + nlen;
                    bool closed = false;
                    while (end_i < max_e) {
                        unsigned char c = (unsigned char)raw.data[end_i];
                        if (c < 0x20u || c == 0x7fu) break;
                        if (c == ']') { closed = true; end_i++; break; }
                        end_i++;
                    }
                    if (closed) {
                        Arena a; arena_init(&a, 4096u);
                        const JsonVal *arr = json_parse(raw.data + pos, end_i - pos, &a, NULL);
                        if (arr && arr->type == JSON_ARR && arr->u.arr.len > 0) {
                            char (*decoded)[4096] = calloc(PROJ_MAX_FOLDERS, sizeof(*decoded));
                            const char *ptrs[PROJ_MAX_FOLDERS];
                            size_t np = 0;
                            if (decoded) {
                                for (size_t k = 0; k < arr->u.arr.len && np < PROJ_MAX_FOLDERS; k++) {
                                    const JsonVal *u = json_arr_get(arr, k);
                                    if (!u || u->type != JSON_STR || !u->u.str.ptr) continue;
                                    if (decode_file_uri_abs(u->u.str.ptr, u->u.str.len, decoded[np])) {
                                        ptrs[np] = decoded[np];
                                        np++;
                                    }
                                }
                                if (np > 0) {
                                    add_discovered_candidate(out, n_out, max_out, existing, home_real,
                                                             "antigravity", ptrs, np);
                                }
                                free(decoded);
                            }
                        }
                        arena_free(&a);
                        pos = end_i;
                        continue;
                    }
                }
                pos++;
            }
        }
        buf_free(&raw);
    }

    /* 2. Also scan Antigravity IDE workspaceStorage/[hash]/workspace.json on Linux & macOS. */
    static const char *const WS_ROOTS[] = {
        ".config/Antigravity/User/workspaceStorage",
        "Library/Application Support/Antigravity/User/workspaceStorage"
    };
    for (size_t ri = 0; ri < 2u && *n_out < max_out; ri++) {
        char wroot[4096];
        if (!path_join(wroot, sizeof(wroot), home_dir, WS_ROOTS[ri])) continue;
        int rfd = open(wroot, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (rfd < 0) continue;
        DIR *dp = fdopendir(rfd);
        if (!dp) { close(rfd); continue; }
        struct dirent *de;
        int checked = 0;
        while ((de = readdir(dp)) != NULL && checked < 256 && *n_out < max_out) {
            if (de->d_name[0] == '.') continue;
            checked++;
            int sfd = openat(dirfd(dp), de->d_name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            if (sfd < 0) continue;
            Buf raw; buf_init(&raw);
            if (read_reg_dirfd(sfd, "workspace.json", &raw, 65536u) == 1 && raw.len > 0) {
                Arena a; arena_init(&a, 4096u);
                const JsonVal *root = json_parse(raw.data, raw.len, &a, NULL);
                const char *u = (root && root->type == JSON_OBJ) ? json_get_str(root, "folder", "") : "";
                char dec[4096];
                if (u[0] && decode_file_uri_abs(u, strlen(u), dec)) {
                    const char *one[1] = { dec };
                    add_discovered_candidate(out, n_out, max_out, existing, home_real, "antigravity", one, 1u);
                }
                arena_free(&a);
            }
            buf_free(&raw);
            close(sfd);
        }
        closedir(dp);
    }
}

size_t projects_discover_external(const char *home_dir, ProjDiscoverItem *out, size_t max_out) {
    if (!home_dir || home_dir[0] != '/' || !out || max_out == 0) return 0;
    if (max_out > PROJ_MAX_DISCOVER) max_out = PROJ_MAX_DISCOVER;
    char home_real[4096];
    if (!is_existing_abs_dir(home_dir, home_real)) snprintf(home_real, sizeof(home_real), "%s", home_dir);
    ProjStore *existing = (ProjStore *)calloc(1u, sizeof(ProjStore));
    if (existing) (void)projects_load(home_dir, existing);

    size_t n = 0;
    discover_antigravity_projects(home_dir, home_real, existing, out, &n, max_out);
    discover_claude_projects(home_dir, home_real, existing, out, &n, max_out);
    discover_codex_projects(home_dir, home_real, existing, out, &n, max_out);

    free(existing);
    return n;
}

size_t projects_import_batch(const char *home_dir, const ProjDiscoverItem *items, size_t n_items) {
    if (!home_dir || !items || n_items == 0) return 0;
    int zfd = open_zaiq_home_dir(home_dir, true);
    if (zfd < 0) return 0;
    if (flock_retry(zfd, LOCK_EX) != 0) { close(zfd); return 0; }
    ProjStore *st = (ProjStore *)calloc(1u, sizeof(ProjStore));
    ProjFolder *valid = (ProjFolder *)calloc(PROJ_MAX_FOLDERS, sizeof(ProjFolder));
    if (!st || !valid) { free(valid); free(st); (void)flock_retry(zfd, LOCK_UN); close(zfd); return 0; }
    if (!proj_store_parse_unlocked(zfd, st)) {
        free(valid); free(st); (void)flock_retry(zfd, LOCK_UN); close(zfd); return 0;
    }

    size_t imported = 0;
    for (size_t i = 0; i < n_items && st->n < PROJ_MAX_PROJECTS; i++) {
        const ProjDiscoverItem *it = &items[i];
        if (it->n_folders == 0) continue;
        size_t nv = 0;
        bool already = false;
        for (size_t f = 0; f < it->n_folders && f < PROJ_MAX_FOLDERS && nv < PROJ_MAX_FOLDERS; f++) {
            char rp[4096];
            if (!is_existing_abs_dir(it->folders[f].path, rp)) continue;
            if (projects_match_cwd(st, rp, NULL, 0, NULL)) { already = true; break; }
            bool dup = false;
            for (size_t j = 0; j < nv; j++) {
                if (strcmp(valid[j].path, rp) == 0) { dup = true; break; }
            }
            if (dup) continue;
            proj_copy_str(valid[nv].path, sizeof(valid[nv].path), rp);
            proj_sanitize_text(it->folders[f].label[0] ? it->folders[f].label : path_basename_safe(rp),
                               valid[nv].label, sizeof(valid[nv].label));
            if (!valid[nv].label[0]) strcpy(valid[nv].label, "folder");
            nv++;
        }
        if (already || nv == 0) continue;

        ProjRec *r = &st->items[st->n];
        memset(r, 0, sizeof(*r));
        proj_gen_id(st, r->id);
        proj_sanitize_text(it->name[0] ? it->name : valid[0].label, r->name, sizeof(r->name));
        if (!r->name[0]) proj_copy_str(r->name, sizeof(r->name), valid[0].label);
        proj_copy_str(r->color, sizeof(r->color), norm_color(NULL, st->n));
        proj_copy_str(r->source, sizeof(r->source), norm_source(it->source));
        r->updated_at = now_unix_sec();
        r->n_folders = nv;
        memcpy(r->folders, valid, nv * sizeof(ProjFolder));
        if (!st->active_id[0]) proj_copy_str(st->active_id, sizeof(st->active_id), r->id);
        st->n++;
        imported++;
    }
    if (imported > 0 && !proj_store_write_unlocked(zfd, st)) imported = 0;
    free(valid);
    free(st);
    (void)flock_retry(zfd, LOCK_UN);
    close(zfd);
    return imported;
}

/* ---- Additive Per-Chat Organization (~/.zaiq/chat_org.json, 0600, flock, O_NOFOLLOW) ---- */

void chat_org_free(ChatOrgMap *m) {
    if (!m) return;
    free(m->items);
    m->items = NULL;
    m->n = 0;
}

static bool chat_org_parse_unlocked(int zfd, ChatOrgMap *out) {
    out->items = NULL;
    out->n = 0;
    Buf raw; buf_init(&raw);
    int rr = read_reg_dirfd(zfd, "chat_org.json", &raw, PROJ_MAX_JSON_BYTES);
    if (rr == 0) { buf_free(&raw); return true; }
    if (rr < 0 || raw.len == 0) { buf_free(&raw); return false; }
    Arena a; arena_init(&a, 32768u);
    const JsonVal *root = json_parse(raw.data, raw.len, &a, NULL);
    if (!root || root->type != JSON_OBJ) {
        arena_free(&a);
        buf_free(&raw);
        return false;
    }
    const JsonVal *obj = json_get(root, "items");
    if (obj && obj->type == JSON_OBJ && obj->u.obj.len > 0) {
        size_t cap = obj->u.obj.len < PROJ_MAX_CHAT_ORG ? obj->u.obj.len : PROJ_MAX_CHAT_ORG;
        out->items = (ChatOrgRec *)calloc(cap, sizeof(ChatOrgRec));
        if (out->items) {
            for (size_t i = 0; i < obj->u.obj.len && out->n < cap; i++) {
                const char *cid = obj->u.obj.pairs[i].key;
                const JsonVal *v = obj->u.obj.pairs[i].val;
                if (!cid || (!session_valid_id(cid) && strcmp(cid, "default") != 0)) continue;
                if (!v || v->type != JSON_OBJ) continue;
                ChatOrgRec *r = &out->items[out->n++];
                snprintf(r->chat_id, sizeof(r->chat_id), "%s", cid);
                const char *pid = json_get_str(v, "project_id", "");
                if (proj_valid_id(pid)) snprintf(r->project_id, sizeof(r->project_id), "%s", pid);
                proj_sanitize_text(json_get_str(v, "group", ""), r->group, sizeof(r->group));
                r->archived = json_get_bool(v, "archived", false);
                const JsonVal *tarr = json_get(v, "tags");
                size_t tl = json_arr_len(tarr);
                for (size_t ti = 0; ti < tl && r->n_tags < PROJ_MAX_TAGS; ti++) {
                    const JsonVal *tv = json_arr_get(tarr, ti);
                    if (!tv || tv->type != JSON_STR) continue;
                    char nt[28];
                    if (!proj_norm_tag(tv->u.str.ptr, nt, sizeof(nt))) continue;
                    bool dup = false;
                    for (size_t j = 0; j < r->n_tags; j++) {
                        if (strcmp(r->tags[j], nt) == 0) { dup = true; break; }
                    }
                    if (!dup) snprintf(r->tags[r->n_tags++], sizeof(r->tags[0]), "%s", nt);
                }
            }
        }
    }
    arena_free(&a);
    buf_free(&raw);
    return true;
}

static bool chat_org_write_unlocked(int zfd, const ChatOrgMap *m) {
    Buf b; buf_init(&b);
    buf_append_str(&b, "{\"version\":1,\"items\":{");
    bool first = true;
    for (size_t i = 0; i < m->n; i++) {
        const ChatOrgRec *r = &m->items[i];
        if (!r->project_id[0] && !r->group[0] && r->n_tags == 0 && !r->archived) continue;
        if (!first) buf_append_ch(&b, ',');
        first = false;
        buf_append_json_str(&b, r->chat_id, strlen(r->chat_id));
        buf_append_str(&b, ":{\"project_id\":");
        buf_append_json_str(&b, r->project_id, strlen(r->project_id));
        buf_append_str(&b, ",\"group\":");
        buf_append_json_str(&b, r->group, strlen(r->group));
        buf_append_f(&b, ",\"archived\":%s,\"tags\":[", r->archived ? "true" : "false");
        for (size_t t = 0; t < r->n_tags; t++) {
            if (t > 0) buf_append_ch(&b, ',');
            buf_append_json_str(&b, r->tags[t], strlen(r->tags[t]));
        }
        buf_append_str(&b, "]}");
    }
    buf_append_str(&b, "}}\n");
    bool ok = atomic_write_dirfd_0600(zfd, "chat_org.json", b.data, b.len);
    buf_free(&b);
    return ok;
}

bool chat_org_load(const char *home_dir, ChatOrgMap *out) {
    if (!out) return false;
    out->items = NULL;
    out->n = 0;
    int zfd = open_zaiq_home_dir(home_dir, false);
    if (zfd < 0) return false;
    if (flock_retry(zfd, LOCK_SH) != 0) { close(zfd); return false; }
    bool ok = chat_org_parse_unlocked(zfd, out);
    (void)flock_retry(zfd, LOCK_UN);
    close(zfd);
    return ok;
}

const ChatOrgRec *chat_org_find(const ChatOrgMap *m, const char *chat_id) {
    if (!m || !m->items || !chat_id || !chat_id[0]) return NULL;
    for (size_t i = 0; i < m->n; i++) {
        if (strcmp(m->items[i].chat_id, chat_id) == 0) return &m->items[i];
    }
    return NULL;
}

static ChatOrgRec *chat_org_upsert_mem(ChatOrgMap *m, const char *chat_id) {
    for (size_t i = 0; i < m->n; i++) {
        if (strcmp(m->items[i].chat_id, chat_id) == 0) return &m->items[i];
    }
    if (m->n >= PROJ_MAX_CHAT_ORG) return NULL;
    ChatOrgRec *ni = (ChatOrgRec *)realloc(m->items, (m->n + 1u) * sizeof(ChatOrgRec));
    if (!ni) return NULL;
    m->items = ni;
    ChatOrgRec *r = &m->items[m->n++];
    memset(r, 0, sizeof(*r));
    snprintf(r->chat_id, sizeof(r->chat_id), "%s", chat_id);
    return r;
}

bool chat_org_set(const char *home_dir, const char *chat_id,
                  const char *project_id_opt, const char *group_opt,
                  const char **tags_opt, int n_tags_opt, int archived_opt) {
    if (!chat_id || (!session_valid_id(chat_id) && strcmp(chat_id, "default") != 0)) return false;
    int zfd = open_zaiq_home_dir(home_dir, true);
    if (zfd < 0) return false;
    if (flock_retry(zfd, LOCK_EX) != 0) { close(zfd); return false; }
    ChatOrgMap m = {0};
    bool ok = false;
    if (chat_org_parse_unlocked(zfd, &m)) {
        ChatOrgRec *r = chat_org_upsert_mem(&m, chat_id);
        if (r) {
            if (project_id_opt) {
                if (!project_id_opt[0]) r->project_id[0] = '\0';
                else if (proj_valid_id(project_id_opt)) proj_copy_str(r->project_id, sizeof(r->project_id), project_id_opt);
            }
            if (group_opt) proj_sanitize_text(group_opt, r->group, sizeof(r->group));
            if (n_tags_opt >= 0) {
                r->n_tags = 0;
                for (int i = 0; i < n_tags_opt && r->n_tags < PROJ_MAX_TAGS; i++) {
                    if (!tags_opt || !tags_opt[i]) continue;
                    char nt[28];
                    if (!proj_norm_tag(tags_opt[i], nt, sizeof(nt))) continue;
                    bool dup = false;
                    for (size_t j = 0; j < r->n_tags; j++) {
                        if (strcmp(r->tags[j], nt) == 0) { dup = true; break; }
                    }
                    if (!dup) proj_copy_str(r->tags[r->n_tags++], sizeof(r->tags[0]), nt);
                }
            }
            if (archived_opt >= 0) r->archived = (archived_opt != 0);
            ok = chat_org_write_unlocked(zfd, &m);
        }
    }
    chat_org_free(&m);
    (void)flock_retry(zfd, LOCK_UN);
    close(zfd);
    return ok;
}

bool chat_org_batch(const char *home_dir, const char **chat_ids, size_t n_ids,
                    const char *project_id_opt, const char *group_opt,
                    const char *add_tag_opt, int archived_opt) {
    if (!chat_ids || n_ids == 0) return false;
    int zfd = open_zaiq_home_dir(home_dir, true);
    if (zfd < 0) return false;
    if (flock_retry(zfd, LOCK_EX) != 0) { close(zfd); return false; }
    ChatOrgMap m = {0};
    bool ok = false;
    if (chat_org_parse_unlocked(zfd, &m)) {
        char norm_add[28] = {0};
        bool has_add_tag = (add_tag_opt && proj_norm_tag(add_tag_opt, norm_add, sizeof(norm_add)));
        size_t updated = 0;
        for (size_t i = 0; i < n_ids; i++) {
            const char *cid = chat_ids[i];
            if (!cid || (!session_valid_id(cid) && strcmp(cid, "default") != 0)) continue;
            ChatOrgRec *r = chat_org_upsert_mem(&m, cid);
            if (!r) continue;
            if (project_id_opt) {
                if (!project_id_opt[0]) r->project_id[0] = '\0';
                else if (proj_valid_id(project_id_opt)) proj_copy_str(r->project_id, sizeof(r->project_id), project_id_opt);
            }
            if (group_opt) proj_sanitize_text(group_opt, r->group, sizeof(r->group));
            if (has_add_tag && r->n_tags < PROJ_MAX_TAGS) {
                bool dup = false;
                for (size_t j = 0; j < r->n_tags; j++) {
                    if (strcmp(r->tags[j], norm_add) == 0) { dup = true; break; }
                }
                if (!dup) proj_copy_str(r->tags[r->n_tags++], sizeof(r->tags[0]), norm_add);
            }
            if (archived_opt >= 0) r->archived = (archived_opt != 0);
            updated++;
        }
        ok = (updated > 0) && chat_org_write_unlocked(zfd, &m);
    }
    chat_org_free(&m);
    (void)flock_retry(zfd, LOCK_UN);
    close(zfd);
    return ok;
}

bool chat_org_rename_group(const char *home_dir, const char *project_id,
                           const char *old_group, const char *new_group) {
    if (!old_group || !old_group[0]) return false;
    char og[48], ng[48];
    proj_sanitize_text(old_group, og, sizeof(og));
    proj_sanitize_text(new_group ? new_group : "", ng, sizeof(ng));
    if (!og[0]) return false;
    int zfd = open_zaiq_home_dir(home_dir, true);
    if (zfd < 0) return false;
    if (flock_retry(zfd, LOCK_EX) != 0) { close(zfd); return false; }
    ChatOrgMap m = {0};
    bool ok = false;
    if (chat_org_parse_unlocked(zfd, &m)) {
        for (size_t i = 0; i < m.n; i++) {
            if (project_id && project_id[0] &&
                strcmp(m.items[i].project_id, project_id) != 0) continue;
            if (strcmp(m.items[i].group, og) == 0) {
                proj_copy_str(m.items[i].group, sizeof(m.items[i].group), ng);
            }
        }
        ok = chat_org_write_unlocked(zfd, &m);
    }
    chat_org_free(&m);
    (void)flock_retry(zfd, LOCK_UN);
    close(zfd);
    return ok;
}

bool chat_org_delete(const char *home_dir, const char *chat_id) {
    if (!chat_id || !chat_id[0]) return false;
    int zfd = open_zaiq_home_dir(home_dir, false);
    if (zfd < 0) return true;
    if (flock_retry(zfd, LOCK_EX) != 0) { close(zfd); return false; }
    ChatOrgMap m = {0};
    bool ok = false;
    if (chat_org_parse_unlocked(zfd, &m)) {
        bool changed = false;
        for (size_t i = 0; i < m.n; i++) {
            if (strcmp(m.items[i].chat_id, chat_id) == 0) {
                for (size_t j = i; j + 1u < m.n; j++) m.items[j] = m.items[j + 1u];
                m.n--;
                changed = true;
                break;
            }
        }
        ok = changed ? chat_org_write_unlocked(zfd, &m) : true;
    }
    chat_org_free(&m);
    (void)flock_retry(zfd, LOCK_UN);
    close(zfd);
    return ok;
}
