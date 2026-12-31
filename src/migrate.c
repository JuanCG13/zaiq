#include "migrate.h"
#include "ext.h"
#include "json.h"
#include "store.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define MIG_MAX_SKILL_FILE   (512u * 1024u)
#define MIG_MAX_RULE_FILE    (256u * 1024u)
#define MIG_MAX_MCP_FILE     (512u * 1024u)
#define MIG_MAX_ENGRAM_LINE  (256u * 1024u)

void migrate_opts_init(MigrateOpts *opts) {
    if (!opts) return;
    memset(opts, 0, sizeof(*opts));
    opts->dry_run = true;
}

bool migrate_parse_source(const char *name, MigrateSource *out) {
    if (!name || !out) return false;
    if (strcasecmp(name, "all") == 0)         { *out = MIG_SRC_ALL;         return true; }
    if (strcasecmp(name, "engram") == 0)      { *out = MIG_SRC_ENGRAM;      return true; }
    if (strcasecmp(name, "claude") == 0)      { *out = MIG_SRC_CLAUDE;      return true; }
    if (strcasecmp(name, "codex") == 0)       { *out = MIG_SRC_CODEX;       return true; }
    if (strcasecmp(name, "antigravity") == 0 ||
        strcasecmp(name, "agy") == 0)         { *out = MIG_SRC_ANTIGRAVITY; return true; }
    return false;
}

/* ---- Wiping, Safe Path/FD Helpers, Secret Detection & Rollback Tracking ---- */

static void mig_wipe_buf_free(Buf *b) {
    if (b->data && b->cap > 0) wipe_bytes(b->data, b->cap);
    buf_free(b);
}

static void mig_wipe_buf_clear(Buf *b) {
    if (b->data && b->cap > 0) wipe_bytes(b->data, b->cap);
    buf_clear(b);
}

/* B6: Strictly disallow '.', '..', and any '..' substring inside path components. */
static bool safe_component(const char *s, size_t max_len) {
    if (!s || !s[0]) return false;
    if (strcmp(s, ".") == 0 || strcmp(s, "..") == 0 || strstr(s, "..") != NULL) return false;
    size_t n = 0;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++, n++) {
        if (n >= max_len) return false;
        if (!(isalnum(*p) || *p == '-' || *p == '_' || *p == '.')) return false;
    }
    return n > 0;
}

/* A9: Canonicalize home_dir consistently (critical for macOS /tmp -> /private/tmp parity). */
static bool canonical_home(const char *home_dir, char out[4096]) {
    char raw[4096];
    if (home_dir && home_dir[0]) {
        snprintf(raw, sizeof(raw), "%s", home_dir);
    } else if (!ext_resolve_home(raw, sizeof(raw))) {
        return false;
    }
    if (realpath(raw, out) != NULL) return true;
    snprintf(out, 4096u, "%s", raw);
    return true;
}

static int open_subdir_nofollow(int parent_fd, const char *name, bool create, mode_t mode) {
    if (parent_fd < 0 || !safe_component(name, 120u)) return -1;
    if (create && mkdirat(parent_fd, name, mode) != 0 && errno != EEXIST) return -1;
    int fd = openat(parent_fd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    return fd;
}

static bool read_fd_reg_nofollow(int dfd, const char *name, Buf *out, size_t max_bytes) {
    buf_clear(out);
    int fd = openat(dfd, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return false;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0 ||
        (uint64_t)st.st_size > max_bytes) {
        close(fd);
        return false;
    }
    char chunk[8192];
    for (;;) {
        ssize_t r = read(fd, chunk, sizeof(chunk));
        if (r < 0) { if (errno == EINTR) continue; close(fd); return false; }
        if (r == 0) break;
        if (!buf_append(out, chunk, (size_t)r)) { close(fd); return false; }
    }
    close(fd);
    return true;
}

static bool write_fd_atomic_nofollow(int dfd, const char *name, const void *data, size_t len, mode_t mode) {
    if (dfd < 0 || !safe_component(name, 200u)) return false;
    struct stat st;
    if (fstatat(dfd, name, &st, AT_SYMLINK_NOFOLLOW) == 0 && !S_ISREG(st.st_mode)) {
        return false; /* Refuse overwriting symlink or directory. */
    }
    char rnd[17];
    if (!random_hex_token(rnd, 6u)) strcpy(rnd, "000000000000");
    char tmp[128];
    snprintf(tmp, sizeof(tmp), ".zaiq_mig_%s", rnd);
    int fd = openat(dfd, tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode);
    if (fd < 0) return false;
    bool ok = (len == 0 || write_all_fd(fd, data, len)) &&
              fchmod(fd, mode) == 0 && fsync(fd) == 0;
    close(fd);
    if (!ok || renameat(dfd, tmp, dfd, name) != 0) {
        (void)unlinkat(dfd, tmp, 0);
        return false;
    }
    return true;
}

static bool read_path_reg_nofollow(const char *path, Buf *out, size_t max_bytes) {
    buf_clear(out);
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return false;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0 ||
        (uint64_t)st.st_size > max_bytes) {
        close(fd);
        return false;
    }
    char chunk[8192];
    for (;;) {
        ssize_t r = read(fd, chunk, sizeof(chunk));
        if (r < 0) { if (errno == EINTR) continue; close(fd); return false; }
        if (r == 0) break;
        if (!buf_append(out, chunk, (size_t)r)) { close(fd); return false; }
    }
    close(fd);
    return true;
}

static bool fd_file_sha256(int dfd, const char *name, size_t max_bytes, char hex_out[65]) {
    Buf b;
    buf_init(&b);
    if (!read_fd_reg_nofollow(dfd, name, &b, max_bytes)) {
        buf_free(&b);
        return false;
    }
    sha256_hex(b.data ? b.data : "", b.len, hex_out);
    buf_free(&b);
    return true;
}

/* A8: Skip only pure ${VALID_ENV_VAR} placeholders (never a real secret that happens to contain "${"). */
static bool is_pure_env_ref(const char *tok) {
    if (!tok || tok[0] != '$' || tok[1] != '{') return false;
    size_t len = strlen(tok);
    if (len < 4u || tok[len - 1u] != '}') return false;
    if (!(isalpha((unsigned char)tok[2]) || tok[2] == '_')) return false;
    for (size_t i = 3u; i < len - 1u; i++) {
        unsigned char c = (unsigned char)tok[i];
        if (!(isalnum(c) || c == '_')) return false;
    }
    return true;
}

bool migrate_is_secret_entry(const char *key_name, const char *val) {
    if (!val || !val[0]) return false;
    const char *tok = val;
    if (strncasecmp(tok, "Bearer ", 7u) == 0) tok += 7;
    else if (strncasecmp(tok, "Token ", 6u) == 0) tok += 6;
    else if (strncasecmp(tok, "Basic ", 6u) == 0) tok += 6;
    while (*tok == ' ') tok++;
    if (is_pure_env_ref(tok)) return false;
    if (strlen(tok) < 8u) return false;

    static const char *const PREFIXES[] = {
        "sk-", "pk_", "ghp_", "gho_", "ghu_", "ghs_", "github_pat_",
        "xoxb-", "xoxp-", "xoxa-", "AIza", "BSA", "tvly-", "c7_",
        "ntn_", "secret_", "fc-", "gsk_", "r8_", "hf_", NULL
    };
    for (int i = 0; PREFIXES[i]; i++) {
        if (strncmp(tok, PREFIXES[i], strlen(PREFIXES[i])) == 0) return true;
    }

    if (key_name && key_name[0]) {
        if (str_contains_ci(key_name, "KEY") ||
            str_contains_ci(key_name, "TOKEN") ||
            str_contains_ci(key_name, "SECRET") ||
            str_contains_ci(key_name, "PASS") ||
            str_contains_ci(key_name, "AUTH") ||
            str_contains_ci(key_name, "CREDENTIAL")) {
            if (str_contains_ci(tok, "your-") || str_contains_ci(tok, "example") ||
                str_contains_ci(tok, "placeholder") || strcasecmp(tok, "changeme") == 0) {
                return false;
            }
            return true;
        }
    }
    return false;
}

typedef struct {
    char  **rel_files; /* Relative paths strictly under ~/.zaiq/ (e.g. "skills/foo/SKILL.md") */
    size_t  nfiles;
    size_t  cfiles;
    char  **secrets;
    size_t  nsecrets;
    size_t  csecrets;
    char    mcp_backup_name[128]; /* Basename inside ~/.zaiq/migrations/ only */
} RollbackLog;

static void rb_init(RollbackLog *rb) { memset(rb, 0, sizeof(*rb)); }

static void rb_free(RollbackLog *rb) {
    for (size_t i = 0; i < rb->nfiles; i++) free(rb->rel_files[i]);
    free(rb->rel_files);
    for (size_t i = 0; i < rb->nsecrets; i++) free(rb->secrets[i]);
    free(rb->secrets);
    memset(rb, 0, sizeof(*rb));
}

static void rb_add_rel_file(RollbackLog *rb, const char *rel_path) {
    if (!rel_path || !rel_path[0]) return;
    if (rb->nfiles == rb->cfiles) {
        size_t nc = rb->cfiles ? rb->cfiles * 2u : 32u;
        char **nf = (char **)realloc(rb->rel_files, nc * sizeof(char *));
        if (!nf) return;
        rb->rel_files = nf;
        rb->cfiles = nc;
    }
    rb->rel_files[rb->nfiles++] = strdup(rel_path);
}

static void rb_add_secret(RollbackLog *rb, const char *key) {
    if (!key || !key[0]) return;
    for (size_t i = 0; i < rb->nsecrets; i++) {
        if (strcmp(rb->secrets[i], key) == 0) return;
    }
    if (rb->nsecrets == rb->csecrets) {
        size_t nc = rb->csecrets ? rb->csecrets * 2u : 16u;
        char **ns = (char **)realloc(rb->secrets, nc * sizeof(char *));
        if (!ns) return;
        rb->secrets = ns;
        rb->csecrets = nc;
    }
    rb->secrets[rb->nsecrets++] = strdup(key);
}

/* ---- Pure-C11 Codex TOML [mcp_servers.*] Parser (B9 & A3 hardened) ---- */

static void trim_toml_ws(const char **s, const char **e) {
    while (*s < *e && (**s == ' ' || **s == '\t' || **s == '\r')) (*s)++;
    while (*e > *s && ((*e)[-1] == ' ' || (*e)[-1] == '\t' || (*e)[-1] == '\r')) (*e)--;
}

static bool parse_toml_string(const char *s, const char *e, Buf *out) {
    mig_wipe_buf_clear(out);
    trim_toml_ws(&s, &e);
    if (e - s < 2) return false;
    char q = *s;
    if (q != '"' && q != '\'') return false;
    s++;
    while (s < e && *s != q) {
        if (q == '"' && *s == '\\' && s + 1 < e) {
            s++;
            if (*s == 'n') buf_append_ch(out, '\n');
            else if (*s == 't') buf_append_ch(out, '\t');
            else if (*s == 'r') buf_append_ch(out, '\r');
            else buf_append_ch(out, *s);
            s++;
        } else {
            buf_append_ch(out, *s++);
        }
    }
    if (s >= e || *s != q) return false;
    return true;
}

typedef struct {
    char  name[96];
    char  command[512];
    char  url[1024];
    char *args[32];
    size_t argc;
    char *env_k[32];
    char *env_v[32];
    size_t nenv;
    char *hdr_k[16];
    char *hdr_v[16];
    size_t nhdr;
    bool  disabled;
} TomlMcp;

static void toml_mcp_free(TomlMcp *m) {
    for (size_t i = 0; i < m->argc; i++) {
        if (m->args[i]) wipe_bytes(m->args[i], strlen(m->args[i]));
        free(m->args[i]);
    }
    for (size_t i = 0; i < m->nenv; i++) {
        if (m->env_v[i]) wipe_bytes(m->env_v[i], strlen(m->env_v[i]));
        free(m->env_k[i]);
        free(m->env_v[i]);
    }
    for (size_t i = 0; i < m->nhdr; i++) {
        if (m->hdr_v[i]) wipe_bytes(m->hdr_v[i], strlen(m->hdr_v[i]));
        free(m->hdr_k[i]);
        free(m->hdr_v[i]);
    }
    wipe_bytes(m->url, sizeof(m->url));
}

static TomlMcp *find_or_add_toml_mcp(TomlMcp *arr, size_t *len, size_t cap, const char *name) {
    for (size_t i = 0; i < *len; i++) {
        if (strcmp(arr[i].name, name) == 0) return &arr[i];
    }
    if (*len >= cap) return NULL;
    TomlMcp *m = &arr[(*len)++];
    memset(m, 0, sizeof(*m));
    snprintf(m->name, sizeof(m->name), "%s", name);
    return m;
}

static void add_toml_kv_pair(char **ks, char **vs, size_t *cnt, size_t cap, const char *k, const char *v) {
    if (*cnt >= cap || !k || !k[0]) return;
    char *kd = strdup(k);
    char *vd = strdup(v ? v : "");
    if (!kd || !vd) { free(kd); free(vd); return; }
    ks[*cnt] = kd;
    vs[*cnt] = vd;
    (*cnt)++;
}

/* Parse TOML inline table { KEY = "VAL", ... } for env/http_headers (A3). */
static void parse_toml_inline_table(const char *s, const char *e, char **ks, char **vs, size_t *cnt, size_t cap) {
    if (e - s < 2 || *s != '{' || e[-1] != '}') return;
    const char *p = s + 1, *end = e - 1;
    Buf tmp;
    buf_init(&tmp);
    while (p < end && *cnt < cap) {
        while (p < end && (*p == ' ' || *p == '\t' || *p == ',')) p++;
        if (p >= end) break;
        const char *ks_p = p;
        while (p < end && *p != '=' && *p != ',') p++;
        if (p >= end || *p != '=') break;
        const char *ke_p = p++;
        trim_toml_ws(&ks_p, &ke_p);
        if (ke_p - ks_p >= 2 && (*ks_p == '"' || *ks_p == '\'') && ke_p[-1] == *ks_p) { ks_p++; ke_p--; }
        while (p < end && (*p == ' ' || *p == '\t')) p++;
        if (p >= end || (*p != '"' && *p != '\'')) {
            while (p < end && *p != ',') p++;
            continue;
        }
        char q = *p;
        const char *vs_p = p++;
        bool esc = false;
        while (p < end) {
            if (q == '"' && esc) { esc = false; p++; continue; }
            if (q == '"' && *p == '\\') { esc = true; p++; continue; }
            if (*p == q) { p++; break; }
            p++;
        }
        char kbuf[128];
        size_t kl = (size_t)(ke_p - ks_p);
        if (kl > 0 && kl < sizeof(kbuf) && parse_toml_string(vs_p, p, &tmp)) {
            memcpy(kbuf, ks_p, kl);
            kbuf[kl] = '\0';
            add_toml_kv_pair(ks, vs, cnt, cap, kbuf, tmp.data ? tmp.data : "");
        }
    }
    mig_wipe_buf_free(&tmp);
}

bool migrate_parse_codex_toml(const char *src, size_t len, Buf *mcp_servers_json_out) {
    mig_wipe_buf_clear(mcp_servers_json_out);
    if (!src || len == 0) {
        buf_append_str(mcp_servers_json_out, "{}");
        return true;
    }

    TomlMcp *svs = (TomlMcp *)calloc(32u, sizeof(TomlMcp));
    if (!svs) return false;
    size_t nsv = 0;

    enum { SEC_NONE = 0, SEC_SERVER = 1, SEC_ENV = 2, SEC_HDR = 3 } sec = SEC_NONE;
    TomlMcp *cur = NULL;
    Buf tmp;
    buf_init(&tmp);

    const char *p = src;
    const char *end = src + len;
    while (p < end) {
        const char *nl = (const char *)memchr(p, '\n', (size_t)(end - p));
        const char *le = nl ? nl : end;
        const char *ls = p;
        trim_toml_ws(&ls, &le);

        /* B9: Track explicit escape state so "C:\\" does NOT swallow closing quote before '#'. */
        bool in_dq = false, in_sq = false, esc = false;
        for (const char *c = ls; c < le; c++) {
            if (in_dq) {
                if (esc) { esc = false; }
                else if (*c == '\\') { esc = true; }
                else if (*c == '"') { in_dq = false; }
            } else if (in_sq) {
                if (*c == '\'') in_sq = false;
            } else {
                if (*c == '"') in_dq = true;
                else if (*c == '\'') in_sq = true;
                else if (*c == '#') { le = c; break; }
            }
        }
        trim_toml_ws(&ls, &le);

        if (ls + 1 < le && *ls == '[' && le[-1] == ']') {
            const char *hs = ls + 1;
            const char *he = le - 1;
            trim_toml_ws(&hs, &he);
            sec = SEC_NONE;
            cur = NULL;
            if (he > hs && (size_t)(he - hs) > 12u && strncmp(hs, "mcp_servers.", 12u) == 0) {
                const char *ns = hs + 12u;
                char sname[96];
                sname[0] = '\0';
                const char *rest = NULL;
                if (ns < he && (*ns == '"' || *ns == '\'')) {
                    char q = *ns++;
                    const char *qe = (ns < he) ? (const char *)memchr(ns, q, (size_t)(he - ns)) : NULL;
                    if (qe) {
                        size_t sl = (size_t)(qe - ns);
                        if (sl > 0 && sl < sizeof(sname)) { memcpy(sname, ns, sl); sname[sl] = '\0'; }
                        rest = qe + 1;
                        if (rest < he && *rest == '.') rest++;
                        else rest = NULL;
                    }
                } else if (ns < he) {
                    const char *dot = (const char *)memchr(ns, '.', (size_t)(he - ns));
                    const char *ne = dot ? dot : he;
                    size_t sl = (size_t)(ne - ns);
                    if (sl > 0 && sl < sizeof(sname)) { memcpy(sname, ns, sl); sname[sl] = '\0'; }
                    rest = dot ? (dot + 1) : NULL;
                }
                if (sname[0] && safe_component(sname, 80u)) {
                    cur = find_or_add_toml_mcp(svs, &nsv, 32u, sname);
                    if (cur) {
                        if (!rest || rest >= he) sec = SEC_SERVER;
                        else if ((size_t)(he - rest) == 3u && strncmp(rest, "env", 3u) == 0) sec = SEC_ENV;
                        else if (((size_t)(he - rest) == 12u && strncmp(rest, "http_headers", 12u) == 0) ||
                                 ((size_t)(he - rest) == 7u && strncmp(rest, "headers", 7u) == 0)) sec = SEC_HDR;
                    }
                }
            }
        } else if (cur && ls < le) {
            const char *eq = (const char *)memchr(ls, '=', (size_t)(le - ls));
            if (eq) {
                const char *ks = ls, *ke = eq;
                trim_toml_ws(&ks, &ke);
                if (ke - ks >= 2 && (*ks == '"' || *ks == '\'') && ke[-1] == *ks) { ks++; ke--; }
                char key[128];
                size_t kl = (size_t)(ke - ks);
                if (kl > 0 && kl < sizeof(key)) {
                    memcpy(key, ks, kl);
                    key[kl] = '\0';
                    const char *vs = eq + 1, *ve = le;
                    trim_toml_ws(&vs, &ve);

                    if (sec == SEC_SERVER) {
                        if (strcmp(key, "command") == 0 && parse_toml_string(vs, ve, &tmp)) {
                            snprintf(cur->command, sizeof(cur->command), "%s", tmp.data ? tmp.data : "");
                        } else if (strcmp(key, "url") == 0 && parse_toml_string(vs, ve, &tmp)) {
                            snprintf(cur->url, sizeof(cur->url), "%s", tmp.data ? tmp.data : "");
                        } else if (strcmp(key, "bearer_token_env_var") == 0 && parse_toml_string(vs, ve, &tmp)) {
                            /* A3: Codex bearer_token_env_var -> Authorization: Bearer ${VAR} */
                            const char *ev = tmp.data ? tmp.data : "";
                            if (ev[0]) {
                                char authv[160];
                                snprintf(authv, sizeof(authv), "Bearer ${%.128s}", ev);
                                add_toml_kv_pair(cur->hdr_k, cur->hdr_v, &cur->nhdr, 16u, "Authorization", authv);
                            }
                        } else if (strcmp(key, "enabled") == 0 && (size_t)(ve - vs) == 5u && strncmp(vs, "false", 5u) == 0) {
                            cur->disabled = true;
                        } else if (strcmp(key, "env") == 0 && vs < ve && *vs == '{') {
                            parse_toml_inline_table(vs, ve, cur->env_k, cur->env_v, &cur->nenv, 32u);
                        } else if ((strcmp(key, "http_headers") == 0 || strcmp(key, "headers") == 0) && vs < ve && *vs == '{') {
                            parse_toml_inline_table(vs, ve, cur->hdr_k, cur->hdr_v, &cur->nhdr, 16u);
                        } else if (strcmp(key, "args") == 0 && vs < ve && *vs == '[' && ve[-1] == ']') {
                            const char *ap = vs + 1, *ae = ve - 1;
                            while (ap < ae && cur->argc < 32u) {
                                while (ap < ae && (*ap == ' ' || *ap == '\t' || *ap == ',')) ap++;
                                if (ap >= ae) break;
                                if (*ap == '"' || *ap == '\'') {
                                    char q = *ap;
                                    const char *as = ap++;
                                    bool aesc = false;
                                    while (ap < ae) {
                                        if (q == '"' && aesc) { aesc = false; ap++; continue; }
                                        if (q == '"' && *ap == '\\') { aesc = true; ap++; continue; }
                                        if (*ap == q) { ap++; break; }
                                        ap++;
                                    }
                                    /* B9: Preserve empty string args "" even when tmp.data is NULL. */
                                    if (parse_toml_string(as, ap, &tmp)) {
                                        char *dup = strdup(tmp.data ? tmp.data : "");
                                        if (dup) cur->args[cur->argc++] = dup;
                                    }
                                } else {
                                    while (ap < ae && *ap != ',') ap++;
                                }
                            }
                        }
                    } else if (sec == SEC_ENV && cur->nenv < 32u) {
                        if (parse_toml_string(vs, ve, &tmp)) {
                            add_toml_kv_pair(cur->env_k, cur->env_v, &cur->nenv, 32u, key, tmp.data ? tmp.data : "");
                        }
                    } else if (sec == SEC_HDR && cur->nhdr < 16u) {
                        if (parse_toml_string(vs, ve, &tmp)) {
                            add_toml_kv_pair(cur->hdr_k, cur->hdr_v, &cur->nhdr, 16u, key, tmp.data ? tmp.data : "");
                        }
                    }
                }
            }
        }
        p = nl ? (nl + 1) : end;
    }
    mig_wipe_buf_free(&tmp);

    buf_append_ch(mcp_servers_json_out, '{');
    bool first = true;
    for (size_t i = 0; i < nsv; i++) {
        TomlMcp *m = &svs[i];
        if (!m->command[0] && !m->url[0]) { toml_mcp_free(m); continue; }
        if (!first) buf_append_ch(mcp_servers_json_out, ',');
        first = false;
        buf_append_json_str(mcp_servers_json_out, m->name, strlen(m->name));
        buf_append_str(mcp_servers_json_out, ":{");
        bool cf = true;
        if (m->command[0]) {
            buf_append_str(mcp_servers_json_out, "\"command\":");
            buf_append_json_str(mcp_servers_json_out, m->command, strlen(m->command));
            cf = false;
            if (m->argc > 0) {
                buf_append_str(mcp_servers_json_out, ",\"args\":[");
                for (size_t a = 0; a < m->argc; a++) {
                    if (a > 0) buf_append_ch(mcp_servers_json_out, ',');
                    buf_append_json_str(mcp_servers_json_out, m->args[a], strlen(m->args[a]));
                }
                buf_append_ch(mcp_servers_json_out, ']');
            }
        }
        if (m->url[0]) {
            if (!cf) buf_append_ch(mcp_servers_json_out, ',');
            buf_append_str(mcp_servers_json_out, "\"url\":");
            buf_append_json_str(mcp_servers_json_out, m->url, strlen(m->url));
            cf = false;
        }
        if (m->nenv > 0) {
            if (!cf) buf_append_ch(mcp_servers_json_out, ',');
            buf_append_str(mcp_servers_json_out, "\"env\":{");
            for (size_t e = 0; e < m->nenv; e++) {
                if (e > 0) buf_append_ch(mcp_servers_json_out, ',');
                buf_append_json_str(mcp_servers_json_out, m->env_k[e], strlen(m->env_k[e]));
                buf_append_ch(mcp_servers_json_out, ':');
                buf_append_json_str(mcp_servers_json_out, m->env_v[e], strlen(m->env_v[e]));
            }
            buf_append_ch(mcp_servers_json_out, '}');
            cf = false;
        }
        if (m->nhdr > 0) {
            if (!cf) buf_append_ch(mcp_servers_json_out, ',');
            buf_append_str(mcp_servers_json_out, "\"headers\":{");
            for (size_t h = 0; h < m->nhdr; h++) {
                if (h > 0) buf_append_ch(mcp_servers_json_out, ',');
                buf_append_json_str(mcp_servers_json_out, m->hdr_k[h], strlen(m->hdr_k[h]));
                buf_append_ch(mcp_servers_json_out, ':');
                buf_append_json_str(mcp_servers_json_out, m->hdr_v[h], strlen(m->hdr_v[h]));
            }
            buf_append_ch(mcp_servers_json_out, '}');
            cf = false;
        }
        if (m->disabled) {
            if (!cf) buf_append_ch(mcp_servers_json_out, ',');
            buf_append_str(mcp_servers_json_out, "\"disabled\":true");
        }
        buf_append_ch(mcp_servers_json_out, '}');
        toml_mcp_free(m);
    }
    buf_append_ch(mcp_servers_json_out, '}');
    free(svs);
    return true;
}

/* ---- B6: Strict openat(O_NOFOLLOW) Skills & Rules Copy with SHA-256 Dedupe ---- */

static void copy_dir_tree_fd(int sfd, int dfd, const char *rel_prefix, int depth,
                             size_t *file_budget, RollbackLog *rb) {
    if (depth > 4 || *file_budget == 0 || sfd < 0 || dfd < 0) return;
    int dup_sfd = fcntl(sfd, F_DUPFD_CLOEXEC, 3);
    if (dup_sfd < 0) return;
    DIR *dp = fdopendir(dup_sfd);
    if (!dp) { close(dup_sfd); return; }

    struct dirent *de;
    Buf content;
    buf_init(&content);
    while ((de = readdir(dp)) != NULL && *file_budget > 0) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        if (depth == 0 && strcmp(de->d_name, "SKILL.md") == 0) continue;
        if (!safe_component(de->d_name, 120u)) continue;

        struct stat st;
        if (fstatat(sfd, de->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0) continue;

        char rel[512];
        int rn = snprintf(rel, sizeof(rel), "%s/%s", rel_prefix, de->d_name);
        if (rn <= 0 || (size_t)rn >= sizeof(rel)) continue;

        if (S_ISDIR(st.st_mode)) {
            int sub_sfd = open_subdir_nofollow(sfd, de->d_name, false, 0);
            if (sub_sfd >= 0) {
                int sub_dfd = open_subdir_nofollow(dfd, de->d_name, true, 0755);
                if (sub_dfd >= 0) {
                    copy_dir_tree_fd(sub_sfd, sub_dfd, rel, depth + 1, file_budget, rb);
                    close(sub_dfd);
                }
                close(sub_sfd);
            }
        } else if (S_ISREG(st.st_mode) && st.st_size >= 0 && (uint64_t)st.st_size <= MIG_MAX_SKILL_FILE) {
            if (read_fd_reg_nofollow(sfd, de->d_name, &content, MIG_MAX_SKILL_FILE)) {
                if (write_fd_atomic_nofollow(dfd, de->d_name, content.data ? content.data : "", content.len, 0644)) {
                    rb_add_rel_file(rb, rel);
                    (*file_budget)--;
                }
            }
        }
    }
    buf_free(&content);
    closedir(dp);
}

static void migrate_skills_dir(const char *src_root, int zfd, const char *origin,
                               const MigrateOpts *opts, MigrateReport *rep, RollbackLog *rb, Buf *log_out) {
    int root_fd = open(src_root, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (root_fd < 0) return;
    int dup_fd = fcntl(root_fd, F_DUPFD_CLOEXEC, 3);
    if (dup_fd < 0) { close(root_fd); return; }
    DIR *dp = fdopendir(dup_fd);
    if (!dp) { close(dup_fd); close(root_fd); return; }

    int dst_skills_fd = -1;
    if (zfd >= 0) dst_skills_fd = open_subdir_nofollow(zfd, "skills", !opts->dry_run, 0755);

    struct dirent *de;
    while ((de = readdir(dp)) != NULL) {
        if (de->d_name[0] == '.' || !safe_component(de->d_name, 80u)) continue;

        /* B6: Open source skill directory with O_NOFOLLOW so symlinked skill dirs are rejected! */
        int sdir_fd = open_subdir_nofollow(root_fd, de->d_name, false, 0);
        if (sdir_fd < 0) continue;

        char shash[65];
        if (!fd_file_sha256(sdir_fd, "SKILL.md", MIG_MAX_SKILL_FILE, shash)) {
            close(sdir_fd);
            continue;
        }

        if (dst_skills_fd >= 0) {
            struct stat dst_st;
            if (fstatat(dst_skills_fd, de->d_name, &dst_st, AT_SYMLINK_NOFOLLOW) == 0) {
                if (!S_ISDIR(dst_st.st_mode)) {
                    /* Destination skill dir is a symlink or non-dir: refuse! */
                    close(sdir_fd);
                    rep->skills_conflicts++;
                    continue;
                }
                int existing_fd = open_subdir_nofollow(dst_skills_fd, de->d_name, false, 0);
                if (existing_fd >= 0) {
                    char dhash[65];
                    bool has_dst = fd_file_sha256(existing_fd, "SKILL.md", MIG_MAX_SKILL_FILE, dhash);
                    close(existing_fd);
                    if (has_dst) {
                        if (strcmp(shash, dhash) == 0) {
                            rep->skills_skipped++;
                            close(sdir_fd);
                            continue;
                        }
                        if (!opts->force) {
                            rep->skills_conflicts++;
                            if (log_out) buf_append_f(log_out, "  [conflict] skill '%s' from %s differs from ~/.zaiq/skills/%s (use --force to overwrite)\n",
                                                      de->d_name, origin, de->d_name);
                            close(sdir_fd);
                            continue;
                        }
                    }
                }
            }
        }

        if (!opts->dry_run) {
            if (dst_skills_fd < 0) {
                close(sdir_fd);
                continue;
            }
            int ddir_fd = open_subdir_nofollow(dst_skills_fd, de->d_name, true, 0755);
            if (ddir_fd < 0) {
                close(sdir_fd);
                continue;
            }
            Buf smd_raw;
            buf_init(&smd_raw);
            char rel_base[300], rel_md[320];
            snprintf(rel_base, sizeof(rel_base), "skills/%s", de->d_name);
            snprintf(rel_md, sizeof(rel_md), "skills/%s/SKILL.md", de->d_name);
            bool wrote_md = read_fd_reg_nofollow(sdir_fd, "SKILL.md", &smd_raw, MIG_MAX_SKILL_FILE) &&
                            write_fd_atomic_nofollow(ddir_fd, "SKILL.md",
                                                     smd_raw.data ? smd_raw.data : "", smd_raw.len, 0644);
            buf_free(&smd_raw);
            if (!wrote_md) {
                close(ddir_fd);
                close(sdir_fd);
                continue;
            }
            rb_add_rel_file(rb, rel_md);
            size_t budget = 64u;
            copy_dir_tree_fd(sdir_fd, ddir_fd, rel_base, 0, &budget, rb);
            close(ddir_fd);
        }
        close(sdir_fd);
        rep->skills_imported++;
        if (log_out) buf_append_f(log_out, "  [%s] skill '%s' (%s)\n",
                                  opts->dry_run ? "plan" : "ok", de->d_name, origin);
    }
    if (dst_skills_fd >= 0) close(dst_skills_fd);
    closedir(dp);
    close(root_fd);
}

static void migrate_single_rule_fd(int src_dfd, const char *src_name, int dst_rules_fd, const char *dst_name,
                                   const char *origin, const MigrateOpts *opts,
                                   MigrateReport *rep, RollbackLog *rb, Buf *log_out) {
    char shash[65];
    if (!fd_file_sha256(src_dfd, src_name, MIG_MAX_RULE_FILE, shash)) return;

    if (dst_rules_fd >= 0) {
        char dhash[65];
        if (fd_file_sha256(dst_rules_fd, dst_name, MIG_MAX_RULE_FILE, dhash)) {
            if (strcmp(shash, dhash) == 0) {
                rep->rules_skipped++;
                return;
            }
            if (!opts->force) {
                rep->rules_conflicts++;
                if (log_out) buf_append_f(log_out, "  [conflict] rule '%s' (%s) differs (use --force)\n", dst_name, origin);
                return;
            }
        }
    }

    if (!opts->dry_run) {
        if (dst_rules_fd < 0) return;
        Buf raw;
        buf_init(&raw);
        bool wrote = read_fd_reg_nofollow(src_dfd, src_name, &raw, MIG_MAX_RULE_FILE) &&
                     write_fd_atomic_nofollow(dst_rules_fd, dst_name,
                                              raw.data ? raw.data : "", raw.len, 0644);
        buf_free(&raw);
        if (!wrote) return;
        char rel[384];
        snprintf(rel, sizeof(rel), "rules/%s", dst_name);
        rb_add_rel_file(rb, rel);
    }
    rep->rules_imported++;
    if (log_out) buf_append_f(log_out, "  [%s] rule '%s' (%s)\n",
                              opts->dry_run ? "plan" : "ok", dst_name, origin);
}

static void migrate_single_rule_path(const char *src_dir_path, const char *src_file, int zfd, const char *dst_name,
                                     const char *origin, const MigrateOpts *opts,
                                     MigrateReport *rep, RollbackLog *rb, Buf *log_out) {
    int sdfd = open(src_dir_path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (sdfd < 0) return;
    int rfd = (zfd >= 0) ? open_subdir_nofollow(zfd, "rules", !opts->dry_run, 0755) : -1;
    migrate_single_rule_fd(sdfd, src_file, rfd, dst_name, origin, opts, rep, rb, log_out);
    if (rfd >= 0) close(rfd);
    close(sdfd);
}

static void migrate_rules_dir(const char *src_dir, int zfd, const char *prefix,
                              const char *origin, const MigrateOpts *opts,
                              MigrateReport *rep, RollbackLog *rb, Buf *log_out) {
    int sdfd = open(src_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (sdfd < 0) return;
    int dup_fd = fcntl(sdfd, F_DUPFD_CLOEXEC, 3);
    if (dup_fd < 0) { close(sdfd); return; }
    DIR *dp = fdopendir(dup_fd);
    if (!dp) { close(dup_fd); close(sdfd); return; }

    int rfd = (zfd >= 0) ? open_subdir_nofollow(zfd, "rules", !opts->dry_run, 0755) : -1;
    struct dirent *de;
    while ((de = readdir(dp)) != NULL) {
        if (de->d_name[0] == '.' || !safe_component(de->d_name, 100u)) continue;
        size_t nl = strlen(de->d_name);
        if (nl < 4u || strcasecmp(de->d_name + nl - 3u, ".md") != 0) continue;
        char dname[320];
        snprintf(dname, sizeof(dname), "%s-%.200s", prefix, de->d_name);
        migrate_single_rule_fd(sdfd, de->d_name, rfd, dname, origin, opts, rep, rb, log_out);
    }
    if (rfd >= 0) close(rfd);
    closedir(dp);
    close(sdfd);
}

/* ---- B7: MCP Server Merge + Automatic 0600 Secret Extraction (env, headers, args, url) ---- */

static void build_mcp_secret_var(const char *server, const char *key, char out[96]) {
    size_t pos = 0;
    const char *pfx = "ZAIQ_MCP_";
    while (*pfx && pos + 1u < 95u) out[pos++] = *pfx++;
    for (const unsigned char *p = (const unsigned char *)server; *p && pos < 45u; p++) {
        out[pos++] = isalnum(*p) ? (char)toupper(*p) : '_';
    }
    if (pos + 1u < 95u) out[pos++] = '_';
    for (const unsigned char *p = (const unsigned char *)key; *p && pos + 1u < 95u; p++) {
        out[pos++] = isalnum(*p) ? (char)toupper(*p) : '_';
    }
    out[pos] = '\0';
}

/* Returns false if --apply failed saving secret into 0600 secrets.json (fail-closed, never silently drop!). */
static bool sanitize_mcp_kv(const char *home_dir, const char *sv_name, const char *k, const char *v,
                            const MigrateOpts *opts, MigrateReport *rep, RollbackLog *rb,
                            Buf *val_out) {
    mig_wipe_buf_clear(val_out);
    if (!v) { buf_append_str(val_out, ""); return true; }
    if (!migrate_is_secret_entry(k, v)) {
        buf_append_str(val_out, v);
        return true;
    }

    const char *scheme_pfx = "";
    const char *tok = v;
    if (strncasecmp(v, "Bearer ", 7u) == 0)      { scheme_pfx = "Bearer "; tok = v + 7; }
    else if (strncasecmp(v, "Token ", 6u) == 0)  { scheme_pfx = "Token ";  tok = v + 6; }
    else if (strncasecmp(v, "Basic ", 6u) == 0)  { scheme_pfx = "Basic ";  tok = v + 6; }
    while (*tok == ' ') tok++;

    char var_name[96];
    build_mcp_secret_var(sv_name, k, var_name);

    if (!opts->dry_run) {
        char serr[160];
        if (!ext_secret_set(home_dir, var_name, tok, serr, sizeof(serr))) {
            snprintf(rep->err, sizeof(rep->err), "failed isolating secret %s: %.120s", var_name, serr);
            return false;
        }
        rb_add_secret(rb, var_name);
    }
    buf_append_f(val_out, "%s${%s}", scheme_pfx, var_name);
    rep->secrets_isolated++;
    return true;
}

/* Sanitize URL userinfo (user:pass@ / token@) AND query/fragment secrets (B7-R2). */
static bool sanitize_mcp_url_ex(const char *home_dir, const char *sv_name, const char *key_pfx,
                                const char *url, const MigrateOpts *opts, MigrateReport *rep,
                                RollbackLog *rb, Buf *out) {
    mig_wipe_buf_clear(out);
    if (!url) return true;
    const char *pfx = (key_pfx && key_pfx[0]) ? key_pfx : "URL";

    Buf sval;
    buf_init(&sval);
    const char *cur = url;

    /* 1. Inspect scheme://authority for embedded userinfo credentials before '@'. */
    const char *ss = strstr(url, "://");
    if (ss) {
        const char *auth_s = ss + 3;
        const char *auth_e = auth_s;
        while (*auth_e && *auth_e != '/' && *auth_e != '?' && *auth_e != '#') auth_e++;
        const char *at = NULL;
        for (const char *scan = auth_e; scan > auth_s; scan--) {
            if (scan[-1] == '@') { at = scan - 1; break; }
        }
        if (at && at > auth_s) {
            buf_append(out, url, (size_t)(auth_s - url));
            const char *colon = (const char *)memchr(auth_s, ':', (size_t)(at - auth_s));
            if (colon) {
                /* user:pass@host -> preserve user:, always isolate non-placeholder password! */
                size_t ulen = (size_t)(colon - auth_s);
                size_t plen = (size_t)(at - (colon + 1));
                buf_append(out, auth_s, ulen + 1u);
                if (plen > 0 && plen < 512u) {
                    char pw[512];
                    memcpy(pw, colon + 1, plen);
                    pw[plen] = '\0';
                    char pkey[80];
                    snprintf(pkey, sizeof(pkey), "%s_UINFO_PASS", pfx);
                    bool ok = sanitize_mcp_kv(home_dir, sv_name, pkey, pw, opts, rep, rb, &sval);
                    wipe_bytes(pw, sizeof(pw));
                    if (!ok) { mig_wipe_buf_free(&sval); return false; }
                    buf_append(out, sval.data ? sval.data : "", sval.len);
                } else {
                    buf_append(out, colon + 1, plen);
                }
            } else {
                /* token@host -> isolate userinfo token when non-placeholder! */
                size_t tlen = (size_t)(at - auth_s);
                if (tlen > 0 && tlen < 512u) {
                    char tok[512];
                    memcpy(tok, auth_s, tlen);
                    tok[tlen] = '\0';
                    char tkey[80];
                    snprintf(tkey, sizeof(tkey), "%s_UINFO_TOK", pfx);
                    bool ok = sanitize_mcp_kv(home_dir, sv_name, tkey, tok, opts, rep, rb, &sval);
                    wipe_bytes(tok, sizeof(tok));
                    if (!ok) { mig_wipe_buf_free(&sval); return false; }
                    buf_append(out, sval.data ? sval.data : "", sval.len);
                } else {
                    buf_append(out, auth_s, tlen);
                }
            }
            cur = at; /* points at '@' */
        }
    }

    /* 2. Inspect query string parameters (?k=v&...) stopping cleanly before any '#fragment'. */
    const char *q = strchr(cur, '?');
    if (!q) {
        buf_append_str(out, cur);
        mig_wipe_buf_free(&sval);
        return true;
    }
    buf_append(out, cur, (size_t)(q - cur) + 1u);
    const char *hash = strchr(q + 1, '#');
    const char *qend = hash ? hash : (q + strlen(q));
    const char *p = q + 1;
    bool first = true;
    while (p < qend) {
        const char *amp = (const char *)memchr(p, '&', (size_t)(qend - p));
        size_t plen = amp ? (size_t)(amp - p) : (size_t)(qend - p);
        if (!first) buf_append_ch(out, '&');
        first = false;
        const char *eq = (const char *)memchr(p, '=', plen);
        if (eq) {
            char pk[64], pv[512];
            size_t kl = (size_t)(eq - p);
            size_t vl = plen - kl - 1u;
            if (kl > 0 && kl < sizeof(pk) && vl > 0 && vl < sizeof(pv)) {
                memcpy(pk, p, kl); pk[kl] = '\0';
                memcpy(pv, eq + 1, vl); pv[vl] = '\0';
                char qkey[96];
                snprintf(qkey, sizeof(qkey), "%s_Q_%s", pfx, pk);
                bool ok = sanitize_mcp_kv(home_dir, sv_name, qkey, pv, opts, rep, rb, &sval);
                wipe_bytes(pv, sizeof(pv));
                if (!ok) { mig_wipe_buf_free(&sval); return false; }
                buf_append(out, p, kl + 1u);
                buf_append(out, sval.data ? sval.data : "", sval.len);
                p = amp ? (amp + 1) : qend;
                continue;
            }
        }
        buf_append(out, p, plen);
        p = amp ? (amp + 1) : qend;
    }
    if (hash) buf_append_str(out, hash);
    mig_wipe_buf_free(&sval);
    return true;
}

static bool sanitize_mcp_url(const char *home_dir, const char *sv_name, const char *url,
                             const MigrateOpts *opts, MigrateReport *rep, RollbackLog *rb,
                             Buf *out) {
    return sanitize_mcp_url_ex(home_dir, sv_name, "URL", url, opts, rep, rb, out);
}

static bool is_http_url_str(const char *s) {
    return s && (strncasecmp(s, "http://", 7u) == 0 || strncasecmp(s, "https://", 8u) == 0);
}

/* Try sanitizing HTTP header-style string "Header-Name: value" (e.g. "Authorization: Bearer sk-...").
   Returns 1 if matched & sanitized, 0 if not a secret header, -1 on secret write error. */
static int try_sanitize_header_arg(const char *home_dir, const char *sv_name, size_t arg_idx,
                                   const char *s, const MigrateOpts *opts, MigrateReport *rep,
                                   RollbackLog *rb, Buf *out) {
    const char *col = strchr(s, ':');
    if (!col || col == s || col[1] == '/') return 0; /* ignore http://, empty key */
    size_t hl = (size_t)(col - s);
    if (hl >= 64u) return 0;
    for (size_t i = 0; i < hl; i++) {
        unsigned char c = (unsigned char)s[i];
        if (!isalnum(c) && c != '-' && c != '_') return 0;
    }
    char hname[64];
    memcpy(hname, s, hl);
    hname[hl] = '\0';
    const char *val = col + 1;
    size_t sp = 0;
    while (val[sp] == ' ' || val[sp] == '\t') sp++;
    const char *vstart = val + sp;
    if (!*vstart) return 0;
    if (!migrate_is_secret_entry(hname, vstart)) return 0;

    char akey[96];
    snprintf(akey, sizeof(akey), "ARG%zu_%s", arg_idx, hname);
    Buf sv;
    buf_init(&sv);
    bool ok = sanitize_mcp_kv(home_dir, sv_name, akey, vstart, opts, rep, rb, &sv);
    if (!ok) { mig_wipe_buf_free(&sv); return -1; }
    buf_append(out, s, hl + 1u + sp);
    buf_append(out, sv.data ? sv.data : "", sv.len);
    mig_wipe_buf_free(&sv);
    return 1;
}

static const char *flag_secret_key_hint(const char *flag) {
    if (!flag || flag[0] != '-' || strchr(flag, '=') != NULL) return NULL;
    if (strcasecmp(flag, "-H") == 0 || strcasecmp(flag, "--header") == 0) return NULL;
    if (strcmp(flag, "-k") == 0) return "API_KEY";
    if (strcmp(flag, "-t") == 0) return "TOKEN";
    if (strcmp(flag, "-p") == 0) return "PASSWORD";
    /* Match --api-key, --token, --secret, --auth, --password, --bearer, etc. */
    if (migrate_is_secret_entry(flag, "dummy_secret_value_probe")) return flag;
    return NULL;
}

/* Sanitize CLI arg secrets across ALL forms (B7-R2):
   1) --flag=value (secret value, header value, or embedded URL)
   2) Header-style arg ("Authorization: Bearer ...", "-H", "X-Api-Key: ...")
   3) Two-token secret CLI flags (["--api-key", "unprefixed_secret"])
   4) Embedded http(s):// URL args (e.g. npx mcp-remote https://user:pass@host?key=sk-...)
   5) Bare prefixed secret tokens (sk-..., ghp_..., etc.) */
static bool sanitize_mcp_arg(const char *home_dir, const char *sv_name, size_t arg_idx,
                             const char *prev_arg, const char *arg,
                             const MigrateOpts *opts, MigrateReport *rep, RollbackLog *rb,
                             Buf *out) {
    mig_wipe_buf_clear(out);
    if (!arg) return true;

    const char *eq = strchr(arg, '=');
    if (eq && eq > arg && arg[0] == '-') {
        char fk[64];
        size_t fl = (size_t)(eq - arg);
        if (fl < sizeof(fk)) {
            memcpy(fk, arg, fl);
            fk[fl] = '\0';
            if (is_http_url_str(eq + 1)) {
                char upfx[48];
                snprintf(upfx, sizeof(upfx), "ARG%zu_URL", arg_idx);
                Buf sv;
                buf_init(&sv);
                bool ok = sanitize_mcp_url_ex(home_dir, sv_name, upfx, eq + 1, opts, rep, rb, &sv);
                if (!ok) { mig_wipe_buf_free(&sv); return false; }
                buf_append(out, arg, fl + 1u);
                buf_append(out, sv.data ? sv.data : "", sv.len);
                mig_wipe_buf_free(&sv);
                return true;
            }
            if (strcasecmp(fk, "-H") == 0 || strcasecmp(fk, "--header") == 0) {
                Buf hv;
                buf_init(&hv);
                int hr = try_sanitize_header_arg(home_dir, sv_name, arg_idx, eq + 1, opts, rep, rb, &hv);
                if (hr < 0) { mig_wipe_buf_free(&hv); return false; }
                if (hr > 0) {
                    buf_append(out, arg, fl + 1u);
                    buf_append(out, hv.data ? hv.data : "", hv.len);
                    mig_wipe_buf_free(&hv);
                    return true;
                }
                mig_wipe_buf_free(&hv);
            }
            if (migrate_is_secret_entry(fk, eq + 1)) {
                char akey[96];
                snprintf(akey, sizeof(akey), "ARG%zu_%s", arg_idx, fk);
                Buf sv;
                buf_init(&sv);
                bool ok = sanitize_mcp_kv(home_dir, sv_name, akey, eq + 1, opts, rep, rb, &sv);
                if (!ok) { mig_wipe_buf_free(&sv); return false; }
                buf_append(out, arg, fl + 1u);
                buf_append(out, sv.data ? sv.data : "", sv.len);
                mig_wipe_buf_free(&sv);
                return true;
            }
        }
    }

    if (is_http_url_str(arg)) {
        char upfx[48];
        snprintf(upfx, sizeof(upfx), "ARG%zu_URL", arg_idx);
        return sanitize_mcp_url_ex(home_dir, sv_name, upfx, arg, opts, rep, rb, out);
    }

    int hr = try_sanitize_header_arg(home_dir, sv_name, arg_idx, arg, opts, rep, rb, out);
    if (hr < 0) return false;
    if (hr > 0) return true;

    const char *hint = (arg[0] != '-') ? flag_secret_key_hint(prev_arg) : NULL;
    if (hint && migrate_is_secret_entry(hint, arg)) {
        char akey[96];
        snprintf(akey, sizeof(akey), "ARG%zu_%.40s", arg_idx, hint);
        return sanitize_mcp_kv(home_dir, sv_name, akey, arg, opts, rep, rb, out);
    }

    if (migrate_is_secret_entry(NULL, arg)) {
        char akey[48];
        snprintf(akey, sizeof(akey), "ARG%zu", arg_idx);
        return sanitize_mcp_kv(home_dir, sv_name, akey, arg, opts, rep, rb, out);
    }
    buf_append_str(out, arg);
    return true;
}

static bool append_server_obj(Buf *dst, const char *home_dir, const char *sv_name,
                              const JsonVal *sv_obj, bool sanitize, const MigrateOpts *opts,
                              MigrateReport *rep, RollbackLog *rb) {
    buf_append_ch(dst, '{');
    bool first = true;
    bool ok = true;
    Buf sval;
    buf_init(&sval);
    for (size_t i = 0; i < sv_obj->u.obj.len && ok; i++) {
        const char *k = sv_obj->u.obj.pairs[i].key;
        const JsonVal *v = sv_obj->u.obj.pairs[i].val;
        if (!k || !v) continue;
        if (!first) buf_append_ch(dst, ',');
        first = false;
        buf_append_json_str(dst, k, strlen(k));
        buf_append_ch(dst, ':');
        if ((strcmp(k, "env") == 0 || strcmp(k, "headers") == 0) && v->type == JSON_OBJ) {
            buf_append_ch(dst, '{');
            for (size_t j = 0; j < v->u.obj.len && ok; j++) {
                const char *ek = v->u.obj.pairs[j].key;
                const JsonVal *ev = v->u.obj.pairs[j].val;
                if (j > 0) buf_append_ch(dst, ',');
                buf_append_json_str(dst, ek, strlen(ek));
                buf_append_ch(dst, ':');
                if (ev && ev->type == JSON_STR) {
                    if (sanitize) {
                        ok = sanitize_mcp_kv(home_dir, sv_name, ek, ev->u.str.ptr, opts, rep, rb, &sval);
                        if (ok) buf_append_json_str(dst, sval.data ? sval.data : "", sval.len);
                    } else {
                        buf_append_json_str(dst, ev->u.str.ptr, ev->u.str.len);
                    }
                } else {
                    buf_append_str(dst, "\"\"");
                }
            }
            buf_append_ch(dst, '}');
        } else if (strcmp(k, "url") == 0 && v->type == JSON_STR) {
            if (sanitize) {
                ok = sanitize_mcp_url(home_dir, sv_name, v->u.str.ptr, opts, rep, rb, &sval);
                if (ok) buf_append_json_str(dst, sval.data ? sval.data : "", sval.len);
            } else {
                buf_append_json_str(dst, v->u.str.ptr, v->u.str.len);
            }
        } else if (v->type == JSON_STR) {
            buf_append_json_str(dst, v->u.str.ptr, v->u.str.len);
        } else if (v->type == JSON_BOOL) {
            buf_append_str(dst, v->u.b ? "true" : "false");
        } else if (v->type == JSON_NUM) {
            buf_append_f(dst, "%.0f", v->u.num);
        } else if (v->type == JSON_ARR) {
            buf_append_ch(dst, '[');
            const char *prev_arg = NULL;
            for (size_t a = 0; a < v->u.arr.len && ok; a++) {
                if (a > 0) buf_append_ch(dst, ',');
                const JsonVal *it = &v->u.arr.items[a];
                if (it->type == JSON_STR) {
                    if (sanitize && strcmp(k, "args") == 0) {
                        ok = sanitize_mcp_arg(home_dir, sv_name, a, prev_arg, it->u.str.ptr,
                                              opts, rep, rb, &sval);
                        if (ok) buf_append_json_str(dst, sval.data ? sval.data : "", sval.len);
                    } else {
                        buf_append_json_str(dst, it->u.str.ptr, it->u.str.len);
                    }
                    prev_arg = it->u.str.ptr;
                } else {
                    buf_append_str(dst, "\"\"");
                    prev_arg = NULL;
                }
            }
            buf_append_ch(dst, ']');
        } else {
            buf_append_str(dst, "null");
        }
    }
    mig_wipe_buf_free(&sval);
    buf_append_ch(dst, '}');
    return ok;
}

typedef struct {
    char *name;
    char *json_body;
} McpEntry;

static bool mcp_list_has(const McpEntry *arr, size_t n, const char *name) {
    for (size_t i = 0; i < n; i++) {
        if (strcasecmp(arr[i].name, name) == 0) return true;
    }
    return false;
}

static bool merge_mcp_servers_from_json(const char *json_str, size_t json_len, const char *origin,
                                        bool is_raw_servers_map, bool sanitize, const char *home_dir,
                                        const MigrateOpts *opts, MigrateReport *rep, RollbackLog *rb,
                                        McpEntry **entries, size_t *nentries, size_t *centries,
                                        bool *changed, Buf *log_out) {
    Arena a;
    arena_init(&a, 16384u);
    const JsonVal *root = json_parse(json_str, json_len, &a, NULL);
    const JsonVal *svs = is_raw_servers_map ? root : (root ? json_get(root, "mcpServers") : NULL);
    if (!svs || svs->type != JSON_OBJ) {
        arena_wipe_free(&a);
        return true;
    }
    Buf body;
    buf_init(&body);
    bool all_ok = true;
    for (size_t i = 0; i < svs->u.obj.len; i++) {
        const char *name = svs->u.obj.pairs[i].key;
        const JsonVal *obj = svs->u.obj.pairs[i].val;
        if (!name || !name[0] || !obj || obj->type != JSON_OBJ) continue;
        if (!safe_component(name, 80u)) continue;
        if (mcp_list_has(*entries, *nentries, name)) {
            if (sanitize) rep->mcps_skipped++;
            continue;
        }
        mig_wipe_buf_clear(&body);
        if (!append_server_obj(&body, home_dir, name, obj, sanitize, opts, rep, rb)) {
            all_ok = false;
            break;
        }
        if (*nentries == *centries) {
            size_t nc = *centries ? (*centries * 2u) : 16u;
            McpEntry *ne = (McpEntry *)realloc(*entries, nc * sizeof(McpEntry));
            if (!ne) { all_ok = false; break; }
            *entries = ne;
            *centries = nc;
        }
        (*entries)[*nentries].name = strdup(name);
        (*entries)[*nentries].json_body = strdup(body.data ? body.data : "{}");
        (*nentries)++;
        if (sanitize) {
            rep->mcps_imported++;
            *changed = true;
            if (log_out) buf_append_f(log_out, "  [%s] mcp server '%s' (%s)\n",
                                      opts->dry_run ? "plan" : "ok", name, origin);
        }
    }
    mig_wipe_buf_free(&body);
    arena_wipe_free(&a);
    return all_ok;
}

/* ---- B8: Read-Only Engram SQLite -> ~/.zaiq/global_mem/ Migration ---- */

typedef struct {
    uint64_t *slots;
    size_t    cap;
} HashSet64;

static bool hs_init(HashSet64 *hs, size_t min_cap) {
    size_t c = 256u;
    while (c < min_cap * 2u) c *= 2u;
    hs->slots = (uint64_t *)calloc(c, sizeof(uint64_t));
    hs->cap = hs->slots ? c : 0;
    return hs->slots != NULL;
}

static void hs_free(HashSet64 *hs) {
    free(hs->slots);
    hs->slots = NULL;
    hs->cap = 0;
}

static bool hs_has(const HashSet64 *hs, uint64_t h) {
    if (!hs->slots || hs->cap == 0) return false;
    if (h == 0) h = 1;
    size_t mask = hs->cap - 1u;
    size_t idx = (size_t)h & mask;
    while (hs->slots[idx] != 0) {
        if (hs->slots[idx] == h) return true;
        idx = (idx + 1u) & mask;
    }
    return false;
}

static bool hs_insert(HashSet64 *hs, uint64_t h) {
    if (!hs->slots || hs->cap == 0) return false;
    if (h == 0) h = 1;
    size_t mask = hs->cap - 1u;
    size_t idx = (size_t)h & mask;
    while (hs->slots[idx] != 0) {
        if (hs->slots[idx] == h) return true;
        idx = (idx + 1u) & mask;
    }
    hs->slots[idx] = h;
    return true;
}

static bool hs_ensure_grow(HashSet64 *hs, size_t count) {
    if (count * 2u < hs->cap) return true;
    HashSet64 nhs;
    if (!hs_init(&nhs, hs->cap)) return false;
    for (size_t i = 0; i < hs->cap; i++) {
        if (hs->slots[i] != 0) (void)hs_insert(&nhs, hs->slots[i]);
    }
    hs_free(hs);
    *hs = nhs;
    return true;
}

static void lower_proj_key(const char *raw, char out[48]) {
    out[0] = '\0';
    if (!raw || !raw[0]) return;
    while (*raw && isspace((unsigned char)*raw)) raw++;
    size_t slen = strlen(raw);
    while (slen > 0 && isspace((unsigned char)raw[slen - 1u])) slen--;
    size_t n = copy_single_line_utf8(out, 48u, raw, slen);
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)out[i];
        if (c >= 'A' && c <= 'Z') out[i] = (char)(c + ('a' - 'A'));
    }
}

static uint64_t pair_hash(const char *proj, const char *key) {
    char buf[128];
    int n = snprintf(buf, sizeof(buf), "%s|%s", proj ? proj : "", key ? key : "");
    return fnv1a64(buf, (n > 0 && (size_t)n < sizeof(buf)) ? (size_t)n : strlen(buf));
}

static bool migrate_from_engram(const char *dst_home, const char *src_home, const MigrateOpts *opts,
                                volatile sig_atomic_t *cancel_flag, MigrateReport *rep, Buf *log_out) {
    char db_path[4096];
    if (opts->engram_db && opts->engram_db[0]) {
        snprintf(db_path, sizeof(db_path), "%s", opts->engram_db);
    } else if (!path_join(db_path, sizeof(db_path), src_home, ".engram/engram.db")) {
        return false;
    }
    struct stat st;
    if (lstat(db_path, &st) != 0 || !S_ISREG(st.st_mode)) {
        if (log_out) buf_append_f(log_out, "  [skip] no Engram database at %s\n", db_path);
        return true;
    }

    Store gstore;
    memset(&gstore, 0, sizeof(gstore));
    bool has_gstore = false;
    if (opts->dry_run) {
        /* S38-R2-B2(d): Dry-run MUST NOT create ~/.zaiq/global_mem/ when absent! */
        has_gstore = store_open_global_ro(&gstore, dst_home);
    } else {
        if (!store_open_global(&gstore, dst_home)) {
            snprintf(rep->err, sizeof(rep->err), "failed opening ~/.zaiq/global_mem");
            return false;
        }
        has_gstore = true;
        (void)store_mem_sync_now(&gstore);
    }

    uint32_t existing_n = has_gstore ? store_mem_count(&gstore) : 0u;
    HashSet64 seen_keys, seen_projs;
    if (!hs_init(&seen_keys, (size_t)existing_n + 16384u) || !hs_init(&seen_projs, 256u)) {
        hs_free(&seen_keys);
        hs_free(&seen_projs);
        if (has_gstore) store_close(&gstore);
        snprintf(rep->err, sizeof(rep->err), "out of memory initializing dedupe table");
        return false;
    }
    size_t seen_keys_n = 0, seen_projs_n = 0;
    for (uint32_t i = 0; i < existing_n; i++) {
        const MemIdxEntry *e = store_mem_at(&gstore, i);
        if (!e || (e->flags & MEM_FLAG_STALE)) continue;
        if (e->key[0]) {
            uint64_t kh = pair_hash(e->project, e->key);
            if (!hs_has(&seen_keys, kh)) {
                (void)hs_ensure_grow(&seen_keys, seen_keys_n + 1u);
                (void)hs_insert(&seen_keys, kh);
                seen_keys_n++;
            }
        }
    }

    /* B8 & A7: Resolve realpath (handles //tmp/...), ORDER BY id DESC (keeps NEWEST topic_key revision!),
       and mark needs_review only when review_after <= now UTC. */
    static const char PY_EXPORT[] =
        "import sqlite3, json, sys, os, urllib.parse, datetime\n"
        "rp = os.path.realpath(sys.argv[1])\n"
        "q = urllib.parse.quote(rp, safe='/')\n"
        "try:\n"
        "    con = sqlite3.connect(f'file://{q}?mode=ro', uri=True)\n"
        "except Exception:\n"
        "    con = sqlite3.connect(f'file://{q}?mode=ro&immutable=1', uri=True)\n"
        "con.text_factory = lambda b: b.decode('utf-8', 'replace') if isinstance(b, (bytes, bytearray)) else str(b)\n"
        "cur = con.cursor()\n"
        "cols = {r[1] for r in cur.execute('PRAGMA table_info(observations)')}\n"
        "def sel(c, d=\"''\"): return c if c in cols else d\n"
        "wh = 'WHERE deleted_at IS NULL' if 'deleted_at' in cols else ''\n"
        "sql = (f\"SELECT id, {sel('sync_id')}, {sel('type','\\'note\\'')}, {sel('title')}, \"\n"
        "       f\"{sel('content')}, {sel('project')}, {sel('scope','\\'project\\'')}, \"\n"
        "       f\"{sel('topic_key')}, {sel('pinned','0')}, {sel('created_at')}, \"\n"
        "       f\"{sel('review_after')} FROM observations {wh} ORDER BY id DESC\")\n"
        "now_ts = int(datetime.datetime.now(datetime.timezone.utc).timestamp())\n"
        "def parse_ts(v):\n"
        "    if not v: return 0\n"
        "    try:\n"
        "        s = str(v).strip().replace('Z', '+00:00').replace(' ', 'T')\n"
        "        dt = datetime.datetime.fromisoformat(s)\n"
        "        if dt.tzinfo is None: dt = dt.replace(tzinfo=datetime.timezone.utc)\n"
        "        return int(dt.timestamp())\n"
        "    except Exception:\n"
        "        return 0\n"
        "for r in cur.execute(sql):\n"
        "    ts = parse_ts(r[9])\n"
        "    rts = parse_ts(r[10])\n"
        "    obj = {\n"
        "        'id': r[0], 'sync_id': r[1] or '', 'type': r[2] or 'note',\n"
        "        'title': r[3] or '', 'content': r[4] or '', 'project': r[5] or '',\n"
        "        'scope': r[6] or 'project', 'topic_key': r[7] or '',\n"
        "        'pinned': bool(r[8]), 'ts': ts, 'needs_review': (rts > 0 and rts <= now_ts)\n"
        "    }\n"
        "    sys.stdout.write(json.dumps(obj, ensure_ascii=True) + '\\n')\n"
        "con.close()\n";

    char py_exe[4096];
    if (!core_resolve_exec("python3", py_exe, sizeof(py_exe))) {
        hs_free(&seen_keys);
        hs_free(&seen_projs);
        if (has_gstore) store_close(&gstore);
        snprintf(rep->err, sizeof(rep->err), "python3 executable not found in PATH");
        return false;
    }

    int pfd[2];
    if (!pipe_cloexec(pfd, true)) {
        hs_free(&seen_keys);
        hs_free(&seen_projs);
        if (has_gstore) store_close(&gstore);
        snprintf(rep->err, sizeof(rep->err), "pipe failed");
        return false;
    }

    pid_t pid = fork();
    if (pid < 0) {
        close(pfd[0]); close(pfd[1]);
        hs_free(&seen_keys);
        hs_free(&seen_projs);
        if (has_gstore) store_close(&gstore);
        snprintf(rep->err, sizeof(rep->err), "fork python3 failed");
        return false;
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
        close(pfd[0]);
        close(pfd[1]);
        long max_fd = sysconf(_SC_OPEN_MAX);
        if (max_fd < 0 || max_fd > 4096) max_fd = 4096;
        for (int fd = 3; fd < (int)max_fd; fd++) close(fd);
        char *argv[] = { py_exe, "-I", "-c", (char *)PY_EXPORT, db_path, NULL };
        execv(py_exe, argv);
        _exit(127);
    }
    (void)setpgid(pid, pid);
    close(pfd[1]);

    bool batch_ok = true;
    if (!opts->dry_run) batch_ok = store_mem_batch_begin(&gstore);

    Buf line;
    buf_init(&line);
    Arena a;
    arena_init(&a, 32768u);
    char chunk[16384];
    bool io_err = !batch_ok;
    bool saw_eof = false;
    bool dropping_line = false;
    uint64_t dl = now_mono_ns() + 30000000000ULL;

    while (!io_err && now_mono_ns() < dl) {
        if (cancel_flag_is_set(cancel_flag)) { io_err = true; break; }
        struct pollfd fds = { .fd = pfd[0], .events = POLLIN, .revents = 0 };
        int pr = poll(&fds, 1, 100);
        if (pr == 0) continue;
        if (pr < 0) { if (errno == EINTR) continue; io_err = true; break; }
        ssize_t n = read(pfd[0], chunk, sizeof(chunk));
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN) continue;
            io_err = true;
            break;
        }
        if (n == 0) { saw_eof = true; break; }

        size_t pos = 0;
        while (pos < (size_t)n && !io_err) {
            const char *nl = (const char *)memchr(chunk + pos, '\n', (size_t)n - pos);
            size_t take = nl ? (size_t)(nl - (chunk + pos)) : ((size_t)n - pos);
            if (dropping_line) {
                if (!nl) { pos = (size_t)n; break; }
                dropping_line = false;
                pos += take + 1u;
                continue;
            }
            if (line.len + take > MIG_MAX_ENGRAM_LINE) {
                /* B8: Properly discard oversized line until '\n' without corrupting subsequent lines. */
                buf_clear(&line);
                rep->engram_skipped++;
                if (!nl) { dropping_line = true; pos = (size_t)n; break; }
                pos += take + 1u;
                continue;
            }
            if (!buf_append(&line, chunk + pos, take)) { io_err = true; break; }
            if (!nl) break;
            pos += take + 1u;

            if (line.len > 2u) {
                arena_reset(&a);
                const JsonVal *obj = json_parse(line.data, line.len, &a, NULL);
                if (obj && obj->type == JSON_OBJ) {
                    int64_t oid = json_get_i64(obj, "id", 0);
                    const char *sid = json_get_str(obj, "sync_id", "");
                    const char *tp  = json_get_str(obj, "type", "note");
                    const char *tit = json_get_str(obj, "title", "");
                    const char *cnt = json_get_str(obj, "content", "");
                    const char *prj = json_get_str(obj, "project", "");
                    const char *scp = json_get_str(obj, "scope", "project");
                    const char *tk  = json_get_str(obj, "topic_key", "");
                    bool pin = json_get_bool(obj, "pinned", false);
                    bool nrev = json_get_bool(obj, "needs_review", false);
                    uint64_t ts = (uint64_t)json_get_i64(obj, "ts", 0);

                    char cproj[48], ckey[56], cref[80];
                    lower_proj_key(prj, cproj);
                    if (tk[0]) {
                        copy_single_line_utf8(ckey, sizeof(ckey), tk, strlen(tk));
                    } else if (sid[0]) {
                        snprintf(ckey, sizeof(ckey), "engram/%.46s", sid);
                    } else {
                        snprintf(ckey, sizeof(ckey), "engram/%lld", (long long)oid);
                    }
                    if (sid[0]) snprintf(cref, sizeof(cref), "engram:%.64s", sid);
                    else snprintf(cref, sizeof(cref), "engram:%lld", (long long)oid);

                    uint64_t kh = pair_hash(cproj, ckey);
                    if (cproj[0]) {
                        uint64_t ph = fnv1a64(cproj, strlen(cproj));
                        if (!hs_has(&seen_projs, ph)) {
                            (void)hs_ensure_grow(&seen_projs, seen_projs_n + 1u);
                            (void)hs_insert(&seen_projs, ph);
                            seen_projs_n++;
                            rep->engram_projects++;
                        }
                    }

                    if (hs_has(&seen_keys, kh)) {
                        rep->engram_skipped++;
                    } else {
                        (void)hs_ensure_grow(&seen_keys, seen_keys_n + 1u);
                        (void)hs_insert(&seen_keys, kh);
                        seen_keys_n++;
                        if (!opts->dry_run) {
                            uint32_t fl = (pin ? MEM_FLAG_PINNED : 0u) |
                                          (nrev ? MEM_FLAG_NEEDS_REVIEW : 0u);
                            uint64_t nid = store_mem_put_ex(&gstore, mem_kind_from_str(tp), ckey, tit, cnt, cref,
                                                            cproj, mem_scope_from_str(scp), fl, ts);
                            if (nid == 0) { io_err = true; break; }
                        }
                        rep->engram_imported++;
                    }
                }
            }
            buf_clear(&line);
        }
    }

    if (!saw_eof) io_err = true; /* B8: Timeout or truncation must kill child & fail closed. */
    close(pfd[0]);
    if (io_err) {
        if (kill(-pid, SIGKILL) != 0 && errno == ESRCH) (void)kill(pid, SIGKILL);
    }
    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    if (!opts->dry_run && has_gstore && batch_ok) store_mem_batch_end(&gstore);

    arena_free(&a);
    buf_free(&line);
    hs_free(&seen_keys);
    hs_free(&seen_projs);
    if (has_gstore) store_close(&gstore);

    if (io_err || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        snprintf(rep->err, sizeof(rep->err), "engram read-only export failed (python3 sqlite3 exit=%d)",
                 WIFEXITED(status) ? WEXITSTATUS(status) : -1);
        return false;
    }
    if (log_out) {
        buf_append_f(log_out, "  [%s] engram: %zu imported, %zu skipped (already present) across %zu projects\n",
                     opts->dry_run ? "plan" : "ok", rep->engram_imported, rep->engram_skipped, rep->engram_projects);
    }
    return true;
}

/* ---- Manifest Persistence & Strict openat/unlinkat Rollback (B6) ---- */

static bool save_manifest(int zfd, const char *src_label, const MigrateReport *rep,
                          const RollbackLog *rb, char id_out[64]) {
    int mfd = open_subdir_nofollow(zfd, "migrations", true, 0700);
    if (mfd < 0) return false;
    (void)fchmod(mfd, 0700);

    char rnd[17];
    if (!random_hex_token(rnd, 4u)) strcpy(rnd, "00000000");
    snprintf(id_out, 64u, "%llu-%s", (unsigned long long)now_unix_sec(), rnd);
    char fname[96];
    snprintf(fname, sizeof(fname), "%s.json", id_out);

    Buf js;
    buf_init(&js);
    buf_append_str(&js, "{\n  \"id\": ");
    buf_append_json_str(&js, id_out, strlen(id_out));
    buf_append_str(&js, ",\n  \"source\": ");
    buf_append_json_str(&js, src_label, strlen(src_label));
    buf_append_f(&js, ",\n  \"ts\": %llu,\n  \"skills\": %zu,\n  \"rules\": %zu,\n  \"mcps\": %zu,\n  \"secrets\": %zu,\n  \"engram\": %zu,\n  \"mcp_backup\": ",
                 (unsigned long long)now_unix_sec(), rep->skills_imported, rep->rules_imported,
                 rep->mcps_imported, rep->secrets_isolated, rep->engram_imported);
    buf_append_json_str(&js, rb->mcp_backup_name, strlen(rb->mcp_backup_name));
    buf_append_str(&js, ",\n  \"files\": [");
    for (size_t i = 0; i < rb->nfiles; i++) {
        if (i > 0) buf_append_ch(&js, ',');
        buf_append_json_str(&js, rb->rel_files[i], strlen(rb->rel_files[i]));
    }
    buf_append_str(&js, "],\n  \"secrets_added\": [");
    for (size_t i = 0; i < rb->nsecrets; i++) {
        if (i > 0) buf_append_ch(&js, ',');
        buf_append_json_str(&js, rb->secrets[i], strlen(rb->secrets[i]));
    }
    buf_append_str(&js, "]\n}\n");

    bool ok = write_fd_atomic_nofollow(mfd, fname, js.data, js.len, 0600);
    buf_free(&js);
    close(mfd);
    return ok;
}

bool migrate_run(MigrateSource src, const MigrateOpts *opts_in,
                 volatile sig_atomic_t *cancel_flag,
                 MigrateReport *rep, Buf *log_out) {
    if (!rep) return false;
    memset(rep, 0, sizeof(*rep));
    uint64_t t0 = now_mono_ns();

    MigrateOpts opts;
    if (opts_in) opts = *opts_in;
    else migrate_opts_init(&opts);

    char dst_home[4096], src_home[4096];
    if (!canonical_home(opts.home_dir, dst_home)) {
        snprintf(rep->err, sizeof(rep->err), "cannot resolve HOME directory");
        return false;
    }
    if (opts.source_home && opts.source_home[0]) {
        if (realpath(opts.source_home, src_home) == NULL) snprintf(src_home, sizeof(src_home), "%s", opts.source_home);
    } else {
        snprintf(src_home, sizeof(src_home), "%s", dst_home);
    }

    char zdir[4096];
    if (!path_join(zdir, sizeof(zdir), dst_home, ".zaiq")) {
        snprintf(rep->err, sizeof(rep->err), "path overflow resolving ~/.zaiq");
        return false;
    }
    int zfd = -1;
    if (!opts.dry_run) {
        if (mkdir(zdir, 0700) != 0 && errno != EEXIST) {
            if (!mkdir_p(zdir)) { snprintf(rep->err, sizeof(rep->err), "failed creating ~/.zaiq"); return false; }
        }
        zfd = open(zdir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (zfd < 0) { snprintf(rep->err, sizeof(rep->err), "refusing symlinked ~/.zaiq directory"); return false; }
        (void)fchmod(zfd, 0700);
    } else {
        zfd = open(zdir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    }

    RollbackLog rb;
    rb_init(&rb);

    /* B7: Preload existing ~/.zaiq/mcp_config.json VERBATIM (sanitize=false) so existing credentials are never destroyed! */
    McpEntry *mcps = NULL;
    size_t nmcps = 0, cmcps = 0;
    bool mcp_changed = false;
    bool mcp_ok = true;
    Buf raw;
    buf_init(&raw);
    if (zfd >= 0 && read_fd_reg_nofollow(zfd, "mcp_config.json", &raw, MIG_MAX_MCP_FILE)) {
        MigrateReport dummy;
        memset(&dummy, 0, sizeof(dummy));
        bool dch = false;
        (void)merge_mcp_servers_from_json(raw.data, raw.len, "existing", false, false, dst_home,
                                          &opts, &dummy, &rb, &mcps, &nmcps, &cmcps, &dch, NULL);
        mig_wipe_buf_clear(&raw);
    }

    bool do_claude = (src == MIG_SRC_ALL || src == MIG_SRC_CLAUDE);
    bool do_codex  = (src == MIG_SRC_ALL || src == MIG_SRC_CODEX);
    bool do_agy    = (src == MIG_SRC_ALL || src == MIG_SRC_ANTIGRAVITY);
    bool do_engram = (src == MIG_SRC_ALL || src == MIG_SRC_ENGRAM);

    char sp[4096];
    if (do_claude) {
        if (path_join(sp, sizeof(sp), src_home, ".claude/skills"))
            migrate_skills_dir(sp, zfd, "claude", &opts, rep, &rb, log_out);
        if (path_join(sp, sizeof(sp), src_home, ".claude"))
            migrate_single_rule_path(sp, "CLAUDE.md", zfd, "claude-CLAUDE.md", "claude", &opts, rep, &rb, log_out);
        static const char *const CL_MCPS[] = { ".claude.json", ".claude/mcp.json", ".claude/settings.json", NULL };
        for (int i = 0; CL_MCPS[i] && mcp_ok; i++) {
            if (path_join(sp, sizeof(sp), src_home, CL_MCPS[i]) && read_path_reg_nofollow(sp, &raw, MIG_MAX_MCP_FILE)) {
                mcp_ok = merge_mcp_servers_from_json(raw.data, raw.len, CL_MCPS[i], false, true, dst_home,
                                                     &opts, rep, &rb, &mcps, &nmcps, &cmcps, &mcp_changed, log_out);
                mig_wipe_buf_clear(&raw);
            }
        }
    }

    if (do_codex && mcp_ok) {
        if (path_join(sp, sizeof(sp), src_home, ".codex/skills"))
            migrate_skills_dir(sp, zfd, "codex", &opts, rep, &rb, log_out);
        if (path_join(sp, sizeof(sp), src_home, ".codex"))
            migrate_single_rule_path(sp, "AGENTS.md", zfd, "codex-AGENTS.md", "codex", &opts, rep, &rb, log_out);
        if (path_join(sp, sizeof(sp), src_home, ".codex/config.toml") &&
            read_path_reg_nofollow(sp, &raw, MIG_MAX_MCP_FILE)) {
            Buf tjson;
            buf_init(&tjson);
            if (migrate_parse_codex_toml(raw.data, raw.len, &tjson)) {
                mcp_ok = merge_mcp_servers_from_json(tjson.data, tjson.len, ".codex/config.toml", true, true, dst_home,
                                                     &opts, rep, &rb, &mcps, &nmcps, &cmcps, &mcp_changed, log_out);
            }
            mig_wipe_buf_free(&tjson);
            mig_wipe_buf_clear(&raw);
        }
    }

    if (do_agy && mcp_ok) {
        if (path_join(sp, sizeof(sp), src_home, ".gemini/config/skills"))
            migrate_skills_dir(sp, zfd, "antigravity", &opts, rep, &rb, log_out);
        if (path_join(sp, sizeof(sp), src_home, ".agents/skills"))
            migrate_skills_dir(sp, zfd, "agents", &opts, rep, &rb, log_out);
        if (path_join(sp, sizeof(sp), src_home, ".gemini/config/rules"))
            migrate_rules_dir(sp, zfd, "antigravity", "antigravity", &opts, rep, &rb, log_out);
        static const char *const AGY_MCPS[] = {
            ".gemini/config/mcp_config.json", ".gemini/antigravity/mcp_config.json", NULL
        };
        for (int i = 0; AGY_MCPS[i] && mcp_ok; i++) {
            if (path_join(sp, sizeof(sp), src_home, AGY_MCPS[i]) && read_path_reg_nofollow(sp, &raw, MIG_MAX_MCP_FILE)) {
                mcp_ok = merge_mcp_servers_from_json(raw.data, raw.len, AGY_MCPS[i], false, true, dst_home,
                                                     &opts, rep, &rb, &mcps, &nmcps, &cmcps, &mcp_changed, log_out);
                mig_wipe_buf_clear(&raw);
            }
        }
    }

    if (mcp_ok && mcp_changed && !opts.dry_run && zfd >= 0) {
        /* A2: Unique random suffix on backup basename inside migrations/ (no collision within 1s). */
        if (read_fd_reg_nofollow(zfd, "mcp_config.json", &raw, MIG_MAX_MCP_FILE)) {
            int mfd = open_subdir_nofollow(zfd, "migrations", true, 0700);
            if (mfd >= 0) {
                char rnd[17];
                if (!random_hex_token(rnd, 4u)) strcpy(rnd, "00000000");
                snprintf(rb.mcp_backup_name, sizeof(rb.mcp_backup_name),
                         "mcp_backup_%llu_%s.json", (unsigned long long)now_unix_sec(), rnd);
                if (!write_fd_atomic_nofollow(mfd, rb.mcp_backup_name, raw.data, raw.len, 0600)) {
                    rb.mcp_backup_name[0] = '\0';
                }
                close(mfd);
            }
            mig_wipe_buf_clear(&raw);
        } else {
            rb_add_rel_file(&rb, "mcp_config.json");
        }
        Buf mout;
        buf_init(&mout);
        buf_append_str(&mout, "{\n  \"mcpServers\": {\n");
        for (size_t i = 0; i < nmcps; i++) {
            buf_append_str(&mout, "    ");
            buf_append_json_str(&mout, mcps[i].name, strlen(mcps[i].name));
            buf_append_str(&mout, ": ");
            buf_append_str(&mout, mcps[i].json_body);
            buf_append_str(&mout, (i + 1u < nmcps) ? ",\n" : "\n");
        }
        buf_append_str(&mout, "  }\n}\n");
        (void)write_fd_atomic_nofollow(zfd, "mcp_config.json", mout.data, mout.len, 0600);
        mig_wipe_buf_free(&mout);
    }

    for (size_t i = 0; i < nmcps; i++) {
        free(mcps[i].name);
        if (mcps[i].json_body) wipe_bytes(mcps[i].json_body, strlen(mcps[i].json_body));
        free(mcps[i].json_body);
    }
    free(mcps);
    mig_wipe_buf_free(&raw);

    bool ok = mcp_ok;
    if (ok && do_engram) {
        ok = migrate_from_engram(dst_home, src_home, &opts, cancel_flag, rep, log_out);
    }

    if (!opts.dry_run && zfd >= 0 &&
        (rb.nfiles > 0 || rb.nsecrets > 0 || rb.mcp_backup_name[0] || rep->engram_imported > 0)) {
        const char *sl = (src == MIG_SRC_ALL) ? "all"
                       : (src == MIG_SRC_ENGRAM) ? "engram"
                       : (src == MIG_SRC_CLAUDE) ? "claude"
                       : (src == MIG_SRC_CODEX) ? "codex" : "antigravity";
        (void)save_manifest(zfd, sl, rep, &rb, rep->manifest_id);
    }

    if (zfd >= 0) close(zfd);
    rb_free(&rb);
    rep->dt_ms = (now_mono_ns() - t0) / 1000000ULL;
    return ok;
}

bool migrate_list(const char *home_dir, Buf *out) {
    if (!out) return false;
    char hbuf[4096], mdir[4096];
    if (!canonical_home(home_dir, hbuf)) return false;
    if (!path_join(mdir, sizeof(mdir), hbuf, ".zaiq/migrations")) return false;
    int dfd = open(mdir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dfd < 0) {
        buf_append_str(out, "(no recorded migrations yet)\n");
        return true;
    }
    int dup_fd = fcntl(dfd, F_DUPFD_CLOEXEC, 3);
    if (dup_fd < 0) { close(dfd); return false; }
    DIR *dp = fdopendir(dup_fd);
    if (!dp) { close(dup_fd); close(dfd); return false; }

    struct dirent *de;
    size_t cnt = 0;
    Buf raw;
    buf_init(&raw);
    Arena a;
    arena_init(&a, 8192u);
    while ((de = readdir(dp)) != NULL) {
        if (de->d_name[0] == '.' || strncmp(de->d_name, "mcp_backup_", 11u) == 0) continue;
        size_t nl = strlen(de->d_name);
        if (nl < 6u || strcmp(de->d_name + nl - 5u, ".json") != 0) continue;
        if (!read_fd_reg_nofollow(dfd, de->d_name, &raw, 256u * 1024u)) continue;
        arena_reset(&a);
        const JsonVal *root = json_parse(raw.data, raw.len, &a, NULL);
        if (!root || root->type != JSON_OBJ) continue;
        const char *id = json_get_str(root, "id", de->d_name);
        const char *src = json_get_str(root, "source", "?");
        buf_append_f(out, "%s  source=%-11s skills=%lld rules=%lld mcps=%lld secrets=%lld engram=%lld\n",
                     id, src,
                     (long long)json_get_i64(root, "skills", 0),
                     (long long)json_get_i64(root, "rules", 0),
                     (long long)json_get_i64(root, "mcps", 0),
                     (long long)json_get_i64(root, "secrets", 0),
                     (long long)json_get_i64(root, "engram", 0));
        cnt++;
    }
    if (cnt == 0) buf_append_str(out, "(no recorded migrations yet)\n");
    arena_free(&a);
    buf_free(&raw);
    closedir(dp);
    close(dfd);
    return true;
}

static bool rollback_rel_is_valid(const char *rel) {
    if (!rel || !rel[0] || rel[0] == '/' || strstr(rel, "..") != NULL) return false;
    bool allowed = (strcmp(rel, "mcp_config.json") == 0) ||
                   (strncmp(rel, "skills/", 7u) == 0) ||
                   (strncmp(rel, "rules/", 6u) == 0);
    if (!allowed) return false;
    size_t ncomp = 0;
    const char *p = rel;
    while (*p) {
        if (ncomp >= 8u) return false;
        const char *sl = strchr(p, '/');
        size_t cl = sl ? (size_t)(sl - p) : strlen(p);
        if (cl == 0 || cl >= 200u) return false;
        char cbuf[200];
        memcpy(cbuf, p, cl);
        cbuf[cl] = '\0';
        if (!safe_component(cbuf, sizeof(cbuf) - 1u)) return false;
        ncomp++;
        if (!sl) break;
        p = sl + 1;
        if (!*p) return false;
    }
    return ncomp > 0;
}

/* B6: Safely unlink a relative path strictly inside ~/.zaiq/{skills/,rules/,mcp_config.json} via openat(O_NOFOLLOW)
   and prune empty directories inside skills/ afterwards! */
static bool rollback_unlink_rel(int zfd, const char *rel) {
    if (!rollback_rel_is_valid(rel)) return false;

    /* Split relative path into safe components (max depth 8). */
    char comps[8][200];
    int fds[8];
    size_t ncomp = 0;
    const char *p = rel;
    while (*p) {
        if (ncomp >= 8u) return false;
        const char *sl = strchr(p, '/');
        size_t cl = sl ? (size_t)(sl - p) : strlen(p);
        if (cl == 0 || cl >= sizeof(comps[0])) return false;
        memcpy(comps[ncomp], p, cl);
        comps[ncomp][cl] = '\0';
        if (!safe_component(comps[ncomp], sizeof(comps[0]) - 1u)) return false;
        ncomp++;
        if (!sl) break;
        p = sl + 1;
        if (!*p) return false;
    }
    if (ncomp == 0) return false;

    int cur = zfd;
    size_t opened = 0;
    for (size_t i = 0; i + 1u < ncomp; i++) {
        int next = openat(cur, comps[i], O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (next < 0) {
            for (size_t k = opened; k > 0; k--) close(fds[k - 1u]);
            return false;
        }
        fds[opened++] = next;
        cur = next;
    }

    bool removed = false;
    const char *leaf = comps[ncomp - 1u];
    struct stat st;
    if (fstatat(cur, leaf, &st, AT_SYMLINK_NOFOLLOW) == 0 && S_ISREG(st.st_mode)) {
        removed = (unlinkat(cur, leaf, 0) == 0);
    }

    /* Prune empty subdirectories inside skills/ (never removing skills/ or rules/ root themselves). */
    for (size_t k = opened; k > 0; k--) {
        close(fds[k - 1u]);
        if (k >= 2u && strcmp(comps[0], "skills") == 0) {
            int parent_fd = (k == 2u) ? fds[0] : fds[k - 2u];
            (void)unlinkat(parent_fd, comps[k - 1u], AT_REMOVEDIR);
        }
    }
    return removed;
}

bool migrate_rollback(const char *home_dir, const char *manifest_id,
                      Buf *log_out, char *err_out, size_t err_cap) {
    if (err_out && err_cap) err_out[0] = '\0';
    char hbuf[4096], zdir[4096];
    if (!canonical_home(home_dir, hbuf)) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "cannot resolve HOME");
        return false;
    }
    if (!path_join(zdir, sizeof(zdir), hbuf, ".zaiq")) return false;
    int zfd = open(zdir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (zfd < 0) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "cannot open ~/.zaiq directory");
        return false;
    }
    int mfd = open_subdir_nofollow(zfd, "migrations", false, 0);
    if (mfd < 0) {
        close(zfd);
        if (err_out && err_cap) snprintf(err_out, err_cap, "no migrations directory found");
        return false;
    }

    char target_id[96];
    target_id[0] = '\0';
    if (!manifest_id || !manifest_id[0] || strcasecmp(manifest_id, "latest") == 0) {
        int dup_fd = fcntl(mfd, F_DUPFD_CLOEXEC, 3);
        DIR *dp = (dup_fd >= 0) ? fdopendir(dup_fd) : NULL;
        if (!dp) {
            if (dup_fd >= 0) close(dup_fd);
            close(mfd); close(zfd);
            if (err_out && err_cap) snprintf(err_out, err_cap, "failed listing migrations");
            return false;
        }
        struct dirent *de;
        char best[96] = {0};
        while ((de = readdir(dp)) != NULL) {
            if (de->d_name[0] == '.' || strncmp(de->d_name, "mcp_backup_", 11u) == 0) continue;
            size_t nl = strlen(de->d_name);
            if (nl < 6u || strcmp(de->d_name + nl - 5u, ".json") != 0) continue;
            if (nl < sizeof(best) && strcmp(de->d_name, best) > 0) {
                memcpy(best, de->d_name, nl + 1u);
            }
        }
        closedir(dp);
        if (!best[0]) {
            close(mfd); close(zfd);
            if (err_out && err_cap) snprintf(err_out, err_cap, "no recorded migrations to roll back");
            return false;
        }
        size_t bl = strlen(best);
        if (bl > 5u) best[bl - 5u] = '\0';
        snprintf(target_id, sizeof(target_id), "%s", best);
    } else {
        /* B6: Reject mcp_backup_* or invalid IDs so rollback cannot delete backup files directly. */
        if (!safe_component(manifest_id, 80u) || strncmp(manifest_id, "mcp_backup_", 11u) == 0) {
            close(mfd); close(zfd);
            if (err_out && err_cap) snprintf(err_out, err_cap, "invalid migration manifest id");
            return false;
        }
        snprintf(target_id, sizeof(target_id), "%s", manifest_id);
    }

    char fname[128];
    snprintf(fname, sizeof(fname), "%s.json", target_id);
    Buf raw;
    buf_init(&raw);
    if (!read_fd_reg_nofollow(mfd, fname, &raw, 256u * 1024u)) {
        buf_free(&raw);
        close(mfd); close(zfd);
        if (err_out && err_cap) snprintf(err_out, err_cap, "migration manifest '%s' not found", target_id);
        return false;
    }

    Arena a;
    arena_init(&a, 16384u);
    const JsonVal *root = json_parse(raw.data, raw.len, &a, NULL);
    if (!root || root->type != JSON_OBJ || !json_get_str(root, "id", NULL)) {
        arena_free(&a);
        buf_free(&raw);
        close(mfd); close(zfd);
        if (err_out && err_cap) snprintf(err_out, err_cap, "corrupt migration manifest");
        return false;
    }

    /* B6: Fail-closed pre-flight validation of entire manifest BEFORE mutating any file or secret! */
    const JsonVal *files = json_get(root, "files");
    for (size_t i = 0; i < json_arr_len(files); i++) {
        const JsonVal *fv = json_arr_get(files, i);
        if (!fv || fv->type != JSON_STR || !rollback_rel_is_valid(fv->u.str.ptr)) {
            arena_free(&a);
            buf_free(&raw);
            close(mfd); close(zfd);
            if (err_out && err_cap) snprintf(err_out, err_cap, "tampered migration manifest: unsafe file entry");
            return false;
        }
    }
    const JsonVal *secs = json_get(root, "secrets_added");
    for (size_t i = 0; i < json_arr_len(secs); i++) {
        const JsonVal *sv = json_arr_get(secs, i);
        if (!sv || sv->type != JSON_STR || strncmp(sv->u.str.ptr, "ZAIQ_MCP_", 9u) != 0) {
            arena_free(&a);
            buf_free(&raw);
            close(mfd); close(zfd);
            if (err_out && err_cap) snprintf(err_out, err_cap, "tampered migration manifest: unsafe secret key");
            return false;
        }
    }
    const char *bkp = json_get_str(root, "mcp_backup", "");
    size_t blen = strlen(bkp);
    if (bkp[0] && (!safe_component(bkp, 120u) || strncmp(bkp, "mcp_backup_", 11u) != 0 ||
                   blen <= 16u || strcmp(bkp + blen - 5u, ".json") != 0)) {
        arena_free(&a);
        buf_free(&raw);
        close(mfd); close(zfd);
        if (err_out && err_cap) snprintf(err_out, err_cap, "tampered migration manifest: invalid mcp_backup");
        return false;
    }

    size_t removed_files = 0, removed_secrets = 0;
    for (size_t i = 0; i < json_arr_len(files); i++) {
        const JsonVal *fv = json_arr_get(files, i);
        if (rollback_unlink_rel(zfd, fv->u.str.ptr)) removed_files++;
    }

    for (size_t i = 0; i < json_arr_len(secs); i++) {
        const JsonVal *sv = json_arr_get(secs, i);
        if (ext_secret_clear(hbuf, sv->u.str.ptr, NULL, 0)) removed_secrets++;
    }

    /* B6: Strictly accept ONLY mcp_backup_*.json basename inside migrations/ (never ~/.zaiq/secrets.json!). */
    if (bkp[0]) {
        Buf bk;
        buf_init(&bk);
        if (read_fd_reg_nofollow(mfd, bkp, &bk, MIG_MAX_MCP_FILE)) {
            if (write_fd_atomic_nofollow(zfd, "mcp_config.json", bk.data ? bk.data : "", bk.len, 0600)) {
                (void)unlinkat(mfd, bkp, 0);
            }
        }
        mig_wipe_buf_free(&bk);
    }

    (void)unlinkat(mfd, fname, 0);
    if (log_out) {
        buf_append_f(log_out, "rolled back migration %s: removed %zu file(s), cleared %zu secret(s)\n",
                     target_id, removed_files, removed_secrets);
    }
    arena_free(&a);
    buf_free(&raw);
    close(mfd);
    close(zfd);
    return true;
}
