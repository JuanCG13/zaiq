#include "ext.h"
#include "json.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define EXT_MAX_ANCESTORS 16u
#define EXT_MAX_PLUGINS   256u
#define EXT_MAX_SKILLS    512u
#define EXT_MAX_RULES     64u
#define EXT_MAX_MCP_SRC   128u

typedef struct {
    char name[96];
    bool enabled;
} ConfigOverride;

typedef struct {
    ConfigOverride *items;
    size_t          len;
    size_t          cap;
} ConfigMap;

static void cmap_free(ConfigMap *m) {
    free(m->items);
    m->items = NULL;
    m->len = m->cap = 0;
}

static bool cmap_set(ConfigMap *m, const char *name, bool enabled) {
    for (size_t i = 0; i < m->len; i++) {
        if (strcasecmp(m->items[i].name, name) == 0) {
            m->items[i].enabled = enabled;
            return true;
        }
    }
    if (m->len == m->cap) {
        size_t ncap = m->cap ? m->cap * 2u : 16u;
        ConfigOverride *ni = (ConfigOverride *)realloc(m->items, ncap * sizeof(ConfigOverride));
        if (!ni) return false;
        m->items = ni;
        m->cap = ncap;
    }
    copy_single_line_utf8(m->items[m->len].name, sizeof(m->items[m->len].name), name, strlen(name));
    m->items[m->len].enabled = enabled;
    m->len++;
    return true;
}

static bool cmap_get(const ConfigMap *m, const char *name, bool *enabled_out) {
    for (size_t i = 0; i < m->len; i++) {
        if (strcasecmp(m->items[i].name, name) == 0) {
            *enabled_out = m->items[i].enabled;
            return true;
        }
    }
    return false;
}

static void cmap_load_file(ConfigMap *m, const char *path) {
    Buf b;
    buf_init(&b);
    bool trunc = false;
    if (!read_file_all(path, &b, 256u * 1024u, &trunc) || trunc || !b.data || b.len == 0) {
        buf_free(&b);
        return;
    }
    Arena a;
    arena_init(&a, 8192u);
    const char *err = NULL;
    JsonVal *root = json_parse(b.data, b.len, &a, &err);
    if (root && root->type == JSON_OBJ) {
        const JsonVal *plugs = json_get(root, "plugins");
        if (plugs && plugs->type == JSON_OBJ) {
            for (size_t i = 0; i < plugs->u.obj.len; i++) {
                const JsonPair *p = &plugs->u.obj.pairs[i];
                if (!p->key || !p->key[0] || !p->val) continue;
                if (p->val->type == JSON_OBJ) {
                    const JsonVal *en = json_get(p->val, "enabled");
                    if (en && en->type == JSON_BOOL) {
                        cmap_set(m, p->key, en->u.b);
                    }
                } else if (p->val->type == JSON_BOOL) {
                    cmap_set(m, p->key, p->val->u.b);
                }
            }
        }
    }
    arena_free(&a);
    buf_free(&b);
}

static bool is_valid_ident(const char *s) {
    if (!s || !s[0] || s[0] == '.') return false;
    if (strstr(s, "..") != NULL) return false;
    size_t n = 0;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++, n++) {
        if (n >= 92u) return false;
        if (!(isalnum(*p) || *p == '-' || *p == '_' || *p == '.' || *p == ':')) return false;
    }
    return n > 0;
}

static bool file_is_regular(const char *path) {
    struct stat st;
    return stat(path, &st) == 0 && S_ISREG(st.st_mode);
}

static bool dir_exists(const char *path) {
    struct stat st;
    return stat(path, &st) == 0 && S_ISDIR(st.st_mode);
}

static bool path_exists_any(const char *path) {
    struct stat st;
    return stat(path, &st) == 0;
}

static bool canonicalize_path(const char *in, char *out, size_t out_cap) {
    if (!in || !in[0] || out_cap == 0) return false;
    char tmp[4096];
    if (realpath(in, tmp)) {
        size_t n = strlen(tmp);
        if (n >= out_cap) return false;
        memcpy(out, tmp, n + 1u);
        return true;
    }
    size_t n = strlen(in);
    if (n >= out_cap) return false;
    memcpy(out, in, n + 1u);
    return true;
}

bool ext_resolve_home(char *dst, size_t dst_cap) {
    if (!dst || dst_cap == 0) return false;
    const char *zh = getenv("ZAIQ_HOME");
    const char *h = (zh && zh[0]) ? zh : getenv("HOME");
    if (!h || !h[0]) {
        dst[0] = '\0';
        return false;
    }
    return canonicalize_path(h, dst, dst_cap);
}

static void trim_ws_span(const char *s, size_t len, const char **out_s, size_t *out_len) {
    size_t a = 0, b = len;
    while (a < b && (s[a] == ' ' || s[a] == '\t' || s[a] == '\r' || s[a] == '\n')) a++;
    while (b > a && (s[b - 1u] == ' ' || s[b - 1u] == '\t' || s[b - 1u] == '\r' || s[b - 1u] == '\n')) b--;
    *out_s = s + a;
    *out_len = b - a;
}

static void strip_yaml_quotes(const char *s, size_t len, char *dst, size_t dst_cap) {
    if (dst_cap == 0) return;
    dst[0] = '\0';
    if (len >= 2u && ((s[0] == '"' && s[len - 1u] == '"') ||
                      (s[0] == '\'' && s[len - 1u] == '\''))) {
        char q = s[0];
        size_t oi = 0;
        for (size_t i = 1u; i + 1u < len && oi + 1u < dst_cap; i++) {
            if (q == '"' && s[i] == '\\' && i + 2u < len) {
                char next = s[++i];
                if (next == 'n' || next == 'r' || next == 't') dst[oi++] = ' ';
                else dst[oi++] = next;
            } else if (q == '\'' && s[i] == '\'' && i + 2u < len && s[i + 1u] == '\'') {
                dst[oi++] = '\'';
                i++;
            } else if ((unsigned char)s[i] < 0x20u) {
                dst[oi++] = ' ';
            } else {
                dst[oi++] = s[i];
            }
        }
        dst[oi] = '\0';
        return;
    }
    copy_single_line_utf8(dst, dst_cap, s, len);
}

bool ext_parse_frontmatter(const char *src, size_t len,
                           char *name_out, size_t name_cap,
                           char *desc_out, size_t desc_cap) {
    if (name_out && name_cap) name_out[0] = '\0';
    if (desc_out && desc_cap) desc_out[0] = '\0';
    if (!src || len < 4u) return false;

    size_t pos = 0;
    /* Skip optional UTF-8 BOM. */
    if (len >= 3u && (unsigned char)src[0] == 0xEF &&
        (unsigned char)src[1] == 0xBB && (unsigned char)src[2] == 0xBF) {
        pos = 3u;
    }

    /* Opening '---' line. */
    size_t line_end = pos;
    while (line_end < len && src[line_end] != '\n') line_end++;
    const char *ls = NULL;
    size_t ll = 0;
    trim_ws_span(src + pos, line_end - pos, &ls, &ll);
    if (ll != 3u || memcmp(ls, "---", 3u) != 0) return false;
    pos = (line_end < len) ? (line_end + 1u) : len;

    bool in_desc_block = false;
    int block_indent = -1;
    Buf desc_buf;
    buf_init(&desc_buf);
    bool closed = false;

    while (pos < len) {
        size_t eol = pos;
        while (eol < len && src[eol] != '\n') eol++;
        size_t raw_len = eol - pos;
        if (raw_len > 0 && src[pos + raw_len - 1u] == '\r') raw_len--;
        const char *line = src + pos;
        pos = (eol < len) ? (eol + 1u) : len;

        const char *ts = NULL;
        size_t tl = 0;
        trim_ws_span(line, raw_len, &ts, &tl);
        if ((tl == 3u && (memcmp(ts, "---", 3u) == 0 || memcmp(ts, "...", 3u) == 0)) &&
            (raw_len == 0 || (line[0] != ' ' && line[0] != '\t'))) {
            closed = true;
            break;
        }

        if (in_desc_block) {
            if (tl == 0) continue;
            int ind = 0;
            while ((size_t)ind < raw_len && (line[ind] == ' ' || line[ind] == '\t')) ind++;
            if (ind > 0 && (block_indent < 0 || ind >= block_indent)) {
                if (block_indent < 0) block_indent = ind;
                if (desc_buf.len > 0 && desc_buf.len < 512u) buf_append_ch(&desc_buf, ' ');
                if (desc_buf.len < 512u) {
                    size_t take = tl;
                    if (desc_buf.len + take > 512u) take = 512u - desc_buf.len;
                    buf_append(&desc_buf, ts, take);
                }
                continue;
            }
            in_desc_block = false;
            block_indent = -1;
        }

        if (tl == 0 || ts[0] == '#') continue;
        /* Only top-level keys (column 0). */
        if (line[0] == ' ' || line[0] == '\t') continue;

        const char *colon = (const char *)memchr(line, ':', raw_len);
        if (!colon) continue;
        const char *ks = NULL;
        size_t kl = 0;
        trim_ws_span(line, (size_t)(colon - line), &ks, &kl);
        const char *vs = NULL;
        size_t vl = 0;
        trim_ws_span(colon + 1, raw_len - (size_t)(colon - line) - 1u, &vs, &vl);

        if (kl == 4u && strncasecmp(ks, "name", 4u) == 0 && name_out && name_cap) {
            strip_yaml_quotes(vs, vl, name_out, name_cap);
        } else if (kl == 11u && strncasecmp(ks, "description", 11u) == 0 && desc_out && desc_cap) {
            if (vl == 0 ||
                (vl == 1u && (vs[0] == '>' || vs[0] == '|')) ||
                (vl == 2u && (vs[0] == '>' || vs[0] == '|') && (vs[1] == '-' || vs[1] == '+'))) {
                in_desc_block = true;
                block_indent = -1;
                buf_clear(&desc_buf);
            } else {
                buf_clear(&desc_buf);
                char tmp[512];
                strip_yaml_quotes(vs, vl, tmp, sizeof(tmp));
                buf_append_str(&desc_buf, tmp);
            }
        }
    }

    if (desc_out && desc_cap && desc_buf.len > 0) {
        copy_single_line_utf8(desc_out, desc_cap, desc_buf.data, desc_buf.len);
    }
    buf_free(&desc_buf);
    return closed || (name_out && name_out[0]) || (desc_out && desc_out[0]);
}

void ext_init(ExtRegistry *reg) {
    memset(reg, 0, sizeof(*reg));
}

void ext_free(ExtRegistry *reg) {
    free(reg->plugins);
    free(reg->skills);
    free(reg->rules);
    free(reg->mcp_sources);
    memset(reg, 0, sizeof(*reg));
}

static bool has_plugin_name(const ExtRegistry *reg, const char *name, const char *real_dir) {
    for (size_t i = 0; i < reg->plugin_len; i++) {
        if (strcasecmp(reg->plugins[i].name, name) == 0) return true;
        if (real_dir && real_dir[0] && strcmp(reg->plugins[i].dir_path, real_dir) == 0) return true;
    }
    return false;
}

static bool has_skill_dup(const ExtRegistry *reg, const char *name, const char *real_md) {
    for (size_t i = 0; i < reg->skill_len; i++) {
        if (strcasecmp(reg->skills[i].name, name) == 0) return true;
        if (real_md && real_md[0] && strcmp(reg->skills[i].skill_md_path, real_md) == 0) return true;
    }
    return false;
}

static bool has_rule_path(const ExtRegistry *reg, const char *real_p) {
    for (size_t i = 0; i < reg->rule_len; i++) {
        if (strcmp(reg->rules[i].path, real_p) == 0) return true;
    }
    return false;
}

static bool has_mcp_source(const ExtRegistry *reg, const char *real_p) {
    for (size_t i = 0; i < reg->mcp_source_len; i++) {
        if (strcmp(reg->mcp_sources[i].path, real_p) == 0) return true;
    }
    return false;
}

static void add_mcp_source(ExtRegistry *reg, const char *path, const char *origin,
                           ExtScope scope, bool agy_native) {
    if (!path || !file_is_regular(path) || reg->mcp_source_len >= EXT_MAX_MCP_SRC) return;
    char rp[4096];
    if (!canonicalize_path(path, rp, sizeof(rp))) return;
    if (has_mcp_source(reg, rp)) return;

    if (reg->mcp_source_len == reg->mcp_source_cap) {
        size_t ncap = reg->mcp_source_cap ? reg->mcp_source_cap * 2u : 16u;
        ExtMcpSource *ni = (ExtMcpSource *)realloc(reg->mcp_sources, ncap * sizeof(ExtMcpSource));
        if (!ni) return;
        reg->mcp_sources = ni;
        reg->mcp_source_cap = ncap;
    }
    ExtMcpSource *s = &reg->mcp_sources[reg->mcp_source_len++];
    memset(s, 0, sizeof(*s));
    copy_single_line_utf8(s->path, sizeof(s->path), rp, strlen(rp));
    copy_single_line_utf8(s->origin, sizeof(s->origin), origin, strlen(origin));
    s->scope = scope;
    s->agy_native = agy_native;
}

static void add_rule_file(ExtRegistry *reg, const char *path, const char *label,
                          ExtScope scope, bool agy_native) {
    if (!path || !file_is_regular(path) || reg->rule_len >= EXT_MAX_RULES) return;
    char rp[4096];
    if (!canonicalize_path(path, rp, sizeof(rp))) return;
    if (has_rule_path(reg, rp)) return;

    if (reg->rule_len == reg->rule_cap) {
        size_t ncap = reg->rule_cap ? reg->rule_cap * 2u : 8u;
        ExtRule *ni = (ExtRule *)realloc(reg->rules, ncap * sizeof(ExtRule));
        if (!ni) return;
        reg->rules = ni;
        reg->rule_cap = ncap;
    }
    ExtRule *r = &reg->rules[reg->rule_len++];
    memset(r, 0, sizeof(*r));
    copy_single_line_utf8(r->path, sizeof(r->path), rp, strlen(rp));
    copy_single_line_utf8(r->label, sizeof(r->label), label, strlen(label));
    r->scope = scope;
    r->agy_native = agy_native;
}

static int cmp_str_ptr(const void *a, const void *b);

static void scan_rules_dir(ExtRegistry *reg, const char *dir, const char *label_prefix,
                           ExtScope scope, bool agy_native) {
    if (!reg || !dir || !dir[0]) return;
    int dfd = open(dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dfd < 0) return;
    DIR *dp = fdopendir(dfd);
    if (!dp) { close(dfd); return; }
    char **names = NULL;
    size_t len = 0, cap = 0;
    struct dirent *de;
    while ((de = readdir(dp)) != NULL) {
        if (de->d_name[0] == '.') continue;
        size_t nl = strlen(de->d_name);
        if (nl < 4u || strcasecmp(de->d_name + nl - 3u, ".md") != 0) continue;
        if (len == cap) {
            size_t ncap = cap ? cap * 2u : 16u;
            char **nn = (char **)realloc(names, ncap * sizeof(char *));
            if (!nn) break;
            names = nn; cap = ncap;
        }
        char *cp = (char *)malloc(nl + 1u);
        if (!cp) break;
        memcpy(cp, de->d_name, nl + 1u);
        names[len++] = cp;
    }
    closedir(dp);
    if (len > 1u) qsort(names, len, sizeof(char *), cmp_str_ptr);
    for (size_t i = 0; i < len; i++) {
        char p[4096], lbl[256];
        if (path_join(p, sizeof(p), dir, names[i])) {
            snprintf(lbl, sizeof(lbl), "%s/%s", label_prefix ? label_prefix : "rules", names[i]);
            add_rule_file(reg, p, lbl, scope, agy_native);
        }
        free(names[i]);
    }
    free(names);
}

static int cmp_str_ptr(const void *a, const void *b) {
    const char *sa = *(const char *const *)a;
    const char *sb = *(const char *const *)b;
    return strcmp(sa, sb);
}

static size_t list_sorted_subdirs(const char *dir, char ***names_out) {
    *names_out = NULL;
    DIR *dp = opendir(dir);
    if (!dp) return 0;

    char **arr = NULL;
    size_t len = 0, cap = 0;
    struct dirent *de;
    while ((de = readdir(dp)) != NULL) {
        if (de->d_name[0] == '.') continue;
        if (strcmp(de->d_name, "_shared") == 0) continue;
        char sub[4096];
        if (!path_join(sub, sizeof(sub), dir, de->d_name)) continue;
        if (!dir_exists(sub)) continue;
        if (len == cap) {
            size_t ncap = cap ? cap * 2u : 32u;
            char **na = (char **)realloc(arr, ncap * sizeof(char *));
            if (!na) break;
            arr = na;
            cap = ncap;
        }
        size_t nl = strlen(de->d_name);
        char *cp = (char *)malloc(nl + 1u);
        if (!cp) break;
        memcpy(cp, de->d_name, nl + 1u);
        arr[len++] = cp;
    }
    closedir(dp);
    if (len > 1u) qsort(arr, len, sizeof(char *), cmp_str_ptr);
    *names_out = arr;
    return len;
}

static void free_str_list(char **arr, size_t len) {
    for (size_t i = 0; i < len; i++) free(arr[i]);
    free(arr);
}

static void try_add_skill_dir(ExtRegistry *reg, const char *skill_dir, const char *dir_name,
                              const char *source, ExtScope scope, bool agy_native) {
    if (reg->skill_len >= EXT_MAX_SKILLS) return;
    char md_path[4096];
    if (!path_join(md_path, sizeof(md_path), skill_dir, "SKILL.md")) return;
    if (!file_is_regular(md_path)) return;

    char real_md[4096], real_dir[4096];
    if (!canonicalize_path(md_path, real_md, sizeof(real_md))) return;
    if (!canonicalize_path(skill_dir, real_dir, sizeof(real_dir))) return;

    int fd = open(real_md, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return;
    char head[EXT_SKILL_HEADER_BYTES];
    ssize_t n = read(fd, head, sizeof(head));
    close(fd);
    if (n <= 0) return;

    char name[96], desc[256];
    name[0] = '\0';
    desc[0] = '\0';
    (void)ext_parse_frontmatter(head, (size_t)n, name, sizeof(name), desc, sizeof(desc));
    if (!name[0]) {
        copy_single_line_utf8(name, sizeof(name), dir_name, strlen(dir_name));
    }
    if (!is_valid_ident(name)) return;
    if (has_skill_dup(reg, name, real_md)) return;

    if (reg->skill_len == reg->skill_cap) {
        size_t ncap = reg->skill_cap ? reg->skill_cap * 2u : 32u;
        ExtSkill *ni = (ExtSkill *)realloc(reg->skills, ncap * sizeof(ExtSkill));
        if (!ni) return;
        reg->skills = ni;
        reg->skill_cap = ncap;
    }
    ExtSkill *sk = &reg->skills[reg->skill_len++];
    memset(sk, 0, sizeof(*sk));
    copy_single_line_utf8(sk->name, sizeof(sk->name), name, strlen(name));
    copy_single_line_utf8(sk->description, sizeof(sk->description),
                          desc[0] ? desc : "(no description)",
                          desc[0] ? strlen(desc) : 16u);
    copy_single_line_utf8(sk->skill_md_path, sizeof(sk->skill_md_path), real_md, strlen(real_md));
    copy_single_line_utf8(sk->skill_dir, sizeof(sk->skill_dir), real_dir, strlen(real_dir));
    copy_single_line_utf8(sk->source, sizeof(sk->source), source, strlen(source));
    sk->scope = scope;
    sk->agy_native = agy_native;
}

static void scan_skills_root(ExtRegistry *reg, const char *skills_dir, const char *source,
                             ExtScope scope, bool agy_native) {
    if (!dir_exists(skills_dir)) return;
    char **subs = NULL;
    size_t n = list_sorted_subdirs(skills_dir, &subs);
    for (size_t i = 0; i < n; i++) {
        char p[4096];
        if (path_join(p, sizeof(p), skills_dir, subs[i])) {
            try_add_skill_dir(reg, p, subs[i], source, scope, agy_native);
        }
    }
    free_str_list(subs, n);
}

static bool find_plugin_manifest(const char *pdir, char *manifest_out, size_t cap,
                                 char *eco_out, size_t eco_cap) {
    static const struct { const char *rel; const char *eco; } cands[] = {
        { "plugin.json",                     NULL     },
        { ".claude-plugin/plugin.json",      "claude" },
        { ".antigravity-plugin/plugin.json", "agy"    },
        { ".gemini-plugin/plugin.json",      "agy"    },
    };
    for (size_t i = 0; i < sizeof(cands) / sizeof(cands[0]); i++) {
        char p[4096];
        if (path_join(p, sizeof(p), pdir, cands[i].rel) && file_is_regular(p)) {
            copy_single_line_utf8(manifest_out, cap, p, strlen(p));
            if (cands[i].eco) {
                copy_single_line_utf8(eco_out, eco_cap, cands[i].eco, strlen(cands[i].eco));
            }
            return true;
        }
    }
    return false;
}

static void scan_plugins_root(ExtRegistry *reg, const char *plugins_dir, const char *root_eco,
                              const ConfigMap *cfg_map, ExtScope scope, bool agy_native) {
    if (!dir_exists(plugins_dir)) return;
    char **subs = NULL;
    size_t n = list_sorted_subdirs(plugins_dir, &subs);
    for (size_t i = 0; i < n && reg->plugin_len < EXT_MAX_PLUGINS; i++) {
        char pdir[4096];
        if (!path_join(pdir, sizeof(pdir), plugins_dir, subs[i])) continue;
        char real_dir[4096];
        if (!canonicalize_path(pdir, real_dir, sizeof(real_dir))) continue;

        char mpath[4096], eco[24];
        mpath[0] = '\0';
        copy_single_line_utf8(eco, sizeof(eco), root_eco, strlen(root_eco));
        bool has_manifest = find_plugin_manifest(real_dir, mpath, sizeof(mpath), eco, sizeof(eco));

        char sk_dir[4096], rl_dir[4096], mc1[4096], mc2[4096];
        bool has_skills = path_join(sk_dir, sizeof(sk_dir), real_dir, "skills") && dir_exists(sk_dir);
        bool has_rules  = path_join(rl_dir, sizeof(rl_dir), real_dir, "rules") && dir_exists(rl_dir);
        bool has_mc1    = path_join(mc1, sizeof(mc1), real_dir, "mcp_config.json") && file_is_regular(mc1);
        bool has_mc2    = path_join(mc2, sizeof(mc2), real_dir, ".mcp.json") && file_is_regular(mc2);
        bool has_mcp    = has_mc1 || has_mc2;

        if (!has_manifest && !has_skills && !has_mcp) continue;

        char pname[96], pdesc[256];
        copy_single_line_utf8(pname, sizeof(pname), subs[i], strlen(subs[i]));
        pdesc[0] = '\0';
        bool def_disabled = false;

        if (has_manifest) {
            Buf mb;
            buf_init(&mb);
            bool trunc = false;
            if (read_file_all(mpath, &mb, 64u * 1024u, &trunc) && !trunc && mb.data && mb.len > 0) {
                Arena a;
                arena_init(&a, 4096u);
                const char *err = NULL;
                JsonVal *mv = json_parse(mb.data, mb.len, &a, &err);
                if (mv && mv->type == JSON_OBJ) {
                    const char *mn = json_get_str(mv, "name", NULL);
                    if (mn && is_valid_ident(mn)) {
                        copy_single_line_utf8(pname, sizeof(pname), mn, strlen(mn));
                    }
                    const char *md = json_get_str(mv, "description", NULL);
                    if (md && md[0]) copy_single_line_utf8(pdesc, sizeof(pdesc), md, strlen(md));
                    def_disabled = json_get_bool(mv, "disabled", false);
                }
                arena_free(&a);
            }
            buf_free(&mb);
        }
        if (!is_valid_ident(pname)) continue;
        if (has_plugin_name(reg, pname, real_dir)) continue;

        bool enabled = !def_disabled;
        bool cfg_val = false;
        if (cmap_get(cfg_map, subs[i], &cfg_val) || cmap_get(cfg_map, pname, &cfg_val)) {
            enabled = cfg_val;
        }

        if (reg->plugin_len == reg->plugin_cap) {
            size_t ncap = reg->plugin_cap ? reg->plugin_cap * 2u : 16u;
            ExtPlugin *ni = (ExtPlugin *)realloc(reg->plugins, ncap * sizeof(ExtPlugin));
            if (!ni) break;
            reg->plugins = ni;
            reg->plugin_cap = ncap;
        }
        ExtPlugin *pl = &reg->plugins[reg->plugin_len++];
        memset(pl, 0, sizeof(*pl));
        copy_single_line_utf8(pl->name, sizeof(pl->name), pname, strlen(pname));
        copy_single_line_utf8(pl->description, sizeof(pl->description), pdesc, strlen(pdesc));
        copy_single_line_utf8(pl->dir_path, sizeof(pl->dir_path), real_dir, strlen(real_dir));
        copy_single_line_utf8(pl->manifest_path, sizeof(pl->manifest_path), mpath, strlen(mpath));
        if (has_mc1) copy_single_line_utf8(pl->mcp_config_path, sizeof(pl->mcp_config_path), mc1, strlen(mc1));
        else if (has_mc2) copy_single_line_utf8(pl->mcp_config_path, sizeof(pl->mcp_config_path), mc2, strlen(mc2));
        copy_single_line_utf8(pl->ecosystem, sizeof(pl->ecosystem), eco, strlen(eco));
        pl->scope = scope;
        pl->enabled = enabled;
        pl->default_disabled = def_disabled;
        pl->has_skills = has_skills;
        pl->has_rules = has_rules;
        pl->has_mcp = has_mcp;

        if (enabled) {
            if (has_skills) {
                char src_lbl[128];
                snprintf(src_lbl, sizeof(src_lbl), "plugin:%.100s", pl->name);
                scan_skills_root(reg, sk_dir, src_lbl, scope, agy_native);
            }
            if (has_mcp) {
                char orig[128];
                snprintf(orig, sizeof(orig), "plugin:%.100s", pl->name);
                add_mcp_source(reg, pl->mcp_config_path, orig, scope, agy_native);
            }
            if (has_rules && scope == EXT_SCOPE_PROJECT) {
                char ar[4096];
                if (path_join(ar, sizeof(ar), rl_dir, "AGENTS.md") && file_is_regular(ar)) {
                    char rlbl[160];
                    snprintf(rlbl, sizeof(rlbl), "plugin:%.100s/AGENTS.md", pl->name);
                    add_rule_file(reg, ar, rlbl, scope, agy_native);
                }
            }
        }
    }
    free_str_list(subs, n);
}

static size_t collect_ancestors(const char *cwd, char ancestors[EXT_MAX_ANCESTORS][4096],
                                char *repo_root_out, size_t repo_cap) {
    char cur[4096];
    if (!canonicalize_path(cwd, cur, sizeof(cur))) return 0;

    size_t n = 0;
    bool found_git = false;
    for (;;) {
        if (n < EXT_MAX_ANCESTORS) {
            copy_single_line_utf8(ancestors[n], 4096u, cur, strlen(cur));
            n++;
        }
        char git_p[4096];
        if (path_join(git_p, sizeof(git_p), cur, ".git") && path_exists_any(git_p)) {
            found_git = true;
            break;
        }
        if (strcmp(cur, "/") == 0) break;
        char *sl = strrchr(cur, '/');
        if (!sl) break;
        if (sl == cur) cur[1] = '\0';
        else *sl = '\0';
        if (n >= EXT_MAX_ANCESTORS) break;
    }

    if (!found_git) {
        /* Stay strictly inside cwd when not inside a git repository. */
        n = 1u;
    }
    copy_single_line_utf8(repo_root_out, repo_cap, ancestors[n - 1u], strlen(ancestors[n - 1u]));
    return n;
}

bool ext_discover(ExtRegistry *reg, const char *cwd) {
    ext_free(reg);
    char cwd_buf[4096];
    if (cwd && cwd[0]) {
        if (!canonicalize_path(cwd, cwd_buf, sizeof(cwd_buf))) return false;
    } else if (!getcwd(cwd_buf, sizeof(cwd_buf))) {
        return false;
    }
    copy_single_line_utf8(reg->cwd, sizeof(reg->cwd), cwd_buf, strlen(cwd_buf));
    (void)ext_resolve_home(reg->home_dir, sizeof(reg->home_dir));

    char ancestors[EXT_MAX_ANCESTORS][4096];
    size_t n_anc = collect_ancestors(reg->cwd, ancestors, reg->repo_root, sizeof(reg->repo_root));

    /* Keep global and project plugin enable/disable maps strictly separated:
     * an untrusted repo's .zaiq/config.json MUST NEVER re-enable disabled global plugins. */
    ConfigMap global_cmap = { 0 };
    ConfigMap proj_cmap   = { 0 };
    if (reg->home_dir[0]) {
        char gcfg[4096];
        if (path_join(gcfg, sizeof(gcfg), reg->home_dir, ".zaiq/config.json")) {
            cmap_load_file(&global_cmap, gcfg);
            cmap_load_file(&proj_cmap, gcfg);
        }
    }
    for (size_t i = n_anc; i > 0; i--) {
        char pcfg[4096];
        if (path_join(pcfg, sizeof(pcfg), ancestors[i - 1u], ".zaiq/config.json")) {
            cmap_load_file(&proj_cmap, pcfg);
        }
    }

    /* 1. Project skills & MCP configs (nearest ancestor -> repo root). */
    static const struct { const char *rel; const char *lbl; bool agy_nat; } proj_skill_roots[] = {
        { ".zaiq/skills",   "project/.zaiq",   false },
        { ".agents/skills", "project/.agents", true  },
        { ".claude/skills", "project/.claude", false },
    };
    static const struct { const char *rel; const char *lbl; bool agy_nat; } proj_mcp_files[] = {
        { ".zaiq/mcp_config.json",   "project/.zaiq/mcp_config.json",   false },
        { ".mcp.json",               "project/.mcp.json",               false },
        { ".agents/mcp_config.json", "project/.agents/mcp_config.json", true  },
        { ".claude/mcp.json",        "project/.claude/mcp.json",        false },
    };
    for (size_t a = 0; a < n_anc; a++) {
        for (size_t r = 0; r < sizeof(proj_skill_roots) / sizeof(proj_skill_roots[0]); r++) {
            char p[4096];
            if (path_join(p, sizeof(p), ancestors[a], proj_skill_roots[r].rel)) {
                scan_skills_root(reg, p, proj_skill_roots[r].lbl,
                                 EXT_SCOPE_PROJECT, proj_skill_roots[r].agy_nat);
            }
        }
        for (size_t m = 0; m < sizeof(proj_mcp_files) / sizeof(proj_mcp_files[0]); m++) {
            char p[4096];
            if (path_join(p, sizeof(p), ancestors[a], proj_mcp_files[m].rel)) {
                add_mcp_source(reg, p, proj_mcp_files[m].lbl,
                               EXT_SCOPE_PROJECT, proj_mcp_files[m].agy_nat);
            }
        }
    }

    /* 2. Project plugins (nearest ancestor -> repo root). */
    static const struct { const char *rel; const char *eco; bool agy_nat; } proj_plug_roots[] = {
        { ".zaiq/plugins",   "zaiq",   false },
        { ".agents/plugins", "agents", true  },
        { ".claude/plugins", "claude", false },
    };
    for (size_t a = 0; a < n_anc; a++) {
        for (size_t r = 0; r < sizeof(proj_plug_roots) / sizeof(proj_plug_roots[0]); r++) {
            char p[4096];
            if (path_join(p, sizeof(p), ancestors[a], proj_plug_roots[r].rel)) {
                scan_plugins_root(reg, p, proj_plug_roots[r].eco, &proj_cmap,
                                  EXT_SCOPE_PROJECT, proj_plug_roots[r].agy_nat);
            }
        }
    }

    /* 3. Project rules (repo root -> nearest ancestor: AGENTS.md, CLAUDE.md, GEMINI.md). */
    static const struct { const char *fname; bool agy_nat; } rule_files[] = {
        { "AGENTS.md", true  },
        { "CLAUDE.md", false },
        { "GEMINI.md", true  },
    };
    for (size_t a = n_anc; a > 0; a--) {
        for (size_t r = 0; r < sizeof(rule_files) / sizeof(rule_files[0]); r++) {
            char p[4096];
            if (path_join(p, sizeof(p), ancestors[a - 1u], rule_files[r].fname)) {
                add_rule_file(reg, p, rule_files[r].fname, EXT_SCOPE_PROJECT, rule_files[r].agy_nat);
            }
        }
    }

    /* 4. Global roots ($ZAIQ_HOME or $HOME). */
    if (reg->home_dir[0]) {
        static const struct { const char *rel; const char *lbl; bool agy_nat; } glob_skill_roots[] = {
            { ".zaiq/skills",          "global/.zaiq",   false },
            { ".agents/skills",        "global/.agents", true  },
            { ".claude/skills",        "global/.claude", false },
            { ".codex/skills",         "global/.codex",  false },
            { ".gemini/config/skills", "global/.gemini", true  },
        };
        for (size_t r = 0; r < sizeof(glob_skill_roots) / sizeof(glob_skill_roots[0]); r++) {
            char p[4096];
            if (path_join(p, sizeof(p), reg->home_dir, glob_skill_roots[r].rel)) {
                scan_skills_root(reg, p, glob_skill_roots[r].lbl,
                                 EXT_SCOPE_GLOBAL, glob_skill_roots[r].agy_nat);
            }
        }

        static const struct { const char *rel; const char *lbl; bool agy_nat; } glob_mcp_files[] = {
            { ".zaiq/mcp_config.json",          "global/.zaiq/mcp_config.json",          false },
            { ".claude/mcp.json",               "global/.claude/mcp.json",               false },
            { ".claude.json",                   "global/.claude.json",                   false },
            { ".gemini/config/mcp_config.json", "global/.gemini/config/mcp_config.json", true  },
            { ".agents/mcp_config.json",        "global/.agents/mcp_config.json",        true  },
        };
        for (size_t m = 0; m < sizeof(glob_mcp_files) / sizeof(glob_mcp_files[0]); m++) {
            char p[4096];
            if (path_join(p, sizeof(p), reg->home_dir, glob_mcp_files[m].rel)) {
                add_mcp_source(reg, p, glob_mcp_files[m].lbl,
                               EXT_SCOPE_GLOBAL, glob_mcp_files[m].agy_nat);
            }
        }

        /* A1: Load migrated global rules from ~/.zaiq/rules/ markdown files cleanly. */
        {
            char rdir[4096];
            if (path_join(rdir, sizeof(rdir), reg->home_dir, ".zaiq/rules")) {
                scan_rules_dir(reg, rdir, "global/.zaiq/rules", EXT_SCOPE_GLOBAL, false);
            }
        }

        static const struct { const char *rel; const char *eco; bool agy_nat; } glob_plug_roots[] = {
            { ".zaiq/plugins",          "zaiq",   false },
            { ".claude/plugins",        "claude", false },
            { ".agents/plugins",        "agents", true  },
            { ".gemini/config/plugins", "agy",    true  },
        };
        for (size_t r = 0; r < sizeof(glob_plug_roots) / sizeof(glob_plug_roots[0]); r++) {
            char p[4096];
            if (path_join(p, sizeof(p), reg->home_dir, glob_plug_roots[r].rel)) {
                scan_plugins_root(reg, p, glob_plug_roots[r].eco, &global_cmap,
                                  EXT_SCOPE_GLOBAL, glob_plug_roots[r].agy_nat);
            }
        }
    }

    cmap_free(&global_cmap);
    cmap_free(&proj_cmap);
    return true;
}

const ExtSkill *ext_find_skill(const ExtRegistry *reg, const char *name) {
    if (!reg || !name || !name[0]) return NULL;
    for (size_t i = 0; i < reg->skill_len; i++) {
        if (strcasecmp(reg->skills[i].name, name) == 0) return &reg->skills[i];
    }
    return NULL;
}

const ExtPlugin *ext_find_plugin(const ExtRegistry *reg, const char *name) {
    if (!reg || !name || !name[0]) return NULL;
    for (size_t i = 0; i < reg->plugin_len; i++) {
        if (strcasecmp(reg->plugins[i].name, name) == 0) return &reg->plugins[i];
    }
    return NULL;
}

static void prefs_load_file(ExtUserPrefs *prefs, const char *path) {
    memset(prefs, 0, sizeof(*prefs));
    Buf b;
    buf_init(&b);
    bool trunc = false;
    if (!read_file_all(path, &b, 256u * 1024u, &trunc) || trunc || !b.data || b.len == 0) {
        buf_free(&b);
        return;
    }
    Arena a;
    arena_init(&a, 8192u);
    const JsonVal *root = json_parse(b.data, b.len, &a, NULL);
    const JsonVal *def  = root ? json_get(root, "defaults") : NULL;
    if (def && def->type == JSON_OBJ) {
        const char *pv = json_get_str(def, "provider", NULL);
        const char *am = json_get_str(def, "agy_model", NULL);
        const char *cm = json_get_str(def, "codex_model", NULL);
        const char *oam = json_get_str(def, "openai_model", NULL);
        const char *om = json_get_str(def, "openrouter_model", NULL);
        const char *cu = json_get_str(def, "custom_url", NULL);
        const char *cmod = json_get_str(def, "custom_model", NULL);
        const char *cke = json_get_str(def, "custom_key_env", NULL);
        const char *sxu = json_get_str(def, "searxng_url", NULL);
        const char *brp = json_get_str(def, "browser_prefer", NULL);
        const char *ef = json_get_str(def, "effort", NULL);
        if (pv && pv[0]) copy_single_line_utf8(prefs->provider, sizeof(prefs->provider), pv, strlen(pv));
        if (am && am[0]) copy_single_line_utf8(prefs->agy_model, sizeof(prefs->agy_model), am, strlen(am));
        if (cm && cm[0]) copy_single_line_utf8(prefs->codex_model, sizeof(prefs->codex_model), cm, strlen(cm));
        if (oam && oam[0]) copy_single_line_utf8(prefs->openai_model, sizeof(prefs->openai_model), oam, strlen(oam));
        if (om && om[0]) copy_single_line_utf8(prefs->openrouter_model, sizeof(prefs->openrouter_model), om, strlen(om));
        if (cu && cu[0]) copy_single_line_utf8(prefs->custom_url, sizeof(prefs->custom_url), cu, strlen(cu));
        if (cmod && cmod[0]) copy_single_line_utf8(prefs->custom_model, sizeof(prefs->custom_model), cmod, strlen(cmod));
        if (cke && cke[0]) copy_single_line_utf8(prefs->custom_key_env, sizeof(prefs->custom_key_env), cke, strlen(cke));
        if (sxu && sxu[0]) copy_single_line_utf8(prefs->searxng_url, sizeof(prefs->searxng_url), sxu, strlen(sxu));
        if (brp && brp[0]) copy_single_line_utf8(prefs->browser_prefer, sizeof(prefs->browser_prefer), brp, strlen(brp));
        if (ef && ef[0]) copy_single_line_utf8(prefs->effort, sizeof(prefs->effort), ef, strlen(ef));
    }
    arena_free(&a);
    buf_free(&b);
}

static bool append_json_kv_if(Buf *out, bool *first, const char *key, const char *val) {
    if (!val || !val[0]) return true;
    bool ok = buf_append_str(out, *first ? "\n    " : ",\n    ") &&
              buf_append_json_str(out, key, strlen(key)) &&
              buf_append_str(out, ": ") &&
              buf_append_json_str(out, val, strlen(val));
    *first = false;
    return ok;
}

static bool write_global_config(const char *home_dir, const ConfigMap *cmap,
                                const ExtUserPrefs *prefs, char *err_out, size_t err_cap) {
    char zdir[4096], cfg_path[4096];
    if (!home_dir || !home_dir[0] ||
        !path_join(zdir, sizeof(zdir), home_dir, ".zaiq") ||
        !path_join(cfg_path, sizeof(cfg_path), zdir, "config.json") ||
        !mkdir_p(zdir)) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "failed creating ~/.zaiq directory");
        return false;
    }

    Buf out;
    buf_init(&out);
    bool ok = buf_append_str(&out, "{\n  \"plugins\": {\n");
    for (size_t i = 0; ok && cmap && i < cmap->len; i++) {
        ok = buf_append_str(&out, "    ") &&
             buf_append_json_str(&out, cmap->items[i].name, strlen(cmap->items[i].name)) &&
             buf_append_f(&out, ": { \"enabled\": %s }%s\n",
                          cmap->items[i].enabled ? "true" : "false",
                          (i + 1u < cmap->len) ? "," : "");
    }
    ok = ok && buf_append_str(&out, "  }");
    if (ok && prefs && (prefs->provider[0] || prefs->agy_model[0] || prefs->codex_model[0] ||
                        prefs->openai_model[0] || prefs->openrouter_model[0] ||
                        prefs->custom_url[0] || prefs->custom_model[0] ||
                        prefs->custom_key_env[0] || prefs->searxng_url[0] ||
                        prefs->browser_prefer[0] || prefs->effort[0])) {
        ok = buf_append_str(&out, ",\n  \"defaults\": {");
        bool first = true;
        ok = ok && append_json_kv_if(&out, &first, "provider", prefs->provider);
        ok = ok && append_json_kv_if(&out, &first, "agy_model", prefs->agy_model);
        ok = ok && append_json_kv_if(&out, &first, "codex_model", prefs->codex_model);
        ok = ok && append_json_kv_if(&out, &first, "openai_model", prefs->openai_model);
        ok = ok && append_json_kv_if(&out, &first, "openrouter_model", prefs->openrouter_model);
        ok = ok && append_json_kv_if(&out, &first, "custom_url", prefs->custom_url);
        ok = ok && append_json_kv_if(&out, &first, "custom_model", prefs->custom_model);
        ok = ok && append_json_kv_if(&out, &first, "custom_key_env", prefs->custom_key_env);
        ok = ok && append_json_kv_if(&out, &first, "searxng_url", prefs->searxng_url);
        ok = ok && append_json_kv_if(&out, &first, "browser_prefer", prefs->browser_prefer);
        ok = ok && append_json_kv_if(&out, &first, "effort", prefs->effort);
        ok = ok && buf_append_str(&out, "\n  }");
    }
    ok = ok && buf_append_str(&out, "\n}\n");

    struct stat cfg_st;
    if (lstat(cfg_path, &cfg_st) == 0 && !S_ISREG(cfg_st.st_mode)) {
        buf_free(&out);
        if (err_out && err_cap) snprintf(err_out, err_cap, "refusing non-regular config file %s", cfg_path);
        return false;
    }
    if (!ok || !atomic_write_file(cfg_path, out.data, out.len)) {
        buf_free(&out);
        if (err_out && err_cap) snprintf(err_out, err_cap, "failed writing %s", cfg_path);
        return false;
    }
    buf_free(&out);
    return true;
}

static void ext_wipe_buf_free(Buf *b) {
    if (b->data && b->cap > 0) {
        volatile unsigned char *p = (volatile unsigned char *)b->data;
        for (size_t i = 0; i < b->cap; i++) p[i] = 0;
    }
    buf_free(b);
}

static bool valid_secret_provider(const char *k) {
    if (!k || !k[0]) return false;
    if (strcmp(k, "openai") == 0 || strcmp(k, "openrouter") == 0 ||
        strcmp(k, "custom") == 0 || strcmp(k, "brave") == 0 ||
        strcmp(k, "tavily") == 0 || strcmp(k, "context7") == 0) {
        return true;
    }
    if (strncmp(k, "ZAIQ_MCP_", 9u) == 0) {
        size_t len = strlen(k);
        if (len < 10u || len > 95u) return false;
        for (size_t i = 9u; i < len; i++) {
            unsigned char c = (unsigned char)k[i];
            if (!((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_')) return false;
        }
        return true;
    }
    return false;
}

static bool valid_api_key_str(const char *s) {
    if (!s || !s[0]) return false;
    size_t n = 0;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++, n++) {
        if (n >= 1024u) return false;
        if (*p <= 0x20u || *p >= 0x7Fu) return false;
    }
    return n > 0;
}

static void ext_wipe_bytes(void *ptr, size_t n) {
    if (!ptr || n == 0) return;
    volatile unsigned char *p = (volatile unsigned char *)ptr;
    while (n--) *p++ = 0;
}

static bool read_secret_file_strict(const char *zdir, char **buf_out, size_t *len_out,
                                    bool *exist_err_out) {
    *buf_out = NULL;
    *len_out = 0;
    if (exist_err_out) *exist_err_out = false;
    int dfd = open(zdir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dfd < 0) {
        if (errno != ENOENT && exist_err_out) *exist_err_out = true;
        return false;
    }
    int fd = openat(dfd, "secrets.json", O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    close(dfd);
    if (fd < 0) {
        if (errno != ENOENT && exist_err_out) *exist_err_out = true;
        return false;
    }

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || (st.st_mode & 0077u) != 0 ||
        st.st_size <= 0 || st.st_size > 262144) {
        close(fd);
        if (exist_err_out) *exist_err_out = true;
        return false;
    }
    size_t sz = (size_t)st.st_size;
    char *raw = (char *)malloc(sz + 1u);
    if (!raw) {
        close(fd);
        if (exist_err_out) *exist_err_out = true;
        return false;
    }
    size_t got = 0;
    while (got < sz) {
        ssize_t n = read(fd, raw + got, sz - got);
        if (n < 0) {
            if (errno == EINTR) continue;
            ext_wipe_bytes(raw, sz + 1u);
            free(raw);
            close(fd);
            if (exist_err_out) *exist_err_out = true;
            return false;
        }
        if (n == 0) break;
        got += (size_t)n;
    }
    close(fd);
    if (got == 0) {
        ext_wipe_bytes(raw, sz + 1u);
        free(raw);
        if (exist_err_out) *exist_err_out = true;
        return false;
    }
    raw[got] = '\0';
    *buf_out = raw;
    *len_out = got;
    return true;
}

bool ext_secret_get(const char *home_dir, const char *provider_key, char *out, size_t out_cap) {
    if (out && out_cap > 0) out[0] = '\0';
    if (!valid_secret_provider(provider_key)) return false;
    if (out && out_cap == 0) return false;
    char hbuf[4096];
    const char *h = home_dir;
    if (!h || !h[0]) {
        if (!ext_resolve_home(hbuf, sizeof(hbuf))) return false;
        h = hbuf;
    }
    char zdir[4096];
    if (!path_join(zdir, sizeof(zdir), h, ".zaiq")) return false;
    char *raw = NULL;
    size_t raw_len = 0;
    if (!read_secret_file_strict(zdir, &raw, &raw_len, NULL)) return false;

    Arena a;
    arena_init(&a, 8192u);
    const JsonVal *root = json_parse(raw, raw_len, &a, NULL);
    const JsonVal *keys = root ? json_get(root, "api_keys") : NULL;
    const char *v = keys ? json_get_str(keys, provider_key, NULL) : NULL;
    bool found = false;
    if (v && valid_api_key_str(v)) {
        if (!out) {
            found = true;
        } else {
            size_t vl = strlen(v);
            if (vl < out_cap) {
                memcpy(out, v, vl + 1u);
                found = true;
            }
        }
    }
    arena_wipe_free(&a);
    ext_wipe_bytes(raw, raw_len + 1u);
    free(raw);
    return found;
}

static bool secrets_mutate(const char *home_dir, const char *provider_key, const char *new_val,
                           char *err_out, size_t err_cap) {
    if (err_out && err_cap) err_out[0] = '\0';
    if (!valid_secret_provider(provider_key)) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "invalid secret key (use openai, openrouter, custom, brave, tavily, context7, or ZAIQ_MCP_*)");
        return false;
    }
    if (new_val && !valid_api_key_str(new_val)) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "API key contains whitespace or invalid control characters");
        return false;
    }
    char hbuf[4096];
    const char *h = home_dir;
    if (!h || !h[0]) {
        if (!ext_resolve_home(hbuf, sizeof(hbuf))) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "HOME directory unavailable");
            return false;
        }
        h = hbuf;
    }
    char zdir[4096], spath[4096];
    if (!path_join(zdir, sizeof(zdir), h, ".zaiq") ||
        !path_join(spath, sizeof(spath), zdir, "secrets.json")) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "failed resolving ~/.zaiq/secrets.json");
        return false;
    }
    struct stat zst;
    if (lstat(zdir, &zst) == 0) {
        if (!S_ISDIR(zst.st_mode)) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "refusing symlinked or non-directory ~/.zaiq");
            return false;
        }
    } else {
        if (!mkdir_p(zdir)) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "failed creating ~/.zaiq directory");
            return false;
        }
        (void)chmod(zdir, 0700);
    }

    typedef struct { char k[96]; char v[1024]; } SecPair;
    SecPair *pairs = (SecPair *)calloc(64u, sizeof(SecPair));
    if (!pairs) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "out of memory");
        return false;
    }
    size_t npairs = 0;

    char *raw = NULL;
    size_t raw_len = 0;
    bool exist_err = false;
    if (read_secret_file_strict(zdir, &raw, &raw_len, &exist_err)) {
        Arena a;
        arena_init(&a, 16384u);
        const JsonVal *root = json_parse(raw, raw_len, &a, NULL);
        const JsonVal *keys = root ? json_get(root, "api_keys") : NULL;
        if (!keys || keys->type != JSON_OBJ) {
            arena_wipe_free(&a);
            ext_wipe_bytes(raw, raw_len + 1u);
            free(raw);
            ext_wipe_bytes(pairs, 64u * sizeof(SecPair));
            free(pairs);
            if (err_out && err_cap) snprintf(err_out, err_cap, "refusing to overwrite corrupt ~/.zaiq/secrets.json");
            return false;
        }
        for (size_t i = 0; i < keys->u.obj.len && npairs < 64u; i++) {
            const char *ek = keys->u.obj.pairs[i].key;
            const JsonVal *ev = keys->u.obj.pairs[i].val;
            if (!ek || !ev || ev->type != JSON_STR || !valid_secret_provider(ek)) continue;
            if (!valid_api_key_str(ev->u.str.ptr)) continue;
            snprintf(pairs[npairs].k, sizeof(pairs[npairs].k), "%s", ek);
            snprintf(pairs[npairs].v, sizeof(pairs[npairs].v), "%s", ev->u.str.ptr);
            npairs++;
        }
        arena_wipe_free(&a);
        ext_wipe_bytes(raw, raw_len + 1u);
        free(raw);
    } else if (exist_err) {
        ext_wipe_bytes(pairs, 64u * sizeof(SecPair));
        free(pairs);
        if (err_out && err_cap) snprintf(err_out, err_cap, "refusing to overwrite unreadable/unsafe ~/.zaiq/secrets.json");
        return false;
    }

    bool updated = false;
    for (size_t i = 0; i < npairs; i++) {
        if (strcmp(pairs[i].k, provider_key) == 0) {
            ext_wipe_bytes(pairs[i].v, sizeof(pairs[i].v));
            if (new_val) {
                size_t nl = strlen(new_val);
                if (nl < sizeof(pairs[i].v)) memcpy(pairs[i].v, new_val, nl + 1u);
            }
            updated = true;
            break;
        }
    }
    if (!updated && new_val && npairs < 64u) {
        snprintf(pairs[npairs].k, sizeof(pairs[npairs].k), "%s", provider_key);
        size_t nl = strlen(new_val);
        if (nl < sizeof(pairs[npairs].v)) memcpy(pairs[npairs].v, new_val, nl + 1u);
        npairs++;
    } else if (!updated && new_val && npairs >= 64u) {
        ext_wipe_bytes(pairs, 64u * sizeof(SecPair));
        free(pairs);
        if (err_out && err_cap) snprintf(err_out, err_cap, "secrets.json key limit (64) reached");
        return false;
    }

    /* B7: Pre-reserve 256 KiB (matching read_secret_file_strict cap) so no realloc copies secrets in heap. */
    Buf out;
    buf_init(&out);
    bool ok = buf_reserve(&out, 262144u) && buf_append_str(&out, "{\n  \"api_keys\": {");
    bool first = true;
    for (size_t i = 0; ok && i < npairs; i++) {
        if (pairs[i].v[0]) ok = append_json_kv_if(&out, &first, pairs[i].k, pairs[i].v);
    }
    ok = ok && buf_append_str(&out, first ? "}\n}\n" : "\n  }\n}\n") && out.len <= 262144u;

    ext_wipe_bytes(pairs, 64u * sizeof(SecPair));
    free(pairs);

    if (!ok || !atomic_write_file_mode(spath, out.data, out.len, 0600)) {
        ext_wipe_buf_free(&out);
        if (err_out && err_cap) snprintf(err_out, err_cap, "failed writing ~/.zaiq/secrets.json (0600)");
        return false;
    }
    ext_wipe_buf_free(&out);
    return true;
}

bool ext_secret_set(const char *home_dir, const char *provider_key, const char *api_key,
                    char *err_out, size_t err_cap) {
    return secrets_mutate(home_dir, provider_key, api_key, err_out, err_cap);
}

bool ext_secret_clear(const char *home_dir, const char *provider_key,
                      char *err_out, size_t err_cap) {
    return secrets_mutate(home_dir, provider_key, NULL, err_out, err_cap);
}

void ext_secret_mask(const char *secret, char *out, size_t out_cap) {
    if (!out || out_cap == 0) return;
    if (!secret || !secret[0]) {
        snprintf(out, out_cap, "(unset)");
        return;
    }
    size_t n = strlen(secret);
    if (n < 14u) {
        snprintf(out, out_cap, "****");
        return;
    }
    snprintf(out, out_cap, "%.4s...%s", secret, secret + n - 4u);
}

bool ext_normalize_chat_url(const char *raw, char *out, size_t out_cap) {
    if (!raw || !out || out_cap < 32u) return false;
    while (*raw == ' ' || *raw == '\t') raw++;
    size_t n = strlen(raw);
    while (n > 0 && (raw[n - 1u] == ' ' || raw[n - 1u] == '\t' || raw[n - 1u] == '\r' || raw[n - 1u] == '\n')) n--;
    if (n < 8u || n >= out_cap - 24u) return false;
    if (strncmp(raw, "http://", 7) != 0 && strncmp(raw, "https://", 8) != 0) return false;
    for (size_t i = 0; i < n; i++) {
        if ((unsigned char)raw[i] <= 0x20u || (unsigned char)raw[i] >= 0x7Fu) return false;
    }
    const char *after_scheme = (raw[4] == 's') ? (raw + 8) : (raw + 7);
    size_t scheme_len = (size_t)(after_scheme - raw);
    while (n > scheme_len && raw[n - 1u] == '/') n--;
    if (n <= scheme_len) return false;

    const char *slash = (const char *)memchr(after_scheme, '/', (size_t)((raw + n) - after_scheme));
    size_t host_len = slash ? (size_t)(slash - after_scheme) : (size_t)((raw + n) - after_scheme);
    if (host_len == 0 || after_scheme[0] == '/' || after_scheme[0] == ':' ||
        after_scheme[0] == '?' || after_scheme[0] == '#') {
        return false;
    }

    if (n >= 17u && memcmp(raw + n - 17u, "/chat/completions", 17u) == 0) {
        memcpy(out, raw, n);
        out[n] = '\0';
        return true;
    }
    if (!slash) {
        int w = snprintf(out, out_cap, "%.*s/v1/chat/completions", (int)n, raw);
        return w > 0 && (size_t)w < out_cap;
    }
    if (n >= 7u && memcmp(raw + n - 7u, "/openai", 7u) == 0) {
        int w = snprintf(out, out_cap, "%.*s/v1/chat/completions", (int)n, raw);
        return w > 0 && (size_t)w < out_cap;
    }
    if ((n >= 3u && memcmp(raw + n - 3u, "/v1", 3u) == 0) ||
        (n >= 4u && memcmp(raw + n - 4u, "/api", 4u) == 0)) {
        int w = snprintf(out, out_cap, "%.*s/chat/completions", (int)n, raw);
        return w > 0 && (size_t)w < out_cap;
    }
    memcpy(out, raw, n);
    out[n] = '\0';
    return true;
}

bool ext_prefs_load(const char *home_dir, ExtUserPrefs *out) {
    if (!out) return false;
    memset(out, 0, sizeof(*out));
    char hbuf[4096];
    const char *h = home_dir;
    if (!h || !h[0]) {
        if (!ext_resolve_home(hbuf, sizeof(hbuf))) return false;
        h = hbuf;
    }
    char cfg_path[4096];
    if (!path_join(cfg_path, sizeof(cfg_path), h, ".zaiq/config.json")) return false;
    prefs_load_file(out, cfg_path);
    return true;
}

bool ext_prefs_save(const char *home_dir, const ExtUserPrefs *prefs,
                    char *err_out, size_t err_cap) {
    if (err_out && err_cap) err_out[0] = '\0';
    if (!prefs) return false;
    char hbuf[4096];
    const char *h = home_dir;
    if (!h || !h[0]) {
        if (!ext_resolve_home(hbuf, sizeof(hbuf))) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "HOME directory unavailable");
            return false;
        }
        h = hbuf;
    }
    char cfg_path[4096];
    ConfigMap cmap = { 0 };
    if (path_join(cfg_path, sizeof(cfg_path), h, ".zaiq/config.json")) {
        cmap_load_file(&cmap, cfg_path);
    }
    bool ok = write_global_config(h, &cmap, prefs, err_out, err_cap);
    cmap_free(&cmap);
    return ok;
}

bool ext_plugin_set_enabled(const ExtRegistry *reg, const char *plugin_name, bool enabled,
                            char *err_out, size_t err_cap) {
    if (err_out && err_cap) err_out[0] = '\0';
    if (!reg || !reg->home_dir[0] || !is_valid_ident(plugin_name)) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "invalid plugin name or missing HOME");
        return false;
    }

    char cfg_path[4096];
    ConfigMap cmap = { 0 };
    ExtUserPrefs prefs;
    memset(&prefs, 0, sizeof(prefs));
    if (path_join(cfg_path, sizeof(cfg_path), reg->home_dir, ".zaiq/config.json")) {
        cmap_load_file(&cmap, cfg_path);
        prefs_load_file(&prefs, cfg_path);
    }
    if (!cmap_set(&cmap, plugin_name, enabled)) {
        cmap_free(&cmap);
        if (err_out && err_cap) snprintf(err_out, err_cap, "out of memory");
        return false;
    }
    bool ok = write_global_config(reg->home_dir, &cmap, &prefs, err_out, err_cap);
    cmap_free(&cmap);
    return ok;
}

static bool derive_plugin_name_from_url(const char *url, char *out, size_t out_cap) {
    if (!url || !url[0] || url[0] == '-') return false;
    /* Require a recognized scheme or local path; reject whitespace/control chars. */
    for (const unsigned char *p = (const unsigned char *)url; *p; p++) {
        if (*p <= 0x20u || *p == 0x7Fu) return false;
    }
    bool scheme_ok = (strncmp(url, "https://", 8) == 0 ||
                      strncmp(url, "http://", 7) == 0 ||
                      strncmp(url, "ssh://", 6) == 0 ||
                      strncmp(url, "git@", 4) == 0 ||
                      url[0] == '/' ||
                      strncmp(url, "./", 2) == 0 ||
                      strncmp(url, "../", 3) == 0);
    if (!scheme_ok) return false;

    size_t len = strlen(url);
    while (len > 1u && url[len - 1u] == '/') len--;
    const char *base = url + len;
    while (base > url && base[-1] != '/' && base[-1] != ':') base--;
    size_t blen = (size_t)((url + len) - base);
    if (blen > 4u && memcmp(base + blen - 4u, ".git", 4u) == 0) blen -= 4u;
    if (blen == 0 || blen >= out_cap) return false;

    size_t oi = 0;
    for (size_t i = 0; i < blen && oi + 1u < out_cap; i++) {
        unsigned char c = (unsigned char)base[i];
        if (isalnum(c) || c == '-' || c == '_' || c == '.') out[oi++] = (char)c;
        else out[oi++] = '-';
    }
    out[oi] = '\0';
    return is_valid_ident(out);
}

bool ext_plugin_install_git(const ExtRegistry *reg, const char *git_url,
                            char *installed_name_out, size_t name_cap,
                            char *err_out, size_t err_cap) {
    if (installed_name_out && name_cap) installed_name_out[0] = '\0';
    if (err_out && err_cap) err_out[0] = '\0';
    if (!reg || !reg->home_dir[0]) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "HOME directory unavailable");
        return false;
    }

    char pname[96];
    if (!derive_plugin_name_from_url(git_url, pname, sizeof(pname))) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "invalid git repository URL/path");
        return false;
    }

    char pdir_root[4096], dst[4096];
    if (!path_join(pdir_root, sizeof(pdir_root), reg->home_dir, ".zaiq/plugins") ||
        !path_join(dst, sizeof(dst), pdir_root, pname) ||
        !mkdir_p(pdir_root)) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "failed creating ~/.zaiq/plugins");
        return false;
    }
    if (path_exists_any(dst)) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "plugin '%s' already exists at %s", pname, dst);
        return false;
    }

    pid_t pid = fork();
    if (pid < 0) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "fork failed");
        return false;
    }
    if (pid == 0) {
        int dn = open("/dev/null", O_RDWR);
        if (dn >= 0) {
            dup2(dn, STDIN_FILENO);
            dup2(dn, STDOUT_FILENO);
            dup2(dn, STDERR_FILENO);
            if (dn > 2) close(dn);
        }
        char *argv[] = {
            "git", "-c", "core.askPass=true", "clone", "--depth", "1", "--",
            (char *)git_url, dst, NULL
        };
        execvp("git", argv);
        _exit(127);
    }
    int st = 0;
    while (waitpid(pid, &st, 0) < 0) {
        if (errno != EINTR) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "waitpid failed");
            return false;
        }
    }
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) {
        if (err_out && err_cap) {
            snprintf(err_out, err_cap, "git clone failed (exit %d)",
                     WIFEXITED(st) ? WEXITSTATUS(st) : -1);
        }
        return false;
    }

    if (installed_name_out && name_cap) {
        copy_single_line_utf8(installed_name_out, name_cap, pname, strlen(pname));
    }
    return true;
}

static size_t clamp_utf8_prefix(const char *s, size_t len, size_t max_bytes) {
    size_t n = (len > max_bytes) ? max_bytes : len;
    if (n == 0) return 0;
    /* Strip trailing incomplete multi-byte UTF-8 sequence (even when read_file_all cut at len == max_bytes). */
    size_t back = n;
    while (back > 0 && ((unsigned char)s[back - 1u] & 0xC0u) == 0x80u) back--;
    if (back > 0) {
        unsigned char lead = (unsigned char)s[back - 1u];
        size_t expect = 1u;
        if ((lead & 0xE0u) == 0xC0u) expect = 2u;
        else if ((lead & 0xF0u) == 0xE0u) expect = 3u;
        else if ((lead & 0xF8u) == 0xF0u) expect = 4u;
        if (n - (back - 1u) < expect) n = back - 1u;
    }
    return n;
}

void ext_append_system_block(const ExtRegistry *reg, const TokenCalib *calib,
                             bool is_agy_provider, Buf *out) {
    if (!reg || !out) return;
    TokenCalib def_c;
    if (!calib) {
        calib_init(&def_c);
        calib = &def_c;
    }

    /* 1. Project rules (AGENTS.md / CLAUDE.md / GEMINI.md) — skipped under agy to avoid duplication. */
    if (!is_agy_provider && reg->rule_len > 0) {
        size_t max_rule_bytes = calib_max_bytes_for_tokens(calib, EXT_RULES_BUDGET_TOK);
        if (max_rule_bytes < 512u) max_rule_bytes = 512u;
        static const char trunc_note[] = "\n...(truncated to rules budget; use read_range for full file)\n";
        Buf rbuf;
        buf_init(&rbuf);
        buf_append_str(&rbuf, "\n\n[PROJECT RULES]");
        size_t hdr_base = rbuf.len;
        for (size_t i = 0; i < reg->rule_len; i++) {
            char rhdr[200];
            int rn = snprintf(rhdr, sizeof(rhdr), "\n--- %.150s ---\n", reg->rules[i].label);
            if (rn <= 0) continue;
            size_t overhead = (size_t)rn + sizeof(trunc_note);
            if (rbuf.len + overhead >= max_rule_bytes) break;
            size_t avail = max_rule_bytes - rbuf.len - overhead;
            Buf fb;
            buf_init(&fb);
            bool trunc = false;
            if (read_file_all(reg->rules[i].path, &fb, avail, &trunc) && fb.data && fb.len > 0) {
                size_t keep = clamp_utf8_prefix(fb.data, fb.len, avail);
                buf_append(&rbuf, rhdr, (size_t)rn);
                buf_append(&rbuf, fb.data, keep);
                if (trunc || keep < fb.len) {
                    buf_append_str(&rbuf, trunc_note);
                }
            }
            buf_free(&fb);
        }
        if (rbuf.len > hdr_base) {
            buf_append(out, rbuf.data, rbuf.len);
        }
        buf_free(&rbuf);
    }

    /* 2. Progressive-disclosure Skills index (capped <= EXT_SKILLS_BUDGET_TOK or EXT_AGY_BRIDGE_TOK). */
    size_t eligible = 0;
    for (size_t i = 0; i < reg->skill_len; i++) {
        if (is_agy_provider && reg->skills[i].agy_native) continue;
        eligible++;
    }
    if (eligible == 0) return;

    size_t budget_tok = is_agy_provider ? EXT_AGY_BRIDGE_TOK : EXT_SKILLS_BUDGET_TOK;
    size_t max_bytes = calib_max_bytes_for_tokens(calib, budget_tok);
    if (max_bytes < 400u) max_bytes = 400u;

    Buf sbuf;
    buf_init(&sbuf);
    if (is_agy_provider) {
        buf_append_str(&sbuf,
                       "\n\n[ZAIQ EXTRA SKILLS]\n"
                       "Read SKILL.md via read_file before applying a matching skill:\n");
    } else {
        buf_append_str(&sbuf,
                       "\n\n[AVAILABLE SKILLS — PROGRESSIVE DISCLOSURE]\n"
                       "Call skill_read(name) to load a skill's full instructions on demand, "
                       "or skill_find(query) to search all installed skills:\n");
    }

    size_t shown = 0;
    Buf lbuf;
    buf_init(&lbuf);
    for (size_t i = 0; i < reg->skill_len; i++) {
        const ExtSkill *sk = &reg->skills[i];
        if (is_agy_provider && sk->agy_native) continue;
        buf_clear(&lbuf);
        if (is_agy_provider) {
            buf_append_f(&lbuf, "- %s (%s): %.120s\n", sk->name, sk->skill_md_path, sk->description);
        } else {
            buf_append_f(&lbuf, "- %s: %.130s\n", sk->name, sk->description);
        }
        if (sbuf.len + lbuf.len + 96u > max_bytes) break;
        buf_append(&sbuf, lbuf.data, lbuf.len);
        shown++;
    }
    buf_free(&lbuf);
    if (shown < eligible) {
        if (is_agy_provider) {
            buf_append_f(&sbuf, "... (+%zu more extra skills; run `zaiq skills find <query>` to search all %zu)\n",
                         eligible - shown, eligible);
        } else {
            buf_append_f(&sbuf, "... (+%zu more skills; use skill_find(query) to search all %zu)\n",
                         eligible - shown, eligible);
        }
    }
    buf_append(out, sbuf.data, sbuf.len);
    buf_free(&sbuf);
}

bool ext_read_skill_body(const ExtSkill *sk, Store *store, const CompactCfg *cfg,
                         Buf *out, uint64_t *blob_id_out, char *err_out, size_t err_cap) {
    if (blob_id_out) *blob_id_out = 0;
    if (err_out && err_cap) err_out[0] = '\0';
    if (!sk || !out) return false;

    Buf raw;
    buf_init(&raw);
    bool trunc = false;
    if (!read_file_all(sk->skill_md_path, &raw, EXT_SKILL_MAX_READ, &trunc)) {
        buf_free(&raw);
        if (err_out && err_cap) snprintf(err_out, err_cap, "failed reading %s", sk->skill_md_path);
        return false;
    }

    Buf full;
    buf_init(&full);
    buf_append_f(&full, "[SKILL: %s | source: %s | dir: %s]\n",
                 sk->name, sk->source, sk->skill_dir);
    buf_append(&full, raw.data ? raw.data : "", raw.len);
    if (trunc) {
        buf_append_str(&full, "\n...(truncated at 64 KiB; use read_range on SKILL.md for more)\n");
    }
    buf_free(&raw);

    if (store && cfg && full.len > EXT_SKILL_INLINE_CAP) {
        uint64_t bid = 0;
        Buf stub;
        buf_init(&stub);
        if (compact_externalize(store, EXT_SKILL_INLINE_CAP, sk->name,
                                full.data, full.len, &bid, &stub)) {
            buf_append(out, stub.data, stub.len);
            if (blob_id_out) *blob_id_out = bid;
            buf_free(&stub);
            buf_free(&full);
            return true;
        }
        buf_free(&stub);
    }

    buf_append(out, full.data, full.len);
    buf_free(&full);
    return true;
}

void ext_tool_find(const ExtRegistry *reg, const char *query, int limit, Buf *out) {
    if (!reg || !out) return;
    if (limit <= 0) limit = 15;
    if (limit > 50) limit = 50;

    size_t matched = 0;
    for (size_t i = 0; i < reg->skill_len; i++) {
        const ExtSkill *sk = &reg->skills[i];
        bool ok = (!query || !query[0] ||
                   str_contains_ci(sk->name, query) ||
                   str_contains_ci(sk->description, query) ||
                   str_contains_ci(sk->source, query));
        if (!ok) continue;
        if ((int)matched < limit) {
            buf_append_f(out, "- %s [%s]: %s\n  path: %s\n",
                         sk->name, sk->source, sk->description, sk->skill_md_path);
        }
        matched++;
    }
    if (matched == 0) {
        buf_append_f(out, "no matching skills (total installed: %zu)", reg->skill_len);
    } else if ((int)matched > limit) {
        buf_append_f(out, "... (%zu total matches; refine query)", matched);
    }
}

bool ext_tool_read(const ExtRegistry *reg, const char *name,
                   Store *store, const CompactCfg *cfg,
                   Buf *out, uint64_t *blob_id_out, bool *is_err_out) {
    if (blob_id_out) *blob_id_out = 0;
    if (is_err_out) *is_err_out = false;
    if (!reg || !name || !name[0]) {
        buf_append_str(out, "error: missing required 'name' parameter");
        if (is_err_out) *is_err_out = true;
        return true;
    }
    const ExtSkill *sk = ext_find_skill(reg, name);
    if (!sk) {
        buf_append_f(out, "error: skill '%s' not found (call skill_find to list installed skills)", name);
        if (is_err_out) *is_err_out = true;
        return true;
    }
    char err[256];
    if (!ext_read_skill_body(sk, store, cfg, out, blob_id_out, err, sizeof(err))) {
        buf_append_f(out, "error: %s", err[0] ? err : "failed reading skill");
        if (is_err_out) *is_err_out = true;
    }
    return true;
}
