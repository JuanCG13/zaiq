#include "codegraph.h"
#include "json.h"
#include "web.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#define CG_MAX_DEPTH       24
#define CG_MAX_GITIGNORE   (64u * 1024u)
#define CG_MAX_IGN_RULES   256u
#define CG_MAX_FILE_SYMS   2048u
#define CG_MAX_FILE_EDGES  8192u

const char *cg_sym_kind_str(uint8_t kind) {
    switch (kind) {
        case CG_SYM_FN:     return "fn";
        case CG_SYM_CLASS:  return "class";
        case CG_SYM_STRUCT: return "struct";
        case CG_SYM_TYPE:   return "type";
        case CG_SYM_METHOD: return "method";
        case CG_SYM_CONST:  return "const";
        case CG_SYM_IMPORT: return "import";
        default:            return "sym";
    }
}

uint8_t cg_sym_kind_from_str(const char *s) {
    if (!s || !s[0]) return 0;
    if (strcasecmp(s, "fn") == 0 || strcasecmp(s, "func") == 0 || strcasecmp(s, "function") == 0) return CG_SYM_FN;
    if (strcasecmp(s, "class") == 0)  return CG_SYM_CLASS;
    if (strcasecmp(s, "struct") == 0) return CG_SYM_STRUCT;
    if (strcasecmp(s, "type") == 0 || strcasecmp(s, "interface") == 0 || strcasecmp(s, "enum") == 0) return CG_SYM_TYPE;
    if (strcasecmp(s, "method") == 0) return CG_SYM_METHOD;
    if (strcasecmp(s, "const") == 0)  return CG_SYM_CONST;
    if (strcasecmp(s, "import") == 0) return CG_SYM_IMPORT;
    return 0;
}

const char *cg_lang_str(uint8_t lang) {
    switch (lang) {
        case CG_LANG_C:    return "c/cpp";
        case CG_LANG_TS:   return "ts/js";
        case CG_LANG_PY:   return "python";
        case CG_LANG_GO:   return "go";
        case CG_LANG_RUST: return "rust";
        default:           return "other";
    }
}

static uint64_t fnv1a64_lower(const char *s, size_t len) {
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c >= 'A' && c <= 'Z') c = (unsigned char)(c + ('a' - 'A'));
        h ^= (uint64_t)c;
        h *= 1099511628211ULL;
    }
    return h;
}

static uint8_t detect_lang_ext(const char *name) {
    const char *dot = strrchr(name, '.');
    if (!dot || !dot[1]) return CG_LANG_UNKNOWN;
    if (strcasecmp(dot, ".c") == 0 || strcasecmp(dot, ".h") == 0 ||
        strcasecmp(dot, ".cc") == 0 || strcasecmp(dot, ".cpp") == 0 ||
        strcasecmp(dot, ".cxx") == 0 || strcasecmp(dot, ".hpp") == 0 ||
        strcasecmp(dot, ".hh") == 0) return CG_LANG_C;
    if (strcasecmp(dot, ".ts") == 0 || strcasecmp(dot, ".tsx") == 0 ||
        strcasecmp(dot, ".js") == 0 || strcasecmp(dot, ".jsx") == 0 ||
        strcasecmp(dot, ".mjs") == 0 || strcasecmp(dot, ".cjs") == 0) return CG_LANG_TS;
    if (strcasecmp(dot, ".py") == 0) return CG_LANG_PY;
    if (strcasecmp(dot, ".go") == 0) return CG_LANG_GO;
    if (strcasecmp(dot, ".rs") == 0) return CG_LANG_RUST;
    return CG_LANG_UNKNOWN;
}

static bool is_skip_dir_name(const char *name) {
    if (!name || name[0] == '.') {
        /* Skip all hidden dirs (.git, .zaiq, .next, .venv, .cache, etc.) */
        return true;
    }
    static const char *const SKIP[] = {
        "node_modules", "dist", "build", "target", "vendor",
        "__pycache__", "coverage", "out", "venv", "env", NULL
    };
    for (int i = 0; SKIP[i]; i++) {
        if (strcmp(name, SKIP[i]) == 0) return true;
    }
    return false;
}

/* ---- Lightweight Root .gitignore Matcher ---- */

typedef struct {
    char pat[128];
    bool dir_only;
    bool rooted;
} IgnRule;

typedef struct {
    IgnRule rules[CG_MAX_IGN_RULES];
    size_t  len;
} IgnList;

static void ign_load(IgnList *il, int root_fd) {
    il->len = 0;
    int fd = openat(root_fd, ".gitignore", O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || (uint64_t)st.st_size > CG_MAX_GITIGNORE) {
        close(fd);
        return;
    }
    Buf raw;
    buf_init(&raw);
    char tmp[4096];
    for (;;) {
        ssize_t r = read(fd, tmp, sizeof(tmp));
        if (r < 0) { if (errno == EINTR) continue; break; }
        if (r == 0) break;
        if (raw.len + (size_t)r > CG_MAX_GITIGNORE) break;
        buf_append(&raw, tmp, (size_t)r);
    }
    close(fd);
    const char *p = raw.data ? raw.data : "";
    while (*p && il->len < CG_MAX_IGN_RULES) {
        const char *nl = strchr(p, '\n');
        size_t l = nl ? (size_t)(nl - p) : strlen(p);
        while (l > 0 && (p[l - 1u] == '\r' || p[l - 1u] == ' ' || p[l - 1u] == '\t')) l--;
        size_t s = 0;
        while (s < l && (p[s] == ' ' || p[s] == '\t')) s++;
        if (l > s && p[s] != '#' && p[s] != '!') {
            IgnRule *r = &il->rules[il->len];
            memset(r, 0, sizeof(*r));
            if (p[s] == '/') { r->rooted = true; s++; }
            if (l > s && p[l - 1u] == '/') { r->dir_only = true; l--; }
            size_t pl = l - s;
            if (pl > 0 && pl < sizeof(r->pat)) {
                memcpy(r->pat, p + s, pl);
                r->pat[pl] = '\0';
                if (strchr(r->pat, '/') != NULL) r->rooted = true;
                il->len++;
            }
        }
        if (!nl) break;
        p = nl + 1;
    }
    buf_free(&raw);
}

static bool glob_match(const char *pat, const char *str) {
    const char *star = NULL, *ss = NULL;
    while (*str) {
        if (*pat == '*') {
            star = pat++;
            ss = str;
        } else if (*pat == '?' || *pat == *str) {
            pat++; str++;
        } else if (star) {
            pat = star + 1;
            str = ++ss;
        } else {
            return false;
        }
    }
    while (*pat == '*') pat++;
    return *pat == '\0';
}

static bool ign_matches(const IgnList *il, const char *rel_path, const char *basename, bool is_dir) {
    if (!il || il->len == 0) return false;
    for (size_t i = 0; i < il->len; i++) {
        const IgnRule *r = &il->rules[i];
        if (r->dir_only && !is_dir) continue;
        if (r->rooted) {
            if (glob_match(r->pat, rel_path)) return true;
        } else {
            if (glob_match(r->pat, basename) || glob_match(r->pat, rel_path)) return true;
        }
    }
    return false;
}

/* ---- Strict Validation of Binary mmap Image (.zaiq/graph.idx) ---- */

/* Strict UTF-8 validator: ensures NUL termination and rejects C0, DEL, UTF-8 C1, and invalid/raw 8-bit C1. */
static bool is_safe_utf8_single_line(const char *s, size_t max_bytes) {
    const void *nul = memchr(s, '\0', max_bytes);
    if (!nul) return false;
    size_t len = (size_t)((const char *)nul - s);
    size_t i = 0;
    while (i < len) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20u || c == 0x7Fu) return false;
        if (c < 0x80u) { i++; continue; }
        /* Reject raw 8-bit C1 (0x80..0x9F), stray continuations, and overlong/invalid UTF-8. */
        if (c >= 0xC2u && c <= 0xDFu) {
            if (i + 1u >= len) return false;
            unsigned char c1 = (unsigned char)s[i + 1u];
            if ((c1 & 0xC0u) != 0x80u) return false;
            if (c == 0xC2u && c1 >= 0x80u && c1 <= 0x9Fu) return false; /* UTF-8 C1 controls */
            i += 2u;
            continue;
        }
        if (c >= 0xE0u && c <= 0xEFu) {
            if (i + 2u >= len) return false;
            unsigned char c1 = (unsigned char)s[i + 1u];
            unsigned char c2 = (unsigned char)s[i + 2u];
            if ((c1 & 0xC0u) != 0x80u || (c2 & 0xC0u) != 0x80u) return false;
            if (c == 0xE0u && c1 < 0xA0u) return false; /* overlong */
            if (c == 0xEDu && c1 >= 0xA0u) return false; /* UTF-16 surrogates */
            i += 3u;
            continue;
        }
        if (c >= 0xF0u && c <= 0xF4u) {
            if (i + 3u >= len) return false;
            unsigned char c1 = (unsigned char)s[i + 1u];
            unsigned char c2 = (unsigned char)s[i + 2u];
            unsigned char c3 = (unsigned char)s[i + 3u];
            if ((c1 & 0xC0u) != 0x80u || (c2 & 0xC0u) != 0x80u || (c3 & 0xC0u) != 0x80u) return false;
            if (c == 0xF0u && c1 < 0x90u) return false; /* overlong */
            if (c == 0xF4u && c1 > 0x8Fu) return false; /* > U+10FFFF */
            i += 4u;
            continue;
        }
        return false;
    }
    return true;
}

static bool cg_validate_image(const uint8_t *base, size_t total_bytes,
                              const CgHeader **hdr_out, const CgFileRec **files_out,
                              const CgSymRec **syms_out, const CgEdgeRec **edges_out,
                              const uint32_t **tri_off_out, const uint32_t **tri_post_out) {
    if (!base || total_bytes < sizeof(CgHeader)) return false;
    const CgHeader *h = (const CgHeader *)base;
    if (h->magic != CG_IDX_MAGIC || h->version != CG_IDX_VERSION) return false;
    if (h->file_count > CG_MAX_FILES || h->sym_count > CG_MAX_SYMS || h->edge_count > CG_MAX_EDGES ||
        h->tri_post_count > CG_MAX_TRI_POSTINGS) {
        return false;
    }
    if ((h->files_off & 7ULL) || (h->syms_off & 7ULL) || (h->edges_off & 7ULL)) return false;

    uint64_t fbytes = (uint64_t)h->file_count * (uint64_t)sizeof(CgFileRec);
    uint64_t sbytes = (uint64_t)h->sym_count  * (uint64_t)sizeof(CgSymRec);
    uint64_t ebytes = (uint64_t)h->edge_count * (uint64_t)sizeof(CgEdgeRec);

    if (h->files_off < sizeof(CgHeader) || h->files_off > total_bytes || fbytes > total_bytes - h->files_off) return false;
    if (h->syms_off  < h->files_off + fbytes || h->syms_off  > total_bytes || sbytes > total_bytes - h->syms_off)  return false;
    if (h->edges_off < h->syms_off  + sbytes || h->edges_off > total_bytes || ebytes > total_bytes - h->edges_off) return false;

    const CgFileRec *files = (const CgFileRec *)(base + h->files_off);
    const CgSymRec  *syms  = (const CgSymRec  *)(base + h->syms_off);
    const CgEdgeRec *edges = (const CgEdgeRec *)(base + h->edges_off);
    const uint32_t  *tri_off  = NULL;
    const uint32_t  *tri_post = NULL;

    /* Validate optional v2 inverted trigram index (bounds + monotonic offsets + strictly ascending valid sym indices). */
    if (h->tri_post_count > 0) {
        if (h->sym_count == 0) return false;
        uint64_t eend = h->edges_off + ebytes;
        if (eend > UINT64_MAX - 7ULL) return false;
        uint64_t tri_dir_off = (eend + 7ULL) & ~7ULL;
        uint64_t dir_bytes   = (uint64_t)(CG_TRI_BUCKETS + 1u) * sizeof(uint32_t);
        uint64_t post_bytes  = (uint64_t)h->tri_post_count * sizeof(uint32_t);
        if (tri_dir_off > total_bytes || dir_bytes > total_bytes - tri_dir_off) return false;
        uint64_t tri_post_off = tri_dir_off + dir_bytes;
        if (post_bytes > total_bytes - tri_post_off) return false;

        tri_off  = (const uint32_t *)(base + tri_dir_off);
        tri_post = (const uint32_t *)(base + tri_post_off);
        if (tri_off[0] != 0u || tri_off[CG_TRI_BUCKETS] != h->tri_post_count) return false;
        for (uint32_t b = 0; b < CG_TRI_BUCKETS; b++) {
            uint32_t s = tri_off[b];
            uint32_t e = tri_off[b + 1u];
            if (e < s || e > h->tri_post_count) return false;
            for (uint32_t p = s; p < e; p++) {
                uint32_t sid = tri_post[p];
                if (sid >= h->sym_count) return false;
                if (p > s && sid <= tri_post[p - 1u]) return false;
            }
        }
    }

    /* Enforce strictly monotonic, disjoint CSR file->symbol ownership (no overlap/amplification DoS). */
    uint32_t expected_sym = 0;
    for (uint32_t i = 0; i < h->file_count; i++) {
        if (!is_safe_utf8_single_line(files[i].path, sizeof(files[i].path))) return false;
        if (files[i].sym_count > 0) {
            if (files[i].sym_start != expected_sym || files[i].sym_count > h->sym_count - expected_sym) {
                return false;
            }
            for (uint32_t k = 0; k < files[i].sym_count; k++) {
                if (syms[expected_sym + k].file_idx != i) return false;
            }
            expected_sym += files[i].sym_count;
        } else {
            if (files[i].sym_start > h->sym_count) return false;
        }
    }
    if (expected_sym != h->sym_count) return false;

    /* Enforce strictly monotonic, disjoint CSR symbol->edge ownership and bounded fan_in. */
    uint32_t prev_edge_end = 0;
    for (uint32_t i = 0; i < h->sym_count; i++) {
        if (syms[i].file_idx >= h->file_count) return false;
        if (syms[i].fan_in > h->edge_count) return false;
        if (!is_safe_utf8_single_line(syms[i].name, sizeof(syms[i].name))) return false;
        if (!is_safe_utf8_single_line(syms[i].scope, sizeof(syms[i].scope))) return false;
        if (syms[i].edge_count > 0) {
            if (syms[i].edge_start < prev_edge_end ||
                syms[i].edge_start > h->edge_count ||
                syms[i].edge_count > h->edge_count - syms[i].edge_start) {
                return false;
            }
            for (uint32_t e = 0; e < syms[i].edge_count; e++) {
                if (edges[syms[i].edge_start + e].from_sym != i) return false;
            }
            prev_edge_end = syms[i].edge_start + syms[i].edge_count;
        } else {
            if (syms[i].edge_start > h->edge_count) return false;
        }
    }
    for (uint32_t i = 0; i < h->edge_count; i++) {
        if (edges[i].from_sym >= h->sym_count) return false;
        if (edges[i].to_sym != UINT32_MAX && edges[i].to_sym >= h->sym_count) return false;
    }

    *hdr_out      = h;
    *files_out    = files;
    *syms_out     = syms;
    *edges_out    = edges;
    *tri_off_out  = tri_off;
    *tri_post_out = tri_post;
    return true;
}

void codegraph_init(CodeGraph *cg) {
    memset(cg, 0, sizeof(*cg));
    cg->fd = -1;
}

void codegraph_close(CodeGraph *cg) {
    if (!cg) return;
    if (cg->map_ptr && cg->map_ptr != MAP_FAILED) {
        munmap(cg->map_ptr, cg->map_bytes);
    }
    if (cg->fd >= 0) close(cg->fd);
    free(cg->heap_buf);
    memset(cg, 0, sizeof(*cg));
    cg->fd = -1;
}

static int open_store_dir_nofollow(const char *store_dir, bool create) {
    const char *sd = (store_dir && store_dir[0]) ? store_dir : ".zaiq";
    size_t len = strlen(sd);
    while (len > 1u && sd[len - 1u] == '/') len--;
    if (len == 0 || len >= PATH_MAX) return -1;
    char clean[PATH_MAX];
    memcpy(clean, sd, len);
    clean[len] = '\0';

    /* Absolute paths: allow OS/user ancestor symlinks (e.g. macOS /tmp -> /private/tmp, /var -> /private/var)
     * and read-only '/' mounts, while strictly enforcing O_NOFOLLOW on the leaf store directory! */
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
            if (mkdirat(pfd, leaf, 0755) != 0 && errno != EEXIST) { close(pfd); return -1; }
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
            if (mkdirat(cur, comp, 0755) != 0 && errno != EEXIST) { close(cur); return -1; }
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

bool codegraph_open(CodeGraph *cg, const char *store_dir) {
    codegraph_close(cg);
    int sfd = open_store_dir_nofollow(store_dir, false);
    if (sfd < 0) return false;
    int fd = openat(sfd, "graph.idx", O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    close(sfd);
    if (fd < 0) return false;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < (off_t)sizeof(CgHeader) ||
        (uint64_t)st.st_size > 1536ULL * 1024ULL * 1024ULL) {
        close(fd);
        return false;
    }
    size_t sz = (size_t)st.st_size;
    void *mp = mmap(NULL, sz, PROT_READ, MAP_PRIVATE, fd, 0);
    if (mp == MAP_FAILED) {
        close(fd);
        return false;
    }
    const CgHeader *h = NULL;
    const CgFileRec *fr = NULL;
    const CgSymRec *sr = NULL;
    const CgEdgeRec *er = NULL;
    const uint32_t *to = NULL;
    const uint32_t *tp = NULL;
    if (!cg_validate_image((const uint8_t *)mp, sz, &h, &fr, &sr, &er, &to, &tp)) {
        munmap(mp, sz);
        close(fd);
        return false;
    }
    cg->map_ptr = mp;
    cg->map_bytes = sz;
    cg->fd = fd;
    cg->hdr = h;
    cg->files = fr;
    cg->syms = sr;
    cg->edges = er;
    cg->tri_off = to;
    cg->tri_post = tp;
    return true;
}

/* ---- Fast Structural Single-Pass Multi-Language Lexer ---- */

typedef struct {
    CgSymRec  *syms;
    size_t     sym_len, sym_cap;
    CgEdgeRec *edges;
    size_t     edge_len, edge_cap;
    uint32_t  *dedup_ht;   /* O(1) open-addressed dedup table storing edge_idx + 1 */
    size_t     dedup_cap;
} FileExtract;

static void fe_free(FileExtract *fe) {
    free(fe->syms);
    free(fe->edges);
    free(fe->dedup_ht);
    memset(fe, 0, sizeof(*fe));
}

static bool is_ident_start(unsigned char c) { return isalpha(c) || c == '_'; }
static bool is_ident_cont(unsigned char c)  { return isalnum(c) || c == '_'; }

static bool is_noise_ident(const char *s, size_t len) {
    if (len < 2u || len > 63u) return true;
    static const char *const KW[] = {
        "if", "else", "for", "while", "do", "switch", "case", "return", "break", "continue",
        "sizeof", "typeof", "alignof", "static", "const", "extern", "inline", "void", "int",
        "char", "bool", "float", "double", "long", "short", "unsigned", "signed", "auto",
        "struct", "enum", "union", "typedef", "class", "public", "private", "protected",
        "virtual", "new", "delete", "try", "catch", "throw", "finally", "import", "export",
        "from", "default", "async", "await", "yield", "function", "var", "let", "true", "false",
        "null", "nullptr", "None", "True", "False", "self", "this", "super", "pass", "def",
        "lambda", "with", "as", "in", "is", "not", "and", "or", "elif", "raise", "assert",
        "func", "package", "defer", "go", "select", "chan", "map", "range", "make", "append",
        "fn", "pub", "mod", "use", "impl", "trait", "match", "loop", "mut", "ref", "where",
        "printf", "fprintf", "snprintf", "sprintf", "puts", "strlen", "strcmp", "strncmp",
        "memcpy", "memset", "memmove", "malloc", "calloc", "realloc", "free", "exit", "close",
        "len", "str", "list", "dict", "set", "tuple", "print", "log", "warn", "error", "console",
        NULL
    };
    for (int i = 0; KW[i]; i++) {
        if (strlen(KW[i]) == len && memcmp(KW[i], s, len) == 0) return true;
    }
    return false;
}

static uint32_t fe_add_sym(FileExtract *fe, uint8_t kind, const char *name, size_t nlen,
                           const char *scope, uint32_t line_start, uint32_t line_end) {
    if (fe->sym_len >= CG_MAX_FILE_SYMS || nlen == 0) return UINT32_MAX;
    char clean_name[64];
    web_sanitize_line(name, nlen, clean_name, sizeof(clean_name));
    size_t clen = strlen(clean_name);
    if (clen == 0 || !is_safe_utf8_single_line(clean_name, sizeof(clean_name))) return UINT32_MAX;
    if (fe->sym_len == fe->sym_cap) {
        size_t nc = fe->sym_cap ? fe->sym_cap * 2u : 32u;
        CgSymRec *ns = (CgSymRec *)realloc(fe->syms, nc * sizeof(CgSymRec));
        if (!ns) return UINT32_MAX;
        fe->syms = ns; fe->sym_cap = nc;
    }
    uint32_t idx = (uint32_t)fe->sym_len++;
    CgSymRec *sr = &fe->syms[idx];
    memset(sr, 0, sizeof(*sr));
    memcpy(sr->name, clean_name, clen);
    sr->name[clen] = '\0';
    sr->name_hash = fnv1a64_lower(sr->name, clen);
    sr->kind = kind;
    sr->line_start = line_start;
    sr->line_end = line_end ? line_end : line_start;
    if (scope && scope[0]) {
        web_sanitize_line(scope, strlen(scope), sr->scope, sizeof(sr->scope));
        if (!is_safe_utf8_single_line(sr->scope, sizeof(sr->scope))) sr->scope[0] = '\0';
    }
    return idx;
}

static uint64_t fe_edge_key_hash(uint32_t from_sym, uint64_t to_hash, uint8_t kind) {
    uint64_t h = to_hash ^ ((uint64_t)from_sym * 0x9e3779b97f4a7c15ULL) ^ ((uint64_t)kind << 56);
    h ^= h >> 33;
    h *= 0xff51afd7ed558ccdULL;
    h ^= h >> 33;
    return h;
}

static bool fe_dedup_grow(FileExtract *fe, size_t new_cap) {
    uint32_t *nt = (uint32_t *)calloc(new_cap, sizeof(uint32_t));
    if (!nt) return false;
    size_t mask = new_cap - 1u;
    for (size_t i = 0; i < fe->edge_len; i++) {
        const CgEdgeRec *er = &fe->edges[i];
        size_t s = (size_t)fe_edge_key_hash(er->from_sym, er->to_hash, er->kind) & mask;
        while (nt[s] != 0) s = (s + 1u) & mask;
        nt[s] = (uint32_t)i + 1u;
    }
    free(fe->dedup_ht);
    fe->dedup_ht = nt;
    fe->dedup_cap = new_cap;
    return true;
}

static void fe_add_edge(FileExtract *fe, uint32_t from_local_sym, uint8_t kind,
                        const char *target, size_t tlen, uint32_t line) {
    if (fe->edge_len >= CG_MAX_FILE_EDGES || from_local_sym == UINT32_MAX || tlen == 0) return;
    if (kind == CG_EDGE_CALLS && is_noise_ident(target, tlen)) return;
    uint64_t th = fnv1a64_lower(target, tlen);

    /* O(1) hash-table deduplication of (from_sym, to_hash, kind) — prevents quadratic DoS! */
    if (fe->dedup_cap == 0 || (fe->edge_len + 1u) * 2u >= fe->dedup_cap) {
        size_t nc = fe->dedup_cap ? fe->dedup_cap * 2u : 128u;
        if (!fe_dedup_grow(fe, nc)) return;
    }
    size_t mask = fe->dedup_cap - 1u;
    size_t slot = (size_t)fe_edge_key_hash(from_local_sym, th, kind) & mask;
    while (fe->dedup_ht[slot] != 0) {
        const CgEdgeRec *ex = &fe->edges[fe->dedup_ht[slot] - 1u];
        if (ex->from_sym == from_local_sym && ex->to_hash == th && ex->kind == kind) return;
        slot = (slot + 1u) & mask;
    }

    if (fe->edge_len == fe->edge_cap) {
        size_t nc = fe->edge_cap ? fe->edge_cap * 2u : 64u;
        CgEdgeRec *ne = (CgEdgeRec *)realloc(fe->edges, nc * sizeof(CgEdgeRec));
        if (!ne) return;
        fe->edges = ne; fe->edge_cap = nc;
    }
    uint32_t eidx = (uint32_t)fe->edge_len++;
    CgEdgeRec *er = &fe->edges[eidx];
    memset(er, 0, sizeof(*er));
    er->from_sym = from_local_sym;
    er->to_sym = UINT32_MAX;
    er->to_hash = th;
    er->line = line;
    er->kind = kind;
    fe->dedup_ht[slot] = eidx + 1u;
}

/* Skip whitespace/comments/strings returning next meaningful token, tracking line numbers & braces. */
typedef struct {
    const char *src;
    size_t      len;
    size_t      pos;
    uint32_t    line;
    uint8_t     lang;
} Lex;

static void lex_skip_ws_and_comments(Lex *lx) {
    while (lx->pos < lx->len) {
        char c = lx->src[lx->pos];
        if (c == '\n') { lx->line++; lx->pos++; continue; }
        if (c == ' ' || c == '\t' || c == '\r' || c == '\f') { lx->pos++; continue; }
        if (lx->lang == CG_LANG_PY) {
            if (c == '#') {
                while (lx->pos < lx->len && lx->src[lx->pos] != '\n') lx->pos++;
                continue;
            }
        } else {
            if (c == '/' && lx->pos + 1u < lx->len && lx->src[lx->pos + 1u] == '/') {
                lx->pos += 2u;
                while (lx->pos < lx->len && lx->src[lx->pos] != '\n') lx->pos++;
                continue;
            }
            if (c == '/' && lx->pos + 1u < lx->len && lx->src[lx->pos + 1u] == '*') {
                lx->pos += 2u;
                bool closed = false;
                while (lx->pos + 1u < lx->len) {
                    if (lx->src[lx->pos] == '\n') lx->line++;
                    if (lx->src[lx->pos] == '*' && lx->src[lx->pos + 1u] == '/') {
                        lx->pos += 2u;
                        closed = true;
                        break;
                    }
                    lx->pos++;
                }
                if (!closed) lx->pos = lx->len;
                continue;
            }
        }
        break;
    }
}

static void lex_skip_string(Lex *lx) {
    char q = lx->src[lx->pos++];
    /* Python triple quotes */
    if (lx->lang == CG_LANG_PY && lx->pos + 1u < lx->len &&
        lx->src[lx->pos] == q && lx->src[lx->pos + 1u] == q) {
        lx->pos += 2u;
        while (lx->pos + 2u < lx->len) {
            if (lx->src[lx->pos] == '\n') lx->line++;
            if (lx->src[lx->pos] == q && lx->src[lx->pos + 1u] == q && lx->src[lx->pos + 2u] == q) {
                lx->pos += 3u;
                return;
            }
            if (lx->src[lx->pos] == '\\' && lx->pos + 1u < lx->len) lx->pos += 2u;
            else lx->pos++;
        }
        lx->pos = lx->len;
        return;
    }
    while (lx->pos < lx->len) {
        char c = lx->src[lx->pos++];
        if (c == '\n') {
            lx->line++;
            if (q != '`') break;
        }
        if (c == '\\' && lx->pos < lx->len) {
            if (lx->src[lx->pos] == '\n') lx->line++;
            lx->pos++;
            continue;
        }
        if (c == q) break;
    }
}

static void extract_python(const char *src, size_t len, FileExtract *fe, uint32_t *lines_out) {
    uint32_t line = 1u;
    uint32_t cur_sym = UINT32_MAX;
    int cur_indent = -1;
    char cur_class[28] = {0};
    int class_indent = -1;

    size_t pos = 0;
    while (pos < len) {
        size_t lstart = pos;
        const char *nl = (const char *)memchr(src + pos, '\n', len - pos);
        size_t lend = nl ? (size_t)(nl - src) : len;
        size_t p = lstart;
        int indent = 0;
        while (p < lend && (src[p] == ' ' || src[p] == '\t')) {
            indent += (src[p] == '\t') ? 4 : 1;
            p++;
        }
        if (p < lend && src[p] != '#') {
            if (cur_sym != UINT32_MAX && indent <= cur_indent) {
                fe->syms[cur_sym].line_end = (line > 1u) ? (line - 1u) : line;
                cur_sym = UINT32_MAX;
                cur_indent = -1;
            }
            if (cur_class[0] && indent <= class_indent) {
                cur_class[0] = '\0';
                class_indent = -1;
            }

            size_t rem = lend - p;
            const char *ls = src + p;
            if ((rem > 4u && memcmp(ls, "def ", 4u) == 0) ||
                (rem > 10u && memcmp(ls, "async def ", 10u) == 0)) {
                size_t off = (ls[0] == 'a') ? 10u : 4u;
                while (off < rem && ls[off] == ' ') off++;
                size_t ns = off;
                while (off < rem && is_ident_cont((unsigned char)ls[off])) off++;
                if (off > ns) {
                    uint8_t k = cur_class[0] ? CG_SYM_METHOD : CG_SYM_FN;
                    cur_sym = fe_add_sym(fe, k, ls + ns, off - ns, cur_class, line, line);
                    cur_indent = indent;
                }
            } else if (rem > 6u && memcmp(ls, "class ", 6u) == 0) {
                size_t off = 6u;
                while (off < rem && ls[off] == ' ') off++;
                size_t ns = off;
                while (off < rem && is_ident_cont((unsigned char)ls[off])) off++;
                if (off > ns) {
                    uint32_t cid = fe_add_sym(fe, CG_SYM_CLASS, ls + ns, off - ns, "", line, line);
                    size_t cl = off - ns;
                    if (cl >= sizeof(cur_class)) cl = sizeof(cur_class) - 1u;
                    memcpy(cur_class, ls + ns, cl);
                    cur_class[cl] = '\0';
                    class_indent = indent;
                    cur_sym = cid;
                    cur_indent = indent;
                }
            } else if ((rem > 7u && memcmp(ls, "import ", 7u) == 0) ||
                       (rem > 5u && memcmp(ls, "from ", 5u) == 0)) {
                size_t off = (ls[0] == 'i') ? 7u : 5u;
                while (off < rem && ls[off] == ' ') off++;
                size_t ns = off;
                while (off < rem && (is_ident_cont((unsigned char)ls[off]) || ls[off] == '.')) off++;
                if (off > ns) {
                    uint32_t iid = fe_add_sym(fe, CG_SYM_IMPORT, ls + ns, off - ns, "", line, line);
                    if (iid != UINT32_MAX) fe_add_edge(fe, iid, CG_EDGE_IMPORTS, ls + ns, off - ns, line);
                }
            } else if (cur_sym != UINT32_MAX) {
                /* Scan call expressions ident( skipping strings and # comments */
                size_t q = p;
                while (q < lend) {
                    char ch = src[q];
                    if (ch == '#') break;
                    if (ch == '"' || ch == '\'') {
                        q++;
                        while (q < lend && src[q] != ch) {
                            if (src[q] == '\\' && q + 1u < lend) q += 2u;
                            else q++;
                        }
                        if (q < lend) q++;
                        continue;
                    }
                    if (is_ident_start((unsigned char)ch)) {
                        size_t is = q;
                        while (q < lend && is_ident_cont((unsigned char)src[q])) q++;
                        size_t ie = q;
                        while (q < lend && src[q] == ' ') q++;
                        if (q < lend && src[q] == '(') {
                            fe_add_edge(fe, cur_sym, CG_EDGE_CALLS, src + is, ie - is, line);
                        }
                        continue;
                    }
                    q++;
                }
            }
        }
        line++;
        pos = nl ? (lend + 1u) : len;
    }
    if (cur_sym != UINT32_MAX) fe->syms[cur_sym].line_end = line > 1u ? (line - 1u) : 1u;
    *lines_out = line > 1u ? (line - 1u) : 1u;
}

/* Unified brace-language structural extractor (C/C++, TS/JS, Go, Rust). */
static void extract_brace_lang(const char *src, size_t len, uint8_t lang,
                               FileExtract *fe, uint32_t *lines_out) {
    Lex lx = { .src = src, .len = len, .pos = 0, .line = 1u, .lang = lang };
    int brace_depth = 0;
    uint32_t active_sym = UINT32_MAX;
    int active_sym_depth = -1;
    char prev_tok[64] = {0};
    char prev2_tok[64] = {0};
    char cur_scope[28] = {0};
    int scope_depth = -1;

    while (lx.pos < lx.len) {
        lex_skip_ws_and_comments(&lx);
        if (lx.pos >= lx.len) break;
        char c = lx.src[lx.pos];

        /* Preprocessor #include "..." in C/C++ */
        if (lang == CG_LANG_C && c == '#') {
            uint32_t l0 = lx.line;
            lx.pos++;
            while (lx.pos < lx.len && (lx.src[lx.pos] == ' ' || lx.src[lx.pos] == '\t')) lx.pos++;
            if (lx.pos + 7u < lx.len && memcmp(lx.src + lx.pos, "include", 7u) == 0) {
                lx.pos += 7u;
                while (lx.pos < lx.len && lx.src[lx.pos] != '\n' &&
                       lx.src[lx.pos] != '"' && lx.src[lx.pos] != '<') lx.pos++;
                if (lx.pos < lx.len && lx.src[lx.pos] == '"') {
                    lx.pos++;
                    size_t is = lx.pos;
                    while (lx.pos < lx.len && lx.src[lx.pos] != '"' && lx.src[lx.pos] != '\n') lx.pos++;
                    if (lx.pos > is) {
                        uint32_t iid = fe_add_sym(fe, CG_SYM_IMPORT, lx.src + is, lx.pos - is, "", l0, l0);
                        if (iid != UINT32_MAX) fe_add_edge(fe, iid, CG_EDGE_IMPORTS, lx.src + is, lx.pos - is, l0);
                    }
                }
            }
            while (lx.pos < lx.len && lx.src[lx.pos] != '\n') lx.pos++;
            continue;
        }

        if (c == '"' || c == '\'' || (lang == CG_LANG_TS && c == '`') || (lang == CG_LANG_GO && c == '`')) {
            /* Capture TS/JS `from "..."` or Go `import "..."` string */
            if ((lang == CG_LANG_TS && strcmp(prev_tok, "from") == 0) ||
                (lang == CG_LANG_GO && strcmp(prev_tok, "import") == 0)) {
                uint32_t l0 = lx.line;
                size_t ss = lx.pos + 1u;
                lex_skip_string(&lx);
                size_t se = (lx.pos > ss + 1u) ? (lx.pos - 1u) : ss;
                if (se > ss) {
                    uint32_t iid = fe_add_sym(fe, CG_SYM_IMPORT, lx.src + ss, se - ss, "", l0, l0);
                    if (iid != UINT32_MAX) fe_add_edge(fe, iid, CG_EDGE_IMPORTS, lx.src + ss, se - ss, l0);
                }
                prev_tok[0] = '\0';
                continue;
            }
            lex_skip_string(&lx);
            continue;
        }

        if (c == '{') {
            brace_depth++;
            lx.pos++;
            continue;
        }
        if (c == '}') {
            if (brace_depth > 0) brace_depth--;
            if (active_sym != UINT32_MAX && brace_depth <= active_sym_depth) {
                fe->syms[active_sym].line_end = lx.line;
                active_sym = UINT32_MAX;
                active_sym_depth = -1;
            }
            if (cur_scope[0] && brace_depth <= scope_depth) {
                cur_scope[0] = '\0';
                scope_depth = -1;
            }
            lx.pos++;
            prev_tok[0] = '\0';
            continue;
        }

        if (is_ident_start((unsigned char)c)) {
            uint32_t tok_line = lx.line;
            size_t ts = lx.pos;
            while (lx.pos < lx.len && is_ident_cont((unsigned char)lx.src[lx.pos])) lx.pos++;
            size_t tlen = lx.pos - ts;
            char tok[64];
            size_t cp = tlen < sizeof(tok) - 1u ? tlen : sizeof(tok) - 1u;
            memcpy(tok, lx.src + ts, cp);
            tok[cp] = '\0';

            /* Check keyword-prefixed declarations (class/struct/interface/type/enum/trait/impl/fn/func/function). */
            bool is_decl_kw = false;
            uint8_t decl_kind = 0;
            if (strcmp(prev_tok, "class") == 0) { decl_kind = CG_SYM_CLASS; is_decl_kw = true; }
            else if (strcmp(prev_tok, "struct") == 0 && brace_depth == 0) { decl_kind = CG_SYM_STRUCT; is_decl_kw = true; }
            else if ((strcmp(prev_tok, "interface") == 0 || strcmp(prev_tok, "type") == 0 ||
                      strcmp(prev_tok, "enum") == 0 || strcmp(prev_tok, "trait") == 0) && brace_depth == 0) {
                decl_kind = CG_SYM_TYPE; is_decl_kw = true;
            } else if ((lang == CG_LANG_RUST && strcmp(prev_tok, "fn") == 0) ||
                       (lang == CG_LANG_GO && strcmp(prev_tok, "func") == 0) ||
                       (lang == CG_LANG_TS && strcmp(prev_tok, "function") == 0)) {
                decl_kind = (cur_scope[0] ? CG_SYM_METHOD : CG_SYM_FN);
                is_decl_kw = true;
            } else if (lang == CG_LANG_RUST && strcmp(prev_tok, "impl") == 0 && brace_depth == 0) {
                snprintf(cur_scope, sizeof(cur_scope), "%.*s", (int)(sizeof(cur_scope) - 1u), tok);
                scope_depth = brace_depth;
            }

            if (is_decl_kw && !is_noise_ident(tok, cp)) {
                uint32_t sid = fe_add_sym(fe, decl_kind, tok, cp, cur_scope, tok_line, tok_line);
                if (decl_kind == CG_SYM_CLASS || decl_kind == CG_SYM_STRUCT) {
                    snprintf(cur_scope, sizeof(cur_scope), "%.*s", (int)(sizeof(cur_scope) - 1u), tok);
                    scope_depth = brace_depth;
                }
                if (decl_kind == CG_SYM_FN || decl_kind == CG_SYM_METHOD) {
                    active_sym = sid;
                    active_sym_depth = brace_depth;
                }
                snprintf(prev2_tok, sizeof(prev2_tok), "%s", prev_tok);
                snprintf(prev_tok, sizeof(prev_tok), "%s", tok);
                continue;
            }

            /* Peek ahead past whitespace to see if '(' follows (function def or function call!). */
            size_t pk = lx.pos;
            while (pk < lx.len && (lx.src[pk] == ' ' || lx.src[pk] == '\t')) pk++;
            if (pk < lx.len && lx.src[pk] == '(') {
                if ((brace_depth == 0 || (cur_scope[0] && brace_depth == scope_depth + 1)) &&
                    !is_noise_ident(tok, cp)) {
                    /* Scan past matching ')' to check if '{' follows -> function/method definition! */
                    int pdep = 0;
                    size_t scan = pk;
                    while (scan < lx.len && scan < pk + 512u) {
                        char sc = lx.src[scan++];
                        if (sc == '(') pdep++;
                        else if (sc == ')') { pdep--; if (pdep == 0) break; }
                        else if (sc == ';' || sc == '{') break;
                    }
                    if (pdep == 0) {
                        while (scan < lx.len && scan < pk + 640u &&
                               (lx.src[scan] == ' ' || lx.src[scan] == '\t' || lx.src[scan] == '\n' ||
                                lx.src[scan] == '\r' || lx.src[scan] == ':' || is_ident_cont((unsigned char)lx.src[scan]) ||
                                lx.src[scan] == '<' || lx.src[scan] == '>' || lx.src[scan] == '|' ||
                                lx.src[scan] == '[' || lx.src[scan] == ']' || lx.src[scan] == '?' ||
                                lx.src[scan] == '*' || lx.src[scan] == '&' || lx.src[scan] == '-')) {
                            scan++;
                        }
                        if (scan < lx.len && lx.src[scan] == '{') {
                            uint8_t k = cur_scope[0] ? CG_SYM_METHOD : CG_SYM_FN;
                            uint32_t sid = fe_add_sym(fe, k, tok, cp, cur_scope, tok_line, tok_line);
                            active_sym = sid;
                            active_sym_depth = brace_depth;
                            snprintf(prev2_tok, sizeof(prev2_tok), "%s", prev_tok);
                            snprintf(prev_tok, sizeof(prev_tok), "%s", tok);
                            continue;
                        }
                    }
                }
                /* Inside an active symbol body -> CALLS edge! */
                if (active_sym != UINT32_MAX && strcmp(tok, fe->syms[active_sym].name) != 0) {
                    fe_add_edge(fe, active_sym, CG_EDGE_CALLS, tok, cp, tok_line);
                }
            } else if (lang == CG_LANG_TS && brace_depth == 0 &&
                       (strcmp(prev_tok, "const") == 0 || strcmp(prev_tok, "let") == 0) &&
                       !is_noise_ident(tok, cp)) {
                /* TS/JS arrow/const export: const foo = (...) => { */
                size_t scan = lx.pos;
                while (scan < lx.len && scan < lx.pos + 240u && lx.src[scan] != '\n' && lx.src[scan] != ';') {
                    if (scan + 1u < lx.len && lx.src[scan] == '=' && lx.src[scan + 1u] == '>') {
                        uint32_t sid = fe_add_sym(fe, CG_SYM_FN, tok, cp, cur_scope, tok_line, tok_line);
                        active_sym = sid;
                        active_sym_depth = brace_depth;
                        break;
                    }
                    scan++;
                }
            } else if (lang == CG_LANG_C && brace_depth == 0 && strcmp(prev_tok, "typedef") != 0 &&
                       strcmp(prev2_tok, "}") == 0 && !is_noise_ident(tok, cp)) {
                /* C `typedef struct { ... } Name;` */
                if (pk < lx.len && lx.src[pk] == ';') {
                    (void)fe_add_sym(fe, CG_SYM_TYPE, tok, cp, "", tok_line, tok_line);
                }
            }

            snprintf(prev2_tok, sizeof(prev2_tok), "%s", prev_tok);
            snprintf(prev_tok, sizeof(prev_tok), "%s", tok);
            continue;
        }

        if (c == ';') { prev_tok[0] = '\0'; prev2_tok[0] = '\0'; }
        lx.pos++;
    }
    if (active_sym != UINT32_MAX) fe->syms[active_sym].line_end = lx.line;
    *lines_out = lx.line;
}

/* ---- Incremental Builder & Binary Serializer ---- */

typedef struct {
    CgFileRec *files;
    size_t     file_len, file_cap;
    CgSymRec  *syms;
    size_t     sym_len, sym_cap;
    CgEdgeRec *edges;
    size_t     edge_len, edge_cap;

    const CodeGraph *prev;
    uint32_t        *prev_ht;    /* open-addressed hash table of old file indices + 1 */
    size_t           prev_hcap;

    IgnList          ign;
    CgBuildStats     stats;
    volatile sig_atomic_t *cancel;
} CgBuilder;

static void cgb_free(CgBuilder *b) {
    free(b->files);
    free(b->syms);
    free(b->edges);
    free(b->prev_ht);
    memset(b, 0, sizeof(*b));
}

static bool cgb_build_prev_map(CgBuilder *b, const CodeGraph *prev) {
    if (!prev || !prev->hdr || prev->hdr->file_count == 0) return true;
    size_t cap = 64u;
    while (cap < (size_t)prev->hdr->file_count * 2u) cap <<= 1u;
    b->prev_ht = (uint32_t *)calloc(cap, sizeof(uint32_t));
    if (!b->prev_ht) return false;
    b->prev_hcap = cap;
    b->prev = prev;
    size_t mask = cap - 1u;
    for (uint32_t i = 0; i < prev->hdr->file_count; i++) {
        size_t s = (size_t)prev->files[i].path_hash & mask;
        while (b->prev_ht[s] != 0) s = (s + 1u) & mask;
        b->prev_ht[s] = i + 1u;
    }
    return true;
}

static int32_t cgb_find_prev_file(const CgBuilder *b, uint64_t phash, const char *rel_path) {
    if (!b->prev_ht || !b->prev) return -1;
    size_t mask = b->prev_hcap - 1u;
    size_t s = (size_t)phash & mask;
    while (b->prev_ht[s] != 0) {
        uint32_t idx = b->prev_ht[s] - 1u;
        if (b->prev->files[idx].path_hash == phash &&
            strcmp(b->prev->files[idx].path, rel_path) == 0) {
            return (int32_t)idx;
        }
        s = (s + 1u) & mask;
    }
    return -1;
}

static bool cgb_append_file_result(CgBuilder *b, const CgFileRec *fr_in,
                                   const CgSymRec *fsyms, size_t nsyms,
                                   const CgEdgeRec *fedges, size_t nedges) {
    if (b->file_len >= CG_MAX_FILES || b->sym_len + nsyms > CG_MAX_SYMS ||
        b->edge_len + nedges > CG_MAX_EDGES) {
        b->stats.truncated = true;
        return false;
    }

    if (b->file_len == b->file_cap) {
        size_t nc = b->file_cap ? b->file_cap * 2u : 128u;
        CgFileRec *nf = (CgFileRec *)realloc(b->files, nc * sizeof(CgFileRec));
        if (!nf) return false;
        b->files = nf; b->file_cap = nc;
    }
    while (b->sym_len + nsyms > b->sym_cap) {
        size_t nc = b->sym_cap ? b->sym_cap * 2u : 512u;
        CgSymRec *ns = (CgSymRec *)realloc(b->syms, nc * sizeof(CgSymRec));
        if (!ns) return false;
        b->syms = ns; b->sym_cap = nc;
    }
    while (b->edge_len + nedges > b->edge_cap) {
        size_t nc = b->edge_cap ? b->edge_cap * 2u : 1024u;
        CgEdgeRec *ne = (CgEdgeRec *)realloc(b->edges, nc * sizeof(CgEdgeRec));
        if (!ne) return false;
        b->edges = ne; b->edge_cap = nc;
    }

    uint32_t fidx = (uint32_t)b->file_len;
    uint32_t sbase = (uint32_t)b->sym_len;
    uint32_t ebase = (uint32_t)b->edge_len;

    CgFileRec fr = *fr_in;
    fr.sym_start = sbase;
    fr.sym_count = (uint32_t)nsyms;
    b->files[b->file_len++] = fr;

    for (size_t i = 0; i < nsyms; i++) {
        CgSymRec sr = fsyms[i];
        sr.file_idx = fidx;
        sr.edge_start = 0;
        sr.edge_count = 0;
        sr.fan_in = 0;
        b->syms[sbase + i] = sr;
    }
    b->sym_len += nsyms;

    /* Group edges per symbol in CSR order! */
    for (size_t i = 0; i < nedges; i++) {
        CgEdgeRec er = fedges[i];
        if (er.from_sym >= nsyms) continue;
        er.from_sym = sbase + er.from_sym;
        er.to_sym = UINT32_MAX;
        b->edges[b->edge_len++] = er;
        b->syms[er.from_sym].edge_count++;
    }
    /* Compute exact CSR offsets for this file's symbols and reorder local edges if needed. */
    if (nedges > 0 && nsyms > 0) {
        uint32_t cur = ebase;
        for (size_t i = 0; i < nsyms; i++) {
            b->syms[sbase + i].edge_start = cur;
            cur += b->syms[sbase + i].edge_count;
        }
        /* Counting sort local edges into exact CSR slots */
        size_t cnt = b->edge_len - ebase;
        if (cnt > 0) {
            CgEdgeRec *tmp = (CgEdgeRec *)malloc(cnt * sizeof(CgEdgeRec));
            uint32_t *wpos = (uint32_t *)malloc(nsyms * sizeof(uint32_t));
            if (tmp && wpos) {
                for (size_t i = 0; i < nsyms; i++) wpos[i] = b->syms[sbase + i].edge_start - ebase;
                for (size_t i = 0; i < cnt; i++) {
                    uint32_t ls = b->edges[ebase + i].from_sym - sbase;
                    tmp[wpos[ls]++] = b->edges[ebase + i];
                }
                memcpy(b->edges + ebase, tmp, cnt * sizeof(CgEdgeRec));
                free(tmp);
                free(wpos);
            } else {
                free(tmp);
                free(wpos);
                b->file_len--;
                b->sym_len = sbase;
                b->edge_len = ebase;
                return false;
            }
        }
    }
    return true;
}

static void cgb_scan_dir(CgBuilder *b, int dirfd, const char *rel_prefix, int depth) {
    if (depth > CG_MAX_DEPTH) return;
    if (b->stats.truncated || b->file_len >= CG_MAX_FILES || b->sym_len >= CG_MAX_SYMS || b->edge_len >= CG_MAX_EDGES) {
        b->stats.truncated = true;
        return;
    }
    if (cancel_flag_is_set(b->cancel)) return;

    int dupfd = fcntl(dirfd, F_DUPFD_CLOEXEC, 3);
    if (dupfd < 0) return;
    DIR *dp = fdopendir(dupfd);
    if (!dp) { close(dupfd); return; }

    struct dirent *de;
    while ((de = readdir(dp)) != NULL) {
        if (cancel_flag_is_set(b->cancel)) break;
        if (b->stats.truncated || b->file_len >= CG_MAX_FILES || b->sym_len >= CG_MAX_SYMS || b->edge_len >= CG_MAX_EDGES) {
            b->stats.truncated = true;
            break;
        }
        const char *name = de->d_name;
        if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) continue;
        if (!is_safe_utf8_single_line(name, strlen(name) + 1u)) { b->stats.files_skipped++; continue; }

        char rel[256];
        int rn = rel_prefix[0] ? snprintf(rel, sizeof(rel), "%s/%s", rel_prefix, name)
                               : snprintf(rel, sizeof(rel), "%s", name);
        if (rn <= 0 || (size_t)rn >= sizeof(b->files[0].path)) continue;

        struct stat st;
        if (fstatat(dirfd, name, &st, AT_SYMLINK_NOFOLLOW) != 0) continue;
        if (S_ISLNK(st.st_mode)) { b->stats.files_skipped++; continue; }

        if (S_ISDIR(st.st_mode)) {
            if (is_skip_dir_name(name) || ign_matches(&b->ign, rel, name, true)) continue;
            int subfd = openat(dirfd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            if (subfd >= 0) {
                cgb_scan_dir(b, subfd, rel, depth + 1);
                close(subfd);
            }
            continue;
        }
        if (!S_ISREG(st.st_mode)) continue;
        if (ign_matches(&b->ign, rel, name, false)) { b->stats.files_skipped++; continue; }

        uint8_t lang = detect_lang_ext(name);
        if (lang == CG_LANG_UNKNOWN) continue;
        if (st.st_size <= 0 || (uint64_t)st.st_size > CG_MAX_FILE_BYTES) {
            b->stats.files_skipped++;
            continue;
        }

        uint64_t phash = fnv1a64(rel, strlen(rel));
        int32_t pidx = cgb_find_prev_file(b, phash, rel);

        /* Fast warm path: unchanged (mtime, size) -> zero file reads, reuse symbols & edges! */
        if (pidx >= 0) {
            const CgFileRec *oldf = &b->prev->files[pidx];
            if (oldf->mtime_sec == (int64_t)st.st_mtime && oldf->size_bytes == (uint32_t)st.st_size &&
                oldf->lang == lang) {
                uint32_t os0 = oldf->sym_start;
                uint32_t osc = oldf->sym_count;
                size_t total_e = 0;
                for (uint32_t k = 0; k < osc; k++) total_e += b->prev->syms[os0 + k].edge_count;
                CgEdgeRec *reb = total_e ? (CgEdgeRec *)malloc(total_e * sizeof(CgEdgeRec)) : NULL;
                if (!total_e || reb) {
                    size_t ep = 0;
                    for (uint32_t k = 0; k < osc; k++) {
                        const CgSymRec *os = &b->prev->syms[os0 + k];
                        for (uint32_t e = 0; e < os->edge_count; e++) {
                            CgEdgeRec er = b->prev->edges[os->edge_start + e];
                            er.from_sym = k; /* rebase to file-local symbol index */
                            reb[ep++] = er;
                        }
                    }
                    if (cgb_append_file_result(b, oldf, b->prev->syms + os0, osc, reb, ep)) {
                        b->stats.files_scanned++;
                        b->stats.files_reused++;
                    }
                    free(reb);
                    if (b->stats.truncated) break;
                    continue;
                }
            }
        }

        /* Read file safely via openat(O_NOFOLLOW), check binary NUL in first 512 bytes! */
        int ffd = openat(dirfd, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        if (ffd < 0) continue;
        struct stat fst;
        if (fstat(ffd, &fst) != 0 || !S_ISREG(fst.st_mode) ||
            fst.st_size <= 0 || (uint64_t)fst.st_size > CG_MAX_FILE_BYTES) {
            close(ffd);
            b->stats.files_skipped++;
            continue;
        }
        size_t fsz = (size_t)fst.st_size;
        char *fbuf = (char *)malloc(fsz + 1u);
        if (!fbuf) { close(ffd); continue; }
        size_t got = 0;
        while (got < fsz) {
            ssize_t r = read(ffd, fbuf + got, fsz - got);
            if (r < 0) { if (errno == EINTR) continue; break; }
            if (r == 0) break;
            got += (size_t)r;
        }
        close(ffd);
        fbuf[got] = '\0';

        /* Binary guard: reject NUL byte in first 512 bytes! */
        size_t probe = got < 512u ? got : 512u;
        if (memchr(fbuf, '\0', probe) != NULL) {
            free(fbuf);
            b->stats.files_skipped++;
            continue;
        }

        uint64_t chash = fnv1a64(fbuf, got);
        /* Secondary incremental hit: mtime changed (e.g. git checkout) but content hash identical! */
        if (pidx >= 0 && b->prev->files[pidx].content_hash == chash && b->prev->files[pidx].lang == lang) {
            CgFileRec nf = b->prev->files[pidx];
            nf.mtime_sec = (int64_t)fst.st_mtime;
            nf.size_bytes = (uint32_t)got;
            uint32_t os0 = nf.sym_start, osc = nf.sym_count;
            size_t total_e = 0;
            for (uint32_t k = 0; k < osc; k++) total_e += b->prev->syms[os0 + k].edge_count;
            CgEdgeRec *reb = total_e ? (CgEdgeRec *)malloc(total_e * sizeof(CgEdgeRec)) : NULL;
            if (!total_e || reb) {
                size_t ep = 0;
                for (uint32_t k = 0; k < osc; k++) {
                    const CgSymRec *os = &b->prev->syms[os0 + k];
                    for (uint32_t e = 0; e < os->edge_count; e++) {
                        CgEdgeRec er = b->prev->edges[os->edge_start + e];
                        er.from_sym = k;
                        reb[ep++] = er;
                    }
                }
                if (cgb_append_file_result(b, &nf, b->prev->syms + os0, osc, reb, ep)) {
                    b->stats.files_scanned++;
                    b->stats.files_reused++;
                }
                free(reb);
                free(fbuf);
                if (b->stats.truncated) break;
                continue;
            }
        }

        FileExtract fe;
        memset(&fe, 0, sizeof(fe));
        uint32_t lcnt = 1u;
        if (lang == CG_LANG_PY) extract_python(fbuf, got, &fe, &lcnt);
        else extract_brace_lang(fbuf, got, lang, &fe, &lcnt);
        free(fbuf);

        CgFileRec fr;
        memset(&fr, 0, sizeof(fr));
        fr.path_hash = phash;
        fr.content_hash = chash;
        fr.mtime_sec = (int64_t)fst.st_mtime;
        fr.size_bytes = (uint32_t)got;
        fr.line_count = lcnt;
        fr.lang = lang;
        copy_single_line_utf8(fr.path, sizeof(fr.path), rel, strlen(rel));

        if (cgb_append_file_result(b, &fr, fe.syms, fe.sym_len, fe.edges, fe.edge_len)) {
            b->stats.files_scanned++;
            b->stats.files_parsed++;
        }
        fe_free(&fe);
        if (b->stats.truncated) break;
    }
    closedir(dp);
}

/* Resolve all edges[].to_sym via O(1) symbol hash table and compute exact fan_in! */
static void cgb_resolve_edges(CgBuilder *b) {
    if (b->sym_len == 0 || b->edge_len == 0) return;
    size_t cap = 64u;
    while (cap < b->sym_len * 2u) cap <<= 1u;
    uint32_t *ht = (uint32_t *)calloc(cap, sizeof(uint32_t));
    if (!ht) return;
    size_t mask = cap - 1u;
    /* Insert non-import definitions first so calls resolve to real definitions over imports! */
    for (int pass = 0; pass < 2; pass++) {
        for (size_t i = 0; i < b->sym_len; i++) {
            bool is_imp = (b->syms[i].kind == CG_SYM_IMPORT);
            if ((pass == 0 && is_imp) || (pass == 1 && !is_imp)) continue;
            size_t s = (size_t)b->syms[i].name_hash & mask;
            while (ht[s] != 0) {
                uint32_t ex = ht[s] - 1u;
                if (b->syms[ex].name_hash == b->syms[i].name_hash) break;
                s = (s + 1u) & mask;
            }
            if (ht[s] == 0) ht[s] = (uint32_t)i + 1u;
        }
    }
    for (size_t e = 0; e < b->edge_len; e++) {
        uint64_t th = b->edges[e].to_hash;
        size_t s = (size_t)th & mask;
        uint32_t found = UINT32_MAX;
        while (ht[s] != 0) {
            uint32_t cand = ht[s] - 1u;
            if (b->syms[cand].name_hash == th) { found = cand; break; }
            s = (s + 1u) & mask;
        }
        b->edges[e].to_sym = found;
        if (found != UINT32_MAX && found != b->edges[e].from_sym) {
            b->syms[found].fan_in++;
        }
    }
    free(ht);
}

/* ---- v2 Compact Inverted Trigram Index (38^3 = 54,872 direct O(1) buckets) ---- */

static inline uint32_t cg_tri_code(unsigned char c) {
    if (c >= 'a' && c <= 'z') return (uint32_t)(c - 'a' + 1u);
    if (c >= 'A' && c <= 'Z') return (uint32_t)(c - 'A' + 1u);
    if (c >= '0' && c <= '9') return (uint32_t)(c - '0' + 27u);
    if (c == '_') return 37u;
    return 0u;
}

_Static_assert(sizeof(((CgSymRec *)0)->name) <= 64u, "CgSymRec.name exceeds cg_extract_trigrams cap");

static inline unsigned char cg_ascii_lower(unsigned char c) {
    return (c >= 'A' && c <= 'Z') ? (unsigned char)(c + ('a' - 'A')) : c;
}

static inline unsigned char cg_ascii_upper(unsigned char c) {
    return (c >= 'a' && c <= 'z') ? (unsigned char)(c - ('a' - 'A')) : c;
}

static int cg_ascii_strcasecmp(const char *a, const char *b) {
    for (;;) {
        unsigned char ca = cg_ascii_lower((unsigned char)*a++);
        unsigned char cb = cg_ascii_lower((unsigned char)*b++);
        if (ca != cb || ca == 0u) return (int)ca - (int)cb;
    }
}

static size_t cg_extract_trigrams(const char *s, size_t len, uint16_t out[64]) {
    if (!s || len < 3u) return 0u;
    if (len > 64u) len = 64u;
    size_t n = 0;
    for (size_t i = 0; i + 2u < len; i++) {
        uint32_t c0 = cg_tri_code((unsigned char)s[i]);
        uint32_t c1 = cg_tri_code((unsigned char)s[i + 1u]);
        uint32_t c2 = cg_tri_code((unsigned char)s[i + 2u]);
        uint16_t tid = (uint16_t)((c0 * CG_TRI_ALPHA + c1) * CG_TRI_ALPHA + c2);
        bool dup = false;
        for (size_t k = 0; k < n; k++) {
            if (out[k] == tid) { dup = true; break; }
        }
        if (!dup && n < 64u) out[n++] = tid;
    }
    return n;
}

/* Two-pass O(postings) counting-sort trigram builder: produces strictly ascending postings per bucket.
 * Falls back gracefully to tri_cnt=0 if empty, OOM, or exceeding CG_MAX_TRI_POSTINGS. */
static void cgb_build_trigrams(const CgSymRec *syms, size_t n_syms,
                               uint32_t **tri_off_out, uint32_t **tri_post_out,
                               uint32_t *tri_cnt_out) {
    *tri_off_out = NULL;
    *tri_post_out = NULL;
    *tri_cnt_out = 0;
    if (!syms || n_syms == 0) return;

    uint32_t *tri_off = (uint32_t *)calloc(CG_TRI_BUCKETS + 1u, sizeof(uint32_t));
    if (!tri_off) return;

    uint64_t total_p = 0;
    uint16_t tris[64];
    for (size_t i = 0; i < n_syms; i++) {
        size_t nt = cg_extract_trigrams(syms[i].name, strlen(syms[i].name), tris);
        total_p += nt;
        if (total_p > CG_MAX_TRI_POSTINGS) {
            free(tri_off);
            return;
        }
        for (size_t t = 0; t < nt; t++) tri_off[(uint32_t)tris[t] + 1u]++;
    }
    if (total_p == 0) {
        free(tri_off);
        return;
    }
    for (uint32_t b = 1u; b <= CG_TRI_BUCKETS; b++) tri_off[b] += tri_off[b - 1u];

    uint32_t *tri_post = (uint32_t *)malloc((size_t)total_p * sizeof(uint32_t));
    uint32_t *wpos = (uint32_t *)malloc(CG_TRI_BUCKETS * sizeof(uint32_t));
    if (!tri_post || !wpos) {
        free(tri_post);
        free(wpos);
        free(tri_off);
        return;
    }
    memcpy(wpos, tri_off, CG_TRI_BUCKETS * sizeof(uint32_t));
    for (size_t i = 0; i < n_syms; i++) {
        size_t nt = cg_extract_trigrams(syms[i].name, strlen(syms[i].name), tris);
        for (size_t t = 0; t < nt; t++) {
            tri_post[wpos[tris[t]]++] = (uint32_t)i;
        }
    }
    free(wpos);
    *tri_off_out = tri_off;
    *tri_post_out = tri_post;
    *tri_cnt_out = (uint32_t)total_p;
}

static bool write_all_stream(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, p + off, len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        off += (size_t)w;
    }
    return true;
}

/* Stream header + files + syms + edges + optional v2 trigram index directly to atomic temp file (-50% Peak RAM). */
static bool write_graph_sections_atomic(const char *store_dir, const CgHeader *h,
                                        const CgFileRec *files, size_t n_files,
                                        const CgSymRec *syms, size_t n_syms,
                                        const CgEdgeRec *edges, size_t n_edges,
                                        size_t tri_pad_bytes,
                                        const uint32_t *tri_off, const uint32_t *tri_post,
                                        uint32_t tri_cnt) {
    int sfd = open_store_dir_nofollow(store_dir, true);
    if (sfd < 0) return false;
    struct stat st;
    if (fstatat(sfd, "graph.idx", &st, AT_SYMLINK_NOFOLLOW) == 0 && !S_ISREG(st.st_mode)) {
        close(sfd);
        return false;
    }
    char rnd[17];
    if (!random_hex_token(rnd, 6u)) snprintf(rnd, sizeof(rnd), "%lu", (unsigned long)getpid());
    char tmp[64];
    snprintf(tmp, sizeof(tmp), ".tmp_cg_%s", rnd);
    int fd = openat(sfd, tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) { close(sfd); return false; }
    (void)fchmod(fd, 0600);
    static const uint8_t zeros[8] = {0};
    bool ok = write_all_stream(fd, h, sizeof(*h)) &&
              (n_files == 0 || write_all_stream(fd, files, n_files * sizeof(CgFileRec))) &&
              (n_syms  == 0 || write_all_stream(fd, syms,  n_syms  * sizeof(CgSymRec))) &&
              (n_edges == 0 || write_all_stream(fd, edges, n_edges * sizeof(CgEdgeRec))) &&
              (tri_cnt == 0 || (
                  (tri_pad_bytes == 0 || write_all_stream(fd, zeros, tri_pad_bytes)) &&
                  write_all_stream(fd, tri_off, (CG_TRI_BUCKETS + 1u) * sizeof(uint32_t)) &&
                  write_all_stream(fd, tri_post, (size_t)tri_cnt * sizeof(uint32_t))
              )) &&
              (fsync(fd) == 0);
    close(fd);
    if (!ok || renameat(sfd, tmp, sfd, "graph.idx") != 0) {
        (void)unlinkat(sfd, tmp, 0);
        close(sfd);
        return false;
    }
    close(sfd);
    return true;
}

bool codegraph_build(CodeGraph *cg, const char *repo_dir, const char *store_dir,
                     bool read_only, volatile sig_atomic_t *cancel_flag,
                     CgBuildStats *stats_out, char *err_out, size_t err_cap) {
    uint64_t t0 = now_mono_ns();
    const char *rdir = (repo_dir && repo_dir[0]) ? repo_dir : ".";
    int root_fd = open(rdir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (root_fd < 0) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "cannot open repo directory '%s'", rdir);
        return false;
    }

    CodeGraph prev;
    codegraph_init(&prev);
    bool had_prev = (store_dir && store_dir[0]) ? codegraph_open(&prev, store_dir) : false;

    CgBuilder b;
    memset(&b, 0, sizeof(b));
    b.cancel = cancel_flag;
    b.stats.incremental = had_prev;
    ign_load(&b.ign, root_fd);
    if (had_prev) (void)cgb_build_prev_map(&b, &prev);

    cgb_scan_dir(&b, root_fd, "", 0);
    close(root_fd);
    codegraph_close(&prev);

    if (cancel_flag_is_set(cancel_flag)) {
        cgb_free(&b);
        if (err_out && err_cap) snprintf(err_out, err_cap, "codegraph build cancelled");
        return false;
    }

    cgb_resolve_edges(&b);

    uint32_t *tri_off = NULL, *tri_post = NULL;
    uint32_t  tri_cnt = 0;
    cgb_build_trigrams(b.syms, b.sym_len, &tri_off, &tri_post, &tri_cnt);

    uint64_t foff   = sizeof(CgHeader);
    uint64_t soff   = foff + (uint64_t)b.file_len * (uint64_t)sizeof(CgFileRec);
    uint64_t eoff   = soff + (uint64_t)b.sym_len  * (uint64_t)sizeof(CgSymRec);
    uint64_t ebytes = (uint64_t)b.edge_len * (uint64_t)sizeof(CgEdgeRec);
    uint64_t eend   = eoff + ebytes;
    uint64_t tri_dir_off = (eend + 7ULL) & ~7ULL;
    size_t   tri_pad = (size_t)(tri_dir_off - eend);
    uint64_t tot = tri_cnt > 0
        ? (tri_dir_off + (uint64_t)(CG_TRI_BUCKETS + 1u) * sizeof(uint32_t) + (uint64_t)tri_cnt * sizeof(uint32_t))
        : eend;

    CgHeader h;
    memset(&h, 0, sizeof(h));
    h.magic          = CG_IDX_MAGIC;
    h.version        = CG_IDX_VERSION;
    h.file_count     = (uint32_t)b.file_len;
    h.sym_count      = (uint32_t)b.sym_len;
    h.edge_count     = (uint32_t)b.edge_len;
    h.flags          = b.stats.truncated ? CG_HDR_FLAG_TRUNCATED : 0u;
    h.tri_post_count = tri_cnt;
    h.files_off      = foff;
    h.syms_off       = soff;
    h.edges_off      = eoff;
    h.built_ts       = now_unix_sec();

    b.stats.sym_count = h.sym_count;
    b.stats.edge_count = h.edge_count;

    codegraph_close(cg);
    if (!read_only && store_dir && store_dir[0]) {
        bool wrote = write_graph_sections_atomic(store_dir, &h,
                                                 b.files, b.file_len,
                                                 b.syms,  b.sym_len,
                                                 b.edges, b.edge_len,
                                                 tri_pad, tri_off, tri_post, tri_cnt);
        b.stats.dt_ms = (now_mono_ns() - t0) / 1000000ULL;
        if (stats_out) *stats_out = b.stats;
        free(tri_off);
        free(tri_post);
        cgb_free(&b);
        if (!wrote) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "failed writing %s/graph.idx safely", store_dir);
            return false;
        }
        if (!codegraph_open(cg, store_dir)) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "failed reopening %s/graph.idx", store_dir);
            return false;
        }
        return true;
    }

    uint8_t *img = (uint8_t *)calloc(1u, (size_t)tot);
    if (!img) {
        free(tri_off);
        free(tri_post);
        cgb_free(&b);
        if (err_out && err_cap) snprintf(err_out, err_cap, "out of memory serializing codegraph");
        return false;
    }
    memcpy(img, &h, sizeof(h));
    if (b.file_len) memcpy(img + foff, b.files, b.file_len * sizeof(CgFileRec));
    if (b.sym_len)  memcpy(img + soff, b.syms,  b.sym_len  * sizeof(CgSymRec));
    if (b.edge_len) memcpy(img + eoff, b.edges, b.edge_len * sizeof(CgEdgeRec));
    if (tri_cnt > 0) {
        uint64_t tri_post_off = tri_dir_off + (uint64_t)(CG_TRI_BUCKETS + 1u) * sizeof(uint32_t);
        memcpy(img + tri_dir_off, tri_off, (CG_TRI_BUCKETS + 1u) * sizeof(uint32_t));
        memcpy(img + tri_post_off, tri_post, (size_t)tri_cnt * sizeof(uint32_t));
    }
    free(tri_off);
    free(tri_post);
    b.stats.dt_ms = (now_mono_ns() - t0) / 1000000ULL;
    if (stats_out) *stats_out = b.stats;
    cgb_free(&b);

    /* Read-only / in-memory mode: validate & serve directly from heap_buf with ZERO disk writes! */
    const CgHeader *vh = NULL;
    const CgFileRec *vf = NULL;
    const CgSymRec *vs = NULL;
    const CgEdgeRec *ve = NULL;
    const uint32_t *vto = NULL;
    const uint32_t *vtp = NULL;
    if (!cg_validate_image(img, (size_t)tot, &vh, &vf, &vs, &ve, &vto, &vtp)) {
        free(img);
        return false;
    }
    cg->heap_buf = img;
    cg->heap_bytes = (size_t)tot;
    cg->hdr = vh;
    cg->files = vf;
    cg->syms = vs;
    cg->edges = ve;
    cg->tri_off = vto;
    cg->tri_post = vtp;
    return true;
}

bool codegraph_ensure(CodeGraph *cg, const char *repo_dir, const char *store_dir,
                      bool read_only, volatile sig_atomic_t *cancel_flag,
                      char *err_out, size_t err_cap) {
    if (store_dir && store_dir[0] && codegraph_open(cg, store_dir)) return true;
    return codegraph_build(cg, repo_dir, store_dir, read_only, cancel_flag, NULL, err_out, err_cap);
}

/* ---- Query Operations (graph_find, graph_refs, graph_map, Desktop JSON) ---- */

static inline bool fast_ci_substr(const char *hay, const char *ndl_lo, size_t nlen,
                                  unsigned char c0l, unsigned char c0u) {
    if (nlen == 0) return true;
    for (const unsigned char *p = (const unsigned char *)hay; *p; p++) {
        if (*p == c0l || *p == c0u) {
            size_t j = 1u;
            while (j < nlen && p[j]) {
                unsigned char ch = p[j];
                if (ch >= 'A' && ch <= 'Z') ch = (unsigned char)(ch + 32u);
                if (ch != (unsigned char)ndl_lo[j]) break;
                j++;
            }
            if (j == nlen) return true;
        }
    }
    return false;
}

static inline bool fast_ci_prefix(const char *hay, const char *ndl_lo, size_t nlen) {
    for (size_t j = 0; j < nlen; j++) {
        unsigned char ch = (unsigned char)hay[j];
        if (!ch) return false;
        if (ch >= 'A' && ch <= 'Z') ch = (unsigned char)(ch + 32u);
        if (ch != (unsigned char)ndl_lo[j]) return false;
    }
    return true;
}

typedef struct {
    uint32_t idx;
    int64_t  score;
} RankedSym;

static int cmp_ranked_desc(const void *a, const void *b) {
    const RankedSym *ra = (const RankedSym *)a;
    const RankedSym *rb = (const RankedSym *)b;
    if (rb->score != ra->score) return (rb->score > ra->score) ? 1 : -1;
    return (ra->idx < rb->idx) ? -1 : (ra->idx > rb->idx ? 1 : 0);
}

typedef struct {
    uint32_t start;
    uint32_t len;
} TriSpan;

static bool sorted_u32_contains(const uint32_t *arr, size_t n, uint32_t val) {
    size_t lo = 0, hi = n;
    while (lo < hi) {
        size_t mid = lo + ((hi - lo) >> 1u);
        uint32_t v = arr[mid];
        if (v < val) lo = mid + 1u;
        else if (v > val) hi = mid;
        else return true;
    }
    return false;
}

static size_t intersect_sorted_u32(const uint32_t *a, size_t na,
                                   const uint32_t *b, size_t nb,
                                   uint32_t *out) {
    size_t n = 0;
    if (nb >= na * 8u) {
        for (size_t i = 0; i < na; i++) {
            if (sorted_u32_contains(b, nb, a[i])) out[n++] = a[i];
        }
        return n;
    }
    size_t ia = 0, ib = 0;
    while (ia < na && ib < nb) {
        uint32_t va = a[ia], vb = b[ib];
        if (va == vb) { out[n++] = va; ia++; ib++; }
        else if (va < vb) ia++;
        else ib++;
    }
    return n;
}

/* Intersect rarest trigram posting lists to obtain an exact ascending superset of matching symbol indices.
 * Returns true when trigram lookup succeeded (direct_out or alloc_out holds count_out sorted sym indices);
 * returns false when caller should fall back to linear scan (qll < 3, no trigram index, or OOM). */
static bool cg_tri_candidates(const CodeGraph *cg, const char *qlow, size_t qll,
                              const uint32_t **direct_out, uint32_t **alloc_out,
                              size_t *count_out) {
    *direct_out = NULL;
    *alloc_out = NULL;
    *count_out = 0;
    if (!cg || !cg->tri_off || !cg->tri_post || qll < 3u) return false;

    uint16_t qtris[64];
    size_t nq = cg_extract_trigrams(qlow, qll, qtris);
    if (nq == 0) return false;

    TriSpan spans[64];
    for (size_t i = 0; i < nq; i++) {
        uint32_t s = cg->tri_off[qtris[i]];
        uint32_t e = cg->tri_off[(uint32_t)qtris[i] + 1u];
        uint32_t len = e - s;
        if (len == 0) return true; /* 0 hits guaranteed in O(1)! */
        spans[i] = (TriSpan){ .start = s, .len = len };
    }
    /* Insertion-sort spans by posting list length ascending (intersect rarest trigrams first). */
    for (size_t i = 1u; i < nq; i++) {
        TriSpan cur = spans[i];
        size_t j = i;
        while (j > 0 && spans[j - 1u].len > cur.len) {
            spans[j] = spans[j - 1u];
            j--;
        }
        spans[j] = cur;
    }

    if (nq == 1u) {
        *direct_out = cg->tri_post + spans[0].start;
        *count_out = spans[0].len;
        return true;
    }

    uint32_t *cand = (uint32_t *)malloc((size_t)spans[0].len * sizeof(uint32_t));
    if (!cand) return false;
    size_t clen = intersect_sorted_u32(cg->tri_post + spans[0].start, spans[0].len,
                                       cg->tri_post + spans[1].start, spans[1].len,
                                       cand);
    for (size_t t = 2u; t < nq && clen > 16u; t++) {
        clen = intersect_sorted_u32(cand, clen,
                                    cg->tri_post + spans[t].start, spans[t].len,
                                    cand);
    }
    *alloc_out = cand;
    *count_out = clen;
    return true;
}

static inline void cg_find_consider(const CodeGraph *cg, uint32_t i,
                                    uint8_t kf, size_t qlen, uint64_t qh,
                                    const char *qlow, size_t qll,
                                    unsigned char c0l, unsigned char c0u,
                                    RankedSym *top, size_t *ntop_io, size_t limit) {
    const CgSymRec *s = &cg->syms[i];
    if (kf && s->kind != kf) return;
    if (!kf && s->kind == CG_SYM_IMPORT && qlen) return;
    int64_t sc = 0;
    if (!qlen) {
        sc = 10LL + (int64_t)s->fan_in;
    } else if (s->name_hash == qh && fast_ci_prefix(s->name, qlow, qll) && s->name[qll] == '\0') {
        sc = 10000LL + (int64_t)s->fan_in * 10LL;
    } else if (((unsigned char)s->name[0] == c0l || (unsigned char)s->name[0] == c0u) &&
               fast_ci_prefix(s->name, qlow, qll)) {
        sc = 5000LL + (int64_t)s->fan_in * 5LL;
    } else if (fast_ci_substr(s->name, qlow, qll, c0l, c0u)) {
        sc = 1000LL + (int64_t)s->fan_in * 2LL;
    } else {
        return;
    }
    size_t ntop = *ntop_io;
    if (ntop < limit) {
        top[ntop++] = (RankedSym){ .idx = i, .score = sc };
        *ntop_io = ntop;
    } else {
        size_t min_i = 0;
        for (size_t k = 1u; k < ntop; k++) {
            if (top[k].score < top[min_i].score) min_i = k;
        }
        if (sc > top[min_i].score) top[min_i] = (RankedSym){ .idx = i, .score = sc };
    }
}

bool codegraph_find(const CodeGraph *cg, const char *symbol, const char *kind_filter,
                    size_t limit, bool as_json, Buf *out) {
    if (!cg || !cg->hdr || !out) return false;
    if (!symbol) symbol = "";
    size_t qlen = strlen(symbol);
    char clean_sym[128];
    web_sanitize_line(symbol, qlen, clean_sym, sizeof(clean_sym));
    if (limit == 0) limit = 20u;
    if (limit > 100u) limit = 100u;
    uint8_t kf = cg_sym_kind_from_str(kind_filter);
    uint64_t qh = qlen ? fnv1a64_lower(symbol, qlen) : 0;
    char qlow[128];
    size_t qll = qlen < sizeof(qlow) - 1u ? qlen : sizeof(qlow) - 1u;
    for (size_t i = 0; i < qll; i++) qlow[i] = (char)cg_ascii_lower((unsigned char)symbol[i]);
    qlow[qll] = '\0';
    unsigned char c0l = qll ? (unsigned char)qlow[0] : 0u;
    unsigned char c0u = qll ? cg_ascii_upper(c0l) : 0u;
    bool impossible = (qlen >= sizeof(cg->syms[0].name));

    RankedSym top[100];
    size_t ntop = 0;
    if (!impossible) {
        const uint32_t *direct_cands = NULL;
        uint32_t *alloc_cands = NULL;
        size_t ncands = 0;
        if (qll >= 3u && cg_tri_candidates(cg, qlow, qll, &direct_cands, &alloc_cands, &ncands)) {
            const uint32_t *cands = direct_cands ? direct_cands : alloc_cands;
            for (size_t c = 0; c < ncands; c++) {
                cg_find_consider(cg, cands[c], kf, qlen, qh, qlow, qll, c0l, c0u, top, &ntop, limit);
            }
            free(alloc_cands);
        } else {
            for (uint32_t i = 0; i < cg->hdr->sym_count; i++) {
                cg_find_consider(cg, i, kf, qlen, qh, qlow, qll, c0l, c0u, top, &ntop, limit);
            }
        }
    }
    if (ntop > 1u) qsort(top, ntop, sizeof(RankedSym), cmp_ranked_desc);

    if (as_json) {
        buf_append_ch(out, '[');
        for (size_t i = 0; i < ntop; i++) {
            const CgSymRec *s = &cg->syms[top[i].idx];
            const CgFileRec *f = &cg->files[s->file_idx];
            if (i > 0) buf_append_ch(out, ',');
            buf_append_str(out, "{\"name\":");
            buf_append_json_str(out, s->name, strlen(s->name));
            buf_append_str(out, ",\"kind\":");
            buf_append_json_str(out, cg_sym_kind_str(s->kind), strlen(cg_sym_kind_str(s->kind)));
            buf_append_str(out, ",\"path\":");
            buf_append_json_str(out, f->path, strlen(f->path));
            buf_append_f(out, ",\"line_start\":%u,\"line_end\":%u,\"fan_in\":%u,\"calls\":%u}",
                         s->line_start, s->line_end, s->fan_in, s->edge_count);
        }
        buf_append_ch(out, ']');
        return true;
    }

    if (ntop == 0) {
        buf_append_f(out, "(no symbols matching '%s' in %u files / %u symbols)\n",
                     clean_sym, cg->hdr->file_count, cg->hdr->sym_count);
        return true;
    }
    for (size_t i = 0; i < ntop; i++) {
        const CgSymRec *s = &cg->syms[top[i].idx];
        const CgFileRec *f = &cg->files[s->file_idx];
        buf_append_f(out, "  %-6s %-28s %s:%u-%u  (in=%u out=%u)\n",
                     cg_sym_kind_str(s->kind), s->name, f->path,
                     s->line_start, s->line_end, s->fan_in, s->edge_count);
    }
    return true;
}

bool codegraph_refs(const CodeGraph *cg, const char *symbol, int depth,
                    bool as_json, Buf *out) {
    if (!cg || !cg->hdr || !symbol || !symbol[0] || !out) return false;
    if (depth < 1) depth = 1;
    if (depth > 2) depth = 2;

    size_t slen = strlen(symbol);
    uint64_t qh = fnv1a64_lower(symbol, slen);
    uint32_t target = UINT32_MAX;
    if (slen < sizeof(cg->syms[0].name)) {
        char qlow[128];
        for (size_t k = 0; k < slen; k++) qlow[k] = (char)cg_ascii_lower((unsigned char)symbol[k]);
        qlow[slen] = '\0';
        unsigned char c0l = (unsigned char)qlow[0];
        unsigned char c0u = cg_ascii_upper(c0l);

        const uint32_t *direct_cands = NULL;
        uint32_t *alloc_cands = NULL;
        size_t ncands = 0;
        if (slen >= 3u && cg_tri_candidates(cg, qlow, slen, &direct_cands, &alloc_cands, &ncands)) {
            const uint32_t *cands = direct_cands ? direct_cands : alloc_cands;
            for (size_t c = 0; c < ncands; c++) {
                uint32_t i = cands[c];
                if (cg->syms[i].kind == CG_SYM_IMPORT) continue;
                if (cg->syms[i].name_hash == qh && cg_ascii_strcasecmp(cg->syms[i].name, symbol) == 0) {
                    target = i;
                    break;
                }
            }
            if (target == UINT32_MAX) {
                for (size_t c = 0; c < ncands; c++) {
                    uint32_t i = cands[c];
                    if (cg->syms[i].kind == CG_SYM_IMPORT) continue;
                    if (fast_ci_substr(cg->syms[i].name, qlow, slen, c0l, c0u)) { target = i; break; }
                }
            }
            free(alloc_cands);
        } else {
            for (uint32_t i = 0; i < cg->hdr->sym_count; i++) {
                if (cg->syms[i].kind == CG_SYM_IMPORT) continue;
                if (cg->syms[i].name_hash == qh && cg_ascii_strcasecmp(cg->syms[i].name, symbol) == 0) {
                    target = i;
                    break;
                }
            }
            if (target == UINT32_MAX) {
                for (uint32_t i = 0; i < cg->hdr->sym_count; i++) {
                    if (cg->syms[i].kind == CG_SYM_IMPORT) continue;
                    if (fast_ci_substr(cg->syms[i].name, qlow, slen, c0l, c0u)) { target = i; break; }
                }
            }
        }
    }
    if (target == UINT32_MAX) {
        char clean_sym[128];
        web_sanitize_line(symbol, strlen(symbol), clean_sym, sizeof(clean_sym));
        if (as_json) buf_append_str(out, "{\"found\":false}");
        else buf_append_f(out, "(symbol '%s' not found in codegraph)\n", clean_sym);
        return true;
    }

    const CgSymRec *ts = &cg->syms[target];
    const CgFileRec *tf = &cg->files[ts->file_idx];

    /* Collect incoming callers (depth 1, and optional depth 2 callers-of-callers!) */
    uint32_t callers1[64], callers2[64];
    uint32_t caller1_lines[64];
    size_t nc1 = 0, nc2 = 0;
    for (uint32_t e = 0; e < cg->hdr->edge_count && nc1 < 64u; e++) {
        const CgEdgeRec *er = &cg->edges[e];
        if (er->to_sym == target && er->from_sym != target) {
            callers1[nc1] = er->from_sym;
            caller1_lines[nc1] = er->line;
            nc1++;
        }
    }
    if (depth >= 2 && nc1 > 0) {
        for (uint32_t e = 0; e < cg->hdr->edge_count && nc2 < 64u; e++) {
            const CgEdgeRec *er = &cg->edges[e];
            for (size_t k = 0; k < nc1; k++) {
                if (er->to_sym == callers1[k] && er->from_sym != target && er->from_sym != callers1[k]) {
                    bool dup = false;
                    for (size_t j = 0; j < nc2; j++) if (callers2[j] == er->from_sym) { dup = true; break; }
                    if (!dup) callers2[nc2++] = er->from_sym;
                    break;
                }
            }
        }
    }

    /* Count unique files in blast radius */
    uint32_t bfiles[128];
    size_t nbf = 0;
    bfiles[nbf++] = ts->file_idx;
    for (size_t i = 0; i < nc1 && nbf < 128u; i++) {
        uint32_t fi = cg->syms[callers1[i]].file_idx;
        bool d = false;
        for (size_t j = 0; j < nbf; j++) if (bfiles[j] == fi) { d = true; break; }
        if (!d) bfiles[nbf++] = fi;
    }
    for (size_t i = 0; i < nc2 && nbf < 128u; i++) {
        uint32_t fi = cg->syms[callers2[i]].file_idx;
        bool d = false;
        for (size_t j = 0; j < nbf; j++) if (bfiles[j] == fi) { d = true; break; }
        if (!d) bfiles[nbf++] = fi;
    }

    if (as_json) {
        buf_append_str(out, "{\"found\":true,\"symbol\":");
        buf_append_json_str(out, ts->name, strlen(ts->name));
        buf_append_str(out, ",\"path\":");
        buf_append_json_str(out, tf->path, strlen(tf->path));
        buf_append_f(out, ",\"line_start\":%u,\"line_end\":%u,\"blast_files\":%zu,\"callers\":[",
                     ts->line_start, ts->line_end, nbf);
        for (size_t i = 0; i < nc1; i++) {
            const CgSymRec *cs = &cg->syms[callers1[i]];
            if (i > 0) buf_append_ch(out, ',');
            buf_append_str(out, "{\"name\":");
            buf_append_json_str(out, cs->name, strlen(cs->name));
            buf_append_str(out, ",\"path\":");
            buf_append_json_str(out, cg->files[cs->file_idx].path, strlen(cg->files[cs->file_idx].path));
            buf_append_f(out, ",\"line\":%u}", caller1_lines[i]);
        }
        buf_append_str(out, "],\"callees\":[");
        size_t o_n = 0;
        for (uint32_t e = 0; e < ts->edge_count && o_n < 48u; e++) {
            const CgEdgeRec *er = &cg->edges[ts->edge_start + e];
            if (er->to_sym == UINT32_MAX) continue;
            const CgSymRec *ds = &cg->syms[er->to_sym];
            if (o_n > 0) buf_append_ch(out, ',');
            buf_append_str(out, "{\"name\":");
            buf_append_json_str(out, ds->name, strlen(ds->name));
            buf_append_str(out, ",\"path\":");
            buf_append_json_str(out, cg->files[ds->file_idx].path, strlen(cg->files[ds->file_idx].path));
            buf_append_f(out, ",\"line\":%u}", ds->line_start);
            o_n++;
        }
        buf_append_str(out, "]}");
        return true;
    }

    buf_append_f(out, "Symbol: %s (%s) @ %s:%u-%u · fan_in=%u · blast_radius=%zu file(s)\n",
                 ts->name, cg_sym_kind_str(ts->kind), tf->path,
                 ts->line_start, ts->line_end, ts->fan_in, nbf);
    buf_append_f(out, "Callers (%zu):\n", nc1);
    for (size_t i = 0; i < nc1 && i < 25u; i++) {
        const CgSymRec *cs = &cg->syms[callers1[i]];
        buf_append_f(out, "  <- %-26s %s:%u\n", cs->name, cg->files[cs->file_idx].path, caller1_lines[i]);
    }
    if (nc2 > 0) {
        buf_append_f(out, "Indirect depth-2 callers (%zu):\n", nc2);
        for (size_t i = 0; i < nc2 && i < 15u; i++) {
            const CgSymRec *cs = &cg->syms[callers2[i]];
            buf_append_f(out, "  <<- %-25s %s:%u\n", cs->name, cg->files[cs->file_idx].path, cs->line_start);
        }
    }
    size_t shown_out = 0;
    buf_append_str(out, "Callees:\n");
    for (uint32_t e = 0; e < ts->edge_count && shown_out < 25u; e++) {
        const CgEdgeRec *er = &cg->edges[ts->edge_start + e];
        if (er->to_sym == UINT32_MAX) continue;
        const CgSymRec *ds = &cg->syms[er->to_sym];
        buf_append_f(out, "  -> %-26s %s:%u\n", ds->name, cg->files[ds->file_idx].path, ds->line_start);
        shown_out++;
    }
    if (shown_out == 0) buf_append_str(out, "  (none resolved in repo)\n");
    return true;
}

bool codegraph_map(const CodeGraph *cg, const char *dir_filter, size_t budget_tokens,
                   bool as_json, Buf *out) {
    if (!cg || !cg->hdr || !out) return false;
    if (budget_tokens == 0) budget_tokens = 1500u;
    if (budget_tokens > 4000u) budget_tokens = 4000u;
    size_t max_bytes = budget_tokens * 3u;
    size_t dlen = (dir_filter && dir_filter[0]) ? strlen(dir_filter) : 0u;

    RankedSym hubs[80];
    size_t nhubs = 0;
    uint32_t matched_files = 0;
    for (uint32_t fi = 0; fi < cg->hdr->file_count; fi++) {
        if (dlen && strncmp(cg->files[fi].path, dir_filter, dlen) != 0) continue;
        matched_files++;
        for (uint32_t k = 0; k < cg->files[fi].sym_count; k++) {
            uint32_t si = cg->files[fi].sym_start + k;
            const CgSymRec *s = &cg->syms[si];
            if (s->kind == CG_SYM_IMPORT) continue;
            int64_t sc = (int64_t)s->fan_in * 4LL + (int64_t)s->edge_count;
            if (nhubs < 80u) {
                hubs[nhubs++] = (RankedSym){ .idx = si, .score = sc };
            } else {
                size_t min_i = 0;
                for (size_t j = 1u; j < nhubs; j++) if (hubs[j].score < hubs[min_i].score) min_i = j;
                if (sc > hubs[min_i].score) hubs[min_i] = (RankedSym){ .idx = si, .score = sc };
            }
        }
    }
    if (nhubs > 1u) qsort(hubs, nhubs, sizeof(RankedSym), cmp_ranked_desc);

    if (as_json) {
        return codegraph_export_canvas_json(cg, dir_filter, 48u, out);
    }

    char clean_dir[160];
    clean_dir[0] = '\0';
    if (dlen) web_sanitize_line(dir_filter, dlen, clean_dir, sizeof(clean_dir));
    size_t start_len = out->len;
    buf_append_f(out, "CodeGraph map (%u files, %u symbols, %u edges%s%s):\n",
                 matched_files, cg->hdr->sym_count, cg->hdr->edge_count,
                 clean_dir[0] ? ", dir=" : "", clean_dir[0] ? clean_dir : "");
    for (size_t i = 0; i < nhubs; i++) {
        if (out->len - start_len + 120u > max_bytes) break;
        const CgSymRec *s = &cg->syms[hubs[i].idx];
        const CgFileRec *f = &cg->files[s->file_idx];
        buf_append_f(out, "  [%2u in / %2u out] %-6s %-26s %s:%u-%u\n",
                     s->fan_in, s->edge_count, cg_sym_kind_str(s->kind),
                     s->name, f->path, s->line_start, s->line_end);
    }
    return true;
}

bool codegraph_export_canvas_json(const CodeGraph *cg, const char *dir_filter,
                                  size_t max_nodes, Buf *out) {
    if (!cg || !cg->hdr || !out) return false;
    if (max_nodes == 0 || max_nodes > 120u) max_nodes = 60u;
    size_t dlen = (dir_filter && dir_filter[0]) ? strlen(dir_filter) : 0u;

    RankedSym hubs[120];
    size_t nhubs = 0;
    for (uint32_t fi = 0; fi < cg->hdr->file_count; fi++) {
        if (dlen && strncmp(cg->files[fi].path, dir_filter, dlen) != 0) continue;
        for (uint32_t k = 0; k < cg->files[fi].sym_count; k++) {
            uint32_t si = cg->files[fi].sym_start + k;
            const CgSymRec *s = &cg->syms[si];
            if (s->kind == CG_SYM_IMPORT) continue;
            int64_t sc = (int64_t)s->fan_in * 4LL + (int64_t)s->edge_count;
            if (nhubs < max_nodes) {
                hubs[nhubs++] = (RankedSym){ .idx = si, .score = sc };
            } else {
                size_t mi = 0;
                for (size_t j = 1u; j < nhubs; j++) if (hubs[j].score < hubs[mi].score) mi = j;
                if (sc > hubs[mi].score) hubs[mi] = (RankedSym){ .idx = si, .score = sc };
            }
        }
    }
    if (nhubs > 1u) qsort(hubs, nhubs, sizeof(RankedSym), cmp_ranked_desc);

    buf_append_f(out, "{\"files\":%u,\"symbols\":%u,\"edges_total\":%u,\"nodes\":[",
                 cg->hdr->file_count, cg->hdr->sym_count, cg->hdr->edge_count);
    for (size_t i = 0; i < nhubs; i++) {
        const CgSymRec *s = &cg->syms[hubs[i].idx];
        const CgFileRec *f = &cg->files[s->file_idx];
        if (i > 0) buf_append_ch(out, ',');
        buf_append_f(out, "{\"id\":%u,\"name\":", hubs[i].idx);
        buf_append_json_str(out, s->name, strlen(s->name));
        buf_append_str(out, ",\"kind\":");
        buf_append_json_str(out, cg_sym_kind_str(s->kind), strlen(cg_sym_kind_str(s->kind)));
        buf_append_str(out, ",\"path\":");
        buf_append_json_str(out, f->path, strlen(f->path));
        buf_append_f(out, ",\"line\":%u,\"fan_in\":%u,\"fan_out\":%u}",
                     s->line_start, s->fan_in, s->edge_count);
    }
    buf_append_str(out, "],\"edges\":[");
    size_t ecnt = 0;
    for (size_t i = 0; i < nhubs && ecnt < 240u; i++) {
        const CgSymRec *s = &cg->syms[hubs[i].idx];
        for (uint32_t e = 0; e < s->edge_count && ecnt < 240u; e++) {
            uint32_t dst = cg->edges[s->edge_start + e].to_sym;
            if (dst == UINT32_MAX || dst == hubs[i].idx) continue;
            bool in_set = false;
            for (size_t j = 0; j < nhubs; j++) {
                if (hubs[j].idx == dst) { in_set = true; break; }
            }
            if (!in_set) continue;
            if (ecnt > 0) buf_append_ch(out, ',');
            buf_append_f(out, "{\"from\":%u,\"to\":%u}", hubs[i].idx, dst);
            ecnt++;
        }
    }
    buf_append_str(out, "]}");
    return true;
}

void codegraph_tool_execute(const char *repo_dir, const char *store_dir,
                            bool read_only, const char *tool_name,
                            const char *args_json, size_t args_len,
                            Store *store, const CompactCfg *ccfg,
                            volatile sig_atomic_t *cancel_flag,
                            Buf *out, uint64_t *blob_id_out, bool *is_err_out) {
    *is_err_out = false;
    if (blob_id_out) *blob_id_out = 0;
    Arena a;
    arena_init(&a, 8192u);
    const JsonVal *v = json_parse(args_json && args_len ? args_json : "{}",
                                  args_json && args_len ? args_len : 2u, &a, NULL);
    if (!v || v->type != JSON_OBJ) {
        buf_append_str(out, "error: invalid JSON arguments");
        *is_err_out = true;
        arena_free(&a);
        return;
    }

    CodeGraph cg;
    codegraph_init(&cg);
    char err[256];
    err[0] = '\0';
    if (!codegraph_ensure(&cg, repo_dir, store_dir, read_only, cancel_flag, err, sizeof(err))) {
        buf_append_f(out, "error: %s", err[0] ? err : "failed building codegraph");
        *is_err_out = true;
        arena_free(&a);
        return;
    }

    Buf res;
    buf_init(&res);
    if (strcmp(tool_name, "graph_find") == 0) {
        const char *sym = json_get_str(v, "symbol", "");
        const char *knd = json_get_str(v, "kind", "");
        int64_t lim = json_get_i64(v, "limit", 20);
        if (lim < 1) lim = 20;
        (void)codegraph_find(&cg, sym, knd, (size_t)lim, false, &res);
    } else if (strcmp(tool_name, "graph_refs") == 0) {
        const char *sym = json_get_str(v, "symbol", "");
        int depth = (int)json_get_i64(v, "depth", 1);
        if (!sym[0] || !codegraph_refs(&cg, sym, depth, false, &res)) {
            buf_append_str(&res, "error: graph_refs requires a non-empty symbol");
            *is_err_out = true;
        }
    } else if (strcmp(tool_name, "graph_map") == 0) {
        const char *dir = json_get_str(v, "dir", "");
        int64_t bt = json_get_i64(v, "budget_tokens", 1500);
        if (bt < 100) bt = 1500;
        (void)codegraph_map(&cg, dir, (size_t)bt, false, &res);
    } else {
        buf_append_f(&res, "error: unknown codegraph tool '%s'", tool_name);
        *is_err_out = true;
    }

    if (!read_only && !*is_err_out && store && ccfg) {
        compact_externalize(store, ccfg->blob_threshold_bytes, tool_name,
                            res.data ? res.data : "", res.len, blob_id_out, out);
    } else {
        buf_append(out, res.data ? res.data : "", res.len);
    }
    buf_free(&res);
    codegraph_close(&cg);
    arena_free(&a);
}
