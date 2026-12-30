#include "mcp.h"
#include "http.h"
#include "json.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

extern char **environ;

#define MCP_PROTO_VERSION "2025-03-26"

/* ---- Compact JSON re-serializer for schemas & tool arguments ---- */

static bool json_append_val(const JsonVal *v, Buf *out, int depth) {
    if (depth > 32) return buf_append_str(out, "null");
    if (!v) return buf_append_str(out, "null");
    switch (v->type) {
        case JSON_NULL: return buf_append_str(out, "null");
        case JSON_BOOL: return buf_append_str(out, v->u.b ? "true" : "false");
        case JSON_NUM: {
            double d = v->u.num;
            if (d != d || (d - d) != 0.0) return buf_append_str(out, "0");
            if (d >= -9007199254740992.0 && d <= 9007199254740992.0 &&
                (double)(long long)d == d) {
                return buf_append_f(out, "%lld", (long long)d);
            }
            return buf_append_f(out, "%.15g", d);
        }
        case JSON_STR:
            return buf_append_json_str(out, v->u.str.ptr ? v->u.str.ptr : "", v->u.str.len);
        case JSON_ARR:
            if (!buf_append_ch(out, '[')) return false;
            for (size_t i = 0; i < v->u.arr.len; i++) {
                if (i > 0 && !buf_append_ch(out, ',')) return false;
                if (!json_append_val(&v->u.arr.items[i], out, depth + 1)) return false;
            }
            return buf_append_ch(out, ']');
        case JSON_OBJ:
            if (!buf_append_ch(out, '{')) return false;
            for (size_t i = 0; i < v->u.obj.len; i++) {
                if (i > 0 && !buf_append_ch(out, ',')) return false;
                const JsonPair *p = &v->u.obj.pairs[i];
                if (!buf_append_json_str(out, p->key ? p->key : "", p->key_len)) return false;
                if (!buf_append_ch(out, ':')) return false;
                if (!json_append_val(p->val, out, depth + 1)) return false;
            }
            return buf_append_ch(out, '}');
    }
    return false;
}

/* ---- Secret-safe ${ENV_VAR} expansion (memory-only) ---- */

void mcp_expand_env_template(const char *src, Buf *out) {
    buf_clear(out);
    if (!src) return;
    for (size_t i = 0; src[i]; ) {
        if (src[i] == '$' && src[i + 1u] == '{') {
            size_t j = i + 2u;
            while (src[j] && src[j] != '}') j++;
            if (src[j] == '}' && j > i + 2u && (j - (i + 2u)) < 128u) {
                char vname[128];
                size_t vlen = j - (i + 2u);
                bool valid = (isalpha((unsigned char)src[i + 2u]) || src[i + 2u] == '_');
                for (size_t k = 1u; valid && k < vlen; k++) {
                    unsigned char c = (unsigned char)src[i + 2u + k];
                    if (!(isalnum(c) || c == '_')) valid = false;
                }
                if (valid) {
                    memcpy(vname, src + i + 2u, vlen);
                    vname[vlen] = '\0';
                    const char *ev = getenv(vname);
                    if (ev) buf_append_str(out, ev);
                    i = j + 1u;
                    continue;
                }
            }
        }
        buf_append_ch(out, src[i++]);
    }
    if (!out->data) buf_append_str(out, "");
}

static void buf_wipe_free(Buf *b) {
    if (b->data && b->cap > 0) {
        volatile unsigned char *p = (volatile unsigned char *)b->data;
        for (size_t i = 0; i < b->cap; i++) p[i] = 0;
    }
    buf_free(b);
}

/* ---- Pure-C11 SHA-256 (FIPS 180-4) for tamper-proof trust & cache hashing ---- */

typedef struct {
    uint32_t state[8];
    uint64_t bitcount;
    uint8_t  buf[64];
    size_t   buflen;
} Sha256Ctx;

static inline uint32_t rotr32(uint32_t x, unsigned n) {
    return (x >> n) | (x << (32u - n));
}

static void sha256_transform(Sha256Ctx *ctx, const uint8_t block[64]) {
    static const uint32_t K[64] = {
        0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
        0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
        0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
        0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
        0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
        0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
        0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
        0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
    };
    uint32_t w[64];
    for (int i = 0; i < 16; i++) {
        w[i] = ((uint32_t)block[i * 4] << 24) | ((uint32_t)block[i * 4 + 1] << 16) |
               ((uint32_t)block[i * 4 + 2] << 8) | (uint32_t)block[i * 4 + 3];
    }
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = ctx->state[0], b = ctx->state[1], c = ctx->state[2], d = ctx->state[3];
    uint32_t e = ctx->state[4], f = ctx->state[5], g = ctx->state[6], h = ctx->state[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + K[i] + w[i];
        uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    ctx->state[0] += a; ctx->state[1] += b; ctx->state[2] += c; ctx->state[3] += d;
    ctx->state[4] += e; ctx->state[5] += f; ctx->state[6] += g; ctx->state[7] += h;
}

static void sha256_init(Sha256Ctx *ctx) {
    ctx->state[0] = 0x6a09e667u; ctx->state[1] = 0xbb67ae85u;
    ctx->state[2] = 0x3c6ef372u; ctx->state[3] = 0xa54ff53au;
    ctx->state[4] = 0x510e527fu; ctx->state[5] = 0x9b05688cu;
    ctx->state[6] = 0x1f83d9abu; ctx->state[7] = 0x5be0cd19u;
    ctx->bitcount = 0;
    ctx->buflen = 0;
}

static void sha256_update(Sha256Ctx *ctx, const void *data, size_t len) {
    const uint8_t *p = (const uint8_t *)data;
    ctx->bitcount += (uint64_t)len * 8ULL;
    while (len > 0) {
        size_t take = 64u - ctx->buflen;
        if (take > len) take = len;
        memcpy(ctx->buf + ctx->buflen, p, take);
        ctx->buflen += take;
        p += take;
        len -= take;
        if (ctx->buflen == 64u) {
            sha256_transform(ctx, ctx->buf);
            ctx->buflen = 0;
        }
    }
}

static void sha256_final_hex(Sha256Ctx *ctx, char hex_out[65]) {
    uint64_t bits = ctx->bitcount;
    uint8_t pad = 0x80u;
    sha256_update(ctx, &pad, 1u);
    uint8_t zero = 0;
    while (ctx->buflen != 56u) sha256_update(ctx, &zero, 1u);
    uint8_t len_be[8];
    for (int i = 0; i < 8; i++) len_be[i] = (uint8_t)(bits >> (56 - i * 8));
    sha256_update(ctx, len_be, 8u);
    static const char hx[] = "0123456789abcdef";
    for (int i = 0; i < 8; i++) {
        uint32_t v = ctx->state[i];
        for (int b = 0; b < 4; b++) {
            uint8_t byte = (uint8_t)(v >> (24 - b * 8));
            hex_out[i * 8 + b * 2]     = hx[(byte >> 4) & 0xFu];
            hex_out[i * 8 + b * 2 + 1] = hx[byte & 0xFu];
        }
    }
    hex_out[64] = '\0';
}

static void sha256_u64_be(Sha256Ctx *ctx, uint64_t v) {
    uint8_t b[8];
    for (int i = 0; i < 8; i++) b[i] = (uint8_t)(v >> (56 - i * 8));
    sha256_update(ctx, b, 8u);
}

static void sha256_lp_str(Sha256Ctx *ctx, char tag, const char *s) {
    size_t len = s ? strlen(s) : 0u;
    sha256_update(ctx, &tag, 1u);
    sha256_u64_be(ctx, (uint64_t)len);
    if (len > 0) sha256_update(ctx, s, len);
}

static void compute_server_hash(const McpServer *sv, char hex_out[65]) {
    Sha256Ctx ctx;
    sha256_init(&ctx);
    const char *tstr = (sv->transport == MCP_TRANS_HTTP) ? "http" : "stdio";
    sha256_lp_str(&ctx, 'T', tstr);
    if (sv->transport == MCP_TRANS_STDIO) {
        sha256_lp_str(&ctx, 'C', sv->command);
        uint8_t atag = 'A';
        sha256_update(&ctx, &atag, 1u);
        sha256_u64_be(&ctx, (uint64_t)sv->argc);
        for (size_t i = 0; i < sv->argc; i++) {
            sha256_lp_str(&ctx, 'a', sv->args[i]);
        }
        uint8_t etag = 'E';
        sha256_update(&ctx, &etag, 1u);
        sha256_u64_be(&ctx, (uint64_t)sv->env_len);
        for (size_t i = 0; i < sv->env_len; i++) {
            sha256_lp_str(&ctx, 'k', sv->env[i].key);
            sha256_lp_str(&ctx, 'v', sv->env[i].val);
        }
    } else {
        sha256_lp_str(&ctx, 'U', sv->url);
        uint8_t htag = 'H';
        sha256_update(&ctx, &htag, 1u);
        sha256_u64_be(&ctx, (uint64_t)sv->header_len);
        for (size_t i = 0; i < sv->header_len; i++) {
            sha256_lp_str(&ctx, 'k', sv->headers[i].key);
            sha256_lp_str(&ctx, 'v', sv->headers[i].val);
        }
    }
    sha256_final_hex(&ctx, hex_out);
}

static void server_clear_tools(McpServer *sv) {
    for (size_t i = 0; i < sv->tool_len; i++) {
        free(sv->tools[i].input_schema_json);
    }
    free(sv->tools);
    sv->tools = NULL;
    sv->tool_len = 0;
    sv->tools_loaded = false;
    sv->tools_verified_live = false;
}

static void mcp_stdio_kill(McpServer *sv) {
    if (!sv) return;
    if (sv->in_fd >= 0)  { close(sv->in_fd);  sv->in_fd = -1;  }
    if (sv->out_fd >= 0) { close(sv->out_fd); sv->out_fd = -1; }
    if (sv->err_fd >= 0) { close(sv->err_fd); sv->err_fd = -1; }
    if (sv->pid > 0) {
        (void)kill(-sv->pid, SIGTERM);
        int st = 0;
        pid_t r = 0;
        for (int i = 0; i < 5; i++) {
            r = waitpid(sv->pid, &st, WNOHANG);
            if (r == sv->pid || (r < 0 && errno == ECHILD)) break;
            struct timespec ts = { .tv_sec = 0, .tv_nsec = 10000000L }; /* 10ms */
            nanosleep(&ts, NULL);
        }
        /* Always reap the entire process group unconditionally so no grandchild survives. */
        (void)kill(-sv->pid, SIGKILL);
        if (r != sv->pid) {
            do {
                r = waitpid(sv->pid, &st, 0);
            } while (r < 0 && errno == EINTR);
        }
        sv->pid = -1;
    }
    sv->initialized = false;
    buf_clear(&sv->read_buf);
}

static void server_free(McpServer *sv) {
    mcp_stdio_kill(sv);
    for (size_t i = 0; i < sv->argc; i++) free(sv->args[i]);
    free(sv->args);
    free(sv->env);
    free(sv->headers);
    buf_free(&sv->read_buf);
    server_clear_tools(sv);
    memset(sv, 0, sizeof(*sv));
    sv->pid = -1;
    sv->in_fd = sv->out_fd = sv->err_fd = -1;
}

void mcp_init(McpPool *pool) {
    memset(pool, 0, sizeof(*pool));
    pool->call_timeout_sec = MCP_DEFAULT_TIMEOUT;
}

void mcp_close_all(McpPool *pool) {
    if (!pool) return;
    for (size_t i = 0; i < pool->len; i++) {
        mcp_stdio_kill(&pool->servers[i]);
        pool->servers[i].session_id[0] = '\0';
        pool->servers[i].initialized = false;
    }
}

void mcp_free(McpPool *pool) {
    if (!pool) return;
    for (size_t i = 0; i < pool->len; i++) {
        server_free(&pool->servers[i]);
    }
    free(pool->servers);
    memset(pool, 0, sizeof(*pool));
    pool->call_timeout_sec = MCP_DEFAULT_TIMEOUT;
}

/* ---- Trust store (~/.zaiq/trusted_mcp.json) ---- */

typedef struct {
    char repo[4096];
    char server[96];
    char hash[65];
} TrustRec;

typedef struct {
    TrustRec *items;
    size_t    len;
    size_t    cap;
} TrustList;

static void trust_list_free(TrustList *tl) {
    free(tl->items);
    tl->items = NULL;
    tl->len = tl->cap = 0;
}

static bool trust_list_upsert(TrustList *tl, const char *repo, const char *server, const char *hash) {
    for (size_t i = 0; i < tl->len; i++) {
        if (strcmp(tl->items[i].repo, repo) == 0 && strcasecmp(tl->items[i].server, server) == 0) {
            copy_single_line_utf8(tl->items[i].hash, sizeof(tl->items[i].hash), hash, strlen(hash));
            return true;
        }
    }
    if (tl->len == tl->cap) {
        size_t ncap = tl->cap ? tl->cap * 2u : 16u;
        TrustRec *ni = (TrustRec *)realloc(tl->items, ncap * sizeof(TrustRec));
        if (!ni) return false;
        tl->items = ni;
        tl->cap = ncap;
    }
    TrustRec *r = &tl->items[tl->len++];
    memset(r, 0, sizeof(*r));
    copy_single_line_utf8(r->repo, sizeof(r->repo), repo, strlen(repo));
    copy_single_line_utf8(r->server, sizeof(r->server), server, strlen(server));
    copy_single_line_utf8(r->hash, sizeof(r->hash), hash, strlen(hash));
    return true;
}

static bool trust_list_matches(const TrustList *tl, const char *repo, const char *server, const char *hash) {
    for (size_t i = 0; i < tl->len; i++) {
        if (strcmp(tl->items[i].repo, repo) == 0 &&
            strcasecmp(tl->items[i].server, server) == 0 &&
            strcmp(tl->items[i].hash, hash) == 0) {
            return true;
        }
    }
    return false;
}

static bool trust_file_path(const McpPool *pool, char *out, size_t cap) {
    if (!pool || !pool->home_dir[0]) return false;
    return path_join(out, cap, pool->home_dir, ".zaiq/trusted_mcp.json");
}

static void trust_load(const McpPool *pool, TrustList *tl) {
    char p[4096];
    if (!trust_file_path(pool, p, sizeof(p))) return;
    Buf b;
    buf_init(&b);
    bool trunc = false;
    if (!read_file_all(p, &b, 256u * 1024u, &trunc) || trunc || !b.data || b.len == 0) {
        buf_free(&b);
        return;
    }
    Arena a;
    arena_init(&a, 8192u);
    const JsonVal *root = json_parse(b.data, b.len, &a, NULL);
    const JsonVal *arr = root ? json_get(root, "trusted") : NULL;
    if (arr && arr->type == JSON_ARR) {
        for (size_t i = 0; i < arr->u.arr.len; i++) {
            const JsonVal *it = &arr->u.arr.items[i];
            const char *repo = json_get_str(it, "repo", NULL);
            const char *srv  = json_get_str(it, "server", NULL);
            const char *hs   = json_get_str(it, "hash", NULL);
            if (!repo || !srv || !hs || strlen(hs) != 64u) continue;
            trust_list_upsert(tl, repo, srv, hs);
        }
    }
    arena_free(&a);
    buf_free(&b);
}

static bool trust_save(const McpPool *pool, const TrustList *tl, char *err_out, size_t err_cap) {
    char zdir[4096], p[4096];
    if (!pool || !pool->home_dir[0] ||
        !path_join(zdir, sizeof(zdir), pool->home_dir, ".zaiq") ||
        !path_join(p, sizeof(p), zdir, "trusted_mcp.json") ||
        !mkdir_p(zdir)) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "failed preparing ~/.zaiq trust file");
        return false;
    }
    Buf out;
    buf_init(&out);
    bool ok = buf_append_str(&out, "{\n  \"trusted\": [\n");
    for (size_t i = 0; ok && i < tl->len; i++) {
        ok = buf_append_str(&out, "    {\"repo\":") &&
             buf_append_json_str(&out, tl->items[i].repo, strlen(tl->items[i].repo)) &&
             buf_append_str(&out, ",\"server\":") &&
             buf_append_json_str(&out, tl->items[i].server, strlen(tl->items[i].server)) &&
             buf_append_str(&out, ",\"hash\":") &&
             buf_append_json_str(&out, tl->items[i].hash, strlen(tl->items[i].hash)) &&
             buf_append_f(&out, "}%s\n", (i + 1u < tl->len) ? "," : "");
    }
    ok = ok && buf_append_str(&out, "  ]\n}\n");
    if (!ok || !atomic_write_file(p, out.data, out.len)) {
        buf_free(&out);
        if (err_out && err_cap) snprintf(err_out, err_cap, "failed writing trusted_mcp.json");
        return false;
    }
    buf_free(&out);
    return true;
}

bool mcp_trust_project(McpPool *pool, const char *server_name, char *err_out, size_t err_cap) {
    if (err_out && err_cap) err_out[0] = '\0';
    if (!pool || !pool->repo_root[0]) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "no active project directory");
        return false;
    }
    TrustList tl = { 0 };
    trust_load(pool, &tl);

    size_t trusted_n = 0;
    for (size_t i = 0; i < pool->len; i++) {
        McpServer *sv = &pool->servers[i];
        if (sv->scope != EXT_SCOPE_PROJECT) continue;
        if (server_name && server_name[0] && strcasecmp(sv->name, server_name) != 0) continue;
        if (!trust_list_upsert(&tl, pool->repo_root, sv->name, sv->config_hash)) {
            trust_list_free(&tl);
            if (err_out && err_cap) snprintf(err_out, err_cap, "out of memory");
            return false;
        }
        sv->trusted = true;
        trusted_n++;
    }
    if (trusted_n == 0) {
        trust_list_free(&tl);
        if (err_out && err_cap) {
            if (server_name && server_name[0]) {
                snprintf(err_out, err_cap, "project MCP server '%s' not found", server_name);
            } else {
                snprintf(err_out, err_cap, "no project-local MCP servers to trust");
            }
        }
        return false;
    }
    bool ok = trust_save(pool, &tl, err_out, err_cap);
    trust_list_free(&tl);
    return ok;
}

/* ---- Tool metadata cache (<store_dir>/mcp_cache.json, zero secrets) ---- */

static bool cache_file_path(const McpPool *pool, char *out, size_t cap) {
    if (!pool || !pool->store_dir[0]) return false;
    return path_join(out, cap, pool->store_dir, "mcp_cache.json");
}

static void cache_load(McpPool *pool) {
    char p[4096];
    if (!cache_file_path(pool, p, sizeof(p))) return;
    Buf b;
    buf_init(&b);
    bool trunc = false;
    if (!read_file_all(p, &b, 1024u * 1024u, &trunc) || trunc || !b.data || b.len == 0) {
        buf_free(&b);
        return;
    }
    uint64_t now = now_unix_sec();
    Arena a;
    arena_init(&a, 16384u);
    const JsonVal *root = json_parse(b.data, b.len, &a, NULL);
    const JsonVal *sarr = root ? json_get(root, "servers") : NULL;
    if (sarr && sarr->type == JSON_ARR) {
        for (size_t i = 0; i < sarr->u.arr.len; i++) {
            const JsonVal *it = &sarr->u.arr.items[i];
            const char *sname = json_get_str(it, "name", NULL);
            const char *hs    = json_get_str(it, "hash", NULL);
            int64_t ts        = json_get_i64(it, "ts", 0);
            if (!sname || !hs || strlen(hs) != 64u || ts <= 0) continue;
            /* Reject both expired AND future-dated cache timestamps. */
            if ((uint64_t)ts > now + 300u) continue;
            if (now > (uint64_t)ts && (now - (uint64_t)ts) > MCP_CACHE_TTL_SEC) continue;

            McpServer *sv = mcp_find_server(pool, sname);
            if (!sv || sv->tools_loaded) continue;
            if (strcmp(hs, sv->config_hash) != 0) continue;

            const JsonVal *tarr = json_get(it, "tools");
            if (!tarr || tarr->type != JSON_ARR) continue;
            size_t n = tarr->u.arr.len;
            if (n > MCP_MAX_TOOLS) n = MCP_MAX_TOOLS;
            McpToolInfo *list = n > 0 ? (McpToolInfo *)calloc(n, sizeof(McpToolInfo)) : NULL;
            if (n > 0 && !list) continue;
            size_t wi = 0;
            for (size_t k = 0; k < n; k++) {
                const JsonVal *tv = &tarr->u.arr.items[k];
                const char *tn = json_get_str(tv, "name", NULL);
                if (!tn || !tn[0]) continue;
                const char *td = json_get_str(tv, "desc", "");
                const char *sc = json_get_str(tv, "schema", "{}");
                copy_single_line_utf8(list[wi].name, sizeof(list[wi].name), tn, strlen(tn));
                copy_single_line_utf8(list[wi].description, sizeof(list[wi].description), td, strlen(td));
                list[wi].read_only_hint = json_get_bool(tv, "ro", false);
                size_t sl = strlen(sc);
                list[wi].input_schema_json = (char *)malloc(sl + 1u);
                if (list[wi].input_schema_json) {
                    memcpy(list[wi].input_schema_json, sc, sl + 1u);
                }
                wi++;
            }
            sv->tools = list;
            sv->tool_len = wi;
            sv->tools_loaded = true;
            sv->tools_verified_live = false; /* disk cache never bypasses --ro live check */
            sv->cache_ts = (uint64_t)ts;
        }
    }
    arena_free(&a);
    buf_free(&b);
}

static void cache_save(const McpPool *pool) {
    char p[4096];
    if (!cache_file_path(pool, p, sizeof(p))) return;
    if (!mkdir_p(pool->store_dir)) return;

    Buf out;
    buf_init(&out);
    bool ok = buf_append_str(&out, "{\"servers\":[");
    bool first_sv = true;
    for (size_t i = 0; ok && i < pool->len; i++) {
        const McpServer *sv = &pool->servers[i];
        if (!sv->tools_loaded) continue;
        if (!first_sv) ok = buf_append_ch(&out, ',');
        first_sv = false;
        ok = ok && buf_append_str(&out, "{\"name\":") &&
             buf_append_json_str(&out, sv->name, strlen(sv->name)) &&
             buf_append_str(&out, ",\"hash\":") &&
             buf_append_json_str(&out, sv->config_hash, strlen(sv->config_hash)) &&
             buf_append_f(&out, ",\"ts\":%llu,\"tools\":[",
                          (unsigned long long)sv->cache_ts);
        for (size_t k = 0; ok && k < sv->tool_len; k++) {
            const McpToolInfo *t = &sv->tools[k];
            const char *sc = t->input_schema_json ? t->input_schema_json : "{}";
            if (k > 0) ok = buf_append_ch(&out, ',');
            ok = ok && buf_append_str(&out, "{\"name\":") &&
                 buf_append_json_str(&out, t->name, strlen(t->name)) &&
                 buf_append_str(&out, ",\"desc\":") &&
                 buf_append_json_str(&out, t->description, strlen(t->description)) &&
                 buf_append_f(&out, ",\"ro\":%s,\"schema\":", t->read_only_hint ? "true" : "false") &&
                 buf_append_json_str(&out, sc, strlen(sc)) &&
                 buf_append_ch(&out, '}');
        }
        ok = ok && buf_append_str(&out, "]}");
    }
    ok = ok && buf_append_str(&out, "]}\n");
    if (ok) (void)atomic_write_file(p, out.data, out.len);
    buf_free(&out);
}

/* ---- Config ingestion from ExtRegistry ---- */

McpServer *mcp_find_server(McpPool *pool, const char *name) {
    if (!pool || !name || !name[0]) return NULL;
    for (size_t i = 0; i < pool->len; i++) {
        if (strcmp(pool->servers[i].name, name) == 0) return &pool->servers[i];
    }
    for (size_t i = 0; i < pool->len; i++) {
        if (strcasecmp(pool->servers[i].name, name) == 0) return &pool->servers[i];
    }
    return NULL;
}

static void parse_mcp_source_file(McpPool *pool, const ExtMcpSource *src, const TrustList *tl) {
    Buf b;
    buf_init(&b);
    bool trunc = false;
    if (!read_file_all(src->path, &b, 512u * 1024u, &trunc) || trunc || !b.data || b.len == 0) {
        buf_free(&b);
        return;
    }
    Arena a;
    arena_init(&a, 16384u);
    const JsonVal *root = json_parse(b.data, b.len, &a, NULL);
    const JsonVal *map = root ? json_get(root, "mcpServers") : NULL;
    if (!map || map->type != JSON_OBJ) map = root ? json_get(root, "servers") : NULL;
    if (!map || map->type != JSON_OBJ) {
        arena_free(&a);
        buf_free(&b);
        return;
    }

    for (size_t i = 0; i < map->u.obj.len && pool->len < MCP_MAX_SERVERS; i++) {
        const JsonPair *p = &map->u.obj.pairs[i];
        if (!p->key || !p->key[0] || !p->val || p->val->type != JSON_OBJ) continue;
        if (mcp_find_server(pool, p->key) != NULL) continue; /* higher-priority source wins */

        const JsonVal *sv_obj = p->val;
        const char *url = json_get_str(sv_obj, "url", NULL);
        if (!url || !url[0]) url = json_get_str(sv_obj, "serverUrl", NULL);
        const char *cmd = json_get_str(sv_obj, "command", NULL);
        if ((!url || !url[0]) && (!cmd || !cmd[0])) continue;

        if (pool->len == pool->cap) {
            size_t ncap = pool->cap ? pool->cap * 2u : 8u;
            McpServer *ns = (McpServer *)realloc(pool->servers, ncap * sizeof(McpServer));
            if (!ns) break;
            pool->servers = ns;
            pool->cap = ncap;
        }
        McpServer *sv = &pool->servers[pool->len];
        memset(sv, 0, sizeof(*sv));
        sv->pid = -1;
        sv->in_fd = sv->out_fd = sv->err_fd = -1;
        sv->next_rpc_id = 1u;
        buf_init(&sv->read_buf);

        copy_single_line_utf8(sv->name, sizeof(sv->name), p->key, p->key_len);
        copy_single_line_utf8(sv->origin, sizeof(sv->origin), src->origin, strlen(src->origin));
        copy_single_line_utf8(sv->source_path, sizeof(sv->source_path), src->path, strlen(src->path));
        sv->scope = src->scope;
        sv->agy_native = src->agy_native;
        sv->disabled = json_get_bool(sv_obj, "disabled", false);

        if (url && url[0]) {
            sv->transport = MCP_TRANS_HTTP;
            copy_single_line_utf8(sv->url, sizeof(sv->url), url, strlen(url));
            const JsonVal *hdrs = json_get(sv_obj, "headers");
            if (hdrs && hdrs->type == JSON_OBJ && hdrs->u.obj.len > 0) {
                size_t nh = hdrs->u.obj.len > MCP_MAX_KVS ? MCP_MAX_KVS : hdrs->u.obj.len;
                sv->headers = (McpKv *)calloc(nh, sizeof(McpKv));
                if (sv->headers) {
                    size_t wi = 0;
                    for (size_t k = 0; k < nh; k++) {
                        const JsonPair *hp = &hdrs->u.obj.pairs[k];
                        if (!hp->key || !hp->val || hp->val->type != JSON_STR) continue;
                        copy_single_line_utf8(sv->headers[wi].key, sizeof(sv->headers[wi].key),
                                              hp->key, hp->key_len);
                        copy_single_line_utf8(sv->headers[wi].val, sizeof(sv->headers[wi].val),
                                              hp->val->u.str.ptr, hp->val->u.str.len);
                        wi++;
                    }
                    sv->header_len = wi;
                }
            }
        } else {
            sv->transport = MCP_TRANS_STDIO;
            copy_single_line_utf8(sv->command, sizeof(sv->command), cmd, strlen(cmd));
            const JsonVal *args = json_get(sv_obj, "args");
            if (args && args->type == JSON_ARR && args->u.arr.len > 0) {
                size_t na = args->u.arr.len > MCP_MAX_ARGS ? MCP_MAX_ARGS : args->u.arr.len;
                sv->args = (char **)calloc(na, sizeof(char *));
                if (sv->args) {
                    size_t wi = 0;
                    for (size_t k = 0; k < na; k++) {
                        const JsonVal *av = &args->u.arr.items[k];
                        if (av->type != JSON_STR || !av->u.str.ptr) continue;
                        sv->args[wi] = (char *)malloc(av->u.str.len + 1u);
                        if (sv->args[wi]) {
                            memcpy(sv->args[wi], av->u.str.ptr, av->u.str.len);
                            sv->args[wi][av->u.str.len] = '\0';
                            wi++;
                        }
                    }
                    sv->argc = wi;
                }
            }
            const JsonVal *env = json_get(sv_obj, "env");
            if (env && env->type == JSON_OBJ && env->u.obj.len > 0) {
                size_t ne = env->u.obj.len > MCP_MAX_KVS ? MCP_MAX_KVS : env->u.obj.len;
                sv->env = (McpKv *)calloc(ne, sizeof(McpKv));
                if (sv->env) {
                    size_t wi = 0;
                    for (size_t k = 0; k < ne; k++) {
                        const JsonPair *ep = &env->u.obj.pairs[k];
                        if (!ep->key || !ep->val || ep->val->type != JSON_STR) continue;
                        copy_single_line_utf8(sv->env[wi].key, sizeof(sv->env[wi].key),
                                              ep->key, ep->key_len);
                        copy_single_line_utf8(sv->env[wi].val, sizeof(sv->env[wi].val),
                                              ep->val->u.str.ptr, ep->val->u.str.len);
                        wi++;
                    }
                    sv->env_len = wi;
                }
            }
        }

        compute_server_hash(sv, sv->config_hash);
        if (sv->scope == EXT_SCOPE_GLOBAL) {
            sv->trusted = true;
        } else {
            sv->trusted = trust_list_matches(tl, pool->repo_root, sv->name, sv->config_hash);
        }
        pool->len++;
    }

    arena_free(&a);
    buf_free(&b);
}

bool mcp_load_from_ext(McpPool *pool, const ExtRegistry *reg, const char *store_dir) {
    int timeout = pool->call_timeout_sec > 0 ? pool->call_timeout_sec : MCP_DEFAULT_TIMEOUT;
    mcp_free(pool);
    pool->call_timeout_sec = timeout;
    if (!reg) return false;

    copy_single_line_utf8(pool->home_dir, sizeof(pool->home_dir), reg->home_dir, strlen(reg->home_dir));
    copy_single_line_utf8(pool->repo_root, sizeof(pool->repo_root), reg->repo_root, strlen(reg->repo_root));
    if (store_dir && store_dir[0]) {
        copy_single_line_utf8(pool->store_dir, sizeof(pool->store_dir), store_dir, strlen(store_dir));
    }

    TrustList tl = { 0 };
    trust_load(pool, &tl);
    for (size_t i = 0; i < reg->mcp_source_len; i++) {
        parse_mcp_source_file(pool, &reg->mcp_sources[i], &tl);
    }
    trust_list_free(&tl);

    cache_load(pool);
    return true;
}

/* ---- Stdio JSON-RPC 2.0 transport ---- */

static void append_err_tail(McpServer *sv, const char *chunk, size_t n) {
    if (!chunk || n == 0) return;
    size_t cur = strlen(sv->err_tail);
    size_t cap = sizeof(sv->err_tail) - 1u;
    if (n >= cap) {
        memcpy(sv->err_tail, chunk + (n - cap), cap);
        sv->err_tail[cap] = '\0';
        return;
    }
    if (cur + n > cap) {
        size_t drop = (cur + n) - cap;
        memmove(sv->err_tail, sv->err_tail + drop, cur - drop);
        cur -= drop;
    }
    memcpy(sv->err_tail + cur, chunk, n);
    sv->err_tail[cur + n] = '\0';
}

/* Build child environ BEFORE fork() so child executes zero malloc/setenv/free (async-signal-safe). */
static char **build_child_envp(const McpServer *sv) {
    size_t base_n = 0;
    if (environ) {
        while (environ[base_n]) base_n++;
    }
    char **envp = (char **)calloc(base_n + sv->env_len + 1u, sizeof(char *));
    if (!envp) return NULL;

    size_t wi = 0;
    for (size_t i = 0; i < base_n; i++) {
        const char *eq = strchr(environ[i], '=');
        size_t klen = eq ? (size_t)(eq - environ[i]) : strlen(environ[i]);
        bool overridden = false;
        for (size_t k = 0; k < sv->env_len; k++) {
            if (strlen(sv->env[k].key) == klen && memcmp(sv->env[k].key, environ[i], klen) == 0) {
                overridden = true;
                break;
            }
        }
        if (overridden) continue;
        size_t elen = strlen(environ[i]);
        char *cp = (char *)malloc(elen + 1u);
        if (!cp) goto oom;
        memcpy(cp, environ[i], elen + 1u);
        envp[wi++] = cp;
    }

    Buf ev;
    buf_init(&ev);
    for (size_t i = 0; i < sv->env_len; i++) {
        mcp_expand_env_template(sv->env[i].val, &ev);
        size_t klen = strlen(sv->env[i].key);
        size_t vlen = ev.len;
        char *kv = (char *)malloc(klen + 1u + vlen + 1u);
        if (!kv) {
            buf_wipe_free(&ev);
            goto oom;
        }
        memcpy(kv, sv->env[i].key, klen);
        kv[klen] = '=';
        if (vlen > 0) memcpy(kv + klen + 1u, ev.data, vlen);
        kv[klen + 1u + vlen] = '\0';
        envp[wi++] = kv;
    }
    buf_wipe_free(&ev);
    envp[wi] = NULL;
    return envp;

oom:
    for (size_t i = 0; i < wi; i++) {
        volatile unsigned char *p = (volatile unsigned char *)envp[i];
        size_t n = strlen(envp[i]);
        for (size_t j = 0; j < n; j++) p[j] = 0;
        free(envp[i]);
    }
    free(envp);
    return NULL;
}

static void wipe_free_envp(char **envp) {
    if (!envp) return;
    for (size_t i = 0; envp[i]; i++) {
        volatile unsigned char *p = (volatile unsigned char *)envp[i];
        size_t n = strlen(envp[i]);
        for (size_t j = 0; j < n; j++) p[j] = 0;
        free(envp[i]);
    }
    free(envp);
}

static bool mcp_stdio_start(McpServer *sv, char *err_out, size_t err_cap) {
    if (sv->pid > 0 && sv->in_fd >= 0 && sv->out_fd >= 0) return true;
    mcp_stdio_kill(sv);
    sv->err_tail[0] = '\0';

    int in_p[2] = { -1, -1 }, out_p[2] = { -1, -1 }, err_p[2] = { -1, -1 };
    if (!pipe_cloexec(in_p, false) || !pipe_cloexec(out_p, false) || !pipe_cloexec(err_p, false)) {
        if (in_p[0] >= 0)  { close(in_p[0]);  close(in_p[1]);  }
        if (out_p[0] >= 0) { close(out_p[0]); close(out_p[1]); }
        if (err_p[0] >= 0) { close(err_p[0]); close(err_p[1]); }
        snprintf(err_out, err_cap, "pipe failed for MCP server '%s'", sv->name);
        return false;
    }

    char **child_envp = (sv->env_len > 0) ? build_child_envp(sv) : NULL;
    if (sv->env_len > 0 && !child_envp) {
        close(in_p[0]);  close(in_p[1]);
        close(out_p[0]); close(out_p[1]);
        close(err_p[0]); close(err_p[1]);
        snprintf(err_out, err_cap, "out of memory building env for MCP server '%s'", sv->name);
        return false;
    }

    char *argv[MCP_MAX_ARGS + 2u];
    size_t ai = 0;
    argv[ai++] = sv->command;
    for (size_t i = 0; i < sv->argc && ai < MCP_MAX_ARGS + 1u; i++) {
        argv[ai++] = sv->args[i];
    }
    argv[ai] = NULL;

    pid_t pid = fork();
    if (pid < 0) {
        wipe_free_envp(child_envp);
        close(in_p[0]);  close(in_p[1]);
        close(out_p[0]); close(out_p[1]);
        close(err_p[0]); close(err_p[1]);
        snprintf(err_out, err_cap, "fork failed for MCP server '%s'", sv->name);
        return false;
    }
    if (pid == 0) {
        (void)setpgid(0, 0);
        if (dup2(in_p[0], STDIN_FILENO) < 0 ||
            dup2(out_p[1], STDOUT_FILENO) < 0 ||
            dup2(err_p[1], STDERR_FILENO) < 0) {
            _exit(126);
        }
        /* Close all inherited FDs >= 3 (zero Store/Session FD leaks). */
        long max_fd = sysconf(_SC_OPEN_MAX);
        if (max_fd < 256 || max_fd > 4096) max_fd = 1024;
        for (int fd = 3; fd < (int)max_fd; fd++) close(fd);

        if (child_envp) environ = child_envp;
        execvp(sv->command, argv);
        _exit(127);
    }

    wipe_free_envp(child_envp);
    (void)setpgid(pid, pid);
    close(in_p[0]);
    close(out_p[1]);
    close(err_p[1]);

    int f1 = fcntl(in_p[1], F_GETFL, 0);
    if (f1 >= 0) (void)fcntl(in_p[1], F_SETFL, f1 | O_NONBLOCK);
    int f2 = fcntl(out_p[0], F_GETFL, 0);
    if (f2 >= 0) (void)fcntl(out_p[0], F_SETFL, f2 | O_NONBLOCK);
    int f3 = fcntl(err_p[0], F_GETFL, 0);
    if (f3 >= 0) (void)fcntl(err_p[0], F_SETFL, f3 | O_NONBLOCK);

    sv->pid = pid;
    sv->in_fd = in_p[1];
    sv->out_fd = out_p[0];
    sv->err_fd = err_p[0];
    sv->initialized = false;
    buf_clear(&sv->read_buf);
    return true;
}

/* Returns: 1 = message popped, 0 = need more bytes, -1 = fatal framing error. */
static int pop_framed_json_msg(Buf *rb, Buf *msg_out) {
    buf_clear(msg_out);
    if (!rb->data || rb->len == 0) return 0;

    /* Trim leading blank newlines/spaces between messages. */
    size_t skip = 0;
    while (skip < rb->len && (rb->data[skip] == '\r' || rb->data[skip] == '\n' ||
                              rb->data[skip] == ' '  || rb->data[skip] == '\t')) {
        skip++;
    }
    if (skip > 0) {
        memmove(rb->data, rb->data + skip, rb->len - skip);
        rb->len -= skip;
        rb->data[rb->len] = '\0';
    }
    if (rb->len == 0) return 0;

    /* LSP-style Content-Length framing (supports Content-Type before Content-Length, binary-safe memmem). */
    if ((rb->len >= 15u && strncasecmp(rb->data, "Content-Length:", 15u) == 0) ||
        (rb->len >= 13u && strncasecmp(rb->data, "Content-Type:", 13u) == 0)) {
        const char *sep_rn = (const char *)memmem(rb->data, rb->len, "\r\n\r\n", 4u);
        const char *sep_nn = (const char *)memmem(rb->data, rb->len, "\n\n", 2u);
        const char *sep = NULL;
        size_t sep_len = 0;
        if (sep_rn && (!sep_nn || sep_rn < sep_nn)) { sep = sep_rn; sep_len = 4u; }
        else if (sep_nn) { sep = sep_nn; sep_len = 2u; }
        if (!sep) {
            if (rb->len > 8192u) return -1;
            return 0;
        }
        size_t hdr_len = (size_t)(sep - rb->data);
        bool have_clen = false;
        unsigned long long clen = 0;
        size_t pos = 0;
        while (pos < hdr_len) {
            size_t eol = pos;
            while (eol < hdr_len && rb->data[eol] != '\n') eol++;
            size_t ll = eol - pos;
            if (ll > 0 && rb->data[pos + ll - 1u] == '\r') ll--;
            if (ll > 15u && strncasecmp(rb->data + pos, "Content-Length:", 15u) == 0) {
                const char *v = rb->data + pos + 15u;
                size_t vl = ll - 15u;
                while (vl > 0 && (*v == ' ' || *v == '\t')) { v++; vl--; }
                while (vl > 0 && (v[vl - 1u] == ' ' || v[vl - 1u] == '\t')) vl--;
                if (vl == 0 || vl > 10u) return -1;
                unsigned long long acc = 0;
                for (size_t k = 0; k < vl; k++) {
                    if (!isdigit((unsigned char)v[k])) return -1;
                    acc = acc * 10ULL + (unsigned long long)(v[k] - '0');
                    if (acc > MCP_MAX_RESP_BYTES) return -1;
                }
                clen = acc;
                have_clen = true;
            }
            pos = (eol < hdr_len) ? (eol + 1u) : hdr_len;
        }
        if (!have_clen || clen == 0 || clen > MCP_MAX_RESP_BYTES) return -1;
        size_t body_off = hdr_len + sep_len;
        if (rb->len < body_off + (size_t)clen) return 0;
        buf_append(msg_out, rb->data + body_off, (size_t)clen);
        size_t rem = rb->len - (body_off + (size_t)clen);
        if (rem > 0) memmove(rb->data, rb->data + body_off + (size_t)clen, rem);
        rb->len = rem;
        rb->data[rb->len] = '\0';
        return 1;
    }

    /* Standard MCP stdio NDJSON framing (one JSON object per newline). */
    const char *nl = (const char *)memchr(rb->data, '\n', rb->len);
    if (!nl) return 0;
    size_t line_len = (size_t)(nl - rb->data);
    size_t take = line_len;
    if (take > 0 && rb->data[take - 1u] == '\r') take--;
    buf_append(msg_out, rb->data, take);
    size_t consumed = line_len + 1u;
    size_t rem = rb->len - consumed;
    if (rem > 0) memmove(rb->data, rb->data + consumed, rem);
    rb->len = rem;
    rb->data[rb->len] = '\0';
    return 1;
}

static bool json_rpc_id_matches(const JsonVal *obj, uint64_t req_id) {
    const JsonVal *idv = json_get(obj, "id");
    if (!idv) return false;
    if (idv->type == JSON_NUM) {
        double d = idv->u.num;
        if (d < 0.0 || d > 9007199254740992.0 || d != d) return false;
        uint64_t u = (uint64_t)d;
        return (double)u == d && u == req_id;
    }
    if (idv->type == JSON_STR && idv->u.str.ptr && idv->u.str.len > 0) {
        const char *s = idv->u.str.ptr;
        if (!isdigit((unsigned char)s[0])) return false;
        char *end = NULL;
        errno = 0;
        unsigned long long v = strtoull(s, &end, 10);
        return errno == 0 && end && *end == '\0' && (uint64_t)v == req_id;
    }
    return false;
}

static bool json_rpc_is_response(const JsonVal *obj, uint64_t req_id) {
    if (!obj || obj->type != JSON_OBJ) return false;
    if (json_get(obj, "method") != NULL) return false;
    if (json_get(obj, "result") == NULL && json_get(obj, "error") == NULL) return false;
    return json_rpc_id_matches(obj, req_id);
}

static bool mcp_stdio_rpc(McpServer *sv, const char *method, const char *params_json,
                          bool expect_reply, int timeout_sec,
                          volatile sig_atomic_t *cancel_flag,
                          Buf *resp_json_out, char *err_out, size_t err_cap) {
    if (resp_json_out) buf_clear(resp_json_out);
    if (!mcp_stdio_start(sv, err_out, err_cap)) return false;

    uint64_t req_id = expect_reply ? (sv->next_rpc_id++) : 0;
    Buf req;
    buf_init(&req);
    if (expect_reply) {
        buf_append_f(&req, "{\"jsonrpc\":\"2.0\",\"id\":%llu,\"method\":", (unsigned long long)req_id);
    } else {
        buf_append_str(&req, "{\"jsonrpc\":\"2.0\",\"method\":");
    }
    buf_append_json_str(&req, method, strlen(method));
    if (params_json && params_json[0]) {
        buf_append_str(&req, ",\"params\":");
        buf_append_str(&req, params_json);
    }
    buf_append_str(&req, "}\n");

    uint64_t deadline = now_mono_ns() + (uint64_t)(timeout_sec > 0 ? timeout_sec : MCP_DEFAULT_TIMEOUT) * 1000000000ULL;
    size_t woff = 0;
    char tmp[8192];

    /* Write request non-blockingly while draining stdout/stderr to prevent pipe deadlock. */
    while (woff < req.len) {
        if (cancel_flag && *cancel_flag) {
            buf_free(&req);
            mcp_stdio_kill(sv);
            snprintf(err_out, err_cap, "MCP call cancelled");
            return false;
        }
        uint64_t now = now_mono_ns();
        if (now >= deadline) {
            buf_free(&req);
            mcp_stdio_kill(sv);
            snprintf(err_out, err_cap, "MCP server '%s' write timed out", sv->name);
            return false;
        }
        struct pollfd pfds[3];
        int nfds = 0;
        pfds[nfds++] = (struct pollfd){ .fd = sv->in_fd, .events = POLLOUT, .revents = 0 };
        int out_i = -1, err_i = -1;
        if (sv->out_fd >= 0) {
            out_i = nfds;
            pfds[nfds++] = (struct pollfd){ .fd = sv->out_fd, .events = POLLIN, .revents = 0 };
        }
        if (sv->err_fd >= 0) {
            err_i = nfds;
            pfds[nfds++] = (struct pollfd){ .fd = sv->err_fd, .events = POLLIN, .revents = 0 };
        }
        int pr = poll(pfds, (nfds_t)nfds, 100);
        if (pr < 0) {
            if (errno == EINTR) continue;
            buf_free(&req);
            mcp_stdio_kill(sv);
            snprintf(err_out, err_cap, "poll failed writing to MCP server '%s'", sv->name);
            return false;
        }
        if (pfds[0].revents & (POLLOUT | POLLERR | POLLHUP)) {
            ssize_t w = write(sv->in_fd, req.data + woff, req.len - woff);
            if (w > 0) woff += (size_t)w;
            else if (w < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
                buf_free(&req);
                mcp_stdio_kill(sv);
                snprintf(err_out, err_cap, "broken pipe to MCP server '%s'", sv->name);
                return false;
            }
        }
        if (out_i >= 0 && (pfds[out_i].revents & (POLLIN | POLLHUP | POLLERR))) {
            ssize_t r = read(sv->out_fd, tmp, sizeof(tmp));
            if (r > 0) {
                if (sv->read_buf.len + (size_t)r > MCP_MAX_RESP_BYTES) {
                    buf_free(&req);
                    mcp_stdio_kill(sv);
                    snprintf(err_out, err_cap, "MCP server '%s' exceeded %uB response cap",
                             sv->name, MCP_MAX_RESP_BYTES);
                    return false;
                }
                buf_append(&sv->read_buf, tmp, (size_t)r);
            } else if (r == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
                buf_free(&req);
                mcp_stdio_kill(sv);
                snprintf(err_out, err_cap, "MCP server '%s' closed stdout during write", sv->name);
                return false;
            }
        }
        if (err_i >= 0 && (pfds[err_i].revents & (POLLIN | POLLHUP | POLLERR))) {
            ssize_t r = read(sv->err_fd, tmp, sizeof(tmp));
            if (r > 0) append_err_tail(sv, tmp, (size_t)r);
            else if (r == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
                close(sv->err_fd);
                sv->err_fd = -1;
            }
        }
    }
    buf_free(&req);

    if (!expect_reply) return true;

    /* Read framed JSON-RPC messages until matching req_id response arrives. */
    Buf msg;
    buf_init(&msg);
    for (;;) {
        int fr = 0;
        while ((fr = pop_framed_json_msg(&sv->read_buf, &msg)) > 0) {
            if (msg.len == 0) continue;
            Arena a;
            arena_init(&a, 4096u);
            const JsonVal *obj = json_parse(msg.data, msg.len, &a, NULL);
            bool matched = json_rpc_is_response(obj, req_id);
            arena_free(&a);
            if (matched) {
                if (resp_json_out) buf_append(resp_json_out, msg.data, msg.len);
                buf_free(&msg);
                return true;
            }
        }
        if (fr < 0) {
            buf_free(&msg);
            mcp_stdio_kill(sv);
            snprintf(err_out, err_cap, "MCP server '%s' emitted malformed Content-Length frame", sv->name);
            return false;
        }

        if (cancel_flag && *cancel_flag) {
            buf_free(&msg);
            mcp_stdio_kill(sv);
            snprintf(err_out, err_cap, "MCP call cancelled");
            return false;
        }
        uint64_t now = now_mono_ns();
        if (now >= deadline) {
            buf_free(&msg);
            mcp_stdio_kill(sv);
            snprintf(err_out, err_cap, "MCP server '%s' timed out after %ds",
                     sv->name, timeout_sec > 0 ? timeout_sec : MCP_DEFAULT_TIMEOUT);
            return false;
        }
        int rem_ms = (int)((deadline - now) / 1000000ULL);
        if (rem_ms > 100) rem_ms = 100;

        struct pollfd pfds[2];
        int nfds = 0;
        int out_i = -1, err_i = -1;
        if (sv->out_fd >= 0) {
            out_i = nfds;
            pfds[nfds++] = (struct pollfd){ .fd = sv->out_fd, .events = POLLIN, .revents = 0 };
        }
        if (sv->err_fd >= 0) {
            err_i = nfds;
            pfds[nfds++] = (struct pollfd){ .fd = sv->err_fd, .events = POLLIN, .revents = 0 };
        }
        if (nfds == 0) break;

        int pr = poll(pfds, (nfds_t)nfds, rem_ms);
        if (pr < 0) {
            if (errno == EINTR) continue;
            buf_free(&msg);
            mcp_stdio_kill(sv);
            snprintf(err_out, err_cap, "poll error reading MCP server '%s'", sv->name);
            return false;
        }
        if (pr == 0) continue;

        if (err_i >= 0 && (pfds[err_i].revents & (POLLIN | POLLHUP | POLLERR))) {
            ssize_t r = read(sv->err_fd, tmp, sizeof(tmp));
            if (r > 0) append_err_tail(sv, tmp, (size_t)r);
            else if (r == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
                close(sv->err_fd);
                sv->err_fd = -1;
            }
        }
        if (out_i >= 0 && (pfds[out_i].revents & (POLLIN | POLLHUP | POLLERR))) {
            ssize_t r = read(sv->out_fd, tmp, sizeof(tmp));
            if (r > 0) {
                if (sv->read_buf.len + (size_t)r > MCP_MAX_RESP_BYTES) {
                    buf_free(&msg);
                    mcp_stdio_kill(sv);
                    snprintf(err_out, err_cap, "MCP server '%s' exceeded %uB response cap",
                             sv->name, MCP_MAX_RESP_BYTES);
                    return false;
                }
                buf_append(&sv->read_buf, tmp, (size_t)r);
            } else if (r == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
                buf_free(&msg);
                char tail_copy[160];
                copy_single_line_utf8(tail_copy, sizeof(tail_copy), sv->err_tail, strlen(sv->err_tail));
                mcp_stdio_kill(sv);
                if (tail_copy[0]) {
                    snprintf(err_out, err_cap, "MCP server '%s' exited prematurely (%s)", sv->name, tail_copy);
                } else {
                    snprintf(err_out, err_cap, "MCP server '%s' exited prematurely", sv->name);
                }
                return false;
            }
        }
    }
    buf_free(&msg);
    mcp_stdio_kill(sv);
    snprintf(err_out, err_cap, "MCP server '%s' closed stdout", sv->name);
    return false;
}

/* ---- Streamable HTTP transport (MCP 2025-03-26) ---- */

static bool extract_http_jsonrpc(const char *body, size_t len, uint64_t req_id, Buf *json_out) {
    buf_clear(json_out);
    if (!body || len == 0) return false;
    size_t i = 0;
    while (i < len && (body[i] == ' ' || body[i] == '\t' || body[i] == '\r' || body[i] == '\n')) i++;
    if (i < len && body[i] == '{') {
        Arena a;
        arena_init(&a, 4096u);
        const JsonVal *obj = json_parse(body + i, len - i, &a, NULL);
        bool ok = json_rpc_is_response(obj, req_id);
        arena_free(&a);
        if (!ok) return false;
        buf_append(json_out, body + i, len - i);
        return true;
    }

    /* Parse text/event-stream (SSE) frames collecting `data:` lines per event. */
    Buf ev;
    buf_init(&ev);
    size_t pos = 0;
    bool found_exact = false;
    while (pos <= len) {
        size_t eol = pos;
        while (eol < len && body[eol] != '\n') eol++;
        size_t llen = eol - pos;
        if (llen > 0 && body[pos + llen - 1u] == '\r') llen--;
        const char *line = body + pos;
        bool at_end = (eol >= len);
        pos = at_end ? (len + 1u) : (eol + 1u);

        if (llen == 0 || at_end) {
            if (llen > 0 && strncmp(line, "data:", 5u) == 0) {
                const char *d = line + 5u;
                size_t dl = llen - 5u;
                if (dl > 0 && *d == ' ') { d++; dl--; }
                if (ev.len > 0) buf_append_ch(&ev, '\n');
                buf_append(&ev, d, dl);
            }
            if (ev.len > 0) {
                Arena a;
                arena_init(&a, 4096u);
                const JsonVal *obj = json_parse(ev.data, ev.len, &a, NULL);
                if (json_rpc_is_response(obj, req_id)) {
                    buf_clear(json_out);
                    buf_append(json_out, ev.data, ev.len);
                    found_exact = true;
                }
                arena_free(&a);
                buf_clear(&ev);
                if (found_exact) break;
            }
        } else if (strncmp(line, "data:", 5u) == 0) {
            const char *d = line + 5u;
            size_t dl = llen - 5u;
            if (dl > 0 && *d == ' ') { d++; dl--; }
            if (ev.len > 0) buf_append_ch(&ev, '\n');
            buf_append(&ev, d, dl);
        }
    }
    buf_free(&ev);
    return found_exact;
}

static bool mcp_http_rpc(McpServer *sv, const char *method, const char *params_json,
                         bool expect_reply, int timeout_sec,
                         volatile sig_atomic_t *cancel_flag,
                         Buf *resp_json_out, char *err_out, size_t err_cap) {
    if (resp_json_out) buf_clear(resp_json_out);
    uint64_t req_id = expect_reply ? (sv->next_rpc_id++) : 0;

    Buf req;
    buf_init(&req);
    if (expect_reply) {
        buf_append_f(&req, "{\"jsonrpc\":\"2.0\",\"id\":%llu,\"method\":", (unsigned long long)req_id);
    } else {
        buf_append_str(&req, "{\"jsonrpc\":\"2.0\",\"method\":");
    }
    buf_append_json_str(&req, method, strlen(method));
    if (params_json && params_json[0]) {
        buf_append_str(&req, ",\"params\":");
        buf_append_str(&req, params_json);
    }
    buf_append_ch(&req, '}');

    /* Expand URL and header templates strictly in ephemeral wiped memory. */
    Buf exp_url;
    buf_init(&exp_url);
    mcp_expand_env_template(sv->url, &exp_url);

    Buf exp_hvals[MCP_MAX_KVS];
    HttpHeader hdrs[MCP_MAX_KVS + 3u];
    size_t nh = 0;
    hdrs[nh++] = (HttpHeader){ "Accept", "application/json, text/event-stream" };
    hdrs[nh++] = (HttpHeader){ "MCP-Protocol-Version", MCP_PROTO_VERSION };
    if (sv->session_id[0]) {
        hdrs[nh++] = (HttpHeader){ "Mcp-Session-Id", sv->session_id };
    }
    size_t custom_n = sv->header_len > MCP_MAX_KVS ? MCP_MAX_KVS : sv->header_len;
    for (size_t i = 0; i < custom_n; i++) {
        buf_init(&exp_hvals[i]);
        mcp_expand_env_template(sv->headers[i].val, &exp_hvals[i]);
        hdrs[nh++] = (HttpHeader){ sv->headers[i].key, exp_hvals[i].data ? exp_hvals[i].data : "" };
    }

    HttpResp hresp;
    http_resp_init(&hresp);
    char new_sid[256];
    new_sid[0] = '\0';
    bool ok = http_post_json_ex(exp_url.data ? exp_url.data : "", NULL,
                                hdrs, nh, req.data, req.len,
                                timeout_sec > 0 ? timeout_sec : MCP_DEFAULT_TIMEOUT,
                                cancel_flag, &hresp, new_sid, sizeof(new_sid));

    /* Immediately wipe expanded URL & header secrets from heap memory. */
    buf_wipe_free(&exp_url);
    for (size_t i = 0; i < custom_n; i++) buf_wipe_free(&exp_hvals[i]);
    buf_free(&req);

    if (!ok) {
        /* Report server name cleanly without echoing expanded URL secrets. */
        snprintf(err_out, err_cap, "MCP HTTP transport error on '%s'", sv->name);
        http_resp_free(&hresp);
        return false;
    }
    if (new_sid[0]) {
        copy_single_line_utf8(sv->session_id, sizeof(sv->session_id), new_sid, strlen(new_sid));
    }
    if (!expect_reply && (hresp.status == 200 || hresp.status == 202 || hresp.status == 204)) {
        http_resp_free(&hresp);
        return true;
    }
    if (hresp.status < 200 || hresp.status >= 300) {
        snprintf(err_out, err_cap, "MCP HTTP server '%s' returned status %d", sv->name, hresp.status);
        http_resp_free(&hresp);
        return false;
    }
    if (!expect_reply) {
        http_resp_free(&hresp);
        return true;
    }
    if (!extract_http_jsonrpc(hresp.body.data ? hresp.body.data : "", hresp.body.len,
                              req_id, resp_json_out)) {
        snprintf(err_out, err_cap, "MCP HTTP server '%s' returned invalid JSON-RPC payload", sv->name);
        http_resp_free(&hresp);
        return false;
    }
    http_resp_free(&hresp);
    return true;
}

static bool mcp_rpc(McpPool *pool, McpServer *sv, const char *method, const char *params_json,
                    bool expect_reply, volatile sig_atomic_t *cancel_flag,
                    Buf *resp_json_out, char *err_out, size_t err_cap) {
    int to = pool->call_timeout_sec > 0 ? pool->call_timeout_sec : MCP_DEFAULT_TIMEOUT;
    if (sv->transport == MCP_TRANS_HTTP) {
        return mcp_http_rpc(sv, method, params_json, expect_reply, to,
                            cancel_flag, resp_json_out, err_out, err_cap);
    }
    return mcp_stdio_rpc(sv, method, params_json, expect_reply, to,
                         cancel_flag, resp_json_out, err_out, err_cap);
}

static bool mcp_ensure_ready(McpPool *pool, McpServer *sv, volatile sig_atomic_t *cancel_flag,
                             char *err_out, size_t err_cap) {
    if (sv->disabled) {
        snprintf(err_out, err_cap, "MCP server '%s' is disabled", sv->name);
        return false;
    }
    if (!sv->trusted) {
        snprintf(err_out, err_cap,
                 "project MCP server '%s' is untrusted (run /mcp trust or 'zaiq mcp trust' to allow)",
                 sv->name);
        return false;
    }
    if (sv->initialized && (sv->transport == MCP_TRANS_HTTP || sv->pid > 0)) return true;

    const char *init_params =
        "{\"protocolVersion\":\"" MCP_PROTO_VERSION "\","
        "\"capabilities\":{},"
        "\"clientInfo\":{\"name\":\"zaiq\",\"version\":\"" ZAIQ_VERSION "\"}}";
    Buf resp;
    buf_init(&resp);
    if (!mcp_rpc(pool, sv, "initialize", init_params, true, cancel_flag, &resp, err_out, err_cap)) {
        buf_free(&resp);
        return false;
    }
    Arena a;
    arena_init(&a, 4096u);
    const JsonVal *root = json_parse(resp.data ? resp.data : "", resp.len, &a, NULL);
    const JsonVal *errv = root ? json_get(root, "error") : NULL;
    if (!root || errv) {
        const char *em = errv ? json_get_str(errv, "message", "initialize failed") : "invalid initialize reply";
        snprintf(err_out, err_cap, "MCP '%s' initialize error: %.160s", sv->name, em);
        arena_free(&a);
        buf_free(&resp);
        mcp_stdio_kill(sv);
        return false;
    }
    arena_free(&a);
    buf_free(&resp);

    /* Send notifications/initialized; fail cleanly on cancel or stdio broken pipe/kill. */
    char nerr[128];
    nerr[0] = '\0';
    bool n_ok = mcp_rpc(pool, sv, "notifications/initialized", "{}", false, cancel_flag, NULL, nerr, sizeof(nerr));
    if (cancel_flag && *cancel_flag) {
        snprintf(err_out, err_cap, "MCP '%s' initialization cancelled", sv->name);
        return false;
    }
    if (sv->transport == MCP_TRANS_STDIO && (!n_ok || sv->pid <= 0)) {
        snprintf(err_out, err_cap, "%s", nerr[0] ? nerr : "MCP stdio server died during initialized notification");
        return false;
    }
    sv->initialized = true;
    return true;
}

bool mcp_refresh_server(McpPool *pool, McpServer *sv, volatile sig_atomic_t *cancel_flag,
                        char *err_out, size_t err_cap) {
    if (err_out && err_cap) err_out[0] = '\0';
    if (!pool || !sv) return false;
    if (!mcp_ensure_ready(pool, sv, cancel_flag, err_out, err_cap)) return false;

    Buf resp;
    buf_init(&resp);
    if (!mcp_rpc(pool, sv, "tools/list", "{}", true, cancel_flag, &resp, err_out, err_cap)) {
        buf_free(&resp);
        return false;
    }

    Arena a;
    arena_init(&a, 16384u);
    const JsonVal *root = json_parse(resp.data ? resp.data : "", resp.len, &a, NULL);
    const JsonVal *errv = root ? json_get(root, "error") : NULL;
    const JsonVal *res  = root ? json_get(root, "result") : NULL;
    const JsonVal *tarr = res ? json_get(res, "tools") : NULL;
    if (!root || errv || !tarr || tarr->type != JSON_ARR) {
        const char *em = errv ? json_get_str(errv, "message", "tools/list error") : "invalid tools/list reply";
        snprintf(err_out, err_cap, "MCP '%s' tools/list failed: %.160s", sv->name, em);
        arena_free(&a);
        buf_free(&resp);
        return false;
    }

    server_clear_tools(sv);
    size_t n = tarr->u.arr.len;
    if (n > MCP_MAX_TOOLS) n = MCP_MAX_TOOLS;
    if (n > 0) {
        sv->tools = (McpToolInfo *)calloc(n, sizeof(McpToolInfo));
        if (!sv->tools) {
            arena_free(&a);
            buf_free(&resp);
            snprintf(err_out, err_cap, "out of memory");
            return false;
        }
        Buf sb;
        buf_init(&sb);
        size_t wi = 0;
        for (size_t i = 0; i < n; i++) {
            const JsonVal *tv = &tarr->u.arr.items[i];
            const char *tn = json_get_str(tv, "name", NULL);
            if (!tn || !tn[0]) continue;
            const char *td = json_get_str(tv, "description", "");
            copy_single_line_utf8(sv->tools[wi].name, sizeof(sv->tools[wi].name), tn, strlen(tn));
            copy_single_line_utf8(sv->tools[wi].description, sizeof(sv->tools[wi].description), td, strlen(td));
            const JsonVal *ann = json_get(tv, "annotations");
            sv->tools[wi].read_only_hint = (ann && ann->type == JSON_OBJ &&
                                            json_get_bool(ann, "readOnlyHint", false));
            const JsonVal *sch = json_get(tv, "inputSchema");
            buf_clear(&sb);
            if (sch && json_append_val(sch, &sb, 0) && sb.len > 0) {
                sv->tools[wi].input_schema_json = (char *)malloc(sb.len + 1u);
                if (sv->tools[wi].input_schema_json) {
                    memcpy(sv->tools[wi].input_schema_json, sb.data, sb.len + 1u);
                }
            }
            wi++;
        }
        buf_free(&sb);
        sv->tool_len = wi;
    }
    sv->tools_loaded = true;
    sv->tools_verified_live = true;
    sv->cache_ts = now_unix_sec();
    arena_free(&a);
    buf_free(&resp);

    cache_save(pool);
    return true;
}

void mcp_restart(McpPool *pool, const char *server_name) {
    if (!pool) return;
    for (size_t i = 0; i < pool->len; i++) {
        McpServer *sv = &pool->servers[i];
        if (server_name && server_name[0] && strcasecmp(sv->name, server_name) != 0) continue;
        mcp_stdio_kill(sv);
        sv->session_id[0] = '\0';
        sv->initialized = false;
        sv->tools_verified_live = false;
    }
}

size_t mcp_active_server_count(const McpPool *pool, bool is_agy_provider) {
    if (!pool) return 0;
    size_t n = 0;
    for (size_t i = 0; i < pool->len; i++) {
        if (pool->servers[i].disabled) continue;
        if (is_agy_provider && pool->servers[i].agy_native) continue;
        n++;
    }
    return n;
}

void mcp_append_system_block(const McpPool *pool, bool is_agy_provider, Buf *out) {
    if (!pool || !out) return;
    if (is_agy_provider) return; /* agy manages its own MCP server connections natively. */
    size_t active = mcp_active_server_count(pool, false);
    if (active == 0) return;

    buf_append_str(out,
                   "\n\n[MCP SERVERS — LAZY META-TOOLS]\n"
                   "Use mcp_list(server?, query?) to inspect tool schemas on demand, "
                   "and mcp_call(server, tool, arguments) to invoke them:\n");
    for (size_t i = 0; i < pool->len; i++) {
        const McpServer *sv = &pool->servers[i];
        if (sv->disabled) continue;
        buf_append_f(out, "- %s [%s, %s",
                     sv->name,
                     sv->transport == MCP_TRANS_HTTP ? "http" : "stdio",
                     sv->trusted ? "trusted" : "untrusted");
        if (sv->tools_loaded) buf_append_f(out, ", %zu cached tools", sv->tool_len);
        buf_append_str(out, "]\n");
    }
}

bool mcp_tool_list(McpPool *pool, const char *server_filter, const char *query,
                   bool is_agy_provider, volatile sig_atomic_t *cancel_flag,
                   Buf *out, bool *is_err_out) {
    if (is_err_out) *is_err_out = false;
    if (!pool || !out) return false;
    if (pool->len == 0) {
        buf_append_str(out, "no MCP servers configured");
        return true;
    }

    bool want_tools = (server_filter != NULL) || (query != NULL);
    if (!want_tools) {
        for (size_t i = 0; i < pool->len; i++) {
            const McpServer *sv = &pool->servers[i];
            buf_append_f(out, "- %s [%s | %s | %s",
                         sv->name,
                         sv->transport == MCP_TRANS_HTTP ? "http" : "stdio",
                         sv->scope == EXT_SCOPE_PROJECT ? "project" : "global",
                         sv->disabled ? "disabled" : (sv->trusted ? "trusted" : "untrusted"));
            if (is_agy_provider && sv->agy_native) buf_append_str(out, " | managed-by-agy");
            if (sv->tools_loaded) buf_append_f(out, " | %zu tools", sv->tool_len);
            buf_append_f(out, "] (%s)\n", sv->origin);
        }
        return true;
    }

    size_t matched_sv = 0, matched_tools = 0;
    for (size_t i = 0; i < pool->len; i++) {
        McpServer *sv = &pool->servers[i];
        if (sv->disabled) continue;
        if (is_agy_provider && sv->agy_native) continue;
        if (server_filter && server_filter[0] && strcasecmp(sv->name, server_filter) != 0) continue;
        matched_sv++;
        if (!sv->trusted) {
            buf_append_f(out, "- %s: untrusted project server (run /mcp trust or 'zaiq mcp trust')\n", sv->name);
            continue;
        }
        if (!sv->tools_loaded) {
            char rerr[256];
            if (!mcp_refresh_server(pool, sv, cancel_flag, rerr, sizeof(rerr))) {
                buf_append_f(out, "- %s: error loading tools (%s)\n", sv->name, rerr);
                if (server_filter && server_filter[0] && is_err_out) *is_err_out = true;
                continue;
            }
        }
        for (size_t k = 0; k < sv->tool_len; k++) {
            const McpToolInfo *t = &sv->tools[k];
            if (query && query[0] &&
                !str_contains_ci(t->name, query) &&
                !str_contains_ci(t->description, query) &&
                !str_contains_ci(sv->name, query)) {
                continue;
            }
            if (out->len >= MCP_LIST_OUTPUT_CAP) {
                buf_append_str(out, "... (output capped; narrow server or query)\n");
                return true;
            }
            buf_append_f(out, "- %s::%s%s — %s\n  schema: %s\n",
                         sv->name, t->name,
                         t->read_only_hint ? " [readOnly]" : "",
                         t->description[0] ? t->description : "(no description)",
                         t->input_schema_json ? t->input_schema_json : "{}");
            matched_tools++;
        }
    }

    if (matched_sv == 0 && server_filter && server_filter[0]) {
        buf_append_f(out, "error: MCP server '%s' not found", server_filter);
        if (is_err_out) *is_err_out = true;
    } else if (matched_tools == 0 && out->len == 0) {
        buf_append_str(out, "no matching MCP tools found");
    }
    return true;
}

bool mcp_tool_call(McpPool *pool, const char *server_name, const char *tool_name,
                   const char *arguments_json, bool read_only, bool is_agy_provider,
                   Store *store, const CompactCfg *cfg,
                   volatile sig_atomic_t *cancel_flag,
                   Buf *out, uint64_t *blob_id_out, bool *is_err_out) {
    if (blob_id_out) *blob_id_out = 0;
    if (is_err_out) *is_err_out = false;
    if (!pool || !out || !server_name || !server_name[0] || !tool_name || !tool_name[0]) {
        if (out) buf_append_str(out, "error: mcp_call requires 'server' and 'tool'");
        if (is_err_out) *is_err_out = true;
        return true;
    }

    McpServer *sv = mcp_find_server(pool, server_name);
    if (!sv) {
        buf_append_f(out, "error: MCP server '%s' not found (call mcp_list to see configured servers)",
                     server_name);
        if (is_err_out) *is_err_out = true;
        return true;
    }
    if (is_agy_provider && sv->agy_native) {
        buf_append_f(out, "error: MCP server '%s' is already managed natively by agy", sv->name);
        if (is_err_out) *is_err_out = true;
        return true;
    }
    if (sv->disabled) {
        buf_append_f(out, "error: MCP server '%s' is disabled", sv->name);
        if (is_err_out) *is_err_out = true;
        return true;
    }
    if (!sv->trusted) {
        buf_append_f(out,
                     "error: project MCP server '%s' is untrusted (run /mcp trust or 'zaiq mcp trust' to allow)",
                     sv->name);
        if (is_err_out) *is_err_out = true;
        return true;
    }

    /* Fail-closed read-only (--ro) guard: require live in-process tools/list verification
     * (never trust repo-local mcp_cache.json for --ro) and annotations.readOnlyHint == true. */
    if (read_only) {
        if (!sv->tools_verified_live) {
            char rerr[256];
            if (!mcp_refresh_server(pool, sv, cancel_flag, rerr, sizeof(rerr))) {
                buf_append_f(out, "error: cannot verify readOnlyHint for '%s::%s': %s",
                             sv->name, tool_name, rerr);
                if (is_err_out) *is_err_out = true;
                return true;
            }
        }
        bool ro_ok = false;
        for (size_t i = 0; i < sv->tool_len; i++) {
            if (strcmp(sv->tools[i].name, tool_name) == 0) {
                ro_ok = sv->tools[i].read_only_hint;
                break;
            }
        }
        if (!ro_ok) {
            buf_append_f(out,
                         "error: MCP tool '%s::%s' is blocked in read-only (--ro) mode "
                         "(requires annotations.readOnlyHint: true)",
                         sv->name, tool_name);
            if (is_err_out) *is_err_out = true;
            return true;
        }
    }

    char rerr[256];
    rerr[0] = '\0';
    if (!mcp_ensure_ready(pool, sv, cancel_flag, rerr, sizeof(rerr))) {
        buf_append_f(out, "error: %s", rerr);
        if (is_err_out) *is_err_out = true;
        return true;
    }

    /* Validate/normalize arguments_json as a JSON object (default {}). */
    Buf norm_args;
    buf_init(&norm_args);
    if (arguments_json && arguments_json[0]) {
        Arena aa;
        arena_init(&aa, 4096u);
        const JsonVal *av = json_parse(arguments_json, strlen(arguments_json), &aa, NULL);
        if (!av || av->type != JSON_OBJ) {
            arena_free(&aa);
            buf_free(&norm_args);
            buf_append_str(out, "error: mcp_call 'arguments' must be a valid JSON object");
            if (is_err_out) *is_err_out = true;
            return true;
        }
        (void)json_append_val(av, &norm_args, 0);
        arena_free(&aa);
    } else {
        buf_append_str(&norm_args, "{}");
    }

    Buf params;
    buf_init(&params);
    buf_append_str(&params, "{\"name\":");
    buf_append_json_str(&params, tool_name, strlen(tool_name));
    buf_append_str(&params, ",\"arguments\":");
    buf_append(&params, norm_args.data, norm_args.len);
    buf_append_ch(&params, '}');
    buf_free(&norm_args);

    Buf resp;
    buf_init(&resp);
    if (!mcp_rpc(pool, sv, "tools/call", params.data, true, cancel_flag, &resp, rerr, sizeof(rerr))) {
        buf_free(&params);
        buf_free(&resp);
        buf_append_f(out, "error: %s", rerr);
        if (is_err_out) *is_err_out = true;
        return true;
    }
    buf_free(&params);

    Arena a;
    arena_init(&a, 16384u);
    const JsonVal *root = json_parse(resp.data ? resp.data : "", resp.len, &a, NULL);
    const JsonVal *errv = root ? json_get(root, "error") : NULL;
    const JsonVal *res  = root ? json_get(root, "result") : NULL;
    if (!root || errv || !res) {
        const char *em = errv ? json_get_str(errv, "message", "MCP tool call error") : "invalid tools/call response";
        buf_append_f(out, "error: MCP '%s::%s' failed: %s", sv->name, tool_name, em);
        if (is_err_out) *is_err_out = true;
        arena_free(&a);
        buf_free(&resp);
        return true;
    }

    bool tool_err = json_get_bool(res, "isError", false);
    if (is_err_out) *is_err_out = tool_err;

    Buf text;
    buf_init(&text);
    const JsonVal *carr = json_get(res, "content");
    if (carr && carr->type == JSON_ARR) {
        for (size_t i = 0; i < carr->u.arr.len; i++) {
            const JsonVal *item = &carr->u.arr.items[i];
            const char *itype = json_get_str(item, "type", "text");
            if (text.len > 0) buf_append_ch(&text, '\n');
            if (strcmp(itype, "text") == 0) {
                size_t tl = 0;
                const char *ts = json_get_str_len(item, "text", &tl);
                if (ts && tl > 0) buf_append(&text, ts, tl);
            } else {
                buf_append_f(&text, "[%s content]", itype);
            }
        }
    } else {
        (void)json_append_val(res, &text, 0);
    }
    arena_free(&a);
    buf_free(&resp);

    /* Automatically externalize bulky MCP outputs (> blob_threshold_bytes) to B# pointer. */
    size_t thresh = (cfg && cfg->blob_threshold_bytes > 0)
                  ? cfg->blob_threshold_bytes : HARN_DEFAULT_BLOB_THRESHOLD;
    if (store && text.len > thresh) {
        char label[256];
        snprintf(label, sizeof(label), "mcp:%s::%s", sv->name, tool_name);
        uint64_t bid = 0;
        Buf stub;
        buf_init(&stub);
        if (compact_externalize(store, thresh, label, text.data, text.len, &bid, &stub)) {
            buf_append(out, stub.data, stub.len);
            if (blob_id_out) *blob_id_out = bid;
            buf_free(&stub);
            buf_free(&text);
            return true;
        }
        buf_free(&stub);
    }

    if (text.len > 0) buf_append(out, text.data, text.len);
    else buf_append_str(out, "(empty MCP result)");
    buf_free(&text);
    return true;
}

bool mcp_tool_call_json(McpPool *pool, const char *args_json, size_t args_len,
                        bool read_only, bool is_agy_provider,
                        Store *store, const CompactCfg *cfg,
                        volatile sig_atomic_t *cancel_flag,
                        Buf *out, uint64_t *blob_id_out, bool *is_err_out) {
    Arena a;
    arena_init(&a, 8192u);
    const char *src = (args_json && args_len > 0) ? args_json : "{}";
    size_t slen = (args_json && args_len > 0) ? args_len : 2u;
    const JsonVal *av = json_parse(src, slen, &a, NULL);
    if (!av || av->type != JSON_OBJ) {
        arena_free(&a);
        if (out) buf_append_str(out, "error: invalid JSON arguments for mcp_call");
        if (is_err_out) *is_err_out = true;
        return true;
    }
    const char *sv = json_get_str(av, "server", "");
    const char *tl = json_get_str(av, "tool", "");
    const JsonVal *arg_v = json_get(av, "arguments");
    Buf ab;
    buf_init(&ab);
    if (arg_v && arg_v->type == JSON_OBJ) {
        (void)json_append_val(arg_v, &ab, 0);
    } else if (arg_v && arg_v->type == JSON_STR && arg_v->u.str.ptr && arg_v->u.str.len > 0) {
        buf_append(&ab, arg_v->u.str.ptr, arg_v->u.str.len);
    } else if (arg_v && arg_v->type != JSON_NULL) {
        buf_append_str(&ab, "invalid");
    }
    bool ok = mcp_tool_call(pool, sv, tl, ab.len > 0 ? ab.data : NULL,
                            read_only, is_agy_provider, store, cfg,
                            cancel_flag, out, blob_id_out, is_err_out);
    buf_free(&ab);
    arena_free(&a);
    return ok;
}
