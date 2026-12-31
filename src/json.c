#include "json.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>

#define JSON_MAX_DEPTH 64

typedef struct {
    const char *src;
    size_t      len;
    size_t      pos;
    Arena      *arena;
    const char *err;
} JsonParser;

static void skip_ws(JsonParser *p) {
    while (p->pos < p->len) {
        char c = p->src[p->pos];
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r') p->pos++;
        else break;
    }
}

static bool fail(JsonParser *p, const char *msg) {
    if (!p->err) p->err = msg;
    return false;
}

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

static bool parse_hex4(JsonParser *p, uint32_t *out) {
    if (p->pos + 4u > p->len) return fail(p, "truncated unicode escape");
    uint32_t v = 0;
    for (int i = 0; i < 4; i++) {
        int h = hex_val(p->src[p->pos + (size_t)i]);
        if (h < 0) return fail(p, "invalid hex escape");
        v = (v << 4) | (uint32_t)h;
    }
    p->pos += 4u;
    *out = v;
    return true;
}

static bool buf_append_utf8(Buf *b, uint32_t cp) {
    char tmp[4];
    size_t n = 0;
    if (cp <= 0x7Fu) {
        tmp[0] = (char)cp;
        n = 1;
    } else if (cp <= 0x7FFu) {
        tmp[0] = (char)(0xC0u | (cp >> 6));
        tmp[1] = (char)(0x80u | (cp & 0x3Fu));
        n = 2;
    } else if (cp <= 0xFFFFu) {
        tmp[0] = (char)(0xE0u | (cp >> 12));
        tmp[1] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
        tmp[2] = (char)(0x80u | (cp & 0x3Fu));
        n = 3;
    } else if (cp <= 0x10FFFFu) {
        tmp[0] = (char)(0xF0u | (cp >> 18));
        tmp[1] = (char)(0x80u | ((cp >> 12) & 0x3Fu));
        tmp[2] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
        tmp[3] = (char)(0x80u | (cp & 0x3Fu));
        n = 4;
    } else {
        return false;
    }
    return buf_append(b, tmp, n);
}

static bool parse_string(JsonParser *p, const char **ptr_out, size_t *len_out) {
    if (p->pos >= p->len || p->src[p->pos] != '"') return fail(p, "expected '\"'");
    p->pos++;
    size_t start = p->pos;
    bool has_escape = false;
    while (p->pos < p->len) {
        unsigned char c = (unsigned char)p->src[p->pos];
        if (c == '"') break;
        if (c == '\\') {
            has_escape = true;
            p->pos += 2u;
            continue;
        }
        if (c < 0x20u) return fail(p, "unescaped control character");
        p->pos++;
    }
    if (p->pos >= p->len || p->src[p->pos] != '"') return fail(p, "unterminated string");

    if (!has_escape) {
        size_t slen = p->pos - start;
        char *copy = arena_strndup(p->arena, p->src + start, slen);
        if (!copy) return fail(p, "oom");
        p->pos++;
        *ptr_out = copy;
        *len_out = slen;
        return true;
    }

    size_t end = p->pos;
    p->pos = start;
    Buf tmp;
    buf_init(&tmp);
    while (p->pos < end) {
        char c = p->src[p->pos++];
        if (c != '\\') {
            if (!buf_append_ch(&tmp, c)) { buf_free(&tmp); return fail(p, "oom"); }
            continue;
        }
        if (p->pos >= end) { buf_free(&tmp); return fail(p, "trailing backslash"); }
        char e = p->src[p->pos++];
        switch (e) {
            case '"':  if (!buf_append_ch(&tmp, '"'))  goto oom; break;
            case '\\': if (!buf_append_ch(&tmp, '\\')) goto oom; break;
            case '/':  if (!buf_append_ch(&tmp, '/'))  goto oom; break;
            case 'b':  if (!buf_append_ch(&tmp, '\b')) goto oom; break;
            case 'f':  if (!buf_append_ch(&tmp, '\f')) goto oom; break;
            case 'n':  if (!buf_append_ch(&tmp, '\n')) goto oom; break;
            case 'r':  if (!buf_append_ch(&tmp, '\r')) goto oom; break;
            case 't':  if (!buf_append_ch(&tmp, '\t')) goto oom; break;
            case 'u': {
                uint32_t hi = 0;
                if (!parse_hex4(p, &hi)) { buf_free(&tmp); return false; }
                uint32_t cp = hi;
                if (hi >= 0xD800u && hi <= 0xDBFFu) {
                    if (p->pos + 2u <= end && p->src[p->pos] == '\\' && p->src[p->pos + 1u] == 'u') {
                        p->pos += 2u;
                        uint32_t lo = 0;
                        if (!parse_hex4(p, &lo)) { buf_free(&tmp); return false; }
                        if (lo < 0xDC00u || lo > 0xDFFFu) {
                            buf_free(&tmp);
                            return fail(p, "invalid low surrogate");
                        }
                        cp = 0x10000u + (((hi - 0xD800u) << 10) | (lo - 0xDC00u));
                    } else {
                        buf_free(&tmp);
                        return fail(p, "unpaired high surrogate");
                    }
                }
                if (!buf_append_utf8(&tmp, cp)) goto oom;
                break;
            }
            default:
                buf_free(&tmp);
                return fail(p, "invalid escape sequence");
        }
    }
    p->pos = end + 1u;
    char *copy = arena_strndup(p->arena, tmp.data ? tmp.data : "", tmp.len);
    size_t slen = tmp.len;
    if (tmp.data && tmp.cap > 0) {
        volatile unsigned char *vp = (volatile unsigned char *)tmp.data;
        for (size_t i = 0; i < tmp.cap; i++) vp[i] = 0;
    }
    buf_free(&tmp);
    if (!copy) return fail(p, "oom");
    *ptr_out = copy;
    *len_out = slen;
    return true;
oom:
    if (tmp.data && tmp.cap > 0) {
        volatile unsigned char *vp = (volatile unsigned char *)tmp.data;
        for (size_t i = 0; i < tmp.cap; i++) vp[i] = 0;
    }
    buf_free(&tmp);
    return fail(p, "oom");
}

static bool parse_value(JsonParser *p, JsonVal *out, int depth);

static bool parse_array(JsonParser *p, JsonVal *out, int depth) {
    p->pos++; /* '[' */
    out->type = JSON_ARR;
    out->u.arr.items = NULL;
    out->u.arr.len = 0;
    skip_ws(p);
    if (p->pos < p->len && p->src[p->pos] == ']') {
        p->pos++;
        return true;
    }

    size_t cap = 8, len = 0;
    JsonVal *tmp = (JsonVal *)malloc(cap * sizeof(JsonVal));
    if (!tmp) return fail(p, "oom");

    for (;;) {
        skip_ws(p);
        if (len == cap) {
            size_t new_cap = cap * 2u;
            JsonVal *np = (JsonVal *)realloc(tmp, new_cap * sizeof(JsonVal));
            if (!np) { free(tmp); return fail(p, "oom"); }
            tmp = np;
            cap = new_cap;
        }
        if (!parse_value(p, &tmp[len], depth + 1)) {
            free(tmp);
            return false;
        }
        len++;
        skip_ws(p);
        if (p->pos >= p->len) { free(tmp); return fail(p, "unterminated array"); }
        if (p->src[p->pos] == ',') { p->pos++; continue; }
        if (p->src[p->pos] == ']') { p->pos++; break; }
        free(tmp);
        return fail(p, "expected ',' or ']'");
    }

    JsonVal *dst = (JsonVal *)arena_alloc(p->arena, len * sizeof(JsonVal), _Alignof(JsonVal));
    if (!dst) { free(tmp); return fail(p, "oom"); }
    memcpy(dst, tmp, len * sizeof(JsonVal));
    free(tmp);
    out->u.arr.items = dst;
    out->u.arr.len = len;
    return true;
}

static bool parse_object(JsonParser *p, JsonVal *out, int depth) {
    p->pos++; /* '{' */
    out->type = JSON_OBJ;
    out->u.obj.pairs = NULL;
    out->u.obj.len = 0;
    skip_ws(p);
    if (p->pos < p->len && p->src[p->pos] == '}') {
        p->pos++;
        return true;
    }

    size_t cap = 8, len = 0;
    JsonPair *tmp = (JsonPair *)malloc(cap * sizeof(JsonPair));
    if (!tmp) return fail(p, "oom");

    for (;;) {
        skip_ws(p);
        if (p->pos >= p->len || p->src[p->pos] != '"') {
            free(tmp);
            return fail(p, "expected object key");
        }
        if (len == cap) {
            size_t new_cap = cap * 2u;
            JsonPair *np = (JsonPair *)realloc(tmp, new_cap * sizeof(JsonPair));
            if (!np) { free(tmp); return fail(p, "oom"); }
            tmp = np;
            cap = new_cap;
        }
        if (!parse_string(p, &tmp[len].key, &tmp[len].key_len)) {
            free(tmp);
            return false;
        }
        skip_ws(p);
        if (p->pos >= p->len || p->src[p->pos] != ':') {
            free(tmp);
            return fail(p, "expected ':'");
        }
        p->pos++;
        skip_ws(p);
        JsonVal *v = (JsonVal *)arena_alloc(p->arena, sizeof(JsonVal), _Alignof(JsonVal));
        if (!v) { free(tmp); return fail(p, "oom"); }
        if (!parse_value(p, v, depth + 1)) {
            free(tmp);
            return false;
        }
        tmp[len].val = v;
        len++;
        skip_ws(p);
        if (p->pos >= p->len) { free(tmp); return fail(p, "unterminated object"); }
        if (p->src[p->pos] == ',') { p->pos++; continue; }
        if (p->src[p->pos] == '}') { p->pos++; break; }
        free(tmp);
        return fail(p, "expected ',' or '}'");
    }

    JsonPair *dst = (JsonPair *)arena_alloc(p->arena, len * sizeof(JsonPair), _Alignof(JsonPair));
    if (!dst) { free(tmp); return fail(p, "oom"); }
    memcpy(dst, tmp, len * sizeof(JsonPair));
    free(tmp);
    out->u.obj.pairs = dst;
    out->u.obj.len = len;
    return true;
}

static bool parse_number(JsonParser *p, JsonVal *out) {
    char numbuf[64];
    size_t start = p->pos;
    if (p->src[p->pos] == '-') p->pos++;
    if (p->pos >= p->len || p->src[p->pos] < '0' || p->src[p->pos] > '9') {
        return fail(p, "invalid number");
    }
    if (p->src[p->pos] == '0') {
        p->pos++;
    } else {
        while (p->pos < p->len && p->src[p->pos] >= '0' && p->src[p->pos] <= '9') p->pos++;
    }
    if (p->pos < p->len && p->src[p->pos] == '.') {
        p->pos++;
        if (p->pos >= p->len || p->src[p->pos] < '0' || p->src[p->pos] > '9') {
            return fail(p, "invalid fraction");
        }
        while (p->pos < p->len && p->src[p->pos] >= '0' && p->src[p->pos] <= '9') p->pos++;
    }
    if (p->pos < p->len && (p->src[p->pos] == 'e' || p->src[p->pos] == 'E')) {
        p->pos++;
        if (p->pos < p->len && (p->src[p->pos] == '+' || p->src[p->pos] == '-')) p->pos++;
        if (p->pos >= p->len || p->src[p->pos] < '0' || p->src[p->pos] > '9') {
            return fail(p, "invalid exponent");
        }
        while (p->pos < p->len && p->src[p->pos] >= '0' && p->src[p->pos] <= '9') p->pos++;
    }

    size_t nlen = p->pos - start;
    if (nlen >= sizeof(numbuf)) return fail(p, "number too long");
    memcpy(numbuf, p->src + start, nlen);
    numbuf[nlen] = '\0';
    errno = 0;
    char *endptr = NULL;
    double val = strtod(numbuf, &endptr);
    if (errno == ERANGE || endptr != numbuf + nlen) return fail(p, "bad number");
    out->type = JSON_NUM;
    out->u.num = val;
    return true;
}

static bool parse_value(JsonParser *p, JsonVal *out, int depth) {
    if (depth > JSON_MAX_DEPTH) return fail(p, "max depth exceeded");
    skip_ws(p);
    if (p->pos >= p->len) return fail(p, "unexpected end of json");
    char c = p->src[p->pos];
    if (c == '"') {
        out->type = JSON_STR;
        return parse_string(p, &out->u.str.ptr, &out->u.str.len);
    }
    if (c == '{') return parse_object(p, out, depth);
    if (c == '[') return parse_array(p, out, depth);
    if (c == 't' && p->pos + 4u <= p->len && memcmp(p->src + p->pos, "true", 4u) == 0) {
        p->pos += 4u;
        out->type = JSON_BOOL;
        out->u.b = true;
        return true;
    }
    if (c == 'f' && p->pos + 5u <= p->len && memcmp(p->src + p->pos, "false", 5u) == 0) {
        p->pos += 5u;
        out->type = JSON_BOOL;
        out->u.b = false;
        return true;
    }
    if (c == 'n' && p->pos + 4u <= p->len && memcmp(p->src + p->pos, "null", 4u) == 0) {
        p->pos += 4u;
        out->type = JSON_NULL;
        return true;
    }
    if (c == '-' || (c >= '0' && c <= '9')) return parse_number(p, out);
    return fail(p, "unexpected token");
}

JsonVal *json_parse(const char *src, size_t len, Arena *a, const char **err_out) {
    if (err_out) *err_out = NULL;
    if (!src || !a) {
        if (err_out) *err_out = "null input";
        return NULL;
    }
    JsonParser p = { .src = src, .len = len, .pos = 0, .arena = a, .err = NULL };
    JsonVal *root = (JsonVal *)arena_alloc(a, sizeof(JsonVal), _Alignof(JsonVal));
    if (!root) {
        if (err_out) *err_out = "oom";
        return NULL;
    }
    if (!parse_value(&p, root, 0)) {
        if (err_out) *err_out = p.err ? p.err : "parse error";
        return NULL;
    }
    skip_ws(&p);
    if (p.pos != p.len) {
        if (err_out) *err_out = "trailing data";
        return NULL;
    }
    return root;
}

const JsonVal *json_get(const JsonVal *obj, const char *key) {
    if (!obj || obj->type != JSON_OBJ || !key) return NULL;
    size_t klen = strlen(key);
    for (size_t i = 0; i < obj->u.obj.len; i++) {
        const JsonPair *pr = &obj->u.obj.pairs[i];
        if (pr->key_len == klen && memcmp(pr->key, key, klen) == 0) return pr->val;
    }
    return NULL;
}

const char *json_get_str(const JsonVal *obj, const char *key, const char *fallback) {
    const JsonVal *v = json_get(obj, key);
    return (v && v->type == JSON_STR) ? v->u.str.ptr : fallback;
}

const char *json_get_str_len(const JsonVal *obj, const char *key, size_t *len_out) {
    const JsonVal *v = json_get(obj, key);
    if (!v || v->type != JSON_STR) {
        if (len_out) *len_out = 0;
        return NULL;
    }
    if (len_out) *len_out = v->u.str.len;
    return v->u.str.ptr;
}

int64_t json_get_i64(const JsonVal *obj, const char *key, int64_t fallback) {
    const JsonVal *v = json_get(obj, key);
    if (!v || v->type != JSON_NUM) return fallback;
    double d = v->u.num;
    /* Reject NaN, Inf, and out-of-range doubles before casting to int64_t (prevents float-cast-overflow UB). */
    if (!(d >= -9223372036854775808.0 && d < 9223372036854775808.0)) return fallback;
    return (int64_t)d;
}

bool json_get_bool(const JsonVal *obj, const char *key, bool fallback) {
    const JsonVal *v = json_get(obj, key);
    if (!v) return fallback;
    if (v->type == JSON_BOOL) return v->u.b;
    if (v->type == JSON_NUM) return v->u.num != 0.0;
    return fallback;
}

size_t json_arr_len(const JsonVal *arr) {
    return (arr && arr->type == JSON_ARR) ? arr->u.arr.len : 0;
}

const JsonVal *json_arr_get(const JsonVal *arr, size_t idx) {
    if (!arr || arr->type != JSON_ARR || idx >= arr->u.arr.len) return NULL;
    return &arr->u.arr.items[idx];
}
