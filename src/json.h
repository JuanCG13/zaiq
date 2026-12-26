#ifndef HARN_JSON_H
#define HARN_JSON_H

#include "core.h"

typedef enum {
    JSON_NULL = 0,
    JSON_BOOL,
    JSON_NUM,
    JSON_STR,
    JSON_ARR,
    JSON_OBJ
} JsonType;

typedef struct JsonVal JsonVal;

typedef struct {
    const char *key;
    size_t      key_len;
    JsonVal    *val;
} JsonPair;

struct JsonVal {
    JsonType type;
    union {
        bool   b;
        double num;
        struct { const char *ptr; size_t len; } str;
        struct { JsonVal *items; size_t len; } arr;
        struct { JsonPair *pairs; size_t len; } obj;
    } u;
};

JsonVal       *json_parse(const char *src, size_t len, Arena *a, const char **err_out);
const JsonVal *json_get(const JsonVal *obj, const char *key);
const char    *json_get_str(const JsonVal *obj, const char *key, const char *fallback);
const char    *json_get_str_len(const JsonVal *obj, const char *key, size_t *len_out);
int64_t        json_get_i64(const JsonVal *obj, const char *key, int64_t fallback);
bool           json_get_bool(const JsonVal *obj, const char *key, bool fallback);
size_t         json_arr_len(const JsonVal *arr);
const JsonVal *json_arr_get(const JsonVal *arr, size_t idx);

#endif
