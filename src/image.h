#ifndef HARN_IMAGE_H
#define HARN_IMAGE_H

#include "core.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define HARN_IMG_MAX_ATTACH 8u
#define HARN_IMG_MAX_BYTES  (20u * 1024u * 1024u)
#define HARN_IMG_EST_TOKENS 1600u

typedef enum {
    VISION_UNKNOWN = 0,
    VISION_YES     = 1,
    VISION_NO      = 2
} VisionCap;

typedef struct {
    char     id[24];
    char     path[4096];
    char     name[128];
    char     mime[32];
    char     format[8];
    char     source[24];
    uint32_t width;
    uint32_t height;
    size_t   bytes;
    uint64_t hash64;
} HarnImage;

typedef struct {
    HarnImage items[HARN_IMG_MAX_ATTACH];
    size_t    count;
} HarnImageList;

void image_list_init(HarnImageList *l);
void image_list_clear(HarnImageList *l);
bool image_list_remove(HarnImageList *l, size_t idx_1based);

void image_fmt_size(size_t bytes, char *dst, size_t dst_cap);
bool image_looks_like_path_or_uri(const char *raw);

bool image_inspect_bytes(const unsigned char *data, size_t len,
                         char *fmt_out, size_t fmt_cap,
                         char *mime_out, size_t mime_cap,
                         char *ext_out, size_t ext_cap,
                         uint32_t *w_out, uint32_t *h_out,
                         char *err_out, size_t err_cap);

bool image_attach_file(HarnImageList *list, const char *store_dir,
                       const char *raw_path, const char *source,
                       char *err_out, size_t err_cap);

bool image_attach_clipboard(HarnImageList *list, const char *store_dir,
                            char *err_out, size_t err_cap);

bool image_append_base64(Buf *out, const unsigned char *data, size_t len);

/* Append lightweight metadata lines for working memory / session.jsonl / agy prompts. */
void image_append_metadata_text(const HarnImageList *list, bool for_agy, Buf *out);

/* Build OpenAI-compatible multimodal content JSON array: [{"type":"text",...},{"type":"image_url",...}]. */
bool image_build_openrouter_parts(const HarnImageList *list, const char *user_text,
                                  Buf *content_json_out, char *err_out, size_t err_cap);

/* Check vision support lazily: OpenRouter caches /api/v1/models input_modalities for 24h;
 * agy uses read_file on saved local images for Gemini/Claude models. */
VisionCap image_check_vision(const char *store_dir, bool is_agy, const char *model,
                             char *reason_out, size_t reason_cap);

#endif
