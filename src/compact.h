#ifndef HARN_COMPACT_H
#define HARN_COMPACT_H

#include "store.h"

#define HARN_MAX_CONTEXT_CEIL       131072u /* 128K hard cap */
#define HARN_MAX_WORKMEM_CEIL       5000u   /* 5K hard cap */
#define HARN_DEFAULT_RESERVE_OUT    32768u
#define HARN_DEFAULT_CATALOG_TOKENS 1500u
#define HARN_DEFAULT_BLOB_THRESHOLD 2048u
#define HARN_AUTO_ROLL_PCT          90u

typedef struct {
    double bytes_per_tok; /* calibrated, clamped to [2.0, 5.0] */
    double safety_factor; /* default 1.05 */
} TokenCalib;

typedef struct {
    size_t      max_ctx_tokens;       /* always clamped <= 131072 */
    size_t      max_workmem_tokens;   /* always clamped <= 5000 */
    size_t      reserve_out_tokens;
    size_t      catalog_tokens;
    size_t      blob_threshold_bytes;
    const char *odd_path;             /* optional active odd/tasks/<f>.md */
} CompactCfg;

typedef enum {
    TURN_USER = 1,
    TURN_ASSISTANT,
    TURN_TOOL
} TurnRole;

typedef struct {
    uint32_t turn_id;
    TurnRole role;
    bool     pinned;
    uint64_t blob_id;
    char    *content;
    char    *summary_ptr;
    char    *tool_call_id;
    char    *tool_name;
    char    *tool_calls_json; /* raw JSON array for ASSISTANT tool calls */
} TurnMsg;

typedef struct {
    TurnMsg *items;
    size_t   len;
    size_t   cap;
    uint32_t next_id;
} TurnList;

typedef struct {
    size_t sys_tokens;
    size_t workmem_tokens;
    size_t catalog_tokens;
    size_t turns_tokens;
    size_t reserve_tokens;
    size_t total_tokens;
    size_t max_ctx_tokens;
    size_t max_workmem_tokens;
    size_t kept_turns;
    size_t dropped_turns;
    uint32_t mem_count;
    uint32_t blob_count;
} CompactStats;

void   calib_init(TokenCalib *c);
void   calib_update(TokenCalib *c, size_t prompt_bytes, size_t actual_prompt_tokens);
size_t calib_est_tokens(const TokenCalib *c, size_t bytes);
size_t calib_max_bytes_for_tokens(const TokenCalib *c, size_t max_tokens);

void   compact_cfg_init(CompactCfg *cfg);
void   compact_cfg_clamp(CompactCfg *cfg);

void   turns_init(TurnList *tl);
void   turns_free(TurnList *tl);
void   turns_retain_pinned(TurnList *tl);
void   turns_roll_keep_recent(TurnList *tl, size_t max_recent_turns, size_t *kept_recent_out);
bool   turns_push(TurnList *tl, TurnRole role, const char *content, const char *summary_ptr,
                  bool pinned, uint64_t blob_id, const char *tool_call_id,
                  const char *tool_name, const char *tool_calls_json);

bool   compact_externalize(Store *s, size_t threshold_bytes, const char *label,
                           const char *data, size_t len,
                           uint64_t *blob_id_out, Buf *stub_out);

bool   compact_build_workmem(const Store *s, const CompactCfg *cfg, const TokenCalib *calib,
                             const TurnList *turns, const char *objective, Buf *out);

bool   compact_assemble_messages_ex(const Store *s, const CompactCfg *cfg, const TokenCalib *calib,
                                    const TurnList *turns, const char *objective,
                                    const char *system_base, size_t extra_tokens,
                                    Buf *messages_json_out, size_t *prompt_bytes_out,
                                    CompactStats *stats_out);

bool   compact_assemble_messages(const Store *s, const CompactCfg *cfg, const TokenCalib *calib,
                                 const TurnList *turns, const char *objective,
                                 const char *system_base, Buf *messages_json_out,
                                 size_t *prompt_bytes_out, CompactStats *stats_out);

#endif
