#ifndef HARN_TOOLS_H
#define HARN_TOOLS_H

#include "compact.h"

#include <signal.h>

typedef enum {
    GOAL_SIG_NONE = 0,
    GOAL_SIG_DONE,
    GOAL_SIG_BLOCKED
} GoalSignal;

void tools_schema_json(Buf *out);
void tools_schema_json_ex(Buf *out, bool include_goal_tools);
void tools_schema_json_opts(Buf *out, bool include_goal_tools,
                            bool include_subagents, bool read_only);
void tools_schema_json_ext(Buf *out, bool include_goal_tools,
                           bool include_subagents, bool include_skills,
                           bool include_mcp, bool read_only);
void tools_schema_json_full(Buf *out, bool include_goal_tools,
                            bool include_subagents, bool include_skills,
                            bool include_mcp, bool include_rlm,
                            bool read_only);
void tools_schema_json_v2(Buf *out, bool include_goal_tools,
                          bool include_subagents, bool include_skills,
                          bool include_mcp, bool include_rlm,
                          bool include_odd, bool read_only);
bool tools_is_mutating(const char *name);

bool tools_execute(Store *s, const CompactCfg *cfg,
                   const char *name, const char *args_json, size_t args_len,
                   Buf *out, uint64_t *blob_id_out, bool *is_err_out);

bool tools_execute_ex(Store *s, const CompactCfg *cfg,
                      const char *name, const char *args_json, size_t args_len,
                      Buf *out, uint64_t *blob_id_out, bool *is_err_out,
                      GoalSignal *sig_out, Buf *sig_text_out,
                      volatile sig_atomic_t *cancel_flag);

bool tools_append_odd_log(const char *path, const char *entry);

#endif
