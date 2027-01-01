#ifndef HARN_SESSION_H
#define HARN_SESSION_H

#include "compact.h"

#define SESS_IDX_MAGIC   0x5A534958u /* "ZSIX" */
#define SESS_IDX_VERSION 2u
#define SESS_MAX_RECS    4096u

#define SESS_FLAG_PINNED (1u << 0)
#define SESS_FLAG_LEGACY (1u << 1)

typedef struct {
    char     path[4096];
    char     chat_id[64];
    int      fd;
    uint64_t size;
    bool     read_only;
} Session;

typedef struct {
    uint32_t magic;
    uint32_t version;
    uint32_t count;
    uint32_t reserved;
    uint64_t updated_ts;
    uint8_t  pad[40];
} SessionIdxHeader;
_Static_assert(sizeof(SessionIdxHeader) == 64u, "SessionIdxHeader must be 64 bytes");

typedef struct {
    char     id[56];
    char     title[128];
    char     cwd[384];
    char     store_dir[256];
    char     provider[32];
    char     model[128];
    uint64_t created_ts;
    uint64_t updated_ts;
    uint32_t msg_count;
    uint32_t flags;
    uint8_t  pad[16];
} SessionMetaRec;
_Static_assert(sizeof(SessionMetaRec) == 1024u, "SessionMetaRec must be 1024 bytes");

/* Strict session ID validator: [a-z0-9_-]{1,48}, cannot start with '-'. */
bool session_valid_id(const char *id);

bool session_exists(const char *dir);
bool session_exists_chat(const char *dir, const char *chat_id);
bool session_open(Session *sess, const char *dir);
/* Open a named multi-chat session (.zaiq/sessions/<id>.jsonl) or legacy session.jsonl if chat_id is NULL/empty/"default". */
bool session_open_chat(Session *sess, const char *dir, const char *chat_id);
/* Zero-write read-only open (never creates dirs/files or truncates; returns false if missing). */
bool session_open_chat_ro(Session *sess, const char *dir, const char *chat_id);
void session_close(Session *sess);

bool session_append_meta(Session *sess, const char *objective, const char *odd_path,
                         double bpt, uint64_t in_tok, uint64_t out_tok, uint32_t goal_iters);
bool session_append_turn(Session *sess, const TurnMsg *m);
bool session_append_roll(Session *sess, uint32_t iter_num, const char *summary);
bool session_append_goal_verified(Session *sess, uint32_t iter_num, const char *summary);

bool session_load(const Session *sess, TurnList *turns,
                  char *objective, size_t obj_cap,
                  char *odd_path, size_t odd_cap,
                  TokenCalib *calib,
                  uint64_t *in_tok_out, uint64_t *out_tok_out,
                  uint32_t *goal_iters_out);

/* Read tail of session.jsonl (single pread <= 64 KiB) and return the last user prompt
 * if no assistant reply or roll marker followed it. */
bool session_last_unanswered_user(const Session *sess, char *out, size_t out_cap);

/* ---- Global Multi-Chat Registry (~/.zaiq/sessions.idx, 0600, flock-safe, fail-closed) ---- */
bool session_reg_list(const char *home_dir, const char *cwd_filter, const char *query,
                      SessionMetaRec *out, size_t max_out, size_t *count_out);
bool session_reg_get(const char *home_dir, const char *id, SessionMetaRec *out);
bool session_reg_create(const char *home_dir, const char *cwd, const char *store_dir,
                        const char *title, const char *provider, const char *model,
                        SessionMetaRec *out);
bool session_reg_touch(const char *home_dir, const char *id, const char *cwd_opt,
                       const char *store_dir_opt, const char *title_opt,
                       const char *provider_opt, const char *model_opt,
                       uint32_t msg_delta);
bool session_reg_rename(const char *home_dir, const char *id, const char *new_title);
bool session_reg_pin(const char *home_dir, const char *id, bool pinned);
bool session_reg_delete(const char *home_dir, const char *id, const char *store_dir_opt);

/* Export chat turns as JSON array [{id, role, content, tool_name, pinned}] for Desktop UI. */
bool session_export_messages_json(const char *store_dir, const char *chat_id,
                                  size_t max_msgs, Buf *out);

#endif
