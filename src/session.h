#ifndef HARN_SESSION_H
#define HARN_SESSION_H

#include "compact.h"

typedef struct {
    char     path[4096];
    int      fd;
    uint64_t size;
} Session;

bool session_exists(const char *dir);
bool session_open(Session *sess, const char *dir);
void session_close(Session *sess);

bool session_append_meta(Session *sess, const char *objective, const char *odd_path,
                         double bpt, uint64_t in_tok, uint64_t out_tok, uint32_t goal_iters);
bool session_append_turn(Session *sess, const TurnMsg *m);
bool session_append_roll(Session *sess, uint32_t iter_num, const char *summary);

bool session_load(const Session *sess, TurnList *turns,
                  char *objective, size_t obj_cap,
                  char *odd_path, size_t odd_cap,
                  TokenCalib *calib,
                  uint64_t *in_tok_out, uint64_t *out_tok_out,
                  uint32_t *goal_iters_out);

/* Read tail of session.jsonl (single pread <= 64 KiB) and return the last user prompt
 * if no assistant reply or roll marker followed it. */
bool session_last_unanswered_user(const Session *sess, char *out, size_t out_cap);

#endif
