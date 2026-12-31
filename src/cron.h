#ifndef HARN_CRON_H
#define HARN_CRON_H

#include "core.h"

#include <signal.h>
#include <time.h>

#define CRON_MAX_JOBS     64u
#define CRON_DEFAULT_TO   300
#define CRON_MAX_TO       3600
#define CRON_MIN_TO       1
#define CRON_DEFAULT_TOK  200000u

typedef struct {
    uint64_t min_mask;   /* bits 0..59 */
    uint32_t hour_mask;  /* bits 0..23 */
    uint32_t dom_mask;   /* bits 1..31 */
    uint16_t mon_mask;   /* bits 1..12 */
    uint8_t  dow_mask;   /* bits 0..6 (0=Sun, 7 normalized to 0) */
    bool     dom_star;
    bool     dow_star;
} CronExpr;

typedef struct {
    char     id[48];
    char     name[96];
    char     expr[96];
    char     cwd[512];
    char     prompt[1024];
    char     mode[16];     /* "chat" or "goal" */
    char     provider[32]; /* optional override */
    char     model[128];   /* optional override */
    bool     read_only;
    bool     enabled;
    bool     catch_up;     /* default false: never burst missed ticks after sleep */
    uint64_t max_tokens;
    int      timeout_sec;
    int64_t  last_slot_min;
    uint64_t last_run_ts;
    uint64_t last_duration_ms;
    char     last_status[32]; /* "never", "running", "ok", "error", "timeout" */
} CronJob;

typedef struct {
    CronJob items[CRON_MAX_JOBS];
    size_t  len;
} CronList;

/* Pure-C11 5-field cron parser + matcher + next-fire calculator. */
bool   cron_valid_id(const char *id);
bool   cron_parse_expr(const char *expr, CronExpr *out, char *err_out, size_t err_cap);
bool   cron_matches_tm(const CronExpr *e, const struct tm *tm_val);
time_t cron_next_fire(const CronExpr *e, time_t after_ts);

/* Registry CRUD in 0600 ~/.zaiq/crons.json (protected by .registry.lock + O_NOFOLLOW). */
bool cron_load_all(const char *home_dir, CronList *out, char *err_out, size_t err_cap);
bool cron_add(const char *home_dir, const CronJob *job, char *err_out, size_t err_cap);
bool cron_remove(const char *home_dir, const char *id, char *err_out, size_t err_cap);
bool cron_set_enabled(const char *home_dir, const char *id, bool enabled,
                      char *err_out, size_t err_cap);

/* Execute one job immediately (respects per-job flock, timeout_sec, max_tokens, structured JSONL log). */
bool cron_run_job(const char *home_dir, const char *id, const char *zaiq_bin_override,
                  volatile sig_atomic_t *cancel_flag, Buf *out, char *err_out, size_t err_cap);

/* Evaluate due jobs for now_ts (0 = time(NULL)), launch due ones via per-job flock.
   If sync_wait is true, waits for spawned jobs (ideal for tests); otherwise double-forks detached wrappers. */
bool cron_tick(const char *home_dir, time_t now_ts, bool sync_wait,
               const char *zaiq_bin_override, volatile sig_atomic_t *cancel_flag,
               size_t *started_out, size_t *skipped_busy_out,
               char *err_out, size_t err_cap);

/* Read recent structured JSONL logs from ~/.zaiq/cron_runs/<id>/. */
bool cron_read_logs(const char *home_dir, const char *id, size_t limit, bool as_json,
                    Buf *out, char *err_out, size_t err_cap);

/* Format job list as table or JSON (shared by CLI, REPL, and Desktop API). */
void cron_format_list(const CronList *list, bool as_json, Buf *out);

/* Install/uninstall OS-native 1-minute tick (systemd --user / launchd / crontab fallback).
   dry_run=true renders exact files/plan without touching OS scheduler. */
bool cron_sync_os_timer(const char *home_dir, const char *zaiq_bin_override,
                        bool uninstall, bool dry_run, Buf *report_out,
                        char *err_out, size_t err_cap);

#endif
