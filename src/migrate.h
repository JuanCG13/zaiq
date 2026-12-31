#ifndef HARN_MIGRATE_H
#define HARN_MIGRATE_H

#include "core.h"

#include <signal.h>

typedef enum {
    MIG_SRC_ALL         = 0,
    MIG_SRC_ENGRAM      = 1,
    MIG_SRC_CLAUDE      = 2,
    MIG_SRC_CODEX       = 3,
    MIG_SRC_ANTIGRAVITY = 4
} MigrateSource;

typedef struct {
    bool        dry_run;
    bool        force;
    const char *home_dir;     /* Destination home ($ZAIQ_HOME or $HOME) */
    const char *source_home;  /* Source home to scan (defaults to home_dir) */
    const char *engram_db;    /* Optional explicit path to engram.db */
} MigrateOpts;

typedef struct {
    size_t skills_imported;
    size_t skills_skipped;
    size_t skills_conflicts;
    size_t rules_imported;
    size_t rules_skipped;
    size_t rules_conflicts;
    size_t mcps_imported;
    size_t mcps_skipped;
    size_t secrets_isolated;
    size_t engram_imported;
    size_t engram_skipped;
    size_t engram_projects;
    uint64_t dt_ms;
    char   manifest_id[64];
    char   err[256];
} MigrateReport;

void migrate_opts_init(MigrateOpts *opts);
bool migrate_parse_source(const char *name, MigrateSource *out);

/* Run migration (dry_run=true previews without writing). Non-destructive to source tools. */
bool migrate_run(MigrateSource src, const MigrateOpts *opts,
                 volatile sig_atomic_t *cancel_flag,
                 MigrateReport *rep, Buf *log_out);

/* Roll back a previously applied migration by manifest ID (or "latest"). */
bool migrate_rollback(const char *home_dir, const char *manifest_id,
                      Buf *log_out, char *err_out, size_t err_cap);

/* List recorded migration manifests in ~/.zaiq/migrations/. */
bool migrate_list(const char *home_dir, Buf *out);

/* Exposed pure-C11 helpers for unit testing and reuse. */
bool migrate_parse_codex_toml(const char *src, size_t len, Buf *mcp_servers_json_out);
bool migrate_is_secret_entry(const char *key_name, const char *val);

#endif
