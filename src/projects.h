#ifndef HARN_PROJECTS_H
#define HARN_PROJECTS_H

#include "core.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define PROJ_MAX_PROJECTS 64u
#define PROJ_MAX_FOLDERS  12u
#define PROJ_MAX_TAGS     8u
#define PROJ_MAX_DISCOVER 64u
#define PROJ_MAX_CHAT_ORG 1024u

typedef struct {
    char path[4096];
    char label[64];
} ProjFolder;

typedef struct {
    char       id[40];
    char       name[80];
    char       color[16];     /* sky | emerald | amber | violet | rose | slate */
    char       source[24];    /* manual | claude | codex | antigravity */
    bool       pinned;
    size_t     active_folder;
    uint64_t   updated_at;
    size_t     n_folders;
    ProjFolder folders[PROJ_MAX_FOLDERS];
} ProjRec;

typedef struct {
    char    active_id[40];
    size_t  n;
    ProjRec items[PROJ_MAX_PROJECTS];
} ProjStore;

typedef struct {
    char   chat_id[64];
    char   project_id[40];
    char   group[48];
    char   tags[PROJ_MAX_TAGS][28];
    size_t n_tags;
    bool   archived;
} ChatOrgRec;

typedef struct {
    size_t      n;
    ChatOrgRec *items;
} ChatOrgMap;

typedef struct {
    char       name[80];
    char       source[24];    /* claude | codex | antigravity */
    char       git_branch[64];
    bool       already_imported;
    size_t     n_folders;
    ProjFolder folders[PROJ_MAX_FOLDERS];
} ProjDiscoverItem;

bool proj_valid_id(const char *id);
bool proj_norm_tag(const char *raw, char *out, size_t cap);
void proj_sanitize_text(const char *raw, char *out, size_t cap);

/* Multi-project & multi-folder global registry (~/.zaiq/projects.json, 0600, flock, O_NOFOLLOW) */
bool projects_load(const char *home_dir, ProjStore *out);
bool projects_ensure_folder(const char *home_dir, const char *cwd_abs, const char *source,
                            bool make_active, ProjRec *out_rec);
bool projects_create(const char *home_dir, const char *name, const char *color, const char *source,
                     const char **folder_paths, size_t n_folders, bool make_active,
                     ProjRec *out_rec, char *err, size_t err_cap);
bool projects_update(const char *home_dir, const char *id, const char *name_opt,
                     const char *color_opt, int pinned_opt, ProjRec *out_rec,
                     char *err, size_t err_cap);
bool projects_select(const char *home_dir, const char *id, int folder_idx_opt,
                     ProjRec *out_rec, char *err, size_t err_cap);
bool projects_add_folder(const char *home_dir, const char *id, const char *path,
                         const char *label_opt, ProjRec *out_rec, char *err, size_t err_cap);
bool projects_remove_folder(const char *home_dir, const char *id, const char *path,
                            ProjRec *out_rec, char *err, size_t err_cap);
bool projects_reorder_folder(const char *home_dir, const char *id,
                             size_t from_idx, size_t to_idx,
                             ProjRec *out_rec, char *err, size_t err_cap);
bool projects_delete(const char *home_dir, const char *id, char *err, size_t err_cap);
bool projects_match_cwd(const ProjStore *st, const char *cwd_abs,
                        char *proj_id_out, size_t cap, size_t *folder_idx_out);

/* Read-only external workspace discovery (Claude Code, OpenAI Codex, Antigravity) + batch importer */
size_t projects_discover_external(const char *home_dir, ProjDiscoverItem *out, size_t max_out);
size_t projects_import_batch(const char *home_dir, const ProjDiscoverItem *items, size_t n_items);

/* Additive per-chat organization metadata (~/.zaiq/chat_org.json, 0600, flock, O_NOFOLLOW) */
void chat_org_free(ChatOrgMap *m);
bool chat_org_load(const char *home_dir, ChatOrgMap *out);
const ChatOrgRec *chat_org_find(const ChatOrgMap *m, const char *chat_id);
bool chat_org_set(const char *home_dir, const char *chat_id,
                  const char *project_id_opt, const char *group_opt,
                  const char **tags_opt, int n_tags_opt, int archived_opt);
bool chat_org_batch(const char *home_dir, const char **chat_ids, size_t n_ids,
                    const char *project_id_opt, const char *group_opt,
                    const char *add_tag_opt, int archived_opt);
bool chat_org_rename_group(const char *home_dir, const char *project_id,
                           const char *old_group, const char *new_group);
bool chat_org_delete(const char *home_dir, const char *chat_id);

#endif
