#include "compact.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

void calib_init(TokenCalib *c) {
    c->bytes_per_tok = 3.2;
    c->safety_factor = 1.05;
}

void calib_update(TokenCalib *c, size_t prompt_bytes, size_t actual_prompt_tokens) {
    if (!c || prompt_bytes < 64u || actual_prompt_tokens < 16u) return;
    double obs = (double)prompt_bytes / (double)actual_prompt_tokens;
    if (obs < 2.0) obs = 2.0;
    if (obs > 5.0) obs = 5.0;
    /* EMA smoothed update keeping conservative floor. */
    double next = c->bytes_per_tok * 0.7 + obs * 0.3;
    if (next < 2.0) next = 2.0;
    if (next > 5.0) next = 5.0;
    c->bytes_per_tok = next;
}

size_t calib_est_tokens(const TokenCalib *c, size_t bytes) {
    if (bytes == 0) return 0;
    double bpt = (c && c->bytes_per_tok >= 1.5) ? c->bytes_per_tok : 3.0;
    double sf  = (c && c->safety_factor >= 1.0) ? c->safety_factor : 1.05;
    double d = ((double)bytes / bpt) * sf;
    size_t t = (size_t)d;
    return (d > (double)t) ? (t + 1u) : t;
}

size_t calib_max_bytes_for_tokens(const TokenCalib *c, size_t max_tokens) {
    if (max_tokens == 0) return 0;
    double bpt = (c && c->bytes_per_tok >= 1.5) ? c->bytes_per_tok : 3.0;
    double sf  = (c && c->safety_factor >= 1.0) ? c->safety_factor : 1.05;
    size_t b = (size_t)(((double)max_tokens * bpt) / sf);
    while (b > 0 && calib_est_tokens(c, b) > max_tokens) b--;
    return b;
}

void compact_cfg_init(CompactCfg *cfg) {
    memset(cfg, 0, sizeof(*cfg));
    cfg->max_ctx_tokens       = HARN_MAX_CONTEXT_CEIL;
    cfg->max_workmem_tokens   = HARN_MAX_WORKMEM_CEIL;
    cfg->reserve_out_tokens   = HARN_DEFAULT_RESERVE_OUT;
    cfg->catalog_tokens       = HARN_DEFAULT_CATALOG_TOKENS;
    cfg->blob_threshold_bytes = HARN_DEFAULT_BLOB_THRESHOLD;
    cfg->odd_path             = NULL;
}

void compact_cfg_clamp(CompactCfg *cfg) {
    if (cfg->max_ctx_tokens == 0 || cfg->max_ctx_tokens > HARN_MAX_CONTEXT_CEIL) {
        cfg->max_ctx_tokens = HARN_MAX_CONTEXT_CEIL;
    }
    if (cfg->max_workmem_tokens == 0 || cfg->max_workmem_tokens > HARN_MAX_WORKMEM_CEIL) {
        cfg->max_workmem_tokens = HARN_MAX_WORKMEM_CEIL;
    }
    if (cfg->reserve_out_tokens >= cfg->max_ctx_tokens) {
        cfg->reserve_out_tokens = cfg->max_ctx_tokens / 4u;
    }
    if (cfg->max_workmem_tokens >= cfg->max_ctx_tokens - cfg->reserve_out_tokens) {
        size_t avail = cfg->max_ctx_tokens - cfg->reserve_out_tokens;
        cfg->max_workmem_tokens = avail > 1u ? avail / 2u : avail;
    }
    if (cfg->blob_threshold_bytes == 0) {
        cfg->blob_threshold_bytes = HARN_DEFAULT_BLOB_THRESHOLD;
    }
}

void turns_init(TurnList *tl) {
    tl->items = NULL;
    tl->len = 0;
    tl->cap = 0;
    tl->next_id = 1;
}

static char *dup_or_null(const char *s) {
    if (!s) return NULL;
    size_t n = strlen(s);
    char *p = (char *)malloc(n + 1u);
    if (!p) return NULL;
    memcpy(p, s, n + 1u);
    return p;
}

void turns_free(TurnList *tl) {
    for (size_t i = 0; i < tl->len; i++) {
        free(tl->items[i].content);
        free(tl->items[i].summary_ptr);
        free(tl->items[i].tool_call_id);
        free(tl->items[i].tool_name);
        free(tl->items[i].tool_calls_json);
    }
    free(tl->items);
    tl->items = NULL;
    tl->len = 0;
    tl->cap = 0;
    tl->next_id = 1;
}

void turns_retain_pinned(TurnList *tl) {
    if (!tl) return;
    size_t w = 0;
    for (size_t i = 0; i < tl->len; i++) {
        if (tl->items[i].pinned) {
            if (w != i) tl->items[w] = tl->items[i];
            w++;
        } else {
            free(tl->items[i].content);
            free(tl->items[i].summary_ptr);
            free(tl->items[i].tool_call_id);
            free(tl->items[i].tool_name);
            free(tl->items[i].tool_calls_json);
        }
    }
    tl->len = w;
}

void turns_roll_keep_recent(TurnList *tl, size_t max_recent_turns, size_t *kept_recent_out) {
    if (kept_recent_out) *kept_recent_out = 0;
    if (!tl) return;
    if (max_recent_turns == 0) {
        turns_retain_pinned(tl);
        return;
    }

    size_t keep_from = tl->len;
    size_t kept_recent = 0;
    size_t i = tl->len;
    while (i > 0) {
        size_t grp_end = i;
        size_t grp_start = i - 1u;
        if (tl->items[grp_start].role == TURN_TOOL) {
            while (grp_start > 0 && tl->items[grp_start - 1u].role == TURN_TOOL) {
                grp_start--;
            }
            if (grp_start > 0 && tl->items[grp_start - 1u].role == TURN_ASSISTANT &&
                tl->items[grp_start - 1u].tool_calls_json) {
                grp_start--;
            }
        }
        size_t grp_len = grp_end - grp_start;
        if (kept_recent + grp_len <= max_recent_turns || keep_from == tl->len) {
            keep_from = grp_start;
            kept_recent += grp_len;
            i = grp_start;
            if (kept_recent >= max_recent_turns) break;
        } else {
            break;
        }
    }

    size_t w = 0;
    size_t non_pin_kept = 0;
    for (size_t k = 0; k < tl->len; k++) {
        bool keep = tl->items[k].pinned || (k >= keep_from);
        if (keep) {
            if (!tl->items[k].pinned && k >= keep_from) non_pin_kept++;
            if (w != k) tl->items[w] = tl->items[k];
            w++;
        } else {
            free(tl->items[k].content);
            free(tl->items[k].summary_ptr);
            free(tl->items[k].tool_call_id);
            free(tl->items[k].tool_name);
            free(tl->items[k].tool_calls_json);
        }
    }
    tl->len = w;
    if (kept_recent_out) *kept_recent_out = non_pin_kept;
}

bool turns_push(TurnList *tl, TurnRole role, const char *content, const char *summary_ptr,
                bool pinned, uint64_t blob_id, const char *tool_call_id,
                const char *tool_name, const char *tool_calls_json) {
    if (tl->len == tl->cap) {
        size_t new_cap = tl->cap ? tl->cap * 2u : 32u;
        TurnMsg *np = (TurnMsg *)realloc(tl->items, new_cap * sizeof(TurnMsg));
        if (!np) return false;
        tl->items = np;
        tl->cap = new_cap;
    }
    TurnMsg *m = &tl->items[tl->len];
    memset(m, 0, sizeof(*m));
    m->turn_id = tl->next_id++;
    m->role = role;
    m->pinned = pinned;
    m->blob_id = blob_id;
    m->content = dup_or_null(content ? content : "");
    m->summary_ptr = dup_or_null(summary_ptr ? summary_ptr : "");
    m->tool_call_id = dup_or_null(tool_call_id);
    m->tool_name = dup_or_null(tool_name);
    m->tool_calls_json = dup_or_null(tool_calls_json);
    if (!m->content || !m->summary_ptr) {
        free(m->content);
        free(m->summary_ptr);
        free(m->tool_call_id);
        free(m->tool_name);
        free(m->tool_calls_json);
        return false;
    }
    tl->len++;
    return true;
}

bool compact_externalize(Store *s, size_t threshold_bytes, const char *label,
                         const char *data, size_t len,
                         uint64_t *blob_id_out, Buf *stub_out) {
    if (blob_id_out) *blob_id_out = 0;
    if (len <= threshold_bytes || !s) {
        return buf_append(stub_out, data, len);
    }

    uint64_t bid = store_blob_put(s, label ? label : "tool", data, len);
    if (bid == 0) return false;
    if (blob_id_out) *blob_id_out = bid;

    size_t head = threshold_bytes / 3u;
    if (head < 128u) head = 128u;
    if (head > 600u) head = 600u;
    size_t tail = threshold_bytes / 5u;
    if (tail < 96u) tail = 96u;
    if (tail > 400u) tail = 400u;
    if (head + tail >= len) {
        head = len / 2u;
        tail = len - head;
    }

    if (!buf_append(stub_out, data, head)) return false;
    if (!buf_append_f(stub_out,
                      "\n... [EXTERNALIZED: %zu bytes stored in B%llu; "
                      "use blob_get(id=%llu, offset=%zu, max_bytes=2048)] ...\n",
                      len, (unsigned long long)bid, (unsigned long long)bid, head)) {
        return false;
    }
    return buf_append(stub_out, data + (len - tail), tail);
}

static void extract_odd_snapshot(const char *odd_path, Buf *out) {
    if (!odd_path || !odd_path[0]) return;
    int fd = open(odd_path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return;
    }
    Buf raw;
    buf_init(&raw);
    char tmp[4096];
    while (raw.len < 32768u) {
        size_t want = 32768u - raw.len;
        if (want > sizeof(tmp)) want = sizeof(tmp);
        ssize_t r = read(fd, tmp, want);
        if (r < 0) {
            if (errno == EINTR) continue;
            buf_free(&raw);
            close(fd);
            return;
        }
        if (r == 0) break;
        if (!buf_append(&raw, tmp, (size_t)r)) {
            buf_free(&raw);
            close(fd);
            return;
        }
    }
    close(fd);
    if (raw.len == 0) {
        buf_free(&raw);
        return;
    }

    buf_append_f(out, "ODD: %s\n", odd_path);
    int section = 0; /* 0=header, 1=specs, 2=tasks, 3=log */
    int kept = 0;
    size_t pos = 0;
    while (pos < raw.len && kept < 18) {
        size_t nl = pos;
        while (nl < raw.len && raw.data[nl] != '\n') nl++;
        size_t llen = nl - pos;
        if (llen > 0 && raw.data[nl - 1u] == '\r') llen--;

        char line[220];
        copy_single_line_utf8(line, sizeof(line), raw.data + pos, llen);
        if (strncmp(line, "## Specs", 8) == 0)      section = 1;
        else if (strncmp(line, "## Tasks", 8) == 0) section = 2;
        else if (strncmp(line, "## Log", 6) == 0)   section = 3;
        else if (line[0] != '\0') {
            bool keep = false;
            if (section == 0 && (line[0] == '#' || strncmp(line, "Objective:", 10) == 0)) {
                keep = true;
            } else if (section == 1 && strncmp(line, "- S", 3) == 0) {
                keep = true;
            } else if (section == 2 && strncmp(line, "- T", 3) == 0) {
                if (strstr(line, "pending") || strstr(line, "in_progress") ||
                    strstr(line, "blocked") || strstr(line, "partial")) {
                    keep = true;
                }
            }
            if (keep) {
                buf_append_f(out, "  %s\n", line);
                kept++;
            }
        }
        if (section == 3) break;
        pos = (nl < raw.len) ? (nl + 1u) : raw.len;
    }
    buf_free(&raw);
}

static void append_clipped_lines(Buf *dst, const char *src, size_t len, size_t budget_bytes) {
    if (budget_bytes == 0 || len == 0) return;
    if (len <= budget_bytes) {
        buf_append(dst, src, len);
        return;
    }
    size_t cut = budget_bytes;
    while (cut > 0 && src[cut - 1u] != '\n') cut--;
    if (cut == 0) cut = budget_bytes;
    buf_append(dst, src, cut);
}

static void build_recent_episodic(const TurnList *turns, size_t budget_bytes, Buf *out) {
    if (budget_bytes < 16u || !turns || turns->len == 0) return;
    const char *hdr = "Recent ledger:\n";
    size_t hdr_len = strlen(hdr);
    if (budget_bytes <= hdr_len) return;
    size_t rem = budget_bytes - hdr_len;

    /* Walk newest-first to pick the freshest episodic pointers. */
    size_t *chosen = (size_t *)malloc(turns->len * sizeof(size_t));
    if (!chosen) return;
    size_t nchosen = 0;

    for (size_t i = turns->len; i > 0; i--) {
        const TurnMsg *m = &turns->items[i - 1u];
        if (!m->summary_ptr || !m->summary_ptr[0]) continue;
        char line[220];
        int n = snprintf(line, sizeof(line), "- %s\n", m->summary_ptr);
        if (n <= 0) continue;
        if ((size_t)n > rem) break;
        rem -= (size_t)n;
        chosen[nchosen++] = i - 1u;
    }

    if (nchosen > 0) {
        buf_append(out, hdr, hdr_len);
        for (size_t j = nchosen; j > 0; j--) {
            const TurnMsg *m = &turns->items[chosen[j - 1u]];
            char line[220];
            int n = snprintf(line, sizeof(line), "- %s\n", m->summary_ptr);
            if (n > 0) buf_append(out, line, (size_t)n);
        }
    }
    free(chosen);
}

bool compact_build_workmem(const Store *s, const CompactCfg *cfg, const TokenCalib *calib,
                           const TurnList *turns, const char *objective, Buf *out) {
    CompactCfg eff = *cfg;
    compact_cfg_clamp(&eff);
    size_t max_bytes = calib_max_bytes_for_tokens(calib, eff.max_workmem_tokens);
    if (max_bytes == 0) return true;

    Buf t0, t1, t2, t3;
    buf_init(&t0); buf_init(&t1); buf_init(&t2); buf_init(&t3);

    /* Tier 0: objective + active ODD pointer/open tasks */
    buf_append_f(&t0, "## Working Memory (cap %zut)\n", eff.max_workmem_tokens);
    if (objective && objective[0]) {
        char obj_line[360];
        copy_single_line_utf8(obj_line, sizeof(obj_line), objective, strlen(objective));
        buf_append_f(&t0, "Objective: %s\n", obj_line);
    }
    if (eff.odd_path && eff.odd_path[0]) {
        extract_odd_snapshot(eff.odd_path, &t0);
    }

    /* Tier 1: pinned constraints from turns + pinned memory pointers */
    if (turns) {
        for (size_t i = 0; i < turns->len; i++) {
            const TurnMsg *m = &turns->items[i];
            if (!m->pinned) continue;
            char pline[240];
            copy_single_line_utf8(pline, sizeof(pline), m->content, strlen(m->content));
            buf_append_f(&t1, "- [PIN T%u] %s\n", m->turn_id, pline);
        }
    }
    if (s) {
        Buf pinned_mem;
        buf_init(&pinned_mem);
        store_mem_catalog(s, &pinned_mem, eff.max_workmem_tokens, true);
        if (pinned_mem.len > 0) {
            buf_append_str(&t1, "Pinned memories:\n");
            buf_append(&t1, pinned_mem.data, pinned_mem.len);
        }
        buf_free(&pinned_mem);
    }

    /* Tier 2: recent unpinned active memory pointers */
    if (s) {
        uint32_t cnt = store_mem_count(s);
        size_t t2_added = 0;
        for (uint32_t i = cnt; i > 0 && t2_added < 64u; i--) {
            const MemIdxEntry *e = store_mem_at(s, i - 1u);
            if (!e || (e->flags & (MEM_FLAG_STALE | MEM_FLAG_PINNED))) continue;
            if (t2_added == 0) buf_append_str(&t2, "Recent memories:\n");
            buf_append_f(&t2, "- [M%llu] %s | %s | %ut — %s\n",
                         (unsigned long long)e->id,
                         mem_kind_to_str(e->kind),
                         e->key[0] ? e->key : "-",
                         e->body_tokens,
                         e->title[0] ? e->title : "(untitled)");
            t2_added++;
        }
    }

    /* Deterministic budget packing: Tier 0 -> Tier 1 -> Tier 2 (leaving room for Tier 3) -> Tier 3 */
    size_t rem = max_bytes;
    append_clipped_lines(out, t0.data ? t0.data : "", t0.len, rem);
    rem = (out->len < max_bytes) ? (max_bytes - out->len) : 0;

    if (t1.len > 0 && rem > 0) {
        size_t t1_cap = rem;
        /* Keep pinned memories first, reserve at least 15% for recent ledger if possible. */
        if (t1.len > rem) {
            append_clipped_lines(out, t1.data, t1.len, t1_cap);
        } else {
            buf_append(out, t1.data, t1.len);
        }
        rem = (out->len < max_bytes) ? (max_bytes - out->len) : 0;
    }

    if (rem > 0) {
        size_t reserve_t3 = (turns && turns->len > 0) ? (rem / 3u) : 0;
        size_t t2_cap = rem - reserve_t3;
        if (t2.len > 0 && t2_cap > 0) {
            append_clipped_lines(out, t2.data, t2.len, t2_cap);
            rem = (out->len < max_bytes) ? (max_bytes - out->len) : 0;
        }
        build_recent_episodic(turns, rem, &t3);
        if (t3.len > 0 && rem > 0) {
            append_clipped_lines(out, t3.data, t3.len, rem);
        }
    }

    /* Final ironclad invariant clamp (UTF-8 boundary safe) */
    if (out->len > max_bytes) {
        out->len = max_bytes;
        if (out->len > 0 && ((unsigned char)out->data[out->len] & 0xC0u) == 0x80u) {
            while (out->len > 0 && ((unsigned char)out->data[out->len - 1u] & 0xC0u) == 0x80u) out->len--;
            if (out->len > 0) out->len--;
        }
        out->data[out->len] = '\0';
    }
    while (out->len > 0 && calib_est_tokens(calib, out->len) > eff.max_workmem_tokens) {
        out->len--;
        while (out->len > 0 && ((unsigned char)out->data[out->len] & 0xC0u) == 0x80u) out->len--;
        out->data[out->len] = '\0';
    }

    buf_free(&t0); buf_free(&t1); buf_free(&t2); buf_free(&t3);
    return true;
}

static bool append_turn_json(Buf *out, const TurnMsg *m, bool has_clip,
                             size_t max_content_bytes, size_t *bytes_acc) {
    const char *role_s = (m->role == TURN_USER) ? "user" :
                         (m->role == TURN_ASSISTANT) ? "assistant" : "tool";
    size_t clen = m->content ? strlen(m->content) : 0;
    if (has_clip && clen > max_content_bytes) {
        clen = max_content_bytes;
        while (clen > 0 && ((unsigned char)m->content[clen] & 0xC0u) == 0x80u) clen--;
    }

    size_t start = out->len;
    if (!buf_append_f(out, "{\"role\":\"%s\",\"content\":", role_s)) return false;
    if (m->role == TURN_ASSISTANT && m->tool_calls_json && clen == 0) {
        if (!buf_append_str(out, "null")) return false;
    } else {
        if (!buf_append_json_str(out, m->content ? m->content : "", clen)) return false;
    }
    if (m->role == TURN_TOOL && m->tool_call_id) {
        if (!buf_append_str(out, ",\"tool_call_id\":") ||
            !buf_append_json_str(out, m->tool_call_id, strlen(m->tool_call_id))) {
            return false;
        }
    }
    if (m->role == TURN_TOOL && m->tool_name) {
        if (!buf_append_str(out, ",\"name\":") ||
            !buf_append_json_str(out, m->tool_name, strlen(m->tool_name))) {
            return false;
        }
    }
    if (m->role == TURN_ASSISTANT && m->tool_calls_json) {
        if (!buf_append_str(out, ",\"tool_calls\":") ||
            !buf_append_str(out, m->tool_calls_json)) {
            return false;
        }
    }
    if (!buf_append_ch(out, '}')) return false;
    if (bytes_acc) *bytes_acc += (out->len - start);
    return true;
}

static size_t serialized_turn_bytes(const TurnMsg *m, bool has_clip, size_t max_content_bytes) {
    Buf tmp;
    buf_init(&tmp);
    size_t n = 0;
    if (append_turn_json(&tmp, m, has_clip, max_content_bytes, &n)) {
        n = tmp.len;
    }
    buf_free(&tmp);
    return n + 1u; /* leading comma in array */
}

bool compact_assemble_messages_ex(const Store *s, const CompactCfg *cfg, const TokenCalib *calib,
                                  const TurnList *turns, const char *objective,
                                  const char *system_base, size_t extra_tokens,
                                  Buf *messages_json_out, size_t *prompt_bytes_out,
                                  CompactStats *stats_out) {
    CompactCfg eff = *cfg;
    compact_cfg_clamp(&eff);
    if (extra_tokens >= eff.max_ctx_tokens ||
        eff.reserve_out_tokens + extra_tokens >= eff.max_ctx_tokens) {
        return false;
    }

    CompactStats st;
    memset(&st, 0, sizeof(st));
    st.max_ctx_tokens = eff.max_ctx_tokens;
    st.max_workmem_tokens = eff.max_workmem_tokens;
    st.reserve_tokens = eff.reserve_out_tokens;
    if (s) {
        st.mem_count = store_mem_count(s);
        st.blob_count = store_blob_count(s);
    }

    Buf workmem, catalog, sys_full;
    buf_init(&workmem); buf_init(&catalog); buf_init(&sys_full);

    if (!compact_build_workmem(s, &eff, calib, turns, objective, &workmem)) {
        buf_free(&workmem); buf_free(&catalog); buf_free(&sys_full);
        return false;
    }
    st.workmem_tokens = calib_est_tokens(calib, workmem.len);

    size_t max_prompt_tokens = eff.max_ctx_tokens - eff.reserve_out_tokens - extra_tokens;
    size_t base_len = system_base ? strlen(system_base) : 0;
    size_t base_tok = calib_est_tokens(calib, base_len);

    /* Optional catalog capped so system prompt never starves recent turns. */
    size_t cat_cap = eff.catalog_tokens;
    size_t used_sys = base_tok + st.workmem_tokens + 16u;
    if (used_sys >= max_prompt_tokens) {
        cat_cap = 0;
    } else if (used_sys + cat_cap > max_prompt_tokens / 2u && max_prompt_tokens / 2u > used_sys) {
        cat_cap = (max_prompt_tokens / 2u) - used_sys;
    }
    if (s && cat_cap > 32u) {
        store_mem_catalog(s, &catalog, cat_cap, false);
        st.catalog_tokens = calib_est_tokens(calib, catalog.len);
    }

    if (system_base && system_base[0]) {
        buf_append_str(&sys_full, system_base);
        buf_append_str(&sys_full, "\n\n");
    }
    if (workmem.len > 0) {
        buf_append(&sys_full, workmem.data, workmem.len);
        buf_append_str(&sys_full, "\n");
    }
    if (catalog.len > 0) {
        buf_append_str(&sys_full, "\n## Pointer Index Catalog\n");
        buf_append(&sys_full, catalog.data, catalog.len);
    }
    Buf sys_msg_json;
    buf_init(&sys_msg_json);
    bool ok = buf_append_ch(&sys_msg_json, '[') &&
              buf_append_str(&sys_msg_json, "{\"role\":\"system\",\"content\":") &&
              buf_append_json_str(&sys_msg_json, sys_full.data ? sys_full.data : "", sys_full.len) &&
              buf_append_ch(&sys_msg_json, '}');
    if (!ok) {
        buf_free(&sys_msg_json);
        buf_free(&workmem); buf_free(&catalog); buf_free(&sys_full);
        return false;
    }

    st.sys_tokens = calib_est_tokens(calib, sys_msg_json.len + 1u);
    if (st.sys_tokens > max_prompt_tokens) {
        /* Retry without optional catalog if catalog pushed system over budget. */
        if (catalog.len > 0) {
            buf_clear(&sys_full);
            buf_clear(&catalog);
            st.catalog_tokens = 0;
            if (system_base && system_base[0]) {
                buf_append_str(&sys_full, system_base);
                buf_append_str(&sys_full, "\n\n");
            }
            if (workmem.len > 0) {
                buf_append(&sys_full, workmem.data, workmem.len);
                buf_append_str(&sys_full, "\n");
            }
            buf_clear(&sys_msg_json);
            ok = buf_append_ch(&sys_msg_json, '[') &&
                 buf_append_str(&sys_msg_json, "{\"role\":\"system\",\"content\":") &&
                 buf_append_json_str(&sys_msg_json, sys_full.data ? sys_full.data : "", sys_full.len) &&
                 buf_append_ch(&sys_msg_json, '}');
            st.sys_tokens = calib_est_tokens(calib, sys_msg_json.len + 1u);
        }
        if (!ok || st.sys_tokens > max_prompt_tokens) {
            buf_free(&sys_msg_json);
            buf_free(&workmem); buf_free(&catalog); buf_free(&sys_full);
            return false;
        }
    }

    size_t avail_turn_tok = max_prompt_tokens - st.sys_tokens;
    size_t max_turn_bytes = calib_max_bytes_for_tokens(calib, avail_turn_tok);

    /* Select contiguous tail of atomic turn groups using ACTUAL serialized JSON byte sizes. */
    size_t keep_from = turns ? turns->len : 0;
    size_t acc_bytes = 0;
    if (turns && turns->len > 0) {
        size_t i = turns->len;
        while (i > 0) {
            size_t grp_end = i;
            size_t grp_start = i - 1u;
            /* If ending on ROLE_TOOL, include all contiguous tools and their preceding ASSISTANT. */
            if (turns->items[grp_start].role == TURN_TOOL) {
                while (grp_start > 0 && turns->items[grp_start - 1u].role == TURN_TOOL) {
                    grp_start--;
                }
                if (grp_start > 0 && turns->items[grp_start - 1u].role == TURN_ASSISTANT &&
                    turns->items[grp_start - 1u].tool_calls_json) {
                    grp_start--;
                }
            }
            size_t grp_bytes = 0;
            for (size_t k = grp_start; k < grp_end; k++) {
                grp_bytes += serialized_turn_bytes(&turns->items[k], false, 0);
            }
            if (acc_bytes + grp_bytes <= max_turn_bytes) {
                acc_bytes += grp_bytes;
                keep_from = grp_start;
                i = grp_start;
            } else {
                if (keep_from == turns->len) {
                    keep_from = grp_start;
                    acc_bytes = grp_bytes;
                }
                break;
            }
        }
    }

    bool use_clip = false;
    size_t clip_bytes = 0;
    if (turns && keep_from < turns->len && calib_est_tokens(calib, acc_bytes) > avail_turn_tok) {
        use_clip = true;
        size_t kept_count = turns->len - keep_from;
        size_t probe = max_turn_bytes / (kept_count ? kept_count : 1u);
        for (;;) {
            size_t sum = 0;
            for (size_t i = keep_from; i < turns->len; i++) {
                sum += serialized_turn_bytes(&turns->items[i], true, probe);
            }
            if (calib_est_tokens(calib, sum) <= avail_turn_tok) {
                clip_bytes = probe;
                break;
            }
            if (probe == 0) {
                /* Even with all contents clipped to empty, metadata exceeds max_ctx_tokens. */
                buf_free(&sys_msg_json);
                buf_free(&workmem); buf_free(&catalog); buf_free(&sys_full);
                return false;
            }
            probe /= 2u;
        }
    }

    ok = buf_append(messages_json_out, sys_msg_json.data, sys_msg_json.len);
    size_t turns_bytes = 0;
    if (ok && turns) {
        for (size_t i = keep_from; i < turns->len; i++) {
            if (!buf_append_ch(messages_json_out, ',') ||
                !append_turn_json(messages_json_out, &turns->items[i], use_clip, clip_bytes, &turns_bytes)) {
                ok = false;
                break;
            }
            turns_bytes += 1u; /* separator comma */
        }
    }
    if (ok) ok = buf_append_ch(messages_json_out, ']');

    st.turns_tokens = calib_est_tokens(calib, turns_bytes);
    st.total_tokens = st.sys_tokens + st.turns_tokens + st.reserve_tokens + extra_tokens;
    if (!ok || st.total_tokens > eff.max_ctx_tokens) {
        buf_free(&sys_msg_json);
        buf_free(&workmem); buf_free(&catalog); buf_free(&sys_full);
        return false;
    }
    st.kept_turns = turns ? (turns->len - keep_from) : 0;
    st.dropped_turns = keep_from;
    if (prompt_bytes_out) *prompt_bytes_out = sys_full.len + turns_bytes;
    if (stats_out) *stats_out = st;

    buf_free(&sys_msg_json);
    buf_free(&workmem);
    buf_free(&catalog);
    buf_free(&sys_full);
    return true;
}

bool compact_assemble_messages(const Store *s, const CompactCfg *cfg, const TokenCalib *calib,
                               const TurnList *turns, const char *objective,
                               const char *system_base, Buf *messages_json_out,
                               size_t *prompt_bytes_out, CompactStats *stats_out) {
    return compact_assemble_messages_ex(s, cfg, calib, turns, objective, system_base, 0u,
                                        messages_json_out, prompt_bytes_out, stats_out);
}
