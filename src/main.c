#include "compact.h"
#include "core.h"
#include "http.h"
#include "json.h"
#include "store.h"
#include "tools.h"

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static const char *DEFAULT_SYSTEM =
    "You are a concise, disciplined coding agent running inside the C11 harn harness.\n"
    "Rules:\n"
    "- Memory is pointer-indexed: do not ask for dumps. Use mem_find / mem_get(id) for details.\n"
    "- Large tool outputs are externalized to B<id>; use blob_get(id, offset, max_bytes) to inspect slices.\n"
    "- Record key decisions, bug root causes, and discoveries with mem_put (pin invariants).\n"
    "- Record durable milestones in the repo ODD file using odd_log or write_atomic.\n"
    "- Prefer read_range over reading huge files whole.";

typedef struct {
    const char *url;
    const char *model;
    const char *key_env;
    const char *dir;
    const char *odd_path;
    const char *prompt;
    size_t      max_ctx;
    size_t      max_workmem;
    size_t      reserve_out;
    size_t      blob_thresh;
    int         max_steps;
    int         timeout_sec;
    bool        verbose;
} CliOpts;

static void opts_init(CliOpts *o) {
    memset(o, 0, sizeof(*o));
    const char *env_url = getenv("HARN_URL");
    const char *env_mod = getenv("HARN_MODEL");
    o->url         = (env_url && env_url[0]) ? env_url : "http://127.0.0.1:8004/v1/chat/completions";
    o->model       = (env_mod && env_mod[0]) ? env_mod : "local";
    o->key_env     = "HARN_API_KEY";
    o->dir         = ".harness";
    o->odd_path    = NULL;
    o->prompt      = NULL;
    o->max_ctx     = HARN_MAX_CONTEXT_CEIL;
    o->max_workmem = HARN_MAX_WORKMEM_CEIL;
    o->reserve_out = HARN_DEFAULT_RESERVE_OUT;
    o->blob_thresh = HARN_DEFAULT_BLOB_THRESHOLD;
    o->max_steps   = 16;
    o->timeout_sec = 120;
    o->verbose     = false;
}

static void print_usage(void) {
    puts(
        "harn — zero-dependency C11 agent harness\n"
        "\n"
        "Usage:\n"
        "  harn [chat] [options]                  Interactive REPL or one-shot (-p)\n"
        "  harn mem put --title T --body B [opts] Save a pointer-indexed memory\n"
        "  harn mem get <id> [--dir D]            O(1) pread lookup of M<id>\n"
        "  harn mem find <query> [--limit N] [--all] [--dir D]\n"
        "  harn mem list [--dir D]                List active memory pointers\n"
        "  harn mem catalog [--max-tokens N] [--pinned] [--dir D]\n"
        "  harn mem rebuild [--dir D]             Rebuild mem.idx and blobs.idx\n"
        "  harn blob get <id> [--offset N] [--len N] [--dir D]\n"
        "  harn compact [--dir D] [--odd F] [--objective T] [--max-workmem N]\n"
        "  harn bench [--n 10000]                 Measure store/index/compact latency\n"
        "\n"
        "Chat options:\n"
        "  -p, --prompt <text>     Run one prompt and exit\n"
        "  --url <url>             OpenAI-compatible /v1/chat/completions URL (env: HARN_URL)\n"
        "  --model <name>          Model name (env: HARN_MODEL, default: local)\n"
        "  --key-env <VAR>         Env var with API key (default: HARN_API_KEY)\n"
        "  --dir <path>            Store directory (default: .harness)\n"
        "  --odd <path>            Active ODD feature markdown file\n"
        "  --max-ctx <tokens>      Context cap (hard-clamped <= 131072)\n"
        "  --max-workmem <tokens>  Working memory cap (hard-clamped <= 5000)\n"
        "  --reserve-out <tokens>  Output token reserve (default: 8192)\n"
        "  --blob-thresh <bytes>   Externalize tool outputs > bytes (default: 2048)\n"
        "  --max-steps <N>         Max tool-call steps per turn (default: 16)\n"
        "  --timeout <sec>         HTTP timeout seconds (default: 120)\n"
        "  --verbose               Log token budget and tool timings to stderr"
    );
}

static void serialize_tool_calls(const JsonVal *tc_arr, Buf *out) {
    buf_append_ch(out, '[');
    size_t n = json_arr_len(tc_arr);
    for (size_t i = 0; i < n; i++) {
        if (i > 0) buf_append_ch(out, ',');
        const JsonVal *tc = json_arr_get(tc_arr, i);
        const char *id = json_get_str(tc, "id", "");
        const JsonVal *fn = json_get(tc, "function");
        const char *name = json_get_str(fn, "name", "");
        size_t alen = 0;
        const char *args = json_get_str_len(fn, "arguments", &alen);
        if (!args) { args = "{}"; alen = 2; }
        buf_append_str(out, "{\"id\":");
        buf_append_json_str(out, id, strlen(id));
        buf_append_str(out, ",\"type\":\"function\",\"function\":{\"name\":");
        buf_append_json_str(out, name, strlen(name));
        buf_append_str(out, ",\"arguments\":");
        buf_append_json_str(out, args, alen);
        buf_append_str(out, "}}");
    }
    buf_append_ch(out, ']');
}

static bool run_agent_prompt(Store *s, const CompactCfg *cfg, TokenCalib *calib,
                             const CliOpts *opts, TurnList *turns, const char *objective,
                             const char *user_prompt, CompactStats *last_stats) {
    char usum[180];
    char ushort[120];
    copy_single_line_utf8(ushort, sizeof(ushort), user_prompt, strlen(user_prompt));
    snprintf(usum, sizeof(usum), "[T%u] user: %s", turns->next_id, ushort);
    if (!turns_push(turns, TURN_USER, user_prompt, usum, false, 0, NULL, NULL, NULL)) {
        return false;
    }

    const char *api_key = (opts->key_env && opts->key_env[0]) ? getenv(opts->key_env) : NULL;
    Buf tools_json;
    buf_init(&tools_json);
    tools_schema_json(&tools_json);

    bool ok = true;
    for (int step = 0; step < opts->max_steps; step++) {
        Buf msgs_json, req_body;
        buf_init(&msgs_json);
        buf_init(&req_body);
        size_t prompt_bytes = 0;
        CompactStats st;
        if (!compact_assemble_messages(s, cfg, calib, turns, objective, DEFAULT_SYSTEM,
                                       &msgs_json, &prompt_bytes, &st)) {
            buf_free(&msgs_json);
            buf_free(&req_body);
            ok = false;
            break;
        }
        *last_stats = st;

        if (opts->verbose) {
            fprintf(stderr,
                    "[harn] step=%d ctx=%zu/%zu (sys=%zu wm=%zu cat=%zu turns=%zu res=%zu) "
                    "kept=%zu dropped=%zu mem=%u blobs=%u bpt=%.2f\n",
                    step + 1, st.total_tokens, st.max_ctx_tokens,
                    st.sys_tokens, st.workmem_tokens, st.catalog_tokens,
                    st.turns_tokens, st.reserve_tokens,
                    st.kept_turns, st.dropped_turns, st.mem_count, st.blob_count,
                    calib->bytes_per_tok);
        }

        buf_append_str(&req_body, "{\"model\":");
        buf_append_json_str(&req_body, opts->model, strlen(opts->model));
        buf_append_str(&req_body, ",\"messages\":");
        buf_append(&req_body, msgs_json.data, msgs_json.len);
        buf_append_str(&req_body, ",\"tools\":");
        buf_append(&req_body, tools_json.data, tools_json.len);
        buf_append_f(&req_body, ",\"tool_choice\":\"auto\",\"max_tokens\":%zu}",
                     cfg->reserve_out_tokens);
        buf_free(&msgs_json);

        HttpResp resp;
        http_resp_init(&resp);
        uint64_t t0 = now_mono_ns();
        bool hok = http_post_json(opts->url, api_key, req_body.data, req_body.len,
                                  opts->timeout_sec, &resp);
        uint64_t dt_ms = (now_mono_ns() - t0) / 1000000ULL;
        buf_free(&req_body);

        if (!hok) {
            fprintf(stderr, "error: http failed: %s\n", resp.err);
            http_resp_free(&resp);
            ok = false;
            break;
        }
        if (resp.status < 200 || resp.status >= 300) {
            fprintf(stderr, "error: http status %d: %.500s\n",
                    resp.status, resp.body.data ? resp.body.data : "");
            http_resp_free(&resp);
            ok = false;
            break;
        }

        Arena a;
        arena_init(&a, 32768u);
        const char *jerr = NULL;
        const JsonVal *root = json_parse(resp.body.data ? resp.body.data : "", resp.body.len, &a, &jerr);
        if (!root) {
            fprintf(stderr, "error: bad JSON response (%s)\n", jerr ? jerr : "unknown");
            arena_free(&a);
            http_resp_free(&resp);
            ok = false;
            break;
        }

        const JsonVal *usage = json_get(root, "usage");
        int64_t ptok = json_get_i64(usage, "prompt_tokens", 0);
        if (ptok > 0) calib_update(calib, prompt_bytes, (size_t)ptok);

        const JsonVal *choices = json_get(root, "choices");
        const JsonVal *c0 = json_arr_get(choices, 0);
        const JsonVal *msg = json_get(c0, "message");
        if (!msg) {
            fprintf(stderr, "error: response missing choices[0].message\n");
            arena_free(&a);
            http_resp_free(&resp);
            ok = false;
            break;
        }

        const char *content = json_get_str(msg, "content", "");
        const JsonVal *tc_arr = json_get(msg, "tool_calls");
        size_t n_tc = json_arr_len(tc_arr);

        if (opts->verbose) {
            fprintf(stderr, "[harn] llm=%llums prompt_tok=%lld tool_calls=%zu\n",
                    (unsigned long long)dt_ms, (long long)ptok, n_tc);
        }

        if (n_tc == 0) {
            char asum[180], ashort[120];
            copy_single_line_utf8(ashort, sizeof(ashort), content, strlen(content));
            snprintf(asum, sizeof(asum), "[T%u] assistant: %s", turns->next_id, ashort);
            turns_push(turns, TURN_ASSISTANT, content, asum, false, 0, NULL, NULL, NULL);
            if (content[0]) {
                puts(content);
                fflush(stdout);
            }
            arena_free(&a);
            http_resp_free(&resp);
            break;
        }

        Buf tc_json;
        buf_init(&tc_json);
        serialize_tool_calls(tc_arr, &tc_json);
        char asum[180];
        snprintf(asum, sizeof(asum), "[T%u] assistant called %zu tool(s)", turns->next_id, n_tc);
        turns_push(turns, TURN_ASSISTANT, content, asum, false, 0, NULL, NULL, tc_json.data);
        buf_free(&tc_json);

        for (size_t i = 0; i < n_tc; i++) {
            const JsonVal *tc = json_arr_get(tc_arr, i);
            const char *call_id = json_get_str(tc, "id", "call_0");
            const JsonVal *fn = json_get(tc, "function");
            const char *tname = json_get_str(fn, "name", "");
            size_t alen = 0;
            const char *args = json_get_str_len(fn, "arguments", &alen);

            Buf tout;
            buf_init(&tout);
            uint64_t bid = 0;
            bool is_err = false;
            uint64_t tt0 = now_mono_ns();
            tools_execute(s, cfg, tname, args, alen, &tout, &bid, &is_err);
            uint64_t tus = (now_mono_ns() - tt0) / 1000ULL;

            char tsum[200];
            if (bid > 0) {
                snprintf(tsum, sizeof(tsum), "[T%u] %s %s -> B%llu (%lluus)",
                         turns->next_id, tname, is_err ? "err" : "ok",
                         (unsigned long long)bid, (unsigned long long)tus);
            } else {
                snprintf(tsum, sizeof(tsum), "[T%u] %s %s (%zuB, %lluus)",
                         turns->next_id, tname, is_err ? "err" : "ok",
                         tout.len, (unsigned long long)tus);
            }
            if (opts->verbose) fprintf(stderr, "[harn] tool %s\n", tsum);

            turns_push(turns, TURN_TOOL, tout.data ? tout.data : "", tsum,
                       false, bid, call_id, tname, NULL);
            buf_free(&tout);
        }

        arena_free(&a);
        http_resp_free(&resp);
        if (step + 1 == opts->max_steps) {
            fprintf(stderr, "warning: reached max_steps=%d\n", opts->max_steps);
        }
    }

    buf_free(&tools_json);
    return ok;
}

static int cmd_chat(int argc, char **argv) {
    CliOpts opts;
    opts_init(&opts);
    for (int i = 0; i < argc; i++) {
        if ((strcmp(argv[i], "-p") == 0 || strcmp(argv[i], "--prompt") == 0) && i + 1 < argc) {
            opts.prompt = argv[++i];
        } else if (strcmp(argv[i], "--url") == 0 && i + 1 < argc) {
            opts.url = argv[++i];
        } else if (strcmp(argv[i], "--model") == 0 && i + 1 < argc) {
            opts.model = argv[++i];
        } else if (strcmp(argv[i], "--key-env") == 0 && i + 1 < argc) {
            opts.key_env = argv[++i];
        } else if (strcmp(argv[i], "--dir") == 0 && i + 1 < argc) {
            opts.dir = argv[++i];
        } else if (strcmp(argv[i], "--odd") == 0 && i + 1 < argc) {
            opts.odd_path = argv[++i];
        } else if (strcmp(argv[i], "--max-ctx") == 0 && i + 1 < argc) {
            opts.max_ctx = (size_t)strtoull(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--max-workmem") == 0 && i + 1 < argc) {
            opts.max_workmem = (size_t)strtoull(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--reserve-out") == 0 && i + 1 < argc) {
            opts.reserve_out = (size_t)strtoull(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--blob-thresh") == 0 && i + 1 < argc) {
            opts.blob_thresh = (size_t)strtoull(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--max-steps") == 0 && i + 1 < argc) {
            opts.max_steps = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--timeout") == 0 && i + 1 < argc) {
            opts.timeout_sec = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--verbose") == 0) {
            opts.verbose = true;
        } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            print_usage();
            return 0;
        } else {
            fprintf(stderr, "error: unknown option '%s'\n", argv[i]);
            return 2;
        }
    }

    CompactCfg cfg;
    compact_cfg_init(&cfg);
    cfg.max_ctx_tokens = opts.max_ctx;
    cfg.max_workmem_tokens = opts.max_workmem;
    cfg.reserve_out_tokens = opts.reserve_out;
    cfg.blob_threshold_bytes = opts.blob_thresh;
    cfg.odd_path = opts.odd_path;
    compact_cfg_clamp(&cfg);

    Store s;
    if (!store_open(&s, opts.dir)) {
        fprintf(stderr, "error: cannot open store dir '%s'\n", opts.dir);
        return 1;
    }

    TokenCalib calib;
    calib_init(&calib);
    TurnList turns;
    turns_init(&turns);
    CompactStats last_stats;
    memset(&last_stats, 0, sizeof(last_stats));

    int rc = 0;
    if (opts.prompt) {
        if (!run_agent_prompt(&s, &cfg, &calib, &opts, &turns, opts.prompt, opts.prompt, &last_stats)) {
            rc = 1;
        }
    } else {
        fprintf(stderr, "harn REPL (ctx<=%zu, workmem<=%zu, store=%s, model=%s). Commands: /wm /stats /mem <q> /pin <text> /quit\n",
                cfg.max_ctx_tokens, cfg.max_workmem_tokens, opts.dir, opts.model);
        char objective[512];
        objective[0] = '\0';
        char *line = NULL;
        size_t lcap = 0;
        for (;;) {
            fputs("harn> ", stderr);
            fflush(stderr);
            ssize_t n = getline(&line, &lcap, stdin);
            if (n <= 0) break;
            while (n > 0 && (line[n - 1] == '\n' || line[n - 1] == '\r')) line[--n] = '\0';
            if (n == 0) continue;
            if (strcmp(line, "/quit") == 0 || strcmp(line, "/exit") == 0) break;
            if (strcmp(line, "/wm") == 0) {
                Buf wm;
                buf_init(&wm);
                compact_build_workmem(&s, &cfg, &calib, &turns, objective, &wm);
                printf("%s\n[est=%zu/%zu tokens]\n",
                       wm.data ? wm.data : "", calib_est_tokens(&calib, wm.len), cfg.max_workmem_tokens);
                buf_free(&wm);
                continue;
            }
            if (strcmp(line, "/stats") == 0) {
                printf("ctx=%zu/%zu sys=%zu wm=%zu cat=%zu turns=%zu res=%zu kept=%zu dropped=%zu mem=%u blobs=%u bpt=%.2f\n",
                       last_stats.total_tokens, cfg.max_ctx_tokens, last_stats.sys_tokens,
                       last_stats.workmem_tokens, last_stats.catalog_tokens, last_stats.turns_tokens,
                       last_stats.reserve_tokens, last_stats.kept_turns, last_stats.dropped_turns,
                       store_mem_count(&s), store_blob_count(&s), calib.bytes_per_tok);
                continue;
            }
            if (strncmp(line, "/mem ", 5) == 0) {
                uint64_t ids[16];
                size_t found = store_mem_find(&s, line + 5, false, ids, 16);
                for (size_t i = 0; i < found; i++) {
                    const MemIdxEntry *e = store_mem_entry(&s, ids[i]);
                    if (e) {
                        printf("[M%llu%s] %s | %s | %ut — %s\n",
                               (unsigned long long)e->id,
                               (e->flags & MEM_FLAG_PINNED) ? "*" : "",
                               mem_kind_to_str(e->kind),
                               e->key[0] ? e->key : "-",
                               e->body_tokens, e->title);
                    }
                }
                if (found == 0) puts("(no matches)");
                continue;
            }
            if (strncmp(line, "/pin ", 5) == 0) {
                char psum[180];
                snprintf(psum, sizeof(psum), "[T%u] PIN: %.120s", turns.next_id, line + 5);
                turns_push(&turns, TURN_USER, line + 5, psum, true, 0, NULL, NULL, NULL);
                puts("pinned.");
                continue;
            }
            if (objective[0] == '\0') {
                copy_single_line_utf8(objective, sizeof(objective), line, (size_t)n);
            }
            run_agent_prompt(&s, &cfg, &calib, &opts, &turns, objective, line, &last_stats);
        }
        free(line);
    }

    turns_free(&turns);
    store_close(&s);
    return rc;
}

static int cmd_mem(int argc, char **argv) {
    if (argc < 1) {
        fprintf(stderr, "error: missing mem subcommand (put|get|find|list|catalog|rebuild)\n");
        return 2;
    }
    const char *sub = argv[0];
    const char *dir = ".harness";
    const char *kind_s = "note", *key = "", *title = "", *body = "", *ref = "";
    bool pinned = false, include_stale = false, pinned_only = false;
    size_t limit = 20, max_tok = 2000;
    uint64_t id = 0;
    const char *query = "";

    int pos_arg = 0;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--dir") == 0 && i + 1 < argc) dir = argv[++i];
        else if (strcmp(argv[i], "--kind") == 0 && i + 1 < argc) kind_s = argv[++i];
        else if (strcmp(argv[i], "--key") == 0 && i + 1 < argc) key = argv[++i];
        else if (strcmp(argv[i], "--title") == 0 && i + 1 < argc) title = argv[++i];
        else if (strcmp(argv[i], "--body") == 0 && i + 1 < argc) body = argv[++i];
        else if (strcmp(argv[i], "--ref") == 0 && i + 1 < argc) ref = argv[++i];
        else if (strcmp(argv[i], "--pinned") == 0) { pinned = true; pinned_only = true; }
        else if (strcmp(argv[i], "--all") == 0) include_stale = true;
        else if (strcmp(argv[i], "--limit") == 0 && i + 1 < argc) limit = (size_t)strtoull(argv[++i], NULL, 10);
        else if (strcmp(argv[i], "--max-tokens") == 0 && i + 1 < argc) max_tok = (size_t)strtoull(argv[++i], NULL, 10);
        else if (pos_arg == 0) {
            if (strcmp(sub, "get") == 0) id = strtoull(argv[i], NULL, 10);
            else query = argv[i];
            pos_arg++;
        } else {
            fprintf(stderr, "error: unexpected arg '%s'\n", argv[i]);
            return 2;
        }
    }

    Store s;
    if (!store_open(&s, dir)) {
        fprintf(stderr, "error: cannot open store '%s'\n", dir);
        return 1;
    }

    int rc = 0;
    if (strcmp(sub, "put") == 0) {
        if (!title[0] || !body[0]) {
            fprintf(stderr, "error: --title and --body are required\n");
            rc = 2;
        } else {
            uint64_t nid = store_mem_put(&s, mem_kind_from_str(kind_s), key, title, body, ref, pinned);
            if (nid == 0) rc = 1;
            else printf("M%llu\n", (unsigned long long)nid);
        }
    } else if (strcmp(sub, "get") == 0) {
        Buf raw;
        buf_init(&raw);
        if (id == 0 || !store_mem_get_raw(&s, id, &raw)) {
            fprintf(stderr, "error: M%llu not found\n", (unsigned long long)id);
            rc = 1;
        } else {
            puts(raw.data);
        }
        buf_free(&raw);
    } else if (strcmp(sub, "find") == 0 || strcmp(sub, "list") == 0) {
        uint64_t *ids = (uint64_t *)malloc((limit ? limit : 1u) * sizeof(uint64_t));
        size_t n = store_mem_find(&s, strcmp(sub, "list") == 0 ? "" : query,
                                  include_stale, ids, limit ? limit : 1u);
        for (size_t i = 0; i < n; i++) {
            const MemIdxEntry *e = store_mem_entry(&s, ids[i]);
            if (!e) continue;
            printf("[M%llu%s%s] %s | %s | %ut — %s\n",
                   (unsigned long long)e->id,
                   (e->flags & MEM_FLAG_PINNED) ? "*" : "",
                   (e->flags & MEM_FLAG_STALE) ? ":stale" : "",
                   mem_kind_to_str(e->kind),
                   e->key[0] ? e->key : "-",
                   e->body_tokens,
                   e->title);
        }
        free(ids);
    } else if (strcmp(sub, "catalog") == 0) {
        Buf cat;
        buf_init(&cat);
        store_mem_catalog(&s, &cat, max_tok, pinned_only);
        if (cat.data) fputs(cat.data, stdout);
        buf_free(&cat);
    } else if (strcmp(sub, "rebuild") == 0) {
        if (!store_mem_rebuild(&s) || !store_blob_rebuild(&s)) {
            fprintf(stderr, "error: rebuild failed\n");
            rc = 1;
        } else {
            printf("rebuilt: mem=%u blobs=%u\n", store_mem_count(&s), store_blob_count(&s));
        }
    } else {
        fprintf(stderr, "error: unknown mem subcommand '%s'\n", sub);
        rc = 2;
    }

    store_close(&s);
    return rc;
}

static int cmd_blob(int argc, char **argv) {
    if (argc < 2 || strcmp(argv[0], "get") != 0) {
        fprintf(stderr, "usage: harn blob get <id> [--offset N] [--len N] [--dir D]\n");
        return 2;
    }
    uint64_t id = strtoull(argv[1], NULL, 10);
    uint64_t off = 0;
    size_t max_b = 2048;
    const char *dir = ".harness";
    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--offset") == 0 && i + 1 < argc) off = strtoull(argv[++i], NULL, 10);
        else if (strcmp(argv[i], "--len") == 0 && i + 1 < argc) max_b = (size_t)strtoull(argv[++i], NULL, 10);
        else if (strcmp(argv[i], "--dir") == 0 && i + 1 < argc) dir = argv[++i];
    }

    Store s;
    if (!store_open(&s, dir)) {
        fprintf(stderr, "error: cannot open store '%s'\n", dir);
        return 1;
    }
    Buf raw;
    buf_init(&raw);
    uint64_t total = 0;
    int rc = 0;
    if (!store_blob_get(&s, id, off, max_b, &raw, &total)) {
        fprintf(stderr, "error: B%llu not found\n", (unsigned long long)id);
        rc = 1;
    } else {
        printf("[B%llu offset=%llu len=%zu total=%llu]\n",
               (unsigned long long)id, (unsigned long long)off, raw.len, (unsigned long long)total);
        if (raw.data) fwrite(raw.data, 1, raw.len, stdout);
    }
    buf_free(&raw);
    store_close(&s);
    return rc;
}

static int cmd_compact(int argc, char **argv) {
    const char *dir = ".harness";
    const char *odd_path = NULL;
    const char *objective = "";
    size_t max_wm = HARN_MAX_WORKMEM_CEIL;
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--dir") == 0 && i + 1 < argc) dir = argv[++i];
        else if (strcmp(argv[i], "--odd") == 0 && i + 1 < argc) odd_path = argv[++i];
        else if (strcmp(argv[i], "--objective") == 0 && i + 1 < argc) objective = argv[++i];
        else if (strcmp(argv[i], "--max-workmem") == 0 && i + 1 < argc) max_wm = (size_t)strtoull(argv[++i], NULL, 10);
    }

    Store s;
    if (!store_open(&s, dir)) {
        fprintf(stderr, "error: cannot open store '%s'\n", dir);
        return 1;
    }
    CompactCfg cfg;
    compact_cfg_init(&cfg);
    cfg.max_workmem_tokens = max_wm;
    cfg.odd_path = odd_path;
    compact_cfg_clamp(&cfg);

    TokenCalib calib;
    calib_init(&calib);
    Buf wm;
    buf_init(&wm);
    compact_build_workmem(&s, &cfg, &calib, NULL, objective, &wm);
    if (wm.data) fputs(wm.data, stdout);
    fprintf(stderr, "[compact] bytes=%zu est_tokens=%zu/%zu\n",
            wm.len, calib_est_tokens(&calib, wm.len), cfg.max_workmem_tokens);
    buf_free(&wm);
    store_close(&s);
    return 0;
}

static int cmp_u64(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a;
    uint64_t y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

static void print_lat(const char *label, uint64_t *ns, size_t n, uint64_t total_ns) {
    qsort(ns, n, sizeof(uint64_t), cmp_u64);
    double p50_us = (double)ns[n / 2u] / 1000.0;
    double p99_us = (double)ns[(n * 99u) / 100u] / 1000.0;
    double ops_s  = (double)n / ((double)total_ns / 1e9);
    printf("  %-18s n=%-6zu total=%6.2f ms  p50=%6.2f us  p99=%7.2f us  rate=%9.0f ops/s\n",
           label, n, (double)total_ns / 1e6, p50_us, p99_us, ops_s);
}

static int cmd_bench(int argc, char **argv) {
    size_t n = 10000;
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--n") == 0 && i + 1 < argc) n = (size_t)strtoull(argv[++i], NULL, 10);
    }
    if (n < 10) n = 10;
    if (n > 200000) n = 200000;

    char tmpdir[] = "/tmp/harn_bench_XXXXXX";
    if (!mkdtemp(tmpdir)) {
        fprintf(stderr, "error: mkdtemp failed\n");
        return 1;
    }

    Store s;
    if (!store_open(&s, tmpdir)) {
        fprintf(stderr, "error: store_open failed\n");
        return 1;
    }

    uint64_t *lats = (uint64_t *)malloc(n * sizeof(uint64_t));
    uint64_t *ids  = (uint64_t *)malloc(n * sizeof(uint64_t));
    printf("harn bench (tmpdir=%s, n=%zu)\n", tmpdir, n);

    uint64_t tot0 = now_mono_ns();
    for (size_t i = 0; i < n; i++) {
        char key[32], title[64], body[160];
        snprintf(key, sizeof(key), "k-%zu", i);
        snprintf(title, sizeof(title), "Decision record %zu for hot index", i);
        snprintf(body, sizeof(body), "Pointer-indexed payload %zu validating O(1) pread lookup latency and deterministic compaction.", i);
        uint64_t t0 = now_mono_ns();
        ids[i] = store_mem_put(&s, MEM_KIND_DECISION, key, title, body, "odd/tasks/bench.md", (i % 50u) == 0u);
        lats[i] = now_mono_ns() - t0;
    }
    print_lat("mem_put", lats, n, now_mono_ns() - tot0);

    Buf raw;
    buf_init(&raw);
    tot0 = now_mono_ns();
    for (size_t i = 0; i < n; i++) {
        uint64_t idx = (i * 2654435761u) % n;
        buf_clear(&raw);
        uint64_t t0 = now_mono_ns();
        store_mem_get_raw(&s, ids[idx], &raw);
        lats[i] = now_mono_ns() - t0;
    }
    print_lat("mem_get (pread)", lats, n, now_mono_ns() - tot0);
    buf_free(&raw);

    size_t find_n = 200;
    uint64_t hits[16];
    tot0 = now_mono_ns();
    for (size_t i = 0; i < find_n; i++) {
        uint64_t t0 = now_mono_ns();
        store_mem_find(&s, "999", false, hits, 16);
        lats[i] = now_mono_ns() - t0;
    }
    print_lat("mem_find (mmap)", lats, find_n, now_mono_ns() - tot0);

    uint64_t rb0 = now_mono_ns();
    store_mem_rebuild(&s);
    uint64_t rb_ns = now_mono_ns() - rb0;
    printf("  %-18s n=%-6zu total=%6.2f ms\n", "mem_rebuild", n, (double)rb_ns / 1e6);

    CompactCfg cfg;
    compact_cfg_init(&cfg);
    TokenCalib calib;
    calib_init(&calib);
    TurnList turns;
    turns_init(&turns);
    for (size_t i = 0; i < 120; i++) {
        char sum[64];
        snprintf(sum, sizeof(sum), "[T%zu] shell_exec ok -> B%zu", i + 1, i + 1);
        turns_push(&turns, TURN_TOOL, "sample", sum, (i == 0), i + 1, "c1", "shell_exec", NULL);
    }

    size_t cn = 500;
    Buf wm;
    buf_init(&wm);
    tot0 = now_mono_ns();
    for (size_t i = 0; i < cn; i++) {
        buf_clear(&wm);
        uint64_t t0 = now_mono_ns();
        compact_build_workmem(&s, &cfg, &calib, &turns, "benchmark deterministic <=5K compaction", &wm);
        lats[i] = now_mono_ns() - t0;
    }
    print_lat("compact_workmem", lats, cn, now_mono_ns() - tot0);
    printf("  workmem_bytes=%zu est_tokens=%zu/%zu\n",
           wm.len, calib_est_tokens(&calib, wm.len), cfg.max_workmem_tokens);

    buf_free(&wm);
    turns_free(&turns);
    store_close(&s);
    free(lats);
    free(ids);

    /* Remove temporary benchmark directory */
    char p[4096];
    const char *files[] = { "mem.jsonl", "mem.idx", "blobs.log", "blobs.idx" };
    for (size_t i = 0; i < 4; i++) {
        if (path_join(p, sizeof(p), tmpdir, files[i])) unlink(p);
    }
    rmdir(tmpdir);
    return 0;
}

int main(int argc, char **argv) {
    signal(SIGPIPE, SIG_IGN);
    if (argc < 2) return cmd_chat(0, NULL);
    const char *cmd = argv[1];
    if (strcmp(cmd, "--help") == 0 || strcmp(cmd, "-h") == 0 || strcmp(cmd, "help") == 0) {
        print_usage();
        return 0;
    }
    if (strcmp(cmd, "chat") == 0)    return cmd_chat(argc - 2, argv + 2);
    if (strcmp(cmd, "mem") == 0)     return cmd_mem(argc - 2, argv + 2);
    if (strcmp(cmd, "blob") == 0)    return cmd_blob(argc - 2, argv + 2);
    if (strcmp(cmd, "compact") == 0) return cmd_compact(argc - 2, argv + 2);
    if (strcmp(cmd, "bench") == 0)   return cmd_bench(argc - 2, argv + 2);
    /* Allow bare flags like `harn -p "..." --url ...` */
    if (cmd[0] == '-') return cmd_chat(argc - 1, argv + 1);
    fprintf(stderr, "error: unknown command '%s' (try harn --help)\n", cmd);
    return 2;
}
