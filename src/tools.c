#include "tools.h"
#include "json.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define SHELL_MAX_CAPTURE (1024u * 1024u)

bool tools_is_mutating(const char *name) {
    if (!name) return false;
    return strcmp(name, "write_atomic") == 0 ||
           strcmp(name, "shell_exec") == 0 ||
           strcmp(name, "odd_log") == 0 ||
           strcmp(name, "web_act") == 0 ||
           strcmp(name, "rlm_exec") == 0;
}

void tools_schema_json_v2(Buf *out, bool include_goal_tools,
                          bool include_subagents, bool include_skills,
                          bool include_mcp, bool include_rlm,
                          bool include_odd, bool read_only) {
    buf_append_str(out,
        "["
        "{\"type\":\"function\",\"function\":{\"name\":\"read_range\","
        "\"description\":\"Read a 1-based inclusive line range from a file.\","
        "\"parameters\":{\"type\":\"object\",\"properties\":{"
        "\"path\":{\"type\":\"string\"},"
        "\"start_line\":{\"type\":\"integer\"},"
        "\"end_line\":{\"type\":\"integer\"}"
        "},\"required\":[\"path\"]}}},"
    );
    if (!read_only) {
        buf_append_str(out,
            "{\"type\":\"function\",\"function\":{\"name\":\"write_atomic\","
            "\"description\":\"Atomically write full file contents (mkstemp + fsync + rename).\","
            "\"parameters\":{\"type\":\"object\",\"properties\":{"
            "\"path\":{\"type\":\"string\"},"
            "\"content\":{\"type\":\"string\"}"
            "},\"required\":[\"path\",\"content\"]}}},"

            "{\"type\":\"function\",\"function\":{\"name\":\"shell_exec\","
            "\"description\":\"Execute a shell command and capture stdout+stderr (auto-externalized above threshold).\","
            "\"parameters\":{\"type\":\"object\",\"properties\":{"
            "\"command\":{\"type\":\"string\"},"
            "\"timeout_sec\":{\"type\":\"integer\"}"
            "},\"required\":[\"command\"]}}},"
        );
    }
    buf_append_str(out,
        "{\"type\":\"function\",\"function\":{\"name\":\"mem_put\","
        "\"description\":\"Save a durable memory entry into project (.zaiq) or global (~/.zaiq/global_mem) mmap pointer index.\","
        "\"parameters\":{\"type\":\"object\",\"properties\":{"
        "\"kind\":{\"type\":\"string\",\"enum\":[\"decision\",\"bugfix\",\"discovery\",\"spec\",\"note\",\"fact\"]},"
        "\"scope\":{\"type\":\"string\",\"enum\":[\"project\",\"personal\",\"global\"]},"
        "\"key\":{\"type\":\"string\"},"
        "\"title\":{\"type\":\"string\"},"
        "\"body\":{\"type\":\"string\"},"
        "\"pinned\":{\"type\":\"boolean\"},"
        "\"ref\":{\"type\":\"string\"}"
        "},\"required\":[\"title\",\"body\"]}}},"

        "{\"type\":\"function\",\"function\":{\"name\":\"mem_get\","
        "\"description\":\"Read one full memory record by pointer ID (integer or 'M#' for project, 'G#' or scope='global' for global vault) via O(1) pread.\","
        "\"parameters\":{\"type\":\"object\",\"properties\":{"
        "\"id\":{\"type\":\"string\"},"
        "\"scope\":{\"type\":\"string\",\"enum\":[\"project\",\"global\"]}"
        "},\"required\":[\"id\"]}}},"

        "{\"type\":\"function\",\"function\":{\"name\":\"mem_find\","
        "\"description\":\"Search the current project mmap memory pointer index (isolated to active project by default).\","
        "\"parameters\":{\"type\":\"object\",\"properties\":{"
        "\"query\":{\"type\":\"string\"},"
        "\"limit\":{\"type\":\"integer\"}"
        "},\"required\":[\"query\"]}}},"

        "{\"type\":\"function\",\"function\":{\"name\":\"mem_find_global\","
        "\"description\":\"Explicitly search ZaiQ's global cross-project mmap memory vault (~/.zaiq/global_mem, incl. migrated Engram memories).\","
        "\"parameters\":{\"type\":\"object\",\"properties\":{"
        "\"query\":{\"type\":\"string\"},"
        "\"project\":{\"type\":\"string\"},"
        "\"scope\":{\"type\":\"string\",\"enum\":[\"all\",\"project\",\"personal\",\"global\"]},"
        "\"limit\":{\"type\":\"integer\"}"
        "},\"required\":[\"query\"]}}},"

        "{\"type\":\"function\",\"function\":{\"name\":\"blob_get\","
        "\"description\":\"Read a byte slice from an externalized tool output blob B<id>.\","
        "\"parameters\":{\"type\":\"object\",\"properties\":{"
        "\"id\":{\"type\":\"integer\"},"
        "\"offset\":{\"type\":\"integer\"},"
        "\"max_bytes\":{\"type\":\"integer\"}"
        "},\"required\":[\"id\"]}}},"
    );
    buf_append_str(out,
        "{\"type\":\"function\",\"function\":{\"name\":\"web_search\","
        "\"description\":\"Search the web (auto: SearXNG/Brave/Tavily or zero-key native federated RRF+BM25+llms.txt over GitHub, StackOverflow, HN, Wikipedia, News, arXiv).\","
        "\"parameters\":{\"type\":\"object\",\"properties\":{"
        "\"query\":{\"type\":\"string\"},"
        "\"engine\":{\"type\":\"string\",\"enum\":[\"auto\",\"native\",\"searxng\",\"brave\",\"tavily\",\"ddg\",\"github\",\"so\",\"hn\",\"wiki\",\"news\",\"arxiv\"]},"
        "\"limit\":{\"type\":\"integer\"},"
        "\"no_cache\":{\"type\":\"boolean\"}"
        "},\"required\":[\"query\"]}}},"

        "{\"type\":\"function\",\"function\":{\"name\":\"web_scrape\","
        "\"description\":\"Fetch a public web page (SSRF-hardened), auto-escalating JS SPAs to the CDP micro-browser, returning Markdown + [S#]/B#.\","
        "\"parameters\":{\"type\":\"object\",\"properties\":{"
        "\"url\":{\"type\":\"string\"},"
        "\"selector\":{\"type\":\"string\"},"
        "\"include_links\":{\"type\":\"boolean\"},"
        "\"allow_archive\":{\"type\":\"boolean\"},"
        "\"render\":{\"type\":\"boolean\"},"
        "\"no_cache\":{\"type\":\"boolean\"}"
        "},\"required\":[\"url\"]}}},"

        "{\"type\":\"function\",\"function\":{\"name\":\"web_research\","
        "\"description\":\"Parallel multi-source web research: searches, ranks primary sources, scrapes up to 6 pages concurrently, registers grounded [S#] citations and B# blobs.\","
        "\"parameters\":{\"type\":\"object\",\"properties\":{"
        "\"query\":{\"type\":\"string\"},"
        "\"max_sources\":{\"type\":\"integer\"},"
        "\"engine\":{\"type\":\"string\",\"enum\":[\"auto\",\"native\",\"searxng\",\"brave\",\"tavily\",\"ddg\",\"github\",\"so\",\"hn\",\"wiki\",\"news\",\"arxiv\"]},"
        "\"allow_archive\":{\"type\":\"boolean\"},"
        "\"no_cache\":{\"type\":\"boolean\"}"
        "},\"required\":[\"query\"]}}},"

        "{\"type\":\"function\",\"function\":{\"name\":\"web_open\","
        "\"description\":\"Open a public URL in the native C11 CDP micro-browser (Lightpanda or headless Chrome), returning compact @e# interactive elements + rendered Markdown + [S#].\","
        "\"parameters\":{\"type\":\"object\",\"properties\":{"
        "\"url\":{\"type\":\"string\"},"
        "\"wait_ms\":{\"type\":\"integer\"}"
        "},\"required\":[\"url\"]}}},"
    );
    if (include_odd) {
        buf_append_str(out,
            "{\"type\":\"function\",\"function\":{\"name\":\"odd_state\","
            "\"description\":\"Inspect or advance the native ODD FSM (IDLE->EXPLORE->SPEC->IMPLEMENT->VERIFY->DONE), classify git diff risk, or update S#/T# in odd/tasks/<slug>.md.\","
            "\"parameters\":{\"type\":\"object\",\"properties\":{"
            "\"action\":{\"type\":\"string\",\"enum\":[\"status\",\"classify\",\"init\",\"phase\",\"spec\",\"task\",\"done_task\",\"log\"]},"
            "\"phase\":{\"type\":\"string\",\"enum\":[\"IDLE\",\"EXPLORE\",\"SPEC\",\"IMPLEMENT\",\"VERIFY\",\"DONE\"]},"
            "\"slug\":{\"type\":\"string\"},"
            "\"title\":{\"type\":\"string\"},"
            "\"text\":{\"type\":\"string\"},"
            "\"task_num\":{\"type\":\"integer\"},"
            "\"ref\":{\"type\":\"string\"}"
            "},\"required\":[\"action\"]}}},"
        );
    }
    buf_append_str(out,
        "{\"type\":\"function\",\"function\":{\"name\":\"graph_find\","
        "\"description\":\"Search the native C11 CodeGraph mmap CSR index (.zaiq/graph.idx) for symbol definitions (path:L1-L2, fan-in, outgoing calls).\","
        "\"parameters\":{\"type\":\"object\",\"properties\":{"
        "\"symbol\":{\"type\":\"string\"},"
        "\"kind\":{\"type\":\"string\",\"enum\":[\"fn\",\"class\",\"struct\",\"type\",\"method\",\"const\",\"import\"]},"
        "\"limit\":{\"type\":\"integer\"}"
        "},\"required\":[\"symbol\"]}}},"

        "{\"type\":\"function\",\"function\":{\"name\":\"graph_refs\","
        "\"description\":\"Find callers, callees, and blast radius (depth 1 or 2) for a symbol in the native CodeGraph.\","
        "\"parameters\":{\"type\":\"object\",\"properties\":{"
        "\"symbol\":{\"type\":\"string\"},"
        "\"depth\":{\"type\":\"integer\"}"
        "},\"required\":[\"symbol\"]}}},"

        "{\"type\":\"function\",\"function\":{\"name\":\"graph_map\","
        "\"description\":\"Return a centrality-ranked architectural map of top hub symbols within a token budget.\","
        "\"parameters\":{\"type\":\"object\",\"properties\":{"
        "\"dir\":{\"type\":\"string\"},"
        "\"budget_tokens\":{\"type\":\"integer\"}"
        "}}}},"

        "{\"type\":\"function\",\"function\":{\"name\":\"docs_lookup\","
        "\"description\":\"Look up up-to-date library/framework docs (24h cache -> Context7 API/MCP -> automatic zero-key /llms.txt & GitHub docs fallback).\","
        "\"parameters\":{\"type\":\"object\",\"properties\":{"
        "\"library\":{\"type\":\"string\"},"
        "\"query\":{\"type\":\"string\"},"
        "\"version\":{\"type\":\"string\"},"
        "\"no_cache\":{\"type\":\"boolean\"}"
        "},\"required\":[\"library\",\"query\"]}}}"
    );
    if (!read_only) {
        buf_append_str(out,
            ",{\"type\":\"function\",\"function\":{\"name\":\"web_act\","
            "\"description\":\"Interact with the active CDP micro-browser page (click/type/press using @e# refs, scroll, back, snapshot, close).\","
            "\"parameters\":{\"type\":\"object\",\"properties\":{"
            "\"action\":{\"type\":\"string\",\"enum\":[\"click\",\"type\",\"press\",\"scroll\",\"back\",\"goto\",\"snapshot\",\"close\"]},"
            "\"ref\":{\"type\":\"string\"},"
            "\"text\":{\"type\":\"string\"},"
            "\"url\":{\"type\":\"string\"},"
            "\"wait_ms\":{\"type\":\"integer\"}"
            "},\"required\":[\"action\"]}}}"
        );
    }
    if (!read_only && include_odd) {
        buf_append_str(out,
            ",{\"type\":\"function\",\"function\":{\"name\":\"odd_log\","
            "\"description\":\"Append a timestamped log entry under ## Log in an ODD markdown file atomically.\","
            "\"parameters\":{\"type\":\"object\",\"properties\":{"
            "\"path\":{\"type\":\"string\"},"
            "\"entry\":{\"type\":\"string\"}"
            "},\"required\":[\"path\",\"entry\"]}}}"
        );
    }
    if (include_subagents) {
        buf_append_str(out,
            ",{\"type\":\"function\",\"function\":{\"name\":\"spawn_subagents\","
            "\"description\":\"Run up to 6 isolated parallel subagent workers and return concise handoffs with M#/B# pointers.\","
            "\"parameters\":{\"type\":\"object\",\"properties\":{"
            "\"tasks\":{\"type\":\"array\",\"items\":{\"type\":\"object\",\"properties\":{"
            "\"name\":{\"type\":\"string\"},"
            "\"prompt\":{\"type\":\"string\"},"
            "\"model\":{\"type\":\"string\"},"
            "\"read_only\":{\"type\":\"boolean\"}"
            "},\"required\":[\"prompt\"]}},"
            "\"read_only\":{\"type\":\"boolean\"},"
            "\"timeout_sec\":{\"type\":\"integer\"}"
            "},\"required\":[\"tasks\"]}}}"
        );
    }
    if (include_skills) {
        buf_append_str(out,
            ",{\"type\":\"function\",\"function\":{\"name\":\"skill_find\","
            "\"description\":\"Search installed skills (SKILL.md) by name, description, or source.\","
            "\"parameters\":{\"type\":\"object\",\"properties\":{"
            "\"query\":{\"type\":\"string\"},"
            "\"limit\":{\"type\":\"integer\"}"
            "}}}},"

            "{\"type\":\"function\",\"function\":{\"name\":\"skill_read\","
            "\"description\":\"Load the full instructions of an installed skill by exact name.\","
            "\"parameters\":{\"type\":\"object\",\"properties\":{"
            "\"name\":{\"type\":\"string\"}"
            "},\"required\":[\"name\"]}}}"
        );
    }
    if (include_mcp) {
        buf_append_str(out,
            ",{\"type\":\"function\",\"function\":{\"name\":\"mcp_list\","
            "\"description\":\"List configured MCP servers or search MCP tool schemas on demand.\","
            "\"parameters\":{\"type\":\"object\",\"properties\":{"
            "\"server\":{\"type\":\"string\"},"
            "\"query\":{\"type\":\"string\"}"
            "}}}},"

            "{\"type\":\"function\",\"function\":{\"name\":\"mcp_call\","
            "\"description\":\"Invoke a tool on a trusted MCP server (large outputs auto-externalize to B#).\","
            "\"parameters\":{\"type\":\"object\",\"properties\":{"
            "\"server\":{\"type\":\"string\"},"
            "\"tool\":{\"type\":\"string\"},"
            "\"arguments\":{\"type\":\"object\"}"
            "},\"required\":[\"server\",\"tool\"]}}}"
        );
    }
    if (include_rlm && !read_only) {
        buf_append_str(out,
            ",{\"type\":\"function\",\"function\":{\"name\":\"rlm_exec\","
            "\"description\":\"Execute Python inside the persistent ZaiQ-RLM REPL (variables survive across turns). Preloaded: zaiq.blob(id), zaiq.mem(q_or_id), zaiq.mem_put(k,t,b), zaiq.read(path,s,e), zaiq.graph(sym), zaiq.sh(cmd), rlm.spawn(prompt), rlm.map(prompts), FINAL(ans), FINAL_VAR(name).\","
            "\"parameters\":{\"type\":\"object\",\"properties\":{"
            "\"code\":{\"type\":\"string\",\"description\":\"Python code to execute in the persistent RLM namespace.\"},"
            "\"reset\":{\"type\":\"boolean\",\"description\":\"Restart the Python REPL worker cleanly before running code.\"},"
            "\"timeout_sec\":{\"type\":\"integer\",\"description\":\"Wall-clock timeout in seconds (default 120, max 600).\"}"
            "},\"required\":[\"code\"]}}}"
        );
    }
    if (include_goal_tools) {
        buf_append_str(out,
            ",{\"type\":\"function\",\"function\":{\"name\":\"goal_done\","
            "\"description\":\"Declare the active goal complete once verified. Harness runs --verify-cmd if configured.\","
            "\"parameters\":{\"type\":\"object\",\"properties\":{"
            "\"summary\":{\"type\":\"string\"}"
            "},\"required\":[\"summary\"]}}},"

            "{\"type\":\"function\",\"function\":{\"name\":\"goal_blocked\","
            "\"description\":\"Pause the active goal when blocked by a missing secret, human decision, or unreachable dependency.\","
            "\"parameters\":{\"type\":\"object\",\"properties\":{"
            "\"reason\":{\"type\":\"string\"}"
            "},\"required\":[\"reason\"]}}}"
        );
    }
    buf_append_ch(out, ']');
}

void tools_schema_json_full(Buf *out, bool include_goal_tools,
                            bool include_subagents, bool include_skills,
                            bool include_mcp, bool include_rlm,
                            bool read_only) {
    tools_schema_json_v2(out, include_goal_tools, include_subagents,
                         include_skills, include_mcp, include_rlm,
                         true, read_only);
}

void tools_schema_json_ext(Buf *out, bool include_goal_tools,
                           bool include_subagents, bool include_skills,
                           bool include_mcp, bool read_only) {
    tools_schema_json_full(out, include_goal_tools, include_subagents,
                           include_skills, include_mcp, false, read_only);
}

void tools_schema_json_opts(Buf *out, bool include_goal_tools,
                            bool include_subagents, bool read_only) {
    tools_schema_json_ext(out, include_goal_tools, include_subagents, false, false, read_only);
}

void tools_schema_json_ex(Buf *out, bool include_goal_tools) {
    tools_schema_json_opts(out, include_goal_tools, false, false);
}

void tools_schema_json(Buf *out) {
    tools_schema_json_ex(out, false);
}

static bool run_shell_capture(const char *cmd, int timeout_sec,
                              volatile sig_atomic_t *cancel_flag,
                              Buf *raw_out, int *exit_code_out,
                              bool *timed_out, bool *cancelled) {
    if (timeout_sec <= 0) timeout_sec = 30;
    if (timeout_sec > 120) timeout_sec = 120;
    *timed_out = false;
    *cancelled = false;
    *exit_code_out = -1;

    if (cancel_flag && *cancel_flag) {
        *cancelled = true;
        return true;
    }

    int pfd[2];
    if (pipe(pfd) != 0) return false;

    pid_t pid = fork();
    if (pid < 0) {
        close(pfd[0]); close(pfd[1]);
        return false;
    }
    if (pid == 0) {
        setpgid(0, 0);
        int devnull = open("/dev/null", O_RDONLY);
        if (devnull >= 0) {
            if (devnull != STDIN_FILENO) {
                dup2(devnull, STDIN_FILENO);
                close(devnull);
            }
        }
        dup2(pfd[1], STDOUT_FILENO);
        dup2(pfd[1], STDERR_FILENO);
        close(pfd[0]);
        close(pfd[1]);
        char *argv[] = { "/bin/sh", "-c", (char *)cmd, NULL };
        execv("/bin/sh", argv);
        _exit(127);
    }

    close(pfd[1]);
    setpgid(pid, pid); /* close race with kill(-pid, SIGKILL) */
    fcntl(pfd[0], F_SETFL, O_NONBLOCK);
    uint64_t deadline = now_mono_ns() + (uint64_t)timeout_sec * 1000000000ULL;
    char chunk[8192];
    bool truncated = false;
    bool pipe_open = true;
    bool reaped = false;
    int st = 0;

    for (;;) {
        if (cancel_flag && *cancel_flag) {
            *cancelled = true;
            kill(-pid, SIGKILL);
            break;
        }
        uint64_t now = now_mono_ns();
        if (now >= deadline) {
            *timed_out = true;
            kill(-pid, SIGKILL);
            break;
        }
        int rem_ms = (int)((deadline - now) / 1000000ULL);
        if (rem_ms > 50) rem_ms = 50;

        if (pipe_open) {
            struct pollfd f = { .fd = pfd[0], .events = POLLIN, .revents = 0 };
            int pr = poll(&f, 1, rem_ms);
            if (pr < 0 && errno == EINTR) continue;
            if (pr > 0 && (f.revents & (POLLIN | POLLHUP | POLLERR))) {
                ssize_t n = read(pfd[0], chunk, sizeof(chunk));
                if (n > 0) {
                    if (raw_out->len + (size_t)n <= SHELL_MAX_CAPTURE) {
                        buf_append(raw_out, chunk, (size_t)n);
                    } else {
                        truncated = true;
                    }
                } else if (n == 0) {
                    close(pfd[0]);
                    pfd[0] = -1;
                    pipe_open = false;
                } else if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
                    close(pfd[0]);
                    pfd[0] = -1;
                    pipe_open = false;
                }
            }
        } else {
            pid_t w = waitpid(pid, &st, WNOHANG);
            if (w == pid) {
                reaped = true;
                break;
            }
            if (w < 0 && errno != EINTR) break;
            struct timespec ts = { .tv_sec = 0, .tv_nsec = (long)rem_ms * 1000000L };
            nanosleep(&ts, NULL);
        }
    }
    if (pipe_open) close(pfd[0]);
    pid_t wr = reaped ? pid : -1;
    while (!reaped) {
        wr = waitpid(pid, &st, 0);
        if (wr == pid) {
            reaped = true;
            break;
        }
        if (wr < 0 && errno == EINTR) {
            if (cancel_flag && *cancel_flag) {
                *cancelled = true;
                kill(-pid, SIGKILL);
            }
            continue;
        }
        break;
    }
    if (truncated) buf_append_str(raw_out, "\n[capture truncated at 1 MiB]\n");
    if (!*timed_out && !*cancelled && reaped && wr == pid) {
        *exit_code_out = WIFEXITED(st) ? WEXITSTATUS(st) : (128 + WTERMSIG(st));
    }
    return true;
}

static bool append_odd_log_entry(const char *path, const char *entry) {
    Buf doc;
    buf_init(&doc);
    bool truncated = false;
    errno = 0;
    bool exists = read_file_all(path, &doc, 4u * 1024u * 1024u, &truncated);
    if (!exists) {
        if (errno != ENOENT) {
            buf_free(&doc);
            return false;
        }
        buf_append_str(&doc, "# ODD Feature Log\n\n## Log\n\n");
    } else if (truncated) {
        buf_free(&doc);
        return false;
    }

    int max_l = 0;
    const char *log_hdr = doc.data ? strstr(doc.data, "\n## Log") : NULL;
    if (!log_hdr && doc.data && strncmp(doc.data, "## Log", 6) == 0) log_hdr = doc.data;
    if (!log_hdr) {
        if (doc.len > 0 && doc.data[doc.len - 1u] != '\n') buf_append_ch(&doc, '\n');
        buf_append_str(&doc, "\n## Log\n\n");
        log_hdr = doc.data + doc.len;
    }

    /* Find highest existing - L<num> marker to continue numbering cleanly. */
    const char *p = log_hdr;
    while (p && *p) {
        const char *hit = strstr(p, "- L");
        if (!hit) break;
        if (isdigit((unsigned char)hit[3])) {
            int num = atoi(hit + 3);
            if (num > max_l) max_l = num;
        }
        p = hit + 3;
    }

    time_t t = time(NULL);
    struct tm tmv;
    localtime_r(&t, &tmv);
    char datebuf[16];
    strftime(datebuf, sizeof(datebuf), "%Y-%m-%d", &tmv);

    char clean[2048];
    copy_single_line_utf8(clean, sizeof(clean), entry, strlen(entry));

    if (doc.len > 0 && doc.data[doc.len - 1u] != '\n') buf_append_ch(&doc, '\n');
    bool ok = buf_append_f(&doc, "- L%d (%s): %s\n", max_l + 1, datebuf, clean) &&
              atomic_write_file(path, doc.data, doc.len);
    buf_free(&doc);
    return ok;
}

bool tools_append_odd_log(const char *path, const char *entry) {
    return append_odd_log_entry(path, entry);
}

bool tools_execute_ex(Store *s, const CompactCfg *cfg,
                      const char *name, const char *args_json, size_t args_len,
                      Buf *out, uint64_t *blob_id_out, bool *is_err_out,
                      GoalSignal *sig_out, Buf *sig_text_out,
                      volatile sig_atomic_t *cancel_flag) {
    if (blob_id_out) *blob_id_out = 0;
    if (is_err_out) *is_err_out = false;
    if (sig_out) *sig_out = GOAL_SIG_NONE;

    Arena a;
    arena_init(&a, 16384u);
    const char *jerr = NULL;
    const JsonVal *args = json_parse(args_json && args_len ? args_json : "{}",
                                     args_json && args_len ? args_len : 2u,
                                     &a, &jerr);
    if (!args || args->type != JSON_OBJ) {
        buf_append_f(out, "error: invalid tool args JSON (%s)", jerr ? jerr : "expected object");
        if (is_err_out) *is_err_out = true;
        arena_free(&a);
        return true;
    }

    size_t thresh = cfg ? cfg->blob_threshold_bytes : HARN_DEFAULT_BLOB_THRESHOLD;

    if (strcmp(name, "read_range") == 0) {
        const char *path = json_get_str(args, "path", NULL);
        int start = (int)json_get_i64(args, "start_line", 1);
        int def_end = (start > 0 && start <= INT_MAX - 199) ? (start + 199) : INT_MAX;
        int end   = (int)json_get_i64(args, "end_line", def_end);
        if (!path || !path[0]) {
            buf_append_str(out, "error: missing path");
            *is_err_out = true;
        } else {
            Buf raw;
            buf_init(&raw);
            int total = 0;
            if (!read_file_range(path, start, end, &raw, &total)) {
                buf_append_f(out, "error: cannot read %s", path);
                *is_err_out = true;
            } else {
                Buf headered;
                buf_init(&headered);
                buf_append_f(&headered, "%s (lines %d-%d of %d)\n", path, start, end, total);
                buf_append(&headered, raw.data ? raw.data : "", raw.len);
                compact_externalize(s, thresh, path, headered.data, headered.len, blob_id_out, out);
                buf_free(&headered);
            }
            buf_free(&raw);
        }
    } else if (strcmp(name, "write_atomic") == 0) {
        const char *path = json_get_str(args, "path", NULL);
        size_t clen = 0;
        const char *content = json_get_str_len(args, "content", &clen);
        if (!path || !path[0] || !content) {
            buf_append_str(out, "error: missing path or content");
            *is_err_out = true;
        } else if (!atomic_write_file(path, content, clen)) {
            buf_append_f(out, "error: atomic write failed for %s", path);
            *is_err_out = true;
        } else {
            buf_append_f(out, "ok: wrote %zu bytes atomically to %s", clen, path);
        }
    } else if (strcmp(name, "shell_exec") == 0) {
        const char *cmd = json_get_str(args, "command", NULL);
        int tsec = (int)json_get_i64(args, "timeout_sec", 30);
        if (tsec <= 0) tsec = 30;
        if (tsec > 120) tsec = 120;
        if (!cmd || !cmd[0]) {
            buf_append_str(out, "error: missing command");
            *is_err_out = true;
        } else {
            Buf raw;
            buf_init(&raw);
            int code = -1;
            bool timed_out = false;
            bool cancelled = false;
            if (!run_shell_capture(cmd, tsec, cancel_flag, &raw, &code, &timed_out, &cancelled)) {
                buf_append_str(out, "error: failed to execute command");
                *is_err_out = true;
            } else {
                Buf full;
                buf_init(&full);
                if (cancelled) {
                    buf_append_str(&full, "cancelled by signal\n");
                    *is_err_out = true;
                } else if (timed_out) {
                    buf_append_f(&full, "timeout after %ds\n", tsec);
                    *is_err_out = true;
                } else {
                    buf_append_f(&full, "exit=%d\n", code);
                    if (code != 0) *is_err_out = true;
                }
                buf_append(&full, raw.data ? raw.data : "", raw.len);
                compact_externalize(s, thresh, "shell", full.data, full.len, blob_id_out, out);
                buf_free(&full);
            }
            buf_free(&raw);
        }
    } else if (strcmp(name, "mem_put") == 0) {
        const char *kind_s = json_get_str(args, "kind", "note");
        const char *key    = json_get_str(args, "key", "");
        const char *title  = json_get_str(args, "title", NULL);
        const char *body   = json_get_str(args, "body", NULL);
        const char *ref    = json_get_str(args, "ref", "");
        bool pinned        = json_get_bool(args, "pinned", false);
        if (!title || !body) {
            buf_append_str(out, "error: missing title or body");
            *is_err_out = true;
        } else {
            uint64_t id = store_mem_put(s, mem_kind_from_str(kind_s), key, title, body, ref, pinned);
            if (id == 0) {
                buf_append_str(out, "error: mem_put failed");
                *is_err_out = true;
            } else {
                buf_append_f(out, "ok: stored [M%llu%s] %s | %s",
                             (unsigned long long)id, pinned ? "*" : "",
                             kind_s, key[0] ? key : title);
            }
        }
    } else if (strcmp(name, "mem_get") == 0) {
        int64_t id = json_get_i64(args, "id", 0);
        if (id <= 0) {
            const char *ids = json_get_str(args, "id", "");
            if (ids[0] == 'M' || ids[0] == 'm' || ids[0] == 'G' || ids[0] == 'g') ids++;
            if (ids[0] >= '0' && ids[0] <= '9') {
                char *ep = NULL;
                errno = 0;
                long long parsed = strtoll(ids, &ep, 10);
                if (errno == 0 && ep && *ep == '\0' && parsed > 0) id = parsed;
            }
        }
        Buf raw;
        buf_init(&raw);
        if (id <= 0 || !store_mem_get_raw(s, (uint64_t)id, &raw)) {
            buf_append_f(out, "error: memory M%lld not found", (long long)id);
            *is_err_out = true;
        } else {
            compact_externalize(s, thresh, "mem_get", raw.data, raw.len, blob_id_out, out);
        }
        buf_free(&raw);
    } else if (strcmp(name, "mem_find") == 0) {
        const char *query = json_get_str(args, "query", "");
        int64_t lim = json_get_i64(args, "limit", 10);
        if (lim < 1) lim = 10;
        if (lim > 64) lim = 64;
        uint64_t ids[64];
        (void)store_mem_tri_ensure(s);
        size_t n = store_mem_find(s, query, false, ids, (size_t)lim);
        if (n == 0) {
            buf_append_str(out, "(no matching active memories)");
        } else {
            for (size_t i = 0; i < n; i++) {
                const MemIdxEntry *e = store_mem_entry(s, ids[i]);
                if (!e) continue;
                buf_append_f(out, "[M%llu%s] %s | %s | %ut — %s\n",
                             (unsigned long long)e->id,
                             (e->flags & MEM_FLAG_PINNED) ? "*" : "",
                             mem_kind_to_str(e->kind),
                             e->key[0] ? e->key : "-",
                             e->body_tokens,
                             e->title[0] ? e->title : "(untitled)");
            }
        }
    } else if (strcmp(name, "blob_get") == 0) {
        int64_t id = json_get_i64(args, "id", 0);
        int64_t off = json_get_i64(args, "offset", 0);
        int64_t max_b = json_get_i64(args, "max_bytes", 2048);
        if (off < 0) off = 0;
        if (max_b < 1) max_b = 2048;
        if (max_b > 16384) max_b = 16384;
        Buf raw;
        buf_init(&raw);
        uint64_t total = 0;
        if (id <= 0 || !store_blob_get(s, (uint64_t)id, (uint64_t)off, (size_t)max_b, &raw, &total)) {
            buf_append_f(out, "error: blob B%lld not found", (long long)id);
            *is_err_out = true;
        } else {
            buf_append_f(out, "[B%lld offset=%lld len=%zu total=%llu]\n",
                         (long long)id, (long long)off, raw.len, (unsigned long long)total);
            buf_append(out, raw.data ? raw.data : "", raw.len);
        }
        buf_free(&raw);
    } else if (strcmp(name, "odd_log") == 0) {
        const char *path = json_get_str(args, "path", NULL);
        const char *entry = json_get_str(args, "entry", NULL);
        if (!path || !path[0] || !entry || !entry[0]) {
            buf_append_str(out, "error: missing path or entry");
            *is_err_out = true;
        } else if (!append_odd_log_entry(path, entry)) {
            buf_append_f(out, "error: odd_log failed for %s", path);
            *is_err_out = true;
        } else {
            buf_append_f(out, "ok: appended log entry to %s", path);
        }
    } else if (strcmp(name, "goal_done") == 0) {
        const char *summary = json_get_str(args, "summary", "");
        if (!summary[0]) {
            buf_append_str(out, "error: missing summary");
            *is_err_out = true;
        } else {
            if (sig_out) *sig_out = GOAL_SIG_DONE;
            if (sig_text_out) buf_append_str(sig_text_out, summary);
            buf_append_f(out, "signal: goal_done recorded (%s)", summary);
        }
    } else if (strcmp(name, "goal_blocked") == 0) {
        const char *reason = json_get_str(args, "reason", "");
        if (!reason[0]) {
            buf_append_str(out, "error: missing reason");
            *is_err_out = true;
        } else {
            if (sig_out) *sig_out = GOAL_SIG_BLOCKED;
            if (sig_text_out) buf_append_str(sig_text_out, reason);
            buf_append_f(out, "signal: goal_blocked recorded (%s)", reason);
        }
    } else {
        buf_append_f(out, "error: unknown tool '%s'", name);
        *is_err_out = true;
    }

    arena_free(&a);
    return true;
}

bool tools_execute(Store *s, const CompactCfg *cfg,
                   const char *name, const char *args_json, size_t args_len,
                   Buf *out, uint64_t *blob_id_out, bool *is_err_out) {
    return tools_execute_ex(s, cfg, name, args_json, args_len, out, blob_id_out, is_err_out, NULL, NULL, NULL);
}
