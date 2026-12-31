#include "codegraph.h"
#include "compact.h"
#include "core.h"
#include "cron.h"
#include "desktop.h"
#include "odd.h"
#include "session.h"
#include "store.h"
#include "subagent.h"

#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>
#ifdef __APPLE__
#include <mach/mach.h>
#endif

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif

#if defined(__has_feature)
#  if __has_feature(address_sanitizer) || __has_feature(thread_sanitizer)
#    define ZAIQ_UNDER_SANITIZER 1
#  endif
#endif
#if !defined(ZAIQ_UNDER_SANITIZER) && (defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__))
#  define ZAIQ_UNDER_SANITIZER 1
#endif

static int g_pass = 0;
static int g_fail = 0;
static bool g_quick = false;

#define S_CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "  [FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg)); \
        g_fail++; \
        return; \
    } \
} while (0)

#define S_ASSERT(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "  [FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg)); \
        g_fail++; \
        ok = false; \
    } \
} while (0)

static int cmp_u64(const void *a, const void *b) {
    uint64_t va = *(const uint64_t *)a;
    uint64_t vb = *(const uint64_t *)b;
    return (va < vb) ? -1 : (va > vb ? 1 : 0);
}

static uint64_t pct_u64(uint64_t *arr, size_t n, double p) {
    if (!arr || n == 0) return 0;
    size_t idx = (size_t)((double)(n - 1u) * p);
    if (idx >= n) idx = n - 1u;
    return arr[idx];
}

static int count_open_fds(void) {
    int n = 0;
    for (int fd = 0; fd < 1024; fd++) {
        if (fcntl(fd, F_GETFD) != -1) n++;
    }
    return n;
}

static long current_rss_kb(void) {
#ifdef __linux__
    FILE *f = fopen("/proc/self/statm", "r");
    if (f) {
        long sz = 0, res = 0;
        if (fscanf(f, "%ld %ld", &sz, &res) == 2) {
            fclose(f);
            long ps = sysconf(_SC_PAGESIZE);
            return (res * (ps > 0 ? ps : 4096L)) / 1024L;
        }
        fclose(f);
    }
#elif defined(__APPLE__)
    task_vm_info_data_t vi;
    mach_msg_type_number_t cnt = TASK_VM_INFO_COUNT;
    if (task_info(mach_task_self(), TASK_VM_INFO, (task_info_t)&vi, &cnt) == KERN_SUCCESS) {
        return (long)(vi.phys_footprint / 1024ULL);
    }
#endif
    struct rusage ru;
    if (getrusage(RUSAGE_SELF, &ru) == 0) {
#ifdef __APPLE__
        return (long)(ru.ru_maxrss / 1024L);
#else
        return ru.ru_maxrss;
#endif
    }
    return 0;
}

static void rm_tree_safe(const char *path) {
    if (!path ||
        (strncmp(path, "/tmp/zaiq_stress_", 17u) != 0 &&
         strncmp(path, "/private/tmp/zaiq_stress_", 25u) != 0)) return;
    struct stat st;
    if (lstat(path, &st) != 0) return;
    if (!S_ISDIR(st.st_mode)) { (void)unlink(path); return; }
    DIR *dp = opendir(path);
    if (!dp) return;
    struct dirent *de;
    while ((de = readdir(dp)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char child[4096];
        if (path_join(child, sizeof(child), path, de->d_name)) rm_tree_safe(child);
    }
    closedir(dp);
    (void)rmdir(path);
}

static int raw_http_req(uint16_t port, const char *raw, size_t len, Buf *resp_out, bool sse_once) {
    if (resp_out) buf_clear(resp_out);
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct timeval tv = { .tv_sec = 5, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = htons(port);
    if (connect(fd, (struct sockaddr *)&a, sizeof(a)) != 0) { close(fd); return -1; }
    size_t off = 0;
    while (off < len) {
        ssize_t w = send(fd, raw + off, len - off, MSG_NOSIGNAL);
        if (w <= 0) { close(fd); return -1; }
        off += (size_t)w;
    }
    char chunk[4096];
    Buf local;
    Buf *dst = resp_out ? resp_out : &local;
    if (!resp_out) buf_init(&local);
    for (;;) {
        ssize_t r = recv(fd, chunk, sizeof(chunk), 0);
        if (r > 0) {
            buf_append(dst, chunk, (size_t)r);
            if (sse_once && dst->data && strstr(dst->data, "event: ready")) break;
        } else {
            break;
        }
    }
    close(fd);
    int code = 0;
    if (dst->data) (void)sscanf(dst->data, "HTTP/1.%*d %d", &code);
    if (!resp_out) buf_free(&local);
    return code;
}

/* ============================================================================
 * WORKLOAD 1: Super-Long-Running 24h+ Agent Endurance (1,000 turns / 100 rolls)
 * ============================================================================ */
static void stress_w1_long_running_endurance(const char *root) {
    printf("\n[W1] Super-Long-Running Agent Endurance (%u turns, %u deterministic rolls)...\n",
           g_quick ? 300u : 5000u, g_quick ? 30u : 500u);
    int fd0 = count_open_fds();
    char sdir[512], oddp[560];
    snprintf(sdir, sizeof(sdir), "%s/w1_store", root);
    snprintf(oddp, sizeof(oddp), "%s/w1_odd.md", root);
    S_CHECK(mkdir_p(sdir), "mkdir w1_store");
    const char *odd_init = "# Enterprise Migration\n\n## Specs\n- S1. Zero downtime cutover\n\n## Tasks\n- T1 [S1] Migrate shards — in_progress\n\n## Log\n- L1: Start\n";
    S_CHECK(atomic_write_file(oddp, odd_init, strlen(odd_init)), "seed odd doc");

    Store st;
    S_CHECK(store_open(&st, sdir), "open w1 store");
    Session sess;
    S_CHECK(session_open_chat(&sess, sdir, "c_marathon_01"), "open w1 session");

    CompactCfg cfg;
    compact_cfg_init(&cfg);
    cfg.odd_path = oddp;
    TokenCalib calib;
    calib_init(&calib);
    TurnList tl;
    turns_init(&tl);

    /* Pin 3 core architectural invariants that MUST survive all 100 rolls! */
    for (int p = 0; p < 3; p++) {
        char ptxt[160], psum[160];
        snprintf(ptxt, sizeof(ptxt), "PINNED INVARIANT #%d: never mutate production schema without expand-and-contract.", p + 1);
        snprintf(psum, sizeof(psum), "[PIN %d] schema invariant", p + 1);
        S_CHECK(turns_push(&tl, TURN_USER, ptxt, psum, true, 0, NULL, NULL, NULL), "push pinned turn");
        S_CHECK(session_append_turn(&sess, &tl.items[tl.len - 1u]), "persist pinned turn");
    }

    const size_t N_TURNS = g_quick ? 300u : 5000u;
    uint64_t *lat_us = (uint64_t *)calloc(N_TURNS, sizeof(uint64_t));
    S_CHECK(lat_us != NULL, "alloc lat_us");

    char *big_tool = (char *)malloc(32768u);
    S_CHECK(big_tool != NULL, "alloc big_tool");
    for (size_t i = 0; i < 32767u; i++) big_tool[i] = (char)('a' + (i % 26u));
    big_tool[32767u] = '\0';

    Buf msgs, stub;
    buf_init(&msgs);
    buf_init(&stub);

    size_t max_ctx_seen = 0, max_wm_seen = 0;
    size_t rolls_done = 0, reload_checks = 0;
    long rss_after_warmup = 0, rss_end = 0;
    uint64_t t_start = now_mono_ns();
    bool ok = true;

    for (size_t it = 1; it <= N_TURNS && ok; it++) {
        char up[256], usum[160];
        snprintf(up, sizeof(up), "Iteration %zu: inspect shard %zu latency logs, verify WAL checksums, and patch retry jitter.", it, it % 64u);
        snprintf(usum, sizeof(usum), "[T%u] user iter %zu", tl.next_id, it);
        S_ASSERT(turns_push(&tl, TURN_USER, up, usum, false, 0, NULL, NULL, NULL), "push user");
        S_ASSERT(session_append_turn(&sess, &tl.items[tl.len - 1u]), "append user");

        /* Every 2 turns: simulate tool call + large 16-32 KiB output externalized to B# blob */
        if ((it & 1u) == 0u) {
            char tc[256], cid[32];
            snprintf(cid, sizeof(cid), "call_%zu", it);
            snprintf(tc, sizeof(tc), "[{\"id\":\"%s\",\"type\":\"function\",\"function\":{\"name\":\"shell_exec\",\"arguments\":\"{\\\"cmd\\\":\\\"make test\\\"}\"}}]", cid);
            S_ASSERT(turns_push(&tl, TURN_ASSISTANT, "Checking shard build output.", "[T] asst tool", false, 0, NULL, NULL, tc), "push asst tc");
            S_ASSERT(session_append_turn(&sess, &tl.items[tl.len - 1u]), "append asst tc");

            size_t tlen = 12288u + ((it * 997u) % 20480u);
            uint64_t bid = 0;
            buf_clear(&stub);
            S_ASSERT(compact_externalize(&st, cfg.blob_threshold_bytes, "shell_exec", big_tool, tlen, &bid, &stub) && bid > 0, "externalize blob");
            char tsum[160];
            snprintf(tsum, sizeof(tsum), "[T%u] tool shell_exec -> B%llu", tl.next_id, (unsigned long long)bid);
            S_ASSERT(turns_push(&tl, TURN_TOOL, stub.data, tsum, false, bid, cid, "shell_exec", NULL), "push tool stub");
            S_ASSERT(session_append_turn(&sess, &tl.items[tl.len - 1u]), "append tool stub");
        }

        /* Every 5 turns: write a memory pointer (half unique, half superseding topic_key) */
        if ((it % 5u) == 0u) {
            char mkey[64], mtitle[96], mbody[256];
            if ((it % 10u) == 0u) snprintf(mkey, sizeof(mkey), "shard/checkpoint_%zu", it % 20u);
            else snprintf(mkey, sizeof(mkey), "decision/iter_%zu", it);
            snprintf(mtitle, sizeof(mtitle), "Milestone iter %zu", it);
            snprintf(mbody, sizeof(mbody), "Verified shard %zu under 128K budget; rollback safe.", it);
            uint64_t mid = store_mem_put(&st, MEM_KIND_DECISION, mkey, mtitle, mbody, oddp, (it % 50u) == 0u);
            S_ASSERT(mid > 0, "store_mem_put in marathon");
        }

        /* Assemble deterministic 128K/5K context and measure exact latency */
        buf_clear(&msgs);
        size_t pbytes = 0;
        CompactStats cs;
        uint64_t c0 = now_mono_ns();
        bool aok = compact_assemble_messages_ex(&st, &cfg, &calib, &tl,
                                                "Complete zero-downtime enterprise shard migration",
                                                "You are ZaiQ.", 1200u, &msgs, &pbytes, &cs);
        uint64_t c1 = now_mono_ns();
        lat_us[it - 1u] = (c1 - c0) / 1000ULL;
        S_ASSERT(aok, "compact_assemble_messages_ex ok");
        S_ASSERT(cs.total_tokens <= HARN_MAX_CONTEXT_CEIL, "strict <= 128K ceiling invariant");
        S_ASSERT(cs.workmem_tokens <= HARN_MAX_WORKMEM_CEIL, "strict <= 5K workmem invariant");
        if (cs.total_tokens > max_ctx_seen) max_ctx_seen = cs.total_tokens;
        if (cs.workmem_tokens > max_wm_seen) max_wm_seen = cs.workmem_tokens;

        /* Assistant final text reply */
        char ap[256], asum[160];
        snprintf(ap, sizeof(ap), "Completed step %zu cleanly; next shard queued.", it);
        snprintf(asum, sizeof(asum), "[T%u] assistant step %zu", tl.next_id, it);
        S_ASSERT(turns_push(&tl, TURN_ASSISTANT, ap, asum, false, 0, NULL, NULL, NULL), "push asst");
        S_ASSERT(session_append_turn(&sess, &tl.items[tl.len - 1u]), "append asst");

        /* Deterministic auto-roll every 10 turns (100 rolls in full mode!) */
        if ((it % 10u) == 0u) {
            size_t kept = 0;
            turns_roll_keep_recent(&tl, 4u, &kept);
            char rsum[160];
            snprintf(rsum, sizeof(rsum), "[AUTO-ROLL %zu] kept %zu recent + 3 pinned", it / 10u, kept);
            S_ASSERT(session_append_roll(&sess, (uint32_t)(it / 10u), rsum), "persist roll marker");
            /* Persist kept non-pinned bridge turns matching main.c rt_roll_keep_recent! */
            for (size_t k = 0; k < tl.len; k++) {
                if (!tl.items[k].pinned) S_ASSERT(session_append_turn(&sess, &tl.items[k]), "persist bridge turn");
            }
            S_ASSERT(session_append_meta(&sess, "Complete zero-downtime enterprise shard migration",
                                         oddp, calib.bytes_per_tok, it * 1500ULL, it * 300ULL, (uint32_t)(it / 10u)), "append meta");
            rolls_done++;
        }

        /* Every 200 turns (or 100 in quick): full session_load() crash-resume parity check! */
        if ((it % (g_quick ? 100u : 200u)) == 0u) {
            TurnList rel;
            turns_init(&rel);
            char ro[256] = {0}, rodd[512] = {0};
            TokenCalib rc; calib_init(&rc);
            uint64_t rin = 0, rout = 0;
            uint32_t riter = 0;
            S_ASSERT(session_load(&sess, &rel, ro, sizeof(ro), rodd, sizeof(rodd), &rc, &rin, &rout, &riter), "reload session");
            size_t pinned_seen = 0;
            for (size_t k = 0; k < rel.len; k++) if (rel.items[k].pinned) pinned_seen++;
            S_ASSERT(pinned_seen == 3u, "all 3 pinned invariants survived roll + reload");
            S_ASSERT(riter == (uint32_t)(it / 10u), "reloaded goal_iters matches");
            turns_free(&rel);
            reload_checks++;
        }

        if (it == (g_quick ? 50u : 100u)) rss_after_warmup = current_rss_kb();
    }
    rss_end = current_rss_kb();
    uint64_t tot_ms = (now_mono_ns() - t_start) / 1000000ULL;

    /* Check latency stability (first 100 vs last 100) BEFORE sorting whole array */
    uint64_t first_sum = 0, last_sum = 0;
    size_t win = g_quick ? 50u : 100u;
    for (size_t i = 0; i < win; i++) {
        first_sum += lat_us[i];
        last_sum  += lat_us[N_TURNS - win + i];
    }
    qsort(lat_us, N_TURNS, sizeof(uint64_t), cmp_u64);
    uint64_t p50 = pct_u64(lat_us, N_TURNS, 0.50);
    uint64_t p95 = pct_u64(lat_us, N_TURNS, 0.95);
    uint64_t p99 = pct_u64(lat_us, N_TURNS, 0.99);
    uint64_t pmax = lat_us[N_TURNS - 1u];

    buf_free(&msgs);
    buf_free(&stub);
    free(big_tool);
    free(lat_us);
    turns_free(&tl);
    session_close(&sess);
    store_close(&st);

    int fd1 = count_open_fds();
    long rss_delta = rss_end - rss_after_warmup;
    S_ASSERT(fd1 == fd0, "zero FD leaks after marathon");
#if !defined(ZAIQ_UNDER_SANITIZER)
    S_ASSERT(rss_delta < 16384L, "bounded RSS drift (<16 MB) across marathon");
#endif
    printf("  W1 %s: %zu turns, %zu rolls, %zu crash-reloads in %llums | compact p50=%lluus p95=%lluus p99=%lluus max=%lluus\n"
           "         first-%zu avg=%lluus vs last-%zu avg=%lluus | max_ctx=%zu/131072 max_wm=%zu/5000 | RSS delta=%ldKB | FDs %d->%d\n",
           ok ? "PASS" : "FAIL", N_TURNS, rolls_done, reload_checks, (unsigned long long)tot_ms,
           (unsigned long long)p50, (unsigned long long)p95, (unsigned long long)p99, (unsigned long long)pmax,
           win, (unsigned long long)(first_sum / win), win, (unsigned long long)(last_sum / win),
           max_ctx_seen, max_wm_seen, rss_delta, fd0, fd1);
    if (ok) g_pass++;
}

/* ============================================================================
 * WORKLOAD 2: Enterprise Monorepo CodeGraph Scale (2,500 Polyglot Files)
 * ============================================================================ */
static void stress_w2_monorepo_codegraph(const char *root) {
    const size_t N_MODS = g_quick ? 10u : 100u;
    const size_t N_PER  = g_quick ? 25u : 50u;
    const size_t N_FILES = N_MODS * N_PER;
    printf("\n[W2] Enterprise Monorepo CodeGraph Scale (%zu polyglot files: C/TS/Py/Go/Rust)...\n", N_FILES);
    int fd0 = count_open_fds();

    char repo[512], sdir[560], p[700];
    snprintf(repo, sizeof(repo), "%s/w2_monorepo", root);
    snprintf(sdir, sizeof(sdir), "%s/w2_store", root);
    S_CHECK(mkdir_p(repo) && mkdir_p(sdir), "mkdir w2 dirs");

    /* Seed .gitignore + ignored trap + binary NUL file + symlink trap */
    snprintf(p, sizeof(p), "%s/.gitignore", repo);
    const char *gi = "node_modules/\ndist/\n*.generated.c\n";
    S_CHECK(atomic_write_file(p, gi, strlen(gi)), "write .gitignore");

    char ig_dir[600];
    snprintf(ig_dir, sizeof(ig_dir), "%s/node_modules/trap", repo);
    S_CHECK(mkdir_p(ig_dir), "mkdir node_modules trap");
    snprintf(p, sizeof(p), "%s/ignored.ts", ig_dir);
    S_CHECK(atomic_write_file(p, "export function should_never_be_indexed() { return 1; }\n", 56u), "write ignored.ts");

    snprintf(p, sizeof(p), "%s/binary_blob.c", repo);
    const char bin_data[16] = { 'i','n','t',' ','x','=',0,0,'1',';','\n',0,0,0,0,0 };
    S_CHECK(atomic_write_file(p, bin_data, sizeof(bin_data)), "write binary NUL trap");

    snprintf(p, sizeof(p), "%s/symlink_trap.c", repo);
    S_CHECK(symlink("/etc/hosts", p) == 0, "create symlink trap");

    /* Generate realistic 50-module polyglot monorepo with cross-file call & import edges */
    Buf fb; buf_init(&fb);
    for (size_t m = 0; m < N_MODS; m++) {
        char mdir[600];
        snprintf(mdir, sizeof(mdir), "%s/svc_%02zu", repo, m);
        S_CHECK(mkdir_p(mdir), "mkdir mod dir");
        for (size_t f = 0; f < N_PER; f++) {
            buf_clear(&fb);
            size_t next_m = (m + 1u) % N_MODS;
            size_t next_f = (f + 1u) % N_PER;
            int lang = (int)((m + f) % 5u);
            if (lang == 0) {
                snprintf(p, sizeof(p), "%s/unit_%02zu.c", mdir, f);
                buf_append_f(&fb,
                    "#include \"svc_%02zu_unit_%02zu.h\"\n"
                    "typedef struct { int id; long val; } Ctx_%zu_%zu;\n"
                    "int core_hub_dispatch(int x);\n"
                    "int fn_c_%zu_%zu_a(int x) { return fn_c_%zu_%zu_b(x + 1); }\n"
                    "int fn_c_%zu_%zu_b(int x) { return core_hub_dispatch(x) + fn_c_%zu_%zu_c(x); }\n"
                    "int fn_c_%zu_%zu_c(int x) { return x * 3; }\n"
                    "void svc_run_%zu_%zu(void) { fn_c_%zu_%zu_a(42); fn_c_%zu_%zu_a(7); }\n",
                    next_m, next_f, m, f,
                    m, f, m, f,
                    m, f, m, f,
                    m, f,
                    m, f, m, f, next_m, next_f);
            } else if (lang == 1) {
                snprintf(p, sizeof(p), "%s/unit_%02zu.ts", mdir, f);
                buf_append_f(&fb,
                    "import { helper_%zu_%zu } from '../svc_%02zu/unit_%02zu';\n"
                    "export interface Model_%zu_%zu { id: string; }\n"
                    "export class Service_%zu_%zu {\n"
                    "  execute_%zu_%zu(v: number) { return core_hub_dispatch(v) + helper_%zu_%zu(v); }\n"
                    "}\n"
                    "export function helper_%zu_%zu(n: number) { return n + 1; }\n",
                    next_m, next_f, next_m, next_f,
                    m, f, m, f, m, f, next_m, next_f, m, f);
            } else if (lang == 2) {
                snprintf(p, sizeof(p), "%s/unit_%02zu.py", mdir, f);
                buf_append_f(&fb,
                    "from svc_%02zu import unit_%02zu\n"
                    "class Worker_%zu_%zu:\n"
                    "    def process_%zu_%zu(self, x):\n"
                    "        return core_hub_dispatch(x) + py_helper_%zu_%zu(x)\n"
                    "def py_helper_%zu_%zu(x):\n"
                    "    return x + 2\n",
                    next_m, next_f, m, f, m, f, m, f, m, f);
            } else if (lang == 3) {
                snprintf(p, sizeof(p), "%s/unit_%02zu.go", mdir, f);
                buf_append_f(&fb,
                    "package svc%02zu\n"
                    "type Handler_%zu_%zu struct { ID int }\n"
                    "func GoRun_%zu_%zu(x int) int { return core_hub_dispatch(x) + GoAux_%zu_%zu(x) }\n"
                    "func GoAux_%zu_%zu(x int) int { return x * 5 }\n",
                    m, m, f, m, f, m, f, m, f);
            } else {
                snprintf(p, sizeof(p), "%s/unit_%02zu.rs", mdir, f);
                buf_append_f(&fb,
                    "pub struct Engine_%zu_%zu { pub n: i32 }\n"
                    "pub fn rs_exec_%zu_%zu(x: i32) -> i32 { core_hub_dispatch(x) + rs_aux_%zu_%zu(x) }\n"
                    "pub fn rs_aux_%zu_%zu(x: i32) -> i32 { x + 7 }\n",
                    m, f, m, f, m, f, m, f);
            }
            S_CHECK(atomic_write_file(p, fb.data, fb.len), "write synthetic source file");
        }
    }
    snprintf(p, sizeof(p), "%s/core_hub.c", repo);
    const char *hub = "int core_hub_dispatch(int x) { return x ^ 0x55; }\n";
    S_CHECK(atomic_write_file(p, hub, strlen(hub)), "write core_hub.c");
    buf_free(&fb);

    bool ok = true;
    CodeGraph cg;
    codegraph_init(&cg);
    CgBuildStats st_cold, st_warm, st_ro;
    char gerr[256] = {0};

    /* 1. Cold build */
    uint64_t t0 = now_mono_ns();
    S_ASSERT(codegraph_build(&cg, repo, sdir, false, NULL, &st_cold, gerr, sizeof(gerr)), "cold build monorepo");
    uint64_t cold_ms = (now_mono_ns() - t0) / 1000000ULL;
    S_ASSERT(st_cold.files_scanned == (uint32_t)(N_FILES + 1u), "exact non-ignored file count indexed");
    codegraph_close(&cg);

    /* 2. Mutate 25 files -> Warm incremental build */
    size_t churn = g_quick ? 10u : 25u;
    for (size_t i = 0; i < churn; i++) {
        size_t m = i % N_MODS;
        snprintf(p, sizeof(p), "%s/svc_%02zu/unit_00.c", repo, m);
        /* Note: m%5 == 0 has .c at f=0; adjust exact extension */
        int lang = (int)(m % 5u);
        const char *ext = (lang == 0) ? "c" : (lang == 1 ? "ts" : (lang == 2 ? "py" : (lang == 3 ? "go" : "rs")));
        snprintf(p, sizeof(p), "%s/svc_%02zu/unit_00.%s", repo, m, ext);
        Buf raw; buf_init(&raw);
        if (read_file_all(p, &raw, 65536u, NULL)) {
            buf_append_str(&raw, "\n/* churn */\n");
            if (lang == 2) { raw.len -= 12u; buf_append_str(&raw, "\n# churn\n"); }
            (void)atomic_write_file(p, raw.data, raw.len);
        }
        buf_free(&raw);
    }

    codegraph_init(&cg);
    t0 = now_mono_ns();
    S_ASSERT(codegraph_build(&cg, repo, sdir, false, NULL, &st_warm, gerr, sizeof(gerr)), "warm incremental build");
    uint64_t warm_ms = (now_mono_ns() - t0) / 1000000ULL;
    S_ASSERT(st_warm.incremental && st_warm.files_reused >= (uint32_t)(N_FILES + 1u - churn), "incremental reused untouched files");

    /* 3. Verify ignored/binary/symlink traps were NOT indexed (JSON output returns empty results!) */
    Buf qout; buf_init(&qout);
    S_ASSERT(codegraph_find(&cg, "should_never_be_indexed", NULL, 10u, true, &qout) &&
             strstr(qout.data, "should_never_be_indexed") == NULL, ".gitignore trap excluded");

    /* 4. Benchmark 1,000 random find/refs/map queries */
    const size_t NQ = g_quick ? 200u : 1000u;
    uint64_t *qlat = (uint64_t *)calloc(NQ, sizeof(uint64_t));
    S_CHECK(qlat != NULL, "alloc qlat");
    for (size_t i = 0; i < NQ; i++) {
        buf_clear(&qout);
        uint64_t q0 = now_mono_ns();
        if ((i % 3u) == 0u) {
            (void)codegraph_find(&cg, "core_hub_dispatch", NULL, 10u, false, &qout);
        } else if ((i % 3u) == 1u) {
            (void)codegraph_refs(&cg, "core_hub_dispatch", 2, false, &qout);
        } else {
            char df[32];
            snprintf(df, sizeof(df), "svc_%02zu", i % N_MODS);
            (void)codegraph_map(&cg, df, 400u, false, &qout);
        }
        qlat[i] = (now_mono_ns() - q0) / 1000ULL;
    }
    qsort(qlat, NQ, sizeof(uint64_t), cmp_u64);
    uint64_t qp50 = pct_u64(qlat, NQ, 0.50);
    uint64_t qp95 = pct_u64(qlat, NQ, 0.95);
    uint64_t qp99 = pct_u64(qlat, NQ, 0.99);
    free(qlat);
    buf_free(&qout);
    codegraph_close(&cg);

    /* 5. Pure-RAM --ro build verifies zero writes */
    char ro_sd[560];
    snprintf(ro_sd, sizeof(ro_sd), "%s/w2_ro_nonexistent", root);
    codegraph_init(&cg);
    S_ASSERT(codegraph_build(&cg, repo, ro_sd, true, NULL, &st_ro, gerr, sizeof(gerr)) &&
             access(ro_sd, F_OK) != 0, "--ro pure-RAM monorepo build writes zero files");
    codegraph_close(&cg);

    struct stat gst;
    snprintf(p, sizeof(p), "%s/graph.idx", sdir);
    uint64_t idx_kb = (stat(p, &gst) == 0) ? ((uint64_t)gst.st_size / 1024ULL) : 0ULL;
    int fd1 = count_open_fds();
    S_ASSERT(fd1 == fd0, "zero FD leaks in CodeGraph stress");
    printf("  W2 %s: %u files, %u syms, %u edges (graph.idx=%lluKB)\n"
           "         cold=%llums | warm(%zu changed, %u reused)=%llums | %zu queries p50=%lluus p95=%lluus p99=%lluus | FDs %d->%d\n",
           ok ? "PASS" : "FAIL", st_cold.files_scanned, st_cold.sym_count, st_cold.edge_count,
           (unsigned long long)idx_kb, (unsigned long long)cold_ms,
           churn, st_warm.files_reused, (unsigned long long)warm_ms,
           NQ, (unsigned long long)qp50, (unsigned long long)qp95, (unsigned long long)qp99, fd0, fd1);
    if (ok) g_pass++;
}

/* ============================================================================
 * WORKLOAD 3: 16-Process Concurrent Global Memory Vault Torture (24,000+ recs)
 * ============================================================================ */
static void stress_w3_multiprocess_vault(const char *root) {
    const int N_WRITERS = g_quick ? 6 : 12;
    const int N_READERS = g_quick ? 2 : 4;
    const int PER_WRITER = g_quick ? 250 : 2000;
    printf("\n[W3] Multi-Process Global Vault Torture (%d writers x %d + %d concurrent readers = %d records)...\n",
           N_WRITERS, PER_WRITER, N_READERS, N_WRITERS * PER_WRITER);
    int fd0 = count_open_fds();

    char vhome[512];
    snprintf(vhome, sizeof(vhome), "%s/w3_home", root);
    S_CHECK(mkdir_p(vhome), "mkdir w3_home");

    /* Seed initial vault so readers can open immediately */
    {
        Store init_s;
        S_CHECK(store_open_global(&init_s, vhome), "seed global vault");
        S_CHECK(store_mem_put_ex(&init_s, MEM_KIND_FACT, "seed/init", "Vault Ready", "Initial seed", NULL,
                                 "proj_00", MEM_SCOPE_PROJECT, MEM_FLAG_PINNED, 0) == 1u, "seed M1");
        store_close(&init_s);
    }

    uint64_t t0 = now_mono_ns();
    pid_t pids[24];
    int np = 0;

    for (int w = 0; w < N_WRITERS; w++) {
        pid_t pid = fork();
        if (pid == 0) {
            Store s;
            if (!store_open_global(&s, vhome)) _exit(10);
            for (int i = 0; i < PER_WRITER; i++) {
                char proj[32], key[64], title[96], body[192];
                snprintf(proj, sizeof(proj), "proj_%02d", (w + i) % 20);
                if ((i % 4) == 0) snprintf(key, sizeof(key), "shared/topic_%d", i % 16);
                else snprintf(key, sizeof(key), "w%02d/item_%04d", w, i);
                snprintf(title, sizeof(title), "W%d item %d token_%02d", w, i, (w + i) % 20);
                snprintf(body, sizeof(body), "Concurrent flock payload from worker %d seq %d across project %s.", w, i, proj);
                uint32_t fl = ((i % 10) == 0) ? MEM_FLAG_NEEDS_REVIEW : 0u;
                uint64_t id = store_mem_put_ex(&s, MEM_KIND_FACT, key, title, body, NULL, proj, MEM_SCOPE_PROJECT, fl, 0);
                if (id == 0) _exit(11);
                if ((i % 40) == 0 && (fl & MEM_FLAG_NEEDS_REVIEW)) {
                    (void)store_mem_mark_reviewed(&s, id);
                }
            }
            store_close(&s);
            _exit(0);
        }
        if (pid > 0) pids[np++] = pid;
    }

    for (int r = 0; r < N_READERS; r++) {
        pid_t pid = fork();
        if (pid == 0) {
            Store s;
            if (!store_open_global(&s, vhome)) _exit(20);
            Buf raw; buf_init(&raw);
            uint64_t ids[16];
            for (int i = 0; i < (g_quick ? 80 : 300); i++) {
                char proj[32];
                snprintf(proj, sizeof(proj), "proj_%02d", (r + i) % 20);
                size_t got = store_mem_find_ex(&s, "item", proj, -1, false, ids, 16u);
                for (size_t k = 0; k < got && k < 2u; k++) {
                    buf_clear(&raw);
                    MemIdxEntry e;
                    if (store_mem_get_raw_safe(&s, ids[k], &e, &raw)) {
                        if (strcmp(e.project, proj) != 0) _exit(21);
                    }
                }
            }
            buf_free(&raw);
            store_close(&s);
            _exit(0);
        }
        if (pid > 0) pids[np++] = pid;
    }

    bool ok = true;
    int bad_children = 0;
    for (int i = 0; i < np; i++) {
        int st = 0;
        while (waitpid(pids[i], &st, 0) < 0 && errno == EINTR) {}
        if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) bad_children++;
    }
    uint64_t write_ms = (now_mono_ns() - t0) / 1000000ULL;
    S_ASSERT(bad_children == 0, "all 16 concurrent vault processes exited 0");

    /* Verify exact count, strict project isolation, and O(1) pread latency */
    Store v;
    S_CHECK(store_open_global(&v, vhome), "reopen global vault after storm");
    S_ASSERT(store_mem_sync_now(&v), "sync global vault");
    uint32_t expected = (uint32_t)(1 + N_WRITERS * PER_WRITER);
    uint32_t actual = store_mem_count(&v);
    S_ASSERT(actual == expected, "zero lost writes across 12 concurrent OS writers");

    /* Project isolation check */
    uint64_t pids_out[64];
    size_t pf = store_mem_find_ex(&v, "item", "proj_07", -1, false, pids_out, 64u);
    S_ASSERT(pf > 0, "proj_07 has records");
    for (size_t i = 0; i < pf; i++) {
        MemIdxEntry e;
        S_ASSERT(store_mem_read_entry(&v, pids_out[i], &e) && strcmp(e.project, "proj_07") == 0,
                 "strict per-project isolation under concurrent storm");
    }

    /* Random O(1) pread latency benchmark + search latency */
    const size_t NGET = g_quick ? 1000u : 10000u;
    uint64_t *glat = (uint64_t *)calloc(NGET, sizeof(uint64_t));
    S_CHECK(glat != NULL, "alloc glat");
    Buf gbuf; buf_init(&gbuf);
    for (size_t i = 0; i < NGET; i++) {
        uint64_t id = 1u + ((i * 2654435761ULL) % actual);
        buf_clear(&gbuf);
        uint64_t g0 = now_mono_ns();
        bool gok = store_mem_get_raw_safe(&v, id, NULL, &gbuf);
        glat[i] = (now_mono_ns() - g0) / 1000ULL;
        S_ASSERT(gok && gbuf.len > 10u && gbuf.data[0] == '{', "bit-exact JSONL pread");
    }
    qsort(glat, NGET, sizeof(uint64_t), cmp_u64);
    uint64_t gp50 = pct_u64(glat, NGET, 0.50);
    uint64_t gp99 = pct_u64(glat, NGET, 0.99);

    uint64_t f0 = now_mono_ns();
    size_t fcnt = store_mem_find_ex(&v, "token_07", NULL, -1, false, pids_out, 32u);
    uint64_t find_us = (now_mono_ns() - f0) / 1000ULL;
    S_ASSERT(fcnt > 0, "global search across all 24K+ records found hits");

    free(glat);
    buf_free(&gbuf);
    store_close(&v);
    int fd1 = count_open_fds();
    S_ASSERT(fd1 == fd0, "zero FD leaks in vault stress");
    printf("  W3 %s: %u/%u records intact in %llums (%llu ops/s) | O(1) pread p50=%lluus p99=%lluus | full find=%lluus | FDs %d->%d\n",
           ok ? "PASS" : "FAIL", actual, expected, (unsigned long long)write_ms,
           (unsigned long long)((uint64_t)actual * 1000ULL / (write_ms ? write_ms : 1ULL)),
           (unsigned long long)gp50, (unsigned long long)gp99, (unsigned long long)find_us, fd0, fd1);
    if (ok) g_pass++;
}

/* ============================================================================
 * WORKLOAD 4: Multi-Chat Registry & Concurrent Session Crash-Safety Torture
 * ============================================================================ */
static void stress_w4_multichat_crash_safety(const char *root) {
    const int N_PROCS = g_quick ? 4 : 8;
    const int OPS_PER = g_quick ? 15 : 40;
    const int TURNS_PER = g_quick ? 40 : 150;
    printf("\n[W4] Multi-Chat Registry & Concurrent Session Torture (%d procs x %d reg ops + %d shared turns)...\n",
           N_PROCS, OPS_PER, 4 * TURNS_PER);
    int fd0 = count_open_fds();
    char mhome[512], mstore[512];
    snprintf(mhome, sizeof(mhome), "%s/w4_home", root);
    snprintf(mstore, sizeof(mstore), "%s/w4_store", root);
    S_CHECK(mkdir_p(mhome) && mkdir_p(mstore), "mkdir w4 dirs");

    fflush(stdout);
    fflush(stderr);
    uint64_t t0 = now_mono_ns();
    pid_t pids[16];
    int np = 0;

    /* 8 processes hammering sessions.idx concurrently */
    for (int p = 0; p < N_PROCS; p++) {
        pid_t pid = fork();
        if (pid == 0) {
            for (int i = 0; i < OPS_PER; i++) {
                char title[64];
                snprintf(title, sizeof(title), "P%d Chat %d", p, i);
                SessionMetaRec rec;
                if (!session_reg_create(mhome, root, mstore, title, "openai", "gpt-5", &rec)) {
                    fprintf(stderr, "  [W4] reg proc %d iter %d create failed errno=%d\n", p, i, errno);
                    _exit(30);
                }
                if (!session_reg_touch(mhome, rec.id, NULL, NULL, NULL, NULL, NULL, 2u)) {
                    fprintf(stderr, "  [W4] reg proc %d iter %d touch failed errno=%d\n", p, i, errno);
                    _exit(31);
                }
                if ((i % 3) == 0 && !session_reg_pin(mhome, rec.id, true)) {
                    fprintf(stderr, "  [W4] reg proc %d iter %d pin failed errno=%d\n", p, i, errno);
                    _exit(32);
                }
                if ((i % 2) == 0) {
                    char nt[64];
                    snprintf(nt, sizeof(nt), "Renamed P%d-%d", p, i);
                    if (!session_reg_rename(mhome, rec.id, nt)) {
                        fprintf(stderr, "  [W4] reg proc %d iter %d rename failed errno=%d\n", p, i, errno);
                        _exit(33);
                    }
                }
                if ((i % 5) == 0 && !session_reg_delete(mhome, rec.id, mstore)) {
                    fprintf(stderr, "  [W4] reg proc %d iter %d delete failed errno=%d\n", p, i, errno);
                    _exit(34);
                }
                SessionMetaRec tmp_l[16];
                size_t nc = 0;
                if (!session_reg_list(mhome, root, NULL, tmp_l, 16u, &nc)) {
                    fprintf(stderr, "  [W4] reg proc %d iter %d list failed errno=%d\n", p, i, errno);
                    _exit(35);
                }
            }
            _exit(0);
        }
        if (pid > 0) pids[np++] = pid;
        else fprintf(stderr, "  [W4] fork reg proc %d failed errno=%d\n", p, errno);
    }

    /* 4 processes concurrently appending JSONL turns to the SAME shared chat */
    for (int w = 0; w < 4; w++) {
        pid_t pid = fork();
        if (pid == 0) {
            Session s;
            if (!session_open_chat(&s, mstore, "c_shared_storm")) {
                fprintf(stderr, "  [W4] writer %d open failed errno=%d\n", w, errno);
                _exit(40);
            }
            for (int i = 0; i < TURNS_PER; i++) {
                char txt[128];
                snprintf(txt, sizeof(txt), "Shared turn from proc %d seq %d", w, i);
                TurnMsg tm = { .turn_id = (uint32_t)(w * 1000 + i + 1), .role = TURN_USER, .content = txt };
                if (!session_append_turn(&s, &tm)) {
                    fprintf(stderr, "  [W4] writer %d iter %d append failed errno=%d\n", w, i, errno);
                    _exit(41);
                }
            }
            session_close(&s);
            _exit(0);
        }
        if (pid > 0) pids[np++] = pid;
        else fprintf(stderr, "  [W4] fork writer %d failed errno=%d\n", w, errno);
    }

    bool ok = true;
    int bad = 0;
    for (int i = 0; i < np; i++) {
        int st = 0;
        while (waitpid(pids[i], &st, 0) < 0 && errno == EINTR) {}
        if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) {
            fprintf(stderr, "  [W4] child[%d] failed: exited=%d code=%d sig=%d\n",
                    i, WIFEXITED(st), WIFEXITED(st) ? WEXITSTATUS(st) : -1,
                    WIFSIGNALED(st) ? WTERMSIG(st) : 0);
            bad++;
        }
    }
    uint64_t dt_ms = (now_mono_ns() - t0) / 1000000ULL;
    S_ASSERT(np == N_PROCS + 4 && bad == 0, "all concurrent multi-chat registry & session processes exited 0");

    /* Verify sessions.idx integrity & permissions */
    char idxp[600];
    snprintf(idxp, sizeof(idxp), "%s/.zaiq/sessions.idx", mhome);
    struct stat ist;
    S_ASSERT(stat(idxp, &ist) == 0 && (ist.st_mode & 0777u) == 0600u, "sessions.idx remains strictly 0600");
    SessionMetaRec *all = (SessionMetaRec *)calloc(SESS_MAX_RECS, sizeof(SessionMetaRec));
    S_CHECK(all != NULL, "alloc all");
    size_t n_surv = 0;
    S_ASSERT(session_reg_list(mhome, root, NULL, all, SESS_MAX_RECS, &n_surv), "sessions.idx parses 100% cleanly");
    size_t exp_surv = (size_t)N_PROCS * (size_t)(OPS_PER - ((OPS_PER + 4) / 5));
    S_ASSERT(n_surv == exp_surv, "exact surviving chat count in sessions.idx");
    free(all);

    /* Verify exact shared JSONL turn count + inject torn tail and verify clean recovery */
    Session sh;
    S_CHECK(session_open_chat(&sh, mstore, "c_shared_storm"), "reopen shared chat");
    TurnList tl; turns_init(&tl);
    S_ASSERT(session_load(&sh, &tl, NULL, 0, NULL, 0, NULL, NULL, NULL, NULL), "load shared chat");
    size_t loaded_turns = tl.len;
    S_ASSERT(loaded_turns == (size_t)(4 * TURNS_PER), "zero lost/corrupted turns in 4-proc concurrent JSONL");
    turns_free(&tl);
    /* Inject simulated SIGKILL torn tail (no trailing \n) */
    const char *torn = "{\"type\":\"turn\",\"turn_id\":99999,\"content\":\"PARTIAL_CRASH_NO_NL";
    S_ASSERT(pwrite(sh.fd, torn, strlen(torn), (off_t)sh.size) == (ssize_t)strlen(torn), "inject torn tail");
    session_close(&sh);

    S_CHECK(session_open_chat(&sh, mstore, "c_shared_storm"), "reopen after simulated SIGKILL torn tail");
    turns_init(&tl);
    S_ASSERT(session_load(&sh, &tl, NULL, 0, NULL, 0, NULL, NULL, NULL, NULL) &&
             tl.len == (size_t)(4 * TURNS_PER), "torn tail cleanly truncated without losing healthy turns");
    turns_free(&tl);
    session_close(&sh);

    int fd1 = count_open_fds();
    S_ASSERT(fd1 == fd0, "zero FD leaks in multi-chat torture");
    printf("  W4 %s: %zu/%zu registry chats intact (0600), %zu/%d concurrent JSONL turns + torn-tail recovery in %llums | FDs %d->%d\n",
           ok ? "PASS" : "FAIL", n_surv, exp_surv, loaded_turns, 4 * TURNS_PER, (unsigned long long)dt_ms, fd0, fd1);
    if (ok) g_pass++;
}

/* ============================================================================
 * WORKLOAD 5: Desktop Loopback HTTP/SSE Storm + Adversarial Chaos + Send/Cancel
 * ============================================================================ */
typedef struct {
    uint16_t     port;
    const char  *tok;
    const char  *ws1;
    const char  *ws2;
    int          iters;
    _Atomic int *ok_200;
    _Atomic int *backpressure_503;
    _Atomic int *unexpected_err;
    _Atomic int *chaos_blocked;
    _Atomic int *sse_ok;
    _Atomic int *race_200;
    _Atomic int *race_409;
    uint64_t    *lat_buf;
    size_t       lat_cap;
    size_t       lat_n;
} StormCtx;

static void *w5_api_load_thread(void *arg) {
    StormCtx *c = (StormCtx *)arg;
    Buf resp; buf_init(&resp);
    char req[1024];
    for (int i = 0; i < c->iters; i++) {
        const char *path = NULL;
        bool is_post = false;
        const char *body = "";
        switch (i % 9) {
            case 0: path = "/api/state"; break;
            case 1: path = "/api/chats"; break;
            case 2: path = "/api/memory?q=Storm&scope=project"; break;
            case 3: path = "/api/memory/item?id=M1"; break;
            case 4: path = "/api/graph"; break;
            case 5: path = "/api/crons"; break;
            case 6: path = "/api/odd"; break;
            case 7: path = "/api/workspaces"; break;
            default: path = "/api/config"; is_post = true; body = "{\"provider\":\"openai\",\"model\":\"gpt-5\"}"; break;
        }
        int rl;
        if (is_post) {
            rl = snprintf(req, sizeof(req),
                          "POST %s HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nOrigin: http://127.0.0.1:%u\r\n"
                          "Authorization: Bearer %s\r\nContent-Length: %zu\r\n\r\n%s",
                          path, (unsigned)c->port, (unsigned)c->port, c->tok, strlen(body), body);
        } else {
            rl = snprintf(req, sizeof(req),
                          "GET %s HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nAuthorization: Bearer %s\r\n\r\n",
                          path, (unsigned)c->port, c->tok);
        }
        uint64_t r0 = now_mono_ns();
        int code = raw_http_req(c->port, req, (size_t)rl, &resp, false);
        uint64_t dt = (now_mono_ns() - r0) / 1000ULL;
        if (c->lat_buf && c->lat_n < c->lat_cap) c->lat_buf[c->lat_n++] = dt;
        if (code == 200) atomic_fetch_add(c->ok_200, 1);
        else if (code == 503) atomic_fetch_add(c->backpressure_503, 1);
        else atomic_fetch_add(c->unexpected_err, 1);
    }
    buf_free(&resp);
    return NULL;
}

static void *w5_sse_churn_thread(void *arg) {
    StormCtx *c = (StormCtx *)arg;
    Buf resp; buf_init(&resp);
    char req[512];
    int rl = snprintf(req, sizeof(req),
                      "GET /api/events HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nAuthorization: Bearer %s\r\n\r\n",
                      (unsigned)c->port, c->tok);
    for (int i = 0; i < c->iters; i++) {
        int code = raw_http_req(c->port, req, (size_t)rl, &resp, true);
        if (code == 200 && resp.data && strstr(resp.data, "event: ready")) {
            atomic_fetch_add(c->sse_ok, 1);
        } else if (code == 503) {
            atomic_fetch_add(c->backpressure_503, 1);
        } else {
            atomic_fetch_add(c->unexpected_err, 1);
        }
        usleep(3000);
    }
    buf_free(&resp);
    return NULL;
}

static void *w5_chaos_thread(void *arg) {
    StormCtx *c = (StormCtx *)arg;
    Buf resp; buf_init(&resp);
    char req[1024];
    for (int i = 0; i < c->iters; i++) {
        int kind = i % 6;
        if (kind == 0) {
            /* Aborted 64 KiB POST body (must NEVER leak under LSan!) */
            int fd = socket(AF_INET, SOCK_STREAM, 0);
            if (fd >= 0) {
                struct sockaddr_in a = {0};
                a.sin_family = AF_INET;
                a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                a.sin_port = htons(c->port);
                if (connect(fd, (struct sockaddr *)&a, sizeof(a)) == 0) {
                    int rl = snprintf(req, sizeof(req),
                                      "POST /api/chat/send HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nAuthorization: Bearer %s\r\nContent-Length: 65536\r\n\r\nPARTIAL_BODY",
                                      (unsigned)c->port, c->tok);
                    (void)send(fd, req, (size_t)rl, MSG_NOSIGNAL);
                }
                close(fd);
            }
            atomic_fetch_add(c->chaos_blocked, 1);
        } else if (kind == 1) {
            int rl = snprintf(req, sizeof(req), "GET /api/state HTTP/1.1\r\nHost: evil.attacker.com\r\n\r\n");
            int code = raw_http_req(c->port, req, (size_t)rl, &resp, false);
            if (code == 403 || code == 503) atomic_fetch_add(c->chaos_blocked, 1);
            else atomic_fetch_add(c->unexpected_err, 1);
        } else if (kind == 2) {
            int rl = snprintf(req, sizeof(req),
                              "POST /api/chats/new HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nOrigin: https://evil.com\r\nAuthorization: Bearer %s\r\nContent-Length: 2\r\n\r\n{}",
                              (unsigned)c->port, c->tok);
            int code = raw_http_req(c->port, req, (size_t)rl, &resp, false);
            if (code == 403 || code == 503) atomic_fetch_add(c->chaos_blocked, 1);
            else atomic_fetch_add(c->unexpected_err, 1);
        } else if (kind == 3) {
            int rl = snprintf(req, sizeof(req),
                              "GET /api/state HTTP/1.1\nHost: 127.0.0.1:%u\r\nAuthorization: Bearer %s\r\n\r\n",
                              (unsigned)c->port, c->tok);
            int code = raw_http_req(c->port, req, (size_t)rl, &resp, false);
            if (code == 400 || code == 503) atomic_fetch_add(c->chaos_blocked, 1);
            else atomic_fetch_add(c->unexpected_err, 1);
        } else if (kind == 4) {
            int rl = snprintf(req, sizeof(req),
                              "GET /api/memory?q=x%%00y HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nAuthorization: Bearer %s\r\n\r\n",
                              (unsigned)c->port, c->tok);
            int code = raw_http_req(c->port, req, (size_t)rl, &resp, false);
            if (code == 400 || code == 503) atomic_fetch_add(c->chaos_blocked, 1);
            else atomic_fetch_add(c->unexpected_err, 1);
        } else {
            int rl = snprintf(req, sizeof(req),
                              "GET /api/state HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nAuthorization: Bearer deadbeef\r\n\r\n",
                              (unsigned)c->port);
            int code = raw_http_req(c->port, req, (size_t)rl, &resp, false);
            if (code == 401 || code == 503) atomic_fetch_add(c->chaos_blocked, 1);
            else atomic_fetch_add(c->unexpected_err, 1);
        }
    }
    buf_free(&resp);
    return NULL;
}

static void *w5_send_cancel_race_thread(void *arg) {
    StormCtx *c = (StormCtx *)arg;
    Buf resp; buf_init(&resp);
    char sreq[512], creq[512], wreq1[1024], wreq2[1024];
    const char *sb = "{\"prompt\":\"storm_run\"}";
    int sl = snprintf(sreq, sizeof(sreq),
                      "POST /api/chat/send HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nAuthorization: Bearer %s\r\nContent-Length: %zu\r\n\r\n%s",
                      (unsigned)c->port, c->tok, strlen(sb), sb);
    int cl = snprintf(creq, sizeof(creq),
                      "POST /api/chat/cancel HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nAuthorization: Bearer %s\r\nContent-Length: 2\r\n\r\n{}",
                      (unsigned)c->port, c->tok);
    char wb1[600], wb2[600];
    snprintf(wb1, sizeof(wb1), "{\"path\":\"%s\"}", c->ws1);
    snprintf(wb2, sizeof(wb2), "{\"path\":\"%s\"}", c->ws2);
    int wl1 = snprintf(wreq1, sizeof(wreq1),
                       "POST /api/workspace/select HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nAuthorization: Bearer %s\r\nContent-Length: %zu\r\n\r\n%s",
                       (unsigned)c->port, c->tok, strlen(wb1), wb1);
    int wl2 = snprintf(wreq2, sizeof(wreq2),
                       "POST /api/workspace/select HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nAuthorization: Bearer %s\r\nContent-Length: %zu\r\n\r\n%s",
                       (unsigned)c->port, c->tok, strlen(wb2), wb2);
    for (int i = 0; i < c->iters; i++) {
        const char *rq = sreq;
        int rl = sl;
        int m = i % 4;
        if (m == 1) { rq = creq; rl = cl; }
        else if (m == 2) { rq = wreq2; rl = wl2; }
        else if (m == 3) { rq = wreq1; rl = wl1; }
        int code = raw_http_req(c->port, rq, (size_t)rl, &resp, false);
        if (code == 200) atomic_fetch_add(c->race_200, 1);
        else if (code == 409) atomic_fetch_add(c->race_409, 1);
        else if (code == 503) atomic_fetch_add(c->backpressure_503, 1);
        else atomic_fetch_add(c->unexpected_err, 1);
        usleep(2000);
    }
    buf_free(&resp);
    return NULL;
}

static void *w5_slowloris_thread(void *arg) {
    StormCtx *c = (StormCtx *)arg;
    /* Drip partial headers slowly across 1s while real API traffic continues uninterrupted! */
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd >= 0) {
        struct sockaddr_in a = {0};
        a.sin_family = AF_INET;
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        a.sin_port = htons(c->port);
        if (connect(fd, (struct sockaddr *)&a, sizeof(a)) == 0) {
            const char *drip = "GET /api/state HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Slow: ";
            (void)send(fd, drip, strlen(drip), MSG_NOSIGNAL);
            for (int i = 0; i < (g_quick ? 3 : 6); i++) {
                usleep(120000);
                if (send(fd, "a", 1u, MSG_NOSIGNAL) <= 0) break;
            }
        }
        close(fd);
    }
    atomic_fetch_add(c->chaos_blocked, 1);
    return NULL;
}

static void stress_w5_desktop_http_sse_storm(const char *root) {
    const int N_API_T = g_quick ? 6 : 16;
    const int API_IT  = g_quick ? 35 : 120;
    const int N_SSE_T = g_quick ? 2 : 4;
    const int SSE_IT  = g_quick ? 6 : 15;
    const int N_CH_T  = g_quick ? 2 : 4;
    const int CH_IT   = g_quick ? 18 : 60;
    const int N_RC_T  = g_quick ? 2 : 4;
    const int RC_IT   = g_quick ? 10 : 30;
    const int N_SL_T  = g_quick ? 2 : 4;
    printf("\n[W5] Desktop Loopback HTTP/SSE Storm + Slowloris + Chaos (%d threads, %d+ reqs)...\n",
           N_API_T + N_SSE_T + N_CH_T + N_RC_T + N_SL_T,
           N_API_T * API_IT + N_SSE_T * SSE_IT + N_CH_T * CH_IT + N_RC_T * RC_IT + N_SL_T);
    int fd0 = count_open_fds();

    char dhome[512], dwork[512], dstore[560], dwork2[512], dstore2[560], mbin[560], sf[560];
    snprintf(dhome, sizeof(dhome), "%s/w5_home", root);
    snprintf(dwork, sizeof(dwork), "%s/w5_work", root);
    snprintf(dstore, sizeof(dstore), "%s/w5_work/.zaiq", root);
    snprintf(dwork2, sizeof(dwork2), "%s/w5_work2", root);
    snprintf(dstore2, sizeof(dstore2), "%s/w5_work2/.zaiq", root);
    snprintf(mbin, sizeof(mbin), "%s/w5_mock.sh", root);
    S_CHECK(mkdir_p(dhome) && mkdir_p(dstore) && mkdir_p(dstore2), "mkdir w5 dirs");
    S_CHECK(atomic_write_file_mode(mbin, "#!/bin/sh\necho \"MOCK_OK\"\n", 25u, 0755), "write mock exe");

    /* Seed Memory + CodeGraph + Chat in BOTH workspaces so live workspace-switching under TSan always serves real data */
    {
        const char *ws_dirs[2] = { dwork, dwork2 };
        const char *ws_stores[2] = { dstore, dstore2 };
        for (int wi = 0; wi < 2; wi++) {
            Store st;
            S_CHECK(store_open(&st, ws_stores[wi]), "seed w5 store");
            S_CHECK(store_mem_put(&st, MEM_KIND_DECISION, "storm/key", "Storm Seed", "Enterprise payload", NULL, true) == 1u, "seed M1");
            store_close(&st);
            snprintf(sf, sizeof(sf), "%s/sample.c", ws_dirs[wi]);
            S_CHECK(atomic_write_file(sf, "int storm_a(void){return 1;}\nint storm_b(void){return storm_a();}\n", 66u), "seed sample.c");
            CodeGraph cg; codegraph_init(&cg);
            S_CHECK(codegraph_build(&cg, ws_dirs[wi], ws_stores[wi], false, NULL, NULL, NULL, 0), "seed w5 codegraph");
            codegraph_close(&cg);
            SessionMetaRec r0;
            S_CHECK(session_reg_create(dhome, ws_dirs[wi], ws_stores[wi], "Storm Chat", "openai", "gpt-5", &r0), "seed w5 chat");
        }
    }

    DesktopCfg dcfg;
    memset(&dcfg, 0, sizeof(dcfg));
    dcfg.cwd = dwork;
    dcfg.store_dir = dstore;
    dcfg.home_dir = dhome;
    dcfg.self_exe = mbin;
    dcfg.no_open = true;
    char derr[256] = {0};
    DesktopServer *srv = desktop_server_start(&dcfg, derr, sizeof(derr));
    S_CHECK(srv != NULL, "start w5 DesktopServer");

    uint16_t port = desktop_server_port(srv);
    const char *tok = desktop_server_token(srv);

    _Atomic int ok_200 = 0, bp_503 = 0, unexp = 0, ch_blk = 0, sse_ok = 0, rc_200 = 0, rc_409 = 0;
    pthread_t tids[40];
    bool started[40];
    memset(started, 0, sizeof(started));
    StormCtx ctxs[40];
    int nt = 0;

    uint64_t t0 = now_mono_ns();
    for (int i = 0; i < N_API_T; i++) {
        ctxs[nt] = (StormCtx){
            .port = port, .tok = tok, .iters = API_IT,
            .ok_200 = &ok_200, .backpressure_503 = &bp_503, .unexpected_err = &unexp,
            .lat_buf = (uint64_t *)calloc((size_t)API_IT, sizeof(uint64_t)), .lat_cap = (size_t)API_IT, .lat_n = 0
        };
        started[nt] = (core_thread_create(&tids[nt], w5_api_load_thread, &ctxs[nt]) == 0);
        if (!started[nt]) atomic_fetch_add(&unexp, 1);
        nt++;
    }
    for (int i = 0; i < N_SSE_T; i++) {
        ctxs[nt] = (StormCtx){
            .port = port, .tok = tok, .iters = SSE_IT,
            .backpressure_503 = &bp_503, .unexpected_err = &unexp, .sse_ok = &sse_ok
        };
        started[nt] = (core_thread_create(&tids[nt], w5_sse_churn_thread, &ctxs[nt]) == 0);
        if (!started[nt]) atomic_fetch_add(&unexp, 1);
        nt++;
    }
    for (int i = 0; i < N_CH_T; i++) {
        ctxs[nt] = (StormCtx){
            .port = port, .tok = tok, .iters = CH_IT,
            .backpressure_503 = &bp_503, .unexpected_err = &unexp, .chaos_blocked = &ch_blk
        };
        started[nt] = (core_thread_create(&tids[nt], w5_chaos_thread, &ctxs[nt]) == 0);
        if (!started[nt]) atomic_fetch_add(&unexp, 1);
        nt++;
    }
    for (int i = 0; i < N_RC_T; i++) {
        ctxs[nt] = (StormCtx){
            .port = port, .tok = tok, .ws1 = dwork, .ws2 = dwork2, .iters = RC_IT,
            .backpressure_503 = &bp_503, .unexpected_err = &unexp, .race_200 = &rc_200, .race_409 = &rc_409
        };
        started[nt] = (core_thread_create(&tids[nt], w5_send_cancel_race_thread, &ctxs[nt]) == 0);
        if (!started[nt]) atomic_fetch_add(&unexp, 1);
        nt++;
    }
    for (int i = 0; i < N_SL_T; i++) {
        ctxs[nt] = (StormCtx){
            .port = port, .tok = tok, .iters = 1,
            .backpressure_503 = &bp_503, .unexpected_err = &unexp, .chaos_blocked = &ch_blk
        };
        started[nt] = (core_thread_create(&tids[nt], w5_slowloris_thread, &ctxs[nt]) == 0);
        if (!started[nt]) atomic_fetch_add(&unexp, 1);
        nt++;
    }

    for (int i = 0; i < nt; i++) {
        if (started[i]) pthread_join(tids[i], NULL);
    }
    uint64_t dt_ms = (now_mono_ns() - t0) / 1000000ULL;

    /* Aggregate API latencies */
    size_t tot_lat = 0;
    for (int i = 0; i < N_API_T; i++) tot_lat += ctxs[i].lat_n;
    uint64_t *all_lat = (uint64_t *)calloc(tot_lat ? tot_lat : 1u, sizeof(uint64_t));
    size_t pos = 0;
    for (int i = 0; i < N_API_T; i++) {
        if (ctxs[i].lat_buf) {
            memcpy(all_lat + pos, ctxs[i].lat_buf, ctxs[i].lat_n * sizeof(uint64_t));
            pos += ctxs[i].lat_n;
            free(ctxs[i].lat_buf);
        }
    }
    qsort(all_lat, tot_lat, sizeof(uint64_t), cmp_u64);
    uint64_t p50 = pct_u64(all_lat, tot_lat, 0.50);
    uint64_t p95 = pct_u64(all_lat, tot_lat, 0.95);
    uint64_t p99 = pct_u64(all_lat, tot_lat, 0.99);
    free(all_lat);

    desktop_server_stop(srv);
    int fd1 = count_open_fds();

    bool ok = true;
    int v_unexp = atomic_load(&unexp);
    int v_ok = atomic_load(&ok_200);
    int v_bp = atomic_load(&bp_503);
    int v_ch = atomic_load(&ch_blk);
    int v_sse = atomic_load(&sse_ok);
    int v_r200 = atomic_load(&rc_200);
    int v_r409 = atomic_load(&rc_409);
    S_ASSERT(v_unexp == 0, "zero unexpected HTTP errors or socket drops under storm");
    S_ASSERT(v_ok > 0 && v_sse > 0 && v_ch > 0 && v_r200 > 0, "all storm vectors executed");
    S_ASSERT(fd1 == fd0, "zero FD leaks after Desktop HTTP/SSE chaos storm");
    printf("  W5 %s: 200=%d 503_bp=%d sse=%d chaos_blk=%d race(200=%d,409=%d) err=%d in %llums\n"
           "         API p50=%lluus p95=%lluus p99=%lluus | FDs %d->%d\n",
           ok ? "PASS" : "FAIL", v_ok, v_bp, v_sse, v_ch, v_r200, v_r409, v_unexp,
           (unsigned long long)dt_ms, (unsigned long long)p50, (unsigned long long)p95, (unsigned long long)p99, fd0, fd1);
    if (ok) g_pass++;
}

/* ============================================================================
 * WORKLOAD 6: Subagent Fan-Out (Timeout/Grandchild Kill) + 16-Proc Cron Stampede
 * ============================================================================ */
static void stress_w6_subagent_and_cron_stampede(const char *root) {
    const int N_BATCHES = g_quick ? 2 : 5;
    const int N_STAMPEDE = g_quick ? 8 : 16;
    printf("\n[W6] Subagent Fan-Out (%d batches x 6 workers) + %d-Proc Cron Stampede...\n",
           N_BATCHES, N_STAMPEDE);
    int fd0 = count_open_fds();

    char sdir[512], shome[512], sbin[560], cbin[560], ccnt[560], orphan_pid_file[560];
    snprintf(sdir, sizeof(sdir), "%s/w6_store", root);
    snprintf(shome, sizeof(shome), "%s/w6_home", root);
    snprintf(sbin, sizeof(sbin), "%s/w6_sub_mock.sh", root);
    snprintf(cbin, sizeof(cbin), "%s/w6_cron_mock.sh", root);
    snprintf(ccnt, sizeof(ccnt), "%s/w6_cron_count.log", root);
    snprintf(orphan_pid_file, sizeof(orphan_pid_file), "%s/w6_grandchild.pid", root);
    S_CHECK(mkdir_p(sdir) && mkdir_p(shome), "mkdir w6 dirs");

    /* Subagent mock: handles ok, fail, and timeout-with-background-grandchild! */
    Buf sh; buf_init(&sh);
    buf_append_f(&sh,
        "#!/bin/sh\n"
        "for a in \"$@\"; do\n"
        "  case \"$a\" in\n"
        "    *FAIL_ME*) echo 'boom' >&2; exit 2 ;;\n"
        "    *SLEEP_ORPHAN*) sleep 30 & echo $! > \"%s\"; sleep 30; exit 0 ;;\n"
        "  esac\n"
        "done\n"
        "echo \"WORKER_OK_HOME=$ZAIQ_HOME\"\n",
        orphan_pid_file);
    S_CHECK(atomic_write_file_mode(sbin, sh.data, sh.len, 0755), "write subagent mock");

    /* Cron stampede mock: appends 1 line to counter log & sleeps 150ms to maximize overlap window */
    buf_clear(&sh);
    buf_append_f(&sh, "#!/bin/sh\necho tick >> \"%s\"\nsleep 0.15\necho CRON_DONE\n", ccnt);
    S_CHECK(atomic_write_file_mode(cbin, sh.data, sh.len, 0755), "write cron mock");
    buf_free(&sh);

    bool ok = true;
    Store pst;
    S_CHECK(store_open(&pst, sdir), "open w6 store");
    CompactCfg ccfg; compact_cfg_init(&ccfg);

    uint64_t t0 = now_mono_ns();
    int total_ok_w = 0, total_err_w = 0, total_to_w = 0;
    for (int b = 0; b < N_BATCHES; b++) {
        SubagentSpec specs[6];
        memset(specs, 0, sizeof(specs));
        for (int i = 0; i < 6; i++) {
            snprintf(specs[i].name, sizeof(specs[i].name), "b%d_w%d", b, i);
            specs[i].read_only = true;
            if (i == 4) strcpy(specs[i].prompt, "FAIL_ME");
            else if (i == 5 && b == 0) strcpy(specs[i].prompt, "SLEEP_ORPHAN");
            else snprintf(specs[i].prompt, sizeof(specs[i].prompt), "analyze module %d", i);
        }
        SubagentCfg scfg;
        memset(&scfg, 0, sizeof(scfg));
        scfg.zaiq_bin = sbin;
        scfg.provider = "openai";
        scfg.model = "gpt-5";
        scfg.store_dir = sdir;
        scfg.home_dir = shome;
        scfg.cwd = root;
        scfg.max_parallel = 4u;
        scfg.timeout_sec = 1; /* 1s fast timeout for SLEEP_ORPHAN batch 0 */
        SubagentResult res[6];
        subagent_results_init(res, 6u);
        char berr[256] = {0};
        S_ASSERT(subagent_run_batch(&scfg, specs, 6u, &pst, &ccfg, NULL, NULL, NULL, res, berr, sizeof(berr)), "subagent batch ran");
        for (int i = 0; i < 6; i++) {
            if (res[i].ok) total_ok_w++;
            else if (res[i].timed_out) total_to_w++;
            else total_err_w++;
        }
        subagent_results_free(res, 6u);
    }
    uint64_t sub_ms = (now_mono_ns() - t0) / 1000000ULL;
    store_close(&pst);

    /* Verify orphan grandchild from batch 0 was SIGKILLed via process group! */
    Buf gpid_b; buf_init(&gpid_b);
    if (read_file_all(orphan_pid_file, &gpid_b, 64u, NULL) && gpid_b.data) {
        pid_t gpid = (pid_t)atoi(gpid_b.data);
        if (gpid > 1) {
            usleep(50000);
            bool dead = (kill(gpid, 0) != 0 && errno == ESRCH);
            S_ASSERT(dead, "orphan grandchild process group cleanly reaped (ESRCH)");
        }
    }
    buf_free(&gpid_b);

    /* Verify zero leftover subagent run_* temp dirs */
    char sub_root[560];
    snprintf(sub_root, sizeof(sub_root), "%s/subagents", sdir);
    int leftovers = 0;
    DIR *sdp = opendir(sub_root);
    if (sdp) {
        struct dirent *de;
        while ((de = readdir(sdp)) != NULL) {
            if (strcmp(de->d_name, ".") != 0 && strcmp(de->d_name, "..") != 0) leftovers++;
        }
        closedir(sdp);
    }
    S_ASSERT(leftovers == 0, "zero leftover subagents/run_* temp directories");

    /* 16-process simultaneous cron_tick() stampede on exact same minute! */
    CronJob cj;
    memset(&cj, 0, sizeof(cj));
    strcpy(cj.id, "stampede_job");
    strcpy(cj.expr, "* * * * *");
    strcpy(cj.prompt, "stampede");
    snprintf(cj.cwd, sizeof(cj.cwd), "%s", root);
    cj.enabled = true;
    cj.read_only = true;
    cj.timeout_sec = 10;
    char cerr[256] = {0};
    S_CHECK(cron_add(shome, &cj, cerr, sizeof(cerr)), "add stampede cron job");

    time_t fixed_ts = 1798700400; /* exact minute boundary */
    pid_t cpids[24];
    int ncp = 0;
    uint64_t ct0 = now_mono_ns();
    for (int i = 0; i < N_STAMPEDE; i++) {
        pid_t pid = fork();
        if (pid == 0) {
            size_t st_n = 0, sk_n = 0;
            char te[128] = {0};
            bool tok = cron_tick(shome, fixed_ts, true, cbin, NULL, &st_n, &sk_n, te, sizeof(te));
            _exit(tok ? 0 : 1);
        }
        if (pid > 0) cpids[ncp++] = pid;
    }
    for (int i = 0; i < ncp; i++) {
        int st = 0;
        while (waitpid(cpids[i], &st, 0) < 0 && errno == EINTR) {}
        S_ASSERT(WIFEXITED(st) && WEXITSTATUS(st) == 0, "cron_tick child exited 0");
    }
    uint64_t cron_ms = (now_mono_ns() - ct0) / 1000000ULL;

    Buf cnt_b; buf_init(&cnt_b);
    int fire_count = 0;
    if (read_file_all(ccnt, &cnt_b, 4096u, NULL) && cnt_b.data) {
        for (size_t i = 0; i < cnt_b.len; i++) if (cnt_b.data[i] == '\n') fire_count++;
    }
    buf_free(&cnt_b);
    S_ASSERT(fire_count == 1, "16-proc cron_tick stampede executed EXACTLY ONCE (flock anti-double-fire)");

    int fd1 = count_open_fds();
    S_ASSERT(fd1 == fd0, "zero FD leaks in subagent+cron stress");
    printf("  W6 %s: subagents ok=%d err=%d timeout_killed=%d leftovers=%d (%llums) | %d-proc cron stampede fires=%d (%llums) | FDs %d->%d\n",
           ok ? "PASS" : "FAIL", total_ok_w, total_err_w, total_to_w, leftovers, (unsigned long long)sub_ms,
           N_STAMPEDE, fire_count, (unsigned long long)cron_ms, fd0, fd1);
    if (ok) g_pass++;
}

/* ============================================================================
 * WORKLOAD 7: High-Pressure Blob Externalization & Index Rebuild (~64 MB)
 * ============================================================================ */
static void stress_w7_blob_pressure(const char *root) {
    const size_t N_BLOBS = g_quick ? 100u : 500u;
    const size_t N_READS = g_quick ? 400u : 2000u;
    printf("\n[W7] Blob Store Externalization & Rebuild Pressure (%zu blobs up to 256 KiB)...\n", N_BLOBS);
    int fd0 = count_open_fds();

    char bdir[512];
    snprintf(bdir, sizeof(bdir), "%s/w7_store", root);
    S_CHECK(mkdir_p(bdir), "mkdir w7_store");

    Store st;
    S_CHECK(store_open(&st, bdir), "open w7 store");

    uint8_t *payload = (uint8_t *)malloc(262144u);
    uint64_t *hashes = (uint64_t *)calloc(N_BLOBS, sizeof(uint64_t));
    size_t *lens = (size_t *)calloc(N_BLOBS, sizeof(size_t));
    S_CHECK(payload && hashes && lens, "alloc blob buffers");

    bool ok = true;
    uint64_t total_bytes = 0;
    uint64_t t0 = now_mono_ns();
    for (size_t i = 0; i < N_BLOBS; i++) {
        size_t sz = 16384u + ((i * 7919u) % (262144u - 16384u));
        /* Mix printable UTF-8 + raw binary + embedded NULs */
        for (size_t j = 0; j < sz; j++) payload[j] = (uint8_t)((i * 31u + j * 17u) & 0xFFu);
        hashes[i] = fnv1a64(payload, sz);
        lens[i] = sz;
        char lbl[48];
        snprintf(lbl, sizeof(lbl), "tool_out_%zu", i + 1u);
        uint64_t bid = store_blob_put(&st, lbl, payload, sz);
        S_ASSERT(bid == (uint64_t)(i + 1u), "sequential blob id");
        total_bytes += sz;
    }
    uint64_t put_ms = (now_mono_ns() - t0) / 1000000ULL;

    /* Force full blobs.idx rebuild from blobs.log */
    uint64_t r0 = now_mono_ns();
    S_ASSERT(store_blob_rebuild(&st) && store_blob_count(&st) == (uint32_t)N_BLOBS, "full blobs.idx rebuild");
    uint64_t reb_ms = (now_mono_ns() - r0) / 1000000ULL;

    /* Verify bit-exact full reads on sample + 2,000 random slice preads */
    Buf out; buf_init(&out);
    for (size_t i = 0; i < N_BLOBS; i += (g_quick ? 10u : 25u)) {
        buf_clear(&out);
        uint64_t tot = 0;
        S_ASSERT(store_blob_get(&st, i + 1u, 0, lens[i], &out, &tot) &&
                 tot == lens[i] && out.len == lens[i] &&
                 fnv1a64(out.data, out.len) == hashes[i], "bit-exact full blob hash match after rebuild");
    }

    uint64_t *slat = (uint64_t *)calloc(N_READS, sizeof(uint64_t));
    S_CHECK(slat != NULL, "alloc slat");
    for (size_t i = 0; i < N_READS; i++) {
        size_t idx = (i * 131u) % N_BLOBS;
        uint64_t off = (i * 997u) % (lens[idx] - 4096u);
        buf_clear(&out);
        uint64_t s0 = now_mono_ns();
        bool gok = store_blob_get(&st, idx + 1u, off, 4096u, &out, NULL);
        slat[i] = (now_mono_ns() - s0) / 1000ULL;
        S_ASSERT(gok && out.len == 4096u, "4 KiB random blob slice read");
    }
    qsort(slat, N_READS, sizeof(uint64_t), cmp_u64);
    uint64_t sp50 = pct_u64(slat, N_READS, 0.50);
    uint64_t sp99 = pct_u64(slat, N_READS, 0.99);

    free(slat);
    buf_free(&out);
    free(payload);
    free(hashes);
    free(lens);
    store_close(&st);

    int fd1 = count_open_fds();
    S_ASSERT(fd1 == fd0, "zero FD leaks in blob pressure");
    printf("  W7 %s: %zu blobs (%.1f MB) write=%llums | full rebuild=%llums | %zu random 4KB preads p50=%lluus p99=%lluus | FDs %d->%d\n",
           ok ? "PASS" : "FAIL", N_BLOBS, (double)total_bytes / (1024.0 * 1024.0),
           (unsigned long long)put_ms, (unsigned long long)reb_ms, N_READS,
           (unsigned long long)sp50, (unsigned long long)sp99, fd0, fd1);
    if (ok) g_pass++;
}

int main(int argc, char **argv) {
    signal(SIGPIPE, SIG_IGN);
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--quick") == 0) g_quick = true;
    }

    char root_tpl[] = "/tmp/zaiq_stress_XXXXXX";
    if (!mkdtemp(root_tpl)) {
        fprintf(stderr, "mkdtemp failed: %s\n", strerror(errno));
        return 1;
    }
    char root_real[4096];
    char root[256];
    const char *rp = realpath(root_tpl, root_real);
    if (rp && strlen(rp) < sizeof(root)) {
        memcpy(root, rp, strlen(rp) + 1u);
    } else {
        memcpy(root, root_tpl, sizeof(root_tpl));
    }

    printf("=======================================================================\n");
    printf(" ZaiQ v%s Enterprise Stress & Super-Long-Running Torture Suite (%s)\n",
           ZAIQ_VERSION, g_quick ? "QUICK/SANITIZER" : "FULL ENTERPRISE SCALE");
    printf(" Isolated Sandbox: %s | Initial RSS: %ld KB | Initial FDs: %d\n",
           root, current_rss_kb(), count_open_fds());
    printf("=======================================================================\n");

    uint64_t t0 = now_mono_ns();
    stress_w1_long_running_endurance(root);
    stress_w2_monorepo_codegraph(root);
    stress_w3_multiprocess_vault(root);
    stress_w4_multichat_crash_safety(root);
    stress_w5_desktop_http_sse_storm(root);
    stress_w6_subagent_and_cron_stampede(root);
    stress_w7_blob_pressure(root);
    uint64_t total_ms = (now_mono_ns() - t0) / 1000000ULL;

    rm_tree_safe(root);
    printf("\n=======================================================================\n");
    printf(" ENTERPRISE STRESS SUMMARY: %d/7 PASSED, %d FAILED | Wall=%llums | Final RSS=%ld KB | Final FDs=%d\n",
           g_pass, g_fail, (unsigned long long)total_ms, current_rss_kb(), count_open_fds());
    printf("=======================================================================\n");
    return (g_fail == 0 && g_pass == 7) ? 0 : 1;
}
