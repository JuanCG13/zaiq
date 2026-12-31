#include "codegraph.h"
#include "compact.h"
#include "core.h"
#include "cron.h"
#include "desktop.h"
#include "json.h"
#include "migrate.h"
#include "odd.h"
#include "session.h"
#include "store.h"
#include "subagent.h"
#include "web.h"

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
#include <time.h>
#include <unistd.h>

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif

static int g_pass = 0;
static int g_findings = 0;
static int g_failures = 0;
static int g_years = 5;

static uint64_t g_rng = 0x5A49513559524C41ULL;
static uint64_t xorshift64(void) {
    uint64_t x = g_rng;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    g_rng = x;
    return x;
}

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
#endif
    struct rusage ru;
    if (getrusage(RUSAGE_SELF, &ru) == 0) {
#ifdef __APPLE__
        return ru.ru_maxrss / 1024L;
#else
        return ru.ru_maxrss;
#endif
    }
    return 0;
}

static long current_rss_anon_kb(void) {
#ifdef __linux__
    FILE *f = fopen("/proc/self/status", "r");
    if (f) {
        char line[256];
        long anon = -1;
        while (fgets(line, sizeof(line), f)) {
            if (strncmp(line, "RssAnon:", 8u) == 0) {
                (void)sscanf(line + 8, "%ld", &anon);
                break;
            }
        }
        fclose(f);
        if (anon >= 0) return anon;
    }
#endif
    return current_rss_kb();
}

static long peak_rss_kb(void) {
    struct rusage ru;
    if (getrusage(RUSAGE_SELF, &ru) == 0) {
#ifdef __APPLE__
        return ru.ru_maxrss / 1024L;
#else
        return ru.ru_maxrss;
#endif
    }
    return 0;
}

static uint64_t file_bytes(const char *path) {
    struct stat st;
    if (stat(path, &st) != 0 || st.st_size < 0) return 0;
    return (uint64_t)st.st_size;
}

static void rm_tree_prefix(const char *path, const char *allowed_prefix) {
    if (!path || !allowed_prefix || strncmp(path, allowed_prefix, strlen(allowed_prefix)) != 0) return;
    struct stat st;
    if (lstat(path, &st) != 0) return;
    if (!S_ISDIR(st.st_mode)) { (void)unlink(path); return; }
    DIR *dp = opendir(path);
    if (!dp) return;
    struct dirent *de;
    while ((de = readdir(dp)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char child[4096];
        if (path_join(child, sizeof(child), path, de->d_name)) rm_tree_prefix(child, allowed_prefix);
    }
    closedir(dp);
    (void)rmdir(path);
}

static void report_finding(const char *probe, const char *sev, const char *msg) {
    g_findings++;
    printf("  [FINDING][%s][%s] %s\n", probe, sev, msg);
    fflush(stdout);
}

static void report_fail(const char *probe, const char *msg) {
    g_failures++;
    printf("  [FAIL][%s] %s\n", probe, msg);
    fflush(stdout);
}

/* ============================================================================
 * P1: MULTI-DECADE GLOBAL MEMORY VAULT AGING (40,000/yr x g_years, 40% churn)
 * ============================================================================ */
static void probe_p1_vault_5yr(const char *root) {
    const size_t YEARS = (size_t)(g_years > 0 ? g_years : 5);
    const size_t PER_YEAR = 40000u; /* 160/day * 250 workdays/yr (5yr=200K, 50yr=2,000,000!) */
    const size_t TOTAL_TARGET = YEARS * PER_YEAR;
    const size_t N_PROJ = (YEARS >= 50u) ? 200u : 80u;

    printf("\n=======================================================================\n");
    printf("[P1] %zu-Year Global Memory Vault Aging (%zu records, %zu projects, 40%% topic_key churn)\n",
           YEARS, TOTAL_TARGET, N_PROJ);
    printf("=======================================================================\n");
    fflush(stdout);

    int fd0 = count_open_fds();
    char vhome[512];
    snprintf(vhome, sizeof(vhome), "%s/p1_home", root);
    if (!mkdir_p(vhome)) { report_fail("P1", "mkdir p1_home"); return; }

    Store st;
    if (!store_open_global(&st, vhome)) { report_fail("P1", "store_open_global"); return; }

    uint64_t yr1_put_ms = 0, yrN_put_ms = 0;
    uint64_t last_find_glob_us = 0;
    uint64_t sample_lat[2000];

    uint64_t t_all0 = now_mono_ns();
    uint64_t total_ok = 0;

    for (size_t yr = 0; yr < YEARS; yr++) {
        uint64_t yt0 = now_mono_ns();
        size_t sidx = 0;
        bool log_this_yr = (YEARS <= 10u) || (yr == 0) || (yr == 4u) || ((yr + 1u) % 10u == 0u) || (yr + 1u == YEARS);
        for (size_t i = 0; i < PER_YEAR; i++) {
            size_t seq = yr * PER_YEAR + i;
            size_t proj_id = seq % N_PROJ;
            char proj[48], key[56], title[96], body[256];
            snprintf(proj, sizeof(proj), "org/monorepo-%03zu", proj_id);

            /* 40% superseding topic_keys (200 hot evolving topics per project), 60% unique */
            if ((i % 5u) < 2u) {
                snprintf(key, sizeof(key), "arch/hot-topic-%03zu", (seq / N_PROJ) % 200u);
            } else {
                snprintf(key, sizeof(key), "evt/y%zu-%zu", yr + 1u, seq);
            }
            snprintf(title, sizeof(title), "Y%zu decision #%zu shard-migration", yr + 1u, seq);
            snprintf(body, sizeof(body),
                     "Year %zu durable observation seq=%zu on %s: validated rollback invariance and zero-downtime cutover.",
                     yr + 1u, seq, proj);

            uint64_t ts = 1767225600ULL + (uint64_t)seq * 780ULL;
            uint32_t fl = ((seq % 250u) == 0u) ? MEM_FLAG_PINNED : 0u;

            uint64_t pt0 = 0;
            bool sample = log_this_yr && (i >= PER_YEAR - 2000u);
            if (sample) pt0 = now_mono_ns();
            uint64_t id = store_mem_put_ex(&st, (uint8_t)((seq % 5u) + 1u), key, title, body,
                                           "odd/tasks/prod.md", proj, MEM_SCOPE_PROJECT, fl, ts);
            if (sample && sidx < 2000u) sample_lat[sidx++] = (now_mono_ns() - pt0) / 1000ULL;
            if (id > 0) total_ok++;
            else { report_fail("P1", "store_mem_put_ex failed"); break; }
        }
        uint64_t y_ms = (now_mono_ns() - yt0) / 1000000ULL;
        if (yr == 0) yr1_put_ms = y_ms;
        yrN_put_ms = y_ms;

        if (log_this_yr) {
            qsort(sample_lat, sidx, sizeof(uint64_t), cmp_u64);
            uint64_t put_p50 = pct_u64(sample_lat, sidx, 0.50);
            uint64_t put_p99 = pct_u64(sample_lat, sidx, 0.99);

            uint64_t tri0 = now_mono_ns();
            (void)store_mem_tri_ensure(&st);
            uint64_t tri_ms = (now_mono_ns() - tri0) / 1000000ULL;

            uint64_t ids[64];
            uint64_t ft0 = now_mono_ns();
            for (int q = 0; q < 10; q++) {
                char pf[48];
                snprintf(pf, sizeof(pf), "org/monorepo-%03d", q % (int)N_PROJ);
                (void)store_mem_find_ex(&st, "shard-migration", pf, -1, false, ids, 16u);
            }
            uint64_t find_proj_us = ((now_mono_ns() - ft0) / 1000ULL) / 10ULL;

            char hit_q[48];
            snprintf(hit_q, sizeof(hit_q), "evt/y%zu-%llu", yr + 1u, (unsigned long long)(total_ok - 1u));
            uint64_t ht0 = now_mono_ns();
            size_t hit_n = 0;
            for (int q = 0; q < 10; q++) {
                hit_n = store_mem_find_ex(&st, hit_q, NULL, -1, false, ids, 16u);
            }
            uint64_t find_hit_us = ((now_mono_ns() - ht0) / 1000ULL) / 10ULL;
            if (hit_n == 0) report_fail("P1", "trigram global hit query missed newest unique key");

            uint64_t gt0 = now_mono_ns();
            for (int q = 0; q < 5; q++) {
                (void)store_mem_find_ex(&st, "nonexistent_needle_xyz", NULL, -1, false, ids, 16u);
            }
            last_find_glob_us = ((now_mono_ns() - gt0) / 1000ULL) / 5ULL;

            Buf raw; buf_init(&raw);
            uint64_t rt0 = now_mono_ns();
            for (int q = 0; q < 500; q++) {
                buf_clear(&raw);
                uint64_t rid = (xorshift64() % total_ok) + 1u;
                (void)store_mem_get_raw_safe(&st, rid, NULL, &raw);
            }
            uint64_t get_us = ((now_mono_ns() - rt0) / 1000ULL) / 500ULL;
            buf_free(&raw);

            double ops_s = y_ms ? (double)PER_YEAR * 1000.0 / (double)y_ms : 0.0;
            printf("  Year %2zu (%7llu total): put=%4llums (%7.0f ops/s, tail p50=%3lluus p99=%3lluus) | "
                   "tri=%4llums find_proj=%5lluus find_hit=%4lluus find_miss=%3lluus | get=%2lluus | RSS=%ldMB\n",
                   yr + 1u, (unsigned long long)total_ok, (unsigned long long)y_ms, ops_s,
                   (unsigned long long)put_p50, (unsigned long long)put_p99,
                   (unsigned long long)tri_ms, (unsigned long long)find_proj_us,
                   (unsigned long long)find_hit_us, (unsigned long long)last_find_glob_us,
                   (unsigned long long)get_us, current_rss_kb() / 1024L);
            fflush(stdout);
        }
    }

    uint64_t total_ms = (now_mono_ns() - t_all0) / 1000000ULL;
    uint64_t log_mb = file_bytes(st.mem_log_path) / (1024ULL * 1024ULL);
    uint64_t idx_mb = file_bytes(st.mem_idx_path) / (1024ULL * 1024ULL);
    uint64_t tri_mb = file_bytes(st.mem_tri_path) / (1024ULL * 1024ULL);

    /* Final-year bit-for-bit parity check: trigram index vs forced linear scan */
    int p1_parity_errs = 0;
    {
        Store lin_ro;
        if (store_open_global_ro(&lin_ro, vhome)) {
            lin_ro.tri_corrupt_seen = true;
            char exact_last[48];
            snprintf(exact_last, sizeof(exact_last), "evt/y%zu-%llu", YEARS, (unsigned long long)(total_ok - 1u));
            static const char *const PQ_PROJS[4] = { "org/monorepo-000", "org/monorepo-007", NULL, NULL };
            const char *qs[6] = {
                "shard-migration", "arch/hot-topic-005", exact_last,
                "nonexistent_needle_xyz", "hot-topic-019 shard-migration", ""
            };
            for (int q = 0; q < 6; q++) {
                const char *pf = (q < 2) ? PQ_PROJS[q] : ((q == 5) ? "org/monorepo-003" : NULL);
                uint64_t a[32], b[32];
                size_t na = store_mem_find_ex(&st, qs[q], pf, -1, false, a, 16u);
                size_t nb = store_mem_find_ex(&lin_ro, qs[q], pf, -1, false, b, 16u);
                if (na != nb || (na > 0 && memcmp(a, b, na * sizeof(uint64_t)) != 0)) p1_parity_errs++;
            }
            store_close(&lin_ro);
        } else {
            p1_parity_errs++;
        }
    }
    if (p1_parity_errs > 0) report_fail("P1", "mem.tri parity mismatch against linear scan at final year");

    uint32_t cnt = store_mem_count(&st);
    uint32_t active_n = 0, stale_n = 0, pinned_n = 0;
    for (uint32_t i = 0; i < cnt; i++) {
        const MemIdxEntry *e = store_mem_at(&st, i);
        if (!e) continue;
        if (e->flags & MEM_FLAG_STALE) stale_n++;
        else active_n++;
        if (e->flags & MEM_FLAG_PINNED) pinned_n++;
    }

    long rss_before_reb = current_rss_kb();
    uint64_t reb0 = now_mono_ns();
    bool reb_ok = store_mem_rebuild(&st);
    uint64_t reb_ms = (now_mono_ns() - reb0) / 1000000ULL;
    long rss_after_reb = current_rss_kb();

    uint32_t cnt_after = store_mem_count(&st);
    uint32_t active_after = 0;
    for (uint32_t i = 0; i < cnt_after; i++) {
        const MemIdxEntry *e = store_mem_at(&st, i);
        if (e && !(e->flags & MEM_FLAG_STALE)) active_after++;
    }

    store_close(&st);
    int fd1 = count_open_fds();

    printf("  Summary P1: total=%llu/%zu in %llums | mem.jsonl=%lluMB mem.idx=%lluMB mem.tri=%lluMB | "
           "active=%u stale=%u pinned=%u parity_err=%d | rebuild=%s %llums (cnt=%u active=%u, RSS %ld->%ldMB) | FDs %d->%d\n",
           (unsigned long long)total_ok, TOTAL_TARGET, (unsigned long long)total_ms,
           (unsigned long long)log_mb, (unsigned long long)idx_mb, (unsigned long long)tri_mb,
           active_n, stale_n, pinned_n, p1_parity_errs, reb_ok ? "OK" : "FAIL", (unsigned long long)reb_ms,
           cnt_after, active_after, rss_before_reb / 1024L, rss_after_reb / 1024L, fd0, fd1);

    if (!reb_ok || cnt_after != cnt || active_after != active_n) {
        report_fail("P1", "mem.idx rebuild lost entries or active/stale parity mismatch");
    }
    if (yr1_put_ms > 0 && yrN_put_ms > yr1_put_ms * 3u && yrN_put_ms > 500ULL) {
        char msg[256];
        snprintf(msg, sizeof(msg),
                 "Write degradation in store_mem_put_ex(): Year %zu (%llums) is %.1fx slower than Year 1 (%llums)",
                 YEARS, (unsigned long long)yrN_put_ms, (double)yrN_put_ms / (double)yr1_put_ms,
                 (unsigned long long)yr1_put_ms);
        report_finding("P1", "HIGH", msg);
    }
    uint64_t reb_budget_ms = (YEARS >= 50u) ? 20000ULL : 5000ULL;
    if (reb_ms > reb_budget_ms) {
        char msg[256];
        snprintf(msg, sizeof(msg),
                 "Slow %zu-record mem.idx rebuild (%llums > budget %llums)",
                 TOTAL_TARGET, (unsigned long long)reb_ms, (unsigned long long)reb_budget_ms);
        report_finding("P1", "HIGH", msg);
    }
    if (last_find_glob_us > (YEARS >= 50u ? 150000ULL : 20000ULL)) {
        char msg[256];
        snprintf(msg, sizeof(msg),
                 "Linear mem_find_ex() global miss latency hit %.2fms at %zu records",
                 (double)last_find_glob_us / 1000.0, TOTAL_TARGET);
        report_finding("P1", "MED", msg);
    }
    if (fd1 != fd0) report_fail("P1", "FD leak in P1");
    else g_pass++;
    rm_tree_prefix(vhome, root);
}

/* ============================================================================
 * P2: REAL GIANT PRODUCTION MONOREPOS (Linux, Kubernetes, VS Code) + HOSTILE TREE
 * ============================================================================ */
static size_t count_supported_files_walk(const char *dir, int depth) {
    if (depth > 32) return 0;
    DIR *dp = opendir(dir);
    if (!dp) return 0;
    size_t n = 0;
    struct dirent *de;
    while ((de = readdir(dp)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0 ||
            strcmp(de->d_name, ".git") == 0 || strcmp(de->d_name, "node_modules") == 0 ||
            strcmp(de->d_name, "vendor") == 0) continue;
        char sub[4096];
        if (!path_join(sub, sizeof(sub), dir, de->d_name)) continue;
        struct stat st;
        if (lstat(sub, &st) != 0 || S_ISLNK(st.st_mode)) continue;
        if (S_ISDIR(st.st_mode)) {
            n += count_supported_files_walk(sub, depth + 1);
        } else if (S_ISREG(st.st_mode)) {
            const char *dot = strrchr(de->d_name, '.');
            if (dot && (strcmp(dot, ".c") == 0 || strcmp(dot, ".h") == 0 ||
                        strcmp(dot, ".cc") == 0 || strcmp(dot, ".cpp") == 0 ||
                        strcmp(dot, ".hpp") == 0 || strcmp(dot, ".ts") == 0 ||
                        strcmp(dot, ".tsx") == 0 || strcmp(dot, ".js") == 0 ||
                        strcmp(dot, ".jsx") == 0 || strcmp(dot, ".py") == 0 ||
                        strcmp(dot, ".go") == 0 || strcmp(dot, ".rs") == 0)) {
                n++;
            }
        }
    }
    closedir(dp);
    return n;
}

static void probe_one_giant_repo(const char *root, const char *repo_path, int idx) {
    struct stat st;
    if (stat(repo_path, &st) != 0 || !S_ISDIR(st.st_mode)) {
        printf("  [SKIP] Repo not present: %s\n", repo_path);
        return;
    }
    const char *base = strrchr(repo_path, '/');
    char name[64];
    snprintf(name, sizeof(name), "%.63s", (base && base[1]) ? base + 1 : repo_path);
    size_t disk_src_files = count_supported_files_walk(repo_path, 0);

    char sdir[512];
    snprintf(sdir, sizeof(sdir), "%s/p2_store_%d_%s", root, idx, name);
    if (!mkdir_p(sdir)) { report_fail("P2", "mkdir sdir"); return; }

    long rss0 = current_rss_kb();
    CodeGraph cg;
    codegraph_init(&cg);
    CgBuildStats bs;
    char err[256] = {0};

    uint64_t t0 = now_mono_ns();
    bool ok = codegraph_build(&cg, repo_path, sdir, false, NULL, &bs, err, sizeof(err));
    uint64_t cold_ms = (now_mono_ns() - t0) / 1000000ULL;
    long rss1 = current_rss_kb();

    char gpath[600];
    snprintf(gpath, sizeof(gpath), "%s/graph.idx", sdir);
    uint64_t idx_kb = file_bytes(gpath) / 1024ULL;

    if (!ok) {
        char msg[512];
        snprintf(msg, sizeof(msg), "codegraph_build FAILED on real giant repo '%s' (%zu src files on disk): %s",
                 name, disk_src_files, err);
        report_fail("P2", msg);
        codegraph_close(&cg);
        return;
    }

    /* Warm 0-change rebuild */
    codegraph_close(&cg);
    codegraph_init(&cg);
    CgBuildStats wbs;
    uint64_t wt0 = now_mono_ns();
    bool wok = codegraph_build(&cg, repo_path, sdir, false, NULL, &wbs, err, sizeof(err));
    uint64_t warm_ms = (now_mono_ns() - wt0) / 1000000ULL;

    /* Query latency distribution on giant graph (v2 Trigram Index) + exact parity vs brute-force linear scan! */
    uint64_t qfind[200];
    uint64_t qmiss[50];
    Buf out; buf_init(&out);
    uint32_t sc = cg.hdr ? cg.hdr->sym_count : 0;
    for (int i = 0; i < 200; i++) {
        const char *qsym = (sc > 0) ? cg.syms[(uint32_t)(xorshift64() % sc)].name : "main";
        buf_clear(&out);
        uint64_t qt0 = now_mono_ns();
        (void)codegraph_find(&cg, qsym, NULL, 10u, true, &out);
        qfind[i] = (now_mono_ns() - qt0) / 1000ULL;
    }
    qsort(qfind, 200, sizeof(uint64_t), cmp_u64);

    for (int i = 0; i < 50; i++) {
        buf_clear(&out);
        uint64_t qt0 = now_mono_ns();
        (void)codegraph_find(&cg, "zq_nonexistent_trigram_99", NULL, 10u, true, &out);
        qmiss[i] = (now_mono_ns() - qt0) / 1000ULL;
    }
    qsort(qmiss, 50, sizeof(uint64_t), cmp_u64);

    /* Bit-for-bit recall & ranking parity check: trigram index vs brute-force linear scan on 15 random queries */
    int parity_mismatches = 0;
    if (sc > 0 && cg.tri_off && cg.tri_post) {
        CodeGraph linear_cg = cg;
        linear_cg.tri_off = NULL;
        linear_cg.tri_post = NULL;
        Buf b_tri, b_lin;
        buf_init(&b_tri); buf_init(&b_lin);
        for (int i = 0; i < 15; i++) {
            const char *full = cg.syms[(uint32_t)(xorshift64() % sc)].name;
            char sub[64];
            size_t fl = strlen(full);
            if (fl >= 6u && (i & 1)) {
                size_t off = fl / 3u;
                size_t sl = fl - off;
                if (sl > 6u) sl = 6u;
                memcpy(sub, full + off, sl);
                sub[sl] = '\0';
            } else {
                snprintf(sub, sizeof(sub), "%s", full);
            }
            buf_clear(&b_tri); buf_clear(&b_lin);
            (void)codegraph_find(&cg, sub, NULL, 10u, true, &b_tri);
            (void)codegraph_find(&linear_cg, sub, NULL, 10u, true, &b_lin);
            if (b_tri.len != b_lin.len || (b_tri.len > 0 && memcmp(b_tri.data, b_lin.data, b_tri.len) != 0)) {
                parity_mismatches++;
            }
        }
        buf_free(&b_tri); buf_free(&b_lin);
    }

    uint64_t qrefs[40];
    for (int i = 0; i < 40; i++) {
        const char *qsym = (sc > 0) ? cg.syms[(uint32_t)(xorshift64() % sc)].name : "main";
        buf_clear(&out);
        uint64_t qt0 = now_mono_ns();
        (void)codegraph_refs(&cg, qsym, 2, true, &out);
        qrefs[i] = (now_mono_ns() - qt0) / 1000ULL;
    }
    qsort(qrefs, 40, sizeof(uint64_t), cmp_u64);

    buf_clear(&out);
    uint64_t mt0 = now_mono_ns();
    bool map_ok = codegraph_map(&cg, NULL, 2000u, true, &out);
    uint64_t map_ms = (now_mono_ns() - mt0) / 1000000ULL;

    buf_clear(&out);
    uint64_t ct0 = now_mono_ns();
    bool canv_ok = codegraph_export_canvas_json(&cg, NULL, 150u, &out);
    uint64_t canv_ms = (now_mono_ns() - ct0) / 1000000ULL;

    /* Count long-path truncations (path >= 143 chars) */
    uint32_t path_trunc = 0;
    if (cg.hdr && cg.files) {
        for (uint32_t i = 0; i < cg.hdr->file_count; i++) {
            if (strlen(cg.files[i].path) >= 142u) path_trunc++;
        }
    }

    printf("  Repo %-11s | disk_src=%6zu | indexed_files=%5u/%u syms=%7u/%u edges=%7u/%u tri=%u%s | graph.idx=%6lluKB\n"
           "                   | cold=%5llums warm=%4llums(reused=%u) | find p50=%4lluus p99=%5lluus miss=%2lluus (parity_err=%d) | "
           "refs p50=%4lluus p99=%5lluus | map=%llums(%s) canvas=%llums(%s) | RSS=%ld->%ldMB\n",
           name, disk_src_files,
           bs.files_scanned, CG_MAX_FILES, bs.sym_count, CG_MAX_SYMS, bs.edge_count, CG_MAX_EDGES,
           cg.hdr ? cg.hdr->tri_post_count : 0u,
           bs.truncated ? " [TRUNC]" : "",
           (unsigned long long)idx_kb,
           (unsigned long long)cold_ms, (unsigned long long)warm_ms, wbs.files_reused,
           (unsigned long long)pct_u64(qfind, 200, 0.50), (unsigned long long)pct_u64(qfind, 200, 0.99),
           (unsigned long long)pct_u64(qmiss, 50, 0.50), parity_mismatches,
           (unsigned long long)pct_u64(qrefs, 40, 0.50), (unsigned long long)pct_u64(qrefs, 40, 0.99),
           (unsigned long long)map_ms, map_ok ? "ok" : "err",
           (unsigned long long)canv_ms, canv_ok ? "ok" : "err",
           rss0 / 1024L, rss1 / 1024L);
    fflush(stdout);

    if (parity_mismatches > 0) report_fail("P2", "trigram index parity mismatch vs brute-force linear scan");

    if (!wok) report_fail("P2", "warm incremental rebuild failed on giant repo");
    if (bs.files_scanned >= CG_MAX_FILES || (disk_src_files > CG_MAX_FILES)) {
        char msg[256];
        snprintf(msg, sizeof(msg),
                 "Giant repo '%s' HIT CG_MAX_FILES=%u ceiling (disk has %zu source files; silently skipped ~%zu files!)",
                 name, CG_MAX_FILES, disk_src_files,
                 disk_src_files > bs.files_scanned ? (disk_src_files - bs.files_scanned) : 0u);
        report_finding("P2", "CRITICAL", msg);
    }
    if (bs.sym_count >= CG_MAX_SYMS - 16u) {
        char msg[256];
        snprintf(msg, sizeof(msg),
                 "Giant repo '%s' HIT CG_MAX_SYMS=%u ceiling (syms=%u — later files lose all symbol indexing!)",
                 name, CG_MAX_SYMS, bs.sym_count);
        report_finding("P2", "CRITICAL", msg);
    }
    if (bs.edge_count >= CG_MAX_EDGES - 64u) {
        char msg[256];
        snprintf(msg, sizeof(msg),
                 "Giant repo '%s' HIT CG_MAX_EDGES=%u ceiling (edges=%u — call/import graph truncated!)",
                 name, CG_MAX_EDGES, bs.edge_count);
        report_finding("P2", "HIGH", msg);
    }
    if (path_trunc > 0) {
        char msg[256];
        snprintf(msg, sizeof(msg),
                 "Giant repo '%s' has %u indexed paths hitting CgFileRec.path[144] length limit",
                 name, path_trunc);
        report_finding("P2", "MED", msg);
    }
    if (pct_u64(qfind, 200, 0.99) > 50000ULL) {
        char msg[256];
        snprintf(msg, sizeof(msg),
                 "Giant repo '%s' codegraph_find p99=%.1fms (linear scan over %u syms)",
                 name, (double)pct_u64(qfind, 200, 0.99) / 1000.0, sc);
        report_finding("P2", "MED", msg);
    }

    buf_free(&out);
    codegraph_close(&cg);
    rm_tree_prefix(sdir, root);
}

static void probe_p2_giant_repos(const char *root, const char *repos_csv) {
    printf("\n=======================================================================\n");
    printf("[P2] Real Giant Production Monorepo CodeGraph + Hostile Tree Torture\n");
    printf("=======================================================================\n");
    fflush(stdout);

    int fd0 = count_open_fds();
    char copy[2048];
    snprintf(copy, sizeof(copy), "%s", repos_csv);
    char *p = copy;
    int idx = 0;
    while (p && *p) {
        char *c = strchr(p, ',');
        if (c) *c = '\0';
        if (*p) probe_one_giant_repo(root, p, idx++);
        if (!c) break;
        p = c + 1;
    }

    /* Hostile synthetic repo: circular symlink, 35-deep dir, 2 MiB minified single-line JS, binary NUL .c */
    char hrepo[512], hstore[512];
    snprintf(hrepo, sizeof(hrepo), "%s/p2_hostile_repo", root);
    snprintf(hstore, sizeof(hstore), "%s/p2_hostile_store", root);
    mkdir_p(hrepo);
    mkdir_p(hstore);
    char deep[2048];
    snprintf(deep, sizeof(deep), "%s", hrepo);
    for (int d = 0; d < 32; d++) {
        size_t l = strlen(deep);
        snprintf(deep + l, sizeof(deep) - l, "/d%d", d);
    }
    mkdir_p(deep);
    char df[2100];
    snprintf(df, sizeof(df), "%s/leaf.c", deep);
    (void)atomic_write_file(df, "int deep_leaf_fn(void) { return 42; }\n", 38u);
    char slink[600];
    snprintf(slink, sizeof(slink), "%s/loop_link", hrepo);
    if (symlink(hrepo, slink) != 0) { /* ignore if exists */ }
    char minjs[600];
    snprintf(minjs, sizeof(minjs), "%s/bundle.min.js", hrepo);
    size_t jsz = 2u * 1024u * 1024u;
    char *jbuf = (char *)malloc(jsz);
    if (jbuf) {
        memset(jbuf, 'a', jsz);
        memcpy(jbuf, "function huge(){return ", 23u);
        jbuf[jsz - 2u] = '}';
        jbuf[jsz - 1u] = '\n';
        (void)atomic_write_file(minjs, jbuf, jsz);
        free(jbuf);
    }
    char binc[600];
    snprintf(binc, sizeof(binc), "%s/binary_trap.c", hrepo);
    const char binpay[] = "int trap_fn(void)\0\0\0\x01\x02\xff";
    (void)atomic_write_file(binc, binpay, sizeof(binpay));

    CodeGraph hcg;
    codegraph_init(&hcg);
    CgBuildStats hbs;
    char herr[256] = {0};
    bool hok = codegraph_build(&hcg, hrepo, hstore, false, NULL, &hbs, herr, sizeof(herr));
    printf("  Hostile tree: build=%s files=%u skipped=%u syms=%u (dt=%llums)\n",
           hok ? "OK" : "FAIL", hbs.files_scanned, hbs.files_skipped, hbs.sym_count,
           (unsigned long long)hbs.dt_ms);
    if (!hok) report_fail("P2", "hostile repo build failed");
    codegraph_close(&hcg);
    rm_tree_prefix(hrepo, root);
    rm_tree_prefix(hstore, root);

    /* 50-Year Incremental Churn (when g_years >= 50): 50 consecutive yearly mutations + warm rebuilds on a 1,000-file repo */
    if (g_years >= 50) {
        char crepo[512], cstore[512];
        snprintf(crepo, sizeof(crepo), "%s/p2_50yr_churn_repo", root);
        snprintf(cstore, sizeof(cstore), "%s/p2_50yr_churn_store", root);
        mkdir_p(crepo); mkdir_p(cstore);
        for (int f = 0; f < 1000; f++) {
            char fp[600], src[256];
            snprintf(fp, sizeof(fp), "%s/mod_%04d.c", crepo, f);
            snprintf(src, sizeof(src), "int fn_mod_%04d_v0(int x) { return x + %d; }\n", f, f);
            (void)atomic_write_file(fp, src, strlen(src));
        }
        CodeGraph ccg; codegraph_init(&ccg);
        CgBuildStats cbs;
        bool cok = codegraph_build(&ccg, crepo, cstore, false, NULL, &cbs, NULL, 0);
        uint64_t churn_lat[50] = {0};
        int churn_errs = 0;
        Buf qout; buf_init(&qout);
        for (int y = 1; y <= 50 && cok; y++) {
            for (int m = 0; m < 10; m++) {
                int fid = (y * 17 + m * 31) % 1000;
                char fp[600], src[256];
                snprintf(fp, sizeof(fp), "%s/mod_%04d.c", crepo, fid);
                snprintf(src, sizeof(src), "int fn_mod_%04d_yr%d(int x) { return x + %d; }\n", fid, y, y);
                (void)atomic_write_file(fp, src, strlen(src));
            }
            uint64_t yt0 = now_mono_ns();
            if (!codegraph_build(&ccg, crepo, cstore, false, NULL, &cbs, NULL, 0)) { churn_errs++; break; }
            churn_lat[y - 1] = (now_mono_ns() - yt0) / 1000000ULL;
            char qsym[64];
            snprintf(qsym, sizeof(qsym), "fn_mod_%04d_yr%d", (y * 17) % 1000, y);
            buf_clear(&qout);
            if (!codegraph_find(&ccg, qsym, NULL, 5u, true, &qout) || !qout.data || !strstr(qout.data, qsym)) churn_errs++;
        }
        qsort(churn_lat, 50, sizeof(uint64_t), cmp_u64);
        printf("  50-Yr Incremental Churn (1,000 files x 50 yearly mutations): warm p50=%llums p99=%llums | errs=%d\n",
               (unsigned long long)pct_u64(churn_lat, 50, 0.50),
               (unsigned long long)pct_u64(churn_lat, 50, 0.99), churn_errs);
        if (!cok || churn_errs > 0) report_fail("P2", "50-year incremental CodeGraph churn failed");
        buf_free(&qout);
        codegraph_close(&ccg);
        rm_tree_prefix(crepo, root);
        rm_tree_prefix(cstore, root);
    }

    int fd1 = count_open_fds();
    if (fd1 != fd0) report_fail("P2", "FD leak in P2");
    else g_pass++;
}

/* ============================================================================
 * P3: 5-YEAR MULTI-CHAT REGISTRY (6,250 chats) & >32 MiB SESSION PIN SURVIVAL
 * ============================================================================ */
static void probe_p3_sessions_5yr(const char *root) {
    printf("\n=======================================================================\n");
    printf("[P3] %d-Year Multi-Chat Registry (4,296 chats) & %s Ultra-Long Session Pin Survival\n",
           g_years, (g_years >= 50) ? ">135 MiB" : ">36 MiB");
    printf("=======================================================================\n");
    fflush(stdout);

    int fd0 = count_open_fds();
    char shome[512], sstore[512];
    snprintf(shome, sizeof(shome), "%s/p3_home", root);
    snprintf(sstore, sizeof(sstore), "%s/p3_store", root);
    mkdir_p(shome);
    mkdir_p(sstore);

    /* Part A: Create 50 PINNED Day-1 chats, then 6,200 regular chats over 5 years */
    char pin_ids[50][56];
    memset(pin_ids, 0, sizeof(pin_ids));
    for (int i = 0; i < 50; i++) {
        char title[64];
        snprintf(title, sizeof(title), "PINNED Arch RFC #%02d", i);
        SessionMetaRec rec;
        if (!session_reg_create(shome, root, sstore, title, "openai", "gpt-5", &rec) ||
            !session_reg_pin(shome, rec.id, true)) {
            report_fail("P3", "failed creating/pinning initial chat");
            return;
        }
        snprintf(pin_ids[i], sizeof(pin_ids[i]), "%s", rec.id);
        Session s;
        if (session_open_chat(&s, sstore, rec.id)) {
            TurnMsg tm = { .turn_id = 1, .role = TURN_USER, .content = "Pinned RFC seed" };
            (void)session_append_turn(&s, &tm);
            session_close(&s);
        }
    }

    const int N_REG = (int)SESS_MAX_RECS + 150; /* Forces rollover past SESS_MAX_RECS to verify pinned survival + 0 orphan .jsonl */
    uint64_t ct0 = now_mono_ns();
    int create_fails = 0;
    for (int i = 0; i < N_REG; i++) {
        char title[64];
        snprintf(title, sizeof(title), "Daily chat #%04d", i);
        SessionMetaRec rec;
        if (!session_reg_create(shome, root, sstore, title, "openai", "gpt-5", &rec)) {
            create_fails++;
            continue;
        }
        /* Create corresponding .jsonl file like real CLI/Desktop does */
        if ((i % 4) == 0) {
            Session s;
            if (session_open_chat(&s, sstore, rec.id)) {
                TurnMsg tm = { .turn_id = 1, .role = TURN_USER, .content = "Daily session turn" };
                (void)session_append_turn(&s, &tm);
                session_close(&s);
            }
        }
    }
    uint64_t c_ms = (now_mono_ns() - ct0) / 1000000ULL;

    SessionMetaRec *all = (SessionMetaRec *)calloc(SESS_MAX_RECS, sizeof(SessionMetaRec));
    size_t n_surv = 0;
    bool list_ok = session_reg_list(shome, root, NULL, all, SESS_MAX_RECS, &n_surv);

    int pinned_survived = 0;
    for (int p = 0; p < 50; p++) {
        for (size_t i = 0; i < n_surv; i++) {
            if (strcmp(all[i].id, pin_ids[p]) == 0) { pinned_survived++; break; }
        }
    }

    /* Count orphaned .jsonl files on disk whose ID was evicted from sessions.idx */
    char sdir[600];
    snprintf(sdir, sizeof(sdir), "%s/sessions", sstore);
    size_t disk_jsonl = 0, orphan_jsonl = 0;
    DIR *dp = opendir(sdir);
    if (dp) {
        struct dirent *de;
        while ((de = readdir(dp)) != NULL) {
            size_t nl = strlen(de->d_name);
            if (nl < 7u || strcmp(de->d_name + nl - 6u, ".jsonl") != 0) continue;
            disk_jsonl++;
            char id[64];
            size_t il = nl - 6u;
            if (il >= sizeof(id)) il = sizeof(id) - 1u;
            memcpy(id, de->d_name, il);
            id[il] = '\0';
            bool in_idx = false;
            for (size_t i = 0; i < n_surv; i++) {
                if (strcmp(all[i].id, id) == 0) { in_idx = true; break; }
            }
            if (!in_idx) orphan_jsonl++;
        }
        closedir(dp);
    }
    free(all);

    printf("  Part A (Registry aging): created=%d (fails=%d) in %llums | surviving=%zu/%u | "
           "pinned_survived=%d/50 | disk_jsonl=%zu orphaned=%zu\n",
           N_REG + 50, create_fails, (unsigned long long)c_ms, n_surv, SESS_MAX_RECS,
           pinned_survived, disk_jsonl, orphan_jsonl);

    if (!list_ok || create_fails > 0) report_fail("P3", "session registry create/list failed");
    if (pinned_survived < 50) {
        char msg[256];
        snprintf(msg, sizeof(msg), "PINNED chats evicted during registry rollover: only %d/50 survived!", pinned_survived);
        report_finding("P3", "CRITICAL", msg);
    }
    if (orphan_jsonl > 0) {
        char msg[256];
        snprintf(msg, sizeof(msg),
                 "Registry rollover past SESS_MAX_RECS=%u left %zu orphaned .jsonl files on disk without cleanup",
                 SESS_MAX_RECS, orphan_jsonl);
        report_finding("P3", "HIGH", msg);
    }

    /* Part B: Single ultra-long session (37 MiB for 5yr, 138 MiB for 50yr — 4x past 32 MiB!) */
    Session bigs;
    if (!session_open_chat(&bigs, sstore, "c_6month_marathon")) {
        report_fail("P3", "open c_6month_marathon");
        return;
    }
    for (int p = 0; p < 3; p++) {
        char ptxt[128];
        snprintf(ptxt, sizeof(ptxt), "PINNED_INVARIANT_%d: never break wire compatibility", p + 1);
        TurnMsg tm = { .turn_id = (uint32_t)(p + 1), .role = TURN_USER, .content = ptxt, .summary_ptr = "[PIN]", .pinned = true };
        (void)session_append_turn(&bigs, &tm);
    }
    (void)session_append_meta(&bigs, "50-year continuous architecture refactor", "odd/tasks/refactor.md", 3.5, 50000000ULL, 8000000ULL, 1000u);

    const uint32_t N_BIG_TURNS = (g_years >= 50) ? 33500u : 9200u; /* ~138 MiB for 50yr, ~37 MiB for 5yr */
    char pad[4096];
    memset(pad, 'X', sizeof(pad) - 1u);
    pad[sizeof(pad) - 1u] = '\0';
    char line4k[4300];
    int ll = snprintf(line4k, sizeof(line4k),
                      "{\"type\":\"turn\",\"turn_id\":100,\"role\":0,\"pinned\":0,\"blob_id\":0,\"content\":\"%s\",\"summary\":\"step\",\"tool_call_id\":\"\",\"tool_name\":\"\",\"tool_calls\":\"\"}\n",
                      pad);
    if (lseek(bigs.fd, 0, SEEK_END) < 0 || ll <= 4000) {
        report_fail("P3", "seek/build big session line");
    } else {
        for (uint32_t k = 0; k < N_BIG_TURNS; k++) {
            if (!write_all_fd(bigs.fd, line4k, (size_t)ll)) { report_fail("P3", "append big session"); break; }
            if ((k % 2000u) == 1999u) {
                const char *rl = "{\"type\":\"roll\",\"iter\":1,\"summary\":\"[ROLL] multi-year checkpoint\"}\n";
                (void)write_all_fd(bigs.fd, rl, strlen(rl));
            }
        }
    }
    (void)session_append_roll(&bigs, 99u, "[ROLL] latest tail checkpoint");
    uint64_t big_mb = file_bytes(bigs.path) / (1024ULL * 1024ULL);

    TurnList rtl; turns_init(&rtl);
    char robj[256] = {0}, rodd[256] = {0};
    TokenCalib rcal; calib_init(&rcal);
    uint64_t rin = 0, rout = 0;
    uint32_t riter = 0;
    uint64_t lt0 = now_mono_ns();
    bool lok = session_load(&bigs, &rtl, robj, sizeof(robj), rodd, sizeof(rodd), &rcal, &rin, &rout, &riter);
    uint64_t load_ms = (now_mono_ns() - lt0) / 1000000ULL;

    int pins_loaded = 0;
    for (size_t i = 0; i < rtl.len; i++) if (rtl.items[i].pinned) pins_loaded++;

    printf("  Part B (%s session): file=%lluMB | session_load=%s in %llums | turns=%zu | "
           "pinned_survived=%d/3 | objective='%s' | odd='%s'\n",
           (g_years >= 50) ? ">135 MiB" : ">36 MiB",
           (unsigned long long)big_mb, lok ? "OK" : "FAIL", (unsigned long long)load_ms,
           rtl.len, pins_loaded, robj[0] ? robj : "(LOST!)", rodd[0] ? rodd : "(LOST!)");

    if (!lok) report_fail("P3", "session_load failed on >36 MiB file");
    if (pins_loaded < 3) {
        char msg[512];
        snprintf(msg, sizeof(msg),
                 "DATA LOSS past 32 MiB: session_load() tail-slicing silently DROPPED %d/3 Day-1 pinned invariants (and meta objective='%s')!",
                 3 - pins_loaded, robj);
        report_finding("P3", "CRITICAL", msg);
    }

    turns_free(&rtl);
    session_close(&bigs);
    rm_tree_prefix(shome, root);
    rm_tree_prefix(sstore, root);
    int fd1 = count_open_fds();
    if (fd1 != fd0) report_fail("P3", "FD leak in P3");
    else g_pass++;
}

/* ============================================================================
 * P4: 5-YEAR MULTI-GIGABYTE BLOB STORE (> 2.15 GiB crossing INT32_MAX!)
 * ============================================================================ */
static void probe_p4_blobs_2gb(const char *root) {
    printf("\n=======================================================================\n");
    printf("[P4] %d-Year Multi-Gigabyte Blob Store (%s crossing %s)\n",
           g_years,
           (g_years >= 50) ? ">4.30 GiB" : ">2.15 GiB",
           (g_years >= 50) ? "INT32_MAX & UINT32_MAX 4 GiB" : "INT32_MAX 32-bit boundary");
    printf("=======================================================================\n");
    fflush(stdout);

    int fd0 = count_open_fds();
    char bdir[512];
    snprintf(bdir, sizeof(bdir), "%s/p4_blobs", root);
    mkdir_p(bdir);

    Store st;
    if (!store_open(&st, bdir)) { report_fail("P4", "store_open p4_blobs"); return; }

    /* 8,800 blobs = 2.15 GiB (> INT32_MAX) for 5yr; 17,600 blobs = 4.30 GiB (> UINT32_MAX 4 GiB!) for 50yr */
    const size_t N_BLOBS = (g_years >= 50) ? 17600u : 8800u;
    const size_t BLOB_SZ = 256u * 1024u;
    uint8_t *buf = (uint8_t *)malloc(BLOB_SZ);
    uint64_t *hashes = (uint64_t *)calloc(N_BLOBS, sizeof(uint64_t));
    if (!buf || !hashes) { free(buf); free(hashes); store_close(&st); report_fail("P4", "oom"); return; }
    for (size_t i = 0; i < BLOB_SZ; i++) buf[i] = (uint8_t)((i * 31u + 7u) & 0xFFu);

    uint64_t t0 = now_mono_ns();
    size_t written = 0;
    for (size_t i = 0; i < N_BLOBS; i++) {
        /* Unique 16-byte header per blob so hash catches any offset wrap/truncation */
        memcpy(buf, &i, sizeof(i));
        uint64_t salt = i ^ 0xA5A55A5AF0F00F0FULL;
        memcpy(buf + 8, &salt, sizeof(salt));
        hashes[i] = fnv1a64(buf, BLOB_SZ);
        uint64_t bid = store_blob_put(&st, "5yr_tool", buf, BLOB_SZ);
        if (bid != i + 1u) {
            char msg[192];
            snprintf(msg, sizeof(msg), "store_blob_put failed at blob #%zu (~%.2f GiB)",
                     i + 1u, (double)(i * BLOB_SZ) / (1024.0 * 1024.0 * 1024.0));
            report_fail("P4", msg);
            break;
        }
        written++;
    }
    uint64_t put_ms = (now_mono_ns() - t0) / 1000000ULL;
    uint64_t log_bytes = file_bytes(st.blob_log_path);

    /* Verify reads BEFORE, STRADDLING 2 GiB (INT32_MAX), STRADDLING 4 GiB (UINT32_MAX), and AFTER */
    size_t check_ids[] = { 0u, 100u, 4096u, 8190u, 8191u, 8192u, 8193u,
                           16382u, 16383u, 16384u, 16385u, written ? written - 1u : 0u };
    Buf out; buf_init(&out);
    int pre_mismatch = 0;
    for (size_t c = 0; c < sizeof(check_ids) / sizeof(check_ids[0]); c++) {
        size_t idx = check_ids[c];
        if (idx >= written) continue;
        buf_clear(&out);
        uint64_t tot = 0;
        if (!store_blob_get(&st, idx + 1u, 0, BLOB_SZ, &out, &tot) ||
            tot != BLOB_SZ || out.len != BLOB_SZ || fnv1a64(out.data, out.len) != hashes[idx]) {
            pre_mismatch++;
        }
    }

    /* Full blobs.idx rebuild on > 2.2 GiB blobs.log */
    long rss_b0 = current_rss_kb();
    uint64_t r0 = now_mono_ns();
    bool reb_ok = store_blob_rebuild(&st);
    uint64_t reb_ms = (now_mono_ns() - r0) / 1000000ULL;
    long rss_b1 = current_rss_kb();
    uint32_t reb_cnt = store_blob_count(&st);

    int post_mismatch = 0;
    for (size_t c = 0; c < sizeof(check_ids) / sizeof(check_ids[0]); c++) {
        size_t idx = check_ids[c];
        if (idx >= written) continue;
        buf_clear(&out);
        uint64_t tot = 0;
        if (!store_blob_get(&st, idx + 1u, 0, BLOB_SZ, &out, &tot) ||
            tot != BLOB_SZ || out.len != BLOB_SZ || fnv1a64(out.data, out.len) != hashes[idx]) {
            post_mismatch++;
        }
    }

    /* 2,000 random 4 KiB slices across the entire 2.2 GiB file */
    uint64_t slat[2000];
    int slice_errs = 0;
    for (int i = 0; i < 2000; i++) {
        size_t idx = (size_t)(xorshift64() % written);
        uint64_t roff = (xorshift64() % (BLOB_SZ - 4096u));
        buf_clear(&out);
        uint64_t s0 = now_mono_ns();
        bool gok = store_blob_get(&st, idx + 1u, roff, 4096u, &out, NULL);
        slat[i] = (now_mono_ns() - s0) / 1000ULL;
        if (!gok || out.len != 4096u) slice_errs++;
    }
    qsort(slat, 2000, sizeof(uint64_t), cmp_u64);

    printf("  Summary P4: %zu blobs (%.2f GiB, >INT32_MAX=%s, >UINT32_MAX=%s) write=%llums | "
           "rebuild=%s %llums (cnt=%u/%zu, RSS %ld->%ldMB) | hash_errs pre=%d post=%d | "
           "2000 4KB preads p50=%lluus p99=%lluus (errs=%d)\n",
           written, (double)log_bytes / (1024.0 * 1024.0 * 1024.0),
           log_bytes > 2147483647ULL ? "YES" : "NO",
           log_bytes > 4294967295ULL ? "YES" : "NO",
           (unsigned long long)put_ms, reb_ok ? "OK" : "FAIL", (unsigned long long)reb_ms,
           reb_cnt, written, rss_b0 / 1024L, rss_b1 / 1024L,
           pre_mismatch, post_mismatch,
           (unsigned long long)pct_u64(slat, 2000, 0.50), (unsigned long long)pct_u64(slat, 2000, 0.99),
           slice_errs);
    fflush(stdout);

    if (!reb_ok || reb_cnt != written || pre_mismatch > 0 || post_mismatch > 0 || slice_errs > 0) {
        report_fail("P4", "multi-GB blob integrity or rebuild failure past 2 GiB boundary");
    }

    buf_free(&out);
    free(buf);
    free(hashes);
    store_close(&st);
    rm_tree_prefix(bdir, root);
    int fd1 = count_open_fds();
    if (fd1 != fd0) report_fail("P4", "FD leak in P4");
    else g_pass++;
}

/* ============================================================================
 * P5: 5-YEAR CRON CLOCK ROLLOVER (2026..2031, LEAP DAY, Y2038) & 5,000 RUN LOGS
 * ============================================================================ */
static void probe_p5_crons_5yr(const char *root) {
    const int sim_years = (g_years >= 50) ? 50 : 5;
    printf("\n=======================================================================\n");
    printf("[P5] %d-Year Cron Clock Rollover (2026..%d, Leap Days, Y2038) & %d Run Logs\n",
           sim_years, 2026 + sim_years, (sim_years >= 50) ? 50000 : 5000);
    printf("=======================================================================\n");
    fflush(stdout);

    int fd0 = count_open_fds();
    const char *exprs[] = {
        "*/15 * * * *",
        "0 4 * * *",
        "0 0 29 2 *",    /* Leap day: must hit 2028-02-29 and 2032-02-29 */
        "0 0 31 * *",    /* 31st of months with 31 days only */
        "30 2 * * 0",    /* Sunday 02:30 (DST edge) */
        "0 0 1 1 *"      /* New Year's Day */
    };
    const time_t t_start = 1767225600; /* 2026-01-01T00:00:00Z */
    const time_t t_end   = (sim_years >= 50) ? (time_t)3345062400LL : (time_t)1924992000LL; /* 2076-01-01 or 2031-01-01 */
    const size_t max_fires_cap = (sim_years >= 50) ? 2500000u : 250000u;
    const size_t exp_leaps = (sim_years >= 50) ? 12u : 1u; /* 2028..2072 = 12 leap days */

    uint64_t t0 = now_mono_ns();
    int clock_errs = 0;
    size_t total_fires = 0;
    for (size_t e = 0; e < sizeof(exprs) / sizeof(exprs[0]); e++) {
        CronExpr ce;
        char err[128] = {0};
        if (!cron_parse_expr(exprs[e], &ce, err, sizeof(err))) {
            report_fail("P5", err);
            clock_errs++;
            continue;
        }
        time_t cur = t_start;
        size_t fires = 0;
        while (cur < t_end && fires < max_fires_cap) {
            time_t nxt = cron_next_fire(&ce, cur);
            if (nxt <= cur) {
                report_fail("P5", "cron_next_fire failed to advance monotonically");
                clock_errs++;
                break;
            }
            if (nxt >= t_end) break;
            struct tm ltm;
            localtime_r(&nxt, &ltm);
            if (!cron_matches_tm(&ce, &ltm)) {
                report_fail("P5", "cron_next_fire returned timestamp not matching expr");
                clock_errs++;
                break;
            }
            fires++;
            cur = nxt;
        }
        total_fires += fires;
        if (strcmp(exprs[e], "0 0 29 2 *") == 0 && fires != exp_leaps) {
            char msg[192];
            snprintf(msg, sizeof(msg), "Leap-day schedule fired %zu times in %d years (expected %zu)", fires, sim_years, exp_leaps);
            report_fail("P5", msg);
            clock_errs++;
        }
    }
    /* Check Y2038 rollover (2038-01-19T03:14:07Z = 2147483647) */
    {
        CronExpr ce;
        char err[128] = {0};
        (void)cron_parse_expr("0 0 * * *", &ce, err, sizeof(err));
        time_t y38 = cron_next_fire(&ce, (time_t)2147483647LL);
        if (y38 <= (time_t)2147483647LL) {
            report_fail("P5", "cron_next_fire failed across Y2038 signed 32-bit boundary");
            clock_errs++;
        }
    }
    uint64_t sim_ms = (now_mono_ns() - t0) / 1000000ULL;

    /* Seed 5,000 run logs in ~/.zaiq/cron_runs/five-yr-job/ and verify cron_read_logs() returns newest! */
    char chome[512], jdir[600];
    snprintf(chome, sizeof(chome), "%s/p5_home", root);
    snprintf(jdir, sizeof(jdir), "%s/.zaiq/cron_runs/five-yr-job", chome);
    mkdir_p(jdir);
    (void)chmod(jdir, 0700);
    char zdir[560];
    snprintf(zdir, sizeof(zdir), "%s/.zaiq", chome);
    (void)chmod(zdir, 0700);

    const int N_LOGS = (g_years >= 50) ? 50000 : 5000;
    for (int i = 0; i < N_LOGS; i++) {
        char lf[700], body[160];
        uint64_t ts = 1767225600ULL + (uint64_t)i * 31536ULL;
        snprintf(lf, sizeof(lf), "%s/%010llu_%05d.jsonl", jdir, (unsigned long long)ts, i);
        snprintf(body, sizeof(body), "{\"id\":\"five-yr-job\",\"seq\":%d,\"status\":\"ok\"}\n", i);
        int fd = open(lf, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        if (fd >= 0) { (void)write_all_fd(fd, body, strlen(body)); close(fd); }
    }

    Buf lout; buf_init(&lout);
    char lerr[128] = {0};
    uint64_t lt0 = now_mono_ns();
    bool lok = cron_read_logs(chome, "five-yr-job", 10u, true, &lout, lerr, sizeof(lerr));
    uint64_t l_us = (now_mono_ns() - lt0) / 1000ULL;

    char exp_seq[32];
    snprintf(exp_seq, sizeof(exp_seq), "\"seq\":%d", N_LOGS - 1);
    bool has_latest = (lout.data && strstr(lout.data, exp_seq) != NULL);

    /* Verify automatic log rotation caps directory at <= 200 files after a job run */
    CronJob cj;
    memset(&cj, 0, sizeof(cj));
    snprintf(cj.id, sizeof(cj.id), "five-yr-job");
    snprintf(cj.name, sizeof(cj.name), "Five Year Job");
    snprintf(cj.expr, sizeof(cj.expr), "0 * * * *");
    snprintf(cj.cwd, sizeof(cj.cwd), "%s", root);
    snprintf(cj.prompt, sizeof(cj.prompt), "ok");
    snprintf(cj.mode, sizeof(cj.mode), "chat");
    cj.enabled = true;
    cj.read_only = true;
    cj.timeout_sec = 10;
    (void)cron_add(chome, &cj, lerr, sizeof(lerr));
    char ok_bin[600];
    snprintf(ok_bin, sizeof(ok_bin), "%s/ok_cron.sh", chome);
    (void)atomic_write_file_mode(ok_bin, "#!/bin/sh\nexit 0\n", 17u, 0755);
    Buf rout; buf_init(&rout);
    (void)cron_run_job(chome, "five-yr-job", ok_bin, NULL, &rout, lerr, sizeof(lerr));
    buf_free(&rout);

    size_t files_after_rot = 0;
    DIR *dp = opendir(jdir);
    if (dp) {
        struct dirent *de;
        while ((de = readdir(dp)) != NULL) {
            size_t nl = strlen(de->d_name);
            if (nl >= 7u && strcmp(de->d_name + nl - 6u, ".jsonl") == 0) files_after_rot++;
        }
        closedir(dp);
    }

    printf("  Summary P5: %d-yr clock sim %zu fires across 6 schedules + Y2038 in %llums (errs=%d) | "
           "%d run logs read=%s (%lluus) | returned_newest(seq=%d)=%s | post_run_rotated=%zu files\n",
           sim_years, total_fires, (unsigned long long)sim_ms, clock_errs,
           N_LOGS, lok ? "OK" : "FAIL", (unsigned long long)l_us, N_LOGS - 1,
           has_latest ? "YES" : "NO (STALE!)", files_after_rot);

    if (!has_latest) {
        char msg[192];
        snprintf(msg, sizeof(msg), "cron_read_logs() missed newest run (seq=%d) across %d logs!", N_LOGS - 1, N_LOGS);
        report_finding("P5", "HIGH", msg);
    }
    if (files_after_rot > 200u) {
        char msg[192];
        snprintf(msg, sizeof(msg), "Cron log rotation failed: %zu files remain after run (expected <= 200)", files_after_rot);
        report_finding("P5", "HIGH", msg);
    }

    buf_free(&lout);
    rm_tree_prefix(chome, root);
    int fd1 = count_open_fds();
    if (fd1 != fd0) report_fail("P5", "FD leak in P5");
    else g_pass++;
}

/* ============================================================================
 * P6: ADVERSARIAL BINARY-INDEX CORRUPTION & PARSER CHAOS FUZZING
 * ============================================================================ */
static void mutate_buf(uint8_t *dst, size_t *len_io, size_t cap, int mode) {
    size_t n = *len_io;
    if (n == 0) return;
    if (mode == 0) {
        /* Random 1..8 bit flips */
        int flips = (int)(xorshift64() % 8u) + 1;
        for (int f = 0; f < flips; f++) {
            size_t pos = (size_t)(xorshift64() % n);
            dst[pos] ^= (uint8_t)(1u << (xorshift64() % 8u));
        }
    } else if (mode == 1) {
        /* Random truncation */
        *len_io = (size_t)(xorshift64() % n);
    } else if (mode == 2) {
        /* Header u32/u64 extreme overwrite (0, UINT32_MAX, 0x7fffffff, 1<<30) */
        static const uint32_t evils[] = { 0u, 1u, 0x7fffffffu, 0xffffffffu, 0x40000000u, 9999999u };
        size_t off = (size_t)((xorshift64() % (n < 128u ? n : 128u)) & ~3u);
        if (off + 4u <= n) {
            uint32_t v = evils[xorshift64() % 6u];
            memcpy(dst + off, &v, 4u);
        }
    } else {
        /* Append random garbage bytes */
        size_t add = (size_t)(xorshift64() % 512u) + 1u;
        if (n + add > cap) add = cap - n;
        for (size_t i = 0; i < add; i++) dst[n + i] = (uint8_t)(xorshift64() & 0xFFu);
        *len_io = n + add;
    }
}

static void fuzz_http_raw_send(uint16_t port, const uint8_t *data, size_t len) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return;
    struct timeval tv = { .tv_sec = 0, .tv_usec = 100000 }; /* 100ms recv/send cap */
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = htons(port);
    if (connect(fd, (struct sockaddr *)&a, sizeof(a)) == 0) {
        size_t off = 0;
        while (off < len) {
            ssize_t w = send(fd, data + off, len - off, MSG_NOSIGNAL);
            if (w <= 0) break;
            off += (size_t)w;
        }
        (void)shutdown(fd, SHUT_WR); /* Signal half-close EOF so server finishes immediately instead of waiting for timeout */
        char drain[256];
        (void)recv(fd, drain, sizeof(drain), 0);
    }
    close(fd);
}

static void probe_p6_fuzz_and_corrupt(const char *root) {
    printf("\n=======================================================================\n");
    printf("[P6] Adversarial Binary-Index Corruption & Parser Chaos Fuzzing\n");
    printf("=======================================================================\n");
    fflush(stdout);

    int fd0 = count_open_fds();
    char fdir[512];
    snprintf(fdir, sizeof(fdir), "%s/p6_fuzz", root);
    mkdir_p(fdir);

    /* 1. Seed valid mem.idx, mem.tri, blobs.idx, graph.idx, sessions.idx */
    char sdir[560], repo[560], home[560];
    snprintf(sdir, sizeof(sdir), "%s/store", fdir);
    snprintf(repo, sizeof(repo), "%s/repo", fdir);
    snprintf(home, sizeof(home), "%s/home", fdir);
    mkdir_p(sdir); mkdir_p(repo); mkdir_p(home);

    Store st;
    if (store_open(&st, sdir)) {
        for (int i = 0; i < 280; i++) {
            char k[32], t[64];
            snprintf(k, sizeof(k), "k/%03d", i);
            snprintf(t, sizeof(t), "title %03d fuzz_needle", i);
            (void)store_mem_put(&st, MEM_KIND_DECISION, k, t, "body text", "ref.c", i == 0);
            if (i < 20) (void)store_blob_put(&st, "lbl", "payload_bytes_1234567890", 24u);
        }
        (void)store_mem_tri_ensure(&st);
        store_close(&st);
    }
    {
        char rf[600];
        snprintf(rf, sizeof(rf), "%s/a.c", repo);
        (void)atomic_write_file(rf, "int alpha(int x){return beta(x);}\nint beta(int y){return y+1;}\n", 63u);
        CodeGraph cg; codegraph_init(&cg);
        (void)codegraph_build(&cg, repo, sdir, false, NULL, NULL, NULL, 0);
        codegraph_close(&cg);
    }
    {
        SessionMetaRec r;
        for (int i = 0; i < 5; i++) (void)session_reg_create(home, repo, sdir, "Chat", "openai", "gpt-5", &r);
    }

    Buf orig_mem, orig_tri, orig_blob, orig_cg, orig_sess;
    buf_init(&orig_mem); buf_init(&orig_tri); buf_init(&orig_blob); buf_init(&orig_cg); buf_init(&orig_sess);
    char p_mem[600], p_tri[600], p_blob[600], p_cg[600], p_sess[600];
    snprintf(p_mem, sizeof(p_mem), "%s/mem.idx", sdir);
    snprintf(p_tri, sizeof(p_tri), "%s/mem.tri", sdir);
    snprintf(p_blob, sizeof(p_blob), "%s/blobs.idx", sdir);
    snprintf(p_cg, sizeof(p_cg), "%s/graph.idx", sdir);
    snprintf(p_sess, sizeof(p_sess), "%s/.zaiq/sessions.idx", home);
    (void)read_file_all(p_mem, &orig_mem, 1024u * 1024u, NULL);
    (void)read_file_all(p_tri, &orig_tri, 1024u * 1024u, NULL);
    (void)read_file_all(p_blob, &orig_blob, 1024u * 1024u, NULL);
    (void)read_file_all(p_cg, &orig_cg, 1024u * 1024u, NULL);
    (void)read_file_all(p_sess, &orig_sess, 1024u * 1024u, NULL);

    uint8_t *mut = (uint8_t *)malloc(512u * 1024u);
    const int IDX_ROUNDS = (g_years >= 50) ? 300 : 250;
    uint64_t t0 = now_mono_ns();

    /* Fuzz mem.idx, mem.tri, blobs.idx, graph.idx, sessions.idx */
    for (int r = 0; r < IDX_ROUNDS; r++) {
        size_t ml = orig_mem.len < 65536u ? orig_mem.len : 65536u;
        memcpy(mut, orig_mem.data, ml);
        mutate_buf(mut, &ml, 128u * 1024u, r % 4);
        (void)atomic_write_file_mode(p_mem, mut, ml, 0600);
        Store t;
        if (store_open_ro(&t, sdir)) {
            uint64_t ids[8];
            (void)store_mem_find_ex(&t, "title", NULL, -1, true, ids, 8u);
            Buf tmp; buf_init(&tmp);
            (void)store_mem_get_raw_safe(&t, 1u, NULL, &tmp);
            buf_free(&tmp);
            store_close(&t);
        }
        /* Restore valid mem.idx before mem.tri fuzzing */
        (void)atomic_write_file_mode(p_mem, orig_mem.data, orig_mem.len, 0600);

        /* mem.tri (trigram directory + postings corruption fuzzing) */
        if (orig_tri.len > 0) {
            size_t tl = orig_tri.len < 500000u ? orig_tri.len : 500000u;
            memcpy(mut, orig_tri.data, tl);
            mutate_buf(mut, &tl, 512u * 1024u, r % 4);
            (void)atomic_write_file_mode(p_tri, mut, tl, 0600);
            if (store_open_ro(&t, sdir)) {
                uint64_t ids[8];
                (void)store_mem_find_ex(&t, "fuzz_needle", NULL, -1, false, ids, 8u);
                (void)store_mem_find(&t, "fuzz_needle", false, ids, 8u);
                store_close(&t);
            }
            if ((r % 15) == 0 && store_open(&t, sdir)) {
                uint64_t ids[8];
                (void)store_mem_find_ex(&t, "fuzz_needle", NULL, -1, false, ids, 8u);
                store_close(&t);
            }
        }

        /* blobs.idx */
        size_t bl = orig_blob.len < 65536u ? orig_blob.len : 65536u;
        memcpy(mut, orig_blob.data, bl);
        mutate_buf(mut, &bl, 128u * 1024u, r % 4);
        (void)atomic_write_file_mode(p_blob, mut, bl, 0600);
        if (store_open(&t, sdir)) {
            Buf tmp; buf_init(&tmp);
            (void)store_blob_get(&t, 1u, 0, 64u, &tmp, NULL);
            buf_free(&tmp);
            store_close(&t);
        }

        /* graph.idx (v2 with full trigram directory ~220 KB + postings!) */
        size_t gl = orig_cg.len < 500000u ? orig_cg.len : 500000u;
        memcpy(mut, orig_cg.data, gl);
        mutate_buf(mut, &gl, 512u * 1024u, r % 4);
        (void)atomic_write_file_mode(p_cg, mut, gl, 0600);
        CodeGraph cg; codegraph_init(&cg);
        if (codegraph_open(&cg, sdir)) {
            Buf tmp; buf_init(&tmp);
            (void)codegraph_find(&cg, "alpha", NULL, 5u, true, &tmp);
            buf_clear(&tmp);
            (void)codegraph_refs(&cg, "beta", 2, true, &tmp);
            buf_clear(&tmp);
            (void)codegraph_map(&cg, NULL, 500u, true, &tmp);
            buf_free(&tmp);
            codegraph_close(&cg);
        }

        /* sessions.idx */
        size_t sl = orig_sess.len < 65536u ? orig_sess.len : 65536u;
        memcpy(mut, orig_sess.data, sl);
        mutate_buf(mut, &sl, 128u * 1024u, r % 4);
        (void)atomic_write_file_mode(p_sess, mut, sl, 0600);
        SessionMetaRec out_r[16];
        size_t nc = 0;
        (void)session_reg_list(home, NULL, NULL, out_r, 16u, &nc);
    }
    uint64_t idx_ms = (now_mono_ns() - t0) / 1000000ULL;

    /* 2. Parser Chaos Fuzzing: JSON, HTML/CSS, Cron, TOML (2,000 cases EACH = 8,000) */
    uint64_t pt0 = now_mono_ns();
    Buf out; buf_init(&out);
    Arena a; arena_init(&a, 16384u);

    /* Deep JSON nesting + hostile escapes */
    {
        char deepj[4096];
        memset(deepj, '[', 2000u);
        memset(deepj + 2000u, ']', 2000u);
        deepj[4000u] = '\0';
        (void)json_parse(deepj, 4000u, &a, NULL);
        arena_reset(&a);
    }
    static const char *const json_seeds[] = {
        "{\"a\":1e999999999,\"b\":\"\\uD800\\uZZZZ\",\"c\":-0.0}",
        "{\"x\":[true,false,null,\"\\u0000\\n\\t\\r\\\\\\\"\"]}",
        "[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[0]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]",
        "\"unterminated\\\\"
    };
    for (int i = 0; i < 2000; i++) {
        size_t len = 0;
        if (i < 4) {
            len = strlen(json_seeds[i]);
            memcpy(mut, json_seeds[i], len);
        } else if ((i % 3) == 0) {
            const char *s = json_seeds[i % 4];
            len = strlen(s);
            memcpy(mut, s, len);
            mutate_buf(mut, &len, 4096u, i % 4);
        } else {
            len = (size_t)(xorshift64() % 512u) + 1u;
            for (size_t k = 0; k < len; k++) mut[k] = (uint8_t)(xorshift64() & 0xFFu);
        }
        arena_reset(&a);
        (void)json_parse((const char *)mut, len, &a, NULL);
    }

    /* HTML-to-Markdown & CSS selector fuzzing */
    static const char *const html_seeds[] = {
        "<html><head><title>&amp;#9999999999;&#x110000;&#0;</title></head><body><script>var x='</div>';</script><div id='main' class='a b'><a href='javascript:alert(1)'>x</a></div></body></html>",
        "<table><tr><td><pre><code>\x1b[31mANSI\x9b""C1</code></pre></td></tr></table>",
        "<!-- unclosed comment <div class=\"x\" "
    };
    static const char *const sels[] = { NULL, "main", "#main", ".a", "div.a", "###...***[[[", "" };
    for (int i = 0; i < 2000; i++) {
        size_t len = 0;
        if (i == 0) {
            /* 400-deep nested <div> */
            char *p = (char *)mut;
            for (int d = 0; d < 400; d++) { memcpy(p, "<div>", 5u); p += 5; }
            memcpy(p, "deep", 4u); p += 4;
            for (int d = 0; d < 400; d++) { memcpy(p, "</div>", 6u); p += 6; }
            len = (size_t)(p - (char *)mut);
        } else {
            const char *s = html_seeds[i % 3];
            len = strlen(s);
            memcpy(mut, s, len);
            if (i >= 3) mutate_buf(mut, &len, 8192u, i % 4);
        }
        buf_clear(&out);
        char ti[128] = {0}, de[128] = {0}, ca[128] = {0};
        WebLink lks[8]; size_t lc = 0;
        (void)web_html_to_markdown((const char *)mut, len, "https://example.com/", sels[i % 7],
                                   ti, sizeof(ti), de, sizeof(de), ca, sizeof(ca), lks, 8u, &lc, &out);
    }

    /* Cron expression & Codex TOML fuzzing */
    static const char *const cron_seeds[] = {
        "*/0 * * * *", "59-0 * * * *", "999999999999999999999 * * * *",
        "0,1,2,3,4,5,6,7,8,9-59/1 * * * 7", "@hourly", "@invalid", "* * * *"
    };
    for (int i = 0; i < 2000; i++) {
        char buf_c[256];
        if (i < 7) snprintf(buf_c, sizeof(buf_c), "%s", cron_seeds[i]);
        else {
            size_t len = (size_t)(xorshift64() % 100u) + 1u;
            for (size_t k = 0; k < len; k++) buf_c[k] = (char)((xorshift64() % 95u) + 32u);
            buf_c[len] = '\0';
        }
        CronExpr ce; char e[64];
        (void)cron_parse_expr(buf_c, &ce, e, sizeof(e));
    }

    static const char *const toml_seeds[] = {
        "[mcp_servers.foo]\ncommand = \"npx\"\nargs = [\"-y\", \"pkg\"]\n[mcp_servers.foo.env]\nAPI_KEY = \"secret\"\n",
        "[mcp_servers.\"quoted.name\".headers]\nAuthorization = \"Bearer xyz\"\n",
        "[\n[mcp_servers.\nkey = \"\"\"unterminated"
    };
    for (int i = 0; i < 2000; i++) {
        const char *s = toml_seeds[i % 3];
        size_t len = strlen(s);
        memcpy(mut, s, len);
        if (i >= 3) mutate_buf(mut, &len, 4096u, i % 4);
        buf_clear(&out);
        (void)migrate_parse_codex_toml((const char *)mut, len, &out);
    }
    uint64_t parse_ms = (now_mono_ns() - pt0) / 1000000ULL;

    /* 3. Desktop HTTP Parser Live Chaos Fuzzing (300 malformed/random TCP payloads) */
    uint64_t ht0 = now_mono_ns();
    DesktopCfg dcfg;
    memset(&dcfg, 0, sizeof(dcfg));
    dcfg.home_dir = home; dcfg.cwd = repo; dcfg.store_dir = sdir;
    dcfg.no_open = true; dcfg.read_only = true;
    char derr[128] = {0};
    DesktopServer *srv = desktop_server_start(&dcfg, derr, sizeof(derr));
    bool http_alive = false;
    if (srv) {
        uint16_t port = desktop_server_port(srv);
        const char *tok = desktop_server_token(srv);
        for (int i = 0; i < 300; i++) {
            size_t len = (size_t)(xorshift64() % 1024u) + 1u;
            if ((i % 5) == 0) {
                int n = snprintf((char *)mut, 4096u,
                                 "POST /api/chat/send HTTP/1.1\r\nHost: 127.0.0.1:%u\r\n"
                                 "Content-Length: %llu\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
                                 port, (unsigned long long)(xorshift64() % 99999999ULL));
                len = n > 0 ? (size_t)n : 1u;
            } else {
                for (size_t k = 0; k < len; k++) mut[k] = (uint8_t)(xorshift64() & 0xFFu);
            }
            fuzz_http_raw_send(port, mut, len);
        }
        /* Verify server still healthy & responsive after 300 chaos attacks */
        char probe[512];
        int pn = snprintf(probe, sizeof(probe),
                          "GET /api/state HTTP/1.1\r\nHost: 127.0.0.1:%u\r\n"
                          "Authorization: Bearer %s\r\nConnection: close\r\n\r\n",
                          port, tok);
        int sfd = socket(AF_INET, SOCK_STREAM, 0);
        if (sfd >= 0) {
            struct sockaddr_in sa; memset(&sa, 0, sizeof(sa));
            sa.sin_family = AF_INET; sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK); sa.sin_port = htons(port);
            if (connect(sfd, (struct sockaddr *)&sa, sizeof(sa)) == 0) {
                (void)send(sfd, probe, (size_t)pn, MSG_NOSIGNAL);
                char rbuf[256] = {0};
                ssize_t r = recv(sfd, rbuf, sizeof(rbuf) - 1u, 0);
                if (r > 0 && strncmp(rbuf, "HTTP/1.1 200", 12u) == 0) http_alive = true;
            }
            close(sfd);
        }
        desktop_server_stop(srv);
    }
    uint64_t http_ms = (now_mono_ns() - ht0) / 1000000ULL;

    printf("  Summary P6: %d corrupt binary-index mutations (%llums) + 8,000 parser fuzz cases (%llums) + "
           "300 live HTTP chaos packets (%llums, server_alive=%s) -> 0 crashes!\n",
           IDX_ROUNDS * 5, (unsigned long long)idx_ms, (unsigned long long)parse_ms,
           (unsigned long long)http_ms, http_alive ? "YES" : "NO");
    if (!http_alive) report_fail("P6", "DesktopServer failed health check after HTTP chaos fuzzing");

    arena_free(&a);
    buf_free(&out);
    buf_free(&orig_mem); buf_free(&orig_tri); buf_free(&orig_blob); buf_free(&orig_cg); buf_free(&orig_sess);
    free(mut);
    rm_tree_prefix(fdir, root);
    int fd1 = count_open_fds();
    if (fd1 != fd0) report_fail("P6", "FD leak in P6");
    else g_pass++;
}

/* ============================================================================
 * P7: 25-SECOND SUSTAINED MIXED-SUBSYSTEM PRODUCTION SOAK (RSS/FD DRIFT CHECK)
 * ============================================================================ */
typedef struct {
    uint16_t     port;
    const char  *tok;
    const char  *vhome;
    const char  *sstore;
    _Atomic int *stop;
    _Atomic int *ops;
    _Atomic int *errs;
} SoakCtx;

static void *soak_http_worker(void *arg) {
    SoakCtx *c = (SoakCtx *)arg;
    static const char *const eps[] = { "/api/state", "/api/chats", "/api/memory?q=soak", "/api/crons", "/api/odd" };
    int idx = 0;
    while (!atomic_load(c->stop)) {
        char req[512];
        int n = snprintf(req, sizeof(req),
                         "GET %s HTTP/1.1\r\nHost: 127.0.0.1:%u\r\n"
                         "Authorization: Bearer %s\r\nConnection: close\r\n\r\n",
                         eps[idx++ % 5], c->port, c->tok);
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0) { atomic_fetch_add(c->errs, 1); continue; }
        struct timeval tv = { .tv_sec = 3, .tv_usec = 0 };
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        struct sockaddr_in sa; memset(&sa, 0, sizeof(sa));
        sa.sin_family = AF_INET; sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK); sa.sin_port = htons(c->port);
        if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) == 0) {
            (void)send(fd, req, (size_t)n, MSG_NOSIGNAL);
            char rb[256] = {0};
            ssize_t r = recv(fd, rb, sizeof(rb) - 1u, 0);
            if (r > 0 && (strncmp(rb, "HTTP/1.1 200", 12u) == 0 || strncmp(rb, "HTTP/1.1 503", 12u) == 0)) {
                atomic_fetch_add(c->ops, 1);
            } else {
                atomic_fetch_add(c->errs, 1);
            }
        } else {
            atomic_fetch_add(c->errs, 1);
        }
        close(fd);
    }
    return NULL;
}

static void *soak_vault_worker(void *arg) {
    SoakCtx *c = (SoakCtx *)arg;
    Store st;
    if (!store_open_global(&st, c->vhome)) { atomic_fetch_add(c->errs, 1); return NULL; }
    int seq = 0;
    while (!atomic_load(c->stop)) {
        char k[48], t[64];
        snprintf(k, sizeof(k), "soak/k-%d", seq % 50);
        snprintf(t, sizeof(t), "Soak event %d", seq++);
        if (store_mem_put_ex(&st, MEM_KIND_NOTE, k, t, "soak payload", "", "org/soak", MEM_SCOPE_PROJECT, 0, 0) > 0) {
            atomic_fetch_add(c->ops, 1);
        } else {
            atomic_fetch_add(c->errs, 1);
        }
        uint64_t ids[8];
        (void)store_mem_find_ex(&st, "Soak", "org/soak", -1, false, ids, 8u);
    }
    store_close(&st);
    return NULL;
}

static void probe_p7_soak(const char *root) {
    printf("\n=======================================================================\n");
    printf("[P7] 25-Second Continuous Mixed-Subsystem Production Soak (RSS & FD Stability)\n");
    printf("=======================================================================\n");
    fflush(stdout);

    int fd0 = count_open_fds();
    char shome[512], swork[512], sstore[560];
    snprintf(shome, sizeof(shome), "%s/p7_home", root);
    snprintf(swork, sizeof(swork), "%s/p7_work", root);
    snprintf(sstore, sizeof(sstore), "%s/p7_work/.zaiq", root);
    mkdir_p(shome); mkdir_p(swork); mkdir_p(sstore);

    DesktopCfg dcfg;
    memset(&dcfg, 0, sizeof(dcfg));
    dcfg.home_dir = shome; dcfg.cwd = swork; dcfg.store_dir = sstore;
    dcfg.no_open = true;
    char derr[128] = {0};
    DesktopServer *srv = desktop_server_start(&dcfg, derr, sizeof(derr));
    if (!srv) { report_fail("P7", "desktop_server_start failed"); return; }

    const char *tok = desktop_server_token(srv);
    _Atomic int stop = 0, ops = 0, errs = 0;
    SoakCtx ctx = {
        .port = desktop_server_port(srv), .tok = tok,
        .vhome = shome, .sstore = sstore,
        .stop = &stop, .ops = &ops, .errs = &errs
    };

    pthread_t thrs[12];
    bool started[12] = {0};
    for (int i = 0; i < 8; i++) started[i] = (core_thread_create(&thrs[i], soak_http_worker, &ctx) == 0);
    for (int i = 8; i < 12; i++) started[i] = (core_thread_create(&thrs[i], soak_vault_worker, &ctx) == 0);

    char idxp[600];
    snprintf(idxp, sizeof(idxp), "%s/.zaiq/global_mem/mem.idx", shome);
    long rss_t5 = 0, rss_t25 = 0, anon_t5 = 0, anon_t25 = 0, idx_t5 = 0, idx_t25 = 0;
    for (int s = 1; s <= 5; s++) {
        sleep(5);
        long r = current_rss_kb();
        long an = current_rss_anon_kb();
        long ikb = (long)(file_bytes(idxp) / 1024ULL);
        int fds = count_open_fds();
        if (s == 1) { rss_t5 = r; anon_t5 = an; idx_t5 = ikb; }
        rss_t25 = r;
        anon_t25 = an;
        idx_t25 = ikb;
        printf("  Soak t=%2ds: ops=%7d errs=%d | RSS=%5ldKB (RssAnon=%5ldKB RssFile=%5ldKB idx=%5ldKB) | FDs=%d\n",
               s * 5, atomic_load(&ops), atomic_load(&errs), r, an, r - an, ikb, fds);
        fflush(stdout);
    }

    atomic_store(&stop, 1);
    for (int i = 0; i < 12; i++) if (started[i]) pthread_join(thrs[i], NULL);
    desktop_server_stop(srv);

    int fd1 = count_open_fds();
    long rss_drift_kb = rss_t25 - rss_t5;
    long anon_drift_kb = anon_t25 - anon_t5;
    long idx_growth_kb = idx_t25 - idx_t5;
    printf("  Summary P7: total_ops=%d errs=%d | RSS_delta=%+ldKB | RssAnon_heap_drift=%+ldKB (idx_file=%+ldKB) | FDs %d->%d\n",
           atomic_load(&ops), atomic_load(&errs), rss_drift_kb, anon_drift_kb, idx_growth_kb, fd0, fd1);
    if (atomic_load(&errs) > 0) report_fail("P7", "non-zero errors during continuous soak");
#if !defined(__SANITIZE_ADDRESS__)
#if defined(__has_feature)
#if !__has_feature(address_sanitizer)
    if (anon_drift_kb > 16384L) {
        char msg[192];
        snprintf(msg, sizeof(msg), "Sustained anonymous heap RssAnon drift of +%ld KB between t=5s and t=25s in mixed soak", anon_drift_kb);
        report_finding("P7", "HIGH", msg);
    }
#endif
#else
    if (anon_drift_kb > 16384L) {
        char msg[192];
        snprintf(msg, sizeof(msg), "Sustained anonymous heap RssAnon drift of +%ld KB between t=5s and t=25s in mixed soak", anon_drift_kb);
        report_finding("P7", "HIGH", msg);
    }
#endif
#endif
    rm_tree_prefix(shome, root);
    rm_tree_prefix(swork, root);
    if (fd1 != fd0) report_fail("P7", "FD leak after soak shutdown");
    else g_pass++;
}

int main(int argc, char **argv) {
    signal(SIGPIPE, SIG_IGN);
    const char *only = NULL;
    const char *repos_csv = "/content/repos/linux,/content/repos/kubernetes,/content/repos/vscode";
    const char *sandbox_base = "/content/zaiq_5yr_sandbox";

    for (int i = 1; i < argc; i++) {
        if (strncmp(argv[i], "--only=", 7u) == 0) only = argv[i] + 7;
        else if (strncmp(argv[i], "--repos=", 8u) == 0) repos_csv = argv[i] + 8;
        else if (strncmp(argv[i], "--sandbox=", 10u) == 0) sandbox_base = argv[i] + 10;
        else if (strncmp(argv[i], "--years=", 8u) == 0) {
            int y = atoi(argv[i] + 8);
            if (y >= 1 && y <= 100) g_years = y;
        }
    }

    char root[256];
    snprintf(root, sizeof(root), "%s_%ld", sandbox_base, (long)getpid());
    if (!mkdir_p(root)) {
        snprintf(root, sizeof(root), "/tmp/zaiq_5yr_%ld", (long)getpid());
        if (!mkdir_p(root)) {
            fprintf(stderr, "Failed creating sandbox dir\n");
            return 1;
        }
    }

    printf("=======================================================================\n");
    printf(" ZaiQ v%s — %d-YEAR PRODUCTION AGING, GIANT MONOREPO & SECURITY FUZZ LAB\n", ZAIQ_VERSION, g_years);
    printf(" Sandbox: %s | Initial RSS: %ld KB | Initial FDs: %d\n",
           root, current_rss_kb(), count_open_fds());
    printf("=======================================================================\n");
    fflush(stdout);

    uint64_t t0 = now_mono_ns();
    if (!only || strcmp(only, "p1") == 0) probe_p1_vault_5yr(root);
    if (!only || strcmp(only, "p2") == 0) probe_p2_giant_repos(root, repos_csv);
    if (!only || strcmp(only, "p3") == 0) probe_p3_sessions_5yr(root);
    if (!only || strcmp(only, "p4") == 0) probe_p4_blobs_2gb(root);
    if (!only || strcmp(only, "p5") == 0) probe_p5_crons_5yr(root);
    if (!only || strcmp(only, "p6") == 0) probe_p6_fuzz_and_corrupt(root);
    if (!only || strcmp(only, "p7") == 0) probe_p7_soak(root);
    uint64_t wall_ms = (now_mono_ns() - t0) / 1000000ULL;

    rm_tree_prefix(root, root);
    printf("\n=======================================================================\n");
    printf(" %d-YEAR LAB SUMMARY: ProbesOK=%d | Findings=%d | HardFailures=%d | Wall=%.2fs | PeakRSS=%ldMB | FinalFDs=%d\n",
           g_years, g_pass, g_findings, g_failures, (double)wall_ms / 1000.0, peak_rss_kb() / 1024L, count_open_fds());
    printf("=======================================================================\n");
    return (g_failures == 0) ? 0 : 1;
}
