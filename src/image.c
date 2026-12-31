#include "image.h"
#include "json.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define VISION_CACHE_TTL_SEC     (24 * 3600)
#define VISION_FAIL_COOLDOWN_NS  (600ULL * 1000000000ULL)
#define VISION_API_MAX_BYTES     (8u * 1024u * 1024u)
#define CLIP_LIST_MAX_BYTES      (64u * 1024u)

static uint64_t g_vision_fetch_fail_ns = 0u;

static bool valid_cache_model_id(const char *id) {
    if (!id || !id[0]) return false;
    for (const unsigned char *p = (const unsigned char *)id; *p; p++) {
        if (*p < 0x20u) return false;
    }
    return true;
}

static uint16_t read_be16(const unsigned char *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static uint32_t read_be32(const unsigned char *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  | (uint32_t)p[3];
}

static uint16_t read_le16(const unsigned char *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t read_le24(const unsigned char *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16);
}

static uint32_t read_le32(const unsigned char *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void renumber_ids(HarnImageList *l) {
    for (size_t i = 0; i < l->count; i++) {
        snprintf(l->items[i].id, sizeof(l->items[i].id), "I%zu", i + 1u);
    }
}

void image_list_init(HarnImageList *l) {
    if (!l) return;
    memset(l, 0, sizeof(*l));
}

void image_list_clear(HarnImageList *l) {
    if (!l) return;
    memset(l, 0, sizeof(*l));
}

bool image_list_remove(HarnImageList *l, size_t idx_1based) {
    if (!l || idx_1based == 0u || idx_1based > l->count) return false;
    size_t idx = idx_1based - 1u;
    if (idx + 1u < l->count) {
        memmove(&l->items[idx], &l->items[idx + 1u],
                (l->count - idx - 1u) * sizeof(l->items[0]));
    }
    l->count--;
    memset(&l->items[l->count], 0, sizeof(l->items[0]));
    renumber_ids(l);
    return true;
}

void image_fmt_size(size_t bytes, char *dst, size_t dst_cap) {
    if (!dst || dst_cap == 0) return;
    if (bytes >= 1024u * 1024u) {
        snprintf(dst, dst_cap, "%.1f MB", (double)bytes / (1024.0 * 1024.0));
    } else if (bytes >= 1024u) {
        snprintf(dst, dst_cap, "%.1f KB", (double)bytes / 1024.0);
    } else {
        snprintf(dst, dst_cap, "%zu B", bytes);
    }
}

static bool ends_with_ci(const char *s, size_t len, const char *suf) {
    size_t slen = strlen(suf);
    if (len < slen) return false;
    for (size_t i = 0; i < slen; i++) {
        if (tolower((unsigned char)s[len - slen + i]) != tolower((unsigned char)suf[i])) {
            return false;
        }
    }
    return true;
}

static int hex_val(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static bool normalize_pasted_path(const char *raw, char *out, size_t out_cap) {
    if (!raw || !out || out_cap < 2u) return false;
    const char *s = raw;
    while (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n') s++;
    if (*s == '#') return false;
    size_t len = strlen(s);
    while (len > 0 && (s[len - 1u] == ' ' || s[len - 1u] == '\t' ||
                       s[len - 1u] == '\r' || s[len - 1u] == '\n')) {
        len--;
    }
    if (len == 0) return false;

    /* Reject multi-line text (except uri-list where only first line matters). */
    const char *nl = (const char *)memchr(s, '\n', len);
    if (nl) len = (size_t)(nl - s);
    while (len > 0 && (s[len - 1u] == '\r' || s[len - 1u] == ' ' || s[len - 1u] == '\t')) len--;
    if (len == 0) return false;

    /* Strip matching surrounding quotes from drag-and-drop paths. */
    if (len >= 2u && ((s[0] == '\'' && s[len - 1u] == '\'') ||
                      (s[0] == '"' && s[len - 1u] == '"'))) {
        s++;
        len -= 2u;
    }
    if (len == 0) return false;

    /* Decode file:// URI safely (rejecting embedded NUL). */
    if (len > 7u && strncmp(s, "file://", 7u) == 0) {
        const char *p = s + 7u;
        size_t plen = len - 7u;
        if (plen >= 9u && strncmp(p, "localhost", 9u) == 0 && (plen == 9u || p[9] == '/')) {
            p += 9u;
            plen -= 9u;
        }
        size_t oi = 0;
        for (size_t i = 0; i < plen && oi + 1u < out_cap; i++) {
            if (p[i] == '%' && i + 2u < plen) {
                int hi = hex_val((unsigned char)p[i + 1u]);
                int lo = hex_val((unsigned char)p[i + 2u]);
                if (hi >= 0 && lo >= 0) {
                    unsigned char byte = (unsigned char)((hi << 4) | lo);
                    if (byte == 0) return false;
                    out[oi++] = (char)byte;
                    i += 2u;
                    continue;
                }
            }
            out[oi++] = p[i];
        }
        out[oi] = '\0';
        return oi > 0;
    }

    if (len >= out_cap) len = out_cap - 1u;
    memcpy(out, s, len);
    out[len] = '\0';
    return true;
}

bool image_looks_like_path_or_uri(const char *raw) {
    if (!raw || !raw[0]) return false;
    /* Ignore multi-line non-URI pastes immediately. */
    const char *nl = strchr(raw, '\n');
    if (nl) {
        const char *p = nl + 1;
        while (*p == '\r' || *p == '\n' || *p == ' ' || *p == '\t') p++;
        if (*p != '\0' && strncmp(raw, "file://", 7u) != 0) return false;
    }
    char path[4096];
    if (!normalize_pasted_path(raw, path, sizeof(path))) return false;
    size_t len = strlen(path);
    return ends_with_ci(path, len, ".png") ||
           ends_with_ci(path, len, ".jpg") ||
           ends_with_ci(path, len, ".jpeg") ||
           ends_with_ci(path, len, ".webp") ||
           ends_with_ci(path, len, ".gif");
}

static bool parse_jpeg_dims(const unsigned char *data, size_t len, uint32_t *w_out, uint32_t *h_out) {
    if (len < 4u || data[0] != 0xFF || data[1] != 0xD8 || data[2] != 0xFF) return false;
    size_t pos = 2u;
    while (pos < len) {
        while (pos < len && data[pos] == 0xFF) pos++;
        if (pos >= len) break;
        unsigned char m = data[pos++];
        if (m == 0x00 || m == 0x01 || (m >= 0xD0 && m <= 0xD8)) continue;
        if (m == 0xD9 || m == 0xDA) break; /* EOI or SOS */
        if (pos + 2u > len) break;
        uint16_t seg_len = read_be16(data + pos);
        if (seg_len < 2u || pos + seg_len > len) break;
        if (m >= 0xC0 && m <= 0xCF && m != 0xC4 && m != 0xC8 && m != 0xCC) {
            if (seg_len < 7u) return false;
            uint32_t h = read_be16(data + pos + 3u);
            uint32_t w = read_be16(data + pos + 5u);
            if (w == 0 || h == 0) return false;
            *w_out = w;
            *h_out = h;
            return true;
        }
        pos += seg_len;
    }
    return false;
}

static bool parse_webp_dims(const unsigned char *data, size_t len, uint32_t *w_out, uint32_t *h_out) {
    if (len < 21u) return false;
    if (memcmp(data, "RIFF", 4) != 0 || memcmp(data + 8, "WEBP", 4) != 0) return false;
    if (memcmp(data + 12, "VP8X", 4) == 0 && len >= 30u) {
        uint32_t w = read_le24(data + 24) + 1u;
        uint32_t h = read_le24(data + 27) + 1u;
        if (w == 0 || h == 0) return false;
        *w_out = w;
        *h_out = h;
        return true;
    }
    if (memcmp(data + 12, "VP8L", 4) == 0 && len >= 25u && data[20] == 0x2F) {
        uint32_t bits = read_le32(data + 21);
        uint32_t w = (bits & 0x3FFFU) + 1u;
        uint32_t h = ((bits >> 14) & 0x3FFFU) + 1u;
        if (w == 0 || h == 0) return false;
        *w_out = w;
        *h_out = h;
        return true;
    }
    if (memcmp(data + 12, "VP8 ", 4) == 0 && len >= 30u &&
        data[23] == 0x9D && data[24] == 0x01 && data[25] == 0x2A) {
        uint32_t w = (uint32_t)(read_le16(data + 26) & 0x3FFFU);
        uint32_t h = (uint32_t)(read_le16(data + 28) & 0x3FFFU);
        if (w == 0 || h == 0) return false;
        *w_out = w;
        *h_out = h;
        return true;
    }
    return false;
}

bool image_inspect_bytes(const unsigned char *data, size_t len,
                         char *fmt_out, size_t fmt_cap,
                         char *mime_out, size_t mime_cap,
                         char *ext_out, size_t ext_cap,
                         uint32_t *w_out, uint32_t *h_out,
                         char *err_out, size_t err_cap) {
    if (!data || len == 0) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "empty image data");
        return false;
    }
    if (len > HARN_IMG_MAX_BYTES) {
        if (err_out && err_cap) {
            snprintf(err_out, err_cap, "image exceeds %u MiB limit",
                     (unsigned)(HARN_IMG_MAX_BYTES / (1024u * 1024u)));
        }
        return false;
    }

    uint32_t w = 0, h = 0;
    const char *fmt = NULL, *mime = NULL, *ext = NULL;

    static const unsigned char PNG_SIG[8] = { 0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A };
    if (len >= 24u && memcmp(data, PNG_SIG, 8) == 0 && memcmp(data + 12, "IHDR", 4) == 0) {
        w = read_be32(data + 16);
        h = read_be32(data + 20);
        fmt = "PNG"; mime = "image/png"; ext = "png";
    } else if (len >= 10u && (memcmp(data, "GIF87a", 6) == 0 || memcmp(data, "GIF89a", 6) == 0)) {
        w = read_le16(data + 6);
        h = read_le16(data + 8);
        fmt = "GIF"; mime = "image/gif"; ext = "gif";
    } else if (parse_jpeg_dims(data, len, &w, &h)) {
        fmt = "JPEG"; mime = "image/jpeg"; ext = "jpg";
    } else if (parse_webp_dims(data, len, &w, &h)) {
        fmt = "WEBP"; mime = "image/webp"; ext = "webp";
    } else {
        if (err_out && err_cap) {
            snprintf(err_out, err_cap, "unsupported or corrupt image (expected PNG/JPEG/GIF/WebP)");
        }
        return false;
    }

    if (w == 0 || h == 0) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "invalid zero image dimensions");
        return false;
    }

    if (fmt_out && fmt_cap)   copy_single_line_utf8(fmt_out, fmt_cap, fmt, strlen(fmt));
    if (mime_out && mime_cap) copy_single_line_utf8(mime_out, mime_cap, mime, strlen(mime));
    if (ext_out && ext_cap)   copy_single_line_utf8(ext_out, ext_cap, ext, strlen(ext));
    if (w_out) *w_out = w;
    if (h_out) *h_out = h;
    return true;
}

static const char *base_name(const char *path) {
    const char *sl = strrchr(path, '/');
    return (sl && sl[1]) ? sl + 1 : path;
}

static bool save_image_bytes(HarnImageList *list, const char *store_dir,
                             const unsigned char *data, size_t len,
                             const char *display_name, const char *source,
                             char *err_out, size_t err_cap) {
    if (!list || !store_dir || !store_dir[0]) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "invalid image store");
        return false;
    }
    if (list->count >= HARN_IMG_MAX_ATTACH) {
        if (err_out && err_cap) {
            snprintf(err_out, err_cap, "attachment limit reached (max %u images)",
                     (unsigned)HARN_IMG_MAX_ATTACH);
        }
        return false;
    }

    char fmt[8], mime[32], ext[8];
    uint32_t w = 0, h = 0;
    if (!image_inspect_bytes(data, len, fmt, sizeof(fmt), mime, sizeof(mime),
                             ext, sizeof(ext), &w, &h, err_out, err_cap)) {
        return false;
    }

    uint64_t hash = fnv1a64(data, len);
    char img_dir[4096];
    if (!path_join(img_dir, sizeof(img_dir), store_dir, "images") || !mkdir_p(img_dir)) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "cannot create images dir");
        return false;
    }

    char fname[64];
    snprintf(fname, sizeof(fname), "img_%012llx.%s",
             (unsigned long long)(hash & 0xFFFFFFFFFFFFULL), ext);
    char rel_or_abs[4096];
    if (!path_join(rel_or_abs, sizeof(rel_or_abs), img_dir, fname)) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "image path too long");
        return false;
    }

    struct stat st;
    if (stat(rel_or_abs, &st) != 0 || (size_t)st.st_size != len) {
        if (!atomic_write_file(rel_or_abs, data, len)) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "failed saving image to store");
            return false;
        }
    }

    char abs_path[4096];
    if (!realpath(rel_or_abs, abs_path)) {
        copy_single_line_utf8(abs_path, sizeof(abs_path), rel_or_abs, strlen(rel_or_abs));
    }

    HarnImage *it = &list->items[list->count++];
    memset(it, 0, sizeof(*it));
    snprintf(it->id, sizeof(it->id), "I%zu", list->count);
    copy_single_line_utf8(it->path, sizeof(it->path), abs_path, strlen(abs_path));
    if (display_name && display_name[0]) {
        copy_single_line_utf8(it->name, sizeof(it->name), display_name, strlen(display_name));
    } else {
        copy_single_line_utf8(it->name, sizeof(it->name), fname, strlen(fname));
    }
    copy_single_line_utf8(it->mime, sizeof(it->mime), mime, strlen(mime));
    copy_single_line_utf8(it->format, sizeof(it->format), fmt, strlen(fmt));
    copy_single_line_utf8(it->source, sizeof(it->source),
                          source ? source : "file", source ? strlen(source) : 4u);
    it->width = w;
    it->height = h;
    it->bytes = len;
    it->hash64 = hash;
    return true;
}

static bool unescape_spaces(const char *in, char *out, size_t out_cap) {
    size_t oi = 0;
    for (size_t i = 0; in[i] && oi + 1u < out_cap; i++) {
        if (in[i] == '\\' && in[i + 1u] != '\0') i++;
        out[oi++] = in[i];
    }
    out[oi] = '\0';
    return oi > 0;
}

bool image_attach_file(HarnImageList *list, const char *store_dir,
                       const char *raw_path, const char *source,
                       char *err_out, size_t err_cap) {
    char path[4096];
    if (!normalize_pasted_path(raw_path, path, sizeof(path))) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "invalid image path");
        return false;
    }

    struct stat st;
    if (stat(path, &st) != 0) {
        char unesc[4096];
        if (strchr(path, '\\') && unescape_spaces(path, unesc, sizeof(unesc)) &&
            stat(unesc, &st) == 0) {
            copy_single_line_utf8(path, sizeof(path), unesc, strlen(unesc));
        } else {
            if (err_out && err_cap) snprintf(err_out, err_cap, "image file not found: %s", path);
            return false;
        }
    }
    if (!S_ISREG(st.st_mode)) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "not a regular file: %s", path);
        return false;
    }
    if (st.st_size <= 0) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "image file is empty");
        return false;
    }
    if ((uint64_t)st.st_size > HARN_IMG_MAX_BYTES) {
        if (err_out && err_cap) {
            snprintf(err_out, err_cap, "image exceeds %u MiB limit",
                     (unsigned)(HARN_IMG_MAX_BYTES / (1024u * 1024u)));
        }
        return false;
    }

    Buf data;
    buf_init(&data);
    bool trunc = false;
    if (!read_file_all(path, &data, HARN_IMG_MAX_BYTES, &trunc) || trunc) {
        buf_free(&data);
        if (err_out && err_cap) snprintf(err_out, err_cap, "failed reading image: %s", path);
        return false;
    }

    bool ok = save_image_bytes(list, store_dir, (const unsigned char *)data.data, data.len,
                               base_name(path), source ? source : "paste", err_out, err_cap);
    buf_free(&data);
    return ok;
}

static bool run_cmd_capture(char *const argv[], size_t max_bytes, int timeout_ms, Buf *out, bool *found_bin_out) {
    if (found_bin_out) *found_bin_out = true;
    buf_clear(out);
    int out_p[2] = { -1, -1 };
    if (!pipe_cloexec(out_p, false)) return false;

    pid_t pid = fork();
    if (pid < 0) {
        close(out_p[0]);
        close(out_p[1]);
        return false;
    }
    if (pid == 0) {
        int devnull = open("/dev/null", O_RDWR);
        if (devnull >= 0) {
            if (devnull != STDIN_FILENO) (void)dup2(devnull, STDIN_FILENO);
            if (devnull != STDERR_FILENO) (void)dup2(devnull, STDERR_FILENO);
            if (devnull > STDERR_FILENO) close(devnull);
        }
        (void)dup2(out_p[1], STDOUT_FILENO);
        close(out_p[0]);
        close(out_p[1]);
        execvp(argv[0], argv);
        _exit(errno == ENOENT ? 127 : 126);
    }
    close(out_p[1]);
    int fl = fcntl(out_p[0], F_GETFL, 0);
    if (fl >= 0) (void)fcntl(out_p[0], F_SETFL, fl | O_NONBLOCK);

    uint64_t deadline = now_mono_ns() + (uint64_t)timeout_ms * 1000000ULL;
    bool open_fd = true;
    bool overflow = false;
    while (open_fd) {
        uint64_t now = now_mono_ns();
        if (now >= deadline) {
            (void)kill(pid, SIGKILL);
            break;
        }
        int wait_ms = (int)((deadline - now) / 1000000ULL);
        if (wait_ms > 100) wait_ms = 100;
        if (wait_ms < 1) wait_ms = 1;
        struct pollfd pfd = { .fd = out_p[0], .events = POLLIN, .revents = 0 };
        int pr = poll(&pfd, 1, wait_ms);
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (pr == 0) continue;
        char chunk[4096];
        for (;;) {
            ssize_t n = read(out_p[0], chunk, sizeof(chunk));
            if (n > 0) {
                if (out->len + (size_t)n > max_bytes) {
                    overflow = true;
                    (void)kill(pid, SIGKILL);
                    open_fd = false;
                    break;
                }
                buf_append(out, chunk, (size_t)n);
            } else if (n == 0) {
                open_fd = false;
                break;
            } else {
                if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                if (errno == EINTR) continue;
                open_fd = false;
                break;
            }
        }
    }
    close(out_p[0]);

    int st = 0;
    while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
    if (WIFEXITED(st) && WEXITSTATUS(st) == 127 && found_bin_out) {
        *found_bin_out = false;
    }
    return !overflow && WIFEXITED(st) && WEXITSTATUS(st) == 0 && out->len > 0;
}

static bool mime_list_has(const char *list, const char *target) {
    if (!list || !target) return false;
    size_t tlen = strlen(target);
    const char *p = list;
    while (*p) {
        while (*p == '\r' || *p == '\n' || *p == ' ' || *p == '\t') p++;
        const char *end = p;
        while (*end && *end != '\r' && *end != '\n' && *end != ' ' && *end != '\t') end++;
        if ((size_t)(end - p) == tlen && strncmp(p, target, tlen) == 0) return true;
        p = end;
    }
    return false;
}

static const char *pick_image_mime(const char *types, const char **ext_out) {
    static const struct { const char *mime; const char *ext; } pref[] = {
        { "image/png",  "png"  },
        { "image/webp", "webp" },
        { "image/jpeg", "jpg"  },
        { "image/gif",  "gif"  },
    };
    for (size_t i = 0; i < sizeof(pref) / sizeof(pref[0]); i++) {
        if (mime_list_has(types, pref[i].mime)) {
            if (ext_out) *ext_out = pref[i].ext;
            return pref[i].mime;
        }
    }
    return NULL;
}

bool image_attach_clipboard(HarnImageList *list, const char *store_dir,
                            char *err_out, size_t err_cap) {
    const char *wl = getenv("WAYLAND_DISPLAY");
    const char *disp = getenv("DISPLAY");
    Buf types, data;
    buf_init(&types);
    buf_init(&data);

    bool ok = false;
    bool tried_backend = false;

#ifdef __APPLE__
    {
        bool found_bin = false;
        char *pp_argv[] = { "pngpaste", "-", NULL };
        if (run_cmd_capture(pp_argv, HARN_IMG_MAX_BYTES, 4000, &data, &found_bin)) {
            tried_backend = true;
            ok = save_image_bytes(list, store_dir, (const unsigned char *)data.data, data.len,
                                  "clipboard.png", "clipboard", err_out, err_cap);
            goto done;
        }
        if (found_bin) tried_backend = true;

        /* Native macOS fallback via osascript (no extra Homebrew packages needed). */
        char tmpl[] = "/tmp/zaiq_clip_XXXXXX";
        int tfd = mkstemp(tmpl);
        if (tfd >= 0) {
            close(tfd);
            char script[512];
            snprintf(script, sizeof(script),
                     "set f to open for access POSIX file \"%s\" with write permission\n"
                     "try\nset eof f to 0\nwrite (the clipboard as «class PNGf») to f\n"
                     "close access f\non error\nclose access f\nerror number -128\nend try",
                     tmpl);
            char *osa_argv[] = { "osascript", "-e", script, NULL };
            Buf osa_out;
            buf_init(&osa_out);
            bool osa_bin = false;
            (void)run_cmd_capture(osa_argv, 1024u, 3000, &osa_out, &osa_bin);
            buf_free(&osa_out);
            if (osa_bin) tried_backend = true;
            struct stat st;
            if (stat(tmpl, &st) == 0 && st.st_size > 0 && (uint64_t)st.st_size <= HARN_IMG_MAX_BYTES) {
                bool trunc = false;
                data.len = 0;
                bool read_ok = read_file_all(tmpl, &data, HARN_IMG_MAX_BYTES, &trunc) && !trunc && data.len > 0;
                unlink(tmpl);
                if (read_ok) {
                    ok = save_image_bytes(list, store_dir, (const unsigned char *)data.data, data.len,
                                          "clipboard.png", "clipboard", err_out, err_cap);
                    if (ok) goto done;
                }
            } else {
                unlink(tmpl);
            }
        }
        char *pb_argv[] = { "pbpaste", NULL };
        bool pb_bin = false;
        if (run_cmd_capture(pb_argv, 8192u, 2000, &data, &pb_bin) && data.data &&
            image_looks_like_path_or_uri(data.data)) {
            tried_backend = true;
            ok = image_attach_file(list, store_dir, data.data, "clipboard", err_out, err_cap);
            goto done;
        }
        if (pb_bin) tried_backend = true;
    }
#endif

    if (wl && wl[0]) {
        bool found_bin = false;
        char *list_argv[] = { "wl-paste", "--list-types", NULL };
        bool listed = run_cmd_capture(list_argv, CLIP_LIST_MAX_BYTES, 2000, &types, &found_bin);
        if (found_bin) {
            tried_backend = true;
            if (listed) {
                const char *ext = "png";
                const char *mime = pick_image_mime(types.data ? types.data : "", &ext);
                if (mime) {
                    char *get_argv[] = { "wl-paste", "--type", (char *)mime, "--no-newline", NULL };
                    if (run_cmd_capture(get_argv, HARN_IMG_MAX_BYTES, 4000, &data, NULL)) {
                        char cname[48];
                        snprintf(cname, sizeof(cname), "clipboard.%s", ext);
                        ok = save_image_bytes(list, store_dir, (const unsigned char *)data.data, data.len,
                                              cname, "clipboard", err_out, err_cap);
                        goto done;
                    }
                }
                if (mime_list_has(types.data ? types.data : "", "text/uri-list")) {
                    char *uargv[] = { "wl-paste", "--type", "text/uri-list", NULL };
                    if (run_cmd_capture(uargv, 8192u, 2000, &data, NULL) && data.data &&
                        image_looks_like_path_or_uri(data.data)) {
                        ok = image_attach_file(list, store_dir, data.data, "clipboard", err_out, err_cap);
                        goto done;
                    }
                }
                if (mime_list_has(types.data ? types.data : "", "text/plain") ||
                    mime_list_has(types.data ? types.data : "", "UTF8_STRING")) {
                    char *targv[] = { "wl-paste", "--no-newline", NULL };
                    if (run_cmd_capture(targv, 8192u, 2000, &data, NULL) && data.data &&
                        image_looks_like_path_or_uri(data.data)) {
                        ok = image_attach_file(list, store_dir, data.data, "clipboard", err_out, err_cap);
                        goto done;
                    }
                }
            }
        }
    }

    if (!tried_backend && disp && disp[0]) {
        bool found_bin = false;
        char *list_argv[] = { "xclip", "-selection", "clipboard", "-t", "TARGETS", "-o", NULL };
        bool listed = run_cmd_capture(list_argv, CLIP_LIST_MAX_BYTES, 2000, &types, &found_bin);
        if (found_bin) {
            tried_backend = true;
            if (listed) {
                const char *ext = "png";
                const char *mime = pick_image_mime(types.data ? types.data : "", &ext);
                if (mime) {
                    char *get_argv[] = { "xclip", "-selection", "clipboard", "-t", (char *)mime, "-o", NULL };
                    if (run_cmd_capture(get_argv, HARN_IMG_MAX_BYTES, 4000, &data, NULL)) {
                        char cname[48];
                        snprintf(cname, sizeof(cname), "clipboard.%s", ext);
                        ok = save_image_bytes(list, store_dir, (const unsigned char *)data.data, data.len,
                                              cname, "clipboard", err_out, err_cap);
                        goto done;
                    }
                }
                if (mime_list_has(types.data ? types.data : "", "text/uri-list")) {
                    char *uargv[] = { "xclip", "-selection", "clipboard", "-t", "text/uri-list", "-o", NULL };
                    if (run_cmd_capture(uargv, 8192u, 2000, &data, NULL) && data.data &&
                        image_looks_like_path_or_uri(data.data)) {
                        ok = image_attach_file(list, store_dir, data.data, "clipboard", err_out, err_cap);
                        goto done;
                    }
                }
            }
        }
    }

    if (err_out && err_cap) {
        if (!tried_backend) {
#ifdef __APPLE__
            snprintf(err_out, err_cap, "no clipboard image tool found (install pngpaste via Homebrew, or use /image <path>)");
#else
            snprintf(err_out, err_cap, "no clipboard image tool found (install wl-clipboard or xclip, or use /image <path>)");
#endif
        } else {
            snprintf(err_out, err_cap, "clipboard does not contain an image (PNG/JPEG/GIF/WebP) or image path");
        }
    }

done:
    buf_free(&types);
    buf_free(&data);
    return ok;
}

bool image_append_base64(Buf *out, const unsigned char *data, size_t len) {
    static const char tbl[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t enc_len = ((len + 2u) / 3u) * 4u;
    if (!buf_reserve(out, enc_len)) return false;

    size_t i = 0;
    while (i + 2u < len) {
        uint32_t v = ((uint32_t)data[i] << 16) |
                     ((uint32_t)data[i + 1u] << 8) |
                     (uint32_t)data[i + 2u];
        out->data[out->len++] = tbl[(v >> 18) & 0x3FU];
        out->data[out->len++] = tbl[(v >> 12) & 0x3FU];
        out->data[out->len++] = tbl[(v >> 6) & 0x3FU];
        out->data[out->len++] = tbl[v & 0x3FU];
        i += 3u;
    }
    if (i < len) {
        uint32_t v = (uint32_t)data[i] << 16;
        if (i + 1u < len) v |= (uint32_t)data[i + 1u] << 8;
        out->data[out->len++] = tbl[(v >> 18) & 0x3FU];
        out->data[out->len++] = tbl[(v >> 12) & 0x3FU];
        out->data[out->len++] = (i + 1u < len) ? tbl[(v >> 6) & 0x3FU] : '=';
        out->data[out->len++] = '=';
    }
    out->data[out->len] = '\0';
    return true;
}

void image_append_metadata_text(const HarnImageList *list, bool for_agy, Buf *out) {
    if (!list || list->count == 0 || !out) return;
    if (for_agy) {
        buf_append_str(out, "[ATTACHED IMAGES — inspect each local file with read_file before answering]\n");
    } else {
        buf_append_str(out, "\n[Attached images]\n");
    }
    for (size_t i = 0; i < list->count; i++) {
        const HarnImage *it = &list->items[i];
        char sz[32];
        image_fmt_size(it->bytes, sz, sizeof(sz));
        buf_append_f(out, "- %s %s %ux%u %s (%s) path=%s\n",
                     it->id, it->format, it->width, it->height, sz, it->name, it->path);
    }
}

bool image_build_openrouter_parts(const HarnImageList *list, const char *user_text,
                                  Buf *content_json_out, char *err_out, size_t err_cap) {
    buf_clear(content_json_out);
    if (!list || list->count == 0) {
        return buf_append_json_str(content_json_out, user_text ? user_text : "",
                                   user_text ? strlen(user_text) : 0u);
    }

    if (!buf_append_str(content_json_out, "[{\"type\":\"text\",\"text\":") ||
        !buf_append_json_str(content_json_out, user_text ? user_text : "",
                             user_text ? strlen(user_text) : 0u) ||
        !buf_append_ch(content_json_out, '}')) {
        return false;
    }

    for (size_t i = 0; i < list->count; i++) {
        const HarnImage *it = &list->items[i];
        Buf raw;
        buf_init(&raw);
        bool trunc = false;
        if (!read_file_all(it->path, &raw, HARN_IMG_MAX_BYTES, &trunc) || trunc) {
            buf_free(&raw);
            if (err_out && err_cap) {
                snprintf(err_out, err_cap, "cannot read attached image %s: %s", it->id, it->path);
            }
            return false;
        }
        bool ok = buf_append_f(content_json_out,
                               ",{\"type\":\"image_url\",\"image_url\":{\"url\":\"data:%s;base64,",
                               it->mime) &&
                  image_append_base64(content_json_out, (const unsigned char *)raw.data, raw.len) &&
                  buf_append_str(content_json_out, "\"}}");
        buf_free(&raw);
        if (!ok) {
            if (err_out && err_cap) snprintf(err_out, err_cap, "out of memory encoding image %s", it->id);
            return false;
        }
    }
    return buf_append_ch(content_json_out, ']');
}

static bool lookup_vision_cache(const char *cache_path, const char *model, bool *fresh_out, bool *has_img_out) {
    if (fresh_out) *fresh_out = false;
    if (!valid_cache_model_id(model)) return false;
    struct stat st;
    if (stat(cache_path, &st) != 0 || !S_ISREG(st.st_mode)) return false;
    uint64_t now = now_unix_sec();
    bool fresh = (st.st_mtime > 0 && now >= (uint64_t)st.st_mtime &&
                  (now - (uint64_t)st.st_mtime) < (uint64_t)VISION_CACHE_TTL_SEC);
    if (fresh_out) *fresh_out = fresh;

    Buf raw;
    buf_init(&raw);
    bool trunc = false;
    if (!read_file_all(cache_path, &raw, 1024u * 1024u, &trunc) || trunc || !raw.data) {
        buf_free(&raw);
        return false;
    }

    size_t mlen = strlen(model);
    bool found = false;
    const char *p = raw.data;
    while (*p) {
        const char *nl = strchr(p, '\n');
        size_t llen = nl ? (size_t)(nl - p) : strlen(p);
        const char *tab = (const char *)memchr(p, '\t', llen);
        if (tab && (size_t)(tab - p) == mlen && strncmp(p, model, mlen) == 0) {
            if (has_img_out) *has_img_out = (tab + 1 < p + llen && tab[1] == '1');
            found = true;
            break;
        }
        p = nl ? (nl + 1) : (p + llen);
    }
    buf_free(&raw);
    return found;
}

static bool refresh_openrouter_vision_cache(const char *cache_path) {
    char *argv[] = {
        "curl", "-fsSL", "--max-time", "5", "https://openrouter.ai/api/v1/models", NULL
    };
    Buf body;
    buf_init(&body);
    if (!run_cmd_capture(argv, VISION_API_MAX_BYTES, 6000, &body, NULL) || !body.data) {
        buf_free(&body);
        return false;
    }

    Arena a;
    arena_init(&a, 65536u);
    const JsonVal *root = json_parse(body.data, body.len, &a, NULL);
    const JsonVal *data = json_get(root, "data");
    size_t n = json_arr_len(data);
    bool ok = false;
    if (n > 0) {
        Buf cache;
        buf_init(&cache);
        for (size_t i = 0; i < n; i++) {
            const JsonVal *m = json_arr_get(data, i);
            const char *id = json_get_str(m, "id", "");
            if (!valid_cache_model_id(id)) continue;
            const JsonVal *arch = json_get(m, "architecture");
            const JsonVal *mods = json_get(arch, "input_modalities");
            size_t mn = json_arr_len(mods);
            bool has_img = false;
            for (size_t j = 0; j < mn; j++) {
                const JsonVal *mv = json_arr_get(mods, j);
                if (mv && mv->type == JSON_STR && mv->u.str.len == 5u &&
                    memcmp(mv->u.str.ptr, "image", 5u) == 0) {
                    has_img = true;
                    break;
                }
            }
            buf_append_f(&cache, "%s\t%d\n", id, has_img ? 1 : 0);
        }
        if (cache.len > 0) {
            ok = atomic_write_file(cache_path, cache.data, cache.len);
        }
        buf_free(&cache);
    }
    arena_free(&a);
    buf_free(&body);
    return ok;
}

static bool static_vision_model(const char *model) {
    static const char *hints[] = {
        "gemini", "claude-3", "claude-4", "claude-sonnet-4", "claude-sonnet-5",
        "claude-opus", "gpt-4o", "gpt-4.1", "gpt-4.5", "gpt-5", "openai/o3", "openai/o4",
        "/o3-", "/o4-", "deepseek-v4.1-flash", "pixtral", "qwen2.5-vl", "qwen-vl", "gemma-3",
        "llama-3.2-11b-vision", "llama-3.2-90b-vision", "internvl", "llava", NULL
    };
    if (strcmp(model, "o3") == 0 || strncmp(model, "o3-", 3) == 0 ||
        strcmp(model, "o4") == 0 || strncmp(model, "o4-", 3) == 0) {
        return true;
    }
    for (int i = 0; hints[i]; i++) {
        if (str_contains_ci(model, hints[i])) return true;
    }
    return false;
}

VisionCap image_check_vision(const char *store_dir, bool is_agy, const char *model,
                             char *reason_out, size_t reason_cap) {
    if (!model || !model[0]) {
        if (reason_out && reason_cap) snprintf(reason_out, reason_cap, "no active model");
        return VISION_UNKNOWN;
    }
    if (is_agy) {
        if (str_contains_ci(model, "gemini") || str_contains_ci(model, "claude") ||
            str_contains_ci(model, "gpt-") || str_contains_ci(model, "codex") ||
            strcmp(model, "o3") == 0 || strncmp(model, "o3-", 3) == 0 ||
            strncmp(model, "o4-", 3) == 0) {
            if (reason_out && reason_cap) snprintf(reason_out, reason_cap, "via local file path");
            return VISION_YES;
        }
        if (reason_out && reason_cap) snprintf(reason_out, reason_cap, "unverified CLI model");
        return VISION_UNKNOWN;
    }

    if (store_dir && store_dir[0]) {
        char cache_path[4096];
        if (path_join(cache_path, sizeof(cache_path), store_dir, "models_vision.cache")) {
            bool fresh = false, has_img = false;
            bool hit = lookup_vision_cache(cache_path, model, &fresh, &has_img);
            if (!fresh) {
                uint64_t now = now_mono_ns();
                bool cooling_down = (g_vision_fetch_fail_ns > 0u &&
                                     now >= g_vision_fetch_fail_ns &&
                                     (now - g_vision_fetch_fail_ns) < VISION_FAIL_COOLDOWN_NS);
                if (!cooling_down) {
                    if (refresh_openrouter_vision_cache(cache_path)) {
                        g_vision_fetch_fail_ns = 0u;
                        hit = lookup_vision_cache(cache_path, model, &fresh, &has_img);
                    } else {
                        g_vision_fetch_fail_ns = now;
                    }
                }
            }
            if (hit) {
                if (reason_out && reason_cap) {
                    snprintf(reason_out, reason_cap, "%s",
                             has_img ? "openrouter metadata" : "openrouter metadata: text-only");
                }
                return has_img ? VISION_YES : VISION_NO;
            }
        }
    }

    if (static_vision_model(model)) {
        if (reason_out && reason_cap) snprintf(reason_out, reason_cap, "known vision model");
        return VISION_YES;
    }
    if (reason_out && reason_cap) snprintf(reason_out, reason_cap, "unlisted model (offline/custom)");
    return VISION_UNKNOWN;
}
