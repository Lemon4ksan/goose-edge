// SPDX-License-Identifier: Apache-2.0

// Minimal portable process environment, RLIMIT_NOFILE, and cgroup memory helpers (Goose ABI).

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#else
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <sys/resource.h>
#include <unistd.h>
#endif

typedef struct {
    const uint8_t *data;
    int64_t len;
} edge_bytes_ro;

int32_t edge_setenv(edge_bytes_ro key, edge_bytes_ro val) {
    char ckey[512] = {0};
    char cval[4096] = {0};
    if (!key.data || key.len <= 0 || (size_t)key.len >= sizeof(ckey)) {
        return -1;
    }
    if (val.len < 0 || (size_t)val.len >= sizeof(cval) || (!val.data && val.len > 0)) {
        return -1;
    }
    for (int64_t i = 0; i < key.len; i++) {
        if (key.data[i] == 0 || key.data[i] == '=') {
            return -1;
        }
    }
    for (int64_t i = 0; i < val.len; i++) {
        if (val.data[i] == 0) {
            return -1;
        }
    }
    memcpy(ckey, key.data, (size_t)key.len);
    ckey[key.len] = '\0';
    if (val.len > 0) {
        memcpy(cval, val.data, (size_t)val.len);
    }
    cval[val.len] = '\0';

#ifdef _WIN32
    if (!SetEnvironmentVariableA(ckey, val.len == 0 ? NULL : cval)) {
        if (val.len != 0 || GetLastError() != ERROR_ENVVAR_NOT_FOUND) {
            return -1;
        }
    }
    return _putenv_s(ckey, cval) == 0 ? 0 : -1;
#else
    if (val.len == 0) {
        return unsetenv(ckey) == 0 ? 0 : -1;
    }
    return setenv(ckey, cval, 1) == 0 ? 0 : -1;
#endif
}

int64_t edge_raise_nofile_limit(int64_t desired) {
#ifdef _WIN32
    (void)desired;
    return 0;
#else
    struct rlimit rl;
    if (getrlimit(RLIMIT_NOFILE, &rl) != 0) {
        return -1;
    }
    rlim_t want = desired > 0 ? (rlim_t)desired : (rlim_t)1048576;
    if (rl.rlim_max != RLIM_INFINITY && want > rl.rlim_max) {
        want = rl.rlim_max;
    }
    if (rl.rlim_cur < want) {
        rl.rlim_cur = want;
        if (setrlimit(RLIMIT_NOFILE, &rl) != 0) {
            if (rl.rlim_max != RLIM_INFINITY) {
                rl.rlim_cur = rl.rlim_max;
                (void)setrlimit(RLIMIT_NOFILE, &rl);
            } else {
                rl.rlim_cur = 65536;
                (void)setrlimit(RLIMIT_NOFILE, &rl);
            }
            if (getrlimit(RLIMIT_NOFILE, &rl) != 0) {
                return -1;
            }
        }
    }
    return (int64_t)rl.rlim_cur;
#endif
}

#ifdef __linux__
static pthread_once_t g_cgroup_path_once = PTHREAD_ONCE_INIT;
static char g_cgroup_v2_dir[512] = "/sys/fs/cgroup";

static void edge_init_cgroup_v2_dir(void) {
    char buf[1024];
    int fd = open("/proc/self/cgroup", O_RDONLY);
    if (fd < 0) {
        return;
    }
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) {
        return;
    }
    buf[n] = '\0';
    char *line = buf;
    while (line && *line) {
        char *nl = strchr(line, '\n');
        if (nl) {
            *nl = '\0';
        }
        if (strncmp(line, "0::", 3) == 0) {
            const char *rel = line + 3;
            if (rel[0] == '/' && rel[1] != '\0') {
                char candidate[512];
                int w = snprintf(candidate, sizeof(candidate), "/sys/fs/cgroup%s", rel);
                if (w > 0 && (size_t)w < sizeof(candidate)) {
                    char probe[560];
                    int pw = snprintf(probe, sizeof(probe), "%s/memory.current", candidate);
                    if (pw > 0 && (size_t)pw < sizeof(probe) && access(probe, R_OK) == 0) {
                        memcpy(g_cgroup_v2_dir, candidate, (size_t)w + 1);
                    }
                }
            }
            break;
        }
        line = nl ? nl + 1 : NULL;
    }
}

static int edge_read_u64_file(const char *path, int64_t *out_val) {
    char buf[64];
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        return 0;
    }
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) {
        return 0;
    }
    buf[n] = '\0';
    if (strncmp(buf, "max", 3) == 0) {
        *out_val = 0;
        return 1;
    }
    char *endp = NULL;
    unsigned long long v = strtoull(buf, &endp, 10);
    if (endp == buf) {
        return 0;
    }
    if (v >= ((unsigned long long)1 << 60)) {
        *out_val = 0;
        return 1;
    }
    *out_val = (int64_t)v;
    return 1;
}

static int64_t edge_read_proc_rss_bytes(void) {
    char buf[128];
    int fd = open("/proc/self/statm", O_RDONLY);
    if (fd < 0) {
        return 0;
    }
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) {
        return 0;
    }
    buf[n] = '\0';
    char *sp = strchr(buf, ' ');
    if (!sp) {
        return 0;
    }
    unsigned long long rss_pages = strtoull(sp + 1, NULL, 10);
    long page_sz = sysconf(_SC_PAGESIZE);
    if (page_sz <= 0) {
        page_sz = 4096;
    }
    return (int64_t)(rss_pages * (unsigned long long)page_sz);
}
#endif

int64_t edge_cgroup_memory_max(void) {
#ifdef __linux__
    pthread_once(&g_cgroup_path_once, edge_init_cgroup_v2_dir);
    int64_t val = 0;
    char path[560];
    int w = snprintf(path, sizeof(path), "%s/memory.max", g_cgroup_v2_dir);
    if (w > 0 && (size_t)w < sizeof(path) && edge_read_u64_file(path, &val) && val > 0) {
        return val;
    }
    if (edge_read_u64_file("/sys/fs/cgroup/memory.max", &val) && val > 0) {
        return val;
    }
    if (edge_read_u64_file("/sys/fs/cgroup/memory/memory.limit_in_bytes", &val) && val > 0) {
        return val;
    }
    return 0;
#else
    return 0;
#endif
}

#ifdef __linux__
static int edge_parse_stat_key_u64(const char *buf, const char *key, int64_t *out_val) {
    size_t klen = strlen(key);
    const char *line = buf;
    while (line && *line) {
        if (strncmp(line, key, klen) == 0 && (line[klen] == ' ' || line[klen] == '\t')) {
            char *endp = NULL;
            unsigned long long v = strtoull(line + klen, &endp, 10);
            if (endp != line + klen) {
                *out_val = (v >= ((unsigned long long)1 << 60)) ? 0 : (int64_t)v;
                return 1;
            }
        }
        const char *nl = strchr(line, '\n');
        line = nl ? nl + 1 : NULL;
    }
    return 0;
}

static int64_t edge_read_cgroup_reclaimable_bytes(const char *stat_path, int is_v2) {
    char buf[8192];
    int fd = open(stat_path, O_RDONLY);
    if (fd < 0) {
        return 0;
    }
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) {
        return 0;
    }
    buf[n] = '\0';
    int64_t file_b = 0;
    int64_t shmem_b = 0;
    int64_t slab_rec_b = 0;
    if (is_v2) {
        (void)edge_parse_stat_key_u64(buf, "file", &file_b);
        (void)edge_parse_stat_key_u64(buf, "shmem", &shmem_b);
        (void)edge_parse_stat_key_u64(buf, "slab_reclaimable", &slab_rec_b);
    } else {
        if (!edge_parse_stat_key_u64(buf, "total_cache", &file_b)) {
            (void)edge_parse_stat_key_u64(buf, "cache", &file_b);
        }
        if (!edge_parse_stat_key_u64(buf, "total_shmem", &shmem_b)) {
            (void)edge_parse_stat_key_u64(buf, "shmem", &shmem_b);
        }
    }
    // Exclude non-reclaimable tmpfs/shmem pages that Linux includes inside `file`/`cache`.
    int64_t reclaimable = (file_b > shmem_b) ? (file_b - shmem_b) : 0;
    if (slab_rec_b > 0) {
        reclaimable += slab_rec_b;
    }
    return reclaimable;
}

static int64_t edge_working_set_bytes(int64_t cur, const char *stat_path, int is_v2) {
    if (cur <= 0) {
        return 0;
    }
    int64_t rec = edge_read_cgroup_reclaimable_bytes(stat_path, is_v2);
    if (rec <= 0) {
        return cur;
    }
    return (rec >= cur) ? 1 : (cur - rec);
}
#endif

int64_t edge_cgroup_memory_current(void) {
#ifdef __linux__
    pthread_once(&g_cgroup_path_once, edge_init_cgroup_v2_dir);
    int64_t val = 0;
    char path[560];
    char stat_path[560];
    int w = snprintf(path, sizeof(path), "%s/memory.current", g_cgroup_v2_dir);
    int sw = snprintf(stat_path, sizeof(stat_path), "%s/memory.stat", g_cgroup_v2_dir);
    if (w > 0 && (size_t)w < sizeof(path) && edge_read_u64_file(path, &val) && val > 0) {
        return (sw > 0 && (size_t)sw < sizeof(stat_path)) ? edge_working_set_bytes(val, stat_path, 1) : val;
    }
    if (edge_read_u64_file("/sys/fs/cgroup/memory.current", &val) && val > 0) {
        return edge_working_set_bytes(val, "/sys/fs/cgroup/memory.stat", 1);
    }
    if (edge_read_u64_file("/sys/fs/cgroup/memory/memory.usage_in_bytes", &val) && val > 0) {
        return edge_working_set_bytes(val, "/sys/fs/cgroup/memory/memory.stat", 0);
    }
    return edge_read_proc_rss_bytes();
#else
    return 0;
#endif
}
