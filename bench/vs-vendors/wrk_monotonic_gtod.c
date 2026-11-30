/* SPDX-License-Identifier: Apache-2.0
 * Monotonic gettimeofday() LD_PRELOAD shim for wrk 4.1.0.
 *
 * wg/wrk uses gettimeofday() (CLOCK_REALTIME) in time_us(). On virtualized
 * kernels where host clock sync (e.g. WSL2 hv_utils / NTP) steps
 * CLOCK_REALTIME backward by >= 1 us, wrk computes unsigned (now - c->start),
 * which underflows near UINT64_MAX and causes stats_record() to count every
 * in-flight connection as a socket timeout.
 *
 * Anchoring gettimeofday() to CLOCK_MONOTONIC eliminates false timeouts for
 * all proxies under test without altering wrk's HTTP/TLS behavior.
 */
#define _GNU_SOURCE
#include <pthread.h>
#include <stdint.h>
#include <sys/time.h>
#include <time.h>

static pthread_once_t g_once = PTHREAD_ONCE_INIT;
static int64_t g_base_wall_us = 0;
static int64_t g_base_mono_us = 0;

static int64_t ts_to_us(const struct timespec *ts) {
    return (int64_t)ts->tv_sec * 1000000LL + (int64_t)(ts->tv_nsec / 1000L);
}

static void init_base(void) {
    struct timespec wall = {0, 0};
    struct timespec mono = {0, 0};
    clock_gettime(CLOCK_REALTIME, &wall);
    clock_gettime(CLOCK_MONOTONIC, &mono);
    g_base_wall_us = ts_to_us(&wall);
    g_base_mono_us = ts_to_us(&mono);
}

int gettimeofday(struct timeval *restrict tv, void *restrict tz) {
    (void)tz;
    if (!tv) {
        return 0;
    }
    pthread_once(&g_once, init_base);
    struct timespec mono = {0, 0};
    clock_gettime(CLOCK_MONOTONIC, &mono);
    int64_t delta = ts_to_us(&mono) - g_base_mono_us;
    if (delta < 0) {
        delta = 0;
    }
    int64_t us = g_base_wall_us + delta;
    tv->tv_sec = (time_t)(us / 1000000LL);
    tv->tv_usec = (suseconds_t)(us % 1000000LL);
    return 0;
}
