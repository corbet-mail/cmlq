/* Freeze the wall clock of a process: LD_PRELOAD=faketime.so FAKE_NOW=<unix seconds>.
 * Only the realtime clocks are replaced; monotonic clocks (timeouts) run normally.
 * Used by run.py so that the Python and the Rust program see the same instant. */
#define _GNU_SOURCE
#include <stdlib.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

static int frozen(struct timespec *ts) {
    const char *v = getenv("FAKE_NOW");
    if (!v) return 0;
    double d = atof(v);
    ts->tv_sec = (time_t)d;
    ts->tv_nsec = (long)((d - (double)ts->tv_sec) * 1e9);
    return 1;
}

int clock_gettime(clockid_t id, struct timespec *ts) {
    if ((id == CLOCK_REALTIME || id == CLOCK_REALTIME_COARSE) && frozen(ts)) return 0;
    return (int)syscall(SYS_clock_gettime, id, ts);
}

int gettimeofday(struct timeval *tv, void *tz) {
    struct timespec ts;
    (void)tz;
    if (!frozen(&ts)) syscall(SYS_clock_gettime, CLOCK_REALTIME, &ts);
    if (tv) {
        tv->tv_sec = ts.tv_sec;
        tv->tv_usec = ts.tv_nsec / 1000;
    }
    return 0;
}

time_t time(time_t *out) {
    struct timespec ts;
    if (!frozen(&ts)) syscall(SYS_clock_gettime, CLOCK_REALTIME, &ts);
    if (out) *out = ts.tv_sec;
    return ts.tv_sec;
}
