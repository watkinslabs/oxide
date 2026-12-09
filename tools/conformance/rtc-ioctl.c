// /dev/rtc0 interface probe, run as root. Prints one RTC_* line per check
// with the result and errno, then a summary; exit status is the failure
// count. Read-only by default; `--mutate` also sets the clock to its current
// value and arms, reads and cancels a wake alarm when the device has one.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/rtc.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <time.h>
#include <unistd.h>

static int failures;

static void expect(const char *what, int ok, long rv, int err) {
    printf("RTC_%s %s rv=%ld errno=%d(%s)\n", what, ok ? "PASS" : "FAIL", rv, err, err ? strerror(err) : "");
    if (!ok) failures++;
}

static long call(int fd, unsigned long cmd, void *arg, int *err) {
    errno = 0;
    long rv = ioctl(fd, cmd, arg);
    *err = rv < 0 ? errno : 0;
    return rv;
}

static time_t tm_secs(const struct rtc_time *t) {
    struct tm tm = { .tm_sec = t->tm_sec, .tm_min = t->tm_min, .tm_hour = t->tm_hour,
                     .tm_mday = t->tm_mday, .tm_mon = t->tm_mon, .tm_year = t->tm_year };
    return timegm(&tm);
}

static void wait_event(int fd, unsigned long kind, const char *what) {
    struct pollfd p = { .fd = fd, .events = POLLIN };
    int n = poll(&p, 1, 3000);
    unsigned long data = 0;
    ssize_t r = n == 1 ? read(fd, &data, sizeof data) : -1;
    printf("RTC_%s_EVENT poll=%d read=%zd data=%#lx\n", what, n, r, data);
    expect(what, n == 1 && r == (ssize_t)sizeof data && (data & RTC_IRQF) && (data & kind) && (data >> 8) >= 1, r, 0);
}

int main(int argc, char **argv) {
    int mutate = argc > 1 && strcmp(argv[1], "--mutate") == 0, err;
    const char *path = getenv("RTC_DEV") ? getenv("RTC_DEV") : "/dev/rtc0";
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) { perror(path); return 1; }

    int fd2 = open(path, O_RDONLY | O_CLOEXEC);
    expect("OPEN_EXCLUSIVE", fd2 < 0 && errno == EBUSY, fd2, fd2 < 0 ? errno : 0);
    if (fd2 >= 0) close(fd2);

    struct rtc_time tm;
    long rv = call(fd, RTC_RD_TIME, &tm, &err);
    time_t now = time(NULL), rtc = tm_secs(&tm);
    printf("RTC_TIME %04d-%02d-%02d %02d:%02d:%02d rtc=%ld sys=%ld\n", tm.tm_year + 1900, tm.tm_mon + 1,
           tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec, (long)rtc, (long)now);
    expect("RD_TIME", rv == 0 && labs((long)(rtc - now)) <= 2, rv, err);
    rv = call(fd, RTC_RD_TIME, NULL, &err);
    expect("RD_TIME_EFAULT", rv < 0 && err == EFAULT, rv, err);

    unsigned long freq = 0;
    rv = call(fd, RTC_IRQP_READ, &freq, &err);
    printf("RTC_IRQP freq=%lu\n", freq);
    expect("IRQP_READ", rv == 0 && freq >= 1, rv, err);
    rv = ioctl(fd, RTC_IRQP_SET, 0UL); err = rv < 0 ? errno : 0;
    expect("IRQP_SET_ZERO", rv < 0 && err == EINVAL, rv, err);
    rv = ioctl(fd, RTC_IRQP_SET, 8193UL); err = rv < 0 ? errno : 0;
    expect("IRQP_SET_RANGE", rv < 0 && err == EINVAL, rv, err);

    struct rtc_param p = { .param = RTC_PARAM_FEATURES };
    rv = call(fd, RTC_PARAM_GET, &p, &err);
    printf("RTC_FEATURES %#llx\n", (unsigned long long)p.uvalue);
    expect("PARAM_GET", rv == 0, rv, err);
    int has_alarm = rv == 0 && (p.uvalue & (1u << RTC_FEATURE_ALARM));
    p.index = 1;
    rv = call(fd, RTC_PARAM_GET, &p, &err);
    expect("PARAM_GET_INDEX", rv < 0 && err == EINVAL, rv, err);

    unsigned long epoch;
    rv = call(fd, RTC_EPOCH_READ, &epoch, &err);
    expect("EPOCH_READ_ENOTTY", rv < 0 && err == ENOTTY, rv, err);
    rv = call(fd, _IO('p', 0x7f), NULL, &err);
    expect("UNKNOWN_ENOTTY", rv < 0 && err == ENOTTY, rv, err);

    struct rtc_wkalrm wk;
    rv = call(fd, RTC_WKALM_RD, &wk, &err);
    printf("RTC_WKALM enabled=%d pending=%d %04d-%02d-%02d %02d:%02d:%02d\n", wk.enabled, wk.pending,
           wk.time.tm_year + 1900, wk.time.tm_mon + 1, wk.time.tm_mday, wk.time.tm_hour, wk.time.tm_min, wk.time.tm_sec);
    expect("WKALM_RD", has_alarm ? rv == 0 : (rv < 0 && err == EINVAL), rv, err);

    int fl = fcntl(fd, F_GETFL);
    fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    unsigned long data;
    ssize_t r = read(fd, &data, 2);
    expect("READ_SHORT_EINVAL", r < 0 && errno == EINVAL, r, r < 0 ? errno : 0);
    r = read(fd, &data, sizeof(unsigned int));
    expect("READ_NONBLOCK_EAGAIN", r < 0 && errno == EAGAIN, r, r < 0 ? errno : 0);
    fcntl(fd, F_SETFL, fl);

    rv = call(fd, RTC_UIE_ON, NULL, &err);
    expect("UIE_ON", rv == 0, rv, err);
    if (rv == 0) wait_event(fd, RTC_UF, "UIE");
    rv = call(fd, RTC_UIE_OFF, NULL, &err);
    expect("UIE_OFF", rv == 0, rv, err);

    rv = ioctl(fd, RTC_IRQP_SET, 16UL); err = rv < 0 ? errno : 0;
    expect("IRQP_SET_16", rv == 0, rv, err);
    rv = call(fd, RTC_PIE_ON, NULL, &err);
    expect("PIE_ON", rv == 0, rv, err);
    if (rv == 0) wait_event(fd, RTC_PF, "PIE");
    rv = call(fd, RTC_PIE_OFF, NULL, &err);
    expect("PIE_OFF", rv == 0, rv, err);
    ioctl(fd, RTC_IRQP_SET, freq);

    if (mutate) {
        rv = call(fd, RTC_RD_TIME, &tm, &err);
        if (rv == 0) rv = call(fd, RTC_SET_TIME, &tm, &err);
        expect("SET_TIME", rv == 0, rv, err);
        struct rtc_time bad = tm;
        bad.tm_mon = 12;
        rv = call(fd, RTC_SET_TIME, &bad, &err);
        expect("SET_TIME_EINVAL", rv < 0 && err == EINVAL, rv, err);
        if (has_alarm) {
            time_t at = time(NULL) + 2;
            struct tm *g = gmtime(&at);
            struct rtc_wkalrm a = { .enabled = 1, .time = { .tm_sec = g->tm_sec, .tm_min = g->tm_min,
                .tm_hour = g->tm_hour, .tm_mday = g->tm_mday, .tm_mon = g->tm_mon, .tm_year = g->tm_year,
                .tm_wday = -1, .tm_yday = -1, .tm_isdst = -1 } };
            rv = call(fd, RTC_WKALM_SET, &a, &err);
            expect("WKALM_SET", rv == 0, rv, err);
            if (rv == 0) wait_event(fd, RTC_AF, "AIE");
            rv = call(fd, RTC_AIE_OFF, NULL, &err);
            expect("AIE_OFF", rv == 0, rv, err);
        } else {
            rv = call(fd, RTC_AIE_ON, NULL, &err);
            expect("AIE_ON_EINVAL", rv < 0 && err == EINVAL, rv, err);
        }
    }

    // Permission ladder: refused before the argument is examined.
    if (setresuid(65534, 65534, 65534) == 0) {
        rv = call(fd, RTC_SET_TIME, NULL, &err);
        expect("SET_TIME_EACCES", rv < 0 && err == EACCES, rv, err);
        rv = call(fd, RTC_PARAM_SET, NULL, &err);
        expect("PARAM_SET_EACCES", rv < 0 && err == EACCES, rv, err);
        rv = ioctl(fd, RTC_IRQP_SET, 65UL); err = rv < 0 ? errno : 0;
        expect("IRQP_SET_EACCES", rv < 0 && err == EACCES, rv, err);
    }
    printf("RTC_SUMMARY failures=%d\n", failures);
    return failures;
}
