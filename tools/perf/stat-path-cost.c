// One warmed worker measures syscall entry and stat with and without a pathname.
// Run in the directory containing the named regular file.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

enum operation { GETTID, FD_STAT, PATH_STAT, OP_COUNT };
static const char *const label[] = { "gettid", "fd-stat", "path-stat" };
enum { WARMUP = 1000, SAMPLES = 6, ITERATIONS = 100000 };

static void fail(const char *msg) {
    perror(msg);
    exit(EXIT_FAILURE);
}

static uint64_t now_ns(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t)) fail("clock_gettime");
    return (uint64_t)t.tv_sec * 1000000000 + t.tv_nsec;
}

static void measure(enum operation op, long tid, int fd, const char *name,
                    const struct stat *expected, int count, int sample) {
    struct stat st;
    int dirfd = op == FD_STAT ? fd : AT_FDCWD;
    const char *path = op == FD_STAT ? "" : name;
    uint64_t begin = now_ns();
    if (op == GETTID) {
        for (int i = 0; i < count; ++i) {
            if (syscall(SYS_gettid) != tid) {
                fputs("unexpected thread id\n", stderr);
                exit(EXIT_FAILURE);
            }
        }
    } else {
        for (int i = 0; i < count; ++i)
            if (syscall(SYS_newfstatat, dirfd, path, &st, AT_EMPTY_PATH)) fail("newfstatat");
    }
    uint64_t end = now_ns();
    if (end <= begin) { fputs("nonpositive interval\n", stderr); exit(EXIT_FAILURE); }
    if (op != GETTID && (st.st_dev != expected->st_dev || st.st_ino != expected->st_ino ||
                        st.st_size != expected->st_size || st.st_mode != expected->st_mode)) {
        fputs("stat operands did not resolve to the same file\n", stderr);
        exit(EXIT_FAILURE);
    }
    if (sample >= 0)
        printf("STAT_COST sample=%d op=%s calls=%d elapsed_ns=%llu\n", sample, label[op],
               count, (unsigned long long)(end - begin));
}

int main(int argc, char **argv) {
    if (argc != 2 || !argv[1][0] || strchr(argv[1], '/')) {
        fputs("usage: stat-path-cost FILE_IN_CURRENT_DIRECTORY\n", stderr);
        return 2;
    }
    cpu_set_t allowed;
    if (sched_getaffinity(0, sizeof allowed, &allowed)) fail("sched_getaffinity");
    int cpu = 0;
    while (cpu < CPU_SETSIZE && !CPU_ISSET(cpu, &allowed)) ++cpu;
    if (cpu == CPU_SETSIZE) { fputs("empty CPU mask\n", stderr); return 1; }
    int ncpu = CPU_COUNT(&allowed);
    CPU_ZERO(&allowed);
    CPU_SET(cpu, &allowed);
    if (sched_setaffinity(0, sizeof allowed, &allowed)) fail("sched_setaffinity");
    int fd = open(argv[1], O_PATH | O_CLOEXEC);
    if (fd < 0) fail("open");
    long tid = syscall(SYS_gettid);
    if (tid < 0) fail("gettid");
    struct stat expected;
    if (fstat(fd, &expected)) fail("fstat");
    if (!S_ISREG(expected.st_mode)) { fputs("fixture must be a regular file\n", stderr); return 2; }
    printf("STAT_COST_CPU available=%d pinned=%d bytes=%lld\n", ncpu, cpu,
           (long long)expected.st_size);
    // Every round warms all operations and rotates their timed order.
    for (int sample = 0; sample < SAMPLES; ++sample) {
        for (int j = 0; j < OP_COUNT; ++j)
            measure(j, tid, fd, argv[1], &expected, WARMUP, -1);
        for (int j = 0; j < OP_COUNT; ++j)
            measure((sample + j) % OP_COUNT, tid, fd, argv[1], &expected, ITERATIONS, sample);
    }
    if (close(fd)) fail("close");
    return 0;
}
