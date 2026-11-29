// The two placements of each name resolve the same inode at the same alignment.
// A bulk import bounded only by the page edge does much more work at its start.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

enum { SAMPLES = 6, CALLS = 50000, LENGTHS = 3, PLACEMENTS = 2 };
static const size_t lengths[LENGTHS] = { 7, 39, 255 };

static int elapsed(const char *path, const struct stat *expected, int calls, uint64_t *ns) {
    struct timespec start, end;
    struct stat st;
    if (clock_gettime(CLOCK_MONOTONIC, &start)) return -1;
    for (int i = 0; i < calls; ++i)
        if (syscall(SYS_newfstatat, AT_FDCWD, path, &st, 0)) return -1;
    if (clock_gettime(CLOCK_MONOTONIC, &end)) return -1;
    if (st.st_dev != expected->st_dev || st.st_ino != expected->st_ino) return -1;
    *ns = (end.tv_sec - start.tv_sec) * 1000000000ULL + end.tv_nsec - start.tv_nsec;
    return 0;
}

int benchmark(int argc, char **argv) {
    if (argc != 2) return 2;
    struct stat expected;
    if (stat(argv[1], &expected)) return 1;
    cpu_set_t allowed;
    CPU_ZERO(&allowed);
    if (sched_getaffinity(0, sizeof allowed, &allowed)) return 1;
    int cpu = 0;
    while (cpu < CPU_SETSIZE && !CPU_ISSET(cpu, &allowed)) ++cpu;
    if (cpu == CPU_SETSIZE) return 1;
    CPU_ZERO(&allowed);
    CPU_SET(cpu, &allowed);
    if (sched_setaffinity(0, sizeof allowed, &allowed)) return 1;
    long page = sysconf(_SC_PAGESIZE);
    if (page < 2 * (long)(lengths[LENGTHS - 1] + 1)) return 1;
    char *names[LENGTHS * PLACEMENTS];
    for (int i = 0; i < LENGTHS; ++i) {
        size_t len = lengths[i];
        char *p = mmap(NULL, page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p == MAP_FAILED) return 1;
        names[2*i] = p;
        names[2*i+1] = p + page - len - 1;
        memset(p, 'a'+i, len);
        p[len] = 0;
        memcpy(names[2*i+1], p, len+1);
        if (link(argv[1], p)) { perror("link"); return 1; }
    }
    for (int round = 0; round < SAMPLES; ++round) {
        for (int j = 0; j < LENGTHS * PLACEMENTS; ++j) {
            int i = (round + j) % (LENGTHS * PLACEMENTS);
            uint64_t ns;
            if (elapsed(names[i], &expected, 1000, &ns) || elapsed(names[i], &expected, CALLS, &ns)) {
                perror("newfstatat"); return 1;
            }
            printf("PATH_IMPORT sample=%d len=%zu placement=%s calls=%d ns=%llu\n",
                   round, lengths[i/2], i%2 ? "end" : "start", CALLS, (unsigned long long)ns);
        }
    }
    return 0;
}
