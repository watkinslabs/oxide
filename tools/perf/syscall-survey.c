#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

enum { ROUNDS = 5, ITERS = 20000 };
static long long ns(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (long long)t.tv_sec * 1000000000LL + t.tv_nsec;
}
static const char *names[] = {"gettid", "getpid", "getuid", "clock_gettime_syscall",
    "newfstatat_fd", "newfstatat_path", "openat_close", "dup_close",
    "pread_4k", "pwrite_4k", "writev_null", "mmap_munmap_4k",
    "mprotect_pair", "madvise_dontneed", "sendmsg_recvmsg_256", "poll_empty"};
static char buf[4096];
static int run(int op, int fd, int dn, int *sv, void *area) {
    struct stat st;
    struct timespec ts;
    struct iovec iov = {buf, 256};
    struct msghdr msg = {.msg_iov = &iov, .msg_iovlen = 1};
    int tmp;
    switch (op) {
    case 0: return syscall(SYS_gettid) > 0 ? 0 : -1;
    case 1: return syscall(SYS_getpid) > 0 ? 0 : -1;
    case 2: return syscall(SYS_getuid) >= 0 ? 0 : -1;
    case 3: return syscall(SYS_clock_gettime, CLOCK_MONOTONIC, &ts);
    case 4: return syscall(SYS_newfstatat, fd, "", &st, AT_EMPTY_PATH);
    case 5: return syscall(SYS_newfstatat, AT_FDCWD, "file-000", &st, 0);
    case 6: tmp = openat(AT_FDCWD, "file-000", O_RDONLY); return tmp < 0 ? -1 : close(tmp);
    case 7: tmp = dup(fd); return tmp < 0 ? -1 : close(tmp);
    case 8: return pread(fd, buf, sizeof buf, 0) == sizeof buf ? 0 : -1;
    case 9: return pwrite(fd, buf, sizeof buf, 0) == sizeof buf ? 0 : -1;
    case 10: return writev(dn, &iov, 1) == 256 ? 0 : -1;
    case 11:
        { void *p = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
          return p == MAP_FAILED ? -1 : munmap(p, 4096); }
    case 12: return mprotect(area, 4096, PROT_READ) || mprotect(area, 4096, PROT_READ | PROT_WRITE) ? -1 : 0;
    case 13: return madvise(area, 4096, MADV_DONTNEED);
    case 14: return sendmsg(sv[0], &msg, 0) == 256 && recvmsg(sv[1], &msg, 0) == 256 ? 0 : -1;
    case 15: return poll(NULL, 0, 0);
    }
    return -1;
}
int benchmark(int argc, char **argv) {
    (void)argc; (void)argv;
    cpu_set_t cpu; CPU_ZERO(&cpu); CPU_SET(0, &cpu);
    if (sched_setaffinity(0, sizeof cpu, &cpu)) { perror("affinity"); return 1; }
    int fd = open("file-000", O_RDWR | O_TRUNC);
    int dn = open("/dev/null", O_WRONLY);
    int sv[2] = {-1, -1};
    void *area = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    char init[4096] = {0};
    if (fd < 0 || dn < 0 || area == MAP_FAILED || write(fd, init, sizeof init) != sizeof init) { perror("setup"); return 1; }
    int socket_ok = socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0;
    for (int round = 0; round < ROUNDS; round++) {
        for (int j = 0; j < 16; j++) {
            int op = (j + round) % 16, error = 0, count = 0;
            if (op == 14 && !socket_ok) { printf("SURVEY,%d,%s,0,0,%d\n", round, names[op], errno); continue; }
            for (int i = 0; i < 100; i++) if (run(op, fd, dn, sv, area)) { error = errno ? errno : -1; break; }
            long long start = ns();
            if (!error) for (; count < ITERS; count++) if (run(op, fd, dn, sv, area)) { error = errno ? errno : -1; break; }
            long long elapsed = ns() - start;
            printf("SURVEY,%d,%s,%d,%lld,%d\n", round, names[op], count, elapsed, error);
        }
    }
    return 0;
}
