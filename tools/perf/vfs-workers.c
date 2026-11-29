// Warm ext4 pathname benchmark. One operation is open+close or newfstatat.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

enum { MAX_WORKERS = 128, WARMUP = 100 };
static int number(const char *s, int max) {
    char *end;
    errno = 0;
    long n = strtol(s, &end, 10);
    return errno || *end || n < 1 || n > max ? 0 : (int)n;
}

static int run_ops(const char *path, bool open_file, int count) {
    struct stat st;
    for (int i = 0; i < count; ++i) {
        if (open_file) {
            int fd = openat(AT_FDCWD, path, O_RDONLY);
            if (fd < 0 || close(fd) < 0) return -1;
        } else if (syscall(SYS_newfstatat, AT_FDCWD, path, &st, 0) < 0) return -1;
    }
    return 0;
}

static void worker(const char *path, bool open_file, int count, int ready, int start) {
    char token;
    if (run_ops(path, open_file, WARMUP) < 0 || write(ready, "R", 1) != 1) {
        perror("warmup"); _exit(1);
    }
    close(ready);
    ssize_t n;
    do { n = read(start, &token, 1); } while (n < 0 && errno == EINTR);
    if (n != 0 || run_ops(path, open_file, count) < 0) {
        perror("timed workload"); _exit(1);
    }
    _exit(0);
}

static uint64_t now(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) < 0) { perror("clock_gettime"); exit(1); }
    return (uint64_t)ts.tv_sec * 1000000000ULL + ts.tv_nsec;
}

int main(int argc, char **argv) {
    if (argc < 6 || (strcmp(argv[4], "same") && strcmp(argv[4], "private")) ||
        (strcmp(argv[5], "open") && strcmp(argv[5], "stat"))) {
        fprintf(stderr, "usage: vfs-workers DIR WORKERS ITERATIONS same|private open|stat [EXISTING_FILE ...]\n");
        return 2;
    }
    int workers = number(argv[2], MAX_WORKERS), count = number(argv[3], INT_MAX);
    if (!workers || !count) return 2;
    bool shared = !strcmp(argv[4], "same"), open_file = !strcmp(argv[5], "open");
    bool existing = argc > 6;
    if (existing && argc != 6 + (shared ? 1 : workers)) return 2;
    for (int i = 6; i < argc; ++i)
        if (!argv[i][0] || strchr(argv[i], '/')) return 2;
    char dir[PATH_MAX];
    int ready[2], start[2];
    if (pipe(ready) || pipe(start) || chdir(argv[1])) { perror("setup"); return 1; }
    strcpy(dir, "oxide-vfs-XXXXXX");
    if (!existing && (!mkdtemp(dir) || chdir(dir))) { perror("fixture"); return 1; }
    int launched = 0, files = 0;
    bool ok = true;
    char path[32];
    for (int i = 0; i < workers; ++i) {
        snprintf(path, sizeof path, "file-%03d", shared ? 0 : i);
        if (!existing && (!shared || i == 0)) {
            int fd = open(path, O_CREAT | O_EXCL | O_WRONLY, 0600);
            if (fd < 0) { perror("create"); ok = false; break; }
            ++files;
            if (close(fd)) { perror("close"); ok = false; break; }
        }
        pid_t child = fork();
        if (child < 0) { perror("fork"); ok = false; break; }
        if (child == 0) {
            close(ready[0]); close(start[1]);
            worker(existing ? argv[6 + (shared ? 0 : i)] : path, open_file, count, ready[1], start[0]);
        }
        ++launched;
    }
    close(ready[1]); close(start[0]);
    for (int i = 0; i < launched; ++i) {
        char token;
        ssize_t n;
        do { n = read(ready[0], &token, 1); } while (n < 0 && errno == EINTR);
        if (n != 1) { ok = false; break; }
    }
    close(ready[0]);
    uint64_t begin = now();
    close(start[1]);  // EOF releases every warmed worker.
    for (int i = 0; i < launched; ++i) {
        int status;
        pid_t child;
        do { child = wait(&status); } while (child < 0 && errno == EINTR);
        if (child < 0 || !WIFEXITED(status) || WEXITSTATUS(status)) ok = false;
    }
    uint64_t duration = now() - begin;
    for (int i = 0; i < files; ++i) {
        snprintf(path, sizeof path, "file-%03d", i);
        if (unlink(path)) { perror("unlink"); ok = false; }
    }
    if (!existing && (chdir("..") || rmdir(dir))) { perror("rmdir"); ok = false; }
    if (!ok || !duration) return 1;
    printf("VFS workers=%d layout=%s op=%s iterations=%d ops=%lld elapsed_ns=%llu\n",
           workers, argv[4], argv[5], count, (long long)workers * count,
           (unsigned long long)duration);
    return 0;
}
