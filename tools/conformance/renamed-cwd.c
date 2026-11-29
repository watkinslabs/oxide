// Guest regression. Run in /root/stat-cost with neither held-before nor held-after present.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

int main(int argc, char **argv) {
    (void)argc;
    (void)argv;
    if (mkdir("held-before", 0755) || chdir("held-before")) return 1;
    struct stat before, after, named;
    if (stat(".", &before)) return 1;
    if (rename("../held-before", "../held-after")) { perror("rename"); return 1; }
    if (stat(".", &after) || stat("../held-after", &named)) return 1;
    char cwd[4096] = {0};
    errno = 0;
    long result = syscall(SYS_getcwd, cwd, sizeof(cwd));
    int error = errno;
    int identity = before.st_ino == after.st_ino && after.st_ino == named.st_ino &&
                   before.st_dev == after.st_dev && after.st_dev == named.st_dev;
    printf("RENAME_CWD getcwd=%ld errno=%d path=%s same_inode=%d\n", result, error, cwd, identity);
    return identity && result > 0 && !strcmp(cwd, "/root/stat-cost/held-after") ? 0 : 1;
}
