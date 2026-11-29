// Run in an empty directory. Check retained cwd, dirfd and file identity
// across ordinary rename and RENAME_EXCHANGE on the same mounted filesystem.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

enum { RENAME_EXCHANGE_FLAG = 1 << 1 };

static void check(int ok, const char *operation) {
    if (!ok) { perror(operation); exit(1); }
}

static int same_inode(const struct stat *a, const struct stat *b) {
    return a->st_ino == b->st_ino && a->st_dev == b->st_dev;
}

static int cwd_is(const char *parent, const char *leaf) {
    char path[4096] = {0}, expected[4096];
    int length = snprintf(expected, sizeof(expected), "%s/%s", parent, leaf);
    check(length > 0 && (size_t)length < sizeof(expected), "expected path");
    errno = 0;
    long result = syscall(SYS_getcwd, path, sizeof(path));
    int error = errno;
    printf("RENAME_CWD getcwd=%ld errno=%d path=%s expected=%s\n", result, error, path, expected);
    return result == length + 1 && !strcmp(path, expected);
}

int main(int argc, char **argv) {
    (void)argc;
    (void)argv;
    char parent[4096];
    check(getcwd(parent, sizeof(parent)) != NULL, "getcwd parent");
    check(mkdir("held-before", 0755) == 0 && chdir("held-before") == 0, "enter dir");
    int dirfd = open(".", O_RDONLY | O_DIRECTORY);
    int filefd = open("payload", O_CREAT | O_EXCL | O_RDWR, 0644);
    check(dirfd >= 0 && filefd >= 0, "open retained descriptors");
    struct stat held_dir, held_file, named, child;
    check(!fstat(dirfd, &held_dir) && !fstat(filefd, &held_file), "record retained inodes");
    check(!rename("../held-before", "../held-after"), "rename current directory");
    int ok = cwd_is(parent, "held-after");
    check(!stat("../held-after", &named) && !fstatat(dirfd, "payload", &child, 0), "look up renamed directory");
    ok &= same_inode(&held_dir, &named) && same_inode(&held_file, &child);
    check(mkdir("../other", 0755) == 0, "mkdir exchange target");
    check(syscall(SYS_renameat2, AT_FDCWD, "../other", AT_FDCWD, "../held-after", RENAME_EXCHANGE_FLAG) == 0,
          "exchange directories");
    check(!chdir("..") && !fchdir(dirfd), "restore retained directory fd");
    ok &= cwd_is(parent, "other");
    check(!stat("../other/payload", &named), "look up exchanged child");
    ok &= same_inode(&held_file, &named);
    errno = 0;
    ok &= stat("../held-after/payload", &named) == -1 && errno == ENOENT;
    check(!close(filefd) && !close(dirfd), "close retained descriptors");
    printf("RENAME_RETAINED %s\n", ok ? "PASS" : "FAIL");
    return ok ? 0 : 1;
}
