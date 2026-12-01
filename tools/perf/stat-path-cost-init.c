#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>
int benchmark(int argc, char **argv);
int main(void) {
    if (getpid() != 1)
        return 2;
    mount("devtmpfs", "/dev", "devtmpfs", 0, NULL);
    int tty = open("/dev/ttyS0", O_RDWR);
    if (tty < 0)
        return 2;
    for (int i = 0; i < 3; i++)
        dup2(tty, i);
    setvbuf(stdout, NULL, _IONBF, 0);
    struct utsname u;
    if (uname(&u))
        return 2;
    printf("STAT_COST_KERNEL %s %s %s\n", u.sysname, u.release, u.machine);
    mkdir("/root/stat-cost", 0755);
    if (chdir("/root/stat-cost"))
        return 2;
    int fd = open("file-000", O_CREAT | O_WRONLY | O_TRUNC, 0644);
    if (fd < 0 || write(fd, "fixture", 7) != 7 || close(fd))
        return 2;
    sync();
    pid_t child = fork();
    if (child < 0)
        return 2;
    if (!child) {
        char *args[] = {"stat-path-cost", "file-000", NULL};
        _exit(benchmark(2, args));
    }
    int status;
    if (waitpid(child, &status, 0) != child || !WIFEXITED(status) || WEXITSTATUS(status))
        puts("STAT_COST_FAILED");
    else
        puts("STAT_COST_DONE");
    for (;;)
        pause();
}
