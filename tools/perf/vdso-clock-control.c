// Call CLOCK_MONOTONIC via the host vDSO or a zero-based x86-64 vDSO image.
// For the image form, pass the clock_gettime symbol's hexadecimal file offset.
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

typedef int (*clock_fn)(clockid_t, struct timespec *);

static clock_fn image_entry(const char *path, const char *offset) {
    char *end;
    errno = 0;
    unsigned long entry = strtoul(offset, &end, 16);
    if (errno || *end || end == offset) return NULL;

    int fd = open(path, O_RDONLY);
    if (fd < 0) return NULL;
    struct stat info;
    void *mapping = MAP_FAILED;
    if (fstat(fd, &info) == 0 && info.st_size > 0 && entry < (unsigned long)info.st_size)
        mapping = mmap(NULL, info.st_size, PROT_READ | PROT_EXEC, MAP_PRIVATE, fd, 0);
    close(fd);
    if (mapping == MAP_FAILED) return NULL;
    return (clock_fn)((char *)mapping + entry);
}

int main(int argc, char **argv) {
    clock_fn read_clock;
    if (argc == 2) {
        void *lib = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
        read_clock = lib ? (clock_fn)dlsym(lib, "__vdso_clock_gettime") : NULL;
    } else if (argc == 3) {
        read_clock = image_entry(argv[1], argv[2]);
    } else {
        fprintf(stderr, "usage: %s linux-vdso.so.1 | VDSO_IMAGE HEX_CLOCK_OFFSET\n", argv[0]);
        return 2;
    }
    if (!read_clock) return 1;
    for (int i = 0; i < 100; ++i) {
        struct timespec ts;
        if (read_clock(CLOCK_MONOTONIC, &ts) != 0 || ts.tv_nsec < 0 || ts.tv_nsec >= 1000000000L)
            return 1;
    }
    return 0;
}
