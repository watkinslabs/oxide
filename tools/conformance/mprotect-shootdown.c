#define _GNU_SOURCE
#include <pthread.h>
#include <sched.h>
#include <setjmp.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <sys/mman.h>
#include <unistd.h>

static atomic_int state;
static volatile unsigned char *page;
static sigjmp_buf fault_env;
static volatile sig_atomic_t faulted;

static void segv(int sig) {
    (void)sig;
    faulted = 1;
    siglongjmp(fault_env, 1);
}

static void *reader(void *unused) {
    (void)unused;
    cpu_set_t cpus; CPU_ZERO(&cpus); CPU_SET(1, &cpus);
    if (sched_setaffinity(0, sizeof cpus, &cpus)) { atomic_store(&state, -1); return NULL; }
    for (int i = 0; i < 100; i++) {
        while (atomic_load(&state) != 1) sched_yield();
        volatile unsigned char value = page[0];
        (void)value;
        atomic_store(&state, 2);
        while (atomic_load(&state) != 3) sched_yield();
        faulted = 0;
        if (sigsetjmp(fault_env, 1) == 0) {
            value = page[0];
            (void)value;
        }
        atomic_store(&state, faulted ? 4 : -1);
        while (atomic_load(&state) == 4) sched_yield();
        if (atomic_load(&state) < 0) return NULL;
    }
    return NULL;
}

int benchmark(int argc, char **argv) {
    (void)argc; (void)argv;
    struct sigaction action = {.sa_handler = segv};
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGSEGV, &action, NULL)) return 1;
    page = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (page == MAP_FAILED) return 2;
    if (mprotect((void *)page, 4096, PROT_READ) ||
        mprotect((void *)page, 4096, PROT_READ | PROT_WRITE)) return 3;
    page[0] = 42;
    pthread_t thread;
    if (pthread_create(&thread, NULL, reader, NULL)) return 4;
    cpu_set_t cpus; CPU_ZERO(&cpus); CPU_SET(0, &cpus);
    if (sched_setaffinity(0, sizeof cpus, &cpus)) return 5;
    for (int i = 0; i < 100; i++) {
        atomic_store(&state, 1);
        while (atomic_load(&state) == 1) sched_yield();
        if (atomic_load(&state) != 2) return 6;
        if (mprotect((void *)page, 4096, PROT_NONE)) return 7;
        atomic_store(&state, 3);
        while (atomic_load(&state) == 3) sched_yield();
        if (atomic_load(&state) != 4) return 8;
        if (mprotect((void *)page, 4096, PROT_READ | PROT_WRITE)) return 9;
        atomic_store(&state, 0);
    }
    if (pthread_join(thread, NULL)) return 10;
    if (page[0] != 42) return 11;
    puts("MPROTECT_SHOOTDOWN_PASS iterations=100");
    return munmap((void *)page, 4096) != 0;
}
