// mmap(MAP_FIXED) over a live mapping replaces it in one step: no other thread
// may observe the range unmapped, and no concurrent mmap(NULL) may be placed in
// it while the replacement is in flight.
//
// Thread R owns region REG and replaces it with MAP_FIXED in a loop. Readers
// touch REG continuously and must never fault. Allocators mmap(NULL) and must
// never be handed an address inside REG.
//
// Build: cc -O2 -pthread -o mapfixed-atomic mapfixed-atomic.c
// Run:   ./mapfixed-atomic [seconds]   exit 0 = PASS
#define _GNU_SOURCE
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

#define REG_PAGES 64
#define READERS 2
#define ALLOCATORS 2

static size_t pg, reg_len;
static uint8_t *reg;
static atomic_int stop;
static atomic_long replaces, reads, allocs, faults, inside;

static __thread sigjmp_buf jb;
static __thread volatile int armed;

static void on_segv(int sig) {
    (void)sig;
    if (armed) { atomic_fetch_add(&faults, 1); siglongjmp(jb, 1); }
    _exit(3);
}

static void *replacer(void *arg) {
    (void)arg;
    while (!atomic_load(&stop)) {
        void *p = mmap(reg, reg_len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
        if (p != reg) { perror("mmap MAP_FIXED"); _exit(2); }
        atomic_fetch_add(&replaces, 1);
    }
    return NULL;
}

static void *reader(void *arg) {
    unsigned seed = (unsigned)(uintptr_t)arg;
    while (!atomic_load(&stop)) {
        size_t off = (size_t)(rand_r(&seed) % REG_PAGES) * pg + 64;
        armed = 1;
        if (sigsetjmp(jb, 1) == 0) { (void)*(volatile uint8_t *)(reg + off); }
        armed = 0;
        atomic_fetch_add(&reads, 1);
    }
    return NULL;
}

static void *allocator(void *arg) {
    (void)arg;
    while (!atomic_load(&stop)) {
        uint8_t *p = mmap(NULL, pg, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p == MAP_FAILED) { perror("mmap"); _exit(2); }
        if (p >= reg && p < reg + reg_len) atomic_fetch_add(&inside, 1);
        munmap(p, pg);
        atomic_fetch_add(&allocs, 1);
    }
    return NULL;
}

int main(int argc, char **argv) {
    int secs = argc > 1 ? atoi(argv[1]) : 5;
    pg = (size_t)sysconf(_SC_PAGESIZE);
    reg_len = REG_PAGES * pg;
    reg = mmap(NULL, reg_len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (reg == MAP_FAILED) { perror("mmap"); return 2; }
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_segv;
    sa.sa_flags = SA_NODEFER;
    sigaction(SIGSEGV, &sa, NULL);
    pthread_t t[1 + READERS + ALLOCATORS];
    int n = 0;
    pthread_create(&t[n++], NULL, replacer, NULL);
    for (int i = 0; i < READERS; i++) pthread_create(&t[n++], NULL, reader, (void *)(uintptr_t)(i + 1));
    for (int i = 0; i < ALLOCATORS; i++) pthread_create(&t[n++], NULL, allocator, NULL);
    sleep((unsigned)secs);
    atomic_store(&stop, 1);
    for (int i = 0; i < n; i++) pthread_join(t[i], NULL);
    long f = atomic_load(&faults), in = atomic_load(&inside);
    printf("mapfixed-atomic: replaces=%ld reads=%ld allocs=%ld reader_faults=%ld allocs_inside=%ld %s\n",
           atomic_load(&replaces), atomic_load(&reads), atomic_load(&allocs), f, in,
           (f || in) ? "FAIL" : "PASS");
    return (f || in) ? 1 : 0;
}
