#define _GNU_SOURCE
#include <sched.h>
#include <setjmp.h>
#include <signal.h>
#include <string.h>
#include <fcntl.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/reboot.h>
#include <sys/wait.h>
#include <unistd.h>

static sigjmp_buf fault_return;
static volatile uintptr_t seen_addr;
static volatile sig_atomic_t seen_code;
static void record_fault(int sig, siginfo_t *info, void *context) {
    (void)sig;
    (void)context;
    seen_addr = (uintptr_t)info->si_addr;
    seen_code = info->si_code;
    siglongjmp(fault_return, 1);
}

/* The handler must run on return from this instruction even without a syscall. */
static int expect_cache_fault(uintptr_t addr, int flags, uintptr_t expected, int code) {
    struct sigaction action = { .sa_sigaction = record_fault, .sa_flags = SA_SIGINFO | flags };
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGSEGV, &action, NULL)) return 1;
    if (!sigsetjmp(fault_return, 1)) {
        __asm__ volatile ("dc cvau, %0" :: "r"(addr) : "memory");
        return 2;
    }
    return seen_addr != expected || seen_code != code;
}

static int cache_operands(int trapped) {
    const size_t page = sysconf(_SC_PAGESIZE);
    char *mem = mmap(NULL, page * 2, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mem == MAP_FAILED) return 7;
    uintptr_t va = (uintptr_t)(mem + page), tagged = va | (UINT64_C(0xab) << 56);
    /* First reference demand-pages. Both maintenance families accept tagged TTBR0 VAs. */
    __asm__ volatile ("dc cvau, %0\ndc cvac, %0\ndc civac, %0\ndsb ish\nic ivau, %0\ndsb ish\nisb"
                      :: "r"(tagged) : "memory");
    mem[page] = 1;
    if (mprotect(mem + page, page, PROT_NONE)) return 8;
    if (expect_cache_fault(tagged, 0, va, SEGV_ACCERR)) return 9;
    /* Native FAR tag retention depends on the CPU. The trap owns the full GPR operand. */
    const int expose_tagbits = 0x800;
    if (trapped && expect_cache_fault(tagged, expose_tagbits, tagged, SEGV_ACCERR)) return 10;
    if (munmap(mem, page)) return 11;
    if (expect_cache_fault((uintptr_t)mem, 0, (uintptr_t)mem,
                           trapped ? SEGV_ACCERR : SEGV_MAPERR)) return 12;
    /* An address above every VMA must fault without reaching kernel mappings. */
    const uintptr_t outside = trapped ? UINT64_C(0x0001000000000000) : UINT64_C(0x0000800000000000);
    if (expect_cache_fault(outside, 0, outside, SEGV_MAPERR)) return 13;
    return munmap(mem + page, page) != 0;
}

static int execute_twice(int cpu, int operands, int trapped) {
    cpu_set_t one;
    CPU_ZERO(&one);
    CPU_SET(cpu, &one);
    if (sched_setaffinity(0, sizeof(one), &one)) return 1;
    uint32_t *code = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                          MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (code == MAP_FAILED) return 2;
    for (int value = 1; value <= 2; value++) {
        if (mprotect(code, 4096, PROT_READ | PROT_WRITE)) return 3;
        code[0] = 0x52800000u | ((unsigned)value << 5); /* mov w0, #value */
        code[1] = 0xd65f03c0u; /* ret */
        __builtin___clear_cache((char *)code, (char *)(code + 2));
        if (mprotect(code, 4096, PROT_READ | PROT_EXEC)) return 4;
        if (((int (*)(void))code)() != value) return 5;
    }
    return operands ? cache_operands(trapped) : 0;
}
int main(int argc, char **argv) {
    if (getpid() == 1) {
        mkdir("/dev", 0755);
        mount("devtmpfs", "/dev", "devtmpfs", 0, NULL);
        int uart = open("/dev/ttyAMA0", O_RDWR);
        if (uart >= 0)
            for (int i = 0; i < 3; i++) dup2(uart, i);
    }
    int failures = 0;
    for (int cpu = 0; cpu < 2; cpu++) {
        pid_t child = fork();
        if (!child) _exit(execute_twice(cpu, argc > 1, argc > 1 && !strcmp(argv[1], "--trapped")));
        int status = 0;
        if (child < 0 || waitpid(child, &status, 0) != child) return 6;
        printf("JIT cpu=%d signal=%d exit=%d\n", cpu, WIFSIGNALED(status) ? WTERMSIG(status) : 0,
               WIFEXITED(status) ? WEXITSTATUS(status) : -1);
        failures += status != 0;
    }
    printf("JIT_DONE failures=%d\n", failures);
    fflush(stdout);
    if (getpid() == 1) reboot(RB_POWER_OFF);
    return failures != 0;
}
