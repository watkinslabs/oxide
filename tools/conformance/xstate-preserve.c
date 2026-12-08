// x86_64 user extended-state preservation probe (`20§9.1`). Run the same
// binary on Linux and on Oxide; every line it prints is comparable.
//
// Each worker loads per-thread patterns into every enabled vector register
// (ZMM0-31 + k0-7 under AVX-512, else YMM0-15, else XMM0-15), MXCSR and PKRU,
// spins on general registers only so the timer preempts it, then stores and
// compares. A sender thread interrupts the workers with SIGUSR1; the handler
//   - records the register state it was entered with (Linux enters every
//     handler with user xstate at init and PKRU at its default),
//   - checks the frame's XSAVE image against the pattern when the signal hit
//     the spin loop (offsets from the probe's own CPUID.0Dh reads), plus the
//     SW footer and MAGIC2 trailer,
//   - measures the kernel frame against AT_MINSIGSTKSZ (half the workers run
//     their handler on an alternate stack and the kernel frame's extent is
//     compared with it),
//   - clobbers every register before returning.
// A mismatch after the spin means a context switch or a sigreturn lost state.
//
// Build: cc -O2 -pthread -o xstate-preserve xstate-preserve.c
// Usage: xstate-preserve [seconds]
#define _GNU_SOURCE
#include <cpuid.h>
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/mman.h>
#include <time.h>
#include <ucontext.h>
#include <unistd.h>

#ifndef AT_MINSIGSTKSZ
#define AT_MINSIGSTKSZ 51
#endif

enum { MODE_SSE = 0, MODE_AVX = 1, MODE_AVX512 = 2 };
enum { VEC_BYTES = 32 * 64, K_OFF = VEC_BYTES, MXCSR_OFF = K_OFF + 64, PKRU_OFF = MXCSR_OFF + 4,
       X87_OFF = PKRU_OFF + 4, IMG_BYTES = X87_OFF + 32 };
enum { SW_OFF = 464 };  /* FP_XSTATE_MAGIC1/2 come from <bits/sigcontext.h> */
enum { MXCSR_INIT = 0x1f80, FCW_INIT = 0x037f, PKRU_INIT = 0x55555554 };
enum { MAX_WORKERS = 256, HANDLER_STACK = 32768 };  /* the handler's own frames below the kernel's */

/* Register image, one layout for every mode:
 *   0..2047    ZMM0-31 (64 B each; lower lanes only in narrower modes)
 *   2048..2111 k0-7
 *   2112       MXCSR   2116 PKRU   2120 x87 FNSTENV (28 B) */
typedef struct { _Alignas(64) uint8_t b[IMG_BYTES]; } img_t;

/* xs_run(mode, pat, iters, out, use_pkru): load `pat`, spin `iters` times on
 * general registers, store into `out`. xs_dump(mode, out, use_pkru): store
 * only. Vector/opmask registers are caller-saved in the SysV ABI, so these
 * standalone functions may clobber them without declaring it. */
void xs_run(int mode, const img_t *pat, uint64_t iters, img_t *out, int use_pkru);
void xs_dump(int mode, img_t *out, int use_pkru);
extern const char xs_spin_begin[], xs_spin_end[];

#define LOAD_ZMM(n)  "vmovdqu64 " #n "*64(%rsi), %zmm" #n "\n"
#define STORE_ZMM(n) "vmovdqu64 %zmm" #n ", " #n "*64(%rcx)\n"
#define LOAD_YMM(n)  "vmovdqu " #n "*64(%rsi), %ymm" #n "\n"
#define STORE_YMM(n) "vmovdqu %ymm" #n ", " #n "*64(%rcx)\n"
#define LOAD_XMM(n)  "movdqu " #n "*64(%rsi), %xmm" #n "\n"
#define STORE_XMM(n) "movdqu %xmm" #n ", " #n "*64(%rcx)\n"
#define LOAD_K(n)    "kmovq 2048+" #n "*8(%rsi), %k" #n "\n"
#define STORE_K(n)   "kmovq %k" #n ", 2048+" #n "*8(%rcx)\n"
#define R8(M, a) M(a##0) M(a##1) M(a##2) M(a##3) M(a##4) M(a##5) M(a##6) M(a##7)
#define ALL16(M) M(0) M(1) M(2) M(3) M(4) M(5) M(6) M(7) M(8) M(9) M(10) M(11) M(12) M(13) M(14) M(15)
#define HI16(M) M(16) M(17) M(18) M(19) M(20) M(21) M(22) M(23) M(24) M(25) M(26) M(27) M(28) M(29) M(30) M(31)
#define K8(M) M(0) M(1) M(2) M(3) M(4) M(5) M(6) M(7)

/* rdi=mode rsi=pat rdx=iters rcx=out r8=use_pkru */
__asm__(
    ".text\n.globl xs_run\n.type xs_run,@function\nxs_run:\n"
    "mov %rcx, %r10\n mov %rdx, %r9\n"
    "test %r8, %r8\n jz 1f\n"
    "mov 2116(%rsi), %eax\n xor %ecx, %ecx\n xor %edx, %edx\n wrpkru\n"
    "1:\n"
    "ldmxcsr 2112(%rsi)\n"
    "cmp $2, %edi\n jne 2f\n"
    ALL16(LOAD_ZMM) HI16(LOAD_ZMM) K8(LOAD_K)
    "jmp 4f\n"
    "2: cmp $1, %edi\n jne 3f\n"
    ALL16(LOAD_YMM)
    "jmp 4f\n"
    "3:\n" ALL16(LOAD_XMM)
    "4:\n"
    ".globl xs_spin_begin\nxs_spin_begin:\n"
    "5: dec %r9\n jnz 5b\n"
    ".globl xs_spin_end\nxs_spin_end:\n"
    "mov %r10, %rcx\n mov %r8, %rdx\n"
    "jmp xs_store_common\n"
    ".size xs_run, .-xs_run\n"

    /* rdi=mode rsi=out rdx=use_pkru; xs_run enters at xs_store_common with rcx=out */
    ".globl xs_dump\n.type xs_dump,@function\nxs_dump:\n"
    "mov %rsi, %rcx\n"
    "xs_store_common:\n"
    "cmp $2, %edi\n jne 6f\n"
    ALL16(STORE_ZMM) HI16(STORE_ZMM) K8(STORE_K)
    "jmp 8f\n"
    "6: cmp $1, %edi\n jne 7f\n"
    ALL16(STORE_YMM)
    "jmp 8f\n"
    "7:\n" ALL16(STORE_XMM)
    "8:\n"
    "stmxcsr 2112(%rcx)\n"
    "fnstenv 2120(%rcx)\n"
    "fldenv 2120(%rcx)\n"
    "test %rdx, %rdx\n jz 9f\n"
    "mov %rcx, %rsi\n xor %ecx, %ecx\n rdpkru\n mov %eax, 2116(%rsi)\n"
    "9: ret\n"
    ".size xs_dump, .-xs_dump\n");

static int mode, use_pkru;
static uint32_t off_ymm, off_k, off_zhi, off_hi16;
static uint64_t xcr0;
static unsigned long minsig;
static atomic_long n_run, n_ctx_bad, n_sig, n_sig_spin, n_frame_bad, n_footer_bad, n_entry_bad,
                   n_frame_big, n_alt;
static atomic_int stop;
static unsigned long max_frame;
static pthread_mutex_t report_mu = PTHREAD_MUTEX_INITIALIZER;
static int reported_entry, reported_frame, reported_ctx;
static __thread const img_t *cur_pat;
static __thread int on_alt;
static __thread uintptr_t alt_top;

static void fill(img_t *p, uint64_t seed) {
    uint64_t x = seed * 0x9e3779b97f4a7c15ull + 1;
    for (size_t i = 0; i < VEC_BYTES; i += 8) {
        x ^= x << 13; x ^= x >> 7; x ^= x << 17;
        memcpy(p->b + i, &x, 8);
    }
    for (int k = 0; k < 8; k++) { x ^= x << 13; x ^= x >> 7; x ^= x << 17; memcpy(p->b + K_OFF + 8 * k, &x, 8); }
    uint32_t mx = MXCSR_INIT | ((uint32_t)(seed & 3) << 13);   /* rounding control */
    memcpy(p->b + MXCSR_OFF, &mx, 4);
    uint32_t pk = PKRU_INIT & ~(uint32_t)((seed % 15 + 1) << 2) ; /* keys 1..15 only */
    memcpy(p->b + PKRU_OFF, &pk, 4);
}

static size_t vec_len(void) { return mode == MODE_AVX512 ? 64 : mode == MODE_AVX ? 32 : 16; }
static int nvec(void) { return mode == MODE_AVX512 ? 32 : 16; }

/* Compare the registers the mode loads; return first mismatching name or NULL. */
static const char *diff(const img_t *a, const img_t *b, int *idx) {
    for (int r = 0; r < nvec(); r++)
        if (memcmp(a->b + 64 * r, b->b + 64 * r, vec_len())) { *idx = r; return "vec"; }
    if (mode == MODE_AVX512)
        for (int k = 0; k < 8; k++)
            if (memcmp(a->b + K_OFF + 8 * k, b->b + K_OFF + 8 * k, 8)) { *idx = k; return "k"; }
    if (memcmp(a->b + MXCSR_OFF, b->b + MXCSR_OFF, 4)) { *idx = 0; return "mxcsr"; }
    if (use_pkru && memcmp(a->b + PKRU_OFF, b->b + PKRU_OFF, 4)) { *idx = 0; return "pkru"; }
    return NULL;
}

static uint32_t rd32(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return v; }
static uint64_t rd64(const uint8_t *p) { uint64_t v; memcpy(&v, p, 8); return v; }

/* Expected frame bytes of register r from the pattern. */
static int frame_matches(const uint8_t *fx, const img_t *p, int *bad_reg, const char **what) {
    for (int r = 0; r < 16; r++)
        if (memcmp(fx + 160 + 16 * r, p->b + 64 * r, 16)) { *bad_reg = r; *what = "xmm"; return 0; }
    if (mode >= MODE_AVX)
        for (int r = 0; r < 16; r++)
            if (memcmp(fx + off_ymm + 16 * r, p->b + 64 * r + 16, 16)) { *bad_reg = r; *what = "ymm_hi128"; return 0; }
    if (mode == MODE_AVX512) {
        for (int k = 0; k < 8; k++)
            if (memcmp(fx + off_k + 8 * k, p->b + K_OFF + 8 * k, 8)) { *bad_reg = k; *what = "opmask"; return 0; }
        for (int r = 0; r < 16; r++)
            if (memcmp(fx + off_zhi + 32 * r, p->b + 64 * r + 32, 32)) { *bad_reg = r; *what = "zmm_hi256"; return 0; }
        for (int r = 16; r < 32; r++)
            if (memcmp(fx + off_hi16 + 64 * (r - 16), p->b + 64 * r, 64)) { *bad_reg = r; *what = "hi16_zmm"; return 0; }
    }
    if (rd32(fx + 24) != rd32(p->b + MXCSR_OFF)) { *bad_reg = 0; *what = "mxcsr"; return 0; }
    return 1;
}

static void handler(int sig, siginfo_t *si, void *ucv) {
    img_t entry;
    xs_dump(mode, &entry, use_pkru);          /* first: the state the kernel entered us with */
    (void)sig;
    ucontext_t *uc = ucv;
    atomic_fetch_add(&n_sig, 1);
    /* Linux enters a handler with user xstate at init, PKRU at default. */
    int bad = 0; char why[96] = "";
    for (int r = 0; r < nvec() && !bad; r++)
        for (size_t i = 0; i < vec_len(); i++) if (entry.b[64 * r + i]) { bad = 1; snprintf(why, sizeof why, "vec%d", r); break; }
    if (!bad && mode == MODE_AVX512)
        for (int i = 0; i < 64; i++) if (entry.b[K_OFF + i]) { bad = 1; snprintf(why, sizeof why, "k%d", i / 8); break; }
    if (!bad && rd32(entry.b + MXCSR_OFF) != MXCSR_INIT) { bad = 1; snprintf(why, sizeof why, "mxcsr=%#x", rd32(entry.b + MXCSR_OFF)); }
    if (!bad && (rd32(entry.b + X87_OFF) & 0xffff) != FCW_INIT) { bad = 1; snprintf(why, sizeof why, "fcw=%#x", rd32(entry.b + X87_OFF) & 0xffff); }
    if (!bad && use_pkru && rd32(entry.b + PKRU_OFF) != PKRU_INIT) { bad = 1; snprintf(why, sizeof why, "pkru=%#x", rd32(entry.b + PKRU_OFF)); }
    if (bad) {
        atomic_fetch_add(&n_entry_bad, 1);
        pthread_mutex_lock(&report_mu);
        if (!reported_entry++) printf("xstate-preserve: handler-entry state not init: %s\n", why);
        pthread_mutex_unlock(&report_mu);
    }
    /* SW footer + trailer (`struct _fpx_sw_bytes`). */
    const uint8_t *fx = (const uint8_t *)uc->uc_mcontext.fpregs;
    if (fx && xcr0) {
        uint32_t m1 = rd32(fx + SW_OFF), ext = rd32(fx + SW_OFF + 4), xs = rd32(fx + SW_OFF + 16);
        uint64_t xf = rd64(fx + SW_OFF + 8);
        if (m1 != FP_XSTATE_MAGIC1 || xf != xcr0 || ext != xs + 4 || rd32(fx + xs) != FP_XSTATE_MAGIC2) {
            if (!atomic_fetch_add(&n_footer_bad, 1))
                printf("xstate-preserve: bad footer magic1=%#x xfeatures=%#llx/%#llx xstate_size=%u ext=%u\n",
                       m1, (unsigned long long)xf, (unsigned long long)xcr0, xs, ext);
        }
    }
    /* Frame contents, when the signal landed inside the spin. */
    uintptr_t rip = uc->uc_mcontext.gregs[REG_RIP];
    if (fx && cur_pat && rip >= (uintptr_t)xs_spin_begin && rip < (uintptr_t)xs_spin_end) {
        atomic_fetch_add(&n_sig_spin, 1);
        int r = 0; const char *what = "";
        if (!frame_matches(fx, cur_pat, &r, &what)) {
            atomic_fetch_add(&n_frame_bad, 1);
            pthread_mutex_lock(&report_mu);
            if (!reported_frame++) printf("xstate-preserve: sigframe image differs from live registers: %s%d\n", what, r);
            pthread_mutex_unlock(&report_mu);
        }
    }
    /* Kernel frame extent vs AT_MINSIGSTKSZ: the handler's RSP was info-8. */
    if (on_alt) {
        atomic_fetch_add(&n_alt, 1);
        unsigned long used = alt_top - ((uintptr_t)si - 8);
        pthread_mutex_lock(&report_mu);
        if (used > max_frame) max_frame = used;
        pthread_mutex_unlock(&report_mu);
        if (used > minsig) atomic_fetch_add(&n_frame_big, 1);
    }
    /* Clobber everything the interrupted code owns; sigreturn must restore it. */
    img_t junk; fill(&junk, (uint64_t)rip ^ 0xdeadbeef);
    xs_run(mode, &junk, 1, &entry, use_pkru);
}

static void *worker(void *arg) {
    long id = (long)arg;
    img_t pat, out;
    fill(&pat, (uint64_t)id + 1);
    cur_pat = &pat;
    if (id & 1) {
        size_t sz = minsig + HANDLER_STACK, pg = (size_t)sysconf(_SC_PAGESIZE);
        size_t map = (sz + pg - 1) / pg * pg + pg;
        uint8_t *m = mmap(NULL, map, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (m != MAP_FAILED) {
            mprotect(m, pg, PROT_NONE);                       /* guard below */
            stack_t ss = { .ss_sp = m + map - sz, .ss_size = sz, .ss_flags = 0 };
            if (!sigaltstack(&ss, NULL)) { on_alt = 1; alt_top = (uintptr_t)m + map; }
        }
    }
    while (!atomic_load(&stop)) {
        memset(&out, 0, sizeof out);
        xs_run(mode, &pat, 3000000, &out, use_pkru);
        atomic_fetch_add(&n_run, 1);
        int r = 0; const char *what = diff(&pat, &out, &r);
        if (what) {
            atomic_fetch_add(&n_ctx_bad, 1);
            pthread_mutex_lock(&report_mu);
            if (!reported_ctx++) printf("xstate-preserve: worker %ld lost %s%d across preemption/signal\n", id, what, r);
            pthread_mutex_unlock(&report_mu);
        }
    }
    return NULL;
}

int main(int argc, char **argv) {
    int secs = argc > 1 ? atoi(argv[1]) : 10;
    unsigned a, b, c, d;
    __cpuid_count(1, 0, a, b, c, d);
    int osxsave = (c >> 27) & 1, avx = (c >> 28) & 1;
    if (osxsave) { unsigned lo, hi; __asm__ volatile("xgetbv" : "=a"(lo), "=d"(hi) : "c"(0)); xcr0 = ((uint64_t)hi << 32) | lo; }
    __cpuid_count(7, 0, a, b, c, d);
    int avx512f = (b >> 16) & 1, ospke = (c >> 4) & 1;
    mode = (osxsave && avx512f && (xcr0 & 0xe6) == 0xe6) ? MODE_AVX512 : (osxsave && avx && (xcr0 & 6) == 6) ? MODE_AVX : MODE_SSE;
    use_pkru = ospke && (xcr0 & (1u << 9));
    if (xcr0 & 4)    { __cpuid_count(0xd, 2, a, b, c, d); off_ymm = b; }
    if (xcr0 & 0x20) { __cpuid_count(0xd, 5, a, b, c, d); off_k = b; }
    if (xcr0 & 0x40) { __cpuid_count(0xd, 6, a, b, c, d); off_zhi = b; }
    if (xcr0 & 0x80) { __cpuid_count(0xd, 7, a, b, c, d); off_hi16 = b; }
    unsigned xsave_size = 0;
    if (osxsave) { __cpuid_count(0xd, 0, a, b, c, d); xsave_size = b; }
    minsig = getauxval(AT_MINSIGSTKSZ);
    if (!minsig) minsig = 2048;
    long ncpu = sysconf(_SC_NPROCESSORS_ONLN);
    int nw = (int)(ncpu * 2 > MAX_WORKERS ? MAX_WORKERS : ncpu * 2);
    if (nw < 4) nw = 4;
    printf("xstate-preserve: mode=%s xcr0=%#llx xsave_size=%u off ymm=%u k=%u zmm_hi256=%u hi16_zmm=%u "
           "pkru=%d AT_MINSIGSTKSZ=%lu cpus=%ld workers=%d secs=%d\n",
           mode == MODE_AVX512 ? "avx512" : mode == MODE_AVX ? "avx" : "sse", (unsigned long long)xcr0,
           xsave_size, off_ymm, off_k, off_zhi, off_hi16, use_pkru, minsig, ncpu, nw, secs);
    struct sigaction sa; memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = handler; sa.sa_flags = SA_SIGINFO | SA_RESTART | SA_ONSTACK;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGUSR1, &sa, NULL);
    pthread_t th[MAX_WORKERS];
    for (long i = 0; i < nw; i++) pthread_create(&th[i], NULL, worker, (void *)i);
    struct timespec t0, now, nap = { 0, 200000 };
    clock_gettime(CLOCK_MONOTONIC, &t0);
    for (unsigned long n = 0;; n++) {
        pthread_kill(th[n % nw], SIGUSR1);
        nanosleep(&nap, NULL);
        clock_gettime(CLOCK_MONOTONIC, &now);
        if (now.tv_sec - t0.tv_sec >= secs) break;
    }
    atomic_store(&stop, 1);
    for (int i = 0; i < nw; i++) pthread_join(th[i], NULL);
    int fail = 0;
#define REPORT(name, bad, extra) do { long v = atomic_load(&bad); \
        printf("xstate-preserve: %-14s %s bad=%ld %s\n", name, v ? "FAIL" : "PASS", v, extra); fail |= v != 0; } while (0)
    char ctx[64], sg[96], fr[96];
    snprintf(ctx, sizeof ctx, "runs=%ld", atomic_load(&n_run));
    snprintf(sg, sizeof sg, "signals=%ld in_spin=%ld", atomic_load(&n_sig), atomic_load(&n_sig_spin));
    snprintf(fr, sizeof fr, "alt_deliveries=%ld max_frame=%lu AT_MINSIGSTKSZ=%lu", atomic_load(&n_alt), max_frame, minsig);
    REPORT("preserve", n_ctx_bad, ctx);
    REPORT("frame-image", n_frame_bad, sg);
    REPORT("frame-footer", n_footer_bad, "");
    REPORT("handler-entry", n_entry_bad, "");
    REPORT("minsigstksz", n_frame_big, fr);
    if (atomic_load(&n_sig_spin) == 0) { printf("xstate-preserve: no signal landed in the spin; frame-image unexercised\n"); fail = 1; }
    printf("xstate-preserve: %s\n", fail ? "FAIL" : "PASS");
    return fail;
}
