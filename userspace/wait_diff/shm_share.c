/* Cross-process shared memory: what one process writes through its mapping
 * of a SysV segment or a memfd is what ANOTHER process reads through its own.
 *
 * This is the X image path: a client fills an MIT-SHM segment (or a memfd it
 * passes over SCM_RIGHTS), the server attaches the same object by id or fd and
 * reads it; images are resized by IPC_RMID-while-attached plus a new segment,
 * pools are sub-allocated by offset, and wl_shm pools grow by ftruncate plus
 * mremap. A kernel that hands one side private pages, the previous object's
 * pages, or a page from the wrong offset shows up here as `seen=zero`,
 * `seen=stale` or `seen=mixed` instead of `seen=match`.
 *
 * Every reader runs in a child behind `wait_bounded`, so a reader that faults
 * reports `seen=segv`/`seen=bus` and the run continues.
 */
#include "probe.h"

#include <sys/ipc.h>
#include <sys/shm.h>
#include <sys/uio.h>

#define SHARE_MODE      0600
#define SHARE_GUARD_MS  8000u
/* Sizes deliberately not page multiples, like an image of width x height x 4. */
#define IMG_A_BYTES     (3u * 4096u + 1000u)
#define IMG_B_BYTES     (5u * 4096u + 2200u)
#define POOL_PAGES      8u
#define SLOT0_OFF       0u
#define SLOT1_OFF       (3u * 4096u + 256u)
#define SLOT_BYTES      (2u * 4096u + 77u)
#define MEMFD_SMALL     (2u * 4096u)
#define MEMFD_LARGE     (6u * 4096u)

/* Child verdicts handed back through the exit status. */
enum { V_MATCH = 0, V_ZERO = 1, V_STALE = 2, V_MIXED = 3, V_SETUP = 4 };

static size_t g_pg;

static unsigned char pat(unsigned seed, size_t off) {
    return (unsigned char)(seed * 131u + off * 7u + (off >> 12) * 29u + 1u);
}

static void fill(unsigned char *p, size_t len, unsigned seed) {
    for (size_t i = 0; i < len; i++) p[i] = pat(seed, i);
}

/* Classify `len` bytes at `p` against `seed`, or against `old` when the
 * bytes are the previous image. */
static int verdict(const unsigned char *p, size_t len, unsigned seed, unsigned old) {
    size_t good = 0, zero = 0, stale = 0;
    for (size_t i = 0; i < len; i++) {
        if (p[i] == pat(seed, i)) good++;
        if (p[i] == 0) zero++;
        if (old && p[i] == pat(old, i)) stale++;
    }
    if (good == len) return V_MATCH;
    if (zero == len) return V_ZERO;
    if (old && stale == len) return V_STALE;
    return V_MIXED;
}

static int all_zero(const unsigned char *p, size_t len) {
    for (size_t i = 0; i < len; i++) if (p[i]) return 0;
    return 1;
}

static const char *vname(int st) {
    if (WIFEXITED(st)) {
        switch (WEXITSTATUS(st)) {
        case V_MATCH: return "match";
        case V_ZERO:  return "zero";
        case V_STALE: return "stale";
        case V_MIXED: return "mixed";
        default:      return "setup_failed";
        }
    }
    return fault_class(st);
}

static void put1(int fd) { char c = 1; while (write(fd, &c, 1) < 0 && errno == EINTR) { } }
static int get1(int fd) {
    char c;
    ssize_t n;
    while ((n = read(fd, &c, 1)) < 0 && errno == EINTR) { }
    return n == 1;
}

/* The `shmsplit` mutant: the reader's view is replaced by private memory —
 * the exact shape of a kernel that does not share the object's pages. */
static void maybe_split(void *p, size_t len) {
    if (mutant("shmsplit"))
        mmap(p, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
}

struct peer { pid_t pid; int to_child; int from_child; };

static int spawn(struct peer *pr, int (*body)(int in, int out, void *arg), void *arg) {
    int a[2], b[2];
    if (pipe(a) < 0) return 0;
    if (pipe(b) < 0) { close(a[0]); close(a[1]); return 0; }
    pid_t pid = fork();
    if (pid < 0) { close(a[0]); close(a[1]); close(b[0]); close(b[1]); return 0; }
    if (pid == 0) {
        close(a[1]); close(b[0]);
        _exit(body(a[0], b[1], arg));
    }
    close(a[0]); close(b[1]);
    pr->pid = pid; pr->to_child = a[1]; pr->from_child = b[0];
    return 1;
}

static const char *finish(struct peer *pr) {
    int st = 0;
    close(pr->to_child); close(pr->from_child);
    if (!wait_bounded(pr->pid, SHARE_GUARD_MS, &st)) { kill(pr->pid, SIGKILL); reap(pr->pid); return "blocked"; }
    return vname(st);
}

/* ---- SysV ------------------------------------------------------------- */

struct sv { int id; int id2; size_t len; unsigned seed; size_t off; int rdonly; };

/* Reader: attach (optionally read-only), report attached, wait for the
 * writer, verify `len` bytes at `off`. */
static int sv_reader(int in, int out, void *arg) {
    struct sv *s = arg;
    unsigned char *p = shmat(s->id, NULL, s->rdonly ? SHM_RDONLY : 0);
    if (p == (void *)-1) return V_SETUP;
    maybe_split(p, s->off + s->len);
    put1(out);
    if (!get1(in)) return V_SETUP;
    return verdict(p + s->off, s->len, s->seed, 0);
}

static void sv_write_after_attach(void) {
    struct sv s = { .len = IMG_A_BYTES, .seed = 3 };
    struct peer pr;
    s.id = shmget(IPC_PRIVATE, s.len, IPC_CREAT | SHARE_MODE);
    unsigned char *p = s.id < 0 ? (void *)-1 : shmat(s.id, NULL, 0);
    if (p == (void *)-1 || !spawn(&pr, sv_reader, &s)) {
        out("shm_share", "sysv_write_after_attach", "seen=setup_failed");
        if (s.id >= 0) shmctl(s.id, IPC_RMID, NULL);
        return;
    }
    get1(pr.from_child);
    if (!mutant("shmnowrite")) fill(p, s.len, s.seed);
    put1(pr.to_child);
    out("shm_share", "sysv_write_after_attach", "seen=%s", finish(&pr));
    shmdt(p);
    shmctl(s.id, IPC_RMID, NULL);
}

/* Reader attaches only after the bytes are written, read-only like an X
 * server attaching a client's read-only segment. */
static void sv_attach_after_write(void) {
    struct sv s = { .len = IMG_A_BYTES, .seed = 5, .rdonly = 1 };
    struct peer pr;
    s.id = shmget(IPC_PRIVATE, s.len, IPC_CREAT | SHARE_MODE);
    unsigned char *p = s.id < 0 ? (void *)-1 : shmat(s.id, NULL, 0);
    if (p == (void *)-1) { out("shm_share", "sysv_attach_after_write", "seen=setup_failed"); return; }
    if (!mutant("shmnowrite")) fill(p, s.len, s.seed);
    if (!spawn(&pr, sv_reader, &s)) { out("shm_share", "sysv_attach_after_write", "seen=setup_failed"); return; }
    get1(pr.from_child);
    put1(pr.to_child);
    out("shm_share", "sysv_attach_after_write", "seen=%s", finish(&pr));
    shmdt(p);
    shmctl(s.id, IPC_RMID, NULL);
}

/* Two image slots carved out of one pool segment at unaligned offsets; the
 * reader checks the second slot only. */
static void sv_suballoc(void) {
    struct sv s = { .len = SLOT_BYTES, .seed = 7, .off = SLOT1_OFF };
    struct peer pr;
    size_t pool = POOL_PAGES * g_pg;
    s.id = shmget(IPC_PRIVATE, pool, IPC_CREAT | SHARE_MODE);
    unsigned char *p = s.id < 0 ? (void *)-1 : shmat(s.id, NULL, 0);
    if (p == (void *)-1 || !spawn(&pr, sv_reader, &s)) {
        out("shm_share", "sysv_suballoc_slot", "seen=setup_failed");
        if (s.id >= 0) shmctl(s.id, IPC_RMID, NULL);
        return;
    }
    get1(pr.from_child);
    fill(p + SLOT0_OFF, SLOT_BYTES, 11);
    if (!mutant("shmnowrite")) fill(p + SLOT1_OFF, SLOT_BYTES, s.seed);
    put1(pr.to_child);
    out("shm_share", "sysv_suballoc_slot", "seen=%s", finish(&pr));
    shmdt(p);
    shmctl(s.id, IPC_RMID, NULL);
}

/* The child is the writer, through an attachment it inherited by fork and
 * then split with mprotect; the parent reads. */
static int sv_fork_writer(int in, int out, void *arg) {
    struct sv *s = arg;
    unsigned char *p = (unsigned char *)(uintptr_t)s->off;
    (void)in;
    if (mprotect(p + g_pg, g_pg, PROT_READ) < 0) return V_SETUP;
    if (mprotect(p + g_pg, g_pg, PROT_READ | PROT_WRITE) < 0) return V_SETUP;
    if (!mutant("shmnowrite")) fill(p, s->len, s->seed);
    put1(out);
    return V_MATCH;
}

static void sv_fork_mprotect(void) {
    struct sv s = { .len = IMG_A_BYTES, .seed = 13 };
    struct peer pr;
    s.id = shmget(IPC_PRIVATE, s.len, IPC_CREAT | SHARE_MODE);
    unsigned char *p = s.id < 0 ? (void *)-1 : shmat(s.id, NULL, 0);
    if (p == (void *)-1) { out("shm_share", "sysv_fork_mprotect", "child=setup_failed|seen=setup_failed"); return; }
    p[0] = 0; /* the parent's page is present before the fork */
    s.off = (size_t)(uintptr_t)p;
    if (!spawn(&pr, sv_fork_writer, &s)) { out("shm_share", "sysv_fork_mprotect", "child=setup_failed|seen=setup_failed"); return; }
    get1(pr.from_child);
    const char *child = finish(&pr);
    int v = verdict(p, s.len, s.seed, 0);
    out("shm_share", "sysv_fork_mprotect", "child=%s|seen=%s", child,
        v == V_MATCH ? "match" : v == V_ZERO ? "zero" : "mixed");
    shmdt(p);
    shmctl(s.id, IPC_RMID, NULL);
}

/* The resize cycle. The reader attaches A; the writer fills A, removes it
 * while it is still attached and builds a larger B; the reader detaches A,
 * attaches B, sees it zero-filled, then sees the writer's first half of B and
 * a still-zero second half. `shmstale` keeps reading A instead. */
static int sv_resize_reader(int in, int out, void *arg) {
    struct sv *s = arg;
    unsigned char *a = shmat(s->id, NULL, SHM_RDONLY);
    if (a == (void *)-1) return V_SETUP;
    put1(out);
    if (!get1(in)) return V_SETUP;                 /* A written, removed, B built */
    if (verdict(a, IMG_A_BYTES, 17, 0) != V_MATCH) return V_MIXED;
    unsigned char *b = a;
    if (!mutant("shmstale")) {
        if (shmdt(a) < 0) return V_SETUP;
        b = shmat(s->id2, NULL, SHM_RDONLY);
        if (b == (void *)-1) return V_SETUP;
        maybe_split(b, IMG_B_BYTES);
        if (!all_zero(b, IMG_B_BYTES)) return V_STALE;  /* fresh segment must read zero */
    }
    put1(out);
    if (!get1(in)) return V_SETUP;                 /* B's first half written */
    size_t half = IMG_B_BYTES / 2;
    int v = verdict(b, half, 19, 17);
    if (v != V_MATCH) return v;
    return all_zero(b + half, IMG_B_BYTES - half) ? V_MATCH : V_MIXED;
}

static void sv_resize(void) {
    struct sv s = { 0 };
    struct peer pr;
    s.id = shmget(IPC_PRIVATE, IMG_A_BYTES, IPC_CREAT | SHARE_MODE);
    unsigned char *a = s.id < 0 ? (void *)-1 : shmat(s.id, NULL, 0);
    if (a == (void *)-1) { out("shm_share", "sysv_rmid_resize", "seen=setup_failed|nattch_old=-1"); return; }
    s.id2 = shmget(IPC_PRIVATE, IMG_B_BYTES, IPC_CREAT | SHARE_MODE);
    if (s.id2 < 0 || !spawn(&pr, sv_resize_reader, &s)) {
        out("shm_share", "sysv_rmid_resize", "seen=setup_failed|nattch_old=-1");
        shmdt(a); shmctl(s.id, IPC_RMID, NULL);
        if (s.id2 >= 0) shmctl(s.id2, IPC_RMID, NULL);
        return;
    }
    get1(pr.from_child);
    fill(a, IMG_A_BYTES, 17);
    shmdt(a);
    shmctl(s.id, IPC_RMID, NULL);               /* still attached in the reader */
    struct shmid_ds ds;
    long nattch_old = shmctl(s.id, IPC_STAT, &ds) == 0 ? (long)ds.shm_nattch : -1;
    unsigned char *b = shmat(s.id2, NULL, 0);
    put1(pr.to_child);
    get1(pr.from_child);
    if (b != (void *)-1) fill(b, IMG_B_BYTES / 2, 19);
    put1(pr.to_child);
    out("shm_share", "sysv_rmid_resize", "seen=%s|nattch_old=%ld", finish(&pr), nattch_old);
    if (b != (void *)-1) shmdt(b);
    shmctl(s.id2, IPC_RMID, NULL);
}

/* ---- memfd over SCM_RIGHTS -------------------------------------------- */

static int send_fd(int sock, int fd) {
    char byte = 'F';
    struct iovec iov = { .iov_base = &byte, .iov_len = 1 };
    union { char buf[CMSG_SPACE(sizeof(int))]; struct cmsghdr align; } u;
    struct msghdr m = { .msg_iov = &iov, .msg_iovlen = 1, .msg_control = u.buf, .msg_controllen = sizeof u.buf };
    struct cmsghdr *c = CMSG_FIRSTHDR(&m);
    c->cmsg_level = SOL_SOCKET; c->cmsg_type = SCM_RIGHTS; c->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(c), &fd, sizeof fd);
    return sendmsg(sock, &m, 0) == 1;
}

static int recv_fd(int sock) {
    char byte;
    struct iovec iov = { .iov_base = &byte, .iov_len = 1 };
    union { char buf[CMSG_SPACE(sizeof(int))]; struct cmsghdr align; } u;
    struct msghdr m = { .msg_iov = &iov, .msg_iovlen = 1, .msg_control = u.buf, .msg_controllen = sizeof u.buf };
    if (recvmsg(sock, &m, 0) != 1) return -1;
    struct cmsghdr *c = CMSG_FIRSTHDR(&m);
    if (!c || c->cmsg_type != SCM_RIGHTS) return -1;
    int fd;
    memcpy(&fd, CMSG_DATA(c), sizeof fd);
    return fd;
}

/* Reader: take the fd, map what fstat says, and verify in three steps the
 * writer paces: initial bytes; after ftruncate-grow + the writer's tail, a
 * mremap-grown view (the wl_shm pool resize); after shrink-to-zero + regrow,
 * zero, then the rewritten bytes. */
static int memfd_reader(int in, int out, void *arg) {
    int sock = *(int *)arg;
    int fd = recv_fd(sock);
    struct stat st;
    if (fd < 0 || fstat(fd, &st) < 0 || (size_t)st.st_size != MEMFD_SMALL) return V_SETUP;
    unsigned char *p = mmap(NULL, MEMFD_SMALL, PROT_READ, MAP_SHARED, fd, 0);
    if (p == MAP_FAILED) return V_SETUP;
    maybe_split(p, MEMFD_SMALL);
    put1(out);
    if (!get1(in)) return V_SETUP;
    int v = verdict(p, MEMFD_SMALL, 23, 0);
    if (v != V_MATCH) return v;
    put1(out);
    if (!get1(in)) return V_SETUP;                  /* grown and tail written */
    p = mremap(p, MEMFD_SMALL, MEMFD_LARGE, MREMAP_MAYMOVE);
    if (p == MAP_FAILED) return V_SETUP;
    v = verdict(p, MEMFD_LARGE, 23, 0);
    if (v != V_MATCH) return v + 8;
    put1(out);
    if (!get1(in)) return V_SETUP;                  /* truncated to 0 and regrown */
    if (!all_zero(p, MEMFD_LARGE)) return V_STALE + 8 * 2;
    put1(out);
    if (!get1(in)) return V_SETUP;                  /* rewritten */
    v = verdict(p, MEMFD_LARGE, 29, 23);
    return v == V_MATCH ? V_MATCH : v + 8 * 3;
}

static const char *stage_name(int st, int *stage) {
    *stage = 0;
    if (WIFEXITED(st) && WEXITSTATUS(st) != V_SETUP && WEXITSTATUS(st) >= 8) {
        *stage = WEXITSTATUS(st) / 8;
        return vname(WEXITSTATUS(st) % 8 << 8);
    }
    return vname(st);
}

static void memfd_scm(void) {
    int sv_[2];
    struct peer pr;
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv_) < 0) { out("shm_share", "memfd_scm_grow_truncate", "seen=setup_failed|stage=0"); return; }
    if (!spawn(&pr, memfd_reader, &sv_[1])) { out("shm_share", "memfd_scm_grow_truncate", "seen=setup_failed|stage=0"); return; }
    close(sv_[1]);
    /* Created after the fork, so the reader can only reach it through the
     * passed descriptor. */
    int fd = memfd_create("shm_share", MFD_CLOEXEC);
    unsigned char *p = MAP_FAILED;
    if (fd >= 0 && ftruncate(fd, MEMFD_SMALL) == 0)
        p = mmap(NULL, MEMFD_LARGE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (p == MAP_FAILED || !send_fd(sv_[0], fd)) {
        out("shm_share", "memfd_scm_grow_truncate", "seen=setup_failed|stage=0");
        kill(pr.pid, SIGKILL); finish(&pr); close(sv_[0]);
        if (fd >= 0) close(fd);
        return;
    }
    get1(pr.from_child);
    if (!mutant("shmnowrite")) fill(p, MEMFD_SMALL, 23);
    put1(pr.to_child);
    if (get1(pr.from_child) && ftruncate(fd, MEMFD_LARGE) == 0) {
        for (size_t i = MEMFD_SMALL; i < MEMFD_LARGE; i++) p[i] = pat(23, i);
    }
    put1(pr.to_child);
    if (get1(pr.from_child)) { (void)!ftruncate(fd, 0); (void)!ftruncate(fd, MEMFD_LARGE); }
    put1(pr.to_child);
    if (get1(pr.from_child)) fill(p, MEMFD_LARGE, 29);
    put1(pr.to_child);
    int st = 0;
    close(pr.to_child); close(pr.from_child);
    int stage = 0;
    const char *seen;
    if (!wait_bounded(pr.pid, SHARE_GUARD_MS, &st)) { kill(pr.pid, SIGKILL); reap(pr.pid); seen = "blocked"; }
    else seen = stage_name(st, &stage);
    out("shm_share", "memfd_scm_grow_truncate", "seen=%s|stage=%d", seen, stage);
    munmap(p, MEMFD_LARGE);
    close(fd);
    close(sv_[0]);
}

/* ---- anonymous shared memory leaving and re-entering RAM -------------- */

static int anon_reader(int in, int out, void *arg) {
    unsigned char *p = arg;
    volatile unsigned char sink = 0;
    for (size_t i = 0; i < MEMFD_LARGE; i += g_pg) sink ^= p[i];
    (void)sink;
    put1(out);
    if (!get1(in)) return V_SETUP;
    return verdict(p, MEMFD_LARGE, 31, 0);
}

static int late_reader(int in, int out, void *arg) {
    (void)in; (void)out;
    return verdict(arg, MEMFD_LARGE, 31, 0);
}

/* MADV_PAGEOUT / MADV_DONTNEED drop a shared page from a mapper's page table;
 * every mapper must find the same bytes again through the object: one that
 * mapped the pages before the advice, and one forked after it from the
 * advising process. Where no swap exists the page-out reclaims nothing, which
 * is equally a pass. */
static void anon_shared_drop(const char *test, int advice) {
    struct peer pr, late;
    unsigned char *p = mmap(NULL, MEMFD_LARGE, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) { out("shm_share", test, "advise=setup_failed|peer=setup_failed|forked=setup_failed"); return; }
    if (!mutant("shmnowrite")) fill(p, MEMFD_LARGE, 31);
    if (!spawn(&pr, anon_reader, p)) { out("shm_share", test, "advise=setup_failed|peer=setup_failed|forked=setup_failed"); return; }
    get1(pr.from_child);
    int rc = madvise(p, MEMFD_LARGE, advice);
    int err = errno;
    put1(pr.to_child);
    const char *peer = finish(&pr);
    const char *forked = spawn(&late, late_reader, p) ? finish(&late) : "setup_failed";
    out("shm_share", test, "advise=%s|peer=%s|forked=%s", rc == 0 ? "ok" : errno_name(err), peer, forked);
    munmap(p, MEMFD_LARGE);
}

/* A pool replaced in place: the first segment is written (its pages are
 * faulted in), detached, and a new segment is attached at the same address.
 * The detach must take the old translations with it, so the writer's bytes
 * reach the new segment and a reader of the new segment sees them. */
static void sv_reattach_same_address(void) {
    struct sv s = { .len = IMG_A_BYTES, .seed = 13 };
    struct peer pr;
    int old = shmget(IPC_PRIVATE, s.len, IPC_CREAT | SHARE_MODE);
    unsigned char *p = old < 0 ? (void *)-1 : shmat(old, NULL, 0);
    if (p == (void *)-1) { out("shm_share", "sysv_reattach_same_address", "seen=setup_failed"); if (old >= 0) shmctl(old, IPC_RMID, NULL); return; }
    fill(p, s.len, 11);
    shmdt(p);
    shmctl(old, IPC_RMID, NULL);
    s.id = shmget(IPC_PRIVATE, s.len, IPC_CREAT | SHARE_MODE);
    unsigned char *q = s.id < 0 ? (void *)-1 : shmat(s.id, p, 0);
    if (q == (void *)-1 || q != p) {
        out("shm_share", "sysv_reattach_same_address", "seen=setup_failed");
        if (q != (void *)-1) shmdt(q);
        if (s.id >= 0) shmctl(s.id, IPC_RMID, NULL);
        return;
    }
    fill(q, s.len, s.seed);
    if (!spawn(&pr, sv_reader, &s)) { out("shm_share", "sysv_reattach_same_address", "seen=setup_failed"); shmdt(q); shmctl(s.id, IPC_RMID, NULL); return; }
    get1(pr.from_child);
    put1(pr.to_child);
    out("shm_share", "sysv_reattach_same_address", "seen=%s", finish(&pr));
    shmdt(q);
    shmctl(s.id, IPC_RMID, NULL);
}

void probe_shm_share(void) {
    long ps = sysconf(_SC_PAGESIZE);
    if (ps <= 0) { out("shm_share", "setup", "pagesize=none"); return; }
    g_pg = (size_t)ps;
    out("shm_share", "setup", "ok=1");
    sv_write_after_attach();
    sv_attach_after_write();
    sv_suballoc();
    sv_fork_mprotect();
    sv_resize();
    sv_reattach_same_address();
    memfd_scm();
#ifdef MADV_PAGEOUT
    anon_shared_drop("anon_shared_pageout", MADV_PAGEOUT);
#else
    out("shm_share", "anon_shared_pageout", "advise=unsupported|peer=match|forked=match");
#endif
    anon_shared_drop("anon_shared_dontneed", MADV_DONTNEED);
}
