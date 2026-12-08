// 318 getrandom — one syscall, one file (docs/53 §0).

use syscall::errno::Errno;
use syscall::getrandom::{cold_pool_action, validate_grnd_flags, ColdPool,
    WaitOutcome, CRNG_WAIT_POLL_NS, GETRANDOM_COUNT_MAX};
use syscall::SyscallArgs;

fn err(e: Errno) -> i64 { -(e.as_i32() as i64) }

/// # C: O(1)
fn current_task() -> Option<&'static sched::Task> { sched::live::current() }

/// Linux `wait_for_random_bytes()`: loop until `crng_ready()`, generating
/// timer-jitter entropy on each pass (`crng::jitter`), then waiting on a 1 s
/// timeout so a pool that becomes ready with no explicit wakeup still
/// releases waiters. A signal returns `-ERESTARTSYS`.
/// # C: O(ticks until seeded or signal)
fn wait_for_random_bytes(_cur: &sched::Task) -> WaitOutcome {
    loop {
        if crng::is_initialized() { return WaitOutcome::Ready; }
        if crng::reseed() { return WaitOutcome::Ready; }
        match crng::jitter::try_to_generate_entropy(crng::cycles, HZ, sleep_tick) {
            crng::jitter::Generated::Ready => return WaitOutcome::Ready,
            crng::jitter::Generated::Interrupted => return WaitOutcome::Restart,
            crng::jitter::Generated::NoCounter => {}
        }
        // SAFETY: process context on the caller's task; this is the shared
        // timed interruptible predicate loop, matching crng_init_wait.
        match unsafe {
            sched::live::wait_event_interruptible_until(
                &CRNG_WAIT,
                monotonic_ns().saturating_add(CRNG_WAIT_POLL_NS),
                monotonic_ns,
                crng::is_initialized,
            )
        } {
            sched::WaitOutcome::Ready => return WaitOutcome::Ready,
            sched::WaitOutcome::Interrupted => return WaitOutcome::Restart,
            sched::WaitOutcome::TimedOut => {}
        }
    }
}

/// Timer expiries per second.
const HZ: u64 = NSEC_PER_SEC / sched::posix_clock::TICK_NSEC;
/// Nanoseconds per second.
const NSEC_PER_SEC: u64 = 1_000_000_000;

/// One timer expiry of the jitter run: sleep a tick on the readiness queue.
/// # C: O(1) plus one tick
fn sleep_tick() -> crng::jitter::Tick {
    // SAFETY: process context on the getrandom caller's task (only reached
    // from wait_for_random_bytes); the predicate wait is the shared one.
    match unsafe {
        sched::live::wait_event_interruptible_until(
            &CRNG_WAIT,
            monotonic_ns().saturating_add(sched::posix_clock::TICK_NSEC),
            monotonic_ns,
            crng::is_initialized,
        )
    } {
        sched::WaitOutcome::Ready => crng::jitter::Tick::Ready,
        sched::WaitOutcome::Interrupted => crng::jitter::Tick::Interrupted,
        sched::WaitOutcome::TimedOut => crng::jitter::Tick::Expired,
    }
}

/// Linux `crng_init_wait` — the queue a newly-credited entropy source releases;
/// the 1 s poll deadline covers the case where the credit lands with no wakeup.
static CRNG_WAIT: sched::live::WaitList = sched::live::WaitList::new();

/// # C: O(1)
fn monotonic_ns() -> u64 {
    use hal::TimerOps;
    #[cfg(target_arch = "x86_64")]
    { hal_x86_64::X86TimerOps::monotonic_ns().0 }
    #[cfg(target_arch = "aarch64")]
    { hal_aarch64::ArmTimerOps::monotonic_ns().0 }
}

/// `sys_getrandom(buf, len, flags)` — slot 318. Fills `buf` from the kernel
/// CSPRNG (`crng`: ChaCha20 with fast key erasure, seeded from virtio-rng /
/// RDRAND / RNDR plus cycle-counter jitter — Linux's CRNG
/// construction).
///
/// Flags per Linux `getrandom(2)`: unknown bits and `GRND_RANDOM|GRND_INSECURE`
/// together are `EINVAL` (`syscall::getrandom::validate_grnd_flags`).
/// `GRND_RANDOM` and `GRND_INSECURE` select the same generator, exactly as on
/// Linux since 5.6 — `/dev/random` and `/dev/urandom` were unified there and
/// `GRND_RANDOM` became a no-op.
///
/// Cold-pool behaviour now matches Linux exactly, because `crng` can finally
/// report a cold pool: `GRND_INSECURE` proceeds, `GRND_NONBLOCK` returns
/// `EAGAIN`, and everyone else blocks in `wait_for_random_bytes()` until a real
/// entropy source contributes (or a signal arrives, giving `ERESTARTSYS`).
/// # C: O(len), plus the cold-pool wait
pub fn sys_getrandom(args: &SyscallArgs) -> i64 {
    let buf = args.a0;
    // Linux clamps count to INT_MAX before touching the buffer (signed
    // ssize_t return); flags are the low 32 bits of the raw register arg.
    let len = args.a1.min(GETRANDOM_COUNT_MAX);
    let flags = args.a2 as u32;
    if let Err(e) = validate_grnd_flags(flags) { return err(e); }
    if len == 0 { return 0; }
    if let Err(rv) = crate::userbuf::validate_user_buf_writable(buf, len, 1) { return rv; }
    if !crng::is_initialized() {
        // `GRND_INSECURE` skips the readiness gate outright, so don't even
        // reseed on its behalf; every other caller gets a seed attempt first.
        match cold_pool_action(flags) {
            ColdPool::Proceed => {}
            ColdPool::Again => {
                if !crng::reseed() { return err(Errno::Eagain); }
            }
            ColdPool::Wait => {
                if !crng::reseed() {
                    let Some(cur) = current_task() else { return err(Errno::Eagain) };
                    if wait_for_random_bytes(cur) == WaitOutcome::Restart {
                        return syscall::restart::restart_sys();
                    }
                }
            }
        }
    }
    // Chunked through a kernel buffer so the CSPRNG output never has to be
    // produced directly into a user page.
    const CHUNK: usize = 256;
    let mut scratch = [0u8; CHUNK];
    let mut written: u64 = 0;
    while written < len {
        let n = core::cmp::min(CHUNK as u64, len - written) as usize;
        crng::fill(&mut scratch[..n]);
        if uaccess::copy_to_user(buf + written, &scratch[..n]).is_err() {
            // Linux returns the short count when some bytes already landed.
            return if written > 0 { written as i64 } else { err(Errno::Efault) };
        }
        written += n as u64;
    }
    written as i64
}
