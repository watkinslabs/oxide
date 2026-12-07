// Pipe RESOURCE ACCOUNTING — the `fs.pipe-max-size`,
// `fs.pipe-user-pages-soft` and `fs.pipe-user-pages-hard` tunables, and the
// per-user page charge every live pipe ring is booked against.
//
// Lives in the shared VFS layer for the same reason `crate::epoll_limits` and
// `crate::fsnotify` do: procfs binds the sysctl leaves and cannot depend on the
// fs crate (fs already depends on procfs), so this is the only place both sides
// can reach. The charge itself is per uid — one account per user, not per
// namespace — which is where the reference keeps it.
//
// No target gate: every admission decision here is hosted-testable.

use core::sync::atomic::{AtomicI64, Ordering};

/// Ring pages a pipe is created with, and the unit every charge is counted in.
pub const PIPE_DEF_BUFFERS: i64 = 16;
/// Ring pages a pipe is cut down to once its owner is past the soft limit.
pub const PIPE_MIN_DEF_BUFFERS: i64 = 2;
/// Bytes per accounted page.
pub const PIPE_PAGE_BYTES: i64 = 4096;
/// Descriptor budget the default soft limit is derived from: a user may hold
/// default-sized pipes on every descriptor an ordinary process may open.
const INR_OPEN_CUR: i64 = 1024;

/// `fs.pipe-max-size` default — how far `F_SETPIPE_SZ` may raise one pipe
/// without `CAP_SYS_RESOURCE`.
pub const PIPE_MAX_SIZE_DEFAULT: i64 = 1024 * PIPE_PAGE_BYTES;
/// `fs.pipe-user-pages-soft` default. Past it a new pipe is still created, at
/// [`PIPE_MIN_DEF_BUFFERS`] pages instead of [`PIPE_DEF_BUFFERS`].
pub const PIPE_USER_PAGES_SOFT_DEFAULT: i64 = PIPE_DEF_BUFFERS * INR_OPEN_CUR;
/// `fs.pipe-user-pages-hard` default. Zero disables the limit entirely, which
/// is what an unconfigured system runs with.
pub const PIPE_USER_PAGES_HARD_DEFAULT: i64 = 0;

static MAX_SIZE: AtomicI64 = AtomicI64::new(PIPE_MAX_SIZE_DEFAULT);
static USER_PAGES_SOFT: AtomicI64 = AtomicI64::new(PIPE_USER_PAGES_SOFT_DEFAULT);
static USER_PAGES_HARD: AtomicI64 = AtomicI64::new(PIPE_USER_PAGES_HARD_DEFAULT);

/// `fs.pipe-max-size`, in bytes. # C: O(1)
pub fn max_size() -> i64 { MAX_SIZE.load(Ordering::Relaxed) }
/// # C: O(1)
pub fn set_max_size(v: i64) { MAX_SIZE.store(v, Ordering::Relaxed); }
/// `fs.pipe-user-pages-soft`. # C: O(1)
pub fn user_pages_soft() -> i64 { USER_PAGES_SOFT.load(Ordering::Relaxed) }
/// # C: O(1)
pub fn set_user_pages_soft(v: i64) { USER_PAGES_SOFT.store(v, Ordering::Relaxed); }
/// `fs.pipe-user-pages-hard`. # C: O(1)
pub fn user_pages_hard() -> i64 { USER_PAGES_HARD.load(Ordering::Relaxed) }
/// # C: O(1)
pub fn set_user_pages_hard(v: i64) { USER_PAGES_HARD.store(v, Ordering::Relaxed); }

/// Is `user_bufs` past the soft limit? A limit of zero is no limit.
/// # C: O(1)
pub fn too_many_soft(user_bufs: i64) -> bool {
    let soft = user_pages_soft();
    soft != 0 && user_bufs > soft
}

/// Is `user_bufs` past the hard limit? A limit of zero is no limit.
/// # C: O(1)
pub fn too_many_hard(user_bufs: i64) -> bool {
    let hard = user_pages_hard();
    hard != 0 && user_bufs > hard
}

/// Move one retained user's charge from `old` to `new` pages. # C: O(1)
pub fn account(counter: &AtomicI64, old: i64, new: i64) -> i64 {
    let delta = new - old;
    let mut observed = counter.load(Ordering::Acquire);
    loop {
        let replacement = observed.saturating_add(delta).max(0);
        match counter.compare_exchange_weak(
            observed, replacement, Ordering::AcqRel, Ordering::Acquire,
        ) {
            Ok(_) => return replacement,
            Err(actual) => observed = actual,
        }
    }
}

/// Live charge on a retained user account. # C: O(1)
pub fn charged(counter: &AtomicI64) -> i64 { counter.load(Ordering::Acquire) }

/// Admit and charge one new pipe as a single accounting transaction.
///
/// Linux's `account_pipe_buffers(user, 0, pipe_bufs)` updates the canonical
/// user's counter before testing the resulting total. The compare/exchange
/// loop makes admission and charging one transaction without a global lock.
/// # C: O(1) expected
pub fn charge_new(counter: &AtomicI64, caps: PipeCaps) -> Option<i64> {
    let mut observed = counter.load(Ordering::Acquire);
    loop {
        let pages = alloc_pages(observed, caps)?;
        let replacement = observed.saturating_add(pages);
        match counter.compare_exchange_weak(
            observed, replacement, Ordering::AcqRel, Ordering::Acquire,
        ) {
            Ok(_) => return Some(pages),
            Err(actual) => observed = actual,
        }
    }
}

/// A caller's standing for the two admission ladders below.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct PipeCaps {
    /// `CAP_SYS_RESOURCE`: may pass `fs.pipe-max-size` outright.
    pub sys_resource: bool,
    /// Neither `CAP_SYS_RESOURCE` nor `CAP_SYS_ADMIN`: the per-user page
    /// limits apply.
    pub unprivileged: bool,
}

impl PipeCaps {
    /// Standing of a caller holding neither capability. # C: O(1)
    pub const fn unprivileged() -> Self { Self { sys_resource: false, unprivileged: true } }
    /// Standing of a caller holding both. # C: O(1)
    pub const fn privileged() -> Self { Self { sys_resource: true, unprivileged: false } }
}

/// Pages a new pipe is created with, given the pages its owner already holds.
///
/// The ladder, in order: start at the default size, clamped to the tunable
/// ceiling for a caller without `CAP_SYS_RESOURCE`; if the resulting total is
/// past the soft limit, cut the new pipe down to the minimum instead of
/// refusing it; if the total is STILL past the hard limit, refuse the pipe
/// altogether. Both limits are ignored for a privileged caller. `None` is the
/// refusal — the reference fails the whole pipe allocation there.
/// # C: O(1)
pub fn alloc_pages(already_charged: i64, caps: PipeCaps) -> Option<i64> {
    let mut pages = PIPE_DEF_BUFFERS;
    let ceiling = max_size() / PIPE_PAGE_BYTES;
    if pages > ceiling && !caps.sys_resource { pages = ceiling; }
    if pages <= 0 { return None; }
    let mut total = already_charged + pages;
    if too_many_soft(total) && caps.unprivileged {
        pages = PIPE_MIN_DEF_BUFFERS;
        total = already_charged + pages;
    }
    if too_many_hard(total) && caps.unprivileged { return None; }
    Some(pages)
}

/// Verdict of `F_SETPIPE_SZ` on a pipe currently holding `cur_pages`, for a
/// request of `want_pages`.
///
/// Shrinking is always allowed, even for an owner already over a limit. Growing
/// past the tunable ceiling needs `CAP_SYS_RESOURCE`, and growing past either
/// per-user limit is refused for an unprivileged owner — both with `EPERM`,
/// never a silent clamp: handing back a smaller pipe than was asked for turns a
/// program that sized its pipe for a batch into one that deadlocks on it.
/// # C: O(1)
pub fn resize_ok(cur_pages: i64, want_pages: i64, already_charged: i64, caps: PipeCaps)
    -> Result<(), crate::VfsError>
{
    if want_pages <= cur_pages { return Ok(()); }
    if want_pages * PIPE_PAGE_BYTES > max_size() && !caps.sys_resource {
        return Err(crate::VfsError::Eperm);
    }
    let total = already_charged - cur_pages + want_pages;
    if (too_many_hard(total) || too_many_soft(total)) && caps.unprivileged {
        return Err(crate::VfsError::Eperm);
    }
    Ok(())
}

/// Atomically admit and publish one pipe resize against its retained user's
/// canonical counter. Concurrent pipes owned by the same uid cannot each pass
/// a limit using the same stale total. # C: O(1) expected
pub fn resize_charge(counter: &AtomicI64, old_pages: i64, new_pages: i64, caps: PipeCaps)
    -> Result<i64, crate::VfsError>
{
    let mut observed = counter.load(Ordering::Acquire);
    loop {
        resize_ok(old_pages, new_pages, observed, caps)?;
        let replacement = observed.saturating_sub(old_pages).saturating_add(new_pages);
        match counter.compare_exchange_weak(
            observed, replacement, Ordering::AcqRel, Ordering::Acquire,
        ) {
            Ok(_) => return Ok(replacement),
            Err(actual) => observed = actual,
        }
    }
}

#[cfg(test)]
mod tests;
