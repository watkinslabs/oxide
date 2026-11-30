// The submission engine: drain SQ head→tail, run each entry, post each
// completion.
//
// Every operation runs to completion in the submitting task before the next
// entry is looked at, which is what makes the ordering guarantees exact rather
// than approximate:
//   * `IOSQE_IO_DRAIN` — every earlier entry has already completed, so the
//     barrier is satisfied by construction.
//   * `IOSQE_IO_LINK` — the next entry runs only if this one succeeded; when
//     it did not, the rest of the chain is completed with ECANCELED and never
//     executed.
//   * `IOSQE_IO_HARDLINK` — the chain survives this entry's result.
//   * `IOSQE_CQE_SKIP_SUCCESS` — a successful entry posts no completion.
//
// The submission lock is held for the whole batch so two tasks submitting to
// one ring cannot interleave their chains. The ring spinlock is taken only to
// read an entry and to post a completion; no operation ever runs with it held,
// because operations sleep.

use alloc::{boxed::Box, sync::Arc};

use syscall::errno::Errno;

use crate::io_uring_abi::layout::{RING_SQ_DROPPED, RING_SQ_HEAD, RING_SQ_TAIL};
use crate::io_uring_abi::enter::sq_index_valid;
use crate::io_uring_abi::link::{disables_drain, posts_cqe, wants_drain, Action, Chain};
use crate::io_uring_abi::ops::*;
use crate::io_uring_abi::uapi::IORING_SETUP_SUBMIT_ALL;
use crate::io_uring_sqe::{Sqe, SQE_BYTES, SQE_MAX_BYTES};

use super::cqe::Cqe;
use super::ctx::{state, IoUringInode};
use super::dispatch::{dispatch_op, OpOutcome};
use super::req::IoReq;

fn err(e: Errno) -> i64 { -(e.as_i32() as i64) }

struct SubmitState {
    cursor: u32,
    consumed: u32,
    chain: Chain,
    pending: Option<(Arc<IoReq>, Arc<IoReq>)>,
}

/// Consume one SQ slot. Returns the entry's wire image, or `None` when the
/// ring is empty. An SQ index array entry naming no real SQE is counted in
/// `sq_dropped` and skipped, never executed. # C: O(1) per skipped index
fn next_sqe(inode: &IoUringInode, cursor: &mut u32) -> Option<(Sqe, u32, u32)> {
    let publish = crate::io_uring_abi::sq_cursor::publishes_head(inode.flags);
    loop {
        let r = inode.ring.lock();
        let head = *cursor;
        // A rewinding ring is bounded by its batch length, computed once
        // before the pass; every other ring stops where userspace stopped.
        if publish && head == r.hdr_load(RING_SQ_TAIL) { return None; }
        let idx = r.sq_index(head);
        *cursor = head.wrapping_add(1);
        if publish { r.hdr_store(RING_SQ_HEAD, *cursor); }
        if !sq_index_valid(idx, r.sq_entries) {
            r.hdr_store(RING_SQ_DROPPED, r.hdr_load(RING_SQ_DROPPED).wrapping_add(1));
            continue;
        }
        let at = r.sqe_at(idx);
        let mut b = [0u8; SQE_MAX_BYTES];
        // SAFETY: sqe_at masks the index into the SQE region, which is HHDM-mapped for the ring's lifetime; the ring lock serialises kernel readers.
        unsafe { core::ptr::copy_nonoverlapping(at as *const u8, b.as_mut_ptr(), SQE_BYTES); }
        if crate::io_uring_abi::sqe_slot::op_is_128(b[0]) {
            let tail = if r.sqe_size as usize == SQE_MAX_BYTES { at + SQE_BYTES as u64 } else { r.sqe_at(idx.wrapping_add(1)) };
            // SAFETY: admission checks the continuation slot before it can execute; the selected tail is the adjacent half of this SQE128 image.
            unsafe { core::ptr::copy_nonoverlapping(tail as *const u8, b.as_mut_ptr().add(SQE_BYTES), SQE_BYTES); }
        }
        // Decoded here rather than in the caller so the complete command wire
        // image does not sit in the frame that every operation runs beneath.
        return Some((Sqe::from_wire(&b), idx, r.sq_entries));
    }
}

/// Consume the SECOND slot of a 128-byte entry on a ring whose array strides
/// at 64. The slot's contents are the entry's own continuation, so it is
/// stepped over rather than read as an entry of its own — reading it would run
/// whatever byte happened to sit at its opcode offset. # C: O(1)
fn consume_continuation(inode: &IoUringInode, cursor: &mut u32) {
    *cursor = cursor.wrapping_add(1);
    if crate::io_uring_abi::sq_cursor::publishes_head(inode.flags) {
        let r = inode.ring.lock();
        r.hdr_store(RING_SQ_HEAD, *cursor);
    }
}

/// The checks an entry passes before it is allowed to run at all. A failure
/// here is an init failure: it still consumes the entry and still posts a
/// completion, but it stops the batch unless the ring asked for
/// `IORING_SETUP_SUBMIT_ALL`. # C: O(1)
/// How many SLOTS this entry costs beyond the one already taken, and whether
/// the ring can carry it at all.
///
/// Asked first, and separately, for two reasons. An entry whose second half is
/// not in the ring has no meaningful flags either, so the width question
/// outranks every other check. And the slots it costs must be stepped over
/// whatever happens to the entry afterwards — a refusal for some later reason,
/// or a cancellation behind a broken link, still leaves a continuation slot
/// that must not be read as an entry of its own. # C: O(1)
fn admit_width(inode: &Arc<IoUringInode>, sqe: &Sqe, idx: u32, sq_entries: u32, left: u32)
    -> Result<u32, Errno>
{
    if sqe.opcode >= OP_LAST { return Err(Errno::Einval); }
    crate::io_uring_abi::sqe_slot::extra_slots(inode.flags, sqe.opcode, idx, sq_entries, left)
}

/// The checks an entry passes once its width is settled. # C: O(1)
fn admit(inode: &Arc<IoUringInode>, sqe: &Sqe) -> Result<(), Errno> {
    if sqe.opcode >= OP_LAST { return Err(Errno::Einval); }
    if sqe.flags & !SQE_VALID_FLAGS != 0 { return Err(Errno::Einval); }
    if sqe.flags & IOSQE_BUFFER_SELECT != 0 && !op_buffer_select(sqe.opcode) {
        return Err(Errno::Eopnotsupp);
    }
    if !crate::io_uring_abi::ops::read_multishot_has_group(sqe.opcode, sqe.flags) {
        return Err(Errno::Einval);
    }
    // The send/receive family reads `ioprio` as its own flag word — the
    // bundle rule included. A bit it does not perform is refused here rather
    // than dropped, so no caller is downgraded without being told.
    crate::io_uring_abi::recvsend::admit(sqe.opcode, sqe.flags, sqe.ioprio, sqe.op_flags)?;
    // A zero-copy send reads the same word with its own vocabulary, and owes
    // a second completion that silent success would leave unmatched.
    crate::io_uring_abi::recvsend::zc::admit(sqe.opcode, sqe.flags, sqe.ioprio,
                                             sqe.off, sqe.file_index())?;
    // A ring that has seen a silent-success entry can no longer order by
    // drain: the barrier counts completions, and skipped ones never arrive.
    if disables_drain(sqe.flags) { inode.set_state(state::DRAIN_DISABLED); }
    if wants_drain(sqe.flags) && inode.test_state(state::DRAIN_DISABLED) {
        return Err(Errno::Eopnotsupp);
    }
    if !inode.reg.lock().restrictions.allows_sqe(sqe.opcode, sqe.flags) {
        return Err(Errno::Eacces);
    }
    // The ring's BPF filters, beside the allow-list and for the same reason:
    // a request the policy refuses must not take its side effect first.
    super::filter::admit(inode, sqe)?;
    if !op_supported(sqe.opcode) { return Err(Errno::Einval); }
    // A polled ring takes only the entries a backend poll could complete;
    // anything else would sit outstanding with nothing ever looking for it.
    crate::io_uring_abi::iopoll::admit_opcode(super::iopoll::polled(inode), sqe.opcode)?;
    Ok(())
}

/// Run one admitted entry, under the personality it names.
/// # C: one operation
#[inline(always)]
fn issue(inode: &Arc<IoUringInode>, sqe: &Sqe) -> OpOutcome {
    if sqe.personality == 0 { return dispatch_op(inode, sqe); }
    let creds = inode.reg.lock().personality(sqe.personality as u32);
    let Some(creds) = creds else { return OpOutcome::res(err(Errno::Einval)) };
    let _guard = super::personality::CredsOverride::install(&creds);
    dispatch_op(inode, sqe)
}

/// Build the request object a deferred entry needs. # C: O(1)
fn build(inode: &Arc<IoUringInode>, sqe: &Sqe, poller: Option<&Arc<super::sqpoll::SqData>>)
    -> Result<Arc<IoReq>, Errno> {
    let creds = if sqe.personality == 0 { None } else {
        inode.reg.lock().personality(sqe.personality as u32)
    };
    let owner = super::iowq::Owner::of_current(poller)?;
    let slot = super::iowq::jobs::Credit::new(&owner.work, inode)?;
    let req = IoReq::new(inode, sqe, creds, owner, slot);
    // A deferred transfer on a polled ring is the only work a poll can find:
    // an entry that ran inline has already posted its completion. Recording
    // the description here — on the object the in-flight table tracks — is
    // what makes the poll loop's target set follow the work's own lifetime.
    if let Some(f) = super::iopoll::outstanding_file(inode, sqe) {
        req.inner.lock().iopoll_file = Some(f);
    }
    super::defer::prepare(&req)?;
    req.work.enroll(&req)?;
    Ok(req)
}

/// Attach `req` to the deferred chain ending at `tail`. An
/// `IORING_OP_LINK_TIMEOUT` is not a chain member: it is the guard on the
/// entry ahead of it, so it is hung off that entry instead of behind it.
/// # C: O(1)
fn attach(tail: &Arc<IoReq>, req: &Arc<IoReq>) {
    if req.sqe.opcode == IORING_OP_LINK_TIMEOUT {
        req.inner.lock().guarded = Some(alloc::sync::Arc::downgrade(tail));
        tail.inner.lock().ltimeout = Some(Arc::clone(req));
        return;
    }
    tail.inner.lock().link = Some(Arc::clone(req));
}

/// A deferred entry that could not be prepared: it still consumes the entry
/// and still reports, and it takes the rest of its chain down with it.
/// # C: O(N_chain)
fn refuse(inode: &Arc<IoUringInode>, sqe: &Sqe, e: Errno) {
    if posts_cqe(sqe.flags, err(e)) {
        inode.post_cqe(Cqe { user_data: sqe.user_data, res: -(e.as_i32()), flags: 0, big: [0; 2], cqe32: false });
    }
}

/// Drain up to `to_submit` entries. Returns how many were consumed — the
/// number of completions the caller can expect, since every consumed entry
/// produces one unless it asked for its success to be silent.
///
/// An entry runs inline unless it cannot: a timeout, a poll and an entry the
/// submitter marked `IOSQE_ASYNC` are handed to the engine straight away, and
/// once one member of a chain has been deferred every member behind it is
/// deferred too — running the rest inline would put them AHEAD of the entry
/// they were supposed to follow, which is the one thing a link promises not to
/// do. # C: O(to_submit) operations
pub fn submit_sqes(inode: &Arc<IoUringInode>, to_submit: u32) -> i64 {
    submit_under(inode, to_submit, None)
}

pub(super) fn submit_under(inode: &Arc<IoUringInode>, to_submit: u32,
    poller: Option<&Arc<super::sqpoll::SqData>>) -> i64 {
    // SAFETY: process context in the syscall path, holding no spinlock; the guard is dropped before any wait.
    let _batch = unsafe { inode.submit.lock() };
    let submit_all = inode.flags & IORING_SETUP_SUBMIT_ALL != 0;
    let (to_submit, cursor) = {
        use crate::io_uring_abi::sq_cursor::{batch_len, batch_start};
        let r = inode.ring.lock();
        let (tail, head) = (r.hdr_load(RING_SQ_TAIL), r.hdr_load(RING_SQ_HEAD));
        (batch_len(inode.flags, to_submit, tail, head, r.sq_entries),
         batch_start(inode.flags, head))
    };
    let mut state = Box::new(SubmitState {
        cursor,
        consumed: 0,
        chain: Chain::default(),
        pending: None,
    });

    while state.consumed < to_submit {
        let left = to_submit - state.consumed;
        let Some((sqe, idx, sq_entries)) = next_sqe(inode, &mut state.cursor) else { break };
        state.consumed += 1;
        // A 128-byte entry on a ring whose array strides at 64 occupies the
        // slot after it too. Stepping over that slot HERE, before anything
        // looks at the entry, is what keeps the continuation from being run as
        // an entry of its own on every later path.
        let width = admit_width(inode, &sqe, idx, sq_entries, left);
        // Stepped over HERE, before anything else looks at the entry: a later
        // refusal, and a cancellation behind a broken link, must not leave the
        // continuation to be read as an entry of its own.
        for _ in 0..width.unwrap_or(0) { consume_continuation(inode, &mut state.cursor); state.consumed += 1; }

        if let Some((head, tail)) = state.pending.take() {
            let cont = sqe.flags & SQE_LINK_FLAGS != 0;
            match width.and_then(|_| admit(inode, &sqe)) {
                Err(e) => { refuse(inode, &sqe, e); start_chain(&head); if !submit_all { break; } }
                Ok(()) => {
                    let req = match build(inode, &sqe, poller) {
                        Ok(req) => req,
                        Err(e) => {
                            refuse(inode, &sqe, e);
                            start_chain(&head);
                            if !submit_all { break; }
                            continue;
                        }
                    };
                    attach(&tail, &req);
                    let next_tail = if sqe.opcode == IORING_OP_LINK_TIMEOUT { tail } else { req };
                    if cont { state.pending = Some((head, next_tail)); } else { start_chain(&head); }
                }
            }
            continue;
        }

        // A barrier cannot be satisfied by construction any more: work of
        // this ring may still be running, so the barrier has to wait for it.
        let deferred = crate::io_uring::defer::defers_on(inode, &sqe)
            || (wants_drain(sqe.flags) && !inode.inflight_reqs().is_empty());
        let (out, init_failed) = match state.chain.action(sqe.flags) {
            // Everything behind a broken link is cancelled, not executed.
            Action::Cancel => (OpOutcome::res(err(Errno::Ecanceled)), false),
            Action::Run => match width.and_then(|_| admit(inode, &sqe)) {
                Err(e) => (OpOutcome::res(err(e)), true),
                Ok(()) if deferred => {
                    // A link timeout with nothing ahead of it guards nothing.
                    if sqe.opcode == IORING_OP_LINK_TIMEOUT {
                        (OpOutcome::res(err(Errno::Einval)), true)
                    } else {
                        match build(inode, &sqe, poller) {
                            Err(e) => (OpOutcome::res(err(e)), true),
                            Ok(req) => {
                                if sqe.flags & SQE_LINK_FLAGS != 0 {
                                    state.pending = Some((Arc::clone(&req), req));
                                } else {
                                    start_chain(&req);
                                }
                                state.chain.advance(sqe.flags, 0);
                                continue;
                            }
                        }
                    }
                }
                Ok(()) => (issue(inode, &sqe), false),
            },
        };

        if posts_cqe(sqe.flags, out.res) {
            let res32 = if out.res > i32::MAX as i64 { i32::MAX } else { out.res as i32 };
            inode.post_cqe(Cqe {
                user_data: sqe.user_data, res: res32, flags: out.cqe_flags,
                big: out.big, cqe32: out.cqe32,
            });
        }
        // The notification a zero-copy send owes, straight after its result:
        // the two completions are one submission's answer, and the caller
        // matches them by the "more follows" flag on the first.
        if let Some((user_data, res)) = out.notif {
            inode.post_cqe(Cqe { user_data, res,
                flags: crate::io_uring_abi::ops::IORING_CQE_F_NOTIF,
                big: [0; 2], cqe32: false });
        }
        state.chain.advance(sqe.flags, out.res);

        if init_failed && !submit_all { break; }
    }
    // A chain whose last entry never arrived still has to run: the submitter
    // asked for it and is waiting for its completions.
    if let Some((head, _)) = state.pending { start_chain(&head); }
    state.consumed as i64
}

/// Hand a prepared chain to the engine. # C: O(1)
fn start_chain(head: &Arc<IoReq>) {
    crate::io_uring::iowq::WQ.start();
    crate::io_uring::iowq::run::start(head);
}
