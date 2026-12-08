// `get_signal`'s dequeue loop: which dequeued signals end the loop and which
// are consumed inside it.
//
// Ungated because the return-to-user executor (`exit_to_user/signal.rs`) is
// kernel-only. The loop is the invariant: a job-control stop, an ignored
// disposition and a tracer-cancelled signal are consumed and the NEXT pending
// signal is taken against the same interrupted syscall. Returning after a stop
// applied the no-handler restart first, so a handler queued during the stop
// (SIGHUP after SIGSTOP...SIGCONT) ran on top of an already restarted `read`
// and the caller blocked again instead of seeing EINTR.

use sched::signum::{default_action, DefaultAction, Signum};

/// `sa_handler` value `SIG_DFL`.
pub const SIG_DFL: u64 = 0;
/// `sa_handler` value `SIG_IGN`.
pub const SIG_IGN: u64 = 1;

/// What `get_signal` does with one dequeued signal.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Step {
    /// Default job-control stop: park, then dequeue again.
    Stop,
    /// Ignored (`SIG_IGN`, or `SIG_DFL` of SIGCONT/SIGCHLD/SIGURG/SIGWINCH): drop, dequeue again.
    Skip,
    /// Ends the loop: a caught signal (handler frame) or a fatal default action.
    Deliver,
}

/// Classify one dequeued signal by its disposition. # C: O(1)
pub fn step(sig: u32, handler: u64) -> Step {
    if sig == Signum::Sigstop as u32 { return Step::Stop; }
    if handler == SIG_IGN { return Step::Skip; }
    if handler != SIG_DFL { return Step::Deliver; }
    match default_action(sig) {
        DefaultAction::Ign | DefaultAction::Cont => Step::Skip,
        DefaultAction::Stop => Step::Stop,
        DefaultAction::Term | DefaultAction::Core => Step::Deliver,
    }
}

/// One dequeue result: `None` = nothing deliverable, `Some(None)` = the signal
/// was consumed before classification (tracer cancelled or re-posted it).
pub type Dequeued<P> = Option<Option<P>>;

/// The loop. Returns the signal that ends it, or `None` when the pending set
/// drained, in which case the caller applies the no-handler restart.
/// # C: O(signals consumed)
pub fn run<P>(mut dequeue: impl FnMut() -> Dequeued<P>, mut classify: impl FnMut(&P) -> Step,
              mut stop: impl FnMut(&P)) -> Option<P> {
    loop {
        let Some(p) = dequeue()? else { continue };
        match classify(&p) {
            Step::Stop => stop(&p),
            Step::Skip => {}
            Step::Deliver => return Some(p),
        }
    }
}

#[cfg(test)]
#[path = "get_signal/tests.rs"]
mod tests;
