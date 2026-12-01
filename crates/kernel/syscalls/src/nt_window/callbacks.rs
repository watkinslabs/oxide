//! Completion routing; each transaction owner retains its own pending command.
//! Creation, destruction and position run on the synchronous window-procedure
//! call and own no completion kind; an unknown kind answers 0.
use super::send;

pub(crate) fn complete_callback(completion: sched::nt_callback::Completion, result: u64) -> u64 {
    if send::handles_callback(completion.kind) { send::complete_callback(completion, result) } else { 0 }
}
