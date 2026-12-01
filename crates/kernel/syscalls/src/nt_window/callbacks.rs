//! Completion routing; each transaction owner retains its own pending command.
use super::{create, position};

pub(crate) fn complete_callback(completion: sched::nt_callback::Completion, result: u64) -> u64 {
    if position::handles_callback(completion.kind) { position::complete_position_callback(completion, result) }
    else { create::complete_callback(completion, result) }
}
