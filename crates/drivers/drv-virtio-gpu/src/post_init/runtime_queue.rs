// Module manifest: runtime command ownership for one device's CTRLQ and
// CURSORQ. Producers admit; one worker per queue submits and retires.
//   cmd    — RuntimeCmd: wire encoding, reply delivery, abort
//   ring   — admission FIFO: capacity, fence ids, present plan, releases
//   engine — in-flight commands: slots, retirement, release barriers
//   slots  — DMA command-slot pools
//   layout — slot layout offsets
//   worker — per-device registry, admission API, queue worker, teardown
//   admission — admission outcome; process-context wait on a full ring
//   works  — per-device work items: never-failing worker and IRQ scheduling

use super::{ctx_lock, damage, present, CtxBh};

mod cmd;
pub(super) use cmd::{RuntimeCmd, SubmitFence};
mod ring;
mod engine;
mod slots;
pub(super) mod layout;
mod worker;
mod admission;
mod works;
pub(super) use worker::{
    cancel, ctrlq_irq, cursorq_irq, enqueue_ctrl, enqueue_ctrl_from_softirq, enqueue_ctrl_wait,
    enqueue_cursor, enqueue_present, enqueue_release, finish, install,
};

#[cfg(test)]
#[path = "runtime_queue/tests/cmd.rs"]
mod cmd_tests;
#[cfg(test)]
#[path = "runtime_queue/tests/engine.rs"]
mod engine_tests;
#[cfg(test)]
#[path = "runtime_queue/tests/works.rs"]
mod works_tests;
