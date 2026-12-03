// Module manifest: DRM sync objects (`47§19`).
//   object  — `Syncobj` fence slot, timeline points, waiter/eventfd re-evaluation
//   table   — per-file handle tables
//   file    — `syncobj_file` export/import file
//   wait    — submission waits and many-object waits
//   eventfd — eventfd resolution hook and signal
//   ioctl   — SYNCOBJ_* ioctl admission and dispatch

mod object;
mod table;
mod file;
mod wait;
mod eventfd;
mod ioctl;

pub use object::Syncobj;
pub use eventfd::{set_eventfd_fdget, EventfdFdget};
pub(crate) use ioctl::{ioctl, Caller, Features};
#[cfg(test)]
pub(crate) use ioctl::query_point;
pub(crate) use wait::find_fence;
pub(crate) use table::find;

/// Drop every syncobj handle of a closing DRM file. # C: O(files + handles)
pub(crate) fn release_file(card_id: u32, token: u64) { table::release_file(card_id, token); }

#[cfg(test)]
mod tests;
