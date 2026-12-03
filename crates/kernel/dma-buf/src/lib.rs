// Module manifest: cross-device synchronization objects (`47§19`).
//   fence     — `DmaFence`: one-shot completion, error, timestamp, callbacks, waits
//   context   — fence context allocation and seqno ordering
//   array     — fence that completes when every member completes
//   chain     — timeline point linking a fence to the previous point
//   unwrap    — flatten containers; merge with per-context dedup
//   resv      — reservation object: usage-tagged fences of one shared buffer
//   sync_file — `sync_file` anonymous file: poll, MERGE/FILE_INFO/SET_DEADLINE
//   buffer    — `dma-buf` anonymous file: exporter, reservation poll, sync ioctls
//   uapi      — sync_file and dma-buf ioctl numbers and wire structs

#![no_std]

extern crate alloc;

mod context;
mod fence;
mod array;
mod chain;
mod unwrap;
mod resv;
pub mod uapi;
pub mod sync_file;
pub mod buffer;

pub use context::{context_alloc, seqno_is_later};
pub use fence::{CallbackId, DmaFence, FenceWait, FENCE_DRIVER_STUB};
pub use array::array_create;
pub use chain::{chain_create, chain_find_seqno, chain_prev_seqno, chain_walk, ChainPoint};
pub use unwrap::{unwrap, unwrap_merge};
pub use resv::{Resv, ResvUsage};
