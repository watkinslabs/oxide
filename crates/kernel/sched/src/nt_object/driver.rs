//! Driver host (`31gi`): the object-server side of a user-mode process
//! that runs kernel drivers.
//!
//! Module manifest:
//! - uapi: IRP call types, the host's `params` record, statuses.
//! - kernel_objects: per-manager pointer ↔ object map and reclamation.
//! - death: a mapped object's death notice and the reclaim worker.
//! - irp: one request packet's lifecycle and its waiters.
//! - device: manager, device, device-file and IRP handle payloads.
//! - manager: devices, queue, unfinished IRPs; open, submit, cancel, close,
//!   delete and destroy.
//! - pump: the host's request pump and late IRP completion.
//! - tests: queue order, completion, cancel, teardown and map coverage.

mod death;
mod device;
mod irp;
mod kernel_objects;
mod manager;
mod pump;
pub mod uapi;

pub use death::{mapped_deaths, reap_dead_kernel_objects, KernelObjectDeath};
pub use device::{DriverObject, NtDeviceFile, NtDriverDevice};
pub use irp::{IrpCompletion, IrpResult, NtIrp, Requester};
pub use kernel_objects::{KernelKey, KernelRef};
pub use manager::NtDeviceManager;
pub use pump::{HostAnswer, NextRequest, PumpHost};

#[cfg(test)]
#[path = "driver/tests/mod.rs"]
mod tests;
