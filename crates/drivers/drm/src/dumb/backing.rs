// Module manifest: guest pages behind a GEM object.
//   kernel — PMM object runs, freed per frame at refcount zero
//   hosted — address-only runs for hosted tests, which have no PMM

#[cfg(target_os = "oxide-kernel")]
mod kernel;
#[cfg(target_os = "oxide-kernel")]
pub(crate) use kernel::{alloc_object_pages, free_buf_pages};

#[cfg(not(target_os = "oxide-kernel"))]
mod hosted;
#[cfg(not(target_os = "oxide-kernel"))]
pub(crate) use hosted::{alloc_object_pages, free_buf_pages};
#[cfg(not(target_os = "oxide-kernel"))]
pub use hosted::hosted_released;
