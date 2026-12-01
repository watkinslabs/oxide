//! Module manifest: service registers the process-loader helper; call enters
//! it to open or close one Unix library (`31y§2`).
mod service;
mod call;
pub(crate) use service::dispatch;
pub(crate) use call::{load, unload};
