//! Windows socket server: the `\Device\Afd` socket file objects, their
//! control codes and data transfer, over the host socket each wraps.
//!
//! Module manifest:
//! - abi / abi_addr / abi_opt: control codes, parameter records, address,
//!   family and option translation (ungated, hosted-tested).
//! - native: host socket operations on the wrapped open description.
//! - pump: host readiness turned into state transitions, posted events,
//!   completed polls and attempted held operations.
//! - issue: issuing one operation and reporting it to the caller.
//! - control: control-code dispatch and the state-only codes.
//! - conn / conn_into: create, bind, listen, connect, accept, accept-into,
//!   deferred accept, shutdown and the name queries.
//! - data: receive and send, from control codes and file reads/writes.
//! - poll: `IOCTL_AFD_POLL`.
//! - sockopt: socket options.
//! - tests: hosted ABI coverage.

#[cfg_attr(not(target_os = "oxide-kernel"), allow(dead_code))]
pub(crate) mod abi;
#[cfg_attr(not(target_os = "oxide-kernel"), allow(dead_code))]
mod abi_addr;
#[cfg_attr(not(target_os = "oxide-kernel"), allow(dead_code))]
pub(crate) mod abi_opt;
#[cfg(target_os = "oxide-kernel")]
mod native;
#[cfg(target_os = "oxide-kernel")]
mod pump;
#[cfg(target_os = "oxide-kernel")]
mod issue;
#[cfg(target_os = "oxide-kernel")]
mod control;
#[cfg(target_os = "oxide-kernel")]
mod conn;
#[cfg(target_os = "oxide-kernel")]
mod conn_into;
#[cfg(target_os = "oxide-kernel")]
mod data;
#[cfg(target_os = "oxide-kernel")]
mod poll;
#[cfg(target_os = "oxide-kernel")]
mod sockopt;

#[cfg(target_os = "oxide-kernel")]
pub(crate) use control::{cancel, dispatch};
#[cfg(target_os = "oxide-kernel")]
pub(crate) use data::file_io;

#[cfg(test)]
#[path = "nt_afd/tests/abi.rs"]
mod abi_tests;
