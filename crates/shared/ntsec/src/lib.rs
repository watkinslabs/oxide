#![no_std]
#![forbid(unsafe_code)]

//! NT security model: one owner for every decision a security descriptor
//! drives, shared by the kernel NT personality and the registry service.
//!
//! Module manifest:
//! - `sid`: SID codec and the well-known SIDs.
//! - `acl`: ACE/ACL codec.
//! - `descriptor`: self-relative security descriptor codec, query and set.
//! - `subject`: token identity derived from Unix credentials.
//! - `access`: generic mapping and the access check.
//! - `inherit`: descriptor assignment for a new child object.

extern crate alloc;
#[cfg(test)]
extern crate std;

pub mod sid;
pub mod acl;
pub mod descriptor;
pub mod subject;
pub mod access;
pub mod inherit;

pub use access::{access_check, Mapping, Denied};
pub use acl::{Ace, Acl};
pub use descriptor::Descriptor;
pub use inherit::assign;
pub use sid::Sid;
pub use subject::{Group, Subject};

#[cfg(test)]
#[path = "tests/mod.rs"]
mod tests;
