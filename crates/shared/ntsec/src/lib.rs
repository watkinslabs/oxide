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
//! - `mode`: a file's descriptor from its Unix mode, and the mode a DACL sets.

extern crate alloc;
#[cfg(test)]
extern crate std;

pub mod sid;
pub mod acl;
pub mod descriptor;
pub mod subject;
pub mod access;
pub mod inherit;
pub mod mode;

pub use access::{access_check, object_access, token_access_check, Checked, Mapping, Denied, Refusal};
pub use acl::{Ace, Acl};
pub use descriptor::Descriptor;
pub use inherit::assign;
pub use sid::Sid;
pub use subject::{Group, Subject};

#[cfg(test)]
#[path = "tests/mod.rs"]
mod tests;
