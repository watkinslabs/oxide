//! Identification records of a machine without the x86 brand-string leaf.

use super::contract::Class;
use super::system_query::Record;

/// The brand string is an x86 identification leaf. # C: O(1)
pub fn brand_string() -> Option<Class<Record>> { Some(Class::Refused(super::status::NOT_SUPPORTED)) }
