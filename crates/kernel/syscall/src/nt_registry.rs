//! Fixed x86-64 NT records shared by the registry services.

use crate::UserPtr;

#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct NtUnicodeString { pub length: u16, pub maximum_length: u16, pub padding: u32, pub buffer: UserPtr<u16> }

#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct NtObjectAttributes { pub length: u32, pub padding: u32, pub root_directory: u64, pub object_name: UserPtr<NtUnicodeString>, pub attributes: u32, pub padding2: u32, pub security_descriptor: u64, pub security_quality_of_service: u64 }

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_records_are_fixed_x64_shapes() {
        assert_eq!(core::mem::size_of::<NtUnicodeString>(), 16);
        assert_eq!(core::mem::size_of::<NtObjectAttributes>(), 48);
    }
}
