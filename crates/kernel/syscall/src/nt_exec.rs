//! NT process ABI constants shared by the kernel and the native side.

use crate::UserPtr;

/// Session every NT process runs in: the interactive session the object
/// server places processes in (session 0 holds only system objects).
pub const INTERACTIVE_SESSION: u32 = 1;

/// User-space dynamic-loader registration for one already mapped Wine ELF
/// module. The kernel validates the table and publishes only its identity;
/// relocation, TLS, constructors, and loader lifetime stay in user space.
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct NtWineUnixlibRegistration {
    pub name: UserPtr<u8>,
    pub name_len: u32,
    pub _name_padding: u32,
    pub module_base: u64,
    pub module_end: u64,
    pub table: UserPtr<u64>,
    pub entry_count: u32,
    pub _table_padding: u32,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unixlib_registration_is_a_fixed_x86_64_layout() {
        assert_eq!(core::mem::size_of::<NtWineUnixlibRegistration>(), 48);
        assert_eq!(core::mem::align_of::<NtWineUnixlibRegistration>(), 8);
    }
}
