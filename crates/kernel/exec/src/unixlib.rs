//! Wine Unix-call table publication. The process's own dynamic loader maps
//! every Unix library (`31y§2`); the kernel only records the table identity
//! and callable bounds of tables it is asked to serve.

use vmm::AddressSpace;

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct MappedUnixlib {
    pub base: u64,
    pub end: u64,
}

/// Register one callable table inside `image`. `table_offset` is relative to
/// `image.base`; `entries` and `executable_ranges` are validated by the
/// address-space registry. # C: O(entry_count)
pub fn register_callable_table(as_: &AddressSpace, image: MappedUnixlib, table_offset: u64,
    entries: &[u64], executable_ranges: &[(u64, u64)]) -> Result<crate::elf_modules::ElfUnixlibDescriptor,
    crate::elf_modules::UnixlibRegistrationError>
{
    let table_address = image.base.checked_add(table_offset)
        .ok_or(crate::elf_modules::UnixlibRegistrationError::ArithmeticOverflow)?;
    let descriptor = crate::elf_modules::ElfUnixlibDescriptor {
        name: alloc::vec::Vec::new(),
        table_address, entry_count: entries.len() as u64, module_base: image.base, module_end: image.end,
        entries: entries.to_vec(),
        executable_ranges: executable_ranges.to_vec(),
    };
    crate::elf_modules::register_unixlib_table(as_, descriptor.clone())?;
    Ok(descriptor)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    #[test]
    fn callable_table_registration_uses_loaded_image_bounds() {
        let as_ = AddressSpace::new(0x7_2500).unwrap();
        let image = MappedUnixlib { base: 0x40_000, end: 0x41_000 };
        let entries = (0..8).map(|index| image.base + 0x100 + index * 8).collect::<Vec<_>>();
        let executable = [(image.base + 0x100, image.end)];
        let descriptor = register_callable_table(&as_, image, 0x800, &entries, &executable).unwrap();
        assert_eq!(descriptor.table_address, 0x40_800);
        assert_eq!(crate::elf_modules::unixlib_descriptor(as_.root_pa()), Some(descriptor.clone()));
        assert_eq!(register_callable_table(&as_, image, 0x800, &entries, &executable), Ok(descriptor));
        crate::elf_modules::clear(as_.root_pa());
    }

    #[test]
    fn callable_table_registration_rejects_outside_and_overflow_ranges() {
        let as_ = AddressSpace::new(0x7_2600).unwrap();
        let image = MappedUnixlib { base: 0x50_000, end: 0x51_000 };
        assert_eq!(register_callable_table(&as_, image, 0x1000, &[0x5010], &[(0x5010, 0x5100)]),
            Err(crate::elf_modules::UnixlibRegistrationError::InvalidRange));
        assert_eq!(register_callable_table(&as_, image, u64::MAX - image.base + 1, &[0x5010], &[(0x5010, 0x5100)]),
            Err(crate::elf_modules::UnixlibRegistrationError::ArithmeticOverflow));
        crate::elf_modules::clear(as_.root_pa());
    }

    #[test]
    fn callable_table_registration_rejects_conflicting_reuse_of_one_identity() {
        let as_ = AddressSpace::new(0x7_2700).unwrap();
        let image = MappedUnixlib { base: 0x60_000, end: 0x61_000 };
        let entries = (0..8).map(|index| image.base + 0x100 + index * 8).collect::<Vec<_>>();
        let executable = [(image.base + 0x100, image.end)];
        let _ = register_callable_table(&as_, image, 0x200, &entries, &executable).unwrap();
        let conflicting = alloc::vec![image.base + 0x200; 8];
        assert_eq!(register_callable_table(&as_, image, 0x200, &conflicting, &executable),
            Err(crate::elf_modules::UnixlibRegistrationError::AlreadyRegistered));
        crate::elf_modules::clear(as_.root_pa());
    }
}
