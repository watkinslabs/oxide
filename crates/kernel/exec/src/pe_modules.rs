use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use pe::RuntimeFunction;
use sync::{Modules, Spinlock};
use vmm::AddressSpace;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PeRuntimeModule {
    pub base: u64,
    pub size: u32,
    pub exception_rva: u32,
    pub exception_size: u32,
    pub exception_functions: Vec<RuntimeFunction>,
    /// The file the image was read from: a debug event for this image hands
    /// the debugger a new handle to it. `None` for an image with no file.
    pub file: Option<ImageFile>,
}

/// An open file an image was read from. Two records name the same file only
/// when they hold the same open description.
#[derive(Clone)]
pub struct ImageFile(pub vfs::FileRef);
impl PartialEq for ImageFile { fn eq(&self, other: &Self) -> bool { alloc::sync::Arc::ptr_eq(&self.0, &other.0) } }
impl Eq for ImageFile {}
impl core::fmt::Debug for ImageFile {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result { f.write_str("ImageFile") }
}

/// Runtime metadata prepared before a loader transaction publishes process state.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PeRuntimeRegistration {
    pub module: PeRuntimeModule,
    pub export_rvas: Option<Vec<u32>>,
}

/// Parse every mapped catalog image before PEB publication or module refs change.
/// # C: O(N_modules * (PE metadata + export table))
pub fn prepare_registrations<'a>(loaded: &[super::pe_loader::PeLoadedModule<'a>], owned: &[pe::OwnedModule]) -> Result<Vec<PeRuntimeRegistration>, pe::Error> {
    if loaded.len() != owned.len() || loaded.is_empty() { return Err(pe::Error::Einval); }
    loaded.iter().zip(owned).map(|(loaded, owned)| {
        let parsed = pe::parse(&owned.blob)?;
        Ok(PeRuntimeRegistration {
            module: PeRuntimeModule {
                base: loaded.image.base,
                size: loaded.image.size,
                exception_rva: loaded.image.exception_directory.0,
                exception_size: loaded.image.exception_directory.1,
                exception_functions: parsed.exception_functions()?,
                file: None,
            },
            export_rvas: parsed.export_rvas()?,
        })
    }).collect()
}

/// Validate one PE32+ runtime-function record against its mapped image. # C: O(1)
pub fn runtime_function_valid(begin: u32, end: u32, unwind_data: u32, image_size: u32) -> bool {
    if begin >= end || end > image_size { return false; }
    let target = unwind_data & !1;
    if target & 3 != 0 { return false; }
    if unwind_data & 1 != 0 {
        target.checked_add(12).map_or(false, |last| last <= image_size)
    } else {
        target.checked_add(4).map_or(false, |last| last <= image_size)
    }
}

static MODULES: Spinlock<BTreeMap<u64, Vec<PeRuntimeModule>>, Modules> = Spinlock::new(BTreeMap::new());
static EXPORTS: Spinlock<BTreeMap<u64, BTreeMap<u64, Vec<u32>>>, Modules> = Spinlock::new(BTreeMap::new());

pub fn register(as_: &AddressSpace, modules: &[PeRuntimeModule]) {
    MODULES.lock().insert(as_.root_pa(), modules.to_vec());
}

/// Append one dynamically mapped PE to the address-space runtime metadata.
/// # C: O(N_modules)
pub fn append(as_: &AddressSpace, module: PeRuntimeModule) {
    MODULES.lock().entry(as_.root_pa()).or_default().push(module);
}

/// Borrow the address space's PE image records in place.
///
/// The routing decision runs on every syscall of an NT process, so it reads
/// the records under the registry lock rather than copying them out.
/// # C: O(f) plus the lock
pub fn with_modules<R>(root: u64, f: impl FnOnce(&[PeRuntimeModule]) -> R) -> R {
    let modules = MODULES.lock();
    match modules.get(&root) { Some(list) => f(list), None => f(&[]) }
}

/// Retire one image record when its view is unmapped. A stale extent would
/// keep claiming an address range a later mapping owns.
/// # C: O(N_modules)
pub fn unregister(root: u64, base: u64) {
    let mut modules = MODULES.lock();
    if let Some(list) = modules.get_mut(&root) {
        list.retain(|module| module.base != base);
        if list.is_empty() { modules.remove(&root); }
    }
    if let Some(exports) = EXPORTS.lock().get_mut(&root) { exports.remove(&base); }
}

pub fn find(root: u64, pc: u64) -> Option<PeRuntimeModule> {
    MODULES.lock().get(&root).and_then(|modules| modules.iter().find(|module| pc >= module.base && pc - module.base < module.size as u64).cloned())
}

/// Return the mapped RUNTIME_FUNCTION address covering `pc`. # C: O(N_modules + N_functions)
pub fn find_exception(root: u64, pc: u64) -> Option<u64> {
    let modules = MODULES.lock();
    let module = modules.get(&root)?.iter().find(|module| pc >= module.base && pc - module.base < module.size as u64)?;
    let exception_end = module.exception_rva.checked_add(module.exception_size)?;
    if exception_end > module.size || module.exception_size % 12 != 0 { return None; }
    let rva = u32::try_from(pc.checked_sub(module.base)?).ok()?;
    let index = module.exception_functions.iter().position(|function|
        runtime_function_valid(function.begin_rva, function.end_rva, function.unwind_rva, module.size)
            && rva >= function.begin_rva && rva < function.end_rva)?;
    module.base.checked_add(module.exception_rva as u64)?.checked_add((index as u64).checked_mul(12)?)
}

pub fn register_exports(as_: &AddressSpace, base: u64, rvas: Vec<u32>) {
    EXPORTS.lock().entry(as_.root_pa()).or_default().insert(base, rvas);
}

pub fn original_export(root: u64, base: u64, index: u32) -> Option<u64> {
    let rva = EXPORTS.lock().get(&root)?.get(&base)?.get(index as usize).copied()?;
    (rva != 0).then(|| base.checked_add(rva as u64)).flatten()
}

pub fn clear(root: u64) { MODULES.lock().remove(&root); EXPORTS.lock().remove(&root); }

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_finds_module_by_pc_and_preserves_exception_directory() {
        let as_ = AddressSpace::new(0x8_0000).unwrap();
        let modules = [PeRuntimeModule { base: 0x1400_0000, size: 0x9000, exception_rva: 0x3000, exception_size: 0x60, exception_functions: alloc::vec![RuntimeFunction { begin_rva: 0x1000, end_rva: 0x1050, unwind_rva: 0x2000 }], file: None }];
        register(&as_, &modules);
        assert_eq!(find(as_.root_pa(), 0x1400_1000), Some(modules[0].clone()));
        assert_eq!(find_exception(as_.root_pa(), 0x1400_1020), Some(0x1400_3000));
        assert_eq!(find_exception(as_.root_pa(), 0x1400_1050), None);
        assert_eq!(find(as_.root_pa(), 0x1400_9000), None);
        clear(as_.root_pa());
        assert_eq!(find(as_.root_pa(), 0x1400_1000), None);
    }

    #[test]
    fn borrowed_records_describe_the_registered_images() {
        let as_ = AddressSpace::new(0xc_0000).unwrap();
        assert_eq!(with_modules(as_.root_pa(), |modules| modules.len()), 0);
        let modules = [
            PeRuntimeModule { base: 0x1_4000_0000, size: 0x2000, exception_rva: 0, exception_size: 0, exception_functions: alloc::vec::Vec::new(), file: None },
            PeRuntimeModule { base: 0x7_bc00_0000, size: 0x8000, exception_rva: 0, exception_size: 0, exception_functions: alloc::vec::Vec::new(), file: None },
        ];
        register(&as_, &modules);
        assert_eq!(with_modules(as_.root_pa(), |m| m.iter().map(|m| (m.base, m.size)).collect::<alloc::vec::Vec<_>>()),
            alloc::vec![(0x1_4000_0000, 0x2000), (0x7_bc00_0000, 0x8000)]);
        clear(as_.root_pa());
    }

    #[test]
    fn an_unregistered_image_stops_covering_its_range() {
        let as_ = AddressSpace::new(0xd_0000).unwrap();
        register(&as_, &[
            PeRuntimeModule { base: 0x1_4000_0000, size: 0x2000, exception_rva: 0, exception_size: 0, exception_functions: alloc::vec::Vec::new(), file: None },
            PeRuntimeModule { base: 0x7_bc00_0000, size: 0x8000, exception_rva: 0, exception_size: 0, exception_functions: alloc::vec::Vec::new(), file: None },
        ]);
        register_exports(&as_, 0x1_4000_0000, alloc::vec![0x100]);
        unregister(as_.root_pa(), 0x1_4000_0000);
        assert!(find(as_.root_pa(), 0x1_4000_0100).is_none());
        assert!(find(as_.root_pa(), 0x7_bc00_0100).is_some());
        assert_eq!(original_export(as_.root_pa(), 0x1_4000_0000, 0), None);
        unregister(as_.root_pa(), 0x7_bc00_0000);
        assert_eq!(with_modules(as_.root_pa(), |m| m.len()), 0);
        clear(as_.root_pa());
    }

    #[test]
    fn exception_lookup_positive_control_rejects_uncovered_code() {
        let as_ = AddressSpace::new(0xa_0000).unwrap();
        register(&as_, &[PeRuntimeModule { base: 0x1500_0000, size: 0x4000, exception_rva: 0x2000, exception_size: 12, exception_functions: alloc::vec![RuntimeFunction { begin_rva: 0x100, end_rva: 0x180, unwind_rva: 0x300 }], file: None }]);
        assert_eq!(find_exception(as_.root_pa(), 0x1500_0100), Some(0x1500_2000));
        assert_eq!(find_exception(as_.root_pa(), 0x1500_0180), None);
        clear(as_.root_pa());
    }

    #[test]
    fn exception_lookup_rejects_invalid_runtime_function_from_canonical_state() {
        let as_ = AddressSpace::new(0xb_0000).unwrap();
        register(&as_, &[PeRuntimeModule {
            base: 0x1600_0000, size: 0x4000, exception_rva: 0x2000, exception_size: 12,
            exception_functions: alloc::vec![RuntimeFunction { begin_rva: 0x100, end_rva: 0x180, unwind_rva: 0x4001 }], file: None,
        }]);
        assert_eq!(find_exception(as_.root_pa(), 0x1600_0120), None);
        clear(as_.root_pa());
    }

    #[test]
    fn exception_lookup_rejects_directory_outside_mapped_image() {
        let as_ = AddressSpace::new(0xc_0000).unwrap();
        register(&as_, &[PeRuntimeModule {
            base: 0x1700_0000, size: 0x2000, exception_rva: 0x1ff8, exception_size: 12,
            exception_functions: alloc::vec![RuntimeFunction { begin_rva: 0x100, end_rva: 0x180, unwind_rva: 0x400 }], file: None,
        }]);
        assert_eq!(find_exception(as_.root_pa(), 0x1700_0120), None);
        clear(as_.root_pa());
    }

    #[test]
    fn export_snapshot_returns_original_eat_rva_by_ordinal_index() {
        let as_ = AddressSpace::new(0x9_0000).unwrap();
        register_exports(&as_, 0x1800_0000, alloc::vec![0x19c90, 0x6fcc]);
        assert_eq!(original_export(as_.root_pa(), 0x1800_0000, 0), Some(0x1801_9c90));
        assert_eq!(original_export(as_.root_pa(), 0x1800_0000, 1), Some(0x1800_6fcc));
        assert_eq!(original_export(as_.root_pa(), 0x1800_0000, 2), None);
        clear(as_.root_pa());
    }

    #[test]
    fn runtime_function_validation_rejects_ranges_and_unwind_targets_outside_image() {
        assert!(runtime_function_valid(0x100, 0x180, 0x200, 0x1000));
        assert!(!runtime_function_valid(0x180, 0x180, 0x200, 0x1000));
        assert!(!runtime_function_valid(0x100, 0x1001, 0x200, 0x1000));
        assert!(!runtime_function_valid(0x100, 0x180, 0x1001, 0x1000));
        assert!(!runtime_function_valid(0x100, 0x180, 0xffd, 0x1000));
        assert!(runtime_function_valid(0x100, 0x180, 0x3fd, 0x1000));
    }
}
