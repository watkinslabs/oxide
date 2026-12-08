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
impl PartialEq for ImageFile { fn eq(&self, other: &Self) -> bool { vfs::FileRef::ptr_eq(&self.0, &other.0) } }
impl Eq for ImageFile {}
impl core::fmt::Debug for ImageFile {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result { f.write_str("ImageFile") }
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

/// One address space's PE images, which of them is the system runtime
/// (ntdll) the kernel enters user mode through, and the image information
/// of the process's main image as its section described it at its view.
#[derive(Default)]
struct Space { modules: Vec<PeRuntimeModule>, runtime: Option<u64>, image: Option<pe::ImageInformation> }

static MODULES: Spinlock<BTreeMap<u64, Space>, Modules> = Spinlock::new(BTreeMap::new());

/// Record the start images of an address space; `runtime` is the base of the
/// system runtime among them. The kernel resolves its user-mode entry points
/// (exception, callback dispatchers) from this record, never from the
/// loader's user-writable lists, which do not exist before the runtime's own
/// initialization builds them.
/// # C: O(N_modules)
pub fn register(as_: &AddressSpace, modules: &[PeRuntimeModule], runtime: u64) {
    let runtime = modules.iter().any(|module| module.base == runtime).then_some(runtime);
    MODULES.lock().insert(as_.root_pa(), Space { modules: modules.to_vec(), runtime, image: None });
}

/// Record the main image's information, rebased onto its view, for the
/// process image queries: what the image section reported when the process
/// started, never a re-read of headers the process may since have rewritten
/// (an IL-only image's runtime converts them in place). # C: O(1)
pub fn set_process_image(as_: &AddressSpace, info: pe::ImageInformation) {
    MODULES.lock().entry(as_.root_pa()).or_default().image = Some(info);
}

/// The main image's recorded information. # C: O(1) plus the lock
pub fn process_image(root: u64) -> Option<pe::ImageInformation> {
    MODULES.lock().get(&root).and_then(|space| space.image)
}

/// Append one dynamically mapped PE to the address-space runtime metadata.
/// # C: O(N_modules)
pub fn append(as_: &AddressSpace, module: PeRuntimeModule) {
    MODULES.lock().entry(as_.root_pa()).or_default().modules.push(module);
}

/// Borrow the address space's PE image records in place.
///
/// The routing decision runs on every syscall of an NT process, so it reads
/// the records under the registry lock rather than copying them out.
/// # C: O(f) plus the lock
pub fn with_modules<R>(root: u64, f: impl FnOnce(&[PeRuntimeModule]) -> R) -> R {
    let modules = MODULES.lock();
    match modules.get(&root) { Some(space) => f(&space.modules), None => f(&[]) }
}

/// Base and size of the address space's system runtime image.
/// # C: O(N_modules)
pub fn runtime(root: u64) -> Option<(u64, u32)> {
    let modules = MODULES.lock();
    let space = modules.get(&root)?;
    let base = space.runtime?;
    space.modules.iter().find(|module| module.base == base).map(|module| (base, module.size))
}

/// Retire one image record when its view is unmapped. A stale extent would
/// keep claiming an address range a later mapping owns.
/// # C: O(N_modules)
pub fn unregister(root: u64, base: u64) {
    let mut modules = MODULES.lock();
    if let Some(space) = modules.get_mut(&root) {
        space.modules.retain(|module| module.base != base);
        if space.runtime == Some(base) { space.runtime = None; }
        if space.modules.is_empty() { modules.remove(&root); }
    }
}

pub fn find(root: u64, pc: u64) -> Option<PeRuntimeModule> {
    MODULES.lock().get(&root).and_then(|space| space.modules.iter().find(|module| pc >= module.base && pc - module.base < module.size as u64).cloned())
}

/// Return the mapped RUNTIME_FUNCTION address covering `pc`. # C: O(N_modules + N_functions)
pub fn find_exception(root: u64, pc: u64) -> Option<u64> {
    let modules = MODULES.lock();
    let module = modules.get(&root)?.modules.iter().find(|module| pc >= module.base && pc - module.base < module.size as u64)?;
    let exception_end = module.exception_rva.checked_add(module.exception_size)?;
    if exception_end > module.size || module.exception_size % 12 != 0 { return None; }
    let rva = u32::try_from(pc.checked_sub(module.base)?).ok()?;
    let index = module.exception_functions.iter().position(|function|
        runtime_function_valid(function.begin_rva, function.end_rva, function.unwind_rva, module.size)
            && rva >= function.begin_rva && rva < function.end_rva)?;
    module.base.checked_add(module.exception_rva as u64)?.checked_add((index as u64).checked_mul(12)?)
}



pub fn clear(root: u64) { MODULES.lock().remove(&root); }

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_finds_module_by_pc_and_preserves_exception_directory() {
        let as_ = AddressSpace::new(0x8_0000).unwrap();
        let modules = [PeRuntimeModule { base: 0x1400_0000, size: 0x9000, exception_rva: 0x3000, exception_size: 0x60, exception_functions: alloc::vec![RuntimeFunction { begin_rva: 0x1000, end_rva: 0x1050, unwind_rva: 0x2000 }], file: None }];
        register(&as_, &modules, 0);
        assert_eq!(find(as_.root_pa(), 0x1400_1000), Some(modules[0].clone()));
        assert_eq!(find_exception(as_.root_pa(), 0x1400_1020), Some(0x1400_3000));
        assert_eq!(find_exception(as_.root_pa(), 0x1400_1050), None);
        assert_eq!(find(as_.root_pa(), 0x1400_9000), None);
        clear(as_.root_pa());
        assert_eq!(find(as_.root_pa(), 0x1400_1000), None);
    }

    /// The process image record survives until the address space's records
    /// go, and a later registration (an exec) starts without one.
    #[test]
    fn the_process_image_record_is_the_one_published_for_the_space() {
        let as_ = AddressSpace::new(0x9_0000).unwrap();
        let blob = pe::fixture::il_only_image(pe::fixture::COMIMAGE_FLAGS_ILONLY);
        let info = pe::image_information(&pe::parse(&blob).unwrap(), blob.len() as u64).unwrap().at_base(0x50_0000, 0x2040);
        register(&as_, &[PeRuntimeModule { base: 0x50_0000, size: 0x4000, exception_rva: 0, exception_size: 0, exception_functions: Vec::new(), file: None }], 0);
        assert_eq!(process_image(as_.root_pa()), None);
        set_process_image(&as_, info);
        assert_eq!(process_image(as_.root_pa()), Some(info));
        assert_eq!(process_image(as_.root_pa()).unwrap().transfer_address, 0x50_2040);
        register(&as_, &[], 0);
        assert_eq!(process_image(as_.root_pa()), None);
        clear(as_.root_pa());
    }

    #[test]
    fn borrowed_records_describe_the_registered_images() {
        let as_ = AddressSpace::new(0xc_0000).unwrap();
        assert_eq!(with_modules(as_.root_pa(), |modules| modules.len()), 0);
        let modules = [
            PeRuntimeModule { base: 0x1_4000_0000, size: 0x2000, exception_rva: 0, exception_size: 0, exception_functions: alloc::vec::Vec::new(), file: None },
            PeRuntimeModule { base: 0x7_bc00_0000, size: 0x8000, exception_rva: 0, exception_size: 0, exception_functions: alloc::vec::Vec::new(), file: None },
        ];
        register(&as_, &modules, 0);
        assert_eq!(with_modules(as_.root_pa(), |m| m.iter().map(|m| (m.base, m.size)).collect::<alloc::vec::Vec<_>>()),
            alloc::vec![(0x1_4000_0000, 0x2000), (0x7_bc00_0000, 0x8000)]);
        clear(as_.root_pa());
    }

    #[test]
    fn the_system_runtime_is_the_registered_runtime_image_until_unmapped() {
        let as_ = AddressSpace::new(0xe_0000).unwrap();
        let image = |base, size| PeRuntimeModule { base, size, exception_rva: 0, exception_size: 0, exception_functions: alloc::vec::Vec::new(), file: None };
        register(&as_, &[image(0x1_4000_0000, 0x2000), image(0x7_bc00_0000, 0x8000)], 0x7_bc00_0000);
        assert_eq!(runtime(as_.root_pa()), Some((0x7_bc00_0000, 0x8000)));
        // A base naming no registered image designates nothing.
        register(&as_, &[image(0x1_4000_0000, 0x2000)], 0x7_bc00_0000);
        assert_eq!(runtime(as_.root_pa()), None);
        register(&as_, &[image(0x1_4000_0000, 0x2000), image(0x7_bc00_0000, 0x8000)], 0x7_bc00_0000);
        unregister(as_.root_pa(), 0x7_bc00_0000);
        assert_eq!(runtime(as_.root_pa()), None);
        clear(as_.root_pa());
    }

    #[test]
    fn an_unregistered_image_stops_covering_its_range() {
        let as_ = AddressSpace::new(0xd_0000).unwrap();
        register(&as_, &[
            PeRuntimeModule { base: 0x1_4000_0000, size: 0x2000, exception_rva: 0, exception_size: 0, exception_functions: alloc::vec::Vec::new(), file: None },
            PeRuntimeModule { base: 0x7_bc00_0000, size: 0x8000, exception_rva: 0, exception_size: 0, exception_functions: alloc::vec::Vec::new(), file: None },
        ], 0);
        unregister(as_.root_pa(), 0x1_4000_0000);
        assert!(find(as_.root_pa(), 0x1_4000_0100).is_none());
        assert!(find(as_.root_pa(), 0x7_bc00_0100).is_some());
        unregister(as_.root_pa(), 0x7_bc00_0000);
        assert_eq!(with_modules(as_.root_pa(), |m| m.len()), 0);
        clear(as_.root_pa());
    }

    #[test]
    fn exception_lookup_positive_control_rejects_uncovered_code() {
        let as_ = AddressSpace::new(0xa_0000).unwrap();
        register(&as_, &[PeRuntimeModule { base: 0x1500_0000, size: 0x4000, exception_rva: 0x2000, exception_size: 12, exception_functions: alloc::vec![RuntimeFunction { begin_rva: 0x100, end_rva: 0x180, unwind_rva: 0x300 }], file: None }], 0);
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
        }], 0);
        assert_eq!(find_exception(as_.root_pa(), 0x1600_0120), None);
        clear(as_.root_pa());
    }

    #[test]
    fn exception_lookup_rejects_directory_outside_mapped_image() {
        let as_ = AddressSpace::new(0xc_0000).unwrap();
        register(&as_, &[PeRuntimeModule {
            base: 0x1700_0000, size: 0x2000, exception_rva: 0x1ff8, exception_size: 12,
            exception_functions: alloc::vec![RuntimeFunction { begin_rva: 0x100, end_rva: 0x180, unwind_rva: 0x400 }], file: None,
        }], 0);
        assert_eq!(find_exception(as_.root_pa(), 0x1700_0120), None);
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
