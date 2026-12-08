#[path = "pe_loader/nt_support.rs"]
pub mod nt_support;
use crate::process_env; use hal::UserVirtAddr; use pe; use vmm::{AddressSpace, VmaProt};
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct PeLoadedImage {
    pub base: u64,
    pub preferred_base: u64,
    pub entry: UserVirtAddr,
    pub size: u32,
    pub exception_directory: (u32, u32),
    pub tls_directory: (u32, u32),
}
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct PeEntryState {
    pub rip: UserVirtAddr,
    pub rsp: UserVirtAddr,
    /// First argument register at entry. Zero for an image entered directly;
    /// the loader handover passes the startup context here.
    pub rcx: u64,
    pub gs_base: UserVirtAddr,
    pub personality: ExecutionPersonality,
}
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum ExecutionPersonality { Linux, Nt }
#[derive(Debug)]
pub struct PeProcess {
    pub image: PeLoadedImage,
    pub environment: process_env::NtProcessEnvironment,
    pub entry: PeEntryState,
    pub startup: crate::pe_startup::PeStartupTransaction,
    /// The runtime module's thread-start entries; every created thread enters
    /// through them. Only a runtime handover records them.
    pub thread_start: Option<pe::nt_context::RuntimeThreadStart>,
    /// The initial thread's startup record, which the launch path writes into
    /// its stack before the thread runs. Only a runtime handover has one.
    pub startup_record: Option<crate::pe_runtime_loader::startup_stack::StartupRecord>,
}
pub(crate) fn executable_entry(as_: &AddressSpace, entry: UserVirtAddr) -> bool {
    as_.find_vma(entry).is_some_and(|vma| vma.prot.contains(VmaProt::EXEC))
}

pub fn initial_entry_state(image: &PeLoadedImage, stack_top: u64) -> Result<PeEntryState, pe::Error> {
    // A direct image entry has no caller-generated return address. Reserve
    // its slot anyway so the image observes the Windows x64 callee-entry
    // alignment and its 32-byte home area remains above RSP.
    let rsp = stack_top.checked_sub(process_env::X64_SHADOW_SPACE + process_env::X64_RETURN_SLOT).ok_or(pe::Error::Einval)?;
    let rsp = (rsp & !0xf) | 8;
    Ok(PeEntryState { rip: image.entry, rsp: UserVirtAddr::new(rsp).ok_or(pe::Error::Einval)?, rcx: 0, gs_base: UserVirtAddr::new(0).ok_or(pe::Error::Einval)?, personality: ExecutionPersonality::Nt })
}
pub fn initial_entry_state_with_environment(image: &PeLoadedImage, stack_top: u64, env: &process_env::NtProcessEnvironment) -> Result<PeEntryState, pe::Error> {
    let mut state = initial_entry_state(image, stack_top)?;
    state.gs_base = env.teb;
    Ok(state)
}

/// Validate the image-owned addresses consumed by the initial TLS setup.
/// Callback-array contents are checked separately by `tls_callback_rvas`.
/// `AddressOfIndex` is a loader write target, so admitting it outside the
/// image would make a later process-attach mutation target unrelated memory.
pub(crate) fn validate_tls_directory(image: &pe::Image<'_>) -> Result<(), pe::Error> {
    let Some(tls) = image.tls()? else { return Ok(()); };
    let image_base = image.image_base;
    let image_size = image.size_of_image as u64;
    let to_rva = |address: u64| address.checked_sub(image_base).ok_or(pe::Error::Einval);
    let in_image = |rva: u64, bytes: u64| {
        rva.checked_add(bytes).map_or(false, |end| end <= image_size)
    };
    if (tls.start_raw == 0) != (tls.end_raw == 0) { return Err(pe::Error::Einval); }
    let (start, end) = if tls.start_raw == 0 { (0, 0) } else {
        (to_rva(tls.start_raw)?, to_rva(tls.end_raw)?)
    };
    if start > end || !in_image(start, end - start) { return Err(pe::Error::Einval); }
    if tls.index != 0 {
        let index = to_rva(tls.index)?;
        if !in_image(index, core::mem::size_of::<u32>() as u64) { return Err(pe::Error::Einval); }
    }
    let _ = (tls.zero_fill as u64).checked_add(end - start).ok_or(pe::Error::Einval)?;
    Ok(())
}
#[cfg(test)] #[path = "tests/pe_loader.rs"] mod tests;
