//! Pure CLIENT_ID and process-handle access decisions for the NT adapter.

/// Native thread-stack reservation floor and allocation granularity. Wine's
/// 64-bit NT path applies both before creating the thread's TEB.
pub const NT_THREAD_MIN_STACK: u64 = 1 << 20;
pub const NT_THREAD_MAX_STACK: u64 = 64 << 20;
pub const NT_THREAD_STACK_GRANULARITY: u64 = 64 << 10;
/// The runtime's startup thunk scrubs this much stack below its context.
/// Keep those pages committed even when the caller requested a smaller NT
/// initial commit; the TEB still reports the caller's requested extent.
pub const NT_THREAD_START_COMMIT: u64 = 0x11_000;

/// The process image's stack header fields (`SizeOfStackReserve`,
/// `SizeOfStackCommit`): what a thread creation that names no size gets.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct ImageStack { pub reserve: u64, pub commit: u64 }

/// The two extents a native thread stack carries: the whole reservation and
/// the initially committed high end of it.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct ThreadStack { pub reserve: u64, pub commit: u64 }

/// Normalize an NtCreateThreadEx stack request before mapping it: a zero
/// reservation or commit takes the process image's header value, the larger
/// of the two is reserved, raised to the floor and rounded to the allocation
/// granularity. # C: O(1)
#[cfg(any(target_arch = "x86_64", test))]
pub fn thread_stack_size(reserve: u64, commit: u64, image: ImageStack) -> Option<u64> {
    thread_stack_layout(reserve, commit, image).map(|stack| stack.reserve)
}

/// Normalize a thread stack request while retaining the initial commit. The
/// native stack starts with at least two pages committed, and its reservation
/// is rounded to the allocation granularity.
pub fn thread_stack_layout(reserve: u64, commit: u64, image: ImageStack) -> Option<ThreadStack> {
    let reserve = if reserve == 0 { image.reserve } else { reserve };
    let commit = if commit == 0 { image.commit } else { commit };
    let commit = commit.max(0x2000).checked_add(0xfff)? & !0xfff;
    let size = reserve.max(commit).max(NT_THREAD_MIN_STACK);
    let rounded = size.checked_add(NT_THREAD_STACK_GRANULARITY - 1)?
        & !(NT_THREAD_STACK_GRANULARITY - 1);
    (rounded <= NT_THREAD_MAX_STACK).then_some(ThreadStack { reserve: rounded, commit })
}

/// COFF machine of the one architecture this system runs.
#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
pub const IMAGE_FILE_MACHINE_AMD64: u16 = 0x8664;

/// Whether a PE image names a machine this system has no subsystem for
/// (there is no 32-bit layer): process creation answers such an image with
/// `STATUS_INVALID_IMAGE_FORMAT`. The one exemption is a native-ready image
/// (PE32 IL-only code without a 32-bit requirement, `pe::image_info`): it
/// starts as a 64-bit process whose runtime converts its headers and enters
/// through the managed runtime. Anything that is not a PE header is left to
/// the image loader. # C: O(N_sections)
#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
pub fn foreign_machine(blob: &[u8]) -> bool {
    const E_LFANEW: usize = 0x3c;
    const PE_SIGNATURE: &[u8] = b"PE\0\0";
    let read = |at: usize, len: usize| blob.get(at..at.checked_add(len)?);
    let Some(pe) = read(E_LFANEW, 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize) else { return false };
    if !blob.starts_with(b"MZ") || read(pe, 4) != Some(PE_SIGNATURE) { return false; }
    let foreign = read(pe + 4, 2).is_some_and(|b| u16::from_le_bytes([b[0], b[1]]) != IMAGE_FILE_MACHINE_AMD64);
    foreign && !pe::parse(blob).and_then(|image| pe::image_information(&image, blob.len() as u64)).is_ok_and(|info| info.native_ready())
}

/// Validate the process-scoped CLIENT_ID shape used by NtOpenProcess. The
/// process service selects by `UniqueProcess`; a nonzero `UniqueThread` is
/// carried by Wine and does not narrow the process open. # C: O(1)
pub fn valid_process_client_id(process_id: u64, thread_id: u64) -> bool {
    process_id != 0 && process_id <= u32::MAX as u64 && thread_id <= u32::MAX as u64
}

/// Validate an `NtOpenThread` CLIENT_ID: a non-zero thread id; the process
/// id may be zero (`OpenThread` passes none). # C: O(1)
pub fn valid_thread_client_id(process_id: u64, thread_id: u64) -> bool {
    process_id <= u32::MAX as u64 && thread_id != 0 && thread_id <= u32::MAX as u64
}

/// Match a thread's owning process against a native `CLIENT_ID`. # C: O(1)
pub fn thread_belongs_to_process(process_id: u64, task_process_id: u32) -> bool {
    process_id != 0 && process_id <= u32::MAX as u64 && process_id as u32 == task_process_id
}

/// Map a process or thread open's request as any open
/// (`nt_access::checked_access`: nothing asked is `STATUS_ACCESS_DENIED`,
/// the maximum allowed is every right the object's descriptor allows, other
/// bits are kept). No right is added that was not asked: a wait needs
/// `SYNCHRONIZE` asked for by name or by a generic right. # C: O(aces * groups)
pub fn process_granted_access(desired: u32, access: &crate::nt_access::ObjectAccess,
                              sd: Option<&ntsec::Descriptor>, subject: &dyn Fn() -> ntsec::Subject) -> Result<u32, u64> {
    crate::nt_access::checked_access(access, desired, sd, subject)
}

/// Resolve the identity an `NtOpenThread` CLIENT_ID names: the thread id
/// alone selects the thread, as the reference server ignores the process id;
/// a non-zero process id must still own the thread. # C: O(1)
pub fn thread_open_matches(process_id: u64, task_process_id: u32) -> bool {
    process_id == 0 || thread_belongs_to_process(process_id, task_process_id)
}

/// Identify a process-handle termination that must target another process
/// group rather than dispatching the caller's own exit path. # C: O(1)
pub const fn terminates_external_process(current_tgid: u32, target_tgid: u32) -> bool {
    current_tgid != target_tgid
}

/// Handle 0 to `NtTerminateProcess` names the caller's own process with the
/// caller spared: every other thread is killed and the call returns, so the
/// caller can run process-detach alone before it exits. The handle is
/// compared as the 32-bit server handle. # C: O(1)
pub const fn terminates_other_threads_only(raw: u64) -> bool { raw as u32 == 0 }

/// Threads a handle-0 termination kills: every member but the caller.
/// # C: O(N)
pub fn threads_to_kill(members: &[u32], caller: u32) -> impl Iterator<Item = u32> + '_ {
    members.iter().copied().filter(move |&tid| tid != caller)
}

/// The `NtCurrentProcess()` pseudo-handle.
pub const CURRENT_PROCESS_HANDLE: u64 = u64::MAX;
/// A process handle whose process has no address space left.
pub const STATUS_PROCESS_IS_TERMINATING: u64 = 0xc000_010a;

/// Right a virtual-memory service needs on its process handle: a query
/// needs the limited query right; allocate, free, protect, flush, lock,
/// unlock and section map/unmap need VM operation. # C: O(1)
pub const fn memory_service_access(query: bool) -> u32 {
    if query { crate::nt_access::PROCESS_QUERY_LIMITED_INFORMATION } else { crate::nt_access::PROCESS_VM_OPERATION }
}

/// Select the address space one NT virtual-memory service operates on. The
/// pseudo-handle and a handle naming the caller's own process select the
/// caller's; any other process handle selects that process's, and one whose
/// address space is gone is terminating. `lookup` resolves a table handle,
/// with the service's right, to its process id and address space or to the
/// handle's own failure status (an invalid, wrong-type or under-privileged
/// handle reports that, never an invalid parameter). # C: O(1) + `lookup`
pub fn memory_target<T>(raw: u64, caller_process: u32, caller: T,
                        lookup: impl FnOnce(u64) -> Result<(u32, Option<T>), u64>) -> Result<T, u64> {
    if raw == CURRENT_PROCESS_HANDLE { return Ok(caller); }
    let (process, space) = lookup(raw)?;
    if process == caller_process { return Ok(caller); }
    space.ok_or(STATUS_PROCESS_IS_TERMINATING)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn nobody() -> ntsec::Subject { ntsec::Subject::from_unix(1000, 1000, &[]) }

    #[test]
    fn process_client_id_requires_a_process_identity() {
        assert!(valid_process_client_id(41, 0));
        assert!(valid_process_client_id(41, 7));
        assert!(!valid_process_client_id(0, 0));
        assert!(!valid_process_client_id(u64::MAX, 0));
        assert!(!valid_process_client_id(41, u64::MAX));
    }

    #[test]
    fn process_access_is_an_open_access_without_added_rights() {
        use crate::nt_access::{PROCESS, THREAD, THREAD_ALL_ACCESS, PROCESS_ALL_ACCESS, MAXIMUM_ALLOWED, PROCESS_TERMINATE, PROCESS_QUERY_LIMITED_INFORMATION};
        assert_eq!(process_granted_access(PROCESS_TERMINATE, &PROCESS, None, &nobody), Ok(PROCESS_TERMINATE), "no wait right is added");
        assert_eq!(process_granted_access(0x400, &PROCESS, None, &nobody), Ok(0x400 | PROCESS_QUERY_LIMITED_INFORMATION));
        assert_eq!(process_granted_access(0x0400_0000, &PROCESS, None, &nobody), Err(0xc000_0022), "only a reserved bit asks nothing");
        assert_eq!(process_granted_access(0, &PROCESS, None, &nobody), Err(0xc000_0022), "nothing asked is denied");
        assert_eq!(process_granted_access(0x0100_0000, &PROCESS, None, &nobody), Ok(0x0100_0000), "a bit the type does not name is kept, not refused");
        // The driver host's KeGetCurrentThread opens the client thread with
        // the maximum allowed: every thread right, never a refusal.
        assert_eq!(process_granted_access(MAXIMUM_ALLOWED, &THREAD, None, &nobody), Ok(THREAD_ALL_ACCESS));
        assert_eq!(process_granted_access(MAXIMUM_ALLOWED, &PROCESS, None, &nobody), Ok(PROCESS_ALL_ACCESS));
    }

    /// `OpenThread` passes no process id; the thread id alone names the thread.
    #[test]
    fn thread_client_id_needs_only_the_thread_id() {
        assert!(valid_thread_client_id(41, 42));
        assert!(valid_thread_client_id(0, 42));
        assert!(!valid_thread_client_id(41, 0));
        assert!(!valid_thread_client_id(u64::MAX, 42));
        assert!(!valid_thread_client_id(41, u64::MAX));
        assert!(thread_open_matches(0, 41));
        assert!(thread_open_matches(41, 41));
        assert!(!thread_open_matches(42, 41));
    }

    #[test]
    fn thread_client_id_must_name_its_owning_process() {
        assert!(thread_belongs_to_process(41, 41));
        assert!(!thread_belongs_to_process(42, 41));
        assert!(!thread_belongs_to_process(0, 0));
    }

    #[test]
    fn thread_stack_uses_native_floor_and_granularity() {
        let none = ImageStack::default();
        assert_eq!(thread_stack_size(0, 0, none), Some(NT_THREAD_MIN_STACK));
        assert_eq!(thread_stack_size(0x1000, 0, none), Some(NT_THREAD_MIN_STACK));
        assert_eq!(thread_stack_size(NT_THREAD_MIN_STACK + 1, 0, none),
            Some(NT_THREAD_MIN_STACK + NT_THREAD_STACK_GRANULARITY));
    }

    /// A creation naming no size takes the image header's reservation (a
    /// 2 MiB image gives 2 MiB threads, the observable `reserved` size of a
    /// default thread); a named commit alone keeps the image reservation when
    /// that is larger, and a named reservation wins over the image.
    fn pe_with_machine(machine: u16) -> alloc::vec::Vec<u8> {
        let mut blob = alloc::vec![0u8; 0x100];
        blob[..2].copy_from_slice(b"MZ");
        blob[0x3c] = 0x80;
        blob[0x80..0x84].copy_from_slice(b"PE\0\0");
        blob[0x84..0x86].copy_from_slice(&machine.to_le_bytes());
        blob
    }

    /// An i386 image (the 32-bit helpers an installer ships) is a foreign
    /// machine; an AMD64 image and anything that is not a PE are not decided here.
    #[test]
    fn a_non_amd64_image_is_a_foreign_machine() {
        const IMAGE_FILE_MACHINE_I386: u16 = 0x014c;
        assert!(foreign_machine(&pe_with_machine(IMAGE_FILE_MACHINE_I386)));
        assert!(!foreign_machine(&pe_with_machine(IMAGE_FILE_MACHINE_AMD64)));
        assert!(!foreign_machine(b"#!/bin/sh\n"));
        let mut truncated = pe_with_machine(IMAGE_FILE_MACHINE_I386);
        truncated.truncate(0x85);
        assert!(!foreign_machine(&truncated));
    }

    /// The process image record is the image section's own encoding, the
    /// size the process information class table names.
    #[test]
    fn the_process_image_record_is_the_section_record() {
        assert_eq!(pe::SECTION_IMAGE_INFORMATION_BYTES, crate::nt_info::process_query::IMAGE_INFORMATION_BYTES as usize);
    }

    /// An AnyCPU IL-only image starts as a 64-bit process; an IL-only image
    /// that requires 32 bits, or a mixed-mode one, stays foreign.
    #[test]
    fn a_native_ready_il_only_image_is_not_foreign() {
        use pe::fixture::{il_only_image, COMIMAGE_FLAGS_32BITREQUIRED, COMIMAGE_FLAGS_ILONLY};
        assert!(!foreign_machine(&il_only_image(COMIMAGE_FLAGS_ILONLY)));
        assert!(foreign_machine(&il_only_image(COMIMAGE_FLAGS_ILONLY | COMIMAGE_FLAGS_32BITREQUIRED)));
        assert!(foreign_machine(&il_only_image(0)));
    }

    #[test]
    fn unnamed_sizes_come_from_the_image_header() {
        let image = ImageStack { reserve: 0x20_0000, commit: 0x1000 };
        assert_eq!(thread_stack_size(0, 0, image), Some(0x20_0000));
        assert_eq!(thread_stack_size(0, 0x4000, image), Some(0x20_0000));
        assert_eq!(thread_stack_size(0, 0x30_0000, image), Some(0x30_0000));
        assert_eq!(thread_stack_size(0x11_0000, 0, image), Some(0x11_0000));
        assert_eq!(thread_stack_size(0x10_0000, 0x10_0000, image), Some(0x10_0000));
        assert_eq!(thread_stack_size(0, 0, ImageStack { reserve: 0x10_8000, commit: 0 }), Some(0x11_0000));
    }

    #[test]
    fn every_admitted_thread_stack_carries_the_runtime_thread_start_extent() {
        use elf_load::pe_runtime_loader::startup_stack;
        const TOP: u64 = 0x7fff_0000_0000;
        assert!(NT_THREAD_MIN_STACK >= startup_stack::MIN_START_STACK_BYTES,
            "the floor must admit the extent the runtime writes before it resumes");
        for requested in [0, 1, 0x1000, NT_THREAD_MIN_STACK, NT_THREAD_MAX_STACK] {
            let size = thread_stack_size(requested, 0, ImageStack::default()).expect("the request must be admitted");
            let placed = startup_stack::place(TOP - size, TOP).expect("the stack must carry a startup context");
            assert!(placed.scrub_floor >= TOP - size);
        }
    }

    #[test]
    fn thread_stack_rejects_values_that_round_past_native_limit() {
        let none = ImageStack::default();
        assert_eq!(thread_stack_size(NT_THREAD_MAX_STACK, 0, none), Some(NT_THREAD_MAX_STACK));
        assert_eq!(thread_stack_size(NT_THREAD_MAX_STACK + 1, 0, none), None);
        assert_eq!(thread_stack_size(u64::MAX, 0, none), None);
        assert_eq!(thread_stack_size(0, u64::MAX, none), None);
    }

    /// Handle 0 spares the caller and kills the rest; a table handle or
    /// the -1 pseudo-handle does not take this path.
    #[test]
    fn handle_zero_kills_every_other_thread_and_spares_the_caller() {
        assert!(terminates_other_threads_only(0));
        assert!(terminates_other_threads_only(0xffff_ffff_0000_0000));
        assert!(!terminates_other_threads_only(u64::MAX));
        assert!(!terminates_other_threads_only(4));
        let killed: alloc::vec::Vec<u32> = threads_to_kill(&[10, 11, 12], 11).collect();
        assert_eq!(killed, [10, 12]);
        assert_eq!(threads_to_kill(&[10], 10).count(), 0);
    }

    #[test]
    fn external_termination_targets_the_named_group() {
        assert!(terminates_external_process(41, 42));
        assert!(!terminates_external_process(41, 41));
    }
}

#[cfg(test)]
#[path = "nt_process_create/policy.rs"]
mod create_policy_tests;

#[cfg(test)]
#[path = "nt_process_policy/memory_target_tests.rs"]
mod memory_target_tests;
