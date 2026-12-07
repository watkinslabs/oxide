//! A memory service acts on the address space its process handle names.
use super::*;
use alloc::sync::Arc;
use elf_load::nt_memory::{self, request, PageProtection};
use hal::UserVirtAddr;
use vmm::AddressSpace;

const CALLER: u32 = 40;
const CHILD: u32 = 41;
const CHILD_HANDLE: u64 = 4;
const SELF_HANDLE: u64 = 8;
const EXITED_HANDLE: u64 = 12;
const STATUS_INVALID_HANDLE: u64 = 0xc000_0008;
const BASE: u64 = 0x4000_0000;
const PAGE_READWRITE: u32 = 0x04;
const PAGE_READONLY: u32 = 0x02;

fn resolve(raw: u64, caller: &Arc<AddressSpace>, child: &Arc<AddressSpace>) -> Result<Arc<AddressSpace>, u64> {
    memory_target(raw, CALLER, caller.clone(), |raw| match raw {
        CHILD_HANDLE => Ok((CHILD, Some(child.clone()))),
        SELF_HANDLE => Ok((CALLER, Some(caller.clone()))),
        EXITED_HANDLE => Ok((CHILD + 1, None)),
        _ => Err(STATUS_INVALID_HANDLE),
    })
}

#[test]
fn a_child_handle_selects_the_child_address_space_and_leaves_the_caller_untouched() {
    let caller = AddressSpace::new(0x20_000).unwrap();
    let child = AddressSpace::new(0x30_000).unwrap();
    let target = resolve(CHILD_HANDLE, &caller, &child).unwrap();
    // Allocate, protect, query and release through the one NT memory owner,
    // exactly as the service does once its handle is resolved.
    let req = request::admit(0, BASE, 0x8000, request::MEM_COMMIT | request::MEM_RESERVE, PAGE_READWRITE, false).unwrap();
    let allocation = nt_memory::allocate_virtual(&target, req, PageProtection::from_word(PAGE_READWRITE).unwrap()).unwrap();
    assert_eq!(allocation.base.as_u64(), BASE);
    let at = UserVirtAddr::new(BASE).unwrap();
    assert!(nt_memory::query(&child, at).is_ok(), "the region is placed in the child");
    assert_eq!(nt_memory::query(&caller, at), Err(nt_memory::NtStatus::NotMapped), "the caller's address space is untouched");
    let old = nt_memory::protect_virtual(&target, at, 0x1000, PageProtection::from_word(PAGE_READONLY).unwrap()).unwrap();
    assert_eq!(old, PAGE_READWRITE);
    assert_eq!(nt_memory::query(&child, at).unwrap().protect_word, PAGE_READONLY);
    let (base, size) = nt_memory::free_virtual(&target, BASE, 0, nt_memory::MEM_RELEASE).unwrap();
    assert_eq!((base.as_u64(), size), (BASE, 0x8000));
    assert_eq!(nt_memory::query(&child, at), Err(nt_memory::NtStatus::NotMapped));
}

#[test]
fn the_pseudo_handle_and_a_handle_to_the_caller_select_the_caller() {
    let caller = AddressSpace::new(0x20_000).unwrap();
    let child = AddressSpace::new(0x30_000).unwrap();
    assert!(Arc::ptr_eq(&resolve(CURRENT_PROCESS_HANDLE, &caller, &child).unwrap(), &caller));
    assert!(Arc::ptr_eq(&resolve(SELF_HANDLE, &caller, &child).unwrap(), &caller));
    assert!(Arc::ptr_eq(&resolve(CHILD_HANDLE, &caller, &child).unwrap(), &child));
}

#[test]
fn a_bad_handle_reports_its_own_status_and_an_exited_process_is_terminating() {
    let caller = AddressSpace::new(0x20_000).unwrap();
    let child = AddressSpace::new(0x30_000).unwrap();
    assert_eq!(resolve(0, &caller, &child).err(), Some(STATUS_INVALID_HANDLE), "a null handle is invalid, not a bad parameter");
    assert_eq!(resolve(EXITED_HANDLE, &caller, &child).err(), Some(STATUS_PROCESS_IS_TERMINATING));
}

#[test]
fn a_query_needs_the_limited_query_right_and_every_other_service_vm_operation() {
    assert_eq!(memory_service_access(true), 0x1000);
    assert_eq!(memory_service_access(false), 0x0008);
}
