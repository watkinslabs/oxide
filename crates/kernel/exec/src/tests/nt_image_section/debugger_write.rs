// A debugger writes a breakpoint into another process's code the way the
// Windows client library does it: query the page, make an execute-read page
// execute-write-copy, write, restore. Each step goes through the owner the
// remote memory services use, on a start image's shared file page.

use super::*;
use super::frames::{cache_bytes, frame_at, store, CacheFile};
use crate::nt_memory::{protect_virtual, query, PageProtection};
use pe::fixture::paged_image;

const PREFERRED: u64 = 0x1000_0000;
/// A whole `.text` page the file supplies and no relocation touches.
const TEXT_RVA: u64 = 0x2000;
const PAGE_EXECUTE_READ: u32 = 0x20;
const PAGE_EXECUTE_WRITECOPY: u32 = 0x80;
/// `PAGE_TARGETS_NO_UPDATE | PAGE_ENCLAVE_NO_CHANGE`, as the client passes them.
const OPERATION_MODIFIERS: u32 = 0x6000_0000;
const OP_BP: u8 = 0xcc;

#[test]
fn a_start_image_code_page_takes_a_remote_breakpoint_through_write_copy() {
    let blob = paged_image(PREFERRED, true);
    let cache = CacheFile::shared(&blob);
    let file: Arc<dyn vmm::FileBacking> = cache.clone();
    let as_ = AddressSpace::new(0x52_000).unwrap();
    let image = map_start_image(&blob, &as_, &[], Some(&file), None).unwrap();
    let va = image.base + TEXT_RVA;
    let at = UserVirtAddr::new(va).unwrap();
    let shared = frame_at(&as_, va);
    assert_eq!(query(&as_, at).unwrap().protect_word, PAGE_EXECUTE_READ, "code reports execute-read");
    // Execute-read refuses the remote write; the client first asks for
    // execute-write-copy over the page.
    assert!(!as_.find_vma(at).unwrap().remote_access_permits(vmm::RemoteAccess::WRITE));
    let wanted = PageProtection::from_word(OPERATION_MODIFIERS | PAGE_EXECUTE_WRITECOPY).unwrap();
    let old = protect_virtual(&as_, at, 0x1000, wanted).expect("a start image's code page can be made write-copy");
    assert_eq!(old, PAGE_EXECUTE_READ);
    let vma = as_.find_vma(at).unwrap();
    assert!(vma.remote_access_permits(vmm::RemoteAccess::WRITE), "the write-copy page admits the remote write");
    assert!(vma.is_cow_mapping(), "a write must break sharing, never reach the file's page");
    store(&as_, va, &[OP_BP]);
    assert_ne!(frame_at(&as_, va), shared, "the write lands in a private copy");
    assert_eq!(cache_bytes(shared)[0], blob[TEXT_RVA as usize], "the file's cached page is untouched");
    assert_eq!(cache_bytes(frame_at(&as_, va))[0], OP_BP);
    let restored = PageProtection::from_word(OPERATION_MODIFIERS | old).unwrap();
    assert_eq!(protect_virtual(&as_, at, 0x1000, restored).unwrap(), PAGE_EXECUTE_WRITECOPY);
}
