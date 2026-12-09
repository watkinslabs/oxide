//! The process's ANSI and OEM code pages, as its runtime published them in
//! the process environment block, and the byte tables bitmap faces map
//! characters through.
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, OnceLock};
use windows_gdi::CodePage;

/// `PEB.AnsiCodePageData` and `PEB.OemCodePageData`, x86-64.
const PEB_ANSI_CODE_PAGE_DATA: u64 = 0xa0;
#[cfg(all(target_arch = "x86_64", not(test)))]
const PEB_OEM_CODE_PAGE_DATA: u64 = 0xa8;
/// Code page record word holding the code page number.
const NLS_CODEPAGE_WORD: u64 = 1;

static PEB: OnceLock<u64> = OnceLock::new();
static TABLES: OnceLock<Mutex<BTreeMap<u32, Option<Arc<CodePage>>>>> = OnceLock::new();

/// Remember this process's environment block. # C: O(1)
pub(super) fn set_peb(peb: u64) { let _ = PEB.set(peb); }

/// One code page record's number, UTF-8 when the runtime published none. # C: O(1)
fn published(field: u64) -> u32 {
    let Some(peb) = PEB.get().copied().filter(|peb| *peb != 0) else { return super::nls_fonts::CP_UTF8; };
    // SAFETY: the PEB is this process's own, mapped by the kernel for the
    // process lifetime; the field is an aligned pointer slot.
    let data = unsafe { core::ptr::read_volatile((peb + field) as *const u64) };
    if data == 0 { return super::nls_fonts::CP_UTF8; }
    // SAFETY: a published code page record is a mapped NLS section whose
    // header words are readable for the process lifetime.
    u32::from(unsafe { core::ptr::read_volatile((data + NLS_CODEPAGE_WORD * 2) as *const u16) })
}

/// ANSI and OEM code pages. # C: O(1)
#[cfg(all(target_arch = "x86_64", not(test)))]
pub(super) fn process_codepages() -> (u32, u32) { (published(PEB_ANSI_CODE_PAGE_DATA), published(PEB_OEM_CODE_PAGE_DATA)) }

/// The ANSI code page. # C: O(1)
pub(super) fn ansi() -> u32 { published(PEB_ANSI_CODE_PAGE_DATA) }

/// The byte table of one code page from the runtime's code page files. # C: O(256) on first use
pub(super) fn table(codepage: u32) -> Option<Arc<CodePage>> {
    let tables = TABLES.get_or_init(|| Mutex::new(BTreeMap::new()));
    let mut tables = tables.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    tables.entry(codepage).or_insert_with(|| {
        let path = std::path::Path::new(winlayout::DATA_DIR).join("nls").join(format!("c_{codepage}.nls"));
        std::fs::read(path).ok().and_then(|bytes| CodePage::from_nls(&bytes)).map(Arc::new)
    }).clone()
}
