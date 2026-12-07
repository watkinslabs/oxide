//! Windows page-protection words: validation, the leaf rights each installs,
//! and the admission a protection change or commit makes against a view's
//! allocation protection.
//!
//! | word | name | access | leaf rights |
//! |---|---|---|---|
//! | 0x01 | no access | none | none |
//! | 0x02 | read-only | R | R |
//! | 0x04 | read-write | RW | RW |
//! | 0x08 | write-copy | R (+copy on write) | RW |
//! | 0x10 | execute | X | X |
//! | 0x20 | execute-read | RX | RX |
//! | 0x40 | execute-read-write | RWX | RWX |
//! | 0x80 | execute-write-copy | RX (+copy on write) | RWX |
//!
//! Private memory admits every word except the two write-copy ones. A view
//! admits a word whose access is inside its allocation protection's access;
//! in an image view read-write is write-copy.
use vmm::{NtProtect, VmaProt};

use super::NtStatus;

pub const PAGE_NOACCESS: u8 = 0x01;
pub const PAGE_READONLY: u8 = 0x02;
pub const PAGE_READWRITE: u8 = 0x04;
pub const PAGE_WRITECOPY: u8 = 0x08;
pub const PAGE_EXECUTE: u8 = 0x10;
pub const PAGE_EXECUTE_READ: u8 = 0x20;
pub const PAGE_EXECUTE_READWRITE: u8 = 0x40;
pub const PAGE_EXECUTE_WRITECOPY: u8 = 0x80;
/// `PAGE_ENCLAVE_NO_CHANGE` and `PAGE_TARGETS_NO_UPDATE`: how a protection
/// change is applied, never part of the protection itself.
pub const PAGE_OPERATION_MODIFIERS: u32 = 0x2000_0000 | 0x4000_0000;

/// One validated base protection word and the leaf rights it installs.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct PageProtection { pub word: u8, pub prot: VmaProt }

/// Access a word grants, write-copy counted as read only. # C: O(1)
fn access(word: u8) -> VmaProt {
    match word {
        PAGE_READONLY | PAGE_WRITECOPY => VmaProt::READ,
        PAGE_READWRITE => VmaProt::READ | VmaProt::WRITE,
        PAGE_EXECUTE => VmaProt::EXEC,
        PAGE_EXECUTE_READ | PAGE_EXECUTE_WRITECOPY => VmaProt::READ | VmaProt::EXEC,
        PAGE_EXECUTE_READWRITE => VmaProt::READ | VmaProt::WRITE | VmaProt::EXEC,
        _ => VmaProt::empty(),
    }
}

impl PageProtection {
    /// Validate a caller's protection word. The control-flow-target and
    /// enclave operation bits say how to apply a change, not what the page
    /// allows, so they are accepted and carry nothing; every other modifier
    /// bit is refused. # C: O(1)
    pub fn from_word(raw: u32) -> Result<Self, NtStatus> {
        if raw & !(0xff | PAGE_OPERATION_MODIFIERS) != 0 { return Err(NtStatus::InvalidPageProtection); }
        let word = raw as u8;
        let prot = match word {
            PAGE_NOACCESS => VmaProt::empty(),
            PAGE_WRITECOPY => VmaProt::READ | VmaProt::WRITE,
            PAGE_EXECUTE_WRITECOPY => VmaProt::READ | VmaProt::WRITE | VmaProt::EXEC,
            PAGE_READONLY | PAGE_READWRITE | PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE => access(word),
            _ => return Err(NtStatus::InvalidPageProtection),
        };
        Ok(Self { word, prot })
    }

    /// The word whose leaf rights are exactly `prot` (never write-copy).
    /// # C: O(1)
    pub fn from_prot(prot: VmaProt) -> Self { Self { word: super::windows_protection_word(prot) as u8, prot } }

    /// Whether the word is one of the two write-copy words. # C: O(1)
    pub fn write_copy(self) -> bool { matches!(self.word, PAGE_WRITECOPY | PAGE_EXECUTE_WRITECOPY) }

    /// The word an image view records for this request: its writable pages
    /// are always write-copy. # C: O(1)
    pub fn for_image(self) -> Self {
        match self.word {
            PAGE_READWRITE => Self { word: PAGE_WRITECOPY, prot: self.prot },
            PAGE_EXECUTE_READWRITE => Self { word: PAGE_EXECUTE_WRITECOPY, prot: self.prot },
            _ => self,
        }
    }

    /// Both words of a new region or view carrying this protection. # C: O(1)
    pub fn recorded(self) -> NtProtect { NtProtect::both(self.word) }
}

/// Whether a view whose allocation protection is `alloc` admits `requested`.
/// # C: O(1)
pub fn view_admits(alloc: u8, requested: u8) -> bool { access(alloc).contains(access(requested)) }

/// The page word a VMA reports: its recorded word, else the one its leaf
/// rights name (write-copy in an image view). # C: O(1)
pub fn page_word(nt: NtProtect, prot: VmaProt, image: bool) -> u32 {
    if nt.page != 0 { return nt.page as u32; }
    let word = PageProtection::from_prot(prot);
    (if image { word.for_image() } else { word }).word as u32
}

/// The allocation word a VMA reports: its recorded word, else execute-write-
/// copy for an image view, else the one its mapping rights name. # C: O(1)
pub fn allocation_word(nt: NtProtect, may: VmaProt, image: bool) -> u32 {
    if nt.alloc != 0 { return nt.alloc as u32; }
    if image { return PAGE_EXECUTE_WRITECOPY as u32; }
    super::windows_protection_word(may)
}
