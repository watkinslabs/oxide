//! Windows protection words a VMA of an NT allocation or view carries. The
//! address-space protection (`Vma::prot`) is what the leaves install; these
//! words are what the personality reports and admits against, and they are
//! not derivable from it: read-write and write-copy install the same leaf
//! rights, and the allocation protection outlives every later change.

/// Page (`page`) and allocation (`alloc`) protection words, each one Windows
/// base protection byte. Zero in either names no recorded word.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Hash)]
pub struct NtProtect { pub page: u8, pub alloc: u8 }

impl NtProtect {
    /// No recorded words: every Linux mapping.
    pub const NONE: NtProtect = NtProtect { page: 0, alloc: 0 };

    /// One word as both the page and the allocation protection. # C: O(1)
    pub const fn both(word: u8) -> Self { Self { page: word, alloc: word } }
}
