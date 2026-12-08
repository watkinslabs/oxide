// One NT view placed as several consecutive VMAs: an image view whose pages
// come from different backings (the file's pages at their own offsets, and the
// view's private pages) under per-span protections.

use hal::UserVirtAddr;

use crate::vma::{VmaBacking, VmaFileRef, VmaFlags, VmaProt};
use crate::{Error, MmapError, MmapPlacement};

use super::layout::validate_len;
use super::mmap_ops::{MdweMode, Origin};
use super::AddressSpace;

/// One member of a view: `len` bytes at view offset `off`.
pub struct ViewPiece { pub off: usize, pub len: usize, pub prot: VmaProt, pub backing: VmaBacking }

impl AddressSpace {
    /// Place `len` bytes once and insert every piece at its offset, all under
    /// one VMA write guard: no fault, mapping or unmap observes a partial
    /// view. Each member carries the view's base as its mapping origin from
    /// birth, `may_prot`, `flags` and `vm_file`. Pieces must tile `[0, len)`
    /// in order. # C: O(placement) + O(N_pieces log N)
    pub fn mmap_view(&self, placement: MmapPlacement, len: usize, pieces: &[ViewPiece], may_prot: VmaProt,
        flags: VmaFlags, vm_file: Option<VmaFileRef>) -> Result<UserVirtAddr, MmapError> {
        validate_len(len)?;
        let mut cursor = 0usize;
        for piece in pieces {
            if piece.off != cursor || piece.len == 0 { return Err(Error::Inval.into()); }
            cursor = piece.off.checked_add(piece.len).ok_or(Error::Inval)?;
        }
        if cursor != len { return Err(Error::Inval.into()); }
        let align = match placement { MmapPlacement::AdvisoryAligned { align, .. } => align.max(1), _ => 1 };
        // Displaced or unwound members outlive the write guard: their final
        // file release can enter filesystem I/O.
        let mut retired = crate::tree::RetiredVmas::new();
        // Members are placed no-replace: nothing is unmapped, nothing announced.
        let mut notices = super::UnmapNotices::new();
        let mut tree = self.vmas.write();
        let (base, replace_end) = self.place(&tree, placement, len as u64, align)?;
        if replace_end.is_some() { return Err(Error::Inval.into()); }
        for piece in pieces {
            let at = UserVirtAddr::new(base.as_u64() + piece.off as u64).ok_or(Error::Inval)?;
            let placed = self.mmap_with_may_at_inner_locked(&mut tree, &mut retired, &mut notices, MmapPlacement::FixedNoReplace(at),
                piece.len, piece.prot, may_prot, flags, &piece.backing, vm_file.as_ref(), MdweMode::Check, None, Origin::At(base));
            if let Err(error) = placed {
                self.detach_vma_range(&mut tree, base, at.as_u64(), &mut retired);
                return Err(error);
            }
        }
        Ok(base)
    }
}
