// Memory-protection-key syscall bodies — Linux's
// `SYSCALL_DEFINE2(pkey_alloc)`, `SYSCALL_DEFINE1(pkey_free)`, and the pkey
// admission clause of `do_mprotect_pkey`. Shared by slots 329/330/331.
//
// The per-mm allocation map and the `mm_pkey_*` helpers live with the mm
// (`vmm::pkeys`, mirroring Linux's per-arch pkeys header); this module owns
// only what Linux's pkey syscall bodies own — the UAPI masks and the
// validation ORDER.
//
// **B1479 corrects B1434.** B1434 replaced an ENOSYS strawman with a flat
// ENOSPC on both arches, reasoning that "pkey 0 is allocated implicitly when
// the mm is created, so the allocation map is already full". True on arm64,
// false on x86_64: Linux's `init_new_context`
// sets `pkey_allocation_map = 0x1` *inside*
// `if (cpu_feature_enabled(X86_FEATURE_OSPKE))`, so on a CPU without OSPKE the
// map starts empty, `mm_pkey_alloc` hands out key 0, and the syscall fails one
// step later in `arch_set_user_pkey_access` (
// `if (!cpu_feature_enabled(X86_FEATURE_OSPKE)) return -EINVAL`). The rollback
// `mm_pkey_free` then fails too — key 0 equals the uninitialised
// `execute_only_pkey`, so `mm_pkey_is_allocated` refuses it — leaving the bit
// set. Hence x86_64: **EINVAL once per mm, ENOSPC forever after**; aarch64:
// ENOSPC from the first call, because its `mm_pkey_alloc` opens with an
// `arch_pkeys_enabled()` guard that x86's lacks.
//
// Ungated on purpose: the slot files are `#![cfg(target_os = "oxide-kernel")]`
// and cannot be exercised hosted, which would leave the errno ordering — the
// whole point of this module — untested.

// UAPI table: BOTH arches' `PKEY_ACCESS_MASK` bits and `PkeyAbi` descriptors
// are defined unconditionally so `pkey/tests.rs` can drive the non-native arch
// explicitly (`ARCH` selects only one, so the other half — and the two
// aarch64-exclusive mask bits it is built from — is unreferenced by the kernel
// build by design, on whichever arch is being compiled).
#![allow(dead_code, reason = "per-arch pkey UAPI table: the non-native arch's descriptor + masks are kept for the hosted differential tests")]

use syscall::errno::Errno;
use vmm::pkeys::{self, PkeyArch, PkeyState};

/// `PKEY_DISABLE_ACCESS`, both arches.
pub const PKEY_DISABLE_ACCESS: u64 = 0x1;
/// `PKEY_DISABLE_WRITE`, both arches.
pub const PKEY_DISABLE_WRITE: u64 = 0x2;
/// `PKEY_DISABLE_EXECUTE` — aarch64 only.
pub const PKEY_DISABLE_EXECUTE: u64 = 0x4;
/// `PKEY_DISABLE_READ` — aarch64 only. POE can revoke read; PKRU cannot
/// express read-without-access, so x86 defines no such bit and rejects it.
pub const PKEY_DISABLE_READ: u64 = 0x8;

/// "Keep the current key" sentinel accepted by `pkey_mprotect`. Owned by the
/// mm, which is what actually decides whether a key is being kept.
pub use pkeys::PKEY_KEEP;

/// The pkey-syscall-side per-arch facts: the `PKEY_ACCESS_MASK` `init_val`
/// is validated against, and the errno `arch_set_user_pkey_access` returns
/// when the hardware feature is absent.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct PkeyAbi {
    /// `PKEY_ACCESS_MASK` — the only bits `init_val` may carry.
    pub access_mask: u64,
    /// `arch_set_user_pkey_access` with the hardware feature off: x86 returns
    /// `-EINVAL`, arm64 returns `-ENOSPC`.
    pub set_access_err: Errno,
    /// The mm-side descriptor for the same arch.
    pub mm: PkeyArch,
}

/// x86_64 without OSPKE.
pub const X86_64: PkeyAbi = PkeyAbi {
    access_mask: PKEY_DISABLE_ACCESS | PKEY_DISABLE_WRITE,
    set_access_err: Errno::Einval,
    mm: pkeys::X86_64,
};

/// aarch64 without FEAT_S1POE.
pub const AARCH64: PkeyAbi = PkeyAbi {
    access_mask: PKEY_DISABLE_ACCESS | PKEY_DISABLE_WRITE | PKEY_DISABLE_EXECUTE | PKEY_DISABLE_READ,
    set_access_err: Errno::Enospc,
    mm: pkeys::AARCH64,
};

/// The descriptor for the arch this kernel is built for.
#[cfg(target_arch = "aarch64")]
pub const ARCH: PkeyAbi = AARCH64;
/// The descriptor for the arch this kernel is built for. Hosted tests run on
/// the x86_64 host and must name [`AARCH64`] explicitly rather than rely on it.
#[cfg(not(target_arch = "aarch64"))]
pub const ARCH: PkeyAbi = X86_64;

/// Pair this syscall ABI's masks with the immutable descriptor of the mm it
/// operates on. The access masks are an ABI property; the key count and map
/// shape are the boot-time hardware decision owned by that mm.
/// # C: O(1)
pub const fn with_mm(a: PkeyAbi, mm: PkeyArch) -> PkeyAbi { PkeyAbi { mm, ..a } }

/// `SYSCALL_DEFINE2(pkey_alloc)` against this mm's allocation `map`.
/// Validation order is Linux's: flags, then `init_val`, then the allocation
/// attempt, then the arch install.
/// # C: O(1)
pub fn pkey_alloc_args(a: &PkeyAbi, flags: u64, init_val: u64) -> Result<(), Errno> {
    if flags != 0 { return Err(Errno::Einval); }
    if init_val & !a.access_mask != 0 { return Err(Errno::Einval); }
    Ok(())
}

/// Remaining `pkey_alloc` work after [`pkey_alloc_args`] succeeds.
/// # C: O(1)
pub fn pkey_alloc_after_args(a: &PkeyAbi, st: &mut PkeyState) -> Result<i32, Errno> {
    let pkey = pkeys::mm_pkey_alloc(&a.mm, st);
    if pkey == pkeys::PKEY_ALLOC_FAILED { return Err(Errno::Enospc); }
    // A usable rights register makes the allocation visible. The syscall shim
    // installs `init_val` into the current task immediately after this map
    // update, while it still owns this mm's pkey operation.
    if a.mm.pkeys_enabled() { return Ok(pkey); }
    // Without hardware, `arch_set_user_pkey_access` takes its feature-absent
    // return. Linux discards the rollback's own result and reports that error.
    let _ = pkeys::mm_pkey_free(&a.mm, st, pkey);
    Err(a.set_access_err)
}

pub fn pkey_alloc(a: &PkeyAbi, st: &mut PkeyState, flags: u64, init_val: u64) -> Result<i32, Errno> {
    pkey_alloc_args(a, flags, init_val)?;
    pkey_alloc_after_args(a, st)
}

/// `SYSCALL_DEFINE1(pkey_free)` — `mm_pkey_free` verbatim.
/// # C: O(1)
pub fn pkey_free(a: &PkeyAbi, st: &mut PkeyState, pkey: i32) -> Result<(), Errno> {
    if pkeys::mm_pkey_free(&a.mm, st, pkey) { Ok(()) } else { Err(Errno::Einval) }
}

/// `do_mprotect_pkey`'s pkey clause: `pkey != -1 && !mm_pkey_is_allocated` is
/// EINVAL, checked after the address/length/prot validation and before the VMA
/// walk so a bad key never partially applies.
/// # C: O(1)
pub fn pkey_mprotect_allows(a: &PkeyAbi, st: &PkeyState, pkey: i32) -> bool {
    pkey == PKEY_KEEP || pkeys::mm_pkey_is_allocated(&a.mm, st, pkey)
}

mod rights;
#[cfg(target_os = "oxide-kernel")]
pub use rights::{LiveRights, rights_allow};

#[cfg(test)]
mod tests;
