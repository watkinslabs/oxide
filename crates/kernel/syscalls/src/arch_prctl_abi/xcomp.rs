// `ARCH_{GET,REQ}_XCOMP_*` rules — Linux `fpu_xstate_prctl` and
// `xstate_request_perm`.

use syscall::errno::Errno;
use syscall::xfeature::*;

/// `ARCH_GET_XCOMP_PERM` / `ARCH_GET_XCOMP_GUEST_PERM` —
/// `xstate_get_{host,guest}_group_perm() & XFEATURE_MASK_USER_SUPPORTED`.
///
/// Permission is NOT support: a thread group starts with
/// `fpu_kernel_cfg.default_features`, which is the supported set MINUS the
/// dynamically-enabled components. So a CPU with AMX reports XTILE_DATA in
/// SUPP but not in PERM until `ARCH_REQ_XCOMP_PERM` grants it, and a runtime
/// that read PERM as SUPP would execute AMX instructions that `#UD`.
///
/// Host and guest groups start from the same default, so `guest` does not
/// change the answer until a request has moved one of them.
/// # C: O(1)
pub fn xcomp_permitted(supported: u64, granted: u64) -> u64 {
    ((supported & !XFEATURE_MASK_USER_DYNAMIC) | granted) & XFEATURE_MASK_USER_SUPPORTED
}

/// `xstate_request_perm(idx, guest)`.
///
/// The index is the HIGHEST feature number of the facility being asked for,
/// and the permission table has exactly one non-zero entry (`XTILE_DATA`).
/// So an index at or above `XFEATURE_MAX` is EINVAL, and every valid index
/// that names no dynamically-enabled facility — or one the CPU/kernel does
/// not offer — is **EOPNOTSUPP**, not EINVAL.
///
/// Returns `Ok(mask)` with the components to add to the group's permission
/// set. `Ok(0)` means the permission already held (Linux's lockless quick
/// check returning 0 without touching the group).
/// # C: O(1)
pub fn xcomp_request(idx: u64, supported: u64, permitted: u64) -> Result<u64, i64> {
    if idx >= XFEATURE_MAX { return Err(-(Errno::Einval.as_i32() as i64)); }
    let requested = if idx == XFEATURE_XTILE_DATA { XFEATURE_MASK_XTILE_DATA } else { 0 };
    if requested == 0 { return Err(-(Errno::Eopnotsupp.as_i32() as i64)); }
    if supported & requested != requested { return Err(-(Errno::Eopnotsupp.as_i32() as i64)); }
    if permitted & requested == requested { return Ok(0); }
    Ok(requested)
}
