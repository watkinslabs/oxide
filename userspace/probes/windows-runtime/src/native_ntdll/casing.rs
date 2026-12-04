//! Unix-side case-insensitive comparison. `ntdll.so` compares through the
//! case table its hosted startup loads, absent here; this compares through
//! NTDLL's `RtlUpcaseUnicodeChar`, which reads the process's own table.

/// Compare two NUL-terminated UTF-16 strings by their uppercase units: the
/// first difference, or zero at a common end. # C: O(len)
pub fn wcsicmp_with(mut s1: *const u16, mut s2: *const u16, upcase: impl Fn(u16) -> u16) -> i32 {
    loop {
        // SAFETY: both strings are NUL-terminated and read only up to their end.
        let (a, b) = unsafe { (*s1, *s2) };
        let ret = upcase(a) as i32 - upcase(b) as i32;
        if ret != 0 || a == 0 { return ret; }
        // SAFETY: neither string has ended, so its next unit is in bounds.
        unsafe { s1 = s1.add(1); s2 = s2.add(1); }
    }
}

/// `ntdll_wcsicmp`. # C: O(len)
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ntdll_wcsicmp(s1: *const u16, s2: *const u16) -> i32 {
    // SAFETY: the forwarder takes one UTF-16 unit and answers its uppercase.
    let upcase: unsafe extern "C" fn(u16) -> u16 = unsafe { core::mem::transmute(super::x86_64::RtlUpcaseUnicodeChar as unsafe extern "C" fn()) };
    // SAFETY: as above; the export reads only the process's case table.
    wcsicmp_with(s1, s2, |unit| unsafe { upcase(unit) })
}
