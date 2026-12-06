// Initial user-stack layout for execve per docs/31§4 step 5 +
// SysV x86_64 / AArch64 ABI. Builds the canonical
//   [argc, argv*, NULL, envp*, NULL, auxv*, AT_NULL, ..., strings]
// structure at the top of the user stack VMA, returns the new SP
// for the syscall epilogue's `sysretq` / `eret`.
//
// Callers plan and populate the written range before activating the
// direct-write half. A kernel fault must never be the mechanism that
// creates an initial-stack page.

#[cfg(target_os = "oxide-kernel")]
use crate::{uapi::*, LoadedImage};

/// SysV auxv keys (subset). Full set in the SysV auxiliary-vector UAPI.

#[cfg(target_arch = "x86_64")]
const PLATFORM: &[u8] = b"x86_64\0";
#[cfg(target_arch = "aarch64")]
const PLATFORM: &[u8] = b"aarch64\0";

/// Plan the exact initial-stack byte range that the kernel will write.
///
/// `write_top` excludes the ASLR shuffle gap above the string area. The
/// planner therefore lets `execve` materialize only the pages it will touch,
/// not the whole mapped stack limit.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct InitialStackPlan {
    sp:        u64,
    write_top: u64,
}

impl InitialStackPlan {
    /// Lowest initial-stack address the writer can touch.
    /// # C: O(1)
    pub fn start(self) -> u64 { self.sp }

    /// Bytes in the writer interval `[sp, write_top)`.
    /// # C: O(1)
    pub fn write_len(self) -> u64 { self.write_top - self.sp }
}

/// Maximum argv or envp vector entries the fixed initial-stack builder owns.
pub const MAX_STACK_VECTOR: usize = 256;

const AUXV_PAIRS: usize = 20;

/// The `AT_EXECFN` string: the name the caller passed to exec, up to its
/// first NUL. Planner and writer both size it here, so the planned stack
/// pointer is the one the writer reaches. # C: O(name)
pub fn execfn(exec_path: &[u8]) -> &[u8] {
    exec_path.split(|&byte| byte == 0).next().unwrap_or(exec_path)
}

/// Compute the initial-stack cursor and vector base without writing a user
/// address. This mirrors every decrement the writer performs below.
/// # C: O(argc + envc)
pub fn plan_initial_stack(
    stack_top: u64,
    stack_len: u64,
    argv: &[&[u8]],
    envp: &[&[u8]],
    exec_path: &[u8],
    rnd: &aslr::ExecRnd,
    execfd: bool,
) -> Option<InitialStackPlan> {
    if argv.len() > MAX_STACK_VECTOR || envp.len() > MAX_STACK_VECTOR { return None; }
    let mut cursor = rnd.align_stack(stack_top);
    for len in [16usize, PLATFORM.len(), execfn(exec_path).len().checked_add(1)?] {
        cursor = cursor.checked_sub(len as u64)?;
    }
    for s in envp.iter().rev().chain(argv.iter().rev()) {
        cursor = cursor.checked_sub(s.len().checked_add(1)? as u64)?;
    }
    let n_auxv = AUXV_PAIRS.checked_add(1 + execfd as usize)?;
    let n_argv = argv.len().checked_add(1)?;
    let n_envp = envp.len().checked_add(1)?;
    let words = 1usize.checked_add(n_argv)?.checked_add(n_envp)?
        .checked_add(n_auxv.checked_mul(2)?)?;
    let bytes = words.checked_mul(core::mem::size_of::<u64>())?;
    let sp = cursor.checked_sub(bytes as u64)? & !0xfu64;
    if sp < stack_top.checked_sub(stack_len)? { return None; }
    Some(InitialStackPlan { sp, write_top: rnd.align_stack(stack_top) })
}

/// Result of `build_user_stack`: the initial user SP plus the argv/env
/// string-block bounds the caller feeds to `AddressSpace::set_arg_env_stack`
/// (Linux `mm->arg_start`..`env_end` + `start_stack`), the source for
/// `/proc/<pid>/{cmdline,environ,stat}`. `arg_*`/`env_*` are `0` when the
/// corresponding vector is empty.
/// The credential half of the auxiliary vector (Linux's
/// `create_elf_tables`): `AT_UID`/`AT_EUID`/`AT_GID`/`AT_EGID` are the NEW
/// credentials `from_kuid_munged` through the task's user namespace, and
/// `AT_SECURE` is `bprm->secureexec`.
///
/// `AT_SECURE` is what glibc's `__libc_enable_secure` reads. On 1 the dynamic
/// loader ignores `LD_PRELOAD`, `LD_LIBRARY_PATH`, `LD_AUDIT` and the whole
/// `LD_*` tunables set, and glibc drops `MALLOC_*`, `GCONV_PATH`,
/// `RESOLV_HOST_CONF` and friends. A hardcoded 0 there is a privilege
/// escalation the moment anything on the system is setuid.
#[cfg(target_os = "oxide-kernel")]
#[derive(Copy, Clone, Debug, Default)]
pub struct AuxCreds {
    pub uid: u32,
    pub euid: u32,
    pub gid: u32,
    pub egid: u32,
    pub secure: bool,
    /// `AT_FLAGS`: `AT_FLAGS_PRESERVE_ARGV0` when a binfmt_misc `P` handler
    /// kept the caller's argv[0].
    pub flags: u64,
    /// `AT_EXECFD`: the descriptor an open-binary handler gave the
    /// interpreter; the entry is present only then. The plan must be made
    /// with the same presence.
    pub execfd: Option<u32>,
}

#[cfg(target_os = "oxide-kernel")]
#[derive(Copy, Clone, Debug, Default)]
pub struct StackLayout {
    pub sp:        u64,
    pub arg_start: u64,
    pub arg_end:   u64,
    pub env_start: u64,
    pub env_end:   u64,
    /// The auxiliary vector written onto the stack, for the mm's
    /// `saved_auxv` copy (Linux fills `mm->saved_auxv`
    /// FIRST and copies it to the stack from there). `prctl(PR_GET_AUXV)`
    /// and `/proc/<pid>/auxv` serve that copy, so it has to survive here.
    pub auxv:      [(u64, u64); AUXV_SLOTS],
    pub auxv_len:  usize,
}

/// Entries `build_user_stack` can carry into `StackLayout::auxv`.
#[cfg(target_os = "oxide-kernel")]
pub const AUXV_SLOTS: usize = 24;

/// Build an ELF initial stack in a private address space without activating it.
/// The caller must map and prefault `plan.start()..plan.write_top` first.
/// # C: O(strings_total + auxv_count)
#[cfg(target_os = "oxide-kernel")]
pub fn build_user_stack_in(
    as_: &vmm::AddressSpace,
    plan: InitialStackPlan,
    argv: &[&[u8]],
    envp: &[&[u8]],
    img: &LoadedImage,
    random16: &[u8; 16],
    exec_path: &[u8],
    vdso_ehdr: u64,
    hwcap: u64,
    hwcap2: u64,
    creds: AuxCreds,
    min_sigstksz: u64,
) -> Option<StackLayout> {
    let mut cursor = plan.write_top;

    // 1. Strings region (top-down): random, platform, execfn,
    //    argv[*], envp[*]. Track the user VA each lands at.
    let random_va  = push_bytes(as_, &mut cursor, random16)?;
    let platform_va = push_bytes(as_, &mut cursor, PLATFORM)?;

    // `AT_EXECFN` names the file the caller passed to exec, not argv[0].
    let execfn_va = push_cstr(as_, &mut cursor, execfn(exec_path))?;

    // Push envp then argv, each from the LAST element to the FIRST. The
    // cursor moves top-down, so pushing last→first makes the WITHIN-block
    // memory order FORWARD — argv[0] at the LOWEST address, argv[last] just
    // below envp[0] — byte-for-byte matching Linux's `copy_strings`
    // (so `/proc/<pid>/cmdline` reads argv[0]\0argv[1]\0… in order). envp is
    // pushed first so the env block sits ABOVE the argv block: util-linux
    // login's process_title_init needs env strings above argv[0], else its
    //   argv_lth = envp[last] + strlen(envp[last]) - argv[0]
    // underflows to a huge size_t and the memset faults. VAs are stored at
    // their ORIGINAL index so the pointer vectors below stay forward
    // (argv[0] pointer first).
    if argv.len() > MAX_STACK_VECTOR || envp.len() > MAX_STACK_VECTOR { return None; }
    // Sized to the vectors actually being placed, not to the ceiling they are
    // allowed to reach. Two `MAX_STACK_VECTOR` arrays are 4096 B of kernel
    // stack held across the whole placement — and this function inlines into
    // the helper-spawn path, which then carries that page down through the
    // loader into ext4 and the block layer. Almost every exec places a handful
    // of entries and reserved the page anyway.
    // argc, argv + NULL, envp + NULL, auxv + AT_NULL. Keep all pointer
    // words in one buffer so one target-page walk publishes the vector.
    let env_base = 2 + argv.len();
    let aux_base = env_base + envp.len() + 1;
    let mut vector = alloc::vec::Vec::<u64>::new();
    let pairs = AUXV_PAIRS + creds.execfd.is_some() as usize;
    let count = aux_base + 2 * (pairs + 1);
    vector.try_reserve_exact(count).ok()?;
    vector.resize(count, 0);
    vector[0] = argv.len() as u64;
    for i in (0..envp.len()).rev() {
        vector[env_base + i] = push_cstr(as_, &mut cursor, envp[i])?;
    }
    for i in (0..argv.len()).rev() {
        vector[1 + i] = push_cstr(as_, &mut cursor, argv[i])?;
    }

    // 2. Compute total size of the pointer/auxv vector area, then
    //    align the resulting SP down to 16. The vector area is
    //    written bottom-up (low → high) starting at `vec_base`.
    let auxv: [(u64, u64); AUXV_PAIRS] = [
        (AT_PHDR,    img.phdr_va),
        (AT_PHENT,   img.phentsize as u64),
        (AT_PHNUM,   img.phnum as u64),
        (AT_PAGESZ,  crate::PAGE),
        (AT_BASE,    img.interp_base),
        (AT_FLAGS,   creds.flags),
        (AT_ENTRY,   img.entry.as_u64()),
        (AT_UID,     creds.uid  as u64),
        (AT_EUID,    creds.euid as u64),
        (AT_GID,     creds.gid  as u64),
        (AT_EGID,    creds.egid as u64),
        (AT_SECURE,  creds.secure as u64),
        (AT_PLATFORM, platform_va),
        (AT_EXECFN,  execfn_va),
        (AT_RANDOM,  random_va),
        (AT_HWCAP,   hwcap),
        (AT_HWCAP2,  hwcap2),
        (AT_CLKTCK,  syscall::rusage::USER_HZ),
        (AT_MINSIGSTKSZ, min_sigstksz),
        // 0 = "no vDSO mapped" — glibc / musl skip the AT_SYSINFO_EHDR
        // entry under that value. Non-zero = vDSO load VA per K14.
        (AT_SYSINFO_EHDR, vdso_ehdr),
    ];
    let execfd = creds.execfd.map(|fd| (AT_EXECFD, fd as u64));
    for (words, (key, value)) in vector[aux_base..].chunks_exact_mut(2).zip(auxv.into_iter().chain(execfd)) {
        words.copy_from_slice(&[key, value]);
    }
    vector[aux_base + 2 * pairs..].copy_from_slice(&[AT_NULL, 0]);
    let len = core::mem::size_of_val(vector.as_slice());
    let sp = cursor.checked_sub(len as u64)? & !0xf;
    if sp != plan.sp { return None; }
    // SAFETY: vector contains initialized native-endian u64 words without padding.
    let bytes = unsafe { core::slice::from_raw_parts(vector.as_ptr().cast::<u8>(), len) };
    // SAFETY: the target mm owns the prefaulted stack and bytes belongs to the kernel.
    if unsafe { pmm::user_as::write_foreign_user(as_, sp, bytes, true) } != len { return None; }

    // argv/env string-block bounds (Linux `mm->arg_start`..`env_end`).
    // Forward layout: argv[0] is the LOWEST arg VA (arg_start), argv[last]
    // the highest; arg_end = past argv[last]'s NUL. Same for env. So
    // `/proc/<pid>/cmdline` reads [arg_start,arg_end) = argv[0]\0…argv[last]\0
    // in order, exactly like Linux. 0/0 when the vector is empty.
    let bounds = |vas: &[u64], v: &[&[u8]]| -> (u64, u64) {
        if v.is_empty() { return (0, 0); }
        let n = v.len();
        let lo = vas[0];
        let hi = vas[n - 1] + v[n - 1].len() as u64 + 1;
        (lo, hi)
    };
    let (arg_start, arg_end) = bounds(&vector[1..1 + argv.len()], argv);
    let (env_start, env_end) = bounds(&vector[env_base..env_base + envp.len()], envp);
    let mut saved = [(0u64, 0u64); AUXV_SLOTS];
    let mut n = 0;
    for pair in auxv.into_iter().chain(execfd).take(AUXV_SLOTS) { saved[n] = pair; n += 1; }
    Some(StackLayout { sp, arg_start, arg_end, env_start, env_end, auxv: saved, auxv_len: n })
}

/// Push a byte slice to the user stack at `*cursor`, decrementing
/// `*cursor`. No NUL added. Returns the user VA the bytes start at.
#[cfg(target_os = "oxide-kernel")]
fn push_bytes(as_: &vmm::AddressSpace, cursor: &mut u64, bytes: &[u8]) -> Option<u64> {
    let n = bytes.len() as u64;
    let dst = cursor.checked_sub(n)?;
    // SAFETY: the target owns the planned writable stack; bytes is a distinct kernel slice.
    if unsafe { pmm::user_as::write_foreign_user(as_, dst, bytes, true) } != bytes.len() { return None; }
    *cursor = dst;
    Some(dst)
}

/// Like `push_bytes` but appends a trailing NUL.
#[cfg(target_os = "oxide-kernel")]
fn push_cstr(as_: &vmm::AddressSpace, cursor: &mut u64, bytes: &[u8]) -> Option<u64> {
    let _ = push_bytes(as_, cursor, &[0u8])?;
    push_bytes(as_, cursor, bytes)
}

#[cfg(test)]
mod tests;
