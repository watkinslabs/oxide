//! `nt-host`: the native side of every NT process (`31e§6`). The kernel maps
//! it beside the executable and the runtime module and enters it first; it
//! attaches the process's Unix half (native thread, factories, text, the
//! Unix library loader), binds the desktop bridge for a parentless start, and
//! enters the runtime's initialization thunk. It is never run directly.

use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

/// Startup variables the kernel publishes in this image's environment.
const UNIXLIB: &str = "OXIDE_WINE_UNIXLIB_PATH";
const TEB: &str = "OXIDE_NT_TEB";
const PEB: &str = "OXIDE_NT_PEB";
const ENTRY: &str = "OXIDE_PE_ENTRY";
const STACK: &str = "OXIDE_PE_STACK";
const ARGUMENT: &str = "OXIDE_PE_ARG";
const INITIAL_PROCESS: &str = "OXIDE_NT_INITIAL_PROCESS";

fn main() -> ExitCode {
    match run() { Ok(never) => match never {}, Err(message) => { eprintln!("nt-host: {message}"); ExitCode::from(1) } }
}

fn run() -> Result<std::convert::Infallible, String> {
    let path = env::var_os(UNIXLIB).map(PathBuf::from).ok_or(format!("missing {UNIXLIB}"))?;
    let teb = hex(TEB)?;
    let peb = hex(PEB)?;
    windows_runtime::attach_native_thread(&path, teb, peb).map_err(|error| format!("native attachment failed: {error:?}"))?;
    windows_runtime::native_thread::install_factory(&path).map_err(|status| format!("native factory registration failed: {status:#x}"))?;
    windows_runtime::native_gdi::install().map_err(|error| format!("native text registration failed: {error}"))?;
    windows_runtime::native_loader::install().map_err(|status| format!("native loader registration failed: {status:#x}"))?;
    // No Unix-side object is loaded here: a module's Unix library is opened on
    // demand by the kernel entering the loader helper just registered (`31y§2`).
    let initial = env::var_os(INITIAL_PROCESS).is_some_and(|value| value == "1");
    // A parentless start layers the registry environment over the block the
    // exec published, in-process, as the Unix-side loader does at init; a
    // child's block is its creator's (`31e§5`).
    #[cfg(target_arch = "x86_64")]
    if initial { windows_runtime::initial_environment::publish(peb).map_err(|error| format!("initial environment: {error:?}"))?; }
    if windows_runtime::desktop_bridge::binds_desktop(initial, env::var_os("DISPLAY").as_deref()) {
        let session = windows_runtime::desktop_bridge::start().map_err(|error| format!("desktop bridge: {error}"))?;
        // The binding lives as long as this process.
        std::mem::forget(session);
    }
    let entry = hex(ENTRY)?;
    let stack = hex(STACK)?;
    // The runtime's initialization thunk reads its startup context from the
    // first integer argument; this jump, not the kernel, enters it.
    let argument = hex(ARGUMENT).unwrap_or(0);
    release_host_fault_handlers();
    #[cfg(target_arch = "x86_64")]
    // SAFETY: the kernel supplied entry, stack and argument in this image's
    // environment; the registration syscalls validated the native tables
    // before this jump, which never returns to this frame.
    unsafe { core::arch::asm!("mov rsp, {stack}; jmp {entry}", stack = in(reg) stack, entry = in(reg) entry, in("rcx") argument, options(noreturn)); }
    #[cfg(not(target_arch = "x86_64"))]
    { let _ = (entry, stack, argument); Err(String::from("the NT personality is x86-64 only")) }
}

fn hex(name: &str) -> Result<u64, String> {
    let value = env::var(name).map_err(|_| format!("missing {name}"))?;
    value.strip_prefix("0x").filter(|digits| !digits.is_empty()).and_then(|digits| u64::from_str_radix(digits, 16).ok())
        .ok_or(format!("{name} is not a hex address"))
}

/// Hand the synchronous fault signals back to the default disposition before
/// this thread becomes a PE thread. The Rust runtime's stack-overflow handler
/// resets the disposition and returns, re-executing a faulting instruction
/// forever; past this point every fault belongs to Windows code, which the
/// kernel delivers to its own dispatcher.
fn release_host_fault_handlers() {
    for signal in [libc::SIGSEGV, libc::SIGBUS, libc::SIGILL, libc::SIGFPE, libc::SIGTRAP] {
        // SAFETY: a valid signal number and the default disposition; no
        // handler state of this program is freed.
        unsafe { libc::signal(signal, libc::SIG_DFL); }
    }
    let stack = libc::stack_t { ss_sp: core::ptr::null_mut(), ss_flags: libc::SS_DISABLE, ss_size: 0 };
    // SAFETY: a disabling sigaltstack takes no memory from the caller.
    unsafe { libc::sigaltstack(&stack, core::ptr::null_mut()); }
}
