use std::ffi::{CStr, CString};
use std::path::PathBuf;
use syscall::nt_native_loader as abi;
use super::publish::{load, unload, register_unixlib, table_at};

/// The built Wine Unix module directory for this host architecture.
fn unix_dir() -> Option<PathBuf> {
    let arch = if cfg!(target_arch = "x86_64") { "x86_64" } else { "aarch64" };
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join(format!("../../../target/artifacts/wine/{arch}-release/{arch}-unix"));
    if !dir.join("ws2_32.so").is_file() { eprintln!("skip: no built Wine Unix modules at {}", dir.display()); return None; }
    // The process loader has ntdll.so resident before any module asks for its
    // Unix half; the bootstrap's attachment does this in the real process.
    let ntdll = CString::new(dir.join("ntdll.so").to_str()?).ok()?;
    // SAFETY: NUL-terminated path; the handle stays open for the test process.
    assert!(!unsafe { libc::dlopen(ntdll.as_ptr(), libc::RTLD_NOW | libc::RTLD_GLOBAL) }.is_null());
    Some(dir)
}

fn cpath(dir: &std::path::Path, name: &str) -> CString { CString::new(dir.join(name).to_str().unwrap()).unwrap() }

#[test]
fn real_unix_library_publishes_its_table_through_the_process_loader() {
    let Some(dir) = unix_dir() else { return };
    let mut seen = None;
    let loaded = load(&cpath(&dir, "ws2_32.so"), b"ws2_32.so", 0, |name, base, end, entries| {
        seen = Some((name.to_vec(), base, end, entries.to_vec(), entries.as_ptr() as u64)); Ok(())
    }).unwrap();
    let (name, base, end, entries, registered_at) = seen.expect("table registered");
    // The kernel checks the registered table lies inside the module and reads
    // entries from that address on every call: it must be the export itself.
    assert_eq!(registered_at, loaded.funcs, "registration names the module's own table, not a copy");
    assert_eq!(name, b"ws2_32.so");
    assert_ne!(loaded.module, 0);
    assert!(base <= loaded.funcs && loaded.funcs < end);
    assert!(!entries.is_empty() && entries.iter().all(|entry| *entry >= base && *entry < end));
    // SAFETY: the table is the live exported array just registered.
    assert_eq!(unsafe { *(loaded.funcs as *const u64) }, entries[0]);
    let wow = load(&cpath(&dir, "ws2_32.so"), b"ws2_32.so", abi::FLAG_WOW64, |_, _, _, _| Ok(())).unwrap();
    assert_ne!(wow.funcs, loaded.funcs, "WoW64 selects its own table");
    assert_eq!(wow.module, loaded.module, "a second open names the same loaded object");
}

#[test]
fn table_bounds_come_from_the_symbol_size() {
    let Some(dir) = unix_dir() else { return };
    let loaded = load(&cpath(&dir, "ws2_32.so"), b"ws2_32.so", 0, |_, _, _, _| Ok(())).unwrap();
    let table = table_at(loaded.funcs).unwrap();
    // The library's exported table holds five entries (40 bytes).
    assert_eq!(table.entries.len(), 5);
}

#[test]
fn missing_library_is_dll_not_found_and_registers_nothing() {
    let mut called = false;
    let path = CString::new("/nonexistent/oxide/ws2_32.so").unwrap();
    assert_eq!(load(&path, b"ws2_32.so", 0, |_, _, _, _| { called = true; Ok(()) }), Err(abi::STATUS_DLL_NOT_FOUND));
    assert!(!called);
}

#[test]
fn object_without_either_entry_is_entrypoint_not_found() {
    let Some(dir) = unix_dir() else { return };
    // ntdll.so publishes no module Unix-call table and no init entry.
    let result = load(&cpath(&dir, "ntdll.so"), b"ntdll.so", abi::FLAG_BY_NAME, |_, _, _, _| Ok(()));
    assert_eq!(result, Err(abi::STATUS_ENTRYPOINT_NOT_FOUND));
}

#[test]
fn registration_refusal_keeps_its_status() {
    let Some(dir) = unix_dir() else { return };
    let result = load(&cpath(&dir, "ws2_32.so"), b"ws2_32.so", abi::FLAG_BY_NAME, |_, _, _, _| Err(abi::STATUS_NO_MEMORY));
    assert_eq!(result, Err(abi::STATUS_NO_MEMORY));
}

#[test]
fn unload_retires_tables_only_when_the_object_leaves() {
    let Some(dir) = unix_dir() else { return };
    let path = cpath(&dir, "kerberos.so");
    let first = load(&path, b"kerberos.so", abi::FLAG_BY_NAME, |_, _, _, _| Ok(())).unwrap();
    let second = load(&path, b"kerberos.so", abi::FLAG_BY_NAME, |_, _, _, _| Ok(())).unwrap();
    assert_eq!(unload(second.module), Ok((0, 0)), "one reference remains");
    let (funcs, _) = unload(first.module).unwrap();
    assert_eq!(funcs, first.funcs, "last close retires the table");
}

#[test]
fn helper_refuses_malformed_requests_before_loading() {
    let mut request = abi::Request { version: abi::VERSION, op: abi::OP_LOAD, ..abi::Request::default() };
    // SAFETY: a live, exclusively owned request record.
    assert_eq!(unsafe { super::helper::serve(&mut request) }, abi::INVALID);
    assert_eq!(unsafe { super::helper::serve(std::ptr::null_mut()) }, abi::INVALID);
    let name = CStr::from_bytes_with_nul(b"x.so\0").unwrap();
    let path = CStr::from_bytes_with_nul(b"/nonexistent/x.so\0").unwrap();
    let mut request = abi::Request { version: abi::VERSION, op: abi::OP_LOAD, path_len: 17, name_len: 4,
        path: path.as_ptr() as u64, name: name.as_ptr() as u64, ..abi::Request::default() };
    assert_eq!(unsafe { super::helper::serve(&mut request) }, abi::STATUS_DLL_NOT_FOUND);
    request.path_len = 3;
    assert_eq!(unsafe { super::helper::serve(&mut request) }, abi::INVALID, "length must match the copy");
}

#[test]
fn registration_rejects_unowned_shapes_before_syscall() {
    assert_eq!(register_unixlib(b"", 0x1000, 0x2000, &[0x1100]), Err(abi::INVALID));
    assert_eq!(register_unixlib(b"win32u.so", 0x2000, 0x1000, &[0x2100]), Err(abi::INVALID));
    assert_eq!(register_unixlib(b"win32u\0.so", 0x1000, 0x2000, &[0x1100]), Err(abi::INVALID));
}

/// The gate walks a library and its Wine-runtime dependencies: the audio
/// and Vulkan libraries bind every `ntdll.so` name to a server here; the
/// ones needing the Wine server or hosted configuration are refused by name,
/// before the dynamic loader opens them.
#[test]
fn import_gate_admits_served_libraries_and_refuses_the_rest() {
    use super::imports::{check, check_closure, Unserved, STATUS_PROCEDURE_NOT_FOUND};
    let Some(dir) = unix_dir() else { return };
    let ntdll = std::fs::read(dir.join("ntdll.so")).unwrap();
    let object = elf::parse_shared_object(&ntdll, elf::EM_X86_64).unwrap();
    let defined: std::collections::BTreeSet<String> = elf::collect_dynamic_symbols(&ntdll, &object).unwrap().iter()
        .map(|symbol| String::from_utf8_lossy(symbol.name).into_owned()).collect();
    let defines = |name: &str| defined.contains(name);
    for served in ["winepulse.so", "winealsa.so", "winevulkan.so", "opengl32.so", "ws2_32.so", "wineps.so", "winegstreamer.so"] {
        assert_eq!(check_closure(&dir.join(served), &defines).unwrap(), [], "{served}");
        assert_eq!(check(&cpath(&dir, served)), Ok(()), "{served}");
    }
    let refused = |object: &str, name: &str| vec![Unserved { object: object.into(), name: name.into() }];
    assert_eq!(check_closure(&dir.join("nsiproxy.so"), &defines).unwrap(), refused("nsiproxy.so", "wine_server_call"));
    assert_eq!(check_closure(&dir.join("winspool.so"), &defines).unwrap(), refused("winspool.so", "ntdll_get_unix_file_name"));
    let mut called = false;
    assert_eq!(load(&cpath(&dir, "nsiproxy.so"), b"nsiproxy.so", abi::FLAG_BY_NAME, |_, _, _, _| { called = true; Ok(()) }),
        Err(STATUS_PROCEDURE_NOT_FOUND));
    assert!(!called);
    // winevulkan.so needs win32u.so from the same directory: the walk reaches it.
    let none = |_: &str| true;
    let closure = check_closure(&dir.join("winevulkan.so"), &none).unwrap();
    assert!(closure.iter().any(|entry| entry.object == "win32u.so"), "{closure:?}");
    assert!(closure.iter().all(|entry| entry.object != "ntdll.so"));
}
