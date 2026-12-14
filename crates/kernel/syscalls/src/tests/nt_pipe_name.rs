use super::*;

fn resolve(path: &str) -> Option<String> { sched::nt_object::resolve_symbolic_links(path).ok() }

#[test]
fn dos_pipe_names_reach_the_device_with_nested_components() {
    assert_eq!(classify(None, "\\??\\pipe\\lrpc\\pipe\\OLE_0000148300001483", resolve),
        Some(PipeTarget::Pipe("\\Device\\NamedPipe\\lrpc\\pipe\\OLE_0000148300001483".into())));
    assert_eq!(classify(None, "\\??\\PIPE\\svcctl", resolve), Some(PipeTarget::Pipe("\\Device\\NamedPipe\\svcctl".into())));
    assert_eq!(classify(None, "\\Device\\NamedPipe\\x", resolve), Some(PipeTarget::Pipe("\\Device\\NamedPipe\\x".into())));
}

#[test]
fn trailing_separator_names_the_device_root_and_none_the_device_itself() {
    assert_eq!(classify(None, "\\??\\PIPE\\", resolve), Some(PipeTarget::Device { root: true }));
    assert_eq!(classify(None, "\\??\\pipe", resolve), Some(PipeTarget::Device { root: false }));
    assert_eq!(classify(None, "\\Device\\NamedPipe", resolve), Some(PipeTarget::Device { root: false }));
    assert_eq!(classify(None, "\\Device\\NamedPipe\\", resolve), Some(PipeTarget::Device { root: true }));
}

#[test]
fn separators_ending_a_name_below_the_device_belong_to_the_pipe_name() {
    assert_eq!(classify(None, "\\??\\pipe\\x\\", resolve), Some(PipeTarget::Pipe("\\Device\\NamedPipe\\x\\".into())));
    assert_eq!(classify(None, "\\Device\\NamedPipe\\\\", resolve), Some(PipeTarget::Pipe("\\Device\\NamedPipe\\\\".into())),
        "a pipe named by one separator");
    assert_eq!(classify(None, "\\Device\\NamedPipe\\wine-test\\", resolve), Some(PipeTarget::Pipe("\\Device\\NamedPipe\\wine-test\\".into())));
    assert_eq!(classify(None, "\\Device\\NamedPipe\\wine-test", resolve), Some(PipeTarget::Pipe("\\Device\\NamedPipe\\wine-test".into())));
}

#[test]
fn root_relative_names_resolve_below_the_device_directory() {
    assert_eq!(classify(Some("\\Device\\NamedPipe"), "Win32.Pipes.1", resolve),
        Some(PipeTarget::Pipe("\\Device\\NamedPipe\\Win32.Pipes.1".into())));
}

#[test]
fn file_names_are_not_pipe_targets() {
    assert_eq!(classify(None, "\\??\\C:\\windows\\win.ini", resolve), None);
    assert_eq!(classify(None, "\\BaseNamedObjects\\x", resolve), None);
}

#[test]
fn maximum_counted_pipe_name_reaches_the_pipe_device() {
    let name: String = core::iter::repeat('a').take(32_766).collect();
    let path = alloc::format!("\\Device\\NamedPipe\\{name}");
    assert_eq!(classify(None, &path, resolve), Some(PipeTarget::Pipe(path)));
}

fn wait_buffer(timeout: i64, specified: bool, name: &str) -> alloc::vec::Vec<u8> {
    let units: alloc::vec::Vec<u16> = name.encode_utf16().collect();
    let mut bytes = alloc::vec::Vec::new();
    bytes.extend_from_slice(&timeout.to_le_bytes());
    bytes.extend_from_slice(&((units.len() * 2) as u32).to_le_bytes());
    bytes.push(u8::from(specified));
    bytes.push(0);
    for unit in units { bytes.extend_from_slice(&unit.to_le_bytes()); }
    while bytes.len() < 16 { bytes.push(0); }
    bytes
}

#[test]
fn wait_buffer_decodes_name_and_optional_timeout() {
    let request = wait_request(&wait_buffer(-10_000, true, "lrpc\\epmapper")).unwrap();
    assert_eq!(request, PipeWaitRequest { path: "\\Device\\NamedPipe\\lrpc\\epmapper".into(), timeout: Some(-10_000) });
    assert_eq!(wait_request(&wait_buffer(5, false, "a")).unwrap().timeout, None);
    let mut short = wait_buffer(0, true, "abcd");
    short.truncate(18);
    assert_eq!(wait_request(&short), Err(STATUS_INVALID_PARAMETER));
    assert_eq!(wait_request(&[0u8; 15]), Err(STATUS_INVALID_PARAMETER));
}
