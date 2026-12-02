//! Hosted execution of the production per-call Win32 trace emitters: a routine
//! not-found open, a retrieved message, a ShowWindow and a resource lookup cost
//! the serial console nothing unless `debug-wintrace` is built in. The serial
//! console charges about 20 us of guest CPU per byte.
#![allow(dead_code)]

mod klog {
    use std::cell::Cell;
    thread_local! { pub static BYTES: Cell<usize> = const { Cell::new(0) }; }
    pub fn write_raw(bytes: &[u8]) { BYTES.with(|n| n.set(n.get() + bytes.len())); }
    pub fn write_hex_u64(_: u64) { BYTES.with(|n| n.set(n.get() + 16)); }
}
mod wintrace {
    #[allow(unused_imports)]
    use super::klog;
    include!("wintrace.rs");
}

/// Console bytes written while `emit` runs.
fn bytes_of(emit: impl FnOnce()) -> usize {
    klog::BYTES.with(|n| n.set(0));
    emit();
    klog::BYTES.with(|n| n.get())
}

/// A default build writes nothing; a trace build writes a line, so the control
/// fails if the emitter were reduced to a no-op in both configurations.
fn assert_gated(what: &str, bytes: usize) {
    if cfg!(feature = "debug-wintrace") { assert!(bytes > 20, "trace build lost the {what} trace: {bytes}"); }
    else { assert_eq!(bytes, 0, "a default build wrote {bytes} console bytes for {what}"); }
}

#[test]
fn a_routine_not_found_open_writes_no_console_text_without_the_trace_feature() {
    assert_gated("an open failure", bytes_of(|| wintrace::open_failure(0xc000_0034, "\\??\\C:\\Users\\desktop.ini")));
}

#[test]
fn a_retrieved_message_writes_no_console_text_without_the_trace_feature() {
    assert_gated("a GetMessage retrieval", bytes_of(|| wintrace::get_message(0x1002a, 0x200)));
}

#[test]
fn a_show_window_writes_no_console_text_without_the_trace_feature() {
    assert_gated("a ShowWindow", bytes_of(|| wintrace::window_show(0x1002a, 5)));
}

#[test]
fn a_resource_lookup_writes_no_console_text_without_the_trace_feature() {
    assert_gated("a resource lookup", bytes_of(|| wintrace::resource(5, 1, 0x409, 3, false, 0x1000)));
}
