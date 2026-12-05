// Per-call Win32 console traces behind `debug-wintrace` (04§4.0). Each line
// costs the guest about 20 us per byte on the serial console, and these three
// fire per retrieved message, per probed open and per resource lookup.
// Included by path from `wintrace_hosted.rs`, so this file names nothing but
// `klog`.

/// One retrieved message. # C: O(1)
#[cfg_attr(not(feature = "debug-wintrace"), allow(unused_variables))]
pub(crate) fn get_message(hwnd: u64, message: u64) {
    #[cfg(feature = "debug-wintrace")] {
        klog::write_raw(b"[WINDOWS-GETMESSAGE] hwnd=");
        klog::write_hex_u64(hwnd);
        klog::write_raw(b" msg=");
        klog::write_hex_u64(message);
        klog::write_raw(b"\n");
    }
}

/// One ShowWindow request, creation's included. # C: O(1)
#[cfg_attr(not(feature = "debug-wintrace"), allow(unused_variables))]
pub(crate) fn window_show(hwnd: u64, command: u64) {
    #[cfg(feature = "debug-wintrace")] {
        klog::write_raw(b"[WINDOWS-WINDOW-SHOW] hwnd=");
        klog::write_hex_u64(hwnd);
        klog::write_raw(b" command=");
        klog::write_hex_u64(command);
        klog::write_raw(b"\n");
    }
}

/// One failing NT path open that the per-process budget admitted. A loader's
/// search-path walk makes dozens of routine not-found probes. # C: O(path length)
#[cfg_attr(not(feature = "debug-wintrace"), allow(unused_variables))]
pub(crate) fn open_failure(status: u64, path: &str) {
    #[cfg(feature = "debug-wintrace")] {
        klog::write_raw(b"[WINDOWS-NT-OPEN-FAIL] status=");
        klog::write_hex_u64(status);
        klog::write_raw(b" path=");
        klog::write_raw(path.as_bytes());
        klog::write_raw(b"\n");
    }
}

/// One NT registry event: `kind` (`open`, `create`, `reparse`, `handle`),
/// the hive selector or root handle, the options or access, the status and
/// the name. # C: O(name)
#[cfg_attr(not(feature = "debug-ntreg"), allow(unused_variables))]
pub(crate) fn registry(kind: &'static [u8], start: u64, options: u64, status: u64, name: &str) {
    #[cfg(feature = "debug-ntreg")] {
        klog::write_raw(b"[WINDOWS-NT-REG] ");
        klog::write_raw(kind);
        klog::write_raw(b" pid=");
        klog::write_hex_u64(sched::live::current().map_or(0, |cur| u64::from(cur.thread_group.leader_pid().tid)));
        klog::write_raw(b" start="); klog::write_hex_u64(start);
        klog::write_raw(b" options="); klog::write_hex_u64(options);
        klog::write_raw(b" status="); klog::write_hex_u64(status);
        klog::write_raw(b" name="); klog::write_raw(name.as_bytes());
        klog::write_raw(b"\n");
    }
}

/// A registry exchange that failed below the reply, tearing the process's
/// endpoint (KI-1671): the stage, the socket's errno and the process.
/// # C: O(1)
#[cfg_attr(not(feature = "debug-ntreg"), allow(unused_variables))]
pub(crate) fn registry_exchange(stage: &'static [u8], errno: i64) {
    #[cfg(feature = "debug-ntreg")] {
        klog::write_raw(b"[WINDOWS-NT-REG-EXCHANGE] fail stage=");
        klog::write_raw(stage);
        klog::write_raw(b" errno=");
        klog::write_hex_u64(errno as u64);
        klog::write_raw(b" pid=");
        klog::write_hex_u64(sched::live::current().map_or(0, |cur| u64::from(cur.thread_group.leader_pid().tid)));
        klog::write_raw(b"\n");
    }
}

/// One resource directory lookup. # C: O(1)
#[cfg_attr(not(feature = "debug-wintrace"), allow(unused_variables))]
pub(crate) fn resource(ty: u64, name: u64, language: u64, level: u64, directory: bool, result: u64) {
    #[cfg(feature = "debug-wintrace")] {
        klog::write_raw(b"[WINDOWS-RESOURCE] type=");
        klog::write_hex_u64(ty); klog::write_raw(b" name=");
        klog::write_hex_u64(name); klog::write_raw(b" lang=");
        klog::write_hex_u64(language); klog::write_raw(b" level=");
        klog::write_hex_u64(level); klog::write_raw(b" dir=");
        klog::write_hex_u64(directory as u64); klog::write_raw(b" result=");
        klog::write_hex_u64(result); klog::write_raw(b"\n");
    }
}
