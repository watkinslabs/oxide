use super::*;

/// The table is the service boundary: every name in it is a system service
/// of the shipped module, never a user-mode library routine.
#[test]
fn every_name_is_a_system_service() {
    let library: alloc::vec::Vec<&str> = SERVICES.iter().map(|(name, _)| *name)
        .filter(|name| !pe::ntdll::syscalls::is_kernel_syscall(name))
        .map(|name| core::str::from_utf8(name).unwrap()).collect();
    assert!(library.is_empty(), "library routines in the service table: {library:?}");
}

#[test]
fn each_name_and_each_service_appears_once() {
    for (i, (name, service)) in SERVICES.iter().enumerate() {
        for (other, other_service) in &SERVICES[i + 1..] {
            assert_ne!(name, other, "{}", core::str::from_utf8(name).unwrap());
            assert_ne!(service, other_service, "{}", core::str::from_utf8(name).unwrap());
        }
    }
}

#[test]
fn library_routines_and_unknown_names_select_nothing() {
    for name in [&b"RtlAllocateHeap"[..], b"memcpy", b"RtlSetIoCompletionCallback", b"LdrLoadDll", b"NtNotAnExport"] {
        assert_eq!(service_for_export(name), None, "{}", core::str::from_utf8(name).unwrap());
    }
}

#[test]
fn published_services_select_their_service() {
    use syscall::nt::NtService as S;
    for (name, service) in [(&b"NtOpenIoCompletion"[..], S::NtOpenIoCompletion), (b"NtQueryIoCompletion", S::NtQueryIoCompletion),
        (b"NtSuspendProcess", S::NtSuspendProcess), (b"NtDebugContinue", S::NtDebugContinue),
        (b"NtCreateDirectoryObject", S::NtCreateDirectoryObject), (b"NtLoadKeyEx", S::NtLoadKeyEx),
        (b"NtGetContextThread", S::NtGetContextThread), (b"NtSetContextThread", S::NtSetContextThread)] {
        assert_eq!(service_for_export(name), Some(service), "{}", core::str::from_utf8(name).unwrap());
    }
    assert_eq!(service_for_export(b"NtFlushBuffersFileEx"), Some(S::NtFlushBuffersFileEx));
    assert_eq!(service_for_export(b"NtFlushProcessWriteBuffers"), Some(S::NtFlushProcessWriteBuffers));
    assert_eq!(service_for_export(b"NtWaitForMultipleObjects32"), Some(S::NtWaitForMultipleObjects32));
}
