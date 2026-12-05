use super::*;

#[test]
fn every_published_export_selects_a_service_except_the_two_machine_code_entries() {
    let mut without = alloc::vec::Vec::new();
    for (index, name) in NTDLL_EXPORTS.iter().enumerate() {
        if service_for_index(index).is_none() { without.push(core::str::from_utf8(name).unwrap()); }
    }
    assert_eq!(without, ["DbgBreakPoint", "__chkstk", "__C_specific_handler"]);
}

#[test]
fn a_name_outside_the_catalog_selects_nothing() {
    assert_eq!(service_for_export(b"NtNotAnExport"), None);
    assert_eq!(service_for_index(NTDLL_EXPORTS.len()), None);
}

#[test]
fn an_export_name_selects_the_service_its_index_selects() {
    for (index, name) in NTDLL_EXPORTS.iter().enumerate() {
        assert_eq!(service_for_export(name), service_for_index(index), "{}", core::str::from_utf8(name).unwrap());
    }
}

/// The completion-port open and query services are published, so the
/// runtime's stubs for them reach the kernel instead of being refused.
#[test]
fn the_completion_port_open_and_query_services_are_published() {
    assert_eq!(service_for_export(b"NtOpenIoCompletion"), Some(syscall::nt::NtService::NtOpenIoCompletion));
    assert_eq!(service_for_export(b"NtQueryIoCompletion"), Some(syscall::nt::NtService::NtQueryIoCompletion));
}

/// The token-open-with-attributes, process suspend/resume and next-process
/// services are published, so their runtime stubs reach the kernel.
#[test]
fn the_token_ex_and_process_walk_services_are_published() {
    use syscall::nt::NtService as S;
    for (name, service) in [(&b"NtOpenProcessTokenEx"[..], S::NtOpenProcessTokenEx), (b"NtOpenThreadTokenEx", S::NtOpenThreadTokenEx),
        (b"NtSuspendProcess", S::NtSuspendProcess), (b"NtResumeProcess", S::NtResumeProcess), (b"NtGetNextProcess", S::NtGetNextProcess), (b"NtCreateDebugObject", S::NtCreateDebugObject), (b"NtDebugActiveProcess", S::NtDebugActiveProcess), (b"NtRemoveProcessDebug", S::NtRemoveProcessDebug), (b"NtWaitForDebugEvent", S::NtWaitForDebugEvent), (b"NtDebugContinue", S::NtDebugContinue)] {
        assert_eq!(service_for_export(name), Some(service));
    }
}

/// Directory objects are created through the published service, so private
/// namespaces reach the kernel's object directory owner.
#[test]
fn the_directory_create_service_is_published() {
    assert_eq!(service_for_export(b"NtCreateDirectoryObject"), Some(syscall::nt::NtService::NtCreateDirectoryObject));
}

/// Every key service the runtime exports is published, so none is refused
/// before it reaches the registry owner.
#[test]
fn the_key_services_are_published() {
    assert_eq!(service_for_export(b"NtNotifyChangeMultipleKeys"), Some(syscall::nt::NtService::NtNotifyChangeMultipleKeys));
    assert_eq!(service_for_export(b"NtLoadKey2"), Some(syscall::nt::NtService::NtLoadKey2));
    assert_eq!(service_for_export(b"NtLoadKeyEx"), Some(syscall::nt::NtService::NtLoadKeyEx));
    assert_eq!(service_for_export(b"NtQueryMultipleValueKey"), Some(syscall::nt::NtService::NtQueryMultipleValueKey));
    assert_eq!(service_for_export(b"NtSetInformationKey"), Some(syscall::nt::NtService::NtSetInformationKey));
    assert_eq!(service_for_export(b"NtReplaceKey"), Some(syscall::nt::NtService::NtReplaceKey));
    assert_eq!(service_for_export(b"NtRestoreKey"), Some(syscall::nt::NtService::NtRestoreKey));
    assert_eq!(service_for_export(b"NtCreateKeyTransacted"), Some(syscall::nt::NtService::NtCreateKeyTransacted));
    assert_eq!(service_for_export(b"NtOpenKeyTransacted"), Some(syscall::nt::NtService::NtOpenKeyTransacted));
    assert_eq!(service_for_export(b"NtOpenKeyTransactedEx"), Some(syscall::nt::NtService::NtOpenKeyTransactedEx));
}
