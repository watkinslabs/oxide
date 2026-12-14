use super::*;
use sched::nt_object::NtHandleTable;

/// A closed or never-opened handle fails before any owner reads the code;
/// an object without a file side is a type mismatch.
#[test]
fn the_handle_decides_before_the_code() {
    let table = NtHandleTable::new();
    assert_eq!(owner(None), ControlOwner::Fail(STATUS_INVALID_HANDLE));
    assert_eq!(owner(Some(&table.new_object(NtObjectType::Event))), ControlOwner::Fail(STATUS_OBJECT_TYPE_MISMATCH));
    assert_eq!(owner(Some(&table.new_object(NtObjectType::Key))), ControlOwner::Fail(STATUS_OBJECT_TYPE_MISMATCH));
}

/// Sockets, devices, filesystem devices and files each reach their own owner;
/// a file control no owner claims is not supported.
#[test]
fn each_file_side_object_has_one_owner() {
    let table = NtHandleTable::new();
    assert_eq!(owner(Some(&table.new_socket(0))), ControlOwner::Socket);
    assert_eq!(owner(Some(&table.new_object(NtObjectType::Device))), ControlOwner::Device);
    assert_eq!(owner(Some(&table.new_fs_device_file(sched::nt_object::NtFsDevice::MountManager, 0))),
        ControlOwner::FsDevice(sched::nt_object::NtFsDevice::MountManager));
    assert_eq!(owner(Some(&table.new_object(NtObjectType::File))), ControlOwner::File);
    assert_eq!(unclaimed_file_control(), STATUS_NOT_SUPPORTED);
}

/// A handle closed after use names nothing: the control is an invalid
/// handle, which Winsock reports as "not a socket".
#[test]
fn a_closed_socket_handle_is_an_invalid_handle() {
    let table = NtHandleTable::new();
    let handle = table.insert(table.new_socket(0), 0).unwrap();
    assert_eq!(owner(table.get(handle, 0).as_deref()), ControlOwner::Socket);
    assert!(table.close(handle));
    assert_eq!(owner(table.get(handle, 0).as_deref()), ControlOwner::Fail(STATUS_INVALID_HANDLE));
}
