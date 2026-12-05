use super::*;

const IMAGE: PsAttribute = PsAttribute { attribute: PS_ATTRIBUTE_IMAGE_NAME, size: 76, value: 0x1000, return_length: 0 };
const CLIENT: PsAttribute = PsAttribute { attribute: PS_ATTRIBUTE_CLIENT_ID, size: 16, value: 0x2000, return_length: 0 };
const INFO: PsAttribute = PsAttribute { attribute: PS_ATTRIBUTE_IMAGE_INFO, size: 64, value: 0x3000, return_length: 0 };

fn machine(value: u16) -> PsAttribute {
    PsAttribute { attribute: PS_ATTRIBUTE_MACHINE_TYPE, size: 2, value: value as u64, return_length: 0 }
}

#[test]
fn attribute_numbers_match_the_published_enumeration() {
    assert_eq!(PS_ATTRIBUTE_PARENT_PROCESS, 0x0006_0000);
    assert_eq!(PS_ATTRIBUTE_DEBUG_PORT, 0x0006_0001);
    assert_eq!(PS_ATTRIBUTE_TOKEN, 0x0006_0002);
    assert_eq!(PS_ATTRIBUTE_CLIENT_ID, 0x0001_0003);
    assert_eq!(PS_ATTRIBUTE_TEB_ADDRESS, 0x0001_0004);
    assert_eq!(PS_ATTRIBUTE_IMAGE_NAME, 0x0002_0005);
    assert_eq!(PS_ATTRIBUTE_IMAGE_INFO, 0x0000_0006);
    assert_eq!(PS_ATTRIBUTE_HANDLE_LIST, 0x0002_000b);
    assert_eq!(PS_ATTRIBUTE_JOB_LIST, 0x0002_0013);
    assert_eq!(PS_ATTRIBUTE_MACHINE_TYPE, 0x0006_001c);
}

#[test]
fn wineboot_native_child_request_is_admitted() {
    // CreateProcessW with PROC_THREAD_ATTRIBUTE_MACHINE_TYPE = native and
    // inherit = TRUE: image name, client id, image info, machine.
    let attrs = admit(&[IMAGE, CLIENT, INFO, machine(NATIVE_MACHINE)], true).unwrap();
    assert_eq!(attrs.machine, NATIVE_MACHINE);
    assert_eq!(attrs.image_name, Some(IMAGE));
    assert_eq!(attrs.client_id, Some(CLIENT));
    assert_eq!(attrs.image_info, Some(INFO));
    assert_eq!(attrs.handle_list, None);
}

#[test]
fn absent_machine_takes_the_native_image() {
    assert_eq!(admit(&[IMAGE, CLIENT, INFO], false).unwrap().machine, 0);
    assert_eq!(admit_machine(0, NATIVE_MACHINE), Ok(NATIVE_MACHINE));
}

#[test]
fn a_machine_without_an_emulation_layer_is_not_supported() {
    const I386: u16 = 0x014c;
    let foreign = if NATIVE_MACHINE == 0x8664 { 0xaa64 } else { 0x8664 };
    assert_eq!(admit(&[IMAGE, machine(I386)], false), Err(STATUS_NOT_SUPPORTED));
    assert_eq!(admit_machine(foreign, NATIVE_MACHINE), Err(STATUS_NOT_SUPPORTED));
    assert_eq!(admit_machine(0xaa64, 0xaa64), Ok(0xaa64));
    assert_eq!(admit_machine(0x8664, 0x8664), Ok(0x8664));
}

#[test]
fn image_name_is_required_and_well_formed() {
    assert_eq!(admit(&[CLIENT], false), Err(STATUS_INVALID_PARAMETER));
    let odd = PsAttribute { size: 7, ..IMAGE };
    assert_eq!(admit(&[odd], false), Err(STATUS_INVALID_PARAMETER));
    let null = PsAttribute { value: 0, ..IMAGE };
    assert_eq!(admit(&[null], false), Err(STATUS_INVALID_PARAMETER));
}

#[test]
fn handle_list_is_consumed_only_under_inheritance() {
    let list = PsAttribute { attribute: PS_ATTRIBUTE_HANDLE_LIST, size: 16, value: 0x4000, return_length: 0 };
    assert_eq!(select(&[IMAGE, list], false).handle_list, None);
    assert_eq!(select(&[IMAGE, list], true).handle_list, Some(list));
}

#[test]
fn unknown_and_output_only_records_do_not_refuse_creation() {
    let teb = PsAttribute { attribute: PS_ATTRIBUTE_TEB_ADDRESS, size: 8, value: 0x5000, return_length: 0 };
    let unknown = PsAttribute { attribute: 30 | PS_ATTRIBUTE_INPUT, size: 4, value: 1, return_length: 0 };
    assert!(admit(&[IMAGE, teb, unknown], false).is_ok());
}

#[test]
fn record_count_truncates_and_bounds() {
    assert_eq!(record_count(7), None);
    assert_eq!(record_count(8), Some(0));
    assert_eq!(record_count(8 + 4 * 32), Some(4));
    assert_eq!(record_count(8 + 4 * 32 + 16), Some(4));
    assert_eq!(record_count(8 + 65 * 32), None);
}

#[test]
fn output_records_are_clipped_to_the_caller_slot() {
    assert_eq!(output_bytes(8, CLIENT_ID_BYTES), 8);
    assert_eq!(output_bytes(32, CLIENT_ID_BYTES), CLIENT_ID_BYTES);
}

#[test]
fn image_name_translates_through_the_nt_path_owner() {
    let units: alloc::vec::Vec<u16> = r"\??\C:\windows\system32\services.exe".encode_utf16().collect();
    let (vfs, dos) = image_paths(&units).unwrap();
    assert_eq!(vfs, "/windows/c/windows/system32/services.exe");
    assert_eq!(dos, r"C:\windows\system32\services.exe");
    let host: alloc::vec::Vec<u16> = r"\??\Z:\usr\bin\x.exe".encode_utf16().collect();
    assert_eq!(image_paths(&host).unwrap().0, "/windows/z/usr/bin/x.exe");
    let relative: alloc::vec::Vec<u16> = "services.exe".encode_utf16().collect();
    assert_eq!(image_paths(&relative), None);
}

fn socket_file() -> vfs::FileRef {
    let inode = net::sock::make_inet_socket_inode(alloc::sync::Arc::new(net::sock::InetSocket::new_udp()));
    let dentry = vfs::Dentry::new(None, "child-descriptor".into(), inode.clone());
    vfs::File::new(inode, dentry, vfs::OpenFlags::O_RDWR)
}

#[test]
fn a_child_starts_with_its_creators_descriptors_as_exec_leaves_them() {
    let parent = vfs::FdTable::new();
    let kept = parent.install_limit(socket_file(), vfs::OpenFlags::empty(), 16).unwrap();
    let dropped = parent.install_limit(socket_file(), vfs::OpenFlags::O_CLOEXEC, 16).unwrap();
    let child = child_descriptors(&parent);
    assert!(alloc::sync::Arc::ptr_eq(&child.get(kept).unwrap(), &parent.get(kept).unwrap()));
    assert!(child.get(dropped).is_err(), "close-on-exec descriptors do not reach the child");
    assert!(parent.get(dropped).is_ok(), "the creator keeps its own table");
}

#[test]
fn a_handle_list_holds_whole_handles_within_the_bound() {
    assert_eq!(handle_list_count(0), Some(0));
    assert_eq!(handle_list_count(16), Some(2));
    assert_eq!(handle_list_count(12), None);
    assert_eq!(handle_list_count((MAX_HANDLE_LIST + 1) * 8), None);
}

#[test]
fn only_a_real_console_handle_is_duplicated_into_the_child() {
    assert!(console_is_handle(0x44));
    assert!(!console_is_handle(0), "no console");
    assert!(!console_is_handle(u64::MAX), "allocate a console");
    assert!(!console_is_handle((-2i64) as u64), "allocate a windowless console");
    assert!(!console_is_handle((-3i64) as u64), "shell console");
    assert!(!console_is_handle(1 << 40), "not a handle value");
}

/// A process made under a parent attribute reports that parent, not the
/// task that issued the creation; one no NT creation made keeps its
/// creating task's id.
#[test]
fn the_reported_parent_is_the_creation_parent() {
    assert_eq!(reported_parent(40, 77), 40);
    assert_eq!(reported_parent(0, 77), 77);
}

/// The parent attribute is selected from the list for the creation to act on.
#[test]
fn the_parent_attribute_is_selected() {
    let record = PsAttribute { attribute: PS_ATTRIBUTE_PARENT_PROCESS, size: 8, value: 0x44, return_length: 0 };
    assert_eq!(select(&[record], false).parent, Some(0x44));
}
