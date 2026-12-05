//! Display configuration: the one active path, its records, and each device-info packet.
use super::*;

const LUID: u64 = 1;
fn active() -> Active { Active { mode: DisplayMode { width: 1280, height: 800, bits: 32, frequency: 60, dpi: 96 }, luid: LUID } }
fn u32_at(bytes: &[u8], offset: usize) -> u32 { u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap()) }
fn text(bytes: &[u8], offset: usize, chars: usize) -> alloc::string::String {
    let units: Vec<u16> = (0..chars).map(|i| u16::from_le_bytes([bytes[offset + 2 * i], bytes[offset + 2 * i + 1]])).take_while(|u| *u != 0).collect();
    alloc::string::String::from_utf16(&units).unwrap()
}
fn packet(kind: i32, size: usize, luid: u64, id: u32) -> Vec<u8> {
    let mut bytes = vec![0xaau8; size.max(HEADER_BYTES)];
    bytes[0..4].copy_from_slice(&kind.to_le_bytes());
    bytes[4..8].copy_from_slice(&(size as u32).to_le_bytes());
    bytes[8..16].copy_from_slice(&luid.to_le_bytes());
    bytes[16..20].copy_from_slice(&id.to_le_bytes());
    bytes
}

#[test]
fn buffer_sizes_count_one_path_and_its_modes() {
    assert_eq!(buffer_sizes(QDC_ONLY_ACTIVE_PATHS, true), Ok((1, 2)));
    assert_eq!(buffer_sizes(QDC_ALL_PATHS | QDC_VIRTUAL_MODE_AWARE, true), Ok((1, 3)));
    assert_eq!(buffer_sizes(QDC_DATABASE_CURRENT, false), Ok((0, 0)));
    for bad in [0, QDC_ALL_PATHS | QDC_ONLY_ACTIVE_PATHS, QDC_ONLY_ACTIVE_PATHS | 0x20, QDC_VIRTUAL_MODE_AWARE] {
        assert_eq!(buffer_sizes(bad, true), Err(ERROR_INVALID_PARAMETER), "{bad:#x}");
    }
}

#[test]
fn query_admission_order() {
    let ok = |flags, topology| query(flags, 1, 2, topology, Some(active())).status;
    assert_eq!(query(QDC_ONLY_ACTIVE_PATHS, 0, 2, false, Some(active())).status, ERROR_INVALID_PARAMETER);
    assert_eq!(query(QDC_ONLY_ACTIVE_PATHS, 1, 0, false, Some(active())).status, ERROR_INVALID_PARAMETER);
    assert_eq!(ok(0, false), ERROR_INVALID_PARAMETER);
    // The stored database needs a topology pointer and the others refuse one.
    assert_eq!(ok(QDC_DATABASE_CURRENT, false), ERROR_INVALID_PARAMETER);
    assert_eq!(ok(QDC_ONLY_ACTIVE_PATHS, true), ERROR_INVALID_PARAMETER);
    assert_eq!(ok(QDC_ONLY_ACTIVE_PATHS | 0x20, false), ERROR_INVALID_PARAMETER);
    let database = query(QDC_DATABASE_CURRENT, 1, 2, true, Some(active()));
    assert_eq!((database.status, database.topology), (ERROR_SUCCESS, Some(1)));
    // Too few modes: the topology is still stored, nothing else.
    let short = query(QDC_DATABASE_CURRENT | QDC_VIRTUAL_MODE_AWARE, 1, 2, true, Some(active()));
    assert_eq!((short.status, short.topology, short.paths.len()), (ERROR_INSUFFICIENT_BUFFER, Some(1), 0));
    let none = query(QDC_ONLY_ACTIVE_PATHS, 4, 8, false, None);
    assert_eq!((none.status, none.paths.len(), none.modes.len()), (ERROR_SUCCESS, 0, 0));
}

#[test]
fn the_active_path_joins_source_zero_and_target_zero_on_the_adapter() {
    let answer = query(QDC_ONLY_ACTIVE_PATHS, 1, 2, false, Some(active()));
    assert_eq!((answer.status, answer.paths.len(), answer.modes.len()), (ERROR_SUCCESS, PATH_BYTES, 2 * MODE_BYTES));
    let (path, modes) = (&answer.paths, &answer.modes);
    // Source: adapter, id 0, mode 0, in use.
    assert_eq!([u32_at(path, 0), u32_at(path, 4), u32_at(path, 8), u32_at(path, 12), u32_at(path, 16)], [1, 0, 0, 0, 1]);
    // Target: adapter, id 0, mode 1, DisplayPort, identity, identity, 60/1, progressive, available, in use.
    let target: Vec<u32> = (20..68).step_by(4).map(|at| u32_at(path, at)).collect();
    assert_eq!(target, [1, 0, 0, 1, 10, 1, 1, 60, 1, 1, 1, 1]);
    assert_eq!(u32_at(path, 68), 1, "active");
    // Source mode: 1280x800, 32 bpp, at the origin.
    assert_eq!([u32_at(modes, 0), u32_at(modes, 4), u32_at(modes, 8), u32_at(modes, 16), u32_at(modes, 20), u32_at(modes, 24), u32_at(modes, 28)], [1, 0, 1, 1280, 800, 4, 0]);
    let target_mode = &modes[MODE_BYTES..];
    assert_eq!([u32_at(target_mode, 0), u32_at(target_mode, 4), u32_at(target_mode, 8)], [2, 0, 1]);
    assert_eq!(u64::from_le_bytes(target_mode[16..24].try_into().unwrap()), 60 * 1280 * 800);
    let signal: Vec<u32> = (24..64).step_by(4).map(|at| u32_at(target_mode, at)).collect();
    assert_eq!(signal, [60 * 1280, 1, 60, 1, 1280, 800, 1280, 800, 255, 1]);
    // The stored database reports no total size.
    let database = query(QDC_DATABASE_CURRENT, 1, 2, true, Some(active()));
    assert_eq!([u32_at(&database.modes, MODE_BYTES + 48), u32_at(&database.modes, MODE_BYTES + 52)], [0, 0]);
}

#[test]
fn virtual_mode_aware_paths_index_source_target_and_desktop_image() {
    let answer = query(QDC_ONLY_ACTIVE_PATHS | QDC_VIRTUAL_MODE_AWARE, 1, 3, false, Some(active()));
    assert_eq!(answer.modes.len(), 3 * MODE_BYTES);
    // cloneGroupId invalid (low), source mode 0 (high); desktop image 2 (low), target mode 1 (high).
    assert_eq!((u32_at(&answer.paths, 12), u32_at(&answer.paths, 32)), (0xffff, 2 | 1 << 16));
    assert_eq!(u32_at(&answer.paths, 68), 1 | 8);
    let desktop = &answer.modes[2 * MODE_BYTES..];
    let fields: Vec<u32> = (0..64).step_by(4).map(|at| u32_at(desktop, at)).collect();
    assert_eq!(fields, [3, 0, 1, 0, 1280, 800, 0, 0, 1280, 800, 0, 0, 1280, 800, 0, 0]);
}

#[test]
fn source_name_is_the_gdi_device_of_the_adapters_source() {
    let mut bytes = packet(GET_SOURCE_NAME, SOURCE_NAME_BYTES, LUID, 0);
    assert_eq!(device_info(&mut bytes, SOURCE_NAME_BYTES as u32, Some(active())), (STATUS_SUCCESS, SOURCE_NAME_BYTES));
    assert_eq!(text(&bytes, HEADER_BYTES, 32), "\\\\.\\DISPLAY1");
    // Another adapter or source names nothing; a short packet is a bad parameter.
    for (luid, id) in [(2, 0), (LUID, 1)] {
        let mut other = packet(GET_SOURCE_NAME, SOURCE_NAME_BYTES, luid, id);
        assert_eq!(device_info(&mut other, SOURCE_NAME_BYTES as u32, Some(active())).0, STATUS_UNSUCCESSFUL);
    }
    let mut short = packet(GET_SOURCE_NAME, SOURCE_NAME_BYTES - 2, LUID, 0);
    assert_eq!(device_info(&mut short, (SOURCE_NAME_BYTES - 2) as u32, Some(active())).0, STATUS_INVALID_PARAMETER);
}

#[test]
fn target_name_names_the_monitor_device_interface() {
    let mut bytes = packet(GET_TARGET_NAME, TARGET_NAME_BYTES, LUID, 0);
    assert_eq!(device_info(&mut bytes, TARGET_NAME_BYTES as u32, Some(active())), (STATUS_SUCCESS, TARGET_NAME_BYTES));
    assert_eq!([u32_at(&bytes, 20), u32_at(&bytes, 24), u32_at(&bytes, 28), u32_at(&bytes, 32)], [0, 0x8000_0000, 0, 0]);
    assert_eq!(text(&bytes, 36, 64), "Display1");
    assert_eq!(text(&bytes, 164, 128), super::super::devices::MONITOR_INTERFACE);
    // No match: the record body is still cleared and handed back.
    let mut other = packet(GET_TARGET_NAME, TARGET_NAME_BYTES, 2, 0);
    assert_eq!(device_info(&mut other, TARGET_NAME_BYTES as u32, Some(active())), (STATUS_UNSUCCESSFUL, TARGET_NAME_BYTES));
    assert!(other[HEADER_BYTES..].iter().all(|b| *b == 0));
}

#[test]
fn preferred_mode_adapter_name_and_colour_info() {
    let mut mode = packet(GET_TARGET_PREFERRED_MODE, PREFERRED_MODE_BYTES, LUID, 0);
    assert_eq!(device_info(&mut mode, PREFERRED_MODE_BYTES as u32, Some(active())).0, STATUS_SUCCESS);
    assert_eq!([u32_at(&mode, 20), u32_at(&mode, 24), u32_at(&mode, 28)], [1280, 800, 0]);
    assert_eq!(u64::from_le_bytes(mode[32..40].try_into().unwrap()), 60 * 1280 * 800);
    assert_eq!([u32_at(&mode, 56), u32_at(&mode, 60), u32_at(&mode, 64), u32_at(&mode, 68)], [1280, 800, 1280, 800]);
    let mut adapter = packet(GET_ADAPTER_NAME, ADAPTER_NAME_BYTES, LUID, 7);
    assert_eq!(device_info(&mut adapter, ADAPTER_NAME_BYTES as u32, Some(active())).0, STATUS_SUCCESS);
    let path = text(&adapter, HEADER_BYTES, 128);
    assert!(path.starts_with("\\\\?\\PCI#VEN_") && path.ends_with("#{5B45201D-F2F2-4F3B-85BB-30FF1F953599}") && !path[4..].contains('\\'), "{path}");
    let mut colour = packet(GET_ADVANCED_COLOR_INFO, ADVANCED_COLOR_BYTES, LUID, 0);
    assert_eq!(device_info(&mut colour, ADVANCED_COLOR_BYTES as u32, Some(active())).0, STATUS_SUCCESS);
    assert_eq!([u32_at(&colour, 20), u32_at(&colour, 24), u32_at(&colour, 28)], [0, 0, 8]);
}

#[test]
fn unknown_types_and_short_headers_are_refused() {
    let mut header = packet(GET_SOURCE_NAME, HEADER_BYTES, LUID, 0);
    assert_eq!(device_info(&mut header, (HEADER_BYTES - 1) as u32, Some(active())).0, STATUS_UNSUCCESSFUL);
    for kind in [5, 6, 7, 8, 10, 11, -3, -4] {
        let mut bytes = packet(kind, 64, LUID, 0);
        assert_eq!(device_info(&mut bytes, 64, Some(active())), (STATUS_INVALID_PARAMETER, 0), "{kind}");
    }
    let mut inactive = packet(GET_SOURCE_NAME, SOURCE_NAME_BYTES, LUID, 0);
    assert_eq!(device_info(&mut inactive, SOURCE_NAME_BYTES as u32, None).0, STATUS_UNSUCCESSFUL);
}
