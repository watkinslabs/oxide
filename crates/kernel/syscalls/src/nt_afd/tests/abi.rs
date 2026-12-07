//! Socket-device ABI: control-code values, parameter records, address and
//! create translation, and the option table, as the Windows socket library
//! and object server define them.

use super::abi::*;
use super::abi_opt::{rule, types_admit, OptTypes, IPPROTO_IP, IPPROTO_TCP, SOL_SOCKET};
use sched::nt_object::socket::uapi::*;

#[test]
fn control_codes() {
    assert_eq!(IOCTL_AFD_BIND, 0x0001_2003);
    assert_eq!(IOCTL_AFD_LISTEN, 0x0001_200b);
    assert_eq!(IOCTL_AFD_RECV, 0x0001_2017);
    assert_eq!(IOCTL_AFD_POLL, 0x0001_2024);
    assert_eq!(IOCTL_AFD_GETSOCKNAME, 0x0001_202f);
    assert_eq!(IOCTL_AFD_EVENT_SELECT, 0x0001_2087);
    assert_eq!(IOCTL_AFD_GET_EVENTS, 0x0001_208b);
    assert_eq!(IOCTL_AFD_WINE_CREATE, 0x0012_0320);
    assert_eq!(IOCTL_AFD_WINE_SET_SO_EXCLUSIVEADDRUSE, 0x0012_04a8);
    assert_eq!(IOCTL_AFD_WINE_FIONBIO >> 16, AFD_PRIVATE_DEVICE);
}

#[test]
fn create_record_must_be_exact() {
    let mut raw = [0u8; 16];
    raw[0] = 2; raw[4] = 1; raw[8] = 6;
    assert_eq!(CreateParams::parse(&raw), Some(CreateParams { family: 2, ty: 1, protocol: 6, flags: 0 }));
    assert_eq!(CreateParams::parse(&raw[..12]), None);
}

#[test]
fn create_plan_maps_and_reports_winsock_errors() {
    assert_eq!(plan_create(23, 2, 17), Ok((net::socket_args::AF_INET6, 2, 17)));
    assert_eq!(plan_create(2, 1, 0), Ok((net::socket_args::AF_INET, 1, 0)));
    assert_eq!(plan_create(2, 1, 99), Err(win32_status(WSAEPROTONOSUPPORT)));
    assert_eq!(plan_create(1234, 1, 99), Err(win32_status(WSAEAFNOSUPPORT)));
    assert_eq!(plan_create(2, 9, 99), Err(win32_status(WSAESOCKTNOSUPPORT)));
    assert_eq!(plan_create(1234, 9, 6), Err(win32_status(WSAESOCKTNOSUPPORT)));
    assert_eq!(plan_create(1234, 1, 6), Err(win32_status(WSAEAFNOSUPPORT)));
    assert_eq!(plan_create(-1, 9, 6), Err(win32_status(WSAEAFNOSUPPORT)));
    assert_eq!(create_failure(syscall::errno::Errno::Einval as i32), win32_status(WSAESOCKTNOSUPPORT));
    assert_eq!(create_failure(syscall::errno::Errno::Eacces as i32), win32_status(WSAEACCES));
}

fn win_in(port: u16, addr: [u8; 4]) -> [u8; 16] {
    let mut raw = [0u8; 16];
    raw[0..2].copy_from_slice(&2u16.to_le_bytes());
    raw[2..4].copy_from_slice(&port.to_be_bytes());
    raw[4..8].copy_from_slice(&addr);
    raw
}

#[test]
fn ipv4_address_round_trips_and_magic_loopback() {
    let unix = win_to_unix(&win_in(80, [10, 0, 0, 1])).unwrap();
    assert_eq!((unix.len, unix.family(), unix.port()), (16, net::socket_args::AF_INET as u16, 80));
    assert_eq!(unix_to_win(unix.as_bytes(), 16).unwrap(), win_in(80, [10, 0, 0, 1]));
    assert_eq!(unix_to_win(unix.as_bytes(), 15), None);
    let magic = win_to_unix(&win_in(1, MAGIC_LOOPBACK)).unwrap();
    assert_eq!(connect_target(magic).inet4_addr(), Some([127, 0, 0, 1]));
    assert_eq!(bind_target(magic).inet4_addr(), Some([0, 0, 0, 0]));
    assert_eq!(win_to_unix(&win_in(1, [1, 2, 3, 4])[..15]), None);
}

#[test]
fn ipv6_address_changes_only_family() {
    let mut win = [0u8; 28];
    win[0..2].copy_from_slice(&23u16.to_le_bytes());
    win[2..4].copy_from_slice(&443u16.to_be_bytes());
    win[8..24].copy_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    win[24..28].copy_from_slice(&3u32.to_le_bytes());
    let unix = win_to_unix(&win).unwrap();
    assert_eq!((unix.family(), unix.port(), &unix.bytes[24..28]), (net::socket_args::AF_INET6 as u16, 443, &3u32.to_le_bytes()[..]));
    assert_eq!(unix_to_win(unix.as_bytes(), 28).unwrap(), win);
    assert_eq!(win_to_unix(&win[..27]), None);
}

#[test]
fn unspecified_and_unknown_families() {
    let mut unspec = [0u8; 16];
    unspec[0] = 0;
    assert_eq!(win_to_unix(&unspec).map(|a| a.len), Some(16));
    assert_eq!(win_to_unix(&[0u8; 28]).map(|a| a.len), Some(28));
    let mut ipx = [0u8; 16];
    ipx[0] = 6;
    assert_eq!(win_to_unix(&ipx), None);
    assert_eq!(unix_to_win(&[0u8; 16], 16), Some(alloc::vec::Vec::new()));
    assert!(any_addr(WS_AF_INET6).is_some_and(|a| a.len == 28) && any_addr(6).is_none());
}

#[test]
fn connect_record_splits_address_and_data() {
    let mut raw = alloc::vec::Vec::new();
    raw.extend_from_slice(&16i32.to_le_bytes());
    raw.extend_from_slice(&1i32.to_le_bytes());
    raw.extend_from_slice(&win_in(7, [1, 1, 1, 1]));
    raw.extend_from_slice(b"hello");
    let params = ConnectParams::parse(&raw).unwrap();
    assert!(params.synchronous);
    assert_eq!((params.addr.len(), params.data), (16, &b"hello"[..]));
    assert_eq!(ConnectParams::parse(&raw[..20]), None);
}

#[test]
fn poll_record_parses_and_encodes() {
    let mut raw = alloc::vec::Vec::new();
    raw.extend_from_slice(&(-10_000_000i64).to_le_bytes());
    raw.extend_from_slice(&2u32.to_le_bytes());
    raw.extend_from_slice(&[1, 0, 0, 0]);
    for (handle, flags) in [(0x44u64, AFD_POLL_READ), (0x48, AFD_POLL_WRITE)] {
        raw.extend_from_slice(&handle.to_le_bytes());
        raw.extend_from_slice(&flags.to_le_bytes());
        raw.extend_from_slice(&0u32.to_le_bytes());
    }
    let params = PollParams::parse(&raw).unwrap();
    assert_eq!((params.timeout, params.exclusive, params.sockets.len()), (-10_000_000, true, 2));
    assert_eq!(params.sockets[1], PollSocket { socket: 0x48, flags: AFD_POLL_WRITE, status: 0 });
    assert_eq!(PollParams::parse(&raw[..40]), None, "a record shorter than its count");
    let out = PollParams::encode_output(5, false, &params.sockets[..1]);
    assert_eq!(out.len(), 32);
    assert_eq!(&out[8..12], &1u32.to_le_bytes());
}

#[test]
fn recv_record_flag_screen() {
    let recv = |msg_flags| RecvParams { buffers: 0, count: 0, recv_flags: 0, msg_flags };
    assert!(recv(AFD_MSG_NOT_OOB).valid());
    assert!(recv(AFD_MSG_OOB | AFD_MSG_PEEK).valid());
    assert!(!recv(AFD_MSG_PEEK).valid());
    assert!(!recv(AFD_MSG_OOB | AFD_MSG_NOT_OOB).valid());
}

#[test]
fn msg_records() {
    let mut raw = [0u8; 48];
    raw[8] = 0x10; raw[36] = 3; raw[40] = 0x20; raw[32] = 1;
    let params = RecvmsgParams::parse(&raw).unwrap();
    assert_eq!((params.addr, params.count, params.buffers, params.force_async), (0x10, 3, 0x20, true));
    assert!(RecvmsgParams::parse(&raw[..47]).is_none());
    let mut raw = [0u8; 32];
    raw[8] = 16; raw[12] = 1; raw[20] = 2; raw[24] = 0x30;
    let params = SendmsgParams::parse(&raw).unwrap();
    assert_eq!((params.addr_len, params.ws_flags, params.count, params.buffers), (16, WS_MSG_OOB, 2, 0x30));
    let mut bufs = [0u8; 32];
    bufs[0] = 5; bufs[8] = 0x40; bufs[16] = 6; bufs[24] = 0x50;
    assert_eq!(wsabufs(&bufs, 2).unwrap(), [WsaBuf { len: 5, buf: 0x40 }, WsaBuf { len: 6, buf: 0x50 }]);
    assert!(wsabufs(&bufs[..20], 2).is_none());
}

#[test]
fn option_table() {
    let tcp_nodelay = rule(wine_ioc(285)).unwrap();
    assert_eq!((tcp_nodelay.get, tcp_nodelay.level, tcp_nodelay.name), (false, IPPROTO_TCP, net::sock_opts::sol_tcp::TCP_NODELAY));
    let broadcast = rule(wine_ioc(220)).unwrap();
    assert_eq!((broadcast.get, broadcast.level), (true, SOL_SOCKET));
    assert_eq!(rule(wine_ioc(258)).map(|r| r.level), Some(IPPROTO_IP));
    assert!(rule(IOCTL_AFD_WINE_GET_SO_RCVBUF).is_none(), "server-owned options are not pass-through");
    assert!(rule(IOCTL_AFD_WINE_GET_IP_DONTFRAGMENT).is_none(), "converted options are not pass-through");
    assert!(rule(IOCTL_AFD_BIND).is_none());
    assert!(types_admit(OptTypes::DgramOrRaw, net::socket_args::SOCK_RAW));
    assert!(!types_admit(OptTypes::DgramOrRaw, net::socket_args::SOCK_STREAM));
    assert!(!types_admit(OptTypes::Raw, net::socket_args::SOCK_DGRAM));
}

#[test]
fn events_record() {
    let mut status = [0u32; AFD_POLL_BIT_COUNT];
    status[3] = STATUS_CONNECTION_RESET;
    let out = encode_events(AFD_POLL_HUP, &status);
    assert_eq!(out.len(), GET_EVENTS_BYTES);
    assert_eq!(&out[16..20], &STATUS_CONNECTION_RESET.to_le_bytes());
}

#[test]
fn interface_info_record() {
    let rec = interface_info(WS_IFF_UP | WS_IFF_BROADCAST, [192, 168, 1, 5], [255, 255, 255, 0]);
    assert_eq!(rec.len(), INTERFACE_INFO_BYTES);
    assert_eq!(&rec[..4], &(WS_IFF_UP | WS_IFF_BROADCAST).to_le_bytes());
    assert_eq!(&rec[4..6], &2u16.to_le_bytes());
    assert_eq!(&rec[8..12], &[192, 168, 1, 5]);
    assert_eq!(&rec[32..36], &[192, 168, 1, 255], "broadcast = addr | ~mask");
    assert_eq!(&rec[56..60], &[255, 255, 255, 0]);
    let lo = interface_info(WS_IFF_UP | WS_IFF_LOOPBACK, [127, 0, 0, 1], [255, 0, 0, 0]);
    assert_eq!(&lo[28..52], &[0u8; 24][..], "no broadcast address without the flag");
}

#[test]
fn completion_path_carries_errors_only_for_event_select_and_complete_async() {
    // An overlapped unsupported ioctl is completed through the client's
    // complete-async code with STATUS_NOT_SUPPORTED: the port packet / APC
    // must carry it. Ordinary codes report an immediate error only in the
    // service status.
    assert!(reports_error_as_completion(IOCTL_AFD_WINE_COMPLETE_ASYNC));
    assert!(reports_error_as_completion(IOCTL_AFD_EVENT_SELECT));
    for code in [IOCTL_AFD_BIND, IOCTL_AFD_LISTEN, IOCTL_AFD_RECV, IOCTL_AFD_POLL, IOCTL_AFD_GET_EVENTS, IOCTL_AFD_WINE_CREATE] {
        assert!(!reports_error_as_completion(code), "{code:#x}");
    }
}
