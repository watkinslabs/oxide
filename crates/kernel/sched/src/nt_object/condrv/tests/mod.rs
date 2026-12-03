//! Console session coverage: the host pump's order and reply shapes, client
//! completion, and teardown driven by object lifetime.

use alloc::{sync::Arc, vec, vec::Vec};
use super::*;
use super::uapi::*;

fn host(signal: bool, status: u32, output: &[u8]) -> ConDrvHostReply<'_> {
    ConDrvHostReply { signal, read: false, status, output, reply_max: 4096 }
}

fn read_reply(status: u32, output: &[u8]) -> ConDrvHostReply<'_> {
    ConDrvHostReply { signal: false, read: true, status, output, reply_max: 4096 }
}

fn attached() -> (Arc<ConDrvServer>, Arc<ConDrvConsole>) {
    let server = ConDrvServer::new();
    let console = server.session().create_console().unwrap();
    (server, console)
}

fn queued(submit: ConDrvSubmit) -> u64 {
    match submit { ConDrvSubmit::Queued(id) => id, other => panic!("not queued: {other:?}") }
}

#[test]
fn a_new_console_announces_nothing_and_clears_the_server_signal() {
    let server = ConDrvServer::new();
    assert!(server.session().server_sync().is_signaled());
    let console = server.session().create_console().unwrap();
    assert!(!server.session().server_sync().is_signaled());
    assert_eq!(server.session().next_request(7, host(false, 0, &[])), ConDrvNext::Pending);
    assert_eq!(server.session().active(console.generation()).unwrap().id(), 1);
    assert_eq!(server.session().renderer(), 7);
}

#[test]
fn a_server_hosts_one_console_at_a_time() {
    let (server, console) = attached();
    assert!(matches!(server.session().create_console(), Err(STATUS_INVALID_HANDLE)));
    drop(console);
    assert!(server.session().create_console().is_ok());
}

#[test]
fn a_client_request_reaches_the_host_and_its_answer_reaches_the_client() {
    let (server, console) = attached();
    let session = server.session();
    let id = queued(session.console_ioctl(console.generation(), IOCTL_CONDRV_GET_MODE, vec![], 4));
    assert!(session.server_sync().is_signaled());
    assert!(!session.is_done(id));
    assert_eq!(session.next_request(1, host(false, 0, &[])),
        ConDrvNext::Request { code: IOCTL_CONDRV_GET_MODE, output: 0, out_size: 4, input: vec![] });
    assert!(session.server_sync().is_signaled(), "the held request keeps the host awake");
    assert_eq!(session.next_request(1, host(false, 0, &[7, 0, 0, 0, 9, 9])), ConDrvNext::Pending);
    assert!(!session.server_sync().is_signaled(), "the answered request drained the queue");
    assert_eq!(session.take(id), Some(ConDrvCompletion { status: 0, information: 4, output: vec![7, 0, 0, 0] }));
    assert!(session.take(id).is_none(), "an answer is taken once");
}

#[test]
fn a_file_write_reports_the_bytes_written_not_the_bytes_returned() {
    let (server, console) = attached();
    let session = server.session();
    let buffer = session.active(console.generation()).unwrap();
    let id = queued(session.screen_buffer_write(&buffer, b"dir\r\n".to_vec()));
    assert_eq!(session.next_request(1, host(false, 0, &[])),
        ConDrvNext::Request { code: IOCTL_CONDRV_WRITE_FILE, output: 1, out_size: 0, input: b"dir\r\n".to_vec() });
    session.next_request(1, host(false, 0, &[]));
    assert_eq!(session.take(id).unwrap().information, 5);
}

#[test]
fn a_pending_status_from_the_host_is_an_invalid_parameter_to_the_client() {
    let (server, console) = attached();
    let session = server.session();
    let id = queued(session.console_ioctl(console.generation(), IOCTL_CONDRV_GET_TITLE, vec![], 64));
    session.next_request(1, host(false, 0, &[]));
    session.next_request(1, host(false, STATUS_PENDING, &[]));
    assert_eq!(session.take(id).unwrap().status, STATUS_INVALID_PARAMETER);
}

#[test]
fn a_blocking_read_parks_while_later_requests_still_flow() {
    let (server, console) = attached();
    let session = server.session();
    let read = queued(session.console_read(console.generation(), 16));
    let mode = queued(session.console_ioctl(console.generation(), IOCTL_CONDRV_GET_MODE, vec![], 4));
    assert!(matches!(session.next_request(1, host(false, 0, &[])), ConDrvNext::Request { code: IOCTL_CONDRV_READ_FILE, .. }));
    assert!(matches!(session.next_request(1, host(false, 0, &[])), ConDrvNext::Request { code: IOCTL_CONDRV_GET_MODE, .. }),
        "a parked read does not mark the host busy");
    assert_eq!(session.next_request(1, host(true, 0, &[3, 0, 0, 0])), ConDrvNext::Pending);
    assert!(session.take(mode).is_some());
    assert!(session.console_sync().is_signaled(), "the host's input signal is published");
    assert_eq!(session.next_request(1, read_reply(0, b"dir\r\n")), ConDrvNext::Completed);
    assert_eq!(session.take(read).unwrap().output, b"dir\r\n".to_vec());
}

#[test]
fn a_second_read_waits_behind_the_outstanding_read_in_order() {
    let (server, console) = attached();
    let session = server.session();
    let first = queued(session.console_read(console.generation(), 8));
    session.next_request(1, host(false, 0, &[]));
    let second = queued(session.console_read(console.generation(), 8));
    let third = queued(session.console_ioctl(console.generation(), IOCTL_CONDRV_READ_INPUT, vec![], 8));
    assert_eq!(session.next_request(1, host(false, 0, &[])), ConDrvNext::Pending, "both reads park behind the first");
    assert_eq!(session.next_request(1, read_reply(0, b"a")), ConDrvNext::Completed);
    assert_eq!(session.take(first).unwrap().output, b"a".to_vec());
    assert!(matches!(session.next_request(1, host(false, 0, &[])), ConDrvNext::Request { code: IOCTL_CONDRV_READ_FILE, .. }));
    session.next_request(1, read_reply(0, b"b"));
    assert_eq!(session.take(second).unwrap().output, b"b".to_vec());
    assert!(matches!(session.next_request(1, host(false, 0, &[])), ConDrvNext::Request { code: IOCTL_CONDRV_READ_INPUT, .. }));
    session.next_request(1, read_reply(0, b"c"));
    assert_eq!(session.take(third).unwrap().output, b"c".to_vec());
}

#[test]
fn a_read_answer_without_an_outstanding_read_is_refused() {
    let (server, _console) = attached();
    assert_eq!(server.session().next_request(1, read_reply(0, &[])), ConDrvNext::Error(STATUS_INVALID_HANDLE));
}

#[test]
fn input_larger_than_the_host_buffer_asks_for_room_and_stays_queued() {
    let (server, console) = attached();
    let session = server.session();
    let buffer = session.active(console.generation()).unwrap();
    let id = queued(session.screen_buffer_write(&buffer, vec![b'x'; 100]));
    let small = ConDrvHostReply { signal: false, read: false, status: 0, output: &[], reply_max: 10 };
    assert_eq!(session.next_request(1, small), ConDrvNext::Overflow { in_size: 100 });
    assert!(matches!(session.next_request(1, host(false, 0, &[])), ConDrvNext::Request { code: IOCTL_CONDRV_WRITE_FILE, .. }));
    session.next_request(1, host(false, 0, &[]));
    assert_eq!(session.take(id).unwrap().information, 100);
}

#[test]
fn screen_buffers_are_announced_activated_and_closed_to_the_host() {
    let (server, console) = attached();
    let session = server.session();
    let second = session.create_screen_buffer(console.generation()).unwrap();
    assert_eq!(second.id(), 2);
    assert_eq!(session.next_request(1, host(false, 0, &[])), ConDrvNext::Request { code: IOCTL_CONDRV_INIT_OUTPUT, output: 2, out_size: 0, input: vec![] });
    assert_eq!(session.screen_buffer_ioctl(&second, IOCTL_CONDRV_ACTIVATE, vec![], 0), ConDrvSubmit::Done(STATUS_SUCCESS));
    assert_eq!(session.next_request(1, host(false, 0, &[])), ConDrvNext::Request { code: IOCTL_CONDRV_ACTIVATE, output: 2, out_size: 0, input: vec![] });
    assert_eq!(session.active(console.generation()).unwrap().id(), 2);
    assert_eq!(session.next_request(1, host(false, 0, &[])), ConDrvNext::Request { code: IOCTL_CONDRV_CLOSE_OUTPUT, output: 1, out_size: 0, input: vec![] },
        "the replaced buffer had no other reference");
    let third = session.create_screen_buffer(console.generation()).unwrap();
    assert!(matches!(session.next_request(1, host(false, 0, &[])), ConDrvNext::Request { code: IOCTL_CONDRV_INIT_OUTPUT, output: 3, .. }));
    drop(third);
    assert_eq!(session.next_request(1, host(false, 0, &[])), ConDrvNext::Request { code: IOCTL_CONDRV_CLOSE_OUTPUT, output: 3, out_size: 0, input: vec![] });
}

#[test]
fn a_screen_buffer_refuses_reads_and_foreign_codes() {
    let (server, console) = attached();
    let session = server.session();
    let buffer = session.active(console.generation()).unwrap();
    assert_eq!(session.screen_buffer_ioctl(&buffer, IOCTL_CONDRV_READ_INPUT, vec![], 8), ConDrvSubmit::Done(STATUS_INVALID_HANDLE));
    assert_eq!(session.screen_buffer_ioctl(&buffer, 0x0009_0000, vec![], 8), ConDrvSubmit::Done(STATUS_INVALID_HANDLE));
    assert!(matches!(session.screen_buffer_ioctl(&buffer, IOCTL_CONDRV_GET_OUTPUT_INFO, vec![], 8), ConDrvSubmit::Queued(_)));
}

#[test]
fn the_server_ending_cancels_queued_requests_and_unlinks_the_console() {
    let (server, console) = attached();
    let session = Arc::clone(server.session());
    let id = queued(session.console_ioctl(console.generation(), IOCTL_CONDRV_GET_MODE, vec![], 4));
    drop(server);
    assert_eq!(session.take(id).unwrap().status, STATUS_CANCELLED);
    assert_eq!(session.console_ioctl(console.generation(), IOCTL_CONDRV_GET_MODE, vec![], 4), ConDrvSubmit::Done(STATUS_INVALID_HANDLE));
}

#[test]
fn the_last_console_reference_wakes_the_host_to_find_it_gone() {
    let (server, console) = attached();
    let session = server.session();
    let id = queued(session.console_ioctl(console.generation(), IOCTL_CONDRV_GET_MODE, vec![], 4));
    session.next_request(1, host(false, 0, &[]));
    let buffer = session.active(console.generation()).unwrap();
    drop(console);
    assert_eq!(session.take(id).unwrap().status, STATUS_CANCELLED);
    assert!(session.server_sync().is_signaled());
    assert_eq!(session.next_request(1, host(false, 0, &[])), ConDrvNext::Error(STATUS_INVALID_HANDLE));
    drop(buffer);
    assert!(session.active(1).is_none(), "the released buffer announces nothing to a console that is gone");
}

#[test]
fn a_late_answer_for_an_abandoned_request_is_discarded() {
    let (server, console) = attached();
    let session = server.session();
    let id = queued(session.console_ioctl(console.generation(), IOCTL_CONDRV_GET_MODE, vec![], 4));
    session.next_request(1, host(false, 0, &[]));
    session.abandon(id);
    assert_eq!(session.next_request(1, host(false, 0, &[1, 0, 0, 0])), ConDrvNext::Pending);
    assert!(session.take(id).is_none());
}

#[test]
fn flush_reaches_the_host_without_a_waiting_client() {
    let (server, console) = attached();
    let session = server.session();
    assert_eq!(session.console_flush(console.generation()), STATUS_SUCCESS);
    assert_eq!(session.next_request(1, host(false, 0, &[])), ConDrvNext::Request { code: IOCTL_CONDRV_FLUSH, output: 0, out_size: 0, input: vec![] });
}

#[test]
fn console_requests_require_a_console_device_code() {
    let (server, console) = attached();
    assert_eq!(server.session().console_ioctl(console.generation(), 0x0009_0000, vec![], 0), ConDrvSubmit::Done(STATUS_INVALID_HANDLE));
}

#[test]
fn the_process_list_reports_ids_or_the_count_it_needs() {
    assert_eq!(process_list_reply(&[4, 8], 2), (STATUS_INVALID_PARAMETER, Vec::new()));
    assert_eq!(process_list_reply(&[4, 8], 4), (STATUS_BUFFER_TOO_SMALL, vec![2, 0, 0, 0]));
    assert_eq!(process_list_reply(&[4, 8], 8), (STATUS_SUCCESS, vec![4, 0, 0, 0, 8, 0, 0, 0]));
}

#[test]
fn bind_pid_names_the_parent_for_the_parent_marker() {
    assert_eq!(bind_pid_target(&[1, 2, 3], false, 9), Err(STATUS_INVALID_PARAMETER));
    assert_eq!(bind_pid_target(&42u32.to_le_bytes(), true, 9), Err(STATUS_INVALID_HANDLE));
    assert_eq!(bind_pid_target(&ATTACH_PARENT_PROCESS.to_le_bytes(), false, 9), Ok(9));
    assert_eq!(bind_pid_target(&42u32.to_le_bytes(), false, 9), Ok(42));
}

#[test]
fn control_codes_match_the_console_device_encoding() {
    assert_eq!(IOCTL_CONDRV_GET_MODE, 0x0050_4000);
    assert_eq!(IOCTL_CONDRV_WRITE_FILE, 0x0050_807c);
    assert_eq!(IOCTL_CONDRV_READ_FILE, 0x0050_402c);
    assert_eq!(IOCTL_CONDRV_BIND_PID, 0x0050_00cc);
    assert_eq!(IOCTL_CONDRV_INIT_OUTPUT, 0x0050_0168);
}
