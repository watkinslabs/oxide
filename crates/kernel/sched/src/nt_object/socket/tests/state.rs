//! Readiness and event decisions of a Windows socket, as the object server
//! makes them.

use super::state::*;
use super::uapi::*;
use super::status::{client_ntstatus, ntstatus, wsa_error};
use syscall::errno::Errno;
use vfs::{POLL_ERR, POLL_HUP, POLL_IN, POLL_OUT, POLL_PRI};

fn stream(conn: Conn) -> SockState {
    let mut st = SockState::new();
    st.family = WS_AF_INET; st.ty = WS_SOCK_STREAM; st.proto = WS_IPPROTO_TCP as u16; st.conn = conn;
    st
}

#[test]
fn uninitialized_and_unconnected_sockets_are_not_watched() {
    assert_eq!(SockState::new().interest(Queued::default(), 0), None);
    assert_eq!(stream(Conn::Unconnected).interest(Queued::default(), AFD_POLL_READ), None);
    assert_eq!(stream(Conn::Unconnected).poll_interest(AFD_POLL_READ, false), None);
}

#[test]
fn connecting_socket_watches_only_writability() {
    assert_eq!(stream(Conn::Connecting).interest(Queued::default(), 0), Some(POLL_OUT));
}

#[test]
fn reported_events_drop_out_of_interest_until_reset() {
    let mut st = stream(Conn::Connected);
    st.mask = AFD_POLL_READ | AFD_POLL_WRITE;
    assert_eq!(st.interest(Queued::default(), 0), Some(POLL_IN | POLL_OUT));
    st.reported = AFD_POLL_READ;
    assert_eq!(st.interest(Queued::default(), 0), Some(POLL_OUT));
    st.reset_events(AFD_POLL_READ);
    assert_eq!(st.interest(Queued::default(), 0), Some(POLL_IN | POLL_OUT));
}

#[test]
fn queued_reads_and_writes_force_interest() {
    let st = stream(Conn::Connected);
    let queued = Queued { read: true, write: true, ..Queued::default() };
    assert_eq!(st.interest(queued, 0), Some(POLL_IN | POLL_PRI | POLL_OUT));
    let listening = stream(Conn::Listening);
    assert_eq!(listening.interest(Queued { accept: true, ..Queued::default() }, 0), Some(POLL_IN));
    assert_eq!(listening.interest(Queued::default(), 0), Some(0));
}

#[test]
fn aborted_reset_or_fully_shut_sockets_are_not_watched() {
    let mut st = stream(Conn::Connected);
    st.aborted = true;
    assert_eq!(st.interest(Queued::default(), AFD_POLL_READ), None);
    let mut st = stream(Conn::Connected);
    st.hangup = true; st.wr_shutdown = true;
    assert_eq!(st.interest(Queued::default(), 0), None);
    st.wr_shutdown_pending = true;
    assert_eq!(st.interest(Queued::default(), 0), Some(0));
}

#[test]
fn poll_flags_follow_state() {
    assert_eq!(stream(Conn::Listening).poll_flags(POLL_IN, false), AFD_POLL_ACCEPT);
    assert_eq!(stream(Conn::Connected).poll_flags(POLL_IN | POLL_OUT, false), AFD_POLL_READ | AFD_POLL_WRITE | AFD_POLL_CONNECT);
    assert_eq!(stream(Conn::Unconnected).poll_flags(POLL_OUT | POLL_HUP, false), 0);
    assert_eq!(stream(Conn::Connected).poll_flags(POLL_PRI, true), AFD_POLL_READ | AFD_POLL_CONNECT);
    assert_eq!(stream(Conn::Connected).poll_flags(POLL_PRI, false), AFD_POLL_OOB | AFD_POLL_CONNECT);
    assert_eq!(stream(Conn::Connecting).poll_flags(POLL_ERR, false), AFD_POLL_CONNECT_ERR);
    let mut reset = stream(Conn::Connected);
    reset.reset = true;
    assert_eq!(reset.poll_flags(0, false), AFD_POLL_CONNECT | AFD_POLL_RESET);
}

#[test]
fn connect_completes_into_connected_and_posts_connect_before_write() {
    let mut st = stream(Conn::Connecting);
    st.mask = AFD_POLL_CONNECT | AFD_POLL_WRITE;
    st.event = Some(crate::nt_object::NtEvent::new_shared(true, false));
    let mut error = 0;
    let event = st.transition(POLL_OUT, None, &mut error, 77);
    assert_eq!((st.conn, st.connect_time_ns, event), (Conn::Connected, 77, POLL_OUT));
    let (set, messages) = st.dispatch_events(Conn::Connecting, event);
    assert!(set);
    assert!(messages.is_empty());
    assert_eq!(st.pending, AFD_POLL_CONNECT | AFD_POLL_WRITE);
    assert!(!st.post_event(AFD_POLL_BIT_CONNECT), "a reported event is posted once");
}

#[test]
fn failed_connect_returns_to_unconnected_with_connect_error() {
    let mut st = stream(Conn::Connecting);
    let error = st.absorb_error(Errno::Econnrefused as i32, None);
    assert_eq!(error, Errno::Econnrefused as i32);
    assert_eq!(st.errors[AFD_POLL_BIT_CONNECT_ERR], Errno::Econnrefused as i32);
    let mut error = error;
    let event = st.transition(POLL_ERR | POLL_HUP | POLL_OUT, None, &mut error, 0);
    assert_eq!((st.conn, event & POLL_OUT), (Conn::Unconnected, 0));
    st.dispatch_events(Conn::Connecting, event);
    assert_eq!(st.pending & AFD_POLL_CONNECT_ERR, AFD_POLL_CONNECT_ERR);
}

#[test]
fn zero_byte_peek_is_a_hangup_and_reset_marks_reset() {
    let mut st = stream(Conn::Connected);
    assert!(st.needs_hangup_peek(POLL_IN));
    let mut error = 0;
    let event = st.transition(POLL_IN, Some(Ok(0)), &mut error, 0);
    assert!(st.hangup);
    assert_eq!(event, POLL_HUP);
    let mut st = stream(Conn::Connected);
    let event = st.transition(POLL_IN, Some(Err(Errno::Econnreset as i32)), &mut error, 0);
    assert!(st.reset);
    assert_eq!(event, 0);
    assert!(!st.needs_hangup_peek(POLL_IN), "a reset socket is not peeked");
}

#[test]
fn connectionless_ignores_unreachable_errors() {
    let mut st = stream(Conn::Connectionless);
    st.ty = WS_SOCK_DGRAM;
    let mut event = POLL_ERR | POLL_IN;
    assert_eq!(st.absorb_error(Errno::Econnreset as i32, Some(&mut event)), 0);
    assert_eq!(event, POLL_IN);
    assert!(!st.reset);
}

#[test]
fn connected_reset_error_marks_reset_and_reports_no_error() {
    let mut st = stream(Conn::Connected);
    assert_eq!(st.absorb_error(Errno::Epipe as i32, None), 0);
    assert!(st.reset);
    assert_eq!(st.absorb_error(Errno::Etimedout as i32, None), Errno::Etimedout as i32);
    assert_eq!(st.errors[AFD_POLL_BIT_HUP], Errno::Etimedout as i32);
    assert_eq!(st.absorb_error(0, None), Errno::Etimedout as i32, "a remembered error is reported again");
}

#[test]
fn message_select_posts_in_bit_order_and_consumes_pending() {
    let mut st = stream(Conn::Connected);
    st.window = 0x1234; st.message = 0x400; st.wparam = 0x88;
    st.mask = AFD_POLL_READ | AFD_POLL_CONNECT | AFD_POLL_RESET;
    st.pending = AFD_POLL_READ | AFD_POLL_CONNECT | AFD_POLL_RESET;
    let messages = st.take_messages();
    let lparams: alloc::vec::Vec<u64> = messages.iter().map(|m| m.lparam).collect();
    assert_eq!(lparams, [u64::from(FD_CONNECT), u64::from(FD_READ), u64::from(FD_CLOSE | (WSAECONNABORTED << 16))]);
    assert_eq!((messages[0].window, messages[0].message, messages[0].wparam), (0x1234, 0x400, 0x88));
    assert_eq!(st.pending, 0);
}

#[test]
fn get_events_reports_selected_pending_and_error_statuses() {
    let mut st = stream(Conn::Connected);
    st.mask = AFD_POLL_READ;
    st.pending = AFD_POLL_READ | AFD_POLL_WRITE;
    st.errors[AFD_POLL_BIT_HUP] = Errno::Econnaborted as i32;
    let (flags, status) = st.take_events();
    assert_eq!(flags, AFD_POLL_READ);
    assert_eq!(status[AFD_POLL_BIT_HUP], STATUS_CONNECTION_ABORTED);
    assert_eq!(status[AFD_POLL_BIT_READ], STATUS_SUCCESS);
    assert_eq!(st.pending, AFD_POLL_WRITE);
}

#[test]
fn win32_flag_map() {
    assert_eq!(afd_poll_flag_to_win32(AFD_POLL_HUP | AFD_POLL_RESET), FD_CLOSE);
    assert_eq!(afd_poll_flag_to_win32(AFD_POLL_CONNECT_ERR | AFD_POLL_ACCEPT), FD_CONNECT | FD_ACCEPT);
    assert_eq!(afd_poll_flag_to_win32(AFD_POLL_CLOSE), 0);
}

#[test]
fn errno_maps() {
    assert_eq!(ntstatus(Errno::Eaddrinuse as i32), STATUS_SHARING_VIOLATION);
    assert_eq!(ntstatus(Errno::Eagain as i32), STATUS_DEVICE_NOT_READY);
    assert_eq!(ntstatus(Errno::Eaddrnotavail as i32), STATUS_INVALID_ADDRESS_COMPONENT);
    assert_eq!(ntstatus(Errno::Eshutdown as i32), STATUS_PIPE_DISCONNECTED);
    assert_eq!(ntstatus(Errno::Enoent as i32), STATUS_UNSUCCESSFUL);
    assert_eq!(wsa_error(Errno::Econnrefused as i32), WSAECONNREFUSED);
    assert_eq!(wsa_error(Errno::Einprogress as i32), WSAEWOULDBLOCK);
    assert_eq!(wsa_error(Errno::Enoent as i32), WSAEFAULT);
    assert_eq!(wsa_error(0), 0);
    assert_eq!(client_ntstatus(Errno::Eaddrnotavail as i32), STATUS_INVALID_PARAMETER);
    assert_eq!(client_ntstatus(Errno::Edestaddrreq as i32), STATUS_INVALID_CONNECTION);
    assert_eq!(client_ntstatus(Errno::Econnreset as i32), STATUS_CONNECTION_RESET);
}

#[test]
fn aborted_connected_udp_still_answers_a_new_write_poll() {
    // Connected UDP to a closed port: the ICMP port-unreachable report is
    // ECONNREFUSED, which a connectionless socket keeps (only unreachable
    // and reset are dropped), so the event aborts it and the pump stops
    // watching it. A later select() for write must still see it writable.
    let mut st = SockState::new();
    st.family = WS_AF_INET; st.ty = WS_SOCK_DGRAM; st.conn = Conn::Connectionless;
    let mut event = POLL_OUT | POLL_ERR;
    let mut error = st.absorb_error(Errno::Econnrefused as i32, Some(&mut event));
    assert_eq!(error, Errno::Econnrefused as i32);
    let event = st.transition(event, None, &mut error, 0);
    assert!(st.aborted);
    assert_eq!(st.interest(Queued::default(), POLL_OUT), None, "the pump no longer watches it");
    let scan = st.issue_scan_event(AFD_POLL_WRITE, false, POLL_OUT);
    assert_eq!(scan, Some(POLL_OUT), "the issue scan polls the request's own interest");
    assert_eq!(st.poll_flags(scan.unwrap(), false) & AFD_POLL_WRITE, AFD_POLL_WRITE);
    assert_eq!(event & POLL_OUT, POLL_OUT);
}
