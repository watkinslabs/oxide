//! Handoff of a socket request: a request already retired returns its
//! final status on an overlapped handle too (a zero-timeout poll succeeds at
//! once); one still held pends or waits.

use super::handoff::{attempted_in_request, handoff, Handoff};
use super::Queue;
use super::uapi::{STATUS_PENDING, STATUS_SUCCESS};

const STATUS_TIMEOUT: u32 = 0x0000_0102;

#[test]
fn a_request_retired_before_handoff_returns_its_status() {
    assert_eq!(handoff(Some(STATUS_SUCCESS), false), Handoff::Return(STATUS_SUCCESS));
    assert_eq!(handoff(Some(STATUS_TIMEOUT), false), Handoff::Return(STATUS_TIMEOUT));
    assert_eq!(handoff(Some(STATUS_SUCCESS), true), Handoff::Return(STATUS_SUCCESS));
}

#[test]
fn a_held_request_pends_or_waits() {
    assert_eq!(handoff(None, false), Handoff::Return(STATUS_PENDING));
    assert_eq!(handoff(None, true), Handoff::Wait);
}

#[test]
fn a_queued_connect_is_left_to_the_poll_loop() {
    assert!(!attempted_in_request(Queue::Connect));
    for queue in [Queue::Read, Queue::Write, Queue::Accept, Queue::AcceptRecv, Queue::IfChange] {
        assert!(attempted_in_request(queue));
    }
}
