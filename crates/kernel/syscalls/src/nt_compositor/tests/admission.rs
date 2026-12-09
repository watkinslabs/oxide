//! `queue::admit`: a full queue is back pressure for every record, a drawing
//! frame included. The park closure stands in for the binding's killable wait;
//! it is where the desktop's progress, a teardown or a fatal signal happens.
use super::{Queue, TransportError};
use super::queue::{admit, Park, Prepared};
use core::cell::RefCell;
use syscall::nt_compositor::{self as wire, Header, Opcode, Record};
use alloc::vec::Vec;

/// One 1x1 frame of window `hwnd` whose single pixel is `pixel`.
fn frame(pixel: u32) -> Vec<u8> {
    let mut p = Vec::new();
    for value in [1u32, 1, 4, wire::PIXEL_BGRA8888] { p.extend_from_slice(&value.to_le_bytes()); }
    p.extend_from_slice(&wire::Damage { left: 0, top: 0, right: 1, bottom: 1 }.encode());
    p.extend_from_slice(&pixel.to_le_bytes()); p
}

/// A queue whose every slot holds a frame of another window already handed to
/// the socket: nothing the submitter can withdraw, only the desktop frees it.
fn full_of_sent_frames() -> Queue {
    let mut queue = Queue::new();
    for _ in 0..wire::MAX_QUEUED_RECORDS { queue.enqueue_unawaited(Record::new(Opcode::Frame, 1, 1, frame(0)).unwrap()).unwrap(); }
    while let Some((sequence, _)) = queue.take_send() { queue.sent(sequence).unwrap(); }
    queue
}

fn submit(queue: &RefCell<Queue>, payload: Vec<u8>, park: impl FnMut(usize) -> Park) -> Result<u64, TransportError> {
    admit(Prepared::new(Opcode::Frame, 2, payload).unwrap(), false,
        |prepared, awaited| queue.borrow_mut().enqueue_prepared(prepared, awaited), park)
}

/// A frame submitted to a full queue waits; the desktop acknowledging one
/// record frees room, the frame is admitted, and its pixels are what the
/// socket is handed next.
#[test]
fn a_frame_on_a_full_queue_waits_and_its_pixels_reach_the_socket() {
    const PIXEL: u32 = 0x00c0_ffee;
    let queue = RefCell::new(full_of_sent_frames());
    let mut parks = 0;
    let sequence = submit(&queue, frame(PIXEL), |charge| {
        parks += 1;
        assert!(!queue.borrow().has_room(charge), "parked only while the queue is full");
        // The desktop presents the oldest frame: its slot is released.
        queue.borrow_mut().acknowledge(1, 1, 0).unwrap();
        Park::Woken
    }).expect("a full queue is back pressure, not a dropped frame");
    assert_eq!(parks, 1);
    let (taken, bytes) = queue.borrow_mut().take_send().expect("the admitted frame is the next record handed over");
    assert_eq!(taken, sequence);
    let header = Header::decode(&bytes[..wire::HEADER_LEN]).unwrap();
    assert_eq!((header.opcode, header.hwnd), (Opcode::Frame, 2));
    let pixel_at = wire::HEADER_LEN + wire::FRAME_HEADER_BYTES;
    assert_eq!(bytes[pixel_at..pixel_at + 4], PIXEL.to_le_bytes(), "the frame's own pixels arrive");
}

/// The connection ending while a frame waits ends the wait with
/// `Disconnected`, not a hang and not a `Full` the caller could misread.
#[test]
fn teardown_while_waiting_ends_the_wait_disconnected() {
    let queue = RefCell::new(full_of_sent_frames());
    let result = submit(&queue, frame(1), |_| { queue.borrow_mut().close(); Park::Woken });
    assert_eq!(result, Err(TransportError::Disconnected));
    assert!(queue.borrow().is_dead());
}

/// A fatal signal ends the wait: the record is never queued and the queue is
/// left exactly as the desktop holds it.
#[test]
fn a_fatal_signal_while_waiting_ends_it_without_queueing() {
    let queue = RefCell::new(full_of_sent_frames());
    assert_eq!(submit(&queue, frame(1), |_| Park::Fatal), Err(TransportError::Interrupted));
    assert!(queue.borrow_mut().take_send().is_none(), "the interrupted frame was never queued");
    queue.borrow_mut().acknowledge(1, 1, 0).unwrap();
    assert!(queue.borrow().has_room(1), "the queue's accounting is untouched");
}

/// Room available means no wait at all; a record no queue can hold, or any
/// error other than a full queue, is answered at once without parking.
#[test]
fn only_a_full_queue_parks() {
    let queue = RefCell::new(Queue::new());
    assert!(submit(&queue, frame(1), |_| panic!("no wait with room")).is_ok());
    queue.borrow_mut().close();
    assert_eq!(submit(&queue, frame(1), |_| panic!("no wait on a dead queue")), Err(TransportError::Disconnected));
}
