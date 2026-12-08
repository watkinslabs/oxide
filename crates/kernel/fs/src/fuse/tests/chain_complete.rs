// A transport that matched a reply to its request by its own token (the
// virtqueue chain) completes that request; the reply header is verified, not
// used to find the request. A header that disagrees with the reply length or
// names another request fails the owner with `-EIO`.

extern crate alloc;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use vfs::PollSubscribers;

use super::conn::FuseConn;
use super::iqueue::FuseReplySink;
use super::proto::*;
use super::FUSE_WIRE_EIO;

fn conn() -> Arc<FuseConn> { FuseConn::new(Arc::new(PollSubscribers::new())) }

fn reply(unique: u64, error: i32, body: &[u8]) -> Vec<u8> {
    let mut b = Vec::new();
    OutHeader { len: (FUSE_OUT_HEADER_SIZE + body.len()) as u32, error, unique }.encode(&mut b);
    b.extend_from_slice(body);
    b
}

#[test]
fn a_matching_reply_completes_its_owner() {
    let c = conn();
    let slot = c.new_request(FUSE_LOOKUP, 1, b"x\0");
    c.complete(slot.unique, Some(&reply(slot.unique, 0, &[7, 8])));
    assert!(slot.done.load(Ordering::Acquire));
    assert_eq!(slot.error.load(Ordering::Acquire), 0);
    assert_eq!(*slot.reply.lock(), [7, 8]);
}

#[test]
fn a_reply_naming_another_request_fails_the_owner_and_spares_the_other() {
    let c = conn();
    let owner = c.new_request(FUSE_LOOKUP, 1, b"a\0");
    let other = c.new_request(FUSE_LOOKUP, 1, b"b\0");
    c.complete(owner.unique, Some(&reply(other.unique, 0, &[1])));
    assert!(owner.done.load(Ordering::Acquire));
    assert_eq!(owner.error.load(Ordering::Acquire), FUSE_WIRE_EIO);
    assert!(!other.done.load(Ordering::Acquire), "the frame's unique never selects a request");
}

#[test]
fn a_length_mismatch_or_unreadable_reply_fails_the_owner() {
    let c = conn();
    let short = c.new_request(FUSE_LOOKUP, 1, b"s\0");
    let mut frame = reply(short.unique, 0, &[1, 2]);
    frame.push(0);
    c.complete(short.unique, Some(&frame));
    assert_eq!(short.error.load(Ordering::Acquire), FUSE_WIRE_EIO);
    let lost = c.new_request(FUSE_LOOKUP, 1, b"l\0");
    c.complete(lost.unique, None);
    assert!(lost.done.load(Ordering::Acquire));
    assert_eq!(lost.error.load(Ordering::Acquire), FUSE_WIRE_EIO);
    assert!(lost.reply.lock().is_empty());
}
