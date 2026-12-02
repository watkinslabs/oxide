use super::peek_unfiltered;
use alloc::vec::Vec;

/// Run the step over a queue; the hook consumes every message in `eaten`.
fn run(queue: &mut Vec<u32>, eaten: &[u32]) -> (Option<u32>, Vec<u32>) {
    let mut offered = Vec::new();
    let queue = core::cell::RefCell::new(core::mem::take(queue));
    let found = peek_unfiltered(|| queue.borrow().first().copied(),
        |message| { offered.push(message); eaten.contains(&message) },
        |message| { let mut queue = queue.borrow_mut(); let index = queue.iter().position(|m| *m == message).unwrap(); queue.remove(index); });
    let rest = queue.into_inner();
    assert!(found.is_none_or(|message| rest.first() == Some(&message)), "a passed message stays queued at the front");
    (found, offered)
}

#[test]
fn a_message_the_hooks_pass_is_returned_still_queued() {
    let mut queue = alloc::vec![0x0200, 0x0100];
    assert_eq!(run(&mut queue, &[]), (Some(0x0200), alloc::vec![0x0200]));
}

#[test]
fn a_consumed_message_is_removed_and_the_next_offered() {
    let mut queue = alloc::vec![0x0100, 0x0102, 0x0200];
    assert_eq!(run(&mut queue, &[0x0100, 0x0102]), (Some(0x0200), alloc::vec![0x0100, 0x0102, 0x0200]));
}

#[test]
fn a_queue_the_hooks_consume_entirely_reads_empty() {
    let mut queue = alloc::vec![0x0100];
    assert_eq!(run(&mut queue, &[0x0100]), (None, alloc::vec![0x0100]));
}
