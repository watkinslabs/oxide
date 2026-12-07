//! The registry notification stream of each process connection (`31ac§1`):
//! one second connection to the service, paired by token, on which the
//! service pushes every fired subscription. Its readiness wake schedules one
//! work item that drains every stream and completes the watches, as an
//! eventfd wake drives an in-kernel consumer; no mutation, NT or not, needs
//! another request to reach a waiter. Every exchange also drains the streams
//! before its service returns: the service writes a mutation's fired ids
//! before its reply, so a watch the mutation fired is complete when the
//! mutating call returns, as the object server completes it within the
//! request. One reader at a time per stream keeps its records framed.

use alloc::{sync::{Arc, Weak}, vec::Vec};
use crate::nt_registry_notify::{Records, Unclaimed, RECORD_BYTES};
use sched::live::workqueue::StaticWork;
use super::*;

/// Subscriber id of the drain on a notification stream, which no other
/// subscriber shares.
const STREAM_SUBSCRIBER: u32 = 0x5245_4701;
/// Bytes read from a stream per pass.
const READ_BYTES: usize = 16 * RECORD_BYTES;

static DRAIN: StaticWork = StaticWork::new(drain, 0);
static CHANNELS: sync::Spinlock<Vec<Arc<Channel>>, sync::TaskList> = sync::Spinlock::new(Vec::new());

/// One connection's notification stream and the keys watched through it.
pub(super) struct Channel {
    endpoint: Weak<sched::nt_object::NtRegistryEndpoint>,
    stream: vfs::FileRef,
    socket: Arc<net::sock::InetSocket>,
    /// Held across each read-and-feed pass, by the work item or an exchange.
    reader: sched::live::Mutex<()>,
    _wake: Arc<Wake>,
    state: sync::Spinlock<State, sync::TaskList>,
}

#[derive(Default)]
struct State { records: Records, watched: Vec<Weak<sched::nt_object::NtObject>>, early: Unclaimed }

struct Wake;
impl vfs::EpollNotify for Wake { fn notify(&self) { DRAIN.schedule(); } }

/// The notification stream of `endpoint`, attached on first use while the
/// endpoint's gate is held, so one connection pairs exactly one stream.
/// # C: O(channels) plus, once, two exchanges and a connect; # Sleeps: yes
pub(super) fn of(endpoint: &Arc<sched::nt_object::NtRegistryEndpoint>) -> Option<Arc<Channel>> {
    if let Some(found) = find(endpoint) { return Some(found); }
    // SAFETY: registry services run in process context with no spinlock;
    // the retained endpoint outlives the wait.
    let held = unsafe { endpoint.enter(timekeeper::monotonic_ns) }?;
    if let Some(found) = find(endpoint) { return Some(found); }
    let request = KernelStream(crate::net_common::inode_as_inet_socket(held.stream().inode())?);
    let Reply::Token(token) = decode_reply(&crate::nt_registry_exchange::exchange(&held, &request, &frame_notify_token())?)? else { return None };
    let stream = crate::nt_registry_connect::connect_service(endpoint.service()).ok()?;
    let socket = crate::net_common::inode_as_inet_socket(stream.inode())?;
    crate::nt_registry_notify::attach(&KernelStream(Arc::clone(&socket)), token)?;
    let wake = Arc::new(Wake);
    let subscribers = stream.poll_subscribers()?;
    let channel = Arc::new(Channel { endpoint: Arc::downgrade(endpoint), stream, socket, reader: sched::live::Mutex::new(()), _wake: Arc::clone(&wake), state: sync::Spinlock::new(State::default()) });
    CHANNELS.lock().push(Arc::clone(&channel));
    let weak: Weak<dyn vfs::EpollNotify> = Arc::downgrade(&wake) as Weak<dyn vfs::EpollNotify>;
    subscribers.subscribe_mask(STREAM_SUBSCRIBER, weak, vfs::POLL_IN | vfs::POLL_HUP);
    drop(held);
    // Records already queued before the subscription have no wake of their own.
    DRAIN.schedule();
    Some(channel)
}

fn find(endpoint: &Arc<sched::nt_object::NtRegistryEndpoint>) -> Option<Arc<Channel>> {
    CHANNELS.lock().iter().find(|channel| core::ptr::eq(channel.endpoint.as_ptr(), Arc::as_ptr(endpoint))).cloned()
}

impl Channel {
    /// Deliver to `object` the fired id `subscription` once its watch is
    /// registered: an id that already arrived completes it now.
    /// # C: O(watched + early)
    pub(super) fn watch(&self, object: &Arc<sched::nt_object::NtObject>, subscription: u64) {
        let fired = {
            let mut state = self.state.lock();
            state.watched.retain(|entry| entry.strong_count() != 0);
            if !state.watched.iter().any(|entry| core::ptr::eq(entry.as_ptr(), Arc::as_ptr(object))) { state.watched.push(Arc::downgrade(object)); }
            state.early.claim(subscription)
        };
        if fired { if let Some(key) = object.registry_key() { let _ = key.notify(subscription); } }
    }

    /// Read what the stream holds and complete each fired watch; false once
    /// the stream ended. # C: O(bytes + ids × watched)
    fn drain(&self) -> bool {
        // SAFETY: drains run in process context (the work item's worker or a
        // registry service) holding no spinlock.
        let _reader = unsafe { self.reader.lock() };
        let mut bytes = [0u8; READ_BYTES];
        loop {
            if self.stream.poll() & vfs::POLL_IN == 0 { return true; }
            let count = match self.socket.read_kernel(&mut bytes, sched::WaitState::Interruptible) { Ok(0) | Err(_) => return false, Ok(count) => count };
            let mut ids = Vec::new();
            let keys: Vec<Arc<sched::nt_object::NtObject>> = {
                let mut state = self.state.lock();
                state.records.feed(&bytes[..count], &mut ids);
                state.watched.iter().filter_map(Weak::upgrade).collect()
            };
            for id in ids {
                let holder = keys.iter().filter_map(|object| object.registry_key()).find(|key| key.subscriptions().contains(&id));
                match holder {
                    Some(key) => { let _ = key.notify(id); }
                    // Registered after this check: `watch` claims it, under the same lock.
                    None => {
                        let late = { let mut state = self.state.lock(); let owner = state.watched.iter().filter_map(Weak::upgrade)
                            .find(|object| object.registry_key().is_some_and(|key| key.subscriptions().contains(&id)));
                            if owner.is_none() { state.early.keep(id); } owner };
                        if let Some(key) = late.as_ref().and_then(|object| object.registry_key()) { let _ = key.notify(id); }
                    }
                }
            }
        }
    }
}

/// Complete every watch whose firing a finished exchange already queued.
/// # C: O(channels × drain); # Ctx: process, no spinlock; # Sleeps: yes
pub(super) fn settle() { drain(0); }

/// The work item: drain every stream; a stream whose connection or service
/// is gone is dropped. # C: O(channels × drain); # Ctx: process (kworker)
fn drain(_: usize) {
    let channels: Vec<Arc<Channel>> = CHANNELS.lock().clone();
    let ended: Vec<Arc<Channel>> = channels.into_iter().filter(|channel| channel.endpoint.strong_count() == 0 || !channel.drain()).collect();
    if ended.is_empty() { return; }
    CHANNELS.lock().retain(|channel| !ended.iter().any(|gone| Arc::ptr_eq(gone, channel)));
}
