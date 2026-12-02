use alloc::sync::Arc;

use vfs::{Dentry, File, OpenFlags, POLL_ERR, POLL_HUP, POLL_IN};

use crate::devfs::fileops::make_evdev_inode_for;
use crate::devfs::publication::{publish_endpoint, unpublish_exact};
use crate::devfs::shared::{evdev_open, test_endpoint};
use crate::evdev_queue::{EventTimes, INPUT_EVENT_BYTES};

const EVENT_TYPE_OFF: usize = core::mem::size_of::<u64>() * 2;
const EVENT_CODE_OFF: usize = EVENT_TYPE_OFF + core::mem::size_of::<u16>();
const EVENT_VALUE_OFF: usize = EVENT_CODE_OFF + core::mem::size_of::<u16>();
const TEST_CLOCK_NS: u64 = 1_000_002_000;
const KEY_CODE: u16 = 30;
const REPLACEMENT_KEY_CODE: u16 = 31;
const KEY_VALUE: i32 = 1;
const PACKET_EVENT_COUNT: usize = 2;
const KEY_STATE_BYTE: usize = KEY_CODE as usize / u8::BITS as usize;
const KEY_STATE_MASK: u8 = 1 << (KEY_CODE % u8::BITS as u16);

/// Publish `endpoint` for its event index. `open(2)` resolves the live device
/// by NUMBER, so an endpoint that is not the published one for its index is not
/// openable at all — the Linux `chrdev_open` contract.
fn publish(endpoint: &Arc<crate::devfs::shared::EvdevEndpoint>) {
    assert!(publish_endpoint(Arc::clone(endpoint)), "publish endpoint for its event index");
}

fn open(endpoint: Arc<crate::devfs::shared::EvdevEndpoint>) -> vfs::FileRef {
    let inode = make_evdev_inode_for(endpoint);
    let file = File::new(
        inode.clone(),
        Dentry::new_anon(inode),
        OpenFlags::O_RDONLY | OpenFlags::O_NONBLOCK,
    );
    file.open_hook().expect("open exact evdev endpoint");
    file
}

fn value(ev_type: u16, code: u16, value: i32) -> input::InputValue {
    input::InputValue { ev_type, code, value }
}

fn times() -> EventTimes {
    EventTimes {
        monotonic: TEST_CLOCK_NS,
        realtime: TEST_CLOCK_NS,
        boottime: TEST_CLOCK_NS,
    }
}

fn record(bytes: &[u8], index: usize) -> (u16, u16, i32) {
    let start = index * INPUT_EVENT_BYTES;
    (
        u16::from_le_bytes(
            bytes[start + EVENT_TYPE_OFF..start + EVENT_CODE_OFF]
                .try_into()
                .unwrap(),
        ),
        u16::from_le_bytes(
            bytes[start + EVENT_CODE_OFF..start + EVENT_VALUE_OFF]
                .try_into()
                .unwrap(),
        ),
        i32::from_le_bytes(
            bytes[start + EVENT_VALUE_OFF..start + INPUT_EVENT_BYTES]
                .try_into()
                .unwrap(),
        ),
    )
}

#[test]
fn state_reconciliation_flushes_only_querying_client() {
    let _serial = super::serialize();
    const EVDEV_ID: u32 = 6;
    const INPUT_ID: u32 = 60;

    let endpoint = test_endpoint(EVDEV_ID, INPUT_ID);
    publish(&endpoint);
    let first = open(Arc::clone(&endpoint));
    let second = open(Arc::clone(&endpoint));

    endpoint.push_packet(&[
        value(crate::EV_KEY, KEY_CODE, KEY_VALUE),
        value(crate::EV_SYN, crate::SYN_REPORT, 0),
    ], times());

    let mut state = [0u8; crate::EVDEV_STATE_BYTES];
    let mut truth = [0u8; crate::EVDEV_STATE_BYTES];
    truth[KEY_STATE_BYTE] = KEY_STATE_MASK;
    assert_eq!(
        evdev_open(&first).unwrap().copy_state_and_flush(crate::EV_KEY, &truth, &mut state),
        state.len(),
    );
    assert_eq!(state[KEY_STATE_BYTE], KEY_STATE_MASK);

    // The key value is reconciled out; the queue's leading report survives
    // because a reader may already hold the front of that frame.
    let mut first_bytes = [0u8; INPUT_EVENT_BYTES];
    assert_eq!(first.read(&mut first_bytes), Ok(INPUT_EVENT_BYTES));
    assert_eq!(record(&first_bytes, 0), (crate::EV_SYN, crate::SYN_REPORT, 0));
    assert_eq!(first.read(&mut first_bytes).err(), Some(vfs::VfsError::Eagain));

    let mut second_bytes = [0u8; INPUT_EVENT_BYTES * PACKET_EVENT_COUNT];
    assert_eq!(
        second.read(&mut second_bytes).unwrap(),
        INPUT_EVENT_BYTES * PACKET_EVENT_COUNT,
    );
    assert_eq!(
        record(&second_bytes, 0),
        (crate::EV_KEY, KEY_CODE, KEY_VALUE),
    );
    assert_eq!(record(&second_bytes, 1), (crate::EV_SYN, 0, 0));
    assert!(unpublish_exact(&endpoint));
}

#[test]
fn reused_event_number_cannot_retarget_old_open_file() {
    let _serial = super::serialize();
    const EVDEV_ID: u32 = 7;
    const OLD_INPUT_ID: u32 = 70;
    const REPLACEMENT_INPUT_ID: u32 = 71;

    let old_endpoint = test_endpoint(EVDEV_ID, OLD_INPUT_ID);
    publish(&old_endpoint);
    let old_generation = old_endpoint.identity().generation;
    let old_file = open(Arc::clone(&old_endpoint));
    let old_subs = old_file.poll_subscribers().expect("old client poll source");
    let before_disconnect = old_subs.generation();
    old_endpoint.push_packet(&[
        value(crate::EV_KEY, KEY_CODE, KEY_VALUE),
        value(crate::EV_SYN, crate::SYN_REPORT, 0),
    ], times());
    assert!(unpublish_exact(&old_endpoint));

    let replacement = test_endpoint(EVDEV_ID, REPLACEMENT_INPUT_ID);
    publish(&replacement);
    assert_ne!(replacement.identity().generation, old_generation);
    let replacement_file = open(Arc::clone(&replacement));
    replacement.push_packet(&[
        value(crate::EV_KEY, REPLACEMENT_KEY_CODE, KEY_VALUE),
        value(crate::EV_SYN, crate::SYN_REPORT, 0),
    ], times());

    assert!(old_subs.generation() > before_disconnect);
    assert_eq!(old_file.poll() & (POLL_HUP | POLL_ERR | POLL_IN), POLL_HUP | POLL_ERR | POLL_IN);
    let mut old_bytes = [0u8; INPUT_EVENT_BYTES * PACKET_EVENT_COUNT];
    assert_eq!(old_file.read(&mut old_bytes).err(), Some(vfs::VfsError::Enodev));

    let mut replacement_bytes = [0u8; INPUT_EVENT_BYTES * PACKET_EVENT_COUNT];
    assert_eq!(
        replacement_file.read(&mut replacement_bytes).unwrap(),
        INPUT_EVENT_BYTES * PACKET_EVENT_COUNT,
    );
    assert_eq!(
        record(&replacement_bytes, 0),
        (crate::EV_KEY, REPLACEMENT_KEY_CODE, KEY_VALUE),
    );
    assert!(unpublish_exact(&replacement));
}

#[test]
fn in_flight_fanout_survives_client_close_and_excludes_later_open() {
    use std::sync::{mpsc, Mutex};
    use std::time::Duration;

    struct Wake {
        entered: mpsc::Sender<()>,
        resume: Mutex<mpsc::Receiver<()>>,
    }
    impl vfs::EpollNotify for Wake {
        fn notify(&self) {
            self.entered.send(()).unwrap();
            self.resume.lock().unwrap().recv_timeout(Duration::from_secs(5))
                .expect("membership changes must complete during the wake callback");
        }
    }

    let _serial = super::serialize();
    const EVDEV_ID: u32 = 5;
    const INPUT_ID: u32 = 50;
    let endpoint = test_endpoint(EVDEV_ID, INPUT_ID);
    publish(&endpoint);
    let first = open(Arc::clone(&endpoint));
    let second = open(Arc::clone(&endpoint));
    let closed_subs = second.poll_subscribers().unwrap();
    let before = closed_subs.generation();
    let (entered, entered_rx) = mpsc::channel();
    let (resume_tx, resume) = mpsc::channel();
    let subscriber: Arc<dyn vfs::EpollNotify> = Arc::new(Wake { entered, resume: Mutex::new(resume) });
    let first_subs = first.poll_subscribers().unwrap();
    first_subs.subscribe(0, Arc::downgrade(&subscriber));

    let sender = Arc::clone(&endpoint);
    let delivery = std::thread::spawn(move || {
        sender.push_packet(&[
            value(crate::EV_KEY, KEY_CODE, KEY_VALUE),
            value(crate::EV_SYN, crate::SYN_REPORT, 0),
        ], times());
    });
    entered_rx.recv_timeout(Duration::from_secs(5)).expect("first client woke");
    vfs::file::fput_close_sync(second);
    let later = open(Arc::clone(&endpoint));
    resume_tx.send(()).unwrap();
    delivery.join().unwrap();
    first_subs.unsubscribe(0);

    assert_eq!(closed_subs.generation(), before);
    assert_eq!(later.poll() & POLL_IN, 0);
    assert_ne!(first.poll() & POLL_IN, 0);
    assert!(unpublish_exact(&endpoint));
}

#[test]
fn hardware_key_reaches_native_once_and_each_evdev_reader_once() {
    use core::sync::atomic::{AtomicUsize, Ordering};
    static PRESSES: AtomicUsize = AtomicUsize::new(0);
    static RELEASES: AtomicUsize = AtomicUsize::new(0);

    let _serial = super::serialize();
    crate::devfs::init();
    let mut model = input::VirtioInputDev::empty_platform_boxed(0xf004);
    model.ev_bits[0] |= 1 << crate::EV_KEY;
    model.key_bits.bits[KEY_STATE_BYTE] |= KEY_STATE_MASK;
    let dev = input::install_and_publish_handle(model).unwrap();
    let endpoint = crate::devfs::current_endpoint(dev.evdev_id).unwrap();
    let readers = [open(endpoint.clone()), open(endpoint)];
    input::set_native_key_hook(Some(|key, down, repeat| {
        assert_eq!(key, KEY_CODE);
        assert!(!repeat);
        let count = if down { &PRESSES } else { &RELEASES };
        count.fetch_add(1, Ordering::Relaxed);
        true
    }));
    for state in [1, 0] {
        assert!(dev.report(crate::EV_KEY, KEY_CODE, state));
        assert!(dev.report(crate::EV_SYN, crate::SYN_REPORT, 0));
    }
    input::set_native_key_hook(None);
    assert_eq!(PRESSES.load(Ordering::Relaxed), 1);
    assert_eq!(RELEASES.load(Ordering::Relaxed), 1);
    for reader in readers {
        let mut data = [0; 4 * INPUT_EVENT_BYTES];
        assert_eq!(reader.read(&mut data), Ok(data.len()));
        assert_eq!(record(&data, 0), (crate::EV_KEY, KEY_CODE, 1));
        assert_eq!(record(&data, 1), (crate::EV_SYN, crate::SYN_REPORT, 0));
        assert_eq!(record(&data, 2), (crate::EV_KEY, KEY_CODE, 0));
        assert_eq!(record(&data, 3), (crate::EV_SYN, crate::SYN_REPORT, 0));
        assert_eq!(reader.read(&mut data), Err(vfs::VfsError::Eagain));
        vfs::file::fput_close_sync(reader);
    }
    dev.disconnect();
    assert!(dev.unpublish_evdev());
    assert!(dev.remove().is_some());
}
