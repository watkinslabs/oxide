//! `/proc/asound` driven through a real card publication: the tree appears in
//! procfs's registry when the card registers and goes when it unregisters,
//! and the substream files follow open, HW_PARAMS, START, STATUS and XRUN.

use super::*;
use alloc::string::String;
use crate::asound_proc::{body, Entry, Kind};
use crate::substream;

fn read(owner: crate::SoundOwnerKey, card: u32, kind: Kind) -> String {
    String::from_utf8(body(&Entry { owner: Some(owner), card, device: 0, capture: false, kind })).unwrap()
}

fn global(kind: Kind) -> String {
    String::from_utf8(body(&Entry { owner: None, card: crate::ids::GLOBAL_CARD, device: 0, capture: false, kind })).unwrap()
}

fn present(path: &str) -> bool { procfs::proc_reg().lookup_path(path).is_some() }

#[test]
fn a_published_card_has_its_proc_tree_and_substream_files_follow_the_stream() {
    let _guard = test_guard();
    let owner_id = key(0x7310);
    let _ = unregister_card(owner_id);
    let _ = ops::clear(owner_id);
    assert!(reserve_card(owner_id));
    assert!(ops::register(owner_id, &TEST_OPS));
    assert!(register_card(owner_id));
    let card = card_number(owner_id).unwrap();
    let dir = alloc::format!("asound/card{card}");

    for leaf in ["id", "pcm0p/info", "pcm0p/xrun_debug", "pcm0p/sub0/info", "pcm0p/sub0/hw_params", "pcm0p/sub0/sw_params",
                 "pcm0p/sub0/status", "pcm0p/sub0/xrun_injection", "pcm0c/info", "pcm0c/sub0/status"] {
        assert!(present(&alloc::format!("{dir}/{leaf}")), "{leaf} published");
    }
    // Other cases leave cards with the same id registered; the link belongs to
    // whichever registered first, and is never taken over or removed by another.
    let link = || procfs::proc_reg().lookup_path("asound/test").and_then(|l| l.get_link().ok());
    let mine = alloc::format!("card{card}").into_bytes();
    let first = link().expect("the card id links to a card directory");
    assert_eq!(read(owner_id, card, Kind::CardId), "test\n");
    assert!(global(Kind::Cards).contains(&alloc::format!("{card:2} [test           ]: test-drv - Test Card\n                      Test Card at test bus\n")));
    assert!(global(Kind::Devices).contains(&alloc::format!("{:3}: [{card:2}- 0]: digital audio playback\n", card * 32 + 16)));
    assert!(global(Kind::Pcm).contains(&alloc::format!("{card:02}-00: Test PCM : Test PCM : playback 1 : capture 1\n")));

    // Never opened: closed. Opened, unconfigured: no setup, and the opener's
    // own open makes the one subdevice unavailable.
    assert_eq!(read(owner_id, card, Kind::Status), "closed\n");
    crate::substream::task::set_current(4242);
    substream::open(owner_id, 0, false);
    assert_eq!(read(owner_id, card, Kind::HwParams), "no setup\n");
    assert!(read(owner_id, card, Kind::SubInfo).ends_with("subdevices_count: 1\nsubdevices_avail: 0\n"));

    assert!(pcm::kernel_hw_params(owner_id, 0, uapi::FMT_S16_LE, 48000, 2, 4096, 16384));
    assert_eq!(read(owner_id, card, Kind::HwParams),
        "access: RW_INTERLEAVED\nformat: S16_LE\nsubformat: STD\nchannels: 2\nrate: 48000 (48000/1)\nperiod_size: 1024\nbuffer_size: 4096\n");
    assert!(read(owner_id, card, Kind::SwParams).starts_with("tstamp_mode: NONE\nperiod_step: 1\navail_min: 1024\nstart_threshold: 1\nstop_threshold: 4096\n"));
    let st = read(owner_id, card, Kind::Status);
    assert!(st.starts_with("state: SETUP\nowner_pid   : 4242\n"), "{st}");
    assert!(st.ends_with("hw_ptr      : 0\nappl_ptr    : 0\nxrun_counter: 0\n"), "{st}");

    // A forced XRUN counts once and the status says so.
    assert_eq!(pcm::handle(owner_id, card, 0, uapi::PCM_PREPARE, 0), 0);
    assert_eq!(pcm::handle(owner_id, card, 0, uapi::PCM_START, 0), 0);
    substream::inject_xrun(owner_id, 0, false);
    let st = read(owner_id, card, Kind::Status);
    assert!(st.starts_with("state: XRUN\n") && st.ends_with("xrun_counter: 1\n"), "{st}");

    // A shell redirection opens with O_TRUNC; the truncate must succeed.
    let knob = procfs::proc_reg().lookup_path(&alloc::format!("{dir}/pcm0p/xrun_debug")).unwrap();
    assert_eq!(knob.truncate(0), Ok(()));
    assert_eq!(knob.i_mode() & 0o777, 0o644);
    substream::set_xrun_debug(owner_id, 0, false, 5);
    assert_eq!(read(owner_id, card, Kind::XrunDebug), "5\n");

    substream::release(owner_id, 0, false);
    assert_eq!(read(owner_id, card, Kind::SwParams), "closed\n");

    assert!(unregister_card(owner_id));
    assert!(!present(&dir), "the card's directory goes with it");
    if first == mine { assert!(link().is_none(), "its own id link goes with it"); }
    else { assert_eq!(link(), Some(first), "another card's id link is left alone"); }
    let _ = ops::clear(owner_id);
}

#[test]
fn status_reports_avail_max_since_the_previous_status_and_the_running_delay() {
    let _guard = test_guard();
    let owner_id = key(0x7311);
    let _ = pcm::unregister_card(owner_id);
    let _ = cancel_card_reservation(owner_id);
    let _ = ops::clear(owner_id);
    assert!(reserve_card(owner_id));
    assert!(ops::register(owner_id, &TEST_OPS));
    pcm::register_card(owner_id);
    assert!(pcm::kernel_hw_params(owner_id, 0, uapi::FMT_S16_LE, 48000, 2, 4096, 16384));
    assert_eq!(pcm::handle(owner_id, 0, 0, uapi::PCM_PREPARE, 0), 0);
    pcm::with(owner_id, 0, |p| { p.rt.set_appl_ptr(1024); p.rt.set_state(uapi::STATE_RUNNING); p.rt.note_avail(3000); });

    let mut st = [0u8; uapi::STATUS_SIZE];
    assert_eq!(pcm::handle(owner_id, 0, 0, uapi::PCM_STATUS, st.as_mut_ptr() as u64), 0);
    assert_eq!(get_u64(&st, uapi::ST_AVAIL_MAX), 3000, "the high-water mark, not the current avail");
    assert_eq!(get_u64(&st, uapi::ST_DELAY), 1024, "a running playback stream reports the queued frames");
    assert_eq!(pcm::handle(owner_id, 0, 0, uapi::PCM_STATUS, st.as_mut_ptr() as u64), 0);
    assert_eq!(get_u64(&st, uapi::ST_AVAIL_MAX), 0, "reading STATUS starts a new window");

    pcm::unregister_card(owner_id);
    let _ = ops::clear(owner_id);
    let _ = cancel_card_reservation(owner_id);
}
