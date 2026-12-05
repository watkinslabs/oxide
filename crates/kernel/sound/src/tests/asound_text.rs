// Provenance: ALSA `/proc/asound` text formats. `cards` prints the number
// right-aligned in two columns, the id left-aligned in fifteen, then driver,
// short name, and the long name on a line indented by 22 spaces (or
// "--- no soundcards ---"). `devices` prints "%3i: [%2i-%2i]: type" for a
// PCM minor and "%3i: [%2i]   : control" for a control minor. `pcm` prints
// "CC-DD: id : name : playback N : capture N". Substream files print
// "closed" with no opener and "no setup" before HW_PARAMS; status rows use
// the exact column labels below; the `xrun_counter` row is present.

use alloc::string::String;
use super::*;
use crate::runtime::{Opener, SwParams};
use crate::substream::HwView;
use crate::uapi::*;

fn s(b: Vec<u8>) -> String { String::from_utf8(b).unwrap() }

fn ident() -> crate::CardIdentity {
    crate::CardIdentity::new(b"Intel", b"HDA-Intel", b"HDA Intel", b"HDA Intel at 0xfebf0000 irq 22", b"", b"", b"ALC662 rev3 Analog")
        .with_pcm_id(b"ALC662 rev3 Analog")
}

fn view(opens: u32, state: u32) -> View {
    View {
        state, opener: Opener { opens, tgid: 933 },
        hw: HwView { access: ACCESS_MMAP_INTERLEAVED, format: FMT_S32_LE, subformat: 0, channels: 2, rate: 48000,
                     rate_num: 48000, rate_den: 1, period: 1024, buffer: 16384 },
        sw: SwParams { period_step: 1, start_threshold: 1, stop_threshold: 16384,
                       silence_threshold: 0, silence_size: 0 },
        tstamp_mode: TSTAMP_ENABLE, avail_min: 1024, xrun_debug: 0, xruns: 3,
    }
}

#[test]
fn version_names_the_kernel_release() {
    assert_eq!(s(version("6.19.0-oxide")), "Advanced Linux Sound Architecture Driver Version k6.19.0-oxide.\n");
}

#[test]
fn cards_pads_number_and_id_and_indents_the_long_name() {
    let rows = [CardRow { number: 1, ident: ident() }];
    assert_eq!(s(cards(&rows)),
        " 1 [Intel          ]: HDA-Intel - HDA Intel\n                      HDA Intel at 0xfebf0000 irq 22\n");
    assert_eq!(s(cards(&[])), "--- no soundcards ---\n");
}

#[test]
fn devices_lists_minors_in_order_with_their_kind() {
    let mut rows = [
        MinorRow { minor: 48, card: 1, device: Some(0), kind: MinorKind::Playback },
        MinorRow { minor: 32, card: 1, device: None, kind: MinorKind::Control },
        MinorRow { minor: 56, card: 1, device: Some(0), kind: MinorKind::Capture },
    ];
    assert_eq!(s(devices(&mut rows)),
        " 32: [ 1]   : control\n 48: [ 1- 0]: digital audio playback\n 56: [ 1- 0]: digital audio capture\n");
}

#[test]
fn pcm_lists_each_device_with_its_stream_counts() {
    let rows = [PcmRow { card: 1, device: 0, ident: ident(), playback: Some(1), capture: Some(1) },
                PcmRow { card: 0, device: 3, ident: ident(), playback: Some(1), capture: None }];
    assert_eq!(s(pcm(&rows)),
        "01-00: ALC662 rev3 Analog : ALC662 rev3 Analog : playback 1 : capture 1\n00-03: ALC662 rev3 Analog : ALC662 rev3 Analog : playback 1\n");
}

#[test]
fn info_names_the_stream_and_free_subdevices() {
    let i = crate::pcm_info::PcmInfo { card: 1, device: 0, stream: STREAM_PLAYBACK, id: ident().pcm_id, name: ident().pcm_name,
        subname: b"subdevice #0", dev_class: 0, dev_subclass: 0, count: 1, avail: 0 };
    assert_eq!(s(info(&i)), "card: 1\ndevice: 0\nsubdevice: 0\nstream: PLAYBACK\nid: ALC662 rev3 Analog\nname: ALC662 rev3 Analog\n\
subname: subdevice #0\nclass: 0\nsubclass: 0\nsubdevices_count: 1\nsubdevices_avail: 0\n");
}

#[test]
fn parameter_files_say_closed_then_no_setup_then_show_the_fields() {
    assert_eq!(s(hw_params(&view(0, STATE_RUNNING))), "closed\n");
    assert_eq!(s(sw_params(&view(1, STATE_OPEN))), "no setup\n");
    assert_eq!(s(hw_params(&view(1, STATE_RUNNING))),
        "access: MMAP_INTERLEAVED\nformat: S32_LE\nsubformat: STD\nchannels: 2\nrate: 48000 (48000/1)\nperiod_size: 1024\nbuffer_size: 16384\n");
    let start = crate::runtime::BOUNDARY / 4;
    let mut v = view(1, STATE_RUNNING);
    v.sw.start_threshold = start;
    assert_eq!(s(sw_params(&v)), alloc::format!(
        "tstamp_mode: ENABLE\nperiod_step: 1\navail_min: 1024\nstart_threshold: {start}\nstop_threshold: 16384\n\
silence_threshold: 0\nsilence_size: 0\nboundary: {}\n", crate::runtime::BOUNDARY));
}

#[test]
fn status_shows_times_pointers_and_xrun_counter() {
    let st = crate::runtime::StatusSnap { state: STATE_RUNNING, trigger_ns: 180_411_243_000, tstamp_ns: 5_000_000_007,
        appl_ptr: 99_328, hw_ptr: 98_000, delay: 1328, avail: 15_056, avail_max: 15_100 };
    assert_eq!(s(status(&view(1, STATE_RUNNING), &st, 933)),
        "state: RUNNING\nowner_pid   : 933\ntrigger_time: 180.411243000\ntstamp      : 5.000000007\ndelay       : 1328\n\
avail       : 15056\navail_max   : 15100\n-----\nhw_ptr      : 98000\nappl_ptr    : 99328\nxrun_counter: 3\n");
    assert_eq!(s(status(&view(0, STATE_RUNNING), &st, 933)), "closed\n");
}

#[test]
fn format_names_follow_the_format_values_with_gaps_unknown() {
    assert_eq!(format_name(FMT_S16_LE), "S16_LE");
    assert_eq!(format_name(32), "S24_3LE");
    assert_eq!(format_name(29), "Unknown");
    assert_eq!(format_name(52), "DSD_U32_BE");
    assert_eq!(format_name(53), "Unknown");
}

#[test]
fn an_xrun_debug_write_takes_the_leading_digits_of_the_first_line() {
    assert_eq!(parse_xrun_debug(b"5\n"), 5);
    assert_eq!(parse_xrun_debug(b"11"), 11);
    assert_eq!(parse_xrun_debug(b" 1\n"), 0, "no whitespace is skipped");
    assert_eq!(parse_xrun_debug(b""), 0);
}
