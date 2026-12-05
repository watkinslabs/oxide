//! `/proc/asound` file bodies, byte-for-byte in the ALSA text formats. Pure
//! renderers over snapshots: the registration module gathers the state, so
//! every format here is checkable without a card.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::identity::trim;
use crate::pcm_info::PcmInfo;
use crate::runtime::StatusSnap;
use crate::substream::View;
use crate::uapi::{STATE_OPEN, STREAM_CAPTURE};

const NS_PER_SEC: u64 = 1_000_000_000;

/// `SNDRV_PCM_FORMAT_*` names by value; gaps are unnamed.
const FORMAT_NAMES: [Option<&str>; 53] = [
    Some("S8"), Some("U8"), Some("S16_LE"), Some("S16_BE"), Some("U16_LE"), Some("U16_BE"),
    Some("S24_LE"), Some("S24_BE"), Some("U24_LE"), Some("U24_BE"), Some("S32_LE"), Some("S32_BE"),
    Some("U32_LE"), Some("U32_BE"), Some("FLOAT_LE"), Some("FLOAT_BE"), Some("FLOAT64_LE"), Some("FLOAT64_BE"),
    Some("IEC958_SUBFRAME_LE"), Some("IEC958_SUBFRAME_BE"), Some("MU_LAW"), Some("A_LAW"), Some("IMA_ADPCM"),
    Some("MPEG"), Some("GSM"), Some("S20_LE"), Some("S20_BE"), Some("U20_LE"), Some("U20_BE"), None, None,
    Some("SPECIAL"), Some("S24_3LE"), Some("S24_3BE"), Some("U24_3LE"), Some("U24_3BE"), Some("S20_3LE"),
    Some("S20_3BE"), Some("U20_3LE"), Some("U20_3BE"), Some("S18_3LE"), Some("S18_3BE"), Some("U18_3LE"),
    Some("U18_3BE"), Some("G723_24"), Some("G723_24_1B"), Some("G723_40"), Some("G723_40_1B"), Some("DSD_U8"),
    Some("DSD_U16_LE"), Some("DSD_U32_LE"), Some("DSD_U16_BE"), Some("DSD_U32_BE"),
];
const STATE_NAMES: [&str; 9] = ["OPEN", "SETUP", "PREPARED", "RUNNING", "XRUN", "DRAINING", "PAUSED", "SUSPENDED", "DISCONNECTED"];
const ACCESS_NAMES: [&str; 5] = ["MMAP_INTERLEAVED", "MMAP_NONINTERLEAVED", "MMAP_COMPLEX", "RW_INTERLEAVED", "RW_NONINTERLEAVED"];
const SUBFORMAT_NAMES: [&str; 4] = ["STD", "MSBITS_MAX", "MSBITS_20", "MSBITS_24"];
const TSTAMP_NAMES: [&str; 2] = ["NONE", "ENABLE"];

fn pick<'a>(names: &[&'a str], v: u32) -> &'a str { names.get(v as usize).copied().unwrap_or("?") }
fn text(field: &[u8]) -> String { String::from_utf8_lossy(trim(field)).into_owned() }

/// `snd_pcm_format_name`: `Unknown` outside the named values. # C: O(1)
pub(crate) fn format_name(format: u32) -> &'static str {
    FORMAT_NAMES.get(format as usize).copied().flatten().unwrap_or("Unknown")
}

/// `version`. # C: O(1)
pub(crate) fn version(release: &str) -> Vec<u8> {
    format!("Advanced Linux Sound Architecture Driver Version k{release}.\n").into_bytes()
}

/// One registered card as `cards` lists it.
pub(crate) struct CardRow { pub number: u32, pub ident: crate::CardIdentity }

/// `cards`: number, id padded to 15, driver, short name, then the long name
/// indented under them. # C: O(cards)
pub(crate) fn cards(rows: &[CardRow]) -> Vec<u8> {
    let mut out = String::new();
    for r in rows {
        out += &format!("{:2} [{:<15}]: {} - {}\n", r.number, text(&r.ident.id), text(&r.ident.driver), text(&r.ident.name));
        out += &format!("                      {}\n", text(&r.ident.longname));
    }
    if rows.is_empty() { out += "--- no soundcards ---\n"; }
    out.into_bytes()
}

/// `cardN/id`. # C: O(1)
pub(crate) fn card_id(ident: &crate::CardIdentity) -> Vec<u8> { format!("{}\n", text(&ident.id)).into_bytes() }

/// Kind of one ALSA minor in `devices`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MinorKind { Control, Playback, Capture }

/// One published ALSA minor: `device` is `None` for a card's control node.
pub(crate) struct MinorRow { pub minor: u32, pub card: u32, pub device: Option<u32>, pub kind: MinorKind }

/// `devices`: every published minor in minor order. # C: O(minors log minors)
pub(crate) fn devices(rows: &mut [MinorRow]) -> Vec<u8> {
    rows.sort_by_key(|r| r.minor);
    let mut out = String::new();
    for r in rows.iter() {
        let kind = match r.kind {
            MinorKind::Control => "control",
            MinorKind::Playback => "digital audio playback",
            MinorKind::Capture => "digital audio capture",
        };
        out += &match r.device {
            Some(d) => format!("{:3}: [{:2}-{:2}]: {}\n", r.minor, r.card, d, kind),
            None => format!("{:3}: [{:2}]   : {}\n", r.minor, r.card, kind),
        };
    }
    out.into_bytes()
}

/// One PCM device as `pcm` lists it: substream counts per direction.
pub(crate) struct PcmRow { pub card: u32, pub device: u32, pub ident: crate::CardIdentity, pub playback: Option<u32>, pub capture: Option<u32> }

/// `pcm`. # C: O(devices)
pub(crate) fn pcm(rows: &[PcmRow]) -> Vec<u8> {
    let mut out = String::new();
    for r in rows {
        out += &format!("{:02}-{:02}: {} : {}", r.card, r.device, text(&r.ident.pcm_id), text(&r.ident.pcm_name));
        if let Some(n) = r.playback { out += &format!(" : playback {n}"); }
        if let Some(n) = r.capture { out += &format!(" : capture {n}"); }
        out += "\n";
    }
    out.into_bytes()
}

/// `pcmXY/info` and `pcmXY/subZ/info`. # C: O(1)
pub(crate) fn info(i: &PcmInfo) -> Vec<u8> {
    let stream = if i.stream == STREAM_CAPTURE { "CAPTURE" } else { "PLAYBACK" };
    format!("card: {}\ndevice: {}\nsubdevice: 0\nstream: {}\nid: {}\nname: {}\nsubname: {}\nclass: {}\nsubclass: {}\nsubdevices_count: {}\nsubdevices_avail: {}\n",
        i.card, i.device, stream, text(&i.id), text(&i.name), text(i.subname), i.dev_class, i.dev_subclass, i.count, i.avail).into_bytes()
}

/// A substream is `closed` with no opener and has `no setup` before
/// HW_PARAMS; the parameter files say so instead of their fields. # C: O(1)
fn unset(v: &View) -> Option<&'static [u8]> {
    if v.opener.opens == 0 { return Some(b"closed\n"); }
    if v.state == STATE_OPEN { return Some(b"no setup\n"); }
    None
}

/// `subZ/hw_params`. # C: O(1)
pub(crate) fn hw_params(v: &View) -> Vec<u8> {
    if let Some(t) = unset(v) { return t.to_vec(); }
    let h = &v.hw;
    format!("access: {}\nformat: {}\nsubformat: {}\nchannels: {}\nrate: {} ({}/{})\nperiod_size: {}\nbuffer_size: {}\n",
        pick(&ACCESS_NAMES, h.access), format_name(h.format), pick(&SUBFORMAT_NAMES, h.subformat), h.channels,
        h.rate, h.rate_num, h.rate_den, h.period, h.buffer).into_bytes()
}

/// `subZ/sw_params`. # C: O(1)
pub(crate) fn sw_params(v: &View) -> Vec<u8> {
    if let Some(t) = unset(v) { return t.to_vec(); }
    let s = &v.sw;
    format!("tstamp_mode: {}\nperiod_step: {}\navail_min: {}\nstart_threshold: {}\nstop_threshold: {}\nsilence_threshold: {}\nsilence_size: {}\nboundary: {}\n",
        pick(&TSTAMP_NAMES, v.tstamp_mode), s.period_step, v.avail_min, s.start_threshold, s.stop_threshold,
        s.silence_threshold, s.silence_size, crate::runtime::BOUNDARY).into_bytes()
}

/// `subZ/status`: `pid` is the opener in the reader's namespace. # C: O(1)
pub(crate) fn status(v: &View, st: &StatusSnap, pid: i64) -> Vec<u8> {
    if v.opener.opens == 0 { return b"closed\n".to_vec(); }
    format!("state: {}\nowner_pid   : {}\ntrigger_time: {}.{:09}\ntstamp      : {}.{:09}\ndelay       : {}\navail       : {}\navail_max   : {}\n-----\nhw_ptr      : {}\nappl_ptr    : {}\nxrun_counter: {}\n",
        pick(&STATE_NAMES, st.state), pid, st.trigger_ns / NS_PER_SEC, st.trigger_ns % NS_PER_SEC,
        st.tstamp_ns / NS_PER_SEC, st.tstamp_ns % NS_PER_SEC, st.delay as i64, st.avail as i64, st.avail_max as i64,
        st.hw_ptr as i64, st.appl_ptr as i64, v.xruns).into_bytes()
}

/// `pcmXY/xrun_debug`. # C: O(1)
pub(crate) fn xrun_debug(level: u32) -> Vec<u8> { format!("{level}\n").into_bytes() }

/// The level a completed write to `xrun_debug` sets: the leading decimal
/// digits of the first line, 0 when it has none. # C: O(len)
pub(crate) fn parse_xrun_debug(buf: &[u8]) -> u32 {
    buf.iter().take_while(|c| c.is_ascii_digit()).fold(0u32, |v, &c| v.wrapping_mul(10).wrapping_add(u32::from(c - b'0')))
}

#[cfg(test)]
#[path = "tests/asound_text.rs"]
mod tests;
