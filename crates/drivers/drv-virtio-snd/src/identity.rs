//! The card identity a virtio sound device reports: the driver name, the
//! fixed short name, the id ALSA derives from it, a long name locating the
//! device on its transport, and one PCM device per stream set.

use alloc::string::String;

/// `snd_ctl_card_info.driver`.
pub(crate) const CARD_DRIVER: &[u8] = b"virtio-snd";
/// `snd_ctl_card_info.name` (short name).
pub(crate) const CARD_NAME: &str = "VirtIO SoundCard";
/// `snd_pcm_info.name` of PCM device 0.
pub(crate) const PCM_NAME: &[u8] = b"VirtIO PCM 0";

/// `"VirtIO SoundCard at <bus>/<parent>/<device>"`, or without the bus when
/// the transport parent sits on none. # C: O(name)
pub(crate) fn longname(parent_bus: Option<&str>, parent_addr: &str, name: &str) -> String {
    match parent_bus {
        Some(bus) => alloc::format!("{} at {}/{}/{}", CARD_NAME, bus, parent_addr, name),
        None => alloc::format!("{} at {}/{}", CARD_NAME, parent_addr, name),
    }
}

/// The card's identity; the PCM id is the driver name. # C: O(field widths)
pub(crate) fn card(longname: &[u8]) -> sound::CardIdentity {
    let id = sound::identity::id_from_name(CARD_NAME.as_bytes());
    sound::CardIdentity::new(&id, CARD_DRIVER, CARD_NAME.as_bytes(), longname, b"", b"", PCM_NAME)
        .with_pcm_id(CARD_DRIVER)
}

#[cfg(test)]
#[path = "tests/identity.rs"]
mod tests;
