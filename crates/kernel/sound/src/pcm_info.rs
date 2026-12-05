// One source for `struct snd_pcm_info`, shared by the control node's
// SNDRV_CTL_IOCTL_PCM_INFO, each substream's SNDRV_PCM_IOCTL_INFO and the
// `/proc/asound` info files, so they can never disagree about a card's
// device identity or how many of its subdevices are free.

use crate::uapi::*;

/// Subdevices this core publishes per PCM stream.
pub(crate) const SUBDEVICES: u32 = 1;
const SUBNAME: &[u8] = b"subdevice #0";

/// `snd_pcm_info` of subdevice 0 of one stream.
#[derive(Clone)]
pub(crate) struct PcmInfo {
    pub card: u32,
    pub device: u32,
    pub stream: i32,
    pub id: [u8; crate::identity::PCM_ID_WIDTH],
    pub name: [u8; crate::identity::NAME_WIDTH],
    pub subname: &'static [u8],
    pub dev_class: u32,
    pub dev_subclass: u32,
    pub count: u32,
    pub avail: u32,
}

/// The info of `device`'s `stream` on `card`: the PCM id and name are the
/// device's, identical for both directions; an open substream is not
/// available. # C: O(cards)
pub(crate) fn info(owner: crate::SoundOwnerKey, card: u32, device: u32, stream: i32, ident: &crate::CardIdentity) -> PcmInfo {
    let opened = crate::substream::view(owner, device, stream == STREAM_CAPTURE).is_some_and(|v| v.opener.opens > 0);
    PcmInfo {
        card, device, stream, id: ident.pcm_id, name: ident.pcm_name, subname: SUBNAME,
        dev_class: PCM_CLASS_GENERIC, dev_subclass: PCM_SUBCLASS_GENERIC_MIX,
        count: SUBDEVICES, avail: SUBDEVICES - u32::from(opened),
    }
}

/// Fill `snd_pcm_info` from `info`. # C: O(struct size)
pub(crate) fn write(b: &UserBuf, info: &PcmInfo) {
    b.zero(0, PCM_INFO_SIZE);
    b.w32(PI_DEVICE, info.device);
    b.w32(PI_SUBDEVICE, 0);
    b.w32(PI_STREAM, info.stream as u32);
    b.w32(PI_CARD, info.card);
    b.wstr(PI_ID, &info.id, crate::identity::PCM_ID_WIDTH);
    b.wstr(PI_NAME, &info.name, PI_NAME_WIDTH);
    b.wstr(PI_SUBNAME, info.subname, PI_SUBNAME_WIDTH);
    b.w32(PI_DEV_CLASS, info.dev_class);
    b.w32(PI_DEV_SUBCLASS, info.dev_subclass);
    b.w32(PI_SUBDEVICES_COUNT, info.count);
    b.w32(PI_SUBDEVICES_AVAIL, info.avail);
}
