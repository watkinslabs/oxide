//! `SNDRV_PCM_IOCTL_CHANNEL_INFO` and `SNDRV_PCM_IOCTL_STATUS_EXT`, shared by
//! the playback and capture substreams.

use syscall::errno::Errno;

use crate::uapi::*;

/// Where one channel's samples sit in the mmap data area.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ChannelArea { pub offset: i64, pub first: u32, pub step: u32 }

/// Channel `channel`'s area under the committed hardware parameters: an
/// unconfigured stream has none (EBADFD), a channel past the configured
/// count is invalid, a stream without mmap names no area (offset -1), and
/// an interleaved frame places each channel one physical sample after the
/// previous. Every access this core grants is interleaved. # C: O(1)
pub(crate) fn channel_area(state: u32, channels: u32, frame_bytes: u32, mmap: bool, channel: u32) -> Result<ChannelArea, Errno> {
    if state == STATE_OPEN { return Err(Errno::Ebadfd); }
    if channel >= channels { return Err(Errno::Einval); }
    if !mmap { return Ok(ChannelArea { offset: -1, first: 0, step: 0 }); }
    let width = frame_bytes * 8 / channels;
    Ok(ChannelArea { offset: 0, first: channel * width, step: channels * width })
}

/// Read the requested channel from `arg`, answer its area. # C: O(1)
pub(crate) fn channel_info(arg: u64, area: impl FnOnce(u32) -> Result<ChannelArea, Errno>) -> i64 {
    let Some(b) = UserBuf::new(arg, CHANNEL_INFO_SIZE) else { return -(Errno::Efault.as_i32() as i64) };
    let channel = b.r32(CHI_CHANNEL);
    match area(channel) {
        Ok(found) => {
            b.zero(0, CHANNEL_INFO_SIZE);
            b.w32(CHI_CHANNEL, channel);
            b.w64(CHI_OFFSET, found.offset as u64);
            b.w32(CHI_FIRST, found.first);
            b.w32(CHI_STEP, found.step);
            0
        }
        Err(e) => -(e.as_i32() as i64),
    }
}

/// `STATUS_EXT`: `STATUS` whose audio-timestamp word is an input. No
/// substream here reports audio timestamps, so the requested configuration
/// is answered unchanged. # C: O(STATUS_SIZE)
pub(crate) fn status_ext(arg: u64, status: impl FnOnce(u64) -> i64) -> i64 {
    let Some(b) = UserBuf::new(arg, STATUS_SIZE) else { return -(Errno::Efault.as_i32() as i64) };
    let requested = b.r32(ST_AUDIO_TSTAMP_DATA);
    let result = status(arg);
    if result == 0 { b.w32(ST_AUDIO_TSTAMP_DATA, requested); }
    result
}

#[cfg(test)]
#[path = "tests/pcm_channel.rs"]
mod tests;
