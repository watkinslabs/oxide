// Card identity reported through SNDRV_CTL_IOCTL_CARD_INFO and
// SNDRV_PCM_IOCTL_INFO. The sound core owns the ABI field widths; the card
// driver owns the strings, so no transport name is hard-coded here.

use crate::uapi::*;

/// Fixed-width, NUL-padded identity fields in ALSA's own field widths.
#[derive(Clone)]
pub struct CardIdentity {
    pub id: [u8; ID_WIDTH],
    pub driver: [u8; ID_WIDTH],
    pub name: [u8; NAME_WIDTH],
    pub longname: [u8; LONG_WIDTH],
    pub mixername: [u8; LONG_WIDTH],
    pub components: [u8; COMPONENTS_WIDTH],
    /// `snd_pcm_info.name`, reported unchanged for both stream directions.
    pub pcm_name: [u8; NAME_WIDTH],
    /// `snd_pcm_info.id`; the PCM name unless the driver names it apart.
    pub pcm_id: [u8; PCM_ID_WIDTH],
}

pub const ID_WIDTH: usize = 16;
pub const NAME_WIDTH: usize = 32;
pub const LONG_WIDTH: usize = 80;
pub const COMPONENTS_WIDTH: usize = 128;
pub const PCM_ID_WIDTH: usize = 64;

fn pad<const N: usize>(src: &[u8]) -> [u8; N] {
    let mut out = [0u8; N];
    let n = if src.len() < N { src.len() } else { N };
    out[..n].copy_from_slice(&src[..n]);
    out
}

impl CardIdentity {
    /// Build an identity, truncating each field to its ALSA width. # C: O(field widths)
    pub fn new(id: &[u8], driver: &[u8], name: &[u8], longname: &[u8], mixername: &[u8],
               components: &[u8], pcm_name: &[u8]) -> Self {
        Self {
            id: pad(id), driver: pad(driver), name: pad(name), longname: pad(longname),
            mixername: pad(mixername), components: pad(components), pcm_name: pad(pcm_name),
            pcm_id: pad(pcm_name),
        }
    }

    /// Give the PCM device an id distinct from its name. # C: O(PCM_ID_WIDTH)
    pub fn with_pcm_id(mut self, pcm_id: &[u8]) -> Self { self.pcm_id = pad(pcm_id); self }
}

/// The card id ALSA derives when a driver names none: the last word of the
/// short name, keeping only ASCII letters and digits (a leading digit is
/// replaced by the name's first letter, or `D`), at most 15 bytes.
/// # C: O(name)
pub fn id_from_name(name: &[u8]) -> [u8; ID_WIDTH] {
    let safe = |c: u8| c.is_ascii_alphanumeric();
    let name = trim(name);
    let mut word = 0;
    for i in 0..name.len() {
        if name[i].is_ascii_whitespace() && name.get(i + 1).copied().is_some_and(safe) { word = i + 1; }
    }
    let src = &name[word..];
    let mut out = [0u8; ID_WIDTH];
    let mut n = 0;
    let first = src.iter().position(|&c| safe(c)).unwrap_or(src.len());
    if src.get(first).is_some_and(u8::is_ascii_digit) {
        out[0] = if name.first().is_some_and(u8::is_ascii_alphabetic) { name[0] } else { b'D' };
        n = 1;
    }
    for &c in &src[first..] {
        if n == ID_WIDTH - 1 { break; }
        if safe(c) { out[n] = c; n += 1; }
    }
    out
}

/// Copy the identity into a `snd_ctl_card_info` at `card`. # C: O(struct size)
pub(crate) fn write_card_info(b: &UserBuf, card: u32, ident: &CardIdentity) {
    b.zero(0, CARD_INFO_SIZE);
    b.w32(CI_CARD, card);
    b.wstr(CI_ID, &ident.id, ID_WIDTH);
    b.wstr(CI_DRIVER, &ident.driver, ID_WIDTH);
    b.wstr(CI_NAME, &ident.name, NAME_WIDTH);
    b.wstr(CI_LONGNAME, &ident.longname, LONG_WIDTH);
    b.wstr(CI_MIXERNAME, &ident.mixername, LONG_WIDTH);
    b.wstr(CI_COMPONENTS, &ident.components, COMPONENTS_WIDTH);
}

/// Trim trailing NULs so the stem can be concatenated. # C: O(len)
pub(crate) fn trim(field: &[u8]) -> &[u8] {
    let mut end = field.len();
    while end > 0 && field[end - 1] == 0 { end -= 1; }
    &field[..end]
}

#[cfg(test)]
#[path = "tests/identity_fields.rs"]
mod tests;
