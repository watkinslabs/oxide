//! Debug-channel options the PE runtime reads two pages above the PEB.
//!
//! The table is built from the process's `WINEDEBUG` value. Entries are
//! `{ u8 flags; char name[15]; }`, sorted by name with byte comparison,
//! followed by one entry with an empty name whose flags are the default for
//! every channel not listed. Class bits: fixme 0, err 1, warn 2, trace 3;
//! the default with no `WINEDEBUG` is err and fixme.
use alloc::vec::Vec;

/// One option entry: flags byte then a NUL-padded name.
pub(super) const ENTRY_BYTES: usize = 16;
const NAME_BYTES: usize = ENTRY_BYTES - 1;
const CLASSES: [&str; 4] = ["fixme", "err", "warn", "trace"];
const DEFAULT_FLAGS: u8 = (1 << 0) | (1 << 1);

#[derive(Debug, Eq, PartialEq)]
pub(super) struct Options { pub(super) channels: Vec<([u8; NAME_BYTES], u8)>, pub(super) default: u8 }

/// Parse one `WINEDEBUG` value for the process whose image is `app`.
/// Specs are comma-separated `[process:][class][+|-]channel`; a process
/// prefix applies only when it names `app` (case-insensitive); an unknown
/// class skips the spec; `all` changes the default; a name that does not fit
/// in fifteen bytes is ignored. # C: O(spec bytes × channels)
pub(super) fn parse(value: Option<&str>, app: &str) -> Options {
    let mut out = Options { channels: Vec::new(), default: DEFAULT_FLAGS };
    let Some(value) = value else { return out; };
    for spec in value.split(',') {
        let mut opt = spec;
        if let Some((process, rest)) = opt.split_once(':') {
            if !process.eq_ignore_ascii_case(app) { continue; }
            opt = rest;
        }
        let split = opt.find(['+', '-']).unwrap_or(opt.len());
        let (class, rest) = if split == opt.len() { ("", opt) } else { opt.split_at(split) };
        let (mut set, mut clear) = (0u8, 0u8);
        if !class.is_empty() {
            let Some(bit) = CLASSES.iter().position(|name| *name == class) else { continue; };
            if rest.starts_with('+') { set |= 1 << bit; } else { clear |= 1 << bit; }
        } else if rest.starts_with('-') { clear = !0; } else { set = !0; }
        let name = rest.strip_prefix(['+', '-']).unwrap_or(rest);
        if name.is_empty() { continue; }
        if name == "all" { out.default = (out.default & !clear) | set; continue; }
        out.add(name, set, clear);
    }
    out
}

impl Options {
    fn add(&mut self, name: &str, set: u8, clear: u8) {
        let bytes = name.as_bytes();
        if bytes.len() >= NAME_BYTES { return; }
        let mut key = [0u8; NAME_BYTES];
        key[..bytes.len()].copy_from_slice(bytes);
        match self.channels.binary_search_by(|(existing, _)| existing.as_slice().cmp(key.as_slice())) {
            Ok(index) => { let flags = &mut self.channels[index].1; *flags = (*flags & !clear) | set; }
            Err(index) => self.channels.insert(index, (key, (self.default & !clear) | set)),
        }
    }

    /// Serialize into `out`; channels that do not fit before the default
    /// entry are dropped, the default entry is always written. # C: O(channels)
    pub(super) fn write(&self, out: &mut [u8]) {
        let capacity = (out.len() / ENTRY_BYTES).saturating_sub(1);
        let mut offset = 0;
        for (name, flags) in self.channels.iter().take(capacity) {
            out[offset] = *flags;
            out[offset + 1..offset + ENTRY_BYTES].copy_from_slice(name);
            offset += ENTRY_BYTES;
        }
        if offset + ENTRY_BYTES <= out.len() {
            out[offset] = self.default;
            out[offset + 1..offset + ENTRY_BYTES].fill(0);
        }
    }
}

#[cfg(test)]
#[path = "tests/debug_options.rs"]
mod tests;
