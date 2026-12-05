//! One registered handler and the registration-line grammar.
//!
//! `:name:type:offset:magic:mask:interpreter:flags`, the first byte choosing
//! the delimiter. The parse walks a copy padded with eight delimiters, and
//! every field scan stops at the delimiter or at an embedded NUL exactly as a
//! C string scan does, so a NUL inside a field refuses the line.

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use vfs::{Ino, VfsError};

use super::uapi::{BINPRM_BUF_SIZE, MAX_COMMAND_LENGTH, MAX_REGISTER_LENGTH, MIN_REGISTER_LENGTH,
    MISC_FMT_CREDENTIALS, MISC_FMT_OPEN_BINARY, MISC_FMT_OPEN_FILE, MISC_FMT_PRESERVE_ARGV0};

/// Padding appended after the written bytes so every field scan terminates.
const PAD: usize = 8;

/// What a handler matches.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Match {
    /// Bytes at `offset` of the executable's head, each compared under `mask`.
    Magic { offset: usize, magic: Vec<u8>, mask: Option<Vec<u8>> },
    /// The text after the last `.` of the name the exec was asked to run.
    Extension(Vec<u8>),
}

/// A registration line that parsed. # C: O(1)
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Parsed {
    pub name: String,
    pub matcher: Match,
    pub interpreter: Vec<u8>,
    pub flags: u32,
}

/// One registered handler (Linux `Node`). `enabled` is the per-entry switch;
/// the pinned interpreter exists only under `F`.
pub struct Entry {
    pub name: String,
    pub matcher: Match,
    pub interpreter: Vec<u8>,
    pub flags: u32,
    enabled: AtomicBool,
    pub interp_file: Option<vfs::VfsPath>,
    pub ino: Ino,
}

impl Entry {
    /// # C: O(1)
    pub fn new(parsed: Parsed, interp_file: Option<vfs::VfsPath>, ino: Ino) -> Self {
        Self { name: parsed.name, matcher: parsed.matcher, interpreter: parsed.interpreter,
            flags: parsed.flags, enabled: AtomicBool::new(true), interp_file, ino }
    }
    /// # C: O(1)
    pub fn enabled(&self) -> bool { self.enabled.load(Ordering::Acquire) }
    /// # C: O(1)
    pub fn set_enabled(&self, on: bool) { self.enabled.store(on, Ordering::Release) }

    /// Whether this handler claims an executable with head `buf` asked for as
    /// `interp`. Disabled handlers claim nothing. # C: O(magic size)
    pub fn matches(&self, buf: &[u8; BINPRM_BUF_SIZE], interp: &[u8]) -> bool {
        if !self.enabled() { return false; }
        match &self.matcher {
            Match::Extension(ext) => match interp.iter().rposition(|b| *b == b'.') {
                Some(dot) => interp[dot + 1..] == ext[..],
                None => false,
            },
            Match::Magic { offset, magic, mask } => {
                let head = &buf[*offset..*offset + magic.len()];
                match mask {
                    Some(mask) => head.iter().zip(magic).zip(mask).all(|((h, m), k)| (h ^ m) & k == 0),
                    None => head == &magic[..],
                }
            }
        }
    }

    /// The entry file's text (Linux `entry_status`). # C: O(magic size)
    pub fn status(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(if self.enabled() { b"enabled\n" } else { b"disabled\n" });
        out.extend_from_slice(b"interpreter ");
        out.extend_from_slice(&self.interpreter);
        out.extend_from_slice(b"\nflags: ");
        for (bit, letter) in [(MISC_FMT_PRESERVE_ARGV0, b'P'), (MISC_FMT_OPEN_BINARY, b'O'),
            (MISC_FMT_CREDENTIALS, b'C'), (MISC_FMT_OPEN_FILE, b'F')] {
            if self.flags & bit != 0 { out.push(letter); }
        }
        out.push(b'\n');
        match &self.matcher {
            Match::Extension(ext) => {
                out.extend_from_slice(b"extension .");
                out.extend_from_slice(ext);
                out.push(b'\n');
            }
            Match::Magic { offset, magic, mask } => {
                out.extend_from_slice(b"offset ");
                push_dec(&mut out, *offset);
                out.extend_from_slice(b"\nmagic ");
                push_hex(&mut out, magic);
                if let Some(mask) = mask {
                    out.extend_from_slice(b"\nmask ");
                    push_hex(&mut out, mask);
                }
                out.push(b'\n');
            }
        }
        out
    }
}

fn push_dec(out: &mut Vec<u8>, mut v: usize) {
    let mut digits = [0u8; 20];
    let mut n = 0;
    loop { digits[n] = b'0' + (v % 10) as u8; n += 1; v /= 10; if v == 0 { break; } }
    while n > 0 { n -= 1; out.push(digits[n]); }
}

fn push_hex(out: &mut Vec<u8>, bytes: &[u8]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for b in bytes { out.push(HEX[(b >> 4) as usize]); out.push(HEX[(b & 0xf) as usize]); }
}

/// A command written to `status` or an entry file.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Command { Empty, Disable, Enable, Remove }

/// Parse `0`, `1` or `-1`, one trailing newline allowed. An empty write is a
/// no-op that reports zero bytes. # C: O(1)
pub fn parse_command(src: &[u8]) -> Result<Command, VfsError> {
    if src.len() > MAX_COMMAND_LENGTH { return Err(VfsError::Einval); }
    if src.is_empty() { return Ok(Command::Empty); }
    let body = src.strip_suffix(b"\n").unwrap_or(src);
    match body {
        b"0" => Ok(Command::Disable),
        b"1" => Ok(Command::Enable),
        b"-1" => Ok(Command::Remove),
        _ => Err(VfsError::Einval),
    }
}

/// The delimiter-padded working copy the field scans walk.
struct Line { buf: Vec<u8>, del: u8, count: usize }

impl Line {
    /// Index of the next delimiter at or after `from`, `None` when a NUL comes
    /// first. # C: O(field)
    fn strchr(&self, from: usize) -> Option<usize> {
        for i in from..self.buf.len() {
            if self.buf[i] == self.del { return Some(i); }
            if self.buf[i] == 0 { return None; }
        }
        None
    }
    /// The NUL-terminated text starting at `from`. # C: O(field)
    fn cstr(&self, from: usize) -> &[u8] {
        let end = self.buf[from..].iter().position(|b| *b == 0).map_or(self.buf.len(), |n| from + n);
        &self.buf[from..end]
    }
    /// Cut one escaped field at the delimiter, refusing a `\x` not followed by
    /// two hex digits. Returns the index after the delimiter. # C: O(field)
    fn scanarg(&mut self, mut s: usize) -> Option<usize> {
        loop {
            let c = *self.buf.get(s)?;
            s += 1;
            if c == self.del { break; }
            if c == b'\\' && self.buf.get(s) == Some(&b'x') {
                s += 1;
                if !self.buf.get(s)?.is_ascii_hexdigit() { return None; }
                s += 1;
                if !self.buf.get(s)?.is_ascii_hexdigit() { return None; }
                s += 1;
            }
        }
        self.buf[s - 1] = 0;
        Some(s)
    }
    /// Terminate the field ending at the next delimiter; returns its start and
    /// the index after the delimiter. # C: O(field)
    fn field(&mut self, p: usize) -> Result<(usize, usize), VfsError> {
        let q = self.strchr(p).ok_or(VfsError::Einval)?;
        self.buf[q] = 0;
        Ok((p, q + 1))
    }
}

/// Decode `\xHH` escapes in place up to the first NUL; any other backslash
/// sequence is kept as written. Returns the decoded bytes. # C: O(len)
fn unescape_hex(src: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(src.len());
    let mut i = 0;
    while i < src.len() && src[i] != 0 {
        if src[i] == b'\\' && i + 1 < src.len() && src[i + 1] != 0 {
            i += 1;
            if src[i] == b'x' {
                if let Some(hi) = src.get(i + 1).and_then(|c| (*c as char).to_digit(16)) {
                    let mut num = hi as u8;
                    i += 2;
                    if let Some(lo) = src.get(i).and_then(|c| (*c as char).to_digit(16)) {
                        num = (num << 4) | lo as u8;
                        i += 1;
                    }
                    out.push(num);
                    continue;
                }
            }
            out.push(b'\\');
        }
        out.push(src[i]);
        i += 1;
    }
    out
}

/// Decimal integer with an optional sign and one trailing newline, in `i32`
/// range. # C: O(len)
fn parse_int(s: &[u8]) -> Option<i64> {
    let (neg, digits) = match s.first() {
        Some(b'-') => (true, &s[1..]),
        Some(b'+') => (false, &s[1..]),
        _ => (false, s),
    };
    let n = digits.iter().take_while(|b| b.is_ascii_digit()).count();
    if n == 0 { return None; }
    let rest = &digits[n..];
    if !(rest.is_empty() || rest == b"\n") { return None; }
    let mut v: i64 = 0;
    for d in &digits[..n] {
        v = v.checked_mul(10)?.checked_add((d - b'0') as i64)?;
        if v > i32::MAX as i64 + 1 { return None; }
    }
    let v = if neg { -v } else { v };
    if v < i32::MIN as i64 || v > i32::MAX as i64 { None } else { Some(v) }
}

/// Parse one registration write (Linux `create_entry`). # C: O(len)
pub fn parse_register(src: &[u8]) -> Result<Parsed, VfsError> {
    let count = src.len();
    if !(MIN_REGISTER_LENGTH..=MAX_REGISTER_LENGTH).contains(&count) { return Err(VfsError::Einval); }
    let del = src[0];
    let mut buf = Vec::with_capacity(count + PAD);
    buf.extend_from_slice(src);
    buf.resize(count + PAD, del);
    let mut line = Line { buf, del, count };
    let (name_at, mut p) = line.field(1)?;
    let name = line.cstr(name_at).to_vec();
    if name.is_empty() || name == b"." || name == b".." || name.contains(&b'/') {
        return Err(VfsError::Einval);
    }
    let magic_kind = match line.buf[p] { b'E' => false, b'M' => true, _ => return Err(VfsError::Einval) };
    p += 1;
    if line.buf[p] != del { return Err(VfsError::Einval); }
    p += 1;
    let matcher = if magic_kind {
        let s = line.strchr(p).ok_or(VfsError::Einval)?;
        line.buf[s] = 0;
        let mut offset = 0i64;
        if p != s {
            offset = parse_int(line.cstr(p)).ok_or(VfsError::Einval)?;
            if offset < 0 { return Err(VfsError::Einval); }
        }
        p = s + 1;
        let magic_at = p;
        p = line.scanarg(p).ok_or(VfsError::Einval)?;
        if line.buf[magic_at] == 0 { return Err(VfsError::Einval); }
        let mask_at = p;
        p = line.scanarg(p).ok_or(VfsError::Einval)?;
        let magic = unescape_hex(line.cstr(magic_at));
        let mask = if line.buf[mask_at] == 0 { None } else {
            let mask = unescape_hex(line.cstr(mask_at));
            if mask.len() != magic.len() { return Err(VfsError::Einval); }
            Some(mask)
        };
        let offset = offset as usize;
        if magic.len() > BINPRM_BUF_SIZE || BINPRM_BUF_SIZE - magic.len() < offset {
            return Err(VfsError::Einval);
        }
        Match::Magic { offset, magic, mask }
    } else {
        let (_, after_offset) = line.field(p)?;
        let (ext_at, after_ext) = line.field(after_offset)?;
        let ext = line.cstr(ext_at).to_vec();
        if ext.is_empty() || ext.contains(&b'/') { return Err(VfsError::Einval); }
        let (_, after_mask) = line.field(after_ext)?;
        p = after_mask;
        Match::Extension(ext)
    };
    let (interp_at, after_interp) = line.field(p)?;
    let interpreter = line.cstr(interp_at).to_vec();
    if interpreter.is_empty() { return Err(VfsError::Einval); }
    p = after_interp;
    let mut flags = 0u32;
    loop {
        match line.buf[p] {
            b'P' => flags |= MISC_FMT_PRESERVE_ARGV0,
            b'O' => flags |= MISC_FMT_OPEN_BINARY,
            b'C' => flags |= MISC_FMT_CREDENTIALS | MISC_FMT_OPEN_BINARY,
            b'F' => flags |= MISC_FMT_OPEN_FILE,
            _ => break,
        }
        p += 1;
    }
    if line.buf[p] == b'\n' { p += 1; }
    if p != line.count { return Err(VfsError::Einval); }
    // A name is any bytes but NUL and `/`; the VFS carries non-UTF-8 bytes
    // in its one byte-preserving name encoding.
    let name = vfs::path_from_bytes(&name);
    Ok(Parsed { name, matcher, interpreter, flags })
}
