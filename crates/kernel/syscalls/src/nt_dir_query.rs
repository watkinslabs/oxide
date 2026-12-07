//! `NtQueryDirectoryFile` `FileName` filter matching with NT wildcard
//! semantics; the search snapshot that applies it is `nt_dir_listing`.

extern crate alloc;
use alloc::vec::Vec;

pub(crate) const STATUS_NO_SUCH_FILE: u64 = 0xc000_000f;
pub(crate) const STATUS_NO_MORE_FILES: u64 = 0x8000_0006;

const STAR: u16 = b'*' as u16;
const QUESTION: u16 = b'?' as u16;
/// `DOS_STAR`: any run of characters up to the final dot.
const DOS_STAR: u16 = b'<' as u16;
/// `DOS_QM`: one character, or nothing at a dot or the end.
const DOS_QM: u16 = b'>' as u16;
/// `DOS_DOT`: a dot, or nothing at the end.
const DOS_DOT: u16 = b'"' as u16;
const DOT: u16 = b'.' as u16;

/// Whether directory entry `name` passes `mask`, with NT wildcard semantics
/// (`*`, `?`, `<`, `>`, `"`) and case-insensitive comparison. `..` matches as
/// `.`. # C: O(name * mask) typical
pub(crate) fn matches(name: &str, mask: &[u16]) -> bool {
    let units: Vec<u16> = name.encode_utf16().collect();
    match_units(&units, mask)
}

/// `matches` over UTF-16 units (an 8.3 alias). # C: O(name * mask) typical
pub(crate) fn match_units(units: &[u16], mask: &[u16]) -> bool {
    let units = if units.len() == 2 && units[0] == DOT && units[1] == DOT { &units[..1] } else { units };
    match_part(units, mask)
}

fn is_wildcard(c: u16) -> bool { matches!(c, STAR | QUESTION | DOS_STAR | DOS_QM | DOS_DOT) }

/// Simple uppercase of one UTF-16 unit; units with no single-unit mapping
/// compare as themselves. # C: O(1)
pub(crate) fn upper(c: u16) -> u16 {
    let Some(ch) = char::from_u32(c as u32) else { return c; };
    let mut up = ch.to_uppercase();
    match (up.next(), up.next()) {
        (Some(u), None) if (u as u32) <= 0xffff => u as u16,
        _ => c,
    }
}

fn literal(c: u16) -> u16 { if c == DOS_DOT { DOT } else { c } }

/// Skip `name` forward to the next unit equal to the literal `mask` head;
/// wildcard heads do not skip. # C: O(name)
fn skip_to(name: &[u16], limit: usize, mut at: usize, head: u16) -> usize {
    let c = literal(head);
    if is_wildcard(c) { return at; }
    while at < limit && upper(name[at]) != upper(c) { at += 1; }
    at
}

fn match_part(name: &[u16], mask: &[u16]) -> bool {
    let (mut n, mut m) = (0usize, 0usize);
    while n < name.len() && m < mask.len() {
        match mask[m] {
            STAR => {
                while m < mask.len() && mask[m] == STAR { m += 1; }
                if m == mask.len() { return true; }
                while n < name.len() {
                    n = skip_to(name, name.len(), n, mask[m]);
                    if match_part(&name[n..], &mask[m..]) { return true; }
                    n += 1;
                }
                // The name ran out inside the star: only trailing
                // end-matching wildcards may remain.
                break;
            }
            DOS_STAR => {
                m += 1;
                let mut had_dot = false;
                while n < name.len() {
                    let mut next_dot = n;
                    while next_dot < name.len() && name[next_dot] != DOT { next_dot += 1; }
                    if next_dot == name.len() && had_dot { break; }
                    if next_dot < name.len() { had_dot = true; next_dot += 1; }
                    if m < mask.len() {
                        while n < next_dot {
                            n = skip_to(name, next_dot, n, mask[m]);
                            if match_part(&name[n..], &mask[m..]) { return true; }
                            n += 1;
                        }
                    }
                    n = next_dot;
                }
            }
            QUESTION => { m += 1; n += 1; }
            DOS_QM => {
                m += 1;
                if name[n] == DOT {
                    while m < mask.len() && mask[m] == DOS_QM { m += 1; }
                    if m == mask.len() { n += 1; }
                } else { n += 1; }
            }
            head => {
                if upper(literal(head)) != upper(name[n]) { return false; }
                m += 1;
                n += 1;
            }
        }
    }
    while m < mask.len() && matches!(mask[m], STAR | DOS_STAR | DOS_DOT | DOS_QM) { m += 1; }
    n == name.len() && m == mask.len()
}

#[cfg(test)]
#[path = "tests/nt_dir_query.rs"]
mod tests;
