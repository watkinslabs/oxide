//! The `#!` interpreter line.
//!
//! An executable whose first two bytes are `#!` names the program that should
//! run it, optionally with one argument, on the rest of that first line. The
//! parse has more rules than it looks: only the FIRST line is considered, only
//! ONE argument is recognised however many words follow, and a line long enough
//! to have been truncated by the read buffer is refused rather than run — a
//! truncated interpreter path names a different program than the file does.
//!
//! Pure and ungated on purpose. The boot path that consumes it can only run in
//! a kernel; this decision is tested without one.

use crate::uapi::BINPRM_BUF_SIZE;

/// A parsed interpreter line.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Shebang<'a> {
    /// The program to run.
    pub interp: &'a [u8],
    /// Its single optional argument — everything after the interpreter, with
    /// surrounding blanks removed, kept whole however many words it holds.
    pub arg: Option<&'a [u8]>,
}

fn spacetab(b: u8) -> bool { b == b' ' || b == b'\t' }

/// Parse the interpreter line of `blob`.
///
/// The parse looks only at the probe buffer: the first `BINPRM_BUF_SIZE`
/// bytes, zero-padded past the end of a shorter file. The line ends at its
/// newline; with no newline in the buffer it is accepted only when a blank or
/// NUL follows the interpreter inside the buffer, because otherwise the path
/// may be cut short. The interpreter ends at the first blank or NUL; the
/// argument is everything after the following blanks, trailing blanks
/// removed, up to a NUL.
///
/// `None` when the file does not begin `#!`, when the line names no
/// interpreter, or when the interpreter may be truncated.
/// # C: O(BINPRM_BUF_SIZE)
pub fn parse(blob: &[u8]) -> Option<Shebang<'_>> {
    let n = core::cmp::min(blob.len(), BINPRM_BUF_SIZE);
    let at = |i: usize| if i < n { blob[i] } else { 0 };
    if at(0) != b'#' || at(1) != b'!' { return None; }
    let buf_end = BINPRM_BUF_SIZE - 1;
    let newline = (0..BINPRM_BUF_SIZE).take_while(|&i| at(i) != 0).find(|&i| at(i) == b'\n');
    let mut i_end = match newline {
        Some(e) => e,
        None => {
            let first = (2..=buf_end).find(|&i| !spacetab(at(i)))?;
            (first..=buf_end).find(|&i| spacetab(at(i)) || at(i) == 0)?;
            buf_end
        }
    };
    while spacetab(at(i_end - 1)) { i_end -= 1; }
    let i_name = (2..=i_end).find(|&i| !spacetab(at(i)))?;
    if i_name == i_end { return None; }
    let i_sep = (i_name..=i_end).find(|&i| spacetab(at(i)) || at(i) == 0);
    let i_arg = match i_sep { Some(sep) if at(sep) != 0 => (sep..=i_end).find(|&i| !spacetab(at(i))), _ => None };
    let stop = |from: usize, limit: usize| (from..limit).find(|&i| at(i) == 0).unwrap_or(limit);
    let interp_limit = match (i_arg, i_sep) { (Some(_), Some(sep)) => sep, _ => i_end };
    let interp = &blob[i_name..stop(i_name, interp_limit)];
    let arg = i_arg.map(|a| &blob[a..stop(a, i_end)]);
    Some(Shebang { interp, arg })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_plain_interpreter_line_names_it_and_no_argument() {
        let s = parse(b"#!/bin/bash\necho hi\n").unwrap();
        assert_eq!(s.interp, b"/bin/bash");
        assert_eq!(s.arg, None);
    }

    #[test]
    fn one_argument_is_recognised() {
        let s = parse(b"#!/bin/sh -e\n").unwrap();
        assert_eq!(s.interp, b"/bin/sh");
        assert_eq!(s.arg, Some(&b"-e"[..]));
    }

    /// Several words after the interpreter are ONE argument, not several —
    /// which is why `#!/usr/bin/env python3 -u` passes `python3 -u` as a single
    /// string and surprises people.
    #[test]
    fn everything_after_the_interpreter_is_a_single_argument() {
        let s = parse(b"#!/usr/bin/env python3 -u\n").unwrap();
        assert_eq!(s.interp, b"/usr/bin/env");
        assert_eq!(s.arg, Some(&b"python3 -u"[..]));
    }

    #[test]
    fn leading_and_trailing_blanks_are_removed() {
        let s = parse(b"#!  \t /bin/sh \t  \n").unwrap();
        assert_eq!(s.interp, b"/bin/sh");
        assert_eq!(s.arg, None);
    }

    #[test]
    fn a_file_that_does_not_begin_with_the_marker_is_not_a_script() {
        assert!(parse(b"\x7fELF\x02\x01\x01").is_none());
        assert!(parse(b"#x/bin/sh\n").is_none());
        assert!(parse(b"#").is_none());
        assert!(parse(b"").is_none());
    }

    #[test]
    fn a_line_naming_no_interpreter_is_refused() {
        assert!(parse(b"#!\n").is_none());
        assert!(parse(b"#!   \t \nls\n").is_none());
    }

    /// A first line longer than the parse buffer may have been cut short, and
    /// a truncated path names a different program than the file does.
    #[test]
    fn a_first_line_that_may_be_truncated_is_refused() {
        let mut blob = alloc::vec::Vec::from(&b"#!/"[..]);
        blob.resize(BINPRM_BUF_SIZE + 64, b'a');
        assert!(parse(&blob).is_none());
    }

    /// The same length is fine once a newline proves the line is whole.
    #[test]
    fn a_long_line_terminated_inside_the_buffer_is_accepted() {
        let mut blob = alloc::vec::Vec::from(&b"#!/"[..]);
        blob.resize(BINPRM_BUF_SIZE - 8, b'a');
        blob.push(b'\n');
        assert_eq!(parse(&blob).unwrap().interp.len(), BINPRM_BUF_SIZE - 8 - 2);
    }

    /// A short file with no newline at all is whole, so it parses.
    #[test]
    fn a_short_file_with_no_newline_is_whole() {
        assert_eq!(parse(b"#!/bin/sh").unwrap().interp, b"/bin/sh");
    }

    /// A long line with no newline is still runnable when a blank inside the
    /// buffer proves the interpreter path is whole; the argument is cut at the
    /// buffer's last byte.
    #[test]
    fn a_long_unterminated_line_with_a_whole_interpreter_runs() {
        let mut blob = alloc::vec::Vec::from(&b"#!/bin/sh -c "[..]);
        blob.resize(BINPRM_BUF_SIZE + 64, b'x');
        let s = parse(&blob).unwrap();
        assert_eq!(s.interp, b"/bin/sh");
        assert_eq!(s.arg.unwrap().len(), BINPRM_BUF_SIZE - 1 - b"#!/bin/sh ".len());
    }

    /// A NUL ends the interpreter and the line; a newline after it is not seen.
    #[test]
    fn a_nul_ends_the_interpreter() {
        assert_eq!(parse(b"#!/bin/sh\0 -x\n").unwrap(), Shebang { interp: b"/bin/sh", arg: None });
    }
}
