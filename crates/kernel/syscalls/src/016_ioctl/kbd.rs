#![cfg(target_os = "oxide-kernel")]

// Keyboard-table, keyboard-mode and LED KD* ioctls on a video VT: fetch and
// store user memory, compute the caller's permission facts, and call the
// keyboard owner (`vt::keyboard::keymap`), which decides and orders errors.

extern crate alloc;

use alloc::boxed::Box;
use alloc::vec::Vec;

use syscall::errno::Errno;
use vt::keyboard::keymap::{self as km, uapi::KB_STRING_LEN, Caps, Diacr, KbdErr};

use crate::ioctl_user as user;

/// `struct kbentry` = { u8 kb_table, u8 kb_index, u16 kb_value }.
const KBENTRY_LEN: usize = 4;
const KBENTRY_VALUE_OFF: u64 = 2;
/// `struct kbsentry.kb_string` offset.
const KBSENTRY_STRING_OFF: u64 = 1;
/// `struct kbdiacrs` / `kbdiacrsuc`: `u32 kb_cnt` then the entries.
const DIACRS_ENTRIES_OFF: u64 = 4;
const KBDIACR_LEN: usize = 3;
const KBDIACRUC_LEN: usize = 12;

fn errno(e: Errno) -> i64 { -(e.as_i32() as i64) }

fn kerr(e: KbdErr) -> i64 {
    errno(match e { KbdErr::Perm => Errno::Eperm, KbdErr::Inval => Errno::Einval,
        KbdErr::NoSpc => Errno::Enospc, KbdErr::Fault => Errno::Efault })
}

fn fault(_: i64) -> KbdErr { KbdErr::Fault }

fn done(r: Result<(), i64>) -> i64 { r.map_or_else(|rv| rv, |()| 0) }

/// Caller owns this tty (its controlling terminal resolves to the same
/// console) or holds `CAP_SYS_TTY_CONFIG`.
fn caps(inode: &vfs::InodeRef) -> Caps {
    let Some(cur) = sched::live::current() else { return Caps::default() };
    let cap = |c| crate::perm_common::capable(&cur, c);
    let tty_config = cap(sched::cap::SYS_TTY_CONFIG);
    let owns = cur.ctty().is_some_and(|c| console::route(&c).is_some() && console::route(&c) == console::route(inode));
    Caps { perm: owns || tty_config, tty_config, sys_resource: cap(sched::cap::SYS_RESOURCE),
           sys_admin: cap(sched::cap::SYS_ADMIN) }
}

/// `strndup_user(s, KB_STRING_LEN)`: NUL within the buffer or EINVAL.
fn fetch_string(addr: u64) -> Result<Box<[u8]>, KbdErr> {
    let mut v = Vec::new();
    for i in 0..KB_STRING_LEN as u64 {
        let b = user::get_u8(addr + i).map_err(fault)?;
        if b == 0 { return Ok(v.into_boxed_slice()); }
        v.push(b);
    }
    Err(KbdErr::Inval)
}

fn fetch_diacrs(arg: u64, ct: usize, uc: bool) -> Result<Vec<Diacr>, KbdErr> {
    let mut v = Vec::with_capacity(ct);
    let base = arg + DIACRS_ENTRIES_OFF;
    for i in 0..ct as u64 {
        v.push(if uc {
            let e = base + i * KBDIACRUC_LEN as u64;
            let w = |o: u64| user::get_u32(e + o).map_err(fault);
            Diacr { diacr: w(0)?, base: w(4)?, result: w(8)? }
        } else {
            let b = user::get_bytes::<KBDIACR_LEN>(base + i * KBDIACR_LEN as u64).map_err(fault)?;
            // The default user map is the identity on 0..0xff.
            Diacr { diacr: b[0] as u32, base: b[1] as u32, result: b[2] as u32 }
        });
    }
    Ok(v)
}

/// `Some(rv)` for a keyboard KD* ioctl on VT `vt` (1-based); `None` otherwise.
/// # C: O(1) except table copies (O(MAX_DIACR), O(KB_STRING_LEN))
pub(super) fn handle_kbd_ioctl(inode: &vfs::InodeRef, vt: u8, req: u64, arg: u64) -> Option<i64> {
    let c = km::console_of(vt)?;
    Some(match req {
        vt::KDGKBMODE => done(user::put_u32(arg, km::kbd_mode(c))),
        vt::KDSKBMODE => {
            if !caps(inode).perm { return Some(errno(Errno::Eperm)); }
            if let Err(e) = km::kdskbmode(c, arg) { return Some(kerr(e)); }
            console::vt_tty::vt_tty(vt).flush(tty::TtyFlush::Input);
            0
        }
        vt::KDGKBMETA => done(user::put_u32(arg, km::kdgkbmeta(c))),
        vt::KDSKBMETA => km::kdskbmeta(c, arg).map_or_else(kerr, |()| 0),
        vt::KDGKBENT | vt::KDSKBENT => {
            let b = match user::get_bytes::<KBENTRY_LEN>(arg) { Ok(b) => b, Err(rv) => return Some(rv) };
            let (table, index, value) = (b[0], b[1], u16::from_ne_bytes([b[2], b[3]]));
            if req == vt::KDGKBENT {
                done(user::put_u16(arg + KBENTRY_VALUE_OFF, km::kdgkbent(c, table, index)))
            } else {
                km::kdskbent(c, table, index, value, caps(inode)).map_or_else(kerr, |()| 0)
            }
        }
        vt::KDGKBSENT | vt::KDSKBSENT => {
            let func = match user::get_u8(arg) { Ok(f) => f, Err(rv) => return Some(rv) };
            if req == vt::KDGKBSENT {
                let mut buf = [0u8; KB_STRING_LEN];
                match km::kdgkbsent(func, &mut buf) {
                    Ok(n) => done(user::put_bytes(arg + KBSENTRY_STRING_OFF, &buf[..n])),
                    Err(e) => kerr(e),
                }
            } else {
                km::kdskbsent(func, caps(inode), || fetch_string(arg + KBSENTRY_STRING_OFF)).map_or_else(kerr, |()| 0)
            }
        }
        vt::KDGKBDIACR => {
            let t = km::kdgkbdiacr();
            if let Err(rv) = user::put_u32(arg, t.len() as u32) { return Some(rv); }
            done(user::put_bytes(arg + DIACRS_ENTRIES_OFF, t.as_flattened()))
        }
        vt::KDGKBDIACRUC => {
            let t = km::kdgkbdiacruc();
            if let Err(rv) = user::put_u32(arg, t.len() as u32) { return Some(rv); }
            let mut out = Vec::with_capacity(t.len() * KBDIACRUC_LEN);
            for d in &t { for w in [d.diacr, d.base, d.result] { out.extend_from_slice(&w.to_ne_bytes()); } }
            done(user::put_bytes(arg + DIACRS_ENTRIES_OFF, &out))
        }
        vt::KDSKBDIACR | vt::KDSKBDIACRUC => {
            let uc = req == vt::KDSKBDIACRUC;
            km::kdskbdiacr(caps(inode).perm, || user::get_u32(arg).map_err(fault),
                           |ct| fetch_diacrs(arg, ct, uc)).map_or_else(kerr, |()| 0)
        }
        vt::KDGKBLED => done(user::put_u8(arg, km::kdgkbled(c))),
        vt::KDSKBLED => km::kdskbled(c, arg, caps(inode).perm).map_or_else(kerr, |()| 0),
        vt::KDGETLED => done(user::put_u8(arg, km::kdgetled(km::console_of(vt::active()).unwrap_or(c)))),
        vt::KDSETLED => km::kdsetled(c, arg, caps(inode).perm).map_or_else(kerr, |()| 0),
        _ => return None,
    })
}
