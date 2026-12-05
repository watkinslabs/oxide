//! A file's descriptor as its Unix mode reads, and the mode a DACL sets.
//!
//! A file stores no descriptor of its own: a query derives one from the
//! inode's mode and owner, and a DACL set rewrites the permission bits.

use alloc::vec::Vec;
use crate::{acl::*, descriptor::{Descriptor, SE_DACL_PRESENT}, sid::{self, Sid}, subject::Subject};

/// File rights the mode bits stand for.
pub const FILE_READ_DATA: u32 = 0x0001;
pub const FILE_WRITE_DATA: u32 = 0x0002;
pub const FILE_APPEND_DATA: u32 = 0x0004;
pub const FILE_EXECUTE: u32 = 0x0020;
pub const FILE_DELETE_CHILD: u32 = 0x0040;
pub const FILE_GENERIC_READ: u32 = 0x0012_0089;
pub const FILE_GENERIC_WRITE: u32 = 0x0012_0116;
pub const FILE_GENERIC_EXECUTE: u32 = 0x0012_00a0;
pub const FILE_ALL_ACCESS: u32 = 0x001f_01ff;
const DELETE: u32 = crate::access::DELETE;
const STANDARD_RIGHTS_ALL: u32 = 0x001f_0000;
/// The file type's generic mapping.
pub const FILE: crate::access::Mapping = crate::access::Mapping { read: FILE_GENERIC_READ, write: FILE_GENERIC_WRITE, execute: FILE_GENERIC_EXECUTE, all: FILE_ALL_ACCESS };

/// Unix permission bits.
pub const S_IRWXU: u32 = 0o700;
pub const S_IRUSR: u32 = 0o400;
pub const S_IWUSR: u32 = 0o200;
pub const S_IXUSR: u32 = 0o100;
pub const S_IRWXG: u32 = 0o070;
pub const S_IRGRP: u32 = 0o040;
pub const S_IWGRP: u32 = 0o020;
pub const S_IXGRP: u32 = 0o010;
pub const S_IRWXO: u32 = 0o007;
pub const S_IROTH: u32 = 0o004;
pub const S_IWOTH: u32 = 0o002;
pub const S_IXOTH: u32 = 0o001;
pub const S_IFDIR: u32 = 0o040_000;

/// Whether the owner lacks a right its group or others hold, so a deny entry
/// keeps a group-member owner from it. The write test reads the others' read
/// bit, as the object server's does. # C: O(1)
const fn owner_lacks(mode: u32) -> bool {
    (mode & S_IRUSR == 0 && mode & (S_IRGRP | S_IROTH) != 0)
        || (mode & S_IWUSR == 0 && mode & (S_IWGRP | S_IWOTH) != 0)
        || (mode & S_IXUSR == 0 && mode & (S_IXGRP | S_IXOTH) != 0)
}

/// The descriptor of a file with `mode`, owned by `user`, with `group`:
/// LocalSystem holds every right; the owner holds `WRITE_DAC | WRITE_OWNER`
/// and read/write rights by its bits; a deny entry for the owner covers the
/// rights others hold that it lacks; Everyone holds the others' rights. A
/// directory's entries are inheritable. # C: O(1)
pub fn mode_to_sd(mode: u32, user: &Sid, group: &Sid) -> Descriptor {
    let flags = if mode & S_IFDIR != 0 { OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE } else { 0 };
    let mut aces = Vec::new();
    aces.push(Ace::allow(flags, FILE_ALL_ACCESS, sid::local_system()));
    if mode & S_IRWXU != 0 {
        let mut mask = crate::access::WRITE_DAC | crate::access::WRITE_OWNER;
        if mode & S_IRUSR != 0 { mask |= FILE_GENERIC_READ | FILE_GENERIC_EXECUTE; }
        if mode & S_IWUSR != 0 { mask |= FILE_GENERIC_WRITE | DELETE | FILE_DELETE_CHILD; }
        aces.push(Ace::allow(flags, mask, user.clone()));
    }
    if owner_lacks(mode) {
        let mut mask = 0;
        if mode & S_IRUSR == 0 && mode & (S_IRGRP | S_IROTH) != 0 { mask |= FILE_GENERIC_READ | FILE_GENERIC_EXECUTE; }
        if mode & S_IWUSR == 0 && mode & (S_IWGRP | S_IROTH) != 0 { mask |= FILE_GENERIC_WRITE | DELETE | FILE_DELETE_CHILD; }
        aces.push(Ace::deny(flags, mask & !STANDARD_RIGHTS_ALL, user.clone()));
    }
    if mode & S_IRWXO != 0 {
        let mut mask = 0;
        if mode & S_IROTH != 0 { mask |= FILE_GENERIC_READ | FILE_GENERIC_EXECUTE; }
        if mode & S_IWOTH != 0 { mask |= FILE_GENERIC_WRITE | DELETE | FILE_DELETE_CHILD; }
        aces.push(Ace::allow(flags, mask, sid::everyone()));
    }
    Descriptor { control: SE_DACL_PRESENT, owner: Some(user.clone()), group: Some(group.clone()), sacl: None, dacl: Some(Acl::new(aces)) }
}

/// The three mode bits one access mask grants. # C: O(1)
const fn access_to_mode(access: u32) -> u32 {
    let access = FILE.map(access);
    let mut mode = 0;
    if access & FILE_READ_DATA != 0 { mode |= 4; }
    if access & (FILE_WRITE_DATA | FILE_APPEND_DATA) != 0 { mode |= 2; }
    if access & FILE_EXECUTE != 0 { mode |= 1; }
    mode
}

/// The permission bits `sd`'s DACL sets on a file owned by `owner`, read
/// for `subject`: an entry for Everyone sets all three classes, one naming a
/// SID the subject holds while it holds the owner sets owner and group, one
/// naming the owner sets the owner's; the first entry to name a bit decides
/// it. No DACL grants every bit. # C: O(aces * groups)
pub fn sd_to_mode(sd: &Descriptor, owner: &Sid, subject: &Subject) -> u32 {
    let Some(dacl) = sd.dacl.as_ref().filter(|_| sd.dacl_present()) else { return S_IRWXU | S_IRWXG | S_IRWXO; };
    let mut mode = 0;
    let mut open = !0u32;
    for ace in dacl.aces.iter().filter(|ace| ace.flags & INHERIT_ONLY_ACE == 0) {
        let bits = access_to_mode(ace.mask);
        let deny = ace.kind == ACCESS_DENIED_ACE_TYPE;
        if !deny && ace.kind != ACCESS_ALLOWED_ACE_TYPE { continue; }
        let class = if ace.sid == sid::everyone() { (bits << 6) | (bits << 3) | bits }
            else if subject.holds(owner, deny) && subject.holds(&ace.sid, deny) { (bits << 6) | (bits << 3) }
            else if ace.sid == *owner { bits << 6 }
            else { continue };
        if !deny { mode |= class & open; }
        open &= !class;
    }
    mode
}
