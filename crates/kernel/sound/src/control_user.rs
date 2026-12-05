//! Userspace control elements and element locks: SNDRV_CTL_IOCTL_ELEM_ADD,
//! ELEM_REPLACE, ELEM_REMOVE, ELEM_LOCK/UNLOCK and TLV_WRITE. A user element
//! is a set of `count` elements (one numid and id.index each) whose values
//! are raw bytes the core stores, whose TLV container userspace writes, and
//! which stay locked to the creating descriptor until it closes. Locks apply
//! to every element: a locked element refuses value and TLV writes from any
//! other descriptor (EPERM) and reports its holder through ELEM_INFO.

use alloc::vec::Vec;
use sync::{Spinlock, TaskList as UserLockClass};
use syscall::errno::Errno;

use crate::elem::{self, DbScale, ElemDesc, ElemId, ElemOps, ENUM_NAME_WIDTH};
use crate::uapi::*;

/// Elements one ELEM_ADD may create.
const MAX_CONTROL_COUNT: u32 = 1028;
/// Card-wide bytes userspace elements may hold (values, TLV, enum names).
const MAX_USER_ALLOC: usize = 8 * 1024 * 1024;
/// Largest TLV container a user element accepts.
const MAX_USER_TLV: usize = 128 * 1024;
/// Largest enumerated-names buffer.
const MAX_ENUM_NAMES: usize = 64 * 1024;

/// A descriptor identity (the open control file) and its opener's pid.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Holder { pub file: usize, pub pid: i32 }

struct User {
    owner: crate::SoundOwnerKey,
    /// First numid of the set and its element count.
    first: u32,
    elems: u32,
    /// `value_size * count` bytes per element.
    stride: usize,
    values: Vec<u8>,
    tlv: Vec<u8>,
    names: Vec<[u8; ENUM_NAME_WIDTH]>,
}

impl User {
    fn holds(&self, numid: u32) -> bool { numid >= self.first && numid < self.first + self.elems }
    fn bytes(&self) -> usize { self.values.len() + self.tlv.len() + self.names.len() * ENUM_NAME_WIDTH }
}

static USERS: Spinlock<Vec<User>, UserLockClass> = Spinlock::new(Vec::new());
/// `(card, numid) -> holder` for locked elements.
static LOCKS: Spinlock<Vec<(crate::SoundOwnerKey, u32, Holder)>, UserLockClass> = Spinlock::new(Vec::new());

fn no_get(_o: crate::SoundOwnerKey, _p: u32, _v: &mut elem::ElemValues) -> bool { false }
fn no_put(_o: crate::SoundOwnerKey, _p: u32, _v: &elem::ElemValues) -> bool { false }
fn enum_name(owner: crate::SoundOwnerKey, numid: u32, item: u32, out: &mut [u8; ENUM_NAME_WIDTH]) -> bool {
    let g = USERS.lock();
    let Some(u) = g.iter().find(|u| u.owner == owner && u.holds(numid)) else { return false };
    let Some(name) = u.names.get(item as usize) else { return false };
    *out = *name;
    true
}

/// Value and enum access for user elements runs through this module, not
/// through these callbacks; `enum_name` is the one the info path shares.
static USER_OPS: ElemOps = ElemOps { get: no_get, put: no_put, enum_name };

/// Bytes one value of `etype` occupies in `snd_ctl_elem_value.value`.
/// # C: O(1)
pub(crate) fn value_size(etype: u32) -> Option<usize> {
    match etype {
        CTL_ELEM_TYPE_BOOLEAN | CTL_ELEM_TYPE_INTEGER => Some(8),
        CTL_ELEM_TYPE_ENUMERATED => Some(4),
        CTL_ELEM_TYPE_BYTES => Some(1),
        CTL_ELEM_TYPE_IEC958 => Some(CTL_IEC958_SIZE),
        CTL_ELEM_TYPE_INTEGER64 => Some(8),
        _ => None,
    }
}

/// The element-info validation ALSA applies to every element: a known type,
/// enumerated items, and at most 128 values (512 bytes, one IEC958, 64
/// 64-bit integers). # C: O(1)
pub(crate) fn check_info(etype: u32, count: u32, items: u32) -> Result<(), Errno> {
    let max = match etype {
        CTL_ELEM_TYPE_BOOLEAN | CTL_ELEM_TYPE_INTEGER | CTL_ELEM_TYPE_ENUMERATED => 128,
        CTL_ELEM_TYPE_BYTES => 512,
        CTL_ELEM_TYPE_IEC958 => 1,
        CTL_ELEM_TYPE_INTEGER64 => 64,
        _ => return Err(Errno::Einval),
    };
    if etype == CTL_ELEM_TYPE_ENUMERATED && items == 0 { return Err(Errno::Einval); }
    if count > max { return Err(Errno::Einval); }
    Ok(())
}

/// Access a new user element carries: READWRITE when none was asked for,
/// only READWRITE/INACTIVE/TLV_WRITE kept, a TLV callback when TLV is
/// writable, always USER. # C: O(1)
pub(crate) fn add_access(requested: u32) -> u32 {
    let mut access = if requested == 0 { CTL_ELEM_ACCESS_READWRITE } else { requested };
    access &= CTL_ELEM_ACCESS_READWRITE | CTL_ELEM_ACCESS_INACTIVE | CTL_ELEM_ACCESS_TLV_WRITE;
    if access & CTL_ELEM_ACCESS_TLV_WRITE != 0 { access |= CTL_ELEM_ACCESS_TLV_CALLBACK; }
    access | CTL_ELEM_ACCESS_USER
}

/// Integer-class input check: each value within [min, max] and a multiple of
/// a non-zero step. BYTES and IEC958 are not checked. # C: O(count)
pub(crate) fn check_values(desc: &ElemDesc, raw: &[u8]) -> Result<(), Errno> {
    let (lo, hi, step) = match desc.etype {
        CTL_ELEM_TYPE_BOOLEAN => (0, 1, 0),
        CTL_ELEM_TYPE_INTEGER | CTL_ELEM_TYPE_INTEGER64 => (desc.min, desc.max, desc.step),
        CTL_ELEM_TYPE_ENUMERATED => (0, i64::from(desc.items) - 1, 0),
        _ => return Ok(()),
    };
    let size = value_size(desc.etype).unwrap_or(8);
    for chunk in raw.chunks_exact(size).take(desc.count as usize) {
        let v = if size == 4 { i64::from(u32::from_le_bytes(chunk.try_into().unwrap())) }
                else { i64::from_le_bytes(chunk.try_into().unwrap()) };
        if v < lo || v > hi { return Err(Errno::Einval); }
        if step != 0 && (v as u64) % (step as u64) != 0 { return Err(Errno::Einval); }
    }
    Ok(())
}

fn alloc_bytes(owner: crate::SoundOwnerKey) -> usize {
    USERS.lock().iter().filter(|u| u.owner == owner).map(User::bytes).sum()
}

fn current_pid() -> i32 {
    #[cfg(target_os = "oxide-kernel")]
    { sched::live::current().map_or(0, |t| t.tid as i32) }
    #[cfg(not(target_os = "oxide-kernel"))]
    { 0 }
}

/// The holder of `numid`'s lock, if any. # C: O(locks)
pub(crate) fn lock_holder(owner: crate::SoundOwnerKey, numid: u32) -> Option<Holder> {
    LOCKS.lock().iter().find(|(o, n, _)| *o == owner && *n == numid).map(|l| l.2)
}

/// A value or TLV write from `file` (None: in-kernel) to a locked element is
/// EPERM unless `file` holds the lock. # C: O(locks)
pub(crate) fn may_write(owner: crate::SoundOwnerKey, numid: u32, file: Option<usize>) -> bool {
    match (file, lock_holder(owner, numid)) { (Some(f), Some(h)) => h.file == f, _ => true }
}

/// ELEM_LOCK: ENOENT for no element, EBUSY when held. # C: O(elements)
pub(crate) fn lock(owner: crate::SoundOwnerKey, numid: u32, id: &ElemId, file: usize) -> Result<(), Errno> {
    let numid = elem::with_id(owner, numid, id, |n, _| n).ok_or(Errno::Enoent)?;
    let mut g = LOCKS.lock();
    if g.iter().any(|(o, n, _)| *o == owner && *n == numid) { return Err(Errno::Ebusy); }
    g.push((owner, numid, Holder { file, pid: current_pid() }));
    Ok(())
}

/// ELEM_UNLOCK: ENOENT for no element, EINVAL when unlocked, EPERM when
/// another descriptor holds it. # C: O(elements)
pub(crate) fn unlock(owner: crate::SoundOwnerKey, numid: u32, id: &ElemId, file: usize) -> Result<(), Errno> {
    let numid = elem::with_id(owner, numid, id, |n, _| n).ok_or(Errno::Enoent)?;
    let mut g = LOCKS.lock();
    let Some(at) = g.iter().position(|(o, n, _)| *o == owner && *n == numid) else { return Err(Errno::Einval) };
    if g[at].2.file != file { return Err(Errno::Eperm); }
    g.remove(at);
    Ok(())
}

/// The control descriptor `file` closed: every lock it held is released.
/// # C: O(locks)
pub(crate) fn release(owner: crate::SoundOwnerKey, file: usize) {
    LOCKS.lock().retain(|(o, _, h)| !(*o == owner && h.file == file));
}

/// What ELEM_ADD read from `snd_ctl_elem_info`.
pub(crate) struct AddInfo {
    pub id: ElemId,
    pub etype: u32,
    pub access: u32,
    pub count: u32,
    pub elems: u32,
    pub min: i64,
    pub max: i64,
    pub step: i64,
    pub items: u32,
    pub names: Vec<[u8; ENUM_NAME_WIDTH]>,
}

/// Split an enumerated-names buffer into exactly `items` NUL-terminated
/// names of 1..63 bytes. # C: O(buf)
pub(crate) fn parse_names(buf: &[u8], items: u32) -> Result<Vec<[u8; ENUM_NAME_WIDTH]>, Errno> {
    if buf.len() > MAX_ENUM_NAMES { return Err(Errno::Einval); }
    let mut rest = buf;
    let mut out = Vec::new();
    for _ in 0..items {
        let len = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
        if rest.is_empty() || len == 0 || len >= ENUM_NAME_WIDTH || len == rest.len() { return Err(Errno::Einval); }
        let mut name = [0u8; ENUM_NAME_WIDTH];
        name[..len].copy_from_slice(&rest[..len]);
        out.push(name);
        rest = &rest[len + 1..];
    }
    Ok(out)
}

/// ELEM_ADD (or REPLACE, which first removes the same id): validate, then
/// publish `elems` elements locked to `file` and announce each. Returns the
/// first element's numid. # C: O(elements + values)
pub(crate) fn add(owner: crate::SoundOwnerKey, info: AddInfo, file: usize, replace: bool) -> Result<u32, Errno> {
    let name_len = info.id.name.iter().position(|&b| b == 0);
    if info.id.name[0] == 0 || name_len.is_none() { return Err(Errno::Einval); }
    if replace { remove(owner, 0, &info.id, file)?; }
    let elems = info.elems.max(1);
    if elems > MAX_CONTROL_COUNT { return Err(Errno::Einval); }
    let access = add_access(info.access);
    check_info(info.etype, info.count, info.items)?;
    if info.count < 1 { return Err(Errno::Einval); }
    let stride = value_size(info.etype).ok_or(Errno::Einval)? * info.count as usize;
    let bytes = stride * elems as usize + info.names.len() * ENUM_NAME_WIDTH;
    if alloc_bytes(owner) + bytes > MAX_USER_ALLOC { return Err(Errno::Enomem); }
    for i in 0..elems {
        let mut id = info.id;
        id.index = info.id.index.checked_add(i).ok_or(Errno::Einval)?;
        if elem::with_id(owner, 0, &id, |_, _| ()).is_some() { return Err(Errno::Ebusy); }
    }
    let mut first = 0;
    for i in 0..elems {
        let mut id = info.id;
        id.index += i;
        let desc = ElemDesc {
            id, etype: info.etype, access, count: info.count, min: info.min, max: info.max, step: info.step,
            items: info.items, tlv: None::<DbScale>, private: 0, ops: &USER_OPS,
        };
        let numid = elem::register_new(owner, desc);
        elem::set_private(owner, numid, numid);
        if i == 0 { first = numid; }
        LOCKS.lock().push((owner, numid, Holder { file, pid: current_pid() }));
    }
    USERS.lock().push(User { owner, first, elems, stride, values: alloc::vec![0; stride * elems as usize],
                             tlv: Vec::new(), names: info.names });
    for i in 0..elems {
        let mut id = info.id;
        id.index += i;
        crate::control::events::push(owner, CTL_EVENT_MASK_ADD, first + i, &id);
    }
    crate::device::wake_control(owner);
    Ok(first)
}

/// ELEM_REMOVE: ENOENT for no element, EINVAL for a driver element, EBUSY
/// while another descriptor holds any element of the set. # C: O(elements)
pub(crate) fn remove(owner: crate::SoundOwnerKey, numid: u32, id: &ElemId, file: usize) -> Result<(), Errno> {
    let (numid, access) = elem::with_id(owner, numid, id, |n, d| (n, d.access)).ok_or(Errno::Enoent)?;
    if access & CTL_ELEM_ACCESS_USER == 0 { return Err(Errno::Einval); }
    let (first, elems) = {
        let g = USERS.lock();
        let u = g.iter().find(|u| u.owner == owner && u.holds(numid)).ok_or(Errno::Enoent)?;
        (u.first, u.elems)
    };
    if (first..first + elems).any(|n| lock_holder(owner, n).is_some_and(|h| h.file != file)) { return Err(Errno::Ebusy); }
    let mut ids = Vec::new();
    for n in first..first + elems {
        if let Some(id) = elem::remove(owner, n) { ids.push((n, id)); }
    }
    USERS.lock().retain(|u| !(u.owner == owner && u.first == first));
    LOCKS.lock().retain(|(o, n, _)| !(*o == owner && *n >= first && *n < first + elems));
    for (n, id) in ids { crate::control::events::push(owner, CTL_EVENT_MASK_REMOVE, n, &id); }
    crate::device::wake_control(owner);
    Ok(())
}

/// Copy a user element's stored value bytes out. # C: O(value bytes)
pub(crate) fn get(owner: crate::SoundOwnerKey, numid: u32, out: &mut [u8]) -> bool {
    let g = USERS.lock();
    let Some(u) = g.iter().find(|u| u.owner == owner && u.holds(numid)) else { return false };
    let at = (numid - u.first) as usize * u.stride;
    let n = u.stride.min(out.len());
    out[..n].copy_from_slice(&u.values[at..at + n]);
    true
}

/// Store new value bytes; true when they changed. # C: O(value bytes)
pub(crate) fn put(owner: crate::SoundOwnerKey, numid: u32, raw: &[u8]) -> Option<bool> {
    let mut g = USERS.lock();
    let u = g.iter_mut().find(|u| u.owner == owner && u.holds(numid))?;
    let at = (numid - u.first) as usize * u.stride;
    let dst = &mut u.values[at..at + u.stride];
    let src = raw.get(..dst.len())?;
    let changed = dst != src;
    if changed { dst.copy_from_slice(src); }
    Some(changed)
}

/// Read a user element's TLV container into `out` (header.length bytes of
/// room): ENXIO before any was written, ENOSPC when it does not fit.
/// # C: O(tlv)
pub(crate) fn tlv_read(owner: crate::SoundOwnerKey, numid: u32, room: usize) -> Result<Vec<u8>, Errno> {
    let g = USERS.lock();
    let u = g.iter().find(|u| u.owner == owner && u.holds(numid)).ok_or(Errno::Enxio)?;
    if u.tlv.is_empty() { return Err(Errno::Enxio); }
    if room < u.tlv.len() { return Err(Errno::Enospc); }
    Ok(u.tlv.clone())
}

/// Replace a user element set's TLV container: EINVAL over 128 KiB, ENOMEM
/// past the card limit. The first container makes the set TLV-readable
/// (an INFO event as well as TLV). Returns whether it changed. # C: O(tlv)
pub(crate) fn tlv_write(owner: crate::SoundOwnerKey, numid: u32, data: &[u8]) -> Result<bool, Errno> {
    if data.len() > MAX_USER_TLV { return Err(Errno::Einval); }
    let current = alloc_bytes(owner);
    let (first, elems, first_tlv) = {
        let mut g = USERS.lock();
        let u = g.iter_mut().find(|u| u.owner == owner && u.holds(numid)).ok_or(Errno::Enxio)?;
        if current - u.tlv.len() + data.len() > MAX_USER_ALLOC { return Err(Errno::Enomem); }
        if u.tlv == data { return Ok(false); }
        let first_tlv = u.tlv.is_empty();
        u.tlv = data.to_vec();
        (u.first, u.elems, first_tlv)
    };
    let mut mask = CTL_EVENT_MASK_TLV;
    if first_tlv {
        mask |= CTL_EVENT_MASK_INFO;
        for n in first..first + elems { elem::add_access(owner, n, CTL_ELEM_ACCESS_TLV_READ); }
    }
    for n in first..first + elems {
        if let Some(id) = elem::with_id(owner, n, &ElemId::mixer(b"", 0), |_, d| d.id) {
            crate::control::events::push(owner, mask, n, &id);
        }
    }
    crate::device::wake_control(owner);
    Ok(true)
}

/// Drop every user element and lock of a card going away. # C: O(elements)
pub(crate) fn unregister_card(owner: crate::SoundOwnerKey) {
    USERS.lock().retain(|u| u.owner != owner);
    LOCKS.lock().retain(|(o, _, _)| *o != owner);
}

#[cfg(test)]
#[path = "tests/control_user.rs"]
mod tests;
