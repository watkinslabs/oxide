//! `/proc/asound`: the sound core's entries in procfs's own registry. The
//! top-level files exist from boot; a card's directory, its id link and its
//! per-stream and per-substream files appear when the card is published and
//! go when it is removed. Every body is rendered from the live registries at
//! open, so a reader holds one consistent snapshot.

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use sync::{Spinlock, TaskList as BufLockClass};
use vfs::{mk_mode, File, FileOps, FileType, Inode, InodeBuilder, InodeHold, InodeOps, KResult, VfsError};

use crate::asound_text as text;
use crate::ids::{proc_ino, GLOBAL_CARD};
use crate::uapi::{STREAM_CAPTURE, STREAM_PLAYBACK};

const ROOT: &str = "asound";
const MODE_RO: u16 = 0o444;
const MODE_RW: u16 = 0o644;
const MODE_WO: u16 = 0o200;

/// What one file shows. The discriminant is the file's slot in its inode
/// number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind { Version = 0, Cards, Devices, Pcm, CardId, StreamInfo, XrunDebug, SubInfo, HwParams, SwParams, Status, XrunInjection }

/// One `/proc/asound` file: which card, stream and substream it reads.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Entry { pub owner: Option<crate::SoundOwnerKey>, pub card: u32, pub device: u32, pub capture: bool, pub kind: Kind }

/// Body of `e` now. A file whose card is gone reads as nothing. # C: O(cards)
pub(crate) fn body(e: &Entry) -> Vec<u8> {
    match e.kind {
        Kind::Version => text::version(syscall::uts::UTS_RELEASE),
        Kind::Cards => text::cards(&card_rows()),
        Kind::Devices => { let mut rows: Vec<_> = crate::cards::published().into_iter().flat_map(|c| c.2).collect(); text::devices(&mut rows) }
        Kind::Pcm => text::pcm(&pcm_rows()),
        _ => card_body(e).unwrap_or_default(),
    }
}

fn card_body(e: &Entry) -> Option<Vec<u8>> {
    let owner = e.owner?;
    let ident = crate::ops::identity(owner)?;
    let stream = if e.capture { STREAM_CAPTURE } else { STREAM_PLAYBACK };
    Some(match e.kind {
        Kind::CardId => text::card_id(&ident),
        Kind::StreamInfo | Kind::SubInfo => text::info(&crate::pcm_info::info(owner, e.card, e.device, stream, &ident)),
        Kind::XrunDebug => text::xrun_debug(crate::substream::view(owner, e.device, e.capture)?.xrun_debug),
        Kind::HwParams => text::hw_params(&crate::substream::view(owner, e.device, e.capture)?),
        Kind::SwParams => text::sw_params(&crate::substream::view(owner, e.device, e.capture)?),
        Kind::Status => {
            let view = crate::substream::view(owner, e.device, e.capture)?;
            if view.opener.opens == 0 { return Some(text::status(&view, &Default::default(), 0)); }
            let st = crate::substream::status(owner, e.device, e.capture)?;
            text::status(&view, &st, crate::substream::pid_vnr(view.opener.tgid))
        }
        _ => return None,
    })
}

fn card_rows() -> Vec<text::CardRow> {
    crate::cards::published().into_iter()
        .filter_map(|(owner, number, _)| Some(text::CardRow { number, ident: crate::ops::identity(owner)? }))
        .collect()
}

fn pcm_rows() -> Vec<text::PcmRow> {
    let mut rows = Vec::new();
    for (owner, card, _) in crate::cards::published() {
        let Some(ident) = crate::ops::identity(owner) else { continue };
        for device in 0..crate::ops::pcm_devices(owner) {
            let playback = crate::ops::pcm_caps_for(owner, device).map(|_| crate::pcm_info::SUBDEVICES);
            let capture = crate::ops::cap_caps_for(owner, device).map(|_| crate::pcm_info::SUBDEVICES);
            if playback.is_none() && capture.is_none() { continue; }
            rows.push(text::PcmRow { card, device, ident: ident.clone(), playback, capture });
        }
    }
    rows
}

/// A completed write: `xrun_debug` takes the level, `xrun_injection` forces
/// an XRUN; other files are read-only. # C: O(len) plus a driver stop
fn apply_write(e: &Entry, buf: &[u8]) {
    let Some(owner) = e.owner else { return };
    match e.kind {
        Kind::XrunDebug => crate::substream::set_xrun_debug(owner, e.device, e.capture, text::parse_xrun_debug(buf)),
        Kind::XrunInjection => crate::substream::inject_xrun(owner, e.device, e.capture),
        _ => {}
    }
}

/// Per-open state: the body rendered at open and the bytes written so far,
/// applied when the description is released.
struct Open { body: Vec<u8>, written: Spinlock<Option<Vec<u8>>, BufLockClass> }

struct AsoundOps;

/// Copy `body[off..]` into `buf`; 0 at end of file. # C: O(len)
fn read_at(body: &[u8], off: u64, buf: &mut [u8]) -> usize {
    let Ok(off) = usize::try_from(off) else { return 0 };
    let Some(rest) = body.get(off..) else { return 0 };
    let n = rest.len().min(buf.len());
    buf[..n].copy_from_slice(&rest[..n]);
    n
}

fn entry(inode: &Inode) -> KResult<&Entry> { inode.private::<Entry>().ok_or(VfsError::Einval) }

fn open_state(file: &File) -> KResult<&Open> {
    let state = file.private_data();
    if state == 0 { return Err(VfsError::Einval); }
    // SAFETY: on_open_file installed this Box<Open>; it stays owned by the
    // open File until on_release_file consumes it exactly once.
    Ok(unsafe { &*(state as *const Open) })
}

fn writable(kind: Kind) -> bool { matches!(kind, Kind::XrunDebug | Kind::XrunInjection) }

impl FileOps for AsoundOps {
    fn can_poll(&self, _file: &File) -> bool { true }
    fn read(&self, inode: &Inode, off: u64, buf: &mut [u8]) -> KResult<usize> {
        let e = entry(inode)?;
        if e.kind == Kind::XrunInjection { return Err(VfsError::Eio); }
        Ok(read_at(&body(e), off, buf))
    }
    fn read_file(&self, file: &File, off: u64, buf: &mut [u8]) -> KResult<usize> {
        if entry(file.inode())?.kind == Kind::XrunInjection { return Err(VfsError::Eio); }
        Ok(read_at(&open_state(file)?.body, off, buf))
    }
    fn read_nonblock_file(&self, file: &File, off: u64, buf: &mut [u8]) -> KResult<usize> { self.read_file(file, off, buf) }
    fn write(&self, _inode: &Inode, _off: u64, _buf: &[u8]) -> KResult<usize> { Err(VfsError::Eio) }
    fn write_file(&self, file: &File, off: u64, buf: &[u8]) -> KResult<usize> {
        if !writable(entry(file.inode())?.kind) { return Err(VfsError::Eio); }
        let end = usize::try_from(off).ok().and_then(|o| o.checked_add(buf.len())).ok_or(VfsError::Eio)?;
        if end > WRITE_LIMIT { return Err(VfsError::Eio); }
        let mut w = open_state(file)?.written.lock();
        let data = w.get_or_insert_with(Vec::new);
        if data.len() < end { data.resize(end, 0); }
        data[off as usize..end].copy_from_slice(buf);
        Ok(buf.len())
    }
    fn write_nonblock_file(&self, file: &File, off: u64, buf: &[u8]) -> KResult<usize> { self.write_file(file, off, buf) }
    fn on_open_file(&self, file: &File) -> KResult<()> {
        let e = *entry(file.inode())?;
        let body = if e.kind == Kind::XrunInjection { Vec::new() } else { body(&e) };
        let open = Box::new(Open { body, written: Spinlock::new(None) });
        file.set_private_data(Box::into_raw(open) as u64);
        Ok(())
    }
    fn on_release_file(&self, file: &File) {
        let state = file.private_data();
        if state == 0 { return; }
        file.set_private_data(0);
        // SAFETY: nonzero private_data is the Box<Open> on_open_file
        // installed; clearing it first makes this the only consumer.
        let open = unsafe { Box::from_raw(state as *mut Open) };
        let Ok(e) = entry(file.inode()) else { return };
        let written = open.written.lock().take();
        if let Some(buf) = written { apply_write(e, &buf); }
    }
}

/// `i_op` of every `/proc/asound` file: a truncate (the `O_TRUNC` of a
/// shell redirection) succeeds and changes nothing, as for any proc entry;
/// the default would refuse the open with EROFS.
struct AsoundInodeOps;
impl InodeOps for AsoundInodeOps {
    fn truncate(&self, _inode: &Inode, _len: u64) -> KResult<()> { Ok(()) }
}

/// Largest text a write may accumulate before it is applied.
const WRITE_LIMIT: usize = 16 * 1024;

fn make(e: Entry) -> InodeHold {
    let mode = match e.kind { Kind::XrunDebug => MODE_RW, Kind::XrunInjection => MODE_WO, _ => MODE_RO };
    let ino = proc_ino(e.card, e.device, e.capture, e.kind as u32);
    InodeHold::adopt(InodeBuilder::new(ino, mk_mode(FileType::Regular, mode), Arc::new(AsoundInodeOps), Arc::new(AsoundOps))
        .fsid(procfs::PROCFS_FSID)
        .private(Arc::new(e))
        .build())
}

fn insert(path: &str, e: Entry) { procfs::proc_reg().insert_path(path, make(e)); }

fn global(kind: Kind) -> Entry { Entry { owner: None, card: GLOBAL_CARD, device: 0, capture: false, kind } }

/// Create `/proc/asound` and its top-level files. Called once at boot,
/// before any card registers. # C: O(1)
pub fn init() {
    for (name, kind) in [("version", Kind::Version), ("cards", Kind::Cards), ("devices", Kind::Devices), ("pcm", Kind::Pcm)] {
        insert(&format!("{ROOT}/{name}"), global(kind));
    }
}

fn card_dir(card: u32) -> String { format!("{ROOT}/card{card}") }

/// Publish card `card`'s directory, its id link and one directory per PCM
/// stream holding the stream's info and `xrun_debug` and one substream
/// directory. # C: O(devices)
pub(crate) fn register_card(owner: crate::SoundOwnerKey, card: u32) {
    let dir = card_dir(card);
    let at = |device, capture, kind| Entry { owner: Some(owner), card, device, capture, kind };
    insert(&format!("{dir}/id"), at(0, false, Kind::CardId));
    for device in 0..crate::ops::pcm_devices(owner) {
        for capture in [false, true] {
            let present = if capture { crate::ops::cap_caps_for(owner, device) } else { crate::ops::pcm_caps_for(owner, device) };
            if present.is_none() { continue; }
            let stream = format!("{dir}/pcm{device}{}", if capture { 'c' } else { 'p' });
            insert(&format!("{stream}/info"), at(device, capture, Kind::StreamInfo));
            insert(&format!("{stream}/xrun_debug"), at(device, capture, Kind::XrunDebug));
            for (name, kind) in [("info", Kind::SubInfo), ("hw_params", Kind::HwParams), ("sw_params", Kind::SwParams),
                                 ("status", Kind::Status), ("xrun_injection", Kind::XrunInjection)] {
                insert(&format!("{stream}/sub0/{name}"), at(device, capture, kind));
            }
        }
    }
    let Some(id) = id_link(owner, card) else { return };
    let reg = procfs::proc_reg();
    if reg.lookup_path(&format!("{ROOT}/{id}")).is_some() { return; }
    let link = kernfs::PseudoSymlink::new(kernfs::dir_ino(&format!("/proc/{ROOT}/{id}")), procfs::PROCFS_FSID, format!("card{card}").as_bytes());
    reg.insert_path(&format!("{ROOT}/{id}"), link);
}

/// The name of the card's id link: its id, unless that already is the
/// directory name or cannot be a single path component. # C: O(id)
fn id_link(owner: crate::SoundOwnerKey, card: u32) -> Option<String> {
    let ident = crate::ops::identity(owner)?;
    let id = String::from_utf8_lossy(crate::identity::trim(&ident.id)).into_owned();
    (!id.is_empty() && !id.contains('/') && id != format!("card{card}")).then_some(id)
}

/// Remove card `card`'s link and directory. # C: O(entries)
pub(crate) fn unregister_card(owner: crate::SoundOwnerKey, card: u32) {
    let reg = procfs::proc_reg();
    if let Some(id) = id_link(owner, card) {
        let path = format!("{ROOT}/{id}");
        let ours = reg.lookup_path(&path).and_then(|l| l.get_link().ok()).is_some_and(|t| t == format!("card{card}").as_bytes());
        if ours { let _ = reg.remove_subtree_inodes(&path); }
    }
    let _ = reg.remove_subtree_inodes(&card_dir(card));
}
