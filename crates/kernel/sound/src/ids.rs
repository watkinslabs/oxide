use vfs::Ino;

/// First number in sound's reserved range ('Snd\0' in the high 32), from the
/// one owner of pseudo-inode number space. The low bits carry `(card, minor)`.
/// Sound-node identity is the inode's own backend state, never this tag.
/// # C: O(1)
pub(crate) const INO_TAG: Ino = vfs::pseudo_ino::SOUND.start();

/// `/proc/asound` file inodes, beside the device nodes in sound's range:
/// bit 31 set, then card (`GLOBAL_CARD` for the top-level files), device,
/// direction and file kind. # C: O(1)
pub(crate) const fn proc_ino(card: u32, device: u32, capture: bool, kind: u32) -> Ino {
    INO_TAG | PROC_INO_FLAG | ((card as Ino & 0xff) << 16) | ((device as Ino & 0xff) << 8) | ((capture as Ino) << 7) | (kind as Ino & 0x7f)
}

/// Card field of the files `/proc/asound` holds directly.
pub(crate) const GLOBAL_CARD: u32 = 0xff;
const PROC_INO_FLAG: Ino = 1 << 31;
