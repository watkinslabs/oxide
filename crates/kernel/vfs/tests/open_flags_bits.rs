//! D22: the typed `OpenFlags` set carries the previously-missing `open(2)`
//! status / open-time bits (`O_SYNC`/`O_DSYNC`/`O_DIRECT`/`O_NOATIME`/
//! `O_NOCTTY`/`O_LARGEFILE`/`O_PATH`/`O_TMPFILE`). Pre-fix they lived only as
//! ad-hoc syscall-layer consts. Numeric expectations cover the native ABI,
//! including the four architecture-specific encodings. Bits survive a
//! `from_bits_truncate` round-trip.

use vfs::OpenFlags;

/// Numeric expectations cover the native ABI and common status flags.
#[test]
fn values_match_uapi() {
    assert_eq!(OpenFlags::O_NOCTTY.bits(),    0o400,      "O_NOCTTY");
    assert_eq!(OpenFlags::O_DSYNC.bits(),     0o10000,    "O_DSYNC");
    let (directory, nofollow, direct, large, tmpfile) = match std::env::consts::ARCH {
        "aarch64" => (0o40000, 0o100000, 0o200000, 0o400000, 0o20040000),
        "x86_64" => (0o200000, 0o400000, 0o40000, 0o100000, 0o20200000),
        _ => panic!("unsupported ABI"),
    };
    assert_eq!(OpenFlags::O_DIRECTORY.bits(), directory);
    assert_eq!(OpenFlags::O_NOFOLLOW.bits(), nofollow);
    assert_eq!(OpenFlags::O_DIRECT.bits(), direct);
    assert_eq!(OpenFlags::O_LARGEFILE.bits(), large);
    assert_eq!(OpenFlags::O_ASYNC.bits(), 0o20000);
    assert_eq!(OpenFlags::O_NOATIME.bits(),   0o1000000,  "O_NOATIME");
    assert_eq!(OpenFlags::O_SYNC.bits(),      0o4010000,  "O_SYNC");
    assert_eq!(OpenFlags::O_PATH.bits(),      0o10000000, "O_PATH");
    assert_eq!(OpenFlags::O_TMPFILE.bits(), tmpfile);
}

/// `O_SYNC` is `__O_SYNC | O_DSYNC` — it CONTAINS the `O_DSYNC` bit (Linux
/// `O_SYNC` definition), so a synchronised-I/O file-integrity open implies the
/// data-integrity bit too.
#[test]
fn sync_contains_dsync() {
    assert!(OpenFlags::O_SYNC.contains(OpenFlags::O_DSYNC));
}

/// `O_TMPFILE` is `__O_TMPFILE | O_DIRECTORY` — it CONTAINS `O_DIRECTORY`
/// (Linux requires the dir operand), matching the uapi composition.
#[test]
fn tmpfile_contains_directory() {
    assert!(OpenFlags::O_TMPFILE.contains(OpenFlags::O_DIRECTORY));
}

/// The regression that motivated D22: `from_bits_truncate` no longer DROPS
/// these bits. Build a raw open word with every new bit set and confirm the
/// truncating constructor preserves them all.
#[test]
fn from_bits_truncate_preserves_new_bits() {
    let raw = OpenFlags::O_ASYNC.bits() | OpenFlags::O_RDWR.bits()
        | OpenFlags::O_NOCTTY.bits()
        | OpenFlags::O_DSYNC.bits()
        | OpenFlags::O_DIRECT.bits()
        | OpenFlags::O_LARGEFILE.bits()
        | OpenFlags::O_NOATIME.bits()
        | OpenFlags::O_SYNC.bits()
        | OpenFlags::O_PATH.bits()
        | OpenFlags::O_TMPFILE.bits();
    let f = OpenFlags::from_bits_truncate(raw);
    assert_eq!(f.bits(), raw, "no declared bit is truncated away");
    for bit in [OpenFlags::O_NOCTTY, OpenFlags::O_DSYNC, OpenFlags::O_DIRECT,
                OpenFlags::O_LARGEFILE, OpenFlags::O_NOATIME, OpenFlags::O_SYNC,
                OpenFlags::O_PATH, OpenFlags::O_TMPFILE] {
        assert!(f.contains(bit), "bit {:?} preserved", bit);
    }
}
