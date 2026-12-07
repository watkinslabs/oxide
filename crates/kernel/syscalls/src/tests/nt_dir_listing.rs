use super::*;
use alloc::string::ToString;
use alloc::vec;
use crate::nt_file_policy::directory_info_layout;

fn w(s: &str) -> Vec<u16> { s.encode_utf16().collect() }
fn s(units: &[u16]) -> String { String::from_utf16(units).unwrap() }
fn names(list: &[DirName]) -> Vec<&str> { list.iter().map(|n| n.long.as_str()).collect() }

/// Legal 8.3 names have no alias; others get the hashed one.
#[test]
fn short_names_follow_the_8dot3_rules() {
    for legal in ["file", "n.tmp", "EA", ".", "..", "a.b", "abcdefgh.ext"] { assert!(short_name(&w(legal)).is_empty(), "{legal}"); }
    for alias in ["longfilename.tmp", ".a", "a.", "ea.tmp.tmp", "a b", "abcdefghi", "a.tmpx", "\u{e9}a.tmp"] {
        let short = s(&short_name(&w(alias)));
        assert!(!short.is_empty() && short.len() <= 12, "{alias} -> {short}");
        assert_eq!(short, short.to_uppercase(), "{alias}");
        assert!(legal_8dot3(&w(&short)) || short.contains('~'), "{alias} -> {short}");
    }
    let long = s(&short_name(&w("longfilename.tmp")));
    assert!(long.starts_with("LONG~") && long.ends_with(".TMP") && long.len() == 12, "{long}");
    assert_eq!(s(&short_name(&w(".a"))).len(), 8);
    assert_eq!(s(&short_name(&w("ea.tmp.tmp"))).get(..5), Some("EATM~"));
    assert_eq!(s(&short_name(&w("a b"))).get(..5), Some("A_B~~"));
    // Hash: the same name in any case gives one alias; different names differ.
    assert_eq!(short_name(&w("LongFileName.tmp")), short_name(&w("longfilename.tmp")));
    assert_ne!(short_name(&w("longfilename1.tmp")), short_name(&w("longfilename2.tmp")));
}

/// `.` and `..` lead; the rest sort by upcased units (so `_` sorts after
/// letters and `É` after `e`), ties ordinal.
#[test]
fn snapshot_orders_dots_first_then_case_insensitively() {
    let listing = snapshot(["zeta", "..", "Speech", "difxapi.dll", "\u{c9}b.tmp", "ea.tmp", "a_b", "ab", "AB", "."]
        .iter().map(|n| n.to_string()), None);
    assert_eq!(names(&listing), [".", "..", "AB", "ab", "a_b", "difxapi.dll", "ea.tmp", "Speech", "zeta", "\u{c9}b.tmp"]);
}

/// A filter keeps an entry whose name or alias matches; the dot entries
/// stay subject to it.
#[test]
fn snapshot_filters_by_long_or_short_name() {
    let entries = || ["longfilename.tmp", ".a", "..a", ".aa", "ea", "a."].iter().map(|n| n.to_string());
    let lt = snapshot(entries(), Some(&w("<")));
    assert!(names(&lt).contains(&".a") && names(&lt).contains(&"..a") && names(&lt).contains(&".aa"), "{:?}", names(&lt));
    let long = snapshot(entries(), Some(&w("longfilename.tmp")));
    assert_eq!(names(&long), ["longfilename.tmp"]);
    let alias = s(&short_name(&w("longfilename.tmp")));
    let by_alias = snapshot(entries(), Some(&w(&alias)));
    assert_eq!(names(&by_alias), ["longfilename.tmp"]);
    assert_eq!(names(&snapshot(entries(), Some(&w("nothing")))), Vec::<&str>::new());
}

fn listing(list: &[&str]) -> Vec<DirName> { list.iter().map(|n| DirName { long: n.to_string(), short: short_name(&w(n)) }).collect() }

/// The first query snapshots; later queries reuse it and ignore their
/// filter unless restarting with a different one; restart rewinds.
#[test]
fn begin_reuses_the_snapshot_and_resnapshots_only_on_a_changed_restart() {
    let (search, status) = begin(None, Some(w("a*")), false, |mask| { assert_eq!(mask, Some(&w("a*")[..])); listing(&["ab"]) });
    assert_eq!((search.mask.clone(), search.pos, status), (Some(w("a*")), 0, Ok(())));
    let stored = DirSearch { pos: 1, ..search };
    let (kept, _) = begin(Some(stored.clone()), Some(w("b*")), false, |_| panic!("no re-read"));
    assert_eq!((kept.mask.clone(), kept.pos), (Some(w("a*")), 1));
    let (rewound, _) = begin(Some(stored.clone()), Some(w("a*")), true, |_| panic!("no re-read"));
    assert_eq!(rewound.pos, 0);
    let (rewound, _) = begin(Some(stored.clone()), None, true, |_| panic!("no re-read"));
    assert_eq!((rewound.mask, rewound.pos), (Some(w("a*")), 0));
    let (fresh, _) = begin(Some(stored), Some(w("b*")), true, |_| listing(&["b"]));
    assert_eq!((fresh.mask, names(&fresh.names)), (Some(w("b*")), vec!["b"]));
    let (empty_mask, _) = begin(None, Some(Vec::new()), false, |mask| { assert!(mask.is_none()); listing(&["x"]) });
    assert_eq!(empty_mask.mask, None);
}

/// Nothing matched: the object's first snapshot reports no such file, a
/// later one the end of the enumeration.
#[test]
fn begin_empty_snapshot_status_depends_on_first_query() {
    assert_eq!(begin(None, Some(w("x")), true, |_| Vec::new()).1, Err(STATUS_NO_SUCH_FILE));
    let stored = DirSearch { mask: Some(w("a")), names: listing(&["a"]), pos: 1 };
    assert_eq!(begin(Some(stored), Some(w("x")), true, |_| Vec::new()).1, Err(STATUS_NO_MORE_FILES));
}

fn info(_: &DirName) -> Option<EntryInfo> {
    let stat = vfs::Kstat { mode: vfs::S_IFREG, size: 4, ino: 7, ..Default::default() };
    Some(EntryInfo { stat: NtFileStat::new(&stat, 0x20), reparse_tag: 0xbeef })
}

/// Records are 8-aligned and unpadded at the end; `io.Information` stops at
/// the last name byte.
#[test]
fn fill_packs_records_without_trailing_padding() {
    let layout = directory_info_layout(1).unwrap();
    let mut search = DirSearch { mask: None, names: listing(&[".", "..", "file"]), pos: 0 };
    let (bytes, status) = fill(&mut search, &layout, 4096, false, info);
    assert_eq!(status, 0);
    assert_eq!(bytes.len(), 72 + 72 + 64 + 8);
    assert_eq!(u32::from_ne_bytes(bytes[0..4].try_into().unwrap()), 72);
    assert_eq!(u32::from_ne_bytes(bytes[72..76].try_into().unwrap()), 72);
    assert_eq!(u32::from_ne_bytes(bytes[144..148].try_into().unwrap()), 0);
    assert_eq!(search.pos, 3);
    assert_eq!(fill(&mut search, &layout, 4096, false, info).1, STATUS_NO_MORE_FILES);
}

/// The first record is truncated with BUFFER_OVERFLOW and consumed; a later
/// record that does not fit whole stays for the next query.
#[test]
fn fill_truncates_only_the_first_record() {
    let layout = directory_info_layout(1).unwrap();
    let mut search = DirSearch { mask: None, names: listing(&["longfilename.tmp", "b"]), pos: 0 };
    let (bytes, status) = fill(&mut search, &layout, 72, false, info);
    assert_eq!((bytes.len(), status, search.pos), (72, STATUS_BUFFER_OVERFLOW, 1));
    assert_eq!(u32::from_ne_bytes(bytes[60..64].try_into().unwrap()), 32);
    let mut search = DirSearch { mask: None, names: listing(&["a", "longfilename.tmp"]), pos: 0 };
    let (bytes, status) = fill(&mut search, &layout, 100, false, info);
    assert_eq!((bytes.len(), status, search.pos), (66, 0, 1));
    let mut search = DirSearch { mask: None, names: listing(&["a", "b"]), pos: 0 };
    let (_, status) = fill(&mut search, &layout, 4096, true, info);
    assert_eq!((status, search.pos), (0, 1));
}

/// Non-extended classes report the reparse tag in EaSize; the extended
/// class has its own tag field, EaSize 0, and the alias at its offset.
#[test]
fn fill_places_tag_alias_and_id_per_class() {
    let mut search = DirSearch { mask: None, names: listing(&["longfilename.tmp"]), pos: 0 };
    let both = directory_info_layout(3).unwrap();
    let (bytes, _) = fill(&mut search, &both, 4096, false, info);
    assert_eq!(u32::from_ne_bytes(bytes[64..68].try_into().unwrap()), 0xbeef);
    assert_eq!(bytes[68], 24);
    assert_eq!(s(&bytes[70..94].chunks(2).map(|p| u16::from_ne_bytes([p[0], p[1]])).collect::<Vec<_>>()), s(&short_name(&w("longfilename.tmp"))));
    search.pos = 0;
    let extd = directory_info_layout(63).unwrap();
    let (bytes, _) = fill(&mut search, &extd, 4096, false, info);
    assert_eq!(u32::from_ne_bytes(bytes[64..68].try_into().unwrap()), 0);
    assert_eq!(u32::from_ne_bytes(bytes[68..72].try_into().unwrap()), 0xbeef);
    assert_eq!(u64::from_ne_bytes(bytes[72..80].try_into().unwrap()), 7);
    assert_eq!(bytes[88], 24);
}

/// A vanished entry is skipped and consumed.
#[test]
fn fill_skips_vanished_entries() {
    let layout = directory_info_layout(12).unwrap();
    let mut search = DirSearch { mask: None, names: listing(&["gone", "here"]), pos: 0 };
    let (bytes, status) = fill(&mut search, &layout, 4096, false, |n| if n.long == "gone" { None } else { info(n) });
    assert_eq!((bytes.len(), status, search.pos), (12 + 8, 0, 2));
}

/// Class admission precedes the handle: a known class needs room for one
/// name character; object-id, quota and reparse classes need their exact
/// size and are then refused.
#[test]
fn class_admission_checks_length_before_class() {
    assert_eq!(admit_class(1, 71).err(), Some(STATUS_INFO_LENGTH_MISMATCH));
    assert!(admit_class(1, 72).is_ok());
    assert_eq!(admit_class(12, 15).err(), Some(STATUS_INFO_LENGTH_MISMATCH));
    assert!(admit_class(12, 16).is_ok());
    assert_eq!(admit_class(3, 95).err(), Some(STATUS_INFO_LENGTH_MISMATCH));
    assert!(admit_class(3, 96).is_ok());
    assert_eq!(admit_class(29, 0).err(), Some(STATUS_INFO_LENGTH_MISMATCH));
    assert_eq!(admit_class(29, 72).err(), Some(STATUS_INVALID_INFO_CLASS));
    assert_eq!(admit_class(32, 56).err(), Some(STATUS_INVALID_INFO_CLASS));
    assert_eq!(admit_class(33, 16).err(), Some(STATUS_INVALID_INFO_CLASS));
    assert_eq!(admit_class(33, 15).err(), Some(STATUS_INFO_LENGTH_MISMATCH));
    assert_eq!(admit_class(60, 4096).err(), Some(STATUS_INVALID_INFO_CLASS));
    assert_eq!(admit_class(0, 4096).err(), Some(STATUS_INVALID_INFO_CLASS));
}

/// A link to a directory and a mount point are reparse points; a link to a
/// file, a plain directory and a file are not; a link is never asked
/// whether it is a mount point.
#[test]
fn reparse_tags_mark_directory_links_and_mount_points() {
    assert_eq!(reparse_tag_of(true, true, || panic!("not asked")), IO_REPARSE_TAG_LX_SYMLINK);
    assert_eq!(reparse_tag_of(true, false, || panic!("not asked")), 0);
    assert_eq!(reparse_tag_of(false, true, || true), IO_REPARSE_TAG_MOUNT_POINT);
    assert_eq!(reparse_tag_of(false, true, || false), 0);
    assert_eq!(reparse_tag_of(false, false, || panic!("not asked")), 0);
}

/// An alias-shaped element resolves to the entry whose alias it is, in any
/// case; other names are never alias lookups.
#[test]
fn aliases_resolve_to_their_long_names() {
    let alias = s(&short_name(&w("longdirectoryname")));
    assert!(names_alias(&alias));
    assert!(!names_alias("shortdir") && !names_alias("longdirectoryname") && !names_alias("a~b"));
    let entries = || ["shortdir", "longdirectoryname", "pathtest.pth"].iter().map(|n| n.to_string());
    assert_eq!(alias_target(entries(), &alias).as_deref(), Some("longdirectoryname"));
    assert_eq!(alias_target(entries(), &alias.to_lowercase()).as_deref(), Some("longdirectoryname"));
    assert_eq!(alias_target(entries(), "ABCD~XYZ"), None);
}
