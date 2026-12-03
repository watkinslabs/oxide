//! Per-mount controls backed by state the filesystem's hot paths consume.

use alloc::sync::Arc;
use alloc::vec::Vec;

use kstrtox::{kstrtoul, ParseError, BASE_AUTO};
use vfs::VfsError;

use crate::fsattr::{line_u64, Attr};
use crate::rootfs::RootfsState;

fn parse_errno(error: ParseError) -> VfsError {
    match error { ParseError::Inval => VfsError::Einval, ParseError::Range => VfsError::Erange }
}

fn skip_spaces(mut bytes: &[u8]) -> &[u8] {
    while bytes.first().is_some_and(u8::is_ascii_whitespace) { bytes = &bytes[1..]; }
    bytes
}

fn inode_readahead(st: &Arc<RootfsState>, dev: &str) -> Attr {
    let show = Arc::clone(st);
    let store = Arc::clone(st);
    Attr::rw(dev, "inode_readahead_blks",
        Arc::new(move || Ok(line_u64(u64::from(show.mount.behaviour().inode_readahead_blks)))),
        Arc::new(move |bytes| {
            let value = kstrtoul(skip_spaces(bytes), BASE_AUTO).map_err(parse_errno)?;
            let value = u32::try_from(value).map_err(|_| VfsError::Erange)?;
            store.mount.set_inode_readahead_blks(value)?;
            Ok(bytes.len())
        }))
}

fn inode_goal(st: &Arc<RootfsState>, dev: &str) -> Attr {
    let show = Arc::clone(st);
    let store = Arc::clone(st);
    Attr::rw(dev, "inode_goal",
        Arc::new(move || Ok(line_u64(u64::from(show.mount.inode_goal())))),
        Arc::new(move |bytes| {
            let value = kstrtoul(skip_spaces(bytes), BASE_AUTO).map_err(parse_errno)?;
            let value = u32::try_from(value).map_err(|_| VfsError::Erange)?;
            store.mount.set_inode_goal(value);
            Ok(bytes.len())
        }))
}

fn extent_max_zeroout(st: &Arc<RootfsState>, dev: &str) -> Attr {
    let show = Arc::clone(st);
    let store = Arc::clone(st);
    Attr::rw(dev, "extent_max_zeroout_kb",
        Arc::new(move || Ok(line_u64(u64::from(show.mount.extent_max_zeroout_kb())))),
        Arc::new(move |bytes| {
            let value = kstrtoul(skip_spaces(bytes), BASE_AUTO).map_err(parse_errno)?;
            let value = u32::try_from(value).map_err(|_| VfsError::Erange)?;
            store.mount.set_extent_max_zeroout_kb(value);
            Ok(bytes.len())
        }))
}

fn mb_group_prealloc(st: &Arc<RootfsState>, dev: &str) -> Attr {
    let show = Arc::clone(st);
    let store = Arc::clone(st);
    Attr::rw(dev, "mb_group_prealloc",
        Arc::new(move || Ok(line_u64(u64::from(show.mount.mb_group_prealloc())))),
        Arc::new(move |bytes| {
            let value = kstrtoul(skip_spaces(bytes), BASE_AUTO).map_err(parse_errno)?;
            let value = u32::try_from(value).map_err(|_| VfsError::Erange)?;
            store.mount.set_mb_group_prealloc(value)?;
            Ok(bytes.len())
        }))
}

fn mb_stream_req(st: &Arc<RootfsState>, dev: &str) -> Attr {
    let show = Arc::clone(st);
    let store = Arc::clone(st);
    Attr::rw(dev, "mb_stream_req",
        Arc::new(move || Ok(line_u64(u64::from(show.mount.mb_stream_req())))),
        Arc::new(move |bytes| {
            let value = kstrtoul(skip_spaces(bytes), BASE_AUTO).map_err(parse_errno)?;
            let value = u32::try_from(value).map_err(|_| VfsError::Erange)?;
            store.mount.set_mb_stream_req(value);
            Ok(bytes.len())
        }))
}

fn mb_scan_limit(st: &Arc<RootfsState>, dev: &str, name: &'static str, minimum: bool) -> Attr {
    let show = Arc::clone(st);
    let store = Arc::clone(st);
    Attr::rw(dev, name,
        Arc::new(move || Ok(line_u64(u64::from(if minimum {
            show.mount.mb_min_to_scan()
        } else { show.mount.mb_max_to_scan() })))),
        Arc::new(move |bytes| {
            let value = kstrtoul(skip_spaces(bytes), BASE_AUTO).map_err(parse_errno)?;
            let value = u32::try_from(value).map_err(|_| VfsError::Erange)?;
            if minimum { store.mount.set_mb_min_to_scan(value); }
            else { store.mount.set_mb_max_to_scan(value); }
            Ok(bytes.len())
        }))
}

fn mb_order2_req(st: &Arc<RootfsState>, dev: &str) -> Attr {
    let show = Arc::clone(st);
    let store = Arc::clone(st);
    Attr::rw(dev, "mb_order2_req",
        Arc::new(move || Ok(line_u64(u64::from(show.mount.mb_order2_req())))),
        Arc::new(move |bytes| {
            let value = kstrtoul(skip_spaces(bytes), BASE_AUTO).map_err(parse_errno)?;
            let value = u32::try_from(value).map_err(|_| VfsError::Erange)?;
            store.mount.set_mb_order2_req(value);
            Ok(bytes.len())
        }))
}

fn mb_best_avail_max_trim_order(st: &Arc<RootfsState>, dev: &str) -> Attr {
    let show = Arc::clone(st);
    let store = Arc::clone(st);
    Attr::rw(dev, "mb_best_avail_max_trim_order",
        Arc::new(move || Ok(line_u64(u64::from(show.mount.mb_best_avail_max_trim_order())))),
        Arc::new(move |bytes| {
            let value = kstrtoul(skip_spaces(bytes), BASE_AUTO).map_err(parse_errno)?;
            let value = u32::try_from(value).map_err(|_| VfsError::Erange)?;
            store.mount.set_mb_best_avail_max_trim_order(value)?;
            Ok(bytes.len())
        }))
}

fn mb_max_linear_groups(st: &Arc<RootfsState>, dev: &str) -> Attr {
    let show = Arc::clone(st);
    let store = Arc::clone(st);
    Attr::rw(dev, "mb_max_linear_groups",
        Arc::new(move || Ok(line_u64(u64::from(show.mount.mb_max_linear_groups())))),
        Arc::new(move |bytes| {
            let value = kstrtoul(skip_spaces(bytes), BASE_AUTO).map_err(parse_errno)?;
            let value = u32::try_from(value).map_err(|_| VfsError::Erange)?;
            store.mount.set_mb_max_linear_groups(value);
            Ok(bytes.len())
        }))
}

fn mb_stats(st: &Arc<RootfsState>, dev: &str) -> Attr {
    let show = Arc::clone(st);
    let store = Arc::clone(st);
    Attr::rw(dev, "mb_stats",
        Arc::new(move || Ok(line_u64(u64::from(show.mount.mb_stats())))),
        Arc::new(move |bytes| {
            let value = kstrtoul(skip_spaces(bytes), BASE_AUTO).map_err(parse_errno)?;
            let value = u32::try_from(value).map_err(|_| VfsError::Erange)?;
            store.mount.set_mb_stats(value);
            Ok(bytes.len())
        }))
}

fn mb_prefetch(st: &Arc<RootfsState>, dev: &str, limit: bool) -> Attr {
    let show = Arc::clone(st);
    let store = Arc::clone(st);
    let name = if limit { "mb_prefetch_limit" } else { "mb_prefetch" };
    Attr::rw(dev, name,
        Arc::new(move || Ok(line_u64(u64::from(if limit {
            show.mount.mb_prefetch_limit()
        } else { show.mount.mb_prefetch() })))),
        Arc::new(move |bytes| {
            let value = kstrtoul(skip_spaces(bytes), BASE_AUTO).map_err(parse_errno)?;
            let value = u32::try_from(value).map_err(|_| VfsError::Erange)?;
            if limit { store.mount.set_mb_prefetch_limit(value); }
            else { store.mount.set_mb_prefetch(value); }
            Ok(bytes.len())
        }))
}

fn last_trim_minblks(st: &Arc<RootfsState>, dev: &str) -> Attr {
    let show = Arc::clone(st);
    let store = Arc::clone(st);
    Attr::rw(dev, "last_trim_minblks",
        Arc::new(move || Ok(line_u64(show.mount.last_trim_minblks()))),
        Arc::new(move |bytes| {
            let value = kstrtoul(skip_spaces(bytes), BASE_AUTO).map_err(parse_errno)?;
            store.mount.set_last_trim_minblks(value);
            Ok(bytes.len())
        }))
}

fn sb_update(st: &Arc<RootfsState>, dev: &str, seconds: bool) -> Attr {
    let show = Arc::clone(st);
    let store = Arc::clone(st);
    let name = if seconds { "sb_update_sec" } else { "sb_update_kb" };
    Attr::rw(dev, name,
        Arc::new(move || Ok(line_u64(u64::from(if seconds {
            show.mount.sb_update_sec()
        } else { show.mount.sb_update_kb() })))),
        Arc::new(move |bytes| {
            let value = kstrtoul(skip_spaces(bytes), BASE_AUTO).map_err(parse_errno)?;
            let value = u32::try_from(value).map_err(|_| VfsError::Erange)?;
            if seconds { store.mount.set_sb_update_sec(value); }
            else { store.mount.set_sb_update_kb(value); }
            Ok(bytes.len())
        }))
}

fn err_ratelimit(st: &Arc<RootfsState>, dev: &str, interval: bool) -> Attr {
    let show = Arc::clone(st);
    let store = Arc::clone(st);
    let name = if interval { "err_ratelimit_interval_ms" } else { "err_ratelimit_burst" };
    Attr::rw(dev, name,
        Arc::new(move || Ok(line_u64(u64::from(if interval {
            show.mount.err_ratelimit_interval_ms()
        } else { show.mount.err_ratelimit_burst() })))),
        Arc::new(move |bytes| {
            let value = kstrtoul(skip_spaces(bytes), BASE_AUTO).map_err(parse_errno)?;
            let value = u32::try_from(value).map_err(|_| VfsError::Erange)?;
            if interval { store.mount.set_err_ratelimit_interval_ms(value)?; }
            else { store.mount.set_err_ratelimit_burst(value)?; }
            Ok(bytes.len())
        }))
}

fn warning_ratelimit(st: &Arc<RootfsState>, dev: &str, interval: bool) -> Attr {
    let show = Arc::clone(st);
    let store = Arc::clone(st);
    let name = if interval { "warning_ratelimit_interval_ms" } else { "warning_ratelimit_burst" };
    Attr::rw(dev, name,
        Arc::new(move || Ok(line_u64(u64::from(if interval {
            show.mount.warning_ratelimit_interval_ms()
        } else { show.mount.warning_ratelimit_burst() })))),
        Arc::new(move |bytes| {
            let value = kstrtoul(skip_spaces(bytes), BASE_AUTO).map_err(parse_errno)?;
            let value = u32::try_from(value).map_err(|_| VfsError::Erange)?;
            if interval { store.mount.set_warning_ratelimit_interval_ms(value)?; }
            else { store.mount.set_warning_ratelimit_burst(value)?; }
            Ok(bytes.len())
        }))
}

fn msg_ratelimit(st: &Arc<RootfsState>, dev: &str, interval: bool) -> Attr {
    let show = Arc::clone(st);
    let store = Arc::clone(st);
    let name = if interval { "msg_ratelimit_interval_ms" } else { "msg_ratelimit_burst" };
    Attr::rw(dev, name,
        Arc::new(move || Ok(line_u64(u64::from(if interval {
            show.mount.msg_ratelimit_interval_ms()
        } else { show.mount.msg_ratelimit_burst() })))),
        Arc::new(move |bytes| {
            let value = kstrtoul(skip_spaces(bytes), BASE_AUTO).map_err(parse_errno)?;
            let value = u32::try_from(value).map_err(|_| VfsError::Erange)?;
            if interval { store.mount.set_msg_ratelimit_interval_ms(value)?; }
            else { store.mount.set_msg_ratelimit_burst(value)?; }
            Ok(bytes.len())
        }))
}

fn log_count(st: &Arc<RootfsState>, dev: &str, warning: bool) -> Attr {
    let st = Arc::clone(st);
    let name = if warning { "warning_count" } else { "msg_count" };
    Attr::ro(dev, name, Arc::new(move || Ok(line_u64(u64::from(if warning {
        st.mount.warning_count()
    } else { st.mount.msg_count() })))))
}

fn err_report_sec(st: &Arc<RootfsState>, dev: &str) -> Attr {
    let show = Arc::clone(st);
    let store = Arc::clone(st);
    Attr::rw(dev, "err_report_sec",
        Arc::new(move || Ok(line_u64(u64::from(show.mount.err_report_sec())))),
        Arc::new(move |bytes| {
            let value = kstrtoul(skip_spaces(bytes), BASE_AUTO).map_err(parse_errno)?;
            let value = u32::try_from(value).map_err(|_| VfsError::Erange)?;
            store.mount.set_err_report_sec(value)?;
            Ok(bytes.len())
        }))
}

fn reserve(st: &Arc<RootfsState>, dev: &str) -> Attr {
    let show = Arc::clone(st);
    let store = Arc::clone(st);
    Attr::rw(dev, "reserved_clusters",
        Arc::new(move || Ok(line_u64(show.mount.reserved_clusters()))),
        Arc::new(move |bytes| {
            let value = kstrtoul(skip_spaces(bytes), BASE_AUTO).map_err(|_| VfsError::Einval)?;
            store.mount.set_reserved_clusters(value)?;
            Ok(bytes.len())
        }))
}

fn trigger(st: &Arc<RootfsState>, dev: &str) -> Attr {
    let st = Arc::clone(st);
    Attr::wo(dev, "trigger_fs_error", Arc::new(move |bytes| {
        let capable = sched::current().is_some_and(|task| task.has_cap(sched::cap::SYS_ADMIN));
        trigger_error(&st, bytes, capable)
    }))
}

fn trigger_error(st: &Arc<RootfsState>, bytes: &[u8], capable: bool) -> vfs::KResult<usize> {
    if !capable { return Err(VfsError::Eperm); }
    let message = bytes.strip_suffix(b"\n").unwrap_or(bytes);
    if !message.is_empty() {
        let _ = st.mount.filesystem_error(crate::MountError::BadBlock,
            crate::mount::errors::ErrorPhase::Metadata,
            crate::mount::errors::ErrorDisposition::Policy);
    }
    Ok(0)
}

/// Controls one mounted filesystem publishes. # C: O(1)
pub fn attrs(st: &Arc<RootfsState>, dev: &str) -> Vec<Attr> {
    alloc::vec![inode_readahead(st, dev), inode_goal(st, dev), mb_stream_req(st, dev),
                mb_group_prealloc(st, dev), mb_scan_limit(st, dev, "mb_max_to_scan", false),
                mb_scan_limit(st, dev, "mb_min_to_scan", true), mb_order2_req(st, dev),
                mb_best_avail_max_trim_order(st, dev),
                mb_max_linear_groups(st, dev), mb_stats(st, dev), extent_max_zeroout(st, dev),
                mb_prefetch(st, dev, false), mb_prefetch(st, dev, true),
                last_trim_minblks(st, dev), sb_update(st, dev, true), sb_update(st, dev, false),
                err_ratelimit(st, dev, true), err_ratelimit(st, dev, false),
                warning_ratelimit(st, dev, true), warning_ratelimit(st, dev, false),
                msg_ratelimit(st, dev, true), msg_ratelimit(st, dev, false),
                log_count(st, dev, true), log_count(st, dev, false),
                err_report_sec(st, dev),
                reserve(st, dev),
                trigger(st, dev)]
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;
    use block::{BlockDevice, BlockOp, BlockRequest, MemDisk};
    use sync::TaskList;

    const IMAGE: &[u8] = include_bytes!("../../tests/mini-j.img");
    const SECTOR: u32 = 512;

    fn state() -> Arc<RootfsState> {
        let cap = IMAGE.len() as u64 / u64::from(SECTOR);
        let dev: Arc<MemDisk<TaskList>> = MemDisk::new(SECTOR, cap);
        let mut req = BlockRequest { op: BlockOp::Write, start_block: 0, len_blocks: cap as u32,
            buffer: Vec::from(IMAGE), ..Default::default() };
        dev.submit_sync(&mut req).unwrap();
        let dev: Arc<dyn BlockDevice> = dev;
        RootfsState::open(dev).unwrap()
    }

    #[test]
    fn parser_accepts_leading_space_and_base_prefixes() {
        assert_eq!(kstrtoul(skip_spaces(b"  0x10\n"), BASE_AUTO), Ok(16));
        assert_eq!(kstrtoul(skip_spaces(b"\t010\n"), BASE_AUTO), Ok(8));
    }

    #[test]
    fn trigger_requires_privilege_and_ignores_an_empty_line() {
        let st = state();
        let before = st.mount.error_record().count;
        assert_eq!(trigger_error(&st, b"fault\n", false), Err(VfsError::Eperm));
        assert_eq!(trigger_error(&st, b"\n", true), Ok(0));
        assert_eq!(st.mount.error_record().count, before);
        assert_eq!(trigger_error(&st, b"fault\n", true), Ok(0));
        assert_eq!(st.mount.error_record().count, before + 1);
    }

    #[test]
    fn superblock_update_controls_drive_the_commit_decision() {
        let st = state();
        let attrs = attrs(&st, "vda");
        let sec = attrs.iter().find(|attr| attr.name == "sb_update_sec").unwrap();
        let kb = attrs.iter().find(|attr| attr.name == "sb_update_kb").unwrap();
        assert_eq!((sec.show)().unwrap(), b"3600\n");
        assert_eq!((kb.show)().unwrap(), b"16384\n");
        assert!(!st.mount.superblock_update_due_for_tests(2_000, 1_000, 20_001, 10_000));
        assert_eq!((sec.store.as_ref().unwrap())(b"1000\n"), Ok(5));
        assert_eq!((kb.store.as_ref().unwrap())(b"10000\n"), Ok(6));
        assert!(st.mount.superblock_update_due_for_tests(2_000, 1_000, 20_001, 10_000));
    }

    #[test]
    fn error_ratelimit_controls_drive_error_log_admission() {
        let st = state();
        let attrs = attrs(&st, "vda");
        let interval = attrs.iter().find(|attr| attr.name == "err_ratelimit_interval_ms").unwrap();
        let burst = attrs.iter().find(|attr| attr.name == "err_ratelimit_burst").unwrap();
        assert_eq!((interval.show)().unwrap(), b"5000\n");
        assert_eq!((burst.show)().unwrap(), b"10\n");
        assert_eq!((interval.store.as_ref().unwrap())(b"1000\n"), Ok(5));
        assert_eq!((burst.store.as_ref().unwrap())(b"1\n"), Ok(2));
        assert!(st.mount.allow_error_log_at_for_tests(1));
        assert!(!st.mount.allow_error_log_at_for_tests(2));
        assert_eq!((burst.store.as_ref().unwrap())(b"2\n"), Ok(2));
        assert!(st.mount.allow_error_log_at_for_tests(3));
        assert_eq!((interval.store.as_ref().unwrap())(b"2147483648\n"), Err(VfsError::Einval));
    }

    #[test]
    fn warning_and_message_controls_drive_independent_consumers() {
        let st = state();
        let attrs = attrs(&st, "vda");
        let warning_interval = attrs.iter().find(|attr| attr.name == "warning_ratelimit_interval_ms").unwrap();
        let warning_burst = attrs.iter().find(|attr| attr.name == "warning_ratelimit_burst").unwrap();
        let msg_interval = attrs.iter().find(|attr| attr.name == "msg_ratelimit_interval_ms").unwrap();
        let msg_burst = attrs.iter().find(|attr| attr.name == "msg_ratelimit_burst").unwrap();
        let warning_count = attrs.iter().find(|attr| attr.name == "warning_count").unwrap();
        let msg_count = attrs.iter().find(|attr| attr.name == "msg_count").unwrap();
        assert_eq!((warning_interval.show)().unwrap(), b"5000\n");
        assert_eq!((warning_burst.show)().unwrap(), b"10\n");
        assert_eq!((msg_interval.show)().unwrap(), b"5000\n");
        assert_eq!((msg_burst.show)().unwrap(), b"10\n");
        assert_eq!((warning_count.show)().unwrap(), b"0\n");
        assert_eq!((msg_count.show)().unwrap(), b"0\n");
        assert_eq!((warning_interval.store.as_ref().unwrap())(b"1000\n"), Ok(5));
        assert_eq!((warning_burst.store.as_ref().unwrap())(b"1\n"), Ok(2));
        assert_eq!((msg_interval.store.as_ref().unwrap())(b"1000\n"), Ok(5));
        assert_eq!((msg_burst.store.as_ref().unwrap())(b"1\n"), Ok(2));
        assert!(st.mount.allow_warning_log_at_for_tests(1));
        assert!(!st.mount.allow_warning_log_at_for_tests(2));
        assert!(st.mount.allow_message_log_at_for_tests(1));
        assert!(!st.mount.allow_message_log_at_for_tests(2));
        assert_eq!((warning_count.show)().unwrap(), b"2\n");
        assert_eq!((msg_count.show)().unwrap(), b"2\n");
        assert_eq!((msg_interval.store.as_ref().unwrap())(b"2147483648\n"), Err(VfsError::Einval));
    }

    #[test]
    fn error_report_interval_is_live_bounded_and_disableable() {
        let st = state();
        let attrs = attrs(&st, "vda");
        let interval = attrs.iter().find(|attr| attr.name == "err_report_sec").unwrap();
        assert_eq!((interval.show)().unwrap(), b"86400\n");
        assert_eq!((interval.store.as_ref().unwrap())(b"60\n"), Ok(3));
        assert_eq!(st.mount.err_report_sec(), 60);
        assert_eq!((interval.store.as_ref().unwrap())(b"31536001\n"), Err(VfsError::Einval));
        assert_eq!((interval.store.as_ref().unwrap())(b"0\n"), Ok(2));
        assert_eq!(st.mount.err_report_sec(), 0);
    }
}
