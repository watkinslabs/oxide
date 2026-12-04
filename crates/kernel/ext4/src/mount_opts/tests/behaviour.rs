// The behavioural option contract: what each key resolves to, and what each
// key REFUSES. Every refusal here was previously an accept-and-drop.

use crate::mount_opts::behaviour::*;
use crate::mount_opts::Ext4MountOpts;
use vfs::VfsError;

fn b(data: &str) -> Result<Ext4Behaviour, VfsError> {
    Ext4MountOpts::parse(data).map(|o| o.behaviour)
}
fn refused(data: &str) -> bool { b(data) == Err(VfsError::Einval) }

/// The answers a mount that writes nothing gets. Getting these wrong is not
/// visible until something goes wrong, which is the worst time to find out.
#[test]
fn the_defaults_are_the_ones_a_root_filesystem_expects() {
    let d = b("").unwrap();
    assert_eq!(d.errors, ErrorsPolicy::RemountRo);
    assert_eq!(d.data, DataMode::Ordered);
    assert_eq!(d.data_error, DataErrorPolicy::Ignore);
    assert!(!d.force_abort);
    assert_eq!(d.commit_secs, DEFAULT_COMMIT_SECS);
    assert_eq!(d.journal_ioprio, DEFAULT_JOURNAL_IOPRIO);
    assert_eq!(d.max_dir_size_bytes(), None);
    assert!(d.barrier);
    assert!(d.delalloc);
    assert!(d.block_validity);
    assert!(!d.discard);
    assert!(!d.noload);
    assert!(!d.warn_on_error);
    assert_eq!(d.inode_readahead_blks, DEFAULT_INODE_READAHEAD_BLKS);
    assert_eq!(d.want_extra_isize, DEFAULT_WANT_EXTRA_ISIZE);
    assert!(!d.no_uid32);
    assert!(!d.debug);
}

#[test]
fn nouid32_selects_the_legacy_owner_codec() {
    assert!(b("nouid32").unwrap().no_uid32);
    assert!(refused("nouid32=1"));
}

#[test]
fn debug_selects_filesystem_diagnostics() {
    assert!(b("debug").unwrap().debug);
    assert!(refused("debug=1"));
}

#[test]
fn wanted_inode_tail_has_the_linux_value_contract() {
    assert_eq!(b("debug_want_extra_isize=4").unwrap().want_extra_isize, 4);
    assert_eq!(b("debug_want_extra_isize=64").unwrap().want_extra_isize, 64);
    assert!(refused("debug_want_extra_isize=3"));
    assert!(refused("debug_want_extra_isize=5"));
    assert!(refused("debug_want_extra_isize"));
}

#[test]
fn data_write_error_and_forced_abort_are_distinct_linux_policies() {
    assert_eq!(b("data_err=abort").unwrap().data_error, DataErrorPolicy::Abort);
    assert_eq!(b("data_err=abort,data_err=ignore").unwrap().data_error,
               DataErrorPolicy::Ignore);
    assert!(b("abort").unwrap().force_abort);
    assert!(refused("data_err=continue"));
    assert!(refused("data_err"));
    assert!(refused("abort=1"));
}

#[test]
fn inode_table_readahead_matches_linux_value_contract() {
    assert_eq!(b("inode_readahead_blks=0").unwrap().inode_readahead_blks, 0);
    assert_eq!(b("inode_readahead_blks=1").unwrap().inode_readahead_blks, 1);
    assert_eq!(b("inode_readahead_blks=32").unwrap().inode_readahead_blks, 32);
    assert_eq!(b("inode_readahead_blks=1073741824").unwrap().inode_readahead_blks, 1 << 30);
    assert!(refused("inode_readahead_blks=3"));
    assert!(refused("inode_readahead_blks=2147483648"));
    assert!(refused("inode_readahead_blks"));
}

#[test]
fn direct_io_read_modes_select_the_linux_locking_policy() {
    assert!(b("dioread_nolock").unwrap().dio_read_nolock);
    assert!(!b("dioread_lock").unwrap().dio_read_nolock);
    assert!(!b("dioread_nolock,data=journal").unwrap().dio_read_nolock_enabled());
    assert!(refused("dioread_nolock=1"));
}

#[test]
fn bitmap_prefetch_and_mbcache_are_stateful() {
    assert!(b("").unwrap().prefetch_block_bitmaps);
    assert!(b("prefetch_block_bitmaps").unwrap().prefetch_block_bitmaps);
    assert!(!b("prefetch_block_bitmaps,no_prefetch_block_bitmaps").unwrap()
        .prefetch_block_bitmaps);
    assert!(refused("prefetch_block_bitmaps=1"));
    assert!(b("").unwrap().mbcache);
    assert!(!b("nombcache").unwrap().mbcache);
    assert!(!b("no_mbcache").unwrap().mbcache);
}

#[test]
fn the_error_policy_names_are_the_three_the_filesystem_has() {
    assert_eq!(b("errors=continue").unwrap().errors, ErrorsPolicy::Continue);
    assert_eq!(b("errors=panic").unwrap().errors, ErrorsPolicy::Panic);
    assert_eq!(b("errors=remount-ro").unwrap().errors, ErrorsPolicy::RemountRo);
    assert_eq!(ErrorsPolicy::Continue.name(), "continue");
    assert_eq!(ErrorsPolicy::RemountRo.name(), "remount-ro");
    assert_eq!(ErrorsPolicy::Panic.name(), "panic");
    // A near-miss is a miss. `remount-rw` is not a value, and used to mount.
    assert!(refused("errors=remount-rw"));
    assert!(refused("errors="));
    assert!(refused("errors"));
}

#[test]
fn the_journal_data_modes_are_the_three_the_filesystem_has() {
    assert_eq!(b("data=journal").unwrap().data, DataMode::Journal);
    assert_eq!(b("data=ordered").unwrap().data, DataMode::Ordered);
    assert_eq!(b("data=writeback").unwrap().data, DataMode::Writeback);
    assert_eq!(DataMode::Writeback.name(), "writeback");
    assert!(refused("data=sideways"));
}

/// `commit=0` asks for the DEFAULT interval, not for never committing — the
/// one value where the obvious reading is the wrong one.
#[test]
fn a_zero_commit_interval_means_the_default_and_an_absurd_one_is_refused() {
    assert_eq!(b("commit=0").unwrap().commit_secs, DEFAULT_COMMIT_SECS);
    assert_eq!(b("commit=30").unwrap().commit_secs, 30);
    assert!(refused("commit=4294967295"));
    assert!(refused("commit=-1"));
    assert!(refused("commit=5s"));
}

#[test]
fn the_journal_priority_is_a_level_and_the_levels_run_out() {
    assert_eq!(b("journal_ioprio=0").unwrap().journal_ioprio, 0);
    assert_eq!(b("journal_ioprio=7").unwrap().journal_ioprio, MAX_JOURNAL_IOPRIO);
    assert!(refused("journal_ioprio=8"));
}

#[test]
fn the_directory_ceiling_is_a_size_or_no_ceiling_at_all() {
    assert_eq!(b("max_dir_size_kb=0").unwrap().max_dir_size_bytes(), None);
    assert_eq!(b("max_dir_size_kb=1").unwrap().max_dir_size_bytes(), Some(BYTES_PER_KB));
    assert_eq!(b("max_dir_size_kb=64").unwrap().max_dir_size_bytes(), Some(64 * BYTES_PER_KB));
}

/// `barrier` is written three ways and has two answers. `barrier=0` and
/// `nobarrier` are the same answer, which is why they share one field.
#[test]
fn the_three_barrier_spellings_give_two_answers() {
    assert!(b("barrier").unwrap().barrier);
    assert!(b("barrier=1").unwrap().barrier);
    assert!(!b("barrier=0").unwrap().barrier);
    assert!(!b("nobarrier").unwrap().barrier);
    assert!(refused("nobarrier=1"));
}

#[test]
fn each_on_off_pair_is_one_answer_and_the_last_one_written_wins() {
    assert!(b("discard").unwrap().discard);
    assert!(!b("discard,nodiscard").unwrap().discard);
    assert!(!b("nodelalloc").unwrap().delalloc);
    assert!(b("nodelalloc,delalloc").unwrap().delalloc);
    assert!(!b("noblock_validity").unwrap().block_validity);
    assert!(b("noblock_validity,block_validity").unwrap().block_validity);
    assert!(b("warn_on_error").unwrap().warn_on_error);
    assert!(!b("warn_on_error,nowarn_on_error").unwrap().warn_on_error);
}

/// `noload` and `norecovery` are two spellings of one answer, so they must
/// land on one field — two fields is how they come to disagree.
#[test]
fn noload_and_norecovery_are_one_answer() {
    assert!(b("noload").unwrap().noload);
    assert!(b("norecovery").unwrap().noload);
}

#[test]
fn journal_checksum_pair_is_explicit_and_last_one_wins() {
    assert_eq!(b("journal_checksum").unwrap().journal_checksum, Some(true));
    assert_eq!(b("nojournal_checksum").unwrap().journal_checksum, Some(false));
    assert_eq!(b("journal_checksum,nojournal_checksum").unwrap().journal_checksum,
               Some(false));
    assert!(refused("journal_checksum=1"));
    assert!(refused("nojournal_checksum=0"));
}

#[test]
fn async_commit_is_stateful_and_ordered_data_refuses_it() {
    let asynchronous = b("journal_async_commit").unwrap();
    assert!(asynchronous.journal_async_commit);
    assert_eq!(asynchronous.journal_checksum, Some(true));
    assert!(refused("journal_async_commit=1"));
    assert!(crate::mount_opts::parse_data("journal_async_commit", Default::default()).is_ok());
    let writeback = crate::mount_opts::parse_data(
        "data=writeback,journal_async_commit", Default::default()).unwrap();
    assert!(writeback.behaviour.journal_async_commit);
}

#[test]
fn acl_is_a_live_linux_superblock_policy() {
    assert!(b("").unwrap().posix_acl);
    assert!(b("acl").unwrap().posix_acl);
    assert!(refused("acl=1"));
}

/// A remount naming one option keeps the answers it did not name. Re-parsing
/// from the defaults would silently re-enable the barrier a mount had turned
/// off, which is a durability change nobody asked for.
#[test]
fn a_remount_keeps_the_options_it_does_not_name() {
    let first = b("nobarrier,errors=panic,commit=30,debug").unwrap();
    let second = Ext4MountOpts::parse_from("discard", first).unwrap().behaviour;
    assert!(second.discard, "the option the remount named");
    assert!(!second.barrier, "and the ones it did not");
    assert_eq!(second.errors, ErrorsPolicy::Panic);
    assert_eq!(second.commit_secs, 30);
    assert!(second.debug);
}

/// The ext4 user-xattr policy has the same default as Linux and is still owned
/// by the behavioural mount state rather than being left in the opaque list.
#[test]
fn user_xattr_is_a_live_linux_mount_policy() {
    let o = Ext4MountOpts::parse("user_xattr,errors=panic").unwrap();
    assert_eq!(o.behaviour.errors, ErrorsPolicy::Panic);
    assert!(o.behaviour.user_xattr);
    assert!(o.other.is_empty());
}

#[test]
fn auto_da_alloc_is_live_and_can_be_disabled() {
    assert!(b("").unwrap().auto_da_alloc);
    assert!(b("auto_da_alloc").unwrap().auto_da_alloc);
    assert!(!b("noauto_da_alloc").unwrap().auto_da_alloc);
    assert!(!b("auto_da_alloc=0").unwrap().auto_da_alloc);
    assert!(b("auto_da_alloc=1").unwrap().auto_da_alloc);
}
