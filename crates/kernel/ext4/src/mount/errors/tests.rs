use super::*;
use alloc::{sync::Arc, vec};
use block::{BlockDevice, BlockRequest, MemDisk};

fn mount(policy: ErrorsPolicy) -> (Arc<MemDisk<sync::TaskList>>, Mount) {
    let image = include_bytes!("../../../tests/mini.img");
    let disk = MemDisk::<sync::TaskList>::new(512, image.len() as u64 / 512);
    disk.submit_sync(&mut BlockRequest::new_write(0, image.len() as u32 / 512, image.to_vec())).unwrap();
    let mut behaviour = crate::mount_opts::Ext4Behaviour::default();
    behaviour.errors = policy;
    let mount = Mount::open_with_behaviour(disk.clone(), false, behaviour, false).unwrap();
    (disk, mount)
}

#[test]
fn recoverable_failures_leave_publication_open() {
    let (_, m) = mount(ErrorsPolicy::RemountRo);
    for phase in [ErrorPhase::Metadata, ErrorPhase::Cleanup] {
        assert_eq!(m.filesystem_error(MountError::BlockIo, phase, ErrorDisposition::Recoverable), MountError::BlockIo);
    }
    assert!(m.check_journal_writable().is_ok());
    assert_eq!(m.error_record().count, 0);
    m.alloc_block(0).unwrap();
}

#[test]
fn only_abort_policy_turns_a_file_data_error_into_journal_shutdown() {
    let (_, ignore) = mount(ErrorsPolicy::RemountRo);
    ignore.data_write_error(MountError::BlockIo);
    assert!(ignore.check_journal_writable().is_ok());

    let image = include_bytes!("../../../tests/mini-j.img");
    let disk = MemDisk::<sync::TaskList>::new(512, image.len() as u64 / 512);
    disk.submit_sync(&mut BlockRequest::new_write(0, image.len() as u32 / 512, image.to_vec())).unwrap();
    let behaviour = crate::mount_opts::Ext4Behaviour {
        data_error: crate::mount_opts::DataErrorPolicy::Abort, ..Default::default()
    };
    let abort = Mount::open_with_behaviour(disk, false, behaviour, false).unwrap();
    abort.fail_next_data_write_for_tests();
    assert_eq!(abort.write_data_byte_range(crate::DataMode::Ordered, 0, &[0; 512]),
               Err(MountError::BlockIo));
    assert_eq!(abort.check_journal_writable(), Err(MountError::JournalAborted));
    assert_eq!(abort.error_record().count, 0,
               "JBD2 shutdown is not a fabricated metadata-corruption event");
}

#[test]
fn unanchored_cleanup_stops_publication_before_enclosing_handle_returns() {
    let (disk, m) = mount(ErrorsPolicy::Continue);
    let free = m.state_free_blocks();
    let result: Result<(), _> = m.run_journaled(crate::JournalCredits::new(3, 0), |m| {
        m.alloc_block(0)?;
        Err(m.filesystem_error(MountError::BlockIo, ErrorPhase::Cleanup, ErrorDisposition::Abort))
    });
    assert_eq!(result, Err(MountError::BlockIo));
    assert_eq!(m.check_journal_writable(), Err(MountError::JournalAborted));
    m.flush_error_history().unwrap();
    let reopened = Mount::open(disk).unwrap();
    assert_eq!(reopened.state_free_blocks(), free, "saving an error must not publish aborted allocation counters");
    assert_eq!(reopened.error_record().count, 1);
    assert_ne!(reopened.sb.mount_state & crate::superblock::EXT4_ERROR_FS, 0);
}

#[test]
fn continue_policy_persists_history_without_stopping_healthy_metadata() {
    let (disk, m) = mount(ErrorsPolicy::Continue);
    m.filesystem_error(MountError::BadChecksum, ErrorPhase::Metadata, ErrorDisposition::Policy);
    assert!(m.check_journal_writable().is_ok());
    m.flush_error_history().unwrap();
    let reopened = Mount::open(disk).unwrap();
    assert_eq!(reopened.error_record().count, 1);
    assert_eq!(reopened.error_record().last.errcode, crate::errstat::code::EFSBADCRC);
}

#[test]
fn panic_policy_persists_history_before_halting() {
    let (disk, m) = mount(ErrorsPolicy::Panic);
    let halted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        m.filesystem_error(MountError::BadChecksum, ErrorPhase::Metadata,
            ErrorDisposition::Policy);
    }));
    assert!(halted.is_err(), "errors=panic halts after recording the failure");

    let reopened = Mount::open(disk).expect("panic path left a readable superblock");
    assert_eq!(reopened.error_record().count, 1,
        "the error record reaches stable media before the panic");
    assert_eq!(reopened.error_record().last.errcode, crate::errstat::code::EFSBADCRC);
    assert_ne!(reopened.sb.mount_state & crate::superblock::EXT4_ERROR_FS, 0,
        "the durable filesystem state records the error before halting");
}

#[test]
fn error_record_encoding_retains_unrelated_superblock_bytes() {
    let mut bytes = vec![0x65; crate::superblock::SUPERBLOCK_LEN];
    let record = ErrRecord { count: 2,
        first: ErrEvent { time_secs: (3u64 << 32) + 4, ino: 12, block: 39, errcode: crate::errstat::code::EIO },
        last: ErrEvent { time_secs: (4u64 << 32) + 5, ino: 13, block: 40, errcode: crate::errstat::code::EFSBADCRC } };
    record.write_to(&mut bytes).unwrap();
    assert_eq!(ErrRecord::parse(&bytes), record);
    assert_eq!(&bytes[..64], &[0x65; 64]);
}

#[test]
fn absent_directory_entry_is_enoent_for_namespace_operations() {
    assert_eq!(dir_entry_errno(MountError::NotFound), vfs::VfsError::Enoent);
    assert_eq!(dir_entry_errno(MountError::NotDir), vfs::VfsError::Enotdir);
    assert_eq!(dir_entry_errno(MountError::BlockIo), vfs::VfsError::Eio);
}
