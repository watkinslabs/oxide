extern crate alloc;
mod common;

use alloc::string::String;
use alloc::sync::Arc;

use block::BlockDevice;
use vfs::fs::FileSystem;
use vfs::superblock::SB_RDONLY;
use vfs::SuperBlock;

fn mount(disk: Arc<dyn BlockDevice>)
    -> (Arc<ext4::rootfs::Ext4Mount>, Arc<SuperBlock>, Arc<dyn BlockDevice>)
{
    let m = ext4::rootfs::Ext4Mount::open(disk.clone()).expect("Ext4Mount::open");
    let fs: Arc<dyn FileSystem> = m.clone();
    let root = fs.root();
    let sb = common::realize_sb_result(fs, root, 0xE471_F1A6, String::from("ext4")).expect("realize ext4 sb");
    (m, sb, disk)
}

fn check_media(sb: &SuperBlock, disk: &Arc<dyn BlockDevice>, label: &str) {
    for kind in [vfs::QuotaType::User, vfs::QuotaType::Group, vfs::QuotaType::Project] {
        vfs::quota_sync(sb, kind).expect("sync remount quota class");
    }
    sb.sync_fs(true).expect("checkpoint remount quota image");
    common::project_quota::check_image(&common::project_quota::snapshot(disk), label);
}

#[test]
fn rw_to_ro_remount_suspends_hidden_quota_accounting() {
    common::boot_hosted_pmm();
    let (_m, sb, disk) = mount(common::project_quota::disk());
    let kind = vfs::QuotaType::Project;
    assert!(sb.s_dquot.is_enabled(kind));
    assert!(!sb.s_dquot.is_enforced(kind));

    sb.reconfigure_super(SB_RDONLY, 0, "").expect("RW→RO remount");

    assert!(sb.is_readonly());
    assert!(!sb.s_dquot.is_enabled(kind), "RW→RO suspends hidden quota accounting");
    assert_eq!(vfs::quota_getfmt(&sb, kind), Err(vfs::VfsError::Esrch));
    check_media(&sb, &disk, "rw-to-ro");
}

#[test]
fn ext4_sysfile_quota_hooks_toggle_enforcement_only() {
    common::boot_hosted_pmm();
    let (_m, sb, disk) = mount(common::project_quota::disk());
    let kind = vfs::QuotaType::Project;
    assert!(sb.s_dquot.is_enabled(kind));
    assert!(!sb.s_dquot.is_enforced(kind));

    sb.s_op.quota_enable(&sb, kind).expect("sysfile quota_enable");
    assert!(sb.s_dquot.is_enabled(kind));
    assert!(sb.s_dquot.is_enforced(kind));
    assert_eq!(sb.s_op.quota_enable(&sb, kind), Err(vfs::VfsError::Eexist));

    sb.s_op.quota_disable(&sb, kind).expect("sysfile quota_disable");
    assert!(sb.s_dquot.is_enabled(kind));
    assert!(!sb.s_dquot.is_enforced(kind));
    assert_eq!(sb.s_op.quota_disable(&sb, kind), Err(vfs::VfsError::Eexist));
    check_media(&sb, &disk, "enforcement-hooks");
}

#[test]
fn ro_to_rw_remount_restores_prior_hidden_quota_enforcement() {
    common::boot_hosted_pmm();
    let (_m, sb, disk) = mount(common::project_quota::disk());
    let kind = vfs::QuotaType::Project;
    vfs::quota_enable_limits(&sb, kind).expect("enable project limits");
    assert!(sb.s_dquot.is_enforced(kind));

    sb.reconfigure_super(SB_RDONLY, 0, "").expect("RW→RO remount");
    assert!(sb.is_readonly());
    assert!(!sb.s_dquot.is_enabled(kind));

    sb.reconfigure_super(0, SB_RDONLY, "").expect("RO→RW remount");

    assert!(!sb.is_readonly());
    assert!(sb.s_dquot.is_enabled(kind), "RO→RW resumes hidden quota accounting");
    assert!(sb.s_dquot.is_enforced(kind), "RO→RW restores prior enforcement state");
    assert_eq!(vfs::quota_getinfo(&sb, kind).expect("quota info").dqi_flags & vfs::DQF_SYS_FILE, vfs::DQF_SYS_FILE);
    check_media(&sb, &disk, "restore-enforcement");
}

#[test]
fn ro_to_rw_remount_keeps_default_hidden_quota_limits_disabled() {
    common::boot_hosted_pmm();
    let (_m, sb, disk) = mount(common::project_quota::disk());
    let kind = vfs::QuotaType::Project;
    assert!(!sb.s_dquot.is_enforced(kind));

    sb.reconfigure_super(SB_RDONLY, 0, "").expect("RW→RO remount");
    sb.reconfigure_super(0, SB_RDONLY, "").expect("RO→RW remount");

    assert!(!sb.is_readonly());
    assert!(sb.s_dquot.is_enabled(kind));
    assert!(!sb.s_dquot.is_enforced(kind), "default hidden quota remains accounting-only");
    check_media(&sb, &disk, "default-enforcement");
}

#[test]
fn failed_ro_to_rw_remount_preserves_suspended_enforcement_for_retry() {
    common::boot_hosted_pmm();
    let (m, sb, disk) = mount(common::project_quota::all_hidden_disk());
    let user = vfs::QuotaType::User;
    let group = vfs::QuotaType::Group;
    let project = vfs::QuotaType::Project;
    vfs::quota_enable_limits(&sb, user).expect("enable user limits");
    assert!(sb.s_dquot.is_enforced(user));

    sb.reconfigure_super(SB_RDONLY, 0, "").expect("RW→RO remount");
    assert!(sb.is_readonly());
    assert!(!sb.s_dquot.is_enabled(user));
    assert!(!sb.s_dquot.is_enabled(group));
    assert!(!sb.s_dquot.is_enabled(project));
    let project_ino = m.state().mount.sb.prj_quota_inum;
    let project_bytes = m.state().read_full_file(project_ino).expect("read project quota file");
    m.state().mount.write_at(project_ino, 0, &alloc::vec![0u8; project_bytes.len()])
        .expect("corrupt project quota file");

    assert_eq!(sb.reconfigure_super(0, SB_RDONLY, ""), Err(vfs::VfsError::Einval));

    assert!(sb.is_readonly(), "failed RO→RW remount leaves SB_RDONLY set");
    assert!(!sb.s_dquot.is_enabled(user), "resumed user quota rolls back to suspended");
    assert!(!sb.s_dquot.is_enabled(group), "resumed group quota rolls back to suspended");
    assert!(!sb.s_dquot.is_enabled(project), "failed project quota stays inactive");
    m.state().mount.write_at(project_ino, 0, &project_bytes).expect("restore project quota file");

    sb.reconfigure_super(0, SB_RDONLY, "").expect("retry RO→RW remount");

    assert!(!sb.is_readonly());
    assert!(sb.s_dquot.is_enabled(user));
    assert!(sb.s_dquot.is_enforced(user), "retry restores pre-suspend user enforcement");
    assert!(sb.s_dquot.is_enabled(group));
    assert!(!sb.s_dquot.is_enforced(group), "group enforcement stays at its pre-suspend state");
    assert!(sb.s_dquot.is_enabled(project));
    assert!(!sb.s_dquot.is_enforced(project), "project enforcement stays at its pre-suspend state");
    check_media(&sb, &disk, "failed-resume-retry");
}

#[test]
fn a_remount_option_string_reaches_the_filesystem_and_is_validated() {
    // The remount half of the mount-option contract: `mount -o remount,...`
    // hands the backend its option string, so a change the live filesystem
    // cannot make is refused and nothing about the mount moves. Before the
    // option string was threaded, every one of these was accepted and dropped.
    common::boot_hosted_pmm();
    let (m, sb, disk) = mount(common::project_quota::disk());
    let before = m.state().opts();

    // The quota FEATURE is on for this image, so a journalled quota file name
    // cannot be introduced by remount.
    assert_eq!(sb.reconfigure_super(0, 0, "usrjquota=aquota.user,jqfmt=vfsv1"),
        Err(vfs::VfsError::Einval));
    assert_eq!(m.state().opts().jquota_fmt, before.jquota_fmt,
        "a refused remount commits none of its options");
    assert!(m.state().opts().qf_name(vfs::QuotaType::User.slot()).is_none());

    // A malformed quota option is refused the same way.
    assert_eq!(sb.reconfigure_super(0, 0, "jqfmt=nonsuch"), Err(vfs::VfsError::Einval));
    assert!(!sb.is_readonly(), "a refused remount leaves the superblock flags alone");

    // An accepted option string is applied to the mount's option state, and
    // the next reload of the class (the RO→RW transition, which is where a
    // hidden quota file is read back in) honours it.
    let kind = vfs::QuotaType::Project;
    assert!(!sb.s_dquot.is_enforced(kind));
    sb.reconfigure_super(0, 0, "prjquota").expect("remount requesting project limits");
    assert!(m.state().opts().limits_requested(kind),
        "the accepted option reached the live mount's option state");

    sb.reconfigure_super(SB_RDONLY, 0, "").expect("RW→RO remount");
    sb.reconfigure_super(0, SB_RDONLY, "").expect("RO→RW remount");
    assert!(sb.s_dquot.is_enabled(kind));
    assert!(sb.s_dquot.is_enforced(kind),
        "the requested limit enforcement reached the live quota state");
    check_media(&sb, &disk, "remount-options");
}
