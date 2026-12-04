// Render the canonical live option state in Linux `ext4_show_options` order.

use alloc::format;
use alloc::string::String;

use super::{DataErrorPolicy, DaxMode, Ext4SbOpts, EXT4_MOUNT_GRPQUOTA,
            EXT4_MOUNT_PRJQUOTA, EXT4_MOUNT_QUOTA, EXT4_MOUNT_USRQUOTA,
            jqfmt_name};

fn flag(out: &mut String, enabled: bool, yes: &str, no: &str) {
    out.push(',');
    out.push_str(if enabled { yes } else { no });
}

fn value(out: &mut String, name: &str, val: impl core::fmt::Display) {
    out.push(',');
    out.push_str(name);
    out.push('=');
    out.push_str(&format!("{val}"));
}

/// Linux `ext4_show_options`: emit effective options which differ from this
/// filesystem's mount-time baseline, plus self-describing quota/encryption
/// state. Every item owns its leading comma for direct VFS concatenation.
/// # C: O(MAXQUOTAS + rendered bytes)
pub(crate) fn show_options(opts: &Ext4SbOpts, superblock_offset: u64,
    groups_count: u32) -> String {
    let mut out = String::new();
    let b = opts.behaviour;
    let d = opts.behaviour_baseline;

    if superblock_offset != crate::superblock::SUPERBLOCK_OFFSET {
        value(&mut out, "sb", superblock_offset / 1024);
    }

    if b.minix_df != d.minix_df { flag(&mut out, b.minix_df, "minixdf", "bsddf"); }
    if b.grpid != d.grpid { flag(&mut out, b.grpid, "grpid", "nogrpid"); }
    if b.block_validity != d.block_validity {
        flag(&mut out, b.block_validity, "block_validity", "noblock_validity");
    }
    if b.dio_read_nolock != d.dio_read_nolock {
        flag(&mut out, b.dio_read_nolock, "dioread_nolock", "dioread_lock");
    }
    if b.discard != d.discard { flag(&mut out, b.discard, "discard", "nodiscard"); }
    if b.delalloc != d.delalloc { flag(&mut out, b.delalloc, "delalloc", "nodelalloc"); }
    if b.warn_on_error != d.warn_on_error {
        flag(&mut out, b.warn_on_error, "warn_on_error", "nowarn_on_error");
    }
    if b.journal_checksum != d.journal_checksum {
        flag(&mut out, b.journal_checksum != Some(false),
             "journal_checksum", "nojournal_checksum");
    }
    if b.journal_async_commit != d.journal_async_commit && b.journal_async_commit {
        out.push_str(",journal_async_commit");
    }
    if b.noload != d.noload && b.noload { out.push_str(",noload"); }
    if b.barrier != d.barrier { flag(&mut out, b.barrier, "barrier", "nobarrier"); }
    if b.auto_da_alloc != d.auto_da_alloc {
        flag(&mut out, b.auto_da_alloc, "auto_da_alloc", "noauto_da_alloc");
    }
    if b.user_xattr != d.user_xattr && b.user_xattr { out.push_str(",user_xattr"); }
    if b.posix_acl != d.posix_acl && b.posix_acl { out.push_str(",acl"); }
    if b.no_uid32 != d.no_uid32 && b.no_uid32 { out.push_str(",nouid32"); }
    if b.debug != d.debug && b.debug { out.push_str(",debug"); }

    let changed_quota = opts.mount_opt;
    if changed_quota & (EXT4_MOUNT_QUOTA | EXT4_MOUNT_USRQUOTA)
        == EXT4_MOUNT_QUOTA | EXT4_MOUNT_USRQUOTA { out.push_str(",quota"); }
    if changed_quota & (EXT4_MOUNT_QUOTA | EXT4_MOUNT_USRQUOTA)
        == EXT4_MOUNT_QUOTA | EXT4_MOUNT_USRQUOTA { out.push_str(",usrquota"); }
    if changed_quota & (EXT4_MOUNT_QUOTA | EXT4_MOUNT_GRPQUOTA)
        == EXT4_MOUNT_QUOTA | EXT4_MOUNT_GRPQUOTA { out.push_str(",grpquota"); }
    if changed_quota & (EXT4_MOUNT_QUOTA | EXT4_MOUNT_PRJQUOTA)
        == EXT4_MOUNT_QUOTA | EXT4_MOUNT_PRJQUOTA { out.push_str(",prjquota"); }
    if b.mbcache != d.mbcache && !b.mbcache { out.push_str(",nombcache"); }
    if b.prefetch_block_bitmaps != d.prefetch_block_bitmaps && !b.prefetch_block_bitmaps {
        out.push_str(",no_prefetch_block_bitmaps");
    }
    if b.force_abort != d.force_abort && b.force_abort { out.push_str(",abort"); }

    if b.resuid != super::behaviour::DEFAULT_RESUID
        || d.resuid != super::behaviour::DEFAULT_RESUID {
        value(&mut out, "resuid", b.resuid);
    }
    if b.resgid != super::behaviour::DEFAULT_RESGID
        || d.resgid != super::behaviour::DEFAULT_RESGID {
        value(&mut out, "resgid", b.resgid);
    }
    if b.errors != d.errors { value(&mut out, "errors", b.errors.name()); }
    if b.commit_secs != d.commit_secs { value(&mut out, "commit", b.commit_secs); }
    if b.stripe != 0 { value(&mut out, "stripe", b.stripe); }
    if b.data != d.data { value(&mut out, "data", b.data.name()); }
    if b.inode_readahead_blks != d.inode_readahead_blks {
        value(&mut out, "inode_readahead_blks", b.inode_readahead_blks);
    }
    if b.li_wait_mult != d.li_wait_mult {
        match b.li_wait_mult {
            Some(mult) => value(&mut out, "init_itable", mult),
            None => out.push_str(",noinit_itable"),
        }
    }
    if b.max_dir_size_kb != d.max_dir_size_kb {
        value(&mut out, "max_dir_size_kb", b.max_dir_size_kb);
    }
    if b.data_error != d.data_error && b.data_error == DataErrorPolicy::Abort {
        out.push_str(",data_err=abort");
    }
    if let Some(policy) = opts.dummy_policy.as_ref() {
        out.push_str(fscrypt::mount::show_dummy(policy));
    }
    if opts.inlinecrypt { out.push_str(",inlinecrypt"); }
    if b.dax != DaxMode::Default {
        out.push_str(match b.dax {
            DaxMode::Always => ",dax=always",
            DaxMode::Never => ",dax=never",
            DaxMode::Inode => ",dax=inode",
            DaxMode::Default => unreachable!(),
        });
    }
    let scan_default = groups_count
        >= super::behaviour::MB_DEFAULT_LINEAR_SCAN_THRESHOLD;
    let scan = b.mb_optimize_scan.unwrap_or(scan_default);
    if scan != scan_default {
        value(&mut out, "mb_optimize_scan", u8::from(scan));
    }
    if let Some(fmt) = jqfmt_name(opts.jquota_fmt) { value(&mut out, "jqfmt", fmt); }
    if let Some(name) = opts.qf_name(vfs::QuotaType::User.slot()) {
        value(&mut out, "usrjquota", name);
    }
    if let Some(name) = opts.qf_name(vfs::QuotaType::Group.slot()) {
        value(&mut out, "grpjquota", name);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mount_opts::{Ext4Behaviour, Ext4MountOpts, ErrorsPolicy};

    #[test]
    fn capability_selected_data_mode_is_a_default_not_an_override() {
        let mut ctx = Ext4MountOpts::parse("").unwrap();
        ctx.resolve_data_mode(true, false, false).unwrap();
        let opts = Ext4SbOpts {
            behaviour: ctx.behaviour,
            behaviour_baseline: ctx.behaviour_baseline,
            ..Default::default()
        };
        assert_eq!(show_options(&opts, crate::superblock::SUPERBLOCK_OFFSET, 1),
            ",dioread_lock,nodelalloc",
            "the selected data mode is default; its required policy disables remain visible");
    }

    #[test]
    fn renderer_uses_linux_order_and_the_immutable_baseline() {
        let baseline = Ext4Behaviour::default();
        let opts = Ext4SbOpts {
            behaviour: Ext4Behaviour {
                errors: ErrorsPolicy::Panic, commit_secs: 19, discard: true,
                delalloc: false, dax: DaxMode::Never, ..baseline
            },
            behaviour_baseline: baseline,
            ..Default::default()
        };
        assert_eq!(show_options(&opts, crate::superblock::SUPERBLOCK_OFFSET, 1),
            ",discard,nodelalloc,errors=panic,commit=19,dax=never");
    }
}
