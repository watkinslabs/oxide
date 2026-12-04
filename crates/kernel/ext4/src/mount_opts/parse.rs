// Mount-data string → `Ext4MountOpts`. Tokeniser + the quota option table +
// the journalled-quota-file name rules. No superblock state is consulted
// here; every check that needs the mounted filesystem lives in
// `consistency.rs`.

use alloc::string::{String, ToString};
use vfs::{KResult, VfsError};

use super::ctx::Ext4MountOpts;
use super::ctx::JournalTarget;
use super::flags::*;

/// Quota classes that have a journalled-quota-file mount option.
const JQUOTA_OPTS: [(&str, vfs::QuotaType); 2] =
    [(OPT_USRJQUOTA, vfs::QuotaType::User), (OPT_GRPJQUOTA, vfs::QuotaType::Group)];

impl Ext4MountOpts {
    /// Parse one comma-separated mount-data string.
    ///
    /// Quota tokens are fully validated: a flag option given a value, a
    /// value option given none, an unknown `jqfmt=` name, and a quota file
    /// name outside the filesystem root are all `EINVAL`. Non-quota tokens
    /// are collected verbatim and never fail the mount.
    /// # C: O(len(data))
    pub fn parse(data: &str) -> KResult<Self> { Self::parse_from(data, Default::default()) }

    /// Parse one data string on TOP of the behaviour already in force, which
    /// is what a remount naming a single option must do — the options it does
    /// not name keep their current answers rather than snapping back to the
    /// mount-time defaults.
    /// # C: O(len(data))
    pub fn parse_from(data: &str, behaviour: super::behaviour::Ext4Behaviour) -> KResult<Self> {
        let mut o = Self::default();
        o.behaviour = behaviour;
        o.behaviour_baseline = behaviour;
        for tok in data.split(OPT_SEP) {
            if tok.is_empty() { continue; }
            let (key, val) = match tok.find(OPT_ASSIGN) {
                Some(i) => (&tok[..i], Some(&tok[i + OPT_ASSIGN.len_utf8()..])),
                None => (tok, None),
            };
            if key == "sb" {
                let raw = val.ok_or(VfsError::Einval)?;
                self::parse_superblock_1k(raw).map(|block| o.superblock_1k = Some(block))?;
                continue;
            }
            if key == "journal_dev" {
                let dev = val.ok_or(VfsError::Einval)?.parse::<u32>()
                    .map_err(|_| VfsError::Einval)?;
                if dev == 0 { return Err(VfsError::Einval); }
                o.journal_target = Some(JournalTarget::Dev(dev));
                continue;
            }
            if key == "journal_path" {
                let path = val.ok_or(VfsError::Einval)?;
                if path.is_empty() { return Err(VfsError::Einval); }
                o.journal_target = Some(JournalTarget::Path(path.into()));
                continue;
            }
            if key == "test_dummy_encryption" {
                o.dummy_policy = Some(fscrypt::mount::parse_dummy(o.dummy_policy, val)
                    .map_err(|_| VfsError::Einval)?);
                continue;
            }
            if key == "inlinecrypt" {
                if val.is_some() { return Err(VfsError::Einval); }
                o.inlinecrypt = true;
                continue;
            }
            if o.parse_one(key, val)? { continue; }
            // A behavioural option is acted on, not collected: a key that
            // reaches `other` is a key nothing in this filesystem reads.
            if o.behaviour.parse_one(key, val)? {
                if key == "data" { o.data_specified = true; }
                if key == "data_err" { o.data_error_specified = true; }
                if key == "delalloc" || key == "nodelalloc" { o.delalloc_specified = true; }
                if key == "journal_checksum" || key == "nojournal_checksum"
                    || key == "journal_async_commit" {
                    o.journal_checksum_specified = true;
                }
                continue;
            }
            if parse_removed_ext4_option(key, val)? { continue; }
            if unavailable_ext4_option(key) { return Err(VfsError::Einval); }
            o.other.push(tok.to_string());
        }
        Ok(o)
    }

    /// Consume one token. `Ok(false)` = not a quota option. # C: O(len(tok))
    fn parse_one(&mut self, key: &str, val: Option<&str>) -> KResult<bool> {
        let flag_bits = match key {
            OPT_QUOTA | OPT_USRQUOTA => Some(EXT4_MOUNT_QUOTA | EXT4_MOUNT_USRQUOTA),
            OPT_GRPQUOTA => Some(EXT4_MOUNT_QUOTA | EXT4_MOUNT_GRPQUOTA),
            OPT_PRJQUOTA => Some(EXT4_MOUNT_QUOTA | EXT4_MOUNT_PRJQUOTA),
            _ => None,
        };
        if let Some(bits) = flag_bits {
            // A flag option carrying a value is rejected, not ignored.
            if val.is_some() { return Err(VfsError::Einval); }
            self.set_opt(bits);
            return Ok(true);
        }
        if key == OPT_NOQUOTA {
            if val.is_some() { return Err(VfsError::Einval); }
            self.clear_opt(EXT4_MOUNT_QUOTA_MASK);
            return Ok(true);
        }
        for (name, kind) in JQUOTA_OPTS {
            if key != name { continue; }
            let v = val.ok_or(VfsError::Einval)?;
            self.note_qf_name(kind, v)?;
            return Ok(true);
        }
        if key == OPT_JQFMT {
            let v = val.ok_or(VfsError::Einval)?;
            self.jquota_fmt = jqfmt_from_name(v).ok_or(VfsError::Einval)?;
            self.spec_jqfmt = true;
            return Ok(true);
        }
        Ok(false)
    }

    /// Record (or, for an empty name, un-record) a journalled quota file.
    /// Naming the same file twice is accepted; naming a different one is not.
    /// # C: O(len(name))
    pub fn note_qf_name(&mut self, kind: vfs::QuotaType, name: &str) -> KResult<()> {
        let slot = kind.slot();
        self.qname_spec |= 1 << slot;
        self.spec_jquota = true;
        if name.is_empty() {
            self.qf_names[slot] = None;
            return Ok(());
        }
        if name.contains(PATH_SEP) { return Err(VfsError::Einval); }
        match &self.qf_names[slot] {
            Some(prev) if prev != name => Err(VfsError::Einval),
            Some(_) => Ok(()),
            None => { self.qf_names[slot] = Some(String::from(name)); Ok(()) }
        }
    }

    /// Reject mixing the old (`usrquota`) and new (`usrjquota=`) quota forms
    /// within ONE data string, before any superblock state is consulted.
    /// A class named by a quota file drops its plain-quota bit; a plain-quota
    /// bit left standing alongside any quota file name is `EINVAL`.
    /// # C: O(1)
    pub fn validate(&mut self) -> KResult<()> {
        let usr = self.qf_name(vfs::QuotaType::User.slot()).is_some();
        let grp = self.qf_name(vfs::QuotaType::Group.slot()).is_some();
        if !usr && !grp { return Ok(()); }
        // Clear only a bit that is actually SET: touching `mask` for a bit the
        // data string never mentioned would make a later quota-loaded remount
        // read this as an attempted quota-option change.
        if usr && self.test_opt(EXT4_MOUNT_USRQUOTA) { self.clear_opt(EXT4_MOUNT_USRQUOTA); }
        if grp && self.test_opt(EXT4_MOUNT_GRPQUOTA) { self.clear_opt(EXT4_MOUNT_GRPQUOTA); }
        if self.test_opt(EXT4_MOUNT_USRQUOTA) || self.test_opt(EXT4_MOUNT_GRPQUOTA) {
            return Err(VfsError::Einval);
        }
        Ok(())
    }
}

/// Linux's `Opt_removed` compatibility surface. These names intentionally
/// change no state: current Linux accepts them, warns, and continues so old
/// fstab entries do not make a filesystem unmountable. Keep the value-shape
/// checks here as well because the legacy `mount(2)` data-string path does not
/// pass through the fs-parameter table first. # C: O(len(value))
fn parse_removed_ext4_option(key: &str, val: Option<&str>) -> KResult<bool> {
    let removed = match key {
        "oldalloc" | "orlov" | "bh" | "nobh" | "i_version" |
        "mblk_io_submit" | "nomblk_io_submit" | "prefetch_block_bitmaps" | "nocheck" |
        "reservation" | "noreservation" => {
            if val.is_some() { return Err(VfsError::Einval); }
            true
        }
        "check" => {
            if val.is_none() { return Err(VfsError::Einval); }
            true
        }
        "journal" => {
            let _ = val.ok_or(VfsError::Einval)?.parse::<u32>().map_err(|_| VfsError::Einval)?;
            true
        }
        _ => false,
    };
    #[cfg(all(target_os = "oxide-kernel", feature = "debug-mount"))]
    if removed {
        klog::write_raw(b"ext4: ignoring removed mount option ");
        klog::write_raw(key.as_bytes());
        klog::write_raw(b"\n");
    }
    Ok(removed)
}

/// Known live ext4 options whose Linux behavior has no owner in this tree.
/// Generic VFS tokens (`rw`, `relatime`, …) remain in `other`; these are
/// refused so a caller cannot mistake admission for applied policy.
fn unavailable_ext4_option(key: &str) -> bool {
    matches!(key,
        "min_batch_time" | "max_batch_time")
}

/// Legacy mount data is text even though fsconfig presents `sb=` as u32.
fn parse_superblock_1k(value: &str) -> KResult<u32> {
    value.parse::<u32>().map_err(|_| VfsError::Einval)
}
